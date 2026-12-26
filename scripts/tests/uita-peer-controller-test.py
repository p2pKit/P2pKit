#!/usr/bin/env python3
"""Unit tests for scripts/uita_peer_controller.py graceful close semantics (#634)."""
from __future__ import annotations

import os
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import independent_secure_v2_peer as peer  # noqa: E402
import uita_peer_controller as uita  # noqa: E402


class _FakeCipher:
    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        return plaintext

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        return ciphertext


class _RecordingSocketWrapper:
    def __init__(self, inner: socket.socket) -> None:
        self._inner = inner
        self.ops: list[str] = []

    def sendall(self, data: bytes) -> None:
        self.ops.append("sendall")
        self._inner.sendall(data)

    def recv(self, bufsize: int) -> bytes:
        return self._inner.recv(bufsize)

    def shutdown(self, how: int) -> None:
        self.ops.append(f"shutdown:{how}")
        self._inner.shutdown(how)

    def close(self) -> None:
        self.ops.append("close")
        self._inner.close()

    def settimeout(self, value: float | None) -> None:
        self._inner.settimeout(value)

    def gettimeout(self) -> float | None:
        return self._inner.gettimeout()


class UitaPeerControllerCloseTest(unittest.TestCase):
    def test_close_half_closes_and_drains_inflight_ping_before_socket_close(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        client_raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        accepted_raw, _ = server.accept()
        server.close()

        wrapper = _RecordingSocketWrapper(client_raw)
        try:
            client_conn = peer.SecureV2Socket(wrapper, _FakeCipher(), _FakeCipher())
            peer_conn = peer.SecureV2Socket(accepted_raw, _FakeCipher(), _FakeCipher())
            session = uita.LivePeerSession(
                conn=client_conn,
                app_id="test-app",
                device_name="test-peer",
                local_identity={"peerId": "local-peer", "fingerprint": "00"},
                remote_identity={"peerId": "remote-peer", "fingerprint": "11"},
            )
            session._reader.start()

            # Simulate an in-flight PT_PING from the remote peer right as close() starts,
            # which on Windows triggers WSAECONNRESET if close() skips SHUT_WR + EOF drain.
            peer_conn.send_frame(peer.PT_PING, peer.FLAG_LAST_CHUNK, os.urandom(16), 0, 1, b"")

            received_types: list[int] = []
            eof_seen = threading.Event()

            def peer_reader() -> None:
                accepted_raw.settimeout(3.0)
                while True:
                    try:
                        _, pt, _, _, _, _, _ = peer_conn.recv_frame()
                        received_types.append(pt)
                        if pt == peer.PT_CLOSE:
                            # Peer closes cleanly after observing PT_CLOSE (like P2pKit).
                            accepted_raw.shutdown(socket.SHUT_WR)
                            # Keep reading until FIN/EOF from controller.
                    except EOFError:
                        eof_seen.set()
                        break

            t = threading.Thread(target=peer_reader, daemon=True)
            t.start()

            session.close()
            t.join(timeout=3.0)

            self.assertIn(peer.PT_CLOSE, received_types, "remote peer must receive PT_CLOSE")
            self.assertTrue(eof_seen.is_set(), "remote peer must observe clean EOF after PT_CLOSE")
            self.assertIn(f"shutdown:{socket.SHUT_WR}", wrapper.ops)
            self.assertIn("close", wrapper.ops)
            self.assertLess(
                wrapper.ops.index(f"shutdown:{socket.SHUT_WR}"),
                wrapper.ops.index("close"),
                "SHUT_WR must precede close()",
            )
            self.assertLess(
                wrapper.ops.index("sendall"),
                wrapper.ops.index(f"shutdown:{socket.SHUT_WR}"),
                "PT_CLOSE sendall must precede SHUT_WR",
            )
        finally:
            for sock in (client_raw, accepted_raw):
                try:
                    sock.close()
                except OSError:
                    pass

    def test_independent_peer_graceful_shutdown_helper_sends_fin_before_close(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        client_raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        accepted_raw, _ = server.accept()
        server.close()

        wrapper = _RecordingSocketWrapper(client_raw)
        try:
            def peer_close() -> None:
                accepted_raw.settimeout(2.0)
                data = accepted_raw.recv(64)
                self.assertEqual(data, b"close-frame")
                self.assertEqual(accepted_raw.recv(64), b"")
                accepted_raw.close()

            t = threading.Thread(target=peer_close, daemon=True)
            t.start()
            wrapper.sendall(b"close-frame")
            start = time.monotonic()
            peer._graceful_shutdown_after_close(wrapper, drain_timeout_s=1.0)
            elapsed = time.monotonic() - start
            t.join(timeout=2.0)

            self.assertIn(f"shutdown:{socket.SHUT_WR}", wrapper.ops)
            self.assertLess(elapsed, 1.0, "helper should return promptly once peer closes")
        finally:
            for sock in (client_raw, accepted_raw):
                try:
                    sock.close()
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
