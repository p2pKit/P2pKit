#!/usr/bin/env python3
"""Interactive authenticated secure-v2 peer controller for ui-test-actions qualification.

Uses scripts/independent_secure_v2_peer.py (pure Python, zero third-party deps)
to accept or dial real P2pKit secure-v2 sessions from sample apps, echo messages,
send real durable file offers (supporting Reject, Accept->Commit, Accept->Cancel),
and test disconnect/reconnect recovery via a simple JSON command directory.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import select
import socket
import struct
import sys
import threading
import time
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import independent_secure_v2_peer as peer  # noqa: E402

PT_FILE_REJECT = 0x12
PT_FILE_CANCEL = 0x15
DEFAULT_STATIC_KEY_HEX = (
    "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
)


def encode_secure_file_offer(
    transfer_id: bytes,
    name: str,
    size_bytes: int,
    digest: bytes,
    mime_type: Optional[str] = "application/octet-stream",
) -> tuple[bytes, bytes]:
    name_b = name.encode("utf-8")
    mime_b = None if mime_type is None else mime_type.encode("utf-8")
    flags = 0x01 if mime_b is not None else 0x00
    body = bytearray()
    body += b"P2FO"
    body += bytes([1, 1, 1, flags])
    body += transfer_id
    body += struct.pack(">Q", size_bytes)
    body += struct.pack(">H", len(name_b))
    body += name_b
    if mime_b is not None:
        body += struct.pack(">H", len(mime_b))
        body += mime_b
    body += digest
    raw = bytes(body)
    offer_hash = peer.sha256(raw)
    return raw, offer_hash


def encode_secure_file_finish(
    transfer_id: bytes,
    size_bytes: int,
    chunk_count: int,
    digest: bytes,
    offer_hash: bytes,
) -> bytes:
    return (
        b"P2FF"
        + bytes([1, 0, 0, 0])
        + transfer_id
        + struct.pack(">Q", size_bytes)
        + struct.pack(">I", chunk_count)
        + digest
        + offer_hash
    )


def decode_secure_file_commit(transfer_id: bytes, payload: bytes) -> Dict[str, Any]:
    if len(payload) != 4 + 4 + 16 + 8 + 32 + 32:
        raise ValueError(f"Unexpected FILE_COMMIT length: {len(payload)}")
    if payload[:4] != b"P2FC" or payload[4:8] != bytes([1, 0, 0, 0]):
        raise ValueError("Invalid FILE_COMMIT header")
    if payload[8:24] != transfer_id:
        raise ValueError("FILE_COMMIT transferId mismatch")
    size_bytes = struct.unpack(">Q", payload[24:32])[0]
    digest = payload[32:64]
    offer_hash = payload[64:96]
    return {"sizeBytes": size_bytes, "digest": digest, "offerHash": offer_hash}


class LivePeerSession:
    def __init__(
        self,
        conn: peer.SecureV2Socket,
        app_id: str,
        local_identity: Dict[str, str],
        remote_identity: Dict[str, str],
        device_name: str,
    ) -> None:
        self.conn = conn
        self.app_id = app_id
        self.local_identity = local_identity
        self.remote_identity = remote_identity
        self.device_name = device_name
        self.out_seq = 0
        self.send_lock = threading.Lock()
        self.received_texts: List[str] = []
        self.event_cv = threading.Condition()
        self.transfer_events: Dict[bytes, List[tuple[int, bytes]]] = {}
        self._closing = False
        self.closed = False
        self.reassembly: Dict[bytes, Dict[int, bytes]] = {}
        self._reader = threading.Thread(target=self._read_loop, daemon=True)

    def handshake_hello(self) -> None:
        hello_body = json.dumps(
            {
                "appId": self.app_id,
                "peerId": self.local_identity["peerId"],
                "deviceName": self.device_name,
                "platform": "JVM_DESKTOP",
                "supportedTransports": ["LAN"],
                "protocolVersion": 2,
                "features": ["app-message-envelope-v1", "file-commit-sha256-v1"],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        self.conn.send_frame(
            peer.PT_HELLO, peer.FLAG_LAST_CHUNK, os.urandom(16), 0, 1, hello_body
        )
        ver, ptype, _, _, _, _, payload = self.conn.recv_frame()
        if ver != 2 or ptype != peer.PT_HELLO:
            raise ValueError(f"Expected v2 HELLO, got v={ver} type=0x{ptype:02x}")
        peer_hello = json.loads(payload.decode("utf-8"))
        if peer_hello["peerId"] != self.remote_identity["peerId"]:
            raise ValueError("HELLO peerId mismatch")
        self._reader.start()

    def send_text(self, text: str, metadata: Optional[Dict[str, str]] = None) -> None:
        with self.send_lock:
            mid = os.urandom(16)
            env = peer.encode_app_envelope(
                is_text=True,
                message_id=mid,
                sequence=self.out_seq,
                sender_peer_id=self.local_identity["peerId"],
                recipient_peer_id=self.remote_identity["peerId"],
                content=text.encode("utf-8"),
                metadata=metadata,
            )
            self.out_seq += 1
            self.conn.send_frame(
                peer.PT_DATA,
                peer.FLAG_IS_ENVELOPE | peer.FLAG_LAST_CHUNK,
                mid,
                0,
                1,
                env,
            )

    def send_raw_frame(self, ptype: int, flags: int, mid: bytes, c_idx: int, c_tot: int, payload: bytes) -> None:
        with self.send_lock:
            self.conn.send_frame(ptype, flags, mid, c_idx, c_tot, payload)

    def _read_loop(self) -> None:
        try:
            self.conn.sock.settimeout(None)
            while not self.closed:
                _, pt, fl, mid, c_idx, c_tot, pl = self.conn.recv_frame()
                if self._closing:
                    if pt == peer.PT_CLOSE:
                        break
                    continue
                if pt == peer.PT_PING:
                    self.send_raw_frame(peer.PT_PONG, peer.FLAG_LAST_CHUNK, os.urandom(16), 0, 1, b"")
                elif pt == peer.PT_CLOSE:
                    break
                elif pt == peer.PT_DATA and (fl & peer.FLAG_IS_ENVELOPE):
                    if c_tot == 1:
                        full_pl = pl
                    else:
                        chunks = self.reassembly.setdefault(mid, {})
                        chunks[c_idx] = pl
                        if len(chunks) < c_tot:
                            continue
                        full_pl = b"".join(chunks[i] for i in range(c_tot))
                        del self.reassembly[mid]
                    env = peer.decode_app_envelope(full_pl, mid)
                    if env["isText"]:
                        txt = bytes(env["content"]).decode("utf-8")
                        with self.event_cv:
                            self.received_texts.append(txt)
                            self.event_cv.notify_all()
                        # Echo back to prove bidirectional live messaging.
                        self.send_text(f"echo:{txt}", {"peer": "uita-live-peer"})
                elif pt in (peer.PT_FILE_ACCEPT, PT_FILE_REJECT, peer.PT_FILE_COMMIT, PT_FILE_CANCEL):
                    with self.event_cv:
                        self.transfer_events.setdefault(mid, []).append((pt, pl))
                        self.event_cv.notify_all()
        except Exception:
            pass
        finally:
            with self.event_cv:
                self.closed = True
                self.event_cv.notify_all()
            try:
                self.conn.sock.close()
            except Exception:
                pass

    def wait_text(self, needle: str, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        with self.event_cv:
            while True:
                for msg in self.received_texts:
                    if needle in msg:
                        return msg
                if self.closed:
                    raise RuntimeError("Session closed while waiting for text")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"Timed out waiting for text containing {needle!r}; got={self.received_texts}")
                self.event_cv.wait(timeout=min(rem, 0.5))

    def _pop_transfer_event(self, mid: bytes, wanted: set[int], timeout: float) -> tuple[int, bytes]:
        deadline = time.monotonic() + timeout
        with self.event_cv:
            while True:
                q = self.transfer_events.get(mid, [])
                for idx, (pt, pl) in enumerate(q):
                    if pt in wanted:
                        q.pop(idx)
                        return pt, pl
                if self.closed:
                    raise RuntimeError("Session closed during file transfer")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"Timed out waiting for transfer event {wanted}")
                self.event_cv.wait(timeout=min(rem, 0.25))

    def _poll_cancel(self, mid: bytes) -> bool:
        with self.event_cv:
            q = self.transfer_events.get(mid, [])
            for idx, (pt, _) in enumerate(q):
                if pt == PT_FILE_CANCEL:
                    q.pop(idx)
                    return True
            return False

    def offer_file(self, name: str, size_bytes: int, pace_ms: int, timeout: float) -> Dict[str, Any]:
        tid = os.urandom(16)
        payload_bytes = bytes((i * 29 + 11) & 0xFF for i in range(size_bytes))
        digest = peer.sha256(payload_bytes)
        offer_pl, offer_hash = encode_secure_file_offer(tid, name, size_bytes, digest)
        self.send_raw_frame(peer.PT_FILE_OFFER, peer.FLAG_LAST_CHUNK, tid, 0, 1, offer_pl)

        pt, _ = self._pop_transfer_event(tid, {peer.PT_FILE_ACCEPT, PT_FILE_REJECT, PT_FILE_CANCEL}, timeout)
        if pt == PT_FILE_REJECT:
            return {"outcome": "rejected", "name": name, "sizeBytes": size_bytes, "sha256": digest.hex()}
        if pt == PT_FILE_CANCEL:
            return {"outcome": "cancelled", "name": name, "sizeBytes": size_bytes, "sha256": digest.hex()}

        chunk_size = 16 * 1024 if pace_ms > 0 else 64 * 1024
        chunks = [payload_bytes[i : i + chunk_size] for i in range(0, len(payload_bytes), chunk_size)] or [b""]
        total_chunks = len(chunks)
        for idx, chunk in enumerate(chunks):
            if self._poll_cancel(tid) or self.closed:
                return {"outcome": "cancelled", "name": name, "sizeBytes": size_bytes, "chunksSent": idx, "sha256": digest.hex()}
            flags = peer.FLAG_LAST_CHUNK if idx == total_chunks - 1 else 0
            self.send_raw_frame(peer.PT_FILE_DATA, flags, tid, idx, total_chunks, chunk)
            if pace_ms > 0:
                end_sleep = time.monotonic() + (pace_ms / 1000.0)
                while time.monotonic() < end_sleep:
                    if self._poll_cancel(tid) or self.closed:
                        return {"outcome": "cancelled", "name": name, "sizeBytes": size_bytes, "chunksSent": idx + 1, "sha256": digest.hex()}
                    time.sleep(0.02)

        fin_pl = encode_secure_file_finish(tid, size_bytes, total_chunks, digest, offer_hash)
        self.send_raw_frame(peer.PT_FILE_FINISH, peer.FLAG_LAST_CHUNK, tid, 0, 1, fin_pl)
        pt2, pl2 = self._pop_transfer_event(tid, {peer.PT_FILE_COMMIT, PT_FILE_CANCEL, PT_FILE_REJECT}, timeout)
        if pt2 == PT_FILE_CANCEL:
            return {"outcome": "cancelled", "name": name, "sizeBytes": size_bytes, "sha256": digest.hex()}
        if pt2 == PT_FILE_REJECT:
            return {"outcome": "rejected", "name": name, "sizeBytes": size_bytes, "sha256": digest.hex()}
        commit = decode_secure_file_commit(tid, pl2)
        if commit["sizeBytes"] != size_bytes or commit["digest"] != digest or commit["offerHash"] != offer_hash:
            raise ValueError("FILE_COMMIT verification mismatch")
        return {"outcome": "committed", "name": name, "sizeBytes": size_bytes, "sha256": digest.hex()}

    def close(self) -> None:
        with self.send_lock:
            already_closing = self._closing
            self._closing = True
            if not already_closing:
                try:
                    self.conn.send_frame(peer.PT_CLOSE, peer.FLAG_LAST_CHUNK, os.urandom(16), 0, 1, b"")
                except Exception:
                    pass
                # Half-close writes cleanly (TCP FIN after PT_CLOSE) while draining peer EOF so
                # Windows Winsock does not emit RST and discard buffered PT_CLOSE on the peer.
                try:
                    self.conn.sock.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
        if self._reader.is_alive() and threading.current_thread() is not self._reader:
            self._reader.join(timeout=2.0)
        with self.event_cv:
            self.closed = True
            self.event_cv.notify_all()
        try:
            self.conn.sock.close()
        except Exception:
            pass


def write_json_atomic(path: Path, data: Dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["serve", "dial"], required=True)
    parser.add_argument("--app-id", default="p2pkit-desktop-sample")
    parser.add_argument("--device-name", default="UitaLivePeer")
    parser.add_argument("--static-key-hex", default=DEFAULT_STATIC_KEY_HEX)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--control-dir", required=True)
    args = parser.parse_args()

    ctrl = Path(args.control_dir)
    ctrl.mkdir(parents=True, exist_ok=True)
    static_priv = bytes.fromhex(args.static_key_hex)
    static_pub = peer.x25519_public_from_private(static_priv)
    local_id = peer.derive_identity(args.app_id, static_pub)

    session_lock = threading.Lock()
    session_cv = threading.Condition(session_lock)
    active_session: List[Optional[LivePeerSession]] = [None]
    stop_flag = [False]
    accept_errors: List[str] = []

    srv: Optional[socket.socket] = None
    bound_port = args.port
    if args.mode == "serve":
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen(4)
        srv.settimeout(0.5)
        bound_port = srv.getsockname()[1]

        def accept_loop() -> None:
            assert srv is not None
            while not stop_flag[0]:
                try:
                    cs, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    cs.settimeout(20.0)
                    cs.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    sc, remote_id, _ = peer.establish_secure_v2(
                        cs, "responder", args.app_id, static_priv, scenario="roundtrip"
                    )
                    sess = LivePeerSession(sc, args.app_id, local_id, remote_id, args.device_name)
                    sess.handshake_hello()
                    with session_cv:
                        if active_session[0] is not None:
                            active_session[0].close()
                        active_session[0] = sess
                        session_cv.notify_all()
                except Exception as exc:
                    accept_errors.append(str(exc))
                    try:
                        cs.close()
                    except Exception:
                        pass

        threading.Thread(target=accept_loop, daemon=True).start()

    ready_info = {
        "mode": args.mode,
        "host": args.host,
        "port": bound_port,
        "appId": args.app_id,
        "deviceName": args.device_name,
        "peerId": local_id["peerId"],
        "fingerprint": local_id["fingerprint"],
        "pairingQr": local_id["pairingQr"],
    }
    write_json_atomic(ctrl / "peer-ready.json", ready_info)
    print(f"UITA_PEER_READY {json.dumps(ready_info, sort_keys=True)}", flush=True)

    try:
        while not stop_flag[0]:
            cmd_files = sorted(ctrl.glob("cmd-*.json"))
            if not cmd_files:
                time.sleep(0.05)
                continue
            for cf in cmd_files:
                try:
                    req = json.loads(cf.read_text(encoding="utf-8"))
                except Exception:
                    continue
                cf.unlink(missing_ok=True)
                cid = str(req.get("id", "0"))
                op = req.get("op")
                res: Dict[str, Any] = {"id": cid, "op": op, "ok": True}
                try:
                    if op == "quit":
                        stop_flag[0] = True
                        with session_lock:
                            if active_session[0] is not None:
                                active_session[0].close()
                                active_session[0] = None
                    elif op == "dial":
                        host = str(req.get("host", args.host))
                        port = int(req.get("port", args.port))
                        timeout = float(req.get("timeout", 20.0))
                        cs = socket.create_connection((host, port), timeout=timeout)
                        cs.settimeout(timeout)
                        cs.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        sc, remote_id, _ = peer.establish_secure_v2(
                            cs, "initiator", args.app_id, static_priv, scenario="initiator-roundtrip"
                        )
                        sess = LivePeerSession(sc, args.app_id, local_id, remote_id, args.device_name)
                        sess.handshake_hello()
                        with session_cv:
                            if active_session[0] is not None:
                                active_session[0].close()
                            active_session[0] = sess
                            session_cv.notify_all()
                        res["remotePeerId"] = remote_id["peerId"]
                        res["remoteFingerprint"] = remote_id["fingerprint"]
                    elif op == "wait_connected":
                        timeout = float(req.get("timeout", 30.0))
                        deadline = time.monotonic() + timeout
                        with session_cv:
                            while active_session[0] is None or active_session[0].closed:
                                rem = deadline - time.monotonic()
                                if rem <= 0:
                                    raise TimeoutError(f"No incoming peer connected within {timeout}s; errors={accept_errors}")
                                session_cv.wait(timeout=min(rem, 0.25))
                            sess = active_session[0]
                        assert sess is not None
                        res["remotePeerId"] = sess.remote_identity["peerId"]
                        res["remoteFingerprint"] = sess.remote_identity["fingerprint"]
                    elif op == "send_text":
                        with session_lock:
                            sess = active_session[0]
                        if sess is None or sess.closed:
                            raise RuntimeError("No active session")
                        sess.send_text(str(req["text"]), req.get("metadata"))
                    elif op == "wait_text":
                        with session_lock:
                            sess = active_session[0]
                        if sess is None:
                            raise RuntimeError("No active session")
                        res["text"] = sess.wait_text(str(req["contains"]), float(req.get("timeout", 20.0)))
                    elif op == "offer_file":
                        with session_lock:
                            sess = active_session[0]
                        if sess is None or sess.closed:
                            raise RuntimeError("No active session")
                        res.update(
                            sess.offer_file(
                                name=str(req["name"]),
                                size_bytes=int(req["size"]),
                                pace_ms=int(req.get("paceMs", 0)),
                                timeout=float(req.get("timeout", 30.0)),
                            )
                        )
                    elif op == "disconnect":
                        with session_lock:
                            if active_session[0] is not None:
                                active_session[0].close()
                                active_session[0] = None
                    else:
                        raise ValueError(f"Unknown op: {op}")
                except Exception as exc:
                    res["ok"] = False
                    res["error"] = str(exc)
                write_json_atomic(ctrl / f"res-{cid}.json", res)
    finally:
        stop_flag[0] = True
        if srv is not None:
            try:
                srv.close()
            except Exception:
                pass
        with session_lock:
            if active_session[0] is not None:
                active_session[0].close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
