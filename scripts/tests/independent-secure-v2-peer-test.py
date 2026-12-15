#!/usr/bin/env python3
"""Unit & RFC known-answer vector tests for scripts/independent_secure_v2_peer.py."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import sys
import threading
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import independent_secure_v2_peer as peer  # noqa: E402


class RfcVectorAndSelfInteropTests(unittest.TestCase):
    def test_rfc7748_x25519_vectors(self) -> None:
        # RFC 7748 Section 6.1 test vector
        alice_priv = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        )
        alice_pub_expected = bytes.fromhex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        )
        bob_priv = bytes.fromhex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
        )
        bob_pub_expected = bytes.fromhex(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        )
        shared_expected = bytes.fromhex(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        )
        alice_pub = peer.x25519_public_from_private(alice_priv)
        bob_pub = peer.x25519_public_from_private(bob_priv)
        self.assertEqual(alice_pub, alice_pub_expected)
        self.assertEqual(bob_pub, bob_pub_expected)
        self.assertEqual(peer.x25519(alice_priv, bob_pub), shared_expected)
        self.assertEqual(peer.x25519(bob_priv, alice_pub), shared_expected)

    def test_rfc8439_chacha20_poly1305_aead_vector(self) -> None:
        # RFC 8439 Section 2.8.2 AEAD test vector
        key = bytes.fromhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        )
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        expected_ct = bytes.fromhex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116"
        )
        expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

        out = peer.chacha20_poly1305_encrypt(key, nonce, aad, pt)
        self.assertEqual(out, expected_ct + expected_tag)
        self.assertEqual(peer.chacha20_poly1305_decrypt(key, nonce, aad, out), pt)

        tampered = bytearray(out)
        tampered[-1] ^= 0x01
        with self.assertRaises(ValueError):
            peer.chacha20_poly1305_decrypt(key, nonce, aad, bytes(tampered))

    def test_noise_xx_handshake_and_app_envelope_roundtrip(self) -> None:
        app_id = "dev.p2pkit.test.independent"
        init_priv = bytes(range(1, 33))
        resp_priv = bytes(range(33, 65))
        init_p = peer.encode_preface("initiator")
        resp_p = peer.encode_preface("responder")
        prologue = peer.encode_prologue(app_id, init_p, resp_p)

        init_noise = peer.NoiseXXState("initiator", init_priv, prologue, ephemeral_priv=b"\x11" * 32)
        resp_noise = peer.NoiseXXState("responder", resp_priv, prologue, ephemeral_priv=b"\x22" * 32)

        m1 = init_noise.write_m1()
        self.assertEqual(len(m1), 32)
        resp_noise.read_m1(m1)

        m2 = resp_noise.write_m2()
        self.assertEqual(len(m2), 96)
        init_noise.read_m2(m2)

        m3 = init_noise.write_m3()
        self.assertEqual(len(m3), 64)
        resp_noise.read_m3(m3)

        i_send, i_recv, i_rs, i_hh = init_noise.split()
        r_send, r_recv, r_rs, r_hh = resp_noise.split()
        self.assertEqual(i_hh, r_hh)
        self.assertEqual(i_rs, peer.x25519_public_from_private(resp_priv))
        self.assertEqual(r_rs, peer.x25519_public_from_private(init_priv))

        ct = i_send.encrypt_with_ad(b"", b"hello-noise")
        self.assertEqual(r_recv.decrypt_with_ad(b"", ct), b"hello-noise")

        # Replay of the same ciphertext must fail closed due to nonce advance.
        with self.assertRaises(ValueError):
            r_recv.decrypt_with_ad(b"", ct)

        # AppMessageEnvelope canonical metadata ordering
        mid = os.urandom(16)
        env = peer.encode_app_envelope(
            is_text=True,
            message_id=mid,
            sequence=0,
            sender_peer_id="p2id2-sender",
            recipient_peer_id="p2id2-recipient",
            content=b"payload",
            metadata={"z": "last", "a": "first"},
        )
        decoded = peer.decode_app_envelope(env, mid)
        self.assertEqual(decoded["metadata"], {"a": "first", "z": "last"})
        self.assertEqual(decoded["content"], b"payload")

    def test_secure_file_accept_wire_format(self) -> None:
        tid = bytes(range(1, 17))
        raw = peer.encode_secure_file_accept(tid)
        self.assertEqual(len(raw), 32)
        self.assertEqual(raw[:8], b"P2FA\x01\x00\x00\x00")
        self.assertEqual(raw[8:24], tid)
        self.assertEqual(raw[24:32], b"\x00" * 8)

    def test_loopback_preface_and_wrong_appid_rejection(self) -> None:
        app_id = "dev.p2pkit.test.loopback"
        init_priv = bytes(range(10, 42))
        resp_priv = bytes(range(50, 82))

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        errors = []

        def responder_thread() -> None:
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(5.0)
                    peer.establish_secure_v2(conn, "responder", app_id, resp_priv, scenario="wrong-appid")
            except Exception as exc:
                errors.append(exc)
            finally:
                srv.close()

        t = threading.Thread(target=responder_thread, daemon=True)
        t.start()
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as cli:
            cli.settimeout(5.0)
            with self.assertRaises(Exception):
                peer.establish_secure_v2(cli, "initiator", app_id, init_priv, scenario="roundtrip")
        t.join(timeout=5.0)
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
