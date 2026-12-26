#!/usr/bin/env python3
"""Unit & RFC known-answer vector tests for scripts/independent_secure_v2_peer.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys
import tempfile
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

    def test_rfc7748_all_fourteen_low_order_points_and_non_canonical_u_coordinates(self) -> None:
        alice_priv = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        )
        alice_pub = bytes.fromhex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        )
        bob_pub = bytes.fromhex(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        )
        expected_shared = bytes.fromhex(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        )

        low_order_hex = [
            "00" * 32,
            "01" + "00" * 31,
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ec" + "ff" * 30 + "7f",
            "ed" + "ff" * 30 + "7f",
            "ee" + "ff" * 30 + "7f",
            "00" * 31 + "80",
            "01" + "00" * 30 + "80",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
            "ec" + "ff" * 31,
            "ed" + "ff" * 31,
            "ee" + "ff" * 31,
        ]
        self.assertEqual(len(low_order_hex), 14)

        prologue = peer.encode_prologue(
            "dev.p2pkit.test.loworder",
            peer.encode_preface("initiator"),
            peer.encode_preface("responder"),
        )
        for hex_pt in low_order_hex:
            pt = bytes.fromhex(hex_pt)
            with self.subTest(point=hex_pt):
                self.assertEqual(peer.x25519(alice_priv, pt), b"\x00" * 32)
                resp = peer.NoiseXXState("responder", bytes(range(1, 33)), prologue)
                resp.read_m1(pt)
                with self.assertRaisesRegex(ValueError, "All-zero"):
                    resp.write_m2()

                init = peer.NoiseXXState("initiator", bytes(range(33, 65)), prologue)
                init.write_m1()
                with self.assertRaisesRegex(ValueError, "All-zero"):
                    init.read_m2(pt + b"\x00" * 64)

        # Four non-canonical valid u-coordinates (bit 255 set and/or u >= 2^255 - 19).
        for variant_hex in (
            "f6" + "ff" * 30 + "7f",  # 9 + p
            "09" + "00" * 30 + "80",  # 9 | 2^255
            "f6" + "ff" * 30 + "ff",  # (9 + p) | 2^255
        ):
            self.assertEqual(peer.x25519(alice_priv, bytes.fromhex(variant_hex)), alice_pub)
        bob_pub_high_bit = bytearray(bob_pub)
        bob_pub_high_bit[31] |= 0x80
        self.assertEqual(peer.x25519(alice_priv, bytes(bob_pub_high_bit)), expected_shared)

    def test_noise_rekey_known_answer_vector_and_nonce_preservation(self) -> None:
        k0 = bytes(range(32))
        k1_expected = bytes.fromhex(
            "50835543a205b22c9323f2022bc4f67d838f90e61d5ccf33c4513e01f85b5042"
        )
        k2_expected = bytes.fromhex(
            "30fe3726fa0f864af01d15663c77f95e490e30143788af57e90d56fb9aa71609"
        )
        expected_cts = [
            "6add211c9d842fe5b366747746b37745dd2b9e2601",
            "ed32907284919871c54979c020ec17d1129472708f",
            "f6fe8bbad55c50c675d31c7dc89061fd089006daf7",
            "a9ae762090cf29a78cb3a6f9a7f37491d769a641cf",
            "3e01bd8c9b0b4424a6809b2aa20f515283f104f902",
        ]

        sender = peer.NoiseCipherState(k0, rekey_interval=2)
        receiver = peer.NoiseCipherState(k0, rekey_interval=2)
        cts = []
        for idx, expected_hex in enumerate(expected_cts):
            pt = f"rec-{idx}".encode("utf-8")
            ct = sender.encrypt_with_ad(b"", pt)
            self.assertEqual(ct.hex(), expected_hex)
            self.assertEqual(receiver.decrypt_with_ad(b"", ct), pt)
            if idx == 1:
                self.assertEqual(sender.key, k1_expected)
                self.assertEqual(sender.nonce, 2)
            elif idx == 3:
                self.assertEqual(sender.key, k2_expected)
                self.assertEqual(sender.nonce, 4)
            cts.append(ct)
        self.assertEqual(sender.rekey_count, 2)
        self.assertEqual(receiver.rekey_count, 2)

        # Un-rekeyed k0 at n=2 fails, and reset-nonce k1 at n=0 also fails.
        stale_k0 = peer.NoiseCipherState(k0, rekey_interval=0)
        stale_k0.nonce = 2
        with self.assertRaises(ValueError):
            stale_k0.decrypt_with_ad(b"", cts[2])

        reset_k1 = peer.NoiseCipherState(k1_expected, rekey_interval=0)
        with self.assertRaises(ValueError):
            reset_k1.decrypt_with_ad(b"", cts[2])

    def test_broker_roundtrip_rekey_low_order_and_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            receipt = Path(tmpdir) / "broker-receipt.json"
            broker = peer.InteropBroker(host="127.0.0.1", port=0, receipt_path=str(receipt))
            broker_thread = threading.Thread(
                target=broker.serve_forever, kwargs={"print_ready": False}, daemon=True
            )
            broker_thread.start()
            while broker.bound_port == 0:
                threading.Event().wait(0.01)

            def rpc(payload: dict) -> dict:
                with socket.create_connection(("127.0.0.1", broker.bound_port), timeout=5.0) as sock:
                    sock.settimeout(10.0)
                    sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                    line = sock.makefile("r", encoding="utf-8").readline()
                    return json.loads(line)

            app_id = "dev.p2pkit.test.broker"
            resp_key = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
            init_key = "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"

            self.assertEqual(rpc({"op": "ping"}), {"ok": True})
            ident = rpc({"op": "identity", "appId": app_id, "staticKeyHex": resp_key})
            self.assertTrue(ident["ok"])
            self.assertTrue(ident["identity"]["fingerprint"].startswith("p2f1-"))

            # 1. Raw multi-rekey loopback test through broker (rekey every 4 records).
            started = rpc(
                {
                    "op": "start_server",
                    "appId": app_id,
                    "staticKeyHex": resp_key,
                    "scenario": "raw-rekey-roundtrip",
                    "rekeyInterval": 4,
                }
            )
            self.assertTrue(started["ok"])
            with socket.create_connection(("127.0.0.1", started["port"]), timeout=5.0) as cli:
                cli.settimeout(5.0)
                conn, _, _ = peer.establish_secure_v2(
                    cli,
                    "initiator",
                    app_id,
                    bytes.fromhex(init_key),
                    scenario="raw-rekey-roundtrip",
                    rekey_interval=4,
                )
                for idx in range(14):
                    msg = f"probe-{idx}".encode("utf-8")
                    conn.send_record(msg)
                    self.assertEqual(conn.recv_record(), b"rekey-echo:" + msg)
                conn.send_record(b"DONE")
                self.assertEqual(conn.recv_record(), b"ACK-DONE")
                self.assertGreaterEqual(conn.send_c.rekey_count, 3)
                self.assertGreaterEqual(conn.recv_c.rekey_count, 3)
            srv_res = rpc({"op": "await_result", "sessionId": started["sessionId"]})
            self.assertEqual(srv_res["exitCode"], 0)
            self.assertEqual(srv_res["result"]["recordCount"], 14)
            self.assertGreaterEqual(srv_res["result"]["rekeySendCount"], 3)
            self.assertGreaterEqual(srv_res["result"]["rekeyRecvCount"], 3)

            # 2. Low-order Flight 2 negative scenario through broker.
            low_srv = rpc(
                {
                    "op": "start_server",
                    "appId": app_id,
                    "staticKeyHex": resp_key,
                    "scenario": "low-order-flight2",
                }
            )
            with socket.create_connection(("127.0.0.1", low_srv["port"]), timeout=5.0) as cli:
                cli.settimeout(5.0)
                with self.assertRaisesRegex(ValueError, "All-zero"):
                    peer.establish_secure_v2(
                        cli, "initiator", app_id, bytes.fromhex(init_key), scenario="roundtrip"
                    )
            low_res = rpc({"op": "await_result", "sessionId": low_srv["sessionId"]})
            self.assertEqual(low_res["exitCode"], 0)

            self.assertEqual(rpc({"op": "shutdown"}), {"ok": True})
            broker_thread.join(timeout=5.0)
            self.assertTrue(receipt.is_file())
            receipt_data = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(receipt_data["eventCount"], 2)


if __name__ == "__main__":
    unittest.main()
