#!/usr/bin/env python3
"""Independently implemented P2pKit secure-v2 reference peer (Issue #550).

Zero shared Kotlin/P2pKit code and zero third-party dependencies:
- Pure-Python RFC 7748 X25519 (Montgomery ladder mod 2^255 - 19)
- Pure-Python RFC 8439 ChaCha20-Poly1305 AEAD
- Python stdlib hashlib (SHA-256) and hmac (HKDF + constant-time verify)
- Full Noise_XX_25519_ChaChaPoly_SHA256 handshake, secure-v2 preface/prologue,
  length-prefixed AEAD records, v2 frame codec, AppMessageEnvelope (P2ME),
  and durable file transfer (P2FO/FILE_ACCEPT/FILE_DATA/P2FF/P2FC).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Pure-Python RFC 7748 X25519
# ---------------------------------------------------------------------------

_P25519 = (1 << 255) - 19
_A24 = 121665
_X25519_BASEPOINT = bytes([9] + [0] * 31)


def _clamp_scalar(k: bytes) -> int:
    if len(k) != 32:
        raise ValueError("X25519 scalar must be 32 bytes")
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _decode_u_coordinate(u: bytes) -> int:
    if len(u) != 32:
        raise ValueError("X25519 u-coordinate must be 32 bytes")
    b = bytearray(u)
    b[31] &= 127
    return int.from_bytes(b, "little") % _P25519


def x25519(scalar: bytes, u_bytes: bytes) -> bytes:
    """RFC 7748 Section 5 constant-structure Montgomery ladder."""
    k = _clamp_scalar(scalar)
    x_1 = _decode_u_coordinate(u_bytes)
    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    p = _P25519

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x_3 = pow(da + cb, 2, p)
        z_3 = (x_1 * pow(da - cb, 2, p)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * (aa + _A24 * e)) % p

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    result = (x_2 * pow(z_2, p - 2, p)) % p
    return result.to_bytes(32, "little")


def x25519_public_from_private(private_key: bytes) -> bytes:
    return x25519(private_key, _X25519_BASEPOINT)


# ---------------------------------------------------------------------------
# Pure-Python RFC 8439 ChaCha20-Poly1305
# ---------------------------------------------------------------------------

def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("Invalid ChaCha20 key or nonce length")
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    state = list(constants) + list(key_words) + [counter & 0xFFFFFFFF] + list(nonce_words)
    w = state.copy()

    for _ in range(10):
        # Column rounds
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF
            w[d] = _rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF
            w[b] = _rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF
            w[d] = _rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF
            w[b] = _rotl32(w[b] ^ w[c], 7)
        # Diagonal rounds
        for a, b, c, d in ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF
            w[d] = _rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF
            w[b] = _rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF
            w[d] = _rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF
            w[b] = _rotl32(w[b] ^ w[c], 7)

    out = [(w[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    blocks = (len(data) + 63) // 64
    for i in range(blocks):
        keystream = _chacha20_block(key, counter + i, nonce)
        start = i * 64
        chunk = data[start : start + 64]
        for j, byte in enumerate(chunk):
            out[start + j] = byte ^ keystream[j]
    return bytes(out)


def _poly1305_mac(key: bytes, msg: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i : i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    tag = (acc + s) % (1 << 128)
    return tag.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def chacha20_poly1305_encrypt(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    otk = _chacha20_block(key, 0, nonce)[:32]
    ciphertext = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )
    tag = _poly1305_mac(otk, mac_data)
    return ciphertext + tag


def chacha20_poly1305_decrypt(key: bytes, nonce: bytes, aad: bytes, ciphertext_with_tag: bytes) -> bytes:
    if len(ciphertext_with_tag) < 16:
        raise ValueError("AEAD ciphertext shorter than 16-byte Poly1305 tag")
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )
    expected_tag = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("ChaCha20-Poly1305 tag verification failed")
    return _chacha20_xor(key, 1, nonce, ciphertext)


# ---------------------------------------------------------------------------
# Noise_XX_25519_ChaChaPoly_SHA256 & secure-v2 wire helpers
# ---------------------------------------------------------------------------

NOISE_PROTOCOL_NAME = b"Noise_XX_25519_ChaChaPoly_SHA256"
PROLOGUE_DOMAIN = b"dev.p2pkit.secure-channel.v2\x00"
SECURE_RECORD_MAX_PLAINTEXT = 16_384
NOISE_REKEY_INTERVAL_RECORDS = 65_536
_NOISE_MAX_NONCE = b"\x00\x00\x00\x00" + struct.pack("<Q", (1 << 64) - 1)
_RFC7748_LOW_ORDER_POINT = bytes.fromhex(
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
)

_BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hkdf2(chaining_key: bytes, input_key_material: bytes) -> Tuple[bytes, bytes]:
    temp_key = hmac.new(chaining_key, input_key_material, hashlib.sha256).digest()
    out1 = hmac.new(temp_key, b"\x01", hashlib.sha256).digest()
    out2 = hmac.new(temp_key, out1 + b"\x02", hashlib.sha256).digest()
    return out1, out2


def encode_base32_lower(data: bytes) -> str:
    if not data:
        return ""
    out: List[str] = []
    buf = 0
    bits = 0
    for byte in data:
        buf = (buf << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(_BASE32_ALPHABET[(buf >> bits) & 0x1F])
        buf &= (1 << bits) - 1
    if bits:
        out.append(_BASE32_ALPHABET[(buf << (5 - bits)) & 0x1F])
    return "".join(out)


def derive_identity(app_id: str, static_public_key: bytes) -> Dict[str, str]:
    if len(static_public_key) != 32:
        raise ValueError("Static public key must be 32 bytes")
    app_bytes = app_id.encode("utf-8")
    fp_digest = sha256(b"dev.p2pkit.x25519-fingerprint.v1\x00" + static_public_key)
    fingerprint = "p2f1-" + encode_base32_lower(fp_digest)
    peer_id_digest = sha256(
        b"dev.p2pkit.peer-id.v2\x00" + struct.pack(">H", len(app_bytes)) + app_bytes + fp_digest
    )
    peer_id = "p2id2-" + encode_base32_lower(peer_id_digest)
    app_binding_digest = sha256(
        b"dev.p2pkit.app-binding.v1\x00" + struct.pack(">H", len(app_bytes)) + app_bytes
    )
    app_binding = "p2a1-" + encode_base32_lower(app_binding_digest)
    return {
        "peerId": peer_id,
        "fingerprint": fingerprint,
        "appBinding": app_binding,
        "pairingQr": f"p2pkit:v2:{app_binding}:{fingerprint}",
        "publicKeyHex": static_public_key.hex(),
    }


def encode_preface(role: str, *, version_major: int = 2, version_minor: int = 0, reserved_byte: int = 0) -> bytes:
    role_code = 1 if role == "initiator" else 2
    return (
        b"P2KS"
        + bytes([1, version_major, version_minor, 1, role_code, 0, reserved_byte, 0, 0, 0, 0, 0])
    )


def decode_preface(raw: bytes, expected_role: str) -> None:
    if len(raw) != 16:
        raise ValueError(f"Expected 16-byte preface, got {len(raw)}")
    if raw[:4] != b"P2KS":
        raise ValueError(f"Bad preface magic: {raw[:4]!r}")
    if raw[4] != 1 or raw[5] != 2 or raw[6] != 0 or raw[7] != 1:
        raise ValueError(f"Unsupported preface header: {list(raw[4:8])}")
    expected_code = 1 if expected_role == "initiator" else 2
    if raw[8] != expected_code:
        raise ValueError(f"Unexpected preface role: {raw[8]} != {expected_code}")
    if any(b != 0 for b in raw[9:16]):
        raise ValueError("Non-zero preface flags or reserved bytes")


def encode_prologue(app_id: str, initiator_preface: bytes, responder_preface: bytes) -> bytes:
    app_bytes = app_id.encode("utf-8")
    return PROLOGUE_DOMAIN + struct.pack(">H", len(app_bytes)) + app_bytes + initiator_preface + responder_preface


class NoiseCipherState:
    def __init__(self, key: Optional[bytes] = None, rekey_interval: int = 0) -> None:
        self.key: Optional[bytes] = key
        self.nonce: int = 0
        self.rekey_interval: int = rekey_interval
        self.rekey_count: int = 0
        self.failed: bool = False

    def initialize_key(self, key: bytes) -> None:
        self.key = key
        self.nonce = 0

    def _encode_nonce(self) -> bytes:
        if self.nonce >= (1 << 64) - 1:
            self.failed = True
            raise ValueError("Noise nonce exhausted")
        return b"\x00\x00\x00\x00" + struct.pack("<Q", self.nonce)

    def rekey(self) -> None:
        """Noise Protocol Framework Rev. 34 §4.2 / §11.3 Rekey() preserving nonce."""
        if self.failed:
            raise ValueError("Noise cipher state is terminal")
        if self.key is None:
            raise ValueError("Cannot rekey an unkeyed Noise cipher state")
        out = chacha20_poly1305_encrypt(self.key, _NOISE_MAX_NONCE, b"", b"\x00" * 32)
        self.key = out[:32]
        self.rekey_count += 1

    def _advance_nonce_and_maybe_rekey(self) -> None:
        self.nonce += 1
        if self.rekey_interval > 0 and self.nonce % self.rekey_interval == 0:
            self.rekey()

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self.failed:
            raise ValueError("Noise cipher state is terminal")
        if self.key is None:
            return plaintext
        nonce = self._encode_nonce()
        ct = chacha20_poly1305_encrypt(self.key, nonce, ad, plaintext)
        self._advance_nonce_and_maybe_rekey()
        return ct

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self.failed:
            raise ValueError("Noise cipher state is terminal")
        if self.key is None:
            return ciphertext
        nonce = self._encode_nonce()
        try:
            pt = chacha20_poly1305_decrypt(self.key, nonce, ad, ciphertext)
        except Exception:
            self.failed = True
            raise
        self._advance_nonce_and_maybe_rekey()
        return pt


class NoiseXXState:
    def __init__(
        self,
        role: str,
        static_priv: bytes,
        prologue: bytes,
        ephemeral_priv: Optional[bytes] = None,
    ) -> None:
        if role not in ("initiator", "responder"):
            raise ValueError(f"Invalid role: {role}")
        self.role = role
        self.s_priv = static_priv
        self.s_pub = x25519_public_from_private(static_priv)
        self.e_priv = ephemeral_priv if ephemeral_priv is not None else os.urandom(32)
        self.e_pub = x25519_public_from_private(self.e_priv)
        self.re: Optional[bytes] = None
        self.rs: Optional[bytes] = None
        self.ck = NOISE_PROTOCOL_NAME
        self.h = NOISE_PROTOCOL_NAME
        self.cipher = NoiseCipherState()
        self._mix_hash(prologue)

    def _mix_hash(self, data: bytes) -> None:
        self.h = sha256(self.h + data)

    def _mix_key(self, ikm: bytes) -> None:
        self.ck, temp_k = hkdf2(self.ck, ikm)
        self.cipher.initialize_key(temp_k)

    def _dh(self, priv: bytes, pub: bytes) -> bytes:
        shared = x25519(priv, pub)
        if hmac.compare_digest(shared, b"\x00" * 32):
            raise ValueError("All-zero X25519 shared secret rejected")
        return shared

    def _encrypt_and_hash(self, pt: bytes) -> bytes:
        ct = self.cipher.encrypt_with_ad(self.h, pt)
        self._mix_hash(ct)
        return ct

    def _decrypt_and_hash(self, ct: bytes) -> bytes:
        pt = self.cipher.decrypt_with_ad(self.h, ct)
        self._mix_hash(ct)
        return pt

    def write_m1(self) -> bytes:
        self._mix_hash(self.e_pub)
        return self.e_pub + self._encrypt_and_hash(b"")

    def read_m1(self, msg: bytes) -> None:
        if len(msg) != 32:
            raise ValueError(f"Message 1 must be 32 bytes, got {len(msg)}")
        self.re = msg[:32]
        self._mix_hash(self.re)
        payload = self._decrypt_and_hash(msg[32:])
        if payload:
            raise ValueError("Non-empty handshake payload")

    def write_m2(self) -> bytes:
        assert self.re is not None
        out = bytearray()
        out += self.e_pub
        self._mix_hash(self.e_pub)
        self._mix_key(self._dh(self.e_priv, self.re))
        out += self._encrypt_and_hash(self.s_pub)
        self._mix_key(self._dh(self.s_priv, self.re))
        out += self._encrypt_and_hash(b"")
        return bytes(out)

    def read_m2(self, msg: bytes) -> None:
        if len(msg) != 96:
            raise ValueError(f"Message 2 must be 96 bytes, got {len(msg)}")
        self.re = msg[:32]
        self._mix_hash(self.re)
        self._mix_key(self._dh(self.e_priv, self.re))
        self.rs = self._decrypt_and_hash(msg[32:80])
        self._mix_key(self._dh(self.e_priv, self.rs))
        payload = self._decrypt_and_hash(msg[80:96])
        if payload:
            raise ValueError("Non-empty handshake payload")

    def write_m3(self) -> bytes:
        assert self.re is not None
        out = bytearray()
        out += self._encrypt_and_hash(self.s_pub)
        self._mix_key(self._dh(self.s_priv, self.re))
        out += self._encrypt_and_hash(b"")
        return bytes(out)

    def read_m3(self, msg: bytes) -> None:
        if len(msg) != 64:
            raise ValueError(f"Message 3 must be 64 bytes, got {len(msg)}")
        self.rs = self._decrypt_and_hash(msg[:48])
        self._mix_key(self._dh(self.e_priv, self.rs))
        payload = self._decrypt_and_hash(msg[48:64])
        if payload:
            raise ValueError("Non-empty handshake payload")

    def split(
        self, rekey_interval: int = NOISE_REKEY_INTERVAL_RECORDS
    ) -> Tuple[NoiseCipherState, NoiseCipherState, bytes, bytes]:
        assert self.rs is not None
        k1, k2 = hkdf2(self.ck, b"")
        c1 = NoiseCipherState(k1, rekey_interval=rekey_interval)
        c2 = NoiseCipherState(k2, rekey_interval=rekey_interval)
        if self.role == "initiator":
            return c1, c2, self.rs, self.h
        return c2, c1, self.rs, self.h


# ---------------------------------------------------------------------------
# P2pKit v2 Frame, AppMessageEnvelope (P2ME), and FileTransfer (P2FO/P2FF/P2FC)
# ---------------------------------------------------------------------------

PT_HELLO = 0x01
PT_DATA = 0x02
PT_PING = 0x04
PT_PONG = 0x05
PT_ERROR = 0x06
PT_CLOSE = 0x07
PT_FILE_OFFER = 0x10
PT_FILE_ACCEPT = 0x11
PT_FILE_DATA = 0x13
PT_FILE_FINISH = 0x16
PT_FILE_COMMIT = 0x17
PT_FILE_RESULT = 0x18

FLAG_LAST_CHUNK = 0x02
FLAG_IS_ENVELOPE = 0x08


def encode_frame(
    packet_type: int,
    flags: int,
    message_id: bytes,
    chunk_index: int,
    total_chunks: int,
    payload: bytes,
    version: int = 2,
) -> bytes:
    if len(message_id) != 16:
        raise ValueError("message_id must be 16 bytes")
    return (
        b"PP2K"
        + struct.pack(">BBBB", version, packet_type, flags, 0)
        + message_id
        + struct.pack(">III", chunk_index, total_chunks, len(payload))
        + payload
    )


def decode_frame(data: bytes) -> Tuple[int, int, int, bytes, int, int, bytes]:
    if len(data) < 36:
        raise ValueError("Truncated frame header")
    if data[:4] != b"PP2K":
        raise ValueError(f"Bad frame magic: {data[:4]!r}")
    version, ptype, flags, reserved = struct.unpack(">BBBB", data[4:8])
    if reserved != 0:
        raise ValueError("Non-zero reserved byte")
    msg_id = data[8:24]
    chunk_index, total_chunks, payload_len = struct.unpack(">III", data[24:36])
    if len(data) != 36 + payload_len:
        raise ValueError(f"Frame length mismatch: {len(data)} != {36 + payload_len}")
    return version, ptype, flags, msg_id, chunk_index, total_chunks, data[36:]


def encode_app_envelope(
    *,
    is_text: bool,
    message_id: bytes,
    sequence: int,
    sender_peer_id: str,
    recipient_peer_id: str,
    content: bytes,
    metadata: Optional[Dict[str, str]] = None,
) -> bytes:
    sender_b = sender_peer_id.encode("utf-8")
    recipient_b = recipient_peer_id.encode("utf-8")
    meta_items = sorted(
        ((k.encode("utf-8"), v.encode("utf-8")) for k, v in (metadata or {}).items()),
        key=lambda item: item[0],
    )
    out = bytearray()
    out += b"P2ME"
    out += struct.pack(">BBH", 1, 1 if is_text else 2, 0)
    out += message_id
    out += struct.pack(">Q", sequence)
    out += struct.pack(">H", len(sender_b)) + sender_b
    out += struct.pack(">H", len(recipient_b)) + recipient_b
    out += struct.pack(">H", len(meta_items))
    for k_b, v_b in meta_items:
        out += struct.pack(">H", len(k_b)) + k_b
        out += struct.pack(">I", len(v_b)) + v_b
    out += struct.pack(">Q", len(content))
    out += sha256(content)
    out += content
    return bytes(out)


def decode_app_envelope(
    payload: bytes,
    frame_msg_id: bytes,
    *,
    expected_sender: Optional[str] = None,
    expected_recipient: Optional[str] = None,
    min_sequence: Optional[int] = None,
) -> Dict[str, object]:
    pos = 0
    if payload[:4] != b"P2ME":
        raise ValueError("Bad P2ME magic")
    pos = 4
    ver, msg_type, flags = struct.unpack(">BBH", payload[pos : pos + 4])
    pos += 4
    if ver != 1 or flags != 0 or msg_type not in (1, 2):
        raise ValueError("Invalid P2ME header")
    embedded_id = payload[pos : pos + 16]
    pos += 16
    if embedded_id != frame_msg_id:
        raise ValueError("P2ME messageId mismatch")
    (seq,) = struct.unpack(">Q", payload[pos : pos + 8])
    pos += 8
    if min_sequence is not None and seq < min_sequence:
        raise ValueError(f"P2ME non-monotonic sequence: {seq} < {min_sequence}")
    (s_len,) = struct.unpack(">H", payload[pos : pos + 2])
    pos += 2
    sender = payload[pos : pos + s_len].decode("utf-8")
    pos += s_len
    if expected_sender is not None and sender != expected_sender:
        raise ValueError(f"P2ME sender mismatch: {sender!r} != {expected_sender!r}")
    (r_len,) = struct.unpack(">H", payload[pos : pos + 2])
    pos += 2
    recipient = payload[pos : pos + r_len].decode("utf-8")
    pos += r_len
    if expected_recipient is not None and recipient != expected_recipient:
        raise ValueError(f"P2ME recipient mismatch: {recipient!r} != {expected_recipient!r}")
    (meta_count,) = struct.unpack(">H", payload[pos : pos + 2])
    pos += 2
    meta: Dict[str, str] = {}
    prev_key_bytes: Optional[bytes] = None
    for _ in range(meta_count):
        (k_len,) = struct.unpack(">H", payload[pos : pos + 2])
        pos += 2
        k_bytes = payload[pos : pos + k_len]
        if prev_key_bytes is not None and k_bytes <= prev_key_bytes:
            raise ValueError("P2ME metadata keys are not strictly sorted by UTF-8 bytes")
        prev_key_bytes = k_bytes
        k = k_bytes.decode("utf-8")
        pos += k_len
        (v_len,) = struct.unpack(">I", payload[pos : pos + 4])
        pos += 4
        v = payload[pos : pos + v_len].decode("utf-8")
        pos += v_len
        meta[k] = v
    (content_len,) = struct.unpack(">Q", payload[pos : pos + 8])
    pos += 8
    digest = payload[pos : pos + 32]
    pos += 32
    content = payload[pos : pos + content_len]
    if len(content) != content_len or pos + content_len != len(payload):
        raise ValueError("P2ME content length mismatch")
    if sha256(content) != digest:
        raise ValueError("P2ME content SHA-256 mismatch")
    return {
        "isText": msg_type == 1,
        "sequence": seq,
        "sender": sender,
        "recipient": recipient,
        "metadata": meta,
        "content": content,
    }


def decode_secure_file_offer(frame_tid: bytes, payload: bytes) -> Dict[str, object]:
    if payload[:4] != b"P2FO":
        raise ValueError("Bad P2FO magic")
    schema, digest_alg, completion, flags = struct.unpack(">BBBB", payload[4:8])
    if schema != 1 or digest_alg != 1 or completion != 1:
        raise ValueError("Unsupported P2FO parameters")
    tid = payload[8:24]
    if tid != frame_tid:
        raise ValueError("P2FO transferId mismatch")
    (size_bytes,) = struct.unpack(">Q", payload[24:32])
    pos = 32
    (name_len,) = struct.unpack(">H", payload[pos : pos + 2])
    pos += 2
    name = payload[pos : pos + name_len].decode("utf-8")
    pos += name_len
    mime = None
    if flags & 0x01:
        (mime_len,) = struct.unpack(">H", payload[pos : pos + 2])
        pos += 2
        mime = payload[pos : pos + mime_len].decode("utf-8")
        pos += mime_len
    digest = payload[pos : pos + 32]
    pos += 32
    if pos != len(payload):
        raise ValueError("Trailing bytes in P2FO")
    return {
        "transferId": tid,
        "name": name,
        "sizeBytes": size_bytes,
        "mimeType": mime,
        "digest": digest,
        "offerHash": sha256(payload),
    }


def decode_secure_file_finish(frame_tid: bytes, payload: bytes) -> Dict[str, object]:
    if payload[:4] != b"P2FF":
        raise ValueError("Bad P2FF magic")
    schema, b1, b2, b3 = struct.unpack(">BBBB", payload[4:8])
    if schema != 1 or (b1, b2, b3) != (0, 0, 0):
        raise ValueError("Bad P2FF header")
    if payload[8:24] != frame_tid:
        raise ValueError("P2FF transferId mismatch")
    size_bytes, chunk_count = struct.unpack(">QI", payload[24:36])
    digest = payload[36:68]
    offer_hash = payload[68:100]
    if len(payload) != 100:
        raise ValueError("Trailing bytes in P2FF")
    return {
        "sizeBytes": size_bytes,
        "chunkCount": chunk_count,
        "digest": digest,
        "offerHash": offer_hash,
    }


def encode_secure_file_accept(transfer_id: bytes) -> bytes:
    if len(transfer_id) != 16:
        raise ValueError("transfer_id must be 16 bytes")
    return b"P2FA" + bytes([1, 0, 0, 0]) + transfer_id + struct.pack(">Q", 0)


def encode_secure_file_commit(
    transfer_id: bytes, size_bytes: int, content_digest: bytes, offer_hash: bytes
) -> bytes:
    return (
        b"P2FC"
        + bytes([1, 0, 0, 0])
        + transfer_id
        + struct.pack(">Q", size_bytes)
        + content_digest
        + offer_hash
    )


# ---------------------------------------------------------------------------
# TCP Socket Helpers & Secure Channel
# ---------------------------------------------------------------------------

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Socket closed after {len(buf)}/{n} bytes")
        buf += chunk
    return bytes(buf)


def send_flight(sock: socket.socket, body: bytes) -> None:
    sock.sendall(struct.pack(">H", len(body)) + body)


def recv_flight(sock: socket.socket, expected_len: int) -> bytes:
    (length,) = struct.unpack(">H", recv_exact(sock, 2))
    if length != expected_len:
        raise ValueError(f"Flight length mismatch: {length} != {expected_len}")
    return recv_exact(sock, length)


class SecureV2Socket:
    def __init__(self, sock: socket.socket, send_c: NoiseCipherState, recv_c: NoiseCipherState) -> None:
        self.sock = sock
        self.send_c = send_c
        self.recv_c = recv_c
        self._rx_buf = bytearray()
        self.last_raw_record: Optional[bytes] = None

    def send_plaintext(self, data: bytes) -> None:
        if not data:
            self._send_record(b"")
            return
        for i in range(0, len(data), SECURE_RECORD_MAX_PLAINTEXT):
            self._send_record(data[i : i + SECURE_RECORD_MAX_PLAINTEXT])

    def _send_record(self, chunk: bytes) -> None:
        ct = self.send_c.encrypt_with_ad(b"", chunk)
        raw = struct.pack(">H", len(ct)) + ct
        self.last_raw_record = raw
        self.sock.sendall(raw)

    def send_record(self, chunk: bytes) -> None:
        self._send_record(chunk)

    def recv_record(self) -> bytes:
        (ct_len,) = struct.unpack(">H", recv_exact(self.sock, 2))
        if ct_len < 16 or ct_len > SECURE_RECORD_MAX_PLAINTEXT + 16:
            raise ValueError(f"Invalid secure record ciphertext length: {ct_len}")
        ct = recv_exact(self.sock, ct_len)
        return self.recv_c.decrypt_with_ad(b"", ct)

    def _read_record_into_buf(self) -> None:
        self._rx_buf += self.recv_record()

    def recv_frame(self) -> Tuple[int, int, int, bytes, int, int, bytes]:
        while len(self._rx_buf) < 36:
            self._read_record_into_buf()
        (payload_len,) = struct.unpack(">I", self._rx_buf[32:36])
        total = 36 + payload_len
        while len(self._rx_buf) < total:
            self._read_record_into_buf()
        raw = bytes(self._rx_buf[:total])
        del self._rx_buf[:total]
        return decode_frame(raw)

    def send_frame(
        self,
        packet_type: int,
        flags: int,
        message_id: bytes,
        chunk_index: int,
        total_chunks: int,
        payload: bytes,
    ) -> None:
        self.send_plaintext(encode_frame(packet_type, flags, message_id, chunk_index, total_chunks, payload))


def establish_secure_v2(
    sock: socket.socket,
    role: str,
    app_id: str,
    static_priv: bytes,
    scenario: str = "roundtrip",
    rekey_interval: int = NOISE_REKEY_INTERVAL_RECORDS,
) -> Tuple[SecureV2Socket, Dict[str, str], bytes]:
    if scenario == "downgrade-v1-preface":
        v1_hello = json.dumps(
            {
                "appId": app_id,
                "peerId": "legacy-v1-attacker",
                "deviceName": "legacy-attacker",
                "platform": "JVM_DESKTOP",
                "supportedTransports": ["LAN"],
                "protocolVersion": 1,
            }
        ).encode("utf-8")
        frame = encode_frame(PT_HELLO, FLAG_LAST_CHUNK, os.urandom(16), 0, 1, v1_hello, version=1)
        if role == "responder":
            _ = recv_exact(sock, 16)
        sock.sendall(frame)
        raise RuntimeError("SENT_V1_DOWNGRADE")

    local_preface = encode_preface(
        role,
        version_major=1 if scenario == "bad-preface-version" else 2,
        reserved_byte=1 if scenario == "bad-preface-reserved" else 0,
    )
    if role == "initiator":
        sock.sendall(local_preface)
        if scenario in ("bad-preface-version", "bad-preface-reserved"):
            raise RuntimeError(f"SENT_{scenario.upper()}")
        remote_preface = recv_exact(sock, 16)
        decode_preface(remote_preface, "responder")
        init_p, resp_p = local_preface, remote_preface
    else:
        remote_preface = recv_exact(sock, 16)
        decode_preface(remote_preface, "initiator")
        sock.sendall(local_preface)
        if scenario in ("bad-preface-version", "bad-preface-reserved"):
            raise RuntimeError(f"SENT_{scenario.upper()}")
        init_p, resp_p = remote_preface, local_preface

    effective_app_id = app_id + "-wrong" if scenario == "wrong-appid" else app_id
    prologue = encode_prologue(effective_app_id, init_p, resp_p)
    noise = NoiseXXState(role, static_priv, prologue)

    if role == "initiator":
        if scenario == "low-order-flight1":
            send_flight(sock, _RFC7748_LOW_ORDER_POINT)
            # Responder MUST fail closed without sending a valid Flight 2.
            try:
                _ = recv_flight(sock, 96)
            except (EOFError, OSError, ValueError):
                raise RuntimeError("REJECTED_LOW_ORDER_FLIGHT1")
            raise AssertionError("Peer accepted RFC 7748 low-order point in Flight 1")
        send_flight(sock, noise.write_m1())
        noise.read_m2(recv_flight(sock, 96))
        send_flight(sock, noise.write_m3())
    else:
        noise.read_m1(recv_flight(sock, 32))
        if scenario == "low-order-flight2":
            forged_m2 = _RFC7748_LOW_ORDER_POINT + (b"\x00" * 64)
            send_flight(sock, forged_m2)
            raise RuntimeError("SENT_LOW_ORDER_FLIGHT2")
        m2 = noise.write_m2()
        if scenario == "tampered-flight2":
            mut = bytearray(m2)
            mut[-1] ^= 0x01
            send_flight(sock, bytes(mut))
            raise RuntimeError("SENT_TAMPERED_FLIGHT2")
        send_flight(sock, m2)
        noise.read_m3(recv_flight(sock, 64))

    send_c, recv_c, remote_static, handshake_hash = noise.split(rekey_interval=rekey_interval)
    remote_identity = derive_identity(app_id, remote_static)
    return SecureV2Socket(sock, send_c, recv_c), remote_identity, handshake_hash


def _graceful_shutdown_after_close(sock: socket.socket, drain_timeout_s: float = 1.0) -> None:
    """Half-close writes and drain peer EOF so Windows Winsock does not emit WSAECONNRESET (#634/#643)."""
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        return
    prev_timeout = sock.gettimeout()
    try:
        sock.settimeout(drain_timeout_s)
        deadline = time.monotonic() + drain_timeout_s
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            sock.settimeout(remaining)
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
            except (socket.timeout, OSError):
                break
    finally:
        try:
            sock.settimeout(prev_timeout)
        except OSError:
            pass


def run_raw_rekey_scenario(
    conn: SecureV2Socket,
    role: str,
    remote_identity: Dict[str, str],
    record_count: int = 14,
) -> Dict[str, object]:
    """Raw length-prefixed Noise record exchange crossing multiple periodic Rekey() boundaries."""
    exchanged = 0
    if role == "responder":
        while True:
            try:
                pt = conn.recv_record()
            except EOFError:
                break
            if pt == b"DONE":
                conn.send_record(b"ACK-DONE")
                _graceful_shutdown_after_close(conn.sock)
                break
            conn.send_record(b"rekey-echo:" + pt)
            exchanged += 1
    else:
        for idx in range(record_count):
            payload = f"py-rekey-{idx}".encode("utf-8")
            conn.send_record(payload)
            reply = conn.recv_record()
            expected = b"kt-echo:" + payload
            if reply != expected:
                raise ValueError(f"Raw rekey echo mismatch at record {idx}: {reply!r} != {expected!r}")
            exchanged += 1
        conn.send_record(b"DONE")
        ack = conn.recv_record()
        if ack != b"ACK-DONE":
            raise ValueError(f"Unexpected raw rekey close ack: {ack!r}")
        _graceful_shutdown_after_close(conn.sock)
    return {
        "scenario": "raw-rekey-roundtrip",
        "remotePeerId": remote_identity["peerId"],
        "remoteFingerprint": remote_identity["fingerprint"],
        "recordCount": exchanged,
        "rekeySendCount": conn.send_c.rekey_count,
        "rekeyRecvCount": conn.recv_c.rekey_count,
    }


def run_session_scenario(
    conn: SecureV2Socket,
    app_id: str,
    local_identity: Dict[str, str],
    remote_identity: Dict[str, str],
    scenario: str,
    device_name: str,
    role: str = "responder",
) -> Dict[str, object]:
    if scenario == "raw-rekey-roundtrip":
        return run_raw_rekey_scenario(conn, role, remote_identity)

    if scenario == "tampered-transport-tag":
        bogus = bytearray(conn.send_c.encrypt_with_ad(b"", b"hello-tampered"))
        bogus[-1] ^= 0x80
        conn.sock.sendall(struct.pack(">H", len(bogus)) + bytes(bogus))
        return {"scenario": scenario, "sent": True}

    if scenario == "duplicate-escaped-hello":
        # Raw JSON with escaped duplicate top-level "appId" field.
        dup_json = (
            '{"appId":"' + app_id + '","\\u0061ppId":"' + app_id + '",'
            '"peerId":"' + local_identity["peerId"] + '",'
            '"deviceName":"' + device_name + '",'
            '"platform":"JVM_DESKTOP","supportedTransports":["LAN"],'
            '"protocolVersion":2,"features":["app-message-envelope-v1","file-commit-sha256-v1"]}'
        ).encode("utf-8")
        conn.send_frame(PT_HELLO, FLAG_LAST_CHUNK, os.urandom(16), 0, 1, dup_json)
        # Verify peer rejects promptly (ERROR or EOF) rather than waiting for a handshake timeout.
        conn.sock.settimeout(10.0)
        rejected = False
        try:
            _, pt, _, _, _, _, _ = conn.recv_frame()
            if pt in (PT_ERROR, PT_CLOSE):
                rejected = True
            else:
                # Peer sent its own HELLO first; wait for subsequent ERROR/EOF after it parses ours.
                _, pt2, _, _, _, _, _ = conn.recv_frame()
                rejected = pt2 in (PT_ERROR, PT_CLOSE)
        except (EOFError, ConnectionResetError, BrokenPipeError):
            rejected = True
        except socket.timeout:
            rejected = False
        return {"scenario": scenario, "sent": True, "rejected": rejected}

    hello_body = json.dumps(
        {
            "appId": app_id,
            "peerId": local_identity["peerId"],
            "deviceName": device_name,
            "platform": "JVM_DESKTOP",
            "supportedTransports": ["LAN"],
            "protocolVersion": 2,
            "features": ["app-message-envelope-v1", "file-commit-sha256-v1"],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    conn.send_frame(PT_HELLO, FLAG_LAST_CHUNK, os.urandom(16), 0, 1, hello_body)

    ver, ptype, flags, msg_id, c_idx, c_tot, payload = conn.recv_frame()
    if ver != 2 or ptype != PT_HELLO:
        raise ValueError(f"Expected v2 HELLO, got v={ver} type=0x{ptype:02x}")
    peer_hello = json.loads(payload.decode("utf-8"))
    if peer_hello["peerId"] != remote_identity["peerId"]:
        raise ValueError("HELLO peerId does not match authenticated Noise static key")

    out_seq = 0

    def send_app_msg(is_text: bool, content: bytes, metadata: Optional[Dict[str, str]] = None, sender_override: Optional[str] = None) -> None:
        nonlocal out_seq
        mid = os.urandom(16)
        env = encode_app_envelope(
            is_text=is_text,
            message_id=mid,
            sequence=out_seq,
            sender_peer_id=sender_override or local_identity["peerId"],
            recipient_peer_id=remote_identity["peerId"],
            content=content,
            metadata=metadata,
        )
        out_seq += 1
        max_chunk = 65_536
        if len(env) <= max_chunk:
            conn.send_frame(PT_DATA, FLAG_IS_ENVELOPE | FLAG_LAST_CHUNK, mid, 0, 1, env)
            return
        chunks = [env[i : i + max_chunk] for i in range(0, len(env), max_chunk)]
        total = len(chunks)
        for idx, chunk in enumerate(chunks):
            fl = FLAG_IS_ENVELOPE | (FLAG_LAST_CHUNK if idx == total - 1 else 0)
            conn.send_frame(PT_DATA, fl, mid, idx, total, chunk)

    if scenario == "wrong-envelope-sender":
        send_app_msg(True, b"forged", sender_override=remote_identity["peerId"])
        try:
            conn.sock.settimeout(5.0)
            conn.recv_frame()
        except Exception:
            pass
        return {"scenario": scenario, "sent": True}

    if scenario == "replayed-transport-record":
        send_app_msg(True, b"first-valid-message")
        assert conn.last_raw_record is not None
        # Replay the exact ciphertext bytes from the previous record (wrong nonce!).
        conn.sock.sendall(conn.last_raw_record)
        try:
            conn.sock.settimeout(5.0)
            conn.recv_frame()
        except Exception:
            pass
        return {"scenario": scenario, "sent": True}

    if scenario == "initiator-roundtrip":
        received_texts: List[str] = []
        sent_greeting = False
        next_expected_seq = 0
        while len(received_texts) < 2:
            _, pt, fl, mid, _, _, pl = conn.recv_frame()
            if pt == PT_PING:
                conn.send_frame(PT_PONG, FLAG_LAST_CHUNK, os.urandom(16), 0, 1, b"")
            elif pt == PT_DATA and (fl & FLAG_IS_ENVELOPE):
                env = decode_app_envelope(
                    pl,
                    mid,
                    expected_sender=remote_identity["peerId"],
                    expected_recipient=local_identity["peerId"],
                    min_sequence=next_expected_seq,
                )
                next_expected_seq = int(env["sequence"]) + 1
                if env["isText"]:
                    received_texts.append(bytes(env["content"]).decode("utf-8"))
                    if not sent_greeting:
                        send_app_msg(
                            True,
                            b"hello-from-independent-python",
                            {"role": "initiator", "a": "1"},
                        )
                        sent_greeting = True
            elif pt == PT_CLOSE:
                break
        conn.send_frame(PT_CLOSE, FLAG_LAST_CHUNK, os.urandom(16), 0, 1, b"")
        _graceful_shutdown_after_close(conn.sock)
        return {
            "scenario": scenario,
            "remotePeerId": remote_identity["peerId"],
            "remoteFingerprint": remote_identity["fingerprint"],
            "receivedTexts": received_texts,
        }

    # Responder roundtrip: echo messages, respond to PING, accept and commit file offers.
    active_offers: Dict[bytes, Dict[str, object]] = {}
    file_buffers: Dict[bytes, bytearray] = {}
    file_chunks: Dict[bytes, int] = {}
    echoed = 0
    next_expected_seq = 0
    committed_files: List[Dict[str, object]] = []
    # Reassembly buffers for multi-chunk DATA frames.
    reassembly: Dict[bytes, Dict[int, bytes]] = {}
    reassembly_totals: Dict[bytes, int] = {}

    while True:
        try:
            _, pt, fl, mid, c_idx, c_tot, pl = conn.recv_frame()
        except EOFError:
            break
        if pt == PT_PING:
            conn.send_frame(PT_PONG, FLAG_LAST_CHUNK, os.urandom(16), 0, 1, b"")
        elif pt == PT_CLOSE:
            conn.send_frame(PT_CLOSE, FLAG_LAST_CHUNK, os.urandom(16), 0, 1, b"")
            _graceful_shutdown_after_close(conn.sock)
            break
        elif pt == PT_DATA and (fl & FLAG_IS_ENVELOPE):
            if c_tot == 1:
                full_pl = pl
            else:
                chunks = reassembly.setdefault(mid, {})
                chunks[c_idx] = pl
                reassembly_totals[mid] = c_tot
                if len(chunks) < c_tot:
                    continue
                full_pl = b"".join(chunks[i] for i in range(c_tot))
                del reassembly[mid]
                del reassembly_totals[mid]
            env = decode_app_envelope(
                full_pl,
                mid,
                expected_sender=remote_identity["peerId"],
                expected_recipient=local_identity["peerId"],
                min_sequence=next_expected_seq,
            )
            next_expected_seq = int(env["sequence"]) + 1
            content = bytes(env["content"])
            meta = dict(env["metadata"])
            if env["isText"]:
                text = content.decode("utf-8")
                send_app_msg(True, ("echo:" + text).encode("utf-8"), {**meta, "peer": "python-independent"})
            else:
                send_app_msg(False, b"bin:" + content, {**meta, "peer": "python-independent"})
            echoed += 1
        elif pt == PT_FILE_OFFER:
            offer = decode_secure_file_offer(mid, pl)
            active_offers[mid] = offer
            file_buffers[mid] = bytearray()
            file_chunks[mid] = 0
            conn.send_frame(PT_FILE_ACCEPT, FLAG_LAST_CHUNK, mid, 0, 1, encode_secure_file_accept(mid))
        elif pt == PT_FILE_DATA:
            if mid not in active_offers:
                raise ValueError("FILE_DATA for unknown transferId")
            file_buffers[mid] += pl
            file_chunks[mid] += 1
        elif pt == PT_FILE_FINISH:
            fin = decode_secure_file_finish(mid, pl)
            offer = active_offers[mid]
            raw_bytes = bytes(file_buffers[mid])
            actual_digest = sha256(raw_bytes)
            if (
                len(raw_bytes) != offer["sizeBytes"]
                or len(raw_bytes) != fin["sizeBytes"]
                or file_chunks[mid] != fin["chunkCount"]
                or actual_digest != offer["digest"]
                or actual_digest != fin["digest"]
                or fin["offerHash"] != offer["offerHash"]
            ):
                raise ValueError("File transfer integrity mismatch")
            commit = encode_secure_file_commit(mid, len(raw_bytes), actual_digest, bytes(offer["offerHash"]))
            conn.send_frame(PT_FILE_COMMIT, FLAG_LAST_CHUNK, mid, 0, 1, commit)
            committed_files.append(
                {
                    "name": offer["name"],
                    "sizeBytes": len(raw_bytes),
                    "sha256": actual_digest.hex(),
                }
            )
            del active_offers[mid]
            del file_buffers[mid]
            del file_chunks[mid]

    return {
        "scenario": scenario,
        "remotePeerId": remote_identity["peerId"],
        "remoteFingerprint": remote_identity["fingerprint"],
        "echoed": echoed,
        "committedFiles": committed_files,
    }


class InteropBroker:
    """Pure-stdlib TCP JSON broker enabling iOS x86sim and Android ART tests to drive the reference peer."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        receipt_path: Optional[str] = None,
        adb_bin: Optional[str] = None,
        adb_port: Optional[str] = None,
        adb_serial: Optional[str] = None,
        default_timeout: float = 25.0,
    ) -> None:
        self.host = host
        self.requested_port = port
        self.receipt_path = receipt_path
        self.adb_bin = adb_bin
        self.adb_port = adb_port
        self.adb_serial = adb_serial
        self.default_timeout = default_timeout
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._next_session_id = 0
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._receipt_events: List[Dict[str, Any]] = []
        self._server_sock: Optional[socket.socket] = None
        self.bound_port: int = 0

    def _record_event(self, event: Dict[str, Any]) -> None:
        with self._lock:
            self._receipt_events.append(event)

    def write_receipt(self) -> None:
        if not self.receipt_path:
            return
        with self._lock:
            events = list(self._receipt_events)
        payload = {
            "schema": 1,
            "events": events,
            "eventCount": len(events),
        }
        dest = Path(self.receipt_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(dest)

    def _adb_prefix(self) -> List[str]:
        if not self.adb_bin or not self.adb_serial:
            raise RuntimeError("Broker ADB forwarding requested without --adb-bin and --adb-serial")
        cmd = [self.adb_bin]
        if self.adb_port:
            cmd += ["-P", str(self.adb_port)]
        cmd += ["-s", self.adb_serial]
        return cmd

    def _start_server_session(self, req: Dict[str, Any]) -> Dict[str, Any]:
        app_id = str(req["appId"])
        static_priv = bytes.fromhex(str(req["staticKeyHex"]))
        static_pub = x25519_public_from_private(static_priv)
        local_identity = derive_identity(app_id, static_pub)
        scenario = str(req.get("scenario", "roundtrip"))
        device_name = str(req.get("deviceName", "IndependentPythonResponder"))
        timeout = float(req.get("timeout", self.default_timeout))
        rekey_interval = int(req.get("rekeyInterval", NOISE_REKEY_INTERVAL_RECORDS))

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, 0))
        srv.listen(1)
        srv.settimeout(timeout)
        bound_port = srv.getsockname()[1]

        with self._lock:
            self._next_session_id += 1
            session_id = f"srv-{self._next_session_id}"
            state: Dict[str, Any] = {
                "done": threading.Event(),
                "exitCode": -1,
                "result": {},
                "error": "",
                "scenario": scenario,
            }
            self._sessions[session_id] = state

        def worker() -> None:
            try:
                with srv:
                    conn_sock, _ = srv.accept()
                    with conn_sock:
                        conn_sock.settimeout(timeout)
                        conn_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        try:
                            secure_conn, remote_id, hh = establish_secure_v2(
                                conn_sock,
                                "responder",
                                app_id,
                                static_priv,
                                scenario=scenario,
                                rekey_interval=rekey_interval,
                            )
                            summary = run_session_scenario(
                                secure_conn,
                                app_id,
                                local_identity,
                                remote_id,
                                scenario,
                                device_name,
                                role="responder",
                            )
                            summary["handshakeHash"] = hh.hex()
                            state["result"] = summary
                            state["exitCode"] = 0
                        except Exception as exc:
                            state["error"] = str(exc)
                            state["result"] = {"scenario": scenario, "error": str(exc)}
                            state["exitCode"] = 0 if scenario not in ("roundtrip", "raw-rekey-roundtrip") else 1
            except Exception as exc:
                state["error"] = str(exc)
                state["result"] = {"scenario": scenario, "error": str(exc)}
                state["exitCode"] = 1
            finally:
                self._record_event(
                    {
                        "op": "serve",
                        "sessionId": session_id,
                        "scenario": scenario,
                        "rekeyInterval": rekey_interval,
                        "exitCode": state["exitCode"],
                        "result": state["result"],
                    }
                )
                state["done"].set()

        thread = threading.Thread(target=worker, daemon=True)
        state["thread"] = thread
        thread.start()
        return {
            "ok": True,
            "sessionId": session_id,
            "port": bound_port,
            "identity": local_identity,
        }

    def _await_server_result(self, req: Dict[str, Any]) -> Dict[str, Any]:
        session_id = str(req["sessionId"])
        timeout = float(req.get("timeout", self.default_timeout))
        with self._lock:
            state = self._sessions.get(session_id)
        if state is None:
            return {"ok": False, "error": f"Unknown sessionId: {session_id}"}
        if not state["done"].wait(timeout=timeout):
            return {"ok": False, "error": f"Timed out awaiting sessionId={session_id}"}
        return {
            "ok": True,
            "exitCode": state["exitCode"],
            "result": state["result"],
            "error": state["error"],
        }

    def _run_dial(self, req: Dict[str, Any]) -> Dict[str, Any]:
        app_id = str(req["appId"])
        static_priv = bytes.fromhex(str(req["staticKeyHex"]))
        static_pub = x25519_public_from_private(static_priv)
        local_identity = derive_identity(app_id, static_pub)
        host = str(req.get("host", "127.0.0.1"))
        target_port = int(req["port"])
        use_adb_forward = bool(req.get("useAdbForward", False))
        expected_fp = str(req.get("expectedFingerprint", ""))
        scenario = str(req.get("scenario", "initiator-roundtrip"))
        device_name = str(req.get("deviceName", "IndependentPythonInitiator"))
        timeout = float(req.get("timeout", self.default_timeout))
        rekey_interval = int(req.get("rekeyInterval", NOISE_REKEY_INTERVAL_RECORDS))

        forwarded_port: Optional[int] = None
        connect_host = host
        connect_port = target_port
        exit_code = 1
        result_data: Dict[str, Any] = {"scenario": scenario}
        err_text = ""
        try:
            if use_adb_forward:
                adb_cmd = self._adb_prefix()
                out = subprocess.check_output(
                    [*adb_cmd, "forward", "tcp:0", f"tcp:{target_port}"],
                    timeout=15,
                    text=True,
                ).strip()
                forwarded_port = int(out)
                connect_host = "127.0.0.1"
                connect_port = forwarded_port
            with socket.create_connection((connect_host, connect_port), timeout=timeout) as conn_sock:
                conn_sock.settimeout(timeout)
                conn_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                secure_conn, remote_id, hh = establish_secure_v2(
                    conn_sock,
                    "initiator",
                    app_id,
                    static_priv,
                    scenario=scenario,
                    rekey_interval=rekey_interval,
                )
                if expected_fp and remote_id["fingerprint"] != expected_fp:
                    raise ValueError(
                        f"Remote fingerprint mismatch: {remote_id['fingerprint']} != {expected_fp}"
                    )
                summary = run_session_scenario(
                    secure_conn,
                    app_id,
                    local_identity,
                    remote_id,
                    scenario,
                    device_name,
                    role="initiator",
                )
                summary["handshakeHash"] = hh.hex()
                result_data = summary
                exit_code = 0
        except Exception as exc:
            err_text = str(exc)
            result_data = {"scenario": scenario, "error": err_text}
            exit_code = 1
        finally:
            if forwarded_port is not None:
                try:
                    subprocess.run(
                        [*self._adb_prefix(), "forward", "--remove", f"tcp:{forwarded_port}"],
                        timeout=10,
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                except Exception:
                    pass
            self._record_event(
                {
                    "op": "dial",
                    "scenario": scenario,
                    "rekeyInterval": rekey_interval,
                    "exitCode": exit_code,
                    "result": result_data,
                }
            )
        return {
            "ok": True,
            "exitCode": exit_code,
            "result": result_data,
            "error": err_text,
        }

    def handle_request(self, req: Dict[str, Any]) -> Dict[str, Any]:
        op = req.get("op")
        if op == "ping":
            return {"ok": True}
        if op == "identity":
            static_priv = bytes.fromhex(str(req["staticKeyHex"]))
            ident = derive_identity(str(req["appId"]), x25519_public_from_private(static_priv))
            return {"ok": True, "identity": ident}
        if op == "start_server":
            return self._start_server_session(req)
        if op == "await_result":
            return self._await_server_result(req)
        if op == "dial":
            return self._run_dial(req)
        if op == "shutdown":
            self._stop.set()
            return {"ok": True}
        return {"ok": False, "error": f"Unknown broker op: {op!r}"}

    def _serve_client(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(self.default_timeout)
            reader = conn.makefile("r", encoding="utf-8", newline="\n")
            writer = conn.makefile("w", encoding="utf-8", newline="\n")
            try:
                for line in reader:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        req = json.loads(line)
                        resp = self.handle_request(req)
                    except Exception as exc:
                        resp = {"ok": False, "error": str(exc)}
                    writer.write(json.dumps(resp, separators=(",", ":")) + "\n")
                    writer.flush()
                    if req.get("op") == "shutdown":
                        break
            finally:
                try:
                    reader.close()
                except Exception:
                    pass
                try:
                    writer.close()
                except Exception:
                    pass

    def serve_forever(self, *, print_ready: bool = True) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.requested_port))
        srv.listen(32)
        srv.settimeout(0.25)
        self._server_sock = srv
        self.bound_port = srv.getsockname()[1]
        if print_ready:
            print(f"BROKER_READY_KV\tport={self.bound_port}", flush=True)
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop.is_set():
                        break
                    raise
                threading.Thread(target=self._serve_client, args=(conn,), daemon=True).start()
        finally:
            try:
                srv.close()
            except OSError:
                pass
            self.write_receipt()

    def stop(self) -> None:
        self._stop.set()
        sock = self._server_sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_id = sub.add_parser("identity")
    p_id.add_argument("--app-id", required=True)
    p_id.add_argument("--static-key-hex", required=True)

    p_srv = sub.add_parser("serve")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=0)
    p_srv.add_argument("--app-id", required=True)
    p_srv.add_argument("--static-key-hex", required=True)
    p_srv.add_argument("--device-name", default="IndependentPythonResponder")
    p_srv.add_argument("--scenario", default="roundtrip")
    p_srv.add_argument("--rekey-interval", type=int, default=NOISE_REKEY_INTERVAL_RECORDS)
    p_srv.add_argument("--timeout", type=float, default=20.0)

    p_dial = sub.add_parser("dial")
    p_dial.add_argument("--host", default="127.0.0.1")
    p_dial.add_argument("--port", type=int, required=True)
    p_dial.add_argument("--app-id", required=True)
    p_dial.add_argument("--static-key-hex", required=True)
    p_dial.add_argument("--expected-fingerprint", default="")
    p_dial.add_argument("--device-name", default="IndependentPythonInitiator")
    p_dial.add_argument("--scenario", default="initiator-roundtrip")
    p_dial.add_argument("--rekey-interval", type=int, default=NOISE_REKEY_INTERVAL_RECORDS)
    p_dial.add_argument("--timeout", type=float, default=20.0)

    p_broker = sub.add_parser("broker")
    p_broker.add_argument("--host", default="127.0.0.1")
    p_broker.add_argument("--port", type=int, default=0)
    p_broker.add_argument("--receipt", default="")
    p_broker.add_argument("--adb-bin", default="")
    p_broker.add_argument("--adb-port", default="")
    p_broker.add_argument("--adb-serial", default="")
    p_broker.add_argument("--timeout", type=float, default=25.0)

    args = parser.parse_args(argv)

    if args.cmd == "broker":
        broker = InteropBroker(
            host=args.host,
            port=args.port,
            receipt_path=args.receipt or None,
            adb_bin=args.adb_bin or None,
            adb_port=args.adb_port or None,
            adb_serial=args.adb_serial or None,
            default_timeout=args.timeout,
        )

        def _handle_signal(_signum: int, _frame: Any) -> None:
            broker.stop()

        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)
        broker.serve_forever(print_ready=True)
        return 0

    static_priv = bytes.fromhex(args.static_key_hex)
    static_pub = x25519_public_from_private(static_priv)
    local_identity = derive_identity(args.app_id, static_pub)

    if args.cmd == "identity":
        print(json.dumps(local_identity, sort_keys=True), flush=True)
        print(
            "IDENTITY_KV\t"
            f"peerId={local_identity['peerId']}\t"
            f"fingerprint={local_identity['fingerprint']}\t"
            f"pairingQr={local_identity['pairingQr']}",
            flush=True,
        )
        return 0

    if args.cmd == "serve":
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((args.host, args.port))
            srv.listen(1)
            srv.settimeout(args.timeout)
            bound_port = srv.getsockname()[1]
            print(
                "READY_KV\t"
                f"port={bound_port}\t"
                f"peerId={local_identity['peerId']}\t"
                f"fingerprint={local_identity['fingerprint']}\t"
                f"pairingQr={local_identity['pairingQr']}",
                flush=True,
            )
            conn_sock, _ = srv.accept()
            with conn_sock:
                conn_sock.settimeout(args.timeout)
                conn_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                try:
                    secure_conn, remote_id, hh = establish_secure_v2(
                        conn_sock,
                        "responder",
                        args.app_id,
                        static_priv,
                        scenario=args.scenario,
                        rekey_interval=args.rekey_interval,
                    )
                    summary = run_session_scenario(
                        secure_conn,
                        args.app_id,
                        local_identity,
                        remote_id,
                        args.scenario,
                        args.device_name,
                        role="responder",
                    )
                    summary["handshakeHash"] = hh.hex()
                    committed = summary.get("committedFiles", [])
                    first_file = committed[0] if isinstance(committed, list) and committed else {}
                    print(
                        "RESULT_KV\t"
                        f"scenario={args.scenario}\t"
                        f"echoed={summary.get('echoed', 0)}\t"
                        f"committedCount={len(committed) if isinstance(committed, list) else 0}\t"
                        f"fileSha256={first_file.get('sha256', '')}\t"
                        f"fileSize={first_file.get('sizeBytes', 0)}\t"
                        f"rejected={1 if summary.get('rejected') else 0}\t"
                        f"recordCount={summary.get('recordCount', 0)}\t"
                        f"rekeySendCount={summary.get('rekeySendCount', 0)}\t"
                        f"rekeyRecvCount={summary.get('rekeyRecvCount', 0)}",
                        flush=True,
                    )
                    return 0
                except Exception as exc:
                    print(f"RESULT_KV\tscenario={args.scenario}\terror={exc}", flush=True)
                    return 0 if args.scenario not in ("roundtrip", "raw-rekey-roundtrip") else 1

    if args.cmd == "dial":
        with socket.create_connection((args.host, args.port), timeout=args.timeout) as conn_sock:
            conn_sock.settimeout(args.timeout)
            conn_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                secure_conn, remote_id, hh = establish_secure_v2(
                    conn_sock,
                    "initiator",
                    args.app_id,
                    static_priv,
                    scenario=args.scenario,
                    rekey_interval=args.rekey_interval,
                )
                if args.expected_fingerprint and remote_id["fingerprint"] != args.expected_fingerprint:
                    raise ValueError(
                        f"Remote fingerprint mismatch: {remote_id['fingerprint']} != {args.expected_fingerprint}"
                    )
                summary = run_session_scenario(
                    secure_conn,
                    args.app_id,
                    local_identity,
                    remote_id,
                    args.scenario,
                    args.device_name,
                    role="initiator",
                )
                summary["handshakeHash"] = hh.hex()
                texts = summary.get("receivedTexts", [])
                joined_texts = ",".join(texts) if isinstance(texts, list) else ""
                print(
                    "RESULT_KV\t"
                    f"scenario={args.scenario}\t"
                    f"receivedTexts={joined_texts}\t"
                    f"recordCount={summary.get('recordCount', 0)}\t"
                    f"rekeySendCount={summary.get('rekeySendCount', 0)}\t"
                    f"rekeyRecvCount={summary.get('rekeyRecvCount', 0)}",
                    flush=True,
                )
                return 0
            except Exception as exc:
                print(f"RESULT_KV\tscenario={args.scenario}\terror={exc}", flush=True)
                return 1

    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        traceback.print_exc(file=sys.stderr)
        raise SystemExit(1)
