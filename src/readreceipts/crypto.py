# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
"""Small, explicit crypto helpers built on pyca/cryptography.

Everything here is standard: Ed25519 signatures, an X25519 + HKDF + AES-GCM
"seal" (hybrid public-key encryption), AES-GCM for records, HMAC-SHA256 tags
and Shamir secret sharing over the Mersenne prime 2^521 - 1.

`seal` can be run with caller-supplied randomness `r`. Given the same `r`,
recipient key, plaintext and label it returns the same ciphertext, which is
how trustees check that a logged ciphertext really encrypts a given request
(see `reseal_matches`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = [
    "H",
    "canon",
    "hx",
    "unhx",
    "SigningKey",
    "verify_sig",
    "EncKey",
    "seal",
    "open_sealed",
    "reseal_matches",
    "aead_encrypt",
    "aead_decrypt",
    "tag",
    "shamir_split",
    "shamir_combine",
    "InvalidTag",
]

_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw
_RAW_PRIV = serialization.PrivateFormat.Raw
_NOENC = serialization.NoEncryption()


def H(*parts: bytes) -> bytes:
    """SHA-256 over length-prefixed parts (no ambiguity between part boundaries)."""
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(8, "big"))
        h.update(p)
    return h.digest()


def canon(obj: Any) -> bytes:
    """Canonical JSON bytes: sorted keys, no whitespace. Bytes must be hex strings."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def hx(b: bytes) -> str:
    return b.hex()


def unhx(s: str) -> bytes:
    return bytes.fromhex(s)


class SigningKey:
    """Ed25519 signing key with raw 32-byte public key."""

    def __init__(self, sk: Ed25519PrivateKey | None = None) -> None:
        self._sk = sk or Ed25519PrivateKey.generate()
        self.pub = self._sk.public_key().public_bytes(_RAW, _RAW_PUB)

    def sign(self, msg: bytes) -> bytes:
        return self._sk.sign(msg)


def verify_sig(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


class EncKey:
    """X25519 key pair for `seal` / `open_sealed`."""

    def __init__(self, sk: X25519PrivateKey | None = None) -> None:
        self._sk = sk or X25519PrivateKey.generate()
        self.pub = self._sk.public_key().public_bytes(_RAW, _RAW_PUB)

    def open(self, ct: bytes, label: bytes) -> bytes:
        return open_sealed(self._sk, ct, label)


def _seal_keys(shared: bytes, epk: bytes, rpk: bytes, label: bytes) -> tuple[bytes, bytes]:
    okm = HKDF(
        algorithm=hashes.SHA256(), length=44, salt=epk + rpk, info=b"rr-seal-v1|" + label
    ).derive(shared)
    return okm[:32], okm[32:]


def seal(recipient_pub: bytes, plaintext: bytes, label: bytes, r: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt to an X25519 public key. Returns (ciphertext, r).

    `r` is the 32-byte ephemeral private key. Passing the same `r` again
    reproduces the same ciphertext.
    """
    r = r if r is not None else os.urandom(32)
    eph = X25519PrivateKey.from_private_bytes(r)
    epk = eph.public_key().public_bytes(_RAW, _RAW_PUB)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_pub))
    key, nonce = _seal_keys(shared, epk, recipient_pub, label)
    return epk + AESGCM(key).encrypt(nonce, plaintext, label), r


def open_sealed(sk: X25519PrivateKey, ct: bytes, label: bytes) -> bytes:
    """Decrypt a `seal` ciphertext. Raises InvalidTag or ValueError on failure."""
    if len(ct) < 32 + 16:
        raise ValueError("ciphertext too short")
    epk, body = ct[:32], ct[32:]
    rpk = sk.public_key().public_bytes(_RAW, _RAW_PUB)
    shared = sk.exchange(X25519PublicKey.from_public_bytes(epk))
    key, nonce = _seal_keys(shared, epk, rpk, label)
    return AESGCM(key).decrypt(nonce, body, label)


def reseal_matches(recipient_pub: bytes, plaintext: bytes, label: bytes, r: bytes, ct: bytes) -> bool:
    """True iff `ct` is exactly seal(recipient_pub, plaintext, label, r)."""
    try:
        again, _ = seal(recipient_pub, plaintext, label, r)
    except ValueError:
        return False
    return hmac.compare_digest(again, ct)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, ct: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(ct[:12], ct[12:], aad)


def tag(key: bytes, *parts: bytes) -> bytes:
    """HMAC-SHA256 tag over length-prefixed parts."""
    m = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        m.update(len(p).to_bytes(8, "big"))
        m.update(p)
    return m.digest()


# --- Shamir secret sharing over GF(p), p = 2^521 - 1 -------------------------

_P = (1 << 521) - 1


def shamir_split(secret: bytes, t: int, n: int) -> list[tuple[int, int]]:
    """Split a secret of at most 64 bytes into n shares, any t of which recover it."""
    if not 1 <= t <= n:
        raise ValueError("need 1 <= t <= n")
    if len(secret) > 64:
        raise ValueError("secret too long")
    s = int.from_bytes(secret, "big")
    coeffs = [s] + [secrets.randbelow(_P) for _ in range(t - 1)]
    shares = []
    for x in range(1, n + 1):
        y = 0
        for c in reversed(coeffs):
            y = (y * x + c) % _P
        shares.append((x, y))
    return shares


def shamir_combine(shares: list[tuple[int, int]], length: int = 32) -> bytes:
    """Lagrange interpolation at 0. With fewer than t shares the result is garbage."""
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share index")
    s = 0
    for i, (xi, yi) in enumerate(shares):
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = (num * -xj) % _P
                den = (den * (xi - xj)) % _P
        s = (s + yi * num * pow(den, -1, _P)) % _P
    if s >= 1 << (8 * length):
        # Wrong or too few shares: return a deterministic wrong key of the right length.
        return H(s.to_bytes(66, "big"))[:length]
    return s.to_bytes(length, "big")
