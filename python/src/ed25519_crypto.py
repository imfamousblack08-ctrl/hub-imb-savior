"""Ed25519 raw 32-byte seed signing and verification via cryptography or OpenSSL libcrypto."""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import os
from typing import Optional

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _CryptoEd25519PrivateKey,
        Ed25519PublicKey as _CryptoEd25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding as _Encoding,
        PublicFormat as _PublicFormat,
    )

    _HAS_CRYPTOGRAPHY = True
except ImportError:
    _HAS_CRYPTOGRAPHY = False


_NID_ED25519 = 1087


class _OpenSSLEd25519:
    """Direct OpenSSL 3 EVP_PKEY Ed25519 binding via ctypes when python-cryptography is absent."""

    def __init__(self) -> None:
        lib_name = ctypes.util.find_library("crypto") or "libcrypto.so.3"
        lib = ctypes.CDLL(lib_name)

        lib.EVP_PKEY_new_raw_private_key.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p

        lib.EVP_PKEY_new_raw_public_key.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p

        lib.EVP_PKEY_get_raw_public_key.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int

        lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_free.restype = None

        lib.EVP_MD_CTX_new.argtypes = []
        lib.EVP_MD_CTX_new.restype = ctypes.c_void_p

        lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_MD_CTX_free.restype = None

        lib.EVP_DigestSignInit.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.EVP_DigestSignInit.restype = ctypes.c_int

        lib.EVP_DigestSign.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.EVP_DigestSign.restype = ctypes.c_int

        lib.EVP_DigestVerifyInit.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.EVP_DigestVerifyInit.restype = ctypes.c_int

        lib.EVP_DigestVerify.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.EVP_DigestVerify.restype = ctypes.c_int

        self._lib = lib

    def derive_public_key(self, seed32: bytes) -> bytes:
        pkey = self._lib.EVP_PKEY_new_raw_private_key(_NID_ED25519, None, seed32, len(seed32))
        if not pkey:
            raise RuntimeError("OpenSSL EVP_PKEY_new_raw_private_key failed for Ed25519")
        try:
            pub_buf = ctypes.create_string_buffer(32)
            pub_len = ctypes.c_size_t(32)
            rc = self._lib.EVP_PKEY_get_raw_public_key(pkey, pub_buf, ctypes.byref(pub_len))
            if rc != 1 or pub_len.value != 32:
                raise RuntimeError("OpenSSL EVP_PKEY_get_raw_public_key failed")
            return pub_buf.raw[:32]
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def sign(self, seed32: bytes, message: bytes) -> bytes:
        pkey = self._lib.EVP_PKEY_new_raw_private_key(_NID_ED25519, None, seed32, len(seed32))
        if not pkey:
            raise RuntimeError("OpenSSL EVP_PKEY_new_raw_private_key failed")
        ctx = self._lib.EVP_MD_CTX_new()
        if not ctx:
            self._lib.EVP_PKEY_free(pkey)
            raise RuntimeError("OpenSSL EVP_MD_CTX_new failed")
        try:
            if self._lib.EVP_DigestSignInit(ctx, None, None, None, pkey) != 1:
                raise RuntimeError("OpenSSL EVP_DigestSignInit failed")
            sig_buf = ctypes.create_string_buffer(64)
            sig_len = ctypes.c_size_t(64)
            rc = self._lib.EVP_DigestSign(
                ctx, sig_buf, ctypes.byref(sig_len), message, len(message)
            )
            if rc != 1 or sig_len.value != 64:
                raise RuntimeError("OpenSSL EVP_DigestSign failed")
            return sig_buf.raw[:64]
        finally:
            self._lib.EVP_MD_CTX_free(ctx)
            self._lib.EVP_PKEY_free(pkey)

    def verify(self, pub32: bytes, message: bytes, signature64: bytes) -> bool:
        if len(pub32) != 32 or len(signature64) != 64:
            return False
        pkey = self._lib.EVP_PKEY_new_raw_public_key(_NID_ED25519, None, pub32, len(pub32))
        if not pkey:
            return False
        ctx = self._lib.EVP_MD_CTX_new()
        if not ctx:
            self._lib.EVP_PKEY_free(pkey)
            return False
        try:
            if self._lib.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
                return False
            rc = self._lib.EVP_DigestVerify(
                ctx, signature64, len(signature64), message, len(message)
            )
            return rc == 1
        finally:
            self._lib.EVP_MD_CTX_free(ctx)
            self._lib.EVP_PKEY_free(pkey)


_OPENSSL_BACKEND: Optional[_OpenSSLEd25519] = None


def _get_openssl() -> _OpenSSLEd25519:
    global _OPENSSL_BACKEND
    if _OPENSSL_BACKEND is None:
        _OPENSSL_BACKEND = _OpenSSLEd25519()
    return _OPENSSL_BACKEND


class Ed25519KeyPair:
    """RFC 8032 Ed25519 keypair initialized from a 32-byte raw seed."""

    def __init__(self, seed32: bytes) -> None:
        if not isinstance(seed32, (bytes, bytearray)) or len(seed32) != 32:
            raise ValueError("Ed25519 private key seed must be exactly 32 raw bytes")
        self._seed = bytes(seed32)
        if _HAS_CRYPTOGRAPHY:
            priv = _CryptoEd25519PrivateKey.from_private_bytes(self._seed)
            self._pub = priv.public_key().public_bytes(_Encoding.Raw, _PublicFormat.Raw)
        else:
            self._pub = _get_openssl().derive_public_key(self._seed)

    @classmethod
    def from_env_or_ephemeral(cls, seed_b64: Optional[str] = None) -> "Ed25519KeyPair":
        raw_b64 = (
            seed_b64
            if seed_b64 is not None
            else os.environ.get("LEDGER_ED25519_PRIVATE_KEY_B64", "").strip()
        )
        if raw_b64:
            try:
                decoded = base64.b64decode(raw_b64, validate=True)
            except Exception as exc:
                raise ValueError("Invalid base64 in LEDGER_ED25519_PRIVATE_KEY_B64") from exc
            if len(decoded) != 32:
                raise ValueError(
                    f"LEDGER_ED25519_PRIVATE_KEY_B64 must decode to 32 bytes, got {len(decoded)}"
                )
            return cls(decoded)
        return cls(os.urandom(32))

    @property
    def public_key_bytes(self) -> bytes:
        return self._pub

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self._pub).decode("ascii")

    @property
    def public_key_hex(self) -> str:
        return self._pub.hex()

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self._pub).hexdigest()[:16]

    def sign(self, message: bytes) -> bytes:
        if _HAS_CRYPTOGRAPHY:
            priv = _CryptoEd25519PrivateKey.from_private_bytes(self._seed)
            return priv.sign(message)
        return _get_openssl().sign(self._seed, message)

    def sign_b64(self, message: bytes) -> str:
        return base64.b64encode(self.sign(message)).decode("ascii")

    @staticmethod
    def verify_with_public_key_b64(
        public_key_b64: str, message: bytes, signature_b64: str
    ) -> bool:
        try:
            pub_bytes = base64.b64decode(public_key_b64, validate=True)
            sig_bytes = base64.b64decode(signature_b64, validate=True)
        except Exception:
            return False
        return Ed25519KeyPair.verify_raw(pub_bytes, message, sig_bytes)

    @staticmethod
    def verify_raw(pub32: bytes, message: bytes, signature64: bytes) -> bool:
        if len(pub32) != 32 or len(signature64) != 64:
            return False
        if _HAS_CRYPTOGRAPHY:
            try:
                pub = _CryptoEd25519PublicKey.from_public_bytes(pub32)
                pub.verify(signature64, message)
                return True
            except _CryptoInvalidSignature:
                return False
            except Exception:
                return False
        return _get_openssl().verify(pub32, message, signature64)
