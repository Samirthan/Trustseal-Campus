"""Signing of Merkle roots: Ed25519 (required) + ML-DSA (optional, post-quantum).

NOTE: development key handling only. In production the signing key should live
in a cloud KMS / HSM and never be written to local disk (see docs/ROADMAP.md).
This code is not independently audited. It uses only well-known libraries.
"""
from __future__ import annotations

import base64
import os
import struct
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:  # liboqs-python is optional; the project works with Ed25519 alone.
    import oqs  # type: ignore
except Exception:  # pragma: no cover - depends on the environment
    oqs = None

DOMAIN = b"trustseal-v1-batch-root\x00"
PQC_CANDIDATES = ("ML-DSA-65", "Dilithium3")  # newer / older liboqs names


def signing_payload(batch_id: int, timestamp: int, root: bytes) -> bytes:
    """Domain-separated bytes that are actually signed."""
    return DOMAIN + struct.pack(">QQ", batch_id, timestamp) + root


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def _pqc_alg() -> Optional[str]:
    if oqs is None:
        return None
    enabled = oqs.get_enabled_sig_mechanisms()
    for name in PQC_CANDIDATES:
        if name in enabled:
            return name
    return None


class Signer:
    def __init__(self, data_dir: Path, use_pqc: Optional[bool] = None):
        data_dir.mkdir(parents=True, exist_ok=True)
        self._ed = self._load_or_create_ed25519(data_dir / "dev_ed25519.key")
        want_pqc = use_pqc if use_pqc is not None else os.getenv("TRUSTSEAL_PQC") == "1"
        self._pqc_name = _pqc_alg() if want_pqc else None
        self._pqc_signer = None
        self._pqc_public = None
        if self._pqc_name:
            self._load_or_create_pqc(data_dir / "dev_pqc.key")

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)

    def _load_or_create_ed25519(self, path: Path) -> Ed25519PrivateKey:
        if path.exists():
            return Ed25519PrivateKey.from_private_bytes(path.read_bytes())
        key = Ed25519PrivateKey.generate()
        raw = key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        self._write_private(path, raw)
        return key

    def _load_or_create_pqc(self, path: Path) -> None:  # pragma: no cover
        if path.exists():
            secret = path.read_bytes()
            self._pqc_signer = oqs.Signature(self._pqc_name, secret)
            # public key is stored alongside the secret key
            self._pqc_public = Path(str(path) + ".pub").read_bytes()
        else:
            self._pqc_signer = oqs.Signature(self._pqc_name)
            self._pqc_public = self._pqc_signer.generate_keypair()
            self._write_private(path, self._pqc_signer.export_secret_key())
            Path(str(path) + ".pub").write_bytes(self._pqc_public)

    def public_info(self) -> dict:
        pub = self._ed.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        info = {"ed25519": _b64(pub), "pqc_alg": None, "pqc": None}
        if self._pqc_name and self._pqc_public:
            info["pqc_alg"] = self._pqc_name
            info["pqc"] = _b64(self._pqc_public)
        return info

    def sign(self, payload: bytes) -> dict:
        sig = {"ed25519": _b64(self._ed.sign(payload)), "pqc_alg": None, "pqc": None}
        if self._pqc_signer is not None:  # pragma: no cover
            sig["pqc_alg"] = self._pqc_name
            sig["pqc"] = _b64(self._pqc_signer.sign(payload))
        return sig


def verify_signature(payload: bytes, sig: dict, public: dict) -> dict:
    """Verify a batch signature against published public keys.

    Ed25519 must verify. If a post-quantum signature is present it is checked
    too; if liboqs is unavailable the PQC result is reported as "skipped"
    rather than silently treated as valid.
    """
    result = {"ed25519": False, "pqc": "absent"}
    try:
        Ed25519PublicKey.from_public_bytes(_unb64(public["ed25519"])).verify(
            _unb64(sig["ed25519"]), payload
        )
        result["ed25519"] = True
    except (InvalidSignature, ValueError, KeyError):
        result["ed25519"] = False

    if sig.get("pqc") and public.get("pqc"):
        if oqs is None or sig.get("pqc_alg") not in oqs.get_enabled_sig_mechanisms():
            result["pqc"] = "skipped"  # cannot check here, do not claim valid
        else:  # pragma: no cover
            try:
                with oqs.Signature(sig["pqc_alg"]) as v:
                    ok = v.verify(payload, _unb64(sig["pqc"]), _unb64(public["pqc"]))
                result["pqc"] = bool(ok)
            except Exception:
                result["pqc"] = False
    result["valid"] = result["ed25519"] and result["pqc"] in ("absent", "skipped", True)
    return result
