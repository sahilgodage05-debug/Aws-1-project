"""
helix_crypto.py — Zero-Knowledge Convergent Encryption & Pluggable KMS Layer

Provides Python equivalents (100% bit-identical to C11 `src/crypto.c` & `src/manifest.c`)
for:
  - Chunk-level Convergent Encryption (AES-256-GCM):
      chunk_key   = SHA-256(plaintext_chunk)
      nonce       = HMAC-SHA256(chunk_key, b"helixvault-gcm-nonce")[:12]
      cipher_blob = AES-256-GCM(chunk_key, nonce, plaintext_chunk) -> ct || tag(16B)
      cipher_hash = SHA-256(cipher_blob)
  - Control Plane Master Key Providers:
      - LocalMasterKeyProvider  (AES-256-GCM direct key)
      - AwsKmsMasterKeyProvider (AWS KMS Encrypt / Decrypt envelope DEK)
  - HLXE Encrypted Manifest Envelope read/write/inspect
  - CLI helper (`kms-wrap` / `kms-unwrap`) used by C11 when HELIX_KMS_PROVIDER=aws-kms
"""

from __future__ import annotations

import os
import sys
import json
import hmac
import struct
import base64
import hashlib
from abc import ABC, abstractmethod
from typing import Optional, Tuple, Dict, Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_DOMAIN = b"helixvault-gcm-nonce"
GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16
AES_KEY_SIZE = 32

ENVELOPE_MAGIC = b"HLXE"
ENVELOPE_VERSION = 2
PROVIDER_LOCAL = 1
PROVIDER_AWS_KMS = 2


# ---------------------------------------------------------------------------
# Data Plane: Convergent Chunk Encryption (AES-256-GCM)
# ---------------------------------------------------------------------------

def derive_chunk_key(plaintext_chunk: bytes) -> bytes:
    """Derive 256-bit convergent key = SHA-256(plaintext_chunk)."""
    return hashlib.sha256(plaintext_chunk).digest()


def derive_convergent_nonce(chunk_key: bytes) -> bytes:
    """Derive deterministic 96-bit GCM nonce = HMAC-SHA256(chunk_key, domain)[:12]."""
    if len(chunk_key) != AES_KEY_SIZE:
        raise ValueError(f"chunk_key must be {AES_KEY_SIZE} bytes")
    return hmac.new(chunk_key, NONCE_DOMAIN, hashlib.sha256).digest()[:GCM_NONCE_SIZE]


def encrypt_chunk(plaintext_chunk: bytes) -> Tuple[bytes, str, bytes, str]:
    """
    Convergently encrypt a plaintext chunk with AES-256-GCM.

    Returns:
        (cipher_blob, chunk_key_hex, nonce_bytes, cipher_hash_hex)
        where cipher_blob = ciphertext || 16-byte auth_tag.
    """
    chunk_key = derive_chunk_key(plaintext_chunk)
    nonce = derive_convergent_nonce(chunk_key)
    cipher_blob = AESGCM(chunk_key).encrypt(nonce, plaintext_chunk, None)
    cipher_hash = hashlib.sha256(cipher_blob).hexdigest()
    return cipher_blob, chunk_key.hex(), nonce, cipher_hash


def decrypt_chunk(
    cipher_blob: bytes,
    chunk_key_hex: str,
    nonce: bytes,
    expected_cipher_hash: Optional[str] = None,
) -> bytes:
    """
    Verify cipher_hash & AES-256-GCM tag and decrypt a convergent chunk.
    Raises ValueError on hash mismatch and cryptography.exceptions.InvalidTag on tamper.
    """
    if len(cipher_blob) < GCM_TAG_SIZE:
        raise ValueError("cipher_blob shorter than 16-byte GCM auth tag")

    if expected_cipher_hash is not None:
        actual_hash = hashlib.sha256(cipher_blob).hexdigest()
        if actual_hash != expected_cipher_hash:
            raise ValueError(
                f"cipher_hash mismatch: expected {expected_cipher_hash}, got {actual_hash}"
            )

    chunk_key = bytes.fromhex(chunk_key_hex)
    plaintext = AESGCM(chunk_key).decrypt(nonce, cipher_blob, None)

    if hashlib.sha256(plaintext).digest() != chunk_key:
        raise ValueError("Decrypted plaintext SHA-256 does not match chunk_key")

    return plaintext


# ---------------------------------------------------------------------------
# Control Plane: Pluggable Master Key Providers
# ---------------------------------------------------------------------------

class MasterKeyProvider(ABC):
    """Interface for manifest envelope encryption/decryption providers."""

    provider_id: int

    @abstractmethod
    def wrap_dek(self, dek: bytes) -> bytes:
        """Wrap/encrypt a 32-byte Data Encryption Key (or return b'' for direct)."""

    @abstractmethod
    def unwrap_dek(self, wrapped_dek: bytes) -> bytes:
        """Unwrap/decrypt a wrapped Data Encryption Key into 32 bytes."""

    @abstractmethod
    def get_encryption_key(self) -> Tuple[bytes, bytes]:
        """Return (dek_32_bytes, wrapped_dek_bytes) for sealing an envelope."""

    @abstractmethod
    def resolve_decryption_key(self, wrapped_dek: bytes) -> bytes:
        """Return 32-byte DEK for opening an envelope."""


class LocalMasterKeyProvider(MasterKeyProvider):
    """Default local AES-256-GCM tenant/organization master key provider."""

    provider_id = PROVIDER_LOCAL

    def __init__(self, master_key: bytes):
        if len(master_key) != AES_KEY_SIZE:
            raise ValueError(f"Master key must be {AES_KEY_SIZE} bytes")
        self._master_key = master_key

    @classmethod
    def from_hex_or_b64(cls, key_str: str) -> "LocalMasterKeyProvider":
        s = key_str.strip()
        if len(s) == 64:
            try:
                return cls(bytes.fromhex(s))
            except ValueError:
                pass
        raw = base64.b64decode(s)
        if len(raw) != AES_KEY_SIZE:
            raise ValueError("Master key must decode to 32 bytes (64 hex chars or base64)")
        return cls(raw)

    @classmethod
    def generate(cls) -> "LocalMasterKeyProvider":
        return cls(os.urandom(AES_KEY_SIZE))

    def wrap_dek(self, dek: bytes) -> bytes:
        # Envelope mode helper if explicitly wrapping another key
        nonce = os.urandom(GCM_NONCE_SIZE)
        return nonce + AESGCM(self._master_key).encrypt(nonce, dek, None)

    def unwrap_dek(self, wrapped_dek: bytes) -> bytes:
        nonce = wrapped_dek[:GCM_NONCE_SIZE]
        ct = wrapped_dek[GCM_NONCE_SIZE:]
        return AESGCM(self._master_key).decrypt(nonce, ct, None)

    def get_encryption_key(self) -> Tuple[bytes, bytes]:
        return self._master_key, b""

    def resolve_decryption_key(self, wrapped_dek: bytes) -> bytes:
        return self._master_key


class AwsKmsMasterKeyProvider(MasterKeyProvider):
    """
    AWS KMS envelope encryption provider using boto3 KMS Encrypt / Decrypt.
    Configured via HELIX_KMS_PROVIDER=aws-kms and HELIX_KMS_KEY_ID=<arn/alias>.
    """

    provider_id = PROVIDER_AWS_KMS

    def __init__(
        self,
        key_id: str,
        region_name: Optional[str] = None,
        kms_client: Any = None,
    ):
        if not key_id:
            raise ValueError("AWS KMS key_id (HELIX_KMS_KEY_ID) is required")
        self.key_id = key_id
        if kms_client is not None:
            self._kms = kms_client
        else:
            import boto3
            region = region_name or os.getenv("AWS_DEFAULT_REGION", "ap-south-1")
            self._kms = boto3.client("kms", region_name=region)

    def wrap_dek(self, dek: bytes) -> bytes:
        resp = self._kms.encrypt(KeyId=self.key_id, Plaintext=dek)
        return resp["CiphertextBlob"]

    def unwrap_dek(self, wrapped_dek: bytes) -> bytes:
        resp = self._kms.decrypt(CiphertextBlob=wrapped_dek, KeyId=self.key_id)
        return resp["Plaintext"]

    def get_encryption_key(self) -> Tuple[bytes, bytes]:
        dek = os.urandom(AES_KEY_SIZE)
        wrapped = self.wrap_dek(dek)
        return dek, wrapped

    def resolve_decryption_key(self, wrapped_dek: bytes) -> bytes:
        if not wrapped_dek:
            raise ValueError("Missing wrapped_dek for AWS KMS envelope")
        return self.unwrap_dek(wrapped_dek)


def get_master_key_provider(store_root: Optional[str] = None) -> MasterKeyProvider:
    """Resolve active MasterKeyProvider from environment variables or store_root."""
    provider = os.getenv("HELIX_KMS_PROVIDER", "local").strip().lower()
    if provider in ("aws-kms", "kms"):
        key_id = os.getenv("HELIX_KMS_KEY_ID", "").strip()
        return AwsKmsMasterKeyProvider(key_id=key_id)

    env_key = os.getenv("HELIX_MASTER_KEY", "").strip()
    if env_key:
        return LocalMasterKeyProvider.from_hex_or_b64(env_key)

    env_file = os.getenv("HELIX_MASTER_KEY_FILE", "").strip()
    if env_file and os.path.exists(env_file):
        with open(env_file, "rb") as f:
            raw = f.read()
        if len(raw) == AES_KEY_SIZE:
            return LocalMasterKeyProvider(raw)
        return LocalMasterKeyProvider.from_hex_or_b64(raw.decode("utf-8"))

    if store_root:
        default_key = os.path.join(store_root, ".helix_master.key")
        if os.path.exists(default_key):
            with open(default_key, "rb") as f:
                raw = f.read()
            if len(raw) == AES_KEY_SIZE:
                return LocalMasterKeyProvider(raw)
            return LocalMasterKeyProvider.from_hex_or_b64(raw.decode("utf-8"))

    raise RuntimeError("No master key found in environment or store_root")


# ---------------------------------------------------------------------------
# HLXE Encrypted Manifest Envelope Codec (100% compatible with C11 manifest.c)
# ---------------------------------------------------------------------------

def seal_envelope(plaintext: bytes, provider: MasterKeyProvider) -> bytes:
    """Seal plaintext bytes into an HLXE AES-256-GCM envelope."""
    nonce = os.urandom(GCM_NONCE_SIZE)
    dek, wrapped_dek = provider.get_encryption_key()
    header = (
        struct.pack(
            "<4sHBB12sH",
            ENVELOPE_MAGIC,
            ENVELOPE_VERSION,
            provider.provider_id,
            0,
            nonce,
            len(wrapped_dek),
        )
        + wrapped_dek
        + struct.pack("<I", len(plaintext))
    )
    ct_and_tag = AESGCM(dek).encrypt(nonce, plaintext, header)
    return header + ct_and_tag


def open_envelope(envelope: bytes, provider: MasterKeyProvider) -> bytes:
    """Authenticate and decrypt an HLXE envelope back to plaintext bytes."""
    min_hdr = 4 + 2 + 1 + 1 + 12 + 2 + 4
    if len(envelope) < min_hdr + GCM_TAG_SIZE:
        raise ValueError("Envelope too short")

    magic, ver, prov_id, _flags, nonce, wrapped_len = struct.unpack_from(
        "<4sHBB12sH", envelope, 0
    )
    if magic != ENVELOPE_MAGIC or ver != ENVELOPE_VERSION:
        raise ValueError("Invalid HLXE envelope header")
    if prov_id != provider.provider_id:
        raise ValueError(
            f"Provider mismatch: envelope={prov_id}, configured={provider.provider_id}"
        )

    w_end = 22 + wrapped_len
    if len(envelope) < w_end + 4 + GCM_TAG_SIZE:
        raise ValueError("Truncated HLXE envelope")

    wrapped_dek = envelope[22:w_end]
    (ct_len,) = struct.unpack_from("<I", envelope, w_end)
    header_len = w_end + 4
    if len(envelope) != header_len + ct_len + GCM_TAG_SIZE:
        raise ValueError("HLXE ciphertext length mismatch")

    header = envelope[:header_len]
    ct_and_tag = envelope[header_len:]
    dek = provider.resolve_decryption_key(wrapped_dek)
    return AESGCM(dek).decrypt(nonce, ct_and_tag, header)


def decrypt_manifest_file(manifest_path: str, provider: MasterKeyProvider) -> Dict[str, Any]:
    """Read and decrypt a .manifest file written by C11 or Python."""
    with open(manifest_path, "rb") as f:
        envelope = f.read()
    plaintext = open_envelope(envelope, provider)
    return json.loads(plaintext.decode("utf-8"))


def write_manifest_file(
    manifest_obj: Dict[str, Any],
    manifest_path: str,
    provider: MasterKeyProvider,
) -> None:
    """Serialize and encrypt a manifest dictionary into an HLXE .manifest file."""
    os.makedirs(os.path.dirname(os.path.abspath(manifest_path)), exist_ok=True)
    raw_json = json.dumps(manifest_obj, indent=2).encode("utf-8")
    envelope = seal_envelope(raw_json, provider)
    tmp = manifest_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(envelope)
    os.replace(tmp, manifest_path)


# ---------------------------------------------------------------------------
# CLI Entrypoint (also invoked by C11 crypto.c when HELIX_KMS_PROVIDER=aws-kms)
# ---------------------------------------------------------------------------

def _cli():
    if len(sys.argv) < 3:
        print("Usage: python helix_crypto.py <kms-wrap|kms-unwrap|inspect> <arg>")
        sys.exit(1)

    cmd = sys.argv[1].lower()
    arg = sys.argv[2]

    if cmd == "kms-wrap":
        prov = get_master_key_provider()
        wrapped = prov.wrap_dek(bytes.fromhex(arg))
        print(wrapped.hex())
    elif cmd == "kms-unwrap":
        prov = get_master_key_provider()
        dek = prov.unwrap_dek(bytes.fromhex(arg))
        print(dek.hex())
    elif cmd == "inspect":
        store_root = os.getenv("HELIX_ROOT", os.path.join(os.path.dirname(__file__), "storage_root"))
        prov = get_master_key_provider(store_root)
        data = decrypt_manifest_file(arg, prov)
        print(json.dumps(data, indent=2))
    else:
        print(f"Unknown command: {cmd}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    _cli()
