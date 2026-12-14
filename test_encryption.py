"""
test_encryption.py — Comprehensive Verification Suite for Zero-Knowledge
Convergent Encryption (AES-256-GCM) in HelixVault.

Verifies:
  1. Cross-user deduplication across different tenant master keys (identical & overlapping files)
  2. Zero-knowledge storage on disk & simulated AWS S3 bucket (no plaintext chunks or manifests)
  3. Tamper detection (AES-256-GCM auth tag failure on chunk & manifest bit-flips)
  4. Byte-for-byte round-trip integrity + Trie routing + RefCount GC
  5. C11 <-> Python cryptographic interoperability & pluggable AWS KMS envelope provider
"""

import os
import sys
import json
import random
import shutil
import hashlib
import tempfile
import unittest
import subprocess
from unittest.mock import MagicMock

from cryptography.exceptions import InvalidTag

import helix_crypto
import aws_sync

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
BIN_NAME = "helixvault.exe" if os.name == "nt" else "helixvault"
EXE_PATH = os.path.join(ROOT_DIR, BIN_NAME)
if not os.path.exists(EXE_PATH):
    alt = os.path.join(ROOT_DIR, "helixvault" if os.name == "nt" else "helixvault.exe")
    if os.path.exists(alt):
        EXE_PATH = alt


def run_helix(args, env_overrides=None, check=True):
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    res = subprocess.run(
        [EXE_PATH] + args,
        cwd=ROOT_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if check and res.returncode != 0:
        raise AssertionError(
            f"Command {args} failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def list_physical_chunks(storage_root: str):
    chunks_dir = os.path.join(storage_root, "chunks")
    found = {}
    if not os.path.exists(chunks_dir):
        return found
    for shard in os.listdir(chunks_dir):
        sp = os.path.join(chunks_dir, shard)
        if os.path.isdir(sp):
            for fname in os.listdir(sp):
                fp = os.path.join(sp, fname)
                if os.path.isfile(fp):
                    found[fname] = fp
    return found


class TestZeroKnowledgeConvergentEncryption(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="helix_zk_test_")
        self.storage_root = os.path.join(self.tmp_dir, "storage_root")
        os.makedirs(self.storage_root, exist_ok=True)
        self.tenant_a_key = os.urandom(32).hex()
        self.tenant_b_key = os.urandom(32).hex()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. Cross-User Deduplication (Different Tenant Master Keys)
    # ------------------------------------------------------------------
    def test_01_cross_user_dedup_identical_and_overlapping(self):
        # Deterministic pseudo-random blocks (>64 KiB each) so FastCDC splits into multiple chunks
        prefix = random.Random(101).randbytes(64 * 1024)
        middle_a = random.Random(202).randbytes(32 * 1024)
        middle_b = random.Random(303).randbytes(32 * 1024)
        suffix = random.Random(404).randbytes(64 * 1024)

        file_a = os.path.join(self.tmp_dir, "tenant_a.bin")
        file_a_clone = os.path.join(self.tmp_dir, "tenant_b_clone.bin")
        file_b_overlap = os.path.join(self.tmp_dir, "tenant_b_overlap.bin")

        data_a = prefix + middle_a + suffix
        data_b_overlap = prefix + middle_b + suffix

        with open(file_a, "wb") as f:
            f.write(data_a)
        with open(file_a_clone, "wb") as f:
            f.write(data_a)
        with open(file_b_overlap, "wb") as f:
            f.write(data_b_overlap)

        env_a = {"HELIX_ROOT": self.storage_root, "HELIX_MASTER_KEY": self.tenant_a_key}
        env_b = {"HELIX_ROOT": self.storage_root, "HELIX_MASTER_KEY": self.tenant_b_key}

        run_helix(["mb", "tenant-a"], env_overrides=env_a)
        run_helix(["mb", "tenant-b"], env_overrides=env_b)

        # Tenant A uploads original file
        run_helix(["put", "tenant-a", "Records/v1.bin", file_a], env_overrides=env_a)
        chunks_after_a = list_physical_chunks(self.storage_root)
        self.assertGreater(len(chunks_after_a), 1, "Expected multiple FastCDC chunks")

        # Tenant B (different master key) uploads identical file -> 0 new physical chunks!
        res_clone = run_helix(
            ["put", "tenant-b", "Mirror/v1_clone.bin", file_a_clone], env_overrides=env_b
        )
        self.assertIn("[DEDUPLICATION DETECTED!]", res_clone.stdout)
        chunks_after_clone = list_physical_chunks(self.storage_root)
        self.assertEqual(
            set(chunks_after_a.keys()),
            set(chunks_after_clone.keys()),
            "Identical file from another tenant must produce identical cipher_hash chunks",
        )

        # Inspect decrypted manifests for both tenants -> identical cipher_hash list!
        m_a = helix_crypto.decrypt_manifest_file(
            os.path.join(self.storage_root, "buckets", "tenant-a", "Records", "v1.bin.manifest"),
            helix_crypto.LocalMasterKeyProvider.from_hex_or_b64(self.tenant_a_key),
        )
        m_b = helix_crypto.decrypt_manifest_file(
            os.path.join(self.storage_root, "buckets", "tenant-b", "Mirror", "v1_clone.bin.manifest"),
            helix_crypto.LocalMasterKeyProvider.from_hex_or_b64(self.tenant_b_key),
        )
        self.assertEqual(
            [c["cipher_hash"] for c in m_a["chunks"]],
            [c["cipher_hash"] for c in m_b["chunks"]],
        )

        # Tenant B uploads overlapping file -> prefix/suffix chunks deduplicate!
        run_helix(["put", "tenant-b", "Mirror/v2_overlap.bin", file_b_overlap], env_overrides=env_b)
        m_b2 = helix_crypto.decrypt_manifest_file(
            os.path.join(self.storage_root, "buckets", "tenant-b", "Mirror", "v2_overlap.bin.manifest"),
            helix_crypto.LocalMasterKeyProvider.from_hex_or_b64(self.tenant_b_key),
        )
        shared_hashes = set(c["cipher_hash"] for c in m_a["chunks"]) & set(
            c["cipher_hash"] for c in m_b2["chunks"]
        )
        self.assertGreater(
            len(shared_hashes),
            0,
            "Overlapping files across tenants must share identical cipher_hash chunks",
        )

        # Tenant isolation: Tenant A cannot decrypt Tenant B's object!
        bad_out = os.path.join(self.tmp_dir, "forbidden.bin")
        res_cross = run_helix(
            ["get", "tenant-b", "Mirror/v1_clone.bin", bad_out],
            env_overrides=env_a,
            check=False,
        )
        self.assertNotEqual(res_cross.returncode, 0)
        self.assertFalse(os.path.exists(bad_out))

        # RefCount GC across tenants: deleting Tenant A's file keeps shared chunks for Tenant B
        run_helix(["del", "tenant-a", "Records/v1.bin"], env_overrides=env_a)
        out_b = os.path.join(self.tmp_dir, "tenant_b_restored.bin")
        run_helix(["get", "tenant-b", "Mirror/v1_clone.bin", out_b], env_overrides=env_b)
        with open(out_b, "rb") as f:
            self.assertEqual(sha256_bytes(f.read()), sha256_bytes(data_a))

        # Deleting Tenant B's objects evicts all chunks
        run_helix(["del", "tenant-b", "Mirror/v1_clone.bin"], env_overrides=env_b)
        run_helix(["del", "tenant-b", "Mirror/v2_overlap.bin"], env_overrides=env_b)
        run_helix(["gc"], env_overrides=env_b)
        self.assertEqual(len(list_physical_chunks(self.storage_root)), 0)

    # ------------------------------------------------------------------
    # 2. Zero-Knowledge Storage (Disk & Simulated S3 Bucket)
    # ------------------------------------------------------------------
    def test_02_zero_knowledge_storage_and_dummy_s3(self):
        secret_marker = b"SECRET_AADHAAR_PATIENT_RECORD_9988776655"
        payload = (secret_marker + b" | Gram Panchayat Land Record #42\n") * 500
        src = os.path.join(self.tmp_dir, "secret.txt")
        with open(src, "wb") as f:
            f.write(payload)

        env = {"HELIX_ROOT": self.storage_root, "HELIX_MASTER_KEY": self.tenant_a_key}
        run_helix(["mb", "zk-vault"], env_overrides=env)
        run_helix(["put", "zk-vault", "Clinic/secret_patient_9988.txt", src], env_overrides=env)

        # Simulate AWS S3 bucket via a mock boto3 S3 client
        dummy_s3_objects = {}

        class DummyS3:
            def head_object(self, Bucket, Key):
                if Key not in dummy_s3_objects:
                    from botocore.exceptions import ClientError
                    raise ClientError({"Error": {"Code": "404", "Message": "Not Found"}}, "HeadObject")

            def upload_file(self, Filename, Bucket, Key):
                with open(Filename, "rb") as fh:
                    dummy_s3_objects[Key] = fh.read()

        orig_storage_root = aws_sync.STORAGE_ROOT
        orig_get_s3 = aws_sync.get_s3_client
        orig_boto_client = aws_sync.boto3.client
        try:
            aws_sync.STORAGE_ROOT = self.storage_root
            aws_sync.get_s3_client = lambda cfg: DummyS3()
            aws_sync.boto3.client = lambda *a, **kw: MagicMock()
            ok = aws_sync.sync_to_aws({"s3_bucket_name": "dummy-zk-bucket", "region_name": "ap-south-1"})
            self.assertTrue(ok)
        finally:
            aws_sync.STORAGE_ROOT = orig_storage_root
            aws_sync.get_s3_client = orig_get_s3
            aws_sync.boto3.client = orig_boto_client

        # Verify stored chunks and manifests on disk and in dummy S3 contain zero plaintext
        chunks = list_physical_chunks(self.storage_root)
        self.assertGreater(len(chunks), 0)
        for ch_hash, ch_path in chunks.items():
            with open(ch_path, "rb") as f:
                blob = f.read()
            self.assertNotIn(secret_marker, blob)
            self.assertNotIn(b"Gram Panchayat", blob)
            # Chunk cannot be decrypted without chunk_key from manifest
            wrong_key = ch_hash  # storage only knows cipher_hash, not chunk_key
            dummy_nonce = b"\x00" * 12
            with self.assertRaises((InvalidTag, ValueError)):
                helix_crypto.decrypt_chunk(blob, wrong_key, dummy_nonce)

        manifest_path = os.path.join(
            self.storage_root, "buckets", "zk-vault", "Clinic", "secret_patient_9988.txt.manifest"
        )
        with open(manifest_path, "rb") as f:
            m_bytes = f.read()
        self.assertTrue(m_bytes.startswith(b"HLXE"))
        self.assertNotIn(b"secret_patient_9988", m_bytes)
        self.assertNotIn(b"cipher_hash", m_bytes)
        self.assertNotIn(b"chunk_key", m_bytes)

        # Verify dummy S3 objects as well
        chunk_s3_keys = [k for k in dummy_s3_objects if k.startswith("chunks/")]
        manifest_s3_keys = [k for k in dummy_s3_objects if k.endswith(".manifest")]
        self.assertGreater(len(chunk_s3_keys), 0)
        self.assertEqual(len(manifest_s3_keys), 1)
        for s3_k, s3_blob in dummy_s3_objects.items():
            self.assertNotIn(secret_marker, s3_blob, f"Plaintext leaked in S3 key {s3_k}")
            self.assertNotIn(b"chunk_key", s3_blob, f"Manifest key leaked in S3 key {s3_k}")

    # ------------------------------------------------------------------
    # 3. Tamper Detection (AES-256-GCM Authentication Tag Failure)
    # ------------------------------------------------------------------
    def test_03_tamper_detection_chunk_and_manifest(self):
        payload = b"Integrity-critical medical diagnostics data.\n" * 400
        src = os.path.join(self.tmp_dir, "diagnostics.dat")
        with open(src, "wb") as f:
            f.write(payload)

        env = {"HELIX_ROOT": self.storage_root, "HELIX_MASTER_KEY": self.tenant_a_key}
        run_helix(["mb", "tamper-vault"], env_overrides=env)
        run_helix(["put", "tamper-vault", "scan.dat", src], env_overrides=env)

        chunks = list_physical_chunks(self.storage_root)
        target_hash, target_path = next(iter(chunks.items()))

        # Read manifest before tampering so we can test Python decrypt_chunk too
        m_path = os.path.join(self.storage_root, "buckets", "tamper-vault", "scan.dat.manifest")
        m_data = helix_crypto.decrypt_manifest_file(
            m_path, helix_crypto.LocalMasterKeyProvider.from_hex_or_b64(self.tenant_a_key)
        )
        entry = next(c for c in m_data["chunks"] if c["cipher_hash"] == target_hash)

        # Flip 1 byte in stored ciphertext chunk
        with open(target_path, "rb") as f:
            orig_ct = bytearray(f.read())
        tampered_ct = bytearray(orig_ct)
        tampered_ct[len(tampered_ct) // 2] ^= 0x01
        with open(target_path, "wb") as f:
            f.write(tampered_ct)

        # Python decrypt_chunk must reject tampered ciphertext with InvalidTag (when bypassing cipher_hash)
        with self.assertRaises(InvalidTag):
            helix_crypto.decrypt_chunk(
                bytes(tampered_ct),
                entry["chunk_key"],
                bytes.fromhex(entry["nonce"]),
                expected_cipher_hash=None,
            )

        # C11 `helixvault get` must fail and not leave corrupted output
        dst = os.path.join(self.tmp_dir, "tampered_out.dat")
        res = run_helix(["get", "tamper-vault", "scan.dat", dst], env_overrides=env, check=False)
        self.assertNotEqual(res.returncode, 0, "Tampered chunk must cause download failure")
        self.assertFalse(os.path.exists(dst), "Failed download must not leave partial plaintext")

        # Restore chunk, then tamper 1 byte in the encrypted manifest
        with open(target_path, "wb") as f:
            f.write(orig_ct)
        with open(m_path, "rb") as f:
            m_blob = bytearray(f.read())
        m_blob[-5] ^= 0x80
        with open(m_path, "wb") as f:
            f.write(m_blob)

        res_m = run_helix(["get", "tamper-vault", "scan.dat", dst], env_overrides=env, check=False)
        self.assertNotEqual(res_m.returncode, 0, "Tampered manifest must fail GCM auth")

    # ------------------------------------------------------------------
    # 4. Round-Trip Integrity + Trie Directory Routing
    # ------------------------------------------------------------------
    def test_04_roundtrip_integrity_and_tree(self):
        env = {"HELIX_ROOT": self.storage_root, "HELIX_MASTER_KEY": self.tenant_a_key}
        run_helix(["mb", "rt-vault"], env_overrides=env)

        samples = {
            "Docs/2026/small.txt": b"Small single-chunk file.",
            "Binary/2026/random_150k.bin": os.urandom(150 * 1024),
            "CSV/metrics.csv": (b"ts,node,val\n2026-12-14,ap-south-1,42.5\n" * 3000),
        }

        for obj_key, data in samples.items():
            src = os.path.join(self.tmp_dir, obj_key.replace("/", "_"))
            dst = os.path.join(self.tmp_dir, "restored_" + obj_key.replace("/", "_"))
            with open(src, "wb") as f:
                f.write(data)
            run_helix(["put", "rt-vault", obj_key, src], env_overrides=env)
            run_helix(["get", "rt-vault", obj_key, dst], env_overrides=env)
            with open(dst, "rb") as f:
                restored = f.read()
            self.assertEqual(len(restored), len(data))
            self.assertEqual(sha256_bytes(restored), sha256_bytes(data))

        tree_res = run_helix(["tree", "rt-vault"], env_overrides=env)
        self.assertIn("small.txt", tree_res.stdout)
        self.assertIn("random_150k.bin", tree_res.stdout)
        self.assertIn("metrics.csv", tree_res.stdout)

    # ------------------------------------------------------------------
    # 5. C11 <-> Python Interop & AWS KMS Envelope Provider
    # ------------------------------------------------------------------
    def test_05_c_python_interop_and_aws_kms_provider(self):
        # Verify Python encrypt_chunk produces bit-identical cipher_hash to C11
        payload = os.urandom(32 * 1024)
        py_ct, py_key, py_nonce, py_chash = helix_crypto.encrypt_chunk(payload)

        src = os.path.join(self.tmp_dir, "interop.bin")
        with open(src, "wb") as f:
            f.write(payload)

        env = {"HELIX_ROOT": self.storage_root, "HELIX_MASTER_KEY": self.tenant_a_key}
        run_helix(["mb", "interop"], env_overrides=env)
        run_helix(["put", "interop", "obj.bin", src], env_overrides=env)

        # Decrypt C11 manifest in Python and reconstruct plaintext in Python
        m_path = os.path.join(self.storage_root, "buckets", "interop", "obj.bin.manifest")
        prov = helix_crypto.LocalMasterKeyProvider.from_hex_or_b64(self.tenant_a_key)
        manifest = helix_crypto.decrypt_manifest_file(m_path, prov)
        self.assertEqual(manifest["object_size"], len(payload))

        rebuilt = bytearray()
        chunks_map = list_physical_chunks(self.storage_root)
        for entry in manifest["chunks"]:
            with open(chunks_map[entry["cipher_hash"]], "rb") as f:
                cblob = f.read()
            self.assertEqual(len(cblob), entry["cipher_size"])
            pt = helix_crypto.decrypt_chunk(
                cblob,
                entry["chunk_key"],
                bytes.fromhex(entry["nonce"]),
                expected_cipher_hash=entry["cipher_hash"],
            )
            self.assertEqual(len(pt), entry["plaintext_size"])
            rebuilt.extend(pt)
        self.assertEqual(bytes(rebuilt), payload)

        # Test single-chunk equivalence directly (Python vs C chunker on 1-chunk payload)
        small = b"Single chunk cross-check between C11 and Python AES-256-GCM!"
        s_ct, s_key, s_nonce, s_hash = helix_crypto.encrypt_chunk(small)
        s_src = os.path.join(self.tmp_dir, "small_interop.bin")
        with open(s_src, "wb") as f:
            f.write(small)
        run_helix(["put", "interop", "small.bin", s_src], env_overrides=env)
        sm_data = helix_crypto.decrypt_manifest_file(
            os.path.join(self.storage_root, "buckets", "interop", "small.bin.manifest"),
            prov,
        )
        c_entry = sm_data["chunks"][0]
        self.assertEqual(c_entry["chunk_key"], s_key)
        self.assertEqual(c_entry["nonce"], s_nonce.hex())
        self.assertEqual(c_entry["cipher_hash"], s_hash)
        with open(list_physical_chunks(self.storage_root)[s_hash], "rb") as f:
            self.assertEqual(f.read(), s_ct)

        # Test AwsKmsMasterKeyProvider envelope flow with mock boto3 KMS client
        kek = os.urandom(32)
        mock_kms = MagicMock()

        def mock_encrypt(KeyId, Plaintext):
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            iv = b"\xAA" * 12
            return {"CiphertextBlob": iv + AESGCM(kek).encrypt(iv, Plaintext, KeyId.encode())}

        def mock_decrypt(CiphertextBlob, KeyId):
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            iv = CiphertextBlob[:12]
            return {"Plaintext": AESGCM(kek).decrypt(iv, CiphertextBlob[12:], KeyId.encode())}

        mock_kms.encrypt.side_effect = mock_encrypt
        mock_kms.decrypt.side_effect = mock_decrypt

        kms_prov = helix_crypto.AwsKmsMasterKeyProvider(
            key_id="alias/helixvault-tenant-org", kms_client=mock_kms
        )
        kms_manifest_path = os.path.join(self.tmp_dir, "kms_test.manifest")
        helix_crypto.write_manifest_file(manifest, kms_manifest_path, kms_prov)
        loaded = helix_crypto.decrypt_manifest_file(kms_manifest_path, kms_prov)
        self.assertEqual(loaded["key"], manifest["key"])
        self.assertEqual(loaded["chunks"], manifest["chunks"])
        mock_kms.encrypt.assert_called_once()
        mock_kms.decrypt.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
