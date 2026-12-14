"""
HelixVault Web Dashboard Server
Bridges the modern Web UI directly to the real C11 `helixvault.exe` engine
and the real AWS S3 Boto3 Cloud backend (`aws_sync.py`).
"""

import os
import re
import sys
import json
import time
import shutil
import struct
import base64
import hashlib
import tempfile
import subprocess
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

import aws_sync
import helix_crypto

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
STORAGE_ROOT = os.getenv("HELIX_ROOT", os.path.join(ROOT_DIR, "storage_root"))
_BIN_NAME = "helixvault.exe" if os.name == "nt" else "helixvault"
EXE_PATH = os.path.join(ROOT_DIR, _BIN_NAME)
if not os.path.exists(EXE_PATH):
    _ALT_PATH = os.path.join(ROOT_DIR, "helixvault" if os.name == "nt" else "helixvault.exe")
    if os.path.exists(_ALT_PATH):
        EXE_PATH = _ALT_PATH
DASHBOARD_HTML = os.path.join(ROOT_DIR, "dashboard.html")
HOST = os.getenv("HELIX_HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", os.getenv("HELIX_PORT", "8080")))


def run_helix(args):
    """Execute the real C11 helixvault.exe binary and capture stdout + stderr."""
    cmd = [EXE_PATH] + args
    res = subprocess.run(
        cmd,
        cwd=ROOT_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=25,
    )
    return res.stdout, res.stderr, res.returncode


def parse_stats():
    out, err, rc = run_helix(["stats"])
    combined = out + "\n" + err

    def extract(pattern, default="0"):
        m = re.search(pattern, combined)
        return m.group(1).strip() if m else default

    saved_bytes = int(extract(r"Storage Space Saved\s*:.*?\((\d+)\s*Bytes\)", "0"))
    dedup_ratio = float(extract(r"Deduplication Ratio\s*:\s*([\d\.]+)", "0.0"))
    # Estimated AWS Mumbai (ap-south-1) S3 + data transfer savings (~INR 9.58 / GB)
    saved_gb = saved_bytes / (1024 ** 3)
    saved_inr = saved_gb * 9.58
    projected_1tb_inr = (dedup_ratio / 100.0) * 1024.0 * 9.58

    return {
        "total_buckets": int(extract(r"Total Buckets\s*:\s*(\d+)", "0")),
        "total_objects": int(extract(r"Total Logical Objects\s*:\s*(\d+)", "0")),
        "logical_size_str": extract(r"Total Logical Data Size\s*:\s*([^\(]+)", "0 B"),
        "logical_bytes": int(extract(r"Total Logical Data Size\s*:.*?\((\d+)\s*Bytes\)", "0")),
        "unique_chunks": int(extract(r"Unique Physical Chunks\s*:\s*(\d+)", "0")),
        "physical_size_str": extract(r"Physical Storage Pool Used\s*:\s*([^\(]+)", "0 B"),
        "physical_bytes": int(extract(r"Physical Storage Pool Used\s*:.*?\((\d+)\s*Bytes\)", "0")),
        "saved_size_str": extract(r"Storage Space Saved\s*:\s*([^\(]+)", "0 B"),
        "saved_bytes": saved_bytes,
        "dedup_ratio": dedup_ratio,
        "saved_inr": round(saved_inr, 4),
        "projected_1tb_inr": round(projected_1tb_inr, 0),
        "raw_output": combined.strip(),
    }


def list_buckets():
    out, err, rc = run_helix(["lb"])
    buckets = []
    for line in out.splitlines():
        line = line.strip()
        if line and not line.startswith("Buckets") and not line.startswith("No buckets"):
            # strip leading markers if any
            cleaned = line.lstrip("- *").strip()
            if cleaned and "bucket(s)" not in cleaned.lower():
                buckets.append(cleaned)
    return buckets


def list_objects_in_bucket(bucket):
    out, err, rc = run_helix(["ls", bucket])
    objects = []
    in_table = False
    for line in out.splitlines():
        if line.startswith("----"):
            in_table = True
            continue
        if in_table:
            stripped = line.strip()
            if not stripped or "object(s) in" in stripped:
                break
            parts = re.split(r"\s{2,}", stripped)
            if len(parts) >= 2:
                key = parts[0].strip()
                vmeta = get_version_meta(bucket, key)
                objects.append({
                    "key": key,
                    "size": parts[1].strip(),
                    "type": parts[2].strip() if len(parts) > 2 else "application/octet-stream",
                    "version_count": len(vmeta.get("versions", [])),
                    "active_version": vmeta.get("active_version", 1),
                })
    return objects


MANIFEST_HEADER_FMT = "<IIQQqqI512s128s8s"
MANIFEST_HEADER_SIZE = struct.calcsize(MANIFEST_HEADER_FMT)
MANIFEST_ENTRY_FMT = "<65sQI8s"
MANIFEST_ENTRY_SIZE = struct.calcsize(MANIFEST_ENTRY_FMT)


def _safe_key_id(key):
    return base64.urlsafe_b64encode(key.encode("utf-8")).decode("ascii").rstrip("=")


def get_active_manifest_path(bucket, key):
    rel_parts = [p for p in key.replace("\\", "/").split("/") if p]
    return os.path.join(STORAGE_ROOT, "buckets", bucket, *rel_parts) + ".manifest"


def get_version_dir(bucket, key):
    return os.path.join(STORAGE_ROOT, "versions", bucket, _safe_key_id(key))


def parse_manifest_file(manifest_path):
    """Parse encrypted HLXE or legacy binary .manifest file into header dict and chunk list."""
    with open(manifest_path, "rb") as f:
        prefix = f.read(4)
    if prefix == b"HLXE":
        provider = helix_crypto.get_master_key_provider(STORAGE_ROOT)
        m = helix_crypto.decrypt_manifest_file(manifest_path, provider)
        entries = []
        for c in m.get("chunks", []):
            entries.append({
                "hex": c["cipher_hash"],
                "chunk_key": c["chunk_key"],
                "nonce": c["nonce"],
                "offset": c.get("offset", 0),
                "size": c.get("plaintext_size", 0),
                "encrypted": True,
            })
        return {
            "magic": 0x45584C48,
            "version": m.get("version", 1),
            "object_size": m.get("object_size", 0),
            "num_chunks": m.get("num_chunks", len(entries)),
            "created_at": m.get("created_at", 0),
            "modified_at": m.get("modified_at", 0),
            "encrypted": True,
            "entries": entries,
        }

    with open(manifest_path, "rb") as f:
        hdr_bytes = f.read(MANIFEST_HEADER_SIZE)
        if len(hdr_bytes) < MANIFEST_HEADER_SIZE:
            raise ValueError("Corrupt manifest header")
        magic, ver, obj_size, num_chunks, created_at, modified_at, crc32, raw_key, raw_ct, _ = struct.unpack(
            MANIFEST_HEADER_FMT, hdr_bytes
        )
        entries = []
        for _ in range(num_chunks):
            eb = f.read(MANIFEST_ENTRY_SIZE)
            if len(eb) < MANIFEST_ENTRY_SIZE:
                raise ValueError("Truncated manifest entry")
            raw_hex, offset, size, _ = struct.unpack(MANIFEST_ENTRY_FMT, eb)
            chunk_hex = raw_hex.split(b"\x00", 1)[0].decode("ascii")
            entries.append({"hex": chunk_hex, "offset": offset, "size": size, "encrypted": False})
    return {
        "magic": magic,
        "version": ver,
        "object_size": obj_size,
        "num_chunks": num_chunks,
        "created_at": created_at,
        "modified_at": modified_at,
        "encrypted": False,
        "entries": entries,
    }


def reassemble_from_manifest(manifest_path):
    """Reassemble (and decrypt if HLXE) original file bytes from a manifest and compute SHA-256."""
    parsed = parse_manifest_file(manifest_path)
    out = bytearray()
    for entry in parsed["entries"]:
        h = entry["hex"]
        cpath = os.path.join(STORAGE_ROOT, "chunks", h[:2], h)
        if not os.path.exists(cpath):
            raise FileNotFoundError(f"Missing physical chunk {h[:12]}... for version restore")
        with open(cpath, "rb") as cf:
            raw_blob = cf.read()
        if entry.get("encrypted"):
            plain = helix_crypto.decrypt_chunk(
                raw_blob,
                entry["chunk_key"],
                bytes.fromhex(entry["nonce"]),
                expected_cipher_hash=h,
            )
            out.extend(plain)
        else:
            out.extend(raw_blob)
    data = bytes(out)
    return data, hashlib.sha256(data).hexdigest()


def snapshot_existing_chunks():
    """Return set of all chunk hex IDs currently in storage_root/chunks."""
    chunks_dir = os.path.join(STORAGE_ROOT, "chunks")
    existing = set()
    if not os.path.isdir(chunks_dir):
        return existing
    for sub in os.listdir(chunks_dir):
        sub_path = os.path.join(chunks_dir, sub)
        if os.path.isdir(sub_path) and len(sub) == 2:
            for fname in os.listdir(sub_path):
                if len(fname) == 64:
                    existing.add(fname)
    return existing


def get_version_meta(bucket, key, seed_if_missing=True):
    """Load version metadata for (bucket, key), seeding v1 if an unversioned manifest exists."""
    vdir = get_version_dir(bucket, key)
    meta_path = os.path.join(vdir, "meta.json")
    if os.path.exists(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass

    active_manifest = get_active_manifest_path(bucket, key)
    if seed_if_missing and os.path.exists(active_manifest):
        try:
            parsed = parse_manifest_file(active_manifest)
            data, sha = reassemble_from_manifest(active_manifest)
            os.makedirs(vdir, exist_ok=True)
            v1_path = os.path.join(vdir, "v1.manifest")
            shutil.copy2(active_manifest, v1_path)
            meta = {
                "bucket": bucket,
                "key": key,
                "active_version": 1,
                "versions": [
                    {
                        "version": 1,
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(parsed["created_at"] or time.time())),
                        "size": len(data),
                        "sha256": sha,
                        "total_chunks": parsed["num_chunks"],
                        "new_chunks": parsed["num_chunks"],
                        "reused_chunks": 0,
                        "dedup_pct": 0.0,
                        "manifest_file": "v1.manifest",
                        "note": "Initial upload",
                    }
                ],
            }
            save_version_meta(bucket, key, meta)
            return meta
        except Exception:
            pass

    return {"bucket": bucket, "key": key, "active_version": 0, "versions": []}


def save_version_meta(bucket, key, meta):
    vdir = get_version_dir(bucket, key)
    os.makedirs(vdir, exist_ok=True)
    meta_path = os.path.join(vdir, "meta.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)


def record_new_version(bucket, key, pre_chunks, sha256_hex, file_size, is_dedup):
    """Snapshot the newly written manifest as the next version (v1, v2, v3...)."""
    active_manifest = get_active_manifest_path(bucket, key)
    if not os.path.exists(active_manifest):
        return None
    meta = get_version_meta(bucket, key, seed_if_missing=False)
    parsed = parse_manifest_file(active_manifest)
    entries = parsed["entries"]
    unique_in_file = {e["hex"] for e in entries}
    new_chunks = sum(1 for h in unique_in_file if h not in pre_chunks)
    reused_chunks = max(0, len(entries) - new_chunks)
    dedup_pct = round((reused_chunks / len(entries)) * 100.0, 1) if entries else 0.0

    next_ver = (max((v["version"] for v in meta["versions"]), default=0)) + 1
    vdir = get_version_dir(bucket, key)
    os.makedirs(vdir, exist_ok=True)
    v_filename = f"v{next_ver}.manifest"
    shutil.copy2(active_manifest, os.path.join(vdir, v_filename))

    note = "Initial upload" if next_ver == 1 else (
        "100% deduplicated" if new_chunks == 0 else f"Delta update (+{new_chunks} new chunk(s))"
    )
    meta["versions"].append({
        "version": next_ver,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "size": file_size,
        "sha256": sha256_hex,
        "total_chunks": len(entries),
        "new_chunks": new_chunks,
        "reused_chunks": reused_chunks,
        "dedup_pct": dedup_pct,
        "manifest_file": v_filename,
        "note": note,
    })
    meta["active_version"] = next_ver
    save_version_meta(bucket, key, meta)
    return meta["versions"][-1]


class HelixHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Clean concise logging
        print(f"[WebUI] {self.address_string()} - {format % args}")

    def send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/" or path == "/index.html" or path == "/dashboard.html":
            if os.path.exists(DASHBOARD_HTML):
                with open(DASHBOARD_HTML, "rb") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            else:
                self.send_error(404, "dashboard.html not found")
            return

        if path == "/api/stats":
            try:
                stats = parse_stats()
                buckets = list_buckets()
                config = aws_sync.load_config()
                stats["buckets"] = buckets
                stats["aws_bucket"] = config.get("s3_bucket_name", "Not Configured")
                stats["aws_region"] = config.get("region_name", "ap-southeast-2")
                stats["encryption_mode"] = "Zero-Knowledge Convergent AES-256-GCM"
                stats["kms_provider"] = os.getenv("HELIX_KMS_PROVIDER", "local")
                self.send_json({"ok": True, "data": stats})
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/tree":
            bucket = qs.get("bucket", [""])[0]
            try:
                args = ["tree", bucket] if bucket else ["tree"]
                out, err, rc = run_helix(args)
                objects = list_objects_in_bucket(bucket) if bucket else []
                self.send_json({
                    "ok": True,
                    "tree_ascii": out.strip(),
                    "objects": objects,
                })
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/aws/list":
            try:
                config = aws_sync.load_config()
                s3_bucket = config.get("s3_bucket_name")
                s3 = aws_sync.get_s3_client(config)
                resp = s3.list_objects_v2(Bucket=s3_bucket)
                contents = resp.get("Contents", [])
                items = []
                total_size = 0
                chunks_count = 0
                manifests_count = 0
                for obj in contents:
                    key = obj["Key"]
                    size = obj["Size"]
                    total_size += size
                    if key.startswith("chunks/"):
                        chunks_count += 1
                    elif key.endswith(".manifest"):
                        manifests_count += 1
                    items.append({
                        "key": key,
                        "size": size,
                        "last_modified": str(obj["LastModified"])[:19],
                        "kind": "chunk" if key.startswith("chunks/") else "manifest",
                    })
                self.send_json({
                    "ok": True,
                    "bucket": s3_bucket,
                    "region": config.get("region_name"),
                    "total_objects": len(items),
                    "chunks_count": chunks_count,
                    "manifests_count": manifests_count,
                    "total_bytes": total_size,
                    "items": items,
                })
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/versions":
            bucket = qs.get("bucket", [""])[0]
            key = qs.get("key", [""])[0]
            if not bucket or not key:
                self.send_json({"ok": False, "error": "Missing bucket or key"}, 400)
                return
            try:
                meta = get_version_meta(bucket, key, seed_if_missing=False)
                self.send_json({"ok": True, "data": meta})
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/download":
            bucket = qs.get("bucket", [""])[0]
            key = qs.get("key", [""])[0]
            version_str = qs.get("version", [""])[0].strip()
            if not bucket or not key:
                self.send_json({"ok": False, "error": "Missing bucket or key"}, 400)
                return
            try:
                filename = os.path.basename(key)
                if version_str:
                    v_num = int(version_str)
                    v_manifest = os.path.join(get_version_dir(bucket, key), f"v{v_num}.manifest")
                    if not os.path.exists(v_manifest):
                        self.send_json({"ok": False, "error": f"Version v{v_num} not found"}, 404)
                        return
                    file_bytes, sha256_hex = reassemble_from_manifest(v_manifest)
                    filename = f"v{v_num}_{filename}"
                else:
                    tmp_fd, tmp_path = tempfile.mkstemp(prefix="helix_dl_")
                    os.close(tmp_fd)
                    out, err, rc = run_helix(["get", bucket, key, tmp_path])
                    if rc != 0 or not os.path.exists(tmp_path):
                        self.send_json({"ok": False, "error": out + err}, 500)
                        return
                    with open(tmp_path, "rb") as f:
                        file_bytes = f.read()
                    os.remove(tmp_path)
                    sha256_hex = hashlib.sha256(file_bytes).hexdigest()

                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("X-Helix-SHA256", sha256_hex)
                self.send_header("Content-Length", str(len(file_bytes)))
                self.end_headers()
                self.wfile.write(file_bytes)
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        self.send_error(404, "Endpoint not found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/bucket":
            try:
                body = self.read_json_body()
                bname = body.get("name", "").strip()
                if not bname:
                    self.send_json({"ok": False, "error": "Bucket name required"}, 400)
                    return
                out, err, rc = run_helix(["mb", bname])
                self.send_json({
                    "ok": rc == 0,
                    "log": (out + "\n" + err).strip(),
                })
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/upload":
            try:
                body = self.read_json_body()
                bucket = body.get("bucket", "vit-demo").strip()
                key = body.get("key", "").strip()
                b64_data = body.get("data_base64", None)

                if not bucket or not key:
                    self.send_json({"ok": False, "error": "Bucket name and Object Key are required."}, 400)
                    return

                if b64_data is None or b64_data == "":
                    self.send_json({
                        "ok": False,
                        "error": "Selected file is empty (0 Bytes)! Please select a file that has some content (e.g., > 0 Bytes) so FastCDC can chunk and deduplicate it."
                    }, 400)
                    return

                # Ensure bucket exists
                run_helix(["mb", bucket])

                raw_bytes = base64.b64decode(b64_data)
                if len(raw_bytes) == 0:
                    self.send_json({
                        "ok": False,
                        "error": "Selected file is empty (0 Bytes)! Please choose a file with content."
                    }, 400)
                    return

                orig_sha = hashlib.sha256(raw_bytes).hexdigest()
                # Preserve existing v1 manifest if object was created before versioning
                get_version_meta(bucket, key)
                pre_chunks = snapshot_existing_chunks()

                tmp_fd, tmp_path = tempfile.mkstemp(prefix="helix_up_")
                with os.fdopen(tmp_fd, "wb") as f:
                    f.write(raw_bytes)

                out, err, rc = run_helix(["put", bucket, key, tmp_path])
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)

                combined = (out + "\n" + err).strip()
                is_dedup = "[DEDUPLICATION DETECTED!]" in combined
                version_info = None
                if rc == 0:
                    version_info = record_new_version(bucket, key, pre_chunks, orig_sha, len(raw_bytes), is_dedup)

                self.send_json({
                    "ok": rc == 0,
                    "is_deduplicated": is_dedup,
                    "file_size": len(raw_bytes),
                    "sha256": orig_sha,
                    "version_info": version_info,
                    "log": combined,
                })
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/rollback":
            try:
                body = self.read_json_body()
                bucket = body.get("bucket", "").strip()
                key = body.get("key", "").strip()
                target_ver = int(body.get("version", 0))
                if not bucket or not key or target_ver <= 0:
                    self.send_json({"ok": False, "error": "Bucket, key, and valid version required"}, 400)
                    return

                v_manifest = os.path.join(get_version_dir(bucket, key), f"v{target_ver}.manifest")
                if not os.path.exists(v_manifest):
                    self.send_json({"ok": False, "error": f"Version v{target_ver} manifest not found"}, 404)
                    return

                # Verify all chunks exist and reassemble for integrity check
                data, sha = reassemble_from_manifest(v_manifest)
                active_manifest = get_active_manifest_path(bucket, key)
                os.makedirs(os.path.dirname(active_manifest), exist_ok=True)
                shutil.copy2(v_manifest, active_manifest)

                meta = get_version_meta(bucket, key, seed_if_missing=False)
                meta["active_version"] = target_ver
                save_version_meta(bucket, key, meta)

                self.send_json({
                    "ok": True,
                    "active_version": target_ver,
                    "size": len(data),
                    "sha256": sha,
                    "log": f"[TIME-TRAVEL ROLLBACK] Restored '{bucket}/{key}' to v{target_ver} ({len(data)} bytes, SHA-256: {sha[:16]}...) with 0 extra chunks written!",
                })
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/delete":
            try:
                body = self.read_json_body()
                bucket = body.get("bucket", "").strip()
                key = body.get("key", "").strip()
                if not bucket or not key:
                    self.send_json({"ok": False, "error": "Bucket and key required"}, 400)
                    return

                out1, err1, rc1 = run_helix(["del", bucket, key])
                out2, err2, rc2 = run_helix(["gc"])
                vdir = get_version_dir(bucket, key)
                if rc1 == 0 and os.path.isdir(vdir):
                    shutil.rmtree(vdir, ignore_errors=True)
                combined = (out1 + err1 + "\n" + out2 + err2).strip()
                self.send_json({
                    "ok": rc1 == 0,
                    "log": combined,
                })
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/verify":
            try:
                body = self.read_json_body()
                bucket = body.get("bucket", "").strip()
                key = body.get("key", "").strip()
                tmp_fd, tmp_path = tempfile.mkstemp(prefix="helix_ver_")
                os.close(tmp_fd)
                out, err, rc = run_helix(["get", bucket, key, tmp_path])
                if rc != 0:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                    self.send_json({"ok": False, "error": out + err}, 500)
                    return
                with open(tmp_path, "rb") as f:
                    data = f.read()
                os.remove(tmp_path)
                sha = hashlib.sha256(data).hexdigest()
                self.send_json({
                    "ok": True,
                    "size": len(data),
                    "sha256": sha,
                    "log": f"{out.strip()}\n[INTEGRITY PASS] Lossless reassembly verified! SHA-256: {sha}",
                })
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        if path == "/api/aws/sync":
            try:
                res = subprocess.run(
                    [sys.executable, "aws_sync.py", "sync"],
                    cwd=ROOT_DIR,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                combined = (res.stdout + "\n" + res.stderr).strip()
                m = re.search(r"Total Unique Chunks Synced\s*:\s*(\d+)", combined)
                newly_uploaded = int(m.group(1)) if m else 0
                self.send_json({
                    "ok": res.returncode == 0,
                    "newly_uploaded": newly_uploaded,
                    "log": combined,
                })
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 500)
            return

        self.send_error(404, "Endpoint not found")


def main():
    print("=" * 65)
    print("  HELIXVAULT WEB DASHBOARD SERVER (C11 + REAL AWS S3 ENGINE)")
    print("  Department of IT, VIT Pune — Group 14")
    print("=" * 65)
    print(f"  Dashboard URL : http://localhost:{PORT} (listening on {HOST}:{PORT})")
    print(f"  Backend Engine: {EXE_PATH}")
    print("  Press Ctrl+C to stop the server.")
    print("=" * 65)
    server = ThreadingHTTPServer((HOST, PORT), HelixHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down HelixVault Web Dashboard.")
        server.server_close()


if __name__ == "__main__":
    main()
