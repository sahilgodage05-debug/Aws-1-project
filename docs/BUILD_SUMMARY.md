# Build Summary — HelixVault Bharat
**Techfest, IIT Bombay × AWS — Campus to Cloud Hackathon 2026**

- **Live Prototype URL:** `http://16.179.191.81:8080`
- **GitHub Repository:** `https://github.com/sahilgodage05-debug/Aws-1-project`

---

## 1. System Architecture
HelixVault Bharat combines a high-performance **C11 deduplication engine**, a **Python Web Dashboard**, and **4 AWS Services**:

```text
Browser UI (dashboard.html)
       │ HTTP (:8080)
       ▼
Web Bridge (web_ui.py on AWS EC2)
       ├──► C11 Engine (helixvault) ──► FastCDC + SHA-256 + Trie + WAL + RefCount GC
       └──► AWS Sync (aws_sync.py)  ──► Amazon S3 (Unique Chunks) + CloudWatch Metrics
```

## 2. AWS Services Used & Why
| AWS Service | Role in HelixVault Bharat | Why Chosen |
|---|---|---|
| **Amazon EC2** (`Ubuntu 26.04`, `t3.micro`) | Hosts compiled C11 `helixvault` binary and `web_ui.py` dashboard (`0.0.0.0:8080`) | Low-latency execution of native C11 FastCDC engine with 24/7 public URL |
| **AWS IAM Role** (`HelixVault-EC2-Role`) | Grants EC2 keyless access to S3 and CloudWatch | Eliminates hardcoded AWS access/secret keys on the server |
| **Amazon S3** (`sahil-vit-group14-storage`) | Stores only unique deduplicated chunks (`chunks/xx/...`) and manifests (`buckets/...`) | Durable object storage with 50–60% lower storage & ingress volume |
| **Amazon CloudWatch** (`HelixVault/BharatStorage`) | Tracks `UniqueChunksUploaded`, `PhysicalPoolBytes`, and `LogicalManifestsSynced` | Real-time observability of deduplication efficiency and cloud savings |

## 3. Core Data Structures & Algorithms (C11)
- **FastCDC (Gear Fingerprinting):** 64-byte sliding window for content-defined chunk boundaries (`2 KiB – 64 KiB`).
- **SHA-256 (FIPS 180-4):** Content-addressable chunk naming and lossless integrity verification.
- **Open-Addressing Hash Table:** FNV-1a 64-bit hashing with linear probing and tombstones (75% load factor rehash).
- **N-ary Directory Tree (Trie):** First-Child / Next-Sibling structure for S3-style folder hierarchies.
- **Write-Ahead Log (WAL) + RefCount GC:** CRC-32 validated `refcounts.wal` for crash recovery and automatic orphan chunk eviction.

## 4. Verification Summary
- **Unit & Integration Self-Test (`./helixvault selftest`):** SHA-256 RFC 4634 vectors, 224-chunk CDC, and PUT/GET/DEL lifecycle passed.
- **Full-Scale Benchmark (`full_scale_test.py`):** 51.15% deduplication ratio, 100% lossless SHA-256 restoration, and 147 objects synced to live AWS S3.
