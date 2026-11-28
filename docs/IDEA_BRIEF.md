# Idea Brief — HelixVault Bharat
**Techfest, IIT Bombay × AWS — Campus to Cloud Hackathon 2026**

- **Live Prototype URL:** `http://16.179.191.81:8080`
- **GitHub Repository:** `https://github.com/sahilgodage05-debug/Aws-1-project`

---

## 1. The Real-World Problem (Bharat Focus)
Across India's Tier-2/3 colleges, Gram Panchayats, municipal offices, and public clinics, thousands of documents—scanned land records, student assignments, scholarship forms, and patient reports—are uploaded daily. Many of these files are **exact duplicates** or **minor revisions** of existing documents.

On slow or metered internet connections, uploading entire files repeatedly wastes **50–60% of network bandwidth**, slows down everyday operations, and inflates cloud storage bills.

## 2. Target Users
- **Gram Panchayats & Local Offices:** Digitizing and archiving land records, certificates, and citizen forms over rural broadband.
- **Tier-2/3 Colleges & Universities:** Storing student submissions, lab reports, and institutional archives.
- **Public Clinics & Primary Health Centres:** Backing up patient diagnostics and recurring reports reliably.

## 3. Proposed Solution: HelixVault Bharat
HelixVault Bharat is a **low-bandwidth, zero-waste deduplicating cloud vault** powered by a pure **C11 storage engine** and deployed on **AWS**:
1. **Edge/Node Deduplication (FastCDC + SHA-256):** Splits files into content-defined variable chunks (2–64 KiB). Even if a document is edited in the middle, unchanged blocks keep their exact SHA-256 hash.
2. **Unique-Only Cloud Sync:** Only brand-new unique chunks and lightweight binary manifests are uploaded to **Amazon S3**, eliminating redundant data transfer.
3. **Live Cost & Bandwidth Meter (₹ INR):** Displays real-time storage saved, deduplication ratio, and estimated AWS S3 + data transfer savings in Indian Rupees (`₹`).

## 4. Measurable Impact
- **51.15% Verified Bandwidth & Storage Reduction** in multi-bucket benchmarks (`2.67 MiB` logical → `1.30 MiB` physical).
- **100% Lossless Recovery** verified via byte-for-byte SHA-256 checksums.
- **2× Faster Effective Uploads** on constrained networks when uploading revised or duplicate documents.
