/**
 * manifest.h — Encrypted Object Manifest Layer
 *
 * A manifest is the "recipe" that describes a logical object (file) in terms
 * of an ordered sequence of encrypted chunk entries.  Each entry stores:
 *   - cipher_hash    : SHA-256(ciphertext || auth_tag) — storage lookup ID
 *   - chunk_key      : SHA-256(plaintext_chunk)        — 256-bit AES key
 *   - nonce          : HMAC-SHA256(chunk_key, domain)[:12] — 96-bit GCM IV
 *   - offset         : byte offset in original plaintext stream
 *   - plaintext_size : original chunk byte count
 *   - cipher_size    : encrypted chunk byte count (plaintext_size + 16)
 *
 * On-disk format (<store_root>/buckets/<bucket>/<object_key>.manifest):
 *   Sealed inside an HLXE AES-256-GCM encrypted envelope using the tenant or
 *   organization master key (local AES-256-GCM or AWS KMS envelope).
 */

#ifndef HELIX_MANIFEST_H
#define HELIX_MANIFEST_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include "sha256.h"
#include "crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Constants
 * ---------------------------------------------------------------------- */

/** Legacy v1 magic number ("HLXM" in ASCII). */
#define MANIFEST_MAGIC   0x4D584C48U

/** Current manifest schema version (v2 = encrypted JSON envelope). */
#define MANIFEST_VERSION 2U

/** Maximum length of the user-supplied content-type string (incl. '\0'). */
#define MANIFEST_CONTENT_TYPE_MAX 128

/** Maximum length of the original object key stored in the manifest. */
#define MANIFEST_KEY_MAX 512

/* -------------------------------------------------------------------------
 * In-Memory Manifest Structures
 * ---------------------------------------------------------------------- */

typedef struct ManifestHeader {
    uint32_t magic;
    uint32_t version;
    uint64_t object_size;     /**< Total uncompressed plaintext size in bytes. */
    uint64_t num_chunks;      /**< Number of ManifestEntry records. */
    int64_t  created_at;      /**< Unix timestamp (seconds) of upload. */
    int64_t  modified_at;     /**< Unix timestamp of last modification. */
    uint32_t crc32_entries;   /**< CRC-32 of the entry array (integrity check). */
    char     key[MANIFEST_KEY_MAX]; /**< Null-terminated object key. */
    char     content_type[MANIFEST_CONTENT_TYPE_MAX]; /**< MIME type string. */
} ManifestHeader;

/**
 * ManifestEntry — describes one convergently encrypted chunk.
 */
typedef struct ManifestEntry {
    char     cipher_hash[SHA256_HEX_SIZE]; /**< Encrypted chunk lookup key (hex SHA-256). */
    char     chunk_key[SHA256_HEX_SIZE];   /**< Plaintext chunk key (hex SHA-256). */
    uint8_t  nonce[HELIX_GCM_NONCE_SIZE];  /**< 12-byte deterministic GCM nonce. */
    uint64_t offset;                       /**< Byte offset in original plaintext stream. */
    uint32_t plaintext_size;               /**< Plaintext chunk size in bytes. */
    uint32_t cipher_size;                  /**< Encrypted chunk size (plaintext_size + 16). */
} ManifestEntry;

/**
 * Manifest — fully decoded in-memory representation of a manifest file.
 */
typedef struct Manifest {
    ManifestHeader  header;     /**< Decoded header metadata. */
    ManifestEntry  *entries;    /**< Heap-allocated array of chunk entries. */
    size_t          capacity;   /**< Allocated capacity of `entries`. */
} Manifest;

/* -------------------------------------------------------------------------
 * API
 * ---------------------------------------------------------------------- */

Manifest *manifest_create(const char *key, const char *content_type);

/**
 * manifest_add_chunk — append an encrypted chunk entry to the manifest.
 *
 * Automatically updates `object_size` (sum of `plaintext_size`).
 */
int manifest_add_chunk(Manifest *m,
                       const char *cipher_hash,
                       const char *chunk_key_hex,
                       const uint8_t nonce[HELIX_GCM_NONCE_SIZE],
                       uint64_t offset,
                       uint32_t plaintext_size,
                       uint32_t cipher_size);

/**
 * manifest_write_enc — serialize manifest to JSON, encrypt with `mk`,
 * and atomically write the HLXE envelope to `path`.
 */
int manifest_write_enc(const Manifest *m,
                       const char *path,
                       const HelixMasterKeyCtx *mk);

/**
 * manifest_read_enc — read HLXE envelope from `path`, decrypt & authenticate
 * with `mk`, and parse the manifest JSON.
 */
Manifest *manifest_read_enc(const char *path, const HelixMasterKeyCtx *mk);

/** Convenience wrappers using environment-configured master key. */
int manifest_write(const Manifest *m, const char *path);
Manifest *manifest_read(const char *path);

/** Free all resources owned by a Manifest (securely wipes chunk keys). */
void manifest_free(Manifest *m);

/** Dump a human-readable summary to stdout (without printing raw chunk keys). */
void manifest_print(const Manifest *m);

/** Compute CRC-32 (ISO 3309 / Ethernet polynomial). */
uint32_t crc32_compute(const void *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* HELIX_MANIFEST_H */
