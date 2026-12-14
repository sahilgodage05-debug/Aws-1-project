/**
 * crypto.h — Zero-Knowledge Convergent Encryption & Envelope Protection
 *
 * Implements FIPS-197 AES-256, NIST SP 800-38D AES-256-GCM, RFC 2104
 * HMAC-SHA256, and HelixVault's convergent chunk encryption + master-key
 * manifest envelope layer.
 *
 * Data Plane (Chunk-Level Convergent Encryption):
 *   1. chunk_key   = SHA-256(plaintext_chunk)
 *   2. nonce       = HMAC-SHA256(chunk_key, "helixvault-gcm-nonce")[:12]
 *   3. cipher_blob = AES-256-GCM-Encrypt(chunk_key, nonce, plaintext_chunk)
 *                    -> ciphertext || 16-byte auth_tag
 *   4. cipher_hash = SHA-256(cipher_blob)   (storage address & dedup key)
 *
 * Control Plane (Manifest Envelope):
 *   - Serialized manifest is encrypted with AES-256-GCM using a fresh CSPRNG
 *     nonce and a tenant/organization master key (local AES-256-GCM key by
 *     default, or pluggable AWS KMS envelope encryption via env config).
 */

#ifndef HELIX_CRYPTO_H
#define HELIX_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "sha256.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Constants
 * ---------------------------------------------------------------------- */

#define HELIX_AES_KEY_SIZE      32  /**< 256-bit AES key (bytes). */
#define HELIX_GCM_NONCE_SIZE    12  /**< 96-bit GCM nonce/IV (bytes). */
#define HELIX_GCM_TAG_SIZE      16  /**< 128-bit GCM auth tag (bytes). */

#define HELIX_NONCE_DOMAIN      "helixvault-gcm-nonce"
#define HELIX_NONCE_DOMAIN_LEN  20

/** Envelope provider IDs stored in encrypted manifest headers. */
#define HELIX_PROVIDER_LOCAL    1U
#define HELIX_PROVIDER_AWS_KMS  2U

/** Envelope binary magic ("HLXE" little-endian). */
#define HELIX_ENVELOPE_MAGIC    0x45584C48U
#define HELIX_ENVELOPE_VERSION  2U

/* -------------------------------------------------------------------------
 * Master Key Provider Context
 * ---------------------------------------------------------------------- */

typedef struct HelixMasterKeyCtx {
    uint8_t provider_id;                  /**< HELIX_PROVIDER_LOCAL or HELIX_PROVIDER_AWS_KMS. */
    bool    initialized;                  /**< True once key/provider is ready. */
    uint8_t master_key[HELIX_AES_KEY_SIZE]; /**< 256-bit local master key. */
    char    kms_key_id[256];              /**< AWS KMS Key ID / Alias / ARN. */
    char    kms_helper[512];              /**< KMS helper command override. */
    char    store_root[1024];             /**< Store root for default local key file. */
} HelixMasterKeyCtx;

/* -------------------------------------------------------------------------
 * Low-level Primitives
 * ---------------------------------------------------------------------- */

/** Fill buffer with cryptographically secure random bytes. Returns 0 on success. */
int helix_random_bytes(uint8_t *buf, size_t len);

/** Securely zero memory to avoid compiler dead-store elimination. */
void helix_secure_zero(void *ptr, size_t len);

/** Encode raw bytes as lowercase hex (out must hold len*2 + 1 bytes). */
void helix_bytes_to_hex(const uint8_t *in, size_t len, char *out);

/** Decode lowercase/uppercase hex string into raw bytes. Returns 0 on success. */
int helix_hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len);

/** RFC 2104 HMAC-SHA256. */
void helix_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       uint8_t out[SHA256_DIGEST_SIZE]);

/**
 * NIST SP 800-38D AES-256-GCM authenticated encryption.
 * Writes `pt_len` bytes to `ct` (may alias `pt`) and 16 bytes to `tag`.
 * Returns 0 on success, negative on invalid arguments.
 */
int helix_aes256_gcm_encrypt(const uint8_t key[HELIX_AES_KEY_SIZE],
                             const uint8_t nonce[HELIX_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *ct,
                             uint8_t tag[HELIX_GCM_TAG_SIZE]);

/**
 * NIST SP 800-38D AES-256-GCM authenticated decryption.
 * Verifies `tag` in constant time before returning 0.
 * On authentication failure, zeroes `pt` and returns -1.
 */
int helix_aes256_gcm_decrypt(const uint8_t key[HELIX_AES_KEY_SIZE],
                             const uint8_t nonce[HELIX_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct, size_t ct_len,
                             const uint8_t tag[HELIX_GCM_TAG_SIZE],
                             uint8_t *pt);

/* -------------------------------------------------------------------------
 * Convergent Chunk Encryption (Data Plane)
 * ---------------------------------------------------------------------- */

/**
 * Derive convergent chunk_key = SHA256(pt) and deterministic
 * nonce = HMAC-SHA256(chunk_key, "helixvault-gcm-nonce")[:12].
 */
void helix_convergent_derive(const uint8_t *pt, size_t pt_len,
                             uint8_t chunk_key_out[HELIX_AES_KEY_SIZE],
                             uint8_t nonce_out[HELIX_GCM_NONCE_SIZE]);

/**
 * Encrypt one plaintext chunk convergently:
 *   - Allocates/writes ciphertext + 16-byte tag into `ct_with_tag_out`
 *     (caller must provide buffer of at least `pt_len + HELIX_GCM_TAG_SIZE` bytes).
 *   - Outputs `ct_len_out = pt_len + 16`, `chunk_key_hex_out`, `nonce_out`,
 *     and `cipher_hash_hex_out = SHA256(ciphertext || tag)`.
 */
int helix_convergent_encrypt_chunk(const uint8_t *pt, size_t pt_len,
                                   uint8_t *ct_with_tag_out, size_t *ct_len_out,
                                   char chunk_key_hex_out[SHA256_HEX_SIZE],
                                   uint8_t nonce_out[HELIX_GCM_NONCE_SIZE],
                                   char cipher_hash_hex_out[SHA256_HEX_SIZE]);

/**
 * Decrypt and authenticate one encrypted chunk (`ciphertext || 16-byte tag`):
 *   - If `expected_cipher_hash` is non-NULL, verifies SHA256(ct_with_tag) matches.
 *   - Decrypts and verifies AES-256-GCM tag using `chunk_key_hex` and `nonce`.
 *   - Verifies SHA256(plaintext) == chunk_key.
 *   - Caller provides `pt_out` of at least `ct_len - HELIX_GCM_TAG_SIZE` bytes.
 */
int helix_convergent_decrypt_chunk(const uint8_t *ct_with_tag, size_t ct_len,
                                   const char *chunk_key_hex,
                                   const uint8_t nonce[HELIX_GCM_NONCE_SIZE],
                                   const char *expected_cipher_hash,
                                   uint8_t *pt_out, size_t *pt_len_out);

/* -------------------------------------------------------------------------
 * Master Key & Manifest Envelope Protection (Control Plane)
 * ---------------------------------------------------------------------- */

/**
 * Initialize master key context from environment variables or store_root:
 *   - HELIX_KMS_PROVIDER=aws-kms (+ HELIX_KMS_KEY_ID) -> AWS KMS envelope mode
 *   - HELIX_MASTER_KEY (64 hex chars or base64 32 bytes) -> local key
 *   - HELIX_MASTER_KEY_FILE -> local key file
 *   - <store_root>/.helix_master.key -> auto-created 32-byte key on first run
 */
int helix_master_key_init(HelixMasterKeyCtx *ctx, const char *store_root);

/** Seal (encrypt + authenticate) arbitrary payload into an HLXE envelope buffer. */
int helix_seal_envelope(const HelixMasterKeyCtx *ctx,
                        const uint8_t *plaintext, size_t pt_len,
                        uint8_t **envelope_out, size_t *envelope_len_out);

/** Open (authenticate + decrypt) an HLXE envelope buffer back to plaintext. */
int helix_open_envelope(const HelixMasterKeyCtx *ctx,
                        const uint8_t *envelope, size_t envelope_len,
                        uint8_t **plaintext_out, size_t *pt_len_out);

/** Built-in NIST/RFC crypto self-test. Returns 0 on pass, negative on fail. */
int helix_crypto_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* HELIX_CRYPTO_H */
