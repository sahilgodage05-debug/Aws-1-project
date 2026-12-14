/**
 * crypto.c — AES-256-GCM, HMAC-SHA256, Convergent Encryption & KMS Envelope
 *
 * Self-contained C11 implementation (FIPS-197 AES-256 + NIST SP 800-38D GCM
 * + RFC 2104 HMAC-SHA256) with zero external library dependencies.
 */

#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  define POPEN_FN  _popen
#  define PCLOSE_FN _pclose
#else
#  include <unistd.h>
#  define POPEN_FN  popen
#  define PCLOSE_FN pclose
#endif

/* -------------------------------------------------------------------------
 * Utility Helpers
 * ---------------------------------------------------------------------- */

void helix_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff != 0 ? -1 : 0;
}

static inline void le16_store(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline uint16_t le16_load(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline void le32_store(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline uint32_t le32_load(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void be64_store(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8); p[7] = (uint8_t)(v);
}

void helix_bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char HEXCHARS[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2 + 0] = HEXCHARS[in[i] >> 4];
        out[i * 2 + 1] = HEXCHARS[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int helix_hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len) {
    if (!hex || !out) return -1;
    size_t slen = strlen(hex);
    if (slen != expected_len * 2) return -1;
    for (size_t i = 0; i < expected_len; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int b64_char_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

static int base64_decode(const char *src, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!src || !out || !out_len) return -1;
    size_t len = strlen(src);
    while (len > 0 && (src[len - 1] == '\n' || src[len - 1] == '\r' || src[len - 1] == ' '))
        len--;

    size_t idx = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        char c = src[i];
        if (c == '=') break;
        int v = b64_char_val(c);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (idx >= out_cap) return -1;
            out[idx++] = (uint8_t)((acc >> bits) & 0xFFU);
        }
    }
    *out_len = idx;
    return 0;
}

int helix_random_bytes(uint8_t *buf, size_t len) {
    if (!buf) return -1;
    if (len == 0) return 0;

#ifdef _WIN32
    typedef LONG (WINAPI *BCryptGenRandomFn)(PVOID, PUCHAR, ULONG, ULONG);
    HMODULE hBcrypt = LoadLibraryA("bcrypt.dll");
    if (hBcrypt) {
        BCryptGenRandomFn fn = (BCryptGenRandomFn)GetProcAddress(hBcrypt, "BCryptGenRandom");
        if (fn) {
            /* BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002 */
            LONG status = fn(NULL, (PUCHAR)buf, (ULONG)len, 0x00000002UL);
            FreeLibrary(hBcrypt);
            if (status == 0) return 0;
        } else {
            FreeLibrary(hBcrypt);
        }
    }
    return -1;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t total = 0;
    while (total < len) {
        size_t n = fread(buf + total, 1, len - total, f);
        if (n == 0) {
            fclose(f);
            return -1;
        }
        total += n;
    }
    fclose(f);
    return 0;
#endif
}

/* -------------------------------------------------------------------------
 * HMAC-SHA256 (RFC 2104)
 * ---------------------------------------------------------------------- */

void helix_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       uint8_t out[SHA256_DIGEST_SIZE]) {
    uint8_t k_pad[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_digest[SHA256_DIGEST_SIZE];

    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > 64) {
        sha256_hash(key, key_len, k_pad);
    } else if (key_len > 0 && key) {
        memcpy(k_pad, key, key_len);
    }

    for (size_t i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5CU);
    }

    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, sizeof(ipad));
    if (data && data_len > 0)
        sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, inner_digest);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, sizeof(opad));
    sha256_update(&ctx, inner_digest, sizeof(inner_digest));
    sha256_final(&ctx, out);

    helix_secure_zero(k_pad, sizeof(k_pad));
    helix_secure_zero(ipad, sizeof(ipad));
    helix_secure_zero(opad, sizeof(opad));
    helix_secure_zero(inner_digest, sizeof(inner_digest));
}

/* -------------------------------------------------------------------------
 * FIPS-197 AES-256 Forward Block Cipher
 * ---------------------------------------------------------------------- */

static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t AES_RCON[8] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40
};

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1U) * 0x1BU));
}

typedef struct {
    uint8_t rk[15][16]; /* 14 rounds + initial whitening */
} Aes256Key;

static void aes256_key_expand(Aes256Key *ctx, const uint8_t key[32]) {
    uint32_t w[60];
    for (int i = 0; i < 8; i++) {
        w[i] = ((uint32_t)key[4 * i] << 24) |
               ((uint32_t)key[4 * i + 1] << 16) |
               ((uint32_t)key[4 * i + 2] << 8) |
               ((uint32_t)key[4 * i + 3]);
    }
    for (int i = 8; i < 60; i++) {
        uint32_t temp = w[i - 1];
        if (i % 8 == 0) {
            /* RotWord + SubWord + Rcon */
            temp = ((uint32_t)AES_SBOX[(temp >> 16) & 0xFFU] << 24) |
                   ((uint32_t)AES_SBOX[(temp >> 8)  & 0xFFU] << 16) |
                   ((uint32_t)AES_SBOX[temp         & 0xFFU] <<  8) |
                   ((uint32_t)AES_SBOX[(temp >> 24) & 0xFFU]);
            temp ^= ((uint32_t)AES_RCON[i / 8] << 24);
        } else if (i % 8 == 4) {
            /* SubWord */
            temp = ((uint32_t)AES_SBOX[(temp >> 24) & 0xFFU] << 24) |
                   ((uint32_t)AES_SBOX[(temp >> 16) & 0xFFU] << 16) |
                   ((uint32_t)AES_SBOX[(temp >> 8)  & 0xFFU] <<  8) |
                   ((uint32_t)AES_SBOX[temp         & 0xFFU]);
        }
        w[i] = w[i - 8] ^ temp;
    }

    for (int r = 0; r < 15; r++) {
        for (int c = 0; c < 4; c++) {
            uint32_t word = w[r * 4 + c];
            ctx->rk[r][c * 4 + 0] = (uint8_t)(word >> 24);
            ctx->rk[r][c * 4 + 1] = (uint8_t)(word >> 16);
            ctx->rk[r][c * 4 + 2] = (uint8_t)(word >> 8);
            ctx->rk[r][c * 4 + 3] = (uint8_t)(word);
        }
    }
    helix_secure_zero(w, sizeof(w));
}

static void aes256_encrypt_block(const Aes256Key *ctx,
                                 const uint8_t in[16],
                                 uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++)
        s[i] = (uint8_t)(in[i] ^ ctx->rk[0][i]);

    for (int round = 1; round <= 14; round++) {
        /* SubBytes */
        for (int i = 0; i < 16; i++)
            s[i] = AES_SBOX[s[i]];

        /* ShiftRows (column-major state s[row + 4*col]) */
        uint8_t t;
        /* Row 1: shift left 1 */
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        /* Row 2: shift left 2 */
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        /* Row 3: shift left 3 (right 1) */
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        /* MixColumns (skipped on final round 14) */
        if (round < 14) {
            for (int c = 0; c < 4; c++) {
                int idx = c * 4;
                uint8_t a0 = s[idx + 0], a1 = s[idx + 1];
                uint8_t a2 = s[idx + 2], a3 = s[idx + 3];
                uint8_t u  = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                s[idx + 0] = (uint8_t)(a0 ^ u ^ xtime((uint8_t)(a0 ^ a1)));
                s[idx + 1] = (uint8_t)(a1 ^ u ^ xtime((uint8_t)(a1 ^ a2)));
                s[idx + 2] = (uint8_t)(a2 ^ u ^ xtime((uint8_t)(a2 ^ a3)));
                s[idx + 3] = (uint8_t)(a3 ^ u ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }

        /* AddRoundKey */
        for (int i = 0; i < 16; i++)
            s[i] ^= ctx->rk[round][i];
    }

    memcpy(out, s, 16);
}

/* -------------------------------------------------------------------------
 * NIST SP 800-38D AES-256-GCM
 * ---------------------------------------------------------------------- */

static void gf128_mul(const uint8_t X[16], const uint8_t Y[16], uint8_t Z[16]) {
    uint8_t z[16];
    uint8_t v[16];
    memset(z, 0, 16);
    memcpy(v, X, 16);

    for (int i = 0; i < 16; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            uint8_t y_bit = (uint8_t)((Y[i] >> bit) & 1U);
            uint8_t mask  = (uint8_t)(-(int)y_bit);
            for (int j = 0; j < 16; j++)
                z[j] ^= (uint8_t)(v[j] & mask);

            uint8_t lsb      = (uint8_t)(v[15] & 1U);
            uint8_t lsb_mask = (uint8_t)(-(int)lsb);
            for (int j = 15; j > 0; j--)
                v[j] = (uint8_t)((v[j] >> 1) | ((v[j - 1] & 1U) << 7));
            v[0] >>= 1;
            v[0] ^= (uint8_t)(0xE1U & lsb_mask);
        }
    }
    memcpy(Z, z, 16);
}

static void ghash_update_block(const uint8_t H[16], uint8_t state[16], const uint8_t blk[16]) {
    uint8_t tmp[16];
    for (int i = 0; i < 16; i++)
        tmp[i] = (uint8_t)(state[i] ^ blk[i]);
    gf128_mul(tmp, H, state);
}

static void ghash_update_padded(const uint8_t H[16], uint8_t state[16],
                                const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off + 16 <= len) {
        ghash_update_block(H, state, data + off);
        off += 16;
    }
    if (off < len) {
        uint8_t last[16];
        memset(last, 0, sizeof(last));
        memcpy(last, data + off, len - off);
        ghash_update_block(H, state, last);
    }
}

static void gcm_inc32(uint8_t cb[16]) {
    uint32_t ctr = ((uint32_t)cb[12] << 24) |
                   ((uint32_t)cb[13] << 16) |
                   ((uint32_t)cb[14] <<  8) |
                   ((uint32_t)cb[15]);
    ctr++;
    cb[12] = (uint8_t)(ctr >> 24);
    cb[13] = (uint8_t)(ctr >> 16);
    cb[14] = (uint8_t)(ctr >>  8);
    cb[15] = (uint8_t)(ctr);
}

static void gcm_gctr(const Aes256Key *aes, const uint8_t icb[16],
                     const uint8_t *in, size_t len, uint8_t *out) {
    if (len == 0) return;
    uint8_t cb[16];
    uint8_t stream[16];
    memcpy(cb, icb, 16);

    size_t off = 0;
    while (off < len) {
        aes256_encrypt_block(aes, cb, stream);
        size_t chunk = (len - off < 16) ? (len - off) : 16;
        for (size_t i = 0; i < chunk; i++)
            out[off + i] = (uint8_t)(in[off + i] ^ stream[i]);
        gcm_inc32(cb);
        off += chunk;
    }
    helix_secure_zero(stream, sizeof(stream));
    helix_secure_zero(cb, sizeof(cb));
}

static void gcm_compute_tag(const Aes256Key *aes,
                            const uint8_t H[16],
                            const uint8_t J0[16],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ct, size_t ct_len,
                            uint8_t tag[16]) {
    uint8_t S[16];
    memset(S, 0, sizeof(S));

    if (aad && aad_len > 0)
        ghash_update_padded(H, S, aad, aad_len);
    if (ct && ct_len > 0)
        ghash_update_padded(H, S, ct, ct_len);

    uint8_t len_blk[16];
    be64_store(len_blk + 0, (uint64_t)aad_len * 8ULL);
    be64_store(len_blk + 8, (uint64_t)ct_len * 8ULL);
    ghash_update_block(H, S, len_blk);

    uint8_t ek_j0[16];
    aes256_encrypt_block(aes, J0, ek_j0);
    for (int i = 0; i < 16; i++)
        tag[i] = (uint8_t)(ek_j0[i] ^ S[i]);

    helix_secure_zero(ek_j0, sizeof(ek_j0));
    helix_secure_zero(S, sizeof(S));
}

int helix_aes256_gcm_encrypt(const uint8_t key[HELIX_AES_KEY_SIZE],
                             const uint8_t nonce[HELIX_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *ct,
                             uint8_t tag[HELIX_GCM_TAG_SIZE]) {
    if (!key || !nonce || !tag) return -1;
    if (pt_len > 0 && (!pt || !ct)) return -1;
    if (aad_len > 0 && !aad) return -1;

    Aes256Key aes;
    aes256_key_expand(&aes, key);

    uint8_t zeros[16];
    uint8_t H[16];
    memset(zeros, 0, sizeof(zeros));
    aes256_encrypt_block(&aes, zeros, H);

    uint8_t J0[16];
    memcpy(J0, nonce, 12);
    J0[12] = 0; J0[13] = 0; J0[14] = 0; J0[15] = 1;

    uint8_t icb[16];
    memcpy(icb, J0, 16);
    gcm_inc32(icb);

    gcm_gctr(&aes, icb, pt, pt_len, ct);
    gcm_compute_tag(&aes, H, J0, aad, aad_len, ct, pt_len, tag);

    helix_secure_zero(&aes, sizeof(aes));
    helix_secure_zero(H, sizeof(H));
    helix_secure_zero(J0, sizeof(J0));
    helix_secure_zero(icb, sizeof(icb));
    return 0;
}

int helix_aes256_gcm_decrypt(const uint8_t key[HELIX_AES_KEY_SIZE],
                             const uint8_t nonce[HELIX_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct, size_t ct_len,
                             const uint8_t tag[HELIX_GCM_TAG_SIZE],
                             uint8_t *pt) {
    if (!key || !nonce || !tag) return -1;
    if (ct_len > 0 && (!ct || !pt)) return -1;
    if (aad_len > 0 && !aad) return -1;

    Aes256Key aes;
    aes256_key_expand(&aes, key);

    uint8_t zeros[16];
    uint8_t H[16];
    memset(zeros, 0, sizeof(zeros));
    aes256_encrypt_block(&aes, zeros, H);

    uint8_t J0[16];
    memcpy(J0, nonce, 12);
    J0[12] = 0; J0[13] = 0; J0[14] = 0; J0[15] = 1;

    uint8_t expected_tag[16];
    gcm_compute_tag(&aes, H, J0, aad, aad_len, ct, ct_len, expected_tag);

    if (ct_memcmp(tag, expected_tag, 16) != 0) {
        if (pt && ct_len > 0) helix_secure_zero(pt, ct_len);
        helix_secure_zero(&aes, sizeof(aes));
        helix_secure_zero(H, sizeof(H));
        helix_secure_zero(J0, sizeof(J0));
        helix_secure_zero(expected_tag, sizeof(expected_tag));
        return -1;
    }

    uint8_t icb[16];
    memcpy(icb, J0, 16);
    gcm_inc32(icb);
    gcm_gctr(&aes, icb, ct, ct_len, pt);

    helix_secure_zero(&aes, sizeof(aes));
    helix_secure_zero(H, sizeof(H));
    helix_secure_zero(J0, sizeof(J0));
    helix_secure_zero(icb, sizeof(icb));
    helix_secure_zero(expected_tag, sizeof(expected_tag));
    return 0;
}

/* -------------------------------------------------------------------------
 * Chunk-Level Convergent Encryption (Data Plane)
 * ---------------------------------------------------------------------- */

void helix_convergent_derive(const uint8_t *pt, size_t pt_len,
                             uint8_t chunk_key_out[HELIX_AES_KEY_SIZE],
                             uint8_t nonce_out[HELIX_GCM_NONCE_SIZE]) {
    sha256_hash(pt ? pt : (const uint8_t *)"", pt_len, chunk_key_out);

    uint8_t hmac_out[SHA256_DIGEST_SIZE];
    helix_hmac_sha256(chunk_key_out, HELIX_AES_KEY_SIZE,
                      (const uint8_t *)HELIX_NONCE_DOMAIN, HELIX_NONCE_DOMAIN_LEN,
                      hmac_out);
    memcpy(nonce_out, hmac_out, HELIX_GCM_NONCE_SIZE);
    helix_secure_zero(hmac_out, sizeof(hmac_out));
}

int helix_convergent_encrypt_chunk(const uint8_t *pt, size_t pt_len,
                                   uint8_t *ct_with_tag_out, size_t *ct_len_out,
                                   char chunk_key_hex_out[SHA256_HEX_SIZE],
                                   uint8_t nonce_out[HELIX_GCM_NONCE_SIZE],
                                   char cipher_hash_hex_out[SHA256_HEX_SIZE]) {
    if (!ct_with_tag_out || !ct_len_out || !chunk_key_hex_out ||
        !nonce_out || !cipher_hash_hex_out)
        return -1;
    if (pt_len > 0 && !pt) return -1;

    uint8_t chunk_key[HELIX_AES_KEY_SIZE];
    helix_convergent_derive(pt, pt_len, chunk_key, nonce_out);

    uint8_t *ct_ptr  = ct_with_tag_out;
    uint8_t *tag_ptr = ct_with_tag_out + pt_len;

    if (helix_aes256_gcm_encrypt(chunk_key, nonce_out,
                                 NULL, 0,
                                 pt, pt_len,
                                 ct_ptr, tag_ptr) != 0) {
        helix_secure_zero(chunk_key, sizeof(chunk_key));
        return -1;
    }

    *ct_len_out = pt_len + HELIX_GCM_TAG_SIZE;

    /* Encode chunk_key hex for manifest storage. */
    sha256_hex(chunk_key, chunk_key_hex_out);
    helix_secure_zero(chunk_key, sizeof(chunk_key));

    /* Storage addressing: cipher_hash = SHA256(ciphertext || auth_tag). */
    uint8_t cipher_digest[SHA256_DIGEST_SIZE];
    sha256_hash(ct_with_tag_out, *ct_len_out, cipher_digest);
    sha256_hex(cipher_digest, cipher_hash_hex_out);

    return 0;
}

int helix_convergent_decrypt_chunk(const uint8_t *ct_with_tag, size_t ct_len,
                                   const char *chunk_key_hex,
                                   const uint8_t nonce[HELIX_GCM_NONCE_SIZE],
                                   const char *expected_cipher_hash,
                                   uint8_t *pt_out, size_t *pt_len_out) {
    if (!ct_with_tag || ct_len < HELIX_GCM_TAG_SIZE ||
        !chunk_key_hex || !nonce || !pt_len_out)
        return -1;

    size_t pt_len = ct_len - HELIX_GCM_TAG_SIZE;
    if (pt_len > 0 && !pt_out) return -1;

    /* 1. Verify ciphertext storage hash before decrypting. */
    if (expected_cipher_hash && expected_cipher_hash[0] != '\0') {
        uint8_t actual_digest[SHA256_DIGEST_SIZE];
        char    actual_hex[SHA256_HEX_SIZE];
        sha256_hash(ct_with_tag, ct_len, actual_digest);
        sha256_hex(actual_digest, actual_hex);
        if (strcmp(actual_hex, expected_cipher_hash) != 0) {
            fprintf(stderr, "[crypto] Ciphertext hash mismatch (expected %.16s..., got %.16s...)\n",
                    expected_cipher_hash, actual_hex);
            return -2;
        }
    }

    /* 2. Decode chunk_key. */
    uint8_t chunk_key[HELIX_AES_KEY_SIZE];
    if (helix_hex_to_bytes(chunk_key_hex, chunk_key, HELIX_AES_KEY_SIZE) != 0) {
        return -1;
    }

    /* 3. AES-256-GCM authenticated decryption (verifies 16-byte tag). */
    const uint8_t *tag_ptr = ct_with_tag + pt_len;
    if (helix_aes256_gcm_decrypt(chunk_key, nonce,
                                 NULL, 0,
                                 ct_with_tag, pt_len,
                                 tag_ptr, pt_out) != 0) {
        helix_secure_zero(chunk_key, sizeof(chunk_key));
        fprintf(stderr, "[crypto] AES-256-GCM authentication tag verification FAILED!\n");
        return -3;
    }

    /* 4. Defense-in-depth: confirm decrypted plaintext hashes back to chunk_key. */
    uint8_t pt_digest[SHA256_DIGEST_SIZE];
    sha256_hash(pt_out ? pt_out : (const uint8_t *)"", pt_len, pt_digest);
    if (ct_memcmp(pt_digest, chunk_key, HELIX_AES_KEY_SIZE) != 0) {
        if (pt_out && pt_len > 0) helix_secure_zero(pt_out, pt_len);
        helix_secure_zero(chunk_key, sizeof(chunk_key));
        fprintf(stderr, "[crypto] Decrypted plaintext SHA-256 verification FAILED!\n");
        return -4;
    }

    helix_secure_zero(chunk_key, sizeof(chunk_key));
    *pt_len_out = pt_len;
    return 0;
}

/* -------------------------------------------------------------------------
 * Master Key Provider & HLXE Envelope (Control Plane)
 * ---------------------------------------------------------------------- */

static int parse_key_string(const char *s, uint8_t key_out[HELIX_AES_KEY_SIZE]) {
    if (!s) return -1;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    char buf[128];
    snprintf(buf, sizeof(buf), "%s", s);
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == ' ' || buf[len - 1] == '\t' ||
                       buf[len - 1] == '\r' || buf[len - 1] == '\n'))
        buf[--len] = '\0';

    if (len == 64 && helix_hex_to_bytes(buf, key_out, HELIX_AES_KEY_SIZE) == 0)
        return 0;

    uint8_t tmp[64];
    size_t decoded_len = 0;
    if (base64_decode(buf, tmp, sizeof(tmp), &decoded_len) == 0 &&
        decoded_len == HELIX_AES_KEY_SIZE) {
        memcpy(key_out, tmp, HELIX_AES_KEY_SIZE);
        helix_secure_zero(tmp, sizeof(tmp));
        return 0;
    }
    helix_secure_zero(tmp, sizeof(tmp));
    return -1;
}

static int load_key_from_file(const char *path, uint8_t key_out[HELIX_AES_KEY_SIZE]) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    uint8_t buf[129];
    size_t n = fread(buf, 1, 128, f);
    fclose(f);

    if (n == HELIX_AES_KEY_SIZE) {
        memcpy(key_out, buf, HELIX_AES_KEY_SIZE);
        helix_secure_zero(buf, sizeof(buf));
        return 0;
    }
    buf[n] = '\0';
    int rc = parse_key_string((const char *)buf, key_out);
    helix_secure_zero(buf, sizeof(buf));
    return rc;
}

static int write_key_file(const char *path, const uint8_t key[HELIX_AES_KEY_SIZE]) {
    char tmp_path[2048];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    FILE *f = fopen(tmp_path, "wb");
    if (!f) return -1;
    char hex[SHA256_HEX_SIZE];
    helix_bytes_to_hex(key, HELIX_AES_KEY_SIZE, hex);
    int ok = (fwrite(hex, 1, 64, f) == 64) && (fwrite("\n", 1, 1, f) == 1);
    fclose(f);
    helix_secure_zero(hex, sizeof(hex));
    if (!ok) { remove(tmp_path); return -1; }
#ifdef _WIN32
    remove(path);
#endif
    if (rename(tmp_path, path) != 0) { remove(tmp_path); return -1; }
    return 0;
}

int helix_master_key_init(HelixMasterKeyCtx *ctx, const char *store_root) {
    if (!ctx) return -1;
    memset(ctx, 0, sizeof(*ctx));
    if (store_root)
        snprintf(ctx->store_root, sizeof(ctx->store_root), "%s", store_root);

    const char *kms_prov = getenv("HELIX_KMS_PROVIDER");
    if (kms_prov && (strcmp(kms_prov, "aws-kms") == 0 || strcmp(kms_prov, "kms") == 0)) {
        const char *kid = getenv("HELIX_KMS_KEY_ID");
        if (!kid || !kid[0]) {
            fprintf(stderr, "[crypto] HELIX_KMS_PROVIDER=aws-kms requires HELIX_KMS_KEY_ID\n");
            return -1;
        }
        ctx->provider_id = HELIX_PROVIDER_AWS_KMS;
        snprintf(ctx->kms_key_id, sizeof(ctx->kms_key_id), "%s", kid);
        const char *helper = getenv("HELIX_KMS_HELPER");
        snprintf(ctx->kms_helper, sizeof(ctx->kms_helper), "%s",
                 (helper && helper[0]) ? helper : "python helix_crypto.py");
        ctx->initialized = true;
        return 0;
    }

    ctx->provider_id = HELIX_PROVIDER_LOCAL;

    const char *env_key = getenv("HELIX_MASTER_KEY");
    if (env_key && env_key[0]) {
        if (parse_key_string(env_key, ctx->master_key) != 0) {
            fprintf(stderr, "[crypto] Invalid HELIX_MASTER_KEY (expected 64 hex chars or 32-byte base64)\n");
            return -1;
        }
        ctx->initialized = true;
        return 0;
    }

    const char *env_file = getenv("HELIX_MASTER_KEY_FILE");
    if (env_file && env_file[0]) {
        if (load_key_from_file(env_file, ctx->master_key) != 0) {
            fprintf(stderr, "[crypto] Failed to load master key from '%s'\n", env_file);
            return -1;
        }
        ctx->initialized = true;
        return 0;
    }

    if (store_root && store_root[0]) {
        char default_path[2048];
        snprintf(default_path, sizeof(default_path), "%s/.helix_master.key", store_root);
        if (load_key_from_file(default_path, ctx->master_key) == 0) {
            ctx->initialized = true;
            return 0;
        }
        if (helix_random_bytes(ctx->master_key, HELIX_AES_KEY_SIZE) != 0) {
            fprintf(stderr, "[crypto] CSPRNG failure generating master key\n");
            return -1;
        }
        if (write_key_file(default_path, ctx->master_key) != 0) {
            fprintf(stderr, "[crypto] Failed to persist master key at '%s'\n", default_path);
            return -1;
        }
        ctx->initialized = true;
        return 0;
    }

    fprintf(stderr, "[crypto] No master key configured and no store_root provided\n");
    return -1;
}

/* Delegate DEK wrap/unwrap to pluggable KMS helper (for HELIX_PROVIDER_AWS_KMS). */
static int kms_helper_call(const HelixMasterKeyCtx *ctx,
                           const char *op,
                           const uint8_t *in_bytes, size_t in_len,
                           uint8_t *out_bytes, size_t out_cap, size_t *out_len) {
    char *in_hex = (char *)malloc(in_len * 2 + 1);
    if (!in_hex) return -1;
    helix_bytes_to_hex(in_bytes, in_len, in_hex);

    char cmd[4096];
    snprintf(cmd, sizeof(cmd), "%s %s %s",
             ctx->kms_helper[0] ? ctx->kms_helper : "python helix_crypto.py",
             op, in_hex);
    helix_secure_zero(in_hex, in_len * 2 + 1);
    free(in_hex);

    FILE *pipe = POPEN_FN(cmd, "r");
    if (!pipe) return -1;

    char line[4096];
    if (!fgets(line, sizeof(line), pipe)) {
        PCLOSE_FN(pipe);
        return -1;
    }
    int status = PCLOSE_FN(pipe);
    if (status != 0) return -1;

    size_t slen = strlen(line);
    while (slen > 0 && (line[slen - 1] == '\n' || line[slen - 1] == '\r' || line[slen - 1] == ' '))
        line[--slen] = '\0';

    if (slen == 0 || slen % 2 != 0 || slen / 2 > out_cap)
        return -1;

    size_t decoded_len = slen / 2;
    if (helix_hex_to_bytes(line, out_bytes, decoded_len) != 0)
        return -1;

    *out_len = decoded_len;
    helix_secure_zero(line, sizeof(line));
    return 0;
}

int helix_seal_envelope(const HelixMasterKeyCtx *ctx,
                        const uint8_t *plaintext, size_t pt_len,
                        uint8_t **envelope_out, size_t *envelope_len_out) {
    if (!ctx || !ctx->initialized || !envelope_out || !envelope_len_out) return -1;
    if (pt_len > 0 && !plaintext) return -1;

    uint8_t nonce[HELIX_GCM_NONCE_SIZE];
    if (helix_random_bytes(nonce, sizeof(nonce)) != 0) return -1;

    uint8_t  dek[HELIX_AES_KEY_SIZE];
    uint8_t  wrapped_dek[2048];
    uint16_t wrapped_dek_len = 0;

    if (ctx->provider_id == HELIX_PROVIDER_AWS_KMS) {
        if (helix_random_bytes(dek, sizeof(dek)) != 0) return -1;
        size_t wlen = 0;
        if (kms_helper_call(ctx, "kms-wrap", dek, sizeof(dek),
                            wrapped_dek, sizeof(wrapped_dek), &wlen) != 0) {
            helix_secure_zero(dek, sizeof(dek));
            return -1;
        }
        wrapped_dek_len = (uint16_t)wlen;
    } else {
        memcpy(dek, ctx->master_key, HELIX_AES_KEY_SIZE);
    }

    size_t header_len = 4 + 2 + 1 + 1 + 12 + 2 + wrapped_dek_len + 4;
    size_t total_len  = header_len + pt_len + HELIX_GCM_TAG_SIZE;
    uint8_t *buf = (uint8_t *)malloc(total_len);
    if (!buf) {
        helix_secure_zero(dek, sizeof(dek));
        return -1;
    }

    size_t off = 0;
    le32_store(buf + off, HELIX_ENVELOPE_MAGIC); off += 4;
    le16_store(buf + off, (uint16_t)HELIX_ENVELOPE_VERSION); off += 2;
    buf[off++] = ctx->provider_id;
    buf[off++] = 0; /* flags */
    memcpy(buf + off, nonce, HELIX_GCM_NONCE_SIZE); off += HELIX_GCM_NONCE_SIZE;
    le16_store(buf + off, wrapped_dek_len); off += 2;
    if (wrapped_dek_len > 0) {
        memcpy(buf + off, wrapped_dek, wrapped_dek_len);
        off += wrapped_dek_len;
    }
    le32_store(buf + off, (uint32_t)pt_len); off += 4;

    uint8_t *ct_ptr  = buf + header_len;
    uint8_t *tag_ptr = buf + header_len + pt_len;

    int rc = helix_aes256_gcm_encrypt(dek, nonce,
                                      buf, header_len,
                                      plaintext, pt_len,
                                      ct_ptr, tag_ptr);
    helix_secure_zero(dek, sizeof(dek));
    helix_secure_zero(wrapped_dek, sizeof(wrapped_dek));

    if (rc != 0) {
        free(buf);
        return -1;
    }

    *envelope_out     = buf;
    *envelope_len_out = total_len;
    return 0;
}

int helix_open_envelope(const HelixMasterKeyCtx *ctx,
                        const uint8_t *envelope, size_t envelope_len,
                        uint8_t **plaintext_out, size_t *pt_len_out) {
    if (!ctx || !ctx->initialized || !envelope || !plaintext_out || !pt_len_out)
        return -1;

    const size_t min_hdr = 4 + 2 + 1 + 1 + 12 + 2 + 4;
    if (envelope_len < min_hdr + HELIX_GCM_TAG_SIZE)
        return -1;

    uint32_t magic = le32_load(envelope + 0);
    uint16_t ver   = le16_load(envelope + 4);
    if (magic != HELIX_ENVELOPE_MAGIC || ver != HELIX_ENVELOPE_VERSION)
        return -1;

    uint8_t  provider_id     = envelope[6];
    const uint8_t *nonce     = envelope + 8;
    uint16_t wrapped_dek_len = le16_load(envelope + 20);

    size_t header_len = min_hdr + (size_t)wrapped_dek_len;
    if (envelope_len < header_len + HELIX_GCM_TAG_SIZE)
        return -1;

    const uint8_t *wrapped_dek = envelope + 22;
    uint32_t ct_len = le32_load(envelope + 22 + wrapped_dek_len);
    if (envelope_len != header_len + (size_t)ct_len + HELIX_GCM_TAG_SIZE)
        return -1;

    uint8_t dek[HELIX_AES_KEY_SIZE];
    if (provider_id == HELIX_PROVIDER_AWS_KMS) {
        if (ctx->provider_id != HELIX_PROVIDER_AWS_KMS || wrapped_dek_len == 0)
            return -1;
        size_t dek_len = 0;
        if (kms_helper_call(ctx, "kms-unwrap", wrapped_dek, wrapped_dek_len,
                            dek, sizeof(dek), &dek_len) != 0 ||
            dek_len != HELIX_AES_KEY_SIZE) {
            helix_secure_zero(dek, sizeof(dek));
            return -1;
        }
    } else if (provider_id == HELIX_PROVIDER_LOCAL) {
        if (ctx->provider_id != HELIX_PROVIDER_LOCAL)
            return -1;
        memcpy(dek, ctx->master_key, HELIX_AES_KEY_SIZE);
    } else {
        return -1;
    }

    uint8_t *pt = (uint8_t *)malloc((size_t)ct_len + 1);
    if (!pt) {
        helix_secure_zero(dek, sizeof(dek));
        return -1;
    }

    const uint8_t *ct_ptr  = envelope + header_len;
    const uint8_t *tag_ptr = ct_ptr + ct_len;

    int rc = helix_aes256_gcm_decrypt(dek, nonce,
                                      envelope, header_len,
                                      ct_ptr, ct_len,
                                      tag_ptr, pt);
    helix_secure_zero(dek, sizeof(dek));

    if (rc != 0) {
        free(pt);
        return -1;
    }

    pt[ct_len] = '\0';
    *plaintext_out = pt;
    *pt_len_out    = (size_t)ct_len;
    return 0;
}

/* -------------------------------------------------------------------------
 * Self-Test (NIST SP 800-38D AES-256-GCM + RFC 4231 HMAC-SHA256 + Convergent)
 * ---------------------------------------------------------------------- */

int helix_crypto_selftest(void) {
    /* 1. RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?") */
    {
        const uint8_t key[]  = "Jefe";
        const uint8_t data[] = "what do ya want for nothing?";
        uint8_t mac[32];
        char hex[65];
        helix_hmac_sha256(key, 4, data, 28, mac);
        helix_bytes_to_hex(mac, 32, hex);
        const char *expected =
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        if (strcmp(hex, expected) != 0) {
            fprintf(stderr, "  [crypto] HMAC-SHA256 FAIL: got %s\n", hex);
            return -1;
        }
        printf("  [crypto] PASS  HMAC-SHA256 RFC 4231 vector\n");
    }

    /* 2. NIST SP 800-38D Test Case 14 (AES-256-GCM, 96-bit IV, empty AAD, 16B PT)
     * Key = 0000...0000 (32 bytes), IV = 0000...0000 (12 bytes), PT = 0000...0000 (16 bytes)
     * Expected CT  = cea7403d4d606b6e074ec5d3baf39d18
     * Expected Tag = d0d1c8a799996bf0265b98b5d48ab919 */
    {
        uint8_t key[32] = {0};
        uint8_t iv[12]  = {0};
        uint8_t pt[16]  = {0};
        uint8_t ct[16]  = {0};
        uint8_t tag[16] = {0};
        uint8_t dec[16] = {0};

        helix_aes256_gcm_encrypt(key, iv, NULL, 0, pt, 16, ct, tag);

        char ct_hex[33], tag_hex[33];
        helix_bytes_to_hex(ct, 16, ct_hex);
        helix_bytes_to_hex(tag, 16, tag_hex);

        if (strcmp(ct_hex, "cea7403d4d606b6e074ec5d3baf39d18") != 0 ||
            strcmp(tag_hex, "d0d1c8a799996bf0265b98b5d48ab919") != 0) {
            fprintf(stderr, "  [crypto] AES-256-GCM NIST TC14 FAIL: ct=%s tag=%s\n",
                    ct_hex, tag_hex);
            return -1;
        }

        if (helix_aes256_gcm_decrypt(key, iv, NULL, 0, ct, 16, tag, dec) != 0 ||
            memcmp(dec, pt, 16) != 0) {
            fprintf(stderr, "  [crypto] AES-256-GCM decrypt FAIL\n");
            return -1;
        }

        /* Tamper check: flip 1 bit in tag */
        tag[0] ^= 0x01;
        if (helix_aes256_gcm_decrypt(key, iv, NULL, 0, ct, 16, tag, dec) == 0) {
            fprintf(stderr, "  [crypto] AES-256-GCM tamper detection FAIL\n");
            return -1;
        }
        printf("  [crypto] PASS  AES-256-GCM NIST vector + tamper rejection\n");
    }

    /* 3. Convergent encryption determinism + tamper check */
    {
        const uint8_t msg[] = "HelixVault Zero-Knowledge Convergent Encryption Test Chunk";
        size_t msg_len = sizeof(msg) - 1;
        uint8_t ct1[128], ct2[128], dec[128];
        size_t ct_len1 = 0, ct_len2 = 0, dec_len = 0;
        char k1[65], k2[65], ch1[65], ch2[65];
        uint8_t n1[12], n2[12];

        if (helix_convergent_encrypt_chunk(msg, msg_len, ct1, &ct_len1, k1, n1, ch1) != 0 ||
            helix_convergent_encrypt_chunk(msg, msg_len, ct2, &ct_len2, k2, n2, ch2) != 0) {
            return -1;
        }
        if (ct_len1 != msg_len + 16 || ct_len1 != ct_len2 ||
            strcmp(ch1, ch2) != 0 || memcmp(ct1, ct2, ct_len1) != 0) {
            fprintf(stderr, "  [crypto] Convergent determinism FAIL\n");
            return -1;
        }
        if (helix_convergent_decrypt_chunk(ct1, ct_len1, k1, n1, ch1, dec, &dec_len) != 0 ||
            dec_len != msg_len || memcmp(dec, msg, msg_len) != 0) {
            fprintf(stderr, "  [crypto] Convergent decrypt FAIL\n");
            return -1;
        }
        /* Tamper ciphertext byte */
        ct1[0] ^= 0xFF;
        if (helix_convergent_decrypt_chunk(ct1, ct_len1, k1, n1, NULL, dec, &dec_len) == 0) {
            fprintf(stderr, "  [crypto] Convergent tamper check FAIL\n");
            return -1;
        }
        printf("  [crypto] PASS  Convergent encryption determinism + tamper rejection\n");
    }

    return 0;
}
