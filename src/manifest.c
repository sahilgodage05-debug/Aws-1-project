/**
 * manifest.c — Encrypted Object Manifest Layer Implementation
 *
 * Serializes object manifests to JSON and protects them inside an AES-256-GCM
 * HLXE envelope encrypted with the tenant/organization master key.
 */

#include "manifest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <sys/stat.h>
#include <errno.h>

#ifdef _WIN32
#  include <direct.h>
#  define MKDIR(p) _mkdir(p)
#else
#  define MKDIR(p) mkdir((p), 0755)
#endif

/* -------------------------------------------------------------------------
 * CRC-32 (ISO 3309 / IEEE 802.3 polynomial 0xEDB88320)
 * ---------------------------------------------------------------------- */

static uint32_t crc32_table_g[256];
static int      crc32_table_ready = 0;

static void crc32_init_table(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
        crc32_table_g[i] = c;
    }
    crc32_table_ready = 1;
}

uint32_t crc32_compute(const void *data, size_t len) {
    if (!crc32_table_ready) crc32_init_table();
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++)
        crc = crc32_table_g[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFU;
}

/* -------------------------------------------------------------------------
 * Filesystem helpers
 * ---------------------------------------------------------------------- */

static int mkdirs_for_file(const char *file_path) {
    char tmp[2048];
    snprintf(tmp, sizeof(tmp), "%s", file_path);

    char *last_sep = NULL;
    for (char *p = tmp; *p; p++) {
        if (*p == '/' || *p == '\\') last_sep = p;
    }
    if (!last_sep) return 0;
    *last_sep = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/' || *p == '\\') {
            char save = *p; *p = '\0';
            MKDIR(tmp);
            *p = save;
        }
    }
    MKDIR(tmp);
    return 0;
}

static int atomic_write(const char *path, const void *data, size_t size) {
    char tmp_path[2048];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);

    FILE *f = fopen(tmp_path, "wb");
    if (!f) return -1;

    int ok = (size == 0 || fwrite(data, 1, size, f) == size);
    fclose(f);

    if (!ok) { remove(tmp_path); return -1; }

#ifdef _WIN32
    remove(path);
#endif
    if (rename(tmp_path, path) != 0) { remove(tmp_path); return -1; }
    return 0;
}

/* -------------------------------------------------------------------------
 * Growable Buffer & JSON Serialization Helpers
 * ---------------------------------------------------------------------- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   oom;
} StrBuf;

static void sb_append_mem(StrBuf *sb, const char *s, size_t n) {
    if (sb->oom || n == 0) return;
    if (sb->len + n + 1 > sb->cap) {
        size_t new_cap = sb->cap ? sb->cap * 2 : 1024;
        while (new_cap < sb->len + n + 1) new_cap *= 2;
        char *nb = (char *)realloc(sb->data, new_cap);
        if (!nb) { sb->oom = true; return; }
        sb->data = nb;
        sb->cap  = new_cap;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append_str(StrBuf *sb, const char *s) {
    if (s) sb_append_mem(sb, s, strlen(s));
}

static void sb_append_json_str(StrBuf *sb, const char *s) {
    sb_append_mem(sb, "\"", 1);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if      (c == '"')  sb_append_str(sb, "\\\"");
            else if (c == '\\') sb_append_str(sb, "\\\\");
            else if (c == '\b') sb_append_str(sb, "\\b");
            else if (c == '\f') sb_append_str(sb, "\\f");
            else if (c == '\n') sb_append_str(sb, "\\n");
            else if (c == '\r') sb_append_str(sb, "\\r");
            else if (c == '\t') sb_append_str(sb, "\\t");
            else if (c < 0x20) {
                char esc[8];
                snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                sb_append_str(sb, esc);
            } else {
                sb_append_mem(sb, (const char *)&c, 1);
            }
        }
    }
    sb_append_mem(sb, "\"", 1);
}

static char *manifest_to_json(const Manifest *m, size_t *out_len) {
    StrBuf sb = {NULL, 0, 0, false};
    char num[128];

    sb_append_str(&sb, "{\n");
    snprintf(num, sizeof(num), "  \"version\": %u,\n", (unsigned)MANIFEST_VERSION);
    sb_append_str(&sb, num);

    sb_append_str(&sb, "  \"key\": ");
    sb_append_json_str(&sb, m->header.key);
    sb_append_str(&sb, ",\n");

    sb_append_str(&sb, "  \"content_type\": ");
    sb_append_json_str(&sb, m->header.content_type);
    sb_append_str(&sb, ",\n");

    snprintf(num, sizeof(num), "  \"object_size\": %llu,\n",
             (unsigned long long)m->header.object_size);
    sb_append_str(&sb, num);

    snprintf(num, sizeof(num), "  \"num_chunks\": %llu,\n",
             (unsigned long long)m->header.num_chunks);
    sb_append_str(&sb, num);

    snprintf(num, sizeof(num), "  \"created_at\": %lld,\n",
             (long long)m->header.created_at);
    sb_append_str(&sb, num);

    snprintf(num, sizeof(num), "  \"modified_at\": %lld,\n",
             (long long)m->header.modified_at);
    sb_append_str(&sb, num);

    sb_append_str(&sb,
        "  \"encryption\": {\"algorithm\": \"AES-256-GCM\", "
        "\"mode\": \"convergent\", \"kdf\": \"SHA256+HMAC-SHA256\"},\n");

    sb_append_str(&sb, "  \"chunks\": [\n");
    for (uint64_t i = 0; i < m->header.num_chunks; i++) {
        const ManifestEntry *e = &m->entries[i];
        char nonce_hex[HELIX_GCM_NONCE_SIZE * 2 + 1];
        helix_bytes_to_hex(e->nonce, HELIX_GCM_NONCE_SIZE, nonce_hex);

        sb_append_str(&sb, "    {\"cipher_hash\": ");
        sb_append_json_str(&sb, e->cipher_hash);
        sb_append_str(&sb, ", \"chunk_key\": ");
        sb_append_json_str(&sb, e->chunk_key);
        sb_append_str(&sb, ", \"nonce\": ");
        sb_append_json_str(&sb, nonce_hex);

        snprintf(num, sizeof(num),
                 ", \"offset\": %llu, \"plaintext_size\": %u, \"cipher_size\": %u}%s\n",
                 (unsigned long long)e->offset,
                 (unsigned)e->plaintext_size,
                 (unsigned)e->cipher_size,
                 (i + 1 < m->header.num_chunks) ? "," : "");
        sb_append_str(&sb, num);
        helix_secure_zero(nonce_hex, sizeof(nonce_hex));
    }
    sb_append_str(&sb, "  ]\n}\n");

    if (sb.oom) {
        if (sb.data) {
            helix_secure_zero(sb.data, sb.cap);
            free(sb.data);
        }
        return NULL;
    }
    *out_len = sb.len;
    return sb.data;
}

/* -------------------------------------------------------------------------
 * Minimal Strict JSON Parser for Manifest Schema
 * ---------------------------------------------------------------------- */

typedef struct {
    const char *p;
    const char *end;
} JsonCur;

static void j_skip_ws(JsonCur *c) {
    while (c->p < c->end &&
           (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r'))
        c->p++;
}

static bool j_consume(JsonCur *c, char ch) {
    j_skip_ws(c);
    if (c->p < c->end && *c->p == ch) {
        c->p++;
        return true;
    }
    return false;
}

static int j_read_string(JsonCur *c, char *out, size_t out_cap) {
    j_skip_ws(c);
    if (c->p >= c->end || *c->p != '"') return -1;
    c->p++;

    size_t len = 0;
    while (c->p < c->end) {
        char ch = *c->p++;
        if (ch == '"') {
            if (out && out_cap > 0) {
                size_t term = (len < out_cap) ? len : (out_cap - 1);
                out[term] = '\0';
            }
            return 0;
        }
        if (ch == '\\') {
            if (c->p >= c->end) return -1;
            char esc = *c->p++;
            char decoded = esc;
            if      (esc == '"' || esc == '\\' || esc == '/') decoded = esc;
            else if (esc == 'b') decoded = '\b';
            else if (esc == 'f') decoded = '\f';
            else if (esc == 'n') decoded = '\n';
            else if (esc == 'r') decoded = '\r';
            else if (esc == 't') decoded = '\t';
            else if (esc == 'u') {
                if (c->p + 4 > c->end) return -1;
                unsigned val = 0;
                for (int k = 0; k < 4; k++) {
                    char hc = c->p[k];
                    unsigned nib = 0;
                    if (hc >= '0' && hc <= '9') nib = (unsigned)(hc - '0');
                    else if (hc >= 'a' && hc <= 'f') nib = (unsigned)(hc - 'a' + 10);
                    else if (hc >= 'A' && hc <= 'F') nib = (unsigned)(hc - 'A' + 10);
                    else return -1;
                    val = (val << 4) | nib;
                }
                c->p += 4;
                decoded = (char)(val & 0xFFU);
            } else {
                return -1;
            }
            if (out && len + 1 < out_cap) out[len] = decoded;
            len++;
        } else {
            if (out && len + 1 < out_cap) out[len] = ch;
            len++;
        }
    }
    return -1;
}

static int j_read_int64(JsonCur *c, int64_t *out) {
    j_skip_ws(c);
    if (c->p >= c->end) return -1;
    char *endptr = NULL;
    long long v = strtoll(c->p, &endptr, 10);
    if (endptr == c->p) return -1;
    c->p = endptr;
    *out = (int64_t)v;
    return 0;
}

static int j_read_uint64(JsonCur *c, uint64_t *out) {
    j_skip_ws(c);
    if (c->p >= c->end) return -1;
    char *endptr = NULL;
    unsigned long long v = strtoull(c->p, &endptr, 10);
    if (endptr == c->p) return -1;
    c->p = endptr;
    *out = (uint64_t)v;
    return 0;
}

static int j_skip_value(JsonCur *c);

static int j_skip_array(JsonCur *c) {
    if (!j_consume(c, '[')) return -1;
    if (j_consume(c, ']')) return 0;
    while (1) {
        if (j_skip_value(c) != 0) return -1;
        if (j_consume(c, ',')) continue;
        if (j_consume(c, ']')) return 0;
        return -1;
    }
}

static int j_skip_object(JsonCur *c) {
    if (!j_consume(c, '{')) return -1;
    if (j_consume(c, '}')) return 0;
    while (1) {
        if (j_read_string(c, NULL, 0) != 0) return -1;
        if (!j_consume(c, ':')) return -1;
        if (j_skip_value(c) != 0) return -1;
        if (j_consume(c, ',')) continue;
        if (j_consume(c, '}')) return 0;
        return -1;
    }
}

static int j_skip_value(JsonCur *c) {
    j_skip_ws(c);
    if (c->p >= c->end) return -1;
    char ch = *c->p;
    if (ch == '"') return j_read_string(c, NULL, 0);
    if (ch == '{') return j_skip_object(c);
    if (ch == '[') return j_skip_array(c);
    if (ch == 't' && c->p + 4 <= c->end && memcmp(c->p, "true", 4) == 0) { c->p += 4; return 0; }
    if (ch == 'f' && c->p + 5 <= c->end && memcmp(c->p, "false", 5) == 0) { c->p += 5; return 0; }
    if (ch == 'n' && c->p + 4 <= c->end && memcmp(c->p, "null", 4) == 0) { c->p += 4; return 0; }
    if (ch == '-' || isdigit((unsigned char)ch)) {
        char *endptr = NULL;
        (void)strtod(c->p, &endptr);
        if (endptr == c->p) return -1;
        c->p = endptr;
        return 0;
    }
    return -1;
}

static int j_parse_chunk_obj(JsonCur *c, Manifest *m) {
    if (!j_consume(c, '{')) return -1;

    char cipher_hash[SHA256_HEX_SIZE] = {0};
    char chunk_key[SHA256_HEX_SIZE]   = {0};
    char nonce_hex[64]                = {0};
    uint64_t offset         = 0;
    uint64_t plaintext_size = 0;
    uint64_t cipher_size    = 0;
    bool has_ch = false, has_ck = false, has_n = false;

    if (!j_consume(c, '}')) {
        while (1) {
            char field[64];
            if (j_read_string(c, field, sizeof(field)) != 0) return -1;
            if (!j_consume(c, ':')) return -1;

            if (strcmp(field, "cipher_hash") == 0) {
                if (j_read_string(c, cipher_hash, sizeof(cipher_hash)) != 0) return -1;
                has_ch = true;
            } else if (strcmp(field, "chunk_key") == 0) {
                if (j_read_string(c, chunk_key, sizeof(chunk_key)) != 0) return -1;
                has_ck = true;
            } else if (strcmp(field, "nonce") == 0) {
                if (j_read_string(c, nonce_hex, sizeof(nonce_hex)) != 0) return -1;
                has_n = true;
            } else if (strcmp(field, "offset") == 0) {
                if (j_read_uint64(c, &offset) != 0) return -1;
            } else if (strcmp(field, "plaintext_size") == 0) {
                if (j_read_uint64(c, &plaintext_size) != 0) return -1;
            } else if (strcmp(field, "cipher_size") == 0) {
                if (j_read_uint64(c, &cipher_size) != 0) return -1;
            } else {
                if (j_skip_value(c) != 0) return -1;
            }

            if (j_consume(c, ',')) continue;
            if (j_consume(c, '}')) break;
            return -1;
        }
    }

    if (!has_ch || !has_ck || !has_n) return -1;
    uint8_t nonce[HELIX_GCM_NONCE_SIZE];
    if (helix_hex_to_bytes(nonce_hex, nonce, HELIX_GCM_NONCE_SIZE) != 0) return -1;

    int rc = manifest_add_chunk(m, cipher_hash, chunk_key, nonce,
                                offset, (uint32_t)plaintext_size, (uint32_t)cipher_size);
    helix_secure_zero(chunk_key, sizeof(chunk_key));
    helix_secure_zero(nonce, sizeof(nonce));
    return rc;
}

static Manifest *manifest_from_json(const char *json, size_t len) {
    Manifest *m = manifest_create("", NULL);
    if (!m) return NULL;

    JsonCur c = { json, json + len };
    if (!j_consume(&c, '{')) { manifest_free(m); return NULL; }

    uint64_t declared_size   = 0;
    uint64_t declared_chunks = 0;
    bool has_size = false, has_chunks = false;

    if (!j_consume(&c, '}')) {
        while (1) {
            char field[64];
            if (j_read_string(&c, field, sizeof(field)) != 0) { manifest_free(m); return NULL; }
            if (!j_consume(&c, ':')) { manifest_free(m); return NULL; }

            if (strcmp(field, "version") == 0) {
                uint64_t ver = 0;
                if (j_read_uint64(&c, &ver) != 0) { manifest_free(m); return NULL; }
                m->header.version = (uint32_t)ver;
            } else if (strcmp(field, "key") == 0) {
                if (j_read_string(&c, m->header.key, sizeof(m->header.key)) != 0) { manifest_free(m); return NULL; }
            } else if (strcmp(field, "content_type") == 0) {
                if (j_read_string(&c, m->header.content_type, sizeof(m->header.content_type)) != 0) { manifest_free(m); return NULL; }
            } else if (strcmp(field, "object_size") == 0) {
                if (j_read_uint64(&c, &declared_size) != 0) { manifest_free(m); return NULL; }
                has_size = true;
            } else if (strcmp(field, "num_chunks") == 0) {
                if (j_read_uint64(&c, &declared_chunks) != 0) { manifest_free(m); return NULL; }
                has_chunks = true;
            } else if (strcmp(field, "created_at") == 0) {
                if (j_read_int64(&c, &m->header.created_at) != 0) { manifest_free(m); return NULL; }
            } else if (strcmp(field, "modified_at") == 0) {
                if (j_read_int64(&c, &m->header.modified_at) != 0) { manifest_free(m); return NULL; }
            } else if (strcmp(field, "chunks") == 0) {
                if (!j_consume(&c, '[')) { manifest_free(m); return NULL; }
                if (!j_consume(&c, ']')) {
                    while (1) {
                        if (j_parse_chunk_obj(&c, m) != 0) { manifest_free(m); return NULL; }
                        if (j_consume(&c, ',')) continue;
                        if (j_consume(&c, ']')) break;
                        manifest_free(m);
                        return NULL;
                    }
                }
            } else {
                if (j_skip_value(&c) != 0) { manifest_free(m); return NULL; }
            }

            if (j_consume(&c, ',')) continue;
            if (j_consume(&c, '}')) break;
            manifest_free(m);
            return NULL;
        }
    }

    if ((has_chunks && declared_chunks != m->header.num_chunks) ||
        (has_size   && declared_size   != m->header.object_size)) {
        fprintf(stderr, "[manifest] Decrypted manifest size/chunk count mismatch\n");
        manifest_free(m);
        return NULL;
    }

    return m;
}

/* -------------------------------------------------------------------------
 * Public API Implementation
 * ---------------------------------------------------------------------- */

#define ENTRY_INIT_CAP 16

Manifest *manifest_create(const char *key, const char *content_type) {
    Manifest *m = (Manifest *)calloc(1, sizeof(Manifest));
    if (!m) return NULL;

    m->header.magic       = MANIFEST_MAGIC;
    m->header.version     = MANIFEST_VERSION;
    m->header.created_at  = (int64_t)time(NULL);
    m->header.modified_at = m->header.created_at;

    if (key)
        snprintf(m->header.key, sizeof(m->header.key), "%s", key);

    const char *ct = content_type ? content_type : "application/octet-stream";
    snprintf(m->header.content_type, sizeof(m->header.content_type), "%s", ct);

    m->capacity = ENTRY_INIT_CAP;
    m->entries  = (ManifestEntry *)calloc(m->capacity, sizeof(ManifestEntry));
    if (!m->entries) { free(m); return NULL; }

    return m;
}

int manifest_add_chunk(Manifest *m,
                       const char *cipher_hash,
                       const char *chunk_key_hex,
                       const uint8_t nonce[HELIX_GCM_NONCE_SIZE],
                       uint64_t offset,
                       uint32_t plaintext_size,
                       uint32_t cipher_size) {
    if (!m || !cipher_hash || !chunk_key_hex || !nonce) return -1;

    uint64_t count = m->header.num_chunks;
    if (count >= m->capacity) {
        size_t new_cap = m->capacity ? m->capacity * 2 : ENTRY_INIT_CAP;
        ManifestEntry *ne = (ManifestEntry *)realloc(
            m->entries, new_cap * sizeof(ManifestEntry));
        if (!ne) return -1;
        m->entries  = ne;
        m->capacity = new_cap;
    }

    ManifestEntry *e = &m->entries[count];
    memset(e, 0, sizeof(*e));
    snprintf(e->cipher_hash, sizeof(e->cipher_hash), "%s", cipher_hash);
    snprintf(e->chunk_key,   sizeof(e->chunk_key),   "%s", chunk_key_hex);
    memcpy(e->nonce, nonce, HELIX_GCM_NONCE_SIZE);
    e->offset         = offset;
    e->plaintext_size = plaintext_size;
    e->cipher_size    = cipher_size;

    m->header.num_chunks++;
    m->header.object_size += plaintext_size;
    m->header.modified_at  = (int64_t)time(NULL);
    return 0;
}

int manifest_write_enc(const Manifest *m,
                       const char *path,
                       const HelixMasterKeyCtx *mk) {
    if (!m || !path || !mk) return -1;
    mkdirs_for_file(path);

    size_t json_len = 0;
    char *json = manifest_to_json(m, &json_len);
    if (!json) return -1;

    uint8_t *env = NULL;
    size_t env_len = 0;
    int rc = helix_seal_envelope(mk, (const uint8_t *)json, json_len, &env, &env_len);
    helix_secure_zero(json, json_len);
    free(json);

    if (rc != 0) return -1;

    rc = atomic_write(path, env, env_len);
    free(env);
    return rc;
}

Manifest *manifest_read_enc(const char *path, const HelixMasterKeyCtx *mk) {
    if (!path || !mk) return NULL;

    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long fsz = ftell(f);
    if (fsz <= 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }

    uint8_t *raw = (uint8_t *)malloc((size_t)fsz);
    if (!raw) { fclose(f); return NULL; }
    if (fread(raw, 1, (size_t)fsz, f) != (size_t)fsz) {
        free(raw); fclose(f); return NULL;
    }
    fclose(f);

    uint8_t *json = NULL;
    size_t json_len = 0;
    int rc = helix_open_envelope(mk, raw, (size_t)fsz, &json, &json_len);
    free(raw);

    if (rc != 0) {
        fprintf(stderr, "[manifest] Failed to decrypt/authenticate manifest '%s' "
                "(wrong master key or tampered envelope)\n", path);
        return NULL;
    }

    Manifest *m = manifest_from_json((const char *)json, json_len);
    helix_secure_zero(json, json_len);
    free(json);
    return m;
}

int manifest_write(const Manifest *m, const char *path) {
    HelixMasterKeyCtx mk;
    const char *root = getenv("HELIX_ROOT");
    if (helix_master_key_init(&mk, root ? root : "./storage_root") != 0) return -1;
    int rc = manifest_write_enc(m, path, &mk);
    helix_secure_zero(&mk, sizeof(mk));
    return rc;
}

Manifest *manifest_read(const char *path) {
    HelixMasterKeyCtx mk;
    const char *root = getenv("HELIX_ROOT");
    if (helix_master_key_init(&mk, root ? root : "./storage_root") != 0) return NULL;
    Manifest *m = manifest_read_enc(path, &mk);
    helix_secure_zero(&mk, sizeof(mk));
    return m;
}

void manifest_free(Manifest *m) {
    if (!m) return;
    if (m->entries) {
        helix_secure_zero(m->entries, m->capacity * sizeof(ManifestEntry));
        free(m->entries);
    }
    helix_secure_zero(m, sizeof(*m));
    free(m);
}

void manifest_print(const Manifest *m) {
    if (!m) { printf("(null manifest)\n"); return; }

    printf("Manifest (AES-256-GCM Encrypted Envelope):\n");
    printf("  key          : %s\n",  m->header.key);
    printf("  content_type : %s\n",  m->header.content_type);
    printf("  object_size  : %llu bytes\n",
           (unsigned long long)m->header.object_size);
    printf("  num_chunks   : %llu\n",
           (unsigned long long)m->header.num_chunks);
    printf("  created_at   : %lld\n",  (long long)m->header.created_at);
    printf("  modified_at  : %lld\n",  (long long)m->header.modified_at);
    printf("  Chunks (Convergent AES-256-GCM):\n");
    for (uint64_t i = 0; i < m->header.num_chunks; i++) {
        const ManifestEntry *e = &m->entries[i];
        printf("    [%4llu] cipher=%.16s... offset=%-10llu pt=%u B ct=%u B\n",
               (unsigned long long)i,
               e->cipher_hash,
               (unsigned long long)e->offset,
               (unsigned)e->plaintext_size,
               (unsigned)e->cipher_size);
    }
}
