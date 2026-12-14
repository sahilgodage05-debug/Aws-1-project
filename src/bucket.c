/**
 * bucket.c — Bucket & Object Operations Implementation
 *
 * Implements the high-level S3-style API: bucket CRUD, object PUT/GET/DELETE/LIST.
 * Wires together the chunker, storage pool, and manifest layers.
 */

#include "bucket.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <errno.h>

#ifdef _WIN32
#  include <direct.h>
#  include <io.h>
#  define MKDIR(p)          _mkdir(p)
#  define STAT_ST           struct _stat
#  define STAT_FN           _stat
#  ifndef S_ISDIR
#    define S_ISDIR(m)      (((m) & _S_IFMT) == _S_IFDIR)
#  endif
#  ifndef S_ISREG
#    define S_ISREG(m)      (((m) & _S_IFMT) == _S_IFREG)
#  endif
/* Portable directory scanning on Windows using _findfirst/_findnext. */
#  include <windows.h>
#else
#  include <dirent.h>
#  include <unistd.h>
#  define MKDIR(p)          mkdir((p), 0755)
#  define STAT_ST           struct stat
#  define STAT_FN           stat
#endif

/* -------------------------------------------------------------------------
 * Filesystem helpers
 * ---------------------------------------------------------------------- */

static int mkdirs(const char *path) {
    char tmp[2048];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len > 0 && (tmp[len-1]=='/' || tmp[len-1]=='\\'))
        tmp[--len] = '\0';

    for (size_t i = 1; i <= len; i++) {
        if (tmp[i]=='/' || tmp[i]=='\\' || tmp[i]=='\0') {
            char save = tmp[i]; tmp[i] = '\0';
            MKDIR(tmp);
            tmp[i] = save;
        }
    }
    return 0;
}

static bool dir_exists(const char *path) {
    STAT_ST st;
    return STAT_FN(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool file_exists(const char *path) {
    STAT_ST st;
    return STAT_FN(path, &st) == 0;
}

/** Validate a bucket name: alphanumeric plus hyphens, 1-63 chars. */
static bool valid_bucket_name(const char *name) {
    if (!name) return false;
    size_t len = strlen(name);
    if (len == 0 || len > BUCKET_NAME_MAX) return false;
    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return false;
    }
    return true;
}

/* -------------------------------------------------------------------------
 * Bucket metadata file I/O
 * ---------------------------------------------------------------------- */

/** Write bucket metadata to <bucket_dir>/_bucket.meta */
static int bucket_meta_write(const char *bucket_dir, const BucketMeta *meta) {
    char path[2048];
    snprintf(path, sizeof(path), "%s/%s", bucket_dir, BUCKET_META_FILE);

    char tmp[2048];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);

    FILE *f = fopen(tmp, "w");
    if (!f) return -1;

    fprintf(f, "created_at:%lld\n",    (long long)meta->created_at);
    fprintf(f, "object_count:%zu\n",   meta->object_count);
    fclose(f);

#ifdef _WIN32
    remove(path);
#endif
    return rename(tmp, path) == 0 ? 0 : -1;
}

/** Read bucket metadata from <bucket_dir>/_bucket.meta */
static int bucket_meta_read(const char *bucket_dir, BucketMeta *meta) {
    char path[2048];
    snprintf(path, sizeof(path), "%s/%s", bucket_dir, BUCKET_META_FILE);

    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        long long ll;
        size_t   sz;
        if (sscanf(line, "created_at:%lld", &ll)   == 1) meta->created_at   = (time_t)ll;
        if (sscanf(line, "object_count:%zu", &sz)  == 1) meta->object_count = sz;
    }
    fclose(f);
    return 0;
}

/** Count manifests in a bucket directory (object count). */
static size_t count_manifests(const char *bucket_dir) {
    size_t count = 0;
#ifdef _WIN32
    char pattern[2048];
    snprintf(pattern, sizeof(pattern), "%s\\*" MANIFEST_EXT, bucket_dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do { count++; } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
#else
    DIR *d = opendir(bucket_dir);
    if (!d) return 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        size_t nlen = strlen(ent->d_name);
        size_t elen = strlen(MANIFEST_EXT);
        if (nlen > elen && strcmp(ent->d_name + nlen - elen, MANIFEST_EXT) == 0)
            count++;
    }
    closedir(d);
#endif
    return count;
}

/* -------------------------------------------------------------------------
 * Store Lifecycle
 * ---------------------------------------------------------------------- */

Store *store_open(const char *root_dir, const CdcConfig *cdc_cfg) {
    Store *s = (Store *)calloc(1, sizeof(Store));
    if (!s) return NULL;

    snprintf(s->root,       sizeof(s->root),       "%s", root_dir);
    snprintf(s->buckets_dir, sizeof(s->buckets_dir), "%s/buckets", root_dir);

    mkdirs(s->root);
    mkdirs(s->buckets_dir);

    s->meta_arena   = arena_create(0);
    s->bucket_cache = ht_create(s->meta_arena, NULL);
    if (!s->meta_arena || !s->bucket_cache) goto fail;

    /* Open the physical chunk pool. */
    s->pool = storage_pool_open(root_dir);
    if (!s->pool) goto fail;

    /* Initialize tenant/organization master key provider for manifest sealing. */
    if (helix_master_key_init(&s->master_key, root_dir) != 0) goto fail;

    /* CDC configuration. */
    if (cdc_cfg)
        s->cdc_cfg = *cdc_cfg;
    /* Zeros in cdc_cfg mean "use defaults", which chunker_create handles. */

    return s;

fail:
    helix_secure_zero(&s->master_key, sizeof(s->master_key));
    arena_destroy(s->meta_arena);
    ht_destroy(s->bucket_cache);
    storage_pool_close(s->pool);
    free(s);
    return NULL;
}

void store_close(Store *store) {
    if (!store) return;
    helix_secure_zero(&store->master_key, sizeof(store->master_key));
    storage_pool_close(store->pool);
    ht_destroy(store->bucket_cache);
    arena_destroy(store->meta_arena);
    free(store);
}

/* -------------------------------------------------------------------------
 * Bucket Operations
 * ---------------------------------------------------------------------- */

int bucket_create(Store *store, const char *name) {
    if (!store || !name) return -3;
    if (!valid_bucket_name(name)) {
        fprintf(stderr, "[bucket] Invalid bucket name '%s'\n", name);
        return -3;
    }

    char bucket_dir[2048];
    snprintf(bucket_dir, sizeof(bucket_dir), "%s/%s", store->buckets_dir, name);

    if (dir_exists(bucket_dir)) {
        fprintf(stderr, "[bucket] Bucket '%s' already exists\n", name);
        return -1;
    }

    if (mkdirs(bucket_dir) != 0) return -3;

    BucketMeta meta;
    memset(&meta, 0, sizeof(meta));
    snprintf(meta.name, sizeof(meta.name), "%s", name);
    meta.created_at   = time(NULL);
    meta.object_count = 0;

    if (bucket_meta_write(bucket_dir, &meta) != 0) return -3;

    /* Cache the metadata in-memory. */
    BucketMeta *cached = (BucketMeta *)arena_alloc(store->meta_arena, sizeof(BucketMeta));
    if (cached) {
        *cached = meta;
        ht_insert(store->bucket_cache, name, cached);
    }

    return 0;
}

int bucket_delete(Store *store, const char *name) {
    if (!store || !name) return -3;

    char bucket_dir[2048];
    snprintf(bucket_dir, sizeof(bucket_dir), "%s/%s", store->buckets_dir, name);

    if (!dir_exists(bucket_dir)) return -1;

    /* Refuse to delete non-empty buckets. */
    size_t obj_count = count_manifests(bucket_dir);
    if (obj_count > 0) {
        fprintf(stderr, "[bucket] Bucket '%s' is not empty (%zu objects)\n",
                name, obj_count);
        return -2;
    }

    /* Remove the meta file. */
    char meta_path[2048];
    snprintf(meta_path, sizeof(meta_path), "%s/%s", bucket_dir, BUCKET_META_FILE);
    remove(meta_path);

    /* Remove the (now empty) directory. */
#ifdef _WIN32
    _rmdir(bucket_dir);
#else
    rmdir(bucket_dir);
#endif

    ht_delete(store->bucket_cache, name);
    return 0;
}

bool bucket_exists(const Store *store, const char *name) {
    if (!store || !name) return false;
    char bucket_dir[2048];
    snprintf(bucket_dir, sizeof(bucket_dir), "%s/%s", store->buckets_dir, name);
    return dir_exists(bucket_dir);
}

int bucket_list(const Store *store, char ***names_out, size_t *count_out) {
    if (!store || !names_out || !count_out) return -1;

    *names_out = NULL;
    *count_out = 0;

    size_t cap  = 0;
    size_t count = 0;
    char **arr  = NULL;

#ifdef _WIN32
    char pattern[2048];
    snprintf(pattern, sizeof(pattern), "%s\\*", store->buckets_dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) { *names_out = NULL; *count_out = 0; return 0; }
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (strcmp(fd.cFileName, ".") == 0 ||
                strcmp(fd.cFileName, "..") == 0) continue;
            /* Verify it has a _bucket.meta */
            char meta_p[2048];
            snprintf(meta_p, sizeof(meta_p), "%s\\%s\\%s",
                     store->buckets_dir, fd.cFileName, BUCKET_META_FILE);
            if (!file_exists(meta_p)) continue;

            if (count >= cap) {
                cap = cap ? cap * 2 : 8;
                arr = (char **)realloc(arr, cap * sizeof(char *));
                if (!arr) { FindClose(h); return -1; }
            }
            arr[count++] = strdup(fd.cFileName);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(store->buckets_dir);
    if (!d) { *names_out = NULL; *count_out = 0; return 0; }

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;

        char bucket_dir[2048];
        snprintf(bucket_dir, sizeof(bucket_dir), "%s/%s",
                 store->buckets_dir, ent->d_name);

        STAT_ST st;
        if (STAT_FN(bucket_dir, &st) != 0 || !S_ISDIR(st.st_mode)) continue;

        char meta_p[2048];
        snprintf(meta_p, sizeof(meta_p), "%s/%s", bucket_dir, BUCKET_META_FILE);
        if (!file_exists(meta_p)) continue;

        if (count >= cap) {
            cap = cap ? cap * 2 : 8;
            arr = (char **)realloc(arr, cap * sizeof(char *));
            if (!arr) { closedir(d); return -1; }
        }
        arr[count++] = strdup(ent->d_name);
    }
    closedir(d);
#endif

    *names_out = arr;
    *count_out = count;
    return 0;
}

/* -------------------------------------------------------------------------
 * Manifest path helper
 * ---------------------------------------------------------------------- */

void store_manifest_path(const Store *store,
                         const char *bucket, const char *key,
                         char *buf, size_t buf_sz) {
    snprintf(buf, buf_sz, "%s/%s/%s%s",
             store->buckets_dir, bucket, key, MANIFEST_EXT);
}

/* -------------------------------------------------------------------------
 * Object PUT — CDC + chunk store + manifest
 * ---------------------------------------------------------------------- */

/**
 * Context passed to the CDC callback during an object_put operation.
 */
typedef struct PutCtx {
    StoragePool *pool;        /**< Physical pool to write chunks into. */
    Manifest    *manifest;    /**< Manifest being built. */
    int          error;       /**< Set to non-zero on first error. */
} PutCtx;

/** CDC callback: convergently encrypts each chunk, writes ciphertext to pool, updates manifest. */
static int put_chunk_callback(const ChunkInfo *info, void *user_data) {
    PutCtx *ctx = (PutCtx *)user_data;
    if (ctx->error) return -1;

    size_t ct_cap = info->size + HELIX_GCM_TAG_SIZE;
    uint8_t stack_buf[65536 + HELIX_GCM_TAG_SIZE];
    uint8_t *ct_buf = (ct_cap <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(ct_cap);
    if (!ct_buf) {
        ctx->error = -1;
        return -1;
    }

    size_t  ct_size = 0;
    char    chunk_key_hex[SHA256_HEX_SIZE];
    char    cipher_hash[SHA256_HEX_SIZE];
    uint8_t nonce[HELIX_GCM_NONCE_SIZE];

    int rc = helix_convergent_encrypt_chunk(info->data, info->size,
                                            ct_buf, &ct_size,
                                            chunk_key_hex, nonce, cipher_hash);
    if (rc != 0) {
        fprintf(stderr, "[put] Convergent encryption failed at offset %llu\n",
                (unsigned long long)info->offset);
        if (ct_buf != stack_buf) free(ct_buf);
        ctx->error = rc;
        return rc;
    }

    char stored_hash[SHA256_HEX_SIZE];
    rc = storage_chunk_write(ctx->pool, ct_buf, ct_size, stored_hash);
    if (ct_buf != stack_buf) free(ct_buf);
    if (rc != 0) {
        fprintf(stderr, "[put] Failed to write encrypted chunk at offset %llu\n",
                (unsigned long long)info->offset);
        helix_secure_zero(chunk_key_hex, sizeof(chunk_key_hex));
        helix_secure_zero(nonce, sizeof(nonce));
        ctx->error = rc;
        return rc;
    }

    rc = manifest_add_chunk(ctx->manifest,
                            stored_hash,
                            chunk_key_hex,
                            nonce,
                            info->offset,
                            (uint32_t)info->size,
                            (uint32_t)ct_size);
    helix_secure_zero(chunk_key_hex, sizeof(chunk_key_hex));
    helix_secure_zero(nonce, sizeof(nonce));
    if (rc != 0) {
        ctx->error = rc;
        return rc;
    }

    return 0;
}

int object_put(Store *store, const char *bucket, const char *key,
               const char *src_path, const char *content_type) {
    if (!store || !bucket || !key || !src_path) return -1;

    FILE *f = fopen(src_path, "rb");
    if (!f) {
        fprintf(stderr, "[put] Cannot open source file '%s': %s\n",
                src_path, strerror(errno));
        return -1;
    }

    /* Stream the file through the chunker. */
    Manifest *m = manifest_create(key, content_type);
    if (!m) { fclose(f); return -1; }

    PutCtx ctx = { store->pool, m, 0 };
    ChunkerCtx *chunker = chunker_create(&store->cdc_cfg,
                                          put_chunk_callback, &ctx);
    if (!chunker) { manifest_free(m); fclose(f); return -1; }

    uint8_t buf[65536];  /* 64 KiB read buffer */
    size_t  n;
    while (!ctx.error && (n = fread(buf, 1, sizeof(buf), f)) > 0)
        chunker_feed(chunker, buf, n);

    if (!ctx.error)
        chunker_flush(chunker);

    chunker_stats(chunker, key);
    chunker_destroy(chunker);
    fclose(f);

    if (ctx.error) {
        manifest_free(m);
        return ctx.error;
    }

    /* Encrypt and write the manifest to disk. */
    char manifest_path[2048];
    store_manifest_path(store, bucket, key, manifest_path, sizeof(manifest_path));

    int rc = manifest_write_enc(m, manifest_path, &store->master_key);
    manifest_free(m);

    if (rc != 0) {
        fprintf(stderr, "[put] Failed to write manifest for '%s/%s'\n",
                bucket, key);
        return rc;
    }

    /* Flush pool state after a successful PUT. */
    storage_flush(store->pool);
    return 0;
}

int object_put_buffer(Store *store, const char *bucket, const char *key,
                      const uint8_t *data, size_t size,
                      const char *content_type) {
    if (!store || !bucket || !key || !data) return -1;

    Manifest *m = manifest_create(key, content_type);
    if (!m) return -1;

    PutCtx ctx = { store->pool, m, 0 };
    ChunkerCtx *chunker = chunker_create(&store->cdc_cfg,
                                          put_chunk_callback, &ctx);
    if (!chunker) { manifest_free(m); return -1; }

    chunker_feed(chunker, data, size);
    chunker_flush(chunker);
    chunker_destroy(chunker);

    if (ctx.error) { manifest_free(m); return ctx.error; }

    char manifest_path[2048];
    store_manifest_path(store, bucket, key, manifest_path, sizeof(manifest_path));

    int rc = manifest_write_enc(m, manifest_path, &store->master_key);
    manifest_free(m);
    if (rc == 0) storage_flush(store->pool);
    return rc;
}

/* -------------------------------------------------------------------------
 * Object GET — decrypt manifest -> fetch cipher chunks -> GCM decrypt
 * ---------------------------------------------------------------------- */

int object_get(const Store *store, const char *bucket, const char *key,
               const char *dst_path) {
    if (!store || !bucket || !key || !dst_path) return -1;

    char manifest_path[2048];
    store_manifest_path(store, bucket, key, manifest_path, sizeof(manifest_path));

    Manifest *m = manifest_read_enc(manifest_path, &store->master_key);
    if (!m) {
        fprintf(stderr, "[get] Manifest missing or decryption failed for '%s/%s'\n", bucket, key);
        return -1;
    }

    FILE *out = fopen(dst_path, "wb");
    if (!out) {
        fprintf(stderr, "[get] Cannot open destination '%s': %s\n",
                dst_path, strerror(errno));
        manifest_free(m);
        return -1;
    }

    int rc = 0;
    for (uint64_t i = 0; i < m->header.num_chunks && rc == 0; i++) {
        const ManifestEntry *e = &m->entries[i];

        uint8_t *ct_data = NULL;
        size_t   ct_size = 0;

        rc = storage_chunk_read_alloc(store->pool, e->cipher_hash,
                                       &ct_data, &ct_size);
        if (rc != 0) {
            fprintf(stderr, "[get] Missing encrypted chunk %.16s... for '%s/%s'\n",
                    e->cipher_hash, bucket, key);
            break;
        }

        if (ct_size != e->cipher_size || ct_size < HELIX_GCM_TAG_SIZE) {
            fprintf(stderr, "[get] Cipher chunk size mismatch at chunk %llu\n",
                    (unsigned long long)i);
            free(ct_data);
            rc = -2;
            break;
        }

        uint8_t *pt_data = (uint8_t *)malloc(e->plaintext_size + 1);
        if (!pt_data) {
            free(ct_data);
            rc = -1;
            break;
        }

        size_t pt_size = 0;
        rc = helix_convergent_decrypt_chunk(ct_data, ct_size,
                                            e->chunk_key, e->nonce,
                                            e->cipher_hash,
                                            pt_data, &pt_size);
        free(ct_data);
        if (rc != 0 || pt_size != e->plaintext_size) {
            fprintf(stderr, "[get] Chunk decryption/auth failed at chunk %llu (rc=%d)\n",
                    (unsigned long long)i, rc);
            helix_secure_zero(pt_data, e->plaintext_size);
            free(pt_data);
            rc = -3;
            break;
        }

        if (pt_size > 0 && fwrite(pt_data, 1, pt_size, out) != pt_size) {
            fprintf(stderr, "[get] Write error at chunk %llu\n",
                    (unsigned long long)i);
            helix_secure_zero(pt_data, pt_size);
            free(pt_data);
            rc = -1;
            break;
        }

        helix_secure_zero(pt_data, pt_size);
        free(pt_data);
    }

    fclose(out);
    if (rc != 0) {
        remove(dst_path);
    }
    manifest_free(m);
    return rc;
}

int object_get_buffer(const Store *store, const char *bucket, const char *key,
                      uint8_t **buf_out, size_t *size_out) {
    if (!store || !bucket || !key || !buf_out || !size_out) return -1;

    char manifest_path[2048];
    store_manifest_path(store, bucket, key, manifest_path, sizeof(manifest_path));

    Manifest *m = manifest_read_enc(manifest_path, &store->master_key);
    if (!m) return -1;

    size_t total = (size_t)m->header.object_size;
    uint8_t *buf = (uint8_t *)malloc(total + 1);
    if (!buf) { manifest_free(m); return -1; }

    size_t offset = 0;
    int    rc     = 0;

    for (uint64_t i = 0; i < m->header.num_chunks && rc == 0; i++) {
        const ManifestEntry *e = &m->entries[i];
        uint8_t *ct_data = NULL;
        size_t   ct_size = 0;

        rc = storage_chunk_read_alloc(store->pool, e->cipher_hash,
                                       &ct_data, &ct_size);
        if (rc != 0) break;

        if (ct_size != e->cipher_size || ct_size < HELIX_GCM_TAG_SIZE ||
            offset + e->plaintext_size > total) {
            free(ct_data);
            rc = -2;
            break;
        }

        size_t pt_size = 0;
        rc = helix_convergent_decrypt_chunk(ct_data, ct_size,
                                            e->chunk_key, e->nonce,
                                            e->cipher_hash,
                                            buf + offset, &pt_size);
        free(ct_data);
        if (rc != 0 || pt_size != e->plaintext_size) {
            rc = -3;
            break;
        }

        offset += pt_size;
    }

    manifest_free(m);

    if (rc != 0) {
        helix_secure_zero(buf, total);
        free(buf);
        return rc;
    }

    buf[offset] = '\0';  /* NUL-terminate for text convenience. */
    *buf_out  = buf;
    *size_out = offset;
    return 0;
}

/* -------------------------------------------------------------------------
 * Object DELETE — manifest removal + refcount GC
 * ---------------------------------------------------------------------- */

int object_delete(Store *store, const char *bucket, const char *key) {
    if (!store || !bucket || !key) return -1;

    char manifest_path[2048];
    store_manifest_path(store, bucket, key, manifest_path, sizeof(manifest_path));

    Manifest *m = manifest_read_enc(manifest_path, &store->master_key);
    if (!m) {
        fprintf(stderr, "[delete] Object '%s/%s' not found or cannot decrypt manifest\n",
                bucket, key);
        return -1;
    }

    /* Decrement refcounts for every encrypted chunk referenced by this manifest.
     * Chunks whose refcount hits zero are automatically GC'd inside
     * storage_chunk_decref(). */
    int rc = 0;
    for (uint64_t i = 0; i < m->header.num_chunks; i++) {
        if (storage_chunk_decref(store->pool, m->entries[i].cipher_hash) != 0) {
            fprintf(stderr, "[delete] Warning: missing chunk %.16s...\n",
                    m->entries[i].cipher_hash);
            /* Continue anyway — don't leave a dangling manifest. */
        }
    }

    manifest_free(m);

    /* Remove the manifest file. */
    if (remove(manifest_path) != 0) {
        fprintf(stderr, "[delete] Failed to remove manifest '%s': %s\n",
                manifest_path, strerror(errno));
        rc = -1;
    }

    /* Persist pool state. */
    storage_flush(store->pool);
    return rc;
}

/* -------------------------------------------------------------------------
 * Object EXISTS / INFO
 * ---------------------------------------------------------------------- */

bool object_exists(const Store *store, const char *bucket, const char *key) {
    if (!store || !bucket || !key) return false;
    char manifest_path[2048];
    store_manifest_path(store, bucket, key, manifest_path, sizeof(manifest_path));
    return file_exists(manifest_path);
}

int object_info(const Store *store, const char *bucket, const char *key,
                ObjectInfo *info) {
    if (!store || !bucket || !key || !info) return -1;

    char manifest_path[2048];
    store_manifest_path(store, bucket, key, manifest_path, sizeof(manifest_path));

    Manifest *m = manifest_read_enc(manifest_path, &store->master_key);
    if (!m) return -1;

    memset(info, 0, sizeof(*info));
    snprintf(info->key,          sizeof(info->key),          "%s", key);
    snprintf(info->content_type, sizeof(info->content_type),
             "%s", m->header.content_type);
    info->size       = m->header.object_size;
    info->created_at = (time_t)m->header.created_at;

    manifest_free(m);
    return 0;
}

/* -------------------------------------------------------------------------
 * Object LIST (Recursive directory traversal to support nested folders)
 * ---------------------------------------------------------------------- */

#ifdef _WIN32
static int scan_manifests_recursive(const char *root_bucket_dir,
                                    const char *rel_sub_dir,
                                    const HelixMasterKeyCtx *mk,
                                    ListResult *result) {
    char search_path[2048];
    if (rel_sub_dir && strlen(rel_sub_dir) > 0) {
        snprintf(search_path, sizeof(search_path), "%s\\%s\\*", root_bucket_dir, rel_sub_dir);
    } else {
        snprintf(search_path, sizeof(search_path), "%s\\*", root_bucket_dir);
    }

    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(search_path, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;

    size_t elen = strlen(MANIFEST_EXT);

    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            char next_rel[1024];
            if (rel_sub_dir && strlen(rel_sub_dir) > 0) {
                snprintf(next_rel, sizeof(next_rel), "%s/%s", rel_sub_dir, fd.cFileName);
            } else {
                snprintf(next_rel, sizeof(next_rel), "%s", fd.cFileName);
            }
            scan_manifests_recursive(root_bucket_dir, next_rel, mk, result);
        } else {
            size_t flen = strlen(fd.cFileName);
            if (flen > elen && strcmp(fd.cFileName + flen - elen, MANIFEST_EXT) == 0) {
                char base_name[512];
                snprintf(base_name, sizeof(base_name), "%s", fd.cFileName);
                base_name[flen - elen] = '\0';

                char full_key[OBJECT_KEY_MAX + 1];
                if (rel_sub_dir && strlen(rel_sub_dir) > 0) {
                    snprintf(full_key, sizeof(full_key), "%s/%s", rel_sub_dir, base_name);
                } else {
                    snprintf(full_key, sizeof(full_key), "%s", base_name);
                }

                char mpath[2048];
                if (rel_sub_dir && strlen(rel_sub_dir) > 0) {
                    snprintf(mpath, sizeof(mpath), "%s\\%s\\%s", root_bucket_dir, rel_sub_dir, fd.cFileName);
                } else {
                    snprintf(mpath, sizeof(mpath), "%s\\%s", root_bucket_dir, fd.cFileName);
                }

                Manifest *m = manifest_read_enc(mpath, mk);
                if (!m) continue;

                if (result->count >= result->capacity) {
                    size_t new_cap = result->capacity ? result->capacity * 2 : 8;
                    ObjectInfo *ni = (ObjectInfo *)realloc(result->items, new_cap * sizeof(ObjectInfo));
                    if (!ni) { manifest_free(m); FindClose(h); return -1; }
                    result->items    = ni;
                    result->capacity = new_cap;
                }

                ObjectInfo *info = &result->items[result->count++];
                snprintf(info->key,          sizeof(info->key),          "%s", full_key);
                snprintf(info->content_type, sizeof(info->content_type), "%s", m->header.content_type);
                info->size       = m->header.object_size;
                info->created_at = (time_t)m->header.created_at;

                manifest_free(m);
            }
        }
    } while (FindNextFileA(h, &fd));

    FindClose(h);
    return 0;
}
#else
static int scan_manifests_recursive(const char *root_bucket_dir,
                                    const char *rel_sub_dir,
                                    const HelixMasterKeyCtx *mk,
                                    ListResult *result) {
    char dir_path[2048];
    if (rel_sub_dir && strlen(rel_sub_dir) > 0) {
        snprintf(dir_path, sizeof(dir_path), "%s/%s", root_bucket_dir, rel_sub_dir);
    } else {
        snprintf(dir_path, sizeof(dir_path), "%s", root_bucket_dir);
    }

    DIR *d = opendir(dir_path);
    if (!d) return 0;

    size_t elen = strlen(MANIFEST_EXT);
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;

        char sub_full[2048];
        snprintf(sub_full, sizeof(sub_full), "%s/%s", dir_path, ent->d_name);

        STAT_ST st;
        if (STAT_FN(sub_full, &st) == 0 && S_ISDIR(st.st_mode)) {
            char next_rel[1024];
            if (rel_sub_dir && strlen(rel_sub_dir) > 0) {
                snprintf(next_rel, sizeof(next_rel), "%s/%s", rel_sub_dir, ent->d_name);
            } else {
                snprintf(next_rel, sizeof(next_rel), "%s", ent->d_name);
            }
            scan_manifests_recursive(root_bucket_dir, next_rel, mk, result);
        } else {
            size_t nlen = strlen(ent->d_name);
            if (nlen > elen && strcmp(ent->d_name + nlen - elen, MANIFEST_EXT) == 0) {
                char base_name[512];
                snprintf(base_name, sizeof(base_name), "%s", ent->d_name);
                base_name[nlen - elen] = '\0';

                char full_key[OBJECT_KEY_MAX + 1];
                if (rel_sub_dir && strlen(rel_sub_dir) > 0) {
                    snprintf(full_key, sizeof(full_key), "%s/%s", rel_sub_dir, base_name);
                } else {
                    snprintf(full_key, sizeof(full_key), "%s", base_name);
                }

                Manifest *m = manifest_read_enc(sub_full, mk);
                if (!m) continue;

                if (result->count >= result->capacity) {
                    size_t new_cap = result->capacity ? result->capacity * 2 : 8;
                    ObjectInfo *ni = (ObjectInfo *)realloc(result->items, new_cap * sizeof(ObjectInfo));
                    if (!ni) { manifest_free(m); closedir(d); return -1; }
                    result->items    = ni;
                    result->capacity = new_cap;
                }

                ObjectInfo *info = &result->items[result->count++];
                snprintf(info->key,          sizeof(info->key),          "%s", full_key);
                snprintf(info->content_type, sizeof(info->content_type), "%s", m->header.content_type);
                info->size       = m->header.object_size;
                info->created_at = (time_t)m->header.created_at;

                manifest_free(m);
            }
        }
    }
    closedir(d);
    return 0;
}
#endif

int object_list(const Store *store, const char *bucket, ListResult *result) {
    if (!store || !bucket || !result) return -1;

    memset(result, 0, sizeof(*result));

    char bucket_dir[2048];
    snprintf(bucket_dir, sizeof(bucket_dir), "%s/%s",
             store->buckets_dir, bucket);

    if (!dir_exists(bucket_dir)) {
        fprintf(stderr, "[list] Bucket '%s' not found\n", bucket);
        return -1;
    }

    return scan_manifests_recursive(bucket_dir, "", &store->master_key, result);
}

int bucket_tree_view(const Store *store, const char *bucket) {
    if (!store || !bucket) return -1;
    if (!bucket_exists(store, bucket)) {
        fprintf(stderr, "Bucket '%s' does not exist.\n", bucket);
        return -1;
    }

    ListResult res;
    if (object_list(store, bucket, &res) != 0) {
        fprintf(stderr, "Error listing objects in bucket '%s'.\n", bucket);
        return -1;
    }

    TreeNode *root = tree_node_create(bucket, false, 0, "bucket");
    for (size_t i = 0; i < res.count; i++) {
        tree_insert_path(root, res.items[i].key, res.items[i].size, res.items[i].content_type);
    }

    tree_display(root, bucket);
    printf("  Summary: %zu object(s) in bucket '%s'\n\n", res.count, bucket);

    tree_free(root);
    list_result_free(&res);
    return 0;
}

void list_result_free(ListResult *result) {
    if (!result) return;
    free(result->items);
    result->items    = NULL;
    result->count    = 0;
    result->capacity = 0;
}
