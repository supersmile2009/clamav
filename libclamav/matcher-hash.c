/*
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2010-2013 Sourcefire, Inc.
 *
 *  Authors: aCaB
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

#include <string.h>
#include <stdlib.h>

#include "matcher.h"
#include "others.h"
#include "names.h"
#include "lazysigs.h"
#include "str.h"

const char *cli_hash_name(cli_hash_type_t type)
{
    switch (type) {
        case CLI_HASH_MD5:
            return "md5";
        case CLI_HASH_SHA1:
            return "sha1";
        case CLI_HASH_SHA2_256:
            return "sha2-256";
        case CLI_HASH_SHA2_384:
            return "sha2-384";
        case CLI_HASH_SHA2_512:
            return "sha2-512";
        default:
            return "unknown";
    }
}

const char *to_openssl_alg(const char *alg) {
    cl_error_t ret;
    cli_hash_type_t type;

    ret = cli_hash_type_from_name(alg, &type);
    if (CL_SUCCESS != ret) {
        cli_dbgmsg("to_openssl_alg: unknown hash type %s\n", alg);
        return NULL;
    }

    switch (type) {
        case CLI_HASH_MD5:
            return "md5";
        case CLI_HASH_SHA1:
            return "sha1";
#if OPENSSL_VERSION_MAJOR >= 3
        case CLI_HASH_SHA2_256:
            return "sha2-256";
        case CLI_HASH_SHA2_384:
            return "sha2-384";
        case CLI_HASH_SHA2_512:
            return "sha2-512";
#else
        case CLI_HASH_SHA2_256:
            return "sha256";
        case CLI_HASH_SHA2_384:
            return "sha384";
        case CLI_HASH_SHA2_512:
            return "sha512";
#endif
        default:
            cli_dbgmsg("to_openssl_alg: unknown hash type %d\n", type);
            return NULL; // Unsupported hash type
    }
}

size_t cli_hash_len(cli_hash_type_t type)
{
    switch (type) {
        case CLI_HASH_MD5:
            return MD5_HASH_SIZE;
        case CLI_HASH_SHA1:
            return SHA1_HASH_SIZE;
        case CLI_HASH_SHA2_256:
            return SHA256_HASH_SIZE;
        case CLI_HASH_SHA2_384:
            return SHA384_HASH_SIZE;
        case CLI_HASH_SHA2_512:
            return SHA512_HASH_SIZE;
        default:
            return 0; // Invalid type
    }
}

cl_error_t cli_hash_type_from_name(const char *name, cli_hash_type_t *type_out)
{
    if (!name || !type_out) {
        return CL_ENULLARG;
    }

    if (strcasecmp(name, "md5") == 0) {
        *type_out = CLI_HASH_MD5;
    } else if (strcasecmp(name, "sha1") == 0) {
        *type_out = CLI_HASH_SHA1;
    } else if ((strcasecmp(name, "sha2-256") == 0) || (strcasecmp(name, "sha256") == 0)) {
        *type_out = CLI_HASH_SHA2_256;
    } else if ((strcasecmp(name, "sha2-384") == 0) || (strcasecmp(name, "sha384") == 0)) {
        *type_out = CLI_HASH_SHA2_384;
    } else if ((strcasecmp(name, "sha2-512") == 0) || (strcasecmp(name, "sha512") == 0)) {
        *type_out = CLI_HASH_SHA2_512;
    } else {
        return CL_EARG; // Unknown hash type name
    }

    return CL_SUCCESS;
}

cl_error_t hm_addhash_str(struct cl_engine *engine, hash_purpose_t purpose, const char *strhash, uint32_t size, const char *virusname, unsigned int official)
{
    cli_hash_type_t type;
    char binhash[SHA256_HASH_SIZE];
    size_t hlen;

    if (!engine || !strhash) {
        cli_errmsg("hm_addhash_str: NULL engine or hash\n");
        return CL_ENULLARG;
    }

    /* size 0 here is now a wildcard size match */
    if (size == (uint32_t)-1) {
        cli_errmsg("hm_addhash_str: null or invalid size (%u)\n", size);
        return CL_EARG;
    }

    hlen = strlen(strhash);
    switch (hlen) {
        case (MD5_HASH_SIZE * 2):
            type = CLI_HASH_MD5;
            break;
        case (SHA1_HASH_SIZE * 2):
            type = CLI_HASH_SHA1;
            break;
        case (SHA256_HASH_SIZE * 2):
            type = CLI_HASH_SHA2_256;
            break;
        default:
            cli_errmsg("hm_addhash_str: invalid hash %s -- FIXME!\n", strhash);
            return CL_EARG;
    }

    if (cli_hex2str_to(strhash, (char *)binhash, hlen)) {
        cli_errmsg("hm_addhash_str: invalid hash %s\n", strhash);
        return CL_EARG;
    }

    return hm_addhash_bin(engine, purpose, binhash, type, size, virusname, official);
}

/* record layout in a cli_hash_set */
#define HM_REC_SIZE(hlen) (8 + (hlen))
#define HM_REC_SZ(rec) (((const uint32_t *)(rec))[0])
#define HM_REC_NAME(rec) (((const uint32_t *)(rec))[1])
#define HM_REC_HASH(rec) ((const uint8_t *)(rec) + 8)

cl_error_t hm_addhash_bin(struct cl_engine *engine, hash_purpose_t purpose, const void *binhash, cli_hash_type_t type, uint32_t size, const char *virusname, unsigned int official)
{
    size_t hlen              = cli_hash_len(type);
    struct cli_matcher *root = NULL;
    struct cli_hash_set *set;
    uint32_t name = CLI_NAME_NONE;
    uint32_t *rec;
    cl_error_t ret;

    if (!hlen || type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("hm_addhash_bin: unsupported hash type %d\n", type);
        return CL_EARG;
    }

    if (purpose == HASH_PURPOSE_PE_SECTION_DETECT) {
        root = engine->hm_mdb;
    } else if (purpose == HASH_PURPOSE_WHOLE_FILE_DETECT) {
        root = engine->hm_hdb;
    } else if (purpose == HASH_PURPOSE_PE_IMPORT_DETECT) {
        root = engine->hm_imp;
    } else if (purpose == HASH_PURPOSE_WHOLE_FILE_FP_CHECK) {
        if ((type == CLI_HASH_MD5 || type == CLI_HASH_SHA1) &&
            (engine->engine_options & ENGINE_OPTIONS_FIPS_LIMITS)) {
            return CL_SUCCESS; // No error, just skip adding MD5/SHA1 FP hashes in FIPS mode
        }
        root = engine->hm_fp;
    }

    if (NULL == root) {
        if (NULL == (root = MPOOL_CALLOC(engine->mempool, 1, sizeof(*root)))) {
            return CL_EMEM;
        }
#ifdef USE_MPOOL
        root->mempool = engine->mempool;
#endif
        if (purpose == HASH_PURPOSE_WHOLE_FILE_DETECT) {
            engine->hm_hdb = root;
        } else if (purpose == HASH_PURPOSE_PE_SECTION_DETECT) {
            engine->hm_mdb = root;
        } else if (purpose == HASH_PURPOSE_PE_IMPORT_DETECT) {
            engine->hm_imp = root;
        } else if (purpose == HASH_PURPOSE_WHOLE_FILE_FP_CHECK) {
            engine->hm_fp = root;
            root->hm.full = 1;
        }
    }
    if (!root->names)
        root->names = cli_lazy_load_names(engine);

    if (virusname && CL_SUCCESS != (ret = cli_names_add(root->names, virusname, official, &name)))
        return ret;

    set = &root->hm.sets[type];
    if (set->compact) {
        cli_errmsg("hm_addhash_bin: hash signatures can't be added to a compiled engine\n");
        return CL_EARG;
    }
    rec = cli_arena_alloc(&set->recs, HM_REC_SIZE(hlen), sizeof(uint32_t), NULL);
    if (!rec) {
        cli_errmsg("hm_addhash_bin: failed to grow the hash table to %u entries\n", set->count + 1);
        return CL_EMEM;
    }
    rec[0] = size; /* 0: any size */
    rec[1] = name;
    memcpy(rec + 2, binhash, hlen);
    set->count++;

    return CL_SUCCESS;
}

static inline int hm_cmp(uint32_t size_a, const uint8_t *hash_a, uint32_t size_b, const uint8_t *hash_b, size_t hlen)
{
    if (size_a != size_b)
        return size_a < size_b ? -1 : 1;
    return memcmp(hash_a, hash_b, hlen);
}

static int hm_rec_cmp(const void *hlen, const void *a, const void *b)
{
    return hm_cmp(HM_REC_SZ(a), HM_REC_HASH(a), HM_REC_SZ(b), HM_REC_HASH(b), *(const size_t *)hlen);
}

/* records once grouped by size: name id, hash */
#define HM_CREC_SIZE(keylen) (4 + (keylen))
#define HM_CREC_NAME(rec) (((const uint32_t *)(rec))[0])
#define HM_CREC_HASH(rec) ((const uint8_t *)(rec) + 4)

struct hm_size {
    uint32_t size;
    uint32_t first; /* index of its first record */
};

/* Sort the records for lookup once all are loaded, and keep each size once. */
void hm_flush(struct cli_matcher *root)
{
    cli_hash_type_t type;

    if (!root)
        return;

    for (type = CLI_HASH_MD5; type < CLI_HASH_AVAIL_TYPES; type++) {
        struct cli_hash_set *set = &root->hm.sets[type];
        size_t hlen              = cli_hash_len(type);
        size_t keylen            = (root->hm.full || hlen < CLI_HM_KEYLEN) ? hlen : CLI_HM_KEYLEN;
        uint32_t i;

        if (set->compact || !set->count) {
            cli_arena_seal(&set->recs);
            continue;
        }
        if (set->count > 1)
            cli_qsort_r(set->recs.base, set->count, HM_REC_SIZE(hlen), hm_rec_cmp, &hlen);

        /* rewrite in place: each record shrinks, so writes never pass reads */
        for (i = 0; i < set->count; i++) {
            const uint8_t *rec = set->recs.base + (size_t)i * HM_REC_SIZE(hlen);
            uint32_t size      = HM_REC_SZ(rec), name = HM_REC_NAME(rec);
            uint8_t hash[CLI_HASHLEN_MAX];
            uint8_t *crec = set->recs.base + (size_t)i * HM_CREC_SIZE(keylen);

            if (!set->nsizes || ((const struct hm_size *)set->sizes.base)[set->nsizes - 1].size != size) {
                struct hm_size grp;
                grp.size  = size;
                grp.first = i;
                if (CL_SUCCESS != cli_arena_append(&set->sizes, &grp, sizeof(grp), 4, NULL)) {
                    cli_errmsg("hm_flush: can't allocate memory for the hash sizes\n");
                    return;
                }
                set->nsizes++;
            }
            memcpy(hash, HM_REC_HASH(rec), hlen);
            memcpy(crec, &name, 4);
            memcpy(crec + 4, hash, keylen);
        }
        cli_arena_truncate(&set->recs, (size_t)set->count * HM_CREC_SIZE(keylen));
        set->keylen  = (uint8_t)keylen;
        set->compact = 1;
        cli_arena_seal(&set->recs);
        cli_arena_trim(&set->sizes);
    }
}

/* the size group, or NULL */
static const struct hm_size *hm_size_group(const struct cli_hash_set *set, uint32_t size, uint32_t *end)
{
    const struct hm_size *sizes = (const struct hm_size *)set->sizes.base;
    uint32_t lo = 0, hi = set->nsizes;

    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (sizes[mid].size < size)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo >= set->nsizes || sizes[lo].size != size)
        return NULL;
    *end = lo + 1 < set->nsizes ? sizes[lo + 1].first : set->count;
    return &sizes[lo];
}

static bool hm_have(const struct cli_matcher *root, cli_hash_type_t type, uint32_t size)
{
    uint32_t end;

    if (!root || type >= CLI_HASH_AVAIL_TYPES || !root->hm.sets[type].compact)
        return false;
    return hm_size_group(&root->hm.sets[type], size, &end) != NULL;
}

bool cli_hm_have_size(const struct cli_matcher *root, cli_hash_type_t type, uint32_t size)
{
    return size && size != 0xffffffff && hm_have(root, type, size);
}

bool cli_hm_have_wild(const struct cli_matcher *root, cli_hash_type_t type)
{
    return hm_have(root, type, 0);
}

bool cli_hm_have_any(const struct cli_matcher *root, cli_hash_type_t type)
{
    return root && type < CLI_HASH_AVAIL_TYPES && root->hm.sets[type].count;
}

static cl_error_t hm_scan(const uint8_t *digest, uint32_t size, const char **virname, const struct cli_matcher *root, cli_hash_type_t type)
{
    const struct cli_hash_set *set;
    const struct hm_size *grp;
    uint32_t lo, hi;

    if (!digest || !root || type >= CLI_HASH_AVAIL_TYPES)
        return CL_CLEAN;
    set = &root->hm.sets[type];
    if (!set->compact || !(grp = hm_size_group(set, size, &hi)))
        return CL_CLEAN;

    lo = grp->first;
    while (lo < hi) {
        uint32_t mid       = lo + (hi - lo) / 2;
        const uint8_t *rec = set->recs.base + (size_t)mid * HM_CREC_SIZE(set->keylen);
        int cmp            = memcmp(HM_CREC_HASH(rec), digest, set->keylen);
        if (!cmp) {
            if (virname)
                *virname = cli_names_get(root->names, HM_CREC_NAME(rec));
            return CL_VIRUS;
        }
        if (cmp < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return CL_CLEAN;
}

/* cli_hm_scan will scan only size-specific hashes, if any */
cl_error_t cli_hm_scan(const uint8_t *digest, uint32_t size, const char **virname, const struct cli_matcher *root, cli_hash_type_t type)
{
    if (!size || size == 0xffffffff)
        return CL_CLEAN;
    return hm_scan(digest, size, virname, root, type);
}

/* cli_hm_scan_wild will scan only size-agnostic hashes, if any */
cl_error_t cli_hm_scan_wild(const uint8_t *digest, const char **virname, const struct cli_matcher *root, cli_hash_type_t type)
{
    return hm_scan(digest, 0, virname, root, type);
}

/* free both size-specific and agnostic hash sets */
void hm_free(struct cli_matcher *root)
{
    cli_hash_type_t type;

    if (!root)
        return;

    for (type = CLI_HASH_MD5; type < CLI_HASH_AVAIL_TYPES; type++) {
        cli_arena_free(&root->hm.sets[type].recs);
        cli_arena_free(&root->hm.sets[type].sizes);
        root->hm.sets[type].count   = 0;
        root->hm.sets[type].nsizes  = 0;
        root->hm.sets[type].compact = 0;
    }
}
