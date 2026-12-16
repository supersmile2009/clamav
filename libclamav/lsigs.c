/*
 *  Logical signatures of a matcher root, stored compactly.
 *
 *  Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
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

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <stdlib.h>
#include <string.h>

#include "lsigs.h"
#include "matcher.h"
#include "names.h"
#include "others.h"

/*
 * A packed TDB: this header, then its uint32_t values, uint32_t ranges, string bytes and macro pattern ids.
 * The fields that point into those arrays in struct cli_lsig_tdb are offsets from the header here, 0 for none.
 */
struct tdb_packed {
    uint32_t size;
    uint32_t cnt[3];
    uint32_t subsigs;
    uint32_t val, range, str, macro_ptids;
    uint32_t target, engine, nos, ep, filesize, container, handlertype, intermediates, icongrp1, icongrp2;
};

/* stored strings and TDBs, by content: open addressing over offsets + 1 */
struct dedup_set {
    uint32_t *off, *hash;
    uint32_t cap, count;
};

struct cli_lsig_dedup {
    struct dedup_set strings, tdbs;
};

static uint32_t fnv1a(const uint8_t *p, size_t len)
{
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static cl_error_t dedup_grow(struct dedup_set *d)
{
    uint32_t cap = d->cap ? d->cap * 2 : 1024, i;
    uint32_t *off = calloc(cap, sizeof(uint32_t)), *hash = calloc(cap, sizeof(uint32_t));

    if (!off || !hash) {
        free(off);
        free(hash);
        return CL_EMEM;
    }
    for (i = 0; i < d->cap; i++) {
        if (d->off[i]) {
            uint32_t j = d->hash[i] & (cap - 1);
            while (off[j])
                j = (j + 1) & (cap - 1);
            off[j]  = d->off[i];
            hash[j] = d->hash[i];
        }
    }
    free(d->off);
    free(d->hash);
    d->off  = off;
    d->hash = hash;
    d->cap  = cap;
    return CL_SUCCESS;
}

/*
 * Store len bytes (aligned to 4) in the arena, or find the same bytes stored before. size_of reads the length of
 * a stored record at an offset, to compare.
 */
static cl_error_t dedup_store(struct dedup_set *d, cli_arena_t *arena, const void *data, size_t len, size_t (*size_of)(const uint8_t *), uint32_t *out)
{
    uint32_t hash = fnv1a(data, len), j;
    size_t off;

    if (d->count * 2 >= d->cap && CL_SUCCESS != dedup_grow(d))
        return CL_EMEM;
    for (j = hash & (d->cap - 1); d->off[j]; j = (j + 1) & (d->cap - 1)) {
        const uint8_t *other = arena->base + d->off[j] - 1;
        if (d->hash[j] == hash && size_of(other) == len && !memcmp(other, data, len)) {
            *out = d->off[j] - 1;
            return CL_SUCCESS;
        }
    }
    if (arena->used + len + 4 > UINT32_MAX - 1)
        return CL_EMEM;
    if (CL_SUCCESS != cli_arena_append(arena, data, len, 4, &off))
        return CL_EMEM;
    d->off[j]  = (uint32_t)off + 1;
    d->hash[j] = hash;
    d->count++;
    *out = (uint32_t)off;
    return CL_SUCCESS;
}

static size_t string_size(const uint8_t *p)
{
    return strlen((const char *)p) + 1;
}

static size_t tdb_size(const uint8_t *p)
{
    return ((const struct tdb_packed *)p)->size;
}

/* the offset of a pointer into one of the TDB's arrays, in the packed form */
static uint32_t field_off(const void *ptr, const struct cli_lsig_tdb *tdb, const struct tdb_packed *hdr)
{
    const uint8_t *p = ptr;

    if (!p)
        return 0;
    if (tdb->val && p >= (const uint8_t *)tdb->val && p < (const uint8_t *)(tdb->val + tdb->cnt[CLI_TDB_UINT]))
        return hdr->val + (uint32_t)(p - (const uint8_t *)tdb->val);
    if (tdb->range && p >= (const uint8_t *)tdb->range && p < (const uint8_t *)(tdb->range + tdb->cnt[CLI_TDB_RANGE]))
        return hdr->range + (uint32_t)(p - (const uint8_t *)tdb->range);
    if (tdb->str && p >= (const uint8_t *)tdb->str && p < (const uint8_t *)(tdb->str + tdb->cnt[CLI_TDB_STR]))
        return hdr->str + (uint32_t)(p - (const uint8_t *)tdb->str);
    cli_errmsg("cli_lsig_add: a TDB field points outside its arrays\n");
    return 0;
}

static cl_error_t pack_tdb(const struct cli_lsig_tdb *tdb, uint8_t **out, size_t *outlen)
{
    struct tdb_packed hdr;
    size_t len;
    uint8_t *buf;

    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.cnt, tdb->cnt, sizeof(hdr.cnt));
    hdr.subsigs = tdb->subsigs;
    len         = sizeof(hdr);
    if (tdb->cnt[CLI_TDB_UINT]) {
        hdr.val = (uint32_t)len;
        len += tdb->cnt[CLI_TDB_UINT] * sizeof(uint32_t);
    }
    if (tdb->cnt[CLI_TDB_RANGE]) {
        hdr.range = (uint32_t)len;
        len += tdb->cnt[CLI_TDB_RANGE] * sizeof(uint32_t);
    }
    if (tdb->cnt[CLI_TDB_STR]) {
        hdr.str = (uint32_t)len;
        len += tdb->cnt[CLI_TDB_STR];
        len = (len + 3) & ~(size_t)3;
    }
    if (tdb->macro_ptids) {
        hdr.macro_ptids = (uint32_t)len;
        len += tdb->subsigs * sizeof(uint32_t);
    }
    hdr.size = (uint32_t)len;

    hdr.target        = field_off(tdb->target, tdb, &hdr);
    hdr.engine        = field_off(tdb->engine, tdb, &hdr);
    hdr.nos           = field_off(tdb->nos, tdb, &hdr);
    hdr.ep            = field_off(tdb->ep, tdb, &hdr);
    hdr.filesize      = field_off(tdb->filesize, tdb, &hdr);
    hdr.container     = field_off(tdb->container, tdb, &hdr);
    hdr.handlertype   = field_off(tdb->handlertype, tdb, &hdr);
    hdr.intermediates = field_off(tdb->intermediates, tdb, &hdr);
    hdr.icongrp1      = field_off(tdb->icongrp1, tdb, &hdr);
    hdr.icongrp2      = field_off(tdb->icongrp2, tdb, &hdr);

    buf = calloc(1, len);
    if (!buf)
        return CL_EMEM;
    memcpy(buf, &hdr, sizeof(hdr));
    if (hdr.val)
        memcpy(buf + hdr.val, tdb->val, tdb->cnt[CLI_TDB_UINT] * sizeof(uint32_t));
    if (hdr.range)
        memcpy(buf + hdr.range, tdb->range, tdb->cnt[CLI_TDB_RANGE] * sizeof(uint32_t));
    if (hdr.str)
        memcpy(buf + hdr.str, tdb->str, tdb->cnt[CLI_TDB_STR]);
    if (hdr.macro_ptids)
        memcpy(buf + hdr.macro_ptids, tdb->macro_ptids, tdb->subsigs * sizeof(uint32_t));
    *out    = buf;
    *outlen = len;
    return CL_SUCCESS;
}

cl_error_t cli_lsig_add(struct cli_matcher *root, const struct cli_ac_lsig *lsig, const char *virname, unsigned int official)
{
    struct cli_lsig_store *store = &root->lsigs;
    struct cli_lsig_rec rec;
    uint8_t *packed = NULL;
    size_t packed_len;
    cl_error_t ret;

    if (!store->dedup) {
        store->dedup = calloc(1, sizeof(*store->dedup));
        if (!store->dedup)
            return CL_EMEM;
    }

    memset(&rec, 0, sizeof(rec));
    rec.type   = (uint8_t)lsig->type;
    rec.flag   = lsig->flag;
    rec.bc_idx = lsig->bc_idx;

    if (lsig->type == CLI_LSIG_NORMAL) {
        const char *logic = lsig->u.logic ? lsig->u.logic : "";
        if (CL_SUCCESS != (ret = dedup_store(&store->dedup->strings, &store->strings, logic, strlen(logic) + 1, string_size, &rec.logic)))
            goto done;
    } else {
        void **code = realloc(store->code, (store->ncode + 1) * sizeof(void *));
        if (!code) {
            ret = CL_EMEM;
            goto done;
        }
        store->code               = code;
        store->code[store->ncode] = lsig->u.code_start;
        rec.logic                 = store->ncode++;
    }

    if (CL_SUCCESS != (ret = pack_tdb(&lsig->tdb, &packed, &packed_len)))
        goto done;
    if (CL_SUCCESS != (ret = dedup_store(&store->dedup->tdbs, &store->tdbs, packed, packed_len, tdb_size, &rec.tdb)))
        goto done;

    if (virname && CL_SUCCESS != (ret = cli_names_add(root->names, virname, official, &rec.name)))
        goto done;

    ret = cli_arena_append(&store->recs, &rec, sizeof(rec), 4, NULL);

done:
    free(packed);
    if (CL_SUCCESS != ret)
        cli_errmsg("cli_lsig_add: Can't allocate memory for a logical signature\n");
    return ret;
}

#define TDB_FIELD(type, hdr, name) ((hdr)->name ? (type)((const uint8_t *)(hdr) + (hdr)->name) : NULL)

void cli_lsig_get(const struct cli_matcher *root, uint32_t id, struct cli_ac_lsig *lsig)
{
    const struct cli_lsig_store *store = &root->lsigs;
    const struct cli_lsig_rec *rec     = &((const struct cli_lsig_rec *)store->recs.base)[id];
    const struct tdb_packed *hdr       = (const struct tdb_packed *)(store->tdbs.base + rec->tdb);

    memset(lsig, 0, sizeof(*lsig));
    lsig->id     = id;
    lsig->bc_idx = rec->bc_idx;
    lsig->type   = (lsig_type_t)rec->type;
    lsig->flag   = rec->flag;
    if (lsig->type == CLI_LSIG_NORMAL)
        lsig->u.logic = (char *)(store->strings.base + rec->logic);
    else
        lsig->u.code_start = store->code[rec->logic];
    lsig->virname = (char *)cli_names_get(root->names, rec->name);

    memcpy(lsig->tdb.cnt, hdr->cnt, sizeof(lsig->tdb.cnt));
    lsig->tdb.subsigs       = hdr->subsigs;
    lsig->tdb.val           = TDB_FIELD(uint32_t *, hdr, val);
    lsig->tdb.range         = TDB_FIELD(uint32_t *, hdr, range);
    lsig->tdb.str           = TDB_FIELD(char *, hdr, str);
    lsig->tdb.macro_ptids   = TDB_FIELD(uint32_t *, hdr, macro_ptids);
    lsig->tdb.target        = TDB_FIELD(const uint32_t *, hdr, target);
    lsig->tdb.engine        = TDB_FIELD(const uint32_t *, hdr, engine);
    lsig->tdb.nos           = TDB_FIELD(const uint32_t *, hdr, nos);
    lsig->tdb.ep            = TDB_FIELD(const uint32_t *, hdr, ep);
    lsig->tdb.filesize      = TDB_FIELD(const uint32_t *, hdr, filesize);
    lsig->tdb.container     = TDB_FIELD(const uint32_t *, hdr, container);
    lsig->tdb.handlertype   = TDB_FIELD(const uint32_t *, hdr, handlertype);
    lsig->tdb.intermediates = TDB_FIELD(const uint32_t *, hdr, intermediates);
    lsig->tdb.icongrp1      = TDB_FIELD(const char *, hdr, icongrp1);
    lsig->tdb.icongrp2      = TDB_FIELD(const char *, hdr, icongrp2);
}

uint8_t cli_lsig_type(const struct cli_matcher *root, uint32_t id)
{
    return ((const struct cli_lsig_rec *)root->lsigs.recs.base)[id].type;
}

void cli_lsig_seal(struct cli_matcher *root)
{
    struct cli_lsig_store *store = &root->lsigs;

    if (store->dedup) {
        free(store->dedup->strings.off);
        free(store->dedup->strings.hash);
        free(store->dedup->tdbs.off);
        free(store->dedup->tdbs.hash);
        free(store->dedup);
        store->dedup = NULL;
    }
    cli_arena_seal(&store->recs);
    cli_arena_seal(&store->strings);
    cli_arena_seal(&store->tdbs);
}

void cli_lsig_free(struct cli_matcher *root)
{
    struct cli_lsig_store *store = &root->lsigs;

    cli_lsig_seal(root);
    cli_arena_free(&store->recs);
    cli_arena_free(&store->strings);
    cli_arena_free(&store->tdbs);
    free(store->code);
    store->code  = NULL;
    store->ncode = 0;
}
