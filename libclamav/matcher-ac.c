/*
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Tomasz Kojm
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

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <sys/stat.h>

#include <assert.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include "clamav.h"
#include "others.h"
#include "names.h"
#include "matcher.h"
#include "matcher-ac.h"
#include "cse.h"
#include "filetypes.h"
#include "str.h"
#include "readdb.h"
#include "default.h"
#include "filtering.h"

#include "mpool.h"

// clang-format off

#define AC_SPECIAL_ALT_CHAR             1
#define AC_SPECIAL_ALT_STR_FIXED        2
#define AC_SPECIAL_ALT_STR              3
#define AC_SPECIAL_LINE_MARKER          4
#define AC_SPECIAL_BOUNDARY             5
#define AC_SPECIAL_WORD_MARKER          6

#define AC_BOUNDARY_LEFT                0x0001
#define AC_BOUNDARY_LEFT_NEGATIVE       0x0002
#define AC_BOUNDARY_RIGHT               0x0004
#define AC_BOUNDARY_RIGHT_NEGATIVE      0x0008
#define AC_LINE_MARKER_LEFT             0x0010
#define AC_LINE_MARKER_LEFT_NEGATIVE    0x0020
#define AC_LINE_MARKER_RIGHT            0x0040
#define AC_LINE_MARKER_RIGHT_NEGATIVE   0x0080
#define AC_WORD_MARKER_LEFT             0x0100
#define AC_WORD_MARKER_LEFT_NEGATIVE    0x0200
#define AC_WORD_MARKER_RIGHT            0x0400
#define AC_WORD_MARKER_RIGHT_NEGATIVE   0x0800

static char boundary[256] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 2, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    3, 0, 2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 3, 1, 3,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 2, 0,
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

// clang-format on

/*
 * Building the compiled patterns (see the comment on struct cli_ac_body in matcher-ac.h).
 */

/* A key to index, while loading: an entry's body under one of its keys. */
struct ac_key {
    uint32_t key; /* depth << 24 | key bytes, first byte highest */
    uint32_t body;
    uint32_t entry;
    uint32_t partno; /* of the entry: sorting by it shouldn't have to read the entries */
};

/* Distinct bodies, while loading: open addressing over body offsets. */
struct ac_dedup {
    uint32_t *off;  /* body offset + 1, 0 if empty */
    uint32_t *hash; /* of the body at off */
    uint32_t cap;   /* a power of 2 */
    uint32_t count;
};

static uint32_t ac_hash(const uint8_t *p, size_t len)
{
    uint32_t h = 2166136261u; /* FNV-1a */
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static cl_error_t ac_dedup_grow(struct ac_dedup *d)
{
    uint32_t cap = d->cap ? d->cap * 2 : 4096, i;
    uint32_t *off = calloc(cap, sizeof(uint32_t)), *hash = calloc(cap, sizeof(uint32_t));

    if (!off || !hash) {
        free(off);
        free(hash);
        cli_errmsg("cli_ac_addpatt: Can't allocate memory for the pattern table\n");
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

static void ac_dedup_free(struct ac_dedup *d)
{
    if (!d)
        return;
    free(d->off);
    free(d->hash);
    free(d);
}

/* The size of a special's data in a body record, 4-byte aligned. */
static size_t ac_special_data_size(const struct cli_ac_special *sp)
{
    size_t n = 0;
    const struct cli_alt_node *alt;

    switch (sp->type) {
        case AC_SPECIAL_ALT_CHAR:
            n = sp->num;
            break;
        case AC_SPECIAL_ALT_STR_FIXED:
            n = (size_t)sp->num * sp->len[0];
            break;
        case AC_SPECIAL_ALT_STR:
            for (alt = sp->alt.v_str; alt; alt = alt->next)
                n += 4 + 2 * (size_t)alt->len;
            break;
        default:
            break;
    }
    return (n + 3) & ~(size_t)3;
}

/* A pattern that needs nothing but its units: no prefix, specials, boundaries or anchors (ch). */
static int ac_patt_is_simple(const struct cli_ac_patt *patt)
{
    return !patt->prefix_length[0] && !patt->special && !patt->boundary &&
           patt->ch[0] == CLI_MATCH_IGNORE && patt->ch[1] == CLI_MATCH_IGNORE &&
           patt->length[1] == patt->length[0] && patt->length[2] == patt->length[0];
}

/*
 * Write the body of a pattern into buf (zeroed, *size bytes), or with buf NULL, just compute *size.
 * The layout is struct cli_ac_body, the units, then the special records and their data, all offsets relative
 * to the body, so that equal patterns give equal bytes.
 */
static void ac_write_body(const struct cli_ac_patt *patt, uint8_t *buf, size_t *size)
{
    const uint16_t *units = patt->prefix ? patt->prefix : patt->pattern;
    size_t nunits         = (size_t)patt->prefix_length[0] + patt->length[0];
    size_t off, i, dataoff;
    int units16 = 0;
    struct cli_ac_body *body = (struct cli_ac_body *)buf;

    for (i = 0; i < nunits; i++) {
        if (units[i] & 0xff00) {
            units16 = 1;
            break;
        }
    }

    if (ac_patt_is_simple(patt)) {
        struct cli_ac_body_simple *sb = (struct cli_ac_body_simple *)buf;
        size_t n                      = (sizeof(*sb) + nunits * (units16 ? 2 : 1) + 3) & ~(size_t)3;
        if (!buf) {
            *size = n;
            return;
        }
        sb->flags  = AC_BODY_SIMPLE | (units16 ? AC_BODY_UNITS16 : 0);
        sb->depth  = patt->depth;
        sb->length = patt->length[0];
        if (units16)
            memcpy(buf + sizeof(*sb), units, nunits * 2);
        else
            for (i = 0; i < nunits; i++)
                buf[sizeof(*sb) + i] = (uint8_t)units[i];
        return;
    }

    off = sizeof(struct cli_ac_body) + nunits * (units16 ? 2 : 1);
    off = (off + 3) & ~(size_t)3;
    dataoff = off + (size_t)patt->special * sizeof(struct cli_ac_special_rec);
    if (!buf) {
        size_t n = dataoff;
        for (i = 0; i < patt->special; i++)
            n += ac_special_data_size(patt->special_table[i]);
        *size = n;
        return;
    }

    body->size            = (uint32_t)*size;
    body->specials        = patt->special ? (uint32_t)off : 0;
    body->boundary        = patt->boundary;
    memcpy(body->length, patt->length, sizeof(body->length));
    memcpy(body->prefix_length, patt->prefix_length, sizeof(body->prefix_length));
    memcpy(body->ch, patt->ch, sizeof(body->ch));
    memcpy(body->ch_mindist, patt->ch_mindist, sizeof(body->ch_mindist));
    memcpy(body->ch_maxdist, patt->ch_maxdist, sizeof(body->ch_maxdist));
    body->special         = patt->special;
    body->special_pattern = patt->special_pattern;
    body->depth           = patt->depth;
    body->sigopts         = patt->sigopts;
    body->flags           = units16 ? AC_BODY_UNITS16 : 0;

    if (units16)
        memcpy(buf + sizeof(struct cli_ac_body), units, nunits * 2);
    else
        for (i = 0; i < nunits; i++)
            buf[sizeof(struct cli_ac_body) + i] = (uint8_t)units[i];

    for (i = 0; i < patt->special; i++) {
        const struct cli_ac_special *sp = patt->special_table[i];
        struct cli_ac_special_rec *rec  = (struct cli_ac_special_rec *)(buf + off) + i;
        uint8_t *data                   = buf + dataoff;
        const struct cli_alt_node *alt;
        uint16_t j;

        rec->data     = (uint32_t)dataoff;
        rec->type     = sp->type;
        rec->negative = sp->negative;
        rec->num      = sp->num;
        rec->len[0]   = sp->len[0];
        rec->len[1]   = sp->len[1];
        switch (sp->type) {
            case AC_SPECIAL_ALT_CHAR:
                memcpy(data, sp->alt.byte, sp->num);
                break;
            case AC_SPECIAL_ALT_STR_FIXED:
                for (j = 0; j < sp->num; j++)
                    memcpy(data + (size_t)j * sp->len[0], sp->alt.f_str[j], sp->len[0]);
                break;
            case AC_SPECIAL_ALT_STR:
                for (alt = sp->alt.v_str; alt; alt = alt->next) {
                    uint16_t hdr[2];
                    hdr[0] = alt->len;
                    hdr[1] = alt->unique;
                    memcpy(data, hdr, 4);
                    memcpy(data + 4, alt->str, 2 * (size_t)alt->len);
                    data += 4 + 2 * (size_t)alt->len;
                }
                break;
            default:
                break;
        }
        dataoff += ac_special_data_size(sp);
    }
}

/* Store the body of a pattern, or find the same body stored before. */
static cl_error_t ac_store_body(struct cli_matcher *root, const struct cli_ac_patt *patt, uint32_t *body_off)
{
    struct cli_ac_store *ac = &root->ac;
    struct ac_dedup *d;
    uint8_t *buf;
    size_t size, off;
    uint32_t hash, j;
    cl_error_t ret;

    if (!ac->dedup) {
        ac->dedup = calloc(1, sizeof(*ac->dedup));
        if (!ac->dedup)
            return CL_EMEM;
    }
    d = ac->dedup;
    if (d->count * 2 >= d->cap && CL_SUCCESS != (ret = ac_dedup_grow(d)))
        return ret;

    ac_write_body(patt, NULL, &size);
    if (ac->bodies.used + size > UINT32_MAX) {
        cli_errmsg("cli_ac_addpatt: too many patterns\n");
        return CL_EMEM;
    }
    /* write it at the end of the arena; it stays there unless an equal body is found */
    buf = cli_arena_alloc(&ac->bodies, size, 4, &off);
    if (!buf)
        return CL_EMEM;
    ac_write_body(patt, buf, &size);
    hash = ac_hash(buf, size);

    for (j = hash & (d->cap - 1); d->off[j]; j = (j + 1) & (d->cap - 1)) {
        struct cli_ac_body_view other;
        cli_ac_body_get(root, d->off[j] - 1, &other);
        if (d->hash[j] == hash && other.b.size == size && !memcmp(other.rec, ac->bodies.base + off, size)) {
            cli_arena_truncate(&ac->bodies, off);
            *body_off = d->off[j] - 1;
            return CL_SUCCESS;
        }
    }
    d->off[j]  = (uint32_t)off + 1;
    d->hash[j] = hash;
    d->count++;
    *body_off = (uint32_t)off;
    return CL_SUCCESS;
}

/* Add the keys of an entry: its first `depth` bytes, with both cases of letters if it's nocase. */
static cl_error_t ac_add_keys(struct cli_matcher *root, const struct cli_ac_patt *patt, uint32_t body, uint32_t entry)
{
    uint8_t variants[4][2], nvariants[4];
    unsigned i, combo, ncombos = 1;

    for (i = 0; i < patt->depth; i++) {
        uint8_t b      = (uint8_t)(patt->pattern[i] & 0xff);
        variants[i][0] = b;
        nvariants[i]   = 1;
        if ((patt->sigopts & ACPATT_OPTION_NOCASE) && b < 0x80 && isalpha(b) && (uint8_t)CLI_NOCASEI(b) != b) {
            variants[i][1] = (uint8_t)CLI_NOCASEI(b);
            nvariants[i]   = 2;
        }
        ncombos *= nvariants[i];
    }

    for (combo = 0; combo < ncombos; combo++) {
        struct ac_key k;
        unsigned c = combo;
        k.key      = (uint32_t)patt->depth << 24;
        for (i = 0; i < patt->depth; i++) {
            k.key |= (uint32_t)variants[i][c % nvariants[i]] << (8 * (patt->depth - 1 - i));
            c /= nvariants[i];
        }
        k.body   = body;
        k.entry  = entry;
        k.partno = patt->partno;
        if (CL_SUCCESS != cli_arena_append(&root->ac.keys, &k, sizeof(k), 4, NULL)) {
            cli_errmsg("cli_ac_addpatt: Can't allocate memory for the pattern keys\n");
            return CL_EMEM;
        }
    }
    return CL_SUCCESS;
}

static const struct cli_ac_offset ac_offset_any = {{CLI_OFF_ANY, 0, 0, 0}, CLI_OFF_ANY, CLI_OFF_ANY};

/* The offset constraints of an entry. */
static inline const struct cli_ac_offset *ac_entry_offset(const struct cli_matcher *root, const struct cli_ac_entry *e)
{
    if (!e->offset)
        return &ac_offset_any;
    return &((const struct cli_ac_offset *)root->ac.offsets.base)[e->offset - 1];
}

static inline const char *ac_entry_virname(const struct cli_matcher *root, const struct cli_ac_entry *e)
{
    if (e->flags & (AC_ENTRY_LSIG | AC_ENTRY_CUSTOM))
        return NULL;
    return cli_names_get(root->names, e->ref);
}

static inline void *ac_entry_customdata(const struct cli_matcher *root, const struct cli_ac_entry *e)
{
    if (e->flags & AC_ENTRY_CUSTOM)
        return root->ac.customdata[e->ref];
    return NULL;
}

/*
 * Add a pattern. Its fields are copied: the caller keeps (and frees) the cli_ac_patt and what it points to.
 * pattern->virname is stored as it is (the caller formats it); for a logical subsignature it is not used.
 * The entry's id is root->ac_patterns - 1 on return.
 */
cl_error_t cli_ac_addpatt(struct cli_matcher *root, struct cli_ac_patt *pattern)
{
    struct cli_ac_store *ac = &root->ac;
    struct cli_ac_entry entry_view, *entry = &entry_view;
    struct cli_ac_entry_rec rec;
    uint16_t len = MIN(root->ac_maxdepth, pattern->length[0]);
    uint16_t i;
    uint32_t body, id;
    size_t entry_off;
    cl_error_t ret;

    if (!ac->initialized) {
        cli_errmsg("cli_ac_addpatt: AC pattern matcher is not initialised\n");
        return CL_EARG;
    }
    if (ac->built) {
        cli_errmsg("cli_ac_addpatt: patterns can't be added to a compiled matcher\n");
        return CL_EARG;
    }

    for (i = 0; i < len; i++) {
        if (pattern->pattern[i] & CLI_MATCH_WILDCARD) {
            len = i;
            break;
        }
    }

    if (len < root->ac_mindepth) {
        /* cli_errmsg("cli_ac_addpatt: Signature for %s is too short\n", pattern->virname); */
        return CL_EMALFDB;
    }
    pattern->depth = (uint8_t)len;

    if (CL_SUCCESS != (ret = ac_store_body(root, pattern, &body)))
        return ret;

    id = root->ac_patterns;
    memset(entry, 0, sizeof(*entry));
    entry_off      = ac->entries.used;
    entry->body    = body;
    entry->sigid   = pattern->sigid;
    entry->mindist = pattern->mindist;
    entry->maxdist = pattern->maxdist;
    entry->parts   = pattern->parts;
    entry->partno  = pattern->partno;
    entry->type    = pattern->type;
    entry->rtype   = pattern->rtype;

    if (pattern->lsigid[0]) {
        entry->flags  = AC_ENTRY_LSIG;
        entry->ref    = pattern->lsigid[1];
        entry->subsig = (uint8_t)pattern->lsigid[2];
    } else if (pattern->customdata) {
        void **table = realloc(ac->customdata, (ac->ncustomdata + 1) * sizeof(void *));
        if (!table)
            goto nomem;
        ac->customdata                  = table;
        ac->customdata[ac->ncustomdata] = pattern->customdata;
        entry->flags                    = AC_ENTRY_CUSTOM;
        entry->ref                      = ac->ncustomdata++;
    } else if (pattern->virname) {
        if (!root->names || CL_SUCCESS != (ret = cli_names_add(root->names, pattern->virname, 1, &entry->ref)))
            goto fail;
    } else {
        entry->ref = CLI_NAME_NONE;
    }

    /* Offsets: none stored when nothing reads them (see cli_ac_scanbuff), which is "any offset". */
    if (pattern->offset_min != CLI_OFF_ANY || pattern->offdata[0] == CLI_OFF_VERSION || pattern->offdata[0] == CLI_OFF_MACRO) {
        struct cli_ac_offset o;
        memcpy(o.offdata, pattern->offdata, sizeof(o.offdata));
        o.offset_min = pattern->offset_min;
        o.offset_max = pattern->offset_max;
        if (CL_SUCCESS != cli_arena_append(&ac->offsets, &o, sizeof(o), 4, NULL))
            goto nomem;
        entry->offset = (uint32_t)(ac->offsets.used / sizeof(o));
    }

    memset(&rec, 0, sizeof(rec));
    rec.body   = entry->body;
    rec.ref    = entry->ref;
    rec.partno = entry->partno;
    rec.subsig = entry->subsig;
    rec.flags  = entry->flags;
    if (entry->sigid || entry->mindist || entry->maxdist || entry->offset || entry->parts || entry->type || entry->rtype) {
        struct cli_ac_entry_ext ext;
        memset(&ext, 0, sizeof(ext));
        ext.sigid   = entry->sigid;
        ext.mindist = entry->mindist;
        ext.maxdist = entry->maxdist;
        ext.offset  = entry->offset;
        ext.parts   = entry->parts;
        ext.type    = entry->type;
        ext.rtype   = entry->rtype;
        if (CL_SUCCESS != cli_arena_append(&ac->exts, &ext, sizeof(ext), 4, NULL))
            goto nomem;
        rec.ext = (uint32_t)(ac->exts.used / sizeof(ext));
    }
    if (CL_SUCCESS != cli_arena_append(&ac->entries, &rec, sizeof(rec), 4, NULL))
        goto nomem;

    if (CL_SUCCESS != (ret = ac_add_keys(root, pattern, body, id)))
        goto fail;

    root->ac_patterns++;
    return CL_SUCCESS;

nomem:
    cli_errmsg("cli_ac_addpatt: Can't allocate memory for the pattern\n");
    ret = CL_EMEM;
fail:
    cli_arena_truncate(&ac->entries, entry_off);
    return ret;
}

/* Sorting the keys: by slot (2-byte prefix, then the 2-byte key itself before the 3-byte keys by third byte),
 * then body, then the entries as the matcher wants them in a chain: by partno, then as loaded. */
static inline uint32_t ac_slot_order(uint32_t key)
{
    uint32_t depth = key >> 24, bytes = key & 0xffffff;
    if (depth == 2)
        return bytes << 9;
    return ((bytes >> 8) << 9) | 256 | (bytes & 0xff);
}

static int ac_key_cmp(const void *a, const void *b)
{
    const struct ac_key *ka = a, *kb = b;
    uint32_t sa = ac_slot_order(ka->key), sb = ac_slot_order(kb->key);

    if (sa != sb)
        return sa < sb ? -1 : 1;
    if (ka->body != kb->body)
        return ka->body < kb->body ? -1 : 1;
    if (ka->partno != kb->partno)
        return ka->partno < kb->partno ? -1 : 1;
    return ka->entry < kb->entry ? -1 : (ka->entry > kb->entry);
}

/* A head while the index is built. */
struct ac_head_build {
    struct cli_ac_head h;
    uint32_t count; /* its entries */
    uint32_t first; /* its first entry id */
};

/* Heads in a slot as the matcher walks them: lowest partno first (it stops at the first it can't use yet), then
 * longer chains, then as loaded. */
static int ac_head_cmp(const void *a, const void *b)
{
    const struct ac_head_build *ha = a, *hb = b;

    if (ha->h.partno != hb->h.partno)
        return ha->h.partno < hb->h.partno ? -1 : 1;
    if (ha->count != hb->count)
        return ha->count > hb->count ? -1 : 1;
    return ha->first < hb->first ? -1 : (ha->first > hb->first);
}

static inline uint32_t ac_head_count(const uint32_t *chains, const struct cli_ac_head *head)
{
    return (head->flags & AC_HEAD_CHAIN) ? chains[head->entries] : 1;
}

/* entry c of a head */
static inline uint32_t ac_head_entry(const uint32_t *chains, const struct cli_ac_head *head, uint32_t c)
{
    return (head->flags & AC_HEAD_CHAIN) ? chains[head->entries + 1 + c] : head->entries;
}

static void ac_head_check(const struct cli_matcher *root, struct cli_ac_head *head)
{
    struct cli_ac_body_view body;
    uint32_t start, end, i;

    cli_ac_body_get(root, head->body, &body);
    start = (uint32_t)body.b.prefix_length[0] + body.b.depth;
    end   = (uint32_t)body.b.prefix_length[0] + body.b.length[0];

    head->check    = 0;
    head->checklen = 0;
    for (i = start; i < end && head->checklen < 4; i++) {
        uint16_t unit = cli_ac_view_unit(&body, i);
        if (unit & 0xff00)
            break;
        head->check |= (uint32_t)unit << (8 * head->checklen);
        head->checklen++;
    }
}

static void ac_head_flags(const struct cli_matcher *root, struct cli_ac_head *head)
{
    struct cli_ac_entry ev, *e = &ev;
    const struct cli_ac_offset *o;

    if (head->flags & AC_HEAD_CHAIN)
        return;
    cli_ac_entry_get(root, head->entries, &ev);
    o = ac_entry_offset(root, e);
    if (o->offdata[0] != CLI_OFF_VERSION && o->offdata[0] != CLI_OFF_MACRO && o->offset_min != CLI_OFF_ANY &&
        (!e->sigid || e->partno == 1))
        head->flags |= AC_HEAD_PREFILTER;
}

cl_error_t cli_ac_buildtrie(struct cli_matcher *root)
{
    struct cli_ac_store *ac = &root->ac;
    struct ac_key *keys;
    size_t nkeys, i;
    uint32_t *prefix_of;
    uint32_t nslots = 0, nbodies;
    cl_error_t ret  = CL_EMEM;
    struct ac_head_build *slot_heads = NULL;
    size_t slot_heads_cap          = 0;

    if (!root)
        return CL_EMALFDB;

    if (!ac->initialized) {
        cli_dbgmsg("cli_ac_buildtrie: AC pattern matcher is not initialised\n");
        return CL_SUCCESS;
    }
    if (ac->built)
        return CL_SUCCESS;

    if (root->filter)
        cli_dbgmsg("Using filter for trie %d\n", root->type);

    nbodies = ac->dedup ? ac->dedup->count : 0;
    ac_dedup_free(ac->dedup);
    ac->dedup = NULL;

    prefix_of = cli_arena_alloc(&ac->prefix_of, 65536 * sizeof(uint32_t), 4, NULL);
    if (!prefix_of)
        goto done;

    nkeys = ac->keys.used / sizeof(struct ac_key);
    keys  = (struct ac_key *)ac->keys.base;
    if (nkeys)
        cli_qsort(keys, nkeys, sizeof(*keys), ac_key_cmp);

    for (i = 0; i < nkeys;) {
        uint32_t key = keys[i].key, depth = key >> 24;
        uint32_t p2  = depth == 2 ? (key & 0xffff) : ((key >> 8) & 0xffff);
        struct cli_ac_prefix2 *pfx;
        size_t slot_end, nheads = 0, h;
        uint32_t slot_start_head;

        /* the 2-byte prefix of this key */
        prefix_of = (uint32_t *)ac->prefix_of.base;
        if (!prefix_of[p2]) {
            pfx = cli_arena_alloc(&ac->prefixes, sizeof(*pfx), 8, NULL);
            if (!pfx)
                goto done;
            pfx->slot2    = AC_NO_SLOT;
            pfx->slot3    = AC_NO_SLOT;
            prefix_of[p2] = (uint32_t)(ac->prefixes.used / sizeof(*pfx));
        }
        pfx = &((struct cli_ac_prefix2 *)ac->prefixes.base)[prefix_of[p2] - 1];
        if (depth == 2) {
            pfx->slot2 = nslots;
        } else {
            uint8_t c = key & 0xff;
            if (pfx->slot3 == AC_NO_SLOT)
                pfx->slot3 = nslots;
            pfx->bits[c >> 6] |= (uint64_t)1 << (c & 63);
        }

        /* the heads of this slot: one per body */
        for (slot_end = i; slot_end < nkeys && keys[slot_end].key == key; slot_end++)
            ;
        while (i < slot_end) {
            size_t j;
            struct ac_head_build *hb;
            struct cli_ac_head *head;
            for (j = i; j < slot_end && keys[j].body == keys[i].body; j++)
                ;
            if (nheads == slot_heads_cap) {
                size_t cap               = slot_heads_cap ? slot_heads_cap * 2 : 64;
                struct ac_head_build *grow = realloc(slot_heads, cap * sizeof(*slot_heads));
                if (!grow)
                    goto done;
                slot_heads     = grow;
                slot_heads_cap = cap;
            }
            hb = &slot_heads[nheads++];
            memset(hb, 0, sizeof(*hb));
            head         = &hb->h;
            hb->count    = (uint32_t)(j - i);
            hb->first    = keys[i].entry;
            head->body   = keys[i].body;
            head->partno = (uint16_t)keys[i].partno;
            if (hb->count == 1) {
                head->entries = keys[i].entry;
            } else {
                size_t k;
                head->flags |= AC_HEAD_CHAIN;
                head->entries = (uint32_t)(ac->chains.used / sizeof(uint32_t));
                if (CL_SUCCESS != cli_arena_append(&ac->chains, &hb->count, sizeof(uint32_t), 4, NULL))
                    goto done;
                for (k = i; k < j; k++)
                    if (CL_SUCCESS != cli_arena_append(&ac->chains, &keys[k].entry, sizeof(uint32_t), 4, NULL))
                        goto done;
            }
            ac_head_check(root, head);
            ac_head_flags(root, head);
            i = j;
        }
        if (nheads > 1)
            cli_qsort(slot_heads, nheads, sizeof(*slot_heads), ac_head_cmp);

        slot_start_head = (uint32_t)(ac->heads.used / sizeof(struct cli_ac_head));
        if (CL_SUCCESS != cli_arena_append(&ac->slots, &slot_start_head, sizeof(uint32_t), 4, NULL))
            goto done;
        for (h = 0; h < nheads; h++)
            if (CL_SUCCESS != cli_arena_append(&ac->heads, &slot_heads[h].h, sizeof(slot_heads[h].h), 4, NULL))
                goto done;
        nslots++;
    }
    {
        uint32_t end = (uint32_t)(ac->heads.used / sizeof(struct cli_ac_head));
        if (CL_SUCCESS != cli_arena_append(&ac->slots, &end, sizeof(end), 4, NULL))
            goto done;
    }

    cli_dbgmsg("cli_ac_buildtrie: %u patterns, %u bodies (%zu bytes), %zu keys in %u slots, %zu heads, %zu prefixes\n",
               root->ac_patterns, nbodies, ac->bodies.used, nkeys, nslots,
               ac->heads.used / sizeof(struct cli_ac_head), ac->prefixes.used / sizeof(struct cli_ac_prefix2));

    cli_arena_free(&ac->keys);
    cli_arena_seal(&ac->bodies);
    cli_arena_seal(&ac->entries);
    cli_arena_seal(&ac->exts);
    cli_arena_seal(&ac->offsets);
    cli_arena_seal(&ac->reloff);
    cli_arena_seal(&ac->heads);
    cli_arena_seal(&ac->chains);
    cli_arena_seal(&ac->slots);
    cli_arena_seal(&ac->prefixes);
    cli_arena_seal(&ac->prefix_of);
    ac->built = 1;
    ret       = CL_SUCCESS;

done:
    free(slot_heads);
    if (ret != CL_SUCCESS)
        cli_errmsg("cli_ac_buildtrie: Can't allocate memory for the pattern index\n");
    return ret;
}

cl_error_t cli_ac_init(struct cli_matcher *root, uint8_t mindepth, uint8_t maxdepth, uint8_t dconf_prefiltering)
{
#ifdef USE_MPOOL
    assert(root->mempool && "mempool must be initialized");
#endif

    /* The index is a table of 2-byte prefixes with a set of third bytes each, so keys are at most 3 bytes.
     * A deeper trie only reports the same matches with fewer candidates to verify. */
    if (maxdepth > 3)
        maxdepth = 3;
    if (mindepth > maxdepth)
        mindepth = maxdepth;

    memset(&root->ac, 0, sizeof(root->ac));
    root->ac_mindepth = mindepth;
    root->ac_maxdepth = maxdepth;

    if (!root->names) {
        /* a matcher outside an engine (unit tests, the phishing suffix matcher) keeps its own names */
        root->names = malloc(sizeof(*root->names));
        if (!root->names || CL_SUCCESS != cli_names_init(root->names)) {
            free(root->names);
            root->names = NULL;
            cli_errmsg("cli_ac_init: Can't allocate memory for signature names\n");
            return CL_EMEM;
        }
        root->ac.own_names = 1;
    }

    if (cli_mtargets[root->type].enable_prefiltering && dconf_prefiltering) {
        root->filter = MPOOL_MALLOC(root->mempool, sizeof(*root->filter));
        if (!root->filter) {
            cli_errmsg("cli_ac_init: Can't allocate memory for ac_root->filter\n");
            return CL_EMEM;
        }
        filter_init(root->filter);
    }

    root->ac.initialized = 1;
    return CL_SUCCESS;
}

#ifdef USE_MPOOL
#define mpool_ac_free_special(a, b) ac_free_special(a, b)
static void ac_free_special(mpool_t *mempool, struct cli_ac_patt *p)
#else
#define mpool_ac_free_special(a, b) ac_free_special(b)
static void ac_free_special(struct cli_ac_patt *p)
#endif
{
    unsigned int i, j;
    struct cli_ac_special *a1;
    struct cli_alt_node *b1, *b2;

    if (!p->special)
        return;

    for (i = 0; i < p->special; i++) {
        a1 = p->special_table[i];
        if (a1->type == AC_SPECIAL_ALT_CHAR) {
            MPOOL_FREE(mempool, (a1->alt).byte);
        } else if (a1->type == AC_SPECIAL_ALT_STR_FIXED) {
            for (j = 0; j < a1->num; j++)
                MPOOL_FREE(mempool, (a1->alt).f_str[j]);
            MPOOL_FREE(mempool, (a1->alt).f_str);
        } else if (a1->type == AC_SPECIAL_ALT_STR) {
            b1 = (a1->alt).v_str;
            while (b1) {
                b2 = b1->next;
                MPOOL_FREE(mempool, b1->str);
                MPOOL_FREE(mempool, b1);
                b1 = b2;
            }
        }
        MPOOL_FREE(mempool, a1);
    }
    MPOOL_FREE(mempool, p->special_table);
}

void cli_ac_free(struct cli_matcher *root)
{
    struct cli_ac_store *ac = &root->ac;

    cli_arena_free(&ac->bodies);
    cli_arena_free(&ac->entries);
    cli_arena_free(&ac->exts);
    cli_arena_free(&ac->offsets);
    cli_arena_free(&ac->reloff);
    cli_arena_free(&ac->heads);
    cli_arena_free(&ac->chains);
    cli_arena_free(&ac->slots);
    cli_arena_free(&ac->prefixes);
    cli_arena_free(&ac->prefix_of);
    cli_arena_free(&ac->keys);
    ac_dedup_free(ac->dedup);
    ac->dedup = NULL;
    free(ac->customdata);
    ac->customdata  = NULL;
    ac->ncustomdata = 0;
    if (ac->own_names && root->names) {
        cli_names_free(root->names);
        free(root->names);
        root->names = NULL;
    }
    ac->initialized = ac->built = ac->own_names = 0;

    if (root->filter) {
        MPOOL_FREE(root->mempool, root->filter);
        root->filter = NULL;
    }
}

/*
 * In parse_only mode this function returns -1 on error or the max subsig id
 */
int cli_ac_chklsig(const char *expr, const char *end, uint32_t *lsigcnt, unsigned int *cnt, uint64_t *ids, unsigned int parse_only)
{
    unsigned int i, len = end - expr, pth = 0, opoff = 0, op1off = 0, val;
    unsigned int blkend = 0, id, modval1, modval2 = 0, lcnt = 0, rcnt = 0, tcnt, modoff = 0;
    uint64_t lids = 0, rids = 0, tids;
    int ret, lval, rval;
    char op = 0, op1 = 0, mod = 0, blkmod = 0;
    const char *lstart = expr, *lend = NULL, *rstart = NULL, *rend = end, *pt;

    for (i = 0; i < len; i++) {
        switch (expr[i]) {
            case '(':
                pth++;
                break;

            case ')':
                if (!pth) {
                    cli_errmsg("cli_ac_chklsig: Syntax error: Missing opening parenthesis\n");
                    return -1;
                }
                pth--;
                /* fall-through */

            case '>':
            case '<':
            case '=':
                mod    = expr[i];
                modoff = i;
                break;

            default:
                if (strchr("&|", expr[i])) {
                    if (!pth) {
                        op    = expr[i];
                        opoff = i;
                    } else if (pth == 1) {
                        op1    = expr[i];
                        op1off = i;
                    }
                }
        }

        if (op)
            break;

        if (op1 && !pth) {
            blkend = i;
            if (expr[i + 1] == '>' || expr[i + 1] == '<' || expr[i + 1] == '=') {
                blkmod = expr[i + 1];

                ret = sscanf(&expr[i + 2], "%u,%u", &modval1, &modval2);
                if (ret != 2)
                    ret = sscanf(&expr[i + 2], "%u", &modval1);

                if (!ret || ret == EOF) {
                    cli_errmsg("chklexpr: Syntax error: Missing number after '%c'\n", expr[i + 1]);
                    return -1;
                }

                for (i += 2; i + 1 < len && (isdigit(expr[i + 1]) || expr[i + 1] == ','); i++) {
                    continue;
                }
            }

            if (&expr[i + 1] == rend)
                break;
            else
                blkmod = 0;
        }
    }

    if (pth) {
        cli_errmsg("cli_ac_chklsig: Syntax error: Missing closing parenthesis\n");
        return -1;
    }

    if (!op && !op1) {
        if (expr[0] == '(')
            return cli_ac_chklsig(++expr, --end, lsigcnt, cnt, ids, parse_only);

        ret = sscanf(expr, "%u", &id);
        if (!ret || ret == EOF) {
            cli_errmsg("cli_ac_chklsig: Can't parse %s\n", expr);
            return -1;
        }

        if (parse_only)
            val = id;
        else
            val = lsigcnt[id];

        if (mod) {
            pt  = expr + modoff + 1;
            ret = sscanf(pt, "%u", &modval1);
            if (!ret || ret == EOF) {
                cli_errmsg("chklexpr: Syntax error: Missing number after '%c'\n", mod);
                return -1;
            }

            if (!parse_only) {
                switch (mod) {
                    case '=':
                        if (val != modval1)
                            return 0;
                        break;
                    case '<':
                        if (val >= modval1)
                            return 0;
                        break;
                    case '>':
                        if (val <= modval1)
                            return 0;
                        break;
                    default:
                        return 0;
                }

                *cnt += val;
                *ids |= (uint64_t)1 << id;
                return 1;
            }
        }

        if (parse_only) {
            return val;
        } else {
            if (val) {
                *cnt += val;
                *ids |= (uint64_t)1 << id;
                return 1;
            } else {
                return 0;
            }
        }
    }

    if (!op) {
        op    = op1;
        opoff = op1off;
        lstart++;
        rend = &expr[blkend];
    }

    if (!opoff) {
        cli_errmsg("cli_ac_chklsig: Syntax error: Missing left argument\n");
        return -1;
    }

    lend = &expr[opoff];
    if (opoff + 1 == len) {
        cli_errmsg("cli_ac_chklsig: Syntax error: Missing right argument\n");
        return -1;
    }

    rstart = &expr[opoff + 1];

    lval = cli_ac_chklsig(lstart, lend, lsigcnt, &lcnt, &lids, parse_only);
    if (lval == -1) {
        cli_errmsg("cli_ac_chklsig: Calculation of lval failed\n");
        return -1;
    }

    rval = cli_ac_chklsig(rstart, rend, lsigcnt, &rcnt, &rids, parse_only);
    if (rval == -1) {
        cli_errmsg("cli_ac_chklsig: Calculation of rval failed\n");
        return -1;
    }

    if (parse_only) {
        switch (op) {
            case '&':
            case '|':
                return MAX(lval, rval);
            default:
                cli_errmsg("cli_ac_chklsig: Incorrect operator type\n");
                return -1;
        }
    } else {
        switch (op) {
            case '&':
                ret = lval && rval;
                break;
            case '|':
                ret = lval || rval;
                break;
            default:
                cli_errmsg("cli_ac_chklsig: Incorrect operator type\n");
                return -1;
        }

        if (!blkmod) {
            if (ret) {
                *cnt += lcnt + rcnt;
                *ids |= lids | rids;
            }

            return ret;
        } else {
            if (ret) {
                tcnt = lcnt + rcnt;
                tids = lids | rids;
            } else {
                tcnt = 0;
                tids = 0;
            }

            switch (blkmod) {
                case '=':
                    if (tcnt != modval1)
                        return 0;
                    break;
                case '<':
                    if (tcnt >= modval1)
                        return 0;
                    break;
                case '>':
                    if (tcnt <= modval1)
                        return 0;
                    break;
                default:
                    return 0;
            }

            if (modval2) {
                val = 0;
                while (tids) {
                    val += tids & (uint64_t)1;
                    tids >>= 1;
                }

                if (val < modval2)
                    return 0;
            }

            *cnt += tcnt;
            return 1;
        }
    }
}

inline static int ac_findmatch_special(const unsigned char *buffer, uint32_t offset, uint32_t bp, uint32_t fileoffset, uint32_t length,
                                       const struct cli_ac_body_view *pattern, uint32_t pp, uint16_t specialcnt, uint32_t *start, uint32_t *end, int rev);
static int ac_backward_match_branch(const unsigned char *buffer, uint32_t bp, uint32_t offset, uint32_t length, uint32_t fileoffset,
                                    const struct cli_ac_body_view *pattern, uint32_t pp, uint16_t specialcnt, uint32_t *start, uint32_t *end);
static int ac_forward_match_branch(const unsigned char *buffer, uint32_t bp, uint32_t offset, uint32_t length, uint32_t fileoffset,
                                   const struct cli_ac_body_view *pattern, uint32_t pp, uint16_t specialcnt, uint32_t *start, uint32_t *end);

/* call only by ac_findmatch_special! Does not handle recursive specials */
#define AC_MATCH_CHAR2(p, b)                                         \
    switch (wc = p & CLI_MATCH_METADATA) {                           \
        case CLI_MATCH_CHAR:                                         \
            if ((unsigned char)p != b)                               \
                match = 0;                                           \
            break;                                                   \
                                                                     \
        case CLI_MATCH_NOCASE:                                       \
            if ((unsigned char)(p & 0xff) != CLI_NOCASE(b))          \
                match = 0;                                           \
            break;                                                   \
                                                                     \
        case CLI_MATCH_IGNORE:                                       \
            break;                                                   \
                                                                     \
        case CLI_MATCH_NIBBLE_HIGH:                                  \
            if ((unsigned char)(p & 0x00f0) != (b & 0xf0))           \
                match = 0;                                           \
            break;                                                   \
                                                                     \
        case CLI_MATCH_NIBBLE_LOW:                                   \
            if ((unsigned char)(p & 0x000f) != (b & 0x0f))           \
                match = 0;                                           \
            break;                                                   \
                                                                     \
        default:                                                     \
            cli_errmsg("ac_findmatch: Unknown metatype 0x%x\n", wc); \
            match = 0;                                               \
    }

/* call only by ac_XX_match_branch! */
#define AC_MATCH_CHAR(p, b, rev)                                                              \
    switch (wc = p & CLI_MATCH_METADATA) {                                                    \
        case CLI_MATCH_CHAR:                                                                  \
            if ((unsigned char)p != b)                                                        \
                match = 0;                                                                    \
            break;                                                                            \
                                                                                              \
        case CLI_MATCH_NOCASE:                                                                \
            if ((unsigned char)(p & 0xff) != CLI_NOCASE(b))                                   \
                match = 0;                                                                    \
            break;                                                                            \
                                                                                              \
        case CLI_MATCH_IGNORE:                                                                \
            break;                                                                            \
                                                                                              \
        case CLI_MATCH_SPECIAL:                                                               \
            /* >1 = movement, 0 = fail, <1 = resolved in branch */                            \
            if ((match = ac_findmatch_special(buffer, offset, bp, fileoffset, length,         \
                                              pattern, i, specialcnt, start, end, rev)) <= 0) \
                return match;                                                                 \
                                                                                              \
            if (!rev) {                                                                       \
                bp += (match - 1); /* -1 is for bp++ in parent loop */                        \
                specialcnt++;                                                                 \
            } else {                                                                          \
                bp = bp + 1 - match; /* +1 is for bp-- in parent loop */                      \
                specialcnt--;                                                                 \
            }                                                                                 \
                                                                                              \
            break;                                                                            \
                                                                                              \
        case CLI_MATCH_NIBBLE_HIGH:                                                           \
            if ((unsigned char)(p & 0x00f0) != (b & 0xf0))                                    \
                match = 0;                                                                    \
            break;                                                                            \
                                                                                              \
        case CLI_MATCH_NIBBLE_LOW:                                                            \
            if ((unsigned char)(p & 0x000f) != (b & 0x0f))                                    \
                match = 0;                                                                    \
            break;                                                                            \
                                                                                              \
        default:                                                                              \
            cli_errmsg("ac_findmatch: Unknown metatype 0x%x\n", wc);                          \
            match = 0;                                                                        \
    }

/* special handler */
inline static int ac_findmatch_special(const unsigned char *buffer, uint32_t offset, uint32_t bp, uint32_t fileoffset, uint32_t length,
                                       const struct cli_ac_body_view *pattern, uint32_t pp, uint16_t specialcnt, uint32_t *start, uint32_t *end, int rev)
{
    int match, cmp;
    uint16_t j, b = buffer[bp];
    uint16_t wc;
    uint32_t subbp;
    const struct cli_ac_special_rec *special = (const struct cli_ac_special_rec *)(pattern->rec + pattern->b.specials) + specialcnt;
    const uint8_t *data                      = pattern->rec + special->data;
    const uint8_t *node;
    uint16_t n, alt_len = 0, alt_unique;
    const uint16_t *alt_str;

    match = special->negative;

    switch (special->type) {
        case AC_SPECIAL_ALT_CHAR: /* single-byte */
            for (j = 0; j < special->num; j++) {
                cmp = b - data[j];
                if (cmp == 0) {
                    match = !special->negative;
                    break;
                } else if (cmp < 0)
                    break;
            }
            break;

        case AC_SPECIAL_ALT_STR_FIXED: /* fixed length multi-byte */
            if (!rev) {
                if (bp + special->len[0] > length)
                    break;
                subbp = bp;
            } else {
                if (bp < (uint32_t)(special->len[0] - 1))
                    break;
                subbp = bp - (uint32_t)(special->len[0] - 1);
            }

            match *= special->len[0];
            for (j = 0; j < special->num; j++) {
                cmp = memcmp(&buffer[subbp], data + (size_t)j * special->len[0], special->len[0]);
                if (cmp == 0) {
                    match = (!special->negative) * special->len[0];
                    break;
                } else if (cmp < 0)
                    break;
            }
            break;

        case AC_SPECIAL_ALT_STR: /* generic */
            /* nodes: uint16_t len, uint16_t unique, len units */
            for (n = 0, node = data; n < special->num; n++, node += 4 + 2 * (size_t)alt_len) {
                memcpy(&alt_len, node, sizeof(alt_len));
                memcpy(&alt_unique, node + 2, sizeof(alt_unique));
                alt_str = (const uint16_t *)(node + 4);
                if (!rev) {
                    if (bp + alt_len > length)
                        continue;
                    subbp = bp;
                } else {
                    if (bp < (uint32_t)(alt_len - 1))
                        continue;
                    subbp = bp - (uint32_t)(alt_len - 1);
                }

                /* note that generic alternates CANNOT be negated */
                match = 1;
                for (j = 0; j < alt_len; j++) {
                    AC_MATCH_CHAR2(alt_str[j], buffer[subbp + j]);
                    if (!match)
                        break;
                }
                if (match) {
                    /* if match is unique (has no derivatives), we can pass it directly back */
                    if (alt_unique) {
                        match = alt_len;
                        break;
                    }
                    /* branch for backtracking */
                    if (!rev)
                        match = ac_forward_match_branch(buffer, subbp + alt_len, offset, fileoffset, length, pattern, pp + 1, specialcnt + 1, start, end);
                    else
                        match = ac_backward_match_branch(buffer, subbp - 1, offset, fileoffset, length, pattern, pp - 1, specialcnt - 1, start, end);
                    if (match)
                        return -1; /* alerts caller that match has been resolved in child callee */
                }
            }
            break;

        case AC_SPECIAL_LINE_MARKER:
            if (b == '\n')
                match = !special->negative;
            else if (b == '\r' && (bp + 1 < length && buffer[bp + 1] == '\n'))
                match = (!special->negative) * 2;
            break;

        case AC_SPECIAL_BOUNDARY:
            if (boundary[b])
                match = !special->negative;
            break;

        case AC_SPECIAL_WORD_MARKER:
            if (!isalnum(b))
                match = !special->negative;
            break;

        default:
            cli_errmsg("ac_findmatch: Unknown special\n");
            match = 0;
    }

    return match;
}

/* state should reset on call, recursion depth = number of alternate specials */
/* each loop iteration starts on the NEXT sequence to be validated */
static int ac_backward_match_branch(const unsigned char *buffer, uint32_t bp, uint32_t offset, uint32_t fileoffset, uint32_t length,
                                    const struct cli_ac_body_view *pattern, uint32_t pp, uint16_t specialcnt, uint32_t *start, uint32_t *end)
{
    int match = 0;
    uint16_t wc, i;
    uint32_t filestart;

    /* backwards (prefix) validation, determines start */
    if (pattern->b.prefix_length[0]) {
        match = 1;

        for (i = pp; 1; i--) {
            AC_MATCH_CHAR(cli_ac_view_unit(pattern, i), buffer[bp], 1);
            if (!match)
                return 0;

            /* needs to perform check before decrement due to unsignedness */
            if (i == 0 || bp == 0)
                break;

            bp--;
        }

        *start    = bp;
        filestart = fileoffset - offset + bp;
    } else {
        /* bp is set to buffer offset */
        *start = bp = offset;
        filestart   = fileoffset;
    }

    /* left-side special checks, bp = start */
    if (pattern->b.boundary & AC_BOUNDARY_LEFT) {
        match = !!(pattern->b.boundary & AC_BOUNDARY_LEFT_NEGATIVE);
        if (!filestart || (bp && (boundary[buffer[bp - 1]] == 1 || boundary[buffer[bp - 1]] == 3)))
            match = !match;

        if (!match)
            return 0;
    }

    if (pattern->b.boundary & AC_LINE_MARKER_LEFT) {
        match = !!(pattern->b.boundary & AC_LINE_MARKER_LEFT_NEGATIVE);
        if (!filestart || (bp && (buffer[bp - 1] == '\n')))
            match = !match;

        if (!match)
            return 0;
    }

    if (pattern->b.boundary & AC_WORD_MARKER_LEFT) {
        match = !!(pattern->b.boundary & AC_WORD_MARKER_LEFT_NEGATIVE);
        if (!filestart)
            match = !match;
        else if (pattern->b.sigopts & ACPATT_OPTION_WIDE) {
            if (filestart - 1 == 0)
                match = !match;
            if (bp - 1 && bp && !(isalnum(buffer[bp - 2]) && buffer[bp - 1] == '\0'))
                match = !match;
        } else if (bp && !isalnum(buffer[bp - 1]))
            match = !match;

        if (!match)
            return 0;
    }

    /* bp is shifted for left anchor check, thus invalidated as pattern start */
    if (!(pattern->b.ch[0] & CLI_MATCH_IGNORE)) {
        if (pattern->b.ch_mindist[0] + (uint32_t)1 > bp)
            return 0;

        bp -= pattern->b.ch_mindist[0] + 1;
        for (i = pattern->b.ch_mindist[0]; i <= pattern->b.ch_maxdist[0]; i++) {
            match = 1;
            AC_MATCH_CHAR(pattern->b.ch[0], buffer[bp], 1);
            if (match)
                break;

            if (!bp)
                return 0;
            else
                bp--;
        }
        if (!match)
            return 0;
    }

    return 1;
}

/* state should reset on call, recursion depth = number of alternate specials */
/* each loop iteration starts on the NEXT sequence to validate */
static int ac_forward_match_branch(const unsigned char *buffer, uint32_t bp, uint32_t offset, uint32_t fileoffset, uint32_t length,
                                   const struct cli_ac_body_view *pattern, uint32_t pp, uint16_t specialcnt, uint32_t *start, uint32_t *end)
{
    int match;
    uint16_t wc, i;

    match = 1;

    /* forward (pattern) validation; determines end */
    for (i = pp; i < pattern->b.length[0] && bp < length; i++) {
        AC_MATCH_CHAR(cli_ac_view_unit(pattern, (uint32_t)pattern->b.prefix_length[0] + i), buffer[bp], 0);
        if (!match)
            return 0;

        bp++;
    }
    *end = bp;

    /* right-side special checks, bp = end */
    if (pattern->b.boundary & AC_BOUNDARY_RIGHT) {
        match = !!(pattern->b.boundary & AC_BOUNDARY_RIGHT_NEGATIVE);
        if ((length <= SCANBUFF) && (bp == length || boundary[buffer[bp]] >= 2))
            match = !match;

        if (!match)
            return 0;
    }

    if (pattern->b.boundary & AC_LINE_MARKER_RIGHT) {
        match = !!(pattern->b.boundary & AC_LINE_MARKER_RIGHT_NEGATIVE);
        if ((length <= SCANBUFF) && (bp == length || buffer[bp] == '\n' || (buffer[bp] == '\r' && bp + 1 < length && buffer[bp + 1] == '\n')))
            match = !match;

        if (!match)
            return 0;
    }

    if (pattern->b.boundary & AC_WORD_MARKER_RIGHT) {
        match = !!(pattern->b.boundary & AC_WORD_MARKER_RIGHT_NEGATIVE);
        if (length <= SCANBUFF) {
            if (bp == length)
                match = !match;
            else if ((pattern->b.sigopts & ACPATT_OPTION_WIDE) && (bp + 1 < length)) {
                if (!(isalnum(buffer[bp]) && buffer[bp + 1] == '\0'))
                    match = !match;
            } else if (!isalnum(buffer[bp]))
                match = !match;
        }

        if (!match)
            return 0;
    }

    /* bp is shifted for right anchor check, thus invalidated as pattern right-side */
    if (!(pattern->b.ch[1] & CLI_MATCH_IGNORE)) {
        bp += pattern->b.ch_mindist[1];

        for (i = pattern->b.ch_mindist[1]; i <= pattern->b.ch_maxdist[1]; i++) {
            if (bp >= length)
                return 0;

            match = 1;
            AC_MATCH_CHAR(pattern->b.ch[1], buffer[bp], 0);
            if (match)
                break;

            bp++;
        }

        if (!match)
            return 0;
    }

    return ac_backward_match_branch(buffer, offset - 1, offset, fileoffset, length, pattern, pattern->b.prefix_length[0] - 1, pattern->b.special_pattern - 1, start, end);
}

inline static int ac_findmatch(const unsigned char *buffer, uint32_t offset, uint32_t fileoffset, uint32_t length, const struct cli_ac_body_view *pattern, uint32_t *start, uint32_t *end)
{
    int match;
    uint16_t specialcnt = pattern->b.special_pattern;

    /* minimal check as the maximum variable length may exceed the buffer */
    if ((offset + pattern->b.length[1] > length) || (pattern->b.prefix_length[1] > offset))
        return 0;

    match = ac_forward_match_branch(buffer, offset + pattern->b.depth, offset, fileoffset, length, pattern, pattern->b.depth, specialcnt, start, end);
    if (match)
        return 1;
    return 0;
}

cl_error_t cli_ac_initdata(struct cli_ac_data *data, uint32_t partsigs, uint32_t lsigs, uint32_t reloffsigs, uint8_t tracklen)
{
    unsigned int i;

    if (cse_nimg)
        cse_state_free((size_t)data); /* compiled images: this data's match state */

    UNUSEDPARAM(tracklen);

    if (!data) {
        cli_errmsg("cli_ac_init: data == NULL\n");
        return CL_ENULLARG;
    }
    memset((void *)data, 0, sizeof(struct cli_ac_data));

    data->reloffsigs = reloffsigs;
    if (reloffsigs) {
        data->offset = (uint32_t *)malloc(reloffsigs * 2 * sizeof(uint32_t));
        if (!data->offset) {
            cli_errmsg("cli_ac_init: Can't allocate memory for data->offset\n");
            return CL_EMEM;
        }
        for (i = 0; i < reloffsigs * 2; i += 2)
            data->offset[i] = CLI_OFF_NONE;
    }

    data->partsigs = partsigs;
    if (partsigs) {
        data->offmatrix = (uint32_t ***)calloc(partsigs, sizeof(uint32_t **));
        if (!data->offmatrix) {
            cli_errmsg("cli_ac_init: Can't allocate memory for data->offmatrix\n");

            if (reloffsigs)
                free(data->offset);

            return CL_EMEM;
        }
    }

    data->lsigs = lsigs;
    if (lsigs) {
        data->lsigcnt = (uint32_t **)malloc(lsigs * sizeof(uint32_t *));
        if (!data->lsigcnt) {
            if (partsigs)
                free(data->offmatrix);

            if (reloffsigs)
                free(data->offset);

            cli_errmsg("cli_ac_init: Can't allocate memory for data->lsigcnt\n");
            return CL_EMEM;
        }
        data->lsigcnt[0] = (uint32_t *)calloc(lsigs * 64, sizeof(uint32_t));
        if (!data->lsigcnt[0]) {
            free(data->lsigcnt);
            if (partsigs)
                free(data->offmatrix);

            if (reloffsigs)
                free(data->offset);

            cli_errmsg("cli_ac_init: Can't allocate memory for data->lsigcnt[0]\n");
            return CL_EMEM;
        }
        for (i = 1; i < lsigs; i++)
            data->lsigcnt[i] = data->lsigcnt[0] + 64 * i;
        data->yr_matches = (uint8_t *)calloc(lsigs, sizeof(uint8_t));
        if (data->yr_matches == NULL) {
            free(data->lsigcnt[0]);
            free(data->lsigcnt);
            if (partsigs)
                free(data->offmatrix);

            if (reloffsigs)
                free(data->offset);
            return CL_EMEM;
        }

        /* subsig offsets */
        data->lsig_matches = (struct cli_lsig_matches **)calloc(lsigs, sizeof(struct cli_lsig_matches *));
        if (!data->lsig_matches) {
            free(data->yr_matches);
            free(data->lsigcnt[0]);
            free(data->lsigcnt);
            if (partsigs)
                free(data->offmatrix);

            if (reloffsigs)
                free(data->offset);

            cli_errmsg("cli_ac_init: Can't allocate memory for data->lsig_matches\n");
            return CL_EMEM;
        }
        data->lsigsuboff_last  = (uint32_t **)malloc(lsigs * sizeof(uint32_t *));
        data->lsigsuboff_first = (uint32_t **)malloc(lsigs * sizeof(uint32_t *));
        if (!data->lsigsuboff_last || !data->lsigsuboff_first) {
            free(data->lsig_matches);
            free(data->lsigsuboff_last);
            free(data->lsigsuboff_first);
            free(data->yr_matches);
            free(data->lsigcnt[0]);
            free(data->lsigcnt);
            if (partsigs)
                free(data->offmatrix);

            if (reloffsigs)
                free(data->offset);

            cli_errmsg("cli_ac_init: Can't allocate memory for data->lsigsuboff_(last|first)\n");
            return CL_EMEM;
        }
        /* not zeroed: every row is written by lsig_prepare() before it is read */
        data->lsigsuboff_last[0]  = (uint32_t *)malloc(lsigs * 64 * sizeof(uint32_t));
        data->lsigsuboff_first[0] = (uint32_t *)malloc(lsigs * 64 * sizeof(uint32_t));
        if (!data->lsigsuboff_last[0] || !data->lsigsuboff_first[0]) {
            free(data->lsig_matches);
            free(data->lsigsuboff_last[0]);
            free(data->lsigsuboff_first[0]);
            free(data->lsigsuboff_last);
            free(data->lsigsuboff_first);
            free(data->yr_matches);
            free(data->lsigcnt[0]);
            free(data->lsigcnt);
            if (partsigs)
                free(data->offmatrix);

            if (reloffsigs)
                free(data->offset);

            cli_errmsg("cli_ac_init: Can't allocate memory for data->lsigsuboff_(last|first)[0]\n");
            return CL_EMEM;
        }
        /* The rows are set to CLI_OFF_NONE when an lsig is first used (lsig_prepare), not here: writing
         * them all is lsigs * 512 bytes per scan, ~150 MB for the PE signatures. */
        for (i = 1; i < lsigs; i++) {
            data->lsigsuboff_last[i]  = data->lsigsuboff_last[0] + 64 * i;
            data->lsigsuboff_first[i] = data->lsigsuboff_first[0] + 64 * i;
        }
        data->lsig_hit  = (uint8_t *)calloc(lsigs, 1);
        data->lsig_hits = (uint32_t *)malloc(lsigs * sizeof(uint32_t));
        if (!data->lsig_hit || !data->lsig_hits) {
            cli_errmsg("cli_ac_init: Can't allocate memory for data->lsig_hit(s)\n");
            data->lsigs = lsigs;
            cli_ac_freedata(data);
            return CL_EMEM;
        }
    }
    for (i = 0; i < 32; i++)
        data->macro_lastmatch[i] = CLI_OFF_NONE;

    data->min_partno = 1;

    return CL_SUCCESS;
}

cl_error_t cli_ac_caloff(const struct cli_matcher *root, struct cli_ac_data *data, const struct cli_target_info *info)
{
    cl_error_t ret;
    unsigned int i;
    const uint32_t *reloff = (const uint32_t *)root->ac.reloff.base;

    if (info)
        data->vinfo = &info->exeinfo.vinfo;

    for (i = 0; i < root->ac_reloff_num; i++) {
        struct cli_ac_entry ev, *e = &ev;
        const struct cli_ac_offset *off;

        cli_ac_entry_get(root, reloff[i], &ev);
        off = ac_entry_offset(root, e);
        if (!info) {
            data->offset[off->offset_min] = CLI_OFF_NONE;
        } else if (CL_SUCCESS != (ret = cli_caloff(NULL, info, root->type, (uint32_t *)off->offdata, &data->offset[off->offset_min], &data->offset[off->offset_max]))) {
            const char *virname = ac_entry_virname(root, e);
            cli_errmsg("cli_ac_caloff: Can't calculate relative offset in signature for %s\n",
                       virname ? virname : "<logical subsignature>");
            return ret;
        } else if (data->offset[off->offset_min] != CLI_OFF_NONE) {
            struct cli_ac_body_view body;
            cli_ac_body_get(root, e->body, &body);
            if (data->offset[off->offset_min] + body.b.length[1] > info->fsize)
                data->offset[off->offset_min] = CLI_OFF_NONE;
        }
    }

    return CL_SUCCESS;
}

void cli_ac_freedata(struct cli_ac_data *data)
{
    uint32_t i;

    if (cse_nimg)
        cse_state_free((size_t)data);

    if (!data)
        return;

    if (data->partsigs) {
        for (i = 0; i < data->partsigs; i++) {
            if (data->offmatrix[i]) {
                free(data->offmatrix[i][0]);
                free(data->offmatrix[i]);
            }
        }
        free(data->offmatrix);
        data->offmatrix = NULL;
        data->partsigs  = 0;
    }

    if (data->lsigs) {
        if (data->lsig_matches) {
            for (i = 0; i < data->lsigs; i++) {
                struct cli_lsig_matches *ls_matches;
                if ((ls_matches = data->lsig_matches[i])) {
                    uint32_t j;
                    for (j = 0; j < ls_matches->subsigs; j++) {
                        if (ls_matches->matches[j]) {
                            free(ls_matches->matches[j]);
                            ls_matches->matches[j] = 0;
                        }
                    }
                    free(data->lsig_matches[i]);
                    data->lsig_matches[i] = 0;
                }
            }
            free(data->lsig_matches);
            data->lsig_matches = 0;
        }
        free(data->yr_matches);
        free(data->lsigcnt[0]);
        free(data->lsigcnt);
        free(data->lsig_hit);
        free(data->lsig_hits);
        data->lsig_hit  = NULL;
        data->lsig_hits = NULL;
        free(data->lsigsuboff_last[0]);
        free(data->lsigsuboff_last);
        free(data->lsigsuboff_first[0]);
        free(data->lsigsuboff_first);
        data->lsigs = 0;
    }

    if (data->reloffsigs) {
        free(data->offset);
        data->reloffsigs = 0;
    }
}

/**
 * @brief Add a match for an object type to the list of matched types.
 *
 * Important: The caller is responsible for checking limits!
 *
 * @param list Pointer to the list of matched types. *list may be NULL if no types have been added yet.
 * @param type The type of the embedded object.
 * @param offset The offset of the embedded object.
 * @param ctx The context information. May be NULL.
 * @return cl_error_t CL_SUCCESS regardless if added, or CL_EMEM if memory allocation failed.
 */
inline static cl_error_t ac_addtype(struct cli_matched_type **list, cli_file_t type, off_t offset, const cli_ctx *ctx)
{
    struct cli_matched_type *tnode;

    tnode = calloc(1, sizeof(struct cli_matched_type));
    if (NULL == tnode) {
        cli_errmsg("cli_ac_addtype: Can't allocate memory for new type node\n");
        return CL_EMEM;
    }

    tnode->type   = type;
    tnode->offset = offset;

    if (*list) {
        // Add to end of existing list.
        struct cli_matched_type *tnode_last = *list;

        while (tnode_last && tnode_last->next) {
            tnode_last = tnode_last->next;
        }
        tnode_last->next = tnode;
    } else {
        // First type in the list.
        *list = tnode;
    }

    (*list)->cnt++;

    if (UNLIKELY(cli_get_debug_flag())) {
        cli_dbgmsg("ac_addtype: added %s embedded object at offset " STDi64 ". Embedded object count: %d\n", cli_ftname(type), (uint64_t)offset, (*list)->cnt);
    }

    return CL_SUCCESS;
}

void lsig_increment_subsig_match(struct cli_ac_data *mdata, uint32_t lsig_id, uint32_t subsig_id)
{
    lsig_mark_hit(mdata, lsig_id);
    mdata->lsigcnt[lsig_id][subsig_id]++;
}

cl_error_t lsig_sub_matched(const struct cli_matcher *root, struct cli_ac_data *mdata, uint32_t lsig_id, uint32_t subsig_id, uint32_t realoff, int partial)
{
    struct cli_ac_lsig lsig_view;
    const struct cli_ac_lsig *ac_lsig = &lsig_view;
    const struct cli_lsig_tdb *tdb    = &ac_lsig->tdb;

    cli_lsig_get(root, lsig_id, &lsig_view);
    lsig_mark_hit(mdata, lsig_id);

    if (realoff != CLI_OFF_NONE) {
        if (mdata->lsigsuboff_first[lsig_id][subsig_id] == CLI_OFF_NONE) {
            /* If this is the first subsig in the lsig, store the offset in the first-list. */
            mdata->lsigsuboff_first[lsig_id][subsig_id] = realoff;
        }

        if (mdata->lsigsuboff_last[lsig_id][subsig_id] != CLI_OFF_NONE &&
            /* If this isn't the first subsig match for this logical sig and the offset
               is earlier in the file than the last subsig match, don't count it. */
            ((!partial && realoff <= mdata->lsigsuboff_last[lsig_id][subsig_id]) ||
             (partial && realoff < mdata->lsigsuboff_last[lsig_id][subsig_id]))) {
            return CL_SUCCESS;
        }

        /* Increment the subsig count for this logical signature */
        mdata->lsigcnt[lsig_id][subsig_id]++;

        if (mdata->lsigcnt[lsig_id][subsig_id] <= 1 || !tdb->macro_ptids || !tdb->macro_ptids[subsig_id]) {
            /* Store the offset of this subsig match in the last-list (except in certain circumstances) */
            mdata->lsigsuboff_last[lsig_id][subsig_id] = realoff;
        }

        if (ac_lsig->type & CLI_YARA_OFFSET) {
            /*
             * There are 3 types of logical signatures: normal, yara-normal, and yara-offset
             *
             * For yara-offset logical signatures we allocate some structures to
             * store yara subsignature match offsets.
             */
            struct cli_subsig_matches *ss_matches;
            struct cli_lsig_matches *ls_matches;

            cli_dbgmsg("lsig_sub_matched lsig %u:%u at %u\n", lsig_id, subsig_id, realoff);

            ls_matches = mdata->lsig_matches[lsig_id];
            if (ls_matches == NULL) { /* allocate cli_lsig_matches */
                ls_matches = mdata->lsig_matches[lsig_id] = (struct cli_lsig_matches *)calloc(1, sizeof(struct cli_lsig_matches) +
                                                                                                     (ac_lsig->tdb.subsigs - 1) * sizeof(struct cli_subsig_matches *));
                if (ls_matches == NULL) {
                    cli_errmsg("lsig_sub_matched: calloc failed for cli_lsig_matches\n");
                    return CL_EMEM;
                }
                ls_matches->subsigs = ac_lsig->tdb.subsigs;
            }
            ss_matches = ls_matches->matches[subsig_id];
            if (ss_matches == NULL) { /*  allocate cli_subsig_matches */
                ss_matches = ls_matches->matches[subsig_id] = malloc(sizeof(struct cli_subsig_matches));
                if (ss_matches == NULL) {
                    cli_errmsg("lsig_sub_matched: malloc failed for cli_subsig_matches struct\n");
                    return CL_EMEM;
                }
                ss_matches->next = 0;
                ss_matches->last = sizeof(ss_matches->offsets) / sizeof(uint32_t) - 1;
            }
            if (ss_matches->next > ss_matches->last) { /* cli_matches out of space? realloc */
                ss_matches = ls_matches->matches[subsig_id] = realloc(ss_matches, sizeof(struct cli_subsig_matches) + sizeof(uint32_t) * ss_matches->last * 2);
                if (ss_matches == NULL) {
                    cli_errmsg("lsig_sub_matched: realloc failed for cli_subsig_matches struct\n");
                    return CL_EMEM;
                }
                ss_matches->last = sizeof(ss_matches->offsets) / sizeof(uint32_t) + ss_matches->last * 2 - 1;
            }

            ss_matches->offsets[ss_matches->next] = realoff; /* finally, store the offset */
            ss_matches->next++;
        }
    }

    if ((tdb->macro_ptids != NULL) &&
        (tdb->macro_ptids[subsig_id] > 0) &&
        (mdata->lsigcnt[lsig_id][subsig_id] > 1)) {
        /*
         * This logical signature has a macro subsignature and this current subsignature has a macro following it.
         *
         * Check that the previous match had a macro match following it at the correct distance.
         * This check is only done after the 1st match.
         */
        struct cli_ac_entry macro_view, *macropt = &macro_view;
        struct cli_ac_body_view macrobody;
        uint32_t id, last_macro_match, smin, smax, macro_group_id, last_macroprev_match;

        /*
         * Look up the subsig for the upcoming macro to get anchor-min/max, and macro group id.
         * Reminder: A macro subsignature takes the form:
         *   ${anchor_min - anchor_max} macro_group_id$
         */
        id = tdb->macro_ptids[subsig_id];

        cli_ac_entry_get(root, id, &macro_view);
        cli_ac_body_get(root, macropt->body, &macrobody);
        smin           = macrobody.b.ch_mindist[0];
        smax           = macrobody.b.ch_maxdist[0];
        macro_group_id = macropt->sigid;

        /* start of last macro match */
        last_macro_match = mdata->macro_lastmatch[macro_group_id];

        /* start of previous lsig subsig match */
        last_macroprev_match = mdata->lsigsuboff_last[lsig_id][subsig_id];

        if (last_macro_match == CLI_OFF_NONE ||
            last_macroprev_match + smin > last_macro_match ||
            last_macroprev_match + smax < last_macro_match) {
            cli_dbgmsg("Canceled false lsig macro match\n");
            /* Previous match was false - cancel it */
            mdata->lsigcnt[lsig_id][subsig_id]--;
            mdata->lsigsuboff_last[lsig_id][subsig_id] = realoff;
        } else {
            /* mark the macro sig itself matched */
            cli_dbgmsg("Checking macro match: %u + (%u - %u) == %u\n",
                       last_macroprev_match, smin, smax, last_macro_match);

            mdata->lsigcnt[lsig_id][subsig_id + 1]++;
            mdata->lsigsuboff_last[lsig_id][subsig_id + 1] = last_macro_match;
        }
    }

    return CL_SUCCESS;
}

cl_error_t cli_ac_chkmacro(struct cli_matcher *root, struct cli_ac_data *data, unsigned lsig_id)
{
    struct cli_ac_lsig lsig;
    const struct cli_lsig_tdb *tdb = &lsig.tdb;
    unsigned i;
    cl_error_t rc;

    cli_lsig_get(root, lsig_id, &lsig);
    /* Loop through all subsigs, and if they are tied to macros check that the
     * macro matched at a correct distance */
    for (i = 0; i < tdb->subsigs; i++) {
        rc = lsig_sub_matched(root, data, lsig_id, i, CLI_OFF_NONE, 0);
        if (rc != CL_SUCCESS)
            return rc;
    }
    return CL_SUCCESS;
}

static inline uint32_t ac_popcount64(uint64_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcountll(x);
#else
    x = x - ((x >> 1) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0fULL;
    return (uint32_t)((x * 0x0101010101010101ULL) >> 56);
#endif
}

/* the number of set bits below c */
static inline uint32_t ac_rank(const uint64_t bits[4], uint8_t c)
{
    uint32_t w = c >> 6, n = 0, k;
    uint64_t below = bits[w] & (((uint64_t)1 << (c & 63)) - 1);

    for (k = 0; k < w; k++)
        n += ac_popcount64(bits[k]);
    return n + ac_popcount64(below);
}

cl_error_t cli_ac_scanbuff(
    const unsigned char *buffer,
    uint32_t length,
    const char **virname,
    void **customdata,
    struct cli_ac_result **res,
    const struct cli_matcher *root,
    struct cli_ac_data *mdata,
    uint32_t offset,
    cli_file_t ftype,
    struct cli_matched_type **ftoffset,
    unsigned int mode,
    cli_ctx *ctx)
{
    const uint32_t *prefix_of, *slots, *chains;
    const struct cli_ac_prefix2 *prefixes;
    const struct cli_ac_head *heads;
    struct cli_ac_entry ptv, *pt = &ptv;
    const struct cli_ac_offset *off;
    uint32_t i, bp, exptoff[2], realoff, matchstart, matchend, prev = 0;
    uint16_t j;
    uint8_t found, viruses_found = 0;
    uint32_t **offmatrix, swp;
    cli_file_t type = CL_TYPE_ANY;
    struct cli_ac_result *newres;
    cl_error_t rc;
    cl_error_t ret;

    if (!root->ac.built)
        return CL_CLEAN;

    if (!mdata && (root->ac_partsigs || root->ac_lsigs || root->ac_reloff_num)) {
        cli_errmsg("cli_ac_scanbuff: mdata == NULL\n");
        return CL_ENULLARG;
    }

    prefix_of = (const uint32_t *)root->ac.prefix_of.base;
    prefixes  = (const struct cli_ac_prefix2 *)root->ac.prefixes.base;
    slots     = (const uint32_t *)root->ac.slots.base;
    heads     = (const struct cli_ac_head *)root->ac.heads.base;
    chains    = (const uint32_t *)root->ac.chains.base;

    for (i = 0; i < length; i++) {
        /* The keys that end here: the 3 bytes up to here (a third byte of the previous 2-byte prefix), then the
         * 2 bytes up to here. */
        uint32_t cur = i ? prefix_of[((uint32_t)buffer[i - 1] << 8) | buffer[i]] : 0;
        uint32_t slotv[2], depthv[2], nslotv = 0, sv;

        if (prev) {
            const struct cli_ac_prefix2 *pfx = &prefixes[prev - 1];
            uint8_t c                        = buffer[i];
            if (pfx->bits[c >> 6] & ((uint64_t)1 << (c & 63))) {
                slotv[nslotv]    = pfx->slot3 + ac_rank(pfx->bits, c);
                depthv[nslotv++] = 3;
            }
        }
        if (cur && prefixes[cur - 1].slot2 != AC_NO_SLOT) {
            slotv[nslotv]    = prefixes[cur - 1].slot2;
            depthv[nslotv++] = 2;
        }
        prev = cur;

        for (sv = 0; sv < nslotv; sv++) {
            uint32_t h, hend = slots[slotv[sv] + 1];

            for (h = slots[slotv[sv]]; h < hend; h++) {
                const struct cli_ac_head *head = &heads[h];
                struct cli_ac_body_view body;
                const struct cli_ac_offset *hoff;
                uint32_t c;

                if (head->partno > mdata->min_partno)
                    break; /* the heads are by partno: none of the others can be used yet */
                bp = i + 1 - depthv[sv];

                if (head->checklen) {
                    /* the bytes after the key; a pattern that doesn't fit in the buffer can't match here */
                    uint32_t k, check = 0;
                    if (i + head->checklen >= length)
                        continue;
                    for (k = 0; k < head->checklen; k++)
                        check |= (uint32_t)buffer[i + 1 + k] << (8 * k);
                    if (check != head->check)
                        continue;
                }

                cli_ac_body_get(root, head->body, &body);
                cli_ac_entry_get(root, ac_head_entry(chains, head, 0), &ptv);
                hoff = ac_entry_offset(root, pt);
                if (head->flags & AC_HEAD_PREFILTER) {
                    if (hoff->offset_min == CLI_OFF_NONE)
                        continue;
                    exptoff[0] = offset + bp - body.b.prefix_length[2]; /* lower offset end */
                    exptoff[1] = offset + bp - body.b.prefix_length[1]; /* higher offset end */
                    if (hoff->offdata[0] == CLI_OFF_ABSOLUTE) {
                        if (hoff->offset_max < exptoff[0] || hoff->offset_min > exptoff[1])
                            continue;
                    } else {
                        if (mdata->offset[hoff->offset_min] == CLI_OFF_NONE || mdata->offset[hoff->offset_max] < exptoff[0] || mdata->offset[hoff->offset_min] > exptoff[1])
                            continue;
                    }
                }

                if (ac_findmatch(buffer, bp, offset + bp, length, &body, &matchstart, &matchend)) {
                    uint32_t count = ac_head_count(chains, head);
                    for (c = 0; c < count; c++) {
                        cli_ac_entry_get(root, ac_head_entry(chains, head, c), &ptv);
                        off = ac_entry_offset(root, pt);
                        if (pt->partno > mdata->min_partno)
                            break;

                        if ((pt->type && !(mode & AC_SCAN_FT)) || (!pt->type && !(mode & AC_SCAN_VIR))) {
                            continue;
                        }

                        realoff = offset + matchstart;
                        if (off->offdata[0] == CLI_OFF_VERSION) {
                            if (false == cli_hashset_contains_maybe_noalloc(mdata->vinfo, realoff)) {
                                continue;
                            }
                            cli_dbgmsg("cli_ac_scanbuff: VI match for offset %x\n", realoff);
                        } else if (off->offdata[0] == CLI_OFF_MACRO) {
                            mdata->macro_lastmatch[hoff->offdata[1]] = realoff;
                            continue;
                        } else if (off->offset_min != CLI_OFF_ANY && (!pt->sigid || pt->partno == 1)) {
                            if (off->offset_min == CLI_OFF_NONE) {
                                continue;
                            }
                            if (off->offdata[0] == CLI_OFF_ABSOLUTE) {
                                if (off->offset_max < realoff || off->offset_min > realoff) {
                                    continue;
                                }
                            } else {
                                if (mdata->offset[off->offset_min] == CLI_OFF_NONE || mdata->offset[off->offset_max] < realoff || mdata->offset[off->offset_min] > realoff) {
                                    continue;
                                }
                            }
                        }

                        if (pt->sigid) { /* it's a partial signature */

                            /* if 2nd or later part, confirm some prior part has matched */
                            if (pt->partno != 1 && (!mdata->offmatrix[pt->sigid - 1] || !mdata->offmatrix[pt->sigid - 1][pt->partno - 2][0])) {
                                continue;
                            }

                            if ((uint32_t)(pt->partno + 1) > mdata->min_partno)
                                mdata->min_partno = pt->partno + 1;

                            /* sparsely populated matrix, so allocate and initialize if NULL */
                            if (!mdata->offmatrix[pt->sigid - 1]) {
                                mdata->offmatrix[pt->sigid - 1] = malloc(pt->parts * sizeof(int32_t *));
                                if (!mdata->offmatrix[pt->sigid - 1]) {
                                    cli_errmsg("cli_ac_scanbuff: Can't allocate memory for mdata->offmatrix[%u]\n", pt->sigid - 1);
                                    return CL_EMEM;
                                }

                                mdata->offmatrix[pt->sigid - 1][0] = malloc(pt->parts * (CLI_DEFAULT_AC_TRACKLEN + 2) * sizeof(uint32_t));
                                if (!mdata->offmatrix[pt->sigid - 1][0]) {
                                    cli_errmsg("cli_ac_scanbuff: Can't allocate memory for mdata->offmatrix[%u][0]\n", pt->sigid - 1);
                                    free(mdata->offmatrix[pt->sigid - 1]);
                                    mdata->offmatrix[pt->sigid - 1] = NULL;
                                    return CL_EMEM;
                                }
                                memset(mdata->offmatrix[pt->sigid - 1][0], (uint32_t)-1, pt->parts * (CLI_DEFAULT_AC_TRACKLEN + 2) * sizeof(uint32_t));
                                mdata->offmatrix[pt->sigid - 1][0][0] = 0;
                                for (j = 1; j < pt->parts; j++) {
                                    mdata->offmatrix[pt->sigid - 1][j]    = mdata->offmatrix[pt->sigid - 1][0] + j * (CLI_DEFAULT_AC_TRACKLEN + 2);
                                    mdata->offmatrix[pt->sigid - 1][j][0] = 0;
                                }
                            }
                            offmatrix = mdata->offmatrix[pt->sigid - 1];

                            found = 0;
                            if (pt->partno != 1) {
                                for (j = 1; (j <= CLI_DEFAULT_AC_TRACKLEN + 1) && (offmatrix[pt->partno - 2][j] != (uint32_t)-1); j++) {
                                    found = j;
                                    if (realoff < offmatrix[pt->partno - 2][j])
                                        found = 0;

                                    if (found && pt->maxdist)
                                        if (realoff - offmatrix[pt->partno - 2][j] > pt->maxdist)
                                            found = 0;

                                    if (found && pt->mindist)
                                        if (realoff - offmatrix[pt->partno - 2][j] < pt->mindist)
                                            found = 0;

                                    if (found)
                                        break;
                                }
                            }

                            if (pt->partno == 2 && found > 1) {
                                swp                 = offmatrix[0][1];
                                offmatrix[0][1]     = offmatrix[0][found];
                                offmatrix[0][found] = swp;

                                if (pt->type != CL_TYPE_MSEXE) {
                                    swp                             = offmatrix[pt->parts - 1][1];
                                    offmatrix[pt->parts - 1][1]     = offmatrix[pt->parts - 1][found];
                                    offmatrix[pt->parts - 1][found] = swp;
                                }
                            }

                            if (pt->partno == 1 || (found && (pt->partno != pt->parts))) {
                                if (offmatrix[pt->partno - 1][0] == CLI_DEFAULT_AC_TRACKLEN + 1)
                                    offmatrix[pt->partno - 1][0] = 1; /* wrap, ends up at 2 */
                                offmatrix[pt->partno - 1][0]++;
                                offmatrix[pt->partno - 1][offmatrix[pt->partno - 1][0]] = offset + matchend;

                                if (pt->partno == 1) /* save realoff for the first part */
                                    offmatrix[pt->parts - 1][offmatrix[pt->partno - 1][0]] = realoff;
                            } else if (found && pt->partno == pt->parts) {
                                if (pt->type) {

                                    if (pt->type == CL_TYPE_IGNORED && (!pt->rtype || ftype == pt->rtype))
                                        return CL_TYPE_IGNORED;

                                    if ((pt->type > type || pt->type >= CL_TYPE_SFX || pt->type == CL_TYPE_MSEXE) &&
                                        (pt->rtype == CL_TYPE_ANY || ftype == pt->rtype)) {

                                        cli_dbgmsg("Matched signature for file type %s\n", ac_entry_virname(root, pt));
                                        type = pt->type;

                                        if (ftoffset != NULL) {
                                            // Caller provided a pointer to record matched types.
                                            bool too_many_types = false;
                                            bool supported_type = false;

                                            if (*ftoffset != NULL) {
                                                // Have some type matches already. Check limits.

                                                if (ctx && ((type == CL_TYPE_ZIPSFX) ||
                                                            (type == CL_TYPE_MSEXE && ftype == CL_TYPE_MSEXE))) {
                                                    // When ctx present, limit the number of type matches using ctx->engine->maxfiles for specific types.
                                                    // Reasoning:
                                                    //   ZIP local file header entries likely to be numerous if a single ZIP appended to the scanned file.
                                                    //   MSEXE can contain many embedded MSEXE entries and MSEXE type false positives matches.

                                                    if (ctx->engine->maxfiles == 0) {
                                                        // Max-files limit is disabled.
                                                    } else if ((*ftoffset)->cnt >= ctx->engine->maxfiles) {
                                                        if (UNLIKELY(cli_get_debug_flag())) {
                                                            cli_dbgmsg("ac_addtype: Can't add %s type at offset " STDu64 " to list of embedded type matches. Reached maxfiles limit of %u\n", cli_ftname(type), (*ftoffset)->offset, ctx->engine->maxfiles);
                                                        }
                                                        too_many_types = true;
                                                    }
                                                } else {
                                                    // Limit the number of type matches using MAX_EMBEDDED_OBJ.
                                                    if ((*ftoffset)->cnt >= MAX_EMBEDDED_OBJ) {
                                                        if (UNLIKELY(cli_get_debug_flag())) {
                                                            cli_dbgmsg("ac_addtype: Can't add %s type at offset " STDu64 " to list of embedded type matches. Reached MAX_EMBEDDED_OBJ limit of %u\n", cli_ftname(type), (*ftoffset)->offset, MAX_EMBEDDED_OBJ);
                                                        }
                                                        too_many_types = true;
                                                    }
                                                }
                                            }

                                            // Filter to supported types.
                                            if (
                                                // Found type is MBR.
                                                type == CL_TYPE_MBR ||
                                                // Found type is any SFX type (i.e., ZIPSFX, RARSFX, 7ZSSFX, etc.).
                                                type >= CL_TYPE_SFX ||
                                                // Found type is an MSEXE, but only if host file type is one of MSEXE, ZIP, or MSOLE2.
                                                (type == CL_TYPE_MSEXE && (ftype == CL_TYPE_MSEXE || ftype == CL_TYPE_ZIP || ftype == CL_TYPE_MSOLE2))) {

                                                supported_type = true;
                                            }

                                            if (supported_type && !too_many_types) {
                                                /* FIXME: the first offset in the array is most likely the correct one but
                                                 * it may happen it is not
                                                 * Until we're certain and can fix this, we add all offsets in the list.
                                                 */
                                                for (j = 1; j <= CLI_DEFAULT_AC_TRACKLEN + 1 && offmatrix[0][j] != (uint32_t)-1; j++) {
                                                    ret = ac_addtype(ftoffset, type, offmatrix[pt->parts - 1][j], ctx);
                                                    if (CL_SUCCESS != ret) {
                                                        return ret;
                                                    }
                                                }
                                            }
                                        }

                                        memset(offmatrix[0], (uint32_t)-1, pt->parts * (CLI_DEFAULT_AC_TRACKLEN + 2) * sizeof(uint32_t));
                                        for (j = 0; j < pt->parts; j++)
                                            offmatrix[j][0] = 0;
                                    }

                                } else { /* !pt->type */
                                    if ((pt->flags & AC_ENTRY_LSIG)) {
                                        rc = lsig_sub_matched(root, mdata, pt->ref, pt->subsig, offmatrix[pt->parts - 1][1], 1);
                                        if (rc != CL_SUCCESS)
                                            return rc;
                                        continue;
                                    }

                                    if (res) {
                                        newres = (struct cli_ac_result *)malloc(sizeof(struct cli_ac_result));
                                        if (!newres) {
                                            cli_errmsg("cli_ac_scanbuff: Can't allocate memory for newres %lu\n", (unsigned long)sizeof(struct cli_ac_result));
                                            return CL_EMEM;
                                        }
                                        newres->virname    = ac_entry_virname(root, pt);
                                        newres->customdata = ac_entry_customdata(root, pt);
                                        newres->next       = *res;
                                        newres->offset     = (off_t)offmatrix[pt->parts - 1][1];
                                        *res               = newres;

                                        continue;
                                    } else {
                                        if (ctx && SCAN_ALLMATCHES) {
                                            ret = cli_append_virus(ctx, ac_entry_virname(root, pt));
                                            if (ret == CL_VIRUS) {
                                                viruses_found = 1;
                                            }
                                        }
                                        if (virname)
                                            *virname = ac_entry_virname(root, pt);
                                        if (customdata)
                                            *customdata = ac_entry_customdata(root, pt);
                                        if (!ctx || !SCAN_ALLMATCHES)
                                            return CL_VIRUS;
                                        continue;
                                    }
                                }
                            }

                        } else { /* old type signature */
                            if (pt->type) {
                                if (pt->type == CL_TYPE_IGNORED && (pt->rtype == CL_TYPE_ANY || ftype == pt->rtype))
                                    return CL_TYPE_IGNORED;

                                if ((pt->type > type || pt->type >= CL_TYPE_SFX || pt->type == CL_TYPE_MSEXE) &&
                                    (pt->rtype == CL_TYPE_ANY || ftype == pt->rtype)) {

                                    cli_dbgmsg("Matched signature for file type %s at %u\n", ac_entry_virname(root, pt), realoff);
                                    type = pt->type;

                                    if (ftoffset != NULL) {
                                        // Caller provided a pointer to record matched types.
                                        bool too_many_types = false;
                                        bool supported_type = false;

                                        if (*ftoffset != NULL) {
                                            // Have some type matches already. Check limits.

                                            if (ctx && ((type == CL_TYPE_ZIPSFX) ||
                                                        (type == CL_TYPE_MSEXE && ftype == CL_TYPE_MSEXE))) {
                                                // When ctx present, limit the number of type matches using ctx->engine->maxfiles for specific types.
                                                // Reasoning:
                                                //   ZIP local file header entries likely to be numerous if a single ZIP appended to the scanned file.
                                                //   MSEXE can contain many embedded MSEXE entries and MSEXE type false positives matches.

                                                if (ctx->engine->maxfiles == 0) {
                                                    // Max-files limit is disabled.
                                                } else if ((*ftoffset)->cnt >= ctx->engine->maxfiles) {
                                                    if (UNLIKELY(cli_get_debug_flag())) {
                                                        cli_dbgmsg("ac_addtype: Can't add %s type at offset " STDu64 " to list of embedded type matches. Reached maxfiles limit of %u\n", cli_ftname(type), (*ftoffset)->offset, ctx->engine->maxfiles);
                                                    }
                                                    too_many_types = true;
                                                }
                                            } else {
                                                // Limit the number of type matches using MAX_EMBEDDED_OBJ.
                                                if ((*ftoffset)->cnt >= MAX_EMBEDDED_OBJ) {
                                                    if (UNLIKELY(cli_get_debug_flag())) {
                                                        cli_dbgmsg("ac_addtype: Can't add %s type at offset " STDu64 " to list of embedded type matches. Reached MAX_EMBEDDED_OBJ limit of %u\n", cli_ftname(type), (*ftoffset)->offset, MAX_EMBEDDED_OBJ);
                                                    }
                                                    too_many_types = true;
                                                }
                                            }
                                        }

                                        // Filter to supported types.
                                        if (
                                            // Found type is MBR.
                                            type == CL_TYPE_MBR ||
                                            // Found type is any SFX type (i.e., ZIPSFX, RARSFX, 7ZSSFX, etc.).
                                            type >= CL_TYPE_SFX ||
                                            // Found type is an MSEXE, but only if host file type is one of MSEXE, ZIP, or MSOLE2.
                                            (type == CL_TYPE_MSEXE && (ftype == CL_TYPE_MSEXE || ftype == CL_TYPE_ZIP || ftype == CL_TYPE_MSOLE2))) {

                                            supported_type = true;
                                        }

                                        if (supported_type && !too_many_types) {
                                            ret = ac_addtype(ftoffset, type, realoff, ctx);
                                            if (CL_SUCCESS != ret) {
                                                return ret;
                                            }
                                        }
                                    }
                                }
                            } else {
                                if ((pt->flags & AC_ENTRY_LSIG)) {
                                    rc = lsig_sub_matched(root, mdata, pt->ref, pt->subsig, realoff, 0);
                                    if (rc != CL_SUCCESS)
                                        return rc;
                                    continue;
                                }

                                if (res) {
                                    newres = (struct cli_ac_result *)malloc(sizeof(struct cli_ac_result));
                                    if (!newres) {
                                        cli_errmsg("cli_ac_scanbuff: Can't allocate memory for newres %lu\n", (unsigned long)sizeof(struct cli_ac_result));
                                        return CL_EMEM;
                                    }
                                    newres->virname    = ac_entry_virname(root, pt);
                                    newres->customdata = ac_entry_customdata(root, pt);
                                    newres->offset     = (off_t)realoff;
                                    newres->next       = *res;
                                    *res               = newres;

                                    continue;
                                } else {
                                    if (ctx && SCAN_ALLMATCHES) {
                                        ret = cli_append_virus(ctx, ac_entry_virname(root, pt));
                                        if (ret == CL_VIRUS) {
                                            viruses_found = 1;
                                        }
                                    }

                                    if (virname)
                                        *virname = ac_entry_virname(root, pt);

                                    if (customdata)
                                        *customdata = ac_entry_customdata(root, pt);

                                    if (!ctx || !SCAN_ALLMATCHES)
                                        return CL_VIRUS;

                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (viruses_found)
        return CL_VIRUS;

    return (mode & AC_SCAN_FT) ? type : CL_CLEAN;
}

static int qcompare_byte(const void *a, const void *b)
{
    return *(const unsigned char *)a - *(const unsigned char *)b;
}

static int qcompare_fstr(const void *arg, const void *a, const void *b)
{
    uint16_t len = *(uint16_t *)arg;
    return memcmp(*(const unsigned char **)a, *(const unsigned char **)b, len);
}

/* returns if level of nesting, end set to MATCHING paren, start AFTER staring paren */
inline static size_t find_paren_end(char *hexstr, char **end)
{
    size_t i;
    size_t nest = 0, level = 0;

    *end = NULL;
    for (i = 0; i < strlen(hexstr); i++) {
        if (hexstr[i] == '(') {
            nest++;
            level++;
        } else if (hexstr[i] == ')') {
            if (!level) {
                *end = &hexstr[i];
                break;
            }
            level--;
        }
    }

    return nest;
}

/* analyzes expr, returns number of subexpr, if fixed length subexpr and longest subexpr len *
 * goes to either end of string or to closing parenthesis; allowed to be unbalanced          *
 * counts applied to start of expr (not end, i.e. numexpr starts at 1 for the first expr     */
inline static int ac_analyze_expr(char *hexstr, int *fixed_len, int *sub_len)
{
    unsigned long i;
    int level = 0, len = 0, numexpr = 1;
    int flen, slen;

    flen = 1;
    slen = 0;
    for (i = 0; i < strlen(hexstr); i++) {
        if (hexstr[i] == '(') {
            flen = 0;
            level++;
        } else if (hexstr[i] == ')') {
            if (!level) {
                if (!slen) {
                    slen = len;
                } else if (len != slen) {
                    flen = 0;
                    if (len > slen)
                        slen = len;
                }
                break;
            }
            level--;
        }
        if (!level && hexstr[i] == '|') {
            if (!slen) {
                slen = len;
            } else if (len != slen) {
                flen = 0;
                if (len > slen)
                    slen = len;
            }
            len = 0;
            numexpr++;
        } else {
            if (hexstr[i] == '?')
                flen = 0;
            len++;
        }
    }
    if (!slen) {
        slen = len;
    } else if (len != slen) {
        flen = 0;
        if (len > slen)
            slen = len;
    }

    if (sub_len)
        *sub_len = slen;
    if (fixed_len)
        *fixed_len = flen;

    return numexpr;
}

inline static int ac_uicmp(uint16_t *a, size_t alen, uint16_t *b, size_t blen, int *wild)
{
    uint16_t awild, bwild, side_wild;
    size_t i, minlen = MIN(alen, blen);

    side_wild = 0;

    for (i = 0; i < minlen; i++) {
        awild = a[i] & CLI_MATCH_WILDCARD;
        bwild = b[i] & CLI_MATCH_WILDCARD;

        if (awild == bwild) {
            switch (awild) {
                case CLI_MATCH_CHAR:
                    if ((a[i] & 0xff) != (b[i] & 0xff)) {
                        return (b[i] & 0xff) - (a[i] & 0xff);
                    }
                    break;
                case CLI_MATCH_IGNORE:
                    break;
                case CLI_MATCH_NIBBLE_HIGH:
                    if ((a[i] & 0xf0) != (b[i] & 0xf0)) {
                        return (b[i] & 0xf0) - (a[i] & 0xf0);
                    }
                    break;
                case CLI_MATCH_NIBBLE_LOW:
                    if ((a[i] & 0x0f) != (b[i] & 0x0f)) {
                        return (b[i] & 0x0f) - (a[i] & 0x0f);
                    }
                    break;
                default:
                    cli_errmsg("ac_uicmp: unhandled wildcard type\n");
                    return 1;
            }
        } else {                           /* not identical wildcard types */
            if (awild == CLI_MATCH_CHAR) { /* b is only wild */
                switch (bwild) {
                    case CLI_MATCH_IGNORE:
                        side_wild |= 2;
                        break;
                    case CLI_MATCH_NIBBLE_HIGH:
                        if ((a[i] & 0xf0) != (b[i] & 0xf0)) {
                            return (b[i] & 0xf0) - (a[i] & 0xff);
                        }
                        side_wild |= 2;
                        break;
                    case CLI_MATCH_NIBBLE_LOW:
                        if ((a[i] & 0x0f) != (b[i] & 0x0f)) {
                            return (b[i] & 0x0f) - (a[i] & 0xff);
                        }
                        side_wild |= 2;
                        break;
                    default:
                        cli_errmsg("ac_uicmp: unhandled wildcard type\n");
                        return -1;
                }
            } else if (bwild == CLI_MATCH_CHAR) { /* a is only wild */
                switch (awild) {
                    case CLI_MATCH_IGNORE:
                        side_wild |= 1;
                        break;
                    case CLI_MATCH_NIBBLE_HIGH:
                        if ((a[i] & 0xf0) != (b[i] & 0xf0)) {
                            return (b[i] & 0xff) - (a[i] & 0xf0);
                        }
                        side_wild |= 1;
                        break;
                    case CLI_MATCH_NIBBLE_LOW:
                        if ((a[i] & 0x0f) != (b[i] & 0x0f)) {
                            return (b[i] & 0xff) - (a[i] & 0x0f);
                        }
                        side_wild |= 1;
                        break;
                    default:
                        cli_errmsg("ac_uicmp: unhandled wild typing\n");
                        return 1;
                }
            } else { /* not identical, both wildcards */
                if (awild == CLI_MATCH_IGNORE || bwild == CLI_MATCH_IGNORE) {
                    if (awild == CLI_MATCH_IGNORE) {
                        side_wild |= 1;
                    } else if (bwild == CLI_MATCH_IGNORE) {
                        side_wild |= 2;
                    }
                } else {
                    /* only high and low nibbles should be left here */
                    side_wild |= 3;
                }
            }
        }

        /* both sides contain a wildcard that contains the other, therefore unique by wildcards */
        if (side_wild == 3)
            return 1;
    }

    if (wild)
        *wild = side_wild;
    return 0;
}

/* add new generic alternate node to special */
inline static int ac_addspecial_add_alt_node(const char *subexpr, uint8_t sigopts, struct cli_ac_special *special, struct cli_matcher *root)
{
    struct cli_alt_node *newnode = NULL;
    struct cli_alt_node **prev   = NULL;
    struct cli_alt_node *ins     = NULL;
    uint16_t *s                  = NULL;
    int i                        = 0;
    int cmp                      = 0;
    int wild                     = 0;

#ifndef USE_MPOOL
    UNUSEDPARAM(root);
#endif

    newnode = (struct cli_alt_node *)MPOOL_CALLOC(root->mempool, 1, sizeof(struct cli_alt_node));
    if (!newnode) {
        cli_errmsg("ac_addspecial_add_alt_node: Can't allocate new alternate node\n");
        return CL_EMEM;
    }

    s = CLI_MPOOL_HEX2UI(root->mempool, subexpr);
    if (!s) {
        MPOOL_FREE(root->mempool, newnode);
        return CL_EMALFDB;
    }

    newnode->str    = s;
    newnode->len    = (uint16_t)strlen(subexpr) / 2;
    newnode->unique = 1;

    /* setting nocase match */
    if (sigopts & ACPATT_OPTION_NOCASE) {
        for (i = 0; i < newnode->len; ++i)
            if ((newnode->str[i] & CLI_MATCH_METADATA) == CLI_MATCH_CHAR) {
                newnode->str[i] = CLI_NOCASE(newnode->str[i] & 0xff);
                newnode->str[i] += CLI_MATCH_NOCASE;
            }
    }

    /* search for uniqueness, TODO: directed acyclic word graph */
    prev = &((special->alt).v_str);
    ins  = (special->alt).v_str;
    while (ins) {
        cmp = ac_uicmp(ins->str, ins->len, newnode->str, newnode->len, &wild);
        if (cmp == 0) {
            if (newnode->len != ins->len) { /* derivative */
                newnode->unique = 0;
                ins->unique     = 0;
            } else if (wild == 0) { /* duplicate */
                MPOOL_FREE(root->mempool, newnode->str);
                MPOOL_FREE(root->mempool, newnode);
                return CL_SUCCESS;
            }
        } /* TODO - possible sorting of altstr uniques and derivative groups? */

        prev = &(ins->next);
        ins  = ins->next;
    }

    *prev         = newnode;
    newnode->next = ins;
    if ((special->num == 0) || (newnode->len < special->len[0]))
        special->len[0] = newnode->len;
    if ((special->num == 0) || (newnode->len > special->len[1]))
        special->len[1] = newnode->len;
    special->num++;
    return CL_SUCCESS;
}

/* recursive special handler for expanding and adding generic alternates */
static int ac_special_altexpand(char *hexpr, char *subexpr, uint16_t maxlen, int lvl, int maxlvl, uint8_t sigopts, struct cli_ac_special *special, struct cli_matcher *root)
{
    int ret, scnt = 0, numexpr;
    char *ept, *sexpr, *end, term;
    char *fp;

    ept = sexpr = hexpr;
    fp          = subexpr + strlen(subexpr);

    numexpr = ac_analyze_expr(hexpr, NULL, NULL);

    /* while there are expressions to resolve */
    while (scnt < numexpr) {
        scnt++;
        while ((*ept != '(') && (*ept != '|') && (*ept != ')') && (*ept != '\0'))
            ept++;

        /* check for invalid negation */
        term = *ept;
        if ((*ept == '(') && (ept >= hexpr + 1)) {
            if (ept[-1] == '!') {
                cli_errmsg("ac_special_altexpand: Generic alternates cannot contain negations\n");
                return CL_EMALFDB;
            }
        }

        /* appended token */
        *ept = 0;
        if (cli_strlcat(subexpr, sexpr, maxlen) >= maxlen) {
            cli_errmsg("ac_special_altexpand: Unexpected expression larger than expected\n");
            return CL_EMEM;
        }

        *ept++ = term;
        sexpr  = ept;

        if (term == '|') {
            if (lvl == 0) {
                if ((ret = ac_addspecial_add_alt_node(subexpr, sigopts, special, root)) != CL_SUCCESS)
                    return ret;
            } else {
                find_paren_end(ept, &end);
                if (!end) {
                    cli_errmsg("ac_special_altexpand: Missing closing parenthesis\n");
                    return CL_EMALFDB;
                }
                end++;

                if ((ret = ac_special_altexpand(end, subexpr, maxlen, lvl - 1, lvl, sigopts, special, root)) != CL_SUCCESS)
                    return ret;
            }

            *fp = 0;
        } else if (term == ')') {
            if (lvl == 0) {
                cli_errmsg("ac_special_altexpand: Unexpected closing parenthesis\n");
                return CL_EPARSE;
            }

            if ((ret = ac_special_altexpand(ept, subexpr, maxlen, lvl - 1, lvl, sigopts, special, root)) != CL_SUCCESS)
                return ret;
            break;
        } else if (term == '(') {
            int inner, found;
            find_paren_end(ept, &end);
            if (!end) {
                cli_errmsg("ac_special_altexpand: Missing closing parenthesis\n");
                return CL_EMALFDB;
            }
            end++;

            if ((ret = ac_special_altexpand(ept, subexpr, maxlen, lvl + 1, lvl + 1, sigopts, special, root)) != CL_SUCCESS)
                return ret;

            /* move ept to end of current alternate expression (recursive call already populates them) */
            ept   = end;
            inner = 0;
            found = 0;
            while (!found && *ept != '\0') {
                switch (*ept) {
                    case '|':
                        if (!inner)
                            found = 1;
                        break;
                    case '(':
                        inner++;
                        break;
                    case ')':
                        inner--;
                        break;
                }
                ept++;
            }
            if (*ept == '|')
                ept++;

            sexpr = ept;
            *fp   = 0;
        } else if (term == '\0') {
            if ((ret = ac_addspecial_add_alt_node(subexpr, sigopts, special, root)) != CL_SUCCESS)
                return ret;
            break;
        }

        if (lvl != maxlvl)
            return CL_SUCCESS;
    }
    if (scnt != numexpr) {
        cli_errmsg("ac_addspecial: Mismatch in parsed and expected signature\n");
        return CL_EMALFDB;
    }

    return CL_SUCCESS;
}

/* alternate string specials (so many specials!) */
inline static int ac_special_altstr(const char *hexpr, uint8_t sigopts, struct cli_ac_special *special, struct cli_matcher *root)
{
    char *hexprcpy, *h, *c;
    int i, ret, num, fixed, slen;

    if (!(hexprcpy = cli_safer_strdup(hexpr))) {
        cli_errmsg("ac_special_altstr: Can't duplicate alternate expression\n");
        return CL_EDUP;
    }

    num = ac_analyze_expr(hexprcpy, &fixed, &slen);

    if (!sigopts && fixed) {
        special->num    = 0;
        special->len[0] = special->len[1] = slen / 2;
        /* single-bytes are len 2 in hex */
        if (slen == 2) {
            special->type       = AC_SPECIAL_ALT_CHAR;
            (special->alt).byte = (unsigned char *)MPOOL_MALLOC(root->mempool, num);
            if (!((special->alt).byte)) {
                cli_errmsg("cli_ac_special_altstr: Can't allocate newspecial->str\n");
                free(hexprcpy);
                return CL_EMEM;
            }
        } else {
            special->type        = AC_SPECIAL_ALT_STR_FIXED;
            (special->alt).f_str = (unsigned char **)MPOOL_MALLOC(root->mempool, num * sizeof(unsigned char *));
            if (!((special->alt).f_str)) {
                cli_errmsg("cli_ac_special_altstr: Can't allocate newspecial->str\n");
                free(hexprcpy);
                return CL_EMEM;
            }
        }

        for (i = 0; i < num; i++) {
            if (num == 1) {
                c = CLI_MPOOL_HEX2STR(root->mempool, hexprcpy);
            } else {
                if (!(h = cli_strtok(hexprcpy, i, "|"))) {
                    free(hexprcpy);
                    return CL_EMEM;
                }
                c = CLI_MPOOL_HEX2STR(root->mempool, h);
                free(h);
            }
            if (!c) {
                free(hexprcpy);
                return CL_EMALFDB;
            }

            if (special->type == AC_SPECIAL_ALT_CHAR) {
                (special->alt).byte[i] = (unsigned char)*c;
                MPOOL_FREE(root->mempool, c);
            } else {
                (special->alt).f_str[i] = (unsigned char *)c;
            }
            special->num++;
        }
        /* sorting byte alternates */
        if (special->num > 1 && special->type == AC_SPECIAL_ALT_CHAR)
            cli_qsort((special->alt).byte, special->num, sizeof(unsigned char), qcompare_byte);
        /* sorting str alternates */
        if (special->num > 1 && special->type == AC_SPECIAL_ALT_STR_FIXED)
            cli_qsort_r((special->alt).f_str, special->num, sizeof(unsigned char *), qcompare_fstr, &(special->len));
    } else { /* generic alternates */
        char *subexpr;
        if (special->negative) {
            cli_errmsg("ac_special_altstr: Can't apply negation operation to generic alternate strings\n");
            free(hexprcpy);
            return CL_EMALFDB;
        }

        special->type = AC_SPECIAL_ALT_STR;

        /* allocate reusable subexpr */
        if (!(subexpr = calloc(slen + 1, sizeof(char)))) {
            cli_errmsg("ac_special_altstr: Can't allocate subexpr container\n");
            free(hexprcpy);
            return CL_EMEM;
        }

        ret = ac_special_altexpand(hexprcpy, subexpr, slen + 1, 0, 0, sigopts, special, root);

        free(subexpr);
        free(hexprcpy);
        return ret;
    }

    free(hexprcpy);
    return CL_SUCCESS;
}

/* FIXME: clean up the code */
cl_error_t cli_ac_addsig(struct cli_matcher *root, const char *virname, const char *hexsig, uint8_t sigopts, uint32_t sigid, uint16_t parts, uint16_t partno, uint16_t rtype, uint16_t type, uint32_t mindist, uint32_t maxdist, const char *offset, const uint32_t *lsigid, unsigned int options)
{
    struct cli_ac_patt *new;
    char *pt, *pt2, *hex = NULL, *hexcpy = NULL;
    uint16_t i, j, ppos = 0, pend, *dec, nzpos = 0;
    uint8_t wprefix = 0, zprefix = 1, plen = 0, nzplen = 0;
    struct cli_ac_special *newspecial, **newtable;
    int ret, error = CL_SUCCESS, reloff;
    char *virname_copy = NULL;

    if (!root) {
        cli_errmsg("cli_ac_addsig: root == NULL\n");
        return CL_ENULLARG;
    }

    if (strlen(hexsig) / 2 < root->ac_mindepth) {
        cli_errmsg("cli_ac_addsig: Signature for %s is too short\n", virname);
        return CL_EMALFDB;
    }

    if ((new = (struct cli_ac_patt *)MPOOL_CALLOC(root->mempool, 1, sizeof(struct cli_ac_patt))) == NULL)
        return CL_EMEM;

    new->rtype      = rtype;
    new->type       = type;
    new->sigid      = sigid;
    new->parts      = parts;
    new->partno     = partno;
    new->mindist    = mindist;
    new->maxdist    = maxdist;
    new->customdata = NULL;
    new->ch[0] |= CLI_MATCH_IGNORE;
    new->ch[1] |= CLI_MATCH_IGNORE;
    if (lsigid) {
        new->lsigid[0] = 1;
        memcpy(&new->lsigid[1], lsigid, 2 * sizeof(uint32_t));
    }

    if (strchr(hexsig, '[')) {
        if (!(hexcpy = cli_safer_strdup(hexsig))) {
            MPOOL_FREE(root->mempool, new);
            return CL_EMEM;
        }

        hex = hexcpy;
        for (i = 0; i < 2; i++) {
            unsigned int n, n1, n2;

            if (!(pt = strchr(hex, '[')))
                break;

            *pt++ = 0;

            if (!(pt2 = strchr(pt, ']'))) {
                cli_dbgmsg("cli_ac_addsig: missing closing square bracket\n");
                error = CL_EMALFDB;
                break;
            }

            *pt2++ = 0;

            n = sscanf(pt, "%u-%u", &n1, &n2);
            if (n == 1) {
                n2 = n1;
            } else if (n != 2) {
                cli_dbgmsg("cli_ac_addsig: incorrect range inside square brackets\n");
                error = CL_EMALFDB;
                break;
            }

            if ((n1 > n2) || (n2 > AC_CH_MAXDIST)) {
                cli_dbgmsg("cli_ac_addsig: incorrect range inside square brackets\n");
                error = CL_EMALFDB;
                break;
            }

            if (strlen(hex) == 2) {
                if (i) {
                    error = CL_EMALFDB;
                    break;
                }

                dec = cli_hex2ui(hex);
                if (!dec) {
                    error = CL_EMALFDB;
                    break;
                }

                if ((sigopts & ACPATT_OPTION_NOCASE) && ((*dec & CLI_MATCH_METADATA) == CLI_MATCH_CHAR))
                    new->ch[i] = CLI_NOCASE(*dec) | CLI_MATCH_NOCASE;
                else
                    new->ch[i] = *dec;
                free(dec);
                new->ch_mindist[i] = n1;
                new->ch_maxdist[i] = n2;
                hex                = pt2;
            } else if (strlen(pt2) == 2) {
                i   = 1;
                dec = cli_hex2ui(pt2);
                if (!dec) {
                    error = CL_EMALFDB;
                    break;
                }

                if ((sigopts & ACPATT_OPTION_NOCASE) && ((*dec & CLI_MATCH_METADATA) == CLI_MATCH_CHAR))
                    new->ch[i] = CLI_NOCASE(*dec) | CLI_MATCH_NOCASE;
                else
                    new->ch[i] = *dec;
                free(dec);
                new->ch_mindist[i] = n1;
                new->ch_maxdist[i] = n2;
            } else {
                error = CL_EMALFDB;
                break;
            }
        }

        if (error) {
            free(hexcpy);
            MPOOL_FREE(root->mempool, new);
            return error;
        }

        hex = cli_safer_strdup(hex);
        free(hexcpy);
        if (!hex) {
            MPOOL_FREE(root->mempool, new);
            return CL_EMEM;
        }
    }

    if (strchr(hexsig, '(')) {
        char *hexnew, *start;
        size_t nest;
        size_t hexnewsz;

        if (hex) {
            hexcpy = hex;
        } else if (!(hexcpy = cli_safer_strdup(hexsig))) {
            MPOOL_FREE(root->mempool, new);
            return CL_EMEM;
        }

        hexnewsz = strlen(hexsig) + 1;
        if (!(hexnew = (char *)calloc(1, hexnewsz))) {
            MPOOL_FREE(root->mempool, new);
            free(hexcpy);
            return CL_EMEM;
        }

        start = pt = hexcpy;
        while ((pt = strchr(start, '('))) {
            *pt++ = 0;

            if (!start) {
                error = CL_EMALFDB;
                break;
            }
            newspecial = (struct cli_ac_special *)MPOOL_CALLOC(root->mempool, 1, sizeof(struct cli_ac_special));
            if (!newspecial) {
                cli_errmsg("cli_ac_addsig: Can't allocate newspecial\n");
                error = CL_EMEM;
                break;
            }
            if (pt >= hexcpy + 2) {
                if (pt[-2] == '!') {
                    newspecial->negative = 1;
                    pt[-2]               = 0;
                }
            }
            cli_strlcat(hexnew, start, hexnewsz);

            nest = find_paren_end(pt, &start);
            if (!start) {
                cli_errmsg("cli_ac_addsig: Missing closing parenthesis\n");
                MPOOL_FREE(root->mempool, newspecial);
                error = CL_EMALFDB;
                break;
            }
            *start++ = 0;
            if (!strlen(pt)) {
                cli_errmsg("cli_ac_addsig: Empty block\n");
                MPOOL_FREE(root->mempool, newspecial);
                error = CL_EMALFDB;
                break;
            }

            if (nest > ACPATT_ALTN_MAXNEST) {
                cli_errmsg("ac_addspecial: Expression exceeds maximum alternate nesting limit\n");
                MPOOL_FREE(root->mempool, newspecial);
                error = CL_EMALFDB;
                break;
            }

            /*
             * Detect special character classes
             * - (B) word boundary
             * - (L) CR, CRLF line boundaries
             * - (W) Non-alphanumeric character
             *
             * For more details: https://docs.clamav.net/manual/Signatures/BodySignatureFormat.html#character-classes
             */
            if (!strcmp(pt, "B")) {
                if (!*start) {
                    new->boundary |= AC_BOUNDARY_RIGHT;
                    if (newspecial->negative)
                        new->boundary |= AC_BOUNDARY_RIGHT_NEGATIVE;
                    MPOOL_FREE(root->mempool, newspecial);
                    continue;
                } else if (pt - 1 == hexcpy) {
                    new->boundary |= AC_BOUNDARY_LEFT;
                    if (newspecial->negative)
                        new->boundary |= AC_BOUNDARY_LEFT_NEGATIVE;
                    MPOOL_FREE(root->mempool, newspecial);
                    continue;
                }
            } else if (!strcmp(pt, "L")) {
                if (!*start) {
                    new->boundary |= AC_LINE_MARKER_RIGHT;
                    if (newspecial->negative)
                        new->boundary |= AC_LINE_MARKER_RIGHT_NEGATIVE;
                    MPOOL_FREE(root->mempool, newspecial);
                    continue;
                } else if (pt - 1 == hexcpy) {
                    new->boundary |= AC_LINE_MARKER_LEFT;
                    if (newspecial->negative)
                        new->boundary |= AC_LINE_MARKER_LEFT_NEGATIVE;
                    MPOOL_FREE(root->mempool, newspecial);
                    continue;
                }
            } else if (!strcmp(pt, "W")) {
                if (!*start) {
                    new->boundary |= AC_WORD_MARKER_RIGHT;
                    if (newspecial->negative)
                        new->boundary |= AC_WORD_MARKER_RIGHT_NEGATIVE;
                    MPOOL_FREE(root->mempool, newspecial);
                    continue;
                } else if (pt - 1 == hexcpy) {
                    new->boundary |= AC_WORD_MARKER_LEFT;
                    if (newspecial->negative)
                        new->boundary |= AC_WORD_MARKER_LEFT_NEGATIVE;
                    MPOOL_FREE(root->mempool, newspecial);
                    continue;
                }
            }
            cli_strlcat(hexnew, "()", hexnewsz);
            new->special++;
            newtable = (struct cli_ac_special **)MPOOL_REALLOC(root->mempool, new->special_table, new->special * sizeof(struct cli_ac_special *));
            if (!newtable) {
                new->special--;
                MPOOL_FREE(root->mempool, newspecial);
                cli_errmsg("cli_ac_addsig: Can't realloc new->special_table\n");
                error = CL_EMEM;
                break;
            }
            newtable[new->special - 1] = newspecial;
            new->special_table         = newtable;

            if (!strcmp(pt, "B")) {
                newspecial->type = AC_SPECIAL_BOUNDARY;
            } else if (!strcmp(pt, "L")) {
                newspecial->type = AC_SPECIAL_LINE_MARKER;
            } else if (!strcmp(pt, "W")) {
                newspecial->type = AC_SPECIAL_WORD_MARKER;
            } else {
                if ((ret = ac_special_altstr(pt, sigopts, newspecial, root)) != CL_SUCCESS) {
                    error = ret;
                    break;
                }
            }
        }

        if (start)
            cli_strlcat(hexnew, start, hexnewsz);

        hex = hexnew;
        free(hexcpy);

        if (error) {
            free(hex);
            if (new->special) {
                mpool_ac_free_special(root->mempool, new);
            }
            MPOOL_FREE(root->mempool, new);
            return error;
        }
    }

    /*
     * Convert the hex string pattern to a uint16_t* pattern (flags + byte) patterns.
     */
    new->pattern = CLI_MPOOL_HEX2UI(root->mempool, hex ? hex : hexsig);
    if (new->pattern == NULL) {
        if (new->special)
            mpool_ac_free_special(root->mempool, new);

        MPOOL_FREE(root->mempool, new);
        free(hex);
        return CL_EMALFDB;
    }

    new->length[0] = (uint16_t)strlen(hex ? hex : hexsig) / 2;
    if (new->length[0] < root->ac_mindepth) {
        cli_errmsg("cli_ac_addsig: Subpattern in signature is shorter than the minimum depth of the AC trie. (%u < %u)\n", new->length[0], root->ac_mindepth);
        if (new->special)
            mpool_ac_free_special(root->mempool, new);

        MPOOL_FREE(root->mempool, new->pattern);
        MPOOL_FREE(root->mempool, new);
        free(hex);
        return CL_EMALFDB;
    }

    for (i = 0, j = 0; i < new->length[0]; i++) {
        if ((new->pattern[i] & CLI_MATCH_METADATA) == CLI_MATCH_SPECIAL) {
            new->length[1] += new->special_table[j]->len[0];
            new->length[2] += new->special_table[j]->len[1];
            j++;
        } else {
            new->length[1]++;
            new->length[2]++;
        }
    }

    free(hex);

    new->sigopts = sigopts;
    /* setting nocase match */
    if (sigopts & ACPATT_OPTION_NOCASE) {
        for (i = 0; i < new->length[0]; i++)
            if ((new->pattern[i] & CLI_MATCH_METADATA) == CLI_MATCH_CHAR) {
                new->pattern[i] = CLI_NOCASE(new->pattern[i] & 0xff);
                new->pattern[i] += CLI_MATCH_NOCASE;
            }
    }

    /* TODO - sigopts affect on filters? */
    if (root->filter) {
        /* so that we can show meaningful messages */
        new->virname = (char *)virname;
        if (filter_add_acpatt(root->filter, new) == -1) {
            cli_warnmsg("cli_ac_addsig: cannot use filter for trie\n");
            MPOOL_FREE(root->mempool, root->filter);
            root->filter = NULL;
            return CL_EMALFDB;
        }

        /* TODO: should this affect maxpatlen? */
    }

    /*
     * Check beginning bytes of the pattern up to the max-depth of the AC trie to see if:
     *  a. it contains a wildcard, or
     *  b. the bytes are all zeroes.
     *
     * If it does, we can try to shift the start of the pattern the right, have those beginning
     * bytes be a "prefix" which gets backwards-matched after the AC match.
     * This happens in the call to ac_backward_match_branch() in ac_forward_match_branch()
     */
    for (i = 0; i < root->ac_maxdepth && i < new->length[0]; i++) {
        if (new->pattern[i] & CLI_MATCH_WILDCARD) {
            wprefix = 1;
            break;
        }

        if (zprefix && 0 != new->pattern[i]) {
            zprefix = 0;
        }
    }

    if (wprefix || zprefix) {
        /*
         * This pattern has a wildcard in the first few bytes or starts with some zeroes.
         * We'll try to shift the start of the pattern right a bit to find a static subpattern to use for the bytes that go in the A-C trie.
         */

        // If needed, we can shift the start of the pattern that goes in the A-C Trie right up to the pattern length minus min-depth bytes
        // The original starting bytes will become a "prefix" that gets backward-matched.
        pend = new->length[0] - root->ac_mindepth + 1;

        // Search for static bytes to start the pattern in the A-C trie that starts within original min-depth, and of a length up to max-depth.
        for (i = 0; i < pend; i++) {
            for (j = i; j < i + root->ac_maxdepth && j < new->length[0]; j++) {
                if (new->pattern[j] & CLI_MATCH_WILDCARD) {
                    // Found a wildcard. Shift the pattern start right a byte, relegating this byte to the "prefix"
                    break;
                }

                // This byte is a contender for the start of the pattern.
                // Record the start + length of the shifted prefix.
                if (j - i + 1 >= plen) {
                    plen = j - i + 1;
                    ppos = i;
                }

                // Check if the starting bytes at this offset are both non-zero.  If they are, then that's even better.
                if ((0 != new->pattern[ppos]) ||
                    ((new->length[0] > ppos + 1) && (0 != new->pattern[ppos + 1]))) {
                    // At least one of the first two bytes is non-zero which would be better than starting with two zeroes.

                    if (plen >= root->ac_maxdepth) {
                        // But... we hit max-depth, so nevermind. Let's stop searching.
                        break;
                    }

                    // Save off the position and length so we can roll back to it later, if needed.
                    if (plen >= root->ac_mindepth && plen > nzplen) {
                        // We've found a longer sequence of non-zero bytes we could use for the AC pattern starting position.
                        // Store off the length and position of this starting position with the non-zero bytes, in case we want to roll back to it.
                        nzplen = plen;
                        nzpos  = ppos;
                    }
                }
            }

            if (plen >= root->ac_maxdepth && (0 != new->pattern[ppos] || 0 != new->pattern[ppos + 1])) {
                break;
            }
        }

        if ((0 != nzplen) &&
            (new->length[0] > ppos + 1) &&
            (0 == new->pattern[ppos]) &&
            (0 == new->pattern[ppos + 1])) {
            // The latest shifted position starts with two zeroes.
            // We found a valid static pattern earlier that doesn't start with two zeroes.
            // Let's roll back a little bit to use that instead.
            plen = nzplen;
            ppos = nzpos;
        }

        if (plen < root->ac_mindepth) {
            cli_errmsg("cli_ac_addsig: Can't find a static subpattern of length %u\n", root->ac_mindepth);
            mpool_ac_free_special(root->mempool, new);
            MPOOL_FREE(root->mempool, new->pattern);
            MPOOL_FREE(root->mempool, new);
            return CL_EMALFDB;
        }

        // Store those initial bytes as the pattern "prefix" (the stuff before what goes in the AC Trie)
        new->prefix = new->pattern;
        // The "prefix" length is the number of bytes before the starting position of the pattern that goes in the AC Trie.
        new->prefix_length[0] = ppos;
        for (i = 0, j = 0; i < new->prefix_length[0]; i++) {
            if ((new->prefix[i] & CLI_MATCH_WILDCARD) == CLI_MATCH_SPECIAL)
                new->special_pattern++;

            if ((new->prefix[i] & CLI_MATCH_METADATA) == CLI_MATCH_SPECIAL) {
                new->prefix_length[1] += new->special_table[j]->len[0];
                new->prefix_length[2] += new->special_table[j]->len[1];
                j++;
            } else {
                new->prefix_length[1]++;
                new->prefix_length[2]++;
            }
        }

        // Update the pattern to start at the shifted position with the static bytes.
        new->pattern = &new->prefix[ppos];
        // And update the pattern length to remove the prefix bytes.
        new->length[0] -= new->prefix_length[0];
        new->length[1] -= new->prefix_length[1];
        new->length[2] -= new->prefix_length[2];
    }

    if (new->length[2] + new->prefix_length[2] > root->maxpatlen) {
        // This is the longest pattern we've stored. Update our max-pattern-length record
        root->maxpatlen = new->length[2] + new->prefix_length[2];
    }

    if (0 == new->lsigid[0]) {
        /* For logical signatures, the name is in the lsig table entry. */
        virname_copy = CLI_MPOOL_VIRNAME(root->mempool, virname, options & CL_DB_OFFICIAL);
        if (NULL == virname_copy) {
            error = CL_EMEM;
            goto out;
        }
        new->virname = virname_copy;
    }

    ret = cli_caloff(offset, NULL, root->type, new->offdata, &new->offset_min, &new->offset_max);
    if (ret != CL_SUCCESS) {
        error = ret;
        goto out;
    }

    /* Offsets relative to the file's structure are worked out for each scan (cli_ac_caloff), into a table
     * where this pattern has two places. */
    reloff = (new->offdata[0] != CLI_OFF_ANY) && (new->offdata[0] != CLI_OFF_ABSOLUTE) && (new->offdata[0] != CLI_OFF_MACRO);
    if (reloff) {
        new->offset_min = root->ac_reloff_num * 2;
        new->offset_max = new->offset_min + 1;
    }

    if ((ret = cli_ac_addpatt(root, new))) {
        error = ret;
        goto out;
    }

    if (reloff) {
        uint32_t id = root->ac_patterns - 1;
        if (CL_SUCCESS != cli_arena_append(&root->ac.reloff, &id, sizeof(id), 4, NULL)) {
            cli_errmsg("cli_ac_addsig: Can't allocate memory for root->ac.reloff\n");
            error = CL_EMEM;
            goto out;
        }
        root->ac_reloff_num++;
    }

out:
    /* the matcher has its own copy now */
    if (virname_copy)
        MPOOL_FREE(root->mempool, virname_copy);
    MPOOL_FREE(root->mempool, new->prefix ? new->prefix : new->pattern);
    mpool_ac_free_special(root->mempool, new);
    MPOOL_FREE(root->mempool, new);
    return error;
}
