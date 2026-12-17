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

#ifndef __MATCHER_AC_H
#define __MATCHER_AC_H

#include <sys/types.h>
#include <string.h>

#include "filetypes.h"
#include "clamav-types.h"
#include "fmap.h"
#include "hashtab.h"
#include "arena.h"

#define AC_CH_MAXDIST 32
#define ACPATT_ALTN_MAXNEST 15

/* AC scanning modes */
#define AC_SCAN_VIR 1
#define AC_SCAN_FT 2

/* Pattern options */
#define ACPATT_OPTION_NOOPTS 0x00
#define ACPATT_OPTION_NOCASE 0x01
#define ACPATT_OPTION_FULLWORD 0x02
#define ACPATT_OPTION_WIDE 0x04
#define ACPATT_OPTION_ASCII 0x08

#define ACPATT_OPTION_ONCE 0x80

struct cli_subsig_matches {
    uint32_t last;
    uint32_t next;
    uint32_t offsets[16]; /* offsets[] is variable length */
};

struct cli_lsig_matches {
    uint32_t subsigs;
    struct cli_subsig_matches *matches[1]; /* matches[] is variable length */
};

typedef struct cli_ac_data {
    uint32_t ***offmatrix;
    uint32_t partsigs, lsigs, reloffsigs;
    uint32_t **lsigcnt;
    uint8_t *lsig_hit;      /* per lsig: got a subsig match in this scan */
    uint32_t *lsig_hits;    /* ids of those lsigs, in order of first match */
    uint32_t lsig_hits_cnt;
    uint32_t **lsigsuboff_last, **lsigsuboff_first;
    struct cli_lsig_matches **lsig_matches;
    uint8_t *yr_matches;
    uint32_t *offset;
    uint32_t macro_lastmatch[32];
    /** Hashset for versioninfo matching */
    const struct cli_hashset *vinfo;
    uint32_t min_partno;
} cli_ac_data;

struct cli_alt_node {
    uint16_t *str;
    uint16_t len;
    uint8_t unique;
    struct cli_alt_node *next;
};

struct cli_ac_special {
    union {
        unsigned char *byte;
        unsigned char **f_str;
        struct cli_alt_node *v_str;
    } alt;
    uint16_t len[2], num; /* 0=MIN, 1=MAX */
    uint16_t type, negative;
};

struct cli_ac_patt {
    uint16_t *pattern, *prefix, length[3], prefix_length[3];
    uint32_t mindist, maxdist;
    uint32_t sigid;
    uint32_t lsigid[3];
    uint16_t ch[2];
    char *virname;
    void *customdata;
    uint16_t ch_mindist[2];
    uint16_t ch_maxdist[2];
    uint16_t parts, partno, special, special_pattern;
    struct cli_ac_special **special_table;
    uint16_t rtype, type;
    uint32_t offdata[4], offset_min, offset_max;
    uint32_t boundary;
    uint8_t depth;
    uint8_t sigopts;
};

/*
 * Compiled patterns.
 *
 * cli_ac_addpatt() turns each cli_ac_patt into an entry (what to do when it matches) and a body (what to
 * compare), and keeps every distinct body once. cli_ac_buildtrie() then indexes the entries by the 2 or 3
 * bytes the AC matcher looks for (the "key", the pattern bytes up to the trie depth): a slot per key, holding
 * heads, and a head per (key, body), holding the entries that share that body. The scan looks every buffer
 * position up in a table of 2-byte prefixes and a 256-bit set of third bytes per prefix; that is the whole
 * trie, as its depth is at most 3.
 *
 * Everything is in arenas (arena.h) and refers to other records by offset or index, never by pointer.
 */

#define AC_BODY_UNITS16 0x01 /* units are uint16_t (CLI_MATCH_* flags + byte), else one byte each */
#define AC_BODY_SIMPLE 0x02  /* the short form, struct cli_ac_body_simple */

/* What ac_findmatch() compares: a pattern with its prefix and specials, stored once however many entries
 * share it. The units follow the struct (prefix units first), then, 4-byte aligned, the special records,
 * then their data. Read it with cli_ac_body_get(). */
struct cli_ac_body {
    uint8_t flags; /* AC_BODY_*; first in both forms */
    uint8_t depth; /* key length */
    uint8_t sigopts;
    uint8_t pad;
    uint32_t size;     /* of the whole record */
    uint32_t specials; /* offset of the struct cli_ac_special_rec table, from the body */
    uint32_t boundary;
    uint16_t length[3];
    uint16_t prefix_length[3];
    uint16_t ch[2];
    uint16_t ch_mindist[2];
    uint16_t ch_maxdist[2];
    uint16_t special;         /* number of specials, prefix ones first */
    uint16_t special_pattern; /* how many are in the prefix */
};

/* Most patterns have no prefix, specials, boundaries or anchors (ch): they're stored as this, then their units. */
struct cli_ac_body_simple {
    uint8_t flags; /* AC_BODY_SIMPLE, and AC_BODY_UNITS16 */
    uint8_t depth;
    uint16_t length;
};

/* A body, whatever its form. */
struct cli_ac_body_view {
    struct cli_ac_body b;
    const uint8_t *rec;   /* the record: special data offsets are from here */
    const uint8_t *units; /* b.prefix_length[0] + b.length[0] of them */
};

/* AC_SPECIAL_ALT_CHAR: num sorted bytes; AC_SPECIAL_ALT_STR_FIXED: num sorted strings of len[0] bytes;
 * AC_SPECIAL_ALT_STR: num nodes of uint16_t len, uint16_t unique, len uint16_t units. */
struct cli_ac_special_rec {
    uint32_t data; /* offset of its data, from the body */
    uint16_t type, negative, num;
    uint16_t len[2]; /* 0=MIN, 1=MAX */
    uint16_t pad;
};

#define AC_ENTRY_LSIG 0x01   /* ref is the logical signature id, subsig the subsignature */
#define AC_ENTRY_CUSTOM 0x02 /* ref is the index in the root's customdata table */

/* One signature (part), as read with cli_ac_entry_get(): its id in the matcher is its index among the entries.
 * Stored as a struct cli_ac_entry_rec, plus a struct cli_ac_entry_ext for the few that need more. */
struct cli_ac_entry {
    uint32_t body; /* offset of its body */
    uint32_t sigid;
    uint32_t ref;    /* AC_ENTRY_LSIG: lsig id; AC_ENTRY_CUSTOM: customdata index; else its name id */
    uint32_t offset; /* index + 1 of its struct cli_ac_offset; 0 for "any offset" */
    uint32_t mindist, maxdist;
    uint16_t parts, partno;
    uint16_t type, rtype;
    uint8_t subsig;
    uint8_t flags; /* AC_ENTRY_* */
    uint16_t pad;
};

struct cli_ac_entry_rec {
    uint32_t body;
    uint32_t ref;
    uint32_t ext; /* index + 1 of its struct cli_ac_entry_ext; 0 if those fields are all 0 (and any offset) */
    uint16_t partno;
    uint8_t subsig;
    uint8_t flags;
};

/* the fields of partial signatures, file type signatures and those with an offset */
struct cli_ac_entry_ext {
    uint32_t sigid, mindist, maxdist, offset;
    uint16_t parts, type, rtype, pad;
};

static inline void cli_ac_entry_view_of(const struct cli_ac_entry_rec *rec, const struct cli_ac_entry_ext *exts, struct cli_ac_entry *e)
{
    memset(e, 0, sizeof(*e));
    e->body   = rec->body;
    e->ref    = rec->ref;
    e->partno = rec->partno;
    e->subsig = rec->subsig;
    e->flags  = rec->flags;
    if (rec->ext) {
        const struct cli_ac_entry_ext *x = &exts[rec->ext - 1];
        e->sigid   = x->sigid;
        e->mindist = x->mindist;
        e->maxdist = x->maxdist;
        e->offset  = x->offset;
        e->parts   = x->parts;
        e->type    = x->type;
        e->rtype   = x->rtype;
    }
}

struct cli_ac_offset {
    uint32_t offdata[4];
    uint32_t offset_min, offset_max;
};

#define AC_HEAD_PREFILTER 0x01 /* a single entry with an offset to check before comparing */
#define AC_HEAD_CHAIN 0x02     /* more than one entry: see entries */

/* The entries that share a body under one key. */
struct cli_ac_head {
    uint32_t body;
    uint32_t entries; /* the entry id; with AC_HEAD_CHAIN, the index in the chains of their count (up to ~100k
                       * for some official subsignatures), followed by their ids */
    uint32_t check;   /* the bytes after the key, as far as they are plain (checklen of them), byte i << 8*i */
    uint16_t partno;  /* lowest partno of its entries */
    uint8_t checklen;
    uint8_t flags; /* AC_HEAD_* */
};

#define AC_NO_SLOT 0xffffffff

/* Keys that start with the same 2 bytes. */
struct cli_ac_prefix2 {
    uint32_t slot2;   /* slot of the 2-byte key, or AC_NO_SLOT */
    uint32_t slot3;   /* slot of its lowest 3-byte key */
    uint64_t bits[4]; /* the third bytes that make a 3-byte key */
};

struct ac_dedup;

struct cli_ac_store {
    cli_arena_t bodies;  /* struct cli_ac_body records */
    cli_arena_t entries; /* struct cli_ac_entry_rec, by id */
    cli_arena_t exts;    /* struct cli_ac_entry_ext */
    cli_arena_t offsets; /* struct cli_ac_offset */
    cli_arena_t reloff;  /* uint32_t ids of the entries with offsets relative to the file's structure */
    cli_arena_t heads;   /* struct cli_ac_head, by slot */
    cli_arena_t chains;  /* uint32_t entry ids */
    cli_arena_t slots;   /* uint32_t per slot: its first head; then the end of the heads */
    cli_arena_t prefixes;  /* struct cli_ac_prefix2 */
    cli_arena_t prefix_of; /* uint32_t[65536]: index + 1 of the prefix2 for the 2 bytes, 0 if none */
    void **customdata;
    uint32_t ncustomdata;
    uint8_t initialized; /* by cli_ac_init */
    uint8_t built;       /* by cli_ac_buildtrie */
    uint8_t own_names;   /* root->names was allocated by cli_ac_init */
    /* while loading */
    cli_arena_t keys; /* struct ac_key */
    struct ac_dedup *dedup;
};

/* the entry with an id in a root, into a struct cli_ac_entry */
#define cli_ac_entry_get(root, id, e) \
    cli_ac_entry_view_of(&((const struct cli_ac_entry_rec *)(root)->ac.entries.base)[id], (const struct cli_ac_entry_ext *)(root)->ac.exts.base, (e))
/* the body at an offset in a root, into a struct cli_ac_body_view */
#define cli_ac_body_get(root, off, v) cli_ac_body_view_of((root)->ac.bodies.base + (off), (v))

static inline void cli_ac_body_view_of(const uint8_t *rec, struct cli_ac_body_view *v)
{
    v->rec = rec;
    if (rec[0] & AC_BODY_SIMPLE) {
        const struct cli_ac_body_simple *s = (const struct cli_ac_body_simple *)rec;
        uint32_t ulen                      = (uint32_t)s->length * ((s->flags & AC_BODY_UNITS16) ? 2 : 1);
        memset(&v->b, 0, sizeof(v->b));
        v->b.flags     = s->flags;
        v->b.depth     = s->depth;
        v->b.size      = (uint32_t)((sizeof(*s) + ulen + 3) & ~(size_t)3);
        v->b.length[0] = v->b.length[1] = v->b.length[2] = s->length;
        v->b.ch[0] = v->b.ch[1] = 0x0100; /* CLI_MATCH_IGNORE (matcher.h) */
        v->units                = rec + sizeof(*s);
    } else {
        memcpy(&v->b, rec, sizeof(v->b));
        v->units = rec + sizeof(struct cli_ac_body);
    }
}

/* unit i of a body, prefix units first */
static inline uint16_t cli_ac_view_unit(const struct cli_ac_body_view *v, uint32_t i)
{
    if (v->b.flags & AC_BODY_UNITS16)
        return ((const uint16_t *)v->units)[i];
    return v->units[i];
}

struct cli_ac_result {
    const char *virname;
    void *customdata;
    off_t offset;
    struct cli_ac_result *next;
};

#include "matcher.h"

/**
 * @brief Add a simple sub-pattern into the AC trie.
 *
 * Simple sub-patterns may not include any wildcards or [a-b] anchored byte ranges.
 */
cl_error_t cli_ac_addpatt(struct cli_matcher *root, struct cli_ac_patt *pattern);

/**
 * @brief Increment the count for a subsignature of a logical signature.
 *
 * This is and alternative to lsig_increment_subsig_match() for use in subsigs that don't have a specific offset,
 * like byte-compare subsigs and fuzzy-hash subsigs.
 */
/* lsig_hit[id]: 0 = untouched in this scan, 1 = got a subsig match, 2 = offset rows ready, no match */
static inline void lsig_prepare(struct cli_ac_data *mdata, uint32_t lsig_id)
{
    unsigned j;
    if (mdata->lsig_hit && !mdata->lsig_hit[lsig_id]) {
        for (j = 0; j < 64; j++) {
            mdata->lsigsuboff_last[lsig_id][j]  = 0xfffffffe; /* CLI_OFF_NONE (matcher.h) */
            mdata->lsigsuboff_first[lsig_id][j] = 0xfffffffe; /* CLI_OFF_NONE (matcher.h) */
        }
        mdata->lsig_hit[lsig_id] = 2;
    }
}

static inline void lsig_mark_hit(struct cli_ac_data *mdata, uint32_t lsig_id)
{
    if (mdata->lsig_hit && mdata->lsig_hit[lsig_id] != 1) {
        lsig_prepare(mdata, lsig_id);
        mdata->lsig_hit[lsig_id]                 = 1;
        mdata->lsig_hits[mdata->lsig_hits_cnt++] = lsig_id;
    }
}

void lsig_increment_subsig_match(struct cli_ac_data *mdata, uint32_t lsig_id, uint32_t subsig_id);

cl_error_t cli_ac_initdata(struct cli_ac_data *data, uint32_t partsigs, uint32_t lsigs, uint32_t reloffsigs, uint8_t tracklen);

/**
 * @brief Increment the count for a subsignature of a logical signature.
 *
 * Increment a logical signature subsignature match count.
 *
 * @param root      The root storing all pattern matching data. I.e. "the database in memory."
 * @param mdata     Match result data
 * @param lsig_id   The current logical signature id
 * @param subsig_id The current subsignature id
 * @param realoff   Offset where the match occurred
 * @param partial   0 if whole pattern, or >0 for a partial-patterns. That is one split with wildcards like * or {n-m}.
 * @return cl_error_t
 */
cl_error_t lsig_sub_matched(const struct cli_matcher *root, struct cli_ac_data *mdata, uint32_t lsig_id, uint32_t subsig_id, uint32_t realoff, int partial);

cl_error_t cli_ac_chkmacro(struct cli_matcher *root, struct cli_ac_data *data, unsigned lsigid1);
int cli_ac_chklsig(const char *expr, const char *end, uint32_t *lsigcnt, unsigned int *cnt, uint64_t *ids, unsigned int parse_only);
void cli_ac_freedata(struct cli_ac_data *data);
cl_error_t cli_ac_scanbuff(const unsigned char *buffer, uint32_t length, const char **virname, void **customdata, struct cli_ac_result **res, const struct cli_matcher *root, struct cli_ac_data *mdata, uint32_t offset, cli_file_t ftype, struct cli_matched_type **ftoffset, unsigned int mode, cli_ctx *ctx);
cl_error_t cli_ac_buildtrie(struct cli_matcher *root);
cl_error_t cli_ac_init(struct cli_matcher *root, uint8_t mindepth, uint8_t maxdepth, uint8_t dconf_prefiltering);
cl_error_t cli_ac_caloff(const struct cli_matcher *root, struct cli_ac_data *data, const struct cli_target_info *info);
void cli_ac_free(struct cli_matcher *root);

/**
 * @brief Add a complex sub-pattern into the AC trie.
 *
 * Complex sub-patterns are the body content between `{n-m}` and `{*}` wildcards in content match signatures.
 * And `{n}` wildcards should have already been replaced with `??` characters and are included in the patterns.
 */
cl_error_t cli_ac_addsig(struct cli_matcher *root, const char *virname, const char *hexsig, uint8_t sigopts, uint32_t sigid, uint16_t parts, uint16_t partno, uint16_t rtype, uint16_t type, uint32_t mindist, uint32_t maxdist, const char *offset, const uint32_t *lsigid, unsigned int options);

#endif
