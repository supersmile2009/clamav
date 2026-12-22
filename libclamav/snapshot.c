/*
 *  Precompiled database: a snapshot of the compiled engine. See snapshot.h.
 *
 *  File layout (<precompiled dir>/engine.snapshot):
 *    [0, 4096)        header: magic, format version, where the other parts are, their CRCs, its own CRC
 *    page aligned     the tables (arenas and the Boyer-Moore blocks), as they are in memory
 *    after them       the key, the base metadata and the PE metadata (scalars, matcher structs, references to the
 *                     tables, records, the databases that are loaded again)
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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* dladdr, dl_iterate_phdr */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <zlib.h>
#ifdef HAVE_MALLOC_TRIM
#include <malloc.h>
#endif

#include "clamav.h"
#include "others.h"
#include "mpool.h"
#include "matcher.h"
#include "matcher-ac.h"
#include "matcher-bm.h"
#include "matcher-pcre.h"
#include "matcher-byte-comp.h"
#include "matcher-hash.h"
#include "filtering.h"
#include "filetypes.h"
#include "names.h"
#include "lsigs.h"
#include "lazysigs.h"
#include "readdb.h"
#include "arena.h"
#include "snapshot.h"
#include "clamav_rust.h"

/* the arenas are mappings only on Linux (arena.c) */
#if defined(__linux__)
#define SNAP_SUPPORTED 1
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/file.h>
#include <pthread.h>
#include <dlfcn.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* ---------- per-engine settings ---------- */

struct snap_cfg {
    const struct cl_engine *engine;
    uint32_t kind;   /* CL_PRECOMPILED_* */
    uint32_t mode;   /* CL_PRECOMPILED_MODE_* */
    uint32_t loaded; /* CL_PRECOMPILED_* the engine was loaded from */
    uint32_t build;  /* build it if it's missing or stale */
    char *dir;
    struct snap_cfg *next;
};

#ifdef SNAP_SUPPORTED
static pthread_mutex_t cfg_lock = PTHREAD_MUTEX_INITIALIZER;
#define CFG_LOCK() pthread_mutex_lock(&cfg_lock)
#define CFG_UNLOCK() pthread_mutex_unlock(&cfg_lock)
#else
#define CFG_LOCK()
#define CFG_UNLOCK()
#endif
static struct snap_cfg *cfgs;

/* called with cfg_lock held */
static struct snap_cfg *cfg_find(const struct cl_engine *engine, int create)
{
    struct snap_cfg *c;
    for (c = cfgs; c; c = c->next)
        if (c->engine == engine)
            return c;
    if (!create || !(c = calloc(1, sizeof(*c))))
        return NULL;
    c->engine = engine;
    c->next   = cfgs;
    cfgs      = c;
    return c;
}

cl_error_t cli_precompiled_set_num(struct cl_engine *engine, enum cl_engine_field field, long long num)
{
    struct snap_cfg *c;
    cl_error_t ret = CL_SUCCESS;

    if (field == CL_ENGINE_PRECOMPILED && num != CL_PRECOMPILED_NO && num != CL_PRECOMPILED_SNAPSHOT && num != CL_PRECOMPILED_COMPILED) {
        cli_warnmsg("cl_engine_set_num: precompiled database type %lld isn't supported by this build\n", num);
        return CL_EARG;
    }
    if (field == CL_ENGINE_PRECOMPILED_MODE && num != CL_PRECOMPILED_MODE_MMAP && num != CL_PRECOMPILED_MODE_READ)
        return CL_EARG;
    CFG_LOCK();
    if (!(c = cfg_find(engine, 1)))
        ret = CL_EMEM;
    else if (field == CL_ENGINE_PRECOMPILED)
        c->kind = (uint32_t)num;
    else if (field == CL_ENGINE_PRECOMPILED_MODE)
        c->mode = (uint32_t)num;
    else if (field == CL_ENGINE_PRECOMPILED_BUILD)
        c->build = num != 0;
    else
        ret = CL_EARG;
    CFG_UNLOCK();
    return ret;
}

long long cli_precompiled_get_num(const struct cl_engine *engine, enum cl_engine_field field)
{
    struct snap_cfg *c;
    long long v = 0;

    CFG_LOCK();
    if ((c = cfg_find(engine, 0))) {
        if (field == CL_ENGINE_PRECOMPILED)
            v = c->kind;
        else if (field == CL_ENGINE_PRECOMPILED_MODE)
            v = c->mode;
        else if (field == CL_ENGINE_PRECOMPILED_LOADED)
            v = c->loaded;
        else if (field == CL_ENGINE_PRECOMPILED_BUILD)
            v = c->build;
    }
    CFG_UNLOCK();
    return v;
}

cl_error_t cli_precompiled_set_str(struct cl_engine *engine, const char *str)
{
    struct snap_cfg *c;
    char *dup = str ? strdup(str) : NULL;
    cl_error_t ret = CL_SUCCESS;

    if (str && !dup)
        return CL_EMEM;
    CFG_LOCK();
    if (!(c = cfg_find(engine, 1))) {
        free(dup);
        ret = CL_EMEM;
    } else {
        free(c->dir);
        c->dir = dup;
    }
    CFG_UNLOCK();
    return ret;
}

const char *cli_precompiled_get_str(const struct cl_engine *engine)
{
    struct snap_cfg *c;
    const char *s = NULL;

    CFG_LOCK();
    if ((c = cfg_find(engine, 0)))
        s = c->dir;
    CFG_UNLOCK();
    return s;
}

void cli_precompiled_engine_free(const struct cl_engine *engine)
{
    struct snap_cfg **pp, *c;

    CFG_LOCK();
    for (pp = &cfgs; (c = *pp); pp = &c->next)
        if (c->engine == engine) {
            *pp = c->next;
            free(c->dir);
            free(c);
            break;
        }
    CFG_UNLOCK();
}

void cli_precompiled_settings_copy(const struct cl_engine *engine, struct cl_settings *settings)
{
    const char *dir;

    settings->precompiled      = (uint32_t)cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED);
    settings->precompiled_mode = (uint32_t)cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED_MODE);
    settings->precompiled_build = (uint32_t)cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED_BUILD);
    dir                        = cli_precompiled_get_str(engine);
    settings->precompiled_dir  = dir ? strdup(dir) : NULL;
}

cl_error_t cli_precompiled_settings_apply(struct cl_engine *engine, const struct cl_settings *settings)
{
    cl_error_t ret;

    if (!settings->precompiled && !settings->precompiled_mode && !settings->precompiled_build && !settings->precompiled_dir)
        return CL_SUCCESS;
    if (CL_SUCCESS != (ret = cli_precompiled_set_num(engine, CL_ENGINE_PRECOMPILED, settings->precompiled)) ||
        CL_SUCCESS != (ret = cli_precompiled_set_num(engine, CL_ENGINE_PRECOMPILED_MODE, settings->precompiled_mode)) ||
        CL_SUCCESS != (ret = cli_precompiled_set_num(engine, CL_ENGINE_PRECOMPILED_BUILD, settings->precompiled_build)))
        return ret;
    return cli_precompiled_set_str(engine, settings->precompiled_dir);
}

void cli_precompiled_set_loaded(const struct cl_engine *engine, uint32_t kind)
{
    struct snap_cfg *c;

    CFG_LOCK();
    if ((c = cfg_find(engine, kind != 0)))
        c->loaded = kind;
    CFG_UNLOCK();
}

int cli_precompiled_build_missing(const struct cl_engine *engine, const char *dbdir, unsigned int dboptions, const char *path, const char *why)
{
    struct cl_settings *settings;
    cl_error_t ret;

    if (!cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED_BUILD))
        return 0;
    if (!(settings = cl_engine_settings_copy(engine)))
        return 0;
    cli_infomsg_simple("Precompiled database %s: %s; building it first\n", path, why ? why : "it doesn't exist yet");
    ret = cl_precompiled_build(settings, dbdir, dboptions, settings->precompiled, settings->precompiled_dir);
    cl_engine_settings_free(settings);
    if (ret != CL_SUCCESS)
        cli_warnmsg("Precompiled database %s: can't build it: %s\n", path, cl_strerror(ret));
    return ret == CL_SUCCESS;
}

int cli_snapshot_loaded(const struct cl_engine *engine)
{
    return cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED_LOADED) == CL_PRECOMPILED_SNAPSHOT;
}

#ifndef SNAP_SUPPORTED

/* ---------- platforms without mmap/pread: the normal load ---------- */

int cli_snapshot_wanted(const struct cl_engine *engine)
{
    UNUSEDPARAM(engine);
    return 0;
}
cl_error_t cli_snapshot_load(struct cl_engine *engine, const char *dbdir, unsigned int dboptions, unsigned int *signo, int *fallback)
{
    UNUSEDPARAM(engine), UNUSEDPARAM(dbdir), UNUSEDPARAM(dboptions), UNUSEDPARAM(signo);
    *fallback = 1;
    return CL_EOPEN;
}
cl_error_t cli_snapshot_load_pe(struct cl_engine *engine, struct cli_snapshot *snap)
{
    UNUSEDPARAM(engine), UNUSEDPARAM(snap);
    return CL_EARG;
}
void cli_snapshot_free(struct cli_snapshot *snap) { UNUSEDPARAM(snap); }
int cli_snap_replaying(void) { return 0; }
int cli_snap_bc_skipped(const char *dbname)
{
    UNUSEDPARAM(dbname);
    return 0;
}
void *cli_snap_bm_blob_take(const struct cli_matcher *root)
{
    UNUSEDPARAM(root);
    return NULL;
}
int cli_snap_recording(void) { return 0; }
void cli_snap_rec_pcre(struct cli_matcher *root, const char *virname, const char *trigger, const char *pattern, const char *cflags,
                       const char *offset, const uint32_t *lsigid, unsigned int options) {}
void cli_snap_rec_bcomp(struct cli_matcher *root, const char *virname, const char *hexsig, const uint32_t *lsigid, unsigned int options) {}
void cli_snap_rec_fuzzy(struct cli_matcher *root, const char *hexsig, const uint32_t *lsigid) {}
void cli_snap_rec_bcskip(const char *dbname) {}
void cli_snap_unsupported(const char *why) {}
int cli_snap_is_residual(const char *dbname)
{
    UNUSEDPARAM(dbname);
    return 0;
}
cl_error_t cli_snap_rec_residual(const char *dbname, unsigned int options, const void *data, size_t len) { return CL_EARG; }
FILE *cli_snap_memfile(const void *data, size_t len) { return NULL; }
cl_error_t cl_precompiled_build(const struct cl_settings *settings, const char *dbdir, unsigned int dboptions, uint32_t kind, const char *outdir)
{
    cli_errmsg("cl_precompiled_build: precompiled databases aren't supported on this platform\n");
    return CL_EARG;
}

#else /* SNAP_SUPPORTED */

#define SNAP_MAGIC "CLSNAP\x1a\x01"
#define SNAP_FORMAT 2 /* 2: the signature count includes the PE signatures; no pointers in the matcher structs */
#define SNAP_HDR 4096
#define PAGE ((uint64_t)4096)

struct snap_header {
    char magic[8];
    uint32_t format;
    uint32_t header_size;
    uint64_t file_size;
    uint64_t key_off, key_len;
    uint64_t base_off, base_len;
    uint64_t pe_off, pe_len;
    uint32_t key_crc, base_crc, pe_crc;
    uint32_t signo;
    uint32_t hdr_crc; /* of this struct with hdr_crc 0 */
};

enum { REC_PCRE = 1,
       REC_BCOMP,
       REC_FUZZY,
       REC_BCSKIP,
       REC_RESIDUAL };

struct cli_snapshot {
    int fd;
    uint32_t mode;
    uint64_t file_size;
    uint64_t pe_off, pe_len;
    uint32_t pe_crc;
};

/* ---------- byte buffers ---------- */

struct sbuf {
    uint8_t *p;
    size_t len, cap;
    int err;
};

static void sb_put(struct sbuf *b, const void *d, size_t n)
{
    if (b->err)
        return;
    if (b->len + n < b->len) {
        b->err = 1;
        return;
    }
    if (b->len + n > b->cap) {
        size_t cap = b->cap ? b->cap : 65536;
        uint8_t *np;
        while (cap < b->len + n)
            cap *= 2;
        if (!(np = realloc(b->p, cap))) {
            b->err = 1;
            return;
        }
        b->p   = np;
        b->cap = cap;
    }
    if (n)
        memcpy(b->p + b->len, d, n);
    b->len += n;
}
static void sb_u8(struct sbuf *b, uint8_t v) { sb_put(b, &v, 1); }
static void sb_u32(struct sbuf *b, uint32_t v) { sb_put(b, &v, 4); }
static void sb_u64(struct sbuf *b, uint64_t v) { sb_put(b, &v, 8); }
static void sb_str(struct sbuf *b, const char *s)
{
    if (!s) {
        sb_u32(b, 0);
        return;
    }
    sb_u32(b, (uint32_t)strlen(s) + 1);
    sb_put(b, s, strlen(s) + 1);
}
static void sb_blob(struct sbuf *b, const void *d, size_t n)
{
    if (n > UINT32_MAX) {
        b->err = 1;
        return;
    }
    sb_u32(b, (uint32_t)n);
    sb_put(b, d, n);
}

/* reading a metadata stream: every read is checked against its end; a failure sets err and returns zeroes */
struct rbuf {
    const uint8_t *p;
    size_t len, pos;
    int err;
};

static const void *rb_get(struct rbuf *r, size_t n)
{
    const void *p;
    if (r->err || n > r->len - r->pos) {
        r->err = 1;
        return NULL;
    }
    p = r->p + r->pos;
    r->pos += n;
    return p;
}
static void rb_bytes(struct rbuf *r, void *d, size_t n)
{
    const void *p = rb_get(r, n);
    if (p)
        memcpy(d, p, n);
    else
        memset(d, 0, n);
}
static uint8_t rb_u8(struct rbuf *r)
{
    uint8_t v;
    rb_bytes(r, &v, 1);
    return v;
}
static uint32_t rb_u32(struct rbuf *r)
{
    uint32_t v;
    rb_bytes(r, &v, 4);
    return v;
}
static uint64_t rb_u64(struct rbuf *r)
{
    uint64_t v;
    rb_bytes(r, &v, 8);
    return v;
}
/* a '\0'-terminated string, or NULL (also on error) */
static const char *rb_str(struct rbuf *r)
{
    uint32_t n = rb_u32(r);
    const char *s;
    if (!n)
        return NULL;
    if (!(s = rb_get(r, n)))
        return NULL;
    if (s[n - 1]) {
        r->err = 1;
        return NULL;
    }
    return s;
}
static const void *rb_blob(struct rbuf *r, uint32_t *n)
{
    *n = rb_u32(r);
    return rb_get(r, *n);
}

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* ---------- the key ---------- */

struct build_id_ctx {
    uintptr_t base;
    uint8_t id[64];
    size_t len;
};

/* dl_iterate_phdr() without <link.h>, whose <elf.h> would be libclamav's own elf.h */
struct snap_phdr_info {
    uintptr_t addr;
    const char *name;
    const void *phdr;
    uint16_t phnum;
};
#if UINTPTR_MAX > 0xffffffffu
struct snap_phdr {
    uint32_t type, flags;
    uint64_t offset, vaddr, paddr, filesz, memsz, align;
};
#else
struct snap_phdr {
    uint32_t type, offset, vaddr, paddr, filesz, memsz, flags, align;
};
#endif
#define SNAP_PT_NOTE 4
#define SNAP_NT_GNU_BUILD_ID 3

static int build_id_cb(struct snap_phdr_info *info, size_t size, void *data)
{
    struct build_id_ctx *ctx       = data;
    const struct snap_phdr *phdr = info->phdr;
    int i;

    UNUSEDPARAM(size);
    if (info->addr != ctx->base)
        return 0;
    for (i = 0; i < info->phnum; i++) {
        const uint8_t *p, *end;
        if (phdr[i].type != SNAP_PT_NOTE)
            continue;
        p   = (const uint8_t *)(info->addr + phdr[i].vaddr);
        end = p + phdr[i].memsz;
        while (p + 12 <= end) {
            uint32_t namesz, descsz, type;
            const uint8_t *name, *desc;
            memcpy(&namesz, p, 4);
            memcpy(&descsz, p + 4, 4);
            memcpy(&type, p + 8, 4);
            name = p + 12;
            desc = name + ((namesz + 3) & ~3u);
            if (desc > end || descsz > (size_t)(end - desc))
                break;
            if (type == SNAP_NT_GNU_BUILD_ID && namesz == 4 && !memcmp(name, "GNU", 4) && descsz <= sizeof(ctx->id)) {
                memcpy(ctx->id, desc, descsz);
                ctx->len = descsz;
                return 1;
            }
            p = desc + ((descsz + 3) & ~3u);
        }
    }
    return 1;
}

/* The id of this libclamav build: the GNU build id of the object it's in (the shared library, or the program
 * it's linked into), else the object's size and modification time. */
static void put_build_id(struct sbuf *k)
{
    struct build_id_ctx ctx;
    Dl_info info;

    memset(&ctx, 0, sizeof(ctx));
    sb_put(k, "libclamav " VERSION, strlen("libclamav " VERSION) + 1);
    if (dladdr((void *)&put_build_id, &info) && info.dli_fbase) {
        int (*iterate)(int (*)(struct snap_phdr_info *, size_t, void *), void *);
        ctx.base = (uintptr_t)info.dli_fbase;
        *(void **)&iterate = dlsym(RTLD_DEFAULT, "dl_iterate_phdr");
        if (iterate)
            iterate(build_id_cb, &ctx);
        if (ctx.len) {
            sb_u8(k, 'B');
            sb_blob(k, ctx.id, ctx.len);
            return;
        }
        if (info.dli_fname) {
            struct stat sb;
            if (!stat(info.dli_fname, &sb)) {
                sb_u8(k, 'F');
                sb_u64(k, (uint64_t)sb.st_size);
                sb_u64(k, (uint64_t)sb.st_mtime);
                return;
            }
        }
    }
    sb_u8(k, 'T');
    sb_str(k, __DATE__ " " __TIME__);
}

/* the layout of everything written as raw structs */
static void put_layout(struct sbuf *k)
{
    uint32_t l[] = {
        (uint32_t)sizeof(void *), 0x01020304u,
        (uint32_t)sizeof(struct cli_matcher), (uint32_t)offsetof(struct cli_matcher, ac), (uint32_t)offsetof(struct cli_matcher, lsigs),
        (uint32_t)offsetof(struct cli_matcher, hm), (uint32_t)offsetof(struct cli_matcher, ac_lsig_always_cnt),
        (uint32_t)sizeof(struct cli_ac_store), (uint32_t)sizeof(struct cli_lsig_store), (uint32_t)sizeof(struct cli_hash_patt),
        (uint32_t)sizeof(struct cli_ac_entry_rec), (uint32_t)sizeof(struct cli_ac_entry_ext), (uint32_t)sizeof(struct cli_ac_head),
        (uint32_t)sizeof(struct cli_ac_prefix2), (uint32_t)sizeof(struct cli_ac_body), (uint32_t)sizeof(struct cli_ac_offset),
        (uint32_t)sizeof(struct cli_lsig_rec), (uint32_t)sizeof(struct cli_names_block), (uint32_t)sizeof(struct cli_bm_patt),
        (uint32_t)sizeof(struct filter), (uint32_t)CLI_MTARGETS, (uint32_t)CLI_HASH_AVAIL_TYPES, (uint32_t)CLI_HM_KEYLEN,
        (uint32_t)CLI_NAMES_BLOCK};
    sb_put(k, l, sizeof(l));
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* The key: what the snapshot was built from. Three parts, to say what differs. */
struct snap_key {
    struct sbuf build, options, files;
};

static void key_free(struct snap_key *k)
{
    free(k->build.p);
    free(k->options.p);
    free(k->files.p);
    memset(k, 0, sizeof(*k));
}

static cl_error_t make_key(const struct cl_engine *engine, const char *dbdir, unsigned int dboptions, struct snap_key *k)
{
    DIR *dd;
    struct dirent *de;
    char **names = NULL;
    size_t n = 0, cap = 0, i;
    cl_error_t ret = CL_SUCCESS;

    memset(k, 0, sizeof(*k));
    put_build_id(&k->build);
    put_layout(&k->build);

    /* what changes which signatures are loaded, and how */
    sb_u32(&k->options, dboptions & ~(CL_DB_DIRECTORY | CL_DB_COMPILED | CL_DB_OFFICIAL | CL_DB_SIGNED | CL_DB_UNSIGNED | CL_DB_PUA_MODE));
    sb_u32(&k->options, engine->ac_only);
    sb_u32(&k->options, engine->ac_mindepth);
    sb_u32(&k->options, engine->ac_maxdepth);
    sb_u32(&k->options, engine->bytecode_security);
    sb_u32(&k->options, engine->bytecode_mode);
    sb_u32(&k->options, (uint32_t)(engine->engine_options & ENGINE_OPTIONS_DISABLE_PE_CERTS));
    sb_str(&k->options, engine->pua_cats);

    /* the database files, as cli_loaddbdir() chooses them */
    if (!(dd = opendir(dbdir)))
        return CL_EOPEN;
    while ((de = readdir(dd))) {
        if (de->d_name[0] == '.' || !CLI_DBEXT(de->d_name))
            continue;
        if (n == cap) {
            char **grow = realloc(names, (cap = cap ? cap * 2 : 16) * sizeof(*names));
            if (!grow) {
                ret = CL_EMEM;
                break;
            }
            names = grow;
        }
        if (!(names[n] = strdup(de->d_name))) {
            ret = CL_EMEM;
            break;
        }
        n++;
    }
    closedir(dd);
    if (ret == CL_SUCCESS && n)
        qsort(names, n, sizeof(*names), cmp_str);
    for (i = 0; ret == CL_SUCCESS && i < n; i++) {
        char path[PATH_MAX];
        struct stat sb;
        unsigned char head[512];
        ssize_t got = 0;
        int fd;

        snprintf(path, sizeof(path), "%s" PATHSEP "%s", dbdir, names[i]);
        if (stat(path, &sb) || !S_ISREG(sb.st_mode))
            continue;
        if ((fd = open(path, O_RDONLY)) >= 0) {
            got = read(fd, head, sizeof(head));
            close(fd);
        }
        sb_str(&k->files, names[i]);
        sb_u64(&k->files, (uint64_t)sb.st_size);
        sb_u64(&k->files, (uint64_t)sb.st_mtime);
#if defined(__linux__)
        sb_u64(&k->files, (uint64_t)sb.st_mtim.tv_nsec);
#else
        sb_u64(&k->files, 0);
#endif
        sb_u32(&k->files, got > 0 ? (uint32_t)crc32(0, head, (uInt)got) : 0);
    }
    for (i = 0; i < n; i++)
        free(names[i]);
    free(names);
    if (ret == CL_SUCCESS && (k->build.err || k->options.err || k->files.err))
        ret = CL_EMEM;
    if (ret != CL_SUCCESS)
        key_free(k);
    return ret;
}

static void key_serialize(const struct snap_key *k, struct sbuf *out)
{
    sb_blob(out, k->build.p, k->build.len);
    sb_blob(out, k->options.p, k->options.len);
    sb_blob(out, k->files.p, k->files.len);
}

/* why a stored key doesn't match, or NULL if it does */
static const char *key_mismatch(const struct snap_key *k, const uint8_t *stored, size_t len)
{
    struct rbuf r = {stored, len, 0, 0};
    uint32_t n;
    const void *p;

    p = rb_blob(&r, &n);
    if (r.err || n != k->build.len || memcmp(p, k->build.p, n))
        return "it was built by another libclamav build";
    p = rb_blob(&r, &n);
    if (r.err || n != k->options.len || memcmp(p, k->options.p, n))
        return "it was built with other load options";
    p = rb_blob(&r, &n);
    if (r.err || n != k->files.len || memcmp(p, k->files.p, n))
        return "the database files changed since it was built";
    return NULL;
}

/* ---------- recording ---------- */

struct snap_rec {
    struct cl_engine *engine;
    struct sbuf base, pe;
    const char *unsupported;
};

static __thread struct snap_rec *t_rec;
static __thread int t_replaying;
static __thread struct sbuf *t_bcskip; /* '\0'-separated dbnames */

int cli_snap_recording(void)
{
    return t_rec != NULL;
}

int cli_snap_replaying(void)
{
    return t_replaying;
}

static int root_index(const struct cli_matcher *root)
{
    int i;
    if (!t_rec || !t_rec->engine->root)
        return -1;
    for (i = 0; i < CLI_MTARGETS; i++)
        if (t_rec->engine->root[i] == root)
            return i;
    return -1;
}

static struct sbuf *rec_buf(void)
{
    return t_rec->engine->load_scope == CLI_LOAD_PE ? &t_rec->pe : &t_rec->base;
}

void cli_snap_unsupported(const char *why)
{
    if (t_rec && !t_rec->unsupported)
        t_rec->unsupported = why;
}

void cli_snap_rec_pcre(struct cli_matcher *root, const char *virname, const char *trigger, const char *pattern, const char *cflags,
                       const char *offset, const uint32_t *lsigid, unsigned int options)
{
    int i = root_index(root);
    struct sbuf *b;
    if (i < 0) {
        cli_snap_unsupported("a PCRE subsignature outside the engine's matchers");
        return;
    }
    b = rec_buf();
    sb_u8(b, REC_PCRE);
    sb_u8(b, (uint8_t)i);
    sb_str(b, virname);
    sb_str(b, trigger);
    sb_str(b, pattern);
    sb_str(b, cflags);
    sb_str(b, offset);
    sb_u8(b, lsigid != NULL);
    sb_u32(b, lsigid ? lsigid[0] : 0);
    sb_u32(b, lsigid ? lsigid[1] : 0);
    sb_u32(b, options);
}

void cli_snap_rec_bcomp(struct cli_matcher *root, const char *virname, const char *hexsig, const uint32_t *lsigid, unsigned int options)
{
    int i = root_index(root);
    struct sbuf *b;
    if (i < 0) {
        cli_snap_unsupported("a byte compare subsignature outside the engine's matchers");
        return;
    }
    b = rec_buf();
    sb_u8(b, REC_BCOMP);
    sb_u8(b, (uint8_t)i);
    sb_str(b, virname);
    sb_str(b, hexsig);
    sb_u8(b, lsigid != NULL);
    sb_u32(b, lsigid ? lsigid[0] : 0);
    sb_u32(b, lsigid ? lsigid[1] : 0);
    sb_u32(b, options);
}

void cli_snap_rec_fuzzy(struct cli_matcher *root, const char *hexsig, const uint32_t *lsigid)
{
    int i = root_index(root);
    struct sbuf *b;
    if (i < 0) {
        cli_snap_unsupported("a fuzzy hash subsignature outside the engine's matchers");
        return;
    }
    b = rec_buf();
    sb_u8(b, REC_FUZZY);
    sb_u8(b, (uint8_t)i);
    sb_str(b, hexsig);
    sb_u32(b, lsigid ? lsigid[0] : 0);
    sb_u32(b, lsigid ? lsigid[1] : 0);
}

void cli_snap_rec_bcskip(const char *dbname)
{
    if (!t_rec)
        return;
    sb_u8(rec_buf(), REC_BCSKIP);
    sb_u8(rec_buf(), 0);
    sb_str(rec_buf(), dbname);
}

int cli_snap_bc_skipped(const char *dbname)
{
    size_t i = 0;
    if (!t_bcskip)
        return 0;
    while (i < t_bcskip->len) {
        const char *s = (const char *)t_bcskip->p + i;
        if (!strcmp(s, dbname))
            return 1;
        i += strlen(s) + 1;
    }
    return 0;
}

int cli_snap_is_residual(const char *dbname)
{
    /* the databases whose loaders only fill engine-level structures, not the matchers' tables */
    static const char *ext[] = {".cfg", ".cdb", ".pdb", ".gdb", ".wdb", ".idb", ".crb", ".cbc", ".pwdb", ".zmd", ".rmd", NULL};
    const char **e;
    if (!t_rec || t_rec->engine->load_scope == CLI_LOAD_PE)
        return 0;
    for (e = ext; *e; e++)
        if (cli_strbcasestr(dbname, *e))
            return 1;
    return 0;
}

cl_error_t cli_snap_rec_residual(const char *dbname, unsigned int options, const void *data, size_t len)
{
    struct sbuf *b = &t_rec->base;
    sb_u8(b, REC_RESIDUAL);
    sb_u8(b, 0);
    sb_str(b, dbname);
    sb_u32(b, options);
    sb_blob(b, data, len);
    return b->err ? CL_EMEM : CL_SUCCESS;
}

FILE *cli_snap_memfile(const void *data, size_t len)
{
    if (!len)
        return fopen("/dev/null", "rb");
    return fmemopen((void *)data, len, "rb");
}

/* ---------- registries: mapped arenas and Boyer-Moore blocks ---------- */

/* Boyer-Moore patterns loaded from a snapshot are one block, freed as a whole by cli_bm_free() */
struct bm_blob {
    const struct cli_matcher *root;
    void *blob;
    struct bm_blob *next;
};
static struct bm_blob *bm_blobs;
static pthread_mutex_t bm_blobs_lock = PTHREAD_MUTEX_INITIALIZER;

void *cli_snap_bm_blob_take(const struct cli_matcher *root)
{
    struct bm_blob **pp, *b;
    void *blob = NULL;

    pthread_mutex_lock(&bm_blobs_lock);
    for (pp = &bm_blobs; (b = *pp); pp = &b->next)
        if (b->root == root) {
            *pp  = b->next;
            blob = b->blob;
            free(b);
            break;
        }
    pthread_mutex_unlock(&bm_blobs_lock);
    return blob;
}

static int bm_blob_add(const struct cli_matcher *root, void *blob)
{
    struct bm_blob *b = malloc(sizeof(*b));
    if (!b)
        return -1;
    b->root = root;
    b->blob = blob;
    pthread_mutex_lock(&bm_blobs_lock);
    b->next  = bm_blobs;
    bm_blobs = b;
    pthread_mutex_unlock(&bm_blobs_lock);
    return 0;
}

/* ---------- writing ---------- */

struct wctx {
    int fd;
    uint64_t pos;
    int err;
};

static void w_at(struct wctx *w, const void *d, size_t n, uint64_t off)
{
    size_t done = 0;
    while (!w->err && done < n) {
        ssize_t got = pwrite(w->fd, (const uint8_t *)d + done, n - done, (off_t)(off + done));
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            cli_errmsg("snapshot: can't write: %s\n", got < 0 ? strerror(errno) : "short write");
            w->err = 1;
            break;
        }
        done += (size_t)got;
    }
}

/* a page aligned block of the file; its reference (offset, length) goes to the metadata */
static void put_block(struct wctx *w, struct sbuf *m, const void *d, size_t n)
{
    uint64_t off = 0;
    if (n) {
        off = (w->pos + PAGE - 1) & ~(PAGE - 1);
        w_at(w, d, n, off);
        w->pos = off + n;
    }
    sb_u64(m, off);
    sb_u64(m, n);
}

static void put_arena(struct wctx *w, struct sbuf *m, const cli_arena_t *a)
{
    put_block(w, m, a->base, a->used);
}

static void put_names(struct wctx *w, struct sbuf *m, struct cli_names *names)
{
    if (names->open_len) {
        cli_errmsg("snapshot: the names table isn't sealed\n");
        w->err = 1;
    }
    sb_u32(m, names->count);
    sb_u32(m, names->open_first);
    put_arena(w, m, &names->blocks);
    put_arena(w, m, &names->index);
}

#define BM_TABLE_SIZE (211 * 255 + 37 * 255 + 255 + 1) /* HASH(255, 255, 255) + 1, matcher-bm.c */
#define BM_NONE 0xffffffffu

struct ptr_idx {
    const void *p;
    uint32_t i;
};
static int cmp_ptr_idx(const void *a, const void *b)
{
    const struct ptr_idx *x = a, *y = b;
    return x->p < y->p ? -1 : x->p > y->p;
}

/* The Boyer-Moore patterns as one block: the structs, then their bytes and names; in it, pointers are offsets + 1.
 * The metadata gets the shift table, the buckets' first patterns and the PE pattern table. */
static void put_bm(struct wctx *w, struct sbuf *m, const struct cli_matcher *root)
{
    uint32_t n = 0, nheads = 0, b, k;
    uint64_t bytes = 0;
    struct ptr_idx *map = NULL;
    const struct cli_bm_patt *p;
    uint8_t *blob, *data;
    struct cli_bm_patt *out;

    for (b = 0; b < BM_TABLE_SIZE; b++)
        if (root->bm_suffix[b]) {
            nheads++;
            for (p = root->bm_suffix[b]; p; p = p->next) {
                n++;
                bytes += p->prefix_length + p->length + strlen(p->virname) + 1;
            }
        }
    if (!(blob = calloc(1, (size_t)n * sizeof(struct cli_bm_patt) + bytes + 1)) || !(map = malloc((n ? n : 1) * sizeof(*map)))) {
        free(blob);
        m->err = 1;
        return;
    }
    out  = (struct cli_bm_patt *)blob;
    data = blob + (size_t)n * sizeof(struct cli_bm_patt);
    sb_u32(m, n);
    sb_put(m, root->bm_shift, BM_TABLE_SIZE);
    sb_u32(m, nheads);
    k = 0;
    for (b = 0; b < BM_TABLE_SIZE; b++) {
        if (!root->bm_suffix[b])
            continue;
        sb_u32(m, b);
        sb_u32(m, k);
        for (p = root->bm_suffix[b]; p; p = p->next) {
            const unsigned char *start = p->prefix ? p->prefix : p->pattern;
            struct cli_bm_patt *o      = &out[k];
            size_t len                 = p->prefix_length + p->length;
            map[k].p                   = p;
            map[k].i                   = k;
            /* field by field into the zeroed block: no pointers or padding bytes of this process reach the file */
            memcpy(o->offdata, p->offdata, sizeof(o->offdata));
            o->offset_min    = p->offset_min;
            o->offset_max    = p->offset_max;
            o->length        = p->length;
            o->prefix_length = p->prefix_length;
            o->cnt           = p->cnt;
            o->pattern0      = p->pattern0;
            o->boundary      = p->boundary;
            o->filesize      = p->filesize;
            memcpy(data, start, len);
            o->prefix  = p->prefix ? (unsigned char *)(uintptr_t)(data - blob + 1) : NULL;
            o->pattern = (unsigned char *)(uintptr_t)(data - blob + p->prefix_length + 1);
            data += len;
            len = strlen(p->virname) + 1;
            memcpy(data, p->virname, len);
            o->virname = (char *)(uintptr_t)(data - blob + 1);
            data += len;
            o->next = p->next ? (struct cli_bm_patt *)(uintptr_t)((uint8_t *)&out[k + 1] - blob + 1) : NULL;
            k++;
        }
    }
    put_block(w, m, blob, data - blob);
    free(blob);
    if (root->bm_pattab) {
        qsort(map, n, sizeof(*map), cmp_ptr_idx);
        sb_u32(m, root->bm_patterns);
        for (k = 0; k < root->bm_patterns; k++) {
            struct ptr_idx key = {root->bm_pattab[k], 0}, *hit = bsearch(&key, map, n, sizeof(*map), cmp_ptr_idx);
            if (!hit)
                m->err = 1;
            sb_u32(m, hit ? hit->i : 0);
        }
    } else {
        sb_u32(m, BM_NONE);
    }
    free(map);
}

/* A matcher's struct as it is written: its scalars, field by field into a zeroed struct, so that no pointer (they're
 * set again when it's loaded) and no padding byte of this process reaches the file. get_matcher() reads it back. */
static void matcher_image(const struct cli_matcher *root, struct cli_matcher *img)
{
    int t;

    memset(img, 0, sizeof(*img));
    img->type          = root->type;
    img->soff_len      = root->soff_len;
    img->bm_offmode    = root->bm_offmode;
    img->bm_patterns   = root->bm_patterns;
    img->bm_reloff_num = root->bm_reloff_num;
    img->bm_absoff_num = root->bm_absoff_num;
    img->hm.full       = root->hm.full;
    for (t = 0; t < CLI_HASH_AVAIL_TYPES; t++) {
        img->hm.sets[t].count   = root->hm.sets[t].count;
        img->hm.sets[t].nsizes  = root->hm.sets[t].nsizes;
        img->hm.sets[t].compact = root->hm.sets[t].compact;
        img->hm.sets[t].keylen  = root->hm.sets[t].keylen;
    }
    img->ac_partsigs          = root->ac_partsigs;
    img->ac_patterns          = root->ac_patterns;
    img->ac_lsigs             = root->ac_lsigs;
    img->lsigs.ncode          = root->lsigs.ncode;
    img->ac_lsig_always_cnt   = root->ac_lsig_always_cnt;
    img->ac_lsig_always_ready = root->ac_lsig_always_ready;
    img->ac_reloff_num        = root->ac_reloff_num;
    img->ac_absoff_num        = root->ac_absoff_num;
    img->ac_mindepth          = root->ac_mindepth;
    img->ac_maxdepth          = root->ac_maxdepth;
    img->maxpatlen            = root->maxpatlen;
    img->ac_only              = root->ac_only;
    img->pcre_metas           = root->pcre_metas;
    img->pcre_reloff_num      = root->pcre_reloff_num;
    img->pcre_absoff_num      = root->pcre_absoff_num;
    img->bcomp_metas          = root->bcomp_metas;
    img->linked_bcs           = root->linked_bcs;
    img->ac.ncustomdata       = root->ac.ncustomdata;
    img->ac.initialized       = root->ac.initialized;
    img->ac.built             = root->ac.built;
    img->ac.own_names         = root->ac.own_names;
}

static void put_matcher(struct wctx *w, struct sbuf *m, const struct cli_matcher *root)
{
    struct cli_matcher img;
    int t;
    if (!root) {
        sb_u8(m, 0);
        return;
    }
    if (root->ac.customdata || root->lsigs.ncode || root->lsigs.code || root->ac.keys.used || root->ac.dedup || root->lsigs.dedup ||
        root->ac.own_names || (root->ac.initialized && !root->ac.built)) {
        cli_errmsg("snapshot: matcher %u has state a snapshot can't keep\n", root->type);
        w->err = 1;
    }
    sb_u8(m, 1);
    matcher_image(root, &img);
    sb_put(m, &img, sizeof(img));
    put_arena(w, m, &root->ac.bodies);
    put_arena(w, m, &root->ac.entries);
    put_arena(w, m, &root->ac.exts);
    put_arena(w, m, &root->ac.offsets);
    put_arena(w, m, &root->ac.reloff);
    put_arena(w, m, &root->ac.heads);
    put_arena(w, m, &root->ac.chains);
    put_arena(w, m, &root->ac.slots);
    put_arena(w, m, &root->ac.prefixes);
    put_arena(w, m, &root->ac.prefix_of);
    put_arena(w, m, &root->lsigs.recs);
    put_arena(w, m, &root->lsigs.strings);
    put_arena(w, m, &root->lsigs.tdbs);
    for (t = 0; t < CLI_HASH_AVAIL_TYPES; t++) {
        put_arena(w, m, &root->hm.sets[t].recs);
        put_arena(w, m, &root->hm.sets[t].sizes);
    }
    sb_u32(m, root->ac_lsig_always ? root->ac_lsig_always_cnt : 0);
    if (root->ac_lsig_always)
        sb_put(m, root->ac_lsig_always, root->ac_lsig_always_cnt * sizeof(uint32_t));
    sb_u8(m, root->filter != NULL);
    if (root->filter)
        sb_put(m, root->filter, sizeof(*root->filter));
    sb_u8(m, root->bm_shift != NULL);
    if (root->bm_shift)
        put_bm(w, m, root);
    sb_u8(m, root->fuzzy_hashmap != NULL);
}

static void put_ftypes(struct sbuf *m, const struct cli_ftype *ft)
{
    const struct cli_ftype *p;
    uint32_t n = 0;
    for (p = ft; p; p = p->next)
        n++;
    sb_u32(m, n);
    for (p = ft; p; p = p->next) {
        sb_u32(m, p->type);
        sb_u32(m, p->offset);
        sb_blob(m, p->magic, p->length);
        sb_str(m, p->tname);
    }
}

/* the hash signatures of a hash matcher */
static unsigned int hm_count(const struct cli_matcher *root)
{
    unsigned int n = 0;
    int t;

    if (root)
        for (t = 0; t < CLI_HASH_AVAIL_TYPES; t++)
            n += root->hm.sets[t].count;
    return n;
}

/* fsync the directory, so that a rename in it is durable */
static void sync_dir(const char *dir)
{
    int fd = open(dir, O_RDONLY);
    if (fd >= 0) {
        (void)fsync(fd);
        close(fd);
    }
}

static cl_error_t write_snapshot(struct cl_engine *engine, struct snap_rec *rec, const struct snap_key *key, const char *dir, unsigned int signo)
{
    struct snap_header h;
    struct sbuf base = {0}, pe = {0}, kb = {0};
    struct wctx w    = {-1, SNAP_HDR, 0};
    char tmp[PATH_MAX], final[PATH_MAX];
    cl_error_t ret = CL_EWRITE;
    int i;

    if ((size_t)snprintf(tmp, sizeof(tmp), "%s" PATHSEP ".%s.XXXXXX", dir, CLI_SNAPSHOT_FILE) >= sizeof(tmp) ||
        (size_t)snprintf(final, sizeof(final), "%s" PATHSEP "%s", dir, CLI_SNAPSHOT_FILE) >= sizeof(final))
        return CL_EARG;
    if ((w.fd = mkstemp(tmp)) < 0) {
        cli_errmsg("snapshot: can't create a file in %s: %s\n", dir, strerror(errno));
        return CL_ECREAT;
    }
    (void)fchmod(w.fd, 0644);

    /* base: everything but the PE signatures */
    sb_u32(&base, engine->dbversion[0]);
    sb_u32(&base, engine->dbversion[1]);
    sb_u64(&base, engine->num_total_signatures);
    put_names(&w, &base, engine->names);
    put_ftypes(&base, engine->ftypes);
    put_ftypes(&base, engine->ptypes);
    for (i = 0; i < CLI_MTARGETS; i++)
        put_matcher(&w, &base, i == CLI_LAZY_ROOT ? NULL : engine->root[i]);
    put_matcher(&w, &base, engine->hm_hdb);
    put_matcher(&w, &base, engine->hm_fp);
    sb_blob(&base, rec->base.p, rec->base.len);

    /* the PE signatures */
    put_names(&w, &pe, cli_lazy_names(engine));
    put_matcher(&w, &pe, engine->root[CLI_LAZY_ROOT]);
    put_matcher(&w, &pe, engine->hm_mdb);
    put_matcher(&w, &pe, engine->hm_imp);
    sb_blob(&pe, rec->pe.p, rec->pe.len);

    key_serialize(key, &kb);
    if (base.err || pe.err || kb.err || rec->base.err || rec->pe.err) {
        ret = CL_EMEM;
        goto done;
    }
    if (w.err)
        goto done;

    memset(&h, 0, sizeof(h));
    memcpy(h.magic, SNAP_MAGIC, 8);
    h.format      = SNAP_FORMAT;
    h.header_size = sizeof(h);
    h.key_off     = (w.pos + PAGE - 1) & ~(PAGE - 1);
    h.key_len     = kb.len;
    h.key_crc     = (uint32_t)crc32(0, kb.p, (uInt)kb.len);
    h.base_off    = h.key_off + h.key_len;
    h.base_len    = base.len;
    h.base_crc    = (uint32_t)crc32(0, base.p, (uInt)base.len);
    h.pe_off      = h.base_off + h.base_len;
    h.pe_len      = pe.len;
    h.pe_crc      = (uint32_t)crc32(0, pe.p, (uInt)pe.len);
    h.file_size   = h.pe_off + h.pe_len;
    h.signo       = signo;
    h.hdr_crc     = (uint32_t)crc32(0, (const Bytef *)&h, sizeof(h));
    w_at(&w, kb.p, kb.len, h.key_off);
    w_at(&w, base.p, base.len, h.base_off);
    w_at(&w, pe.p, pe.len, h.pe_off);
    w_at(&w, &h, sizeof(h), 0);
    if (w.err)
        goto done;
    if (fsync(w.fd)) {
        cli_errmsg("snapshot: can't write %s: %s\n", tmp, strerror(errno));
        goto done;
    }
    if (close(w.fd)) {
        w.fd = -1;
        cli_errmsg("snapshot: can't write %s: %s\n", tmp, strerror(errno));
        goto done;
    }
    w.fd = -1;
    /* the new file replaces the old one only when complete; a clamd that mapped the old one keeps it */
    if (rename(tmp, final)) {
        cli_errmsg("snapshot: can't rename %s to %s: %s\n", tmp, final, strerror(errno));
        goto done;
    }
    sync_dir(dir);
    cli_dbgmsg("snapshot: wrote %s, %.1f MB\n", final, h.file_size / 1048576.0);
    ret = CL_SUCCESS;

done:
    if (w.fd >= 0)
        close(w.fd);
    if (ret != CL_SUCCESS)
        unlink(tmp);
    free(base.p);
    free(pe.p);
    free(kb.p);
    return ret;
}

static cl_error_t default_dir(const char *dbdir, const char *dir, char *out, size_t outlen)
{
    int n = dir ? snprintf(out, outlen, "%s", dir) : snprintf(out, outlen, "%s" PATHSEP "precompiled", dbdir);
    return (n < 0 || (size_t)n >= outlen) ? CL_EARG : CL_SUCCESS;
}

/* remove the temporary files of builds that didn't finish (called with the build lock) */
static void remove_stale_temps(const char *dir)
{
    DIR *dd = opendir(dir);
    struct dirent *de;
    char prefix[64];

    snprintf(prefix, sizeof(prefix), ".%s.", CLI_SNAPSHOT_FILE);
    if (!dd)
        return;
    while ((de = readdir(dd))) {
        if (!strncmp(de->d_name, prefix, strlen(prefix))) {
            char path[PATH_MAX];
            if ((size_t)snprintf(path, sizeof(path), "%s" PATHSEP "%s", dir, de->d_name) < sizeof(path))
                unlink(path);
        }
    }
    closedir(dd);
}

static int snapshot_current(const struct cl_engine *engine, const char *dir, const char *dbdir, unsigned int dboptions);

cl_error_t cl_precompiled_build(const struct cl_settings *settings, const char *dbdir, unsigned int dboptions, uint32_t kind, const char *outdir)
{
    struct cl_engine *engine = NULL;
    struct snap_rec rec;
    struct snap_key before, after;
    char dir[PATH_MAX], lockpath[PATH_MAX];
    unsigned int sigs = 0;
    cl_error_t ret;
    int lockfd = -1;
    double t0 = now(), t1 = 0;

    memset(&rec, 0, sizeof(rec));
    memset(&before, 0, sizeof(before));
    memset(&after, 0, sizeof(after));
    if (!dbdir)
        return CL_ENULLARG;
    if (kind == CL_PRECOMPILED_COMPILED)
        return cli_compiled_build(settings, dbdir, dboptions, outdir); /* cse.c */
    if (kind != CL_PRECOMPILED_SNAPSHOT) {
        cli_errmsg("cl_precompiled_build: precompiled database type %u isn't supported by this build\n", kind);
        return CL_EARG;
    }
    if (CL_SUCCESS != (ret = default_dir(dbdir, outdir, dir, sizeof(dir))))
        return ret;
    if (mkdir(dir, 0755) && errno != EEXIST) {
        cli_errmsg("cl_precompiled_build: can't create %s: %s\n", dir, strerror(errno));
        return CL_ECREAT;
    }
    /* one build at a time per directory */
    if ((size_t)snprintf(lockpath, sizeof(lockpath), "%s" PATHSEP ".lock", dir) >= sizeof(lockpath))
        return CL_EARG;
    if ((lockfd = open(lockpath, O_RDWR | O_CREAT, 0644)) < 0) {
        cli_errmsg("cl_precompiled_build: can't create %s: %s\n", lockpath, strerror(errno));
        return CL_ECREAT;
    }
    if (flock(lockfd, LOCK_EX | LOCK_NB)) {
        cli_infomsg_simple("Precompiled database %s: waiting for another process that is building it\n", dir);
        if (flock(lockfd, LOCK_EX)) {
            cli_errmsg("cl_precompiled_build: can't lock %s: %s\n", lockpath, strerror(errno));
            close(lockfd);
            return CL_ELOCK;
        }
    }
    remove_stale_temps(dir);

    ret = CL_EMEM;
    if (!(engine = cl_engine_new()))
        goto done;
    if (settings && CL_SUCCESS != (ret = cl_engine_settings_apply(engine, settings)))
        goto done;
    if (engine->cb_sigload) {
        cli_errmsg("cl_precompiled_build: a signature load callback decides what's loaded, a snapshot can't keep that\n");
        ret = CL_EARG;
        goto done;
    }
    /* a plain load (not from a snapshot), quietly, with the PE signatures built on their own */
    cli_precompiled_engine_free(engine);
    engine->cb_sigload_progress        = NULL;
    engine->cb_engine_compile_progress = NULL;
    engine->cb_engine_free_progress    = NULL;
    engine->cb_stats_submit            = NULL;
    engine->cb_stats_flush             = NULL;
    if (!engine->pe_sigs_idle)
        engine->pe_sigs_idle = 3600;

    if (snapshot_current(engine, dir, dbdir, dboptions)) {
        cli_infomsg_simple("Precompiled database: %s is up to date\n", dir);
        ret = CL_SUCCESS;
        goto done;
    }
    if (CL_SUCCESS != (ret = make_key(engine, dbdir, dboptions, &before)))
        goto done;
    rec.engine = engine;
    t_rec      = &rec;
    if (CL_SUCCESS != (ret = cl_load(dbdir, engine, &sigs, dboptions)))
        goto done;
    if (CL_SUCCESS != (ret = cl_engine_compile(engine)))
        goto done;
    if (CL_SUCCESS != (ret = cli_pe_sigs_acquire(engine)))
        goto done;
    ret = cli_names_seal(cli_lazy_names(engine));
    t_rec = NULL;
    if (ret != CL_SUCCESS)
        goto release;
    if (rec.unsupported) {
        cli_errmsg("cl_precompiled_build: the databases have %s, a snapshot can't keep that\n", rec.unsupported);
        ret = CL_EFORMAT;
        goto release;
    }
    t1 = now();
    /* the files must be the ones that were loaded */
    if (CL_SUCCESS != (ret = make_key(engine, dbdir, dboptions, &after)))
        goto release;
    if (before.files.len != after.files.len || memcmp(before.files.p, after.files.p, after.files.len)) {
        cli_warnmsg("cl_precompiled_build: the databases in %s changed during the build, not writing it\n", dbdir);
        ret = CL_EBUSY;
        goto release;
    }
    /* The signature count of a load with the PE signatures at start. The first load counted every signature but the
     * PE section and import hashes, whose files it skips (it counts the logical and body signatures it leaves for
     * the PE load too, and the PE load counts the others it skips): add those hashes. */
    ret = write_snapshot(engine, &rec, &before, dir, sigs + hm_count(engine->hm_mdb) + hm_count(engine->hm_imp));
    cli_dbgmsg("cl_precompiled_build: loaded in %.2f s, written in %.2f s\n", t1 - t0, now() - t1);
release:
    cli_pe_sigs_release(engine);
done:
    t_rec = NULL;
    if (engine)
        cl_engine_free(engine);
#ifdef HAVE_MALLOC_TRIM
    /* a build in a long-running process (clamd) gives its memory back */
    malloc_trim(0);
#endif
    free(rec.base.p);
    free(rec.pe.p);
    key_free(&before);
    key_free(&after);
    flock(lockfd, LOCK_UN);
    close(lockfd);
    return ret;
}

/* ---------- loading ---------- */

/* where a snapshot turned out unusable, for the debug log */
static int snap_bad(int line)
{
    cli_dbgmsg("snapshot: unusable (snapshot.c:%d)\n", line);
    return -1;
}
#define BAD() snap_bad(__LINE__)

int cli_snapshot_wanted(const struct cl_engine *engine)
{
    int i;
    if (cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED) != CL_PRECOMPILED_SNAPSHOT || t_rec || engine->cb_sigload)
        return 0;
    /* only into an engine that has nothing loaded yet */
    for (i = 0; i < CLI_MTARGETS; i++)
        if (engine->root[i])
            return 0;
    return !engine->hm_hdb && !engine->hm_mdb && !engine->hm_imp && !engine->hm_fp && !engine->bcs.count && !engine->ftypes;
}

void cli_snapshot_free(struct cli_snapshot *snap)
{
    if (!snap)
        return;
    if (snap->fd >= 0)
        close(snap->fd);
    free(snap);
}

static int read_at(int fd, void *d, size_t n, uint64_t off)
{
    size_t done = 0;
    while (done < n) {
        ssize_t got = pread(fd, (uint8_t *)d + done, n - done, (off_t)(off + done));
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return BAD();
        done += (size_t)got;
    }
    return 0;
}

/* a block reference from the metadata, checked against the file */
static int get_ref(struct cli_snapshot *s, struct rbuf *r, uint64_t *off, uint64_t *len)
{
    *off = rb_u64(r);
    *len = rb_u64(r);
    if (r->err)
        return BAD();
    if (!*len)
        return 0;
    if (*off < SNAP_HDR || (*off & (PAGE - 1)) || *len > s->file_size || *off > s->file_size - *len || *len > SIZE_MAX / 2) {
        r->err = 1;
        return BAD();
    }
    return 0;
}

static int get_arena(struct cli_snapshot *s, struct rbuf *r, cli_arena_t *a)
{
    uint64_t off, used;
    size_t cap;
    void *p;

    memset(a, 0, sizeof(*a));
    if (get_ref(s, r, &off, &used))
        return BAD();
    if (!used)
        return 0;
    cap = (size_t)((used + PAGE - 1) & ~(PAGE - 1));
    if (s->mode == CL_PRECOMPILED_MODE_MMAP) {
        p = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE, s->fd, (off_t)off);
        if (p == MAP_FAILED)
            return BAD();
        a->base = p;
        a->used = (size_t)used;
        a->cap  = cap;
        if (CL_SUCCESS != cli_arena_mark_file(a)) {
            munmap(p, cap);
            memset(a, 0, sizeof(*a));
            return BAD();
        }
    } else {
        p = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            return BAD();
        if (read_at(s->fd, p, (size_t)used, off)) {
            munmap(p, cap);
            return BAD();
        }
        a->base = p;
        a->used = (size_t)used;
        a->cap  = cap;
    }
    return 0;
}

static int get_names(struct cli_snapshot *s, struct rbuf *r, struct cli_names *names)
{
    const struct cli_names_block *idx;
    uint32_t n, i;

    names->count      = rb_u32(r);
    names->open_first = rb_u32(r);
    if (get_arena(s, r, &names->blocks) || get_arena(s, r, &names->index))
        return BAD();
    /* the index must describe the blocks: in order, inside them, each first id after the last */
    if (names->index.used % sizeof(*idx) || names->open_first != names->count + 1)
        return BAD();
    idx = (const struct cli_names_block *)names->index.base;
    n   = (uint32_t)(names->index.used / sizeof(*idx));
    for (i = 0; i < n; i++) {
        if (idx[i].offset > names->blocks.used || idx[i].first_id > names->count || idx[i].first_id == 0 || idx[i].raw_len > (1u << 24) ||
            (i && (idx[i].offset < idx[i - 1].offset || idx[i].first_id <= idx[i - 1].first_id)))
            return BAD();
    }
    if ((n == 0) != (names->count == 0) || (n && idx[0].first_id != 1))
        return BAD();
    return 0;
}

static void discard_matcher(struct cli_matcher *root)
{
    if (!root)
        return;
    if (root->bm_shift)
        cli_bm_free(root);
    cli_ac_free(root);
    cli_lsig_free(root);
    hm_free(root);
    if (root->ac_lsig_always)
        MPOOL_FREE(root->mempool, root->ac_lsig_always);
    if (root->fuzzy_hashmap)
        fuzzy_hash_free_hashmap(root->fuzzy_hashmap);
    MPOOL_FREE(root->mempool, root);
}

/* the Boyer-Moore block of a matcher, relocated and checked */
static int get_bm(struct cli_snapshot *s, struct rbuf *r, struct cli_matcher *root, mpool_t *pool)
{
    uint32_t n = rb_u32(r), nheads, h, k, npat;
    uint64_t off, used;
    const uint8_t *heads;
    const void *shift;
    struct cli_bm_patt *pats;
    uint8_t *blob;

    UNUSEDPARAM(pool);
    shift  = rb_get(r, BM_TABLE_SIZE);
    nheads = rb_u32(r);
    if (r->err || nheads > BM_TABLE_SIZE || !(heads = rb_get(r, (size_t)nheads * 8)) || get_ref(s, r, &off, &used))
        return BAD();
    if ((uint64_t)n * sizeof(struct cli_bm_patt) > used || (n && !used))
        return BAD();
    if (!(root->bm_shift = MPOOL_MALLOC(root->mempool, BM_TABLE_SIZE)) ||
        !(root->bm_suffix = MPOOL_CALLOC(root->mempool, BM_TABLE_SIZE, sizeof(struct cli_bm_patt *))))
        return BAD();
    memcpy(root->bm_shift, shift, BM_TABLE_SIZE);
    if (!(blob = malloc(used ? (size_t)used : 1)))
        return BAD();
    if (used && read_at(s->fd, blob, (size_t)used, off)) {
        free(blob);
        return BAD();
    }
    if (bm_blob_add(root, blob)) {
        free(blob);
        return BAD();
    }
    pats = (struct cli_bm_patt *)blob;
    for (h = 0; h < nheads; h++) {
        uint32_t bucket, first;
        memcpy(&bucket, heads + h * 8, 4);
        memcpy(&first, heads + h * 8 + 4, 4);
        if (bucket >= BM_TABLE_SIZE || first >= n)
            return BAD();
        root->bm_suffix[bucket] = &pats[first];
    }
    /* relocate, checking that everything points inside the block */
    for (k = 0; k < n; k++) {
        struct cli_bm_patt *p = &pats[k];
        uintptr_t pre = (uintptr_t)p->prefix, pat = (uintptr_t)p->pattern, vn = (uintptr_t)p->virname, nx = (uintptr_t)p->next;
        if (!pat || pat - 1 + p->length > used || (pre && (pre - 1 + p->prefix_length != pat - 1)) || !vn || vn - 1 >= used ||
            !memchr(blob + vn - 1, 0, (size_t)(used - (vn - 1))) ||
            (nx && (k + 1 >= n || nx - 1 != (uintptr_t)((uint8_t *)&pats[k + 1] - blob))))
            return BAD();
        p->prefix  = pre ? blob + pre - 1 : NULL;
        p->pattern = blob + pat - 1;
        p->virname = (char *)blob + vn - 1;
        p->next    = nx ? &pats[k + 1] : NULL;
    }
    npat = rb_u32(r);
    if (r->err)
        return BAD();
    if (npat != BM_NONE) {
        if (npat != root->bm_patterns || !(root->bm_pattab = MPOOL_MALLOC(root->mempool, (npat ? npat : 1) * sizeof(struct cli_bm_patt *))))
            return BAD();
        for (k = 0; k < npat; k++) {
            uint32_t idx = rb_u32(r);
            if (idx >= n)
                return BAD();
            root->bm_pattab[k] = &pats[idx];
        }
    } else if (root->bm_offmode && root->bm_patterns) {
        return BAD();
    }
    return r->err ? -1 : 0;
}

/* A matcher. Its struct is restored as it was written, its pointers set to what's loaded here; the counts that the
 * replayed records add again start at 0. On failure, what was loaded is freed and *out is NULL. */
static int get_matcher(struct cli_snapshot *s, struct rbuf *r, mpool_t *pool, struct cli_names *names, int type, struct cli_matcher **out)
{
    struct cli_matcher *root;
    uint8_t initialized, built;
    uint32_t n, i;
    int t;

    *out = NULL;
    if (!rb_u8(r))
        return r->err ? -1 : 0;
    if (!(root = MPOOL_CALLOC(pool, 1, sizeof(*root))))
        return BAD();
    rb_bytes(r, root, sizeof(*root));
    initialized           = root->ac.initialized;
    built                 = root->ac.built;
    root->bm_shift        = NULL;
    root->bm_suffix       = NULL;
    root->bm_pattab       = NULL;
    root->soff            = NULL;
    root->names           = names;
    root->ac_lsig_always  = NULL;
    root->filter          = NULL;
    root->pcre_metatable  = NULL;
    root->bcomp_metatable = NULL;
    root->fuzzy_hashmap   = NULL;
#ifdef USE_MPOOL
    root->mempool = pool;
#endif
    memset(&root->lsigs, 0, sizeof(root->lsigs));
    memset(&root->ac, 0, sizeof(root->ac));
    for (t = 0; t < CLI_HASH_AVAIL_TYPES; t++) {
        memset(&root->hm.sets[t].recs, 0, sizeof(cli_arena_t));
        memset(&root->hm.sets[t].sizes, 0, sizeof(cli_arena_t));
    }
    if (r->err || (type >= 0 && root->type != (unsigned int)type) || (initialized && !built)) {
        BAD();
        goto fail;
    }
    root->ac.initialized = initialized;
    root->ac.built       = built;
    if (get_arena(s, r, &root->ac.bodies) || get_arena(s, r, &root->ac.entries) || get_arena(s, r, &root->ac.exts) ||
        get_arena(s, r, &root->ac.offsets) || get_arena(s, r, &root->ac.reloff) || get_arena(s, r, &root->ac.heads) ||
        get_arena(s, r, &root->ac.chains) || get_arena(s, r, &root->ac.slots) || get_arena(s, r, &root->ac.prefixes) ||
        get_arena(s, r, &root->ac.prefix_of) || get_arena(s, r, &root->lsigs.recs) || get_arena(s, r, &root->lsigs.strings) ||
        get_arena(s, r, &root->lsigs.tdbs)) {
        BAD();
        goto fail;
    }
    for (t = 0; t < CLI_HASH_AVAIL_TYPES; t++) {
        struct cli_hash_set *set = &root->hm.sets[t];
        if (get_arena(s, r, &set->recs) || get_arena(s, r, &set->sizes)) {
            BAD();
            goto fail;
        }
        /* hash sets are saved compact: sorted records of 4 + keylen bytes, grouped by size */
        if (set->count && (!set->compact || !set->keylen || set->keylen > CLI_HASHLEN_MAX ||
                           set->recs.used != (size_t)set->count * (4 + set->keylen) || set->sizes.used != (size_t)set->nsizes * 8)) {
            BAD();
            goto fail;
        }
    }
    /* the tables must match the counts */
    if (root->lsigs.recs.used != (size_t)root->ac_lsigs * sizeof(struct cli_lsig_rec) ||
        root->ac.entries.used != (size_t)root->ac_patterns * sizeof(struct cli_ac_entry_rec) ||
        (built && root->ac.prefix_of.used != 65536 * sizeof(uint32_t)) || root->ac.slots.used % sizeof(uint32_t) ||
        root->ac.heads.used % sizeof(struct cli_ac_head) || root->ac.prefixes.used % sizeof(struct cli_ac_prefix2) ||
        root->ac.chains.used % sizeof(uint32_t) || root->ac.exts.used % sizeof(struct cli_ac_entry_ext)) {
        BAD();
        goto fail;
    }
    n = rb_u32(r);
    if (n != root->ac_lsig_always_cnt || (n && !root->ac_lsig_always_ready)) {
        BAD();
        goto fail;
    }
    if (n) {
        if (!(root->ac_lsig_always = MPOOL_MALLOC(pool, n * sizeof(uint32_t)))) {
            BAD();
            goto fail;
        }
        rb_bytes(r, root->ac_lsig_always, n * sizeof(uint32_t));
        for (i = 0; i < n; i++)
            if (root->ac_lsig_always[i] >= root->ac_lsigs) {
                BAD();
                goto fail;
            }
    }
    if (rb_u8(r)) {
        if (!(root->filter = MPOOL_MALLOC(pool, sizeof(*root->filter)))) {
            BAD();
            goto fail;
        }
        rb_bytes(r, root->filter, sizeof(*root->filter));
    }
    if (rb_u8(r) && get_bm(s, r, root, pool)) {
        BAD();
        goto fail;
    }
    if (rb_u8(r) && !(root->fuzzy_hashmap = fuzzy_hashmap_new())) {
        BAD();
        goto fail;
    }
    if (r->err) {
        BAD();
        goto fail;
    }
    /* added again by the records */
    root->pcre_metas = root->pcre_reloff_num = root->pcre_absoff_num = 0;
    root->bcomp_metas                                                = 0;
    *out                                                             = root;
    return 0;

fail:
    r->err = 1;
    discard_matcher(root);
    return BAD();
}

static int get_ftypes(struct rbuf *r, mpool_t *pool, struct cli_ftype **head)
{
    uint32_t n = rb_u32(r), i, len;
    struct cli_ftype **tail = head;

    if (n > 1u << 20)
        return BAD();
    for (i = 0; i < n && !r->err; i++) {
        struct cli_ftype *f = MPOOL_CALLOC(pool, 1, sizeof(*f));
        const void *magic;
        const char *tn;
        if (!f)
            return BAD();
        *tail     = f;
        tail      = &f->next;
        f->type   = rb_u32(r);
        f->offset = rb_u32(r);
        magic     = rb_blob(r, &len);
        tn        = rb_str(r);
        if (r->err || len > UINT16_MAX || !tn)
            return BAD();
        f->length = (uint16_t)len;
        if (!(f->magic = MPOOL_MALLOC(pool, len + 1)) || !(f->tname = CLI_MPOOL_STRDUP(pool, tn)))
            return BAD();
        memcpy(f->magic, magic, len);
    }
    return r->err ? -1 : 0;
}

static void free_ftypes(mpool_t *pool, struct cli_ftype *f)
{
    UNUSEDPARAM(pool);
    while (f) {
        struct cli_ftype *next = f->next;
        if (f->magic)
            MPOOL_FREE(pool, f->magic);
        if (f->tname)
            MPOOL_FREE(pool, f->tname);
        MPOOL_FREE(pool, f);
        f = next;
    }
}

/* the records of a section: a first pass checks them and collects the skipped bytecodes, the second replays them */
static cl_error_t replay(struct cl_engine *engine, struct rbuf *r)
{
    cl_error_t ret = CL_SUCCESS;
    struct sbuf skip = {0};
    size_t start = r->pos;
    unsigned int dummy = 0;

    while (r->pos < r->len && !r->err) {
        uint8_t kind = rb_u8(r), idx = rb_u8(r);
        uint32_t n;
        if (kind != REC_BCSKIP && kind != REC_RESIDUAL && (idx >= CLI_MTARGETS || !engine->root[idx]))
            r->err = 1;
        switch (kind) {
            case REC_PCRE:
                if (!rb_str(r) || !rb_str(r) || !rb_str(r))
                    r->err = 1;
                rb_str(r);
                if (!rb_str(r))
                    r->err = 1;
                rb_u8(r), rb_u32(r), rb_u32(r), rb_u32(r);
                break;
            case REC_BCOMP:
                rb_str(r);
                if (!rb_str(r))
                    r->err = 1;
                rb_u8(r), rb_u32(r), rb_u32(r), rb_u32(r);
                break;
            case REC_FUZZY:
                if (!rb_str(r))
                    r->err = 1;
                rb_u32(r), rb_u32(r);
                break;
            case REC_BCSKIP: {
                const char *name = rb_str(r);
                if (name)
                    sb_put(&skip, name, strlen(name) + 1);
                else
                    r->err = 1;
                break;
            }
            case REC_RESIDUAL:
                if (!rb_str(r))
                    r->err = 1;
                rb_u32(r);
                rb_blob(r, &n);
                break;
            default:
                r->err = 1;
        }
    }
    if (r->err || skip.err) {
        free(skip.p);
        return CL_EMALFDB;
    }

    r->pos      = start;
    t_bcskip    = &skip;
    t_replaying = 1;
    while (r->pos < r->len && ret == CL_SUCCESS) {
        uint8_t kind = rb_u8(r), idx = rb_u8(r);
        struct cli_matcher *root = idx < CLI_MTARGETS ? engine->root[idx] : NULL;
        switch (kind) {
            case REC_PCRE: {
                const char *virname = rb_str(r), *trigger = rb_str(r), *pattern = rb_str(r), *cflags = rb_str(r), *offset = rb_str(r);
                uint8_t has      = rb_u8(r);
                uint32_t lsigid[2];
                lsigid[0] = rb_u32(r);
                lsigid[1] = rb_u32(r);
                ret       = cli_pcre_addpatt(root, virname, trigger, pattern, cflags, offset, has ? lsigid : NULL, rb_u32(r));
                break;
            }
            case REC_BCOMP: {
                const char *virname = rb_str(r);
                char *hexsig        = cli_safer_strdup(rb_str(r)); /* cli_bcomp_addpatt may change it */
                uint8_t has         = rb_u8(r);
                uint32_t lsigid[2];
                lsigid[0] = rb_u32(r);
                lsigid[1] = rb_u32(r);
                ret       = hexsig ? cli_bcomp_addpatt(root, virname, hexsig, has ? lsigid : NULL, rb_u32(r)) : CL_EMEM;
                free(hexsig);
                break;
            }
            case REC_FUZZY: {
                const char *hexsig = rb_str(r);
                uint32_t l0 = rb_u32(r), l1 = rb_u32(r);
                FFIError *err = NULL;
                if (!root->fuzzy_hashmap || !fuzzy_hash_load_subsignature(root->fuzzy_hashmap, hexsig, l0, l1, &err)) {
                    if (err)
                        ffierror_free(err);
                    ret = CL_EMALFDB;
                }
                break;
            }
            case REC_BCSKIP:
                rb_str(r);
                break;
            case REC_RESIDUAL: {
                const char *dbname = rb_str(r);
                uint32_t options   = rb_u32(r), len;
                const void *data   = rb_blob(r, &len);
                FILE *fs           = cli_snap_memfile(data, len);
                if (!fs) {
                    ret = CL_EOPEN;
                    break;
                }
                ret = cli_load_stream(dbname, fs, engine, &dummy, options);
                break;
            }
        }
    }
    t_replaying = 0;
    t_bcskip    = NULL;
    free(skip.p);
    return ret;
}

static uint8_t *read_meta(struct cli_snapshot *s, uint64_t off, uint64_t len, uint32_t crc)
{
    uint8_t *p;

    if (len > s->file_size || off > s->file_size - len || len > SIZE_MAX - 1)
        return NULL;
    if (!(p = malloc(len ? (size_t)len : 1)))
        return NULL;
    if ((len && read_at(s->fd, p, (size_t)len, off)) || (uint32_t)crc32(0, p, (uInt)len) != crc) {
        free(p);
        return NULL;
    }
    return p;
}

/* open the snapshot and check its header and key; NULL with *why set if it can't be used */
static struct cli_snapshot *snapshot_open(const struct cl_engine *engine, const char *path, const char *dbdir, unsigned int dboptions,
                                          struct snap_header *h, uint8_t **key, const char **why)
{
    struct cli_snapshot *s;
    struct snap_key k;
    struct stat sb;
    uint32_t crc;

    *key = NULL;
    if (!(s = calloc(1, sizeof(*s)))) {
        *why = "out of memory";
        return NULL;
    }
    s->mode = (uint32_t)cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED_MODE);
    if ((s->fd = open(path, O_RDONLY)) < 0) {
        *why = errno == ENOENT ? NULL : strerror(errno);
        free(s);
        return NULL;
    }
    *why = "it is damaged or truncated";
    if (fstat(s->fd, &sb) || read_at(s->fd, h, sizeof(*h), 0) || memcmp(h->magic, SNAP_MAGIC, 8)) {
        BAD();
        goto fail;
    }
    if (h->format != SNAP_FORMAT || h->header_size != sizeof(*h)) {
        *why = "it has another format"; {
        BAD();
        goto fail;
    }
    }
    crc        = h->hdr_crc;
    h->hdr_crc = 0;
    if ((uint32_t)crc32(0, (const Bytef *)h, sizeof(*h)) != crc || h->file_size != (uint64_t)sb.st_size) {
        BAD();
        goto fail;
    }
    h->hdr_crc   = crc;
    s->file_size = h->file_size;
    s->pe_off    = h->pe_off;
    s->pe_len    = h->pe_len;
    s->pe_crc    = h->pe_crc;
    if (!(*key = read_meta(s, h->key_off, h->key_len, h->key_crc))) {
        BAD();
        goto fail;
    }
    {
        /* the PE section's metadata is read when a scan first needs it; check it now, when falling back is possible */
        uint8_t *pe = read_meta(s, h->pe_off, h->pe_len, h->pe_crc);
        if (!pe) {
            BAD();
            goto fail;
        }
        free(pe);
    }
    if (CL_SUCCESS != make_key(engine, dbdir, dboptions, &k)) {
        *why = "its key can't be checked"; {
        BAD();
        goto fail;
    }
    }
    *why = key_mismatch(&k, *key, (size_t)h->key_len);
    key_free(&k);
    if (*why) {
        BAD();
        goto fail;
    }
    return s;

fail:
    free(*key);
    *key = NULL;
    cli_snapshot_free(s);
    return NULL;
}

/* whether the snapshot in dir is the one a build would write (and undamaged, as far as a load checks) */
static int snapshot_current(const struct cl_engine *engine, const char *dir, const char *dbdir, unsigned int dboptions)
{
    struct snap_header h;
    struct cli_snapshot *s;
    char path[PATH_MAX];
    uint8_t *key = NULL, *meta;
    const char *why = NULL;
    int ok;

    if ((size_t)snprintf(path, sizeof(path), "%s" PATHSEP "%s", dir, CLI_SNAPSHOT_FILE) >= sizeof(path) ||
        !(s = snapshot_open(engine, path, dbdir, dboptions, &h, &key, &why)))
        return 0;
    meta = read_meta(s, h.base_off, h.base_len, h.base_crc);
    ok   = meta != NULL;
    free(key);
    free(meta);
    cli_snapshot_free(s);
    return ok;
}

cl_error_t cli_snapshot_load(struct cl_engine *engine, const char *dbdir, unsigned int dboptions, unsigned int *signo, int *fallback)
{
    struct snap_header h;
    struct cli_snapshot *s;
    struct cli_matcher *roots[CLI_MTARGETS], *hdb = NULL, *fp = NULL;
    struct cli_ftype *ftypes = NULL, *ptypes = NULL;
    struct cli_names names;
    char dir[PATH_MAX], path[PATH_MAX];
    uint8_t *meta = NULL, *key = NULL;
    const char *why = NULL;
    struct rbuf r, recs;
    cl_error_t ret;
    uint32_t dbv0, dbv1, reclen;
    uint64_t total;
    uint8_t scope = engine->load_scope;
    int i;
    double t0 = now(), t1;

    *fallback = 1;
    memset(roots, 0, sizeof(roots));
    memset(&names, 0, sizeof(names));
    if (CL_SUCCESS != default_dir(dbdir, cli_precompiled_get_str(engine), dir, sizeof(dir)) ||
        (size_t)snprintf(path, sizeof(path), "%s" PATHSEP "%s", dir, CLI_SNAPSHOT_FILE) >= sizeof(path))
        return CL_EARG;
    if (!(s = snapshot_open(engine, path, dbdir, dboptions, &h, &key, &why)) &&
        cli_precompiled_build_missing(engine, dbdir, dboptions, path, why))
        s = snapshot_open(engine, path, dbdir, dboptions, &h, &key, &why);
    if (!s) {
        if (why)
            cli_warnmsg("Not using the precompiled database %s: %s; loading the databases\n", path, why);
        else
            cli_dbgmsg("snapshot: no precompiled database %s\n", path);
        return CL_EOPEN;
    }
    free(key);
    if (!(meta = read_meta(s, h.base_off, h.base_len, h.base_crc))) {
        cli_warnmsg("Not using the precompiled database %s: it is damaged or truncated; loading the databases\n", path);
        cli_snapshot_free(s);
        return CL_EOPEN;
    }

    /* everything is loaded aside first: up to here a failure leaves the engine as it was */
    r.p   = meta;
    r.len = (size_t)h.base_len;
    r.pos = 0;
    r.err = 0;
    dbv0  = rb_u32(&r);
    dbv1  = rb_u32(&r);
    total = rb_u64(&r);
    ret   = CL_EMALFDB;
    if (get_names(s, &r, &names) || get_ftypes(&r, engine->mempool, &ftypes) || get_ftypes(&r, engine->mempool, &ptypes)) {
        BAD();
        goto unload;
    }
    for (i = 0; i < CLI_MTARGETS; i++)
        if (get_matcher(s, &r, engine->mempool, engine->names, i, &roots[i]) || (i == CLI_LAZY_ROOT && roots[i])) {
            BAD();
            goto unload;
        }
    if (get_matcher(s, &r, engine->mempool, engine->names, -1, &hdb) || get_matcher(s, &r, engine->mempool, engine->names, -1, &fp)) {
        BAD();
        goto unload;
    }
    recs.p = rb_blob(&r, &reclen);
    if (r.err || r.pos != r.len || !recs.p) {
        BAD();
        goto unload;
    }
    recs.len = reclen;
    recs.pos = 0;
    recs.err = 0;

    /* attach */
    *fallback                    = 0;
    engine->dbversion[0]         = dbv0;
    engine->dbversion[1]         = dbv1;
    engine->num_total_signatures = total;
    engine->names->count         = names.count;
    engine->names->open_first    = names.open_first;
    engine->names->blocks        = names.blocks;
    engine->names->index         = names.index;
    engine->ftypes               = ftypes;
    engine->ptypes               = ptypes;
    for (i = 0; i < CLI_MTARGETS; i++)
        engine->root[i] = roots[i];
    engine->hm_hdb = hdb;
    engine->hm_fp  = fp;
    t1             = now();

    /* the records and the databases that are loaded again, without the PE root (its section comes later) */
    engine->load_scope = CLI_LOAD_NO_PE;
    ret                = replay(engine, &recs);
    engine->load_scope = scope;
    free(meta);
    meta = NULL;
    if (ret != CL_SUCCESS) {
        cli_errmsg("Can't load the precompiled database %s: %s\n", path, cl_strerror(ret));
        cli_snapshot_free(s);
        return ret;
    }
    if (CL_SUCCESS != (ret = cli_lazy_set_snapshot(engine, s))) {
        cli_snapshot_free(s);
        return ret;
    }
    cli_precompiled_set_loaded(engine, CL_PRECOMPILED_SNAPSHOT);
    if (signo)
        *signo += h.signo;
    cli_dbgmsg("snapshot: loaded %s in %.3f s (tables %.3f s, records and databases %.3f s)\n", path, now() - t0, t1 - t0, now() - t1);
    return CL_SUCCESS;

unload:
    cli_warnmsg("Not using the precompiled database %s: it is damaged or inconsistent; loading the databases\n", path);
    for (i = 0; i < CLI_MTARGETS; i++)
        discard_matcher(roots[i]);
    discard_matcher(hdb);
    discard_matcher(fp);
    free_ftypes(engine->mempool, ftypes);
    free_ftypes(engine->mempool, ptypes);
    cli_arena_free(&names.blocks);
    cli_arena_free(&names.index);
    free(meta);
    cli_snapshot_free(s);
    return CL_EOPEN;
}

/* the PE section: called by lazy_load() with the PE names table and pool in place */
cl_error_t cli_snapshot_load_pe(struct cl_engine *engine, struct cli_snapshot *s)
{
    uint8_t *meta;
    struct rbuf r, recs;
    struct cli_names *names = cli_lazy_load_names(engine);
    struct cli_matcher *root = NULL, *mdb = NULL, *imp = NULL;
    cl_error_t ret = CL_EMALFDB;
    uint32_t reclen;
    double t0 = now();

    if (!(meta = read_meta(s, s->pe_off, s->pe_len, s->pe_crc))) {
        cli_errmsg("Can't load the PE signatures from the precompiled database: it is damaged or truncated\n");
        return CL_EREAD;
    }
    r.p   = meta;
    r.len = (size_t)s->pe_len;
    r.pos = 0;
    r.err = 0;
    if (get_names(s, &r, names) || get_matcher(s, &r, engine->mempool, names, CLI_LAZY_ROOT, &root) ||
        get_matcher(s, &r, engine->mempool, names, -1, &mdb) || get_matcher(s, &r, engine->mempool, names, -1, &imp)) {
        BAD();
        goto fail;
    }
    recs.p = rb_blob(&r, &reclen);
    if (r.err || r.pos != r.len || !recs.p) {
        BAD();
        goto fail;
    }
    recs.len                    = reclen;
    recs.pos                    = 0;
    recs.err                    = 0;
    engine->root[CLI_LAZY_ROOT] = root;
    engine->hm_mdb              = mdb;
    engine->hm_imp              = imp;
    root = mdb = imp = NULL;
    /* lazy_load() frees what's attached if this fails */
    if (CL_SUCCESS != (ret = replay(engine, &recs)))
        goto done;
    if (engine->root[CLI_LAZY_ROOT] &&
        CL_SUCCESS != (ret = cli_pcre_build(engine->root[CLI_LAZY_ROOT], engine->pcre_match_limit, engine->pcre_recmatch_limit, engine->dconf)))
        goto done;
    cli_dbgmsg("snapshot: loaded the PE signatures in %.3f s\n", now() - t0);
    ret = CL_SUCCESS;
    goto done;

fail:
    cli_errmsg("Can't load the PE signatures from the precompiled database: it is damaged or inconsistent\n");
    discard_matcher(root);
    discard_matcher(mdb);
    discard_matcher(imp);
    ret = CL_EMALFDB;
done:
    free(meta);
    return ret;
}

#endif /* SNAP_SUPPORTED */
