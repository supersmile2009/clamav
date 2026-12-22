/*
 *  Signatures loaded on demand.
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
#include <time.h>
#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#ifdef HAVE_MALLOC_TRIM
#include <malloc.h>
#endif

#include "lazysigs.h"
#include "cse.h"
#include "others.h"
#include "names.h"
#include "mpool.h"
#include "readdb.h"
#include "snapshot.h"

/* A database file the first load read: the PE signatures are loaded from the same file later. The descriptor keeps
 * the file loaded even after freshclam replaced it (by renaming a new one over it); without one (no descriptor
 * left, or no such thing on the platform) the file is loaded by path, only if it is still the same file. */
struct lazy_source {
    char *path;
    unsigned int options;
    int fd;      /* read only, close-on-exec; -1 if none */
    int cvdtype; /* cvd_type of a .cvd/.cld/.cud, -1 for a plain database file */
    STATBUF st;  /* what it was when loaded */
};

struct lazy_bc_lsig {
    char *lsig;
    unsigned int bc_idx;
    unsigned int options;
};

struct cli_lazy_sigs {
    pthread_mutex_t lock;
    int loaded;
    unsigned int users; /* code holding the PE signatures */
    unsigned int scans; /* scans running */
    time_t last_used;   /* when the last scan or user ended */
    struct lazy_source *sources;
    unsigned int nsources;
    struct lazy_bc_lsig *bc_lsigs;
    unsigned int nbc_lsigs;
    /* what a build allocates, freed as a whole when it's unloaded */
    mpool_t *pool;
    struct cli_names *names;
    struct cli_snapshot *snap; /* the PE signatures come from this snapshot's PE section */
};

static struct cli_lazy_sigs *lazy_get(struct cl_engine *engine)
{
    struct cli_lazy_sigs *lz = engine->lazy;

    if (lz)
        return lz;
    lz = calloc(1, sizeof(*lz));
    if (!lz)
        return NULL;
    if (pthread_mutex_init(&lz->lock, NULL)) {
        free(lz);
        return NULL;
    }
    engine->lazy = lz;
    return lz;
}

cl_error_t cli_lazy_add_source(struct cl_engine *engine, const char *path, unsigned int dboptions)
{
    UNUSEDPARAM(path);
    UNUSEDPARAM(dboptions);
    /* the files it reads are remembered one by one (cli_lazy_pin_file()) */
    return lazy_get(engine) ? CL_SUCCESS : CL_EMEM;
}

int cli_lazy_wants_file(const char *dbname)
{
    /* the plain database files that can have PE signatures (.cvd/.cld/.cud are pinned by cli_cvdload()) */
    static const char *ext[] = {".ndb", ".ndu", ".sdb", ".ldb", ".ldu", ".mdb", ".msb", ".mdu", ".msu", ".imp", NULL};
    const char **e;

    for (e = ext; *e; e++)
        if (cli_strbcasestr(dbname, *e))
            return 1;
    return 0;
}

cl_error_t cli_lazy_pin_file(struct cl_engine *engine, const char *path, int fd, unsigned int options, int cvdtype)
{
    struct cli_lazy_sigs *lz = lazy_get(engine);
    struct lazy_source *grow, *src;

    if (!lz)
        return CL_EMEM;
    grow = realloc(lz->sources, (lz->nsources + 1) * sizeof(*grow));
    if (!grow)
        return CL_EMEM;
    lz->sources = grow;
    src         = &grow[lz->nsources];
    memset(src, 0, sizeof(*src));
    src->fd = -1;
    if (!(src->path = cli_safer_strdup(path)))
        return CL_EMEM;
    src->options = options;
    src->cvdtype = cvdtype;
#if !defined(_WIN32) && defined(F_DUPFD_CLOEXEC)
    if (fd >= 0 && (src->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0)) < 0)
        cli_warnmsg("cli_lazy_pin_file: can't keep %s open (%s): its PE signatures will be loaded only if it doesn't change\n", path, strerror(errno));
#else
    UNUSEDPARAM(fd);
#endif
    if ((src->fd >= 0 ? FSTAT(src->fd, &src->st) : CLAMSTAT(path, &src->st)) == -1) {
        cli_errmsg("cli_lazy_pin_file: can't get the status of %s\n", path);
        if (src->fd >= 0)
            close(src->fd);
        free(src->path);
        return CL_ESTAT;
    }
    lz->nsources++;
    return CL_SUCCESS;
}

cl_error_t cli_lazy_add_bc_lsig(struct cl_engine *engine, const char *lsig, unsigned int bc_idx, unsigned int options)
{
    struct cli_lazy_sigs *lz = lazy_get(engine);
    struct lazy_bc_lsig *grow;

    if (!lz)
        return CL_EMEM;
    grow = realloc(lz->bc_lsigs, (lz->nbc_lsigs + 1) * sizeof(*grow));
    if (!grow)
        return CL_EMEM;
    lz->bc_lsigs = grow;
    if (!(grow[lz->nbc_lsigs].lsig = cli_safer_strdup(lsig)))
        return CL_EMEM;
    grow[lz->nbc_lsigs].bc_idx  = bc_idx;
    grow[lz->nbc_lsigs].options = options;
    lz->nbc_lsigs++;
    return CL_SUCCESS;
}

cl_error_t cli_lazy_set_snapshot(struct cl_engine *engine, struct cli_snapshot *snap)
{
    struct cli_lazy_sigs *lz = lazy_get(engine);
    if (!lz)
        return CL_EMEM;
    cli_snapshot_free(lz->snap);
    lz->snap = snap;
    return CL_SUCCESS;
}

int cli_lazy_has_snapshot(struct cl_engine *engine)
{
    return engine->lazy && engine->lazy->snap;
}

struct cli_names *cli_lazy_names(struct cl_engine *engine)
{
    return engine->lazy ? engine->lazy->names : NULL;
}

struct cli_names *cli_lazy_load_names(struct cl_engine *engine)
{
    if (engine->load_scope == CLI_LOAD_PE && engine->lazy)
        return engine->lazy->names;
    return engine->names;
}

/* Free the PE signatures. Called with the lock held and no users. */
static void lazy_unload(struct cl_engine *engine, struct cli_lazy_sigs *lz)
{
#ifdef USE_MPOOL
    mpool_t *engine_pool = engine->mempool;
    if (lz->pool)
        engine->mempool = lz->pool;
    cli_free_pe_sigs(engine);
    engine->mempool = engine_pool;
#else
    cli_free_pe_sigs(engine);
#endif
    if (lz->names) {
        cli_names_free(lz->names);
        free(lz->names);
        lz->names = NULL;
    }
    if (lz->pool) {
        mpool_destroy(lz->pool);
        lz->pool = NULL;
    }
    lz->loaded = 0;
#ifdef HAVE_MALLOC_TRIM
    malloc_trim(0);
#endif
}

/* Build the PE signatures from the databases that were loaded. Called with the lock held. */
static cl_error_t lazy_load(struct cl_engine *engine, struct cli_lazy_sigs *lz)
{
    cl_error_t ret             = CL_EMEM;
    mpool_t *engine_pool       = engine->mempool;
    uint64_t total_signatures  = engine->num_total_signatures;
    unsigned int i, sigs = 0;
    time_t start = time(NULL);

    lz->names = malloc(sizeof(*lz->names));
    if (!lz->names || CL_SUCCESS != cli_names_init(lz->names)) {
        free(lz->names);
        lz->names = NULL;
        goto done;
    }
#ifdef USE_MPOOL
    if (!(lz->pool = mpool_create()))
        goto done;
    /* Everything the build allocates from the engine's pool goes to its own pool instead, to free with it.
     * Nothing allocates from the engine's pool while scanning, so scans running meanwhile don't notice. */
    engine->mempool = lz->pool;
#endif
    engine->load_scope = CLI_LOAD_PE;

    if (lz->snap) {
        ret = cli_snapshot_load_pe(engine, lz->snap);
        goto done;
    }
    for (i = 0; i < lz->nsources; i++) {
        if (CL_SUCCESS != (ret = cli_load_pe_sigs(engine, lz->sources[i].path, lz->sources[i].fd, lz->sources[i].cvdtype, &lz->sources[i].st, lz->sources[i].options, &sigs)))
            goto done;
    }
    for (i = 0; i < lz->nbc_lsigs; i++) {
        if (CL_SUCCESS != (ret = cli_load_bc_lsig(engine, lz->bc_lsigs[i].lsig, lz->bc_lsigs[i].bc_idx, lz->bc_lsigs[i].options, &sigs)))
            goto done;
    }
    ret = cli_compile_pe_sigs(engine);

done:
    engine->load_scope           = CLI_LOAD_ALL;
    engine->mempool              = engine_pool;
    engine->num_total_signatures = total_signatures;
    if (CL_SUCCESS != ret) {
        cli_errmsg("cli_pe_sigs_acquire: can't load the PE signatures: %s\n", cl_strerror(ret));
        lazy_unload(engine, lz);
        return ret;
    }
    lz->loaded = 1;
    cli_dbgmsg("cli_pe_sigs_acquire: loaded %u PE signatures in %.0f s\n", sigs, difftime(time(NULL), start));
    return CL_SUCCESS;
}

/* The error of a load of the PE signatures that failed in the scan running in this thread (see
 * cli_pe_sigs_scan_error()); set by cli_pe_sigs_acquire(), cleared when a scan starts. */
#if defined(_MSC_VER)
static __declspec(thread) cl_error_t scan_error;
#else
static __thread cl_error_t scan_error;
#endif

cl_error_t cli_pe_sigs_scan_error(void)
{
    return scan_error;
}

void cli_pe_sigs_scan_reset(void)
{
    scan_error = CL_SUCCESS;
}

void cli_pe_sigs_scan_fail(cl_error_t err)
{
    if (CL_SUCCESS == scan_error)
        scan_error = err;
}

cl_error_t cli_pe_sigs_acquire(struct cl_engine *engine)
{
    struct cli_lazy_sigs *lz = engine->lazy;
    cl_error_t ret           = CL_SUCCESS;

    if (!lz || !(engine->dboptions & CL_DB_COMPILED))
        return CL_SUCCESS;
    pthread_mutex_lock(&lz->lock);
    if (!lz->loaded)
        ret = lazy_load(engine, lz);
    if (CL_SUCCESS == ret)
        lz->users++;
    else
        scan_error = ret; /* the scan can't be complete: it must fail, whatever its parsers make of the error */
    pthread_mutex_unlock(&lz->lock);
    return ret;
}

void cli_pe_sigs_release(struct cl_engine *engine)
{
    struct cli_lazy_sigs *lz = engine->lazy;

    if (!lz || !(engine->dboptions & CL_DB_COMPILED))
        return;
    pthread_mutex_lock(&lz->lock);
    if (lz->users)
        lz->users--;
    lz->last_used = time(NULL);
    pthread_mutex_unlock(&lz->lock);
}

void cli_lazy_scan_begin(struct cl_engine *engine)
{
    struct cli_lazy_sigs *lz = engine->lazy;

    cse_scan_begin_engine(engine);

    if (!lz)
        return;
    pthread_mutex_lock(&lz->lock);
    lz->scans++;
    pthread_mutex_unlock(&lz->lock);
}

void cli_lazy_scan_end(struct cl_engine *engine)
{
    struct cli_lazy_sigs *lz = engine->lazy;

    cse_scan_end_engine(engine);

    if (!lz)
        return;
    pthread_mutex_lock(&lz->lock);
    if (lz->scans)
        lz->scans--;
    lz->last_used = time(NULL);
    pthread_mutex_unlock(&lz->lock);
}

cl_error_t cl_engine_release_idle(struct cl_engine *engine)
{
    struct cli_lazy_sigs *lz;
    cl_error_t ret = CL_BREAK;

    if (engine && (ret = cse_release_idle_engine(engine)) != CL_ENULLARG)
        return ret; /* a compiled image releases its own PE part */
    ret = CL_BREAK;
    if (!engine || !(lz = engine->lazy) || !engine->pe_sigs_idle)
        return CL_BREAK;
    pthread_mutex_lock(&lz->lock);
    /* only after a pause in scanning: none running, and none ended for the timeout */
    if (lz->loaded && !lz->users && !lz->scans && difftime(time(NULL), lz->last_used) >= engine->pe_sigs_idle) {
        lazy_unload(engine, lz);
        cli_dbgmsg("cl_engine_release_idle: unloaded the PE signatures, nothing scanned for %u s\n", engine->pe_sigs_idle);
        ret = CL_SUCCESS;
    }
    pthread_mutex_unlock(&lz->lock);
    return ret;
}

void cli_lazy_free(struct cl_engine *engine)
{
    struct cli_lazy_sigs *lz = engine->lazy;
    unsigned int i;

    if (!lz)
        return;
    if (lz->loaded)
        lazy_unload(engine, lz);
    for (i = 0; i < lz->nsources; i++) {
        free(lz->sources[i].path);
        if (lz->sources[i].fd >= 0)
            close(lz->sources[i].fd);
    }
    free(lz->sources);
    for (i = 0; i < lz->nbc_lsigs; i++)
        free(lz->bc_lsigs[i].lsig);
    free(lz->bc_lsigs);
    cli_snapshot_free(lz->snap);
    pthread_mutex_destroy(&lz->lock);
    free(lz);
    engine->lazy = NULL;
}
