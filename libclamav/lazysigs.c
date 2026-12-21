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
#ifdef HAVE_MALLOC_TRIM
#include <malloc.h>
#endif

#include "lazysigs.h"
#include "others.h"
#include "names.h"
#include "mpool.h"
#include "readdb.h"

struct lazy_source {
    char *path;
    unsigned int options;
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
    struct cli_lazy_sigs *lz = lazy_get(engine);
    struct lazy_source *grow;

    if (!lz)
        return CL_EMEM;
    grow = realloc(lz->sources, (lz->nsources + 1) * sizeof(*grow));
    if (!grow)
        return CL_EMEM;
    lz->sources = grow;
    if (!(grow[lz->nsources].path = cli_safer_strdup(path)))
        return CL_EMEM;
    grow[lz->nsources].options = dboptions;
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

    for (i = 0; i < lz->nsources; i++) {
        if (CL_SUCCESS != (ret = cli_load_pe_sigs(engine, lz->sources[i].path, lz->sources[i].options, &sigs)))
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

    if (!lz)
        return;
    pthread_mutex_lock(&lz->lock);
    lz->scans++;
    pthread_mutex_unlock(&lz->lock);
}

void cli_lazy_scan_end(struct cl_engine *engine)
{
    struct cli_lazy_sigs *lz = engine->lazy;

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
    for (i = 0; i < lz->nsources; i++)
        free(lz->sources[i].path);
    free(lz->sources);
    for (i = 0; i < lz->nbc_lsigs; i++)
        free(lz->bc_lsigs[i].lsig);
    free(lz->bc_lsigs);
    pthread_mutex_destroy(&lz->lock);
    free(lz);
    engine->lazy = NULL;
}
