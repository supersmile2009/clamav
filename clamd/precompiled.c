/*
 *  Building the precompiled database in the background (PrecompiledDatabaseAutoBuild).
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
#define _GNU_SOURCE /* SCHED_IDLE */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

#ifdef __linux__
#include <sched.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#endif

#include "clamav.h"
#include "output.h"
#include "optparser.h"
#include "loadopts.h"
#include "precompiled.h"

static int autobuild;

struct build_req {
    uint32_t kind;
    struct cl_settings *settings;
    char *dbdir;
    char *dir;
    unsigned int dboptions;
};

static pthread_mutex_t build_lock = PTHREAD_MUTEX_INITIALIZER;
static int building;
static struct build_req *pending; /* a build asked for while one runs: done after it */

int precompiled_setup(const struct optstruct *opts, struct cl_engine *engine, const char *dbdir)
{
    uint32_t kind, mode;
    char *dir;
    cl_error_t ret;

    if (clamd_conf_precompiled(opts, dbdir, &kind, &dir, &mode))
        return 1;
    autobuild = optget(opts, "PrecompiledDatabaseAutoBuild")->enabled;
    if (kind == CL_PRECOMPILED_NO) {
        free(dir);
        return 0;
    }
    if ((ret = cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED, kind)) ||
        (ret = cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED_MODE, mode)) ||
        (ret = cl_engine_set_str(engine, CL_ENGINE_PRECOMPILED_DIR, dir))) {
        logg(LOGG_ERROR, "Can't set the precompiled database options: %s\n", cl_strerror(ret));
        free(dir);
        return 1;
    }
    free(dir);
    return 0;
}

static void req_free(struct build_req *req)
{
    if (!req)
        return;
    cl_engine_settings_free(req->settings);
    free(req->dbdir);
    free(req->dir);
    free(req);
}

/* the builder runs below everything else: idle CPU and I/O scheduling class */
static void lower_priority(void)
{
#ifdef __linux__
#ifdef SCHED_IDLE
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    (void)pthread_setschedparam(pthread_self(), SCHED_IDLE, &sp);
#endif
    (void)setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), 19);
#ifdef SYS_ioprio_set
    (void)syscall(SYS_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, 0 /* this thread */, 3 << 13 /* IOPRIO_CLASS_IDLE */);
#endif
#endif
}

static void *build_th(void *arg)
{
    struct build_req *req = arg;

    lower_priority();
    while (req) {
        time_t start = time(NULL);
        cl_error_t ret;

        logg(LOGG_INFO, "Building the precompiled database in %s in the background\n", req->dir);
        ret = cl_precompiled_build(req->settings, req->dbdir, req->dboptions, req->kind, req->dir);
        if (ret == CL_SUCCESS)
            logg(LOGG_INFO, "Precompiled database built in %.0f s; the next start or database reload uses it\n", difftime(time(NULL), start));
        else if (ret == CL_ELOCK)
            logg(LOGG_INFO, "The precompiled database in %s is being built by another process\n", req->dir);
        else
            logg(LOGG_WARNING, "Can't build the precompiled database in %s: %s\n", req->dir, cl_strerror(ret));
        req_free(req);

        pthread_mutex_lock(&build_lock);
        req     = pending;
        pending = NULL;
        if (!req)
            building = 0;
        pthread_mutex_unlock(&build_lock);
    }
    return NULL;
}

void precompiled_after_load(struct cl_engine *engine, const char *dbdir, unsigned int dboptions)
{
    struct build_req *req;
    const char *dir;
    pthread_attr_t attr;
    pthread_t tid;
    int err = 0;

    uint32_t kind = (uint32_t)cl_engine_get_num(engine, CL_ENGINE_PRECOMPILED, &err);

    if ((kind != CL_PRECOMPILED_SNAPSHOT && kind != CL_PRECOMPILED_COMPILED) || err)
        return;
    dir = cl_engine_get_str(engine, CL_ENGINE_PRECOMPILED_DIR, NULL);
    if (cl_engine_get_num(engine, CL_ENGINE_PRECOMPILED_LOADED, NULL) == kind) {
        logg(LOGG_INFO, "Loaded the engine from the precompiled database in %s\n", dir ? dir : "");
        return;
    }
    if (!autobuild) {
        logg(LOGG_INFO, "No usable precompiled database in %s (PrecompiledDatabaseAutoBuild is off)\n", dir ? dir : "");
        return;
    }

    if (!(req = calloc(1, sizeof(*req))) || !(req->settings = cl_engine_settings_copy(engine)) || !(req->dbdir = strdup(dbdir)) ||
        !(req->dir = strdup(dir ? dir : ""))) {
        logg(LOGG_WARNING, "Can't build the precompiled database: out of memory\n");
        req_free(req);
        return;
    }
    req->dboptions = dboptions;
    req->kind      = kind;

    pthread_mutex_lock(&build_lock);
    if (building) {
        req_free(pending);
        pending = req;
        pthread_mutex_unlock(&build_lock);
        return;
    }
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&tid, &attr, build_th, req)) {
        logg(LOGG_WARNING, "Can't start building the precompiled database\n");
        req_free(req);
    } else {
        building = 1;
    }
    pthread_attr_destroy(&attr);
    pthread_mutex_unlock(&build_lock);
}
