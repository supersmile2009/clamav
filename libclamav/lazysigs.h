/*
 *  Signatures loaded on demand.
 *
 *  Most of the signatures are for Windows executables (PE files): the PE matcher root and the PE section and
 *  import hashes are about two thirds of a loaded engine, and many scanners (mail, for one) rarely see a PE file.
 *  With CL_ENGINE_PE_SIGS_IDLE set, cl_load() leaves them out and remembers what it loaded. They're built from
 *  the same databases the first time a scan needs them: everything that reads them takes them with
 *  cli_pe_sigs_acquire(), which loads them if needed (the scan waits; a failure fails the scan), and gives them
 *  back with cli_pe_sigs_release(). cl_engine_release_idle() frees them again once the engine scanned nothing for
 *  that many seconds: any scan counts, not just of PE files, so a burst of files keeps them however few of them
 *  are PE files. Which files get them is decided exactly as before (by file type detection, not by name): only
 *  the moment the signatures are built changes.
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

#ifndef __LAZYSIGS_H
#define __LAZYSIGS_H

#include "clamav.h"

struct cl_engine;
struct cli_names;

/* which signatures a database load adds (engine->load_scope) */
#define CLI_LOAD_ALL 0
#define CLI_LOAD_NO_PE 1 /* everything but the PE signatures (the first load with on-demand PE signatures) */
#define CLI_LOAD_PE 2    /* only the PE signatures (building them on demand) */

/* the matcher root of the PE signatures */
#define CLI_LAZY_ROOT 1

/**
 * @brief A database load starts that leaves the PE signatures for later. Called by cl_load().
 */
cl_error_t cli_lazy_add_source(struct cl_engine *engine, const char *path, unsigned int dboptions);

/**
 * @brief Whether a plain database file (by name) can have PE signatures, to pin it.
 */
int cli_lazy_wants_file(const char *dbname);

/**
 * @brief Remember a database file the first load read, to load its PE signatures from the same file later: keeps a
 * duplicate of fd (the open file), so that a newer file renamed over it (freshclam) doesn't mix databases.
 *
 * @param fd       The file as it's being loaded; -1 if there's no descriptor (it's loaded by path later, only if
 *                 it didn't change).
 * @param cvdtype  The cvd_type of a .cvd/.cld/.cud, -1 for a plain database file.
 */
cl_error_t cli_lazy_pin_file(struct cl_engine *engine, const char *path, int fd, unsigned int options, int cvdtype);

/**
 * @brief Remember a PE logical signature of a bytecode signature: bytecode is loaded once, so its logical
 * signatures are kept for the PE signatures' builds.
 */
cl_error_t cli_lazy_add_bc_lsig(struct cl_engine *engine, const char *lsig, unsigned int bc_idx, unsigned int options);

/**
 * @brief The names table the signatures being loaded now get.
 */
struct cli_names *cli_lazy_load_names(struct cl_engine *engine);

/**
 * @brief Make sure the PE signatures are loaded, and keep them until cli_pe_sigs_release(). A no-op unless they
 * are loaded on demand.
 */
cl_error_t cli_pe_sigs_acquire(struct cl_engine *engine);
void cli_pe_sigs_release(struct cl_engine *engine);

/**
 * @brief Whether the scan running in this thread needed the PE signatures and couldn't load them: their load's error,
 * else CL_SUCCESS. Such a scan fails (scanners.c), however the code that called cli_pe_sigs_acquire() treated the
 * error, and its file isn't cached as clean; the next scan tries the load again.
 */
cl_error_t cli_pe_sigs_scan_error(void);

/**
 * @brief A scan starts in this thread: no load of the PE signatures failed in it yet.
 */
void cli_pe_sigs_scan_reset(void);

/**
 * @brief The scan running in this thread needed signatures it couldn't use (e.g. a compiled image's PE part that
 * can't be read): it fails like one whose PE signatures couldn't be loaded.
 */
void cli_pe_sigs_scan_fail(cl_error_t err);

/**
 * @brief A scan starts / ends: the on-demand signatures are only freed after a pause in scanning.
 */
void cli_lazy_scan_begin(struct cl_engine *engine);
void cli_lazy_scan_end(struct cl_engine *engine);

void cli_lazy_free(struct cl_engine *engine);

struct cli_snapshot;
cl_error_t cli_lazy_set_snapshot(struct cl_engine *engine, struct cli_snapshot *snap);
int cli_lazy_has_snapshot(struct cl_engine *engine);
struct cli_names *cli_lazy_names(struct cl_engine *engine);

#endif
