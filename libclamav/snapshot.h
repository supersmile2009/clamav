/*
 *  Precompiled database: a snapshot of the compiled engine.
 *
 *  Loading the official databases parses millions of signatures and builds the matchers from them, which takes
 *  seconds. A snapshot keeps the result: after a normal load and compile, the engine's tables are written to one
 *  file, and the next cl_load() of the same databases maps (or reads) them back instead.
 *
 *  - The offset-addressed tables (pattern stores and their index, logical signatures, hash sets, signature names)
 *    are written as they are, page aligned, and mapped back with MAP_PRIVATE (CL_PRECOMPILED_MODE_MMAP) or read
 *    into memory (CL_PRECOMPILED_MODE_READ).
 *  - The Boyer-Moore patterns are one relocatable block.
 *  - PCRE, byte compare and fuzzy image subsignatures are added again from records of the calls that added them.
 *  - The small databases that only fill engine-level structures (dconf, container metadata, phishing lists, icons,
 *    certificates, bytecode) are kept in the snapshot and loaded again by their normal loaders.
 *  - The PE signatures (the on-demand root, PE section and import hashes) are a section of their own, loaded when
 *    a scan first needs them and freed after CL_ENGINE_PE_SIGS_IDLE, as without a snapshot.
 *
 *  A snapshot is only used if its key matches: the libclamav build (build id and struct layout), the load options
 *  and every database file (name, size, modification time, a CRC of its header). Anything else, including a
 *  truncated or damaged file, falls back to the normal load. The metadata is checksummed and every offset and
 *  length in it is checked against the file; the tables themselves are not read at start (that would defeat
 *  mapping them), so the file has the same trust as the database directory it was built from.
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

#ifndef __SNAPSHOT_H
#define __SNAPSHOT_H

#include <stdio.h>
#include <stdint.h>

#include "clamav.h"

struct cl_engine;
struct cl_settings;
struct cli_matcher;
struct cli_snapshot;

/* The snapshot file in the precompiled database directory */
#define CLI_SNAPSHOT_FILE "engine.snapshot"

/* per-engine settings (CL_ENGINE_PRECOMPILED*), kept outside struct cl_engine */
cl_error_t cli_precompiled_set_num(struct cl_engine *engine, enum cl_engine_field field, long long num);
long long cli_precompiled_get_num(const struct cl_engine *engine, enum cl_engine_field field);
cl_error_t cli_precompiled_set_str(struct cl_engine *engine, const char *str);
const char *cli_precompiled_get_str(const struct cl_engine *engine);
void cli_precompiled_engine_free(const struct cl_engine *engine);
/* what an engine was loaded from (CL_ENGINE_PRECOMPILED_LOADED) */
void cli_precompiled_set_loaded(const struct cl_engine *engine, uint32_t kind);
/* cl_load() found no usable precompiled database at path (why, or NULL: it doesn't exist): with
 * CL_ENGINE_PRECOMPILED_BUILD, build it now. True if it was built: try again */
int cli_precompiled_build_missing(const struct cl_engine *engine, const char *dbdir, unsigned int dboptions, const char *path, const char *why);
/* cl_precompiled_build(CL_PRECOMPILED_COMPILED) (cse.c) */
cl_error_t cli_compiled_build(const struct cl_settings *settings, const char *dbdir, unsigned int dboptions, const char *outdir);
void cli_precompiled_settings_copy(const struct cl_engine *engine, struct cl_settings *settings);
cl_error_t cli_precompiled_settings_apply(struct cl_engine *engine, const struct cl_settings *settings);

/* loading: whether cl_load() of a directory should try the snapshot, and the load itself. On failure,
 * *fallback says whether the engine is untouched (load the databases instead) */
int cli_snapshot_wanted(const struct cl_engine *engine);
int cli_snapshot_loaded(const struct cl_engine *engine);
cl_error_t cli_snapshot_load(struct cl_engine *engine, const char *dbdir, unsigned int dboptions, unsigned int *signo, int *fallback);
cl_error_t cli_snapshot_load_pe(struct cl_engine *engine, struct cli_snapshot *snap);
void cli_snapshot_free(struct cli_snapshot *snap);
int cli_snap_replaying(void);
int cli_snap_bc_skipped(const char *dbname);
void *cli_snap_bm_blob_take(const struct cli_matcher *root);

/* recording, while a snapshot is built */
int cli_snap_recording(void);
void cli_snap_rec_pcre(struct cli_matcher *root, const char *virname, const char *trigger, const char *pattern, const char *cflags,
                       const char *offset, const uint32_t *lsigid, unsigned int options);
void cli_snap_rec_bcomp(struct cli_matcher *root, const char *virname, const char *hexsig, const uint32_t *lsigid, unsigned int options);
void cli_snap_rec_fuzzy(struct cli_matcher *root, const char *hexsig, const uint32_t *lsigid);
void cli_snap_rec_bcskip(const char *dbname);
void cli_snap_unsupported(const char *why);
/* a database file that is kept in the snapshot and loaded again (rather than its tables being saved) */
int cli_snap_is_residual(const char *dbname);
cl_error_t cli_snap_rec_residual(const char *dbname, unsigned int options, const void *data, size_t len);

/* a FILE reading a database kept in memory (fmemopen; /dev/null when empty) */
FILE *cli_snap_memfile(const void *data, size_t len);

#endif
