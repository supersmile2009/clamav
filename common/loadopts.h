/*
 *  The clamd.conf options that decide what a database load loads, shared by clamd and sigtool
 *  (sigtool --build-precompiled must load the databases exactly as clamd will).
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

#ifndef __LOADOPTS_H
#define __LOADOPTS_H

#include "clamav.h"
#include "optparser.h"

/**
 * @brief Apply clamd.conf's load options (PUA, official only, phishing, bytecode, A-C matcher, FIPS limits) to an
 * engine and to the cl_load() options.
 *
 * @param verbose  Log what's set, as clamd does.
 * @return 0, or 1 after logging an error.
 */
int clamd_conf_load_options(const struct optstruct *opts, struct cl_engine *engine, unsigned int *dboptions, int verbose);

/**
 * @brief The precompiled database options of clamd.conf (PrecompiledDatabase*), for the databases in dbdir.
 *
 * @param[out] kind  CL_PRECOMPILED_*; CL_PRECOMPILED_NO (with a warning) for a type this build doesn't have.
 * @param[out] dir   Its directory: PrecompiledDatabaseDirectory, or dbdir/precompiled. Free it.
 * @param[out] mode  CL_PRECOMPILED_MODE_*.
 * @return 0, or 1 after logging an error.
 */
int clamd_conf_precompiled(const struct optstruct *opts, const char *dbdir, uint32_t *kind, char **dir, uint32_t *mode);

/**
 * @brief Parse a precompiled database type / mode name (no|snapshot|compiled, mmap|read); -1 if unknown.
 */
int precompiled_kind(const char *name);
int precompiled_mode(const char *name);

#endif
