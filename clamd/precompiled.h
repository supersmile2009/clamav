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

#ifndef __PRECOMPILED_H
#define __PRECOMPILED_H

#include "clamav.h"
#include "optparser.h"

/**
 * @brief Set the engine's precompiled database options from clamd.conf, and remember whether to build it.
 * @return 0, or 1 after logging an error.
 */
int precompiled_setup(const struct optstruct *opts, struct cl_engine *engine, const char *dbdir);

/**
 * @brief After an engine was loaded and compiled (and before it's used): log where it came from, and if it
 * should have come from a precompiled database that's missing or stale, build that in the background.
 */
void precompiled_after_load(struct cl_engine *engine, const char *dbdir, unsigned int dboptions);

#endif
