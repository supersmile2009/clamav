/*
 *  The clamd.conf options that decide what a database load loads, shared by clamd and sigtool.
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "clamav.h"
#include "platform.h"
#include "optparser.h"
#include "output.h"
#include "loadopts.h"

#define INFO(...)                                \
    do {                                         \
        if (verbose)                             \
            logg(LOGG_INFO_NF, __VA_ARGS__); \
    } while (0)

/* ".cat1.cat2." from a list of PUA categories */
static char *pua_list(const struct optstruct *opt, int verbose)
{
    char *cats = NULL;
    size_t i   = 0;

    while (opt) {
        char *grow = realloc(cats, i + strlen(opt->strarg) + 3);
        if (!grow) {
            logg(LOGG_ERROR, "Can't allocate memory for pua_cats\n");
            free(cats);
            return NULL;
        }
        cats = grow;
        INFO(" %s", opt->strarg);
        sprintf(cats + i, ".%s", opt->strarg);
        i += strlen(opt->strarg) + 1;
        cats[i] = 0;
        opt     = opt->nextarg;
    }
    INFO("\n");
    cats[i]     = '.';
    cats[i + 1] = 0;
    return cats;
}

int clamd_conf_load_options(const struct optstruct *opts, struct cl_engine *engine, unsigned int *dboptions, int verbose)
{
    const struct optstruct *opt;
    char *pua_cats = NULL;
    cl_error_t ret;

    if (optget(opts, "DetectPUA")->enabled) {
        *dboptions |= CL_DB_PUA;

        if ((opt = optget(opts, "ExcludePUA"))->enabled) {
            *dboptions |= CL_DB_PUA_EXCLUDE;
            INFO("Excluded PUA categories:");
            if (!(pua_cats = pua_list(opt, verbose)))
                return 1;
        }

        if ((opt = optget(opts, "IncludePUA"))->enabled) {
            if (pua_cats) {
                logg(LOGG_ERROR, "ExcludePUA and IncludePUA cannot be used at the same time\n");
                free(pua_cats);
                return 1;
            }
            *dboptions |= CL_DB_PUA_INCLUDE;
            INFO("Included PUA categories:");
            if (!(pua_cats = pua_list(opt, verbose)))
                return 1;
        }

        if (pua_cats) {
            if ((ret = cl_engine_set_str(engine, CL_ENGINE_PUA_CATEGORIES, pua_cats))) {
                logg(LOGG_ERROR, "cli_engine_set_str(CL_ENGINE_PUA_CATEGORIES) failed: %s\n", cl_strerror(ret));
                free(pua_cats);
                return 1;
            }
            free(pua_cats);
        }
    } else {
        INFO("Not loading PUA signatures.\n");
    }

    if (optget(opts, "OfficialDatabaseOnly")->enabled) {
        *dboptions |= CL_DB_OFFICIAL_ONLY;
        INFO("Only loading official signatures.\n");
    }

    if (optget(opts, "PhishingSignatures")->enabled)
        *dboptions |= CL_DB_PHISHING;
    else
        INFO("Not loading phishing signatures.\n");

    if (optget(opts, "Bytecode")->enabled) {
        *dboptions |= CL_DB_BYTECODE;
        if ((opt = optget(opts, "BytecodeSecurity"))->enabled) {
            enum bytecode_security s;

            if (!strcmp(opt->strarg, "TrustSigned")) {
                s = CL_BYTECODE_TRUST_SIGNED;
                INFO("Bytecode: Security mode set to \"TrustSigned\".\n");
            } else if (!strcmp(opt->strarg, "Paranoid")) {
                s = CL_BYTECODE_TRUST_NOTHING;
                INFO("Bytecode: Security mode set to \"Paranoid\".\n");
            } else {
                logg(LOGG_ERROR, "Unable to parse bytecode security setting:%s\n", opt->strarg);
                return 1;
            }

            if ((ret = cl_engine_set_num(engine, CL_ENGINE_BYTECODE_SECURITY, s))) {
                logg(LOGG_WARNING, "Invalid bytecode security setting %s: %s\n", opt->strarg, cl_strerror(ret));
                return 1;
            }
        }
        if ((opt = optget(opts, "BytecodeUnsigned"))->enabled) {
            *dboptions |= CL_DB_BYTECODE_UNSIGNED;
            INFO("Bytecode: Enabled support for unsigned bytecode.\n");
        }

        if ((opt = optget(opts, "BytecodeMode"))->enabled) {
            enum bytecode_mode mode;

            if (!strcmp(opt->strarg, "ForceJIT"))
                mode = CL_BYTECODE_MODE_JIT;
            else if (!strcmp(opt->strarg, "ForceInterpreter"))
                mode = CL_BYTECODE_MODE_INTERPRETER;
            else if (!strcmp(opt->strarg, "Test"))
                mode = CL_BYTECODE_MODE_TEST;
            else
                mode = CL_BYTECODE_MODE_AUTO;
            cl_engine_set_num(engine, CL_ENGINE_BYTECODE_MODE, mode);
        }

        if ((opt = optget(opts, "BytecodeTimeout"))->enabled) {
            cl_engine_set_num(engine, CL_ENGINE_BYTECODE_TIMEOUT, opt->numarg);
        }
    } else {
        INFO("Bytecode support disabled.\n");
    }

    if (optget(opts, "PhishingScanURLs")->enabled)
        *dboptions |= CL_DB_PHISHING_URLS;
    else
        INFO("Disabling URL based phishing detection.\n");

    if (optget(opts, "DevACOnly")->enabled) {
        INFO("Only using the A-C matcher.\n");
        cl_engine_set_num(engine, CL_ENGINE_AC_ONLY, 1);
    }

    if ((opt = optget(opts, "DevACDepth"))->enabled) {
        cl_engine_set_num(engine, CL_ENGINE_AC_MAXDEPTH, opt->numarg);
        INFO("Max A-C depth set to %u\n", (unsigned int)opt->numarg);
    }

    if (optget(opts, "FIPSCryptoHashLimits")->enabled) {
        *dboptions |= CL_DB_FIPS_LIMITS;
        cl_engine_set_num(engine, CL_ENGINE_FIPS_LIMITS, 1);
        INFO("FIPS crypto hash limits enabled.\n");
    }

    return 0;
}

int precompiled_kind(const char *name)
{
    if (!name || !strcmp(name, "no"))
        return CL_PRECOMPILED_NO;
    if (!strcmp(name, "snapshot"))
        return CL_PRECOMPILED_SNAPSHOT;
    if (!strcmp(name, "compiled"))
        return CL_PRECOMPILED_COMPILED;
    return -1;
}

int precompiled_mode(const char *name)
{
    if (!name || !strcmp(name, "mmap"))
        return CL_PRECOMPILED_MODE_MMAP;
    if (!strcmp(name, "read"))
        return CL_PRECOMPILED_MODE_READ;
    return -1;
}

int clamd_conf_precompiled(const struct optstruct *opts, const char *dbdir, uint32_t *kind, char **dir, uint32_t *mode)
{
    const struct optstruct *opt;
    int k, m;

    *dir  = NULL;
    *kind = CL_PRECOMPILED_NO;
    *mode = CL_PRECOMPILED_MODE_MMAP;
    k     = precompiled_kind(optget(opts, "PrecompiledDatabase")->strarg);
    m     = precompiled_mode(optget(opts, "PrecompiledDatabaseMode")->strarg);
    if (k < 0) {
        logg(LOGG_ERROR, "Unknown PrecompiledDatabase %s (no, snapshot or compiled)\n", optget(opts, "PrecompiledDatabase")->strarg);
        return 1;
    }
    if (m < 0) {
        logg(LOGG_ERROR, "Unknown PrecompiledDatabaseMode %s (mmap or read)\n", optget(opts, "PrecompiledDatabaseMode")->strarg);
        return 1;
    }
    if (k == CL_PRECOMPILED_COMPILED) {
        logg(LOGG_WARNING, "PrecompiledDatabase compiled isn't supported by this build; loading the databases\n");
        k = CL_PRECOMPILED_NO;
    }
    if ((opt = optget(opts, "PrecompiledDatabaseDirectory"))->enabled && opt->strarg) {
        *dir = strdup(opt->strarg);
    } else {
        size_t len = strlen(dbdir) + sizeof("/precompiled");
        if ((*dir = malloc(len)))
            snprintf(*dir, len, "%s" PATHSEP "precompiled", dbdir);
    }
    if (!*dir) {
        logg(LOGG_ERROR, "Can't allocate memory for the precompiled database directory\n");
        return 1;
    }
    *kind = (uint32_t)k;
    *mode = (uint32_t)m;
    return 0;
}
