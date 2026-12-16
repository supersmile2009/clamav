/*
 *  Signature names, stored compressed.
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
#include <zlib.h>

#include "names.h"
#include "others.h"

#define UNOFFICIAL_SUFFIX ".UNOFFICIAL"

cl_error_t cli_names_init(struct cli_names *names)
{
    memset(names, 0, sizeof(*names));
    names->open_first = 1;
    if (pthread_mutex_init(&names->lock, NULL))
        return CL_EMEM;
    return CL_SUCCESS;
}

static uint32_t nblocks(const struct cli_names *names)
{
    return (uint32_t)(names->index.used / sizeof(struct cli_names_block));
}

/* compress the open block and append it */
static cl_error_t close_block(struct cli_names *names)
{
    struct cli_names_block blk;
    uLongf zlen;

    if (!names->open_len)
        return CL_SUCCESS;

    zlen = compressBound(names->open_len);
    if (names->blocks.used + zlen > UINT32_MAX) {
        cli_errmsg("cli_names: too many names\n");
        return CL_EMEM;
    }
    if (CL_SUCCESS != cli_arena_reserve(&names->blocks, zlen))
        return CL_EMEM;
    blk.offset   = (uint32_t)names->blocks.used;
    blk.first_id = names->open_first;
    blk.raw_len  = (uint32_t)names->open_len;
    if (Z_OK != compress2(names->blocks.base + blk.offset, &zlen, (const Bytef *)names->open, names->open_len, 6)) {
        cli_errmsg("cli_names: can't compress a block of names\n");
        return CL_EMEM;
    }
    if (CL_SUCCESS != cli_arena_append(&names->index, &blk, sizeof(blk), sizeof(uint32_t), NULL))
        return CL_EMEM;
    names->blocks.used += zlen;
    names->open_len   = 0;
    names->open_first = names->count + 1;
    return CL_SUCCESS;
}

cl_error_t cli_names_add(struct cli_names *names, const char *virname, unsigned int official, uint32_t *id)
{
    const char *end;
    size_t len, need;

    if (!virname || !virname[0]) {
        cli_errmsg("cli_names_add: empty signature name\n");
        return CL_EMALFDB;
    }
    if (names->count == UINT32_MAX - 1) {
        cli_errmsg("cli_names_add: too many names\n");
        return CL_EMEM;
    }

    /* the name stops at " (Clam)" */
    end = strchr(virname, ' ');
    if (end)
        end = strstr(end, " (Clam)");
    len = end ? (size_t)(end - virname) : strlen(virname);
    if (!len) {
        cli_errmsg("cli_names_add: empty signature name\n");
        return CL_EMALFDB;
    }

    need = len + (official ? 0 : sizeof(UNOFFICIAL_SUFFIX) - 1) + 1;
    if (names->open_len + need > names->open_cap) {
        size_t cap = names->open_cap ? names->open_cap * 2 : 8192;
        char *open;
        while (cap < names->open_len + need)
            cap *= 2;
        open = realloc(names->open, cap);
        if (!open)
            return CL_EMEM;
        names->open     = open;
        names->open_cap = cap;
    }
    memcpy(names->open + names->open_len, virname, len);
    names->open_len += len;
    if (!official) {
        memcpy(names->open + names->open_len, UNOFFICIAL_SUFFIX, sizeof(UNOFFICIAL_SUFFIX) - 1);
        names->open_len += sizeof(UNOFFICIAL_SUFFIX) - 1;
    }
    names->open[names->open_len++] = '\0';

    *id = ++names->count;
    if (names->count - names->open_first + 1 == CLI_NAMES_BLOCK)
        return close_block(names);
    return CL_SUCCESS;
}

cl_error_t cli_names_seal(struct cli_names *names)
{
    cl_error_t ret;

    pthread_mutex_lock(&names->lock);
    ret = close_block(names);
    free(names->open);
    names->open     = NULL;
    names->open_cap = 0;
    cli_arena_seal(&names->blocks);
    cli_arena_trim(&names->index);
    pthread_mutex_unlock(&names->lock);
    return ret;
}

const char *cli_names_get(struct cli_names *names, uint32_t id)
{
    const struct cli_names_block *index;
    const char *name = NULL;
    uint32_t lo, hi, block, n, end;

    if (!names || id == CLI_NAME_NONE || id > names->count)
        return NULL;

    pthread_mutex_lock(&names->lock);
    /* names still in the open block: close it, so that every name is read the same way */
    if (id >= names->open_first && CL_SUCCESS != close_block(names))
        goto done;

    /* the last block whose first id is <= id */
    index = (const struct cli_names_block *)names->index.base;
    lo    = 0;
    hi    = nblocks(names);
    while (hi - lo > 1) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (index[mid].first_id <= id)
            lo = mid;
        else
            hi = mid;
    }
    block = lo;

    if (block >= names->decoded_cap) {
        uint32_t cap  = nblocks(names) + 64;
        char **newtab = realloc(names->decoded, cap * sizeof(char *));
        if (!newtab)
            goto done;
        memset(newtab + names->decoded_cap, 0, (cap - names->decoded_cap) * sizeof(char *));
        names->decoded     = newtab;
        names->decoded_cap = cap;
    }
    if (!names->decoded[block]) {
        uLongf len = index[block].raw_len;
        char *buf  = malloc(len);
        if (!buf)
            goto done;
        end = block + 1 < nblocks(names) ? index[block + 1].offset : (uint32_t)names->blocks.used;
        if (Z_OK != uncompress((Bytef *)buf, &len, names->blocks.base + index[block].offset, end - index[block].offset)) {
            cli_errmsg("cli_names_get: can't decompress names block %u\n", block);
            free(buf);
            goto done;
        }
        names->decoded[block] = buf;
    }
    name = names->decoded[block];
    for (n = id - index[block].first_id; n; n--)
        name += strlen(name) + 1;

done:
    pthread_mutex_unlock(&names->lock);
    return name;
}

void cli_names_free(struct cli_names *names)
{
    uint32_t i;

    for (i = 0; i < names->decoded_cap; i++)
        free(names->decoded[i]);
    free(names->decoded);
    free(names->open);
    cli_arena_free(&names->blocks);
    cli_arena_free(&names->index);
    pthread_mutex_destroy(&names->lock);
    memset(names, 0, sizeof(*names));
}
