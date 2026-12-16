/*
 *  Signature names, stored compressed.
 *
 *  Millions of signatures each have a name, but a name is only read when its signature matches. The table keeps
 *  names in zlib-compressed blocks of CLI_NAMES_BLOCK names in the order they were added (~6x smaller than plain
 *  strings for the official databases), and a signature refers to its name by a 32-bit id. A name is decompressed
 *  the first time it's needed and stays available, at a stable address, until the table is freed.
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

#ifndef __NAMES_H
#define __NAMES_H

#include <stdint.h>

#include <pthread.h>

#include "clamav.h"
#include "arena.h"

#define CLI_NAMES_BLOCK 256

/* Id of "no name". Real ids start at 1. */
#define CLI_NAME_NONE 0

struct cli_names_block {
    uint32_t offset;   /* in blocks */
    uint32_t first_id; /* of its first name */
    uint32_t raw_len;  /* its length uncompressed */
};

struct cli_names {
    uint32_t count;       /* names added; their ids are 1..count */
    cli_arena_t blocks;   /* compressed blocks, back to back */
    cli_arena_t index;    /* struct cli_names_block per closed block, in id order */
    char *open;           /* the block being filled, names '\0'-terminated */
    size_t open_len, open_cap;
    uint32_t open_first;  /* id of the first name in the open block */
    char **decoded;       /* per closed block: its decompressed names once one was asked for, else NULL */
    uint32_t decoded_cap; /* entries in decoded */
    pthread_mutex_t lock; /* unconditional: the struct must look the same to every file that includes this */
};

cl_error_t cli_names_init(struct cli_names *names);


/**
 * @brief Add a signature name: the database form, normalised like every signature name (a " (Clam)" suffix
 * dropped, ".UNOFFICIAL" appended for unofficial databases).
 *
 * @param[out] id  The name's id.
 */
cl_error_t cli_names_add(struct cli_names *names, const char *virname, unsigned int official, uint32_t *id);

/**
 * @brief Compress what is still open and give back unused space. Called once all signatures are loaded; more
 * can still be added afterwards.
 */
cl_error_t cli_names_seal(struct cli_names *names);

/**
 * @brief The name with this id, or NULL for CLI_NAME_NONE or on failure. The string stays valid until
 * cli_names_free().
 */
const char *cli_names_get(struct cli_names *names, uint32_t id);

void cli_names_free(struct cli_names *names);

#endif
