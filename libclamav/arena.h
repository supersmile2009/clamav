/*
 *  Growable flat storage for large signature tables.
 *
 *  An arena is one contiguous block that only grows by appending. Records in it are addressed by their offset,
 *  never by a pointer, so an arena can be moved when it grows and the data structures built in it carry no
 *  absolute addresses. Pointers into an arena are only valid until the next append.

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

#ifndef __ARENA_H
#define __ARENA_H

#include <stddef.h>
#include <stdint.h>

#include "clamav.h"

typedef struct cli_arena {
    uint8_t *base;
    size_t used;    /* bytes in use, from base */
    size_t cap;  /* bytes available before the next move */
} cli_arena_t;

/* Pointer to the byte at offset off. Valid until the arena grows again. */
#define CLI_ARENA_AT(arena, off) ((void *)((arena)->base + (off)))

/**
 * @brief Make room for at least `extra` more bytes, moving the arena if needed.
 */
cl_error_t cli_arena_reserve(cli_arena_t *arena, size_t extra);

/**
 * @brief Append `len` zeroed bytes, aligned to `align` (a power of two, or 0/1 for none).
 *
 * @param[out] off  The offset of the new bytes.
 * @return A pointer to them, valid until the arena grows again; NULL if out of memory.
 */
void *cli_arena_alloc(cli_arena_t *arena, size_t len, size_t align, size_t *off);

/**
 * @brief Append a copy of `len` bytes, aligned to `align`.
 */
cl_error_t cli_arena_append(cli_arena_t *arena, const void *data, size_t len, size_t align, size_t *off);

/**
 * @brief Give back the space reserved beyond what is used, once nothing more will be appended.
 */
void cli_arena_trim(cli_arena_t *arena);

/**
 * @brief Done with appending: trim.
 */
void cli_arena_seal(cli_arena_t *arena);

/**
 * @brief Drop everything after offset `used`.
 */
void cli_arena_truncate(cli_arena_t *arena, size_t used);

void cli_arena_free(cli_arena_t *arena);

/**
 * @brief The arena's memory is a private mapping of a snapshot file (snapshot.c), which is copied to anonymous
 * memory before it grows. Linux only (the arenas are mappings there).
 */
cl_error_t cli_arena_mark_file(cli_arena_t *arena);

#endif
