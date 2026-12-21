/*
 *  Growable flat storage for large signature tables.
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
#include <pthread.h>

#if defined(__linux__)
#include <sys/mman.h>
/* Large arenas live in their own mapping: mremap grows them without copying, and pages that were never
 * written are never backed by memory. */
#define ARENA_USE_MMAP 1
#endif

#include "arena.h"
#include "others.h"

#define ARENA_MIN_CAP ((size_t)64 * 1024)
#define ARENA_PAGE ((size_t)4096)

static size_t page_round(size_t n)
{
    return (n + ARENA_PAGE - 1) & ~(ARENA_PAGE - 1);
}

/* Arenas that are a private mapping of a snapshot file (snapshot.c). Growing one must not mremap the file
 * mapping (pages past the end of the file would fault), so it moves to anonymous memory first. They're few
 * (tens per engine), and only looked up when an arena grows or is freed. */
static void **file_bases;
static size_t file_bases_n, file_bases_cap;
static pthread_mutex_t file_bases_lock = PTHREAD_MUTEX_INITIALIZER;

cl_error_t cli_arena_mark_file(cli_arena_t *arena)
{
    cl_error_t ret = CL_SUCCESS;

    pthread_mutex_lock(&file_bases_lock);
    if (file_bases_n == file_bases_cap) {
        size_t cap  = file_bases_cap ? file_bases_cap * 2 : 64;
        void **grow = realloc(file_bases, cap * sizeof(*file_bases));
        if (!grow)
            ret = CL_EMEM;
        else {
            file_bases     = grow;
            file_bases_cap = cap;
        }
    }
    if (ret == CL_SUCCESS)
        file_bases[file_bases_n++] = arena->base;
    pthread_mutex_unlock(&file_bases_lock);
    return ret;
}

/* whether the arena at base is a file mapping; forgets it */
static int arena_take_file(const void *base)
{
    size_t i;
    int found = 0;

    if (!base)
        return 0;
    pthread_mutex_lock(&file_bases_lock);
    for (i = 0; i < file_bases_n; i++)
        if (file_bases[i] == base) {
            file_bases[i] = file_bases[--file_bases_n];
            found         = 1;
            break;
        }
    pthread_mutex_unlock(&file_bases_lock);
    return found;
}

static cl_error_t arena_resize(cli_arena_t *arena, size_t newcap)
{
    uint8_t *base;

    newcap = page_round(newcap);
#ifdef ARENA_USE_MMAP
    if (arena->base && arena_take_file(arena->base)) {
        base = mmap(NULL, newcap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) {
            cli_errmsg("cli_arena: can't map %zu bytes\n", newcap);
            return CL_EMEM;
        }
        memcpy(base, arena->base, arena->used < newcap ? arena->used : newcap);
        munmap(arena->base, arena->cap);
    } else if (!arena->base)
        base = mmap(NULL, newcap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    else
        base = mremap(arena->base, arena->cap, newcap, MREMAP_MAYMOVE);
    if (base == MAP_FAILED) {
        cli_errmsg("cli_arena: can't map %zu bytes\n", newcap);
        return CL_EMEM;
    }
#else
    base = realloc(arena->base, newcap);
    if (!base) {
        cli_errmsg("cli_arena: can't allocate %zu bytes\n", newcap);
        return CL_EMEM;
    }
    if (newcap > arena->cap)
        memset(base + arena->cap, 0, newcap - arena->cap);
#endif
    arena->base = base;
    arena->cap  = newcap;
    return CL_SUCCESS;
}

cl_error_t cli_arena_reserve(cli_arena_t *arena, size_t extra)
{
    size_t need = arena->used + extra, newcap;

    if (need < arena->used) /* overflow */
        return CL_EMEM;
    if (need <= arena->cap)
        return CL_SUCCESS;
    newcap = arena->cap + arena->cap / 2;
    if (newcap < need)
        newcap = need;
    if (newcap < ARENA_MIN_CAP)
        newcap = ARENA_MIN_CAP;
    return arena_resize(arena, newcap);
}

void *cli_arena_alloc(cli_arena_t *arena, size_t len, size_t align, size_t *off)
{
    size_t start = arena->used;

    if (align > 1)
        start = (start + align - 1) & ~(align - 1);
    if (CL_SUCCESS != cli_arena_reserve(arena, start - arena->used + len))
        return NULL;
    /* fresh space is zero (new mappings are zero, and truncate clears what it drops) */
    arena->used = start + len;
    if (off)
        *off = start;
    return arena->base + start;
}

cl_error_t cli_arena_append(cli_arena_t *arena, const void *data, size_t len, size_t align, size_t *off)
{
    size_t o;
    void *dst = cli_arena_alloc(arena, len, align, &o);

    if (!dst)
        return CL_EMEM;
    if (len)
        memcpy(arena->base + o, data, len);
    if (off)
        *off = o;
    return CL_SUCCESS;
}

void cli_arena_trim(cli_arena_t *arena)
{
    if (!arena->base)
        return;
    if (!arena->used) {
        cli_arena_free(arena);
        return;
    }
    if (page_round(arena->used) < arena->cap)
        (void)arena_resize(arena, arena->used); /* on failure it stays as it is, which is fine */
}

void cli_arena_seal(cli_arena_t *arena)
{
    cli_arena_trim(arena);
}

void cli_arena_truncate(cli_arena_t *arena, size_t used)
{
    if (used >= arena->used)
        return;
    memset(arena->base + used, 0, arena->used - used);
    arena->used = used;
}

void cli_arena_free(cli_arena_t *arena)
{
    if (arena->base) {
        (void)arena_take_file(arena->base);
#ifdef ARENA_USE_MMAP
        munmap(arena->base, arena->cap);
#else
        free(arena->base);
#endif
    }
    arena->base = NULL;
    arena->used = 0;
    arena->cap  = 0;
}
