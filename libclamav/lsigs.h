/*
 *  Logical signatures of a matcher root, stored compactly.
 *
 *  A logical signature is a record of a few ids: its logical expression and its target description block (TDB)
 *  are stored once however many signatures share them (in the official databases a handful of expressions and
 *  TDBs serve ~300k signatures), and its name is in the engine's names table. Everything is in arenas and
 *  refers to other records by offset. cli_lsig_get() gives the familiar struct cli_ac_lsig view of one.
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

#ifndef __LSIGS_H
#define __LSIGS_H

#include <stdint.h>

#include "clamav.h"
#include "arena.h"

struct cli_matcher;
struct cli_ac_lsig;
struct cli_lsig_dedup;

struct cli_lsig_rec {
    uint32_t logic;  /* offset of the expression in strings; for YARA rules, the index in code */
    uint32_t name;   /* in the names table */
    uint32_t tdb;    /* offset of its packed TDB in tdbs */
    uint32_t bc_idx; /* 0: no bytecode */
    uint8_t type;    /* lsig_type_t */
    uint8_t flag;
    uint16_t pad;
};

struct cli_lsig_store {
    cli_arena_t recs;    /* struct cli_lsig_rec, by lsig id */
    cli_arena_t strings; /* expressions, '\0'-terminated, each once */
    cli_arena_t tdbs;    /* packed TDBs (lsigs.c), each once */
    void **code;         /* YARA rule code, by the index in the record */
    uint32_t ncode;
    struct cli_lsig_dedup *dedup; /* while loading */
};

/**
 * @brief Add a logical signature with the next id (root->ac_lsigs, which the caller increments).
 *
 * The fields of lsig are copied: type, flag, bc_idx, u.logic (CLI_LSIG_NORMAL) or u.code_start (YARA), and tdb,
 * which keeps belonging to the caller. The name is added to root->names (normalised, see cli_names_add).
 */
cl_error_t cli_lsig_add(struct cli_matcher *root, const struct cli_ac_lsig *lsig, const char *virname, unsigned int official);

/**
 * @brief The logical signature with this id. The view's pointers are valid until more signatures are added to the
 * root (and its strings until the names table is freed).
 */
void cli_lsig_get(const struct cli_matcher *root, uint32_t id, struct cli_ac_lsig *lsig);

/**
 * @brief The lsig_type_t of a logical signature, without building the view.
 */
uint8_t cli_lsig_type(const struct cli_matcher *root, uint32_t id);

/**
 * @brief Drop what was only needed while loading, once the root is compiled.
 */
void cli_lsig_seal(struct cli_matcher *root);

void cli_lsig_free(struct cli_matcher *root);

#endif
