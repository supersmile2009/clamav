/*
 *  Unit tests for precompiled databases (snapshots of the compiled engine, libclamav/snapshot.c).
 *
 *  A small database directory with every kind of state a snapshot keeps or rebuilds (hashes, Boyer-Moore and
 *  Aho-Corasick patterns in the generic and the PE matcher, PCRE logical signatures, an ignore list, an allow
 *  list, PUA signatures, phishing lists, bytecode) is loaded normally and from its snapshot, in both modes, with
 *  the PE signatures always loaded and on demand; every scan must report the same.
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
#include <check.h>

#include "checks.h"

#if defined(__linux__)

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <dirent.h>
#include <utime.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include <openssl/evp.h>

#include "platform.h"
#include "clamav.h"
#include "others.h"

#ifndef SRCDIR
#define SRCDIR " should be defined by CMake "
#endif
#ifndef OBJDIR
#define OBJDIR " should be defined by CMake "
#endif

#define SCANFILES OBJDIR PATHSEP "input" PATHSEP "clamav_hdb_scanfiles"
#define DBOPTS (CL_DB_STDOPT | CL_DB_BYTECODE_UNSIGNED)

static char *tmp;   /* the test's directory */
static char dbdir[1024], pcdir[1024], snapfile[1024];

static void write_file(const char *dir, const char *name, const char *text)
{
    char path[1100];
    FILE *f;
    snprintf(path, sizeof(path), "%s" PATHSEP "%s", dir, name);
    f = fopen(path, "wb");
    ck_assert_msg(f != NULL, "can't create %s", path);
    ck_assert(fputs(text, f) >= 0);
    fclose(f);
}

static void copy_file(const char *src, const char *dir, const char *name)
{
    char path[1100], buf[65536];
    FILE *in = fopen(src, "rb"), *out;
    size_t n;
    snprintf(path, sizeof(path), "%s" PATHSEP "%s", dir, name);
    ck_assert_msg(in != NULL, "can't open %s", src);
    out = fopen(path, "wb");
    ck_assert_msg(out != NULL, "can't create %s", path);
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
        ck_assert(fwrite(buf, 1, n, out) == n);
    fclose(in);
    fclose(out);
}

static void file_md5(const char *path, char *hex, long *size)
{
    unsigned char buf[65536], md[EVP_MAX_MD_SIZE];
    unsigned int len = 0, i;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    FILE *f         = fopen(path, "rb");
    size_t n;

    ck_assert(ctx && f);
    *size = 0;
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        EVP_DigestUpdate(ctx, buf, n);
        *size += (long)n;
    }
    EVP_DigestFinal_ex(ctx, md, &len);
    for (i = 0; i < len; i++)
        sprintf(hex + 2 * i, "%02x", md[i]);
    EVP_MD_CTX_free(ctx);
    fclose(f);
}

static void setup(void)
{
    char md5[64], line[256];
    long size;

    ck_assert_msg(cl_init(CL_INIT_DEFAULT) == CL_SUCCESS, "cl_init");
    tmp = cli_gentemp(NULL);
    ck_assert_msg(tmp && !mkdir(tmp, 0700), "can't create the test directory");
    snprintf(dbdir, sizeof(dbdir), "%s" PATHSEP "db", tmp);
    snprintf(pcdir, sizeof(pcdir), "%s" PATHSEP "db" PATHSEP "precompiled", tmp);
    snprintf(snapfile, sizeof(snapfile), "%s" PATHSEP "engine.snapshot", pcdir);
    ck_assert(!mkdir(dbdir, 0700));

    copy_file(OBJDIR PATHSEP "input" PATHSEP "clamav.hdb", dbdir, "test.hdb");
    write_file(dbdir, "test.ndb",
               "Snap.Test.Generic.BM:0:*:5b434c414d41565d\n"
               "Snap.Test.PE.BM:1:*:434c414d657373616765426f7841\n"
               "Snap.Test.PE.AC:1:*:4b45524e454c3332??444c4c\n"
               "Snap.Test.PE.Offset:1:0:4d5a50\n"
               "Snap.Test.Ignored:0:*:4578697450726f63657373\n"
               "Snap.Test.String:0:*:434c414d41562d544553542d535452494e472d4e4f542d4549434152\n");
    write_file(dbdir, "test.ndu", "PUA.Win.Tool.SnapTest:1:*:5553455233322e444c4c\n");
    write_file(dbdir, "test.ldb",
               "Snap.Test.LDB.PCRE.Generic;Engine:81-255,Target:0;0&1;4b45524e454c3332;0/exit(process|thread)/i\n"
               "Snap.Test.LDB.PCRE.PE;Engine:81-255,Target:1;0&1;5553455233322e444c4c;0/CLAM[a-z]+Box/\n"
               "Snap.Test.LDB.Plain.PE;Engine:81-255,Target:1;0&1&2;4d5a;5045;3f3f3f3f\n");
    write_file(dbdir, "test.ign2", "Snap.Test.Ignored\n");
    /* clam.7z is clean, by the allow list */
    file_md5(SCANFILES PATHSEP "clam.7z", md5, &size);
    snprintf(line, sizeof(line), "%s:%ld:clam.7z\n", md5, size);
    write_file(dbdir, "test.fp", line);
    copy_file(SRCDIR PATHSEP "input" PATHSEP "other_sigs" PATHSEP "daily.pdb", dbdir, "test.pdb");
    copy_file(SRCDIR PATHSEP "input" PATHSEP "bytecode_sigs" PATHSEP "Clamav-Unit-Test-Signature.cbc", dbdir, "unit.cbc");
    copy_file(SRCDIR PATHSEP "input" PATHSEP "bytecode_sigs" PATHSEP "lsig.cbc", dbdir, "lsig.cbc");
}

static void teardown(void)
{
    cli_rmdirs(tmp);
    free(tmp);
    tmp = NULL;
}

struct results {
    char *text;
    size_t len, cap;
    const char *file;
};

static void add(struct results *r, const char *s)
{
    size_t n = strlen(s);
    if (r->len + n + 1 > r->cap) {
        r->cap  = (r->len + n + 1) * 2;
        r->text = realloc(r->text, r->cap);
        ck_assert(r->text != NULL);
    }
    memcpy(r->text + r->len, s, n + 1);
    r->len += n;
}

static void found_cb(int fd, const char *virname, void *context)
{
    struct results *r = context;
    UNUSEDPARAM(fd);
    add(r, r->file);
    add(r, ": ");
    add(r, virname);
    add(r, "\n");
}

static void scan_one(struct cl_engine *engine, const char *path, const char *shown, struct results *r)
{
    struct cl_scan_options options;
    const char *virname = NULL;
    unsigned long scanned = 0;
    cl_error_t ret;
    char line[1200];

    memset(&options, 0, sizeof(options));
    options.parse     = ~0;
    options.general   = CL_SCAN_GENERAL_ALLMATCHES | CL_SCAN_GENERAL_HEURISTICS;
    options.heuristic = CL_SCAN_HEURISTIC_PHISHING_SSL_MISMATCH | CL_SCAN_HEURISTIC_PHISHING_CLOAK;
    options.mail      = ~0;
    r->file           = shown;
    ret               = cl_scanfile_callback(path, &virname, &scanned, engine, &options, r);
    snprintf(line, sizeof(line), "%s: %s\n", shown, ret == CL_VIRUS ? "(found)" : cl_strerror(ret));
    add(r, line);
}

static void scan_dir(struct cl_engine *engine, const char *dir, struct results *r)
{
    struct dirent **list;
    int n = scandir(dir, &list, NULL, alphasort), i;
    ck_assert_msg(n > 0, "can't list %s", dir);
    for (i = 0; i < n; i++) {
        char path[1200];
        struct stat sb;
        snprintf(path, sizeof(path), "%s" PATHSEP "%s", dir, list[i]->d_name);
        if (list[i]->d_name[0] != '.' && !stat(path, &sb) && S_ISREG(sb.st_mode))
            scan_one(engine, path, list[i]->d_name, r);
        free(list[i]);
    }
    free(list);
}

static int cmp_line(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* sort the lines: the tests compare what was detected, not in which order it was reported */
static char *sort_lines(char *text)
{
    size_t n = 0, i, len = strlen(text);
    char **lines = malloc((len + 1) * sizeof(char *)), *sorted = malloc(len + 1), *l;

    ck_assert(lines != NULL && sorted != NULL);
    for (l = strtok(text, "\n"); l; l = strtok(NULL, "\n"))
        lines[n++] = l;
    qsort(lines, n, sizeof(char *), cmp_line);
    for (i = 0, sorted[0] = 0, len = 0; i < n; i++)
        len += (size_t)sprintf(sorted + len, "%s\n", lines[i]);
    free(lines);
    free(text);
    return sorted;
}

/* everything the tests scan */
static char *scan_all(struct cl_engine *engine)
{
    struct results r = {NULL, 0, 0, NULL};
    add(&r, "");
    scan_dir(engine, SCANFILES, &r);
    scan_dir(engine, SRCDIR PATHSEP "input" PATHSEP "other_scanfiles", &r);
    scan_one(engine, SRCDIR PATHSEP "input" PATHSEP "bytecode_scanfiles" PATHSEP "apitestfile", "apitestfile", &r);
    return sort_lines(r.text);
}

/* an engine with these databases: from the snapshot if kind is CL_PRECOMPILED_SNAPSHOT and it's usable */
static struct cl_engine *load(unsigned int kind, unsigned int mode, unsigned int pe_idle, unsigned int dboptions)
{
    struct cl_engine *engine = cl_engine_new();
    unsigned int sigs        = 0;

    ck_assert(engine != NULL);
    cl_engine_set_clcb_virus_found(engine, found_cb);
    if (pe_idle)
        ck_assert(cl_engine_set_num(engine, CL_ENGINE_PE_SIGS_IDLE, pe_idle) == CL_SUCCESS);
    ck_assert(cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED, kind) == CL_SUCCESS);
    ck_assert(cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED_MODE, mode) == CL_SUCCESS);
    ck_assert_msg(cl_load(dbdir, engine, &sigs, dboptions) == CL_SUCCESS, "cl_load");
    ck_assert_msg(cl_engine_compile(engine) == CL_SUCCESS, "cl_engine_compile");
    return engine;
}

static int loaded_snapshot(struct cl_engine *engine)
{
    return cl_engine_get_num(engine, CL_ENGINE_PRECOMPILED_LOADED, NULL) == CL_PRECOMPILED_SNAPSHOT;
}

/* make the snapshot stale: the next build writes it again (it does nothing for a current one) */
static void touch_db(void)
{
    static int n;
    char path[1100];
    struct stat sb;
    struct utimbuf ut;

    snprintf(path, sizeof(path), "%s" PATHSEP "test.ndb", dbdir);
    ck_assert(!stat(path, &sb));
    ut.actime  = sb.st_atime;
    ut.modtime = sb.st_mtime + ++n;
    ck_assert(!utime(path, &ut));
}

static void build(unsigned int dboptions)
{
    ck_assert_msg(cl_precompiled_build(NULL, dbdir, dboptions, CL_PRECOMPILED_SNAPSHOT, NULL) == CL_SUCCESS, "cl_precompiled_build");
    ck_assert_msg(access(snapfile, R_OK) == 0, "no %s", snapfile);
}

/* the scans of a normal load, and checks that they found something of each kind */
static char *reference2(unsigned int dboptions, char **second)
{
    struct cl_engine *engine = load(CL_PRECOMPILED_NO, 0, 0, dboptions);
    char *ref                = scan_all(engine);
    static const char *expect[] = {"ClamAV-Test-File", "Snap.Test.Generic.BM", "Snap.Test.PE.BM", "Snap.Test.PE.AC", "Snap.Test.PE.Offset",
                                   "Snap.Test.LDB.PCRE.Generic", "Snap.Test.LDB.PCRE.PE", "Snap.Test.LDB.Plain.PE", NULL};
    const char **e;

    ck_assert(!loaded_snapshot(engine));
    if (second)
        *second = scan_all(engine);
    cl_engine_free(engine);
    for (e = expect; *e; e++)
        ck_assert_msg(strstr(ref, *e) != NULL, "the normal load found no %s", *e);
    ck_assert_msg(!strstr(ref, "Snap.Test.Ignored"), "the ignore list doesn't work");
    ck_assert_msg(!strstr(ref, "clam.7z: ClamAV"), "the allow list doesn't work");
    ck_assert_msg((dboptions & CL_DB_PUA) ? !!strstr(ref, "PUA.Win.Tool.SnapTest") : !strstr(ref, "PUA.Win.Tool.SnapTest"), "PUA signatures");
    return ref;
}

static char *reference(unsigned int dboptions)
{
    return reference2(dboptions, NULL);
}

static void assert_same(const char *ref, const char *got, const char *what)
{
    if (strcmp(ref, got)) {
        fprintf(stderr, "%s: expected\n%s\ngot\n%s\n", what, ref, got);
        ck_abort_msg("%s: the scans differ from a normal load (see the test's stderr log)", what);
    }
}

/* _i: bit 0 = read mode, bit 1 = PE signatures on demand, bit 2 = PUA signatures */
START_TEST(test_precompiled_same_results)
{
    unsigned int mode = (_i & 1) ? CL_PRECOMPILED_MODE_READ : CL_PRECOMPILED_MODE_MMAP;
    unsigned int idle = (_i & 2) ? 3600 : 0;
    unsigned int opts = DBOPTS | ((_i & 4) ? CL_DB_PUA : 0);
    char *second, *ref = reference2(opts, &second), *got;
    struct cl_engine *engine;

    build(opts);
    engine = load(CL_PRECOMPILED_SNAPSHOT, mode, idle, opts);
    ck_assert_msg(loaded_snapshot(engine), "the snapshot wasn't used");
    got = scan_all(engine);
    assert_same(ref, got, "snapshot");
    /* the same engine again (the scan cache and what the first scans loaded are in play now) */
    free(got);
    got = scan_all(engine);
    assert_same(second, got, "snapshot, second scan");
    cl_engine_free(engine);
    free(ref);
    free(second);
    free(got);
}
END_TEST

static void expect_fallback(const char *what, unsigned int dboptions, const char *ref)
{
    struct cl_engine *engine = load(CL_PRECOMPILED_SNAPSHOT, CL_PRECOMPILED_MODE_MMAP, 0, dboptions);
    char *got;
    ck_assert_msg(!loaded_snapshot(engine), "%s: the snapshot was used", what);
    got = scan_all(engine);
    assert_same(ref, got, what);
    free(got);
    cl_engine_free(engine);
}

START_TEST(test_precompiled_stale)
{
    char *ref = reference(DBOPTS), *ref_pua = reference(DBOPTS | CL_DB_PUA), path[1100];
    struct stat sb;
    struct utimbuf ut;

    build(DBOPTS);
    /* other load options */
    expect_fallback("other load options", DBOPTS | CL_DB_PUA, ref_pua);
    /* a database file changed (its modification time) */
    snprintf(path, sizeof(path), "%s" PATHSEP "test.ndb", dbdir);
    ck_assert(!stat(path, &sb));
    ut.actime  = sb.st_atime;
    ut.modtime = sb.st_mtime + 10;
    ck_assert(!utime(path, &ut));
    expect_fallback("changed database", DBOPTS, ref);
    /* a database file more */
    build(DBOPTS);
    write_file(dbdir, "more.hdb", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1:Snap.Test.More\n");
    free(ref);
    ref = reference(DBOPTS);
    expect_fallback("added database", DBOPTS, ref);
    /* no snapshot at all */
    ck_assert(!unlink(snapfile));
    expect_fallback("missing snapshot", DBOPTS, ref);
    free(ref);
    free(ref_pua);
}
END_TEST

static void damage(off_t off, int truncate_it)
{
    int fd = open(snapfile, O_RDWR);
    struct stat sb;
    unsigned char c;

    ck_assert(fd >= 0 && !fstat(fd, &sb));
    if (truncate_it) {
        ck_assert(!ftruncate(fd, sb.st_size / 2));
    } else {
        if (off < 0)
            off += sb.st_size;
        ck_assert(pread(fd, &c, 1, off) == 1);
        c ^= 0x55;
        ck_assert(pwrite(fd, &c, 1, off) == 1);
    }
    close(fd);
}

START_TEST(test_precompiled_corrupt)
{
    char *ref = reference(DBOPTS);

    build(DBOPTS);
    damage(0, 0); /* magic */
    expect_fallback("damaged magic", DBOPTS, ref);
    build(DBOPTS);
    damage(20, 0); /* header field */
    expect_fallback("damaged header", DBOPTS, ref);
    build(DBOPTS);
    damage(-1, 0); /* the PE section's metadata, at the end */
    expect_fallback("damaged PE metadata", DBOPTS, ref);
    build(DBOPTS);
    damage(0, 1); /* half of it */
    expect_fallback("truncated", DBOPTS, ref);
    build(DBOPTS);
    write_file(pcdir, "engine.snapshot", "not a snapshot\n");
    expect_fallback("not a snapshot", DBOPTS, ref);
    free(ref);
}
END_TEST

/* damage bytes all over the metadata (the key, the base and the PE section's metadata, after the tables) */
START_TEST(test_precompiled_corrupt_metadata)
{
    struct cl_engine *engine;
    struct stat sb;
    off_t off, step;
    uint64_t key_off = 0;
    unsigned int sigs;
    int used = 0, fell_back = 0, fd;

    build(DBOPTS);
    ck_assert(!stat(snapfile, &sb));
    /* the header: magic[8], format, header size (uint32), file size, key offset (uint64) */
    fd = open(snapfile, O_RDONLY);
    ck_assert(fd >= 0 && pread(fd, &key_off, 8, 24) == 8);
    close(fd);
    ck_assert_msg(key_off >= 4096 && key_off < (uint64_t)sb.st_size, "key offset %llu", (unsigned long long)key_off);
    step = (sb.st_size - (off_t)key_off) / 64;
    if (step < 1)
        step = 1;
    for (off = (off_t)key_off; off < sb.st_size; off += step) {
        damage(off, 0);
        engine = cl_engine_new();
        ck_assert(engine != NULL);
        ck_assert(cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED, CL_PRECOMPILED_SNAPSHOT) == CL_SUCCESS);
        sigs = 0;
        ck_assert(cl_load(dbdir, engine, &sigs, DBOPTS) == CL_SUCCESS);
        ck_assert(cl_engine_compile(engine) == CL_SUCCESS);
        if (loaded_snapshot(engine))
            used++;
        else
            fell_back++;
        cl_engine_free(engine);
        damage(off, 0); /* undo */
    }
    /* metadata is checksummed: every damaged byte past the tables falls back */
    ck_assert_msg(fell_back > 0 && used == 0, "used %d damaged snapshots, fell back %d times", used, fell_back);
}
END_TEST

START_TEST(test_precompiled_pe_reload)
{
    unsigned int mode = _i ? CL_PRECOMPILED_MODE_READ : CL_PRECOMPILED_MODE_MMAP;
    struct cl_engine *engine;
    struct results r = {NULL, 0, 0, NULL};
    char *first;
    int i;

    build(DBOPTS);
    engine = load(CL_PRECOMPILED_SNAPSHOT, mode, 1, DBOPTS);
    ck_assert(loaded_snapshot(engine));
    ck_assert_msg(engine->root[1] == NULL, "the PE signatures are loaded before a PE file");
    add(&r, "");
    scan_one(engine, SCANFILES PATHSEP "clam.exe", "clam.exe", &r);
    ck_assert_msg(engine->root[1] != NULL, "the PE signatures weren't loaded");
    ck_assert_msg(strstr(r.text, "Snap.Test.PE.BM") && strstr(r.text, "Snap.Test.LDB.PCRE.PE"), "%s", r.text);
    first = strdup(r.text);
    for (i = 0; i < 3; i++) {
        sleep(2);
        ck_assert_msg(cl_engine_release_idle(engine) == CL_SUCCESS, "the PE signatures weren't freed");
        ck_assert(engine->root[1] == NULL);
        r.len = 0;
        add(&r, "");
        scan_one(engine, SCANFILES PATHSEP "clam.exe", "clam.exe", &r);
        ck_assert(engine->root[1] != NULL);
        assert_same(first, r.text, "after reloading the PE signatures");
    }
    cl_engine_free(engine);
    free(first);
    free(r.text);
}
END_TEST

/* the PE section can't be loaded when a PE file needs it (damaged after the start): the scan fails, never clean,
 * and the next scan tries again */
START_TEST(test_precompiled_pe_load_failure)
{
    unsigned int mode = _i ? CL_PRECOMPILED_MODE_READ : CL_PRECOMPILED_MODE_MMAP;
    struct cl_scan_options options;
    struct cl_engine *engine;
    const char *virname;
    cl_error_t ret;
    int round;

    DIR *dd;
    struct dirent *de;

    /* only a PE signature: anything else would detect the test files without the PE section */
    dd = opendir(dbdir);
    ck_assert(dd != NULL);
    while ((de = readdir(dd))) {
        char path[1100];
        snprintf(path, sizeof(path), "%s" PATHSEP "%s", dbdir, de->d_name);
        if (de->d_name[0] != '.' && strcmp(de->d_name, "precompiled"))
            ck_assert(!unlink(path));
    }
    closedir(dd);
    write_file(dbdir, "test.ndb", "Snap.Test.PE.Only:1:*:434c414d657373616765426f7841\n");
    build(DBOPTS);
    engine = load(CL_PRECOMPILED_SNAPSHOT, mode, 3600, DBOPTS);
    ck_assert(loaded_snapshot(engine));
    cl_engine_set_clcb_virus_found(engine, NULL); /* cl_scanfile() has no context for it */
    damage(-1, 0); /* the PE section's metadata, read when it's loaded */
    for (round = 0; round < 3; round++) {
        memset(&options, 0, sizeof(options));
        options.parse   = ~0;
        options.general = round == 1 ? CL_SCAN_GENERAL_ALLMATCHES : 0;
        virname         = NULL;
        ret             = cl_scanfile(round == 2 ? SCANFILES PATHSEP "clam.zip" : SCANFILES PATHSEP "clam.exe", &virname, NULL, engine, &options);
        ck_assert_msg(ret != CL_CLEAN && ret != CL_VIRUS, "round %d: the scan returned %s although the PE signatures couldn't be loaded", round, cl_strerror(ret));
    }
    damage(-1, 0); /* undone */
    memset(&options, 0, sizeof(options));
    options.parse = ~0;
    ret           = cl_scanfile(SCANFILES PATHSEP "clam.exe", &virname, NULL, engine, &options);
    ck_assert_msg(ret == CL_VIRUS, "after the snapshot was repaired: %s", cl_strerror(ret));
    cl_engine_free(engine);
}
END_TEST

/* a build in a child process; with a file size limit if limit */
static int build_in_child(rlim_t limit)
{
    struct rlimit rl;
    pid_t pid = fork();
    int status;

    ck_assert(pid >= 0);
    if (!pid) {
        if (limit) {
            /* the log (stderr) is a file past the limit already */
            int null = open("/dev/null", O_WRONLY);
            if (null < 0 || dup2(null, 2) < 0)
                _exit(3);
            signal(SIGXFSZ, SIG_IGN);
            rl.rlim_cur = rl.rlim_max = limit;
            if (setrlimit(RLIMIT_FSIZE, &rl))
                _exit(3);
        }
        _exit(cl_precompiled_build(NULL, dbdir, DBOPTS, CL_PRECOMPILED_SNAPSHOT, NULL) == CL_SUCCESS ? 0 : 1);
    }
    ck_assert(waitpid(pid, &status, 0) == pid);
    ck_assert_msg(WIFEXITED(status), "the build crashed (status %d)", status);
    return WEXITSTATUS(status);
}

/* a build that can't write (out of space, here a file size limit) leaves the old snapshot as it was */
START_TEST(test_precompiled_write_failure)
{
    struct stat before, after;
    struct cl_engine *engine;
    DIR *dd;
    struct dirent *de;
    unsigned int sigs = 0;

    /* in child processes: the limit would also stop the test framework's own files, and they start clean */
    ck_assert_msg(build_in_child(0) == 0, "the first build failed");
    ck_assert(!stat(snapfile, &before));
    ck_assert_msg(build_in_child(64 * 1024) == 0, "a build of a current snapshot didn't leave it as it is");
    touch_db();
    ck_assert_msg(build_in_child(64 * 1024) == 1, "the limited build didn't fail");
    ck_assert(!stat(snapfile, &after));
    ck_assert_msg(before.st_ino == after.st_ino && before.st_size == after.st_size && before.st_mtime == after.st_mtime, "the old snapshot changed");
    dd = opendir(pcdir);
    ck_assert(dd != NULL);
    while ((de = readdir(dd)))
        ck_assert_msg(strncmp(de->d_name, ".engine.snapshot.", 17), "temporary file %s left", de->d_name);
    closedir(dd);
    /* CL_ENGINE_PRECOMPILED_BUILD: cl_load() replaces the stale one and loads from it */
    engine = cl_engine_new();
    ck_assert(engine != NULL);
    ck_assert(cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED, CL_PRECOMPILED_SNAPSHOT) == CL_SUCCESS);
    ck_assert(cl_load(dbdir, engine, &sigs, DBOPTS) == CL_SUCCESS);
    ck_assert_msg(!loaded_snapshot(engine), "a stale snapshot was used");
    cl_engine_free(engine);
    engine = cl_engine_new();
    ck_assert(engine != NULL);
    ck_assert(cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED, CL_PRECOMPILED_SNAPSHOT) == CL_SUCCESS);
    ck_assert(cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED_BUILD, 1) == CL_SUCCESS);
    ck_assert(cl_load(dbdir, engine, &sigs, DBOPTS) == CL_SUCCESS);
    ck_assert_msg(loaded_snapshot(engine), "the snapshot wasn't built and used");
    cl_engine_free(engine);
}
END_TEST

/* replacing the snapshot doesn't disturb an engine that mapped the old one */
START_TEST(test_precompiled_replace_while_mapped)
{
    char *ref = reference(DBOPTS), *got;
    struct cl_engine *engine;
    struct stat before, after;

    build(DBOPTS);
    engine = load(CL_PRECOMPILED_SNAPSHOT, CL_PRECOMPILED_MODE_MMAP, 3600, DBOPTS);
    ck_assert(loaded_snapshot(engine));
    ck_assert(!stat(snapfile, &before));
    touch_db();
    build(DBOPTS);
    ck_assert(!stat(snapfile, &after));
    ck_assert_msg(before.st_ino != after.st_ino, "the snapshot wasn't replaced");
    got = scan_all(engine);
    assert_same(ref, got, "after the snapshot was replaced");
    cl_engine_free(engine);
    free(ref);
    free(got);
}
END_TEST

/* the same databases give the same file, byte for byte: built here and in another process */
START_TEST(test_precompiled_reproducible)
{
    char other[1100], path[1200];
    FILE *a, *b;
    pid_t pid;
    int status, ca, cb;
    long off = 0;

    snprintf(other, sizeof(other), "%s" PATHSEP "other", tmp);
    build(DBOPTS);
    pid = fork();
    ck_assert(pid >= 0);
    if (!pid)
        _exit(cl_precompiled_build(NULL, dbdir, DBOPTS, CL_PRECOMPILED_SNAPSHOT, other) == CL_SUCCESS ? 0 : 1);
    ck_assert(waitpid(pid, &status, 0) == pid);
    ck_assert_msg(WIFEXITED(status) && !WEXITSTATUS(status), "the second build failed");
    snprintf(path, sizeof(path), "%s" PATHSEP "engine.snapshot", other);
    a = fopen(snapfile, "rb");
    b = fopen(path, "rb");
    ck_assert(a && b);
    do {
        ca = getc(a);
        cb = getc(b);
        ck_assert_msg(ca == cb, "the builds differ at byte %ld", off);
        off++;
    } while (ca != EOF);
    fclose(a);
    fclose(b);
}
END_TEST

/* the signature count is the one of a normal load with the PE signatures, also when they're loaded on demand */
START_TEST(test_precompiled_signature_count)
{
    struct cl_engine *engine;
    unsigned int normal = 0, sigs, idle;

    write_file(dbdir, "test.mdb", "4096:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:Snap.Test.Section\n544:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:Snap.Test.Section2\n");
    engine = cl_engine_new();
    ck_assert(engine != NULL);
    ck_assert(cl_load(dbdir, engine, &normal, DBOPTS) == CL_SUCCESS);
    cl_engine_free(engine);
    build(DBOPTS);
    for (idle = 0; idle < 2; idle++) {
        engine = cl_engine_new();
        ck_assert(engine != NULL);
        if (idle)
            ck_assert(cl_engine_set_num(engine, CL_ENGINE_PE_SIGS_IDLE, 3600) == CL_SUCCESS);
        ck_assert(cl_engine_set_num(engine, CL_ENGINE_PRECOMPILED, CL_PRECOMPILED_SNAPSHOT) == CL_SUCCESS);
        sigs = 0;
        ck_assert(cl_load(dbdir, engine, &sigs, DBOPTS) == CL_SUCCESS);
        ck_assert(cl_engine_compile(engine) == CL_SUCCESS);
        ck_assert(loaded_snapshot(engine));
        ck_assert_msg(sigs == normal, "%s: %u signatures, a normal load %u", idle ? "PE on demand" : "PE at start", sigs, normal);
        cl_engine_free(engine);
    }
}
END_TEST

Suite *test_precompiled_suite(void)
{
    Suite *s    = suite_create("precompiled");
    TCase *tc   = tcase_create("snapshot");
    suite_add_tcase(s, tc);
    tcase_add_checked_fixture(tc, setup, teardown);
    tcase_set_timeout(tc, 300);
    tcase_add_loop_test(tc, test_precompiled_same_results, 0, 8);
    tcase_add_test(tc, test_precompiled_stale);
    tcase_add_test(tc, test_precompiled_corrupt);
    tcase_add_test(tc, test_precompiled_corrupt_metadata);
    tcase_add_loop_test(tc, test_precompiled_pe_reload, 0, 2);
    tcase_add_loop_test(tc, test_precompiled_pe_load_failure, 0, 2);
    tcase_add_test(tc, test_precompiled_write_failure);
    tcase_add_test(tc, test_precompiled_reproducible);
    tcase_add_test(tc, test_precompiled_signature_count);
    tcase_add_test(tc, test_precompiled_replace_while_mapped);
    return s;
}

#else /* precompiled databases are Linux only */

Suite *test_precompiled_suite(void)
{
    return suite_create("precompiled");
}

#endif
