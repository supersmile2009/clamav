#define _GNU_SOURCE
/*
 *  Glue between libclamav and the compiled-image engine (libclamav_rust/src/cse): PrecompiledDatabase compiled.
 *
 *  The database directory is compiled once (cl_precompiled_build(CL_PRECOMPILED_COMPILED): sigtool
 *  --build-precompiled=compiled, or a clamd that finds none that fits) into <precompiled dir>/compiled.img. An engine
 *  configured for it (CL_ENGINE_PRECOMPILED, snapshot.c keeps the settings) uses the image in cl_load() if, and only
 *  if, the image's key matches: the format version, this libclamav build (its build id), the load settings (the
 *  same as a snapshot's key) and every database file in the directory (name, size, mtime, a CRC of its head).
 *  Otherwise the databases load the normal way.
 *
 *  With an image, each database file the image covers loads only its residual part from it: what the builder
 *  can't compile exactly as ClamAV's loader loads it, in load order (ClamAV-owned file types, PCRE and other
 *  special logical signatures, PUA databases, ...), through ClamAV's own loader. Bytecode (of signed databases)
 *  is registered at once and parsed the first time it runs; the phishing lists load at the first URL check.
 */
#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/file.h>
#include <time.h>
#include <zlib.h>
#ifdef __linux__
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#endif
#ifdef HAVE_MALLOC_TRIM
#include <malloc.h>
#endif

#include "clamav_rust.h"
#include "cse.h"
#include "snapshot.h"
#include "lazysigs.h"
#include "readdb.h"
#include "cvd.h"
#include "default.h"
#include "matcher-ac.h"
#include "scanners.h"
#include "bytecode.h"
#include "bytecode_priv.h"
#include "dconf.h"
#include "phishcheck.h"
#include "regex_list.h"

extern cl_error_t cli_load(const char *filename, struct cl_engine *engine, unsigned int *signo, unsigned int options, struct cli_dbio *dbio, void *sign_verifier);
cl_error_t cli_bytecode_prepare_interpreter(struct cli_bc *bc);

#define CSE_FORMAT_VERSION 1 /* libclamav_rust/src/cse/format.rs VERSION */
#define CSE_SRC_SIGNED 1
#define CSE_SRC_CONTAINER 2
#define CSE_SRC_SKIP 4 /* a .cvd that cli_cvdload() skips (a .cld of it is as new or newer) */
#define CSE_SLOTS 16
#define CSE_MAXSECT 1024

/* ------------------------------------------------------------------ per-engine state */

struct cse_lazy_bc {
    uint32_t src, idx;
    int pending;
};

struct cse_phish {
    uint32_t src, idx;
    char name[256];
};

struct cse_eng {
    const struct cl_engine *engine; /* the owner (read atomically; NULL: free slot) */
    /* the load */
    int prepared;
    struct cse_img *img;
    char **src;
    uint32_t nsrc;
    uint32_t pe_idle;
    /* lazy bytecode: per engine bytecode index (engine->bcs) */
    struct cse_lazy_bc *bc;
    unsigned nbc;
    pthread_mutex_t bc_lock;
    /* lazy phishing lists */
    struct cse_phish ph[16];
    int nph, ph_pending;
    unsigned int ph_options;
    pthread_mutex_t ph_lock;
};

static struct cse_eng slots[CSE_SLOTS];
int cse_nimg = 0;
static pthread_mutex_t slots_lock = PTHREAD_MUTEX_INITIALIZER;

static struct cse_eng *slot_of(const struct cl_engine *engine)
{
    unsigned i;
    if (!engine)
        return NULL;
    for (i = 0; i < CSE_SLOTS; i++)
        if (__atomic_load_n(&slots[i].engine, __ATOMIC_ACQUIRE) == engine)
            return &slots[i];
    return NULL;
}

static struct cse_eng *slot_new(const struct cl_engine *engine)
{
    struct cse_eng *s = slot_of(engine);
    unsigned i;
    if (s)
        return s;
    pthread_mutex_lock(&slots_lock);
    for (i = 0; i < CSE_SLOTS; i++) {
        if (!__atomic_load_n(&slots[i].engine, __ATOMIC_ACQUIRE)) {
            s = &slots[i];
            memset(s, 0, sizeof(*s));
            pthread_mutex_init(&s->bc_lock, NULL);
            pthread_mutex_init(&s->ph_lock, NULL);
            __atomic_store_n(&s->engine, engine, __ATOMIC_RELEASE);
            break;
        }
    }
    pthread_mutex_unlock(&slots_lock);
    return s;
}

static void slot_reset_load(struct cse_eng *s)
{
    uint32_t i;
    if (s->img) {
        cse_close(s->img);
        __atomic_sub_fetch(&cse_nimg, 1, __ATOMIC_RELAXED);
    }
    s->img = NULL;
    for (i = 0; i < s->nsrc; i++)
        free(s->src[i]);
    free(s->src);
    s->src  = NULL;
    s->nsrc = 0;
    free(s->bc);
    s->bc  = NULL;
    s->nbc = 0;
    s->nph = s->ph_pending = 0;
}

/* A scan that needed the image and couldn't use it (a corrupt image, a part that can't be read, a bytecode or a
 * phishing list that can't be loaded from it) can't be complete: it fails like one whose on-demand PE signatures
 * couldn't be loaded (lazysigs.h, scanners.c), whatever the code that called in here makes of the error, and
 * nothing it scanned is cached as clean. */
static void scan_fail(cli_ctx *ctx, cl_error_t e)
{
    uint32_t i;
    cli_pe_sigs_scan_fail(e);
    if (ctx) {
        ctx->abort_scan = true;
        if (ctx->recursion_stack)
            for (i = 0; i <= ctx->recursion_level && i < ctx->recursion_stack_size; i++)
                if (ctx->recursion_stack[i].fmap)
                    ctx->recursion_stack[i].fmap->dont_cache_flag = true;
    }
}

const struct cse_img *cse_get(const struct cl_engine *engine)
{
    struct cse_eng *s = slot_of(engine);
    return s ? s->img : NULL;
}

void cse_engine_free(struct cl_engine *engine)
{
    struct cse_eng *s = slot_of(engine);
    if (!s)
        return;
    slot_reset_load(s);
    pthread_mutex_destroy(&s->bc_lock);
    pthread_mutex_destroy(&s->ph_lock);
    __atomic_store_n(&s->engine, NULL, __ATOMIC_RELEASE);
}

/* ------------------------------------------------------------------ the key */

/* this libclamav build: the GNU build id of the object that holds this code (cse_build_id(), Rust), or its
 * version and build time */
static void build_id(void *hctx)
{
    static const char when[] = __DATE__ " " __TIME__;
    unsigned char id[64];
    size_t len = cse_build_id(id, sizeof(id));
    if (len) {
        cse_sha256_update(hctx, id, len);
    } else {
        const char *v = cl_retver();
        cse_sha256_update(hctx, v, strlen(v));
        cse_sha256_update(hctx, when, sizeof(when));
    }
}

static void hash_u64(void *hctx, uint64_t v)
{
    unsigned char b[8];
    int i;
    for (i = 0; i < 8; i++)
        b[i] = (unsigned char)(v >> (8 * i));
    cse_sha256_update(hctx, b, 8);
}

/* name, size, mtime and a CRC of the first 4 KiB (a CVD's header) of a database file */
static int hash_file(void *hctx, const char *path)
{
    struct stat sb;
    unsigned char head[4096];
    ssize_t n = 0;
    int fd;
    const char *base = strrchr(path, '/');
    base             = base ? base + 1 : path;
    if (stat(path, &sb))
        return -1;
    if ((fd = open(path, O_RDONLY)) >= 0) {
        n = read(fd, head, sizeof(head));
        close(fd);
    }
    if (n < 0)
        n = 0;
    cse_sha256_update(hctx, base, strlen(base) + 1);
    hash_u64(hctx, (uint64_t)sb.st_size);
    hash_u64(hctx, (uint64_t)sb.st_mtime);
#ifdef __linux__
    hash_u64(hctx, (uint64_t)sb.st_mtim.tv_nsec);
#endif
    hash_u64(hctx, (uint64_t)crc32(0L, head, (uInt)n));
    return 0;
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* The key of an image for these database files (load order) of dbdir, built with these settings. */
static int compute_key(const struct cl_engine *engine, const char *dbdir, char **files, size_t n, unsigned int dboptions, unsigned char key[32])
{
    void *h = cse_sha256_new();
    DIR *dd;
    struct dirent *de;
    char **all = NULL, p[4096];
    size_t nall = 0, i;
    int rc      = 0;
    static const char tag[] = "clamav compiled image key";

    if (!h)
        return -1;
    cse_sha256_update(h, tag, sizeof(tag));
    hash_u64(h, CSE_FORMAT_VERSION);
    build_id(h);
    /* what changes which signatures are loaded, and how (the same as a snapshot's key, snapshot.c) */
    hash_u64(h, dboptions & ~(CL_DB_DIRECTORY | CL_DB_COMPILED | CL_DB_OFFICIAL | CL_DB_SIGNED | CL_DB_UNSIGNED | CL_DB_PUA_MODE));
    hash_u64(h, engine->ac_only);
    hash_u64(h, engine->ac_mindepth);
    hash_u64(h, engine->ac_maxdepth);
    hash_u64(h, engine->bytecode_security);
    hash_u64(h, engine->bytecode_mode);
    hash_u64(h, engine->engine_options & ENGINE_OPTIONS_DISABLE_PE_CERTS);
    if (engine->pua_cats)
        cse_sha256_update(h, engine->pua_cats, strlen(engine->pua_cats) + 1);
    else
        hash_u64(h, 0);
    /* the files, in load order */
    hash_u64(h, n);
    for (i = 0; i < n && !rc; i++)
        rc = hash_file(h, files[i]);
    /* and every database file there (a file that isn't loaded can be loaded after a change of settings) */
    if ((dd = opendir(dbdir))) {
        while ((de = readdir(dd))) {
            char **g;
            if (de->d_name[0] == '.' || !CLI_DBEXT(de->d_name))
                continue;
            if (!(g = realloc(all, (nall + 1) * sizeof(*all)))) {
                rc = -1;
                break;
            }
            all = g;
            if (!(all[nall] = strdup(de->d_name))) {
                rc = -1;
                break;
            }
            nall++;
        }
        closedir(dd);
    }
    if (all)
        qsort(all, nall, sizeof(*all), cmp_str);
    hash_u64(h, nall);
    for (i = 0; i < nall; i++) {
        snprintf(p, sizeof(p), "%s/%s", dbdir, all[i]);
        if (!rc && hash_file(h, p))
            rc = -1;
        free(all[i]);
    }
    free(all);
    cse_sha256_final(h, key);
    return rc;
}

static int is_container(const char *name)
{
    return cli_strbcasestr(name, ".cvd") || cli_strbcasestr(name, ".cld") || cli_strbcasestr(name, ".cud");
}

/* cli_cvdload(): a .cvd isn't loaded when a .cld of it is newer, or as new */
static int cvd_skipped(const char *path)
{
    struct cl_cvd *a, *b;
    char *dup;
    int skip = 0;
    if (!cli_strbcasestr(path, ".cvd") || !(dup = strdup(path)))
        return 0;
    dup[strlen(dup) - 2] = 'l';
    if (!access(dup, R_OK) && (b = cl_cvdhead(dup))) {
        if ((a = cl_cvdhead(path))) {
            skip = b->version >= a->version;
            cl_cvdfree(a);
        }
        cl_cvdfree(b);
    }
    free(dup);
    return skip;
}

/* The verification a load does: a .cvd's signature (it covers every member); for a .cld/.cud, the member hashes
 * listed in its .info (cli_cvdload() checks no signature there either). */
static cl_error_t verify_container(const char *path, const char *certs, unsigned int dboptions)
{
    void *verifier   = NULL;
    FFIError *verr   = NULL;
    cl_error_t ret;
    if (!cli_strbcasestr(path, ".cvd"))
        return cl_cvdverify_ex(path, certs, dboptions);
    if (certs && !codesign_verifier_new(certs, &verifier, &verr)) {
        cli_errmsg("Precompiled database: can't create a code-signature verifier: %s\n", ffierror_fmt(verr));
        ffierror_free(verr);
        return CL_EVERIFY;
    }
    ret = cli_cvdverify(path, (dboptions & CL_DB_FIPS_LIMITS) != 0, verifier);
    if (verifier)
        codesign_verifier_free(verifier);
    return ret;
}

static uint32_t src_flags(const char *path)
{
    uint32_t f = 0;
    if (is_container(path)) {
        f |= CSE_SRC_CONTAINER;
        if (!cli_strbcasestr(path, ".cud"))
            f |= CSE_SRC_SIGNED;
        if (cvd_skipped(path))
            f |= CSE_SRC_SKIP;
    }
    return f;
}

/* ------------------------------------------------------------------ loading with an image */

/* the image at ipath, if it's the one of these database files; NULL with the reason in err */
static struct cse_img *open_image(const char *ipath, int mode, const unsigned char *key, char *const *files, size_t n, char *err, size_t errlen)
{
    struct cse_img *img;
    uint32_t k;

    if (access(ipath, F_OK)) {
        snprintf(err, errlen, "no compiled image");
        return NULL;
    }
    err[0] = 0;
    if (!(img = cse_open(ipath, mode, key, err, errlen)))
        return NULL;
    for (k = 0; k < n && cse_nsources(img) == n; k++) {
        uint64_t sz, ns;
        int64_t mt;
        uint32_t fl;
        const char *nm   = cse_source(img, k, &sz, &mt, &fl, &ns);
        const char *base = strrchr(files[k], '/');
        if (!nm || strcmp(nm, base ? base + 1 : files[k]))
            break;
    }
    if (k == n)
        return img;
    snprintf(err, errlen, "it doesn't match the database files");
    cse_close(img);
    return NULL;
}

int cse_prepare(struct cl_engine *engine, const char *path, unsigned int dboptions)
{
    struct cse_eng *s;
    struct stat sb;
    char **files = NULL, ipath[4096], err[512];
    const char *dir;
    size_t n     = 0, i;
    unsigned char key[32];
    uint32_t mode;

    if (cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED) != CL_PRECOMPILED_COMPILED)
        return 0;
    if (stat(path, &sb) || !S_ISDIR(sb.st_mode)) {
        cli_dbgmsg("cse: %s isn't a database directory: no compiled image\n", path);
        return 0;
    }
    if (!(s = slot_new(engine)) || s->prepared) /* only the first database directory loaded into an engine */
        return 0;
    s->prepared = 1;
    if (engine->cb_sigload) {
        cli_warnmsg("Precompiled database: not used with a signature load callback, loading %s the normal way\n", path);
        return 0;
    }
    if (dboptions & CL_DB_YARA_ONLY)
        return 0;
    if (CL_SUCCESS != cli_dbdir_files(path, dboptions | CL_DB_DIRECTORY, NULL, &files, &n) || !n ||
        compute_key(engine, path, files, n, dboptions, key)) {
        for (i = 0; i < n; i++)
            free(files[i]);
        free(files);
        return 0;
    }
    mode = (uint32_t)cli_precompiled_get_num(engine, CL_ENGINE_PRECOMPILED_MODE);
    dir  = cli_precompiled_get_str(engine);
    if (dir)
        snprintf(ipath, sizeof(ipath), "%s/%s", dir, CSE_IMAGE_NAME);
    else
        snprintf(ipath, sizeof(ipath), "%s/precompiled/%s", path, CSE_IMAGE_NAME);
    s->img = open_image(ipath, (int)mode, key, files, n, err, sizeof(err));
    if (!s->img && cli_precompiled_build_missing(engine, path, dboptions, ipath, err))
        s->img = open_image(ipath, (int)mode, key, files, n, err, sizeof(err));
    if (!s->img)
        cli_warnmsg("Precompiled database: can't use %s: %s; loading the databases the normal way\n", ipath, err);
    if (!s->img) {
        for (i = 0; i < n; i++)
            free(files[i]);
        free(files);
        return 0;
    }
    __atomic_add_fetch(&cse_nimg, 1, __ATOMIC_RELAXED);
    cli_precompiled_set_loaded(engine, CL_PRECOMPILED_COMPILED);
    s->src        = files;
    s->nsrc       = (uint32_t)n;
    /* the image's PE part is paged/read on demand and released after PESignaturesIdleTimeout; ClamAV's own
     * (small) residual PE signatures load now */
    s->pe_idle           = engine->pe_sigs_idle;
    engine->pe_sigs_idle = 0;
    cli_dbgmsg("cse: using the compiled image %s (%s)\n", ipath, mode == CL_PRECOMPILED_MODE_READ ? "read" : "mmap");
    return 1;
}

static int is_phish_list(const char *name)
{
    return cli_strbcasestr(name, ".pdb") || cli_strbcasestr(name, ".wdb") || cli_strbcasestr(name, ".gdb");
}

/* load one residual record through ClamAV's loader, as cli_tgzload() loads a container member */
static cl_error_t load_mem(struct cl_engine *engine, const char *name, const uint8_t *data, size_t len, unsigned int options, unsigned int *signo)
{
    struct cli_dbio dbio;
    cl_error_t ret;
    FILE *fs;
    static const char nothing[1] = {0};

    memset(&dbio, 0, sizeof(dbio));
    /* fmemopen() can't open an empty buffer: an empty file loads from a one-byte buffer that is empty to read */
    if (!(fs = fmemopen((void *)(len ? (const void *)data : (const void *)nothing), len ? len : 1, "rb")))
        return CL_EMEM;
    dbio.fs      = fs;
    dbio.gzs     = NULL;
    dbio.bufsize = CLI_DEFAULT_DBIO_BUFSIZE;
    if (!(dbio.buf = malloc(dbio.bufsize))) {
        fclose(fs);
        return CL_EMEM;
    }
    dbio.bufpt    = NULL;
    dbio.usebuf   = 1;
    dbio.readpt   = dbio.buf;
    dbio.size     = (unsigned int)len;
    dbio.readsize = dbio.size < dbio.bufsize ? dbio.size : dbio.bufsize - 1;
    ret           = cli_load(name, engine, signo, options, &dbio, NULL);
    free(dbio.buf);
    if (dbio.hashctx)
        cl_hash_destroy(dbio.hashctx);
    fclose(fs);
    return ret;
}

struct load_ctx {
    struct cl_engine *engine;
    struct cse_eng *s;
    uint32_t src;
    unsigned int options;
    unsigned int *signo;
    cl_error_t ret;
};

static unsigned count_list_lines(const uint8_t *d, size_t len)
{
    unsigned n = 0;
    size_t i = 0;
    while (i < len) {
        size_t e = i;
        while (e < len && d[e] != '\n')
            e++;
        if (e > i && d[i] != '#' && !(e == i + 1 && d[i] == '\r'))
            n++;
        i = e + 1;
    }
    return n;
}

static int load_record_cb(void *c, uint32_t idx, const uint8_t *nm, size_t nlen, const uint8_t *data, size_t len)
{
    struct load_ctx *lc = c;
    char name[256];
    if (!nlen || nlen >= sizeof(name))
        return 0;
    memcpy(name, nm, nlen);
    name[nlen] = 0;
    if (!CLI_DBEXT(name) || cli_strbcasestr(name, ".info"))
        return 0;
    /* the phishing lists: loaded at the first URL check (cse_phish_ensure) */
    if ((lc->options & CL_DB_PHISHING_URLS) && is_phish_list(name) && lc->s->nph < (int)(sizeof(lc->s->ph) / sizeof(lc->s->ph[0]))) {
        struct cse_phish *p = &lc->s->ph[lc->s->nph++];
        p->src              = lc->src;
        p->idx              = idx;
        snprintf(p->name, sizeof(p->name), "%s", name);
        lc->s->ph_pending = 1;
        lc->s->ph_options = lc->options;
        if (lc->signo && !cli_strbcasestr(name, ".wdb"))
            *lc->signo += count_list_lines(data, len);
        return 0;
    }
    lc->ret = load_mem(lc->engine, name, data, len, lc->options, lc->signo);
    if (lc->ret != CL_SUCCESS) {
        cli_errmsg("Precompiled database: can't load %s from the image\n", name);
        return 1;
    }
    return 0;
}

static cl_error_t bc_parse_mem(const uint8_t *data, size_t len, struct cli_bc *out, int prepare)
{
    FILE *f;
    cl_error_t rc;
    memset(out, 0, sizeof(*out));
    if (!len || !(f = fmemopen((void *)data, len, "rb")))
        return CL_EOPEN;
    /* from a signed database (verified when the image was built): trusted like cli_loadcbc() trusts it */
    rc = cli_bytecode_load(out, f, NULL, 1, 0);
    fclose(f);
    if (rc == CL_SUCCESS && prepare)
        rc = cli_bytecode_prepare_interpreter(out);
    return rc;
}

static int register_bc_cb(void *c, uint32_t idx, const uint8_t *nm, size_t nlen, uint32_t kind, const uint8_t *lsig, size_t lsig_len, const uint8_t *data, size_t len)
{
    struct load_ctx *lc     = c;
    struct cl_engine *engine = lc->engine;
    struct cse_eng *s       = lc->s;
    struct cli_bc bc;
    char name[256];
    unsigned before;

    if (!nlen || nlen >= sizeof(name))
        return 0;
    memcpy(name, nm, nlen);
    name[nlen] = 0;
    if (kind == BC_STARTUP) {
        /* cli_bytecode_prepare2() runs and prepares it */
        if ((lc->ret = bc_parse_mem(data, len, &bc, 0)) != CL_SUCCESS)
            return 1;
    } else {
        memset(&bc, 0, sizeof(bc));
        bc.kind = kind;
        if (lsig_len) {
            if (!(bc.lsig = malloc(lsig_len + 1))) {
                lc->ret = CL_EMEM;
                return 1;
            }
            memcpy(bc.lsig, lsig, lsig_len);
            bc.lsig[lsig_len] = 0;
        }
        bc.state = bc_interp; /* a placeholder, prepared when it first runs */
    }
    before  = engine->bcs.count;
    lc->ret = cse_register_bc(engine, &bc, lc->options, name, lc->signo);
    if (lc->ret != CL_SUCCESS)
        return 1;
    if (engine->bcs.count > before && kind != BC_STARTUP) {
        unsigned i = engine->bcs.count - 1;
        if (i >= s->nbc) {
            struct cse_lazy_bc *g = realloc(s->bc, (i + 1) * sizeof(*s->bc));
            if (!g) {
                lc->ret = CL_EMEM;
                return 1;
            }
            memset(&g[s->nbc], 0, (i + 1 - s->nbc) * sizeof(*g));
            s->bc  = g;
            s->nbc = i + 1;
        }
        s->bc[i].src     = lc->src;
        s->bc[i].idx     = idx;
        s->bc[i].pending = 1;
    }
    return 0;
}

/* what cli_cvdload() does besides loading the members: the daily version, and its warnings */
static void cvd_side_effects(struct cl_engine *engine, const char *path)
{
    struct cl_cvd *cvd = cl_cvdhead(path);
    time_t s_time;
    if (!cvd)
        return;
    if (strstr(path, "daily.")) {
        time(&s_time);
        if (cvd->stime > (uint64_t)s_time) {
            if (cvd->stime - (unsigned int)s_time > 3600) {
                cli_warnmsg("******************************************************\n");
                cli_warnmsg("***      Virus database timestamp in the future!   ***\n");
                cli_warnmsg("***  Please check the timezone and clock settings  ***\n");
                cli_warnmsg("******************************************************\n");
            }
        } else if ((unsigned int)s_time - cvd->stime > 604800) {
            cli_warnmsg("**************************************************\n");
            cli_warnmsg("***  The virus database is older than 7 days!  ***\n");
            cli_warnmsg("***   Please update it as soon as possible.    ***\n");
            cli_warnmsg("**************************************************\n");
        }
        engine->dbversion[0] = cvd->version;
        engine->dbversion[1] = cvd->stime;
    }
    if (cvd->fl > cl_retflevel()) {
        cli_warnmsg("*******************************************************************\n");
        cli_warnmsg("***  This version of the ClamAV engine is outdated.             ***\n");
        cli_warnmsg("***   Read https://docs.clamav.net/manual/Installing.html       ***\n");
        cli_warnmsg("*******************************************************************\n");
    }
    cl_cvdfree(cvd);
}

int cse_load_covered(struct cl_engine *engine, const char *dbpath, unsigned int *signo, unsigned int options, cl_error_t *ret)
{
    struct cse_eng *s = slot_of(engine);
    struct load_ctx lc;
    uint32_t i, flags;
    uint64_t size, nsigs;
    int64_t mtime;
    int rc;

    if (!s || !s->img)
        return 0;
    for (i = 0; i < s->nsrc; i++)
        if (!strcmp(s->src[i], dbpath))
            break;
    if (i == s->nsrc)
        return 0;
    if (!cse_source(s->img, i, &size, &mtime, &flags, &nsigs))
        return 0;
    *ret = CL_SUCCESS;
    if (flags & CSE_SRC_SKIP) {
        char *dup = strdup(dbpath);
        if (dup) {
            dup[strlen(dup) - 2] = 'l';
            cli_warnmsg("Detected duplicate databases %s and %s, please manually remove one of them\n", dbpath, dup);
            free(dup);
        }
        return 1;
    }
    if (flags & CSE_SRC_CONTAINER) {
        cvd_side_effects(engine, dbpath);
        options |= (flags & CSE_SRC_SIGNED) ? (CL_DB_OFFICIAL | CL_DB_SIGNED) : CL_DB_UNSIGNED;
    }
    memset(&lc, 0, sizeof(lc));
    lc.engine  = engine;
    lc.s       = s;
    lc.src     = i;
    lc.options = options;
    lc.signo   = signo;
    lc.ret     = CL_SUCCESS;
    rc         = cse_residual(s->img, i, -1, load_record_cb, &lc);
    if (rc < 0) {
        cli_errmsg("Precompiled database: the image is corrupt (residual part of %s)\n", dbpath);
        *ret = CL_EMALFDB;
        return 1;
    }
    if (lc.ret != CL_SUCCESS) {
        *ret = lc.ret;
        return 1;
    }
    if ((options & CL_DB_BYTECODE) && (engine->dconf->bytecode & BYTECODE_ENGINE_MASK)) {
        if (CL_SUCCESS != (*ret = cli_initroots(engine, options)))
            return 1;
        rc = cse_bytecodes(s->img, i, -1, register_bc_cb, &lc);
        if (rc < 0) {
            cli_errmsg("Precompiled database: the image is corrupt (bytecode of %s)\n", dbpath);
            *ret = CL_EMALFDB;
            return 1;
        }
        if (lc.ret != CL_SUCCESS) {
            *ret = lc.ret;
            return 1;
        }
    }
    if (signo)
        *signo += (unsigned int)nsigs;
    return 1;
}

void cse_compile(struct cl_engine *engine)
{
    struct cse_eng *s = slot_of(engine);
    unsigned int i;
    if (!s || !s->img)
        return;
    for (i = 0; i < CLI_MTARGETS; i++) {
        struct cli_matcher *root = engine->root[i];
        uint32_t m               = cse_maxpatlen(s->img, i);
        if (root && m > root->maxpatlen)
            root->maxpatlen = m;
    }
}

/* ------------------------------------------------------------------ lazy phishing lists and bytecode */

struct one_ctx {
    struct cl_engine *engine;
    unsigned int options;
    const char *name;
    cl_error_t ret;
};

static int load_one_cb(void *c, uint32_t idx, const uint8_t *nm, size_t nlen, const uint8_t *data, size_t len)
{
    struct one_ctx *oc = c;
    (void)idx;
    (void)nm;
    (void)nlen;
    oc->ret = load_mem(oc->engine, oc->name, data, len, oc->options, NULL);
    return 0;
}

void cse_phish_ensure(const struct cl_engine *cengine)
{
    struct cl_engine *engine = (struct cl_engine *)cengine;
    struct cse_eng *s        = slot_of(engine);
    int i;
    if (!s || !__atomic_load_n(&s->ph_pending, __ATOMIC_ACQUIRE))
        return;
    pthread_mutex_lock(&s->ph_lock);
    if (s->ph_pending) {
        cl_error_t rc = CL_SUCCESS;
        for (i = 0; i < s->nph && rc == CL_SUCCESS; i++) {
            struct one_ctx oc = {engine, s->ph_options, s->ph[i].name, CL_SUCCESS};
            if (cse_residual(s->img, s->ph[i].src, s->ph[i].idx, load_one_cb, &oc) < 0)
                rc = CL_EMALFDB;
            else
                rc = oc.ret;
        }
        if (rc == CL_SUCCESS && engine->allow_list_matcher)
            rc = cli_build_regex_list(engine->allow_list_matcher);
        if (rc == CL_SUCCESS && engine->domain_list_matcher)
            rc = cli_build_regex_list(engine->domain_list_matcher);
        if (rc != CL_SUCCESS) {
            cli_errmsg("Precompiled database: loading the phishing lists failed: %s\n", cl_strerror(rc));
            scan_fail(NULL, rc);
        }
        __atomic_store_n(&s->ph_pending, 0, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&s->ph_lock);
}

struct bc_ctx {
    struct cli_bc *out;
    cl_error_t ret;
};

static int parse_bc_cb(void *c, uint32_t idx, const uint8_t *nm, size_t nlen, uint32_t kind, const uint8_t *lsig, size_t lsig_len, const uint8_t *data, size_t len)
{
    struct bc_ctx *bc = c;
    (void)idx;
    (void)nm;
    (void)nlen;
    (void)kind;
    (void)lsig;
    (void)lsig_len;
    bc->ret = bc_parse_mem(data, len, bc->out, 1);
    return 0;
}

cl_error_t cse_bc_ensure(const struct cl_engine *engine, const struct cli_bc *cbc)
{
    struct cli_bc *bc = (struct cli_bc *)cbc;
    struct cse_eng *s = slot_of(engine);
    unsigned idx;
    cl_error_t rc = CL_SUCCESS;
    if (!s || !s->bc || !engine->bcs.all_bcs || bc < engine->bcs.all_bcs)
        return CL_SUCCESS;
    idx = (unsigned)(bc - engine->bcs.all_bcs);
    if (idx >= s->nbc || !__atomic_load_n(&s->bc[idx].pending, __ATOMIC_ACQUIRE))
        return CL_SUCCESS;
    pthread_mutex_lock(&s->bc_lock);
    if (s->bc[idx].pending) {
        struct cli_bc tmp;
        struct bc_ctx c = {&tmp, CL_EOPEN};
        if (cse_bytecodes(s->img, s->bc[idx].src, s->bc[idx].idx, parse_bc_cb, &c) < 0)
            c.ret = CL_EMALFDB;
        rc = c.ret;
        if (rc == CL_SUCCESS) {
            tmp.id           = bc->id;
            tmp.hook_lsig_id = bc->hook_lsig_id;
            free(tmp.lsig);
            tmp.lsig = bc->lsig; /* the registered (tokenized) one, as after a normal load */
            *bc      = tmp;
        } else {
            cli_errmsg("Precompiled database: can't load bytecode %u from the image\n", bc->id);
            bc->state = bc_disabled;
            scan_fail(NULL, CL_EMALFDB);
        }
        __atomic_store_n(&s->bc[idx].pending, 0, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&s->bc_lock);
    return rc;
}

/* ------------------------------------------------------------------ scanning */

static void fill_ti(cse_ti_t *ti, const struct cli_target_info *tinfo, uint32_t *raw, uint32_t *rsz, uint32_t cap, cli_ctx *ctx)
{
    uint32_t i;
    memset(ti, 0, sizeof(*ti));
    if (!tinfo) {
        ti->status = -2;
        ti->fsize  = ctx && ctx->fmap ? (uint32_t)ctx->fmap->len : 0;
        return;
    }
    ti->status = tinfo->status;
    ti->fsize  = (uint32_t)tinfo->fsize;
    if (tinfo->status == 1) {
        ti->ep        = tinfo->exeinfo.ep;
        ti->nsections = tinfo->exeinfo.nsections;
        if (ti->nsections > cap)
            ti->nsections = cap;
        for (i = 0; i < ti->nsections; i++) {
            raw[i] = tinfo->exeinfo.sections[i].raw;
            rsz[i] = tinfo->exeinfo.sections[i].rsz;
        }
    }
    ti->raw = raw;
    ti->rsz = rsz;
}

static int report_cb(void *c, const char *name)
{
    cli_ctx *ctx = (cli_ctx *)c;
    cl_error_t ret;
    if (ctx->engine->ignored && cli_chkign_name(ctx->engine->ignored, name))
        return CL_SUCCESS;
    ret = cli_append_virus(ctx, name);
    return ret == CL_SUCCESS ? 0 : (int)ret;
}

static cl_error_t scan_rc(int rc, cli_ctx *ctx)
{
    if (rc < 0) {
        cli_errmsg("Precompiled database: the compiled image is corrupt or can't be read, rebuild it (sigtool --build-precompiled=compiled)\n");
        scan_fail(ctx, CL_EMALFDB);
        return CL_EMALFDB;
    }
    return rc ? (cl_error_t)rc : CL_SUCCESS;
}

cl_error_t cse_matcher_run(const struct cli_matcher *root, const unsigned char *buffer, uint32_t length, void *mdata,
                           uint32_t offset, const struct cli_target_info *tinfo, cli_ctx *ctx)
{
    cse_ti_t ti;
    uint32_t raw[CSE_MAXSECT], rsz[CSE_MAXSECT];
    const struct cse_img *img;
    if (!ctx || !mdata || !(img = cse_get(ctx->engine)))
        return CL_SUCCESS;
    fill_ti(&ti, tinfo, raw, rsz, CSE_MAXSECT, ctx);
    return scan_rc(cse_scan_window(img, (size_t)mdata, root->type, buffer, length, offset, &ti, report_cb, ctx), ctx);
}

cl_error_t cse_exp_eval(cli_ctx *ctx, const struct cli_matcher *root, void *mdata, const struct cli_target_info *tinfo)
{
    cse_ti_t ti;
    uint32_t raw[CSE_MAXSECT], rsz[CSE_MAXSECT];
    const struct cse_img *img;
    int rc, dc = 0;
    if (!ctx || !mdata || !(img = cse_get(ctx->engine)))
        return CL_SUCCESS;
    fill_ti(&ti, tinfo, raw, rsz, CSE_MAXSECT, ctx);
    rc = cse_lsig_eval(img, (size_t)mdata, root->type, (uint32_t)ctx->fmap->len, &ti, (uint32_t)cli_recursion_stack_get_type(ctx, -2), report_cb, ctx, &dc);
    if (dc)
        ctx->fmap->dont_cache_flag = 1;
    return scan_rc(rc, ctx);
}

uint32_t cse_need(const struct cl_engine *engine, uint32_t purpose, uint32_t size)
{
    const struct cse_img *img = cse_get(engine);
    return img ? cse_need_hash(img, purpose, size) : 0;
}

int cse_have_size_e(const struct cl_engine *engine, uint32_t purpose, uint32_t htype, uint32_t size)
{
    const struct cse_img *img = cse_get(engine);
    return img && size && size != 0xffffffff ? cse_have_size(img, purpose, htype, size) : 0;
}

int cse_have_wild_e(const struct cl_engine *engine, uint32_t purpose, uint32_t htype)
{
    const struct cse_img *img = cse_get(engine);
    return img ? cse_have_wild(img, purpose, htype) : 0;
}

int cse_have_any_e(const struct cl_engine *engine, uint32_t purpose, uint32_t htype)
{
    const struct cse_img *img = cse_get(engine);
    return img ? cse_have_any(img, purpose, htype) : 0;
}

const char *cse_lookup2(const struct cl_engine *engine, uint32_t purpose, uint32_t htype, const uint8_t *hash, uint32_t size)
{
    const struct cse_img *img = cse_get(engine);
    const char *r;
    int corrupt = 0;
    if (!img)
        return NULL;
    r = cse_hash_lookup(img, purpose, htype, hash, size, &corrupt);
    if (corrupt) {
        cli_errmsg("Precompiled database: the compiled image is corrupt (hash lookup), rebuild it\n");
        scan_fail(NULL, CL_EMALFDB);
    }
    return r;
}

void cse_scan_begin_engine(const struct cl_engine *engine)
{
    const struct cse_img *img = cse_get(engine);
    if (img)
        cse_scan_begin(img);
}

void cse_scan_end_engine(const struct cl_engine *engine)
{
    const struct cse_img *img = cse_get(engine);
    if (img)
        cse_scan_end(img);
}

/* CL_ENULLARG: the engine uses no image (the caller does its own idle release) */
cl_error_t cse_release_idle_engine(struct cl_engine *engine)
{
    struct cse_eng *s = slot_of(engine);
    if (!s || !s->img)
        return CL_ENULLARG;
    if (!s->pe_idle || !cse_release_idle(s->img, s->pe_idle))
        return CL_BREAK;
    cli_dbgmsg("cse: released the PE part of the compiled image (nothing scanned for %u s)\n", s->pe_idle);
#ifdef HAVE_MALLOC_TRIM
    malloc_trim(0); /* give back what the scans left free in the heap */
#endif
    return CL_SUCCESS;
}

/* ------------------------------------------------------------------ building */

/* the builder asks what a bytecode is (kind, logical signature) without loading it into an engine */
static int bc_describe_cb(void *ctx, const uint8_t *data, size_t len, uint32_t *kind, uint8_t *lsig, size_t cap)
{
    struct cli_bc bc;
    cl_error_t rc;
    (void)ctx;
    rc = bc_parse_mem(data, len, &bc, 0);
    if (rc != CL_SUCCESS)
        return 1;
    if (bc.state == bc_skip) {
        cli_bytecode_destroy(&bc);
        return 2;
    }
    *kind   = bc.kind;
    lsig[0] = 0;
    if (bc.lsig) {
        size_t l = strlen(bc.lsig);
        if (l >= cap) {
            cli_bytecode_destroy(&bc);
            return 1;
        }
        memcpy(lsig, bc.lsig, l + 1);
    }
    cli_bytecode_destroy(&bc);
    return 0;
}

static void remove_tree(const char *path)
{
    DIR *dd;
    struct dirent *de;
    char p[4096];
    if ((dd = opendir(path))) {
        while ((de = readdir(dd))) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                continue;
            snprintf(p, sizeof(p), "%s/%s", path, de->d_name);
            remove_tree(p);
        }
        closedir(dd);
        rmdir(path);
    } else {
        unlink(path);
    }
}

/* leftovers of builds that didn't finish (the build lock is held) */
static void remove_leftovers(const char *dir)
{
    DIR *dd;
    struct dirent *de;
    char p[4096];
    if (!(dd = opendir(dir)))
        return;
    while ((de = readdir(dd))) {
        if (strncmp(de->d_name, CSE_IMAGE_NAME ".tmp-", strlen(CSE_IMAGE_NAME ".tmp-")) &&
            strncmp(de->d_name, CSE_IMAGE_NAME ".build-", strlen(CSE_IMAGE_NAME ".build-")))
            continue;
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        remove_tree(p);
    }
    closedir(dd);
}

static int fsync_dir(const char *dir)
{
    int fd = open(dir, O_RDONLY);
    int rc;
    if (fd < 0)
        return -1;
    rc = fsync(fd);
    close(fd);
    return rc;
}

/* cl_precompiled_build(CL_PRECOMPILED_COMPILED): the engine carries the settings the image is built for */
static cl_error_t run_build(const struct cl_engine *engine, const char *dbdir, const char *dir, unsigned int dboptions)
{
    char **files = NULL, lockp[4096], tmp[4096], tmpdir[4096], final[4096], err[1024];
    size_t n     = 0, i;
    unsigned char key[32], key2[32];
    const char **paths = NULL;
    uint64_t *sizes    = NULL, nsigs = 0;
    int64_t *mtimes    = NULL;
    uint32_t *flags    = NULL;
    cl_error_t ret     = CL_SUCCESS;
    int lockfd         = -1;
    static unsigned seq = 0;
    struct timespec t0, t1;
    struct stat sb;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    /* explicit modes: the umask may be anything while this runs (clamd changes it briefly) */
    if (!mkdir(dir, 0755))
        (void)chmod(dir, 0755);
    else if (errno != EEXIST) {
        cli_errmsg("Precompiled database: can't create %s: %s\n", dir, strerror(errno));
        return CL_ECREAT;
    }
    snprintf(lockp, sizeof(lockp), "%s/.%s.lock", dir, CSE_IMAGE_NAME);
    if ((lockfd = open(lockp, O_RDWR | O_CREAT | O_CLOEXEC, 0644)) < 0) {
        cli_errmsg("Precompiled database: can't open %s: %s\n", lockp, strerror(errno));
        return CL_EOPEN;
    }
    (void)fchmod(lockfd, 0644);
    if (flock(lockfd, LOCK_EX | LOCK_NB)) {
        cli_infomsg_simple("Precompiled database %s: waiting for another process that is building it\n", dir);
        if (flock(lockfd, LOCK_EX)) {
            cli_errmsg("Precompiled database: can't lock %s: %s\n", lockp, strerror(errno));
            close(lockfd);
            return CL_ELOCK;
        }
    }
    remove_leftovers(dir);

    if (CL_SUCCESS != (ret = cli_dbdir_files(dbdir, dboptions | CL_DB_DIRECTORY, NULL, &files, &n)))
        goto done;
    if (!n) {
        cli_errmsg("Precompiled database: no database files in %s\n", dbdir);
        ret = CL_EOPEN;
        goto done;
    }
    if (compute_key(engine, dbdir, files, n, dboptions, key)) {
        ret = CL_ESTAT;
        goto done;
    }
    snprintf(final, sizeof(final), "%s/%s", dir, CSE_IMAGE_NAME);
    {
        /* already up to date? */
        struct cse_img *img = cse_open(final, CL_PRECOMPILED_MODE_READ, key, err, sizeof(err));
        if (img) {
            cse_close(img);
            cli_infomsg_simple("Precompiled database: %s is up to date\n", final);
            goto done;
        }
    }
    paths  = calloc(n, sizeof(*paths));
    sizes  = calloc(n, sizeof(*sizes));
    mtimes = calloc(n, sizeof(*mtimes));
    flags  = calloc(n, sizeof(*flags));
    if (!paths || !sizes || !mtimes || !flags) {
        ret = CL_EMEM;
        goto done;
    }
    for (i = 0; i < n; i++) {
        if (stat(files[i], &sb)) {
            ret = CL_ESTAT;
            goto done;
        }
        paths[i]  = files[i];
        sizes[i]  = (uint64_t)sb.st_size;
        mtimes[i] = (int64_t)sb.st_mtime;
        flags[i]  = src_flags(files[i]);
        /* the same verification as a load: signature and member hashes of the signed databases */
        if ((flags[i] & CSE_SRC_CONTAINER) && !(flags[i] & CSE_SRC_SKIP) &&
            CL_SUCCESS != (ret = verify_container(files[i], engine->certs_directory, dboptions))) {
            cli_errmsg("Precompiled database: %s doesn't verify: %s\n", files[i], cl_strerror(ret));
            goto done;
        }
    }
    seq++;
    snprintf(tmp, sizeof(tmp), "%s/%s.tmp-%ld-%u", dir, CSE_IMAGE_NAME, (long)getpid(), seq);
    snprintf(tmpdir, sizeof(tmpdir), "%s/%s.build-%ld-%u", dir, CSE_IMAGE_NAME, (long)getpid(), seq);
    if (cse_build(paths, sizes, mtimes, flags, (uint32_t)n, tmp, tmpdir, key, cl_retflevel(), dboptions,
                  bc_describe_cb, NULL, &nsigs, err, sizeof(err))) {
        cli_errmsg("Precompiled database: building %s failed: %s\n", final, err);
        unlink(tmp);
        remove_tree(tmpdir);
        ret = CL_EWRITE;
        goto done;
    }
    /* the databases must not have changed while they were read */
    for (i = 0; i < n; i++)
        free(files[i]);
    free(files);
    files = NULL;
    n     = 0;
    if (CL_SUCCESS != cli_dbdir_files(dbdir, dboptions | CL_DB_DIRECTORY, NULL, &files, &n) ||
        compute_key(engine, dbdir, files, n, dboptions, key2) || memcmp(key, key2, sizeof(key))) {
        cli_warnmsg("Precompiled database: the databases changed while building, discarding the image\n");
        unlink(tmp);
        ret = CL_EBUSY;
        goto done;
    }
    (void)chmod(tmp, 0644);
    /* never overwrite the image in place: it may be mapped */
    if (rename(tmp, final)) {
        cli_errmsg("Precompiled database: can't rename %s to %s: %s\n", tmp, final, strerror(errno));
        unlink(tmp);
        ret = CL_EWRITE;
        goto done;
    }
    (void)fsync_dir(dir);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    cli_infomsg_simple("Precompiled database: built %s (%llu signatures compiled) in %.1f s\n", final, (unsigned long long)nsigs,
                       (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);

done:
    if (files) {
        for (i = 0; i < n; i++)
            free(files[i]);
        free(files);
    }
    free(paths);
    free(sizes);
    free(mtimes);
    free(flags);
    if (lockfd >= 0) {
        flock(lockfd, LOCK_UN);
        close(lockfd);
    }
    return ret;
}

cl_error_t cli_compiled_build(const struct cl_settings *settings, const char *dbdir, unsigned int dboptions, const char *outdir)
{
    struct cl_engine *engine;
    char dir[4096];
    cl_error_t ret;
    int n;

    if (!dbdir)
        return CL_ENULLARG;
    n = outdir ? snprintf(dir, sizeof(dir), "%s", outdir) : snprintf(dir, sizeof(dir), "%s/precompiled", dbdir);
    if (n < 0 || (size_t)n >= sizeof(dir))
        return CL_EARG;
    if (!(engine = cl_engine_new()))
        return CL_EMEM;
    if (settings && CL_SUCCESS != (ret = cl_engine_settings_apply(engine, settings))) {
        cl_engine_free(engine);
        return ret;
    }
    if (engine->cb_sigload) {
        cli_errmsg("cl_precompiled_build: a signature load callback decides what's loaded, a compiled image can't keep that\n");
        cl_engine_free(engine);
        return CL_EARG;
    }
    if (dboptions & CL_DB_YARA_ONLY) {
        cli_errmsg("cl_precompiled_build: a YARA-only load has nothing to compile\n");
        cl_engine_free(engine);
        return CL_EFORMAT;
    }
    ret = run_build(engine, dbdir, dir, dboptions);
    cl_engine_free(engine);
#ifdef HAVE_MALLOC_TRIM
    malloc_trim(0); /* a build in a long-running process (clamd) gives its memory back */
#endif
    return ret;
}
