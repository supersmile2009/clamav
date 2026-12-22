/*
 *  Compiled signature images (PrecompiledDatabase compiled): the database directory compiled into one file,
 *  matched by the image engine in libclamav_rust/src/cse. See cse.c.
 */
#ifndef __CSE_H
#define __CSE_H

#include <stdint.h>
#include "clamav.h"
#include "others.h"
#include "matcher.h"

#define CSE_HP_FILE 0
#define CSE_HP_FP 1
#define CSE_HP_PESECT 2
#define CSE_HP_IMP 3

/* the image file in the precompiled directory */
#define CSE_IMAGE_NAME "compiled.img"

typedef struct {
    int32_t status;
    uint32_t fsize;
    uint32_t ep;
    uint32_t nsections;
    const uint32_t *raw;
    const uint32_t *rsz;
} cse_ti_t;

typedef int (*cse_report_cb)(void *ctx, const char *name);
typedef int (*cse_record_cb)(void *ctx, uint32_t idx, const uint8_t *name, size_t nlen, const uint8_t *data, size_t len);
typedef int (*cse_bytecode_cb)(void *ctx, uint32_t idx, const uint8_t *name, size_t nlen, uint32_t kind, const uint8_t *lsig, size_t lsig_len, const uint8_t *data, size_t len);
typedef int (*cse_bc_describe)(void *ctx, const uint8_t *data, size_t len, uint32_t *kind, uint8_t *lsig, size_t lsig_cap);

/* Rust side (libclamav_rust/src/cse/mod.rs) */
struct cse_img;
struct cse_img *cse_open(const char *path, int mode, const uint8_t *key, char *err, size_t errlen);
void cse_close(struct cse_img *h);
size_t cse_build_id(uint8_t *out, size_t cap);
void *cse_sha256_new(void);
void cse_sha256_update(void *h, const void *d, size_t n);
void cse_sha256_final(void *h, uint8_t *out);
uint32_t cse_nsources(const struct cse_img *h);
const char *cse_source(const struct cse_img *h, uint32_t i, uint64_t *size, int64_t *mtime, uint32_t *flags, uint64_t *nsigs);
int cse_residual(const struct cse_img *h, uint32_t src, int64_t only, cse_record_cb cb, void *ctx);
int cse_bytecodes(const struct cse_img *h, uint32_t src, int64_t only, cse_bytecode_cb cb, void *ctx);
uint32_t cse_maxpatlen(const struct cse_img *h, uint32_t t);
int cse_scan_window(const struct cse_img *h, size_t key, uint32_t t, const uint8_t *buf, uint32_t len, uint32_t offset, const cse_ti_t *ti, cse_report_cb cb, void *cbctx);
int cse_lsig_eval(const struct cse_img *h, size_t key, uint32_t t, uint32_t fsize, const cse_ti_t *ti, uint32_t container, cse_report_cb cb, void *cbctx, int *dont_cache);
void cse_state_free(size_t key);
uint32_t cse_need_hash(const struct cse_img *h, uint32_t purpose, uint32_t size);
int cse_have_size(const struct cse_img *h, uint32_t purpose, uint32_t htype, uint32_t size);
int cse_have_wild(const struct cse_img *h, uint32_t purpose, uint32_t htype);
int cse_have_any(const struct cse_img *h, uint32_t purpose, uint32_t htype);
const char *cse_hash_lookup(const struct cse_img *h, uint32_t purpose, uint32_t htype, const uint8_t *hash, uint32_t size, int *corrupt);
void cse_scan_begin(const struct cse_img *h);
void cse_scan_end(const struct cse_img *h);
int cse_release_idle(const struct cse_img *h, uint32_t idle);
int cse_build(const char *const *paths, const uint64_t *sizes, const int64_t *mtimes, const uint32_t *flags, uint32_t n,
              const char *out, const char *tmpdir, const uint8_t *key, uint32_t flevel, uint32_t dboptions,
              cse_bc_describe bc, void *bc_ctx, uint64_t *nsigs, char *err, size_t errlen);

/* C side (cse.c) */

/* how many engines use a compiled image (the AC data init/free only clears image match state if any does) */
extern int cse_nimg;

/* the image engine of this cl_engine, if it uses one (NULL otherwise) */
const struct cse_img *cse_get(const struct cl_engine *engine);

/* cl_load(): decide whether this load uses the compiled image (path must be the database directory) */
int cse_prepare(struct cl_engine *engine, const char *path, unsigned int dboptions);
/* cli_loaddbdir(): if the image covers this database file, load its residual part instead and return 1 */
int cse_load_covered(struct cl_engine *engine, const char *dbpath, unsigned int *signo, unsigned int options, cl_error_t *ret);
/* cl_engine_compile(): the image's longest patterns set the scan window overlap */
void cse_compile(struct cl_engine *engine);
/* cl_precompiled_build(CL_PRECOMPILED_COMPILED) */
struct cl_settings;
cl_error_t cli_compiled_build(const struct cl_settings *settings, const char *dbdir, unsigned int dboptions, const char *outdir);
void cse_engine_free(struct cl_engine *engine);

/* scans */
void cse_scan_begin_engine(const struct cl_engine *engine);
void cse_scan_end_engine(const struct cl_engine *engine);
cl_error_t cse_release_idle_engine(struct cl_engine *engine);
void cse_phish_ensure(const struct cl_engine *engine);
struct cli_bc;
cl_error_t cse_bc_ensure(const struct cl_engine *engine, const struct cli_bc *bc);
cl_error_t cse_matcher_run(const struct cli_matcher *root, const unsigned char *buffer, uint32_t length, void *mdata,
                           uint32_t offset, const struct cli_target_info *tinfo, cli_ctx *ctx);
cl_error_t cse_exp_eval(cli_ctx *ctx, const struct cli_matcher *root, void *mdata, const struct cli_target_info *tinfo);
/* hash signatures of the image (no image: none) */
uint32_t cse_need(const struct cl_engine *engine, uint32_t purpose, uint32_t size);
int cse_have_size_e(const struct cl_engine *engine, uint32_t purpose, uint32_t htype, uint32_t size);
int cse_have_wild_e(const struct cl_engine *engine, uint32_t purpose, uint32_t htype);
int cse_have_any_e(const struct cl_engine *engine, uint32_t purpose, uint32_t htype);
const char *cse_lookup2(const struct cl_engine *engine, uint32_t purpose, uint32_t htype, const uint8_t *hash, uint32_t size);

/* readdb.c */
int cli_chkign_name(const struct cli_matcher *ignored, const char *signame);
cl_error_t cse_register_bc(struct cl_engine *engine, struct cli_bc *src, unsigned int options, const char *dbname, unsigned int *signo);
cl_error_t cli_dbdir_files(const char *dirname, unsigned int options, struct cl_engine *engine, char ***files, size_t *nfiles);

#endif
