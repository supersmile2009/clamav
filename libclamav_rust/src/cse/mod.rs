//! Compiled signature images ("PrecompiledDatabase compiled"): the body, logical and hash signatures of the
//! database directory, compiled once into one file (build/, by sigtool or clamd's background build) and
//! matched from it directly (engine.rs), mmap'ed or read. What can't be compiled exactly as ClamAV's loader
//! would load it stays ClamAV's (the residual records, loaded by libclamav itself). libclamav's own pipeline
//! (typing, unpacking, normalisers, bytecode, PCRE, ...) is unchanged; matcher_run(), cli_exp_eval(), the hash
//! checks and the FP check call in here through the C glue in libclamav/cse.c.
//!
//! Every entry point catches panics: a corrupt image makes a call fail (an error for that scan or that load),
//! it never takes the process down.
//!
//! What a load runs is placed together (`link_section = ".text.hot.cse"`, which the default GNU linker script
//! puts in one run): every process that loads an image maps those pages of libclamav, so the fewer the better.
#![allow(clippy::missing_safety_doc)]

mod build;
mod chklsig;
mod consts;
mod engine;
mod format;
mod img;
mod verify;

use std::ffi::{c_char, c_int, c_void, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

pub use engine::{Eng, ReportCb, Ti};

/// A scan call found the image corrupt (or it panicked): the C side reports CL_EFORMAT for that scan.
const CSE_CORRUPT: c_int = -1;

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn guard<R>(on_panic: R, f: impl FnOnce() -> R) -> R {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => {
            log::error!("compiled image: internal error (corrupt image?)");
            on_panic
        }
    }
}

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
unsafe fn set_err(buf: *mut c_char, len: usize, msg: &str) {
    if buf.is_null() || len == 0 {
        return;
    }
    let b = msg.as_bytes();
    let n = b.len().min(len - 1);
    std::ptr::copy_nonoverlapping(b.as_ptr(), buf as *mut u8, n);
    *buf.add(n) = 0;
}

/// Open and check an image. Returns NULL and a reason in `err` if it can't be used.
/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_open(path: *const c_char, mode: c_int, key: *const u8, err: *mut c_char, errlen: usize) -> *mut Eng {
    let r = guard(None, || {
        let key: &[u8; 32] = &*(key as *const [u8; 32]);
        Some(engine::open(CStr::from_ptr(path), mode, key))
    });
    match r {
        Some(Ok(e)) => Box::into_raw(Box::new(e)),
        Some(Err(e)) => {
            set_err(err, errlen, &e);
            std::ptr::null_mut()
        }
        None => {
            set_err(err, errlen, "internal error");
            std::ptr::null_mut()
        }
    }
}

/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_close(h: *mut Eng) {
    if !h.is_null() {
        guard((), || drop(Box::from_raw(h)));
    }
}

/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_nsources(h: *const Eng) -> u32 {
    let eng = &*h;
    eng.sources.len() as u32
}

/// A source's name (valid while the image is open), size, mtime, flags and number of compiled signatures.
/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_source(h: *const Eng, i: u32, size: *mut u64, mtime: *mut i64, flags: *mut u32, nsigs: *mut u64) -> *const c_char {
    let eng = &*h;
    match eng.sources.get(i as usize) {
        Some(s) => {
            *size = s.size;
            *mtime = s.mtime;
            *flags = s.flags;
            *nsigs = s.nsigs;
            s.name.as_ptr()
        }
        None => std::ptr::null(),
    }
}

pub type RecordCb = unsafe extern "C" fn(ctx: *mut c_void, idx: u32, name: *const u8, nlen: usize, data: *const u8, len: usize) -> c_int;
pub type BytecodeCb = unsafe extern "C" fn(ctx: *mut c_void, idx: u32, name: *const u8, nlen: usize, kind: u32, lsig: *const u8, lsig_len: usize, data: *const u8, len: usize) -> c_int;

/// The residual records of source `src` (all of them, or only record `only` if >= 0), in load order. The
/// callback returns non-zero to stop; that value is returned. -1: the section is unreadable.
/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_residual(h: *const Eng, src: u32, only: i64, cb: RecordCb, ctx: *mut c_void) -> c_int {
    guard(CSE_CORRUPT, || {
        let mut rc = 0;
        let only = if only >= 0 { Some(only as usize) } else { None };
        match (*h).residual(src as usize, only, |i, name, data| {
            rc = cb(ctx, i as u32, name.as_ptr(), name.len(), data.as_ptr(), data.len());
            rc == 0
        }) {
            Ok(()) => rc,
            Err(e) => {
                log::error!("compiled image: residual records of source {}: {}", src, e);
                CSE_CORRUPT
            }
        }
    })
}

/// The bytecodes of source `src` (all, or only `only`), like cse_residual().
/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_bytecodes(h: *const Eng, src: u32, only: i64, cb: BytecodeCb, ctx: *mut c_void) -> c_int {
    guard(CSE_CORRUPT, || {
        let mut rc = 0;
        let only = if only >= 0 { Some(only as usize) } else { None };
        match (*h).bytecodes(src as usize, only, |i, name, kind, lsig, data| {
            rc = cb(ctx, i as u32, name.as_ptr(), name.len(), kind, lsig.as_ptr(), lsig.len(), data.as_ptr(), data.len());
            rc == 0
        }) {
            Ok(()) => rc,
            Err(e) => {
                log::error!("compiled image: bytecodes of source {}: {}", src, e);
                CSE_CORRUPT
            }
        }
    })
}

/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_maxpatlen(h: *const Eng, t: u32) -> u32 {
    guard(0, || engine::maxpatlen(&*h, t as usize))
}

/// Match one buffer window. 0, a cl_error_t from the report callback, or -1 (corrupt image).
/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_scan_window(h: *const Eng, key: usize, t: u32, buf: *const u8, len: u32, offset: u32, ti: *const Ti, cb: ReportCb, cbctx: *mut c_void) -> c_int {
    guard(CSE_CORRUPT, || {
        let eng = &*h;
        let b = if len == 0 { &[][..] } else { std::slice::from_raw_parts(buf, len as usize) };
        let rc = engine::scan_window(eng, key, t as usize, b, offset, &*ti, cb, cbctx);
        if rc == 0 && eng.is_bad() {
            CSE_CORRUPT
        } else {
            rc
        }
    })
}

/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_lsig_eval(h: *const Eng, key: usize, t: u32, fsize: u32, ti: *const Ti, container: u32, cb: ReportCb, cbctx: *mut c_void, dont_cache: *mut c_int) -> c_int {
    guard(CSE_CORRUPT, || {
        let eng = &*h;
        let rc = engine::lsig_eval(eng, key, t as usize, fsize, &*ti, container, cb, cbctx, &mut *dont_cache);
        if rc == 0 && eng.is_bad() {
            CSE_CORRUPT
        } else {
            rc
        }
    })
}

/// cbindgen:ignore
#[no_mangle]
pub extern "C" fn cse_state_free(key: usize) {
    guard((), || engine::state_free(key))
}

/// bit i set: a hash of type i (0 md5, 1 sha1, 2 sha256) is needed for a file of this size (purpose 0 file / 1 fp)
/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_need_hash(h: *const Eng, purpose: u32, size: u32) -> u32 {
    // on an error compute all of them: the lookups then fail the scan
    guard(7, || engine::need_hash(&*h, purpose, size))
}

/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_have_size(h: *const Eng, purpose: u32, htype: u32, size: u32) -> c_int {
    guard(1, || engine::have(&*h, purpose, htype, Some(size)) as c_int)
}

/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_have_wild(h: *const Eng, purpose: u32, htype: u32) -> c_int {
    guard(1, || engine::have(&*h, purpose, htype, None) as c_int)
}

/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_have_any(h: *const Eng, purpose: u32, htype: u32) -> c_int {
    guard(1, || engine::have_any(&*h, purpose, htype) as c_int)
}

/// The name of the first signature (load order) with this hash and size (0 = wildcard entries), or NULL.
/// `*corrupt` is set if the lookup failed (the image is corrupt).
/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_hash_lookup(h: *const Eng, purpose: u32, htype: u32, hash: *const u8, size: u32, corrupt: *mut c_int) -> *const c_char {
    let hl = match htype {
        0 => 16,
        1 => 20,
        _ => 32,
    };
    let r = guard(None, || {
        let eng = &*h;
        let r = engine::hash_lookup(eng, purpose, htype, std::slice::from_raw_parts(hash, hl), size);
        if eng.is_bad() {
            None
        } else {
            Some(r)
        }
    });
    match r {
        Some(p) => p,
        None => {
            if !corrupt.is_null() {
                *corrupt = 1;
            }
            std::ptr::null()
        }
    }
}

/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_scan_begin(h: *const Eng) {
    engine::scan_begin(&*h)
}

/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_scan_end(h: *const Eng) {
    guard((), || engine::scan_end(&*h))
}

/// After `idle` s without scans: release the PE part (read mode: free the copy; mmap mode: drop it from the
/// process) and, in mmap mode, drop every other mapped page of the image from the process too.
/// True when anything was released.
/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_release_idle(h: *const Eng, idle: u32) -> c_int {
    guard(0, || engine::release_idle(&*h, idle) as c_int)
}

/// Build an image from `n` database files (in libclamav's load order) into `out` (written and synced; the
/// caller renames it into place). `tmpdir` is created and removed. Returns 0, or -1 with a reason in `err`.
/// cbindgen:ignore
#[no_mangle]
pub unsafe extern "C" fn cse_build(
    paths: *const *const c_char,
    sizes: *const u64,
    mtimes: *const i64,
    flags: *const u32,
    n: u32,
    out: *const c_char,
    tmpdir: *const c_char,
    key: *const u8,
    flevel: u32,
    dboptions: u32,
    bc: Option<build::BcDescribe>,
    bc_ctx: *mut c_void,
    nsigs: *mut u64,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    // the builder's I/O errors (e.g. a full disk) end in a panic: report its message
    let r = catch_unwind(AssertUnwindSafe(|| {
        let s = |p: *const c_char| -> Result<String, String> { CStr::from_ptr(p).to_str().map(|x| x.to_string()).map_err(|_| "bad path".to_string()) };
        let mut inputs = Vec::new();
        for i in 0..n as usize {
            let path = std::path::PathBuf::from(s(*paths.add(i))?);
            let name = path.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            inputs.push(build::Input { path, name, size: *sizes.add(i), mtime: *mtimes.add(i), flags: *flags.add(i) });
        }
        let o = build::Options {
            flevel,
            pua: dboptions & 0x10 != 0,      // CL_DB_PUA
            phishing: dboptions & 0x2 != 0, // CL_DB_PHISHING
            tmpdir: std::path::PathBuf::from(s(tmpdir)?),
            key: *(key as *const [u8; 32]),
            bc: bc.map(|f| (f, bc_ctx)),
        };
        build::build(&inputs, std::path::Path::new(&s(out)?), &o)
    }))
    .unwrap_or_else(|e| {
        let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|x| x.to_string())).unwrap_or_default();
        Err(format!("build failed: {}", msg))
    });
    match r {
        Ok(sum) => {
            if !nsigs.is_null() {
                *nsigs = sum.sigs;
            }
            0
        }
        Err(e) => {
            set_err(err, errlen, &e);
            -1
        }
    }
}

/// The GNU build id of the binary that holds this code (libclamav, or the program it is linked into), up to
/// `cap` bytes; 0 if there is none.
/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_build_id(out: *mut u8, cap: usize) -> usize {
    guard(0, || match build_id() {
        Some(id) if id.len() <= cap => {
            std::ptr::copy_nonoverlapping(id.as_ptr(), out, id.len());
            id.len()
        }
        _ => 0,
    })
}

/// SHA-256 for an image's key (format::Sha256).
/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub extern "C" fn cse_sha256_new() -> *mut c_void {
    Box::into_raw(Box::new(format::Sha256::new())) as *mut c_void
}

/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_sha256_update(h: *mut c_void, d: *const u8, n: usize) {
    if n > 0 {
        (*(h as *mut format::Sha256)).update(std::slice::from_raw_parts(d, n));
    }
}

/// Writes the 32-byte digest to `out` (NULL: discard) and frees the context.
/// cbindgen:ignore
#[no_mangle]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub unsafe extern "C" fn cse_sha256_final(h: *mut c_void, out: *mut u8) {
    let d = Box::from_raw(h as *mut format::Sha256).finish();
    if !out.is_null() {
        std::ptr::copy_nonoverlapping(d.as_ptr(), out, 32);
    }
}

#[cfg(target_os = "linux")]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn build_id() -> Option<Vec<u8>> {
    struct Find {
        addr: usize,
        id: Option<Vec<u8>>,
    }
    #[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
    unsafe extern "C" fn cb(info: *mut libc::dl_phdr_info, _size: libc::size_t, data: *mut c_void) -> c_int {
        let f = &mut *(data as *mut Find);
        let info = &*info;
        let phdrs = std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
        let base = info.dlpi_addr as usize;
        let mine = phdrs.iter().any(|p| p.p_type == libc::PT_LOAD && f.addr >= base + p.p_vaddr as usize && f.addr < base + p.p_vaddr as usize + p.p_memsz as usize);
        if !mine {
            return 0;
        }
        for p in phdrs.iter().filter(|p| p.p_type == libc::PT_NOTE) {
            let d = std::slice::from_raw_parts((base + p.p_vaddr as usize) as *const u8, p.p_memsz as usize);
            let mut o = 0usize;
            while o + 12 <= d.len() {
                let namesz = u32::from_ne_bytes(d[o..o + 4].try_into().unwrap()) as usize;
                let descsz = u32::from_ne_bytes(d[o + 4..o + 8].try_into().unwrap()) as usize;
                let ntype = u32::from_ne_bytes(d[o + 8..o + 12].try_into().unwrap());
                let name_at = o + 12;
                let desc_at = name_at + namesz.div_ceil(4) * 4;
                let end = desc_at + descsz.div_ceil(4) * 4;
                if desc_at + descsz > d.len() {
                    break;
                }
                if ntype == 3 /* NT_GNU_BUILD_ID */ && namesz == 4 && &d[name_at..name_at + 4] == b"GNU\0" {
                    f.id = Some(d[desc_at..desc_at + descsz].to_vec());
                    return 1;
                }
                o = end;
            }
        }
        1
    }
    let mut f = Find { addr: cse_build_id as *const () as usize, id: None };
    unsafe {
        libc::dl_iterate_phdr(Some(cb), &mut f as *mut Find as *mut c_void);
    }
    f.id
}

#[cfg(not(target_os = "linux"))]
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn build_id() -> Option<Vec<u8>> {
    None
}
