//! The image builder: database files (in libclamav's load order) -> one compiled image.
//! Called by libclamav (cse.c) for `sigtool --build-precompiled=compiled` and clamd's background build.
mod body;
mod common;
mod lowmem;
mod pattern;

pub use lowmem::BcDescribe;
use std::path::{Path, PathBuf};

pub struct Input {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub mtime: i64,
    /// format::SRC_* flags
    pub flags: u32,
}

pub struct Options {
    pub flevel: u32,
    pub pua: bool,
    pub phishing: bool,
    /// scratch directory for the spill files (on the image's file system), created and removed here
    pub tmpdir: PathBuf,
    pub key: [u8; 32],
    pub bc: Option<(BcDescribe, *mut std::ffi::c_void)>,
}

pub struct Summary {
    pub sigs: u64,
}

/// give freed heap memory back between the phases (glibc keeps it otherwise; musl returns it by itself)
fn trim() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

pub fn build(inputs: &[Input], out: &Path, o: &Options) -> Result<Summary, String> {
    let res = build_(inputs, out, o);
    let _ = std::fs::remove_dir_all(&o.tmpdir);
    trim();
    res
}

fn build_(inputs: &[Input], out: &Path, o: &Options) -> Result<Summary, String> {
    let mut b = lowmem::LowBuild::new(o.flevel, o.pua, o.phishing, o.tmpdir.clone(), o.bc)?;
    for i in inputs {
        b.begin_source(&i.name, i.size, i.mtime, i.flags);
        lowmem::stream_input(&i.path, i.flags & super::format::SRC_CONTAINER != 0, &mut |name, r| b.take(name, r))?;
    }
    let sigs = b.sources.iter().map(|s| s.nsigs).sum();
    lowmem::memlog("after parse");
    trim();
    lowmem::finish(b, out, &o.key)?;
    Ok(Summary { sigs })
}
