//! Image engine state and the matching entry points.
use super::chklsig::chklsig;
use super::consts::*;
use super::img::*;
use super::verify::*;
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs::File;
use std::ops::Deref;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock, RwLock, RwLockReadGuard};
use super::format::{header_crc, ALIGN, HDR_FIXED, MAGIC, OFF_CRC, SECENT, VERSION};

const TRACKLEN: usize = 8;
const MASKS: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut c = 0;
    while c < 256 {
        let mut m = 0u32;
        let mut k = 0;
        while k < 4 {
            let b: u32 = match (c >> (2 * k)) & 3 {
                1 => 0xff,
                2 => 0xdf,
                3 => 0xf0,
                _ => 0,
            };
            m |= b << (8 * k);
            k += 1;
        }
        t[c] = m;
        c += 1;
    }
    t
};

/// Target info, from ClamAV's cli_target_info: status 1 ok, 0 none (offsets that need exe info are NONE except
/// EOF-n), -1 header parse failed, -2 no target info at all (cli_scan_buff: every relative offset is NONE).
#[repr(C)]
pub struct Ti {
    pub status: i32,
    pub fsize: u32,
    pub ep: u32,
    pub nsections: u32,
    pub raw: *const u32,
    pub rsz: *const u32,
}
impl Ti {
    fn sec(&self, i: usize) -> (u32, u32) {
        unsafe { (*self.raw.add(i), *self.rsz.add(i)) }
    }
}

pub type ReportCb = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

extern "C" {
    fn cli_ftcode(name: *const c_char) -> c_int;
}

// ------------------------------------------------------------------ images

enum SecData {
    Map(&'static [u8]),
    Owned(Box<[u8]>),
    Lazy(RwLock<Option<Box<[u8]>>>),
}

struct Sec {
    r: SecRef,
    data: SecData,
    /// a hash section: its geometry and its sparse size index (lookups pread the table)
    hash: Option<Box<HashMeta>>,
}

enum G<'a> {
    S(&'a [u8]),
    L(RwLockReadGuard<'a, Option<Box<[u8]>>>),
}
impl Deref for G<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            G::S(s) => s,
            G::L(g) => g.as_deref().unwrap_or(&[]),
        }
    }
}

struct Img {
    file: File,
    map: Option<&'static [u8]>,
    names: SecRef,
    names_end: u64,
    roots: [Option<Sec>; 15],
    hashes: Vec<Sec>,
    maxpat: [u32; 15],
    pe_touched: AtomicBool,
    /// a section failed its checks when read on demand (read mode): scans report an error
    bad: AtomicBool,
}

impl Drop for Img {
    fn drop(&mut self) {
        if let Some(m) = self.map {
            unsafe {
                libc::munmap(m.as_ptr() as *mut c_void, m.len());
            }
        }
    }
}

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn check_section(r: &SecRef, d: &[u8]) -> Result<(), String> {
    match r.kind {
        SEC_ROOT => validate_root(d),
        SEC_HASH => validate_hash(d),
        _ => Ok(()),
    }
}

impl Img {
    fn fd(&self) -> c_int {
        self.file.as_raw_fd()
    }
    fn get<'a>(&'a self, s: &'a Sec) -> G<'a> {
        match &s.data {
            SecData::Map(m) => G::S(m),
            SecData::Owned(b) => G::S(b),
            SecData::Lazy(l) => {
                {
                    let g = l.read().unwrap();
                    if g.is_some() {
                        return G::L(g);
                    }
                }
                {
                    let mut w = l.write().unwrap();
                    if w.is_none() {
                        let mut v = vec![0u8; s.r.len];
                        // a section that can't be read or doesn't check out is used as empty (the image was
                        // checked when opened; this is a read error or the file changed under us)
                        let ok = pread_exact(self.fd(), &mut v, s.r.off as u64).is_ok() && check_section(&s.r, &v).is_ok();
                        if !ok {
                            self.bad.store(true, Relaxed);
                            v.clear();
                        }
                        *w = Some(v.into_boxed_slice());
                    }
                }
                G::L(l.read().unwrap())
            }
        }
    }
    fn is_pe(s: &SecRef) -> bool {
        (s.kind == SEC_ROOT && s.a == 1) || (s.kind == SEC_HASH && (s.a == HP_PESECT || s.a == HP_IMP))
    }
    /// first use of the PE part: mmap mode starts reading it in the background
    fn touch_pe(&self) {
        if self.pe_touched.swap(true, Relaxed) {
            return;
        }
        if let Some(m) = self.map {
            for s in self.roots.iter().flatten().chain(self.hashes.iter()) {
                if Self::is_pe(&s.r) {
                    advise(m, &s.r, libc::MADV_WILLNEED);
                }
            }
        }
    }
    fn release_pe(&self) -> bool {
        if !self.pe_touched.swap(false, Relaxed) {
            return false;
        }
        for s in self.roots.iter().flatten().chain(self.hashes.iter()) {
            if !Self::is_pe(&s.r) {
                continue;
            }
            match &s.data {
                SecData::Lazy(l) => *l.write().unwrap() = None,
                SecData::Map(_) => {
                    if let Some(m) = self.map {
                        advise(m, &s.r, libc::MADV_DONTNEED);
                    }
                }
                _ => {}
            }
        }
        true
    }
    fn rd(&self, o: usize, len: usize) -> Option<Vec<u8>> {
        let end = o.checked_add(len)?;
        if end as u64 > self.names_end {
            return None;
        }
        match self.map {
            Some(m) => m.get(o..end).map(|x| x.to_vec()),
            None => {
                let mut v = vec![0u8; len];
                pread_exact(self.fd(), &mut v, o as u64).ok()?;
                Some(v)
            }
        }
    }
    /// names: blocks of `bs` names, NUL-separated, zlib-compressed
    fn name(&self, id: u32) -> Option<Vec<u8>> {
        let n = &self.names;
        let h = self.rd(n.off, 16)?;
        let (bs, nblk) = (r32(&h, 4) as usize, r32(&h, 8) as usize);
        if bs == 0 {
            return None;
        }
        let blk = id as usize / bs;
        if blk >= nblk {
            return None;
        }
        let t = self.rd(n.off + 16 + blk * 4, 8)?;
        let (a, b) = (r32(&t, 0) as usize, r32(&t, 4) as usize);
        let data_at = n.off + 16 + (nblk + 1) * 4;
        let comp = self.rd(data_at.checked_add(a)?, b.checked_sub(a)?)?;
        let mut out = Vec::new();
        {
            use std::io::Read;
            flate2::read::ZlibDecoder::new(&comp[..]).take(64 << 20).read_to_end(&mut out).ok()?;
        }
        out.split(|&c| c == 0).nth(id as usize % bs).map(|x| x.to_vec())
    }
}

fn advise(m: &[u8], r: &SecRef, adv: c_int) {
    let start = r.off / 4096 * 4096;
    let end = (r.off + r.len + 4095) / 4096 * 4096;
    let end = end.min((m.len() + 4095) / 4096 * 4096);
    unsafe {
        libc::madvise(m.as_ptr().add(start) as *mut c_void, end - start, adv);
    }
}

pub struct SrcInfo {
    pub name: CString,
    pub size: u64,
    pub mtime: i64,
    pub flags: u32,
    pub nsigs: u64,
}

/// An opened image: what one engine uses (cse.c keeps one per cl_engine).
pub struct Eng {
    imgs: Vec<Img>,
    names: Mutex<HashMap<(usize, u32), Box<CStr>, FxB>>,
    running: AtomicU32,
    last: AtomicI64,
    used: AtomicBool,
    pub sources: Vec<SrcInfo>,
    /// per source: its residual and bytecode sections, with their CRC (checked whenever they are read)
    residual: Vec<Option<(SecRef, u32)>>,
    bytecode: Vec<Option<(SecRef, u32)>>,
}

pub static STAT: [std::sync::atomic::AtomicU64; 32] = [const { std::sync::atomic::AtomicU64::new(0) }; 32];
#[inline]
fn stat(i: usize, n: u64) {
    if STATS.with(|s| *s) {
        STAT[i].fetch_add(n, Relaxed);
    }
}
static FTCODES: OnceLock<Mutex<HashMap<Vec<u8>, c_int>>> = OnceLock::new();

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn now() -> i64 {
    unsafe { libc::time(std::ptr::null_mut()) as i64 }
}

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn read_sec(file: &File, r: &SecRef) -> Result<Vec<u8>, String> {
    pread_vec(file.as_raw_fd(), r.len, r.off as u64)
}

/// a small section, read with pread (its pages aren't mapped into the process) and checked against its CRC
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn read_checked(file: &File, r: &SecRef, crc: u32) -> Result<Vec<u8>, String> {
    let d = read_sec(file, r)?;
    if super::format::crc32(&[&d]) != crc {
        return Err(format!("section {}/{}: checksum mismatch", r.kind, r.a));
    }
    Ok(d)
}

/// a little reader over a section built in memory
struct Cur<'a> {
    d: &'a [u8],
    p: usize,
}
impl<'a> Cur<'a> {
    #[inline(always)]
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let e = self.p.checked_add(n).filter(|&e| e <= self.d.len()).ok_or("truncated record")?;
        let s = &self.d[self.p..e];
        self.p = e;
        Ok(s)
    }
    #[inline(always)]
    fn u16(&mut self) -> Result<u16, String> {
        Ok(r16(self.take(2)?, 0))
    }
    #[inline(always)]
    fn u32(&mut self) -> Result<u32, String> {
        Ok(r32(self.take(4)?, 0))
    }
    #[inline(always)]
    fn u64(&mut self) -> Result<u64, String> {
        Ok(r64(self.take(8)?, 0))
    }
    #[inline(always)]
    fn str16(&mut self) -> Result<&'a [u8], String> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    #[inline(always)]
    fn blob32(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

/// Open and check an image: header, section table, every section against the file, the structure of the
/// matcher sections (in mmap mode: those of the PE part too, by their headers), the small sections by CRC,
/// and the key. Nothing else is read: the big sections are paged in (mmap) or read (read mode) as scans
/// need them.
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub fn open(path: &CStr, mode: c_int, key: &[u8; 32]) -> Result<Eng, String> {
    // libc's open/fstat/pread, not std's: see pread_exact()
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let size = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        st.st_size as u64
    };
    if size < HDR_FIXED as u64 {
        return Err("truncated (no header)".into());
    }
    let mut fixed = [0u8; HDR_FIXED];
    pread_exact(fd, &mut fixed, 0)?;
    if &fixed[..8] != MAGIC {
        return Err("not a compiled image".into());
    }
    if r32(&fixed, 8) != VERSION {
        return Err(format!("format version {} (this libclamav reads {})", r32(&fixed, 8), VERSION));
    }
    let hlen = r32(&fixed, 12) as usize;
    let nsec = r32(&fixed, 16) as usize;
    let nsrc = r32(&fixed, 20) as usize;
    if hlen % ALIGN as usize != 0 || HDR_FIXED + nsec * SECENT > hlen || hlen as u64 > size {
        return Err("bad header".into());
    }
    if r64(&fixed, 64) != size {
        return Err(format!("truncated or extended ({} bytes, written as {})", size, r64(&fixed, 64)));
    }
    let hdr = pread_vec(fd, hlen, 0)?;
    if header_crc(&hdr, nsec) != r32(&hdr, OFF_CRC) {
        return Err("header checksum mismatch".into());
    }
    if &hdr[24..56] != key {
        return Err("stale: built for other databases, settings or another libclamav build".into());
    }
    let mut secs = Vec::with_capacity(nsec);
    let mut crcs = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let o = HDR_FIXED + i * SECENT;
        let off = r64(&hdr, o + 16);
        let len = r64(&hdr, o + 24);
        if off < hlen as u64 || off.checked_add(len).map_or(true, |e| e > size) {
            return Err(format!("section {} out of bounds", i));
        }
        secs.push(SecRef { kind: r32(&hdr, o), a: r32(&hdr, o + 4), b: r32(&hdr, o + 8), off: off as usize, len: len as usize });
        crcs.push(r32(&hdr, o + 12));
    }
    let map: Option<&'static [u8]> = if mode == 0 {
        unsafe {
            let p = libc::mmap(std::ptr::null_mut(), size as usize, libc::PROT_READ, libc::MAP_SHARED, file.as_raw_fd(), 0);
            if p == libc::MAP_FAILED {
                return Err(format!("mmap: {}", std::io::Error::last_os_error()));
            }
            Some(std::slice::from_raw_parts(p as *const u8, size as usize))
        }
    } else {
        None
    };
    // from here on the map is owned by `img` (unmapped when it's dropped)
    let mut img = Img { map, names: SecRef { kind: 0, a: 0, b: 0, off: 0, len: 0 }, names_end: 0, roots: Default::default(), hashes: Vec::with_capacity(nsec), maxpat: [0; 15], pe_touched: AtomicBool::new(false), bad: AtomicBool::new(false), file };
    let mut have_names = false;
    let mut sources_sec = None;
    let mut residual: Vec<Option<(SecRef, u32)>> = vec![None; nsrc];
    let mut bytecode: Vec<Option<(SecRef, u32)>> = vec![None; nsrc];
    let mut small: Vec<(SecRef, u32)> = Vec::with_capacity(nsec);
    for (r, c) in secs.iter().zip(crcs.iter()) {
        match r.kind {
            SEC_ROOT | SEC_HASH => {
                if r.kind == SEC_ROOT && r.a as usize >= 15 {
                    return Err("bad root section".into());
                }
                // the header is all the matching code relies on, read with pread (in mmap mode the mapping isn't
                // touched until a scan needs the section). Hash tables are looked up with pread in both modes (img.rs
                // HashSet); read mode reads the other matcher sections into memory, the PE part when first needed.
                let bad = |e: String| format!("section {}/{}: {}", r.kind, r.a, e);
                let mut hash = None;
                let data = if r.kind == SEC_HASH {
                    let h = read_sec(&img.file, &SecRef { len: 32.min(r.len), ..*r })?;
                    let hh = hash_hdr(&h, r.len).map_err(bad)?;
                    let ix = read_sec(&img.file, &SecRef { off: r.off + hh.index, len: hh.nindex * 4, ..*r })?;
                    let ix: Box<[u32]> = ix.chunks_exact(4).map(|c| r32(c, 0)).collect();
                    if ix.windows(2).any(|w| w[0] >= w[1]) {
                        return Err(bad("size index".into()));
                    }
                    hash = Some(Box::new(HashMeta { hdr: hh, index: ix, sizes: OnceLock::new(), keep_sizes: !Img::is_pe(r) }));
                    // the mapping only for the PE part's read-ahead and release (touch_pe, release_pe)
                    SecData::Map(img.map.map_or(&[][..], |m| &m[r.off..r.off + r.len]))
                } else if let Some(m) = img.map {
                    let h = read_sec(&img.file, &SecRef { len: ROOT_HDR.min(r.len), ..*r })?;
                    validate_root_hdr(&h, r.len).map_err(bad)?;
                    img.maxpat[r.a as usize] = r32(&h, 12);
                    SecData::Map(&m[r.off..r.off + r.len])
                } else if Img::is_pe(r) {
                    let mut h = [0u8; 16];
                    pread_exact(fd, &mut h, r.off as u64)?;
                    img.maxpat[r.a as usize] = r32(&h, 12);
                    SecData::Lazy(RwLock::new(None))
                } else {
                    let d = read_sec(&img.file, r)?;
                    check_section(r, &d).map_err(bad)?;
                    img.maxpat[r.a as usize] = r32(&d, 12);
                    SecData::Owned(d.into_boxed_slice())
                };
                let sec = Sec { r: *r, data, hash };
                if r.kind == SEC_ROOT {
                    img.roots[r.a as usize] = Some(sec);
                } else {
                    img.hashes.push(sec);
                }
            }
            SEC_NAMES => {
                if r.len < 16 {
                    return Err("bad names section".into());
                }
                img.names = *r;
                img.names_end = (r.off + r.len) as u64;
                have_names = true;
            }
            SEC_SOURCES => {
                sources_sec = Some(*r);
                small.push((*r, *c));
            }
            SEC_RESIDUAL | SEC_BYTECODE => {
                if r.a as usize >= nsrc {
                    return Err("section for an unknown source".into());
                }
                if r.kind == SEC_RESIDUAL {
                    residual[r.a as usize] = Some((*r, *c));
                } else {
                    bytecode[r.a as usize] = Some((*r, *c));
                }
                small.push((*r, *c));
            }
            _ => {}
        }
    }
    if !have_names {
        return Err("no names section".into());
    }
    // the small sections: checked now (a corrupt one makes the load fall back) and again whenever they're read;
    // read with pread, so their pages aren't mapped into the process
    for (r, c) in &small {
        read_checked(&img.file, r, *c)?;
    }
    let ss = sources_sec.ok_or("no sources section")?;
    let sd = read_checked(&img.file, &ss, small.iter().find(|x| x.0.off == ss.off).map_or(0, |x| x.1))?;
    let mut cur = Cur { d: &sd, p: 0 };
    let n = cur.u32()? as usize;
    if n != nsrc {
        return Err("source count mismatch".into());
    }
    let mut sources = Vec::with_capacity(n);
    for _ in 0..n {
        let name = cur.str16()?.to_vec();
        let size = cur.u64()?;
        let mtime = cur.u64()? as i64;
        let flags = cur.u32()?;
        let nsigs = cur.u64()?;
        sources.push(SrcInfo { name: CString::new(name).map_err(|_| "bad source name")?, size, mtime, flags, nsigs });
    }
    let eng = Eng { imgs: vec![img], names: Mutex::new(HashMap::default()), running: AtomicU32::new(0), last: AtomicI64::new(now()), used: AtomicBool::new(false), sources, residual, bytecode };
    // prefetch (mmap mode): the non-PE matcher roots, read ahead in the background (~16 MB for the official
    // databases; measured fastest for a cold start). CLAMAV_CSE_PREFETCH=none turns it off.
    if let Some(m) = eng.imgs[0].map {
        let v = unsafe { libc::getenv(c"CLAMAV_CSE_PREFETCH".as_ptr()) };
        if v.is_null() || unsafe { CStr::from_ptr(v) }.to_bytes() != b"none" {
            for s in eng.imgs[0].roots.iter().flatten() {
                if !Img::is_pe(&s.r) {
                    advise(m, &s.r, libc::MADV_WILLNEED);
                }
            }
        }
    }
    Ok(eng)
}

/// a residual or bytecode section's records
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn records<'a>(d: &'a [u8], bytecode: bool, mut f: impl FnMut(usize, &'a [u8], u32, &'a [u8], &'a [u8]) -> bool) -> Result<(), String> {
    let mut cur = Cur { d, p: 0 };
    let n = cur.u32()? as usize;
    for i in 0..n {
        let name = cur.str16()?;
        let (kind, lsig) = if bytecode { (cur.u32()?, cur.blob32()?) } else { (0, &[][..]) };
        let data = cur.blob32()?;
        if !f(i, name, kind, lsig, data) {
            break;
        }
    }
    Ok(())
}

impl Eng {
    pub fn is_bad(&self) -> bool {
        self.imgs.iter().any(|im| im.bad.load(Relaxed))
    }
    #[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
    fn section_bytes(&self, r: &(SecRef, u32)) -> Result<Vec<u8>, String> {
        read_checked(&self.imgs[0].file, &r.0, r.1)
    }
    /// Each residual record of a source (name, content), in load order; `f` returns false to stop.
    #[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
    pub fn residual(&self, src: usize, only: Option<usize>, mut f: impl FnMut(usize, &[u8], &[u8]) -> bool) -> Result<(), String> {
        let r = match self.residual.get(src) {
            Some(Some(r)) => *r,
            _ => return Ok(()),
        };
        let d = self.section_bytes(&r)?;
        records(&d, false, |i, name, _, _, data| if only.map_or(true, |o| o == i) { f(i, name, data) } else { true })
    }
    /// Each bytecode of a source (index, name, kind, logical signature, content).
    #[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
    pub fn bytecodes(&self, src: usize, only: Option<usize>, mut f: impl FnMut(usize, &[u8], u32, &[u8], &[u8]) -> bool) -> Result<(), String> {
        let r = match self.bytecode.get(src) {
            Some(Some(r)) => *r,
            _ => return Ok(()),
        };
        let d = self.section_bytes(&r)?;
        records(&d, true, |i, name, kind, lsig, data| if only.map_or(true, |o| o == i) { f(i, name, kind, lsig, data) } else { true })
    }
}

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub fn maxpatlen(eng: &Eng, t: usize) -> u32 {
    eng.imgs.iter().map(|im| *im.maxpat.get(t).unwrap_or(&0)).max().unwrap_or(0)
}

fn intern(eng: &Eng, im: usize, id: u32) -> *const c_char {
    let mut g = eng.names.lock().unwrap();
    if let Some(c) = g.get(&(im, id)) {
        return c.as_ptr();
    }
    let mut v = eng.imgs[im].name(id).unwrap_or_else(|| format!("Compiled.Image.Name-{}", id).into_bytes());
    v.retain(|&c| c != 0);
    let c = CString::new(v).unwrap().into_boxed_c_str();
    let p = c.as_ptr();
    g.insert((im, id), c);
    p
}

// ------------------------------------------------------------------ per-scan state

#[derive(Default, Clone, Copy)]
pub struct Fx(u64);
impl std::hash::Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for &x in b {
            self.0 = (self.0.rotate_left(5) ^ x as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    fn write_u32(&mut self, x: u32) {
        self.0 = (self.0.rotate_left(5) ^ x as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    fn write_u64(&mut self, x: u64) {
        self.0 = (self.0.rotate_left(5) ^ x).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    fn write_usize(&mut self, x: usize) {
        self.write_u64(x as u64)
    }
}
type FxB = std::hash::BuildHasherDefault<Fx>;

struct LsigState {
    cnt: [u32; 64],
    last: [u32; 64],
}

#[derive(Default)]
struct RootState {
    /// lsig id -> index+1 into `states` (sized to the root's lsig count at the first hit)
    lsig: HashMap<u32, Box<LsigState>, FxB>,
    offm: HashMap<u32, Vec<u32>, FxB>,
    /// the highest part number whose previous part has matched in some signature
    reach: u32,
}

#[derive(Default)]
struct ScanState {
    per: Vec<RootState>,
}

thread_local! {
    static DEFER: bool = std::env::var_os("CLAMAV_CSE_NODEFER").is_none();
    static DBG: bool = std::env::var_os("CLAMAV_CSE_TOP").is_some();
    static STATS: bool = std::env::var_os("CLAMAV_CSE_STATS").is_some();
    static STATES: RefCell<HashMap<usize, ScanState, FxB>> = RefCell::new(HashMap::default());
    static CANDS: RefCell<Vec<Cand>> = RefCell::new(Vec::with_capacity(4096));
}

pub fn state_free(key: usize) {
    let _ = STATES.try_with(|s| {
        s.borrow_mut().remove(&key);
    });
}

#[derive(Clone, Copy)]
struct Cand {
    keyend: u32,
    img: u16,
    gpos: u32,
    bp: u32,  // key start in the buffer; later parts are verified (findmatch) only when processed
    start: u32,
    end: u32,
    state: u8, // 0 not verified yet, 1 matched, 2 no match / skipped
    part: u8,  // later parts only: the lowest part number (up to 255) of the group; 0: always processed
}

/// Which matches of a window can count at all, asked before a pattern is compared, as ClamAV does: 00 00 or
/// FF FF is part of some signatures, but only at a fixed offset or after 56 other parts, and program code has
/// it at a large part of its positions.
struct Usable {
    /// parts of multi-part signatures this window has candidates for
    seen: [bool; 256],
    /// a group too large to look through: drop nothing
    all: bool,
    /// groups already judged for the whole window, by a hash of the group
    memo: [(u32, i16); 256],
}
/// `whole_window`: no match in this window can count / it depends on the position
const DROP: i16 = -1;
const DEPENDS: i16 = 256;
impl Usable {
    fn new() -> Self {
        Usable { seen: [false; 256], all: false, memo: [(u32::MAX, 0); 256] }
    }
    /// What matches of this group that start in lo..=hi (file offsets) are good for: None if the offsets of all its
    /// signatures rule them out, else the lowest part number if only later parts of multi-part signatures are
    /// left, or 0. And whether a signature with an offset is left. process_one checks each signature again.
    fn judge(&mut self, r: &RootView, gref: u32, lo: u32, hi: u32, body_len1: u32, ti: &Ti) -> (Option<u8>, bool) {
        let single = gref & 0x8000_0000 != 0;
        let gp = if single { 0 } else { gref as usize * 4 };
        let gn = if single { 1 } else { r32(r.glist, gp) as usize };
        if gn > 16 {
            self.all = true;
            return (Some(0), false);
        }
        let (mut min, mut offsets) = (None, false);
        for gi in 0..gn {
            let e = entry(r, if single { gref & 0x7fff_ffff } else { r32(r.glist, gp + 4 + gi * 4) });
            let part = if e.sigid == 0 { 0 } else { e.partno.min(255) as u8 };
            if part < 2 && e.off != 0 {
                let (kind, mn, mx) = reloff(r, e.off, ti, body_len1);
                if (kind != OFF_ABSOLUTE && mn == OFF_NONE) || mx < lo || mn > hi {
                    continue;
                }
                offsets = true;
            }
            self.seen[part as usize] = true;
            let part = if part < 2 { 0 } else { part };
            min = Some(min.map_or(part, |m: u8| m.min(part)));
        }
        (min, offsets)
    }
    /// `judge` for any match in the window (n bytes at woff), once per window: DROP, DEPENDS or the part
    #[inline(always)]
    fn whole_window(&mut self, r: &RootView, gref: u32, body: usize, woff: u32, n: usize, ti: &Ti) -> i16 {
        let slot = (gref.wrapping_mul(GOLD) >> 24) as usize;
        if self.memo[slot].0 != gref {
            self.memo[slot] = (gref, self.judge_window(r, gref, body, woff, n, ti));
        }
        self.memo[slot].1
    }
    #[inline(never)]
    fn judge_window(&mut self, r: &RootView, gref: u32, body: usize, woff: u32, n: usize, ti: &Ti) -> i16 {
        let p = BodyView::new(r.bodies, body);
        match self.judge(r, gref, woff.saturating_sub(p.prefix_length[2]), woff.saturating_add(n as u32), p.length[1], ti) {
            (None, _) => DROP,
            (_, true) => DEPENDS,
            (Some(part), false) => part as i16,
        }
    }
    /// The highest part that can count in this window: a part needs the one before it, matched in this window or
    /// before (`reach`). ClamAV's min_partno.
    fn reachable(&self, reach: u32) -> u8 {
        let mut n = reach.max(2) as usize; // the first part may match in this window
        while n < 255 && self.seen[n] {
            n += 1;
        }
        n.min(255) as u8
    }
}

struct Ent {
    body: u32,
    refid: u32,
    sigid: u32,
    mindist: u32,
    maxdist: u32,
    off: u32,
    partno: u16,
    parts: u16,
    subsig: u8,
    flags: u8,
}

#[inline(always)]
fn entry(r: &RootView, i: u32) -> Ent {
    let o = i as usize * 12;
    let e = r.entries;
    let x = r32(e, o + 8) & 0x00ff_ffff;
    let sf = e[o + 11];
    let flags = if sf & 0x40 != 0 { EF_LSIG } else { 0 };
    let mut en = Ent { body: r32(e, o), refid: r32(e, o + 4), sigid: 0, mindist: 0, maxdist: 0, off: 0, partno: 0, parts: 0, subsig: sf & 0x3f, flags };
    if x != 0 {
        let xo = (x as usize - 1) * 24;
        let xe = r.ext;
        en.sigid = r32(xe, xo);
        en.mindist = r32(xe, xo + 4);
        en.maxdist = r32(xe, xo + 8);
        en.off = r32(xe, xo + 12);
        en.partno = r16(xe, xo + 16);
        en.parts = r16(xe, xo + 18);
    }
    en
}

#[inline]
fn key_ok(buf: &[u8], bp: usize, p: &BodyView) -> bool {
    let pl = p.prefix_length[0] as usize;
    for k in 0..p.depth as usize {
        let u = p.unit(pl + k);
        let b = buf[bp + k];
        if u & M_NOCASE != 0 {
            if (u & 0xff) as u8 != nocase(b) {
                return false;
            }
        } else if (u as u8) != b {
            return false;
        }
    }
    true
}

#[inline(never)]
fn probe(img: usize, r: &RootView, a: &Anchors, h: u32, key: u32, j: usize, buf: &[u8], woff: u32, ti: &Ti, us: &mut Usable, out: &mut Vec<Cand>) {
    let n = buf.len();
    let di = (h >> (32 - a.dirbits)) as usize;
    let lo = r32(a.dir, di * 4) as usize;
    let hi = r32(a.dir, di * 4 + 4) as usize;
    for ri in lo..hi {
        let ro = ri * 16;
        if r32(a.recs, ro) != key {
            continue;
        }
        let aoff = r16(a.recs, ro + 12) as usize;
        if j < aoff {
            continue;
        }
        let bp = j - aoff;
        let code = a.recs[ro + 15];
        if code != 0 {
            let co = bp.wrapping_add(a.recs[ro + 14] as i8 as isize as usize);
            if co.wrapping_add(4) > n || co > n {
                continue;
            }
            let ckmask = MASKS[code as usize];
            let v = u32::from_le_bytes([buf[co], buf[co + 1], buf[co + 2], buf[co + 3]]);
            if v & ckmask != r32(a.recs, ro + 8) {
                continue;
            }
        }
        let gref = r32(a.recs, ro + 4);
        let e0i = if gref & 0x8000_0000 != 0 { gref & 0x7fff_ffff } else { r32(r.glist, gref as usize * 4 + 4) };
        let body = r32(r.entries, e0i as usize * 12) as usize;
        let whole = us.whole_window(r, gref, body, woff, n, ti);
        if whole == DROP {
            continue;
        }
        if let Some(m) = simple_match(r.bodies, body, buf, bp) {
            if let Some((start, end)) = m {
                let at = woff + start;
                let part = match if whole == DEPENDS { us.judge(r, gref, at, at, end - start, ti).0 } else { Some(whole as u8) } {
                    Some(part) => part,
                    None => continue,
                };
                // verified; whether it's a dormant later part is checked when it's processed
                let depth = r.bodies[body + 2] as u32;
                out.push(Cand { keyend: (bp as u32) + depth - 1, img: img as u16, gpos: gref, bp: bp as u32, start, end, state: 1, part });
            }
            continue;
        }
        let p = BodyView::new(r.bodies, body);
        if bp + p.depth as usize > n || !key_ok(buf, bp, &p) {
            continue;
        }
        let at = woff + bp as u32;
        let (lo, hi) = (at.saturating_sub(p.prefix_length[2]), at.saturating_sub(p.prefix_length[1]));
        let part = match if whole == DEPENDS { us.judge(r, gref, lo, hi, p.length[1], ti).0 } else { Some(whole as u8) } {
            Some(part) => part,
            None => continue,
        };
        // later parts of multi-part signatures are verified when processed (they may be dormant then);
        // everything else right away, so only matches get sorted and processed
        if part != 0 && DEFER.with(|d| *d) {
            out.push(Cand { keyend: (bp as u32) + p.depth - 1, img: img as u16, gpos: gref, bp: bp as u32, start: 0, end: 0, state: 0, part });
        } else {
            stat(12, 1);
            if let Some((s, en)) = findmatch(buf, bp as u32, woff + bp as u32, &p) {
                stat(11, 1);
                out.push(Cand { keyend: (bp as u32) + p.depth - 1, img: img as u16, gpos: gref, bp: bp as u32, start: s, end: en, state: 1, part });
            }
        }
    }
}

static BMINFO: OnceLock<String> = OnceLock::new();
fn window_cands(img: usize, r: &RootView, buf: &[u8], woff: u32, ti: &Ti, us: &mut Usable, out: &mut Vec<Cand>) {
    let n = buf.len();
    if STATS.with(|s| *s) && r.target == 0 {
        BMINFO.get_or_init(|| format!("root0 n {}/{}/{} bmbits {}/{}/{} dirbits {}/{}/{}", r.a[0].n, r.a[1].n, r.a[2].n, r.a[0].bmbits, r.a[1].bmbits, r.a[2].bmbits, r.a[0].dirbits, r.a[1].dirbits, r.a[2].dirbits));
    }
    stat(r.target as usize, n as u64);
    let on = |wi: usize| r.a[wi].n != 0;
    let (on2, on3, on4) = (on(0), on(1), on(2));
    let (a2, a3, a4) = (&r.a[0], &r.a[1], &r.a[2]);
    let (s3, s4) = (32u32.wrapping_sub(a3.bmbits), 32u32.wrapping_sub(a4.bmbits));
    let test = |bm: &[u8], bi: usize| -> bool { unsafe { *bm.get_unchecked(bi >> 3) & (1 << (bi & 7)) != 0 } };
    // main part: every position has 4 bytes ahead; the three bitmap tests are branch-free (a width without
    // anchors tests an all-zero bitmap) and combined into one rarely taken branch
    static ZERO_BM: [u8; 8192] = [0; 8192];
    let pick = |on: bool, a: &Anchors, s: u32| -> (*const u8, u32) { if on { (a.bm.as_ptr(), s) } else { (ZERO_BM.as_ptr(), 16) } };
    let (bm4, s4z) = pick(on4, a4, s4);
    let (bm3, s3z) = pick(on3, a3, s3);
    let bm2 = if on2 { a2.bm.as_ptr() } else { ZERO_BM.as_ptr() };
    let main = n.saturating_sub(3);
    let bp = buf.as_ptr();
    for j in 0..main {
        let k = u32::from_le(unsafe { std::ptr::read_unaligned(bp.add(j) as *const u32) });
        let h4 = k.wrapping_mul(GOLD);
        let h3 = (k & 0xff_ffff).wrapping_mul(GOLD);
        let k2 = k & 0xffff;
        let (i4, i3, i2) = ((h4 >> s4z) as usize, (h3 >> s3z) as usize, k2 as usize);
        let (b4, b3, b2) = unsafe { (*bm4.add(i4 >> 3) >> (i4 & 7), *bm3.add(i3 >> 3) >> (i3 & 7), *bm2.add(i2 >> 3) >> (i2 & 7)) };
        if (b4 | b3 | b2) & 1 != 0 {
            if b4 & 1 != 0 {
                stat(15, 1);
                probe(img, r, a4, h4, k, j, buf, woff, ti, us, out);
            }
            if b3 & 1 != 0 {
                stat(14, 1);
                probe(img, r, a3, h3, k & 0xff_ffff, j, buf, woff, ti, us, out);
            }
            if b2 & 1 != 0 {
                stat(13, 1);
                probe(img, r, a2, k2 << 16, k2, j, buf, woff, ti, us, out);
            }
        }
    }
    // the last (up to) 3 positions: only the widths that still fit
    for j in main..n {
        let mut k: u32 = 0;
        for (i, &b) in buf[j..].iter().enumerate() {
            k |= (b as u32) << (8 * i);
        }
        if on3 && j + 3 <= n {
            let key = k & 0xff_ffff;
            let h = key.wrapping_mul(GOLD);
            if test(a3.bm, (h >> s3) as usize) {
                stat(14, 1);
                probe(img, r, a3, h, key, j, buf, woff, ti, us, out);
            }
        }
        if on2 && j + 2 <= n {
            let key = k & 0xffff;
            if test(a2.bm, key as usize) {
                stat(13, 1);
                probe(img, r, a2, key << 16, key, j, buf, woff, ti, us, out);
            }
        }
    }
}

fn reloff(r: &RootView, off_idx: u32, ti: &Ti, body_len1: u32) -> (u32, u32, u32) {
    let o = (off_idx as usize - 1) * 24;
    let od = [r32(r.offsets, o), r32(r.offsets, o + 4), r32(r.offsets, o + 8), r32(r.offsets, o + 12)];
    let (mn, mx) = (r32(r.offsets, o + 16), r32(r.offsets, o + 20));
    if od[0] == OFF_ABSOLUTE || od[0] == OFF_ANY {
        return (od[0], mn, mx);
    }
    if ti.status == -1 || ti.status == -2 {
        return (od[0], OFF_NONE, OFF_NONE);
    }
    let mut min = OFF_NONE;
    let mut max = OFF_NONE;
    let ns = ti.nsections as usize;
    match od[0] {
        OFF_EOF_MINUS => min = ti.fsize.wrapping_sub(od[1]),
        OFF_EP_PLUS => min = ti.ep.wrapping_add(od[1]),
        OFF_EP_MINUS => min = ti.ep.wrapping_sub(od[1]),
        OFF_SL_PLUS => {
            if ns != 0 {
                min = ti.sec(ns - 1).0.wrapping_add(od[1])
            }
        }
        OFF_SX_PLUS => {
            if (od[3] as usize) < ns {
                min = ti.sec(od[3] as usize).0.wrapping_add(od[1])
            }
        }
        OFF_SE => {
            if (od[3] as usize) < ns {
                let (raw, rsz) = ti.sec(od[3] as usize);
                min = raw;
                max = raw.wrapping_add(rsz).wrapping_add(od[2]);
            }
        }
        _ => {}
    }
    if max == OFF_NONE && min != OFF_NONE {
        max = min.wrapping_add(od[2]);
    }
    if min != OFF_NONE && (min as u64 + body_len1 as u64) > ti.fsize as u64 {
        min = OFF_NONE;
    }
    (od[0], min, max)
}

fn lsig_sub_matched(st: &mut RootState, _nlsigs: u32, lsig: u32, sub: u8, realoff: u32, partial: bool) {
    let s = st.lsig.entry(lsig).or_insert_with(|| Box::new(LsigState { cnt: [0; 64], last: [OFF_NONE; 64] }));
    let i = sub as usize;
    if realoff != OFF_NONE {
        if s.last[i] != OFF_NONE && ((!partial && realoff <= s.last[i]) || (partial && realoff < s.last[i])) {
            return;
        }
        s.cnt[i] += 1;
        s.last[i] = realoff;
    }
}

struct Ctx<'a> {
    eng: &'a Eng,
    cb: ReportCb,
    cbctx: *mut c_void,
}
impl Ctx<'_> {
    fn report(&self, im: usize, id: u32) -> c_int {
        let name = intern(self.eng, im, id);
        unsafe { (self.cb)(self.cbctx, name) }
    }
}

/// cli_ac_scanbuff's per-entry logic. Returns a non-zero cl_error to stop.
/// all of the group's entries are later parts of multi-part signatures whose previous part hasn't matched yet
/// (ClamAV checks the same before using such a match, so verifying it would change nothing)
fn dormant(r: &RootView, rs: &RootState, gref: u32) -> bool {
    let single = gref & 0x8000_0000 != 0;
    let gp = if single { 0 } else { gref as usize * 4 };
    let gn = if single { 1 } else { r32(r.glist, gp) as usize };
    if gn > 16 {
        return false;
    }
    for gi in 0..gn {
        let ent = if single { gref & 0x7fff_ffff } else { r32(r.glist, gp + 4 + gi * 4) };
        let e = entry(r, ent);
        if e.sigid == 0 || e.partno < 2 {
            return false;
        }
        if let Some(m) = rs.offm.get(&e.sigid) {
            if m[(e.partno as usize - 2) * (TRACKLEN + 2)] != 0 {
                return false;
            }
        }
    }
    true
}

fn process(cx: &Ctx, rvs: &[Option<RootView>], st: &mut [RootState], cands: &mut Vec<Cand>, buf: &[u8], woff: u32, ti: &Ti) -> c_int {
    cands.sort_unstable_by_key(|c| (c.keyend, c.img, c.gpos));
    for c in cands.iter_mut() {
        let r = rvs[c.img as usize].as_ref().unwrap();
        if c.state == 0 {
            let rs = &st[c.img as usize];
            if dormant(r, rs, c.gpos) {
                c.state = 2;
            } else {
                let single = c.gpos & 0x8000_0000 != 0;
                let e0i = if single { c.gpos & 0x7fff_ffff } else { r32(r.glist, c.gpos as usize * 4 + 4) };
                let p = BodyView::new(r.bodies, entry(r, e0i).body as usize);
                stat(12, 1);
                match findmatch(buf, c.bp, woff + c.bp, &p) {
                    Some((s, en)) => {
                        stat(11, 1);
                        c.start = s;
                        c.end = en;
                        c.state = 1;
                    }
                    None => c.state = 2,
                }
            }
        }
        if c.state != 1 {
            continue;
        }
        let c = &*c;
        if DBG.with(|d| *d) {
            let single = c.gpos & 0x8000_0000 != 0;
            let e0i = if single { c.gpos & 0x7fff_ffff } else { r32(r.glist, c.gpos as usize * 4 + 4) };
            let e0 = entry(r, e0i);
            let p = BodyView::new(r.bodies, e0.body as usize);
            let gn = if single { 1 } else { r32(r.glist, c.gpos as usize * 4) };
            let m = TOP.get_or_init(|| Mutex::new(HashMap::new()));
            let mut g = m.lock().unwrap();
            let ent = g.entry((r.target, c.gpos)).or_insert((0u64, Vec::new()));
            ent.0 += 1;
            if ent.1.is_empty() {
                ent.1 = vec![gn as u16, e0.sigid as u16, e0.partno, e0.flags as u16, 0xffff];
                ent.1.extend((0..p.nunits.min(20)).map(|k| p.unit(k)));
            }
        }
        let single = c.gpos & 0x8000_0000 != 0;
        let gp = if single { 0 } else { c.gpos as usize * 4 };
        let gn = if single { 1 } else { r32(r.glist, gp) as usize };
        for gi in 0..gn {
            let ent = if single { c.gpos & 0x7fff_ffff } else { r32(r.glist, gp + 4 + gi * 4) };
            let rc = process_one(cx, r, &mut st[c.img as usize], c, ent, woff, ti);
            if rc != 0 {
                return rc;
            }
        }
    }
    0
}

fn process_one(cx: &Ctx, r: &RootView, st: &mut RootState, c: &Cand, ent: u32, woff: u32, ti: &Ti) -> c_int {
    let im = c.img as usize;
    let e = entry(r, ent);
    let realoff = woff + c.start;
    if e.off != 0 && (e.sigid == 0 || e.partno == 1) {
        let p = BodyView::new(r.bodies, e.body as usize);
        let (kind, mn, mx) = reloff(r, e.off, ti, p.length[1]);
        if kind == OFF_ABSOLUTE {
            if mx < realoff || mn > realoff {
                return 0;
            }
        } else if mn == OFF_NONE || mx < realoff || mn > realoff {
            return 0;
        }
    }
    let is_lsig = e.flags & EF_LSIG != 0;
    if e.sigid != 0 {
        let parts_u = e.parts as usize;
        let row = TRACKLEN + 2;
        let m = if e.partno != 1 {
            match st.offm.get_mut(&e.sigid) {
                Some(m) if m[(e.partno as usize - 2) * row] != 0 => m,
                _ => return 0,
            }
        } else {
            st.offm.entry(e.sigid).or_insert_with(|| {
                let mut v = vec![u32::MAX; parts_u * row];
                for j in 0..parts_u {
                    v[j * row] = 0;
                }
                v
            })
        };
        let mut found = 0usize;
        if e.partno != 1 {
            let prev = (e.partno as usize - 2) * row;
            let mut j = 1;
            while j <= TRACKLEN + 1 && m[prev + j] != u32::MAX {
                found = j;
                let o = m[prev + j];
                if realoff < o {
                    found = 0;
                }
                if found != 0 && e.maxdist != 0 && realoff - o > e.maxdist {
                    found = 0;
                }
                if found != 0 && e.mindist != 0 && realoff - o < e.mindist {
                    found = 0;
                }
                if found != 0 {
                    break;
                }
                j += 1;
            }
        }
        if e.partno == 2 && found > 1 {
            m.swap(1, found);
            let last = (parts_u - 1) * row;
            m.swap(last + 1, last + found);
        }
        let cur = (e.partno as usize - 1) * row;
        if e.partno == 1 || (found != 0 && e.partno != e.parts) {
            if m[cur] as usize == TRACKLEN + 1 {
                m[cur] = 1;
            }
            m[cur] += 1;
            let idx = m[cur] as usize;
            m[cur + idx] = woff + c.end;
            st.reach = st.reach.max(e.partno as u32 + 1);
            if e.partno == 1 {
                m[(parts_u - 1) * row + idx] = realoff;
            }
        } else if found != 0 && e.partno == e.parts {
            let first = m[(parts_u - 1) * row + 1];
            if is_lsig {
                lsig_sub_matched(st, r.nlsigs, e.refid, e.subsig, first, true);
            } else {
                return cx.report(im, e.refid);
            }
        }
        0
    } else if is_lsig {
        lsig_sub_matched(st, r.nlsigs, e.refid, e.subsig, realoff, false);
        0
    } else {
        cx.report(im, e.refid)
    }
}

fn with_state<R>(key: usize, n: usize, f: impl FnOnce(&mut ScanState) -> R) -> R {
    STATES.with(|s| {
        let mut m = s.borrow_mut();
        let st = m.entry(key).or_default();
        if st.per.len() < n {
            st.per.resize_with(n, RootState::default);
        }
        f(st)
    })
}

pub fn scan_window(eng: &Eng, key: usize, t: usize, buf: &[u8], woff: u32, ti: &Ti, cb: ReportCb, cbctx: *mut c_void) -> c_int {
    if STATS.with(|s| *s) {
        let t0 = std::time::Instant::now();
        let r = scan_window_(eng, key, t, buf, woff, ti, cb, cbctx);
        stat(10, t0.elapsed().as_nanos() as u64);
        stat(9, 1);
        return r;
    }
    scan_window_(eng, key, t, buf, woff, ti, cb, cbctx)
}

fn scan_window_(eng: &Eng, key: usize, t: usize, buf: &[u8], woff: u32, ti: &Ti, cb: ReportCb, cbctx: *mut c_void) -> c_int {
    if t >= 15 || !eng.imgs.iter().any(|im| im.roots[t].is_some()) {
        return 0;
    }
    eng.last.store(now(), Relaxed);
    if !eng.used.load(Relaxed) {
        eng.used.store(true, Relaxed);
    }
    if t == 1 {
        for im in &eng.imgs {
            im.touch_pe();
        }
    }
    let gs: Vec<Option<G>> = eng.imgs.iter().map(|im| im.roots[t].as_ref().map(|s| im.get(s))).collect();
    let rvs: Vec<Option<RootView>> = gs.iter().map(|g| g.as_ref().filter(|g| !g.is_empty()).map(|g| RootView::new(t as u32, &g[..]))).collect();
    if rvs.iter().all(|r| r.is_none()) {
        return 0;
    }
    let cx = Ctx { eng, cb, cbctx };
    CANDS.with(|cv| {
        let mut cands = cv.borrow_mut();
        cands.clear();
        with_state(key, eng.imgs.len(), |st| {
            for (i, r) in rvs.iter().enumerate() {
                if let Some(r) = r {
                    let first = cands.len();
                    let mut us = Usable::new();
                    if STATS.with(|s| *s) {
                        let t0 = std::time::Instant::now();
                        window_cands(i, r, buf, woff, ti, &mut us, &mut cands);
                        stat(16 + (r.target as usize).min(15), t0.elapsed().as_nanos() as u64);
                    } else {
                        window_cands(i, r, buf, woff, ti, &mut us, &mut cands);
                    }
                    let last = us.reachable(st.per[i].reach);
                    if !us.all && last < 255 && cands[first..].iter().any(|c| c.part > last) {
                        let tail = cands.split_off(first);
                        cands.extend(tail.into_iter().filter(|c| c.part <= last));
                    }
                }
            }
            if cands.is_empty() {
                return 0;
            }
            if STATS.with(|s| *s) {
                let t0 = std::time::Instant::now();
                let r = process(&cx, &rvs, &mut st.per, &mut cands, buf, woff, ti);
                stat(8, t0.elapsed().as_nanos() as u64);
                return r;
            }
            process(&cx, &rvs, &mut st.per, &mut cands, buf, woff, ti)
        })
    })
}

fn ftcode(name: &[u8]) -> c_int {
    let m = FTCODES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = m.lock().unwrap();
    if let Some(&c) = g.get(name) {
        return c;
    }
    let cs = CString::new(name.to_vec()).unwrap();
    let c = unsafe { cli_ftcode(cs.as_ptr()) };
    g.insert(name.to_vec(), c);
    c
}

pub fn lsig_eval(eng: &Eng, key: usize, t: usize, fsize: u32, ti: &Ti, container: u32, cb: ReportCb, cbctx: *mut c_void, dont_cache: &mut c_int) -> c_int {
    if t >= 15 || !eng.imgs.iter().any(|im| im.roots[t].is_some()) {
        return 0;
    }
    let cx = Ctx { eng, cb, cbctx };
    // the hit lsigs of each image, taken out of the state (the caller frees the state right after)
    let hits: Vec<Vec<(u32, [u32; 64])>> = STATES.with(|s| {
        let m = s.borrow();
        (0..eng.imgs.len())
            .map(|i| match m.get(&key).and_then(|st| st.per.get(i)) {
                Some(rs) => rs.lsig.iter().map(|(k, v)| (*k, v.cnt)).collect(),
                None => Vec::new(),
            })
            .collect()
    });
    let zero = [0u32; 64];
    for (im, img) in eng.imgs.iter().enumerate() {
        let s = match img.roots[t].as_ref() {
            Some(s) => s,
            None => continue,
        };
        let gd = img.get(s);
        if gd.is_empty() {
            continue;
        }
        let r = RootView::new(t as u32, &gd[..]);
        let mut ids: Vec<(u32, Option<&[u32; 64]>)> = hits[im].iter().map(|(k, c)| (*k, Some(c))).collect();
        for i in 0..r.always.len() / 4 {
            ids.push((r32(r.always, i * 4), None));
        }
        ids.sort_unstable_by_key(|x| (x.0, x.1.is_none()));
        ids.dedup_by_key(|x| x.0);
        for (id, cnt) in ids {
            let o = id as usize * 16;
            let l = r.lsigs;
            let name = r32(l, o);
            let lo = r32(l, o + 4) as usize;
            let ll = r16(l, o + 8) as usize;
            let flags = l[o + 11];
            let xo = (r32(l, o + 12) as usize).wrapping_sub(1).wrapping_mul(28);
            let lx = r.lext;
            let logic = &r.strings[lo..lo + ll];
            if chklsig(logic, Some(cnt.unwrap_or(&zero))) != 1 {
                continue;
            }
            if flags & 8 != 0 {
                let co = r32(lx, xo + 24) as usize;
                let cn: Vec<u8> = r.strings[co..].iter().cloned().take_while(|&c| c != 0).collect();
                if ftcode(&cn) as u32 != container {
                    *dont_cache = 1;
                    continue;
                }
            }
            if flags & 1 != 0 && (r32(lx, xo) > fsize || r32(lx, xo + 4) < fsize) {
                continue;
            }
            if flags & 6 != 0 {
                if ti.status != 1 {
                    continue;
                }
                if flags & 2 != 0 && (r32(lx, xo + 8) > ti.ep || r32(lx, xo + 12) < ti.ep) {
                    continue;
                }
                if flags & 4 != 0 && (r32(lx, xo + 16) > ti.nsections || r32(lx, xo + 20) < ti.nsections) {
                    continue;
                }
            }
            let rc = cx.report(im, name);
            if rc != 0 {
                return rc;
            }
        }
    }
    0
}

// ------------------------------------------------------------------ hashes

fn for_sets<R>(eng: &Eng, purpose: u32, htype: Option<u32>, mut f: impl FnMut(usize, &Img, &HashSet) -> Option<R>) -> Option<R> {
    for (i, im) in eng.imgs.iter().enumerate() {
        for s in &im.hashes {
            if s.r.a != purpose || htype.map_or(false, |h| s.r.b != h) {
                continue;
            }
            if purpose == HP_PESECT || purpose == HP_IMP {
                im.touch_pe();
                eng.last.store(now(), Relaxed);
            }
            let r = match &s.hash {
                Some(hx) => f(i, im, &HashSet::new(s.r.a, s.r.b, hx, im.fd(), s.r.off as u64)),
                None => None,
            };
            if r.is_some() {
                return r;
            }
        }
    }
    None
}

pub fn need_hash(eng: &Eng, purpose: u32, size: u32) -> u32 {
    let mut m = 0u32;
    for ht in 0..3 {
        if for_sets(eng, purpose, Some(ht), |_, _, h| if h.haswild || h.have_size(size) { Some(()) } else { None }).is_some() {
            m |= 1 << ht;
        }
    }
    m
}

pub fn have(eng: &Eng, purpose: u32, htype: u32, size: Option<u32>) -> bool {
    for_sets(eng, purpose, Some(htype), |_, _, h| match size {
        Some(s) => if h.have_size(s) { Some(()) } else { None },
        None => if h.haswild { Some(()) } else { None },
    })
    .is_some()
}

pub fn have_any(eng: &Eng, purpose: u32, htype: u32) -> bool {
    for_sets(eng, purpose, Some(htype), |_, _, h| if h.count() > 0 { Some(()) } else { None }).is_some()
}

pub fn hash_lookup(eng: &Eng, purpose: u32, htype: u32, hash: &[u8], size: u32) -> *const c_char {
    for_sets(eng, purpose, Some(htype), |i, _, h| h.lookup(hash, size).map(|n| intern(eng, i, n))).unwrap_or(std::ptr::null())
}

// ------------------------------------------------------------------ activity / idle

pub fn scan_begin(eng: &Eng) {
    eng.running.fetch_add(1, Relaxed);
}

static TOP: OnceLock<Mutex<HashMap<(u32, u32), (u64, Vec<u16>)>>> = OnceLock::new();
pub fn dump_stats() {
    if let Some(m) = TOP.get() {
        eprintln!("  (fields: group size, sigid, partno, flags | units)");
        let g = m.lock().unwrap();
        let mut v: Vec<_> = g.iter().collect();
        v.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
        for (k, (n, u)) in v.iter().take(15) {
            let us: Vec<String> = u.iter().map(|x| format!("{:x}", x)).collect();
            eprintln!("  root {} gref {:x} matches {} units {}", k.0, k.1, n, us.join(" "));
        }
    }
    let v: Vec<u64> = STAT.iter().map(|x| x.load(Relaxed)).collect();
    eprintln!("cse stats: cands ms per root {:?} anchors w2/w3/w4 per root, bmbits: {}", v[16..32].iter().map(|x| *x / 1000000).collect::<Vec<_>>(), BMINFO.get().map(|s| s.as_str()).unwrap_or(""));
    eprintln!("cse stats: bytes per root {:?} probes w2/w3/w4 {}/{}/{} findmatch {} matched {} scan_window calls {} time {:.1} ms of which process {:.1} ms", &v[..8], v[13], v[14], v[15], v[12], v[11], v[9], v[10] as f64 / 1e6, v[8] as f64 / 1e6);
}

pub fn scan_end(eng: &Eng) {
    if STATS.with(|s| *s) {
        dump_stats();
    }
    let mut v = eng.running.load(Relaxed);
    while v > 0 {
        match eng.running.compare_exchange_weak(v, v - 1, Relaxed, Relaxed) {
            Ok(_) => break,
            Err(x) => v = x,
        }
    }
    eng.last.store(now(), Relaxed);
}

pub fn release_idle(eng: &Eng, idle: u32) -> bool {
    if eng.running.load(Relaxed) != 0 || now() - eng.last.load(Relaxed) < idle as i64 {
        return false;
    }
    let mut any = false;
    let used = eng.used.swap(false, Relaxed);
    {
        for im in &eng.imgs {
            any |= im.release_pe();
            // mmap mode: also drop the other mapped pages from the process (they stay in the page cache, the next
            // scan maps them again with minor faults)
            if used {
                if let Some(m) = im.map {
                    unsafe {
                        libc::madvise(m.as_ptr() as *mut c_void, m.len(), libc::MADV_DONTNEED);
                    }
                }
            }
        }
    }
    any || used
}
