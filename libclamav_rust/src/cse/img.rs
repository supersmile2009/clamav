#![allow(dead_code)]
//! Image reader views (format.rs). Structures are checked when an image is opened (validate_*), the rest is
//! read with bounds-checked accessors: a corrupt image makes a lookup fail, never reads out of bounds.
pub use super::format::{GOLD, SEC_BYTECODE, SEC_HASH, SEC_NAMES, SEC_RESIDUAL, SEC_ROOT, SEC_SOURCES};
pub const HP_FILE: u32 = 0;
pub const HP_FP: u32 = 1;
pub const HP_PESECT: u32 = 2;
pub const HP_IMP: u32 = 3;
pub const EF_LSIG: u8 = 1;

#[derive(Clone, Copy, Debug)]
pub struct SecRef {
    pub kind: u32,
    pub a: u32,
    pub b: u32,
    pub off: usize,
    pub len: usize,
}
// ---------------------------------------------------------------- reader

/// pread() `len` bytes to `buf` from `off` (libc's, not std's: the load runs as little code outside its own as
/// it can)
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn pread_raw(fd: std::ffi::c_int, mut buf: *mut u8, mut len: usize, mut off: u64) -> Result<(), String> {
    while len > 0 {
        let n = unsafe { libc::pread(fd, buf as *mut std::ffi::c_void, len, off as libc::off_t) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.to_string());
        }
        if n == 0 {
            return Err("unexpected end of file".into());
        }
        buf = unsafe { buf.add(n as usize) };
        len -= n as usize;
        off += n as u64;
    }
    Ok(())
}

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub fn pread_exact(fd: std::ffi::c_int, buf: &mut [u8], off: u64) -> Result<(), String> {
    pread_raw(fd, buf.as_mut_ptr(), buf.len(), off)
}

/// `n` bytes from `off`, in a new buffer
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub fn pread_vec(fd: std::ffi::c_int, n: usize, off: u64) -> Result<Vec<u8>, String> {
    let mut v: Vec<u8> = Vec::with_capacity(n);
    pread_raw(fd, v.as_mut_ptr(), n, off)?;
    // SAFETY: all n bytes were written
    unsafe { v.set_len(n) };
    Ok(v)
}

#[inline]
pub fn r16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
#[inline]
pub fn r32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
#[inline]
pub fn r64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// A hash section's geometry and size index, read when the image is opened.
pub struct HashMeta {
    pub hdr: HashHdr,
    /// every SIZE_STRIDE-th distinct size
    pub index: Box<[u32]>,
    /// all distinct sizes, read on the first size check (the tables outside the PE part: every scanned file and
    /// embedded object is checked against them, one read then saves a pread per check)
    pub sizes: std::sync::OnceLock<Box<[u32]>>,
    pub keep_sizes: bool,
}

/// A hash table, looked up in the image file with pread() (in both modes): a lookup reads a few small pieces
/// (a bucket's bounds, its hashes, the matching entries' sizes and name), so neither the table's pages nor a copy
/// of it are in the process. A size check searches the distinct sizes (in memory, or one block of them found in
/// the sparse index). A read error panics, which the FFI boundary turns into a failed scan.
pub struct HashSet<'a> {
    pub purpose: u32,
    pub htype: u32,
    pub haswild: bool,
    m: &'a HashMeta,
    h: &'a HashHdr,
    fd: std::ffi::c_int,
    off: u64,
}

impl<'a> HashSet<'a> {
    pub fn new(purpose: u32, htype: u32, m: &'a HashMeta, fd: std::ffi::c_int, off: u64) -> Self {
        HashSet { purpose, htype, haswild: m.hdr.haswild, m, h: &m.hdr, fd, off }
    }
    pub fn count(&self) -> usize {
        self.h.n
    }
    fn pread(&self, o: usize, n: usize) -> Vec<u8> {
        pread_vec(self.fd, n, self.off + o as u64).expect("compiled image: hash table read failed")
    }
    /// cli_hm_have_size
    pub fn have_size(&self, size: u32) -> bool {
        let h = self.h;
        if self.m.keep_sizes {
            let all = self.m.sizes.get_or_init(|| self.pread(h.dsizes, h.nsizes * 4).chunks_exact(4).map(|c| r32(c, 0)).collect());
            return all.binary_search(&size).is_ok();
        }
        // the block of sizes that would hold it: after the last index entry <= size
        let k = self.m.index.partition_point(|&v| v <= size);
        if k == 0 {
            return false;
        }
        let base = (k - 1) * h.stride;
        let cnt = h.stride.min(h.nsizes - base);
        let d = self.pread(h.dsizes + base * 4, cnt * 4);
        let (mut lo, mut hi) = (0usize, cnt);
        while lo < hi {
            let m = (lo + hi) / 2;
            if r32(&d, m * 4) < size {
                lo = m + 1;
            } else {
                hi = m;
            }
        }
        lo < cnt && r32(&d, lo * 4) == size
    }
    /// first entry (load order) with this hash and size (size 0 = wildcard entries)
    pub fn lookup(&self, hash: &[u8], size: u32) -> Option<u32> {
        let h = self.h;
        let hash = &hash[..h.hlen.min(hash.len())];
        if hash.len() < 4 {
            return None;
        }
        let top = (u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) >> (32 - h.bbits)) as usize;
        let b = self.pread(h.buckets + top * 4, 8);
        let (lo0, hi0) = (r32(&b, 0) as usize, r32(&b, 4) as usize);
        if lo0 > hi0 || hi0 > h.n {
            panic!("compiled image: bad hash bucket");
        }
        // entries with the same hash are next to each other, all in its bucket
        let hs = self.pread(h.hashes + lo0 * h.hlen, (hi0 - lo0) * h.hlen);
        let at = |i: usize| &hs[i * h.hlen..(i + 1) * h.hlen];
        let (mut lo, mut hi) = (0usize, hi0 - lo0);
        while lo < hi {
            let m = (lo + hi) / 2;
            if at(m) < hash {
                lo = m + 1;
            } else {
                hi = m;
            }
        }
        let mut end = lo;
        while end < hi0 - lo0 && at(end) == hash {
            end += 1;
        }
        if end == lo {
            return None;
        }
        let (i0, cnt) = (lo0 + lo, end - lo);
        let sizes = self.pread(h.sizes + i0 * 4, cnt * 4);
        let i = (0..cnt).find(|&i| r32(&sizes, i * 4) == size)?;
        Some(r32(&self.pread(h.names + (i0 + i) * 4, 4), 0))
    }
}

#[derive(Clone, Copy)]
pub struct Anchors<'a> {
    pub n: u32,
    pub bmbits: u32,
    pub dirbits: u32,
    pub bm: &'a [u8],
    pub dir: &'a [u8],
    pub recs: &'a [u8],
}

pub struct RootView<'a> {
    pub lext: &'a [u8],
    pub ext: &'a [u8],
    pub glist: &'a [u8],
    pub target: u32,
    pub nentries: u32,
    pub nlsigs: u32,
    pub npartsigs: u32,
    pub maxpatlen: u32,
    pub entries: &'a [u8],
    pub offsets: &'a [u8],
    pub bodies: &'a [u8],
    pub lsigs: &'a [u8],
    pub strings: &'a [u8],
    pub always: &'a [u8],
    pub a: [Anchors<'a>; 3], // widths 2,3,4
}

impl<'a> RootView<'a> {
    pub fn new(target: u32, d: &'a [u8]) -> Self {
        let blk = |i: usize| -> &'a [u8] {
            let o = r64(d, 64 + i * 16) as usize;
            let l = r64(d, 64 + i * 16 + 8) as usize;
            &d[o..o + l]
        };
        let anc = |k: usize, base: usize| Anchors { n: r32(d, (5 + k * 3) * 4), bmbits: r32(d, (6 + k * 3) * 4), dirbits: r32(d, (7 + k * 3) * 4), bm: blk(base), dir: blk(base + 1), recs: blk(base + 2) };
        RootView {
            lext: blk(17),
            ext: blk(15),
            glist: blk(16),
            target,
            nentries: r32(d, 0),
            nlsigs: r32(d, 4),
            npartsigs: r32(d, 8),
            maxpatlen: r32(d, 12),
            entries: blk(0),
            offsets: blk(1),
            bodies: blk(2),
            lsigs: blk(3),
            strings: blk(4),
            always: blk(5),
            a: [anc(0, 6), anc(1, 9), anc(2, 12)],
        }
    }
}

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
fn blk_ok(d: &[u8], len: usize, i: usize) -> Result<(usize, usize), String> {
    let o = r64(d, 64 + i * 16);
    let l = r64(d, 64 + i * 16 + 8);
    match o.checked_add(l) {
        Some(e) if e <= len as u64 => Ok((o as usize, l as usize)),
        _ => Err(format!("root block {} out of bounds", i)),
    }
}

/// the bytes of a ROOT section's header (its fields and block table)
pub const ROOT_HDR: usize = 64 + super::format::ROOT_BLOCKS * 16;

/// The structure of a ROOT section, as far as the matching code relies on it without further checks.
pub fn validate_root(d: &[u8]) -> Result<(), String> {
    validate_root_hdr(d, d.len())
}

/// The same from its header (at least ROOT_HDR bytes) and the section's length.
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub fn validate_root_hdr(d: &[u8], len: usize) -> Result<(), String> {
    if d.len() < ROOT_HDR || len < ROOT_HDR {
        return Err("root section too short".into());
    }
    let mut b = [(0usize, 0usize); super::format::ROOT_BLOCKS];
    for (i, x) in b.iter_mut().enumerate() {
        *x = blk_ok(d, len, i)?;
    }
    for (i, rec) in [(0usize, 12usize), (1, 24), (3, 16), (15, 24), (16, 4), (17, 28)] {
        if b[i].1 % rec != 0 {
            return Err(format!("root block {} size", i));
        }
    }
    for k in 0..3 {
        let n = r32(d, (5 + k * 3) * 4) as usize;
        let bmbits = r32(d, (6 + k * 3) * 4);
        let dirbits = r32(d, (7 + k * 3) * 4);
        if n == 0 {
            continue;
        }
        let ok = if k == 0 { bmbits == 16 && dirbits == 16 } else { (12..=25).contains(&bmbits) && (8..=22).contains(&dirbits) };
        if !ok {
            return Err("anchor table geometry".into());
        }
        let (bm, dir, recs) = (b[6 + k * 3].1, b[7 + k * 3].1, b[8 + k * 3].1);
        if bm < ((1usize << bmbits) / 8).max(8) || dir < ((1usize << dirbits) + 1) * 4 || recs % 16 != 0 || recs / 16 < n {
            return Err("anchor table size".into());
        }
    }
    Ok(())
}

/// A HASH section's geometry, from its 32-byte header and its length (checked).
#[derive(Clone, Default)]
pub struct HashHdr {
    pub n: usize,
    pub hlen: usize,
    pub bbits: u32,
    pub nsizes: usize,
    pub haswild: bool,
    pub stride: usize,
    pub buckets: usize,
    pub hashes: usize,
    pub sizes: usize,
    pub names: usize,
    pub dsizes: usize,
    pub index: usize,
    pub nindex: usize,
}

#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub fn hash_hdr(h: &[u8], len: usize) -> Result<HashHdr, String> {
    if h.len() < 32 || len < 32 {
        return Err("hash section too short".into());
    }
    let n = r32(h, 0) as u64;
    let hlen = r32(h, 4) as u64;
    let bbits = r32(h, 8);
    let nsizes = r32(h, 12) as u64;
    let stride = r32(h, 20) as u64;
    if !matches!(hlen, 8 | 16 | 20 | 32) || !(1..=24).contains(&bbits) || stride == 0 {
        return Err("hash table geometry".into());
    }
    let mut hashes = 32 + ((1u64 << bbits) + 1) * 4;
    hashes = hashes.div_ceil(8) * 8;
    let mut sizes = hashes + n * hlen;
    sizes = sizes.div_ceil(8) * 8;
    let names = sizes + n * 4;
    let dsizes = names + n * 4;
    let index = dsizes + nsizes * 4;
    let nindex = nsizes.div_ceil(stride);
    if index + nindex * 4 > len as u64 {
        return Err("hash table size".into());
    }
    Ok(HashHdr {
        n: n as usize,
        hlen: hlen as usize,
        bbits,
        nsizes: nsizes as usize,
        haswild: r32(h, 16) != 0,
        stride: stride as usize,
        buckets: 32,
        hashes: hashes as usize,
        sizes: sizes as usize,
        names: names as usize,
        dsizes: dsizes as usize,
        index: index as usize,
        nindex: nindex as usize,
    })
}

/// HASH section header against its length
pub fn validate_hash(d: &[u8]) -> Result<(), String> {
    hash_hdr(d, d.len()).map(|_| ())
}
