//! The compiled image file format, shared by the builder and the reader.
//!
//! ```text
//! header (HDR_LEN bytes, a multiple of 4096):
//!    0  magic "CLAMCIMG"
//!    8  format version (u32)
//!   12  header length (u32)
//!   16  number of sections (u32)
//!   20  number of sources (u32)
//!   24  key (32 bytes: SHA-256 of what the image was built for, see libclamav/cse.c)
//!   56  functionality level of the builder (u32)
//!   60  flags (u32, reserved)
//!   64  file length (u64)
//!  120  CRC-32 of the header and section table, computed with this field zeroed
//!  128  section table: kind, a, b, crc (u32 each), offset, length (u64 each); 32 bytes per section
//! sections (each 4096-aligned):
//!   SOURCES   per database file, in load order: name, size, mtime, flags, number of signatures compiled
//!   ROOT      the body and logical signatures of one target type (a = target)
//!   HASH      one hash table (a = purpose, b = hash type)
//!   NAMES     signature names, zlib-compressed blocks
//!   RESIDUAL  per source (a): what ClamAV loads itself, as (file name, content) records in load order
//!   BYTECODE  per source (a): the bytecodes of a signed database: (file name, kind, logical signature, content)
//!   IGNORE    the ignore list names applied while building
//! ```
//! A section's crc is checked when the section is read as a whole (SOURCES, RESIDUAL, BYTECODE, IGNORE); the
//! big sections (ROOT, HASH, NAMES) are read on demand and checked structurally instead (engine.rs).
#![allow(dead_code)]

pub const MAGIC: &[u8; 8] = b"CLAMCIMG";
pub const VERSION: u32 = 1;
pub const HDR_FIXED: usize = 128;
pub const SECENT: usize = 32;
pub const OFF_CRC: usize = 120;
pub const ALIGN: u64 = 4096;

pub const SEC_NAMES: u32 = 1;
pub const SEC_HASH: u32 = 2;
pub const SEC_ROOT: u32 = 3;
pub const SEC_RESIDUAL: u32 = 4;
pub const SEC_IGNORE: u32 = 6;
pub const SEC_SOURCES: u32 = 7;
pub const SEC_BYTECODE: u32 = 8;

/// source flags
pub const SRC_SIGNED: u32 = 1; // a signed database (.cvd/.cld): official names, trusted bytecode
pub const SRC_CONTAINER: u32 = 2; // a .cvd/.cld/.cud container

pub const GOLD: u32 = 0x9E37_79B1;
/// HASH sections: every SIZE_STRIDE-th distinct size is repeated in an index after the sizes
pub const SIZE_STRIDE: usize = 1024;
pub const MAXTARGET: usize = 15;
pub const ROOT_BLOCKS: usize = 18;

pub fn header_len(nsec: usize) -> usize {
    let n = HDR_FIXED + nsec * SECENT;
    n.div_ceil(ALIGN as usize) * ALIGN as usize
}

extern "C" {
    /// zlib's (libclamav links it, and uses it while loading)
    #[link_name = "crc32"]
    fn zlib_crc32(crc: std::ffi::c_ulong, buf: *const u8, len: std::ffi::c_uint) -> std::ffi::c_ulong;
}

/// CRC-32 (zlib's, the same as gzip's): the image is checked with code the load runs anyway
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub fn crc32(parts: &[&[u8]]) -> u32 {
    let mut c: std::ffi::c_ulong = 0;
    for p in parts {
        for chunk in p.chunks(1 << 30) {
            c = unsafe { zlib_crc32(c, chunk.as_ptr(), chunk.len() as std::ffi::c_uint) };
        }
    }
    c as u32
}

/// SHA-256 (FIPS 180-4), for image keys: computed on every load, so it is kept with the rest of the load's
/// code (a crate's implementation would map more of libclamav into every process for a few hundred bytes)
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    n: usize,
    len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    #[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
    pub fn new() -> Self {
        Sha256 { h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], buf: [0; 64], n: 0, len: 0 }
    }
    #[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
    fn block(h: &mut [u32; 8], b: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = *h;
        for i in 0..64 {
            let (a, e) = (v[0], v[4]);
            let t1 = v[7]
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & v[5]) ^ (!e & v[6]))
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
            v = [t1.wrapping_add(t2), a, v[1], v[2], v[3].wrapping_add(t1), e, v[5], v[6]];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    #[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
    pub fn update(&mut self, mut d: &[u8]) {
        self.len = self.len.wrapping_add(d.len() as u64);
        while !d.is_empty() {
            let k = (64 - self.n).min(d.len());
            self.buf[self.n..self.n + k].copy_from_slice(&d[..k]);
            self.n += k;
            d = &d[k..];
            if self.n == 64 {
                let b = self.buf;
                Self::block(&mut self.h, &b);
                self.n = 0;
            }
        }
    }
    #[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
    pub fn finish(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.n != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::Sha256;
    use sha2::Digest;

    #[test]
    fn sha256_matches_sha2() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        for n in (0..200).chain([447, 448, 511, 512, 513, 1000]) {
            let mut a = Sha256::new();
            // in uneven pieces, as the key is hashed
            for c in data[..n].chunks(37) {
                a.update(c);
            }
            assert_eq!(a.finish()[..], sha2::Sha256::digest(&data[..n])[..], "length {}", n);
        }
    }

    #[test]
    fn crc32_matches_gzip() {
        assert_eq!(super::crc32(&[b"123456789"]), 0xcbf43926);
        assert_eq!(super::crc32(&[b"1234", b"56789"]), 0xcbf43926);
    }
}

/// CRC of a header with the crc field taken as zero
#[cfg_attr(target_os = "linux", link_section = ".text.hot.cse")]
pub fn header_crc(hdr: &[u8], nsec: usize) -> u32 {
    let end = HDR_FIXED + nsec * SECENT;
    crc32(&[&hdr[..OFF_CRC], &[0u8; 4], &hdr[OFF_CRC + 4..end]])
}
