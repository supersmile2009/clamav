//! Pieces shared by the image builder: constants, the anchor heuristics, ldb tokenizing, a fast hasher.
use super::pattern::*;

// hash purposes (the HASH sections' first id; CSE_HP_* in cse.h)
pub const HP_FILE: u32 = 0;
pub const HP_FP: u32 = 1;
pub const HP_PESECT: u32 = 2;
pub const HP_IMP: u32 = 3;

pub fn byte_weight() -> [f32; 256] {
    // rough log-frequency of bytes in mail, documents and executables: 0x00/0xff and ASCII text are common
    let mut w = [1.0f32; 256];
    w[0] = 40.0;
    w[0xff] = 12.0;
    w[0x20] = 20.0;
    for c in b'a'..=b'z' {
        w[c as usize] = 8.0;
    }
    for c in b'A'..=b'Z' {
        w[c as usize] = 4.0;
    }
    for c in b'0'..=b'9' {
        w[c as usize] = 5.0;
    }
    for &c in b"\r\n\t.,;:=\"'<>/()-_" {
        w[c as usize] = 6.0;
    }
    for c in 1..8 {
        w[c] = 4.0;
    }
    w[0x8b] = 3.0;
    w[0x89] = 3.0;
    w[0xe8] = 3.0;
    w[0x45] = 6.0;
    w
}

pub fn choose_check(post: &[u16], aw: usize, aoff: usize) -> (i8, u32, u32) {
    let mut lim = post.len();
    for (i, &u) in post.iter().enumerate() {
        if u & M_META == M_SPECIAL {
            lim = i;
            break;
        }
    }
    let lim = lim.min(127 + 4);
    let unit_mask = |u: u16| -> (u8, u8, u32) {
        // (value, mask, bits of information)
        let c = (u & 0xff) as u8;
        match u & M_META {
            M_CHAR => (c, 0xff, if c == 0 { 3 } else { 8 }),
            M_NOCASE => {
                if c.is_ascii_alphabetic() {
                    (c & 0xdf, 0xdf, 6)
                } else {
                    (c, 0xff, if c == 0 { 3 } else { 8 })
                }
            }
            M_NIB_HI => (c & 0xf0, 0xf0, 4),
            M_NIB_LO => (c & 0x0f, 0x0f, 4),
            _ => (0, 0, 0),
        }
    };
    let mut best = (0u32, 0usize);
    if lim >= 4 {
        for s0 in 0..=lim - 4 {
            if s0 > 127 {
                break;
            }
            let mut bits = 0;
            for k in s0..s0 + 4 {
                if k >= aoff && k < aoff + aw {
                    continue; // already checked by the anchor
                }
                bits += unit_mask(post[k]).2;
            }
            if bits > best.0 {
                best = (bits, s0);
            }
        }
    }
    if best.0 < 8 {
        return (0, 0, 0);
    }
    let (mut val, mut mask) = (0u32, 0u32);
    for k in 0..4 {
        let (v, m, _) = unit_mask(post[best.1 + k]);
        val |= (v as u32) << (8 * k);
        mask |= (m as u32) << (8 * k);
    }
    (best.1 as i8, val, mask)
}

pub fn ldbtokenize(s: &str, delim: char, token_skip: usize) -> Vec<&str> {
    let b = s.as_bytes();
    let d = delim as u8;
    let mut out = Vec::new();
    let mut i = 0;
    let mut within = false;
    loop {
        let start = i;
        let found_n = out.len() + 1;
        while i < b.len() {
            if !within && b[i] == d {
                break;
            } else if found_n > token_skip && i > 0 && b[i - 1] != b'\\' && b[i] == b'/' {
                within = !within;
            }
            i += 1;
        }
        out.push(&s[start..i]);
        if i >= b.len() {
            break;
        }
        i += 1;
        if out.len() >= 70 {
            break;
        }
    }
    out
}

#[derive(Default, Clone, Copy)]
pub struct Fx(u64);
impl std::hash::Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for &x in b {
            self.0 = (self.0.rotate_left(5) ^ x as u64).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
        }
    }
    fn write_u64(&mut self, x: u64) {
        self.0 = (self.0.rotate_left(5) ^ x).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}

/// windows usable as anchors: (width, start, canonical key, case variants) over static units before the first special
pub fn windows(post: &[u16], mut f: impl FnMut(usize, usize, u32, u32)) {
    let mut lim = post.len().min(128);
    for (i, &u) in post.iter().enumerate() {
        if u & M_META == M_SPECIAL {
            lim = i;
            break;
        }
    }
    let mut found = false;
    for w in [4usize, 3, 2] {
        if lim < w || found {
            continue;
        }
        'win: for s0 in 0..=lim - w {
            let mut key = 0u32;
            let mut nv = 1u32;
            for k in 0..w {
                let u = post[s0 + k];
                if u & M_WILD != 0 {
                    continue 'win;
                }
                let c = (u & 0xff) as u8;
                if u & M_NOCASE != 0 && c.is_ascii_alphabetic() {
                    nv *= 2;
                }
                key |= (c as u32) << (8 * k);
            }
            found = true;
            f(w, s0, key, nv);
        }
    }
}
