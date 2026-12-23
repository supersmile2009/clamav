#![allow(dead_code)]
//! Runtime: candidate generation from the anchor index, then ClamAV's own verification and
//! bookkeeping (ac_findmatch, the partial-signature offset matrix, lsig_sub_matched, lsig_eval).
use super::consts::*;
use super::img::*;

pub const SCANBUFF: usize = 0x20000;

const TRACKLEN: usize = 8;

static BOUNDARY: [u8; 256] = {
    let mut t = [0u8; 256];
    t[10] = 2;
    t[13] = 2;
    t[32] = 3;
    t[34] = 2;
    t[39] = 2;
    t[45] = 3;
    t[46] = 1;
    t[47] = 3;
    t[60] = 1;
    t[61] = 2;
    t[62] = 2;
    t[64] = 1;
    t[95] = 3;
    t
};

#[inline]
fn isalnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

pub struct BodyView<'a> {
    d: &'a [u8], // starts at the record
    u16s: bool,
    pub nunits: usize,
    pub prefix_length: [u32; 3],
    pub length: [u32; 3],
    pub ch: [u16; 2],
    pub ch_mindist: [u32; 2],
    pub ch_maxdist: [u32; 2],
    pub boundary: u16,
    pub nspecials: usize,
    pub special_pattern: i32,
    pub sigopts: u8,
    pub depth: u32,
    specials_off: usize,
    simple: bool,
}

impl<'a> BodyView<'a> {
    #[inline]
    pub fn new(bodies: &'a [u8], off: usize) -> Self {
        let d = &bodies[off..];
        let h0 = r16(d, 0);
        if h0 & 0x8000 != 0 {
            // simple body: 4-byte header, no prefix/specials/boundaries/ch
            let n = (h0 & 0x7fff) as u32;
            return BodyView {
                d: &d[4..],
                u16s: d[3] != 0,
                nunits: n as usize,
                prefix_length: [0; 3],
                length: [n; 3],
                ch: [M_IGNORE, M_IGNORE],
                ch_mindist: [0; 2],
                ch_maxdist: [0; 2],
                boundary: 0,
                nspecials: 0,
                special_pattern: 0,
                sigopts: 0,
                depth: d[2] as u32,
                specials_off: 0,
                simple: true,
            };
        }
        let nunits = r16(d, 0) as usize;
        let u16s = r16(d, 30) != 0;
        let specials_off = (32 + nunits * if u16s { 2 } else { 1 } + 3) / 4 * 4;
        BodyView {
            d,
            u16s,
            nunits,
            prefix_length: [r16(d, 2) as u32, r16(d, 4) as u32, r16(d, 6) as u32],
            length: [r16(d, 8) as u32, r16(d, 10) as u32, r16(d, 12) as u32],
            ch: [r16(d, 14), r16(d, 16)],
            ch_mindist: [d[18] as u32, d[19] as u32],
            ch_maxdist: [d[20] as u32, d[21] as u32],
            boundary: r16(d, 22),
            nspecials: r16(d, 24) as usize,
            special_pattern: r16(d, 26) as i32,
            sigopts: d[28],
            depth: d[29] as u32,
            specials_off,
            simple: false,
        }
    }
    #[inline]
    pub fn unit(&self, i: usize) -> u16 {
        let base = if self.simple { 0 } else { 32 };
        if self.u16s {
            r16(self.d, base + i * 2)
        } else {
            self.d[base + i] as u16
        }
    }
    fn special(&self, idx: usize) -> (u8, bool, u16, [u16; 2], &'a [u8]) {
        let mut o = self.specials_off;
        for _ in 0..idx {
            let dl = r32(self.d, o + 8) as usize;
            o += (12 + dl + 3) / 4 * 4;
        }
        let dl = r32(self.d, o + 8) as usize;
        (self.d[o], self.d[o + 1] != 0, r16(self.d, o + 2), [r16(self.d, o + 4), r16(self.d, o + 6)], &self.d[o + 12..o + 12 + dl])
    }
}

struct Fm<'a, 'b> {
    buf: &'b [u8],
    offset: u32, // bp of the key (buffer offset)
    fileoffset: u32,
    length: u32,
    p: &'b BodyView<'a>,
    start: u32,
    end: u32,
}

#[inline]
fn match_char2(p: u16, b: u8) -> bool {
    match p & M_META {
        M_CHAR => (p as u8) == b,
        M_NOCASE => (p & 0xff) as u8 == nocase(b),
        M_IGNORE => true,
        M_NIB_HI => (p & 0xf0) as u8 == (b & 0xf0),
        M_NIB_LO => (p & 0x0f) as u8 == (b & 0x0f),
        _ => false,
    }
}

impl<'a, 'b> Fm<'a, 'b> {
    /// ac_findmatch_special: >0 movement, 0 fail, <0 resolved in a branch
    fn special(&mut self, bp: u32, pp: i32, specialcnt: i32, rev: bool) -> i32 {
        let b = self.buf[bp as usize];
        let (kind, negative, num, len, data) = self.p.special(specialcnt as usize);
        let mut m: i32 = negative as i32;
        match kind {
            SP_ALT_CHAR => {
                for j in 0..num as usize {
                    let c = data[j];
                    if b == c {
                        m = !negative as i32;
                        break;
                    } else if b < c {
                        break;
                    }
                }
            }
            SP_ALT_STR_FIXED => {
                let l = len[0] as u32;
                let subbp;
                if !rev {
                    if bp + l > self.length {
                        return m;
                    }
                    subbp = bp;
                } else {
                    if bp < l.wrapping_sub(1) {
                        return m;
                    }
                    subbp = bp - (l - 1);
                }
                m *= l as i32;
                let s = &self.buf[subbp as usize..(subbp + l) as usize];
                for j in 0..num as usize {
                    let alt = &data[j * l as usize..(j + 1) * l as usize];
                    match s.cmp(alt) {
                        std::cmp::Ordering::Equal => {
                            m = (!negative) as i32 * l as i32;
                            break;
                        }
                        std::cmp::Ordering::Less => break,
                        _ => {}
                    }
                }
            }
            SP_ALT_STR => {
                let mut o = 0usize;
                for _ in 0..num {
                    let alen = r16(data, o) as u32;
                    let uniq = r16(data, o + 2) != 0;
                    let units = o + 4;
                    o += 4 + 2 * alen as usize;
                    let subbp;
                    if !rev {
                        if bp + alen > self.length {
                            continue;
                        }
                        subbp = bp;
                    } else {
                        if bp < alen.wrapping_sub(1) {
                            continue;
                        }
                        subbp = bp.wrapping_sub(alen.wrapping_sub(1));
                    }
                    m = 1;
                    for j in 0..alen as usize {
                        if !match_char2(r16(data, units + j * 2), self.buf[subbp as usize + j]) {
                            m = 0;
                            break;
                        }
                    }
                    if m != 0 {
                        if uniq {
                            m = alen as i32;
                            break;
                        }
                        let r = if !rev { self.forward(subbp + alen, pp + 1, specialcnt + 1) } else { self.backward(subbp.wrapping_sub(1), pp - 1, specialcnt - 1) };
                        if r != 0 {
                            return -1;
                        }
                        m = 0;
                    }
                }
            }
            SP_LINE => {
                if b == b'\n' {
                    m = !negative as i32;
                } else if b == b'\r' && bp + 1 < self.length && self.buf[bp as usize + 1] == b'\n' {
                    m = (!negative) as i32 * 2;
                }
            }
            SP_BOUNDARY => {
                if BOUNDARY[b as usize] != 0 {
                    m = !negative as i32;
                }
            }
            SP_WORD => {
                if !isalnum(b) {
                    m = !negative as i32;
                }
            }
            _ => m = 0,
        }
        m
    }

    fn backward(&mut self, mut bp: u32, pp: i32, mut specialcnt: i32) -> i32 {
        let filestart: u32;
        if self.p.prefix_length[0] != 0 && pp >= 0 {
            let mut i = pp;
            loop {
                if bp as usize >= self.buf.len() {
                    return 0;
                }
                let u = self.p.unit(i as usize);
                if u & M_META == M_SPECIAL {
                    let m = self.special(bp, i, specialcnt, true);
                    if m <= 0 {
                        return m;
                    }
                    bp = bp.wrapping_add(1).wrapping_sub(m as u32);
                    specialcnt -= 1;
                } else if !match_char2(u, self.buf[bp as usize]) {
                    return 0;
                }
                if i == 0 || bp == 0 {
                    break;
                }
                bp -= 1;
                i -= 1;
            }
            self.start = bp;
            filestart = self.fileoffset.wrapping_sub(self.offset).wrapping_add(bp);
        } else if self.p.prefix_length[0] != 0 {
            // a branch that consumed the whole prefix (C would read unit -1 here)
            bp = bp.wrapping_add(1);
            self.start = bp;
            filestart = self.fileoffset.wrapping_sub(self.offset).wrapping_add(bp);
        } else {
            bp = self.offset;
            self.start = bp;
            filestart = self.fileoffset;
        }
        let bd = self.p.boundary;
        let buf = self.buf;
        if bd & B_LEFT != 0 {
            let mut m = bd & B_LEFT_NEG != 0;
            if filestart == 0 || (bp != 0 && (BOUNDARY[buf[bp as usize - 1] as usize] == 1 || BOUNDARY[buf[bp as usize - 1] as usize] == 3)) {
                m = !m;
            }
            if !m {
                return 0;
            }
        }
        if bd & L_LEFT != 0 {
            let mut m = bd & L_LEFT_NEG != 0;
            if filestart == 0 || (bp != 0 && buf[bp as usize - 1] == b'\n') {
                m = !m;
            }
            if !m {
                return 0;
            }
        }
        if bd & W_LEFT != 0 {
            let mut m = bd & W_LEFT_NEG != 0;
            if filestart == 0 {
                m = !m;
            } else if self.p.sigopts & OPT_WIDE != 0 {
                if filestart.wrapping_sub(1) == 0 {
                    m = !m;
                }
                if bp.wrapping_sub(1) != 0 && bp != 0 && !(isalnum(buf[(bp as usize).wrapping_sub(2)]) && buf[bp as usize - 1] == 0) {
                    m = !m;
                }
            } else if bp != 0 && !isalnum(buf[bp as usize - 1]) {
                m = !m;
            }
            if !m {
                return 0;
            }
        }
        if self.p.ch[0] & M_IGNORE == 0 {
            if self.p.ch_mindist[0] + 1 > bp {
                return 0;
            }
            bp -= self.p.ch_mindist[0] + 1;
            let mut m = false;
            let mut i = self.p.ch_mindist[0];
            while i <= self.p.ch_maxdist[0] {
                m = match_char2(self.p.ch[0], buf[bp as usize]);
                if m {
                    break;
                }
                if bp == 0 {
                    return 0;
                }
                bp -= 1;
                i += 1;
            }
            if !m {
                return 0;
            }
        }
        let _ = &mut specialcnt;
        1
    }

    fn forward(&mut self, mut bp: u32, pp: i32, mut specialcnt: i32) -> i32 {
        let mut i = pp as u32;
        let pl = self.p.prefix_length[0];
        while i < self.p.length[0] && bp < self.length {
            let u = self.p.unit((pl + i) as usize);
            if u & M_META == M_SPECIAL {
                let m = self.special(bp, i as i32, specialcnt, false);
                if m <= 0 {
                    return m;
                }
                bp = bp + (m as u32) - 1;
                specialcnt += 1;
            } else if !match_char2(u, self.buf[bp as usize]) {
                return 0;
            }
            bp += 1;
            i += 1;
        }
        self.end = bp;
        let bd = self.p.boundary;
        let buf = self.buf;
        let length = self.length;
        if bd & B_RIGHT != 0 {
            let mut m = bd & B_RIGHT_NEG != 0;
            if (length as usize) <= SCANBUFF && (bp == length || BOUNDARY[buf[bp as usize] as usize] >= 2) {
                m = !m;
            }
            if !m {
                return 0;
            }
        }
        if bd & L_RIGHT != 0 {
            let mut m = bd & L_RIGHT_NEG != 0;
            if (length as usize) <= SCANBUFF && (bp == length || buf[bp as usize] == b'\n' || (buf[bp as usize] == b'\r' && bp + 1 < length && buf[bp as usize + 1] == b'\n')) {
                m = !m;
            }
            if !m {
                return 0;
            }
        }
        if bd & W_RIGHT != 0 {
            let mut m = bd & W_RIGHT_NEG != 0;
            if (length as usize) <= SCANBUFF {
                if bp == length {
                    m = !m;
                } else if self.p.sigopts & OPT_WIDE != 0 && bp + 1 < length {
                    if !(isalnum(buf[bp as usize]) && buf[bp as usize + 1] == 0) {
                        m = !m;
                    }
                } else if !isalnum(buf[bp as usize]) {
                    m = !m;
                }
            }
            if !m {
                return 0;
            }
        }
        if self.p.ch[1] & M_IGNORE == 0 {
            bp += self.p.ch_mindist[1];
            let mut m = false;
            let mut k = self.p.ch_mindist[1];
            while k <= self.p.ch_maxdist[1] {
                if bp >= length {
                    return 0;
                }
                m = match_char2(self.p.ch[1], buf[bp as usize]);
                if m {
                    break;
                }
                bp += 1;
                k += 1;
            }
            if !m {
                return 0;
            }
        }
        let _ = &mut specialcnt;
        self.backward(self.offset.wrapping_sub(1), self.p.prefix_length[0] as i32 - 1, self.p.special_pattern - 1)
    }
}

/// A simple body (no prefix, specials, boundaries or anchored characters) at buffer offset bp, checked in one go,
/// key included: Some(match). None: it isn't a simple body. Short runs like 00 00 match so often in program code
/// that the general way (BodyView, findmatch) took most of the scan.
#[inline(always)]
pub fn simple_match(bodies: &[u8], off: usize, buf: &[u8], bp: usize) -> Option<Option<(u32, u32)>> {
    let d = &bodies[off..];
    let h0 = r16(d, 0);
    if h0 & 0x8000 == 0 {
        return None;
    }
    let n = (h0 & 0x7fff) as usize;
    let b = match buf.get(bp..bp + n) {
        Some(b) => b,
        None => return Some(None),
    };
    let ok = if d[3] == 0 {
        let u = &d[4..4 + n];
        // most are a few bytes: no memcmp call for them
        if n <= 8 { u.iter().zip(b).all(|(x, y)| x == y) } else { u == b }
    } else {
        d[4..4 + 2 * n].chunks_exact(2).zip(b).all(|(u, &c)| match_char2(u16::from_le_bytes([u[0], u[1]]), c))
    };
    Some(if ok { Some((bp as u32, (bp + n) as u32)) } else { None })
}

/// ac_findmatch: (start, end) buffer offsets
#[inline]
pub fn findmatch(buf: &[u8], offset: u32, fileoffset: u32, p: &BodyView) -> Option<(u32, u32)> {
    let length = buf.len() as u32;
    if offset + p.length[1] > length || p.prefix_length[1] > offset {
        return None;
    }
    let mut f = Fm { buf, offset, fileoffset, length, p, start: 0, end: 0 };
    let sc = p.special_pattern;
    if f.forward(offset + p.depth, p.depth as i32, sc) != 0 {
        Some((f.start, f.end))
    } else {
        None
    }
}
