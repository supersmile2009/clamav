//! Writing pattern bodies in the image format.
use super::pattern::*;

fn pad(v: &mut Vec<u8>, a: usize) {
    while v.len() % a != 0 {
        v.push(0);
    }
}
fn p16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn p32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

pub fn write_body(v: &mut Vec<u8>, b: &Body) {
    let start = v.len();
    let simple = b.prefix_length == [0, 0, 0] && b.specials.is_empty() && b.boundary == 0 && b.ch == [M_IGNORE, M_IGNORE] && b.length[1] == b.length[0] && b.length[2] == b.length[0] && b.units.len() < 0x8000 && b.sigopts & OPT_WIDE == 0;
    if simple {
        // 4-byte header: nunits | 0x8000, depth, units16; then the units
        let u16s = b.units.iter().any(|&u| u > 0xff);
        p16(v, b.units.len() as u16 | 0x8000);
        v.push(b.depth);
        v.push(u16s as u8);
        for &u in &b.units {
            if u16s {
                p16(v, u);
            } else {
                v.push(u as u8);
            }
        }
        let _ = start;
        return;
    }
    p16(v, b.units.len() as u16);
    for x in b.prefix_length {
        p16(v, x);
    }
    for x in b.length {
        p16(v, x);
    }
    for x in b.ch {
        p16(v, x);
    }
    v.push(b.ch_mindist[0] as u8);
    v.push(b.ch_mindist[1] as u8);
    v.push(b.ch_maxdist[0] as u8);
    v.push(b.ch_maxdist[1] as u8);
    p16(v, b.boundary);
    p16(v, b.specials.len() as u16);
    p16(v, b.special_pattern);
    v.push(b.sigopts);
    v.push(b.depth);
    debug_assert_eq!(v.len() - start, 30);
    let u16s = b.units.iter().any(|&u| u > 0xff);
    p16(v, u16s as u16);
    for &u in &b.units {
        if u16s {
            p16(v, u);
        } else {
            v.push(u as u8);
        }
    }
    pad(v, 4);
    for s in &b.specials {
        v.push(s.kind);
        v.push(s.negative as u8);
        p16(v, s.num);
        p16(v, s.len[0]);
        p16(v, s.len[1]);
        let mut data = Vec::new();
        match s.kind {
            SP_ALT_CHAR | SP_ALT_STR_FIXED => data.extend_from_slice(&s.data),
            SP_ALT_STR => {
                for (u, uniq) in &s.alts {
                    p16(&mut data, u.len() as u16);
                    p16(&mut data, *uniq as u16);
                    for &x in u {
                        p16(&mut data, x);
                    }
                }
            }
            _ => {}
        }
        p32(v, data.len() as u32);
        v.extend_from_slice(&data);
        pad(v, 4);
    }
}

pub fn bits_for(n: usize, per: usize, lo: u32, hi: u32) -> u32 {
    let want = (n.max(1) * per).next_power_of_two().trailing_zeros();
    want.clamp(lo, hi)
}
