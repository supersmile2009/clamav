//! Body pattern compiler: a port of ClamAV's hex-signature semantics
//! (cli_add_content_match_pattern, cli_sigopts_handler, cli_ac_addsig, ac_special_altstr,
//! cli_ac_addpatt's depth rule, cli_caloff's offset decoding). The output is one `Body` per pattern
//! part with exactly the fields ClamAV's matcher reads, so the verification (verify.rs) can follow
//! ac_findmatch step by step.

pub use super::super::consts::*;

const AC_MINDEPTH: usize = 2;
const AC_MAXDEPTH: usize = 3;
const AC_CH_MAXDIST: u32 = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Special {
    pub kind: u8,
    pub negative: bool,
    pub num: u16,
    pub len: [u16; 2],
    /// ALT_CHAR: sorted bytes; ALT_STR_FIXED: sorted strings, num*len[0] bytes
    pub data: Vec<u8>,
    /// ALT_STR: (units, unique)
    pub alts: Vec<(Vec<u16>, bool)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Body {
    /// all units, prefix first
    pub units: Vec<u16>,
    pub prefix_length: [u16; 3],
    pub length: [u16; 3],
    pub ch: [u16; 2],
    pub ch_mindist: [u32; 2],
    pub ch_maxdist: [u32; 2],
    pub boundary: u16,
    pub sigopts: u8,
    pub special_pattern: u16,
    pub depth: u8,
    pub specials: Vec<Special>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Offset {
    pub offdata: [u32; 4],
    pub min: u32,
    pub max: u32,
}

pub type R<T> = Result<T, String>;

/// str.c cli_strtok: field `fieldno` split on `delim`, runs of delimiters collapse, empty -> None
pub fn cli_strtok(line: &str, fieldno: usize, delim: u8) -> Option<&str> {
    let b = line.as_bytes();
    let (mut counter, mut i) = (0usize, 0usize);
    while i < b.len() && counter != fieldno {
        if b[i] == delim {
            counter += 1;
            while i + 1 < b.len() && b[i + 1] == delim {
                i += 1;
            }
        }
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    let mut j = i;
    while j < b.len() && b[j] != delim {
        j += 1;
    }
    if i == j {
        None
    } else {
        Some(&line[i..j])
    }
}

fn hexval(c: u8) -> R<u16> {
    match c {
        b'0'..=b'9' => Ok((c - b'0') as u16),
        b'a'..=b'f' => Ok((c - b'a' + 10) as u16),
        b'A'..=b'F' => Ok((c - b'A' + 10) as u16),
        _ => Err(format!("bad hex char {:?}", c as char)),
    }
}

/// cli_hex2ui / cli_realhex2ui
pub fn hex2ui(h: &[u8]) -> R<Vec<u16>> {
    if h.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut v = Vec::with_capacity(h.len() / 2);
    let mut i = 0;
    while i < h.len() {
        let (a, b) = (h[i], h[i + 1]);
        let u = if a == b'?' && b == b'?' {
            M_IGNORE
        } else if b == b'?' {
            (hexval(a)? << 4) | M_NIB_HI
        } else if a == b'?' {
            hexval(b)? | M_NIB_LO
        } else if a == b'(' {
            if b != b')' {
                return Err("bad ( in hex".into());
            }
            M_SPECIAL
        } else {
            (hexval(a)? << 4) | hexval(b)?
        };
        v.push(u);
        i += 2;
    }
    Ok(v)
}

fn hex2str(h: &[u8]) -> R<Vec<u8>> {
    if h.len() % 2 != 0 {
        return Err("odd hex".into());
    }
    let mut v = Vec::with_capacity(h.len() / 2);
    for c in h.chunks(2) {
        v.push(((hexval(c[0])? << 4) | hexval(c[1])?) as u8);
    }
    Ok(v)
}

#[inline]
pub fn nocase(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

fn isnumber(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

fn atoi(s: &str) -> u32 {
    // C atoi on a validated number (wraps like the C code would for huge values)
    let mut v: u64 = 0;
    for c in s.bytes() {
        if !c.is_ascii_digit() {
            break;
        }
        v = v.wrapping_mul(10).wrapping_add((c - b'0') as u64);
    }
    v as u32
}

/// cli_caloff with info == NULL (decode). target: 1 PE, 6 ELF, 9 MACHO allow exe-relative offsets.
pub fn decode_offset(off: &str, target: u32) -> R<Offset> {
    let mut o = Offset::default();
    if off == "*" {
        o.offdata[0] = OFF_ANY;
        o.min = OFF_ANY;
        o.max = OFF_ANY;
        return Ok(o);
    }
    if off.len() > 64 {
        return Err("offset too long".into());
    }
    let (base, shift) = match off.find(',') {
        Some(p) => {
            let s = &off[p + 1..];
            if !isnumber(s) {
                return Err("bad shift".into());
            }
            (&off[..p], atoi(s))
        }
        None => (off, 0),
    };
    o.offdata[2] = shift;
    o.min = OFF_NONE;
    o.max = OFF_NONE;
    if base.starts_with("EP+") || base.starts_with("EP-") {
        o.offdata[0] = if base.as_bytes()[2] == b'+' { OFF_EP_PLUS } else { OFF_EP_MINUS };
        if !isnumber(&base[3..]) {
            return Err("bad EP".into());
        }
        o.offdata[1] = atoi(&base[3..]);
    } else if base.starts_with('S') {
        if base.as_bytes().get(1) == Some(&b'E') {
            if !isnumber(&base[2..]) {
                return Err("bad SE".into());
            }
            o.offdata[0] = OFF_SE;
            o.offdata[3] = atoi(&base[2..]);
        } else if off.starts_with("SL+") {
            o.offdata[0] = OFF_SL_PLUS;
            if !isnumber(&base[3..]) {
                return Err("bad SL".into());
            }
            o.offdata[1] = atoi(&base[3..]);
        } else {
            // sscanf "S%u+%u"
            let rest = &base[1..];
            let p = rest.find('+').ok_or("bad S")?;
            let (n, v) = (&rest[..p], &rest[p + 1..]);
            let nd: String = n.chars().take_while(|c| c.is_ascii_digit()).collect();
            let vd: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
            if nd.is_empty() || vd.is_empty() || nd.len() != n.len() {
                return Err("bad Sx".into());
            }
            o.offdata[0] = OFF_SX_PLUS;
            o.offdata[1] = atoi(&vd);
            o.offdata[3] = atoi(&nd);
        }
    } else if base.starts_with("EOF-") {
        o.offdata[0] = OFF_EOF_MINUS;
        if !isnumber(&base[4..]) {
            return Err("bad EOF".into());
        }
        o.offdata[1] = atoi(&base[4..]);
    } else if base.starts_with("VI") {
        o.offdata[0] = OFF_VERSION;
    } else if base.contains('$') {
        return Err("macro offset (residual)".into());
    } else {
        o.offdata[0] = OFF_ABSOLUTE;
        if !isnumber(base) {
            return Err("bad abs offset".into());
        }
        o.offdata[1] = atoi(base);
        o.min = o.offdata[1];
        o.max = o.min.wrapping_add(o.offdata[2]);
    }
    let k = o.offdata[0];
    if k != OFF_ANY && k != OFF_ABSOLUTE && k != OFF_EOF_MINUS && k != OFF_MACRO {
        if target != 1 && target != 6 && target != 9 {
            return Err(format!("offset type invalid for target {}", target));
        }
    }
    Ok(o)
}

/// ac_analyze_expr: (numexpr, fixed, slen)
fn analyze_expr(h: &[u8]) -> (usize, bool, usize) {
    let (mut level, mut len, mut numexpr) = (0i32, 0usize, 1usize);
    let (mut flen, mut slen) = (true, 0usize);
    let mut i = 0;
    while i < h.len() {
        let c = h[i];
        if c == b'(' {
            flen = false;
            level += 1;
        } else if c == b')' {
            if level == 0 {
                if slen == 0 {
                    slen = len;
                } else if len != slen {
                    flen = false;
                    if len > slen {
                        slen = len;
                    }
                }
                break;
            }
            level -= 1;
        }
        if level == 0 && c == b'|' {
            if slen == 0 {
                slen = len;
            } else if len != slen {
                flen = false;
                if len > slen {
                    slen = len;
                }
            }
            len = 0;
            numexpr += 1;
        } else {
            if c == b'?' {
                flen = false;
            }
            len += 1;
        }
        i += 1;
    }
    if slen == 0 {
        slen = len;
    } else if len != slen {
        flen = false;
        if len > slen {
            slen = len;
        }
    }
    (numexpr, flen, slen)
}

/// ac_uicmp
fn uicmp(a: &[u16], b: &[u16], wild: &mut u16) -> i32 {
    let mut side_wild = 0u16;
    let minlen = a.len().min(b.len());
    for i in 0..minlen {
        let aw = a[i] & M_WILD;
        let bw = b[i] & M_WILD;
        if aw == bw {
            match aw {
                M_CHAR => {
                    if (a[i] & 0xff) != (b[i] & 0xff) {
                        return (b[i] & 0xff) as i32 - (a[i] & 0xff) as i32;
                    }
                }
                M_IGNORE => {}
                M_NIB_HI => {
                    if (a[i] & 0xf0) != (b[i] & 0xf0) {
                        return (b[i] & 0xf0) as i32 - (a[i] & 0xf0) as i32;
                    }
                }
                M_NIB_LO => {
                    if (a[i] & 0x0f) != (b[i] & 0x0f) {
                        return (b[i] & 0x0f) as i32 - (a[i] & 0x0f) as i32;
                    }
                }
                _ => return 1,
            }
        } else if aw == M_CHAR {
            match bw {
                M_IGNORE => side_wild |= 2,
                M_NIB_HI => {
                    if (a[i] & 0xf0) != (b[i] & 0xf0) {
                        return (b[i] & 0xf0) as i32 - (a[i] & 0xff) as i32;
                    }
                    side_wild |= 2;
                }
                M_NIB_LO => {
                    if (a[i] & 0x0f) != (b[i] & 0x0f) {
                        return (b[i] & 0x0f) as i32 - (a[i] & 0xff) as i32;
                    }
                    side_wild |= 2;
                }
                _ => return -1,
            }
        } else if bw == M_CHAR {
            match aw {
                M_IGNORE => side_wild |= 1,
                M_NIB_HI => {
                    if (a[i] & 0xf0) != (b[i] & 0xf0) {
                        return (b[i] & 0xff) as i32 - (a[i] & 0xf0) as i32;
                    }
                    side_wild |= 1;
                }
                M_NIB_LO => {
                    if (a[i] & 0x0f) != (b[i] & 0x0f) {
                        return (b[i] & 0xff) as i32 - (a[i] & 0x0f) as i32;
                    }
                    side_wild |= 1;
                }
                _ => return 1,
            }
        } else if aw == M_IGNORE || bw == M_IGNORE {
            if aw == M_IGNORE {
                side_wild |= 1;
            } else {
                side_wild |= 2;
            }
        } else {
            side_wild |= 3;
        }
        if side_wild == 3 {
            return 1;
        }
    }
    *wild = side_wild;
    0
}

fn add_alt_node(sub: &[u8], sigopts: u8, sp: &mut Special) -> R<()> {
    let mut s = hex2ui(sub)?;
    if sigopts & OPT_NOCASE != 0 {
        for u in s.iter_mut() {
            if *u & M_META == M_CHAR {
                *u = nocase((*u & 0xff) as u8) as u16 + M_NOCASE;
            }
        }
    }
    let mut unique = true;
    for k in 0..sp.alts.len() {
        let mut wild = 0;
        let cmp = uicmp(&sp.alts[k].0, &s, &mut wild);
        if cmp == 0 {
            if s.len() != sp.alts[k].0.len() {
                unique = false;
                sp.alts[k].1 = false;
            } else if wild == 0 {
                return Ok(()); // duplicate
            }
        }
    }
    let l = s.len() as u16;
    if sp.num == 0 || l < sp.len[0] {
        sp.len[0] = l;
    }
    if sp.num == 0 || l > sp.len[1] {
        sp.len[1] = l;
    }
    sp.alts.push((s, unique));
    sp.num += 1;
    Ok(())
}

/// Expand a (possibly nested) alternation body into its alternatives, left to right, like
/// ac_special_altexpand does. Returns hex strings without parentheses.
fn expand_alts(h: &[u8]) -> R<Vec<Vec<u8>>> {
    // split top level on '|'
    let mut out = Vec::new();
    let mut level = 0i32;
    let mut start = 0;
    let mut tops = Vec::new();
    for (i, &c) in h.iter().enumerate() {
        match c {
            b'(' => level += 1,
            b')' => level -= 1,
            b'|' if level == 0 => {
                tops.push(&h[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    tops.push(&h[start..]);
    for t in tops {
        // a sequence of literal chunks and nested groups: cartesian product
        let mut acc: Vec<Vec<u8>> = vec![Vec::new()];
        let mut i = 0;
        while i < t.len() {
            if t[i] == b'(' {
                if i >= 1 && t[i - 1] == b'!' {
                    return Err("negation inside generic alternate".into());
                }
                let mut lv = 0;
                let mut j = i;
                while j < t.len() {
                    if t[j] == b'(' {
                        lv += 1;
                    } else if t[j] == b')' {
                        lv -= 1;
                        if lv == 0 {
                            break;
                        }
                    }
                    j += 1;
                }
                if j >= t.len() {
                    return Err("missing )".into());
                }
                let inner = expand_alts(&t[i + 1..j])?;
                let mut nacc = Vec::new();
                for a in &acc {
                    for b in &inner {
                        let mut x = a.clone();
                        x.extend_from_slice(b);
                        nacc.push(x);
                    }
                }
                acc = nacc;
                i = j + 1;
            } else {
                for a in acc.iter_mut() {
                    a.push(t[i]);
                }
                i += 1;
            }
        }
        out.extend(acc);
    }
    Ok(out)
}

/// ac_special_altstr
fn special_altstr(h: &[u8], sigopts: u8, sp: &mut Special) -> R<()> {
    let (num, fixed, slen) = analyze_expr(h);
    if sigopts == 0 && fixed {
        sp.num = 0;
        sp.len = [(slen / 2) as u16, (slen / 2) as u16];
        let parts: Vec<&[u8]> = if num == 1 { vec![h] } else { h.split(|&c| c == b'|').collect() };
        if slen == 2 {
            sp.kind = SP_ALT_CHAR;
            let mut bytes = Vec::new();
            for p in parts.iter().take(num) {
                let c = hex2str(p)?;
                bytes.push(*c.first().ok_or("empty alt")?);
            }
            bytes.sort();
            sp.num = bytes.len() as u16;
            sp.data = bytes;
        } else {
            sp.kind = SP_ALT_STR_FIXED;
            let mut strs = Vec::new();
            for p in parts.iter().take(num) {
                let c = hex2str(p)?;
                strs.push(c);
            }
            let l = sp.len[0] as usize;
            // qsort by memcmp over len bytes
            strs.sort_by(|a, b| a[..l.min(a.len())].cmp(&b[..l.min(b.len())]));
            sp.num = strs.len() as u16;
            for s in strs {
                let mut s = s;
                s.resize(l, 0);
                sp.data.extend_from_slice(&s);
            }
        }
    } else {
        if sp.negative {
            return Err("negated generic alternate".into());
        }
        sp.kind = SP_ALT_STR;
        for alt in expand_alts(h)? {
            add_alt_node(&alt, sigopts, sp)?;
        }
    }
    Ok(())
}

fn find_paren_end(h: &[u8], from: usize) -> (usize, Option<usize>) {
    let (mut nest, mut level) = (0usize, 0usize);
    let mut i = from;
    while i < h.len() {
        if h[i] == b'(' {
            nest += 1;
            level += 1;
        } else if h[i] == b')' {
            if level == 0 {
                return (nest, Some(i));
            }
            level -= 1;
        }
        i += 1;
    }
    (nest, None)
}

/// cli_ac_addsig for one part (hex without '{', '*'), producing a Body (depth computed like cli_ac_addpatt).
pub fn ac_addsig(hexsig: &str, sigopts: u8) -> R<Body> {
    let hs = hexsig.as_bytes();
    if hs.len() / 2 < AC_MINDEPTH {
        return Err("too short".into());
    }
    let mut b = Body::default();
    b.ch = [M_IGNORE, M_IGNORE];
    let mut hex: Vec<u8> = hs.to_vec();
    if hs.contains(&b'[') {
        let mut cur: Vec<u8> = hs.to_vec();
        let mut i = 0;
        while i < 2 {
            let p = match cur.iter().position(|&c| c == b'[') {
                Some(p) => p,
                None => break,
            };
            let before = cur[..p].to_vec();
            let rest = &cur[p + 1..];
            let q = rest.iter().position(|&c| c == b']').ok_or("missing ]")?;
            let inside = std::str::from_utf8(&rest[..q]).map_err(|_| "utf8")?;
            let after = rest[q + 1..].to_vec();
            // sscanf "%u-%u"
            let (n1, n2) = {
                let mut it = inside.splitn(2, '-');
                let a = it.next().unwrap_or("");
                let ad: String = a.chars().take_while(|c| c.is_ascii_digit()).collect();
                if ad.is_empty() {
                    return Err("bad [range]".into());
                }
                let n1 = atoi(&ad);
                if ad.len() == a.len() {
                    if let Some(bb) = it.next() {
                        let bd: String = bb.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if bd.is_empty() {
                            (n1, n1) // sscanf returns 1
                        } else {
                            (n1, atoi(&bd))
                        }
                    } else {
                        (n1, n1)
                    }
                } else {
                    (n1, n1)
                }
            };
            if n1 > n2 || n2 > AC_CH_MAXDIST {
                return Err("bad [range]".into());
            }
            if before.len() == 2 {
                if i != 0 {
                    return Err("bad [".into());
                }
                let d = hex2ui(&before)?[0];
                b.ch[0] = if sigopts & OPT_NOCASE != 0 && d & M_META == M_CHAR {
                    nocase(d as u8) as u16 | M_NOCASE
                } else {
                    d
                };
                b.ch_mindist[0] = n1;
                b.ch_maxdist[0] = n2;
                cur = after;
                hex = cur.clone();
            } else if after.len() == 2 {
                i = 1;
                let d = hex2ui(&after)?[0];
                b.ch[1] = if sigopts & OPT_NOCASE != 0 && d & M_META == M_CHAR {
                    nocase(d as u8) as u16 | M_NOCASE
                } else {
                    d
                };
                b.ch_mindist[1] = n1;
                b.ch_maxdist[1] = n2;
                cur = before;
                hex = cur.clone();
            } else {
                return Err("bad [ placement".into());
            }
            i += 1;
        }
    }
    if hs.contains(&b'(') {
        let src = hex.clone();
        let mut newhex: Vec<u8> = Vec::new();
        let mut start = 0usize;
        loop {
            let rel = match src[start..].iter().position(|&c| c == b'(') {
                Some(r) => r,
                None => break,
            };
            let ppos = start + rel; // index of '('
            let mut sp = Special::default();
            let mut chunk_end = ppos;
            if ppos >= 1 && src[ppos - 1] == b'!' {
                sp.negative = true;
                chunk_end = ppos - 1;
            }
            newhex.extend_from_slice(&src[start..chunk_end]);
            let (nest, end) = find_paren_end(&src, ppos + 1);
            let end = end.ok_or("missing )")?;
            let inner = &src[ppos + 1..end];
            if inner.is_empty() {
                return Err("empty block".into());
            }
            if nest > 15 {
                return Err("nesting".into());
            }
            start = end + 1;
            let at_end = start >= src.len();
            let at_start = ppos == 0;
            let neg = sp.negative;
            match inner {
                b"B" if at_end => {
                    b.boundary |= B_RIGHT | if neg { B_RIGHT_NEG } else { 0 };
                    continue;
                }
                b"B" if at_start => {
                    b.boundary |= B_LEFT | if neg { B_LEFT_NEG } else { 0 };
                    continue;
                }
                b"L" if at_end => {
                    b.boundary |= L_RIGHT | if neg { L_RIGHT_NEG } else { 0 };
                    continue;
                }
                b"L" if at_start => {
                    b.boundary |= L_LEFT | if neg { L_LEFT_NEG } else { 0 };
                    continue;
                }
                b"W" if at_end => {
                    b.boundary |= W_RIGHT | if neg { W_RIGHT_NEG } else { 0 };
                    continue;
                }
                b"W" if at_start => {
                    b.boundary |= W_LEFT | if neg { W_LEFT_NEG } else { 0 };
                    continue;
                }
                _ => {}
            }
            newhex.extend_from_slice(b"()");
            match inner {
                b"B" => sp.kind = SP_BOUNDARY,
                b"L" => sp.kind = SP_LINE,
                b"W" => sp.kind = SP_WORD,
                _ => special_altstr(inner, sigopts, &mut sp)?,
            }
            b.specials.push(sp);
        }
        if start < src.len() {
            newhex.extend_from_slice(&src[start..]);
        }
        hex = newhex;
    }
    let mut units = hex2ui(&hex)?;
    let len0 = units.len();
    if len0 < AC_MINDEPTH {
        return Err("subpattern shorter than mindepth".into());
    }
    let (mut l1, mut l2, mut j) = (0u32, 0u32, 0usize);
    for &u in &units {
        if u & M_META == M_SPECIAL {
            l1 += b.specials[j].len[0] as u32;
            l2 += b.specials[j].len[1] as u32;
            j += 1;
        } else {
            l1 += 1;
            l2 += 1;
        }
    }
    b.sigopts = sigopts;
    if sigopts & OPT_NOCASE != 0 {
        for u in units.iter_mut() {
            if *u & M_META == M_CHAR {
                *u = nocase((*u & 0xff) as u8) as u16 + M_NOCASE;
            }
        }
    }
    let mut length = [len0 as u32, l1, l2];
    let mut prefix = [0u32; 3];
    // prefix shifting (verbatim logic)
    let (mut wprefix, mut zprefix) = (false, true);
    let mut i = 0;
    while i < AC_MAXDEPTH && i < len0 {
        if units[i] & M_WILD != 0 {
            wprefix = true;
            break;
        }
        if zprefix && units[i] != 0 {
            zprefix = false;
        }
        i += 1;
    }
    if wprefix || zprefix {
        let pend = len0 as i64 - AC_MINDEPTH as i64 + 1;
        let (mut plen, mut ppos, mut nzplen, mut nzpos) = (0usize, 0usize, 0usize, 0usize);
        let mut i = 0i64;
        while i < pend {
            let iu = i as usize;
            let mut jj = iu;
            while jj < iu + AC_MAXDEPTH && jj < len0 {
                if units[jj] & M_WILD != 0 {
                    break;
                }
                if jj - iu + 1 >= plen {
                    plen = jj - iu + 1;
                    ppos = iu;
                }
                if units[ppos] != 0 || (len0 > ppos + 1 && units[ppos + 1] != 0) {
                    if plen >= AC_MAXDEPTH {
                        break;
                    }
                    if plen >= AC_MINDEPTH && plen > nzplen {
                        nzplen = plen;
                        nzpos = ppos;
                    }
                }
                jj += 1;
            }
            if plen >= AC_MAXDEPTH && (units[ppos] != 0 || units.get(ppos + 1).copied().unwrap_or(0) != 0) {
                break;
            }
            i += 1;
        }
        if nzplen != 0 && len0 > ppos + 1 && units[ppos] == 0 && units[ppos + 1] == 0 {
            plen = nzplen;
            ppos = nzpos;
        }
        if plen < AC_MINDEPTH {
            return Err("no static subpattern of length 2".into());
        }
        prefix[0] = ppos as u32;
        let mut j = 0;
        let mut spc = 0u16;
        for k in 0..ppos {
            if units[k] & M_WILD == M_SPECIAL {
                spc += 1;
            }
            if units[k] & M_META == M_SPECIAL {
                prefix[1] += b.specials[j].len[0] as u32;
                prefix[2] += b.specials[j].len[1] as u32;
                j += 1;
            } else {
                prefix[1] += 1;
                prefix[2] += 1;
            }
        }
        b.special_pattern = spc;
        length[0] -= prefix[0];
        length[1] -= prefix[1];
        length[2] -= prefix[2];
    }
    // cli_ac_addpatt depth
    let pstart = prefix[0] as usize;
    let mut depth = AC_MAXDEPTH.min(length[0] as usize);
    for k in 0..depth {
        if units[pstart + k] & M_WILD != 0 {
            depth = k;
            break;
        }
    }
    if depth < AC_MINDEPTH {
        return Err("depth < mindepth".into());
    }
    b.depth = depth as u8;
    b.units = units;
    b.prefix_length = [prefix[0] as u16, prefix[1] as u16, prefix[2] as u16];
    b.length = [length[0] as u16, length[1] as u16, length[2] as u16];
    Ok(b)
}

/// cli_add_content_match_pattern: split into parts ('{' / '*'), returning (part hex, mindist, maxdist) list
/// with the '{n}' (0<n<128, first brace only) expansion quirk.
pub fn split_parts(hexsig: &str) -> R<Vec<(String, u32, u32)>> {
    // expand leading "{n}" (0<n<128) braces iteratively (same result as the recursive C code)
    let mut owned: Option<String> = None;
    loop {
        let cur: &str = owned.as_deref().unwrap_or(hexsig);
        let w = match cur.find('{') {
            Some(w) => w,
            None => break,
        };
        let rest = &cur[w + 1..];
        let nd = rest.bytes().take_while(|c| c.is_ascii_digit()).count();
        if nd == 0 || !rest[nd..].starts_with('}') {
            break;
        }
        let range: usize = rest[..nd].parse().unwrap_or(0);
        if !(range > 0 && range < 128) {
            break;
        }
        let close = w + 1 + nd;
        let mut s = String::with_capacity(cur.len() + 2 * range);
        s.push_str(&cur[..w]);
        for _ in 0..range {
            s.push_str("??");
        }
        s.push_str(&cur[close + 1..]);
        owned = Some(s);
    }
    let hexsig: &str = owned.as_deref().unwrap_or(hexsig);
    split_parts_noexp(hexsig)
}

fn split_parts_noexp(hexsig: &str) -> R<Vec<(String, u32, u32)>> {
    if let Some(_w) = hexsig.find('{') {
        // ranged: every '{..}' and '*' starts a new part
        let mut nest = 0;
        for c in hexsig.bytes() {
            match c {
                b'(' => nest += 1,
                b')' => nest -= 1,
                b'{' | b'*' if nest != 0 => return Err("range inside alternative".into()),
                _ => {}
            }
        }
        let mut out = Vec::new();
        let b = hexsig.as_bytes();
        let mut start = 0;
        let (mut mind, mut maxd) = (0u32, 0u32);
        loop {
            let next = b[start..].iter().position(|&c| c == b'{' || c == b'*').map(|p| p + start);
            match next {
                None => {
                    out.push((hexsig[start..].to_string(), mind, maxd));
                    break;
                }
                Some(p) => {
                    out.push((hexsig[start..p].to_string(), mind, maxd));
                    if b[p] == b'*' {
                        mind = 0;
                        maxd = 0;
                        start = p + 1;
                    } else {
                        let q = hexsig[p..].find('}').ok_or("missing }")? + p;
                        let r = &hexsig[p + 1..q];
                        if !r.contains('-') {
                            if !isnumber(r) {
                                return Err("bad {n}".into());
                            }
                            mind = atoi(r);
                            maxd = mind;
                        } else {
                            mind = 0;
                            maxd = 0;
                            if let Some(t) = cli_strtok(r, 0, b'-') {
                                if !isnumber(t) {
                                    return Err("bad range".into());
                                }
                                mind = atoi(t);
                            }
                            if let Some(t) = cli_strtok(r, 1, b'-') {
                                if !isnumber(t) {
                                    return Err("bad range".into());
                                }
                                maxd = atoi(t);
                            }
                            if cli_strtok(r, 2, b'-').is_some() {
                                return Err("bad range".into());
                            }
                        }
                        start = q + 1;
                    }
                }
            }
        }
        Ok(out)
    } else if hexsig.contains('*') {
        let mut nest = 0;
        for c in hexsig.bytes() {
            match c {
                b'(' => nest += 1,
                b')' => nest -= 1,
                b'*' if nest != 0 => return Err("* inside alternative".into()),
                _ => {}
            }
        }
        // cli_strtok(hexsig, i, "*") skips empty tokens
        let toks: Vec<&str> = hexsig.split('*').filter(|t| !t.is_empty()).collect();
        let parts = hexsig.matches('*').count() + 1;
        if toks.len() < parts {
            return Err("empty part".into());
        }
        Ok(toks.into_iter().map(|t| (t.to_string(), 0, 0)).collect())
    } else {
        Ok(vec![(hexsig.to_string(), 0, 0)])
    }
}

/// cli_sigopts_handler for a normal hex subsig: returns the list of (hex, sigopts) variants to add.
pub fn sigopts_variants(hexsig: &str, mut sigopts: u8) -> R<Vec<(String, u8)>> {
    if sigopts == 0 {
        return Ok(vec![(hexsig.to_string(), 0)]);
    }
    let mut hex = hexsig.to_string();
    if sigopts & OPT_FULLWORD != 0 {
        hex = format!("(W){}(W)", hex).replace('[', "{").replace(']', "}");
    }
    let mut out = Vec::new();
    if sigopts & OPT_WIDE != 0 {
        let h = hex.as_bytes();
        let mut o = String::with_capacity(h.len() * 2);
        let mut i = 0;
        while i < h.len() {
            let c = h[i];
            if c == b'*' || c == b'|' || c == b')' {
                o.push(c as char);
            } else if c == b'[' {
                o.push('{');
                i += 1;
                while i < h.len() && h[i] != b']' {
                    o.push(h[i] as char);
                    i += 1;
                }
                o.push('}');
            } else if c == b'{' {
                while i < h.len() && h[i] != b'}' {
                    o.push(h[i] as char);
                    i += 1;
                }
                o.push('}');
            } else if c == b'!' || c == b'(' {
                if c == b'!' {
                    o.push('!');
                    i += 1;
                }
                o.push(h[i] as char);
                if i + 2 >= h.len() {
                    return Err("bad wide".into());
                } else if h[i + 1] == b'B' || h[i + 1] == b'L' || h[i + 1] == b'W' {
                    i += 1;
                    o.push(h[i] as char);
                    i += 1;
                    if h[i] != b')' {
                        return Err("bad wide".into());
                    }
                    o.push(')');
                }
            } else {
                if i + 1 >= h.len() {
                    return Err("bad wide".into());
                }
                o.push(c as char);
                o.push(h[i + 1] as char);
                o.push_str("00");
                i += 1;
            }
            i += 1;
        }
        out.push((o, sigopts));
        if sigopts & OPT_ASCII == 0 {
            return Ok(out);
        }
        sigopts &= !OPT_WIDE;
    }
    out.push((hex, sigopts));
    Ok(out)
}
