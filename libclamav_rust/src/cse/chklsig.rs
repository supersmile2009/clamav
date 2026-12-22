//! Literal port of matcher-ac.c cli_ac_chklsig (logical expression evaluation on subsig counts).
//! cnt == None means parse_only (returns the highest subsig id, or -1 on a syntax error).

fn scan_u32(s: &[u8]) -> Option<(u32, usize)> {
    // sscanf("%u"): skip leading whitespace, optional '+', digits
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t') {
        i += 1;
    }
    if i < s.len() && s[i] == b'+' {
        i += 1;
    }
    let st = i;
    let mut v: u64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.wrapping_mul(10).wrapping_add((s[i] - b'0') as u64);
        i += 1;
    }
    if i == st {
        None
    } else {
        Some((v as u32, i))
    }
}

pub fn chklsig(expr: &[u8], lsigcnt: Option<&[u32]>) -> i32 {
    let mut cnt = 0u32;
    let mut ids = 0u64;
    eval(expr, lsigcnt, &mut cnt, &mut ids)
}

fn eval(expr: &[u8], lsigcnt: Option<&[u32]>, cnt: &mut u32, ids: &mut u64) -> i32 {
    let parse_only = lsigcnt.is_none();
    let len = expr.len();
    let (mut pth, mut opoff, mut op1off) = (0u32, 0usize, 0usize);
    let mut blkend = 0usize;
    let (mut modval1, mut modval2) = (0u32, 0u32);
    let mut modoff = 0usize;
    let (mut op, mut op1, mut md, mut blkmod) = (0u8, 0u8, 0u8, 0u8);
    let lstart_base = 0usize;
    let mut rend = len;
    let mut i = 0usize;
    while i < len {
        match expr[i] {
            b'(' => pth += 1,
            b')' => {
                if pth == 0 {
                    return -1;
                }
                pth -= 1;
                md = expr[i];
                modoff = i;
            }
            b'>' | b'<' | b'=' => {
                md = expr[i];
                modoff = i;
            }
            c => {
                if c == b'&' || c == b'|' {
                    if pth == 0 {
                        op = c;
                        opoff = i;
                    } else if pth == 1 {
                        op1 = c;
                        op1off = i;
                    }
                }
            }
        }
        if op != 0 {
            break;
        }
        if op1 != 0 && pth == 0 {
            blkend = i;
            if i + 1 < len && (expr[i + 1] == b'>' || expr[i + 1] == b'<' || expr[i + 1] == b'=') {
                blkmod = expr[i + 1];
                // sscanf("%u,%u") then "%u"
                let tail = &expr[(i + 2).min(len)..];
                match scan_u32(tail) {
                    Some((a, p)) => {
                        modval1 = a;
                        if p < tail.len() && tail[p] == b',' {
                            if let Some((b, _)) = scan_u32(&tail[p + 1..]) {
                                modval2 = b;
                            }
                        }
                    }
                    None => return -1,
                }
                i += 2;
                while i + 1 < len && (expr[i + 1].is_ascii_digit() || expr[i + 1] == b',') {
                    i += 1;
                }
            }
            if i + 1 == rend {
                break;
            } else {
                blkmod = 0;
            }
        }
        i += 1;
    }
    if pth != 0 {
        return -1;
    }
    if op == 0 && op1 == 0 {
        if !expr.is_empty() && expr[0] == b'(' {
            if len < 2 {
                return -1;
            }
            return eval(&expr[1..len - 1], lsigcnt, cnt, ids);
        }
        let id = match scan_u32(expr) {
            Some((v, _)) => v,
            None => return -1,
        };
        let val = if parse_only {
            id
        } else {
            *lsigcnt.unwrap().get(id as usize).unwrap_or(&0)
        };
        if md != 0 {
            let m1 = match scan_u32(&expr[modoff + 1..]) {
                Some((v, _)) => v,
                None => return -1,
            };
            if !parse_only {
                match md {
                    b'=' => {
                        if val != m1 {
                            return 0;
                        }
                    }
                    b'<' => {
                        if val >= m1 {
                            return 0;
                        }
                    }
                    b'>' => {
                        if val <= m1 {
                            return 0;
                        }
                    }
                    _ => return 0,
                }
                *cnt += val;
                *ids |= 1u64.wrapping_shl(id);
                return 1;
            }
        }
        if parse_only {
            return val as i32;
        }
        if val != 0 {
            *cnt += val;
            *ids |= 1u64.wrapping_shl(id);
            return 1;
        }
        return 0;
    }
    let mut lstart = lstart_base;
    if op == 0 {
        op = op1;
        opoff = op1off;
        lstart += 1;
        rend = blkend;
    }
    if opoff == 0 {
        return -1;
    }
    let lend = opoff;
    if opoff + 1 == len {
        return -1;
    }
    let rstart = opoff + 1;
    let (mut lcnt, mut rcnt, mut lids, mut rids) = (0u32, 0u32, 0u64, 0u64);
    if lstart > lend || rstart > rend {
        return -1;
    }
    let lval = eval(&expr[lstart..lend], lsigcnt, &mut lcnt, &mut lids);
    if lval == -1 {
        return -1;
    }
    let rval = eval(&expr[rstart..rend], lsigcnt, &mut rcnt, &mut rids);
    if rval == -1 {
        return -1;
    }
    if parse_only {
        return match op {
            b'&' | b'|' => lval.max(rval),
            _ => -1,
        };
    }
    let ret = match op {
        b'&' => (lval != 0 && rval != 0) as i32,
        b'|' => (lval != 0 || rval != 0) as i32,
        _ => return -1,
    };
    if blkmod == 0 {
        if ret != 0 {
            *cnt += lcnt + rcnt;
            *ids |= lids | rids;
        }
        return ret;
    }
    let (tcnt, mut tids) = if ret != 0 { (lcnt + rcnt, lids | rids) } else { (0, 0) };
    match blkmod {
        b'=' => {
            if tcnt != modval1 {
                return 0;
            }
        }
        b'<' => {
            if tcnt >= modval1 {
                return 0;
            }
        }
        b'>' => {
            if tcnt <= modval1 {
                return 0;
            }
        }
        _ => return 0,
    }
    if modval2 != 0 {
        let mut val = 0;
        while tids != 0 {
            val += (tids & 1) as u32;
            tids >>= 1;
        }
        if val < modval2 {
            return 0;
        }
    }
    *cnt += tcnt;
    1
}
