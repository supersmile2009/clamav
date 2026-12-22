//! The image builder: streaming, low memory.
//!  - CVD/CLD members are decompressed and parsed as a stream, line by line (no tar or member copies);
//!  - signature names and hash records are spilled to temp files as they are parsed;
//!  - per root, only compact arrays stay in memory (16-byte entries, a rare-case extension table, body
//!    arena in fixed chunks, a 64-bit-hash dedup map, lsig records + one strings arena);
//!  - anchors are assigned with per-group arrays (no per-group heap objects), keys are rebuilt when written;
//!  - every section is written to the output as soon as it is built, roots first (then freed), then the
//!    hash tables one at a time from their spill files, then the names.
//! What it can't compile exactly as ClamAV would load it (and every file type it doesn't compile) is kept as
//! is, in load order, for ClamAV's own loader (the residual records).
use super::super::chklsig::chklsig;
use super::super::format::*;
use super::super::verify::BodyView;
use super::body::{bits_for, write_body};
use super::common::{byte_weight, choose_check, ldbtokenize, windows, Fx, HP_FILE, HP_FP, HP_IMP, HP_PESECT};
use super::pattern::*;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::hash::Hasher;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const CH: usize = 8 << 20; // body arena chunk

#[derive(Default)]
struct Chunks {
    v: Vec<Vec<u8>>,
}
impl Chunks {
    fn len(&self) -> usize {
        match self.v.last() {
            None => 0,
            Some(l) => (self.v.len() - 1) * CH + l.len(),
        }
    }
    fn push(&mut self, rec: &[u8]) -> u32 {
        assert!(rec.len() <= CH);
        let need_new = match self.v.last() {
            None => true,
            Some(l) => l.len() + rec.len() > CH,
        };
        if need_new {
            if let Some(l) = self.v.last_mut() {
                l.resize(CH, 0); // pad so offsets stay global and records never straddle chunks
            }
            self.v.push(Vec::with_capacity(CH));
        }
        let off = self.len();
        self.v.last_mut().unwrap().extend_from_slice(rec);
        off as u32
    }
    fn at(&self, off: u32) -> (&[u8], usize) {
        let o = off as usize;
        (&self.v[o / CH], o % CH)
    }
}

/// open addressing: distinct body bytes -> group id (gid+1 in u32 slots, compared against the arena)
#[derive(Default)]
struct GidTable {
    slots: Vec<u32>,
    n: usize,
}
impl GidTable {
    fn rehash(&mut self, ghash: &[u32]) {
        let cap = (self.slots.len() * 2).max(1 << 12);
        let mut ns = vec![0u32; cap];
        let mask = cap - 1;
        for (g, &h) in ghash.iter().enumerate() {
            let mut i = (h as usize) & mask;
            while ns[i] != 0 {
                i = (i + 1) & mask;
            }
            ns[i] = g as u32 + 1;
        }
        self.slots = ns;
        self.n = ghash.len();
    }
}

#[derive(Clone, Copy)]
struct EntryC {
    body: u32,
    refid: u32,
    ext_sf: u32, // ext index (24 bits) | subsig (6 bits) << 24 | LSIG << 30
}
#[derive(Clone, Copy)]
struct ExtC {
    sigid: u32,
    mindist: u32,
    maxdist: u32,
    off: u32,
    partno: u16,
    parts: u16,
}
#[derive(Clone, Copy)]
struct LsigC {
    name: u32,
    logic_off: u32,
    logic_len: u16,
    nsub: u8,
    flags: u8,
    rng: [u32; 6],
    container_off: u32,
}

#[derive(Default)]
struct RootC {
    entries: Vec<EntryC>,
    ext: Vec<ExtC>,
    bodies: Chunks,
    dedup: GidTable,
    offsets: Vec<Offset>,
    off_dedup: HashMap<Offset, u32>,
    lsigs: Vec<LsigC>,
    strings: Vec<u8>,
    str_dedup: HashMap<Vec<u8>, u32>,
    gbody: Vec<u32>, // group (distinct body) -> body offset; entries refer to groups
    ghash: Vec<u32>, // group -> hash of its body bytes (for rehashing the dedup table)
    npartsigs: u32,
    maxpatlen: u32,
}

struct Spill {
    w: BufWriter<File>,
    path: PathBuf,
    n: u64,
    hlen: usize,
}

/// One residual record: a file (or a container member) for ClamAV's loader, by name, in load order.
pub struct Record {
    pub name: String,
    pub data: Vec<u8>,
    /// the residual lines of a file whose other lines were compiled (they are appended while it is parsed)
    lines: bool,
}

/// A bytecode of a signed database, described by libclamav's own bytecode parser (kind, logical signature).
pub struct Bytecode {
    pub name: String,
    pub kind: u32,
    pub lsig: Vec<u8>,
    pub data: Vec<u8>,
}

/// Describes a bytecode: returns 0 and sets the kind and the logical signature (NUL-terminated, up to
/// `lsig_cap` bytes; empty if none), 2 if ClamAV skips it, other values if it doesn't parse.
pub type BcDescribe = unsafe extern "C" fn(ctx: *mut std::ffi::c_void, data: *const u8, len: usize, kind: *mut u32, lsig: *mut u8, lsig_cap: usize) -> i32;

#[derive(Default)]
pub struct Source {
    pub name: String,
    pub size: u64,
    pub mtime: i64,
    pub flags: u32,
    /// signatures compiled into the image (ClamAV counts the residual ones when it loads them)
    pub nsigs: u64,
    pub records: Vec<Record>,
    pub bytecodes: Vec<Bytecode>,
}

pub struct LowBuild {
    flevel: u32,
    /// the load options it's built for (they're part of the image's key): PUA databases loaded, phishing signatures
    pua: bool,
    phishing: bool,
    tmp: PathBuf,
    names_count: usize,
    names_bytes: u64,
    names_w: BufWriter<File>,
    names_path: PathBuf,
    spills: HashMap<(u32, u32), Spill>,
    seq: u32,
    roots: Vec<RootC>,
    pub sources: Vec<Source>,
    /// ignore list entries seen so far, in load order: name -> MD5 of the signature line it applies to (if any)
    ignored: HashMap<String, Vec<[u8; 16]>>,
    ignored_names: HashSet<String>,
    bc: Option<(BcDescribe, *mut std::ffi::c_void)>,
    lnfreq: [f32; 256],
    pub stats: HashMap<String, u64>,
    line: Vec<u8>,
    cur_member: String,
}

/// a new file, owner read/write whatever the umask (the image is made readable by the caller)
fn create(p: &Path) -> std::io::Result<File> {
    let f = File::create(p)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

fn fxhash(b: &[u8]) -> u64 {
    let mut h = Fx::default();
    h.write(b);
    h.finish()
}

/// The database file types libclamav loads (CLI_DBEXT in readdb.h); other container members are skipped.
pub fn is_db_ext(name: &str) -> bool {
    const EXT: &[&str] = &[
        ".db", ".hdb", ".hdu", ".fp", ".mdb", ".mdu", ".hsb", ".hsu", ".sfp", ".msb", ".msu", ".ndb", ".ndu", ".ldb", ".ldu", ".sdb", ".zmd", ".rmd", ".pdb", ".gdb", ".wdb", ".cbc", ".ftm", ".cfg",
        ".cvd", ".cld", ".cud", ".cdb", ".cat", ".crb", ".idb", ".ioc", ".info", ".yar", ".yara", ".pwdb", ".ign", ".ign2", ".imp",
    ];
    let l = name.to_ascii_lowercase();
    EXT.iter().any(|e| l.ends_with(e))
}

/// Feed each member of a CVD/CLD/CUD (or one loose file) to `f(name, reader)`, streaming.
/// The container's signature and member hashes are verified by libclamav before the build (cse.c).
pub fn stream_input(path: &Path, container: bool, f: &mut dyn FnMut(&str, &mut dyn BufRead) -> Result<(), String>) -> Result<(), String> {
    let pname = || path.display().to_string();
    let base = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let file = File::open(path).map_err(|e| format!("{}: {}", pname(), e))?;
    let mut file = BufReader::with_capacity(1 << 20, file);
    if !container {
        return f(&base, &mut file);
    }
    let mut hdr = [0u8; 512];
    file.read_exact(&mut hdr).map_err(|e| format!("{}: {}", pname(), e))?;
    if !hdr.starts_with(b"ClamAV-VDB:") {
        return Err(format!("{}: not a CVD", pname()));
    }
    let gz = {
        let b = file.fill_buf().map_err(|e| e.to_string())?;
        b.len() >= 2 && b[..2] == [0x1f, 0x8b]
    };
    let mut tar: Box<dyn Read> = if gz { Box::new(flate2::read::GzDecoder::new(file)) } else { Box::new(file) };
    let mut th = [0u8; 512];
    loop {
        if tar.read_exact(&mut th).is_err() || th[0] == 0 {
            break;
        }
        let name = String::from_utf8_lossy(&th[..100]).trim_end_matches('\0').to_string();
        let sz_s = String::from_utf8_lossy(&th[124..136]).trim_matches(|c: char| c == '\0' || c == ' ').to_string();
        let sz = u64::from_str_radix(&sz_s, 8).map_err(|_| format!("{}: bad tar header", pname()))?;
        {
            let lim = (&mut tar).take(sz);
            let mut br = BufReader::with_capacity(1 << 20, lim);
            if is_db_ext(&name) && !name.to_ascii_lowercase().ends_with(".info") {
                f(&name, &mut br)?;
            }
            // drain what the consumer did not read
            std::io::copy(&mut br, &mut std::io::sink()).map_err(|e| e.to_string())?;
        }
        let padn = ((sz + 511) / 512 * 512 - sz) as usize;
        let mut padb = vec![0u8; padn];
        tar.read_exact(&mut padb).map_err(|e| format!("{}: {}", pname(), e))?;
    }
    Ok(())
}

impl LowBuild {
    pub fn new(flevel: u32, pua: bool, phishing: bool, tmp: PathBuf, bc: Option<(BcDescribe, *mut std::ffi::c_void)>) -> Result<Self, String> {
        std::fs::create_dir_all(&tmp).map_err(|e| format!("{}: {}", tmp.display(), e))?;
        // explicit modes: the process umask may be anything while this runs (clamd changes it briefly)
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {}", tmp.display(), e))?;
        let names_path = tmp.join("names.bin");
        let names_w = BufWriter::with_capacity(1 << 20, create(&names_path).map_err(|e| format!("{}: {}", names_path.display(), e))?);
        let w = byte_weight();
        let mut lnfreq = [0f32; 256];
        for i in 0..256 {
            lnfreq[i] = w[i].ln();
        }
        Ok(LowBuild {
            flevel,
            pua,
            phishing,
            names_w,
            names_path,
            tmp,
            names_count: 0,
            names_bytes: 0,
            spills: HashMap::new(),
            seq: 0,
            roots: (0..MAXTARGET).map(|_| RootC::default()).collect(),
            sources: Vec::new(),
            ignored: HashMap::new(),
            ignored_names: HashSet::new(),
            bc,
            lnfreq,
            stats: HashMap::new(),
            line: Vec::with_capacity(1 << 16),
            cur_member: String::new(),
        })
    }

    fn stat(&mut self, k: &str) {
        *self.stats.entry(k.to_string()).or_insert(0) += 1;
    }

    fn src(&mut self) -> &mut Source {
        self.sources.last_mut().expect("source")
    }

    fn add_name(&mut self, s: &str, official: bool) -> u32 {
        let n = match s.find(" (Clam)") {
            Some(p) => &s[..p],
            None => s,
        };
        let l = n.len() + if official { 0 } else { 11 };
        self.names_w.write_all(&(l as u16).to_le_bytes()).unwrap();
        self.names_w.write_all(n.as_bytes()).unwrap();
        if !official {
            self.names_w.write_all(b".UNOFFICIAL").unwrap();
        }
        self.names_bytes += l as u64;
        self.names_count += 1;
        (self.names_count - 1) as u32
    }

    /// whether ClamAV's loader would drop this signature for an ignore list entry loaded before it
    /// (cli_chkign: the name, or the name and the MD5 of the signature line)
    fn is_ignored(&self, name: &str, line: &str) -> bool {
        match self.ignored.get(name) {
            None => false,
            Some(md5s) if md5s.is_empty() => true,
            Some(md5s) => {
                let d = md5::compute(line.as_bytes()).0;
                md5s.iter().any(|m| *m == d)
            }
        }
    }

    /// an ignore list: kept for ClamAV (it applies it to what it loads) and applied to what is compiled after it
    fn take_ignore(&mut self, ext: &str, data: &[u8]) {
        for l in data.split(|&c| c == b'\n') {
            let l = String::from_utf8_lossy(l);
            let l = l.trim_end_matches(['\r', '\n']);
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = l.split(':').collect();
            let (n, h) = match parts.len() {
                1 => (parts[0], None),
                2 => (parts[0], Some(parts[1])),
                _ => (parts[2], None),
            };
            let _ = ext;
            if n.len() < 3 {
                continue; // ClamAV pads short names; such an entry can only match by substring (report time)
            }
            let e = self.ignored.entry(n.to_string()).or_default();
            match h {
                None => {
                    e.clear();
                    self.ignored_names.insert(n.to_string());
                }
                Some(h) => {
                    let mut d = [0u8; 16];
                    if h.len() == 32 && hex_into(h, &mut d) {
                        if !self.ignored_names.contains(n) {
                            e.push(d);
                        }
                    }
                }
            }
        }
    }

    fn record(&mut self, name: &str, data: Vec<u8>) {
        self.src().records.push(Record { name: name.to_string(), data, lines: false });
    }

    /// a line of the current member that ClamAV loads itself
    fn residual_line(&mut self, line: &str) {
        let member = self.cur_member.clone();
        let src = self.src();
        match src.records.last_mut() {
            Some(r) if r.lines && r.name == member => {}
            _ => src.records.push(Record { name: member, data: Vec::new(), lines: true }),
        }
        let r = src.records.last_mut().unwrap();
        r.data.extend_from_slice(line.as_bytes());
        r.data.push(b'\n');
    }

    /// Start a database file (in load order).
    pub fn begin_source(&mut self, name: &str, size: u64, mtime: i64, flags: u32) {
        self.sources.push(Source { name: name.to_string(), size, mtime, flags, ..Default::default() });
    }

    /// One file of the current source (the source itself, or a member of it).
    pub fn take(&mut self, name: &str, r: &mut dyn BufRead) -> Result<(), String> {
        let flags = self.src().flags;
        let official = flags & SRC_SIGNED != 0;
        let lname = name.to_ascii_lowercase();
        let ext = lname.rsplit('.').next().unwrap_or("").to_string();
        let read_all = |r: &mut dyn BufRead| -> Result<Vec<u8>, String> {
            let mut v = Vec::new();
            r.read_to_end(&mut v).map_err(|e| e.to_string())?;
            Ok(v)
        };
        let kind: u8 = match ext.as_str() {
            "hdb" | "hsb" => 1,
            "mdb" | "msb" => 2,
            "imp" => 3,
            "fp" | "sfp" => 4,
            "ndb" => 5,
            "ldb" => 6,
            "ign" | "ign2" => {
                let v = read_all(r)?;
                self.take_ignore(&ext, &v);
                self.record(name, v);
                return Ok(());
            }
            "cbc" if official && self.bc.is_some() => {
                let v = read_all(r)?;
                let (f, ctx) = self.bc.unwrap();
                let mut kind = 0u32;
                let mut lsig = vec![0u8; 64 * 1024];
                let rc = unsafe { f(ctx, v.as_ptr(), v.len(), &mut kind, lsig.as_mut_ptr(), lsig.len()) };
                if rc == 0 {
                    let n = lsig.iter().position(|&c| c == 0).unwrap_or(lsig.len());
                    lsig.truncate(n);
                    self.src().bytecodes.push(Bytecode { name: name.to_string(), kind, lsig, data: v });
                } else if rc == 2 {
                    // skipped by cli_loadcbc() too (not for this engine's functionality level)
                } else {
                    self.record(name, v); // ClamAV reports the error the normal way
                }
                return Ok(());
            }
            "ndu" | "ldu" | "hdu" | "hsu" | "mdu" | "msu" if !self.pua => {
                // the PUA databases: cli_load() skips them without CL_DB_PUA
                return Ok(());
            }
            _ => {
                // PUA databases (with their category filters), phishing lists, ClamAV-owned types, ...: loaded by
                // ClamAV with the load options
                let v = read_all(r)?;
                self.record(name, v);
                return Ok(());
            }
        };
        self.cur_member = name.to_string();
        let mut line = std::mem::take(&mut self.line);
        loop {
            line.clear();
            match r.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => return Err(format!("{}: {}", name, e)),
            }
            // cli_chomp(): drop the trailing newline/carriage return
            while line.last() == Some(&b'\n') || line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.first() == Some(&b'#') {
                continue;
            }
            let s = match std::str::from_utf8(&line) {
                Ok(s) => s.to_string(),
                Err(_) => {
                    let s = String::from_utf8_lossy(&line).to_string();
                    // not UTF-8: ClamAV parses bytes; keep it for ClamAV
                    self.residual_bytes(&line.clone());
                    let _ = s;
                    continue;
                }
            };
            let ok = match kind {
                1 => self.hash_line(&s, HP_FILE, false, official),
                2 => self.hash_line(&s, HP_PESECT, true, official),
                3 => self.hash_line(&s, HP_IMP, false, official),
                4 => self.hash_line(&s, HP_FP, false, official),
                5 => self.ndb_line(&s, official),
                _ => self.ldb_line(&s, official),
            };
            if !ok {
                self.residual_line(&s);
            }
        }
        self.line = line;
        Ok(())
    }

    fn residual_bytes(&mut self, line: &[u8]) {
        let member = self.cur_member.clone();
        let src = self.src();
        match src.records.last_mut() {
            Some(r) if r.lines && r.name == member => {}
            _ => src.records.push(Record { name: member, data: Vec::new(), lines: true }),
        }
        let r = src.records.last_mut().unwrap();
        r.data.extend_from_slice(line);
        r.data.push(b'\n');
    }

    /// a hash signature line (cli_loadhash()); false: ClamAV loads it (or rejects it) itself
    fn hash_line(&mut self, line: &str, purpose: u32, pe: bool, official: bool) -> bool {
        let (size_field, hash_field) = if pe { (0, 1) } else { (1, 0) };
        let t: Vec<&str> = line.split(':').collect();
        if t.len() < 3 || t.len() > 5 {
            return false;
        }
        let mut req = 0i64;
        if t.len() > 3 {
            req = match t[3].parse::<i64>() {
                Ok(v) => v,
                Err(_) => return false,
            };
            if (self.flevel as i64) < req {
                return true; // skipped by ClamAV too
            }
            if t.len() == 5 {
                match t[4].parse::<i64>() {
                    Ok(maxf) if (self.flevel as i64) > maxf => return true,
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
        }
        let size = if t[size_field] == "*" {
            if purpose != HP_IMP && (t.len() < 4 || req < 73) {
                return false; // an error for ClamAV
            }
            0
        } else {
            match t[size_field].parse::<u64>() {
                Ok(v) if v > 0 && v < 0xffff_ffff && t[size_field].bytes().all(|c| c.is_ascii_digit()) => v as u32,
                _ => return false,
            }
        };
        let hex = t[hash_field].as_bytes();
        let htype = match hex.len() {
            32 => 0,
            40 => 1,
            64 => 2,
            _ => return false,
        };
        let mut h = [0u8; 32];
        if !hex_into(t[hash_field], &mut h[..hex.len() / 2]) {
            return false;
        }
        if t[2].is_empty() {
            return false;
        }
        if self.is_ignored(t[2], line) {
            return true;
        }
        let name = self.add_name(t[2], official);
        self.seq += 1;
        let hlen = hex.len() / 2;
        let tmp = self.tmp.clone();
        let sp = self.spills.entry((purpose, htype)).or_insert_with(|| {
            let path = tmp.join(format!("hash_{}_{}.bin", purpose, htype));
            Spill { w: BufWriter::with_capacity(1 << 20, create(&path).unwrap()), path, n: 0, hlen }
        });
        sp.w.write_all(&h[..hlen]).unwrap();
        sp.w.write_all(&size.to_le_bytes()).unwrap();
        sp.w.write_all(&name.to_le_bytes()).unwrap();
        sp.n += 1;
        self.src().nsigs += 1;
        self.stat(match purpose {
            HP_FILE => "hash:file",
            HP_FP => "hash:fp",
            HP_PESECT => "hash:pe-section",
            _ => "hash:imp",
        });
        true
    }

    fn add_offset(root: &mut RootC, o: Offset) -> u32 {
        if o.min == OFF_ANY && o.offdata[0] == OFF_ANY {
            return 0;
        }
        if let Some(&i) = root.off_dedup.get(&o) {
            return i;
        }
        root.offsets.push(o);
        let i = root.offsets.len() as u32;
        root.off_dedup.insert(o, i);
        i
    }

    /// the group id of this body (one group per distinct body, numbered in order of first use)
    fn store_body(root: &mut RootC, b: &Body, tmp: &mut Vec<u8>) -> u32 {
        tmp.clear();
        write_body(tmp, b);
        let h = fxhash(tmp) as u32;
        if root.dedup.slots.is_empty() || (root.dedup.n + 1) * 4 > root.dedup.slots.len() * 3 {
            let gh = std::mem::take(&mut root.ghash);
            root.dedup.rehash(&gh);
            root.ghash = gh;
        }
        let mask = root.dedup.slots.len() - 1;
        let mut i = (h as usize) & mask;
        loop {
            let v = root.dedup.slots[i];
            if v == 0 {
                let o = root.bodies.push(tmp);
                root.gbody.push(o);
                root.ghash.push(h);
                let g = (root.gbody.len() - 1) as u32;
                root.dedup.slots[i] = g + 1;
                root.dedup.n += 1;
                return g;
            }
            let g = v - 1;
            if root.ghash[g as usize] == h {
                let (c, p) = root.bodies.at(root.gbody[g as usize]);
                if p + tmp.len() <= c.len() && &c[p..p + tmp.len()] == &tmp[..] {
                    return g;
                }
            }
            i = (i + 1) & mask;
        }
    }

    fn add_content(&mut self, t: usize, hexsig: &str, sigopts: u8, offset: &str, refid: u32, lsig: Option<u8>) -> Result<(), String> {
        let o = decode_offset(offset, t as u32)?;
        if o.offdata[0] == OFF_VERSION {
            return Err("VI offset (residual)".into());
        }
        let variants = sigopts_variants(hexsig, sigopts)?;
        let mut compiled = Vec::new();
        for (hex, opts) in &variants {
            let parts = split_parts(hex)?;
            let mut v = Vec::new();
            for (p, mind, maxd) in &parts {
                v.push((ac_addsig(p, *opts)?, *mind, *maxd));
            }
            compiled.push(v);
        }
        let mut tmp = Vec::with_capacity(256);
        for v in compiled {
            let n = v.len() as u16;
            let root = &mut self.roots[t];
            let sigid = if n > 1 {
                root.npartsigs += 1;
                root.npartsigs
            } else {
                0
            };
            for (k, (body, mind, maxd)) in v.into_iter().enumerate() {
                let ml = body.length[2] as u32 + body.prefix_length[2] as u32;
                if ml > root.maxpatlen {
                    root.maxpatlen = ml;
                }
                let bo = Self::store_body(root, &body, &mut tmp);
                let off = Self::add_offset(root, o);
                let partno = if n > 1 { k as u16 + 1 } else { 0 };
                let parts = if n > 1 { n } else { 0 };
                let ext = if sigid != 0 || off != 0 {
                    root.ext.push(ExtC { sigid, mindist: mind, maxdist: maxd, off, partno, parts });
                    root.ext.len() as u32
                } else {
                    0
                };
                let sf = (lsig.unwrap_or(0) as u32 & 0x3f) << 24 | if lsig.is_some() { 1 << 30 } else { 0 };
                root.entries.push(EntryC { body: bo, refid, ext_sf: (ext & 0x00ff_ffff) | sf });
            }
        }
        Ok(())
    }

    /// a body signature line (cli_loadndb()); false: ClamAV loads it (or rejects it) itself
    fn ndb_line(&mut self, line: &str, official: bool) -> bool {
        let t: Vec<&str> = line.split(':').collect();
        if t.len() < 4 || t.len() > 6 || t[0].is_empty() {
            return false;
        }
        // the phishing body signatures: cli_loadndb() skips them without CL_DB_PHISHING
        if !self.phishing && (line.starts_with("HTML.Phishing") || line.starts_with("Email.Phishing")) {
            return true;
        }
        if self.is_ignored(t[0], line) {
            return true;
        }
        if t.len() > 4 {
            let minf: u32 = match t[4].parse() {
                Ok(v) => v,
                Err(_) => return false,
            };
            if minf > self.flevel {
                return true;
            }
            if t.len() == 6 {
                match t[5].parse::<u32>() {
                    Ok(maxf) if maxf < self.flevel => return true,
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
        }
        let target: usize = if t[1] == "*" {
            0
        } else {
            match t[1].parse() {
                Ok(v) if v < MAXTARGET && t[1].bytes().all(|c| c.is_ascii_digit()) => v,
                _ => return false,
            }
        };
        let nmark = self.names_count;
        let name = self.add_name(t[0], official);
        match self.add_content(target, t[3], 0, t[2], name, None) {
            Ok(()) => {
                self.stat("ndb");
                self.src().nsigs += 1;
                true
            }
            Err(e) => {
                self.stat(&format!("residual ndb: {}", e));
                let _ = nmark;
                false
            }
        }
    }

    fn residual_ldb(&mut self, why: &str) -> bool {
        self.stat(&format!("residual ldb: {}", why));
        false
    }

    /// a logical signature line (cli_loadldb()); false: ClamAV loads it (or rejects it) itself
    fn ldb_line(&mut self, line: &str, official: bool) -> bool {
        let tokens = ldbtokenize(line, ';', 2);
        if tokens.len() < 4 || tokens[0].is_empty() {
            return false;
        }
        if self.is_ignored(tokens[0], line) {
            return true;
        }
        let vname = tokens[0];
        let logic = tokens[2];
        let nsub = match chklsig(logic.as_bytes(), None) {
            -1 => return false,
            n => n + 1,
        } as usize;
        if nsub != tokens.len() - 3 || nsub > 64 {
            return false;
        }
        let mut target: Option<u32> = None;
        let mut engine: Option<(u32, u32)> = None;
        let (mut fs, mut ep, mut nos, mut container): (Option<(u32, u32)>, Option<(u32, u32)>, Option<(u32, u32)>, Option<&str>) = (None, None, None, None);
        for (i, kv) in tokens[1].split(',').take(10).enumerate() {
            let (k, v) = match kv.split_once(':') {
                Some(x) => x,
                None => return false,
            };
            let range = |v: &str| -> Option<(u32, u32)> {
                let (a, b) = v.split_once('-')?;
                Some((a.parse().ok()?, b.parse().ok()?))
            };
            match k {
                "Target" => target = v.parse().ok(),
                "Engine" => {
                    if i != 0 {
                        return false;
                    }
                    engine = range(v)
                }
                "FileSize" => fs = range(v),
                "EntryPoint" => ep = range(v),
                "NumberOfSections" => nos = range(v),
                "Container" => container = Some(v),
                "IconGroup1" | "IconGroup2" | "HandlerType" | "Intermediates" => {
                    return self.residual_ldb(&format!("tdb:{}", k));
                }
                _ => {
                    return self.residual_ldb(&format!("attribute {}", k));
                }
            }
        }
        if let Some((a, b)) = engine {
            if a > self.flevel || b < self.flevel {
                return true;
            }
        }
        let t = match target {
            Some(t) if (t as usize) < MAXTARGET => t as usize,
            _ => return false,
        };
        for s in &tokens[3..] {
            let why = if s.starts_with('$') {
                Some("macro")
            } else if s.contains('/') {
                Some("pcre")
            } else if s.contains('(') && s.find('#').is_some() && s.find('#') != s.rfind('#') {
                Some("bytecmp")
            } else if s.starts_with("fuzzy_img#") {
                Some("fuzzy_img")
            } else if s.contains("VI") && s.contains(':') {
                let sub = ldbtokenize(s, ':', 0);
                if sub.len() % 2 == 0 && sub[0].contains("VI") {
                    Some("VI offset")
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(w) = why {
                return self.residual_ldb(w);
            }
        }
        let lsig_id = self.roots[t].lsigs.len() as u32;
        let (se, sx, sp, sm) = (self.roots[t].entries.len(), self.roots[t].ext.len(), self.roots[t].npartsigs, self.roots[t].maxpatlen);
        let rollback = |b: &mut LowBuild| {
            let r = &mut b.roots[t];
            r.entries.truncate(se);
            r.ext.truncate(sx);
            r.npartsigs = sp;
            r.maxpatlen = sm;
        };
        for (i, s) in tokens[3..].iter().enumerate() {
            let sub = ldbtokenize(s, ':', 0);
            if sub.is_empty() || sub.len() > 4 {
                rollback(self);
                return self.residual_ldb("subsig format");
            }
            let offset = if sub.len() % 2 == 0 { sub[0] } else { "*" };
            let opts_s = match sub.len() {
                3 => Some(sub[2]),
                4 => Some(sub[3]),
                _ => None,
            };
            let mut opts = 0u8;
            if let Some(o) = opts_s {
                for c in o.chars() {
                    opts |= match c {
                        'i' => OPT_NOCASE,
                        'f' => OPT_FULLWORD,
                        'w' => OPT_WIDE,
                        'a' => OPT_ASCII,
                        _ => {
                            rollback(self);
                            return self.residual_ldb("bad sigopt");
                        }
                    };
                }
            }
            let sig = if sub.len() % 2 == 1 { sub[0] } else { sub[1] };
            if let Err(e) = self.add_content(t, sig, opts, offset, lsig_id, Some(i as u8)) {
                self.stat(&format!("skipped ldb subsig: {}", e));
                rollback(self);
                return self.residual_ldb("compile error");
            }
        }
        let name = self.add_name(vname, official);
        let root = &mut self.roots[t];
        let logic_off = match root.str_dedup.get(logic.as_bytes()) {
            Some(&o) => o,
            None => {
                let o = root.strings.len() as u32;
                root.strings.extend_from_slice(logic.as_bytes());
                root.str_dedup.insert(logic.as_bytes().to_vec(), o);
                o
            }
        };
        let container_off = match container {
            Some(c) => {
                let mut key = c.as_bytes().to_vec();
                key.push(0);
                match root.str_dedup.get(&key) {
                    Some(&o) => o,
                    None => {
                        let o = root.strings.len() as u32;
                        root.strings.extend_from_slice(&key);
                        root.str_dedup.insert(key, o);
                        o
                    }
                }
            }
            None => 0,
        };
        let flags = (fs.is_some() as u8) | ((ep.is_some() as u8) << 1) | ((nos.is_some() as u8) << 2) | ((container.is_some() as u8) << 3);
        let (a, b) = fs.unwrap_or((0, 0));
        let (c, d) = ep.unwrap_or((0, 0));
        let (e, f) = nos.unwrap_or((0, 0));
        root.lsigs.push(LsigC { name, logic_off, logic_len: logic.len() as u16, nsub: nsub as u8, flags, rng: [a, b, c, d, e, f], container_off });
        self.stat("ldb");
        self.src().nsigs += 1;
        true
    }
}

// ------------------------------------------------------------------ writer

struct W {
    f: BufWriter<File>,
    pos: u64,
    secs: Vec<(u32, u32, u32, u64, u64, u32)>,
    cur: u64,
}
impl W {
    fn put(&mut self, b: &[u8]) {
        self.f.write_all(b).unwrap();
        self.pos += b.len() as u64;
    }
    fn u32(&mut self, x: u32) {
        self.put(&x.to_le_bytes());
    }
    fn align(&mut self, a: u64) {
        let pad = (a - self.pos % a) % a;
        if pad > 0 {
            self.put(&vec![0u8; pad as usize]);
        }
    }
    fn begin(&mut self) {
        self.align(4096);
        self.cur = self.pos;
    }
    fn end(&mut self, kind: u32, a: u32, b: u32) {
        let s = self.cur;
        self.secs.push((kind, a, b, s, self.pos - s, 0));
    }
    /// a small section built in memory, with its CRC
    fn section(&mut self, kind: u32, a: u32, data: &[u8]) {
        self.begin();
        self.put(data);
        let s = self.cur;
        self.secs.push((kind, a, 0, s, self.pos - s, crc32(&[data])));
    }
    fn patch(&mut self, at: u64, b: &[u8]) {
        self.f.flush().unwrap();
        let fh = self.f.get_mut();
        fh.seek(SeekFrom::Start(at)).unwrap();
        fh.write_all(b).unwrap();
        fh.seek(SeekFrom::Start(self.pos)).unwrap();
    }
}

struct Groups {
    body: Vec<u32>,
    start: Vec<u32>, // into glist (position of the count word), u32 units
    kind: Vec<u8>,
    aoff: Vec<u16>,
    ck_off: Vec<i8>,
    ck_val: Vec<u32>,
    ck_mask: Vec<u32>,
}

fn post_units(bodies: &Chunks, off: u32, post: &mut Vec<u16>) -> u8 {
    let (c, p) = bodies.at(off);
    let bv = BodyView::new(c, p);
    post.clear();
    let pl = bv.prefix_length[0] as usize;
    for i in 0..(bv.length[0] as usize).min(256) {
        post.push(bv.unit(pl + i));
    }
    bv.depth as u8
}

fn keys_for(post: &[u16], s0: usize, w: usize) -> Vec<u32> {
    let mut keys = vec![0u32];
    for k in 0..w {
        let u = post[s0 + k];
        let c = (u & 0xff) as u8;
        if u & M_NOCASE != 0 && c.is_ascii_alphabetic() {
            let n = keys.len();
            for i in 0..n {
                let base = keys[i];
                keys[i] = base | ((c as u32) << (8 * k));
                keys.push(base | ((c.to_ascii_uppercase() as u32) << (8 * k)));
            }
        } else {
            for key in keys.iter_mut() {
                *key |= (c as u32) << (8 * k);
            }
        }
    }
    keys
}

/// group entries by body (order of first use), assign each group's anchor and check window, build glist
fn assign(root: &RootC, lnf: &[f32; 256], anchors: &mut [u64; 5]) -> (Groups, Vec<u32>) {
    let gbody: Vec<u32> = root.gbody.clone();
    let eg: Vec<u32> = root.entries.iter().map(|e| e.body).collect();
    let ng = gbody.len();
    // glist via counting sort (entries ascending within a group)
    let mut cnt = vec![0u32; ng];
    for &g in &eg {
        cnt[g as usize] += 1;
    }
    // groups of one entry are referenced directly (0x8000_0000 | entry); the others by their glist position
    let mut start = vec![0u32; ng];
    let mut pos = 0u32;
    for g in 0..ng {
        if cnt[g] > 1 {
            start[g] = pos;
            pos += 1 + cnt[g];
        }
    }
    let mut glist = vec![0u32; pos as usize];
    let mut fill = vec![0u32; ng];
    for g in 0..ng {
        if cnt[g] > 1 {
            glist[start[g] as usize] = cnt[g];
        }
    }
    for (i, &g) in eg.iter().enumerate() {
        let g = g as usize;
        if cnt[g] == 1 {
            start[g] = 0x8000_0000 | i as u32;
            continue;
        }
        let gs = start[g] as usize;
        fill[g] += 1;
        glist[gs + fill[g] as usize] = i as u32;
    }
    drop(cnt);
    drop(fill);
    drop(eg);
    // popularity sketch
    const SK: u32 = 22;
    let mut sk = vec![0u16; 1 << SK];
    let slot = |w: usize, key: u32| -> usize { ((key ^ ((w as u32) << 29)).wrapping_mul(0x9E37_79B1) >> (32 - SK)) as usize };
    let mut post = Vec::with_capacity(256);
    for &b in &gbody {
        post_units(&root.bodies, b, &mut post);
        windows(&post, |w, _s, key, _nv| {
            let c = &mut sk[slot(w, key)];
            *c = c.saturating_add(1);
        });
    }
    let mut gr = Groups { body: gbody, start, kind: vec![0; ng], aoff: vec![0; ng], ck_off: vec![0; ng], ck_val: vec![0; ng], ck_mask: vec![0; ng] };
    for g in 0..ng {
        let depth = post_units(&root.bodies, gr.body[g], &mut post);
        let mut best: Option<(f32, usize, usize)> = None;
        windows(&post, |w, s0, key, nv| {
            if nv > 16 {
                return;
            }
            let mut score = (4 - w) as f32 * 5.5 + (nv as f32).ln();
            for k in 0..w {
                score += lnf[(post[s0 + k] & 0xff) as usize];
            }
            score += (sk[slot(w, key)].max(1) as f32).ln();
            if best.map_or(true, |b| score < b.0) {
                best = Some((score, s0, w));
            }
        });
        let (_, s0, w) = best.unwrap_or((0.0, 0, depth as usize));
        gr.kind[g] = w as u8;
        gr.aoff[g] = s0 as u16;
        let (a, b, c) = choose_check(&post, w, s0);
        gr.ck_off[g] = a;
        gr.ck_val[g] = b;
        gr.ck_mask[g] = c;
        anchors[w] += 1;
    }
    (gr, glist)
}

type Rec = (u32, u32, u32, u16, i8, u8); // key, group ref, check value (masked), anchor offset, check offset, mask codes

fn anchor_blocks(root: &RootC, gr: &Groups, w: u8) -> (u32, u32, u32, Vec<u8>, Vec<u32>, Vec<Rec>) {
    let mut recs: Vec<Rec> = Vec::new();
    let mut post = Vec::with_capacity(256);
    for g in 0..gr.body.len() {
        if gr.kind[g] != w {
            continue;
        }
        post_units(&root.bodies, gr.body[g], &mut post);
        let (code, v) = mask_code(gr.ck_mask[g], gr.ck_val[g]);
        for k in keys_for(&post, gr.aoff[g] as usize, w as usize) {
            recs.push((k, gr.start[g], v, gr.aoff[g], gr.ck_off[g], code));
        }
    }
    let n = recs.len();
    if n == 0 {
        return (0, 0, 0, vec![], vec![], vec![]);
    }
    // anchor bitmaps: 32 bits per anchor (at least 4 KiB of bits)
    let (per, bmmin): (usize, u32) = (32, 12);
    let (bmbits, dirbits) = if w == 2 { (16, 16) } else { (bits_for(n, per, bmmin, 25), bits_for(n, 1, 8, 22).saturating_sub(1).max(8)) };
    let h = |k: u32| -> u32 {
        if w == 2 {
            k << 16
        } else {
            k.wrapping_mul(GOLD)
        }
    };
    recs.sort_unstable_by_key(|r| (h(r.0) >> (32 - dirbits), r.0, r.1));
    let mut dir = vec![0u32; (1usize << dirbits) + 1];
    for r in &recs {
        dir[(h(r.0) >> (32 - dirbits)) as usize + 1] += 1;
    }
    for i in 1..dir.len() {
        dir[i] += dir[i - 1];
    }
    let mut bm = vec![0u8; ((1usize << bmbits) / 8).max(8)];
    for r in &recs {
        let b = (h(r.0) >> (32 - bmbits)) as usize;
        bm[b / 8] |= 1 << (b % 8);
    }
    (n as u32, bmbits, dirbits, bm, dir, recs)
}

/// check mask (per byte 0x00/0xff/0xdf/0xf0/0x0f) -> 2-bit codes (0x0f is dropped: the check is only a filter)
fn mask_code(mask: u32, val: u32) -> (u8, u32) {
    let (mut code, mut v) = (0u8, 0u32);
    for k in 0..4 {
        let m = (mask >> (8 * k)) & 0xff;
        let c = match m {
            0xff => 1,
            0xdf => 2,
            0xf0 => 3,
            _ => 0,
        };
        let mm: u32 = [0, 0xff, 0xdf, 0xf0][c as usize];
        code |= c << (2 * k);
        v |= (val & (mm << (8 * k))) & (0xff << (8 * k));
    }
    (code, v)
}

fn write_root(w: &mut W, t: usize, root: &RootC, gr: &Groups, glist: &[u32]) {
    let zero = [0u32; 64];
    let mut always = Vec::new();
    for (i, l) in root.lsigs.iter().enumerate() {
        let logic = &root.strings[l.logic_off as usize..l.logic_off as usize + l.logic_len as usize];
        if chklsig(logic, Some(&zero)) == 1 {
            always.push(i as u32);
        }
    }
    w.begin();
    let base = w.pos;
    let nblocks = 18;
    let hdr_len = 64 + nblocks * 16;
    w.put(&vec![0u8; (hdr_len + 63) / 64 * 64]);
    let mut table: Vec<(u64, u64)> = Vec::new();
    let mut block = |w: &mut W, data: &dyn Fn(&mut W)| {
        w.align(64);
        let s = w.pos;
        data(w);
        table.push((s - base, w.pos - s));
    };
    // 0 entries (12 bytes: body, refid, ext u24, subsig | LSIG<<6)
    block(w, &|w: &mut W| {
        for e in &root.entries {
            w.u32(root.gbody[e.body as usize]);
            w.u32(e.refid);
            w.u32(e.ext_sf); // same bit layout on disk: ext u24, then subsig | LSIG << 6
        }
    });
    block(w, &|w: &mut W| {
        for o in &root.offsets {
            for x in o.offdata {
                w.u32(x);
            }
            w.u32(o.min);
            w.u32(o.max);
        }
    });
    block(w, &|w: &mut W| {
        let total = root.bodies.len();
        let mut done = 0;
        for c in &root.bodies.v {
            let take = c.len().min(total - done);
            w.put(&c[..take]);
            done += take;
        }
    });
    // 3 lsigs (16 bytes), 17 lsig ext (ranges + container, 28 bytes) for the few that have them
    let mut lext: Vec<&LsigC> = Vec::new();
    {
        let mut nx = 0u32;
        let mut lsrec = Vec::with_capacity(root.lsigs.len() * 16);
        for l in &root.lsigs {
            lsrec.extend_from_slice(&l.name.to_le_bytes());
            lsrec.extend_from_slice(&l.logic_off.to_le_bytes());
            lsrec.extend_from_slice(&l.logic_len.to_le_bytes());
            lsrec.push(l.nsub);
            lsrec.push(l.flags);
            if l.flags != 0 {
                nx += 1;
                lsrec.extend_from_slice(&nx.to_le_bytes());
                lext.push(l);
            } else {
                lsrec.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        block(w, &|w: &mut W| w.put(&lsrec));
    }
    block(w, &|w: &mut W| w.put(&root.strings));
    block(w, &|w: &mut W| {
        for &a in &always {
            w.u32(a);
        }
    });
    let mut scal_a = [(0u32, 0u32, 0u32); 3];
    for (i, width) in [2u8, 3, 4].iter().enumerate() {
        let (n, bmb, dirb, bm, dir, recs) = anchor_blocks(root, gr, *width);
        scal_a[i] = (n, bmb, dirb);
        block(w, &|w: &mut W| w.put(&bm));
        drop(bm);
        block(w, &|w: &mut W| {
            for x in &dir {
                w.u32(*x);
            }
        });
        drop(dir);
        // 16-byte records: key, glist position, check value, anchor offset, check offset, check mask codes
        block(w, &|w: &mut W| {
            for r in &recs {
                w.u32(r.0);
                w.u32(r.1);
                w.u32(r.2);
                w.put(&r.3.to_le_bytes());
                w.put(&[r.4 as u8, r.5]);
            }
        });
    }
    block(w, &|w: &mut W| {
        for x in &root.ext {
            w.u32(x.sigid);
            w.u32(x.mindist);
            w.u32(x.maxdist);
            w.u32(x.off);
            w.put(&x.partno.to_le_bytes());
            w.put(&x.parts.to_le_bytes());
            w.u32(0);
        }
    });
    block(w, &|w: &mut W| {
        for &x in glist {
            w.u32(x);
        }
    });
    block(w, &|w: &mut W| {
        for l in &lext {
            for x in l.rng {
                w.u32(x);
            }
            w.u32(l.container_off);
        }
    });
    let mut h = Vec::new();
    let scal = [root.entries.len() as u32, root.lsigs.len() as u32, root.npartsigs, root.maxpatlen, always.len() as u32, scal_a[0].0, scal_a[0].1, scal_a[0].2, scal_a[1].0, scal_a[1].1, scal_a[1].2, scal_a[2].0, scal_a[2].1, scal_a[2].2, root.offsets.len() as u32, root.ext.len() as u32];
    for s in scal {
        h.extend_from_slice(&s.to_le_bytes());
    }
    for (o, l) in &table {
        h.extend_from_slice(&o.to_le_bytes());
        h.extend_from_slice(&l.to_le_bytes());
    }
    w.patch(base, &h);
    w.end(SEC_ROOT, t as u32, 0);
}

fn write_hash(w: &mut W, key: (u32, u32), sp: Spill) {
    let Spill { w: bw, path, n, hlen } = sp;
    drop(bw); // flush
    let data = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let rs = hlen + 8;
    let n = n as usize;
    // detection hashes keep 8 bytes (as the fork does); false-positive hashes stay whole
    let shl = if key.0 == HP_FP { hlen } else { hlen.min(8) };
    let hash = |i: u32| &data[i as usize * rs..i as usize * rs + shl];
    let mut idx: Vec<u32> = (0..n as u32).collect();
    idx.sort_by(|a, b| hash(*a).cmp(hash(*b))); // stable: load order among equal hashes
    // ~8 entries per bucket: one more cache line per lookup, an eighth of the directory
    let bbits = bits_for(n, 1, 4, 22).saturating_sub(3).max(4);
    let mut buckets = vec![0u32; (1usize << bbits) + 1];
    for &i in &idx {
        let h = hash(i);
        let top = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) >> (32 - bbits);
        buckets[top as usize + 1] += 1;
    }
    for i in 1..buckets.len() {
        buckets[i] += buckets[i - 1];
    }
    let size = |i: u32| u32::from_le_bytes(data[i as usize * rs + hlen..i as usize * rs + hlen + 4].try_into().unwrap());
    let name = |i: u32| u32::from_le_bytes(data[i as usize * rs + hlen + 4..i as usize * rs + hlen + 8].try_into().unwrap());
    let mut sizes: Vec<u32> = (0..n as u32).map(size).filter(|&s| s != 0).collect();
    sizes.sort_unstable();
    sizes.dedup();
    let haswild = (0..n as u32).any(|i| size(i) == 0) as u32;
    w.begin();
    // header: count, stored hash length, bucket bits, distinct sizes, wildcard entries, size index stride
    for x in [n as u32, shl as u32, bbits, sizes.len() as u32, haswild, SIZE_STRIDE as u32, 0, 0] {
        w.u32(x);
    }
    for b in &buckets {
        w.u32(*b);
    }
    drop(buckets);
    let s0 = w.cur;
    let pad8 = |w: &mut W| {
        let rel = w.pos - s0;
        let p = (8 - rel % 8) % 8;
        w.put(&vec![0u8; p as usize]);
    };
    pad8(w);
    for &i in &idx {
        w.put(hash(i));
    }
    pad8(w);
    for &i in &idx {
        w.u32(size(i));
    }
    for &i in &idx {
        w.u32(name(i));
    }
    for s in &sizes {
        w.u32(*s);
    }
    // every SIZE_STRIDE-th distinct size: a reader that doesn't map the table finds a size with one read
    for s in sizes.iter().step_by(SIZE_STRIDE) {
        w.u32(*s);
    }
    w.end(SEC_HASH, key.0, key.1);
}

/// compress the spilled names into 4096-name zlib blocks (level 9) (runs in a second thread while the rest is written)
fn name_block() -> usize {
    4096
}

fn compress_names(path: PathBuf, count: usize, outp: PathBuf) -> Vec<u32> {
    let bs = name_block();
    let lvl: u32 = 9;
    let mut nf = BufReader::with_capacity(1 << 20, File::open(&path).unwrap());
    let mut of = BufWriter::with_capacity(1 << 20, create(&outp).unwrap());
    let nblk = (count + bs - 1) / bs;
    let mut boffs = Vec::with_capacity(nblk + 1);
    let mut pos = 0u32;
    let mut joined = Vec::new();
    let mut lb = [0u8; 2];
    for k in 0..nblk {
        joined.clear();
        for i in k * bs..((k + 1) * bs).min(count) {
            nf.read_exact(&mut lb).unwrap();
            let l = u16::from_le_bytes(lb) as usize;
            if i > k * bs {
                joined.push(0);
            }
            let at = joined.len();
            joined.resize(at + l, 0);
            nf.read_exact(&mut joined[at..]).unwrap();
        }
        boffs.push(pos);
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(lvl));
        enc.write_all(&joined).unwrap();
        let c = enc.finish().unwrap();
        of.write_all(&c).unwrap();
        pos += c.len() as u32;
    }
    boffs.push(pos);
    of.flush().unwrap();
    boffs
}

fn put_str16(v: &mut Vec<u8>, s: &[u8]) {
    v.extend_from_slice(&(s.len() as u16).to_le_bytes());
    v.extend_from_slice(s);
}
fn put_blob32(v: &mut Vec<u8>, s: &[u8]) {
    v.extend_from_slice(&(s.len() as u32).to_le_bytes());
    v.extend_from_slice(s);
}

/// Write the image to `out` (synced to disk when this returns). Returns its size.
pub fn finish(mut b: LowBuild, out: &Path, key: &[u8; 32]) -> Result<u64, String> {
    b.names_w.flush().unwrap();
    let (np, nc, nz) = (b.names_path.clone(), b.names_count, b.tmp.join("names.z"));
    let nz2 = nz.clone();
    let names_thread = std::thread::spawn(move || compress_names(np, nc, nz2));
    let nsrc = b.sources.len();
    // at most: 15 roots, 12 hash tables, names, ignore, sources, and per source its residual and bytecode
    let hlen = header_len(MAXTARGET + 12 + 3 + 2 * nsrc);
    let f = create(out).map_err(|e| format!("{}: {}", out.display(), e))?;
    let mut w = W { f: BufWriter::with_capacity(1 << 20, f), pos: 0, secs: Vec::new(), cur: 0 };
    w.put(&vec![0u8; hlen]);
    let mut anchors = [0u64; 5];
    // roots first, one at a time, each freed after it is written
    for r in b.roots.iter_mut() {
        r.dedup = GidTable::default();
        r.ghash = Vec::new();
        r.off_dedup = HashMap::new();
        r.str_dedup = HashMap::new();
    }
    let lnf = b.lnfreq;
    let roots = std::mem::take(&mut b.roots);
    for (t, root) in roots.into_iter().enumerate() {
        if root.entries.is_empty() && root.lsigs.is_empty() {
            continue;
        }
        let (gr, glist) = assign(&root, &lnf, &mut anchors);
        memlog(&format!("root {} assigned", t));
        write_root(&mut w, t, &root, &gr, &glist);
        memlog(&format!("root {} written", t));
    }
    // hash tables, one at a time from their spill files
    let mut keys: Vec<(u32, u32)> = b.spills.keys().cloned().collect();
    keys.sort();
    for k in keys {
        let sp = b.spills.remove(&k).unwrap();
        write_hash(&mut w, k, sp);
        memlog(&format!("hash {:?} written", k));
    }
    // what ClamAV loads itself, per source in load order
    let sources = std::mem::take(&mut b.sources);
    for (i, src) in sources.iter().enumerate() {
        let mut v = Vec::new();
        v.extend_from_slice(&(src.records.len() as u32).to_le_bytes());
        for r in &src.records {
            put_str16(&mut v, r.name.as_bytes());
            put_blob32(&mut v, &r.data);
        }
        w.section(SEC_RESIDUAL, i as u32, &v);
        if !src.bytecodes.is_empty() {
            let mut v = Vec::new();
            v.extend_from_slice(&(src.bytecodes.len() as u32).to_le_bytes());
            for bc in &src.bytecodes {
                put_str16(&mut v, bc.name.as_bytes());
                v.extend_from_slice(&bc.kind.to_le_bytes());
                put_blob32(&mut v, &bc.lsig);
                put_blob32(&mut v, &bc.data);
            }
            w.section(SEC_BYTECODE, i as u32, &v);
        }
    }
    let mut v = Vec::new();
    v.extend_from_slice(&(sources.len() as u32).to_le_bytes());
    for src in &sources {
        put_str16(&mut v, src.name.as_bytes());
        v.extend_from_slice(&src.size.to_le_bytes());
        v.extend_from_slice(&src.mtime.to_le_bytes());
        v.extend_from_slice(&src.flags.to_le_bytes());
        v.extend_from_slice(&src.nsigs.to_le_bytes());
    }
    w.section(SEC_SOURCES, 0, &v);
    drop(sources);
    let mut ign: Vec<&String> = b.ignored_names.iter().collect();
    ign.sort();
    let mut v = Vec::new();
    for n in ign {
        v.extend_from_slice(n.as_bytes());
        v.push(b'\n');
    }
    w.section(SEC_IGNORE, 0, &v);
    // names: blocks of 4096 names, NUL-separated, zlib-compressed (only read when something is detected)
    let boffs = names_thread.join().unwrap();
    w.begin();
    let count = b.names_count;
    let bs = name_block();
    let nblk = (count + bs - 1) / bs;
    w.u32(count as u32);
    w.u32(bs as u32);
    w.u32(nblk as u32);
    w.u32(1);
    for o in &boffs {
        w.u32(*o);
    }
    {
        let mut zf = BufReader::with_capacity(1 << 20, File::open(&nz).unwrap());
        let copied = std::io::copy(&mut zf, &mut w.f).unwrap();
        w.pos += copied;
    }
    let _ = std::fs::remove_file(&nz);
    w.end(SEC_NAMES, 0, 0);
    let _ = std::fs::remove_file(&b.names_path);
    let _ = std::fs::remove_dir(&b.tmp);
    w.align(4096);
    let file_len = w.pos;
    // header
    let nsec = w.secs.len();
    let mut hdr = vec![0u8; hlen];
    hdr[..8].copy_from_slice(MAGIC);
    hdr[8..12].copy_from_slice(&VERSION.to_le_bytes());
    hdr[12..16].copy_from_slice(&(hlen as u32).to_le_bytes());
    hdr[16..20].copy_from_slice(&(nsec as u32).to_le_bytes());
    hdr[20..24].copy_from_slice(&(nsrc as u32).to_le_bytes());
    hdr[24..56].copy_from_slice(key);
    hdr[56..60].copy_from_slice(&b.flevel.to_le_bytes());
    hdr[64..72].copy_from_slice(&file_len.to_le_bytes());
    if HDR_FIXED + nsec * SECENT > hlen {
        return Err("too many sections".into());
    }
    for (i, (k, a, bb, off, len, c)) in w.secs.clone().into_iter().enumerate() {
        let o = HDR_FIXED + i * SECENT;
        hdr[o..o + 4].copy_from_slice(&k.to_le_bytes());
        hdr[o + 4..o + 8].copy_from_slice(&a.to_le_bytes());
        hdr[o + 8..o + 12].copy_from_slice(&bb.to_le_bytes());
        hdr[o + 12..o + 16].copy_from_slice(&c.to_le_bytes());
        hdr[o + 16..o + 24].copy_from_slice(&off.to_le_bytes());
        hdr[o + 24..o + 32].copy_from_slice(&len.to_le_bytes());
    }
    let crc = header_crc(&hdr, nsec);
    hdr[OFF_CRC..OFF_CRC + 4].copy_from_slice(&crc.to_le_bytes());
    w.patch(0, &hdr);
    w.f.flush().map_err(|e| format!("{}: {}", out.display(), e))?;
    let f = w.f.into_inner().map_err(|e| format!("{}: {}", out.display(), e))?;
    f.sync_all().map_err(|e| format!("{}: {}", out.display(), e))?;
    Ok(file_len)
}

pub fn memlog(what: &str) {
    if std::env::var_os("CLAMAV_CSE_BUILD_MEMLOG").is_none() {
        return;
    }
    let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let g = |k: &str| st.lines().find(|l| l.starts_with(k)).map(|l| l.split_whitespace().nth(1).unwrap_or("?").to_string()).unwrap_or_default();
    eprintln!("  mem {:<24} RssAnon {} kB  VmHWM {} kB", what, g("RssAnon:"), g("VmHWM:"));
}

/// hex digits into bytes (exactly `out.len() * 2` digits)
pub fn hex_into(hex: &str, out: &mut [u8]) -> bool {
    let h = hex.as_bytes();
    if h.len() != out.len() * 2 {
        return false;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    for (k, c) in h.chunks(2).enumerate() {
        match (nib(c[0]), nib(c[1])) {
            (Some(a), Some(b)) => out[k] = (a << 4) | b,
            _ => return false,
        }
    }
    true
}
