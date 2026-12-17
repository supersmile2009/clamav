"""Corpus for fork/difftest/difftest.sh: files synthesised from the official signatures.

gencorpus.py UNPACKED_DB_DIR SEED_PE OUT_DIR

UNPACKED_DB_DIR holds main/ and daily/, the unpacked main.cvd and daily.cvd (sigtool --unpack). Writes files built
from logical and extended signatures of every target type (some deliberately incomplete, so they must not match),
dense files with many subsignatures at once, and a test database (OUT_DIR/../testdb) with whole-file and PE section
hash signatures (sized and size-wildcard) for some of them. SEED_PE is a PE file the PE-target payloads go into.
Not every file is detected; the point is that two builds report exactly the same.
"""
import hashlib
import os
import random
import re
import struct
import sys

rnd = random.Random(1234)
db_dir, seed_pe, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)
testdb = os.path.join(os.path.dirname(out.rstrip('/')), 'testdb')
os.makedirs(testdb, exist_ok=True)
pe = open(seed_pe, 'rb').read()


def synth(hexsig, wide=False, nocase=False):
    """Bytes that (mostly) satisfy an extended signature body."""
    outb = bytearray()
    i, s = 0, hexsig
    while i < len(s):
        c = s[i]
        if s.startswith('??', i):
            outb.append(rnd.randrange(256)); i += 2
        elif c == '?' or (i + 1 < len(s) and s[i + 1] == '?' and c in '0123456789abcdef'):
            # nibble wildcard: x? or ?x
            pair = s[i:i + 2]
            hi = rnd.randrange(16) if pair[0] == '?' else int(pair[0], 16)
            lo = rnd.randrange(16) if pair[1] == '?' else int(pair[1], 16)
            outb.append(hi * 16 + lo); i += 2
        elif c == '{':
            j = s.index('}', i)
            r = s[i + 1:j]
            a, _, b = r.partition('-')
            lo = int(a) if a else 0
            hi = int(b) if b else lo + 8
            if '-' not in r:
                hi = lo
            outb += bytes(rnd.randrange(256) for _ in range(rnd.randint(lo, min(hi, lo + 64))))
            i = j + 1
        elif c == '[':
            j = s.index(']', i)
            a, _, b = s[i + 1:j].partition('-')
            outb += bytes(rnd.randrange(256) for _ in range(int(a)))
            i = j + 1
        elif c == '*':
            outb += bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 40))); i += 1
        elif c == '!' and s.startswith('!(', i):
            j = s.index(')', i)
            alt = s[i + 2:j].split('|')[0]
            n = len(alt) // 2 if alt and alt[0] not in 'BL' else 1
            outb += bytes((0x41 + k) for k in range(n))  # usually differs from the negated bytes
            i = j + 1
        elif c == '(':
            j = s.index(')', i)
            alts = s[i + 1:j].split('|')
            alt = rnd.choice(alts)
            if alt in ('B', 'L'):
                outb += b'\n'
            elif alt == 'W':
                outb += b' '
            else:
                outb += synth(alt)
            i = j + 1
        else:
            outb.append(int(s[i:i + 2], 16)); i += 2
    b = bytes(outb)
    if nocase and rnd.random() < 0.5:
        b = bytes(x ^ 0x20 if 0x41 <= x <= 0x5a or 0x61 <= x <= 0x7a else x for x in b)
    if wide:
        b = b''.join(bytes([x, 0]) for x in b)
    return b


def subsig_bytes(sub):
    body, _, opts = sub.partition('::')
    if '/' in body and not re.fullmatch(r'[0-9a-f?*{}\[\]()|!\-,:BLW]+', body):
        return None  # pcre, byte compare, fuzzy hash: not synthesised
    m = re.match(r'^([0-9A-Za-z+,\-*]+):(.+)$', body)
    if m and not re.fullmatch(r'[0-9a-f?]+', m.group(1)):
        body = m.group(2)  # offset:hexsig
    try:
        return synth(body, wide='w' in opts and 'a' not in opts, nocase='i' in opts)
    except (ValueError, IndexError):
        return None


def container(target, payload):
    """Put the payload where a file of that target type would hold it."""
    if target == '1':
        return pe + b'\x00' * 16 + payload  # PE overlay
    if target == '6':
        return b'\x7fELF\x02\x01\x01' + b'\x00' * 9 + b'\x02\x00\x3e\x00' + b'\x00' * 44 + payload
    if target == '3':
        return b'<html><body>\n' + payload + b'\n</body></html>\n'
    if target == '7':
        return payload.replace(b'\x00', b' ')
    if target == '10':
        return b'%PDF-1.4\n' + payload + b'\n%%EOF\n'
    return payload


def read_sigs(ext):
    for sub in ('main', 'daily'):
        d = os.path.join(db_dir, sub)
        for f in sorted(os.listdir(d)):
            if f.endswith(ext):
                for line in open(os.path.join(d, f), errors='replace'):
                    line = line.rstrip('\n')
                    if line and not line.startswith('#'):
                        yield line


n = 0
# logical signatures: one file per sig, all targets (sampled), with a few unrelated subsigs as noise
ldb = list(read_sigs('.ldb')) + list(read_sigs('.ldu'))
noise = []
for line in rnd.sample(ldb, 3000):
    b = subsig_bytes(line.split(';')[3]) if len(line.split(';')) > 3 else None
    if b:
        noise.append(b)
by_target = {}
for line in ldb:
    p = line.split(';')
    if len(p) < 4:
        continue
    t = re.search(r'Target:(\d+)', p[1])
    by_target.setdefault(t.group(1) if t else '0', []).append(p)
for t, sigs in sorted(by_target.items()):
    for p in rnd.sample(sigs, min(len(sigs), 900 if t == '1' else 250)):
        parts = [subsig_bytes(s) for s in p[3:]]
        if any(x is None for x in parts):
            parts = [x for x in parts if x is not None]
            if not parts:
                continue
        if rnd.random() < 0.15 and len(parts) > 1:
            parts.pop(rnd.randrange(len(parts)))  # incomplete: must not match
        rnd.shuffle(parts) if rnd.random() < 0.1 else None
        payload = b'\n'.join(parts + rnd.sample(noise, 3))
        open(os.path.join(out, 'l%05d-t%s' % (n, t)), 'wb').write(container(t, payload))
        n += 1

# extended signatures, including offsets
ndb = list(read_sigs('.ndb')) + list(read_sigs('.ndu'))
for line in rnd.sample(ndb, 1500):
    p = line.split(':')
    if len(p) < 4:
        continue
    t, off, body = p[1], p[2], p[3]
    b = subsig_bytes(body)
    if b is None:
        continue
    if re.fullmatch(r'\d+', off):
        data = bytes(rnd.randrange(256) for _ in range(int(off))) + b if int(off) < 4096 else b
    elif off.startswith('EOF-'):
        data = b'\x00' * 64 + b + b'\x00' * rnd.randint(0, 64)
    else:
        data = b'\x00' * rnd.randint(0, 200) + b
    open(os.path.join(out, 'n%05d-t%s' % (n, t)), 'wb').write(container(t, data))
    n += 1

# dense files: many subsigs from many sigs together (stresses lists, parts, offsets)
for k in range(40):
    payload = b'\n'.join(rnd.sample(noise, 300))
    open(os.path.join(out, 'd%05d' % n), 'wb').write(container(rnd.choice(['0', '1', '3', '7']), payload))
    n += 1

# hash signatures of our own: whole-file MD5/SHA1/SHA256 with and without size, and PE section MD5s
files = sorted(os.listdir(out))
hdb, hsb, mdb = [], [], []
for k, f in enumerate(rnd.sample(files, 120)):
    data = open(os.path.join(out, f), 'rb').read()
    kind = k % 4
    if kind == 0:
        hdb.append('%s:%d:Test.Hdb.Md5-%d' % (hashlib.md5(data).hexdigest(), len(data), k))
    elif kind == 1:
        hsb.append('%s:%d:Test.Hsb.Sha256-%d' % (hashlib.sha256(data).hexdigest(), len(data), k))
    elif kind == 2:
        hsb.append('%s:*:Test.Hsb.Sha1Wild-%d:73' % (hashlib.sha1(data).hexdigest(), k))
    else:
        hsb.append('%s:*:Test.Hsb.Md5Wild-%d:73' % (hashlib.md5(data).hexdigest(), k))
# PE sections of the seed PE
e_lfanew = struct.unpack_from('<I', pe, 0x3c)[0]
nsec = struct.unpack_from('<H', pe, e_lfanew + 6)[0]
opt = struct.unpack_from('<H', pe, e_lfanew + 20)[0]
sec = e_lfanew + 24 + opt
for i in range(nsec):
    rsz, rptr = struct.unpack_from('<II', pe, sec + 40 * i + 16)
    if rsz:
        body = pe[rptr:rptr + rsz]
        mdb.append('%d:%s:Test.Mdb.Sect-%d' % (rsz, hashlib.md5(body).hexdigest(), i))
        mdb.append('*:%s:Test.Mdb.SectWild-%d:73' % (hashlib.sha256(body).hexdigest(), i))
open(os.path.join(testdb, 'test.hdb'), 'w').write('\n'.join(hdb) + '\n')
open(os.path.join(testdb, 'test.hsb'), 'w').write('\n'.join(hsb) + '\n')
open(os.path.join(testdb, 'test.msb'), 'w').write('\n'.join(mdb) + '\n')
print('files', n, 'hash sigs', len(hdb) + len(hsb) + len(mdb))
