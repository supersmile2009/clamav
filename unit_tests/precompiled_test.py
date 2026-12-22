# Copyright (C) 2020-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
PrecompiledDatabase compiled: build the compiled image of a database directory with sigtool, load it with
clamscan and clamd in both modes (mmap, read) and check that it is used exactly when it is up to date, that
scan results are identical to a normal load, that a stale, truncated or corrupt image falls back to the
normal load (never a crash), and that a scan whose image part can't be used fails instead of passing clean.
"""

import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import unittest

sys.path.append('../unit_tests')
import testcase

FALLBACK = 'loading the databases the normal way'


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super(TC, cls).setUpClass()

        TC.testpaths = sorted(TC.path_build.glob('unit_tests/input/clamav_hdb_scanfiles/clam*'))

        # A database directory with signatures the image compiles natively (hash, body, logical) and some it
        # leaves to ClamAV's own loader (PCRE, phishing lists, bytecode in a signed container, an ignore list).
        TC.path_db = TC.path_tmp / 'database'
        TC.path_db.mkdir(parents=True)
        shutil.copy(str(TC.path_build / 'unit_tests' / 'input' / 'clamav.hdb'), str(TC.path_db))
        shutil.copy(str(TC.path_source / 'unit_tests' / 'input' / 'other_sigs' / 'Clamav-Unit-Test-Signature.ndb'), str(TC.path_db))
        shutil.copy(str(TC.path_source / 'unit_tests' / 'input' / 'other_sigs' / 'daily.gdb'), str(TC.path_db))
        shutil.copy(str(TC.path_source / 'unit_tests' / 'input' / 'bytecode_sigs' / 'bytecode.cvd'), str(TC.path_db))

        # body and logical signatures on bytes of the PE test file (clam.exe), one of them with a PCRE subsignature
        clam_exe = TC.path_build / 'unit_tests' / 'input' / 'clamav_hdb_scanfiles' / 'clam.exe'
        data = clam_exe.read_bytes()
        a, b = data[64:80].hex(), data[128:140].hex()
        (TC.path_db / 'test.ndb').write_text(
            'Test.NDB.Body-1:0:*:{}\n'
            'Test.NDB.Wild-1:1:*:{}??{}\n'
            'Test.NDB.Ignored-1:0:*:{}\n'.format(a, a[:8], a[10:], b))
        (TC.path_db / 'test.ldb').write_text(
            'Test.LDB.Two-1;Engine:51-255,Target:0;0&1;{};{}\n'
            'Test.LDB.Pcre-1;Engine:81-255,Target:0;0&1;{};0/This program/i\n'.format(a, b, a))
        (TC.path_db / 'test.ign2').write_text('Test.NDB.Ignored-1\n')
        # PE section and import hashes: the signatures a load with on-demand PE signatures leaves for later
        (TC.path_db / 'test.mdb').write_text('4096:aa0d3ecf8e4fbc3a2cb1c7d8b0f1d6a1:Test.MDB.Section-1\n'
                                              '8192:bb0d3ecf8e4fbc3a2cb1c7d8b0f1d6a2:Test.MDB.Section-2\n')
        (TC.path_db / 'test.imp').write_text('cc0d3ecf8e4fbc3a2cb1c7d8b0f1d6a3:345:Test.IMP.Import-1\n')

        TC.path_pc = TC.path_tmp / 'precompiled'

    @classmethod
    def tearDownClass(cls):
        super(TC, cls).tearDownClass()

    def setUp(self):
        super(TC, self).setUp()
        self.proc = None

    def tearDown(self):
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=60)
            except Exception:
                pass
            self.proc = None
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    # -------------------------------------------------------------- helpers

    def build(self, dbdir=None, pcdir=None):
        command = '{valgrind} {valgrind_args} {sigtool} --build-precompiled=compiled --datadir={db} --precompiled-dir={pc}'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, sigtool=TC.sigtool,
            db=dbdir or TC.path_db, pc=pcdir or TC.path_pc)
        output = self.execute_command(command)
        assert output.ec == 0, output.err
        return output

    def scan(self, extra='', dbdir=None):
        testfiles = ' '.join(str(p) for p in TC.testpaths)
        command = '{valgrind} {valgrind_args} {clamscan} --allmatch -d {db} {extra} {files}'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            db=dbdir or TC.path_db, extra=extra, files=testfiles)
        output = self.execute_command(command)
        # a crash would be a signal (negative) or anything above 2
        assert output.ec in (0, 1), 'clamscan exited with {}:\n{}'.format(output.ec, output.err)
        return output

    @staticmethod
    def results(text):
        keep = [l for l in text.splitlines() if l.endswith(' FOUND') or l.endswith(': OK') or l.startswith('Known viruses')]
        return sorted(keep)

    def compiled(self, mode, pcdir=None, dbdir=None):
        return self.scan('--precompiled=compiled --precompiled-dir={} --precompiled-mode={}'.format(pcdir or TC.path_pc, mode), dbdir=dbdir)

    # -------------------------------------------------------------- tests

    def test_00_build(self):
        self.step_name('sigtool builds the image; a second build finds it up to date')
        shutil.rmtree(str(TC.path_pc), ignore_errors=True)
        self.build()
        assert (TC.path_pc / 'compiled.img').is_file()
        output = self.build()
        self.verify_output(output.err + output.out, expected=['is up to date'])

    def test_01_same_results(self):
        self.step_name('scan results with the image (mmap and read) are identical to a normal load')
        self.build()
        normal = self.scan()
        expected = self.results(normal.out)
        assert any('Test.LDB.Pcre-1' in l for l in expected), expected
        assert any('Test.NDB.Body-1' in l for l in expected), expected
        assert not any('Test.NDB.Ignored-1' in l for l in expected), expected
        for mode in ('mmap', 'read'):
            out = self.compiled(mode)
            assert FALLBACK not in out.err, out.err
            assert self.results(out.out) == expected, '{}:\n{}\nnormal:\n{}'.format(mode, self.results(out.out), expected)

    def test_02_stale_falls_back(self):
        self.step_name('a changed database file makes the image stale: normal load, same results')
        self.build()
        expected = self.results(self.scan().out)
        db = TC.path_db / 'test.ndb'
        st = db.stat()
        os.utime(str(db), ns=(st.st_atime_ns, st.st_mtime_ns + 10 * 10**9))
        try:
            for mode in ('mmap', 'read'):
                out = self.compiled(mode)
                self.verify_output(out.err, expected=['stale', FALLBACK])
                assert self.results(out.out) == expected
        finally:
            os.utime(str(db), ns=(st.st_atime_ns, st.st_mtime_ns))
        # an added database file too
        extra = TC.path_db / 'extra.hdb'
        extra.write_text('44d88612fea8a8f36de82e1278abb02f:68:Test.Extra-1\n')
        try:
            out = self.compiled('mmap')
            self.verify_output(out.err, expected=['stale', FALLBACK])
        finally:
            extra.unlink()
        out = self.compiled('mmap')
        assert FALLBACK not in out.err, out.err

    def test_03_corrupt_falls_back(self):
        self.step_name('a truncated or corrupt image falls back to the normal load or fails the scan, never crashes')
        self.build()
        expected = self.results(self.scan().out)
        good = (TC.path_pc / 'compiled.img').read_bytes()
        bad_dir = TC.path_tmp / 'precompiled-bad'
        cases = {
            'truncated': good[:len(good) // 2],
            'empty': b'',
            'header': good[:200] + bytes([good[200] ^ 0xff]) + good[201:],
            'magic': b'X' + good[1:],
        }
        # flip bytes in every 4 KiB page after the header: structural checks or the checksums catch most;
        # what gets through must not crash the scan
        flipped = bytearray(good)
        for off in range(8192, len(flipped), 4093):
            flipped[off] ^= 0x5a
        cases['flipped'] = bytes(flipped)
        for name, data in cases.items():
            shutil.rmtree(str(bad_dir), ignore_errors=True)
            bad_dir.mkdir()
            (bad_dir / 'compiled.img').write_bytes(data)
            for mode in ('mmap', 'read'):
                out = self.compiled(mode, pcdir=bad_dir)  # asserts no crash
                if name != 'flipped':
                    self.verify_output(out.err, expected=[FALLBACK])
                    assert self.results(out.out) == expected, name

    def test_04_builds_identical(self):
        self.step_name('two builds of the same databases (two sigtool processes) are byte-identical')
        images = []
        for n in (1, 2):
            pc = TC.path_tmp / 'precompiled-{}'.format(n)
            shutil.rmtree(str(pc), ignore_errors=True)
            self.build(pcdir=pc)
            images.append((pc / 'compiled.img').read_bytes())
        assert images[0] == images[1]

    def test_05_signature_count(self):
        self.step_name('the image reports the signature count of a normal load with all signatures, PE signatures at start or on demand')
        self.build()
        known = lambda out: [l for l in out.splitlines() if l.startswith('Known viruses')]
        expected = known(self.scan().out)
        assert len(expected) == 1, expected
        # what the count is about: a normal load with on-demand PE signatures counts fewer
        assert known(self.scan('--pe-sigs-on-demand=yes').out) != expected
        for mode in ('mmap', 'read'):
            for on_demand in ('no', 'yes'):
                out = self.scan('--precompiled=compiled --precompiled-dir={} --precompiled-mode={} --pe-sigs-on-demand={}'.format(TC.path_pc, mode, on_demand))
                assert FALLBACK not in out.err, out.err
                assert known(out.out) == expected, '{} on demand {}: {} != {}'.format(mode, on_demand, known(out.out), expected)
        if TC.clamd is None or TC.operating_system != 'linux':
            return
        # clamd's "Loaded N signatures"
        count = expected[0].split(':')[1].strip()
        sock = TC.path_tmp / 'clamd-count.socket'
        conf = TC.path_tmp / 'clamd-count.conf'
        logfile = TC.path_tmp / 'clamd-count.log'
        for mode in ('mmap', 'read'):
            for idle in (0, 3600):
                if logfile.exists():
                    logfile.unlink()
                conf.write_text('''
Foreground yes
DatabaseDirectory {db}
LocalSocket {sock}
LogFile {log}
PESignaturesIdleTimeout {idle}
PrecompiledDatabase compiled
PrecompiledDatabaseDirectory {pc}
PrecompiledDatabaseMode {mode}
PrecompiledDatabaseAutoBuild no
'''.format(db=TC.path_db, sock=sock, log=logfile, idle=idle, pc=TC.path_pc, mode=mode))
                self.proc = subprocess.Popen([str(TC.clamd), '--config-file={}'.format(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for _ in range(600):
                    if logfile.exists() and re.search(r'Loaded \d+ signatures', logfile.read_text()):
                        break
                    assert self.proc.poll() is None, 'clamd exited'
                    time.sleep(0.1)
                text = logfile.read_text()
                self.proc.terminate()
                self.proc.wait(timeout=60)
                self.proc = None
                assert 'Loaded {} signatures'.format(count) in text, '{} idle {}: {}'.format(mode, idle, text)

    def test_06_clamd_pe_idle_and_autobuild(self):
        self.step_name('clamd: auto-build, then the image in use, the PE part released when idle and used again')
        if TC.clamd is None:
            raise unittest.SkipTest('no clamd')
        if TC.operating_system != 'linux':
            raise unittest.SkipTest('precompiled databases are Linux only')
        pc = TC.path_tmp / 'precompiled-clamd'
        shutil.rmtree(str(pc), ignore_errors=True)
        sock = TC.path_tmp / 'clamd-pc.socket'
        log = TC.path_tmp / 'clamd-pc.out'  # clamd's stdout/stderr: libclamav's messages
        logfile = TC.path_tmp / 'clamd-pc.out.log'  # clamd's own log
        conf = TC.path_tmp / 'clamd-pc.conf'
        conf.write_text('''
Foreground yes
DatabaseDirectory {db}
LocalSocket {sock}
LogFile {log}.log
Debug yes
LogTime yes
PESignaturesIdleTimeout 2
PrecompiledDatabase compiled
PrecompiledDatabaseDirectory {pc}
PrecompiledDatabaseAutoBuild yes
'''.format(db=TC.path_db, sock=sock, log=log, pc=pc))
        clam_exe = TC.path_build / 'unit_tests' / 'input' / 'clamav_hdb_scanfiles' / 'clam.exe'

        def start(mode):
            text = conf.read_text()
            conf.write_text(text.split('PrecompiledDatabaseMode')[0].rstrip() + '\nPrecompiledDatabaseMode {}\n'.format(mode))
            self.out = log.open('wb')
            self.proc = subprocess.Popen([str(TC.clamd), '--config-file={}'.format(conf)], stdout=self.out, stderr=subprocess.STDOUT)
            for _ in range(600):
                if sock.exists():
                    try:
                        return instream(b'ping')
                    except OSError:
                        pass
                assert self.proc.poll() is None, 'clamd exited'
                time.sleep(0.1)
            raise AssertionError('clamd did not start')

        def instream(data):
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(60)
            s.connect(str(sock))
            s.sendall(b'zINSTREAM\0' + struct.pack('!L', len(data)) + data + struct.pack('!L', 0))
            out = b''
            while not out.endswith(b'\0'):
                r = s.recv(4096)
                if not r:
                    break
                out += r
            s.close()
            return out.rstrip(b'\0').decode(errors='replace')

        def stop():
            self.proc.terminate()
            self.proc.wait(timeout=60)
            self.proc = None
            self.out.close()

        # no image yet: normal load, then a background build
        start('mmap')
        for _ in range(1200):
            if (pc / 'compiled.img').exists():
                break
            time.sleep(0.1)
        assert (pc / 'compiled.img').exists(), log.read_text()
        assert 'FOUND' in instream(clam_exe.read_bytes())
        stop()
        self.verify_output(log.read_text() + logfile.read_text(), expected=['no compiled image', 'built'])

        for mode in ('mmap', 'read'):
            start(mode)
            text = log.read_text()
            assert 'using the compiled image' in text, text
            result = instream(clam_exe.read_bytes())
            assert 'FOUND' in result, result
            # idle: the PE part is released, then used again
            for _ in range(100):
                if 'released the PE part' in log.read_text():
                    break
                time.sleep(0.1)
            assert 'released the PE part' in log.read_text(), log.read_text()
            result = instream(clam_exe.read_bytes())
            assert 'FOUND' in result, result
            stop()

    def test_07_pe_part_unusable_fails_closed(self):
        self.step_name('clamd: a PE file scanned while the image\'s PE part is corrupt fails, never clean, and is not cached')
        if TC.clamd is None:
            raise unittest.SkipTest('no clamd')
        db = TC.path_tmp / 'database-pe'
        shutil.rmtree(str(db), ignore_errors=True)
        db.mkdir()
        clam_exe = TC.path_build / 'unit_tests' / 'input' / 'clamav_hdb_scanfiles' / 'clam.exe'
        data = clam_exe.read_bytes()
        # only a PE (target 1) signature: a PE file whose PE part can't be matched would otherwise look clean
        (db / 'pe.ndb').write_text('Test.PE.Only-1:1:*:{}\n'.format(data[64:80].hex()))
        exe = data + b'\0' * 16  # no whole-file hash detection either
        pc = TC.path_tmp / 'precompiled-pe'
        shutil.rmtree(str(pc), ignore_errors=True)
        self.build(dbdir=db, pcdir=pc)
        img = pc / 'compiled.img'
        good = img.read_bytes()
        # the PE root section (kind 3, target 1) in the section table
        nsec = struct.unpack_from('<I', good, 16)[0]
        pe = None
        for i in range(nsec):
            kind, a, _b, _crc, off, ln = struct.unpack_from('<IIIIQQ', good, 128 + 32 * i)
            if kind == 3 and a == 1:
                pe = (off, ln)
        assert pe is not None, 'no PE root in the image'
        sock = TC.path_tmp / 'clamd-pe.socket'
        conf = TC.path_tmp / 'clamd-pe.conf'

        def instream(payload):
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(60)
            s.connect(str(sock))
            s.sendall(b'zINSTREAM\0' + struct.pack('!L', len(payload)) + payload + struct.pack('!L', 0))
            out = b''
            while not out.endswith(b'\0'):
                r = s.recv(4096)
                if not r:
                    break
                out += r
            s.close()
            return out.rstrip(b'\0').decode(errors='replace')

        for mode in ('read', 'mmap'):
            img.write_bytes(good)
            conf.write_text('''
Foreground yes
DatabaseDirectory {db}
LocalSocket {sock}
PESignaturesIdleTimeout 3600
PrecompiledDatabase compiled
PrecompiledDatabaseDirectory {pc}
PrecompiledDatabaseMode {mode}
PrecompiledDatabaseAutoBuild no
'''.format(db=db, sock=sock, pc=pc, mode=mode))
            out = open(str(TC.path_tmp / 'clamd-pe.out'), 'wb')
            self.proc = subprocess.Popen([str(TC.clamd), '--config-file={}'.format(conf)], stdout=out, stderr=subprocess.STDOUT)
            for _ in range(600):
                try:
                    instream(b'ping')
                    break
                except OSError:
                    assert self.proc.poll() is None, 'clamd exited'
                    time.sleep(0.1)
            # the image is in use and detects the file
            assert 'Test.PE.Only-1' in instream(exe), mode
            if mode == 'read':
                # read mode: the PE part is read when the first PE file needs it; restart so it isn't read yet
                self.proc.terminate()
                self.proc.wait(timeout=60)
                self.proc = subprocess.Popen([str(TC.clamd), '--config-file={}'.format(conf)], stdout=out, stderr=subprocess.STDOUT)
                for _ in range(600):
                    try:
                        instream(b'ping')
                        break
                    except OSError:
                        time.sleep(0.1)
            # the PE root's block table is overwritten under the running clamd (in place: what a disk error does;
            # builds never write in place)
            with open(str(img), 'r+b') as f:
                f.seek(pe[0])
                f.write(b'\xff' * 4096)
            for attempt in range(2):  # and again: nothing was cached as clean
                result = instream(exe)
                assert 'ERROR' in result and 'OK' not in result.split(':')[-1], '{} attempt {}: {}'.format(mode, attempt, result)
            self.proc.terminate()
            self.proc.wait(timeout=60)
            self.proc = None
            out.close()
