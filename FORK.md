# Fork notes

This fork of [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav) carries a few changes that cut
the memory a loaded engine takes and make it start in a fraction of a second. Branch `rel/1.5` is an upstream release tag (`clamav-1.5.x`) plus one
commit per change and this fork-only commit (`.github/workflows/fork-image.yml`, this file, a note in
`README.md`). It is rewritten when it moves to a new upstream release, so it is not a mirror of upstream's
`rel/1.5`; don't use GitHub's "Sync fork" button on it. The other branches are upstream's, untouched.

## Changes

Detection is unchanged. A differential scan of ~4,300 files gives exactly the same results as the stock
release, with and without on-demand PE signatures, and from both kinds of precompiled database in both modes.

- After a scan, only the logical signatures with a subsignature match are evaluated, and their offsets are
  set up the first time they're used. Before, every scan walked all ~300k logical signatures, which made
  PE scans about 5x slower.
- The databases' signatures are verified and unpacked without being read into memory. Before, three copies
  of main.cvd (~270 MB) were held at the start of every load.
- The memory freed while loading goes back to the system once the engine is compiled (`malloc_trim`).
- Signatures are kept in compact offset-addressed tables:
  - Each pattern body and expression is stored once.
  - A 2-byte prefix index replaces the Aho-Corasick trie.
  - Names are stored zlib-compressed in blocks.
  - The detection hashes keep 8 bytes each (false-positive hashes stay whole).
- On-demand PE signatures: the PE matcher and the PE section and import hashes, about two thirds of the
  engine, can be loaded the first time a scan needs them and freed again once nothing has been scanned for a
  while.
  - clamd option: `PESignaturesIdleTimeout` (seconds, default 1800; `0` keeps them loaded all the time).
  - clamscan option: `--pe-sigs-on-demand`.
  - Any scan counts as activity, so a burst of files keeps them loaded however few of the files are PE files.
  - Which files get them is decided exactly as before: only when they are built changes.
  - The first PE file after a pause waits while they load, ~10-15 s.
  - If they can't be loaded at scan time, the scan fails (clamd answers ERROR) instead of reporting the file
    clean, and nothing from it is cached as clean; the next scan tries again.
  - They come from the same database files as the rest of the engine, even after freshclam replaced them:
    the files the first load read stay open (3 descriptors with the official databases) until the engine is
    freed or reloaded.
  - A normal load with on-demand PE signatures reports fewer signatures at start (~958k of ~3.63M), since the
    PE hashes aren't read until needed. Precompiled databases report the full count.
- The logical signatures' offset rows aren't zeroed for every scanned buffer: each row is set up before any
  read (also in the fallback evaluation loop), which saves ~10% of a PDF scan.
- Precompiled databases (below): clamd, clamscan and sigtool can start from a file built from the databases
  instead of parsing them, ~0.1-0.3 s instead of ~5-25 s, with the same detections.

## Precompiled databases

clamd starts by parsing ~3.6 million signatures from text, every time. A precompiled database is that work
done once, after each update, and stored in a file next to the databases. Two kinds:

- `snapshot`: the fork's own engine tables, saved after a normal load and read back as they are.
- `compiled`: a separate engine for the signature kinds that take the time (body, logical, hash and PE
  signatures; `libclamav_rust/src/cse/`), with its own file format. What it doesn't cover natively (PCRE,
  fuzzy image hashes, icons, bytecode, phishing lists, ...) is loaded by ClamAV as before. It scans the PE
  signatures faster and holds less memory than the snapshot.

Each can be used in two modes: `mmap` maps the file (its pages are shared, reclaimable page cache) and
`read` copies it into the process.

| | clamd.conf | clamscan | sigtool |
|---|---|---|---|
| use one | `PrecompiledDatabase no\|snapshot\|compiled` (default `no`) | `--precompiled=...` | |
| where | `PrecompiledDatabaseDirectory` (default `<DatabaseDirectory>/precompiled`) | `--precompiled-dir=...` | `--precompiled-dir=...` |
| how | `PrecompiledDatabaseMode mmap\|read` (default `mmap`) | `--precompiled-mode=...` | |
| build | `PrecompiledDatabaseAutoBuild yes\|no` (default `yes`) | | `--build-precompiled=snapshot\|compiled --datadir=...` |

- A precompiled database is used only if it was built for exactly these database files (name, size, mtime,
  a CRC of each file's header), with the same load options (dboptions, PUA categories, bytecode settings, ...)
  by the same libclamav build.
- Otherwise, with `PrecompiledDatabaseAutoBuild yes`, clamd builds it first (~20 s with the official databases) and
  starts from it; the same when it reloads after a freshclam update. If another process is already building it,
  clamd waits for that one. If it can't be built (a full disk, YARA rules), or with `no`, and in clamscan, the
  databases are loaded instead. Loading them right away and building in the background would only save the first
  scan ~10 s, for more than twice the memory.
- `sigtool --build-precompiled=...` builds it once, e.g. from freshclam's `OnUpdateExecute`, so that it's ready
  before clamd's next start. sigtool takes the load options from clamd.conf.
- Damaged or truncated files fall back to the databases (the header, metadata and section bounds are checked
  at load; the tables aren't read at start, which would defeat `mmap`). They are written to a temp file,
  synced and renamed, so a running clamd keeps the old one; never edit one in place. Their contents have the
  same trust as the database directory.
- Builds are byte-reproducible. Not with YARA rules or `.cat` databases (the databases are loaded instead).
  Linux only.

Measured on the same machine, 2 CPUs, official databases (Dec 2026), time from clamd's start to the verdict
for a mail, cold (nothing in page cache) / warm:

| | fork, normal load | snapshot, mmap | compiled, mmap |
|---|---|---|---|
| plain mail | 5.8 / 5.5 s | 0.25 / 0.14 s | 0.22 / 0.10 s |
| mail with a 2.4 MB PDF | 7.1 / 7.4 s | 1.4 / 1.0 s | 1.4 / 1.1 s (the scan itself takes ~0.9 s) |
| mail with an executable | 24 / 24 s | 1.8 / 0.8 s | 1.3 / 0.4 s |
| process memory after start / after an executable | 36 / 199 MB | 13 / 42 MB | 7 / 18 MB |

Building one takes ~15-20 s and ~160-270 MB once per update. Snapshot scans are as fast as the
fork's normal ones; the compiled engine's compared with the stock release, everything loaded, CPU time per scan:

| | stock | compiled |
|---|---|---|
| plain / HTML mail | 31 / 117 ms | 4 / 39 ms |
| mail with a Word file / a 1 MB PDF | 0.46 / 1.56 s | 0.17 / 0.57 s |
| Windows installer (450 KB) / .NET DLL (4.9 MB) | 5.0 / 8.2 s | 0.27 / 1.1 s |
| Linux library (2.8 MB) / `bash` (1.4 MB) | 0.31 / 0.18 s | 0.31 / 0.17 s |
| text (4.6 MB) / JPEG (5.6 MB) | 2.9 / 1.3 s | 0.9 / 0.95 s |
| 5 MB of zeros / 4 MB of small 32-bit integers | 1.0 / 0.65 s | 1.8 / 1.3 s (its weak spot: short patterns match at every zero) |

Measured with the official databases (Dec 2026), clamd memory after loading:

| | stock | this fork, PE signatures loaded | this fork, PE signatures idle |
|---|---|---|---|
| after loading | ~957 MB | ~200 MB | ~40-55 MB |
| peak while loading | ~990 MB | ~240 MB | ~40 MB |
| load time | 24-46 s | ~20 s | ~6 s |

`Cargo.lock` follows upstream's apart from the two crates the CVD verification now uses directly.

## Images and versions

The `Fork image` workflow builds two flavours with upstream's build files from
[Cisco-Talos/clamav-docker](https://github.com/Cisco-Talos/clamav-docker), copied into the source tree the way
upstream's Jenkinsfile does:

- `ghcr.io/supersmile2009/clamav`: Alpine (`clamav/1.5/alpine`), upstream's `clamav/clamav`.
- `ghcr.io/supersmile2009/clamav-debian`: Debian (`clamav/1.5/debian`), upstream's `clamav/clamav-debian`.

Each is upstream's image apart from these changes, so the same entrypoints and `CLAMD_CONF_*` variables work.
Both are built for linux/amd64 only.

Measured on the same machine, the Debian (glibc) flavour loads the databases up to ~1.9x faster and scans up to
~2.3x faster than the Alpine (musl) one. Its image is larger (~230 vs ~130 MB).
- After parallel scans, glibc keeps freed memory (85 vs 38 MB idle). `MALLOC_ARENA_MAX=1` brings that to 46 MB
  at the same speed.
- Its `clamav` user is uid 1000, not 100. Its entrypoint chowns `/var/lib/clamav` at every start, so a volume
  shared by several containers needs them all on the same flavour.
- There is no `tini` as PID 1; compose's `init: true` covers that.

One workaround is applied to upstream's Dockerfile. Alpine's busybox now creates a `klogd` user with uid 100,
the uid upstream gives `clamav`. The workflow removes that unused user before `clamav` is created, so
`clamav` keeps uid 100.

Tags follow upstream's:

- `X.Y.Z`, `X.Y`, `stable`, `latest`: with the signature databases from build time.
- The same tags with `_base`: without databases.
- `X.Y.Z-fork.N` and `X.Y.Z-fork.N_base`: each exact build.

Upstream refreshes the databases in its images on its own schedule; this fork's are as old as the build.
Mount a volume and run freshclam to keep them current.

Every published build also gets a git tag `clamav-X.Y.Z-fork.N` on its source, so old builds stay available
after `rel/1.5` is rewritten:

- `git checkout clamav-1.5.5-fork.1` to get a build's source.
- `git log clamav-1.5.5..clamav-1.5.5-fork.1` for what it adds to upstream.
- `git range-diff clamav-1.5.5..clamav-1.5.5-fork.1 clamav-1.5.6..clamav-1.5.6-fork.1` to compare two builds.

## How it stays up to date

The workflow runs daily and on every push to `rel/1.5`:

1. If upstream has a newer `clamav-1.5.x` release, it rebases `rel/1.5` onto it and pushes with the
   `FORK_DEPLOY_KEY` deploy key. That push starts the workflow again for the build.
2. If the current commit has no `-fork.N` tag yet, three jobs run in parallel:
   - **Alpine image** and **Debian image**, each built with upstream's Dockerfiles, which run the unit tests
     (including the precompiled databases' and the PE fail-closed tests). Then, with the image that has
     databases:
     - clamd starts, stays under 200 MB after loading and detects EICAR and the ClamAV test executable;
       scanning the executable loads the PE signatures, and they are freed after the idle timeout.
     - clamd builds a missing compiled database before it starts, and starts from it. From then on it must
       answer within 5 s of the container start, use at most 40 MB and give the first executable's verdict
       within 5 s (today ~0.2 s, ~7 MB, ~0.4 s). A snapshot built by sigtool is used too (at most 100 MB,
       first executable within 5 s). The limits are generous on purpose: they catch big regressions, not noise.
   - **Difftest**: detection is the same as the upstream release's, also from both precompiled kinds
     (`fork/difftest`, see below).

   Only when all three pass does a fourth job push exactly the tested images (handed over as artifacts, all
   tags at once) and the git tag. A failed test publishes nothing.

A new feature release (1.6) is not picked up automatically: that needs a `rel/1.6` branch made by hand
(the commits rebased onto `clamav-1.6.0`) and `BRANCH`/`SERIES` in the workflow changed. If a rebase hits a
conflict, the run fails and nothing is pushed. Rebase by hand and push:

```sh
git fetch upstream --tags
git rebase --onto clamav-1.5.Z <current base tag> rel/1.5
git push --force-with-lease fork rel/1.5
```

Upstream's own workflows are disabled in this fork (in the Actions settings, not in their files).

## Checking detection

`fork/difftest/difftest.sh` builds two refs (by default the upstream release in the branch and `HEAD`) and scans
the same files with both, `--allmatch`: ~4,300 files synthesised from the official signatures (`gencorpus.py`)
plus hash signatures of its own, and any directories given (real mail attachments, say). Every variant must
report exactly the detections the upstream release reports for every file (their order doesn't matter):

- the new ref, normally and with `--pe-sigs-on-demand`;
- the new ref from a snapshot (read mode, on-demand PE) and from a compiled image (mmap mode), both built by its
  sigtool; each of those clamscans must report that it used the precompiled database. `DIFFTEST_ALL_MODES=1`
  adds the other mode of each; the unit tests cover both modes anyway.

It checks results only; it prints each variant's scan time and memory without judging them (the image tests
have the performance limits).

- The upstream release's results are cached per release, database set and file set (`$DIFFTEST_WORK/cache`),
  and so are its build and the databases and corpus, so normally only the new ref is built and scanned. In CI
  that cache is kept per upstream release, so the databases it tests with stay the same until the next
  release.
- All variants' chunks share one pool of `DIFFTEST_PARALLEL` clamscans (default: every CPU).
- `DIFFTEST_SAMPLE=300` scans a stratified sample instead, a few minutes, for iterating; the full set is the
  gate.

Run it after resolving a rebase conflict by hand or for a new change. CI runs it for every build before
publishing.
