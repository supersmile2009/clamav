# Fork notes

This fork of [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav) carries a few changes that cut
the memory a loaded engine takes. Branch `rel/1.5` is an upstream release tag (`clamav-1.5.x`) plus one
commit per change and this fork-only commit (`.github/workflows/fork-image.yml`, this file, a note in
`README.md`). It is rewritten when it moves to a new upstream release, so it is not a mirror of upstream's
`rel/1.5`; don't use GitHub's "Sync fork" button on it. The other branches are upstream's, untouched.

## Changes

Detection is unchanged. A differential scan of ~4,500 files gives exactly the same results as the stock
release, with and without on-demand PE signatures.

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
2. If the current commit has no `-fork.N` tag yet, it builds both images and tests the one with databases:
   - clamd starts.
   - It stays under 200 MB after loading.
   - It detects EICAR and the ClamAV test executable.
   - Scanning the executable loads the PE signatures, and they are freed after the idle timeout.
   - Detection is the same as the upstream release's (`fork/difftest`, see below).

   Only then does it push all the image tags and the git tag. A failed test publishes nothing.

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
the same corpus with both, `--allmatch`: ~4,500 files synthesised from the official signatures (`gencorpus.py`)
plus hash signatures of its own, and any directories given (real mail attachments, say). The results must be
identical line for line, also with `--pe-sigs-on-demand`. Run it after resolving a rebase conflict by hand or
for a new change; it needs Docker and takes about an hour. CI runs it for every build before publishing.
