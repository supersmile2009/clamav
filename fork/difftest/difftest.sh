#!/bin/bash
# Differential detection test: builds two git refs and scans the same corpus with both; the results must be
# identical, line for line. Use it after resolving a rebase conflict by hand, or for a new fork change.
#
#   fork/difftest/difftest.sh [BASE [NEW]] [EXTRA_DIR...]
#
# BASE defaults to the newest upstream release tag in NEW's history, NEW to HEAD. EXTRA_DIRs (e.g. real mail
# attachments) are scanned too. Needs Docker and the network (freshclam). Work files, ~5 GB, go to
# $DIFFTEST_WORK (default /tmp/clamav-difftest); the databases and the corpus are kept there for later runs,
# delete corpus/ to make a new one from newer databases.
#
# Variants, all clamscan --allmatch over the same files, each compared line for line with base:
#   base      BASE's clamscan. Its results are cached in $DIFFTEST_WORK/cache, keyed by BASE's commit, the exact
#             databases, the files and the options, so it runs only once per upstream release and database set.
#   new       NEW's clamscan
#   lazy      NEW's clamscan --pe-sigs-on-demand (if NEW has it)
#   snapshot  NEW's clamscan from a snapshot built by its sigtool, read mode, on-demand PE (if NEW has them)
#   compiled  NEW's clamscan from a compiled image built by its sigtool, mmap mode (if NEW has them)
#   Every variant must report the same detections as base for every file; their order doesn't matter.
#   With DIFFTEST_ALL_MODES=1 also snapshot-mmap (PE at start) and compiled-read (on-demand PE); both modes of
#   both kinds are also covered by the unit tests. A precompiled variant must report that it loaded the
#   precompiled database in every clamscan; a fallback to the databases fails the test.
# All variants' chunks share one pool of $DIFFTEST_PARALLEL clamscans (default: every CPU; a stock clamscan takes
# ~1.2 GB). DIFFTEST_SAMPLE=N scans a stratified sample of N corpus files instead of all ~4,300 (a few minutes
# instead of ~30-60). It prints each variant's summed scan time and peak memory (of one clamscan). Exit status
# 0 = identical.
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
here="$repo/fork/difftest"
work=${DIFFTEST_WORK:-/tmp/clamav-difftest}
new_ref=HEAD
extra=()
if [ $# -gt 0 ] && git -C "$repo" rev-parse -q --verify "$1^{commit}" >/dev/null; then base_ref=$1; shift; fi
if [ $# -gt 0 ] && git -C "$repo" rev-parse -q --verify "$1^{commit}" >/dev/null; then new_ref=$1; shift; fi
for d in "$@"; do extra+=("$(realpath "$d")"); done
: "${base_ref:=$(git -C "$repo" tag --merged "$new_ref" | grep -E '^clamav-[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)}"
echo "base: $base_ref ($(git -C "$repo" rev-parse --short "$base_ref"))  new: $new_ref ($(git -C "$repo" rev-parse --short "$new_ref"))"

image=clamav-difftest
docker build -q -t "$image" "$here" >/dev/null
mkdir -p "$work"/{src,build,inst,db,unpacked,out}
# Builds and freshclam need the network; the scans get none (net=none run ...).
run() { docker run --rm --network "${net:-host}" -u "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/w/cargo -v "$work:/w" "$@"; }

build() {  # build NAME REF (skipped if that commit is already built)
    local name=$1 ref=$2 commit
    commit=$(git -C "$repo" rev-parse "$ref^{commit}")
    if [ "$(cat "$work/inst/$name.commit" 2>/dev/null)" = "$commit" ]; then echo "$name ($ref) already built"; return; fi
    rm -rf "$work/src/$name" && mkdir -p "$work/src/$name"
    git -C "$repo" archive "$ref" | tar -x -C "$work/src/$name"
    echo "building $name ($ref)..."
    run "$image" bash -c "
        set -e; cd /w/build && rm -rf $name && mkdir $name && cd $name
        cmake /w/src/$name -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_TESTS=OFF -DENABLE_MILTER=OFF \
            -DENABLE_CLAMONACC=OFF -DENABLE_MAN_PAGES=OFF -DENABLE_EXAMPLES=OFF -DCMAKE_INSTALL_PREFIX=/w/inst/$name >/w/build/$name.log 2>&1
        ninja install >>/w/build/$name.log 2>&1" || { tail -30 "$work/build/$name.log"; exit 1; }
    echo "$commit" > "$work/inst/$name.commit"
}
build base "$base_ref" & build_base=$!
build new "$new_ref" & build_new=$!
wait $build_base && wait $build_new

if [ ! -f "$work/db/main.cvd" ] || [ ! -f "$work/db/daily.cvd" ]; then
    echo "downloading the databases..."
    printf 'DatabaseDirectory /w/db\nDatabaseMirror database.clamav.net\nForeground yes\n' > "$work/freshclam.conf"
    run "$image" env LD_LIBRARY_PATH=/w/inst/new/lib /w/inst/new/bin/freshclam --config-file=/w/freshclam.conf --stdout
fi

if [ ! -d "$work/corpus" ]; then
    echo "making the corpus..."
    rm -rf "$work/unpacked" && mkdir -p "$work/unpacked/main" "$work/unpacked/daily"
    for db in main daily; do
        run -w "/w/unpacked/$db" "$image" env LD_LIBRARY_PATH=/w/inst/new/lib /w/inst/new/bin/sigtool --unpack "/w/db/$db.cvd" >/dev/null
    done
    python3 "$repo/unit_tests/input/xor_testfile.py" --in_file "$repo/unit_tests/input/clamav_hdb_scanfiles/clam.exe.xor" \
        --out_file "$work/seed.exe" >/dev/null
    python3 -I "$here/gencorpus.py" "$work/unpacked" "$work/seed.exe" "$work/corpus"
fi

# One database directory, since a precompiled database is built from and loaded for exactly one: the
# databases plus the corpus' own test hashes.
rm -rf "$work/dball" && mkdir -p "$work/dball"
cp "$work"/db/*.c[vl]d "$work/dball/" && cp "$work"/testdb/* "$work/dball/"

parallel=${DIFFTEST_PARALLEL:-$(nproc)}
rm -rf "$work/variants" "$work/lists" && mkdir -p "$work/variants" "$work/lists" "$work/cache" "$work/out"
variant() {  # variant NAME INSTALL [clamscan options]
    local name=$1 inst=$2; shift 2
    echo "$inst" > "$work/variants/$name.inst"
    echo "$*" > "$work/variants/$name.opts"
    variants+=("$name")
}
variants=()
variant new new

help=$(run "$image" env LD_LIBRARY_PATH=/w/inst/new/lib /w/inst/new/bin/clamscan --help 2>&1 || true)
grep -q pe-sigs-on-demand <<<"$help" && variant lazy new --pe-sigs-on-demand
sigtool_help=$(run "$image" env LD_LIBRARY_PATH=/w/inst/new/lib /w/inst/new/bin/sigtool --help 2>&1 || true)
if grep -q build-precompiled <<<"$sigtool_help"; then
    pids=()
    for kind in snapshot compiled; do
        rm -rf "$work/pc-$kind"
        net=none run "$image" env LD_LIBRARY_PATH=/w/inst/new/lib /w/inst/new/bin/sigtool --build-precompiled=$kind \
            --datadir=/w/dball --precompiled-dir=/w/pc-$kind > "$work/out/build-$kind.log" 2>&1 &
        pids+=($!)
    done
    for pid in "${pids[@]}"; do wait "$pid" || { cat "$work"/out/build-*.log; exit 1; }; done
    grep -h "Built it" "$work"/out/build-*.log || true
    variant snapshot new --verbose --precompiled=snapshot --precompiled-dir=/w/pc-snapshot --precompiled-mode=read --pe-sigs-on-demand
    variant compiled new --verbose --precompiled=compiled --precompiled-dir=/w/pc-compiled --precompiled-mode=mmap
    if [ "${DIFFTEST_ALL_MODES:-0}" = 1 ]; then
        variant snapshot-mmap new --verbose --precompiled=snapshot --precompiled-dir=/w/pc-snapshot --precompiled-mode=mmap
        variant compiled-read new --verbose --precompiled=compiled --precompiled-dir=/w/pc-compiled --precompiled-mode=read --pe-sigs-on-demand
    fi
fi

# The files, by their paths in the containers: the corpus (or a stratified sample of it) and the extra dirs.
mounts=()
for i in "${!extra[@]}"; do mounts+=(-v "${extra[$i]}:/extra$i:ro"); done
{
    if [ -n "${DIFFTEST_SAMPLE:-}" ]; then
        (cd "$work" && find corpus -type f | sort | awk -v n="$DIFFTEST_SAMPLE" -v total="$(find "$work/corpus" -type f | wc -l)" \
            'BEGIN { step = total / n; if (step < 1) step = 1; next_pick = 0 } NR - 1 >= next_pick { print; next_pick += step }' | sed 's|^|/w/|')
    else
        (cd "$work" && find corpus -type f | sed 's|^|/w/|')
    fi
    i=0
    for d in "${extra[@]}"; do
        (cd "$d" && find . -type f | sed "s|^\.|/extra$i|")
        i=$((i + 1))
    done
} | sort > "$work/files.all"
files=$(wc -l < "$work/files.all")
# one chunk per pool slot and variant, round robin, so the heavy files spread over the chunks
split -n "r/$parallel" -d -a 3 "$work/files.all" "$work/lists/chunk."
chunks=$(ls "$work/lists" | wc -l)

# base's results are cached: the same base build, databases, files and options give the same results
base_opts="--allmatch --no-summary --max-filesize=25M --max-scansize=100M -d /w/dball"
base_key=$( { echo "results format 3"; cat "$work/inst/base.commit"; echo "$base_opts"; (cd "$work" && md5sum dball/* corpus/*); cat "$work/files.all"; \
    for d in "${extra[@]}"; do (cd "$d" && find . -type f -exec md5sum {} +) | sort; done; } | sha256sum | cut -c1-32)
if [ -f "$work/cache/base-$base_key.txt" ]; then
    echo "base: cached results ($base_key)"
    cp "$work/cache/base-$base_key.txt" "$work/out/base.txt"; cp "$work/cache/base-$base_key.time" "$work/out/base.time"
else
    variant base base
fi

# one pool for every variant's chunks
for v in "${variants[@]}"; do rm -f "$work/out/$v".*; done
for v in "${variants[@]}"; do for c in "$work"/lists/chunk.*; do echo "$v ${c##*.}"; done; done > "$work/tasks"
cat > "$work/task.sh" <<'TASK'
#!/bin/bash
# task.sh VARIANT CHUNK: one clamscan of one variant over one chunk
v=$1; k=$2; inst=$(cat /w/variants/$v.inst)
export LD_LIBRARY_PATH=/w/inst/$inst/lib
cd /tmp
/usr/bin/time -f '%e s, max RSS %M KB' /w/inst/$inst/bin/clamscan $(cat /w/variants/$v.opts) --allmatch --no-summary \
    --max-filesize=25M --max-scansize=100M -d /w/dball -f /w/lists/chunk.$k > /w/out/$v.$k.txt 2> /w/out/$v.$k.err
exit 0  # exit status 1 = something found; incomplete output is caught by the checks
TASK
chmod +x "$work/task.sh"
echo "scanning $files files: ${variants[*]}; $chunks chunks each, $parallel clamscans at a time..."
start=$SECONDS
net=none run "${mounts[@]}" "$image" bash -c "xargs -P $parallel -L 1 /w/task.sh < /w/tasks"
echo "scanned in $((SECONDS - start)) s"

for v in "${variants[@]}"; do
    # only the per-file results (the precompiled variants are --verbose, to say they used it)
    cat "$work/out/$v".[0-9]*.txt | grep -E '^(/w/|/extra[0-9]+/)' | sed 's|^/w/||' | sort > "$work/out/$v.txt"
    secs=$(cat "$work/out/$v".[0-9]*.err | sed -n 's/^\([0-9.]*\) s, max RSS.*/\1/p' | awk '{ s += $1 } END { printf "%.0f", s }')
    rss=$(cat "$work/out/$v".[0-9]*.err | sed -n 's/.*max RSS \([0-9]*\) KB.*/\1/p' | sort -n | tail -1)
    echo "$v: ${secs} s of scanning, max RSS ${rss:-?} KB" > "$work/out/$v.time"
done
# (only a complete one: every file has a result)
if [ ! -f "$work/cache/base-$base_key.txt" ] && [ "$(cut -d: -f1 "$work/out/base.txt" | sort -u | wc -l)" -ge "$files" ]; then
    cp "$work/out/base.txt" "$work/cache/base-$base_key.txt"; cp "$work/out/base.time" "$work/cache/base-$base_key.time"
fi

status=0
checks=(base)
for v in "${variants[@]}"; do [ "$v" = base ] || checks+=("$v"); done
for r in "${checks[@]}"; do
    # every file gets at least one line (OK or a detection); fewer means the scan failed
    if [ "$(cut -d: -f1 "$work/out/$r.txt" | sort -u | wc -l)" -lt "$files" ]; then
        echo "$r: the scan did not report every file:"; cat "$work/out/$r".[0-9]*.err 2>/dev/null | tail -5; status=1
    fi
    printf '%-14s %6s detections, %s\n' "$r" "$(grep -c ' FOUND$' "$work/out/$r.txt" || true)" "$(cat "$work/out/$r.time")"
    [ "$r" = base ] && continue
    cat "$work/out/$r".[0-9]*.err | grep -iE 'error' | head -3 || true
    case $r in
        snapshot*|compiled*)
            # every clamscan of this variant must have loaded the precompiled database, none may have fallen back
            used=$(cat "$work/out/$r".[0-9]*.txt | grep -c '^Loaded the engine from the precompiled database$' || true)
            if [ "$used" -ne "$chunks" ] || cat "$work/out/$r".[0-9]*.err | grep -qE 'Not using the precompiled database|the normal way|loading the databases'; then
                echo "$r: the precompiled database was not used by every clamscan ($used of $chunks):"
                cat "$work/out/$r".[0-9]*.err | grep -iE 'precompiled|the normal way|loading the databases' | head -5
                status=1
            fi
            ;;
    esac
done
for r in "${checks[@]:1}"; do
    if cmp -s "$work/out/base.txt" "$work/out/$r.txt"; then
        echo "$r: identical to base"
    else
        echo "$r: DIFFERS from base:"
        diff "$work/out/base.txt" "$work/out/$r.txt" | head -20 || true # diff's status is 1 when they differ
        status=1
    fi
done
exit $status
