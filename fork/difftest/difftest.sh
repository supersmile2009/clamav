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
# Scans, all with --allmatch, run at the same time, each split into $DIFFTEST_JOBS parallel clamscans (default:
# a third of the CPUs; a stock clamscan takes ~1.2 GB):
#   base  BASE's clamscan
#   new   NEW's clamscan
#   lazy  NEW's clamscan --pe-sigs-on-demand (if NEW has it)
# Then it prints each run's time and peak memory (of one clamscan) and compares the results. Exit status 0 =
# identical. Builds take ~15 min, the scans ~15-20 min with 12 CPUs (one clamscan does the stock run in ~1 h).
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
build base "$base_ref"
build new "$new_ref"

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

# The files, by their paths in the containers, split into one list per parallel clamscan.
jobs=${DIFFTEST_JOBS:-$(( $(nproc) / 3 > 0 ? $(nproc) / 3 : 1 ))}
mounts=()
{
    (cd "$work" && find corpus -type f | sed 's|^|/w/|')
    i=0
    for d in "${extra[@]}"; do
        mounts+=(-v "$d:/extra$i:ro")
        (cd "$d" && find . -type f | sed "s|^\.|/extra$i|")
        i=$((i + 1))
    done
} | sort > "$work/files.all"
rm -rf "$work/lists" && mkdir -p "$work/lists"
split -n "r/$jobs" -d "$work/files.all" "$work/lists/chunk."

scan() {  # scan NAME INSTALL [clamscan options]
    local name=$1 inst=$2; shift 2
    local start=$SECONDS
    rm -f "$work/out/$name".*
    net=none run "${mounts[@]}" "$image" bash -c "
        export LD_LIBRARY_PATH=/w/inst/$inst/lib; cd /tmp
        for list in /w/lists/chunk.*; do
            k=\${list##*.}
            /usr/bin/time -f '%e s, max RSS %M KB' /w/inst/$inst/bin/clamscan $* --allmatch --no-summary \\
                --max-filesize=25M --max-scansize=100M -d /w/db -d /w/testdb -f \$list \\
                >/w/out/$name.\$k.txt 2>/w/out/$name.\$k.err &
        done
        wait" || true  # exit status 1 = something found
    cat "$work/out/$name".*.txt | sed 's|^/w/||' | sort > "$work/out/$name.txt"
    local rss
    rss=$(cat "$work/out/$name".*.err | sed -n 's/.*max RSS \([0-9]*\) KB.*/\1/p' | sort -n | tail -1)
    echo "$name: $((SECONDS - start)) s, max RSS ${rss:-?} KB" > "$work/out/$name.time"
}
runs=(base new)
scan base base & scan new new &
help=$(run "$image" env LD_LIBRARY_PATH=/w/inst/new/lib /w/inst/new/bin/clamscan --help 2>&1 || true)
if grep -q pe-sigs-on-demand <<<"$help"; then
    runs+=(lazy); scan lazy new --pe-sigs-on-demand &
fi
echo "scanning $(wc -l < "$work/files.all") files with: ${runs[*]}, $jobs clamscans each..."
wait

status=0
files=$(wc -l < "$work/files.all")
for r in "${runs[@]}"; do
    # every file gets at least one line (OK or a detection); fewer means the scan failed
    if [ ! -f "$work/out/$r.time" ] || [ "$(cut -d: -f1 "$work/out/$r.txt" | sort -u | wc -l)" -lt "$files" ]; then
        echo "$r: the scan did not report every file:"; cat "$work/out/$r".*.err 2>/dev/null | tail -5; status=1
    fi
    printf '%6s detections, %s\n' "$(grep -c ' FOUND$' "$work/out/$r.txt" || true)" "$(cat "$work/out/$r.time")"
    cat "$work/out/$r".*.err | grep -iE 'error' | head -3 || true
done
for r in "${runs[@]:1}"; do
    if cmp -s "$work/out/base.txt" "$work/out/$r.txt"; then
        echo "$r: identical to base"
    else
        echo "$r: DIFFERS from base:"; diff "$work/out/base.txt" "$work/out/$r.txt" | head -20; status=1
    fi
done
exit $status
