#!/usr/bin/env bash
# Reproducible-build check (T-136, SR-40): build the sdist and wheel twice, in two
# clean output directories, with a fixed SOURCE_DATE_EPOCH, and fail unless the
# SHA-256 of every artifact matches. Leaves the first build's files in dist/ when
# $KEEP_DIST=1 (the release workflow uses that, on a fresh checkout); otherwise nothing is
# left behind.
set -euo pipefail
cd "$(dirname "$0")/.."

UV=${UV:-uv}
# Fixed timestamp for archive members: the commit time of HEAD when in git, else a constant.
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 1700000000)}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for n in 1 2; do
    "$UV" build --no-sources --out-dir "$work/b$n" >/dev/null
done

status=0
shopt -s nullglob
files=("$work"/b1/*)
if [ "${#files[@]}" -ne 2 ]; then
    echo "check_reproducible: expected exactly one sdist and one wheel, got ${#files[@]} files" >&2
    exit 1
fi
for f in "${files[@]}"; do
    name=$(basename "$f")
    a=$(sha256sum "$f" | cut -d' ' -f1)
    if [ ! -f "$work/b2/$name" ]; then
        echo "check_reproducible: $name missing from the second build" >&2
        status=1
        continue
    fi
    b=$(sha256sum "$work/b2/$name" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then
        echo "reproducible: $name sha256:$a"
    else
        echo "NOT reproducible: $name ($a != $b)" >&2
        status=1
    fi
done

if [ "$status" -eq 0 ] && [ "${KEEP_DIST:-0}" = 1 ]; then
    mkdir -p dist
    cp "$work"/b1/* dist/
fi
exit "$status"
