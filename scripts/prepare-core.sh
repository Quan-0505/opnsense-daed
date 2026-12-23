#!/bin/sh
# Prepare sources only. Work in a new directory and never edit the caller's checkout.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "Usage: sh scripts/prepare-core.sh NEW_DIRECTORY [3.14.0-craftls|3.11.0|3.10.0|3.8.0]" >&2
    exit 2
fi

target=$1
version=${2:-3.14.0-craftls}
case "$version" in
    3.14.0-craftls|3.11.0|3.10.0|3.8.0) ;;
    *) echo 'Expected 3.14.0-craftls, 3.11.0, 3.10.0 or 3.8.0' >&2; exit 2 ;;
esac
case "$target" in
    ""|-*) echo 'Supply a new directory path' >&2; exit 2 ;;
esac
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
plugin=$(CDPATH='' cd -P "$(dirname "$0")/.." && pwd)
upstream=${DAENEXT_SOURCE:-https://github.com/ksong008/DaeNext.git}
if [ "$version" = 3.14.0-craftls ]; then
    commit=03e088e61756b1f14e90b3d8746b92bc01879fe8
else
    commit=3d55a5fedb13119471ed99fd3393bc82c266e510
fi
case "$upstream" in
    https://github.com/ksong008/DaeNext.git) ;;
    *) upstream=$(CDPATH='' cd -P "$upstream" && pwd) ;;
esac

# mkdir fails if this path exists, including a symlink.
mkdir "$target"
cd "$target"
git init -q
git config core.autocrlf false
git config core.longpaths true
git fetch -q --depth=1 --no-tags -- "$upstream" "$commit"
git checkout -q --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = "$commit"

apply_patch_file() {
    git apply --index --check "$1"
    git apply --index "$1"
}

if [ "$version" = 3.14.0-craftls ]; then
    apply_patch_file "$plugin/patches/freebsd-craftls.patch"
    dst=crates/dae-resident-dataplane/src/freebsd_tun
    mkdir "$dst"
    cp "$plugin"/freebsd-tun/*.rs "$dst/"
    git add -- "$dst"
else
    apply_patch_file "$plugin/patches/portable-base.patch"
    # Tree at the original local 95f1174c integration point, independent of commit metadata.
    test "$(git write-tree)" = 6e4b276f1946c74888cb1a8374de3d401e299890
    apply_patch_file "$plugin/patches/freebsd-port.patch"
    dst=crates/dae-resident-dataplane/src/freebsd_tun
    mkdir "$dst"
    cp "$plugin"/freebsd-tun/*.rs "$dst/"
    git add -- "$dst"

    if [ "$version" = 3.11.0 ]; then
        apply_patch_file "$plugin/patches/transport-resilience.patch"
    fi
fi

if [ "$version" = 3.8.0 ]; then
    apply_patch_file "$plugin/tests/guest/queue/baseline-3.8.0.patch"
    test "$(git write-tree)" = 41b8fee79a03c0ec6b9f0924d5f3d9ca54bda70c
fi
printf 'DAE core %s source tree %s\n' "$version" "$(git write-tree)"
