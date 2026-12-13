#!/bin/sh
# Rebuild lib/system-inventory/windows/hivex/ (hivex.wasm and its loader hivex.js).
#
# DEV-TIME ONLY; needs Docker and network access. hivex (Red Hat, LGPL-2.1) is the
# reference reader of Windows registry hive files. It is compiled unmodified from the
# upstream release archive with a pinned Emscripten image, inside the container and
# from a fresh extraction, so that the same inputs give the same two files. The output
# is committed; BUILD.json records the inputs and the SHA-256 of both files, and
# test/windows-registry.test.js fails when the committed files differ from that record.
#
# To update hivex: change `version` and `source_sha256` below, run this script,
# run `npm run notices`, and commit the result.
set -eu
cd "$(dirname "$0")/.."

version=1.3.26
source_url="https://download.libguestfs.org/hivex/hivex-${version}.tar.gz"
source_sha256=e9ddc6dac63146b8ad9aa19ad80bd5a2f72b2a3f1f95abcafffe6d97c620915f
image='emscripten/emsdk:4.0.10@sha256:90b757eb11fa9a0e3ce4d2d9f76d932a56018e4accc37b5a28b2783751e60eb7'
# Read-only API: hivex_open_memory reads the hive from a buffer, so the module has no
# filesystem at all.
exports='_hivex_open_memory,_hivex_close,_hivex_root,_hivex_node_name,_hivex_node_children,_hivex_node_get_child,_hivex_node_values,_hivex_value_key,_hivex_value_value,_malloc,_free'
flags="-O2 -sMODULARIZE=1 -sEXPORT_NAME=createHivex -sENVIRONMENT=node -sFILESYSTEM=0 -sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=16777216 -sMAXIMUM_MEMORY=2147483648 -sNODEJS_CATCH_EXIT=0 -sNODEJS_CATCH_REJECTION=0 -sEXPORTED_FUNCTIONS=${exports} -sEXPORTED_RUNTIME_METHODS=HEAPU8,HEAPU32,UTF8ToString,stringToNewUTF8"

target=lib/system-inventory/windows/hivex
notices=licenses/hivex
mkdir -p "$target" "$notices"
stage=$(mktemp -d "$PWD/.hivex-build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$stage:/out" "$image" sh -euc '
  cd /tmp
  curl -fsSL -o hivex.tar.gz "$1"
  echo "$2  hivex.tar.gz" | sha256sum -c - >&2
  tar -xzf hivex.tar.gz
  cd "hivex-$3"
  # pkg-config only locates libxml2 for the hivexml tool, which is not built.
  PKG_CONFIG=/bin/true emconfigure ./configure --host=wasm32-unknown-emscripten --disable-ocaml --disable-perl --disable-python --disable-ruby --disable-nls --disable-shared --enable-static >/tmp/configure.log 2>&1 || { tail -30 /tmp/configure.log >&2; exit 1; }
  emmake make -C gnulib/lib >/tmp/make.log 2>&1 || { tail -30 /tmp/make.log >&2; exit 1; }
  emmake make -C lib libhivex.la >>/tmp/make.log 2>&1 || { tail -30 /tmp/make.log >&2; exit 1; }
  # Of gnulib, only what the library calls, all under the LGPL; its xstrto* files are GPL and serve the tools.
  emar rcsD /tmp/libgnu-lgpl.a gnulib/lib/libgnu_la-full-read.o gnulib/lib/libgnu_la-full-write.o gnulib/lib/libgnu_la-safe-read.o gnulib/lib/libgnu_la-safe-write.o
  emcc $4 lib/.libs/libhivex.a /tmp/libgnu-lgpl.a -o /out/hivex.js
  {
    echo "hivex $3 - Windows Registry \"hive\" extraction library"
    echo "https://libguestfs.org/hivex.3.html - source: $1"
    echo "Compiled, unmodified, to WebAssembly (scripts/build-hivex-wasm.sh in the VigieVuln repository)."
    echo
    grep -h "Copyright" lib/*.c lib/*.h include/hivex.h gnulib/lib/full-*.[ch] gnulib/lib/safe-*.[ch] | sed -e "s/^[ *]*//" -e "s/(c)2000/(c) 2000/" -e "s/Free Software\$/Free Software Foundation, Inc./" | LC_ALL=C sort -u
    echo
    echo "hivex is distributed under the GNU Lesser General Public License, version 2.1 of the"
    echo "License (\"LGPL v2.1, but not later versions\", README.md); the gnulib files it uses"
    echo "(full-read, full-write, safe-read, safe-write) under version 2 or later. See LICENSE."
    echo "The module also contains parts of Emscripten and of musl: EMSCRIPTEN-LICENSE, MUSL-COPYRIGHT."
  } > /out/COPYRIGHT
  cp LICENSE /out/LICENSE
  cp /emsdk/upstream/emscripten/LICENSE /out/EMSCRIPTEN-LICENSE
  cp /emsdk/upstream/emscripten/system/lib/libc/musl/COPYRIGHT /out/MUSL-COPYRIGHT
' sh "$source_url" "$source_sha256" "$version" "$flags"

cp "$stage/hivex.js" "$stage/hivex.wasm" "$target/"
cp "$stage/COPYRIGHT" "$stage/LICENSE" "$stage/EMSCRIPTEN-LICENSE" "$stage/MUSL-COPYRIGHT" "$notices/"
chmod 644 "$target/hivex.js" "$target/hivex.wasm" "$notices"/*
node - "$target" "$version" "$source_url" "$source_sha256" "$image" "$flags" <<'JS'
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const [dir, version, source, sourceSha256, image, flags] = process.argv.slice(2);
const sha256 = name => crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, name))).digest('hex');
fs.writeFileSync(path.join(dir, 'BUILD.json'), JSON.stringify({
	_comment: 'Written by scripts/build-hivex-wasm.sh; do not edit.',
	name: 'hivex', version, license: 'LGPL-2.1-only', homepage: 'https://libguestfs.org/hivex.3.html', repository: 'https://github.com/libguestfs/hivex',
	source, sourceSha256, image, flags,
	files: { 'hivex.js': sha256('hivex.js'), 'hivex.wasm': sha256('hivex.wasm') },
}, null, '\t') + '\n');
JS
cat "$target/BUILD.json"
