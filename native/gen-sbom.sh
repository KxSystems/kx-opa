#!/usr/bin/env bash
# gen-sbom.sh -- write the CycloneDX SBOM for a built kx.opa native layer.
#
#   gen-sbom.sh LIBKXOPA K_H VERSION OUTPUT.cdx.json
#
# The components come from the binary, not from a list kept by hand, and nothing is fetched:
#   - every Go module linked into libkxopa, from the list Go embeds in it (`go version -m`), with a
#     replacement's path and version where go.mod replaces one. Its h1: checksum becomes the SHA-256 hash.
#     check-third-party-notices.sh compares the same list with THIRD_PARTY_NOTICES, so the SBOM and the
#     notices name the same modules.
#   - the Go standard library, at the toolchain version that built it, which vulnerability scanners
#     match as pkg:golang/stdlib.
#   - q's k.h, the one third-party file compiled into the C layer, with its SHA-256.
#
# `make install` runs it, so the package and the release zips carry kx/opa/sbom.cdx.json. Needs `go`.
set -euo pipefail

usage="usage: gen-sbom.sh LIBKXOPA K_H VERSION OUTPUT.cdx.json"
binary="${1:?$usage}" kh="${2:?$usage}" version="${3:?$usage}" output="${4:?$usage}"

die() { echo "gen-sbom: $*" >&2; exit 1; }
test -s "$binary" || die "missing or empty binary: $binary"
test -s "$kh" || die "missing or empty k.h: $kh"
command -v go >/dev/null 2>&1 || die "needs go on PATH, to read the module list in $binary"

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
# An h1: checksum is base64 of a SHA-256; CycloneDX wants it in hex.
h1hex() { printf '%s' "${1#h1:}" | base64 -d 2>/dev/null | od -An -v -tx1 | tr -d ' \n'; }

info="$(go version -m "$binary" 2>/dev/null)" || die "$binary has no Go build information"
goversion="$(head -1 <<<"$info" | sed -E 's/^.*: go([0-9][^ ]*).*$/\1/')"
[ -n "$goversion" ] || die "can't read the Go toolchain version of $binary"

# "path<TAB>version<TAB>h1", one per linked module; a "=>" line replaces the dep line before it.
MODS="$(awk -F'\t' '
  $2 == "dep" { if (p != "") print p "\t" v "\t" h; p = $3; v = $4; h = $5; next }
  $2 == "=>"  { p = $3; v = $4; h = $5; next }
  END { if (p != "") print p "\t" v "\t" h }
' <<<"$info")"
[ -n "$MODS" ] || die "$binary links no Go modules, which can't be right for libkxopa"

components=""
refs='"stdlib", "k.h"'
N=0
while IFS=$'\t' read -r path ver h1; do
  N=$((N + 1))
  hashes=""
  if [ -n "$h1" ]; then
    hex="$(h1hex "$h1")"
    [ "${#hex}" = 64 ] || die "bad checksum for $path $ver: $h1"
    hashes=",
      \"hashes\": [{ \"alg\": \"SHA-256\", \"content\": \"$hex\" }]"
  fi
  components="$components
    {
      \"type\": \"library\",
      \"bom-ref\": \"pkg:golang/$path@$ver\",
      \"name\": \"$path\",
      \"version\": \"$ver\",
      \"scope\": \"required\",
      \"purl\": \"pkg:golang/$path@$ver?type=module\"$hashes
    },"
  refs="$refs, \"pkg:golang/$path@$ver\""
done <<<"$MODS"

expected="$(awk -F'\t' '$2 == "dep"' <<<"$info" | wc -l | tr -d ' ')"
[ "$N" = "$expected" ] || die "listed $N modules, but $binary links $expected"

mkdir -p "$(dirname "$output")"
cat >"$output" <<JSON
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "component": {
      "type": "library",
      "bom-ref": "kx.opa",
      "name": "kx.opa",
      "version": "$version",
      "purl": "pkg:conda/q-kx-opa@$version?channel=kx",
      "licenses": [{ "license": { "id": "Apache-2.0" } }]
    }
  },
  "components": [$components
    {
      "type": "library",
      "bom-ref": "stdlib",
      "name": "stdlib",
      "version": "$goversion",
      "description": "The Go standard library, from the toolchain that built libkxopa.",
      "scope": "required",
      "purl": "pkg:golang/stdlib@$goversion",
      "licenses": [{ "license": { "id": "BSD-3-Clause" } }]
    },
    {
      "type": "file",
      "bom-ref": "k.h",
      "name": "k.h",
      "supplier": { "name": "KX" },
      "description": "q's C API header, from KxSystems/kdb, compiled into the C layer.",
      "scope": "required",
      "hashes": [{ "alg": "SHA-256", "content": "$(sha256 "$kh")" }],
      "licenses": [{ "license": { "id": "Apache-2.0" } }],
      "externalReferences": [{ "type": "vcs", "url": "https://github.com/KxSystems/kdb" }]
    }
  ],
  "dependencies": [
    { "ref": "kx.opa", "dependsOn": [$refs] }
  ]
}
JSON
echo "gen-sbom: $output ($N Go modules, Go $goversion, k.h)"
