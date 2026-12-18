#!/usr/bin/env bash
# Fail when a shipped Go binary's embedded dependency/toolchain manifest drifts from the notices.
set -euo pipefail

binary="${1:?usage: check-third-party-notices.sh LIBKXOPA THIRD_PARTY_NOTICES [LICENSE]}"
notices="${2:?usage: check-third-party-notices.sh LIBKXOPA THIRD_PARTY_NOTICES [LICENSE]}"
project_license="${3:-$(cd "$(dirname "$0")/.." && pwd)/LICENSE}"

for required_file in "$binary" "$notices" "$project_license"; do
  test -s "$required_file" || { echo "missing or empty compliance input: $required_file" >&2; exit 1; }
done
grep -Fq "Apache License" "$project_license" || {
  echo "project LICENSE is not the expected Apache-2.0 text: $project_license" >&2
  exit 1
}

expected_modules="$(mktemp "${TMPDIR:-/tmp}/kx-opa-expected-modules.XXXXXX")"
actual_modules="$(mktemp "${TMPDIR:-/tmp}/kx-opa-actual-modules.XXXXXX")"
trap 'rm -f "$expected_modules" "$actual_modules"' EXIT

awk -F '\t' '$1=="MODULE" {print $2 "\t" $3}' "$notices" | LC_ALL=C sort -u > "$expected_modules"
go version -m "$binary" | awk '$1=="dep" {print $2 "\t" $3}' | LC_ALL=C sort -u > "$actual_modules"

test -s "$expected_modules" || { echo "THIRD_PARTY_NOTICES has no MODULE inventory" >&2; exit 1; }
if ! diff -u "$expected_modules" "$actual_modules"; then
  echo "linked Go modules do not match THIRD_PARTY_NOTICES; update the notices in the same commit" >&2
  exit 1
fi
while IFS=$'\t' read -r module_path module_version; do
  grep -Fq "$module_path $module_version — " "$notices" || {
    echo "THIRD_PARTY_NOTICES inventories $module_path $module_version but contains no licence section for it" >&2
    exit 1
  }
done < "$expected_modules"

expected_go="$(awk -F '\t' '$1=="TOOLCHAIN" {print $2}' "$notices")"
first_meta_line="$(go version -m "$binary" | sed -n '1p')"
actual_go="${first_meta_line##*: }"
actual_go="${actual_go%%-*}"
if test -z "$expected_go" || test "$expected_go" != "$actual_go"; then
  echo "Go toolchain does not match THIRD_PARTY_NOTICES: expected '$expected_go', built '$actual_go'" >&2
  exit 1
fi

required_components=(
  $'COMPONENT\tKxSystems/kdb c/c/k.h\tApache-2.0'
  $'COMPONENT\tOPA internal edittree/bitvector\tBSD-3-Clause'
  $'COMPONENT\tOPA internal gojsonschema\tApache-2.0'
  $'COMPONENT\tOPA internal providers/aws\tAWS-SDK-NOTICE'
  $'COMPONENT\tOPA internal semver\tApache-2.0'
  $'COMPONENT\tgo-yaml libyaml-derived files\tMIT'
)
for component in "${required_components[@]}"; do
  grep -Fqx "$component" "$notices" || {
    echo "THIRD_PARTY_NOTICES is missing required embedded-component record: $component" >&2
    exit 1
  }
done
grep -Fq "AWS SDK for Go" "$notices" || { echo "THIRD_PARTY_NOTICES is missing the OPA AWS attribution text" >&2; exit 1; }
grep -Fq "Additional IP Rights Grant (Patents)" "$notices" || { echo "THIRD_PARTY_NOTICES is missing the Go patent grant" >&2; exit 1; }

module_count="$(wc -l < "$actual_modules" | tr -d ' ')"
echo "third-party notices: PASS ($module_count linked modules, $actual_go, embedded components present)"
