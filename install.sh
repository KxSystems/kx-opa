#!/usr/bin/env bash
# install.sh — download the latest kx.opa release and drop it onto the module search path.
#
# This is the public install route: a platform zip in, unzipped under ~/.kx/mod, done — no Go
# toolchain, no `make`, matching how github.com/KxSystems/{fusionx,ax} ship theirs. It never
# builds anything; if the download fails, it fails, on purpose. Building from source is a separate,
# deliberate choice — see docs/install.md#building-from-source.
#
# Releases are the GitHub Releases of KxSystems/kx-opa. Each release attaches one zip per platform,
# kx-opa-<platform>.zip, and GitHub publishes each asset's SHA-256 digest beside it.
#
# Optional:
#   GITHUB_TOKEN    a GitHub token that can read the repo. Only needed while the repo is private, or
#                   to lift the anonymous API rate limit.
#   KX_OPA_VERSION  pin to one release's tag (e.g. "0.1.0") instead of the latest.
#   KX_OPA_API      API base to download from (default: https://api.github.com). tests/install-sh.sh
#                   points this at a local tree of fake releases.
#   KX_OPA_REPO     the GitHub repo (default: KxSystems/kx-opa).
#
# Integrity: the zip is checked against the digest GitHub publishes for it and against `unzip -t`
# before anything under ~/.kx/mod changes. The new install is unpacked and layout-checked in a
# staging directory, then swapped in; the previous install is kept aside until the swap has
# succeeded, and put back if it fails. A failed install leaves the existing one untouched.

set -euo pipefail

API="${KX_OPA_API:-https://api.github.com}"
REPO="${KX_OPA_REPO:-KxSystems/kx-opa}"
AUTH=()
if [ -n "${GITHUB_TOKEN-}" ]; then AUTH=(--header "Authorization: Bearer ${GITHUB_TOKEN}"); fi

case "$(uname -s)" in
  Darwin) PLATFORM=m64 ;;
  Linux)
    case "$(uname -m)" in
      aarch64|arm64) PLATFORM=l64arm ;;
      *) PLATFORM=l64 ;;
    esac
    ;;
  *)
    echo "No release is built for $(uname -s) yet (only l64, l64arm and m64)." >&2
    echo "Build from source instead: docs/install.md#building-from-source." >&2
    exit 1
    ;;
esac

ASSET="kx-opa-${PLATFORM}.zip"
TMP="$(mktemp -d)"
STAGE=""
LINK="$HOME/.kx/mod/kx/opa"
BACKUP=""
cleanup() {
  rm -rf "$TMP"
  if [ -n "$STAGE" ]; then rm -rf "$STAGE"; fi
}
trap cleanup EXIT

if [ -n "${KX_OPA_VERSION-}" ]; then
  RELEASE_URL="${API}/repos/${REPO}/releases/tags/${KX_OPA_VERSION}"
else
  echo "Looking up the latest release..."
  RELEASE_URL="${API}/repos/${REPO}/releases/latest"
fi
if ! curl -fsSL ${AUTH[@]+"${AUTH[@]}"} --header "Accept: application/vnd.github+json" -o "$TMP/release.json" "$RELEASE_URL"; then
  echo "Couldn't read the release at $RELEASE_URL." >&2
  echo "Check the version, or set GITHUB_TOKEN while the repo is private." >&2
  exit 1
fi

# The release's JSON on one line, then one line per asset: each asset object starts with its API url,
# .../releases/assets/<id>, which becomes "@@<id>@@". The asset's name and digest are on its line.
FLAT="$(tr -d '\n\r' < "$TMP/release.json" | sed -E 's#"url": *"[^"]*/releases/assets/([0-9]+)"#\
@@\1@@#g')"
VERSION="$(head -1 <<<"$FLAT" | grep -oE '"tag_name": *"[^"]*"' | head -1 | sed -E 's/.*"([^"]*)"$/\1/')"
LINE="$(grep -E "\"name\": *\"${ASSET//./\\.}\"" <<<"$FLAT" | head -1 || true)"
if [ -z "$LINE" ]; then
  echo "Release ${VERSION:-?} has no ${ASSET}: it doesn't ship a ${PLATFORM} build." >&2
  exit 1
fi
ASSET_ID="$(sed -E 's/^@@([0-9]+)@@.*/\1/' <<<"$LINE")"
EXPECTED="$(grep -oE '"digest": *"sha256:[0-9a-f]{64}"' <<<"$LINE" | head -1 | sed -E 's/.*sha256:([0-9a-f]+)"$/\1/' || true)"
if [ -z "$EXPECTED" ]; then
  echo "GitHub publishes no SHA-256 digest for ${ASSET} in ${VERSION}, so the zip cannot be" >&2
  echo "verified and nothing was installed." >&2
  exit 1
fi

echo "Downloading ${ASSET} (${VERSION})..."
ASSET_URL="${API}/repos/${REPO}/releases/assets/${ASSET_ID}"
if ! curl -fsSL ${AUTH[@]+"${AUTH[@]}"} --header "Accept: application/octet-stream" -o "$TMP/$ASSET" "$ASSET_URL"; then
  echo "Download failed: $ASSET_URL" >&2
  exit 1
fi

# Verify before anything under ~/.kx/mod changes.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}
ACTUAL="$(sha256_of "$TMP/$ASSET")"
if [ -z "$EXPECTED" ] || [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "Digest mismatch for ${ASSET}: expected ${EXPECTED:-<none>}, got ${ACTUAL}." >&2
  echo "The download is corrupt or is not the published file. Nothing was installed." >&2
  exit 1
fi
if ! unzip -tq "$TMP/$ASSET" >/dev/null; then
  echo "${ASSET} is not a complete zip archive (unzip -t failed). Nothing was installed." >&2
  exit 1
fi

# Unpack into a staging directory on the same filesystem as the install, so the swap is a rename.
mkdir -p "$HOME/.kx/mod/kx"
STAGE="$(mktemp -d "$HOME/.kx/mod/.kx-opa-stage.XXXXXX")"
unzip -q "$TMP/$ASSET" -d "$STAGE"

# Layout check: the paths every loader depends on must be present.
MISSING=""
for f in README.md LICENSE THIRD_PARTY_NOTICES core/init.q auth/init.q; do
  [ -f "$STAGE/kx/opa/$f" ] || MISSING="$MISSING $f"
done
ls "$STAGE"/kx/opa/native/init.*.so >/dev/null 2>&1 || MISSING="$MISSING native/init.*.so"
if [ -n "$MISSING" ]; then
  echo "The archive does not have the kx.opa layout (missing:$MISSING). Nothing was installed." >&2
  exit 1
fi

# Swap: keep the old install aside until the new one is in place; put it back if the move fails.
if [ -L "$LINK" ] || [ -e "$LINK" ]; then
  PREV="$(readlink "$LINK" 2>/dev/null || echo "(a real directory)")"
  BACKUP="$HOME/.kx/mod/kx/.opa-prev.$$"
  mv "$LINK" "$BACKUP"
  echo "Set aside existing $LINK -> $PREV"
fi
if ! mv "$STAGE/kx/opa" "$LINK"; then
  echo "Could not move the new install into $LINK." >&2
  if [ -n "$BACKUP" ] && mv "$BACKUP" "$LINK"; then
    echo "Restored the previous install." >&2
  fi
  exit 1
fi
if [ -n "$BACKUP" ]; then
  rm -rf "$BACKUP"
fi
echo "Installed kx.opa ${VERSION} (${PLATFORM}) -> $LINK"

# QPATH check. The kdb-x default already searches $HOME/.kx/mod, but a user with
# a custom QPATH may have lost it.
case ":${QPATH-}:" in
  *":$HOME/.kx/mod:"*) ;;
  *)
    if [ -n "${QPATH-}" ]; then
      echo
      echo "Note: QPATH does not include \$HOME/.kx/mod in your current shell."
      echo "      If the module fails to resolve, add to your shell rc:"
      echo "        export QPATH=\"\$QPATH:\$HOME/.kx/mod\""
    fi
    ;;
esac

# kx.log check. kx.opa.core logs through kx.log, which loads kx.printf (docs/install.md, "Module
# dependencies"). This script doesn't install them; it only looks for them on the module path and
# prints the commands if they aren't there. The directories searched are QPATH's, or $HOME/.kx/mod
# when QPATH is unset (the kdb-x default). A conda environment q is started from (qmamba, pixi)
# isn't on that list, so the note can show when kx.log is in fact there; it never stops the install.
KXLOG_MISSING=1
IFS=: read -r -a KXLOG_DIRS <<< "${QPATH:-$HOME/.kx/mod}"
for d in "${KXLOG_DIRS[@]}"; do
  if [ -n "$d" ] && [ -f "$d/kx/log.q" ] && [ -f "$d/kx/printf.q" ]; then KXLOG_MISSING=0; break; fi
done
if [ "$KXLOG_MISSING" = 1 ]; then
  echo
  echo "Note: kx.opa.core needs the kx.log module and the kx.printf module it loads, and they aren't"
  echo "      both on your module path. Install them from KX's GitHub releases with:"
  echo "        curl -fsSL -o /tmp/logging.zip https://github.com/KxSystems/logging/releases/download/1.0.0/logging.zip"
  echo "        curl -fsSL -o /tmp/printf.zip https://github.com/KxSystems/printf/releases/download/1.0.1/printf.zip"
  echo "        unzip -o /tmp/logging.zip -d \"\$HOME/.kx/mod\""
  echo "        unzip -o /tmp/printf.zip -d \"\$HOME/.kx/mod\""
  echo "      or from the kx conda channel (q-kx-log): see docs/install.md, \"kx.log and kx.printf, for the zip\"."
fi

echo
echo "Verify (needs GODEBUG=asyncpreemptoff=1 once the Go lib is loaded):"
echo "  GODEBUG=asyncpreemptoff=1 q -q -c 25 200 <<<'show key use\`kx.log; show key use\`kx.opa.core; exit 0'"
