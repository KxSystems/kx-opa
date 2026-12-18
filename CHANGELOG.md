# Changelog

All notable changes to kx.opa are recorded here. Each release is tagged `X.Y.Z` on GitHub, and its
release notes are that version's section below. Before 1.0, a minor release may change the surface.

## [Unreleased]

## [0.1.0] - 2026-12-18

The first release. kx.opa evaluates OPA (Rego) policy inside a q process, through a native module, with no
sidecar and no network round trip.

- **`kx.opa.core`**, a Rego policy engine that any q process can load. `decide` answers a point decision,
  `query` returns any Rego value and `partial` runs partial evaluation. `setData` and `reload` refresh policy
  data without re-preparing, and `onDecision` passes every decision to an audit hook. Each verb answers an
  envelope whose `ok` flag keeps an engine error apart from a refusal, so `allow` fails closed on an error.
  [`docs/core/reference.md`](docs/core/reference.md) covers the verbs, the q↔JSON type mapping and the error
  taxonomy, and [`native/README.md`](native/README.md) the native layer's ABI 1.0.
- **`kx.opa.auth`**, an optional provider that installs `kx.opa.core` behind a decision seam. It narrows a
  request only on the axes the caller declares, never widens a list, and checks each obligation's q type
  exactly. Its appliers turn a narrowing into rows dropped or a window clipped. See
  [`docs/auth/reference.md`](docs/auth/reference.md).
- **The `bloomberg` policy pack**, a worked example: Bloomberg B-PIPE entitlements, decided against a feed
  handler's live entitlements document. [`policies/bloomberg/README.md`](policies/bloomberg/README.md) and
  `docs/explainers/bloomberg.html` walk through it, and [`docs/policy-authoring.md`](docs/policy-authoring.md)
  shows how to write a pack of your own.
- **Two conda packages and a zip per platform.** `q-kx-opa` holds `kx.opa.core` and its native layer, for
  linux-64, linux-aarch64 and osx-arm64. `q-kx-opa-auth` holds `kx.opa.auth`, and installing it brings
  `q-kx-opa`. Each GitHub Release also carries a zip per platform with a SHA-256 digest, which `install.sh`
  checks before it replaces an install. [`docs/install.md`](docs/install.md) has every route, a source build
  included.
- **`kx.opa.core` needs the `kx.log` module**, which loads `kx.printf`. The conda packages bring both
  (`q-kx-log` 1.x). For the zip, `docs/install.md` says where to get them.
- **Licences and provenance.** Every package and zip carries the Apache-2.0 `LICENSE`, `THIRD_PARTY_NOTICES` for
  the code linked into the native library, and a CycloneDX SBOM, `kx/opa/sbom.cdx.json`. The embedded engine is
  OPA v1.23.0, built with Go 1.27.5.
- **Policy is trusted as found.** Bundles load from local paths, and bundle signatures are not verified. The
  README's "Trust model" says what that means for a deployment.
