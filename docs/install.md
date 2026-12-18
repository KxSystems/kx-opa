# Installing `kx.opa`

One release installs **two peer [KDB-X modules](https://code.kx.com/kdb-x/get_started/kdb-x-install.html)**.
`kx.opa.core` is a general-purpose Rego policy engine that any q process can use on its own. `kx.opa.auth` is an
optional policy provider for `kx.auth`'s seam, and it depends on `kx.opa.core`, not the other way round.

Each module is its own conda package on KX's `kx` channel, and both packages come out at the same version:

- `q-kx-opa` is `kx.opa.core`, with the `kx.opa.native` binary module it loads. It is built for each platform.
- `q-kx-opa-auth` is `kx.opa.auth`. It is q only, so one package serves every platform `q-kx-opa` is built for,
  and it needs `q-kx-opa` at its own version. Installing it brings `q-kx-opa` too.

Install `q-kx-opa` for the policy engine alone, and `q-kx-opa-auth` to plug it into `kx.auth`'s seam. The
GitHub release has a zip for each platform holding both modules. There are three ways to install them:

1. [qmamba](#install-with-qmamba), KX's own package manager, run from inside q.
2. [pixi](#install-with-pixi), which declares the modules in a project's `pixi.toml`.
3. [The zip](#install-from-the-zip), the fallback: an install without conda. You can also
   [build from source](#building-from-source).

`kx.opa.core` logs through `kx.log`, which loads `kx.printf`. `q-kx-opa` brings both; with the zip,
you [install them yourself](#kxlog-and-kxprintf-for-the-zip).

## Prerequisites

- A licensed KDB-X `q` on your `PATH`. No package installs q.
- Linux on x86-64 or ARM64 (`linux-64`, `linux-aarch64`), or macOS on Apple silicon (`osx-arm64`). Other
  platforms can [build from source](#building-from-source).

## Install with qmamba

[qmamba](https://github.com/KxSystems/qmamba) is a package manager for KDB-X. It is currently a private
preview, and you are welcome to try it and give feedback. Install it with
[its own instructions](https://github.com/KxSystems/qmamba/blob/main/README.md#installation); its releases
cover Linux and macOS. On first use it creates its root prefix and prints the command to restart q with, which
sets `LD_LIBRARY_PATH` (Linux) or `DYLD_LIBRARY_PATH` (macOS) to that prefix's `lib`. Start q that way from
then on, with [`GODEBUG` set](#each-new-session).

Then create an environment, activate it, and install `q-kx-opa`, which brings `q-kx-log` and `q-kx-printf`.
Its native library needs runtime libraries from conda-forge, so list that channel too. For `kx.opa.auth`,
install `q-kx-opa-auth` instead, which brings `q-kx-opa` with it:

```q
q)qmamba:use`kx.qmamba
q)qmamba.create "opa"
q)qmamba.activate "opa"
q)qmamba.install (`SPECS`CHANNEL)!(enlist "q-kx-opa"; ("kx";"conda-forge"))
q).kx.opa.core:use`kx.opa.core
```

```q
q)qmamba.install (`SPECS`CHANNEL)!(enlist "q-kx-opa-auth"; ("kx";"conda-forge"))
q).kx.opa.auth:use`kx.opa.auth
```

`activate` puts the environment's modules on q's search path for this session, ahead of `$QHOME/mod`, so
there is no `QPATH` to set. In a new session, run `qmamba.activate "opa"` again first.

## Install with pixi

The modules are ordinary conda packages, so any conda client installs them. [pixi](https://pixi.sh) keeps
the dependencies and channels in a project's `pixi.toml`:

```toml
[workspace]
name = "my-app"
channels = ["kx", "conda-forge"]
channel-priority = "strict"
platforms = ["linux-64", "linux-aarch64", "osx-arm64"]

[activation.env]
QPATH = "$CONDA_PREFIX/lib/q/mod"
GODEBUG = "asyncpreemptoff=1"

[dependencies]
q-kx-opa = "*"
# q-kx-opa-auth = "*"   for kx.opa.auth; it brings q-kx-opa
```

`pixi install` creates the environment, and `pixi run q` starts q in it. Packages install modules under the
environment's `lib/q/mod`, and nothing in a package puts that on q's module path, so the `QPATH` line is what
makes the modules load. It replaces q's default module root rather than adding to it: list `$HOME/.kx/mod`
after it if you need modules from there too. With micromamba, create a prefix and set the same two variables
yourself:

```bash
micromamba create -y -p ./opa -c kx -c conda-forge q-kx-opa-auth   # or q-kx-opa, for kx.opa.core alone
export QPATH="$PWD/opa/lib/q/mod" GODEBUG=asyncpreemptoff=1
```

## Install from the zip

```bash
./install.sh
```

This downloads the zip for your platform from the GitHub release and unzips both modules into
`~/.kx/mod/kx/opa`, the default module path. No build tools are needed. Run it again to pick up a newer
release, or set `KX_OPA_VERSION=x.y.z` to pin one. It checks each zip against the SHA-256 digest GitHub
publishes for it, and installs nothing if they differ. Set `GITHUB_TOKEN` if the API's anonymous rate limit
refuses you.

### kx.log and kx.printf, for the zip

The zip doesn't include `kx.log`, and `install.sh` doesn't install it: if it can't find `kx/log.q` and
`kx/printf.q` on your module path afterwards, it prints these commands. Each release zip holds one file under
`kx/`, so it unzips into the default module path beside `kx/opa`:

```bash
mkdir -p ~/.kx/mod
curl -fsSL -o /tmp/logging.zip https://github.com/KxSystems/logging/releases/download/1.0.0/logging.zip
curl -fsSL -o /tmp/printf.zip https://github.com/KxSystems/printf/releases/download/1.0.1/printf.zip
unzip -o /tmp/logging.zip -d ~/.kx/mod
unzip -o /tmp/printf.zip -d ~/.kx/mod
```

| Module | Role | conda package (`kx` channel) | GitHub release |
| --- | --- | --- | --- |
| `kx.log` | the module logger; `kx.opa.core` and `kx.opa.auth` write through it | `q-kx-log` 1.0.0 | [KxSystems/logging](https://github.com/KxSystems/logging/releases) 1.0.0 |
| `kx.printf` | message formatting, loaded by `kx.log` | `q-kx-printf` 1.0.1 | [KxSystems/printf](https://github.com/KxSystems/printf/releases) 1.0.1 |

### Building from source

For a platform no release covers, or when you're working on the modules themselves:

```bash
git clone https://github.com/KxSystems/kx-opa.git
cd kx-opa
make -C native install INSTALL_DIR="$HOME/.kx/mod"
```

That builds the native layer and lays out the whole module, the same tree a release zip unpacks, on the
default module path. It needs Go 1.26 or later with cgo, a C compiler and `curl`: the build fetches q's `k.h`
from `KxSystems/kdb` at a pinned commit and checks its SHA-256. [`native/README.md`](../native/README.md) has
the platform naming and the version pins. Install `kx.log` as [for the zip](#kxlog-and-kxprintf-for-the-zip).

## Each new session

Run every q process that loads `kx.opa.core` with `GODEBUG=asyncpreemptoff=1` in its environment, not only
the ones that call `init`. The Go runtime inside the native library preempts goroutines with signals, and q's
single-threaded event loop doesn't tolerate that. `kx.opa.auth` needs nothing of its own: it runs on
`kx.opa.core`'s native layer.

## Checking it works

```bash
GODEBUG=asyncpreemptoff=1 q -q -c 25 200 <<<'show key use`kx.log; show key use`kx.opa.core; show key use`kx.opa.auth; exit 0'
```

A clean run prints `kx.log`'s one export (`createLog`), one `info` line from `kx.opa.core` as it binds its
native layer, then each `kx.opa` module's exports, and exits 0. If `kx.log` or `kx.printf` is missing, loading
`kx.opa.core` fails with `kx.opa.core: needs the kx.log module (conda package q-kx-log) on the module path`.

```q
.kx.opa.core:use`kx.opa.core;
.kx.opa.core.health[]
```

Expect `` `ok`initialized`queries`prepared`data_roots`data_version`abi!(1b;0b;0;();();0;"1.0.0") ``: nothing
is prepared until `init` points `kx.opa.core` at a policy.

## Next steps

- [`core/reference.md`](core/reference.md): every `kx.opa.core` export, logging included.
- [`auth/reference.md`](auth/reference.md): `kx.opa.auth`, for a host that installs it behind a seam.
- [`policy-authoring.md`](policy-authoring.md): writing a policy pack, with a first decision against the
  [`policies/bloomberg`](../policies/bloomberg/README.md) worked example.
