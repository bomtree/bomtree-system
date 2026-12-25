# Bomtree Linux — Architecture & Design Document

> [!NOTE]
> **Status:** Agreed Architecture Specification (v0.3)  
> **Name:** Bomtree  
> **Repositories:** `bomtree/bomtree` (unified Starlark package definitions) · `bomtree/bomtree-system` (Go toolchain, `bomtree`/`bomtreed`, bootstrapping & system setup)  
> **Implementation Stack:** Go (`starlark-go`) for `bomtree` CLI, `bomtreed` daemon, and Starlark evaluator  
> **Goal:** Combine Debian’s familiar FHS/systemd operational model with Nix-like reproducible environments, a unified Starlark package repository, strict 2-phase hermetic from-scratch builds, proactive RPATH isolation, and first-class source-dependency packages for complete, exact SBOMs.

---

## 1. Motivation, Goals & Non-Goals

### Goals
1. **Debian-familiar operations:** Standard merged-`/usr` FHS layout, mutable `/etc` and `/var`, native `systemd` unit management, and familiar service configuration patterns (`/etc/nginx/sites-available/`, drop-in `.d/` directories, `systemctl`).
2. **Nix-like reproducible environments:** Developers and services can launch isolated, lockfile-pinned shells (`bomtree shell`) referencing exact package revisions, versions, and feature flags from a unified package repository without mutating the host system.
3. **Hermetic Starlark configuration:** Package definitions, reusable build helpers, dev environments (`bomtree.star`), and system manifests use **Starlark** (`starlark-go`)—combining Pythonic readability, multi-arch parameterization, and strict determinism.
4. **Strict 2-phase hermetic, from-scratch builds:** Every build separates network fetching (via audited, hash-verified handlers) from offline, sandboxed compilation—with zero prebuilt `.deb` ingestion for maximum SBOM purity.
5. **First-class source dependencies & complete SBOMs:** Upstream language dependencies (Go modules, Rust crates, Python/JS packages) are modeled as reusable `source` packages in the same dependency graph and single repository—eliminating duplicate vendored downloads and enabling exact, zero-heuristic SPDX/CycloneDX SBOMs.
6. **Atomic updates, rollbacks & fast binary caching:** Hybrid input/output addressing enables instant remote cache hits, early cutoff on rebuilds, and atomic system generations with bootloader rollbacks.

### Non-Goals
* **Full declarative `/etc` lock-down by default:** Unlike NixOS, Bomtree does not force every config file in `/etc` to be generated from a central DSL. Admins edit `/etc` directly with standard tools, backed by factory defaults and per-generation `/etc` snapshots.
* **Ingesting prebuilt `.deb` or Nixpkgs binaries:** Bomtree builds strictly from source (`--prefix=/usr`) for complete provenance and SBOM integrity.
* **Supporting non-systemd init systems:** `systemd` is a first-class architectural assumption (boot, service management, factory defaults, timers, soft-reboot).

---

## 2. Filesystem & Storage Architecture

Bomtree separates **storage** (immutable, hybrid-addressed, deduplicated) from **presentation** (a standard Debian-like FHS tree mounted via `composefs`).

```mermaid
flowchart TD
    subgraph Store["Immutable Store (/bomtree)"]
        REPO["/bomtree/repos/ (Cached Git Repo Trees by Commit SHA)"]
        REAL["/bomtree/realisations/ (Signed input_hash -> output_hash)"]
        OBJ["/bomtree/objects/ab/cdef... (Deduplicated File Blobs)"]
        SRC["/bomtree/src/ (Source Package Manifests)"]
        PKG["/bomtree/pkg/ (Content-Addressed Split Output Manifests)"]
        ENV["/bomtree/env/*.cfs (Cached EROFS Metadata Images)"]
    end

    subgraph Runtime["Runtime FHS Views"]
        SYS["Host /usr (Read-only composefs mount)"]
        SHELL["bomtree shell /usr (Isolated mount namespace)"]
        MUT["/etc & /var (Mutable Debian-style directories)"]
    end

    REPO -. "starlark-go eval" .-> REAL
    REAL --> PKG
    SRC --> OBJ
    PKG --> OBJ
    PKG --> ENV
    ENV --> SYS
    ENV --> SHELL
    OBJ -. "overlayfs redirect" .-> SYS
    OBJ -. "overlayfs redirect" .-> SHELL
```

### 2.1 On-Disk Layout
```text
/bomtree/
  objects/00..ff/<sha256>                      # Single sharded content-addressed file blob store
  repos/<repo-id>/<commit-sha>/                # Read-only cached checkouts of package repos (sparse/partial)
  src/<hash>-<name>-<ver>.manifest             # Phase 1 verified source package index
  realisations/<input-hash>.json               # Signed input_hash -> {output -> output_hash} mapping
  pkg/<output-hash>-<name>-<ver>-<out>.manifest # Phase 2 content-addressed output manifest (out|dev|doc|debug)
  env/<closure-hash>.cfs                       # Compiled EROFS metadata images for composefs
  generations/<id>/                            # System generation metadata, kernel/initrd refs, .cfs pointer
  gc-roots/                                    # Persistent GC root symlinks/records
  tmp/                                         # Atomic staging directory for writes

/usr/                                          # Read-only composefs view of active system generation
/bin -> /usr/bin                               # Merged-usr symlinks (Debian 12+ standard)
/sbin -> /usr/sbin
/lib -> /usr/lib
/lib64 -> /usr/lib64

/etc/                                          # Mutable, Debian-style configuration
  bomtree/
    repos.star                                 # Registered repo aliases & private repos
    keys.star                                  # Trusted binary cache builder public keys & quorum rules
    system.star                                # Declared host packages, overrides & pinned repo revisions
    system.lock                                # Resolved commit SHAs & build closure
/var/                                          # Mutable state, logs, databases
  lib/bomtree/
    etc-state.db                               # Factory baseline hashes for ucf-style 3-way merges
    etc-snapshots/<gen-id>/                    # Automatic per-generation /etc snapshots
/home/                                         # User home directories
/run/bomtree/                                  # Ephemeral runtime state (active shell mounts, build locks)
```

### 2.2 Hybrid Input/Output Addressing & Early Cutoff
Bomtree combines the best properties of input-addressed and content-addressed stores:
1. **Input-addressed lookup (`input_hash`):** Computed from the canonical Phase 0 Build IR (resolved source hashes, `build_deps` output hashes, `target` arch, feature flags, and build script). Allows instant O(1) lookup in `/bomtree/realisations/` or a remote binary cache *before* running any build.
2. **Content-addressed outputs (`output_hash`):** After Phase 2 finishes, each split output (`out`, `dev`, `doc`, `debug`) is hashed by its normalized file tree and stored at `/bomtree/pkg/<output-hash>-...`.
3. **Early cutoff:** If a build dependency changes (e.g., a comment fix in a header or a compiler patch) and rebuilding a library produces the exact same `output_hash`, downstream packages see an unchanged `input_hash` and skip rebuilding completely.

### 2.3 Why `composefs` + Single Object Store?
* **Avoids overlayfs stacking limits:** Naive per-package `overlayfs` layers fail past ~500 layers (`OVL_MAX_STACK`) and degrade path lookup linearly. `composefs` compiles any number of packages (50 or 5,000) into a **single EROFS metadata image** stacked over **one** `/bomtree/objects/` backing directory.
* **Shared page cache:** Host processes and all `bomtree shell` sessions read the exact same underlying inodes in `/bomtree/objects/`, sharing kernel page cache with zero RAM duplication.
* **Profile-based `fs-verity`:** `fs-verity` on `/bomtree/objects/` is **opt-in by profile**—enabled by default on server and sealed production profiles for kernel-enforced, per-page cryptographic integrity verification, and disabled by default on developer workstations to avoid install-time `ioctl` overhead on thousands of small files.

### 2.4 The `bomtreed` Local Daemon
Mounting kernel EROFS images currently requires `CAP_SYS_ADMIN` in the initial user namespace. Rather than falling back to slower FUSE (`erofsfuse`) for unprivileged users, a minimal privileged Go daemon (`bomtreed`) handles:
1. Validating and mounting pre-built `.cfs` images into an unprivileged user’s mount namespace for `bomtree shell` / `bomtree run`.
2. Registering active mounts as ephemeral GC roots in `/run/bomtree/active-mounts/`.
3. Coordinating atomic writes to `/bomtree/objects/` and synchronizing with garbage collection.

---

## 3. Package Repository, References & Starlark Configuration

### 3.1 Repository Split: `bomtree/bomtree` vs. `bomtree/bomtree-system`
Bomtree separates **package metadata** from **system tooling & bootstrapping** across two repositories:

| Repository | Purpose | Contents |
| :--- | :--- | :--- |
| **`bomtree/bomtree`** | Single unified package repository (default `bomtree` alias) | All official Starlark package definitions (`pkgs/`), first-class source dependencies (`sources/`), and shared Starlark build helpers (`lib/`). |
| **`bomtree/bomtree-system`** | Core implementation, bootstrapping & OS setup | Go source for `bomtree` CLI, `bomtreed` daemon, `starlark-go` evaluator, Phase 1/2 sandbox & `composefs` engine, Stage 0 → Stage 3 bootstrap pipeline, OS installer, and disk/VM image builders. |

Organizations and users may also register additional private package repos alongside `bomtree/bomtree` in `/etc/bomtree/repos.star` or `bomtree.star`.

#### Layout of `bomtree/bomtree` (Unified Package Repository)
```text
bomtree/bomtree/
  REPO.star                             # Repo metadata, schema version, supported platforms (x86_64, aarch64)
  lib/                                  # Reusable Starlark build helpers & macros
    fetch.star                          # Audited Phase 1 fetcher constructors
    go.star                             # go_binary(), go_module_versions() helpers
    rust.star                           # cargo_binary(), crate_versions() helpers
    c.star                              # autotools_package(), cmake_package(), meson_package()
    systemd.star                        # systemd unit & factory config helpers
  pkgs/                                 # Curated binary & library packages (sharded by 1st char)
    c/caddy/BUILD.star
    g/glibc/BUILD.star
    g/go/BUILD.star                     # Multi-version package with aliases
    n/nginx/BUILD.star                  # Package with feature flags (http3, geoip, lua)
    p/python/BUILD.star                 # e.g. 3.12.7 and 3.13.0 with :3.12 / :3.13 aliases
  sources/                              # First-class source packages (auto-maintained by importers)
    go-mod/golang.org/x/crypto.star     # All versions of this Go module in one compact .star file
    cargo/serde.star                    # All versions of serde in one file
    pypi/requests.star
```

#### How a Single Package Repo Scales
1. **Multi-version `.star` files:** All versions of a library (e.g., `sources/cargo/serde.star` or `pkgs/p/python/BUILD.star`) live in one `.star` file, reducing file count by 5–10× and keeping Git trees compact.
2. **Lazy evaluation:** `starlark-go` evaluates only the `.star` files reachable from the requested target closure—never loading the entire repository.
3. **Partial clone & sparse materialization:** `bomtree` fetches repo revisions using Git blobless partial clones (`--filter=blob:none`) and caches only materialized commit trees in `/bomtree/repos/`.

### 3.2 Nix-Like Package Reference Syntax
Packages are addressed by five components: **repository**, **commit hash or tag**, **package name**, **optional version (or version alias)**, and **optional feature flags**.

#### Canonical Format
```text
<repo>@<rev>[@<commit-prefix>]#<package>[:<version>][[feat1,feat2,...]]
```

| Component | Description | Examples |
| :--- | :--- | :--- |
| `<repo>` | Short alias (`bomtree` → `github:bomtree/bomtree` by default) or full Git URL / `github:owner/repo` | `bomtree`, `github:bomtree/bomtree`, `https://git.corp.internal/pkgs` |
| `@<rev>[@<commit-prefix>]` | Git commit SHA, Git tag, or **tag + inline commit-hash prefix pin** (`@v2026.12@9f86d08`). Optional only when pinned in a lockfile. | `@a1b2c3d4`, `@v2026.12`, `@v2026.12@9f86d08`, `@release/26.04@9f86d08` |
| `#<package>` | Package identifier within the repo (supports `/` for namespaced source packages) | `#caddy`, `#nginx`, `#go-mod/golang.org/x/crypto` |
| `:<version>` | *(Optional)* Exact version or package-defined version alias (`:3.12` → `3.12.7`). Omitting selects the `default` version at `<rev>`. | `:3.12`, `:1.23.2`, `:0.28.0` |
| `[feat,...]` | *(Optional)* Arbitrary per-package feature flags declared in `BUILD.star`. Prefix with `-` to disable a default-on feature. | `[http3,geoip]`, `[-lua,brotli]` |

#### Usage Examples
```bash
# Single-version package at a tagged repo release (using default "bomtree" alias -> bomtree/bomtree)
bomtree shell bomtree@v2026.12#caddy

# Tag + inline commit hash prefix pin (human-readable tag verified against exact commit prefix)
bomtree shell bomtree@v2026.12@9f86d08#caddy

# Multi-version package using a version alias + feature flags
bomtree shell bomtree@v2026.12@9f86d08#python:3.12 'bomtree@v2026.12@9f86d08#nginx:1.27[http3,geoip]'

# Full repository URL (no alias required)
bomtree run github:bomtree/bomtree@v2026.12@9f86d08#ripgrep -- --version

# Mixing packages from a private company repo and the main repo
bomtree shell bomtree@v2026.12@9f86d08#go:1.23 github:acme/bomtree-pkgs@e4f5a6b#internal-cli
```

#### Pinning & Intra-Repo Resolution
* **Inline Tag + Hash Pinning (`@<tag>@<commit-prefix>`):** Users can embed both a human-readable tag and a commit-hash prefix directly in the reference (e.g., `bomtree@v2026.12@9f86d08#caddy`). Bomtree checks out the exact commit matching `9f86d08` and verifies that tag `v2026.12` points to a commit with that prefix—failing loudly if a remote tag was force-pushed or tampered with. This gives ad-hoc CLI commands and `bomtree.star` files self-verifying pins even before lockfile generation.
* **Lockfiles:** `bomtree lock` resolves any bare tags (`@v2026.12`) or short prefixes (`@v2026.12@9f86d08`) in `bomtree.star` / `/etc/bomtree/system.star` to full 40-char Git commit SHAs in `bomtree.lock` / `/etc/bomtree/system.lock` (and `bomtree pin` can optionally rewrite bare `@v2026.12` references to `@v2026.12@<prefix>` inline).
* **Intra-repo labels:** Inside a repo’s `.star` files, dependencies use repo-local labels (`//pkgs/g/go:1.23`, `//sources/go-mod/golang.org/x/crypto:0.28.0`), inheriting the exact `<repo>@<rev>` being evaluated.

### 3.3 Starlark Configuration Examples

#### Example A: Multi-Version Source Package (`sources/go-mod/golang.org/x/crypto.star`)
```python
load("//lib/fetch.star", "git")
load("//lib/go.star", "go_module_versions")

go_module_versions(
    name = "go-mod/golang.org/x/crypto",
    license = "BSD-3-Clause",
    versions = {
        "0.28.0": git(
            url = "https://go.googlesource.com/crypto",
            rev = "v0.28.0",
            hash = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        ),
        "0.31.0": git(
            url = "https://go.googlesource.com/crypto",
            rev = "v0.31.0",
            hash = "sha256:3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
        ),
    },
)
```

#### Example B: Package with Feature Flags, Multi-Output & Cross-Compilation (`pkgs/n/nginx/BUILD.star`)
```python
load("//lib/fetch.star", "https_tarball")
load("//lib/c.star", "c_package")

def _nginx_configure(ctx):
    flags = [
        "--prefix=/usr",
        "--conf-path=/etc/nginx/nginx.conf",
        "--with-http_ssl_module",
    ]
    if ctx.features.http3:
        flags.append("--with-http_v3_module")
    if ctx.features.geoip:
        flags.append("--with-http_geoip_module")
    if ctx.target.arch != ctx.host.arch:
        flags.append("--with-cc=" + ctx.target.cc)
    return flags

c_package(
    name = "nginx",
    version = "1.27.3",
    aliases = {"1.27": "1.27.3"},
    default = True,
    license = "BSD-2-Clause",
    src = https_tarball(
        url = "https://nginx.org/download/nginx-1.27.3.tar.gz",
        hash = "sha256:...",
    ),
    features = {
        "http3": feature(default = False, doc = "Enable HTTP/3 QUIC support"),
        "geoip": feature(default = False, doc = "Enable GeoIP2 module"),
    },
    build_deps = ["//pkgs/g/gcc", "//pkgs/m/make", "//pkgs/p/pkg-config"],
    runtime_deps = lambda ctx: [
        "//pkgs/g/glibc",
        "//pkgs/p/pcre2",
        "//pkgs/o/openssl:3",
        "//pkgs/z/zlib",
    ] + (["//pkgs/l/libmaxminddb"] if ctx.features.geoip else []),
    outputs = ["out", "doc", "debug"],
    configure_flags = _nginx_configure,
)
```

#### Example C: Multi-Version Package with Aliases (`pkgs/p/python/BUILD.star`)
```python
load("//lib/fetch.star", "https_tarball")
load("//lib/c.star", "autotools_package")

def _python(version, alias, hash, default = False):
    autotools_package(
        name = "python",
        version = version,
        aliases = {alias: version},
        default = default,
        license = "PSF-2.0",
        src = https_tarball(
            url = "https://www.python.org/ftp/python/{v}/Python-{v}.tar.xz".format(v = version),
            hash = hash,
        ),
        build_deps = ["//pkgs/g/gcc", "//pkgs/m/make", "//pkgs/p/pkg-config"],
        runtime_deps = ["//pkgs/g/glibc", "//pkgs/o/openssl:3", "//pkgs/z/zlib"],
        outputs = ["out", "dev", "doc", "debug"],
        configure_flags = ["--enable-optimizations", "--with-ensurepip=no"],
    )

_python("3.12.7", "3.12", "sha256:...", default = False)
_python("3.13.0", "3.13", "sha256:...", default = True)
```

#### Example D: Project Environment with Private Repo & Graph Overrides (`bomtree.star`)
```python
repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "v2026.12@9f86d08"),
    "acme":    repo(url = "https://git.acme.internal/bomtree-pkgs", rev = "e4f5a6b"),
}

# Graph-wide override: swap openssl across the entire closure for a FIPS-patched build
overrides = [
    override(
        target = "bomtree#openssl:3",
        replacement = "acme#openssl-fips:3",
    ),
]

shell(
    name = "dev",
    packages = [
        "bomtree#go:1.23",
        "bomtree#nginx:1.27[http3,geoip]",
        "bomtree#python:3.12",
        "acme#internal-cli",
    ],
    env = {"CGO_ENABLED": "0"},
)
```

---

## 4. Proactive Private RPATH Isolation & Multi-Output Packages

### 4.1 Solving Shared Library & Feature Conflicts Without Rewriting
In a standard FHS `/usr/lib`, two packages in the same closure cannot both provide `/usr/lib/libfoo.so.1` compiled with different feature flags (`libfoo[a]` vs `libfoo[b]`) or incompatible versions with the same SONAME.

Bomtree solves this **proactively at build time** with zero compose-time binary patching:
1. **Per-package library directories:** Every library package installs its shared objects into `/usr/lib/bomtree/<pkg>-<output_hash>/` (rather than directly into `/usr/lib/`).
2. **Link-time `RUNPATH`:** Bomtree’s compiler/linker wrapper automatically embeds `RUNPATH` entries pointing to the exact `/usr/lib/bomtree/<dep>-<output_hash>/` directories of each binary’s declared `runtime_deps`.
3. **Standard `/usr/lib/` symlinks when unconflicted:** When assembling a `.cfs` image, Bomtree creates standard `/usr/lib/libfoo.so.X` symlinks pointing into `/usr/lib/bomtree/<pkg>-<output_hash>/` for every unconflicted library—preserving FHS expectations for `dlopen()`, Python `ctypes`, and human inspection.
4. **Automatic conflict coexistence:** If two packages in a closure require `libfoo[a]` and `libfoo[b]` simultaneously, both library directories coexist side-by-side under `/usr/lib/bomtree/`. Each binary loads its exact linked variant via its own `RUNPATH`—with **zero `patchelf` mutation**, preserving `fs-verity` hashes, page-cache sharing, and content-addressed blob deduplication.

### 4.2 Multi-Output Package Splits
A single Phase 2 build can emit multiple content-addressed manifests:
* **`out` (default):** Binaries, shared libraries, `systemd` units, and `/usr/share/factory/etc/` configs.
* **`dev`:** C/C++ headers (`/usr/include`), `pkg-config` `.pc` files, `.so` linker symlinks, static `.a` archives. Automatically selected when a package is listed in `build_deps`.
* **`doc`:** Manpages, HTML documentation, examples.
* **`debug`:** Detached DWARF debug symbols (`/usr/lib/debug/.build-id/...`).

This keeps runtime closures and `.cfs` images lean without requiring separate build recipes (unlike Debian’s manual `-dev`/`-dbgsym` split packaging).

---

## 5. Debian-Compatible Configuration & `systemd`

### 5.1 Mutable `/etc` with Factory Defaults & Automatic Snapshots
Packages never modify `/etc` during Phase 2 builds. Instead, packages place default configuration files under `/usr/share/factory/etc/`, preserving Debian conventions (`/etc/nginx/sites-available/`, `.d/` drop-ins, `/etc/default/`).

When a system generation is activated:
1. **Snapshot:** Bomtree automatically snapshots the current `/etc` into `/var/lib/bomtree/etc-snapshots/<gen-id>/` before applying changes.
2. **New files:** Any default config in `/usr/share/factory/etc/` not yet present in `/etc/` is copied into `/etc/`, and its baseline hash is recorded in `/var/lib/bomtree/etc-state.db`.
3. **Unmodified files:** If an admin has *not* edited a file (current hash matches the recorded factory hash), upgrades update it cleanly.
4. **Admin-modified files:** Local edits are preserved and surfaced via a `ucf`-style three-way diff (`bomtree etc diff` / `bomtree etc merge`).

### 5.2 `systemd` Integration & Atomic Generations
* Package unit files live in `/usr/lib/systemd/system/`; local overrides and admin units live in `/etc/systemd/system/`.
* **System updates (`bomtree apply` / `bomtree upgrade` / `bomtree install <ref>`):**
  1. Evaluates `/etc/bomtree/system.star` against pinned commits in `/etc/bomtree/system.lock`.
  2. Resolves the closure, fetches/builds missing outputs, and compiles a new `.cfs` EROFS image in `/bomtree/env/`.
  3. Creates `/bomtree/generations/<N>` and updates the `systemd-boot` entry (including kernel/initrd if changed).
  4. Uses **`systemd-soft-reboot`** when only userspace changed (fast atomic `/usr` switch without firmware/kernel reboot) and full reboot when kernel/initrd changed.
* **Rollbacks:** Selecting a previous generation in `systemd-boot` (or running `bomtree rollback`) reverts `/usr` (and kernel/initrd) immediately. Passing `bomtree rollback --with-etc` restores the corresponding `/etc` snapshot as well.

---

## 6. Reproducible Environments (`bomtree shell` & `bomtree run`)

### 6.1 How `bomtree shell` Works
```bash
# Ad-hoc reproducible shell
bomtree shell bomtree@v2026.12#go:1.23 bomtree@v2026.12#ripgrep bomtree@v2026.12#jq

# Project environment from bomtree.star + bomtree.lock (strictly hermetic /usr)
bomtree shell

# Project environment layered with personal user CLI tools (~/.config/bomtree/shell.star)
bomtree shell --with-user-tools
```

Execution flow:
1. **Evaluate & resolve closure:** Evaluate the requested Starlark targets at their pinned repo commits to resolve exact content-addressed `out` manifests.
2. **Lookup or compile `.cfs`:** Compute `closure_hash` from the sorted list of package output hashes.
   * **Cache hit (~2–5 ms):** `/bomtree/env/<closure_hash>.cfs` already exists.
   * **Cache miss (~50–300 ms):** Merge in-memory manifests, generate `/usr/lib/` symlinks for unconflicted libraries, verify no conflicting binary paths, and write the `.cfs` image.
3. **Mount & enter namespace:** `bomtreed` creates a mount namespace with `/usr` mounted to the `.cfs` image, registers an ephemeral GC root tied to the shell’s lifecycle, and execs the user’s shell with `$PWD`, `/home`, `/tmp`, and `/etc/resolv.conf` accessible.

### 6.2 Strict Hermeticity + Opt-In User Tools Overlay
* **Default (`bomtree shell`):** `/usr` is 100% hermetic—host OS tools are invisible unless declared in `bomtree.star` or passed on the CLI.
* **Opt-in convenience (`--with-user-tools`):** Users can declare personal interactive tools (`vim`, `git`, `tmux`, `fzf`) in `~/.config/bomtree/shell.star`. When `--with-user-tools` is enabled (or opted in per-user for interactive shells), Bomtree merges those packages into the shell’s `.cfs` view **without touching `bomtree.lock`**, keeping CI and teammate environments strictly reproducible.
* **`bomtree run <ref> -- <args>`:** Enters a package’s `.cfs` mount namespace for a single command—ideal for running isolated CLI tools or pinning `systemd` services to exact dependency closures.

### 6.3 Standalone / Foreign-Distro Mode (Root Daemon & Unprivileged Fallback)
Because `bomtree shell`, `bomtree run`, and `bomtree build` keep all state under `/bomtree/` and `/run/bomtree/` (never mutating the host’s `/usr`, `/etc`, or `/var`), Bomtree runs cleanly alongside any modern Linux distribution—Debian, Ubuntu, Fedora, Arch, Alpine, etc.—without replacing the OS or requiring host `systemd` (only full OS generations and rollbacks require `systemd`).

#### Distro-Agnostic Namespace Isolation
To behave identically across merged-`/usr`, non-merged-`/usr`, and musl host distributions:
* **`pivot_root` into a minimal `tmpfs` rootfs:** Instead of only over-mounting `/usr`, `bomtreed` creates a tiny `tmpfs` root containing merged-`/usr` symlinks (`/bin`, `/sbin`, `/lib`, `/lib64` → `/usr/...`), mounts the `.cfs` image at `/usr`, and bind-mounts only `/home`, `/tmp`, `/proc`, `/dev`, and `$PWD`. This prevents host `/lib64` or `/bin` leakage on non-merged-`/usr` or musl hosts.
* **Host `/etc` hygiene:** `bomtreed` masks the host’s `/etc/ld.so.cache` and `/etc/ld.so.conf.d` with a shell-scoped (empty or generated) cache and mounts the closure’s own `ca-certificates` bundle, while passing through host `/etc/resolv.conf`, `/etc/hosts`, `/etc/passwd`, `/etc/group`, and `/etc/localtime`.
* **Kernel requirements:** Linux ≥ 5.19 with EROFS and overlayfs `metacopy`/`redirect_dir` support (`fs-verity` remains opt-in by profile, so dev workstations work on any standard filesystem).

#### Installation Modes & Scripts (`bomtree/bomtree-system/install/`)
Two lightweight install scripts let users adopt Bomtree on existing Linux machines with either full kernel performance or zero root access:

| Mode | Script | Install Path & Store | How Shells Mount `/usr` |
| :--- | :--- | :--- | :--- |
| **Root daemon** *(recommended — full speed & shared page cache)* | `install/install-daemon.sh`<br>`curl -fsSL https://bomtree.org/install.sh \| sudo sh` | Binaries in `/usr/local/bin/` (`bomtree`, `bomtreed`); store in `/bomtree/`; socket `/run/bomtree/bomtreed.sock` owned by group `bomtree`. | `bomtreed` validates and mounts kernel EROFS `.cfs` images into the caller’s mount namespace and registers ephemeral GC roots. Installs & enables `systemd` units (`bomtreed.service`, `bomtree-gc.timer`) when available, or prints OpenRC/runit/standalone init instructions when `systemd` is absent. Includes `install/uninstall.sh` for clean removal. |
| **Unprivileged / rootless** *(no root required)* | `install/install-user.sh`<br>`curl -fsSL https://bomtree.org/install-user.sh \| sh` | Binary (plus optional `erofsfuse` / user-namespace helper) in `~/.local/bin/`; store in `~/.local/share/bomtree`. | Enters unprivileged user + mount namespaces (`CLONE_NEWUSER \| CLONE_NEWNS`) using a FUSE (`erofsfuse`) or symlink-tree `/usr` fallback when kernel EROFS mounting isn’t permitted without `CAP_SYS_ADMIN`. Trade-off: slightly higher mount overhead and no cross-user page-cache sharing compared to `bomtreed`. |

---

## 7. Strict 2-Phase Hermetic Build System, Multi-Arch & Bootstrap

Every package build is strictly split into Starlark evaluation + two execution phases. Network access and arbitrary code execution are **never** allowed in the same phase.

```mermaid
flowchart LR
    R["Single Package Repo (.star)"] --> E["Phase 0: starlark-go Eval (Pure, Offline)"]
    E --> CACHE{"Hybrid Cache Lookup\n(input_hash -> signed output_hash)"}
    CACHE -- "Cache Hit" --> P["Commit to /bomtree/pkg/ + /bomtree/objects/"]
    CACHE -- "Cache Miss" --> P1

    subgraph P1["Phase 1: Fetch (Network Allowed, No Arbitrary Code)"]
        F["Audited Fetchers: https | git | oci"] --> V["Verify Cryptographic Hash"]
    end

    V --> S["/bomtree/src/ + /bomtree/objects/"]
    S --> P2
    D["Declared build_deps (dev) & source_deps"] --> P2

    subgraph P2["Phase 2: Build (Zero Network, Hermetic Sandbox)"]
        B["Isolated Namespaces + Fixed Epoch/TZ/Locale"] --> BS["Build Script -> $OUT/{out,dev,doc,debug}"]
    end

    BS --> H["Hash Outputs (Early Cutoff) & Sign Realisation"]
    H --> P
```

### 7.1 Phase 0: Starlark Evaluation & Multi-Arch Context
* Evaluates `BUILD.star` and transitive dependencies in a pure, offline `starlark-go` interpreter with zero filesystem or network access.
* First-class **multi-arch (`x86_64`, `aarch64`) and cross-compilation** support:
  * Every evaluation receives explicit `ctx.host` (build machine platform) and `ctx.target` (target platform) descriptors.
  * `build_deps` resolve for `ctx.host`; `runtime_deps` resolve for `ctx.target`.
* Emits a canonical, serializable Build IR (`SourceSpec` + `BuildSpec`) whose hash is the package’s `input_hash`.

### 7.2 Phase 1: Fetch
* **Allowed handlers:** Audited built-in fetchers (`https`, `https_tarball`, `git`, `oci`).
* **Mandatory hashing:** Every source declaration must include a `sha256` (or `blake3`) digest of the canonicalized output. Unpinned branches or floating URLs without hashes are rejected.
* **Global deduplication:** Fetched files are ingested into `/bomtree/objects/` and indexed in `/bomtree/src/<hash>-<name>-<ver>.manifest`.

### 7.3 Phase 2: Build
* **Sandbox:** Linux namespaces (`net` with loopback only, `pid`, `mount`, `ipc`, `uts`, `user`, `cgroup`) + `seccomp` baseline.
* **Determinism:** Fixed `SOURCE_DATE_EPOCH`, `TZ=UTC`, `LC_ALL=C.UTF-8`, fixed build UID/GID, normalized `/build` working directory, and read-only `/usr` composed solely from `build_deps` (including their `dev` outputs).
* **Mounted inputs:**
  * `/usr`: composefs view of `build_deps`
  * `/src/main`: read-only view of the package’s Phase 1 source
  * `/src/deps/<name>@<ver>`: read-only views of every declared `source_deps` package
* **Outputs:** The build writes into `$OUT/out/usr`, `$OUT/dev/usr`, `$OUT/doc/usr`, and `$OUT/debug/usr` (with shared libraries placed in `/usr/lib/bomtree/<pkg>-<hash>/`). After exit, Bomtree normalizes timestamps, ingests unique files into `/bomtree/objects/`, computes each output’s content-addressed `output_hash`, and records the `input_hash` → `output_hash` realisation.

### 7.4 Strictly From-Scratch Self-Hosting Bootstrap (`bomtree/bomtree-system`)
Bomtree never ingests prebuilt `.deb` binaries. Bootstrapping a new architecture or verifying toolchain purity is orchestrated from `bomtree/bomtree-system` (evaluating package recipes from `bomtree/bomtree`) via a 4-stage self-hosting pipeline:
1. **Stage 0 (Host Seed):** Uses the host Linux distribution’s existing compiler/toolchain to compile a minimal Bomtree cross/native toolchain (`binutils`, `gcc`, `glibc`, `coreutils`, `bash`, `make`).
2. **Stage 1 (Initial Native):** Enters the Bomtree Phase 2 sandbox using Stage 0 outputs to build the full native Bomtree base toolchain.
3. **Stage 2 (Self-Hosted):** Rebuilds the entire Bomtree base toolchain inside the hermetic sandbox using *only* Stage 1 outputs.
4. **Stage 3 (Bit-Identical Verification):** Rebuilds the base toolchain once more using Stage 2 outputs and asserts `output_hash(Stage 2) == output_hash(Stage 3)`. Only Stage 2/3 artifacts are signed and published to the binary cache.

---

## 8. Remote Binary Cache & Trust Model

Because `/bomtree/objects/`, `/bomtree/pkg/`, and `/bomtree/realisations/` are immutable and content-addressed, Bomtree’s remote binary cache is a **pure static HTTP(S) / S3-compatible object layout**—trivially mirrorable on any CDN, object store, or internal web server with zero custom server logic.

### 8.1 Static Cache Layout
```text
https://cache.bomtree.org/
  cache-info.json                                # Cache metadata, supported compression (zstd), signing keys
  realisations/<input-hash>.json                 # Maps input_hash -> {out, dev, doc, debug} output_hashes + signatures
  pkg/<output-hash>-<out>.manifest.zst           # Zstd-compressed content-addressed output manifest
  objects/<xx>/<sha256>.zst                      # Zstd-compressed content-addressed file blobs
```

### 8.2 Cryptographic Verification & Multi-Builder Quorum
* **Signed realisations (post-quantum hybrid by default):** Every `realisations/<input-hash>.json` carries **hybrid `ed25519+ml-dsa-65` signatures** over `(input_hash, outputs_map, builder_id, timestamp)`—combining classical Ed25519 with NIST FIPS 204 **ML-DSA-65**. Both halves must verify, protecting against either classical or quantum forgery (and strictly rejecting algorithm downgrades). Because Bomtree signs one small JSON realisation per package build (not per file), the ~3.3 KB ML-DSA-65 signature overhead is negligible.
* **Algorithm-agile key prefixes:** Trust entries identify their algorithm explicitly (`ed25519+ml-dsa-65:...` default, `ml-dsa-65:...`, `ed25519:...`, and optional hash-based `slh-dsa:...` for offline root keys).
* **Configured trust policy (`/etc/bomtree/keys.star`):**
  ```python
  trust_policy(
      keys = {
          "bomtree-ci-eu": "ed25519+ml-dsa-65:...",
          "bomtree-ci-us": "ed25519+ml-dsa-65:...",
          "rebuilder-independent": "ed25519+ml-dsa-65:...",
      },
      quorum = 1,  # Set to 2+ for multi-builder reproducible-build attestation
  )
  ```
* **Verification on fetch:** `bomtree` verifies (1) that the realisation meets the configured signature quorum using matching algorithm prefixes, (2) that each downloaded manifest hashes to `output_hash`, and (3) that every downloaded blob hashes to its exact SHA-256 before committing into `/bomtree/objects/`.

---

## 9. First-Class Source Dependencies & Complete SBOMs

### 9.1 Solving the "Opaque Vendor Tarball" Problem
In Bomtree, every upstream language library is a `source` target in the same repository:
* **Downloaded once, cached once:** If 30 packages depend on `//sources/go-mod/golang.org/x/crypto:0.28.0`, it is fetched once and stored once in `/bomtree/objects/`.
* **Thin language bridges:** Tiny, reusable `build` helper packages (automatically wired in by `lib/go.star`, `lib/rust.star`, etc.) assemble offline toolchain registries inside the Phase 2 sandbox using symlinks (zero file copying):
  * **Go (`bomtree-go-proxy`):** Generates a `file://` `GOPROXY` layout + `.mod`/`.zip` index from `/src/deps/go-mod/*` and sets `GOSUMDB=off`.
  * **Rust (`bomtree-cargo-vendor`):** Generates `.cargo/config.toml` pointing `[source.crates-io]` to a symlinked vendor directory and builds with `--offline`.
  * **Python / Node:** Builds an offline `--find-links` wheel/sdist directory or offline `npm` cache.

### 9.2 Automated Source Package Importers
AST-aware lockfile importers keep `sources/` up to date automatically:
```bash
bomtree import go.sum         # Updates/appends version entries in sources/go-mod/<module>.star
bomtree import Cargo.lock     # Updates/appends version entries in sources/cargo/<crate>.star
```
Importers deduplicate by `(ecosystem, name, version)`, fetch and verify hashes in Phase 1, populate `license` and `purl` metadata automatically, and format `.star` files deterministically.

### 9.3 Exact SBOMs & Vulnerability Tracking
Because compilers, C shared libraries, and every statically linked Go/Rust/JS source dependency live in **one unified DAG**:
* **SBOM generation (`bomtree sbom <ref|--system>`):** Walks the resolved build + runtime + source closure and outputs **SPDX 3.0** or **CycloneDX** JSON with exact PURLs, licenses, upstream URLs, repo commit SHAs, feature flags, and SHA-256 hashes—zero binary scanning heuristics required.
* **Reverse-dependency CVE queries (`bomtree audit` / `bomtree why`):**
  ```bash
  bomtree why bomtree@v2026.12#go-mod/golang.org/x/crypto:0.28.0
  # -> bomtree@v2026.12#caddy:2.8.4 (static source dep)
  # -> bomtree@v2026.12#prometheus:2.54.1 (static source dep)
  ```

---

## 10. Storage Cleanup & Garbage Collection

Removing a package (`bomtree remove nginx`) immediately creates a new system generation without `nginx` (keeping rollback intact). Disk reclamation is handled by **mark-and-sweep garbage collection** (`bomtree gc`) and a weekly `bomtree-gc.timer`.

### 10.1 GC Roots
An object, manifest, realisation, or cached repo tree in `/bomtree/` is kept alive if reachable from any of:
1. **System generations:** Currently booted generation, active default generation, and retained rollback generations (e.g., last 3 or last 14 days).
2. **Active runtime mounts:** Ephemeral roots in `/run/bomtree/active-mounts/` maintained by `bomtreed` for every open `bomtree shell` or isolated service.
3. **Pinned dev shells:** Persistent user roots (`bomtree shell --pin`) and LRU-cached `.cfs` shell images within their TTL.
4. **In-progress workers:** Active Phase 1 fetches and Phase 2 builds registered in `/run/bomtree/active-builds/`.

### 10.2 Mark-and-Sweep Algorithm & Race Safety
1. **Mark manifests & metadata:** Walk all GC roots → prune unreachable `.cfs`, `pkg`, `src`, `realisations`, and unreferenced repo commits in `/bomtree/repos/`.
2. **Mark blobs (in memory):** Read surviving manifests and load all referenced SHA-256 hashes into an in-memory hash set (~16–25 MB RAM for 500,000 unique objects).
3. **Sweep `/bomtree/objects/`:** Walk `00..ff` and `unlink()` any object not in the live set.
4. **Preventing concurrent races:**
   * New blobs are staged in `/bomtree/tmp/` and atomically `rename()`d into `/bomtree/objects/` *before* committing their manifest.
   * GC skips any unreferenced blob whose `ctime` is newer than `(gc_start_time - 60s)`.
   * `bomtreed` uses a lightweight shared `flock` for root registration and a brief exclusive lock at the end of the mark phase to close any TOCTOU window.

---

## 11. Implementation Stack (`bomtree/bomtree-system`) & Prototype Roadmap

All core tooling, bootstrapping, and system setup code lives in **`bomtree/bomtree-system`**, written in **Go** using `go.starlark.net` (`starlark-go`) for fast compilation, single static binaries (`bomtree` + `bomtreed`), straightforward HTTP/S3 caching, and clean Linux namespace/mount syscall control.

### Layout of `bomtree/bomtree-system`
```text
bomtree/bomtree-system/
  go.mod
  cmd/
    bomtree/                   # Main CLI (shell, run, build, lock, apply, rollback, sbom, import, gc)
    bomtreed/                  # Minimal privileged daemon (composefs mounts, active GC roots, store locks)
  internal/
    ref/                       # <repo>@<rev>#<pkg>[:<ver>][[feat,...]] parser & resolver
    eval/                      # Pure starlark-go evaluator, Build IR, override() graph rewrites
    repo/                      # Git partial-clone fetcher & /bomtree/repos/ cache
    store/                     # /bomtree/objects/, manifests, realisations, GC mark-and-sweep
    fetch/                     # Phase 1 audited fetchers (https, https_tarball, git, oci)
    sandbox/                   # Phase 2 Linux namespace + seccomp builder & proactive RPATH wrapper
    composefs/                 # EROFS .cfs image compiler & mount helpers
    cache/                     # Static HTTP(S)/S3 binary cache client & hybrid PQ (ed25519+ml-dsa-65) quorum verifier
    sbom/                      # SPDX 3.0 & CycloneDX exporters
    etc/                       # /usr/share/factory/etc sync, ucf-style 3-way merge & snapshots
  bootstrap/                   # Stage 0 -> Stage 3 self-hosting bootstrap scripts & verification
  install/                     # Foreign-distro installer & uninstaller scripts
    install-daemon.sh          # Installs bomtree + bomtreed, /bomtree, bomtree group & socket
    install-user.sh            # Rootless install into ~/.local/bin & ~/.local/share/bomtree
    uninstall.sh               # Clean removal for daemon or rootless installs
    systemd/
      bomtreed.service         # systemd unit for privileged bomtreed daemon
      bomtree-gc.timer         # Weekly garbage collection timer
  setup/                       # OS installer, systemd-boot integration, disk/VM image builders
```

### Proposed Milestones
1. **M1 — Starlark Evaluator & Reference Resolver:** Implement `<repo>@<rev>#<pkg>[:<ver>][[feat,...]]` parser, Git partial-clone fetcher (`/bomtree/repos/`), `starlark-go` evaluator, `override()` graph rewrites, and `bomtree.lock` generation against `bomtree/bomtree`.
2. **M2 — Store & 2-Phase Hermetic Builder:** Implement `/bomtree/objects/`, Phase 1 fetchers (`https`, `https_tarball`, `git`), Phase 2 Linux namespace sandbox, multi-output (`out`/`dev`/`doc`/`debug`) manifests, proactive `/usr/lib/bomtree/<pkg>-<hash>/` RPATH wrapper, and hybrid `input_hash` → `output_hash` realisations.
3. **M3 — `composefs`, `bomtreed`, Foreign-Distro Mode & `bomtree shell`:** Build EROFS `.cfs` generator, `bomtreed` privileged mount daemon, `pivot_root` + `/etc/ld.so.cache` isolation for foreign distros, unprivileged user-namespace fallback mode, `install/install-daemon.sh` + `install/install-user.sh` installer scripts, `bomtree shell` (with `--with-user-tools`), `bomtree run`, and `bomtree gc`.
4. **M4 — Binary Cache, SBOMs & Source Importers:** Add static HTTP/S3 cache push/pull with hybrid PQ (`ed25519+ml-dsa-65`) quorum verification, SPDX 3.0 / CycloneDX SBOM export, and AST-aware `bomtree import` (`go.sum`, `Cargo.lock`).
5. **M5 — Self-Hosting Bootstrap & OS Setup:** Implement the Stage 0 → Stage 3 self-hosting `x86_64` (and `aarch64`) bootstrap pipeline in `bomtree/bomtree-system/bootstrap/`, `systemd-boot` atomic generations, `/etc` factory sync + snapshots, and OS image builders in `bomtree/bomtree-system/setup/`.
