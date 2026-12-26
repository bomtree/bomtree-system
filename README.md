# bomtree-system

Tooling, daemon, bootstrap pipeline, and OS image scripts for **Bomtree Linux** — a reproducible, merged-`/usr`, `systemd`-based Linux distribution and package/environment manager configured in Starlark.

Package recipes live in the companion repository [`bomtree/bomtree`](https://github.com/bomtree/bomtree). Full architecture details are in [docs/design.md](docs/design.md).

## What's Inside

- `cmd/bomtree/` — `bomtree` CLI (`ref`, `eval`, `fetch`, `build`, `shell`, `run`, `install`, `remove`, `upgrade`, `apply`, `rollback`, `generations`, `etc`, `bootstrap`, `image stage`, `gc`, `keygen`, `cache`, `sbom`, `import`, `store ls`, `lock`, `pin`, `why`, `audit`, `cve-check`, `self-update`, `version`)
- `cmd/bomtreed/` — privileged `bomtreed` daemon (Unix socket `/run/bomtree/bomtreed.sock`, shared `/bomtree` store, composefs `.cfs` mounting)
- `install/` — installers and uninstaller for running Bomtree on existing Linux distros (root daemon or rootless user mode)
- `setup/` — unprivileged VM disk image builder (`build-vm-image.sh`), QEMU runner (`run-qemu.sh`), and bare-metal disk installer (`install-os.sh`)
- `bootstrap/` — Stage 0 → Stage 3 native self-hosting bootstrap configuration (`stages.bt`, `bootstrap.sh`)
- `internal/` — Starlark evaluator, Phase 1 fetchers (`https`, `https_tarball`, `git`, `oci`), Phase 2 Linux namespace + seccomp + RPATH sandbox, offline Go/Cargo bridges, EROFS/composefs compiler, `/etc` factory merge, generations, binary cache with hybrid PQ signatures (`ed25519+ml-dsa-65`), and SBOM/lockfile tooling

## Building from Source

Requires Go and Linux (for namespace/seccomp/sandbox tests and execution):

```bash
go build -o ./dist/bomtree ./cmd/bomtree
go build -o ./dist/bomtreed ./cmd/bomtreed
go test -race ./...
```

## Installing on an Existing Linux Distro

Bomtree can be used as an isolated shell/package manager on any modern Linux distribution, either unprivileged (per user) or with a shared root daemon.

### As a User (Rootless / Unprivileged)

Installs `bomtree` to `~/.local/bin/bomtree` and initializes `~/.local/share/bomtree`:

```bash
# Inside a bomtree-system checkout (automatically builds from source)
./install/install-user.sh

# Or from a prebuilt directory / GitHub release
./install/install-user.sh --from-dir ./dist
./install/install-user.sh --version latest
```

Optional flags: `--from-source`, `--bin-dir DIR`, `--store DIR`, `--full-bootstrap` (Stage 0 → Stage 3 bit-identical verification), `--skip-bootstrap`, `--bootstrap-repo URL`, `--bootstrap-rev REV`, `--cache [URL]`, `--no-cache`, `--keys FILE`.

By default, `install-user.sh` runs a **Stage 0 → Stage 1** native bootstrap (17 core packages, ~20–30 min on first run; skipped on re-runs if already bootstrapped) so `bomtree shell <pkg>` works immediately without `--host-toolchain`. On Ubuntu 24.04+, `install-user.sh` never invokes `sudo` — if AppArmor blocks unprivileged user namespaces, it prints the exact `/etc/apparmor.d/bomtree` profile command and exits so you can apply it and re-run.

Rootless mode uses unprivileged Linux user+mount namespaces. If `erofsfuse` is installed, `.cfs` images are mounted via FUSE; otherwise Bomtree automatically falls back to a materialized symlink/hardlink `/usr` tree.

### For the System (Root Daemon `bomtreed`)

Installs `bomtree` and `bomtreed` to `/usr/local/bin`, creates the `bomtree` system group, initializes `/bomtree` and `/run/bomtree`, runs the Stage 0 → Stage 1 native bootstrap into `/bomtree/bootstrap/<arch>`, and installs/enables systemd units (`bomtreed.service`, `bomtree-gc.service`, `bomtree-gc.timer`) when systemd is active:

```bash
# Inside a bomtree-system checkout (automatically builds from source & bootstraps Stage 0 -> 1)
sudo ./install/install-daemon.sh

# Or from a prebuilt directory / GitHub release
sudo ./install/install-daemon.sh --from-dir ./dist
sudo ./install/install-daemon.sh --version latest

# Allow your user to talk to /run/bomtree/bomtreed.sock
sudo usermod -aG bomtree "$USER"
```

Optional flags: `--from-source`, `--prefix DIR`, `--store DIR`, `--full-bootstrap`, `--skip-bootstrap`, `--bootstrap-repo URL`, `--bootstrap-rev REV`, `--cache [URL]`, `--no-cache`, `--keys FILE`. For optimal `composefs` support, use Linux >= 5.19 with `erofs` and `overlay` available. On non-systemd init systems (OpenRC/runit/s6), the script prints the `bomtreed` command to supervise.

### Using a Binary Cache

A static HTTP(S), S3/R2, or `file://` binary cache lets installers pull the signed native base in seconds instead of compiling Stage 0 → 1 locally. The installers include the default public key (`bootstrap-ci`, also in [install/keys.bt](install/keys.bt)) for `https://cache.bomtree.org`. For new installations, the installers use this cache during bootstrap **and** persist `~/.config/bomtree/cache.bt` or `/etc/bomtree/cache.bt` (plus `keys.bt`) for future `bomtree` commands unless `--no-cache` is passed. On re-installs, an existing `cache.bt` is preserved unless `--cache` or `BOMTREE_CACHE` is set:

```bash
# On the builder: generate a hybrid PQ keypair, bootstrap Stage 0 -> 3, and push
bomtree keygen --out-priv builder.key --out-pub builder.pub
bomtree bootstrap --run --stage 3 --sign-key builder.key --push-cache s3://my-bomtree-cache

# Default: use https://cache.bomtree.org during bootstrap AND persist cache.bt + keys.bt
./install/install-user.sh
sudo ./install/install-daemon.sh

# Disable cache during bootstrap and leave post-bootstrap caching unconfigured
./install/install-user.sh --no-cache
sudo ./install/install-daemon.sh --no-cache

# Explicitly set (or overwrite an existing) default cache configuration
./install/install-user.sh --cache
sudo ./install/install-daemon.sh --cache

# Use a custom cache URL during bootstrap AND persist/overwrite it after install
./install/install-user.sh --cache https://cache.example.org --keys ./keys.bt
sudo ./install/install-daemon.sh --cache https://cache.example.org --keys ./keys.bt

# Override per command or disable persisted cache.bt with --cache ""
bomtree shell --cache https://cache.example.org --keys ./keys.bt bomtree#curl
bomtree shell --cache "" bomtree#curl
```

### Ubuntu 24.04+ AppArmor

Ubuntu 24.04+ restricts unprivileged user namespaces by default (`kernel.apparmor_restrict_unprivileged_userns = 1`), which causes `fork/exec /proc/self/exe: permission denied`. `install-daemon.sh` automatically installs a scoped profile at `/etc/apparmor.d/bomtree`; for manual or rootless installs, add it yourself:

```bash
BOMTREE_BIN="$(readlink -f "$(which bomtree)")"
sudo tee /etc/apparmor.d/bomtree >/dev/null <<EOF
abi <abi/4.0>,
include <tunables/global>

profile bomtree ${BOMTREE_BIN} flags=(unconfined) {
  userns,
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/bomtree
```

Alternatively, disable the restriction host-wide with `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.

### Uninstalling

```bash
# Rootless install (add --purge-store to also delete ~/.local/share/bomtree)
./install/uninstall.sh --user

# System daemon install (add --purge-store to also delete /bomtree)
sudo ./install/uninstall.sh --daemon
```

## Using a Bomtree Shell & Running Packages

### Ad-hoc Shell and One-Shot Run

```bash
# Launch an isolated shell with specific packages
bomtree shell bomtree#bash bomtree#python:3.13

# Pass -host-toolchain to layer the host /usr underneath (useful during dev/Stage-0)
bomtree shell --host-toolchain bomtree#bash bomtree#gcc

# Persist the shell closure as a GC root pin so `bomtree gc` keeps it
bomtree shell --pin my-dev bomtree#bash bomtree#python:3.13

# Layer personal CLI tools from ~/.config/bomtree/shell.bt
bomtree shell --with-user-tools

# Run a single command inside a package's isolated namespace
bomtree run bomtree#nginx -- nginx -V
```

Key flags on `shell` / `run`: `--store DIR` (defaults to `$BOMTREE_STORE`, `/bomtree` if present, else `~/.local/share/bomtree`), `--run-dir DIR`, `--socket PATH`, `--target ARCH`, `-f FILE`, `--host-toolchain`.

### Project Workspace (`bomtree.bt` + `bomtree.lock`)

Create a `bomtree.bt` in your project root:

```starlark
repos = {
    "bomtree": repo(
        url = "https://github.com/bomtree/bomtree.git",
        rev = "v2026.12@abc1234",
    ),
}

shell(
    name = "dev",
    packages = [
        "bomtree#bash",
        "bomtree#make",
        "bomtree#python:3.13",
    ],
    env = {
        "PROJECT_ENV": "dev",
    },
)
```

Optional top-level `override(target = ..., replacement = ...)` rules can also be declared.

```bash
# Pin bare tags in repos = {...} to <tag>@<7-char-sha>
bomtree pin -f bomtree.bt

# Resolve repos and write bomtree.lock
bomtree lock -f bomtree.bt -o bomtree.lock

# Enter the declared shell (defaults to ./bomtree.bt and -name dev)
bomtree shell
bomtree shell -name dev

# Inspect reverse dependencies, advisories, SBOMs, and garbage collection
bomtree why bomtree#openssl:3
bomtree audit
bomtree sbom --format spdx bomtree#nginx
bomtree gc --dry-run
```

## Building OCI / Docker Images (`bomtree oci`)

`bomtree oci` materializes the runtime-only closure (roots + transitive `runtime_deps`, `out` split by default) into a reproducible, self-contained OCI Image Layout with merged-`/usr` symlinks, factory `/etc`, and minimal `/etc` baselines:

```bash
# Ad-hoc: build and auto-load into local Docker/Podman (when -o is omitted)
bomtree oci --tag my-nginx:latest bomtree#nginx bomtree#ca-certificates

# Export a pure OCI Image Layout archive (no Docker daemon required)
bomtree oci -o my-nginx.tar --tag my-nginx:latest bomtree#nginx bomtree#ca-certificates

# Multi-arch OCI fat manifest (oci-archive or oci-dir)
bomtree oci -o my-nginx-multi.tar --target x86_64,aarch64 --tag my-nginx:latest bomtree#nginx

# Export with per-package cacheable layers, overlay files, and embedded SPDX SBOM
bomtree oci \
  -o my-nginx.tar \
  --layers package \
  --compression zstd \
  --overlay ./rootfs-overlay \
  --sbom spdx \
  --entrypoint /usr/sbin/nginx --entrypoint -g --entrypoint "daemon off;" \
  --expose 80/tcp \
  --tag my-nginx:latest \
  bomtree#nginx bomtree#ca-certificates
```

You can also declare images in `bomtree.bt` (locked by `bomtree lock` across all declared `targets` and audited by `bomtree audit`):

```starlark
image(
    name = "web",
    packages = ["bomtree#nginx", "bomtree#ca-certificates"],
    targets = ["x86_64", "aarch64"],
    tag = "my-web:latest",
    entrypoint = ["/usr/sbin/nginx", "-g", "daemon off;"],
    env = {"APP_ENV": "prod"},
    exposed_ports = ["80/tcp"],
    labels = {"org.example.service": "web"},
    overlay = "./rootfs-overlay",
)
```

Then run `bomtree oci -f bomtree.bt --name web`.

Key flags on `oci`: `--format oci-archive|docker-archive|oci-dir` (default `oci-archive`), `--compression gzip|zstd|none` (default `gzip`), `--layers single|package` (default `single`), `--outputs LIST` (default `out`), `--target ARCH[,ARCH...]`, `--overlay DIR`, `--load`, `--runtime BIN`, `--workdir`, `--user`, `--created`, `--sbom spdx|cyclonedx`, `--pin NAME`, `--json`.

## System / OS Management (`/etc/bomtree/system.bt`)

On a Bomtree Linux system (or against custom `--store` / `--etc` / `--var-lib` / `--boot` paths), declare the OS closure in `/etc/bomtree/system.bt` using `system(packages = [...], profile = "workstation", env = {...})`:

```bash
bomtree install bomtree#nginx              # Add package(s) to system.bt, lock & apply
bomtree remove nginx                       # Remove package(s) from system.bt, lock & apply
bomtree upgrade                            # Check for bomtree/bomtreed updates, lock & apply system.bt
bomtree self-update                        # Update bomtree (and bomtreed on Linux) from GitHub Releases
bomtree version                            # Print the installed bomtree version
bomtree apply                              # Build closure & activate a new generation
bomtree generations                        # List OS generations in /bomtree/generations
bomtree rollback --with-etc <gen-id>       # Roll back active generation (and /etc snapshot)
bomtree etc diff                           # Inspect local /etc edits & pending factory updates
bomtree etc merge --strategy 3way          # 3-way merge factory config updates into /etc
bomtree etc snapshots                      # List per-generation /etc snapshots
```

## Building & Running a Bomtree Linux VM Image (QEMU)

### Build a Bootable Image (Unprivileged — No `sudo` Required)

Host dependencies: `e2fsprogs` (`mkfs.ext4`), `dosfstools` (`mkfs.vfat`), `fdisk` (`sfdisk`), `mtools` (`mmd`, `mcopy`), `cpio`, `gzip`, `busybox-static` (or `--busybox-bin`), a readable Linux kernel (`vmlinuz`), and optionally `systemd-boot-efi` for UEFI boot.

```bash
./setup/build-vm-image.sh \
  --out ./dist/vm \
  --kernel /path/to/vmlinuz \
  --size-mb 256
```

Optional flags: `--bomtree-bin PATH`, `--busybox-bin PATH`, `--extra-kargs STR`.

This writes:

- `./dist/vm/bomtree-vm.img` — GPT disk image (64 MiB FAT32 ESP + ext4 `BOMTREE_ROOT`)
- `./dist/vm/vmlinuz` — kernel image for direct QEMU boot
- `./dist/vm/initrd.img` — Bomtree initramfs (mounts root + `composefs` image)

### Run the Image in QEMU

Requires `qemu-system-x86` (and `ovmf` for `--uefi`). Uses KVM automatically when `/dev/kvm` is writable, falling back to TCG.

```bash
# Direct kernel + initrd boot (interactive console)
./setup/run-qemu.sh ./dist/vm

# UEFI boot via OVMF + systemd-boot
./setup/run-qemu.sh --uefi ./dist/vm

# Automated composefs boot smoke test (exits 0 iff BOMTREE_SMOKE_PASS is printed)
./setup/run-qemu.sh --smoke-test ./dist/vm
./setup/run-qemu.sh --uefi --smoke-test ./dist/vm

# Custom resources and SSH forwarding
./setup/run-qemu.sh --memory 1024 --cpus 4 --ssh-port 2222 ./dist/vm
```

Additional flags: `--timeout SEC` (default `120` for `--smoke-test`), `--extra-kargs STR`.

### Install to Bare Metal / Disk

Partitions a target block device with GPT (`BOMTREE_ESP` + `BOMTREE_ROOT`), copies `/bomtree`, initializes merged-`/usr` symlinks and `/etc` from factory defaults, and installs `systemd-boot`:

```bash
# Preview actions without modifying the disk
./setup/install-os.sh --disk /dev/sdX --dry-run

# Perform the installation (WARNING: erases target disk)
sudo ./setup/install-os.sh --disk /dev/sdX --store /bomtree --esp-size-mb 512
```

Pass `--yes` to skip the interactive confirmation prompt.

## Self-Hosting Bootstrap (`Stage 0 → Stage 3`)

`bomtree bootstrap` drives a 4-stage from-scratch build (`stage0-host-seed` with host `/usr`, then `stage1-initial-native`, `stage2-self-hosted`, and `stage3-verify` with **zero host `/usr`**), asserts bit-identical `Stage 2 == Stage 3` output hashes, and signs verified realisations with hybrid post-quantum signatures (`ed25519+ml-dsa-65`):

```bash
# Print the bootstrap plan from bootstrap/stages.bt
bomtree bootstrap --arch x86_64

# Run the fast self-contained static C mini-toolchain verification
bomtree bootstrap --mini --store /tmp/bt-mini

# Generate a hybrid PQ keypair and run the full repository Stage 0 -> Stage 3 pass
bomtree keygen --out-priv builder.key --out-pub builder.pub
bomtree bootstrap --run \
  --repo file:///path/to/bomtree \
  --rev <commit-sha> \
  --stage 3 \
  --store /tmp/bt-store \
  --work-dir /tmp/bt-work \
  --sign-key builder.key
```

## License

Bomtree system tooling is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
