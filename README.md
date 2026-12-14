# Quartz

Quartz is an x86-64 Linux distribution and Rust platform for supervised, capability-enforced agent workloads. It pairs an Arch-based immutable `/usr` + GNOME desktop with three-tier privilege separation (**T0** `quartzd`/`quartz` CLI, **T1** `quartz-policy` signer, **T2** `quartz-t2-helper`), Btrfs snapshot rollback, and TUF-verified update tooling.

See the [canonical architecture](docs/architecture-v0.1.md), [Phase 0 decisions](docs/decisions.md), [threat model](docs/threat-model.md), and [invariant oracle map](docs/invariants-oracle-map.md).

## Architecture & Core Components

- **Privilege & Domain Runtime (`system/quartzd`, `system/linux-backend`, `system/privileged-helpers`):** Authenticates local peers (`SO_PEERCRED` + `pidfd`), enforces per-operation and commit-time capabilities, and isolates Domains via Linux namespaces, cgroups v2, seccomp, Landlock, and default-deny egress policies.
- **Unified CLI & Package Manager (`cli/quartz-cli` — `quartz` / `axon`):**
  - `quartz probe --json` — probes kernel isolation capabilities honestly (`INV-11`, `INV-22`).
  - `quartz domain ...` / `quartz run -- ...` — creates, inspects, snapshots, freezes, resumes, and tears down isolated Domains.
  - `quartz pkg ...` (`axon`) — installs/removes packages into isolated profiles backed by a content-addressed store with immutable generations and rollback.
  - `quartz system status | snapshot | update | rollback` — manages read-only Btrfs snapshots under `/.snapshots`, TUF-verified live updates with automatic pre-update snapshots and rollback on failure, and `quartz-boot-verify.service` boot health tracking.
- **Desktop & Security Center (`desktop/`):**
  - `quartz-security-center` — standalone dark-mode GTK4 app for Domains, isolation controls, audit/recovery, and live quarantine/snapshot/restore.
  - `quartz-controls@quartz.os` — GNOME Quick Settings integration (`Power Mode` + CPU governor/boost via `quartz-cpu-tune.sh`, `Night Light`, and `Tweaks`).
  - Custom Quartz GDM branding (`/usr/share/pixmaps/quartz-logo.svg`) and GDM-aligned user avatar (`/usr/share/pixmaps/quartz-avatar.png`).

## Screenshots

| Live GTK4 Installer | GDM Login |
| :---: | :---: |
| ![Quartz Live Installer](docs/screenshots/01-installer-welcome.png) | ![Quartz GDM Login](docs/screenshots/04-gdm-login.png) |
| **GNOME Quick Settings** | **Security Center — Domain Isolation** |
| ![GNOME Quick Settings](docs/screenshots/05-gnome-quick-settings.png) | ![Security Center Domains](docs/screenshots/07-security-center-quarantine.png) |

All screenshots:
1. [Live Installer — Welcome](docs/screenshots/01-installer-welcome.png)
2. [Live Installer — Appearance](docs/screenshots/02-installer-appearance.png)
3. [Live Installer — Interactive PTY Shell (`Shift+F10`)](docs/screenshots/03-installer-terminal.png)
4. [GDM Login](docs/screenshots/04-gdm-login.png)
5. [GNOME Quick Settings](docs/screenshots/05-gnome-quick-settings.png)
6. [Security Center — Overview](docs/screenshots/06-security-center-overview.png)
7. [Security Center — Domain Quarantine & Isolation](docs/screenshots/07-security-center-quarantine.png)
8. [Live Domain Snapshot, Quarantine & Restore](docs/screenshots/08-live-domain-snapshot-restore.png)

## Build the Rootless Hybrid ISO

Quartz uses a date-pinned Arch Linux base (`build/bootstrap/build-quartz-arch-root.sh`) and a pinned Linux 7.3.7 kernel (`~/.cache/quartz-iso-kernel/7.3.7-quartz`) with storage, VirtualBox VMSVGA, virtio, networking, Bluetooth, and Quartz runtime support built in.

On an x86-64 Linux host (no `sudo` required for ISO mastering once the rootfs is staged):

```bash
# 1. Stage Quartz binaries, services, desktop extension, and installer into a rootfs
bash build/images/build-rootfs.sh /path/to/rootfs

# 2. Build the hybrid UEFI/BIOS ISO rootlessly
bash build/images/build-hybrid-iso.sh \
  /path/to/rootfs \
  /path/to/output-iso \
  ~/.cache/quartz-iso-kernel/7.3.7-quartz
```

For cross-platform or guided bootstrap (Linux, macOS via `--ssh`, Windows via `--wsl`), use:

```bash
python3 build/bootstrap/quartz-bootstrap-iso.py --package-only \
  --root /path/to/rootfs --output /path/to/output-iso
```

Host ISO dependencies: `cage`, GTK 4, PyGObject (`python3-gi`, `gir1.2-gtk-4.0`), Mesa, `busybox-static`, `binutils`, `cpio`, `dosfstools`, `e2fsprogs`, `grub-common`, `grub-efi-amd64-bin`, `mtools`, `util-linux`, `xorriso`, and `zstd`.

### Live Installer & Storage

The ISO boots into a minimal `cage` Wayland session running the GTK4 installer (`build/installer/quartz-installer.py`) with dark/light theme switching and an integrated PTY shell (`Shift+F10`):

- **Offline & Online installs:** Summarizes included offline packages via `build/installer/offline-catalog.py`.
- **Filesystems & Recovery:** Supports Btrfs (`@`, `@home`, `@snapshots` layout) and ext4, plus `Quartz (Rollback — Last Known Good)` and `Quartz (Recovery — Multi-User)` GRUB boot entries.
- **Rust TUI Installer (`build/quartz-installer`):** Supports LUKS2 encrypted root (`/etc/crypttab`, `mkinitcpio` `encrypt` hook, and `cryptdevice=UUID=...:quartz_crypt` in `grub.cfg`).

## Verification & Tests

```bash
# Full Rust workspace + 19 §56/§57 invariant & acceptance tests
cargo test --workspace --locked

# Rust TUI installer unit tests (partitioning, fstab, GRUB/LUKS2)
cargo test --manifest-path build/quartz-installer/Cargo.toml --locked

# Host capability probe
cargo run -p quartz-cli -- probe --json
```
