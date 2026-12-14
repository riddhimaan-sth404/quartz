use crate::config::{
    BootMode, DiskInfo, DiskLabel, InstallConfig, PartitionInfo, PartitionScheme, RootFilesystem,
    generate_fstab_ext, generate_grub_cfg_with_luks, sfdisk_script_for_config,
};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

const MEDIA_DIR: &str = "/run/media";
const TARGET_DIR: &str = "/run/target";

#[derive(Debug)]
pub enum InstallEvent {
    Progress { step: usize, total: usize, label: String },
    DownloadProgress { label: String, percent: u16 },
    DownloadDone,
    Log(String),
    Finished(Result<(), String>),
}

fn format_size_human(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1}G", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{}M", bytes / MIB)
    } else {
        format!("{bytes}B")
    }
}

fn list_disks_from_sysfs(media_dev: &str, boot_parent: &str) -> Vec<DiskInfo> {
    let mut disks = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return disks;
    };
    for entry in entries.flatten() {
        let base = entry.file_name().to_string_lossy().into_owned();
        if base.starts_with("loop")
            || base.starts_with("ram")
            || base.starts_with("sr")
            || base.starts_with("zram")
            || base.starts_with("dm-")
            || base.starts_with("md")
        {
            continue;
        }
        let path = format!("/dev/{base}");
        if path == media_dev || (!boot_parent.is_empty() && base == boot_parent.trim()) {
            continue;
        }
        if !Path::new(&path).exists() {
            continue;
        }
        let sectors = fs::read_to_string(entry.path().join("size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let size_bytes = sectors.saturating_mul(512);
        if size_bytes == 0 {
            continue;
        }
        let model = fs::read_to_string(entry.path().join("device/model"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Virtual/Generic Disk".to_string());
        let has_signatures = run_capture("/sbin/wipefs", &["--noheadings", "--output", "TYPE", &path])
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        disks.push(DiskInfo {
            path,
            size_human: format_size_human(size_bytes),
            size_bytes,
            model,
            has_signatures,
        });
    }
    disks.sort_by(|a, b| a.path.cmp(&b.path));
    disks
}

pub fn list_disks() -> Vec<DiskInfo> {
    let media_dev = std::env::var("QUARTZ_MEDIA_DEVICE").unwrap_or_default();
    let lsblk_bin = if Path::new("/sbin/lsblk").exists() {
        "/sbin/lsblk"
    } else {
        "lsblk"
    };
    let boot_parent = if !media_dev.is_empty() {
        run_capture(lsblk_bin, &["-dnro", "PKNAME", &media_dev]).unwrap_or_default()
    } else {
        String::new()
    };

    let mut disks = Vec::new();
    if let Ok(output) = run_capture(lsblk_bin, &["-dpno", "NAME,TYPE,SIZE,MODEL"]) {
        for line in output.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 3 || parts[1] != "disk" {
                continue;
            }
            let path = parts[0].to_string();
            let base = Path::new(&path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if path == media_dev || (!boot_parent.is_empty() && base == boot_parent.trim()) {
                continue;
            }
            let size_human = parts[2].to_string();
            let model = if parts.len() > 3 {
                parts[3..].join(" ")
            } else {
                "Virtual/Generic Disk".to_string()
            };
            let size_bytes = run_capture("/sbin/blockdev", &["--getsize64", &path])
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let has_signatures = run_capture("/sbin/wipefs", &["--noheadings", "--output", "TYPE", &path])
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            disks.push(DiskInfo {
                path,
                size_human,
                size_bytes,
                model,
                has_signatures,
            });
        }
    }

    if disks.is_empty() {
        disks = list_disks_from_sysfs(&media_dev, &boot_parent);
    }
    disks
}

pub fn list_disk_partitions(disk: &str) -> Vec<PartitionInfo> {
    let mut parts = Vec::new();
    let Ok(out) = run_capture("lsblk", &["-rpn", "-o", "NAME,SIZE,FSTYPE,PARTLABEL,TYPE", disk]) else {
        return parts;
    };
    for line in out.lines() {
        let cols: Vec<&str> = line.split(' ').collect();
        if cols.len() < 5 || cols[4] != "part" {
            continue;
        }
        let path = cols[0].to_string();
        let size_human = cols[1].to_string();
        let fstype = if cols[2].is_empty() { "unformatted".to_string() } else { cols[2].to_string() };
        let label = cols[3].to_string();
        let size_bytes = run_capture("/sbin/blockdev", &["--getsize64", &path])
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        parts.push(PartitionInfo {
            path,
            size_human,
            size_bytes,
            fstype,
            label,
        });
    }
    parts
}

pub fn read_mem_total_mib() -> Option<u64> {
    let content = fs::read_to_string("/proc/meminfo").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

pub fn read_cpu_count() -> usize {
    fs::read_to_string("/proc/cpuinfo")
        .map(|s| s.lines().filter(|l| l.starts_with("processor")).count())
        .unwrap_or(1)
        .max(1)
}

pub fn spawn_install(config: InstallConfig, tx: Sender<InstallEvent>) {
    thread::spawn(move || {
        let result = execute_install(&config, &tx);
        let _ = tx.send(InstallEvent::Finished(result));
    });
}

fn execute_install(config: &InstallConfig, tx: &Sender<InstallEvent>) -> Result<(), String> {
    let _ = fs::write("/proc/sys/kernel/printk", "0\n");

    let disk = config
        .selected_disk
        .as_ref()
        .ok_or_else(|| "No disk selected".to_string())?;
    let total = 8;

    let step = |idx: usize, msg: &str| {
        let _ = tx.send(InstallEvent::Progress {
            step: idx,
            total,
            label: msg.to_string(),
        });
        let _ = tx.send(InstallEvent::Log(format!("[{idx}/{total}] {msg}")));
    };

    step(1, "Verifying installation payload checksums...");
    run_in_dir(MEDIA_DIR, "sha256sum", &["-c", "/payload.sha256"], tx)?;

    step(2, &format!("Validating target disk {}...", disk.path));
    validate_target_disk(&disk.path)?;

    let (esp_part, swap_part, root_part, home_part, fmt_esp, fmt_root, fmt_home) =
        match config.disk_scheme {
            PartitionScheme::Auto => {
                step(3, "Partitioning target disk...");
                if config.wipe_signatures {
                    let _ = run_cmd("/sbin/wipefs", &["--all", "--force", &disk.path], tx);
                }
                let script = sfdisk_script_for_config(config);
                run_with_stdin("/sbin/sfdisk", &["--lock=yes", &disk.path], &script)?;
                let _ = run_cmd("/sbin/blockdev", &["--rereadpt", &disk.path], tx);

                let mut idx = 1u32;
                let esp = match (config.boot_mode, config.disk_label) {
                    (BootMode::Uefi, _) => {
                        let p = find_partition(&disk.path, idx)?;
                        idx += 1;
                        Some(p)
                    }
                    (BootMode::Bios, DiskLabel::Gpt) => {
                        idx += 1;
                        None
                    }
                    (BootMode::Bios, DiskLabel::Dos) => None,
                };
                let swap = if config.swap_part_mib > 0 {
                    let p = find_partition(&disk.path, idx)?;
                    idx += 1;
                    Some(p)
                } else {
                    None
                };
                let root = find_partition(&disk.path, idx)?;
                idx += 1;
                let home = if config.separate_home {
                    Some(find_partition(&disk.path, idx)?)
                } else {
                    None
                };
                (esp, swap, root, home, true, true, true)
            }
            PartitionScheme::Manual => {
                step(3, "Validating manual partition layout...");
                (
                    config.manual_parts.esp_part.clone(),
                    config.manual_parts.swap_part.clone(),
                    config.manual_parts.root_part.clone(),
                    config.manual_parts.home_part.clone(),
                    config.manual_parts.format_esp,
                    config.manual_parts.format_root,
                    config.manual_parts.format_home,
                )
            }
        };

    step(4, "Formatting filesystems...");
    if fmt_esp && let Some(ref esp) = esp_part {
        run_cmd("/sbin/mkfs.fat", &["-F", "32", esp], tx)?;
    }
    if let Some(ref swap) = swap_part {
        run_cmd("/sbin/mkswap", &[swap], tx)?;
    }
    let raw_root_part = root_part.clone();
    let mut root_part = root_part;
    let mut luks_uuid: Option<String> = None;
    if fmt_root && config.encrypt_root_luks {
        if !Path::new("/sbin/cryptsetup").exists() {
            return Err("LUKS encryption requested, but /sbin/cryptsetup is not present in initramfs".to_string());
        }
        if config.luks_passphrase.is_empty() {
            return Err("LUKS encryption requested with an empty passphrase".to_string());
        }
        run_with_stdin(
            "/sbin/cryptsetup",
            &["luksFormat", "--type", "luks2", "--batch-mode", &raw_root_part, "-"],
            &config.luks_passphrase,
        )?;
        luks_uuid = Some(blkid_field(&raw_root_part, "UUID")?);
        run_with_stdin(
            "/sbin/cryptsetup",
            &["open", &raw_root_part, "quartz_crypt", "-"],
            &config.luks_passphrase,
        )?;
        root_part = "/dev/mapper/quartz_crypt".to_string();
    }
    if fmt_root {
        format_linux_fs(config.root_fs, &root_part, "QUARTZROOT", tx)?;
    }
    if fmt_home && let Some(ref home) = home_part {
        format_linux_fs(config.root_fs, home, "QUARTZHOME", tx)?;
    }

    let result = (|| -> Result<(), String> {
        if config.root_fs == RootFilesystem::Btrfs && config.enable_timeshift_layout {
            let _ = tx.send(InstallEvent::Log(
                "Creating Btrfs Timeshift subvolumes (@, @home, @snapshots)...".to_string(),
            ));
            run_cmd("mount", &["-t", "btrfs", &root_part, TARGET_DIR], tx)?;
            for subvol in ["@", "@home", "@snapshots"] {
                run_cmd(
                    "/sbin/btrfs",
                    &["subvolume", "create", &format!("{TARGET_DIR}/{subvol}")],
                    tx,
                )?;
            }
            run_cmd("umount", &[TARGET_DIR], tx)?;
            run_cmd(
                "mount",
                &["-t", "btrfs", "-o", "subvol=@,compress=zstd:3", &root_part, TARGET_DIR],
                tx,
            )?;
            fs::create_dir_all(format!("{TARGET_DIR}/home")).map_err(|e| e.to_string())?;
            fs::create_dir_all(format!("{TARGET_DIR}/.snapshots")).map_err(|e| e.to_string())?;
            if home_part.is_none() {
                run_cmd(
                    "mount",
                    &[
                        "-t",
                        "btrfs",
                        "-o",
                        "subvol=@home,compress=zstd:3",
                        &root_part,
                        &format!("{TARGET_DIR}/home"),
                    ],
                    tx,
                )?;
            }
            run_cmd(
                "mount",
                &[
                    "-t",
                    "btrfs",
                    "-o",
                    "subvol=@snapshots,compress=zstd:3",
                    &root_part,
                    &format!("{TARGET_DIR}/.snapshots"),
                ],
                tx,
            )?;
        } else {
            run_cmd("mount", &["-t", config.root_fs.short(), &root_part, TARGET_DIR], tx)?;
        }
        if let Some(ref home) = home_part {
            fs::create_dir_all(format!("{TARGET_DIR}/home")).map_err(|e| e.to_string())?;
            run_cmd(
                "mount",
                &["-t", config.root_fs.short(), home, &format!("{TARGET_DIR}/home")],
                tx,
            )?;
        }

        step(5, "Extracting Quartz base rootfs (quartz.tar.zst)...");
        run_cmd(
            "/sbin/tar",
            &[
                "--zstd",
                "--numeric-owner",
                "--xattrs",
                "--xattrs-include=*",
                "--acls",
                "-xpf",
                "/run/media/quartz.tar.zst",
                "-C",
                TARGET_DIR,
            ],
            tx,
        )?;
        for suid_bin in [
            "/usr/bin/sudo",
            "/usr/bin/su",
            "/usr/bin/pkexec",
            "/usr/bin/passwd",
            "/usr/bin/chsh",
            "/usr/bin/chfn",
            "/usr/bin/newgrp",
            "/usr/bin/gpasswd",
            "/usr/bin/mount",
            "/usr/bin/umount",
            "/usr/lib/polkit-1/polkit-agent-helper-1",
        ] {
            let p = format!("{TARGET_DIR}{suid_bin}");
            if Path::new(&p).exists() {
                let _ = Command::new("/sbin/chown").args(["0:0", &p]).status();
                let _ = Command::new("/sbin/chmod").args(["4755", &p]).status();
            }
        }
        let _ = Command::new("/sbin/chown")
            .args(["-R", "0:0", &format!("{TARGET_DIR}/etc/sudoers"), &format!("{TARGET_DIR}/etc/sudoers.d"), &format!("{TARGET_DIR}/usr/lib/sudo")])
            .status();

        step(6, "Configuring system, hardening, Timeshift, and desktop...");
        configure_system(
            config,
            esp_part.as_deref(),
            &root_part,
            luks_uuid.as_deref(),
            home_part.as_deref(),
            swap_part.as_deref(),
            tx,
        )?;

        deploy_desktop_and_phase2(tx)?;

        step(7, "Installing kernel and GRUB bootloader...");
        install_bootloader(config, &disk.path, esp_part.as_deref(), &root_part, luks_uuid.as_deref(), tx)?;

        step(8, "Syncing disks and unmounting...");
        let _ = Command::new("sync").status();
        Ok(())
    })();

    cleanup_mounts();
    result
}

fn format_linux_fs(
    fs_type: RootFilesystem,
    dev: &str,
    label: &str,
    tx: &Sender<InstallEvent>,
) -> Result<(), String> {
    match fs_type {
        RootFilesystem::Btrfs => run_cmd("/sbin/mkfs.btrfs", &["-f", "-L", label, dev], tx),
        RootFilesystem::Ext4 => run_cmd("/sbin/mke2fs", &["-q", "-t", "ext4", "-L", label, dev], tx),
        RootFilesystem::Xfs => run_cmd("/sbin/mkfs.xfs", &["-f", "-L", label, dev], tx),
    }
}

fn deploy_desktop_and_phase2(tx: &Sender<InstallEvent>) -> Result<(), String> {
    let sysctl_dir = format!("{TARGET_DIR}/etc/sysctl.d");
    fs::create_dir_all(&sysctl_dir).map_err(|e| e.to_string())?;
    let hardening = "kernel.kptr_restrict = 2\n\
                     kernel.dmesg_restrict = 1\n\
                     kernel.unprivileged_bpf_disabled = 1\n\
                     kernel.yama.ptrace_scope = 2\n\
                     fs.protected_hardlinks = 1\n\
                     fs.protected_symlinks = 1\n\
                     net.ipv4.conf.all.rp_filter = 1\n\
                     net.ipv4.conf.default.rp_filter = 1\n";
    fs::write(format!("{sysctl_dir}/99-quartz-hardening.conf"), hardening)
        .map_err(|e| e.to_string())?;

    if !Path::new(&format!("{MEDIA_DIR}/setup/netinstall")).exists() {
        return Ok(());
    }
    let alpm_archive = format!("{MEDIA_DIR}/setup/alpm-bootstrap.tar.zst");
    if Path::new(&alpm_archive).exists() {
        let _ = tx.send(InstallEvent::Log(
            "Installing ALPM bootstrap runtime for GNOME & Phase 2 GTK4 profiles...".to_string(),
        ));
        run_cmd(
            "/sbin/tar",
            &["--zstd", "-xpf", &alpm_archive, "-C", TARGET_DIR],
            tx,
        )?;
        let _ = run_cmd("/sbin/chroot", &[TARGET_DIR, "/sbin/ldconfig"], tx);
    }
    if Path::new("/etc/resolv.conf").exists() {
        let _ = fs::copy("/etc/resolv.conf", format!("{TARGET_DIR}/etc/resolv.conf"));
    }
    let pkg_list_path = format!("{MEDIA_DIR}/setup/desktop-packages.txt");
    let Ok(pkg_list) = fs::read_to_string(&pkg_list_path) else {
        return Ok(());
    };
    let _ = tx.send(InstallEvent::Log(
        "Streaming graphical desktop (GNOME + Wayland + GDM + GTK4) into disk...".to_string(),
    ));

    run_cmd(
        "/sbin/chroot",
        &[TARGET_DIR, "/usr/bin/quartz", "pkg", "sync"],
        tx,
    )?;
    let pkg_lines: Vec<String> = pkg_list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    let total_pkgs = pkg_lines.len();
    for (idx, pkg) in pkg_lines.iter().enumerate() {
        let _ = tx.send(InstallEvent::DownloadProgress {
            label: format!("Resolving {pkg} ({}/{total_pkgs})...", idx + 1),
            percent: 0,
        });
        run_cmd_streaming_with_env(
            "/sbin/chroot",
            &[
                TARGET_DIR,
                "/usr/bin/quartz",
                "pkg",
                "install",
                pkg,
                "--profile",
                "desktop",
            ],
            &[("QUARTZ_PROGRESS", "1")],
            tx,
        )?;
    }
    let _ = tx.send(InstallEvent::DownloadDone);

    let _ = tx.send(InstallEvent::Log(
        "Finalizing GNOME Display Manager (GDM) schemas & caches...".to_string(),
    ));
    let prep_script = r#"
set -e
prof=/var/lib/quartz/store/profiles/desktop/overlay
schemas=/usr/share/glib-2.0/schemas
if [ -d "$prof/usr" ]; then
    install -m644 /usr/lib/os-release "$prof/usr/lib/os-release" 2>/dev/null || true
    mkdir -p "$prof$schemas" "$prof/etc/gdm" /etc/systemd/system/user@.service.d
    printf "[org.gnome.login-screen]\nlogo=''\n\n[org.gnome.mutter]\noverlay-key=''\n\n[org.gnome.desktop.interface]\nenable-hot-corners=false\ncolor-scheme='prefer-dark'\n\n[org.gnome.desktop.wm.preferences]\nbutton-layout=':minimize,maximize,close'\n\n[org.gnome.shell.keybindings]\ntoggle-overview=@as []\ntoggle-application-view=@as []\n" > "$prof$schemas/99_quartz.gschema.override"
    printf "[daemon]\nWaylandEnable=true\n" > "$prof/etc/gdm/custom.conf"
    printf "[Service]\nEnvironment=XDG_RUNTIME_DIR=/run/user/%%i\n" > /etc/systemd/system/user@.service.d/50-quartz-runtime-dir.conf
    ln -sfn /usr/lib/systemd/system/graphical.target /etc/systemd/system/default.target
    ln -sfn /usr/lib/systemd/system/gdm.service /etc/systemd/system/display-manager.service
    mount -t overlay overlay -o "lowerdir=$prof/usr:/usr" /usr
    /usr/bin/glib-compile-schemas --strict --targetdir="$prof$schemas" "$schemas"
    XDG_DATA_DIRS="$prof/usr/share:/usr/share" /usr/bin/update-mime-database -n "$prof/usr/share/mime" 2>/dev/null || true
    /usr/bin/update-desktop-database "$prof/usr/share/applications" 2>/dev/null || true
    for theme in "$prof"/usr/share/icons/*; do
        if [ -f "$theme/index.theme" ]; then /usr/bin/gtk-update-icon-cache -f "$theme" 2>/dev/null || true; fi
    done
    if [ -d "$prof/usr/lib/gio/modules" ]; then /usr/bin/gio-querymodules "$prof/usr/lib/gio/modules" 2>/dev/null || true; fi
    /usr/bin/systemd-sysusers 2>/dev/null || true
    umount -l /usr || true
fi
"#;
    run_cmd(
        "/sbin/chroot",
        &[TARGET_DIR, "/bin/sh", "-c", prep_script],
        tx,
    )?;
    Ok(())
}

fn validate_target_disk(disk: &str) -> Result<(), String> {
    let min_bytes: u64 = fs::read_to_string(format!("{MEDIA_DIR}/setup/minimum-disk-bytes"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(8_589_934_592)
        .max(8_589_934_592);

    let size_bytes: u64 = run_capture("/sbin/blockdev", &["--getsize64", disk])?
        .trim()
        .parse()
        .map_err(|_| "Could not read disk size".to_string())?;
    if size_bytes < min_bytes {
        return Err(format!(
            "Disk {disk} is too small ({size_bytes} bytes; need at least {min_bytes} bytes)."
        ));
    }

    let mounts = run_capture("lsblk", &["-dnro", "MOUNTPOINTS", disk])?;
    if !mounts.trim().is_empty() {
        return Err(format!("Disk {disk} has active mountpoints."));
    }
    Ok(())
}

fn find_partition(disk: &str, part_num: u32) -> Result<String, String> {
    let sep = if disk.ends_with(|c: char| c.is_ascii_digit()) {
        "p"
    } else {
        ""
    };
    let direct = format!("{disk}{sep}{part_num}");
    for _ in 0..15 {
        if Path::new(&direct).exists() {
            return Ok(direct);
        }
        if let Ok(out) = run_capture("lsblk", &["-rpn", "-o", "NAME,PARTN", disk]) {
            for line in out.lines() {
                let mut cols = line.split_whitespace();
                if let (Some(name), Some(num)) = (cols.next(), cols.next())
                    && num == part_num.to_string()
                    && Path::new(name).exists()
                {
                    return Ok(name.to_string());
                }
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    Err(format!("Timed out waiting for partition {part_num} on {disk}"))
}

fn configure_system(
    config: &InstallConfig,
    esp_part: Option<&str>,
    root_part: &str,
    luks_uuid: Option<&str>,
    home_part: Option<&str>,
    swap_part: Option<&str>,
    tx: &Sender<InstallEvent>,
) -> Result<(), String> {
    for dir in ["boot/efi", "dev", "proc", "sys", "etc/systemd/system", "etc/systemd/network"] {
        fs::create_dir_all(format!("{TARGET_DIR}/{dir}")).map_err(|e| e.to_string())?;
    }

    if let Some(lu) = luks_uuid {
        fs::write(
            format!("{TARGET_DIR}/etc/crypttab"),
            format!("quartz_crypt UUID={lu} none luks,discard\n"),
        )
        .map_err(|e| e.to_string())?;
        let mkinitcpio_conf = format!("{TARGET_DIR}/etc/mkinitcpio.conf");
        if Path::new(&mkinitcpio_conf).exists() {
            let content = fs::read_to_string(&mkinitcpio_conf).map_err(|e| e.to_string())?;
            if !content.contains(" encrypt") && content.contains("filesystems") {
                let updated = content.replace("filesystems", "encrypt filesystems");
                fs::write(&mkinitcpio_conf, updated).map_err(|e| e.to_string())?;
            }
            if Path::new(&format!("{TARGET_DIR}/usr/bin/mkinitcpio")).exists() {
                let _ = run_cmd("/sbin/chroot", &[TARGET_DIR, "/usr/bin/mkinitcpio", "-P"], tx);
            }
        }
    }

    if config.boot_mode == BootMode::Uefi
        && let Some(esp) = esp_part
    {
        run_cmd("mount", &["-t", "vfat", esp, &format!("{TARGET_DIR}/boot/efi")], tx)?;
    }
    run_cmd("mount", &["-t", "devtmpfs", "devtmpfs", &format!("{TARGET_DIR}/dev")], tx)?;
    run_cmd("mount", &["-t", "proc", "proc", &format!("{TARGET_DIR}/proc")], tx)?;
    run_cmd("mount", &["-t", "sysfs", "sysfs", &format!("{TARGET_DIR}/sys")], tx)?;

    run_cmd(
        "/sbin/chroot",
        &[
            TARGET_DIR,
            "/usr/sbin/useradd",
            "--create-home",
            "--shell",
            &config.user_shell,
            &config.username,
        ],
        tx,
    )?;

    if config.sudo_wheel {
        let group_file = fs::read_to_string(format!("{TARGET_DIR}/etc/group")).unwrap_or_default();
        if group_file.lines().any(|l| l.starts_with("wheel:")) {
            let _ = run_cmd(
                "/sbin/chroot",
                &[TARGET_DIR, "/usr/sbin/usermod", "-aG", "wheel", &config.username],
                tx,
            );
            let sudoers_d = format!("{TARGET_DIR}/etc/sudoers.d");
            fs::create_dir_all(&sudoers_d).map_err(|e| e.to_string())?;
            let wheel_rule = format!("{sudoers_d}/10-quartz-wheel");
            fs::write(&wheel_rule, "%wheel ALL=(ALL:ALL) ALL\n").map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&wheel_rule, fs::Permissions::from_mode(0o440));
            }
        }
    }

    let chpasswd_input = format!(
        "{}:{}\nroot:{}\n",
        config.username, config.user_password, config.effective_root_password()
    );
    run_with_stdin("/sbin/chroot", &[TARGET_DIR, "/usr/sbin/chpasswd"], &chpasswd_input)?;

    let mut has_swapfile = false;
    if config.swap_mib > 0 {
        let swap_target = format!("{TARGET_DIR}/swapfile");
        let count_arg = format!("count={}", config.swap_mib);
        run_cmd(
            "dd",
            &["if=/dev/zero", &format!("of={swap_target}"), "bs=1M", &count_arg, "status=none"],
            tx,
        )?;
        let _ = run_cmd("/sbin/chroot", &[TARGET_DIR, "/bin/chmod", "600", "/swapfile"], tx);
        if run_cmd("/sbin/chroot", &[TARGET_DIR, "/sbin/mkswap", "/swapfile"], tx).is_ok() {
            has_swapfile = true;
        }
    }

    let root_uuid = blkid_field(root_part, "UUID")?;
    let esp_uuid = match esp_part {
        Some(esp) => Some(blkid_field(esp, "UUID")?),
        None => None,
    };
    let home_uuid = match home_part {
        Some(home) => Some(blkid_field(home, "UUID")?),
        None => None,
    };
    let swap_uuid = match swap_part {
        Some(swap) => Some(blkid_field(swap, "UUID")?),
        None => None,
    };
    let fstab = generate_fstab_ext(
        &root_uuid,
        config.root_fs,
        config.enable_timeshift_layout,
        esp_uuid.as_deref(),
        home_uuid.as_deref(),
        swap_uuid.as_deref(),
        has_swapfile,
        &config.mount_options,
    );
    fs::write(format!("{TARGET_DIR}/etc/fstab"), fstab).map_err(|e| e.to_string())?;
    if config.root_fs == RootFilesystem::Btrfs && config.enable_timeshift_layout {
        let ts_dir = format!("{TARGET_DIR}/etc/timeshift");
        fs::create_dir_all(&ts_dir).map_err(|e| e.to_string())?;
        let ts_cfg = format!(
            "{{\n  \"backup_device_uuid\" : \"{root_uuid}\",\n  \"parent_device_uuid\" : \"\",\n  \"do_first_run\" : \"false\",\n  \"btrfs_mode\" : \"true\",\n  \"include_btrfs_home_for_backup\" : \"true\",\n  \"include_btrfs_home_for_restore\" : \"true\",\n  \"stop_cron_emails\" : \"true\",\n  \"schedule_monthly\" : \"false\",\n  \"schedule_weekly\" : \"false\",\n  \"schedule_daily\" : \"true\",\n  \"schedule_hourly\" : \"false\",\n  \"schedule_boot\" : \"true\",\n  \"count_monthly\" : \"2\",\n  \"count_weekly\" : \"3\",\n  \"count_daily\" : \"5\",\n  \"count_hourly\" : \"6\",\n  \"count_boot\" : \"3\",\n  \"snapshot_size\" : \"0\",\n  \"snapshot_count\" : \"0\",\n  \"date_format\" : \"%Y-%m-%d %H:%M:%S\",\n  \"exclude\" : [],\n  \"exclude-apps\" : []\n}}\n"
        );
        fs::write(format!("{ts_dir}/timeshift.json"), ts_cfg).map_err(|e| e.to_string())?;
    }
    fs::write(format!("{TARGET_DIR}/etc/hostname"), format!("{}\n", config.hostname))
        .map_err(|e| e.to_string())?;
    fs::write(format!("{TARGET_DIR}/etc/locale.conf"), format!("LANG={}\n", config.locale))
        .map_err(|e| e.to_string())?;
    fs::write(format!("{TARGET_DIR}/etc/vconsole.conf"), format!("KEYMAP={}\n", config.keymap))
        .map_err(|e| e.to_string())?;
    fs::write(format!("{TARGET_DIR}/etc/machine-id"), "").map_err(|e| e.to_string())?;

    if config.network_dhcp {
        let net_cfg = "[Match]\nName=en* eth*\n\n[Network]\nDHCP=yes\n";
        fs::write(format!("{TARGET_DIR}/etc/systemd/network/20-wired.network"), net_cfg)
            .map_err(|e| e.to_string())?;
        let wants = format!("{TARGET_DIR}/etc/systemd/system/multi-user.target.wants");
        let _ = fs::create_dir_all(&wants);
        let _ = std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/systemd-networkd.service",
            format!("{wants}/systemd-networkd.service"),
        );
    }

    if !config.enable_quartzd {
        let _ = fs::remove_file(format!(
            "{TARGET_DIR}/etc/systemd/system/multi-user.target.wants/quartzd.service"
        ));
    }

    let tz_path = format!("/usr/share/zoneinfo/{}", config.timezone);
    if Path::new(&format!("{TARGET_DIR}{tz_path}")).exists() {
        let _ = fs::remove_file(format!("{TARGET_DIR}/etc/localtime"));
        let _ = std::os::unix::fs::symlink(&tz_path, format!("{TARGET_DIR}/etc/localtime"));
    }

    Ok(())
}

fn install_bootloader(
    config: &InstallConfig,
    disk: &str,
    esp_part: Option<&str>,
    root_part: &str,
    luks_uuid: Option<&str>,
    tx: &Sender<InstallEvent>,
) -> Result<(), String> {
    let kernel_name = fs::read_to_string(format!("{MEDIA_DIR}/boot/kernel-name"))
        .map_err(|e| e.to_string())?
        .trim()
        .to_string();
    let cfg_suffix = kernel_name.strip_prefix("vmlinuz-").unwrap_or(&kernel_name);

    fs::copy(
        format!("{MEDIA_DIR}/boot/vmlinuz"),
        format!("{TARGET_DIR}/boot/{kernel_name}"),
    )
    .map_err(|e| e.to_string())?;
    fs::copy(
        format!("{MEDIA_DIR}/boot/kernel-config"),
        format!("{TARGET_DIR}/boot/config-{cfg_suffix}"),
    )
    .map_err(|e| e.to_string())?;

    let root_uuid = blkid_field(root_part, "UUID")?;
    let root_partuuid = if luks_uuid.is_some() {
        String::new()
    } else {
        blkid_field(root_part, "PARTUUID")?
    };
    let btrfs_subvol = if config.root_fs == RootFilesystem::Btrfs && config.enable_timeshift_layout {
        Some("@")
    } else {
        None
    };
    let initrd_name = ["initramfs-linux.img", "initramfs-quartz.img"]
        .into_iter()
        .find(|name| Path::new(&format!("{TARGET_DIR}/boot/{name}")).exists());
    let grub_cfg = generate_grub_cfg_with_luks(
        &root_uuid,
        &root_partuuid,
        &kernel_name,
        config.quiet_boot,
        btrfs_subvol,
        luks_uuid,
        initrd_name,
    );

    match config.boot_mode {
        BootMode::Uefi => {
            for (rel_dir, efi_name) in [("EFI/BOOT", "BOOTX64.EFI"), ("EFI/QUARTZ", "grubx64.efi")] {
                let efi_dir = format!("{TARGET_DIR}/boot/efi/{rel_dir}");
                fs::create_dir_all(&efi_dir).map_err(|e| e.to_string())?;
                fs::copy(
                    format!("{MEDIA_DIR}/boot/installed.efi"),
                    format!("{efi_dir}/{efi_name}"),
                )
                .map_err(|e| e.to_string())?;
                fs::write(format!("{efi_dir}/grub.cfg"), &grub_cfg).map_err(|e| e.to_string())?;
            }
            if config.set_uefi_boot_first
                && let Some(esp) = esp_part
                && let Err(err) = register_uefi_boot_entry(esp, "\\EFI\\QUARTZ\\grubx64.efi", "Quartz", tx)
            {
                let _ = tx.send(InstallEvent::Log(format!(
                    "UEFI NVRAM boot priority update skipped ({err}); fallback \\EFI\\BOOT\\BOOTX64.EFI remains active."
                )));
            }
        }
        BootMode::Bios => {
            run_cmd(
                "/sbin/chroot",
                &[
                    TARGET_DIR,
                    "/usr/sbin/grub-install",
                    "--target=i386-pc",
                    "--recheck",
                    disk,
                ],
                tx,
            )?;
            let grub_dir = format!("{TARGET_DIR}/boot/grub");
            fs::create_dir_all(&grub_dir).map_err(|e| e.to_string())?;
            fs::write(format!("{grub_dir}/grub.cfg"), grub_cfg).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn blkid_field(dev: &str, tag: &str) -> Result<String, String> {
    let val = run_capture("/sbin/blkid", &["-c", "/dev/null", "-s", tag, "-o", "value", dev])?;
    let trimmed = val.trim().to_string();
    if trimmed.is_empty() {
        Err(format!("Missing {tag} on {dev}"))
    } else {
        Ok(trimmed)
    }
}

fn cleanup_mounts() {
    for sub in ["sys", "dev", "proc", "boot/efi", "home", ".snapshots", ""] {
        let mp = if sub.is_empty() {
            TARGET_DIR.to_string()
        } else {
            format!("{TARGET_DIR}/{sub}")
        };
        if Command::new("/sbin/mountpoint")
            .args(["-q", &mp])
            .status()
            .is_ok_and(|s| s.success())
        {
            let _ = Command::new("umount").arg(&mp).status();
        }
    }
    if Path::new("/dev/mapper/quartz_crypt").exists() && Path::new("/sbin/cryptsetup").exists() {
        let _ = Command::new("/sbin/cryptsetup").args(["close", "quartz_crypt"]).status();
    }
}

fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{prog} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn parse_quartz_dl_line(line: &str) -> Option<(String, u16)> {
    let rest = line.trim().strip_prefix("QUARTZ_DL ")?;
    let mut parts = rest.split_whitespace();
    let ratio = parts.next()?;
    let name = parts.next()?;
    let version = parts.next()?;
    let pkg_pct: u16 = parts.next()?.parse().ok()?;
    let (idx_s, total_s) = ratio.split_once('/')?;
    let idx: usize = idx_s.parse().ok()?;
    let total: usize = total_s.parse().ok()?;
    let total = total.max(1);
    let idx_clamped = idx.clamp(1, total);
    let overall = (((idx_clamped - 1) * 100 + pkg_pct.min(100) as usize) / total).min(100) as u16;
    let label = format!("Downloading {name} {version} ({idx_clamped}/{total}) - {pkg_pct}%");
    Some((label, overall))
}

fn run_cmd_streaming_with_env(
    prog: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    tx: &Sender<InstallEvent>,
) -> Result<(), String> {
    let mut cmd = Command::new(prog);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| format!("{prog}: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let tx_out = tx.clone();
    let out_handle = thread::spawn(move || {
        if let Some(out) = stdout {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if !line.trim().is_empty() {
                    let _ = tx_out.send(InstallEvent::Log(line));
                }
            }
        }
    });
    let mut err_lines = Vec::new();
    if let Some(err) = stderr {
        for line in BufReader::new(err).lines().map_while(Result::ok) {
            if let Some((label, percent)) = parse_quartz_dl_line(&line) {
                let _ = tx.send(InstallEvent::DownloadProgress { label, percent });
            } else if !line.trim().is_empty() {
                err_lines.push(line);
            }
        }
    }
    let _ = out_handle.join();
    let status = child.wait().map_err(|e| format!("{prog}: {e}"))?;
    if !status.success() {
        return Err(format!("{prog} failed: {}", err_lines.join(" | ")));
    }
    Ok(())
}

fn run_cmd(prog: &str, args: &[&str], tx: &Sender<InstallEvent>) -> Result<(), String> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if !line.trim().is_empty() {
            let _ = tx.send(InstallEvent::Log(line.to_string()));
        }
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{prog} failed: {}", err.trim()));
    }
    Ok(())
}

fn run_in_dir(dir: &str, prog: &str, args: &[&str], tx: &Sender<InstallEvent>) -> Result<(), String> {
    let out = Command::new(prog)
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if !line.trim().is_empty() {
            let _ = tx.send(InstallEvent::Log(line.to_string()));
        }
    }
    if !out.status.success() {
        return Err(format!(
            "{prog} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn run_with_stdin(prog: &str, args: &[&str], input: &str) -> Result<(), String> {
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "{prog} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

const EFI_GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const EFIVARS_DIR: &str = "/sys/firmware/efi/efivars";
const EFIVAR_ATTRS: [u8; 4] = [0x07, 0x00, 0x00, 0x00]; // NV | BS | RT

fn encode_utf16le_nul(s: &str) -> Vec<u8> {
    let mut out: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn parse_uefi_guid(guid: &str) -> Result<[u8; 16], String> {
    let parts: Vec<&str> = guid.trim().split('-').collect();
    if parts.len() != 5 {
        return Err(format!("Invalid GUID format: {guid}"));
    }
    let d1 = u32::from_str_radix(parts[0], 16).map_err(|e| e.to_string())?;
    let d2 = u16::from_str_radix(parts[1], 16).map_err(|e| e.to_string())?;
    let d3 = u16::from_str_radix(parts[2], 16).map_err(|e| e.to_string())?;
    let d4_hi = u16::from_str_radix(parts[3], 16).map_err(|e| e.to_string())?;
    let d4_lo = u64::from_str_radix(parts[4], 16).map_err(|e| e.to_string())?;
    if parts[4].len() != 12 {
        return Err(format!("Invalid GUID node length: {guid}"));
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
    out[10..16].copy_from_slice(&d4_lo.to_be_bytes()[2..8]);
    Ok(out)
}

fn build_efi_load_option(
    description: &str,
    part_num: u32,
    part_start: u64,
    part_size: u64,
    part_guid: &[u8; 16],
    efi_path: &str,
) -> Vec<u8> {
    let desc_bytes = encode_utf16le_nul(description);
    let path_bytes = encode_utf16le_nul(efi_path);

    let mut dp = Vec::with_capacity(42 + 4 + path_bytes.len() + 4);
    // 1. Media Device Path: Hard Drive (Type 0x04, SubType 0x01, Length 42)
    dp.extend_from_slice(&[0x04, 0x01]);
    dp.extend_from_slice(&42u16.to_le_bytes());
    dp.extend_from_slice(&part_num.to_le_bytes());
    dp.extend_from_slice(&part_start.to_le_bytes());
    dp.extend_from_slice(&part_size.to_le_bytes());
    dp.extend_from_slice(part_guid);
    dp.push(0x02); // PartitionFormat: GPT
    dp.push(0x02); // SignatureType: GUID

    // 2. Media Device Path: File Path (Type 0x04, SubType 0x04)
    let fp_node_len = (4 + path_bytes.len()) as u16;
    dp.extend_from_slice(&[0x04, 0x04]);
    dp.extend_from_slice(&fp_node_len.to_le_bytes());
    dp.extend_from_slice(&path_bytes);

    // 3. End of Hardware Device Path (Type 0x7f, SubType 0xff, Length 4)
    dp.extend_from_slice(&[0x7f, 0xff, 0x04, 0x00]);

    let mut opt = Vec::with_capacity(6 + desc_bytes.len() + dp.len());
    opt.extend_from_slice(&1u32.to_le_bytes()); // LOAD_OPTION_ACTIVE
    opt.extend_from_slice(&(dp.len() as u16).to_le_bytes());
    opt.extend_from_slice(&desc_bytes);
    opt.extend_from_slice(&dp);
    opt
}

fn prepend_boot_order(existing_le_bytes: &[u8], slot: u16) -> Vec<u8> {
    let mut order = Vec::with_capacity(2 + existing_le_bytes.len());
    order.extend_from_slice(&slot.to_le_bytes());
    for chunk in existing_le_bytes.as_chunks::<2>().0 {
        let entry = u16::from_le_bytes(*chunk);
        if entry != slot {
            order.extend_from_slice(chunk);
        }
    }
    order
}

#[cfg(target_os = "linux")]
fn clear_immutable_flag(path: &Path) {
    use std::os::unix::io::AsRawFd;
    const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
    const FS_IMMUTABLE_FL: i32 = 0x0000_0010;
    unsafe extern "C" {
        fn ioctl(fd: i32, request: u64, ...) -> i32;
    }
    if let Ok(file) = fs::OpenOptions::new().read(true).open(path) {
        let mut flags: i32 = 0;
        let fd = file.as_raw_fd();
        unsafe {
            if ioctl(fd, FS_IOC_GETFLAGS, &mut flags) == 0 && (flags & FS_IMMUTABLE_FL) != 0 {
                flags &= !FS_IMMUTABLE_FL;
                let _ = ioctl(fd, FS_IOC_SETFLAGS, &flags);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn clear_immutable_flag(_path: &Path) {}

fn write_efivar(name: &str, payload: &[u8]) -> Result<(), String> {
    let path = Path::new(EFIVARS_DIR).join(format!("{name}-{EFI_GLOBAL_GUID}"));
    if path.exists() {
        clear_immutable_flag(&path);
    }
    let mut data = Vec::with_capacity(4 + payload.len());
    data.extend_from_slice(&EFIVAR_ATTRS);
    data.extend_from_slice(payload);
    fs::write(&path, &data).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_sysfs_u64(block_dev: &str, field: &str) -> Result<u64, String> {
    let path = format!("/sys/class/block/{block_dev}/{field}");
    let raw = fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    raw.trim().parse::<u64>().map_err(|e| format!("{path}: {e}"))
}

fn register_uefi_boot_entry(
    esp_part: &str,
    efi_path: &str,
    description: &str,
    tx: &Sender<InstallEvent>,
) -> Result<(), String> {
    if !Path::new("/sys/firmware/efi").exists() {
        return Err("not booted in UEFI mode".to_string());
    }
    if !Command::new("/sbin/mountpoint")
        .args(["-q", EFIVARS_DIR])
        .status()
        .is_ok_and(|s| s.success())
    {
        let _ = fs::create_dir_all(EFIVARS_DIR);
        let status = Command::new("mount")
            .args(["-t", "efivarfs", "efivarfs", EFIVARS_DIR])
            .status()
            .map_err(|e| format!("mount efivarfs: {e}"))?;
        if !status.success() {
            return Err("could not mount efivarfs".to_string());
        }
    }

    let part_uuid = blkid_field(esp_part, "PARTUUID")?;
    let part_guid = parse_uefi_guid(&part_uuid)?;
    let esp_name = esp_part.rsplit('/').next().unwrap_or(esp_part);
    let part_num = read_sysfs_u64(esp_name, "partition")? as u32;
    let part_start = read_sysfs_u64(esp_name, "start")?;
    let part_size = read_sysfs_u64(esp_name, "size")?;

    let load_opt = build_efi_load_option(
        description,
        part_num,
        part_start,
        part_size,
        &part_guid,
        efi_path,
    );

    let desc_needle = encode_utf16le_nul(description);
    let mut chosen_slot: Option<u16> = None;
    let mut used = std::collections::HashSet::new();
    let suffix = format!("-{EFI_GLOBAL_GUID}");
    if let Ok(entries) = fs::read_dir(EFIVARS_DIR) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            if let Some(hex) = s.strip_prefix("Boot").and_then(|r| r.strip_suffix(&suffix))
                && hex.len() == 4
                && let Ok(num) = u16::from_str_radix(hex, 16)
            {
                used.insert(num);
                if chosen_slot.is_none()
                    && let Ok(bytes) = fs::read(entry.path())
                    && bytes.len() >= 10 + desc_needle.len()
                    && bytes[10..10 + desc_needle.len()] == desc_needle[..]
                {
                    chosen_slot = Some(num);
                }
            }
        }
    }

    let slot = chosen_slot
        .or_else(|| (0u16..=0xFFFF).find(|n| !used.contains(n)))
        .ok_or_else(|| "no free BootXXXX UEFI variable slots".to_string())?;

    let boot_var = format!("Boot{slot:04X}");
    write_efivar(&boot_var, &load_opt)?;

    let order_path = Path::new(EFIVARS_DIR).join(format!("BootOrder-{EFI_GLOBAL_GUID}"));
    let existing_order = fs::read(&order_path)
        .ok()
        .and_then(|b| b.get(4..).map(|s| s.to_vec()))
        .unwrap_or_default();
    let new_order = prepend_boot_order(&existing_order, slot);
    write_efivar("BootOrder", &new_order)?;

    let _ = tx.send(InstallEvent::Log(format!(
        "Registered UEFI boot entry {boot_var} ({description}) as first BootOrder priority."
    )));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        build_efi_load_option, encode_utf16le_nul, parse_quartz_dl_line, parse_uefi_guid,
        prepend_boot_order,
    };

    #[test]
    fn parses_quartz_dl_progress_lines() {
        let (lbl, pct) = parse_quartz_dl_line("QUARTZ_DL 2/4 mesa 1:24.3.1-1 50").unwrap();
        assert_eq!(lbl, "Downloading mesa 1:24.3.1-1 (2/4) - 50%");
        assert_eq!(pct, 37);

        let (lbl2, pct2) = parse_quartz_dl_line("QUARTZ_DL 4/4 gdm 51.2-1 100").unwrap();
        assert_eq!(lbl2, "Downloading gdm 51.2-1 (4/4) - 100%");
        assert_eq!(pct2, 100);

        assert!(parse_quartz_dl_line("random log line").is_none());
    }

    #[test]
    fn uefi_guid_and_load_option_encode_correctly() {
        let guid = parse_uefi_guid("12345678-9abc-def0-1122-334455667788").unwrap();
        assert_eq!(
            guid,
            [
                0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                0x77, 0x88
            ]
        );
        assert_eq!(encode_utf16le_nul("A"), vec![b'A', 0, 0, 0]);

        let opt = build_efi_load_option("Quartz", 1, 2048, 1_048_576, &guid, "\\EFI\\QUARTZ\\grubx64.efi");
        assert_eq!(&opt[0..4], &1u32.to_le_bytes());
        let desc = encode_utf16le_nul("Quartz");
        let fp_len = u16::from_le_bytes([opt[4], opt[5]]) as usize;
        assert_eq!(&opt[6..6 + desc.len()], desc.as_slice());
        assert_eq!(opt.len(), 6 + desc.len() + fp_len);
        // Hard Drive device path header (0x04, 0x01, len=42)
        assert_eq!(&opt[6 + desc.len()..6 + desc.len() + 4], &[0x04, 0x01, 42, 0]);
        // End device path (0x7f, 0xff, 4, 0)
        assert_eq!(&opt[opt.len() - 4..], &[0x7f, 0xff, 0x04, 0x00]);
    }

    #[test]
    fn prepend_boot_order_places_new_entry_first_without_duplicates() {
        let existing = [0x0001u16, 0x0003u16, 0x0002u16]
            .into_iter()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<_>>();
        let updated = prepend_boot_order(&existing, 0x0003);
        let parsed: Vec<u16> = updated
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        assert_eq!(parsed, vec![0x0003, 0x0001, 0x0002]);
    }
}
