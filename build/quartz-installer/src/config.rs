use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMode {
    Uefi,
    Bios,
}

impl BootMode {
    pub fn detect() -> Self {
        if Path::new("/sys/firmware/efi").is_dir() {
            Self::Uefi
        } else {
            Self::Bios
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Uefi => "UEFI (x86_64-efi)",
            Self::Bios => "Legacy BIOS (i386-pc)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskInfo {
    pub path: String,
    pub size_human: String,
    pub size_bytes: u64,
    pub model: String,
    pub has_signatures: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionInfo {
    pub path: String,
    pub size_human: String,
    pub size_bytes: u64,
    pub fstype: String,
    pub label: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionScheme {
    Auto,
    Manual,
}

impl PartitionScheme {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (Guided Wipe & Layout)",
            Self::Manual => "Manual (GNU cfdisk Colorful TUI)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskLabel {
    Gpt,
    Dos,
}

impl DiskLabel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Gpt => "GPT (UEFI / BIOS+GPT)",
            Self::Dos => "MBR / DOS (Legacy BIOS)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootFilesystem {
    Btrfs,
    Ext4,
    Xfs,
}

impl RootFilesystem {
    pub fn label(self) -> &'static str {
        match self {
            Self::Btrfs => "Btrfs (Timeshift @ / @home / @snapshots)",
            Self::Ext4 => "ext4 (Standard Linux)",
            Self::Xfs => "XFS (High-throughput)",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Self::Btrfs => "btrfs",
            Self::Ext4 => "ext4",
            Self::Xfs => "xfs",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ManualPartitionAssignment {
    pub root_part: String,
    pub esp_part: Option<String>,
    pub home_part: Option<String>,
    pub swap_part: Option<String>,
    pub format_root: bool,
    pub format_esp: bool,
    pub format_home: bool,
}

pub const ESP_SIZE_OPTIONS: &[u32] = &[128, 256, 512, 1024];
pub const SWAP_PART_OPTIONS: &[(u32, &str)] = &[
    (0, "None"),
    (1024, "1 GiB"),
    (2048, "2 GiB"),
    (4096, "4 GiB"),
    (8192, "8 GiB"),
];
pub const ROOT_SIZE_GIB_OPTIONS: &[(Option<u32>, &str)] = &[
    (None, "Remaining space"),
    (Some(16), "16 GiB"),
    (Some(32), "32 GiB"),
    (Some(64), "64 GiB"),
    (Some(128), "128 GiB"),
];
pub const MOUNT_OPTIONS: &[&str] = &["defaults,noatime", "defaults,relatime", "defaults"];

#[derive(Clone, Debug)]
pub struct InstallConfig {
    pub boot_mode: BootMode,
    pub selected_disk: Option<DiskInfo>,
    pub disk_scheme: PartitionScheme,
    pub disk_label: DiskLabel,
    pub root_fs: RootFilesystem,
    pub enable_timeshift_layout: bool,
    pub esp_size_mib: u32,
    pub swap_part_mib: u32,
    pub separate_home: bool,
    pub root_size_gib: Option<u32>,
    pub mount_options: String,
    pub wipe_signatures: bool,
    pub manual_parts: ManualPartitionAssignment,
    pub swap_mib: u32,
    pub hostname: String,
    pub username: String,
    pub user_password: String,
    pub user_shell: String,
    pub sudo_wheel: bool,
    pub root_password: String,
    pub use_user_password_for_root: bool,
    pub locale: String,
    pub timezone: String,
    pub keymap: String,
    pub network_dhcp: bool,
    pub enable_quartzd: bool,
    pub quiet_boot: bool,
    pub auto_poweroff: bool,
    pub set_uefi_boot_first: bool,
    pub encrypt_root_luks: bool,
    pub luks_passphrase: String,
}

impl InstallConfig {
    pub fn new(boot_mode: BootMode) -> Self {
        Self {
            boot_mode,
            selected_disk: None,
            disk_scheme: PartitionScheme::Auto,
            disk_label: DiskLabel::Gpt,
            root_fs: RootFilesystem::Btrfs,
            enable_timeshift_layout: true,
            esp_size_mib: 256,
            swap_part_mib: 0,
            separate_home: false,
            root_size_gib: None,
            mount_options: "defaults,noatime".to_string(),
            wipe_signatures: true,
            manual_parts: ManualPartitionAssignment {
                format_root: true,
                format_esp: true,
                format_home: true,
                ..ManualPartitionAssignment::default()
            },
            swap_mib: 0,
            hostname: "quartz".to_string(),
            username: String::new(),
            user_password: String::new(),
            user_shell: "/bin/bash".to_string(),
            sudo_wheel: true,
            root_password: String::new(),
            use_user_password_for_root: false,
            locale: "en_US.UTF-8".to_string(),
            timezone: "UTC".to_string(),
            keymap: "us".to_string(),
            network_dhcp: true,
            enable_quartzd: true,
            quiet_boot: true,
            auto_poweroff: false,
            set_uefi_boot_first: true,
            encrypt_root_luks: false,
            luks_passphrase: String::new(),
        }
    }

    pub fn effective_root_password(&self) -> &str {
        if self.use_user_password_for_root {
            &self.user_password
        } else {
            &self.root_password
        }
    }

    pub fn readiness_errors(&self) -> Vec<&'static str> {
        let mut errors = Vec::new();
        if self.selected_disk.is_none() {
            errors.push("Select a target disk");
        }
        if self.disk_scheme == PartitionScheme::Manual {
            if self.manual_parts.root_part.is_empty() {
                errors.push("Assign a root (/) partition");
            }
            if self.boot_mode == BootMode::Uefi && self.manual_parts.esp_part.is_none() {
                errors.push("Assign an EFI (/boot/efi) partition");
            }
        }
        if !is_valid_hostname(&self.hostname) {
            errors.push("Set a valid hostname");
        }
        if !is_valid_username(&self.username) {
            errors.push("Set a valid user account");
        }
        if self.user_password.is_empty() {
            errors.push("Set a user password");
        }
        if self.effective_root_password().is_empty() {
            errors.push("Set a root password");
        }
        errors
    }

    pub fn partition_preview(&self) -> Vec<String> {
        if self.disk_scheme == PartitionScheme::Manual {
            let mut lines = Vec::new();
            if let Some(esp) = &self.manual_parts.esp_part {
                let fmt = if self.manual_parts.format_esp { "format FAT32" } else { "keep" };
                lines.push(format!("{esp}  ({fmt})  -> /boot/efi"));
            }
            if let Some(swap) = &self.manual_parts.swap_part {
                lines.push(format!("{swap}  (mkswap)  -> swap"));
            }
            if !self.manual_parts.root_part.is_empty() {
                let fmt = if self.manual_parts.format_root {
                    if self.root_fs == RootFilesystem::Btrfs && self.enable_timeshift_layout {
                        "format btrfs @/@home/@snapshots"
                    } else {
                        match self.root_fs {
                            RootFilesystem::Btrfs => "format btrfs",
                            RootFilesystem::Ext4 => "format ext4",
                            RootFilesystem::Xfs => "format xfs",
                        }
                    }
                } else {
                    "keep"
                };
                lines.push(format!("{}  ({fmt})  -> / [{}]", self.manual_parts.root_part, self.mount_options));
            } else {
                lines.push("<no root (/) partition assigned>".to_string());
            }
            if let Some(home) = &self.manual_parts.home_part {
                let fmt = if self.manual_parts.format_home { "format ext4" } else { "keep" };
                lines.push(format!("{home}  ({fmt})  -> /home [{}]", self.mount_options));
            }
            if self.swap_mib > 0 {
                lines.push(format!("/swapfile  {} MiB  swap  -> swap", self.swap_mib));
            }
            return lines;
        }
        let dev = self
            .selected_disk
            .as_ref()
            .map(|d| d.path.as_str())
            .unwrap_or("/dev/sdX");
        let sep = if dev.ends_with(|c: char| c.is_ascii_digit()) {
            "p"
        } else {
            ""
        };
        let mut lines = Vec::new();
        let mut part_idx = 1u32;
        match (self.boot_mode, self.disk_label) {
            (BootMode::Uefi, _) => {
                lines.push(format!("{dev}{sep}{part_idx}  {} MiB  FAT32 (ESP)  -> /boot/efi", self.esp_size_mib));
                part_idx += 1;
            }
            (BootMode::Bios, DiskLabel::Gpt) => {
                lines.push(format!("{dev}{sep}{part_idx}    1 MiB  bios_grub    -> (GRUB core)"));
                part_idx += 1;
            }
            (BootMode::Bios, DiskLabel::Dos) => {}
        }
        if self.swap_part_mib > 0 {
            lines.push(format!("{dev}{sep}{part_idx}  {} MiB  linux-swap   -> swap", self.swap_part_mib));
            part_idx += 1;
        }
        let root_size_str = match (self.separate_home, self.root_size_gib) {
            (true, Some(g)) => format!("{g} GiB"),
            (true, None) => "32 GiB".to_string(),
            (false, Some(g)) => format!("{g} GiB"),
            (false, None) => "Remaining".to_string(),
        };
        let fs_desc = if self.root_fs == RootFilesystem::Btrfs && self.enable_timeshift_layout {
            "btrfs (@, @home, @snapshots)"
        } else {
            self.root_fs.short()
        };
        lines.push(format!(
            "{dev}{sep}{part_idx}  {root_size_str}  {fs_desc} (root)  -> / [{}]",
            self.mount_options
        ));
        part_idx += 1;
        if self.separate_home {
            lines.push(format!(
                "{dev}{sep}{part_idx}  Remaining  {} (home)  -> /home [{}]",
                self.root_fs.short(),
                self.mount_options
            ));
        }
        if self.swap_mib > 0 {
            lines.push(format!("/swapfile  {} MiB  swap         -> swap", self.swap_mib));
        }
        lines
    }
}

pub fn is_valid_username(name: &str) -> bool {
    if name.is_empty() || name.len() > 32 || name == "root" {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 63 {
        return false;
    }
    let bytes = host.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    host.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Generate the `sfdisk` partition script for the given `InstallConfig`.
pub fn sfdisk_script_for_config(cfg: &InstallConfig) -> String {
    let mut out = match cfg.disk_label {
        DiskLabel::Gpt => "label: gpt\n".to_string(),
        DiskLabel::Dos => "label: dos\n".to_string(),
    };
    match (cfg.boot_mode, cfg.disk_label) {
        (BootMode::Uefi, _) => {
            out.push_str(&format!("size={}MiB, type=uefi\n", cfg.esp_size_mib));
        }
        (BootMode::Bios, DiskLabel::Gpt) => {
            out.push_str("size=1MiB, type=21686148-6449-6E6F-744E-656564454649\n");
        }
        (BootMode::Bios, DiskLabel::Dos) => {}
    }
    if cfg.swap_part_mib > 0 {
        let swap_type = if cfg.disk_label == DiskLabel::Gpt {
            "swap"
        } else {
            "82"
        };
        out.push_str(&format!("size={}MiB, type={swap_type}\n", cfg.swap_part_mib));
    }
    let linux_type = if cfg.disk_label == DiskLabel::Gpt {
        "linux"
    } else {
        "83"
    };
    let bootable = if cfg.disk_label == DiskLabel::Dos && cfg.boot_mode == BootMode::Bios {
        ", bootable"
    } else {
        ""
    };
    if cfg.separate_home {
        let root_gib = cfg.root_size_gib.unwrap_or(32);
        out.push_str(&format!("size={root_gib}GiB, type={linux_type}{bootable}\n"));
        out.push_str(&format!("type={linux_type}\n"));
    } else if let Some(root_gib) = cfg.root_size_gib {
        out.push_str(&format!("size={root_gib}GiB, type={linux_type}{bootable}\n"));
    } else {
        out.push_str(&format!("type={linux_type}{bootable}\n"));
    }
    out
}

/// Generate `/etc/fstab` content with optional Btrfs Timeshift subvolumes, ESP, `/home`, swap, and mount options.
#[allow(clippy::too_many_arguments)]
pub fn generate_fstab_ext(
    root_uuid: &str,
    root_fs: RootFilesystem,
    timeshift_layout: bool,
    esp_uuid: Option<&str>,
    home_uuid: Option<&str>,
    swap_uuid: Option<&str>,
    has_swapfile: bool,
    mount_options: &str,
) -> String {
    let mut out = String::new();
    if root_fs == RootFilesystem::Btrfs && timeshift_layout {
        out.push_str(&format!(
            "UUID={root_uuid} / btrfs subvol=@,compress=zstd:3,{mount_options} 0 0\n"
        ));
        if home_uuid.is_none() {
            out.push_str(&format!(
                "UUID={root_uuid} /home btrfs subvol=@home,compress=zstd:3,{mount_options} 0 0\n"
            ));
        }
        out.push_str(&format!(
            "UUID={root_uuid} /.snapshots btrfs subvol=@snapshots,compress=zstd:3,{mount_options} 0 0\n"
        ));
    } else if root_fs == RootFilesystem::Btrfs {
        out.push_str(&format!(
            "UUID={root_uuid} / btrfs compress=zstd:3,{mount_options} 0 0\n"
        ));
    } else {
        out.push_str(&format!(
            "UUID={root_uuid} / {} {mount_options} 0 1\n",
            root_fs.short()
        ));
    }
    if let Some(esp) = esp_uuid {
        out.push_str(&format!("UUID={esp} /boot/efi vfat umask=0077 0 2\n"));
    }
    if let Some(home) = home_uuid {
        out.push_str(&format!(
            "UUID={home} /home {} {mount_options} 0 2\n",
            root_fs.short()
        ));
    }
    if let Some(swap) = swap_uuid {
        out.push_str(&format!("UUID={swap} none swap sw 0 0\n"));
    }
    if has_swapfile {
        out.push_str("/swapfile none swap sw 0 0\n");
    }
    out
}

/// Generate `grub.cfg` for the installed system.
pub fn generate_grub_cfg(
    root_uuid: &str,
    root_partuuid: &str,
    kernel_name: &str,
    quiet: bool,
    btrfs_subvol: Option<&str>,
) -> String {
    generate_grub_cfg_with_luks(root_uuid, root_partuuid, kernel_name, quiet, btrfs_subvol, None, None)
}

/// Generate `grub.cfg` with optional LUKS2 root (`cryptdevice=UUID=...:quartz_crypt`) and initrd.
pub fn generate_grub_cfg_with_luks(
    root_uuid: &str,
    root_partuuid: &str,
    kernel_name: &str,
    quiet: bool,
    btrfs_subvol: Option<&str>,
    luks_uuid: Option<&str>,
    initrd_name: Option<&str>,
) -> String {
    let quiet_flag = if quiet { " quiet" } else { "" };
    let rootflags = btrfs_subvol
        .map(|s| format!(" rootflags=subvol={s}"))
        .unwrap_or_default();
    let kernel_path = btrfs_subvol
        .map(|s| format!("/{s}/boot/{kernel_name}"))
        .unwrap_or_else(|| format!("/boot/{kernel_name}"));
    let root_arg = match luks_uuid {
        Some(lu) => format!("cryptdevice=UUID={lu}:quartz_crypt root=/dev/mapper/quartz_crypt"),
        None => format!("root=PARTUUID={root_partuuid}"),
    };
    let initrd_line = initrd_name
        .map(|name| {
            let p = btrfs_subvol
                .map(|s| format!("/{s}/boot/{name}"))
                .unwrap_or_else(|| format!("/boot/{name}"));
            format!("\x20   initrd {p}\n")
        })
        .unwrap_or_default();
    let rollback_entry = if let Some(subvol) = btrfs_subvol
        && subvol == "@"
    {
        format!(
            "menuentry 'Quartz (Rollback - Last Known Good)' {{\n\
             \x20   linux /@snapshots/last-good/boot/{kernel_name} {root_arg} rootflags=subvol=@snapshots/last-good rootwait rw{quiet_flag}\n\
             {initrd_line}}}\n"
        )
    } else {
        String::new()
    };
    format!(
        "search --no-floppy --fs-uuid --set=root {root_uuid}\n\
         set timeout=2\n\
         menuentry 'Quartz' {{\n\
         \x20   linux {kernel_path} {root_arg}{rootflags} rootwait rw{quiet_flag}\n\
         {initrd_line}}}\n\
         {rollback_entry}\
         menuentry 'Quartz (Recovery - Multi-User)' {{\n\
         \x20   linux {kernel_path} {root_arg}{rootflags} rootwait rw systemd.unit=multi-user.target\n\
         {initrd_line}}}\n"
    )
}

pub const TIMEZONES: &[&str] = &[
    "UTC",
    "America/New_York",
    "America/Chicago",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Berlin",
    "Asia/Kolkata",
    "Asia/Tokyo",
    "Australia/Sydney",
];

pub const KEYMAPS: &[&str] = &["us", "uk", "de", "fr", "es", "jp"];

pub const LOCALES: &[&str] = &[
    "en_US.UTF-8",
    "en_GB.UTF-8",
    "de_DE.UTF-8",
    "fr_FR.UTF-8",
    "es_ES.UTF-8",
    "ja_JP.UTF-8",
    "C.UTF-8",
];

pub const SWAP_OPTIONS: &[(u32, &str)] = &[
    (0, "None"),
    (1024, "1 GiB (swapfile)"),
    (2048, "2 GiB (swapfile)"),
    (4096, "4 GiB (swapfile)"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_validation() {
        assert!(is_valid_username("alice"));
        assert!(is_valid_username("user_01-a"));
        assert!(!is_valid_username(""));
        assert!(!is_valid_username("root"));
        assert!(!is_valid_username("Alice"));
        assert!(!is_valid_username("1user"));
        assert!(!is_valid_username(&"a".repeat(33)));
    }

    #[test]
    fn hostname_validation() {
        assert!(is_valid_hostname("quartz"));
        assert!(is_valid_hostname("node-01"));
        assert!(!is_valid_hostname(""));
        assert!(!is_valid_hostname("-bad"));
        assert!(!is_valid_hostname("bad-"));
        assert!(!is_valid_hostname("bad.host"));
    }

    #[test]
    fn fstab_and_grub_generation() {
        let fstab_uefi = generate_fstab_ext(
            "1111",
            RootFilesystem::Ext4,
            false,
            Some("2222"),
            None,
            None,
            true,
            "defaults",
        );
        assert!(fstab_uefi.contains("UUID=1111 / ext4 defaults 0 1"));
        assert!(fstab_uefi.contains("UUID=2222 /boot/efi vfat umask=0077 0 2"));
        assert!(fstab_uefi.contains("/swapfile none swap sw 0 0"));

        let fstab_btrfs = generate_fstab_ext(
            "1111",
            RootFilesystem::Btrfs,
            true,
            Some("2222"),
            None,
            None,
            false,
            "noatime",
        );
        assert!(fstab_btrfs.contains("subvol=@,compress=zstd:3,noatime"));
        assert!(fstab_btrfs.contains("subvol=@home,compress=zstd:3,noatime"));
        assert!(fstab_btrfs.contains("subvol=@snapshots,compress=zstd:3,noatime"));

        let fstab_bios = generate_fstab_ext(
            "1111",
            RootFilesystem::Ext4,
            false,
            None,
            None,
            None,
            false,
            "defaults",
        );
        assert!(!fstab_bios.contains("/boot/efi"));
        assert!(!fstab_bios.contains("/swapfile"));

        let grub_quiet = generate_grub_cfg("1111", "pppp", "vmlinuz-7.3.7-quartz", true, None);
        assert!(grub_quiet.contains("linux /boot/vmlinuz-7.3.7-quartz"));
        assert!(grub_quiet.contains("rootwait rw quiet"));

        let grub_btrfs = generate_grub_cfg("1111", "pppp", "vmlinuz-7.3.7-quartz", false, Some("@"));
        assert!(grub_btrfs.contains("linux /@/boot/vmlinuz-7.3.7-quartz"));
        assert!(grub_btrfs.contains("rootflags=subvol=@"));

        let grub_luks = generate_grub_cfg_with_luks(
            "1111",
            "",
            "vmlinuz-7.3.7-quartz",
            true,
            Some("@"),
            Some("luks-uuid-9999"),
            Some("initramfs-linux.img"),
        );
        assert!(grub_luks.contains("cryptdevice=UUID=luks-uuid-9999:quartz_crypt root=/dev/mapper/quartz_crypt"));
        assert!(!grub_luks.contains("root=PARTUUID="));
        assert!(grub_luks.contains("initrd /@/boot/initramfs-linux.img"));
    }

    #[test]
    fn partition_preview_formats_correctly() {
        let mut cfg = InstallConfig::new(BootMode::Uefi);
        cfg.swap_mib = 2048;
        cfg.selected_disk = Some(DiskInfo {
            path: "/dev/nvme0n1".to_string(),
            size_human: "20G".to_string(),
            size_bytes: 20_000_000_000,
            model: "NVMe".to_string(),
            has_signatures: false,
        });
        let lines = cfg.partition_preview();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("/dev/nvme0n1p1"));
        assert!(lines[1].starts_with("/dev/nvme0n1p2"));
        assert!(lines[2].contains("2048 MiB"));
    }

    #[test]
    fn use_user_password_for_root_satisfies_readiness() {
        let mut cfg = InstallConfig::new(BootMode::Uefi);
        cfg.selected_disk = Some(DiskInfo {
            path: "/dev/sda".to_string(),
            size_human: "16G".to_string(),
            size_bytes: 16_000_000_000,
            model: "VBOX".to_string(),
            has_signatures: false,
        });
        cfg.username = "hup".to_string();
        cfg.user_password = "secret".to_string();
        assert_eq!(cfg.readiness_errors(), vec!["Set a root password"]);

        cfg.use_user_password_for_root = true;
        assert!(cfg.readiness_errors().is_empty());
        assert_eq!(cfg.effective_root_password(), "secret");
    }

    #[test]
    fn extensive_sfdisk_and_manual_config_work() {
        let mut cfg = InstallConfig::new(BootMode::Uefi);
        cfg.esp_size_mib = 512;
        cfg.swap_part_mib = 2048;
        cfg.separate_home = true;
        cfg.root_size_gib = Some(40);
        let script = sfdisk_script_for_config(&cfg);
        assert!(script.contains("size=512MiB, type=uefi"));
        assert!(script.contains("size=2048MiB, type=swap"));
        assert!(script.contains("size=40GiB, type=linux"));

        let fstab = generate_fstab_ext(
            "root-u",
            RootFilesystem::Ext4,
            false,
            Some("esp-u"),
            Some("home-u"),
            Some("swap-u"),
            false,
            "defaults,noatime",
        );
        assert!(fstab.contains("UUID=root-u / ext4 defaults,noatime 0 1"));
        assert!(fstab.contains("UUID=home-u /home ext4 defaults,noatime 0 2"));
        assert!(fstab.contains("UUID=swap-u none swap sw 0 0"));

        cfg.disk_scheme = PartitionScheme::Manual;
        cfg.selected_disk = Some(DiskInfo {
            path: "/dev/sda".to_string(),
            size_human: "32G".to_string(),
            size_bytes: 32_000_000_000,
            model: "VBOX".to_string(),
            has_signatures: false,
        });
        cfg.username = "hup".to_string();
        cfg.user_password = "pw".to_string();
        cfg.use_user_password_for_root = true;
        assert!(cfg.readiness_errors().contains(&"Assign a root (/) partition"));
        cfg.manual_parts.root_part = "/dev/sda2".to_string();
        cfg.manual_parts.esp_part = Some("/dev/sda1".to_string());
        assert!(cfg.readiness_errors().is_empty());
    }
}
