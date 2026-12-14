use crate::config::{
    BootMode, DiskInfo, DiskLabel, ESP_SIZE_OPTIONS, InstallConfig, KEYMAPS, LOCALES,
    MOUNT_OPTIONS, ManualPartitionAssignment, PartitionInfo, PartitionScheme,
    ROOT_SIZE_GIB_OPTIONS, RootFilesystem, SWAP_OPTIONS, SWAP_PART_OPTIONS, TIMEZONES,
    is_valid_hostname, is_valid_username,
};
use crate::system::{
    InstallEvent, list_disk_partitions, list_disks, read_cpu_count, read_mem_total_mib,
    spawn_install,
};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap},
};
use std::sync::mpsc::{self, Receiver};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    MainMenu,
    BootModeSelect,
    DiskConfig,
    DiskSelect,
    ManualPartAssign,
    SwapSelect,
    HostnameInput,
    UserAccount,
    RootPassword,
    LocaleSelect,
    TimezoneSelect,
    KeymapSelect,
    HelpOverlay,
    ConfirmInstall,
    Installing,
}

const MENU_ITEMS: &[&str] = &[
    "Boot mode",
    "Disk configuration",
    "Swapfile",
    "Hostname",
    "User account",
    "Root password",
    "Locale",
    "Timezone",
    "Keymap",
    "Network (DHCP)",
    "Quartz daemon",
    "Quiet kernel boot",
    "Auto power off",
    "Install",
    "Abort / Power off",
];

const INSTALL_STEPS: &[&str] = &[
    "Verify payload checksums",
    "Validate target disk",
    "Wipe & partition disk (GPT)",
    "Format filesystems",
    "Extract rootfs (quartz.tar.zst)",
    "Configure system, swap & network",
    "Install kernel & GRUB bootloader",
    "Sync & unmount",
];

pub struct App {
    pub config: InstallConfig,
    pub screen: Screen,
    pub menu_state: ListState,
    pub disks: Vec<DiskInfo>,
    pub disk_state: ListState,
    pub partitions: Vec<PartitionInfo>,
    pub part_state: ListState,
    pub disk_cfg_state: ListState,
    pub pending_cfdisk_disk: Option<String>,
    pub swap_state: ListState,
    pub locale_state: ListState,
    pub tz_state: ListState,
    pub km_state: ListState,
    pub boot_state: ListState,
    pub mem_mib: Option<u64>,
    pub cpus: usize,
    pub input_buf: String,
    pub form_field: usize,
    pub pass1: String,
    pub pass2: String,
    pub sudo_wheel: bool,
    pub user_shell_bash: bool,
    pub use_user_password_for_root: bool,
    pub status_msg: Option<String>,
    pub logs: Vec<String>,
    pub progress_step: usize,
    pub progress_total: usize,
    pub progress_label: String,
    pub dl_progress: Option<(String, u16)>,
    pub tick: usize,
    pub install_done: Option<Result<(), String>>,
    pub install_rx: Option<Receiver<InstallEvent>>,
    pub should_quit: bool,
}

impl App {
    pub fn new() -> Self {
        let boot_mode = BootMode::detect();
        let mut menu_state = ListState::default();
        menu_state.select(Some(0));
        let mut boot_state = ListState::default();
        boot_state.select(Some(if boot_mode == BootMode::Uefi { 0 } else { 1 }));
        let mut swap_state = ListState::default();
        swap_state.select(Some(0));
        let mut locale_state = ListState::default();
        locale_state.select(Some(0));
        let mut tz_state = ListState::default();
        tz_state.select(Some(0));
        let mut km_state = ListState::default();
        km_state.select(Some(0));
        let disks = list_disks();
        let mut disk_state = ListState::default();
        if !disks.is_empty() {
            disk_state.select(Some(0));
        }
        let mut disk_cfg_state = ListState::default();
        disk_cfg_state.select(Some(0));

        Self {
            config: InstallConfig::new(boot_mode),
            screen: Screen::MainMenu,
            menu_state,
            disks,
            disk_state,
            partitions: Vec::new(),
            part_state: ListState::default(),
            disk_cfg_state,
            pending_cfdisk_disk: None,
            swap_state,
            locale_state,
            tz_state,
            km_state,
            boot_state,
            mem_mib: read_mem_total_mib(),
            cpus: read_cpu_count(),
            input_buf: String::new(),
            form_field: 0,
            pass1: String::new(),
            pass2: String::new(),
            sudo_wheel: true,
            user_shell_bash: true,
            use_user_password_for_root: false,
            status_msg: None,
            logs: Vec::new(),
            progress_step: 0,
            progress_total: INSTALL_STEPS.len(),
            progress_label: "Preparing...".to_string(),
            dl_progress: None,
            tick: 0,
            install_done: None,
            install_rx: None,
            should_quit: false,
        }
    }

    pub fn poll_install(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        let Some(rx) = &self.install_rx else {
            return;
        };
        while let Ok(ev) = rx.try_recv() {
            match ev {
                InstallEvent::Progress { step, total, label } => {
                    self.progress_step = step;
                    self.progress_total = total;
                    self.progress_label = label;
                }
                InstallEvent::DownloadProgress { label, percent } => {
                    self.dl_progress = Some((label, percent));
                }
                InstallEvent::DownloadDone => {
                    self.dl_progress = None;
                }
                InstallEvent::Log(line) => {
                    self.logs.push(line);
                    if self.logs.len() > 200 {
                        self.logs.remove(0);
                    }
                }
                InstallEvent::Finished(res) => {
                    if let Err(ref e) = res {
                        self.logs.push(format!("ERROR: {e}"));
                    } else {
                        self.progress_step = self.progress_total;
                        self.progress_label = "Installation complete!".to_string();
                        if self.config.auto_poweroff {
                            self.should_quit = true;
                        }
                    }
                    self.install_done = Some(res);
                }
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        self.status_msg = None;
        match self.screen {
            Screen::MainMenu => self.handle_main_menu(key),
            Screen::BootModeSelect => self.handle_boot_select(key),
            Screen::DiskConfig => self.handle_disk_config(key),
            Screen::DiskSelect => self.handle_disk_select(key),
            Screen::ManualPartAssign => self.handle_manual_part_assign(key),
            Screen::SwapSelect => self.handle_swap_select(key),
            Screen::HostnameInput => self.handle_hostname(key),
            Screen::UserAccount => self.handle_user_account(key),
            Screen::RootPassword => self.handle_root_password(key),
            Screen::LocaleSelect => self.handle_locale(key),
            Screen::TimezoneSelect => self.handle_timezone(key),
            Screen::KeymapSelect => self.handle_keymap(key),
            Screen::HelpOverlay => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?')) {
                    self.screen = Screen::MainMenu;
                }
            }
            Screen::ConfirmInstall => self.handle_confirm(key),
            Screen::Installing => self.handle_installing(key),
        }
    }

    fn handle_main_menu(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => move_list(&mut self.menu_state, MENU_ITEMS.len(), -1),
            KeyCode::Down | KeyCode::Char('j') => move_list(&mut self.menu_state, MENU_ITEMS.len(), 1),
            KeyCode::Char('?') | KeyCode::F(1) => self.screen = Screen::HelpOverlay,
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Enter | KeyCode::Char(' ') => match self.menu_state.selected().unwrap_or(0) {
                0 => self.screen = Screen::BootModeSelect,
                1 => {
                    self.disks = list_disks();
                    if !self.disks.is_empty() && self.disk_state.selected().is_none() {
                        self.disk_state.select(Some(0));
                    }
                    self.refresh_partitions();
                    self.screen = Screen::DiskConfig;
                }
                2 => self.screen = Screen::SwapSelect,
                3 => {
                    self.input_buf = self.config.hostname.clone();
                    self.screen = Screen::HostnameInput;
                }
                4 => {
                    self.input_buf = self.config.username.clone();
                    self.pass1.clear();
                    self.pass2.clear();
                    self.sudo_wheel = self.config.sudo_wheel;
                    self.user_shell_bash = self.config.user_shell == "/bin/bash";
                    self.form_field = 0;
                    self.screen = Screen::UserAccount;
                }
                5 => {
                    self.pass1.clear();
                    self.pass2.clear();
                    self.use_user_password_for_root = self.config.use_user_password_for_root;
                    self.form_field = 0;
                    self.screen = Screen::RootPassword;
                }
                6 => self.screen = Screen::LocaleSelect,
                7 => self.screen = Screen::TimezoneSelect,
                8 => self.screen = Screen::KeymapSelect,
                9 => self.config.network_dhcp = !self.config.network_dhcp,
                10 => self.config.enable_quartzd = !self.config.enable_quartzd,
                11 => self.config.quiet_boot = !self.config.quiet_boot,
                12 => self.config.auto_poweroff = !self.config.auto_poweroff,
                13 if key.code == KeyCode::Enter => {
                    let errs = self.config.readiness_errors();
                    if errs.is_empty() {
                        self.input_buf.clear();
                        self.screen = Screen::ConfirmInstall;
                    } else {
                        self.status_msg = Some(format!("Missing: {}", errs.join(", ")));
                    }
                }
                14 if key.code == KeyCode::Enter => self.should_quit = true,
                _ => {}
            },
            _ => {}
        }
    }

    pub fn refresh_partitions(&mut self) {
        self.partitions = self
            .config
            .selected_disk
            .as_ref()
            .map(|d| list_disk_partitions(&d.path))
            .unwrap_or_default();
        if self.partitions.is_empty() {
            self.part_state.select(None);
        } else if self
            .part_state
            .selected()
            .is_none_or(|i| i >= self.partitions.len())
        {
            self.part_state.select(Some(0));
        }
    }

    fn launch_cfdisk_for_selected(&mut self) {
        if let Some(d) = &self.config.selected_disk {
            self.config.disk_scheme = PartitionScheme::Manual;
            self.pending_cfdisk_disk = Some(d.path.clone());
        } else {
            self.status_msg = Some("Select a target disk first.".to_string());
        }
    }

    fn handle_disk_config(&mut self, key: KeyEvent) {
        const DISK_CFG_COUNT: usize = 13;
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Up | KeyCode::Char('k') => {
                move_list(&mut self.disk_cfg_state, DISK_CFG_COUNT, -1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                move_list(&mut self.disk_cfg_state, DISK_CFG_COUNT, 1);
            }
            KeyCode::Char('c') => self.launch_cfdisk_for_selected(),
            KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right => {
                let dir: isize = if matches!(key.code, KeyCode::Left) { -1 } else { 1 };
                match self.disk_cfg_state.selected().unwrap_or(0) {
                    0 => {
                        self.disks = list_disks();
                        if !self.disks.is_empty() && self.disk_state.selected().is_none() {
                            self.disk_state.select(Some(0));
                        }
                        self.screen = Screen::DiskSelect;
                    }
                    1 => {
                        self.config.disk_scheme = match self.config.disk_scheme {
                            PartitionScheme::Auto => PartitionScheme::Manual,
                            PartitionScheme::Manual => PartitionScheme::Auto,
                        };
                        if self.config.disk_scheme == PartitionScheme::Manual {
                            self.refresh_partitions();
                        }
                    }
                    2 => self.launch_cfdisk_for_selected(),
                    3 => {
                        self.config.disk_label = match self.config.disk_label {
                            DiskLabel::Gpt => DiskLabel::Dos,
                            DiskLabel::Dos => DiskLabel::Gpt,
                        };
                    }
                    4 => {
                        let cur = ESP_SIZE_OPTIONS
                            .iter()
                            .position(|&s| s == self.config.esp_size_mib)
                            .unwrap_or(1);
                        let next = (cur as isize + dir).rem_euclid(ESP_SIZE_OPTIONS.len() as isize)
                            as usize;
                        self.config.esp_size_mib = ESP_SIZE_OPTIONS[next];
                    }
                    5 => {
                        let cur = SWAP_PART_OPTIONS
                            .iter()
                            .position(|&(s, _)| s == self.config.swap_part_mib)
                            .unwrap_or(0);
                        let next = (cur as isize + dir).rem_euclid(SWAP_PART_OPTIONS.len() as isize)
                            as usize;
                        self.config.swap_part_mib = SWAP_PART_OPTIONS[next].0;
                    }
                    6 => self.config.separate_home = !self.config.separate_home,
                    7 => {
                        let cur = ROOT_SIZE_GIB_OPTIONS
                            .iter()
                            .position(|&(s, _)| s == self.config.root_size_gib)
                            .unwrap_or(0);
                        let next = (cur as isize + dir)
                            .rem_euclid(ROOT_SIZE_GIB_OPTIONS.len() as isize)
                            as usize;
                        self.config.root_size_gib = ROOT_SIZE_GIB_OPTIONS[next].0;
                    }
                    8 => {
                        let cur = MOUNT_OPTIONS
                            .iter()
                            .position(|&m| m == self.config.mount_options)
                            .unwrap_or(0);
                        let next = (cur as isize + dir).rem_euclid(MOUNT_OPTIONS.len() as isize)
                            as usize;
                        self.config.mount_options = MOUNT_OPTIONS[next].to_string();
                    }
                    9 => self.config.wipe_signatures = !self.config.wipe_signatures,
                    10 => {
                        self.config.root_fs = match self.config.root_fs {
                            RootFilesystem::Btrfs => {
                                if dir > 0 { RootFilesystem::Ext4 } else { RootFilesystem::Xfs }
                            }
                            RootFilesystem::Ext4 => {
                                if dir > 0 { RootFilesystem::Xfs } else { RootFilesystem::Btrfs }
                            }
                            RootFilesystem::Xfs => {
                                if dir > 0 { RootFilesystem::Btrfs } else { RootFilesystem::Ext4 }
                            }
                        };
                    }
                    11 => {
                        self.config.enable_timeshift_layout = !self.config.enable_timeshift_layout;
                    }
                    12 => {
                        if self.config.selected_disk.is_none() {
                            self.status_msg = Some("Select a target disk first.".to_string());
                        } else {
                            self.config.disk_scheme = PartitionScheme::Manual;
                            self.refresh_partitions();
                            self.screen = Screen::ManualPartAssign;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn handle_disk_select(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::DiskConfig,
            KeyCode::Char('r') => {
                self.disks = list_disks();
                self.disk_state.select((!self.disks.is_empty()).then_some(0));
            }
            KeyCode::Up | KeyCode::Char('k') => move_list(&mut self.disk_state, self.disks.len(), -1),
            KeyCode::Down | KeyCode::Char('j') => move_list(&mut self.disk_state, self.disks.len(), 1),
            KeyCode::Enter => {
                if let Some(idx) = self.disk_state.selected()
                    && let Some(disk) = self.disks.get(idx)
                {
                    self.config.selected_disk = Some(disk.clone());
                    self.config.manual_parts = ManualPartitionAssignment {
                        format_root: true,
                        format_esp: true,
                        format_home: true,
                        ..ManualPartitionAssignment::default()
                    };
                    self.refresh_partitions();
                    self.screen = Screen::DiskConfig;
                }
            }
            _ => {}
        }
    }

    fn handle_manual_part_assign(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => self.screen = Screen::DiskConfig,
            KeyCode::Char('r') => self.refresh_partitions(),
            KeyCode::Char('c') => self.launch_cfdisk_for_selected(),
            KeyCode::Up | KeyCode::Char('k') => {
                move_list(&mut self.part_state, self.partitions.len(), -1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                move_list(&mut self.part_state, self.partitions.len(), 1);
            }
            KeyCode::Char('1' | '2' | '3' | '4' | 'f' | 'x') => {
                let Some(idx) = self.part_state.selected() else {
                    return;
                };
                let Some(part) = self.partitions.get(idx) else {
                    return;
                };
                let path = part.path.clone();
                let mp = &mut self.config.manual_parts;
                match key.code {
                    KeyCode::Char('1') => {
                        if mp.esp_part.as_deref() == Some(&path) {
                            mp.esp_part = None;
                        }
                        if mp.home_part.as_deref() == Some(&path) {
                            mp.home_part = None;
                        }
                        if mp.swap_part.as_deref() == Some(&path) {
                            mp.swap_part = None;
                        }
                        mp.root_part = path;
                    }
                    KeyCode::Char('2') => {
                        if mp.esp_part.as_deref() == Some(&path) {
                            mp.esp_part = None;
                        } else {
                            if mp.root_part == path {
                                mp.root_part.clear();
                            }
                            if mp.home_part.as_deref() == Some(&path) {
                                mp.home_part = None;
                            }
                            if mp.swap_part.as_deref() == Some(&path) {
                                mp.swap_part = None;
                            }
                            mp.esp_part = Some(path);
                        }
                    }
                    KeyCode::Char('3') => {
                        if mp.home_part.as_deref() == Some(&path) {
                            mp.home_part = None;
                        } else {
                            if mp.root_part == path {
                                mp.root_part.clear();
                            }
                            if mp.esp_part.as_deref() == Some(&path) {
                                mp.esp_part = None;
                            }
                            if mp.swap_part.as_deref() == Some(&path) {
                                mp.swap_part = None;
                            }
                            mp.home_part = Some(path);
                        }
                    }
                    KeyCode::Char('4') => {
                        if mp.swap_part.as_deref() == Some(&path) {
                            mp.swap_part = None;
                        } else {
                            if mp.root_part == path {
                                mp.root_part.clear();
                            }
                            if mp.esp_part.as_deref() == Some(&path) {
                                mp.esp_part = None;
                            }
                            if mp.home_part.as_deref() == Some(&path) {
                                mp.home_part = None;
                            }
                            mp.swap_part = Some(path);
                        }
                    }
                    KeyCode::Char('f') => {
                        if mp.root_part == path {
                            mp.format_root = !mp.format_root;
                        } else if mp.esp_part.as_deref() == Some(&path) {
                            mp.format_esp = !mp.format_esp;
                        } else if mp.home_part.as_deref() == Some(&path) {
                            mp.format_home = !mp.format_home;
                        }
                    }
                    KeyCode::Char('x') => {
                        if mp.root_part == path {
                            mp.root_part.clear();
                        }
                        if mp.esp_part.as_deref() == Some(&path) {
                            mp.esp_part = None;
                        }
                        if mp.home_part.as_deref() == Some(&path) {
                            mp.home_part = None;
                        }
                        if mp.swap_part.as_deref() == Some(&path) {
                            mp.swap_part = None;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn handle_boot_select(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Up | KeyCode::Char('k') => move_list(&mut self.boot_state, 2, -1),
            KeyCode::Down | KeyCode::Char('j') => move_list(&mut self.boot_state, 2, 1),
            KeyCode::Enter => {
                self.config.boot_mode = if self.boot_state.selected() == Some(0) {
                    BootMode::Uefi
                } else {
                    BootMode::Bios
                };
                self.screen = Screen::MainMenu;
            }
            _ => {}
        }
    }

    fn handle_swap_select(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Up | KeyCode::Char('k') => move_list(&mut self.swap_state, SWAP_OPTIONS.len(), -1),
            KeyCode::Down | KeyCode::Char('j') => move_list(&mut self.swap_state, SWAP_OPTIONS.len(), 1),
            KeyCode::Enter => {
                if let Some(idx) = self.swap_state.selected() {
                    self.config.swap_mib = SWAP_OPTIONS[idx].0;
                }
                self.screen = Screen::MainMenu;
            }
            _ => {}
        }
    }

    fn handle_hostname(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Backspace => {
                self.input_buf.pop();
            }
            KeyCode::Char(c) => self.input_buf.push(c),
            KeyCode::Enter => {
                if is_valid_hostname(&self.input_buf) {
                    self.config.hostname = self.input_buf.clone();
                    self.screen = Screen::MainMenu;
                } else {
                    self.status_msg = Some("Invalid hostname (use letters, digits, hyphens).".to_string());
                }
            }
            _ => {}
        }
    }

    fn handle_user_account(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Tab | KeyCode::Down => self.form_field = (self.form_field + 1) % 5,
            KeyCode::BackTab | KeyCode::Up => self.form_field = (self.form_field + 4) % 5,
            KeyCode::Char(' ') if self.form_field == 3 => self.sudo_wheel = !self.sudo_wheel,
            KeyCode::Char(' ') if self.form_field == 4 => self.user_shell_bash = !self.user_shell_bash,
            KeyCode::Backspace => match self.form_field {
                0 => {
                    self.input_buf.pop();
                }
                1 => {
                    self.pass1.pop();
                }
                2 => {
                    self.pass2.pop();
                }
                _ => {}
            },
            KeyCode::Char(c) => match self.form_field {
                0 => self.input_buf.push(c),
                1 => self.pass1.push(c),
                2 => self.pass2.push(c),
                _ => {}
            },
            KeyCode::Enter => {
                if self.form_field < 4 {
                    self.form_field += 1;
                } else if !is_valid_username(&self.input_buf) {
                    self.status_msg = Some("Invalid username (1-32 lowercase [a-z0-9_-], not root).".to_string());
                } else if self.pass1.is_empty() {
                    self.status_msg = Some("Password cannot be empty.".to_string());
                } else if self.pass1 != self.pass2 {
                    self.status_msg = Some("Passwords do not match.".to_string());
                } else {
                    self.config.username = self.input_buf.clone();
                    self.config.user_password = self.pass1.clone();
                    self.config.sudo_wheel = self.sudo_wheel;
                    self.config.user_shell = if self.user_shell_bash {
                        "/bin/bash".to_string()
                    } else {
                        "/bin/sh".to_string()
                    };
                    self.screen = Screen::MainMenu;
                }
            }
            _ => {}
        }
    }

    fn handle_root_password(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Tab | KeyCode::Down => self.form_field = (self.form_field + 1) % 3,
            KeyCode::BackTab | KeyCode::Up => self.form_field = (self.form_field + 2) % 3,
            KeyCode::Char(' ') if self.form_field == 2 => {
                self.use_user_password_for_root = !self.use_user_password_for_root;
            }
            KeyCode::Backspace => {
                if self.form_field == 0 {
                    self.pass1.pop();
                } else if self.form_field == 1 {
                    self.pass2.pop();
                }
            }
            KeyCode::Char(c) => {
                if self.form_field == 0 {
                    self.pass1.push(c);
                } else if self.form_field == 1 {
                    self.pass2.push(c);
                }
            }
            KeyCode::Enter => {
                if self.use_user_password_for_root && self.form_field == 2 {
                    self.config.use_user_password_for_root = true;
                    self.config.root_password.clear();
                    self.screen = Screen::MainMenu;
                } else if self.form_field == 0 {
                    self.form_field = 1;
                } else if self.form_field == 1 && self.pass1.is_empty() {
                    self.form_field = 2;
                } else if self.use_user_password_for_root {
                    self.config.use_user_password_for_root = true;
                    self.config.root_password.clear();
                    self.screen = Screen::MainMenu;
                } else if self.pass1.is_empty() {
                    self.status_msg = Some("Root password cannot be empty.".to_string());
                } else if self.pass1 != self.pass2 {
                    self.status_msg = Some("Passwords do not match.".to_string());
                } else {
                    self.config.use_user_password_for_root = false;
                    self.config.root_password = self.pass1.clone();
                    self.screen = Screen::MainMenu;
                }
            }
            _ => {}
        }
    }

    fn handle_locale(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Up | KeyCode::Char('k') => move_list(&mut self.locale_state, LOCALES.len(), -1),
            KeyCode::Down | KeyCode::Char('j') => move_list(&mut self.locale_state, LOCALES.len(), 1),
            KeyCode::Enter => {
                if let Some(idx) = self.locale_state.selected() {
                    self.config.locale = LOCALES[idx].to_string();
                }
                self.screen = Screen::MainMenu;
            }
            _ => {}
        }
    }

    fn handle_timezone(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Up | KeyCode::Char('k') => move_list(&mut self.tz_state, TIMEZONES.len(), -1),
            KeyCode::Down | KeyCode::Char('j') => move_list(&mut self.tz_state, TIMEZONES.len(), 1),
            KeyCode::Enter => {
                if let Some(idx) = self.tz_state.selected() {
                    self.config.timezone = TIMEZONES[idx].to_string();
                }
                self.screen = Screen::MainMenu;
            }
            _ => {}
        }
    }

    fn handle_keymap(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Up | KeyCode::Char('k') => move_list(&mut self.km_state, KEYMAPS.len(), -1),
            KeyCode::Down | KeyCode::Char('j') => move_list(&mut self.km_state, KEYMAPS.len(), 1),
            KeyCode::Enter => {
                if let Some(idx) = self.km_state.selected() {
                    self.config.keymap = KEYMAPS[idx].to_string();
                }
                self.screen = Screen::MainMenu;
            }
            _ => {}
        }
    }

    fn handle_confirm(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::MainMenu,
            KeyCode::Backspace => {
                self.input_buf.pop();
            }
            KeyCode::Char(c) => self.input_buf.push(c),
            KeyCode::Enter => {
                if self.input_buf == "INSTALL" {
                    let (tx, rx) = mpsc::channel();
                    self.install_rx = Some(rx);
                    self.logs.clear();
                    self.progress_step = 0;
                    self.install_done = None;
                    self.screen = Screen::Installing;
                    spawn_install(self.config.clone(), tx);
                } else {
                    self.status_msg = Some("Type INSTALL in uppercase to confirm.".to_string());
                }
            }
            _ => {}
        }
    }

    fn handle_installing(&mut self, key: KeyEvent) {
        if self.install_done.is_some() && matches!(key.code, KeyCode::Enter | KeyCode::Char('q')) {
            self.should_quit = true;
        }
    }
}

fn move_list(state: &mut ListState, len: usize, delta: isize) {
    if len == 0 {
        state.select(None);
        return;
    }
    let cur = state.selected().unwrap_or(0) as isize;
    let next = (cur + delta).clamp(0, len as isize - 1) as usize;
    state.select(Some(next));
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(12),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let mem_str = app
        .mem_mib
        .map(|m| format!("{m} MiB RAM"))
        .unwrap_or_else(|| "RAM: unknown".to_string());
    let header_lines = vec![
        Line::from(vec![
            Span::styled(
                "  __  __            _ _        ___  ____  ",
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  Guided System Installer (v0.1)",
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                " |  \\/  |_   _  ___| (_)_ __  / _ \\/ ___| ",
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  {}  |  7.3.7-quartz  |  {} vCPU  |  {mem_str}",
                    app.config.boot_mode.label(),
                    app.cpus
                ),
                Style::default().fg(Color::Yellow),
            ),
        ]),
        Line::from(vec![Span::styled(
            " |_|  |_|\\__, |\\___|_|_|_| |_|\\___/|____/ ",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )]),
    ];
    let header = Paragraph::new(header_lines).block(Block::default().borders(Borders::ALL));
    frame.render_widget(header, chunks[0]);

    if app.screen == Screen::Installing {
        render_installing_screen(frame, app, chunks[1]);
    } else {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(chunks[1]);

        render_menu(frame, app, body[0]);
        render_summary(frame, app, body[1]);
    }

    let footer_text = app.status_msg.as_deref().unwrap_or(match app.screen {
        Screen::MainMenu => "Up/Down/j/k: Navigate | Enter/Space: Edit/Toggle | ?: Help | q: Abort",
        Screen::Installing => "Installing Quartz... Console messages suppressed.",
        _ => "Enter: Confirm | Tab/Arrows: Field | Space: Toggle | Esc: Back",
    });
    let footer_style = if app.status_msg.is_some() {
        Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Gray)
    };
    let footer = Paragraph::new(footer_text)
        .style(footer_style)
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, chunks[2]);

    match app.screen {
        Screen::MainMenu => {}
        Screen::BootModeSelect => render_boot_modal(frame, app),
        Screen::DiskConfig => render_disk_config_modal(frame, app),
        Screen::DiskSelect => render_disk_modal(frame, app),
        Screen::ManualPartAssign => render_manual_part_modal(frame, app),
        Screen::SwapSelect => render_swap_modal(frame, app),
        Screen::HostnameInput => render_input_modal(frame, "Hostname", &app.input_buf),
        Screen::UserAccount => render_user_modal(frame, app),
        Screen::RootPassword => render_root_modal(frame, app),
        Screen::LocaleSelect => render_locale_modal(frame, app),
        Screen::TimezoneSelect => render_tz_modal(frame, app),
        Screen::KeymapSelect => render_keymap_modal(frame, app),
        Screen::HelpOverlay => render_help_modal(frame),
        Screen::ConfirmInstall => render_confirm_modal(frame, app),
        Screen::Installing => {}
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "Enabled" } else { "Disabled" }
}

fn render_menu(frame: &mut Frame, app: &mut App, area: Rect) {
    let items: Vec<ListItem> = MENU_ITEMS
        .iter()
        .map(|&label| {
            let (ready, value) = match label {
                "Boot mode" => (true, app.config.boot_mode.label().to_string()),
                "Disk configuration" => match &app.config.selected_disk {
                    Some(d) => {
                        let mode = match app.config.disk_scheme {
                            PartitionScheme::Auto => "Auto",
                            PartitionScheme::Manual => "Manual/cfdisk",
                        };
                        (true, format!("{} ({}, {mode})", d.path, d.size_human))
                    }
                    None => (false, "<not selected>".to_string()),
                },
                "Swapfile" => (
                    true,
                    if app.config.swap_mib == 0 {
                        "None".to_string()
                    } else {
                        format!("{} MiB", app.config.swap_mib)
                    },
                ),
                "Hostname" => (is_valid_hostname(&app.config.hostname), app.config.hostname.clone()),
                "User account" => {
                    if app.config.username.is_empty() {
                        (false, "<not set>".to_string())
                    } else {
                        (true, app.config.username.clone())
                    }
                }
                "Root password" => {
                    if app.config.use_user_password_for_root {
                        (
                            !app.config.user_password.is_empty(),
                            "<same as user>".to_string(),
                        )
                    } else if app.config.root_password.is_empty() {
                        (false, "<not set>".to_string())
                    } else {
                        (true, "********".to_string())
                    }
                }
                "Locale" => (true, app.config.locale.clone()),
                "Timezone" => (true, app.config.timezone.clone()),
                "Keymap" => (true, app.config.keymap.clone()),
                "Network (DHCP)" => (true, yes_no(app.config.network_dhcp).to_string()),
                "Quartz daemon" => (true, yes_no(app.config.enable_quartzd).to_string()),
                "Quiet kernel boot" => (true, yes_no(app.config.quiet_boot).to_string()),
                "Auto power off" => (true, yes_no(app.config.auto_poweroff).to_string()),
                "Install" => {
                    let ok = app.config.readiness_errors().is_empty();
                    return ListItem::new(Line::from(Span::styled(
                        if ok { " [+] Install Quartz" } else { " [ ] Install Quartz" },
                        Style::default()
                            .fg(if ok { Color::Green } else { Color::DarkGray })
                            .add_modifier(Modifier::BOLD),
                    )));
                }
                _ => {
                    return ListItem::new(Line::from(Span::styled(
                        format!("     {label}"),
                        Style::default().fg(Color::Red),
                    )));
                }
            };
            let badge = if ready {
                Span::styled("[+] ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
            } else {
                Span::styled("[o] ", Style::default().fg(Color::Yellow))
            };
            let val_style = if ready {
                Style::default().fg(Color::Cyan)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            ListItem::new(Line::from(vec![
                Span::raw(" "),
                badge,
                Span::raw(format!("{label:<19} ")),
                Span::styled(value, val_style),
            ]))
        })
        .collect();

    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("Configuration"))
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol(">>");
    frame.render_stateful_widget(list, area, &mut app.menu_state);
}

fn render_summary(frame: &mut Frame, app: &App, area: Rect) {
    let disk_desc = app
        .config
        .selected_disk
        .as_ref()
        .map(|d| {
            let tag = if d.has_signatures { "existing data - will wipe" } else { "blank" };
            format!("{} ({}, {}, {tag})", d.path, d.size_human, d.model)
        })
        .unwrap_or_else(|| "None selected".to_string());
    let errs = app.config.readiness_errors();
    let status = if errs.is_empty() {
        Span::styled("Ready to install", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
    } else {
        Span::styled(format!("Pending: {}", errs.join(", ")), Style::default().fg(Color::Yellow))
    };

    let mut lines = vec![
        Line::from(Span::styled("System & Identity", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
        Line::from("  Desktop   : GNOME + Wayland + GTK4 Phase 2 Setup"),
        Line::from(format!("  Hostname  : {}", app.config.hostname)),
        Line::from(format!(
            "  User      : {}{}",
            if app.config.username.is_empty() { "<unset>" } else { &app.config.username },
            if !app.config.username.is_empty() {
                format!(
                    " ({}{})",
                    app.config.user_shell,
                    if app.config.sudo_wheel { ", wheel" } else { "" }
                )
            } else {
                String::new()
            }
        )),
        Line::from(format!(
            "  Locale    : {} | TZ: {} | Keymap: {}",
            app.config.locale, app.config.timezone, app.config.keymap
        )),
        Line::from(""),
        Line::from(Span::styled("Services & Boot", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
        Line::from(format!(
            "  Network   : {} | quartzd: {}",
            if app.config.network_dhcp { "DHCP (networkd)" } else { "Manual" },
            yes_no(app.config.enable_quartzd)
        )),
        Line::from(format!(
            "  Boot mode : {} | Quiet: {} | Auto poweroff: {}",
            app.config.boot_mode.label(),
            yes_no(app.config.quiet_boot),
            yes_no(app.config.auto_poweroff)
        )),
        Line::from(""),
        Line::from(Span::styled("Storage & GPT Layout", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
        Line::from(format!("  Disk      : {disk_desc}")),
    ];
    for part_line in app.config.partition_preview() {
        let color = if part_line.contains("/boot/efi") {
            Color::Yellow
        } else if part_line.contains("/home") {
            Color::Cyan
        } else if part_line.contains("swap") {
            Color::Magenta
        } else if part_line.contains("bios_grub") {
            Color::Blue
        } else if part_line.contains("-> /") {
            Color::Green
        } else {
            Color::Red
        };
        lines.push(Line::from(Span::styled(
            format!("  {part_line}"),
            Style::default().fg(color),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![Span::raw("Status: "), status]));

    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title("Installation Preview"));
    frame.render_widget(p, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}

fn render_disk_config_modal(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(88, 86, frame.area());
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " Extensive Disk Configuration (GNU cfdisk + sfdisk) ",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ));
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(13),
            Constraint::Length(8),
            Constraint::Length(2),
        ])
        .split(inner);

    let disk_label = app
        .config
        .selected_disk
        .as_ref()
        .map(|d| format!("{} ({}, {})", d.path, d.size_human, d.model))
        .unwrap_or_else(|| "<none selected - press Enter>".to_string());
    let root_sz_label = ROOT_SIZE_GIB_OPTIONS
        .iter()
        .find(|&&(s, _)| s == app.config.root_size_gib)
        .map(|&(_, l)| l)
        .unwrap_or("Remaining space");
    let swap_part_label = SWAP_PART_OPTIONS
        .iter()
        .find(|&&(s, _)| s == app.config.swap_part_mib)
        .map(|&(_, l)| l)
        .unwrap_or("None");

    let rows: Vec<(&str, String, Color)> = vec![
        (
            "Target disk",
            disk_label,
            if app.config.selected_disk.is_some() { Color::Green } else { Color::Yellow },
        ),
        (
            "Partitioning mode",
            app.config.disk_scheme.label().to_string(),
            if app.config.disk_scheme == PartitionScheme::Auto {
                Color::LightGreen
            } else {
                Color::Magenta
            },
        ),
        (
            "Launch GNU cfdisk",
            "Open colorful GNU cfdisk partition editor on target disk [c]".to_string(),
            Color::LightCyan,
        ),
        (
            "Partition table",
            app.config.disk_label.label().to_string(),
            Color::Yellow,
        ),
        (
            "EFI System Partition",
            format!("{} MiB (FAT32)", app.config.esp_size_mib),
            Color::Yellow,
        ),
        (
            "Dedicated swap partition",
            swap_part_label.to_string(),
            if app.config.swap_part_mib > 0 { Color::Magenta } else { Color::DarkGray },
        ),
        (
            "Separate /home partition",
            yes_no(app.config.separate_home).to_string(),
            if app.config.separate_home { Color::Cyan } else { Color::DarkGray },
        ),
        (
            "Root (/) partition size",
            root_sz_label.to_string(),
            Color::Green,
        ),
        (
            "Filesystem mount opts",
            app.config.mount_options.clone(),
            Color::White,
        ),
        (
            "Wipe signatures (wipefs)",
            yes_no(app.config.wipe_signatures).to_string(),
            if app.config.wipe_signatures { Color::LightRed } else { Color::DarkGray },
        ),
        (
            "Root filesystem",
            app.config.root_fs.label().to_string(),
            match app.config.root_fs {
                RootFilesystem::Btrfs => Color::LightCyan,
                RootFilesystem::Ext4 => Color::Green,
                RootFilesystem::Xfs => Color::Yellow,
            },
        ),
        (
            "Timeshift Btrfs layout",
            if app.config.root_fs == RootFilesystem::Btrfs {
                format!("{} (@, @home, @snapshots)", yes_no(app.config.enable_timeshift_layout))
            } else {
                "N/A (requires Btrfs)".to_string()
            },
            if app.config.root_fs == RootFilesystem::Btrfs && app.config.enable_timeshift_layout {
                Color::LightGreen
            } else {
                Color::DarkGray
            },
        ),
        (
            "Assign manual partitions",
            format!(
                "root={} | efi={} | home={} | swap={}",
                if app.config.manual_parts.root_part.is_empty() {
                    "<unset>"
                } else {
                    &app.config.manual_parts.root_part
                },
                app.config.manual_parts.esp_part.as_deref().unwrap_or("<unset>"),
                app.config.manual_parts.home_part.as_deref().unwrap_or("-"),
                app.config.manual_parts.swap_part.as_deref().unwrap_or("-"),
            ),
            Color::Magenta,
        ),
    ];

    let items: Vec<ListItem> = rows
        .into_iter()
        .map(|(k, v, color)| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("  {k:<26} "),
                    Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
                ),
                Span::styled(v, Style::default().fg(color)),
            ]))
        })
        .collect();

    let list = List::new(items)
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol(">>");
    frame.render_stateful_widget(list, split[0], &mut app.disk_cfg_state);

    let mut preview_lines = Vec::new();
    for part_line in app.config.partition_preview() {
        let color = if part_line.contains("/boot/efi") {
            Color::Yellow
        } else if part_line.contains("/home") {
            Color::Cyan
        } else if part_line.contains("swap") {
            Color::Magenta
        } else if part_line.contains("bios_grub") {
            Color::Blue
        } else if part_line.contains("-> /") {
            Color::Green
        } else {
            Color::LightRed
        };
        preview_lines.push(Line::from(Span::styled(
            format!("  {part_line}"),
            Style::default().fg(color),
        )));
    }
    let preview = Paragraph::new(preview_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                " Live Partition Layout Preview ",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(preview, split[1]);

    let help = Paragraph::new(Line::from(vec![
        Span::styled(" Up/Down", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(": Select  "),
        Span::styled("Enter/Space/Left/Right", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
        Span::raw(": Edit/Cycle  "),
        Span::styled("c", Style::default().fg(Color::LightCyan).add_modifier(Modifier::BOLD)),
        Span::raw(": GNU cfdisk  "),
        Span::styled("Esc", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        Span::raw(": Back"),
    ]));
    frame.render_widget(help, split[2]);
}

fn render_manual_part_modal(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(88, 82, frame.area());
    frame.render_widget(Clear, area);

    let disk_path = app
        .config
        .selected_disk
        .as_ref()
        .map(|d| d.path.as_str())
        .unwrap_or("<none>");
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Magenta))
        .title(Span::styled(
            format!(" Manual Partitions on {disk_path} "),
            Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(3)])
        .split(inner);

    let mp = &app.config.manual_parts;
    let items: Vec<ListItem> = if app.partitions.is_empty() {
        vec![ListItem::new(Span::styled(
            "  No partitions detected. Press 'c' to partition with GNU cfdisk, then 'r' to refresh.",
            Style::default().fg(Color::Yellow),
        ))]
    } else {
        app.partitions
            .iter()
            .map(|p| {
                let (role, fmt, color) = if mp.root_part == p.path {
                    (
                        "[/]",
                        if mp.format_root { "FORMAT ext4" } else { "KEEP" },
                        Color::Green,
                    )
                } else if mp.esp_part.as_deref() == Some(p.path.as_str()) {
                    (
                        "[/boot/efi]",
                        if mp.format_esp { "FORMAT FAT32" } else { "KEEP" },
                        Color::Yellow,
                    )
                } else if mp.home_part.as_deref() == Some(p.path.as_str()) {
                    (
                        "[/home]",
                        if mp.format_home { "FORMAT ext4" } else { "KEEP" },
                        Color::Cyan,
                    )
                } else if mp.swap_part.as_deref() == Some(p.path.as_str()) {
                    ("[swap]", "MKSWAP", Color::Magenta)
                } else {
                    ("[unassigned]", "-", Color::DarkGray)
                };
                let fs_disp = if p.fstype.is_empty() { "raw" } else { &p.fstype };
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" {:<14}", p.path), Style::default().fg(Color::White)),
                    Span::styled(format!(" {:<8}", p.size_human), Style::default().fg(Color::Cyan)),
                    Span::styled(format!(" {:<9}", fs_disp), Style::default().fg(Color::Gray)),
                    Span::styled(
                        format!(" {:<12}", role),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!(" {fmt}"), Style::default().fg(color)),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol(">>");
    frame.render_stateful_widget(list, split[0], &mut app.part_state);

    let legend = Paragraph::new(vec![
        Line::from(vec![
            Span::styled(" 1", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::raw(": /  "),
            Span::styled("2", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(": /boot/efi  "),
            Span::styled("3", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(": /home  "),
            Span::styled("4", Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD)),
            Span::raw(": swap  "),
            Span::styled("f", Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD)),
            Span::raw(": Toggle format  "),
            Span::styled("x", Style::default().fg(Color::Gray).add_modifier(Modifier::BOLD)),
            Span::raw(": Clear"),
        ]),
        Line::from(vec![
            Span::styled(" c", Style::default().fg(Color::LightCyan).add_modifier(Modifier::BOLD)),
            Span::raw(": Launch GNU cfdisk  "),
            Span::styled("r", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(": Refresh  "),
            Span::styled("Enter/Esc", Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
            Span::raw(": Done"),
        ]),
    ]);
    frame.render_widget(legend, split[1]);
}

fn render_disk_modal(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(75, 60, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem> = if app.disks.is_empty() {
        vec![ListItem::new("No target disks found. Press 'r' to refresh.")]
    } else {
        app.disks
            .iter()
            .map(|d| {
                let tag = if d.has_signatures { "[HAS DATA]" } else { "[BLANK]   " };
                ListItem::new(format!("{:<13} {:<8} {tag} {}", d.path, d.size_human, d.model))
            })
            .collect()
    };
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("Select Target Disk (r: refresh)"))
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White));
    frame.render_stateful_widget(list, area, &mut app.disk_state);
}

fn render_boot_modal(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(55, 30, frame.area());
    frame.render_widget(Clear, area);
    let items = vec![
        ListItem::new("UEFI (x86_64-efi) - GPT + 128 MiB ESP"),
        ListItem::new("Legacy BIOS (i386-pc) - GPT + 1 MiB bios_grub"),
    ];
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("Select Boot Mode"))
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White));
    frame.render_stateful_widget(list, area, &mut app.boot_state);
}

fn render_swap_modal(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(45, 35, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem> = SWAP_OPTIONS.iter().map(|&(_, label)| ListItem::new(label)).collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("Select Swapfile Size"))
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White));
    frame.render_stateful_widget(list, area, &mut app.swap_state);
}

fn render_locale_modal(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(45, 45, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem> = LOCALES.iter().map(|&l| ListItem::new(l)).collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("Select Locale"))
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White));
    frame.render_stateful_widget(list, area, &mut app.locale_state);
}

fn render_tz_modal(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(50, 55, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem> = TIMEZONES.iter().map(|&t| ListItem::new(t)).collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("Select Timezone"))
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White));
    frame.render_stateful_widget(list, area, &mut app.tz_state);
}

fn render_keymap_modal(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(40, 45, frame.area());
    frame.render_widget(Clear, area);
    let items: Vec<ListItem> = KEYMAPS.iter().map(|&k| ListItem::new(k)).collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("Select Keymap"))
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White));
    frame.render_stateful_widget(list, area, &mut app.km_state);
}

fn render_input_modal(frame: &mut Frame, title: &str, value: &str) {
    let area = centered_rect(55, 25, frame.area());
    frame.render_widget(Clear, area);
    let p = Paragraph::new(format!("\n  > {value}_"))
        .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(p, area);
}

fn render_user_modal(frame: &mut Frame, app: &App) {
    let area = centered_rect(64, 50, frame.area());
    frame.render_widget(Clear, area);
    let f = |idx: usize, label: &str, val: &str, mask: bool| {
        let shown = if mask { "*".repeat(val.len()) } else { val.to_string() };
        let marker = if app.form_field == idx { ">" } else { " " };
        Line::from(format!(" {marker} {label:<18}: {shown}"))
    };
    let wheel_marker = if app.form_field == 3 { ">" } else { " " };
    let wheel_val = if app.sudo_wheel { "[x] Yes" } else { "[ ] No" };
    let shell_marker = if app.form_field == 4 { ">" } else { " " };
    let shell_val = if app.user_shell_bash { "/bin/bash" } else { "/bin/sh" };
    let lines = vec![
        Line::from(""),
        f(0, "Username", &app.input_buf, false),
        f(1, "Password", &app.pass1, true),
        f(2, "Confirm Password", &app.pass2, true),
        Line::from(format!(" {wheel_marker} {:<18}: {wheel_val}", "Wheel group")),
        Line::from(format!(" {shell_marker} {:<18}: {shell_val}", "Login shell")),
        Line::from(""),
        Line::from(" Tab/Arrows: switch | Space: toggle | Enter: confirm"),
    ];
    let p = Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("User Account"));
    frame.render_widget(p, area);
}

fn render_root_modal(frame: &mut Frame, app: &App) {
    let area = centered_rect(64, 40, frame.area());
    frame.render_widget(Clear, area);
    let f = |idx: usize, label: &str, val: &str| {
        let marker = if app.form_field == idx { ">" } else { " " };
        Line::from(format!(" {marker} {label:<18}: {}", "*".repeat(val.len())))
    };
    let toggle_marker = if app.form_field == 2 { ">" } else { " " };
    let toggle_box = if app.use_user_password_for_root { "[x]" } else { "[ ]" };
    let lines = vec![
        Line::from(""),
        f(0, "Root Password", &app.pass1),
        f(1, "Confirm Password", &app.pass2),
        Line::from(format!(
            " {toggle_marker} {:<18}: {toggle_box} Use user password (Space)",
            "Same as user"
        )),
        Line::from(""),
        Line::from(" Tab/Arrows: switch field | Space: toggle | Enter: confirm"),
    ];
    let p = Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("Root Password"));
    frame.render_widget(p, area);
}

fn render_help_modal(frame: &mut Frame) {
    let area = centered_rect(68, 55, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(""),
        Line::from("  Quartz Guided Installer Controls"),
        Line::from("  ----------------------------------"),
        Line::from("  Up / Down or j / k : Move selection"),
        Line::from("  Enter              : Open sub-menu / confirm"),
        Line::from("  Space              : Toggle boolean options"),
        Line::from("  Tab / Shift+Tab    : Switch form fields"),
        Line::from("  r (in Disk list)   : Rescan block devices"),
        Line::from("  Esc                : Return to main menu"),
        Line::from("  q                  : Abort and power off"),
        Line::from(""),
        Line::from("  Press Esc or Enter to close this help."),
    ];
    let p = Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("Help"));
    frame.render_widget(p, area);
}

fn render_confirm_modal(frame: &mut Frame, app: &App) {
    let area = centered_rect(72, 44, frame.area());
    frame.render_widget(Clear, area);
    let disk = app.config.selected_disk.as_ref().map(|d| d.path.as_str()).unwrap_or("?");
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!(" WARNING: ALL DATA ON {disk} WILL BE WIPED AND REPARTITIONED!"),
            Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            " Boot: {} | Hostname: {} | Swap: {} MiB",
            app.config.boot_mode.label(),
            app.config.hostname,
            app.config.swap_mib
        )),
        Line::from(""),
        Line::from(format!(" Type INSTALL and press Enter to begin: {}_", app.input_buf)),
    ];
    let p = Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("Confirm Installation"));
    frame.render_widget(p, area);
}

fn render_installing_screen(frame: &mut Frame, app: &App, area: Rect) {
    frame.render_widget(Clear, area);
    let constraints = if app.dl_progress.is_some() {
        vec![
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(10),
            Constraint::Min(5),
            Constraint::Length(3),
        ]
    } else {
        vec![
            Constraint::Length(3),
            Constraint::Length(10),
            Constraint::Min(5),
            Constraint::Length(3),
        ]
    };
    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    let spinner = ["|", "/", "-", "\\"][app.tick % 4];
    let ratio = (app.progress_step as f64 / app.progress_total.max(1) as f64).clamp(0.0, 1.0);
    let gauge_label = if app.install_done.is_some() {
        app.progress_label.clone()
    } else {
        format!("{spinner} {}", app.progress_label)
    };
    let gauge = Gauge::default()
        .block(Block::default().borders(Borders::ALL).title("Installing Quartz"))
        .gauge_style(Style::default().fg(Color::Cyan))
        .ratio(ratio)
        .label(gauge_label);
    frame.render_widget(gauge, inner[0]);

    let (steps_idx, log_idx, bottom_idx) = if let Some((ref dl_label, dl_pct)) = app.dl_progress {
        let dl_gauge = Gauge::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::LightGreen))
                    .title("Online Package Download"),
            )
            .gauge_style(Style::default().fg(Color::LightGreen))
            .percent(dl_pct.min(100))
            .label(dl_label.as_str());
        frame.render_widget(dl_gauge, inner[1]);
        (2, 3, 4)
    } else {
        (1, 2, 3)
    };

    let step_lines: Vec<Line> = INSTALL_STEPS
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let num = i + 1;
            let (icon, style) = if num < app.progress_step || matches!(app.install_done, Some(Ok(()))) {
                ("[+]", Style::default().fg(Color::Green))
            } else if num == app.progress_step && app.install_done.is_none() {
                ("[>]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
            } else {
                ("[ ]", Style::default().fg(Color::DarkGray))
            };
            Line::from(Span::styled(format!(" {icon} {num}. {label}"), style))
        })
        .collect();
    let steps_box = Paragraph::new(step_lines).block(Block::default().borders(Borders::ALL).title("Steps"));
    frame.render_widget(steps_box, inner[steps_idx]);

    let start = app.logs.len().saturating_sub(inner[log_idx].height.saturating_sub(2) as usize);
    let log_lines: Vec<Line> = app.logs[start..].iter().map(|l| Line::from(l.as_str())).collect();
    let log_box = Paragraph::new(log_lines)
        .block(Block::default().borders(Borders::ALL).title("Output Log"));
    frame.render_widget(log_box, inner[log_idx]);

    let (bottom_msg, bottom_style) = match &app.install_done {
        Some(Ok(())) => (
            "Installation complete! Press Enter to power off, remove the ISO, and boot.",
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        ),
        Some(Err(e)) => (e.as_str(), Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD)),
        None => ("Do not power off. Installation in progress...", Style::default().fg(Color::Yellow)),
    };
    let bottom = Paragraph::new(bottom_msg)
        .style(bottom_style)
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(bottom, inner[bottom_idx]);
}
