import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

const COLOR_SCHEMA = 'org.gnome.settings-daemon.plugins.color';
const INTERFACE_SCHEMA = 'org.gnome.desktop.interface';
const WM_SCHEMA = 'org.gnome.desktop.wm.preferences';
const CPU_TUNE_BIN = '/usr/libexec/quartz-cpu-tune.sh';

function runAsync(argv, onOutput = null) {
    try {
        const proc = Gio.Subprocess.new(
            argv,
            Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE
        );
        proc.communicate_utf8_async(null, null, (p, res) => {
            try {
                const [, stdout] = p.communicate_utf8_finish(res);
                if (onOutput && p.get_successful())
                    onOutput(stdout.trim());
            } catch (_e) {
                // Ignore transient helper failures.
            }
        });
    } catch (_e) {
        // Helper unavailable.
    }
}

const PowerModeToggle = GObject.registerClass(
class PowerModeToggle extends QuickSettings.QuickMenuToggle {
    _init() {
        super._init({
            title: 'Power Mode',
            subtitle: 'Balanced',
            iconName: 'power-profile-balanced-symbolic',
            toggleMode: false,
        });

        this._currentMode = 'balanced';
        this.menu.setHeader('power-profile-balanced-symbolic', 'Power Mode & CPU');

        const modes = [
            ['performance', 'Performance', 'power-profile-performance-symbolic', 'performance'],
            ['balanced', 'Balanced', 'power-profile-balanced-symbolic', 'schedutil'],
            ['power-saver', 'Power Saver', 'power-profile-power-saver-symbolic', 'powersave'],
        ];
        for (const [id, label, icon, gov] of modes) {
            const item = new PopupMenu.PopupImageMenuItem(label, icon);
            item.connect('activate', () => {
                this._currentMode = id;
                this.subtitle = label;
                this.iconName = icon;
                this.checked = id === 'performance';
                runAsync(['/usr/bin/powerprofilesctl', 'set', id]);
                runAsync(['/usr/bin/pkexec', CPU_TUNE_BIN, 'governor', gov], () => this._refreshCpu());
            });
            this.menu.addMenuItem(item);
        }

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        this._cpuItem = new PopupMenu.PopupMenuItem('CPU: probing…', {
            reactive: false,
            can_focus: false,
        });
        this.menu.addMenuItem(this._cpuItem);

        const boostOn = new PopupMenu.PopupMenuItem('Enable Turbo / Boost');
        boostOn.connect('activate', () => {
            runAsync(['/usr/bin/pkexec', CPU_TUNE_BIN, 'boost', 'on'], () => this._refreshCpu());
        });
        this.menu.addMenuItem(boostOn);

        const boostOff = new PopupMenu.PopupMenuItem('Disable Turbo / Boost');
        boostOff.connect('activate', () => {
            runAsync(['/usr/bin/pkexec', CPU_TUNE_BIN, 'boost', 'off'], () => this._refreshCpu());
        });
        this.menu.addMenuItem(boostOff);

        this.menu.connect('open-state-changed', (_m, isOpen) => {
            if (isOpen)
                this._refreshCpu();
        });
        this._refreshCpu();
    }

    _refreshCpu() {
        if (!GLib.file_test(CPU_TUNE_BIN, GLib.FileTest.EXISTS))
            return;
        runAsync([CPU_TUNE_BIN, 'status'], out => {
            const kv = {};
            for (const part of out.split(/\s+/)) {
                const [k, v] = part.split('=');
                if (k && v)
                    kv[k] = v;
            }
            const mhz = kv.cur_khz ? `${Math.round(Number(kv.cur_khz) / 1000)} MHz` : '?';
            this._cpuItem.label.text = `Gov: ${kv.governor ?? '?'} · Boost: ${kv.boost ?? '?'} · ${mhz}`;
        });
    }
});

const NightLightToggle = GObject.registerClass(
class NightLightToggle extends QuickSettings.QuickMenuToggle {
    _init() {
        super._init({
            title: 'Night Light',
            iconName: 'night-light-symbolic',
            toggleMode: true,
        });

        this._colorSettings = new Gio.Settings({schema_id: COLOR_SCHEMA});
        this._colorSettings.bind(
            'night-light-enabled',
            this,
            'checked',
            Gio.SettingsBindFlags.DEFAULT
        );

        this.menu.setHeader('night-light-symbolic', 'Night Light');

        this._autoItem = new PopupMenu.PopupSwitchMenuItem(
            'Auto Schedule (Sunset–Sunrise)',
            this._colorSettings.get_boolean('night-light-schedule-automatic')
        );
        this._autoItem.connect('toggled', (_i, state) => {
            this._colorSettings.set_boolean('night-light-schedule-automatic', state);
        });
        this.menu.addMenuItem(this._autoItem);

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        for (const [kelvin, label] of [
            [2700, '2700K (Warmest)'],
            [3500, '3500K (Warm)'],
            [4000, '4000K (Balanced)'],
            [5000, '5000K (Mild)'],
            [6500, '6500K (Daylight)'],
        ]) {
            const ti = new PopupMenu.PopupMenuItem(label);
            ti.connect('activate', () => {
                this._colorSettings.set_uint('night-light-temperature', kelvin);
                this.subtitle = `${kelvin}K`;
            });
            this.menu.addMenuItem(ti);
        }

        this.menu.connect('open-state-changed', (_m, isOpen) => {
            if (isOpen) {
                this._autoItem.setToggleState(
                    this._colorSettings.get_boolean('night-light-schedule-automatic')
                );
            }
        });
    }
});

const QuartzTweaksToggle = GObject.registerClass(
class QuartzTweaksToggle extends QuickSettings.QuickMenuToggle {
    _init() {
        super._init({
            title: 'Tweaks',
            subtitle: 'Quartz',
            iconName: 'preferences-system-symbolic',
            toggleMode: false,
        });

        this._ifaceSettings = new Gio.Settings({schema_id: INTERFACE_SCHEMA});
        this._wmSettings = new Gio.Settings({schema_id: WM_SCHEMA});

        this.menu.setHeader('preferences-system-symbolic', 'Quartz Tweaks');

        this._hotCorners = new PopupMenu.PopupSwitchMenuItem(
            'Hot Corners',
            this._ifaceSettings.get_boolean('enable-hot-corners')
        );
        this._hotCorners.connect('toggled', (_i, state) => {
            this._ifaceSettings.set_boolean('enable-hot-corners', state);
        });
        this.menu.addMenuItem(this._hotCorners);

        const scaleSub = new PopupMenu.PopupSubMenuMenuItem('Text Scaling');
        for (const factor of [1.0, 1.15, 1.25, 1.5]) {
            const si = new PopupMenu.PopupMenuItem(`${Math.round(factor * 100)}%`);
            si.connect('activate', () => {
                this._ifaceSettings.set_double('text-scaling-factor', factor);
            });
            scaleSub.menu.addMenuItem(si);
        }
        this.menu.addMenuItem(scaleSub);

        const btnSub = new PopupMenu.PopupSubMenuMenuItem('Window Buttons');
        for (const [layout, label] of [
            [':minimize,maximize,close', 'Min + Max + Close'],
            [':close', 'Close Only'],
        ]) {
            const wi = new PopupMenu.PopupMenuItem(label);
            wi.connect('activate', () => {
                this._wmSettings.set_string('button-layout', layout);
            });
            btnSub.menu.addMenuItem(wi);
        }
        this.menu.addMenuItem(btnSub);

        const clockSub = new PopupMenu.PopupSubMenuMenuItem('Clock Format');
        for (const [fmt, label] of [
            ['24h', '24-hour'],
            ['12h', '12-hour'],
        ]) {
            const ci = new PopupMenu.PopupMenuItem(label);
            ci.connect('activate', () => {
                this._ifaceSettings.set_string('clock-format', fmt);
            });
            clockSub.menu.addMenuItem(ci);
        }
        this.menu.addMenuItem(clockSub);

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        const secItem = new PopupMenu.PopupImageMenuItem('Security Center', 'security-high-symbolic');
        secItem.connect('activate', () => {
            try {
                GLib.spawn_command_line_async('/usr/bin/quartz-security-center');
            } catch (_e) {
                // Ignore if unavailable.
            }
        });
        this.menu.addMenuItem(secItem);
    }
});

const QuartzQuickIndicator = GObject.registerClass(
class QuartzQuickIndicator extends QuickSettings.SystemIndicator {
    _init() {
        super._init();
        // No top-bar status icon added here so the top bar stays clean;
        // all controls live directly inside the Quick Settings pane.
        this.quickSettingsItems.push(new PowerModeToggle());
        this.quickSettingsItems.push(new NightLightToggle());
        this.quickSettingsItems.push(new QuartzTweaksToggle());
    }
});

export default class QuartzControlsExtension extends Extension {
    enable() {
        this._indicator = new QuartzQuickIndicator();
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
    }

    disable() {
        this._indicator?.quickSettingsItems.forEach(item => item.destroy());
        this._indicator?.destroy();
        this._indicator = null;
    }
}
