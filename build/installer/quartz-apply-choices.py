#!/usr/bin/env python3
"""Apply Quartz installer choices on first boot (--system) and first GNOME login (--user)."""
import argparse
import json
import os
import subprocess
from pathlib import Path

CHOICES_PATH = Path("/etc/quartz/installer-choices.json")


def gset(schema: str, key: str, value: str) -> None:
    if Path("/usr/bin/gsettings").exists():
        subprocess.run(["/usr/bin/gsettings", "set", schema, key, value], check=False)


def load_choices() -> dict:
    if not CHOICES_PATH.is_file():
        return {}
    try:
        data = json.loads(CHOICES_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def apply_system_choices(choices: dict) -> None:
    tier = str(choices.get("domain-tier", "")).strip()
    if tier:
        tier_path = Path("/etc/quartz/default-tier")
        tier_path.parent.mkdir(parents=True, exist_ok=True)
        tier_path.write_text(f"{tier}\n", encoding="utf-8")

    ts_path = Path("/etc/timeshift/timeshift.json")
    if ts_path.is_file() and "daily-snapshots" in choices:
        try:
            ts_data = json.loads(ts_path.read_text(encoding="utf-8"))
            ts_data["schedule_daily"] = "true" if choices["daily-snapshots"] else "false"
            ts_path.write_text(json.dumps(ts_data, indent=2) + "\n", encoding="utf-8")
        except (OSError, json.JSONDecodeError):
            pass

    power = str(choices.get("power-profile", "")).strip()
    if power and Path("/usr/bin/powerprofilesctl").exists():
        subprocess.run(["/usr/bin/powerprofilesctl", "set", power], check=False)

    layout = str(choices.get("input-layout", "")).strip()
    if layout:
        Path("/etc/vconsole.conf").write_text(f"KEYMAP={layout}\n", encoding="utf-8")


def apply_user_choices(choices: dict) -> None:
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    stamp = config_home / "quartz" / "setup-v1"
    if stamp.is_file():
        return

    # Unlock GNOME desktop interactions (overriding 99_quartz.gschema.override).
    gset("org.gnome.mutter", "overlay-key", "Super_L")
    gset("org.gnome.shell.keybindings", "toggle-overview", "['<Super>s']")
    gset("org.gnome.shell.keybindings", "toggle-application-view", "['<Super>a']")
    gset("org.gnome.desktop.interface", "enable-hot-corners", "true" if choices.get("hot-corners", True) else "false")

    if "color-scheme" in choices:
        gset("org.gnome.desktop.interface", "color-scheme", str(choices["color-scheme"]))

    wallpaper = str(choices.get("wallpaper", "")).strip()
    if wallpaper:
        picture = Path(f"/usr/share/backgrounds/quartz/quartz-{wallpaper}.png")
        if picture.is_file():
            uri = picture.as_uri()
            gset("org.gnome.desktop.background", "picture-uri", uri)
            gset("org.gnome.desktop.background", "picture-uri-dark", uri)
            gset("org.gnome.desktop.background", "picture-options", "zoom")

    if choices.get("amoled"):
        # libadwaita reads these named colors, so a tiny user stylesheet is
        # enough to take every window surface to true black. The marker keeps
        # us from overwriting a stylesheet the user wrote themselves.
        marker = "/* Quartz AMOLED */"
        body = "\n".join(
            [
                marker,
                "@define-color window_bg_color #000000;",
                "@define-color window_fg_color #FAFAFA;",
                "@define-color view_bg_color #000000;",
                "@define-color view_fg_color #FAFAFA;",
                "@define-color headerbar_bg_color #000000;",
                "@define-color headerbar_fg_color #FAFAFA;",
                "@define-color sidebar_bg_color #000000;",
                "@define-color sidebar_fg_color #FAFAFA;",
                "@define-color card_bg_color #050506;",
                "@define-color dialog_bg_color #000000;",
                "window, .background { background-color: #000000; }",
                "",
            ]
        )
        for version in ("gtk-4.0", "gtk-3.0"):
            css_dir = config_home / version
            css_file = css_dir / "gtk.css"
            try:
                css_dir.mkdir(parents=True, exist_ok=True)
                if css_file.exists() and marker not in css_file.read_text(encoding="utf-8", errors="ignore"):
                    continue
                css_file.write_text(body, encoding="utf-8")
            except OSError:
                pass
    if "accent-color" in choices:
        gset("org.gnome.desktop.interface", "accent-color", str(choices["accent-color"]))
    if "text-scaling-factor" in choices:
        gset("org.gnome.desktop.interface", "text-scaling-factor", str(choices["text-scaling-factor"]))
    if "clock-format" in choices:
        gset("org.gnome.desktop.interface", "clock-format", str(choices["clock-format"]))
    gset(
        "org.gnome.desktop.wm.preferences",
        "button-layout",
        str(choices.get("button-layout", ":minimize,maximize,close")),
    )
    if "night-light" in choices:
        enabled = "true" if choices["night-light"] else "false"
        gset("org.gnome.settings-daemon.plugins.color", "night-light-enabled", enabled)
        gset("org.gnome.settings-daemon.plugins.color", "night-light-schedule-automatic", enabled)
        gset("org.gnome.settings-daemon.plugins.color", "night-light-temperature", "4000")
    gset("org.gnome.settings-daemon.plugins.power", "ambient-enabled", "true")

    if choices.get("telemetry-off", True):
        gset("org.gnome.desktop.privacy", "report-technical-problems", "false")
        gset("org.gnome.desktop.privacy", "send-software-usage-stats", "false")
    if "location-off" in choices:
        gset("org.gnome.system.location", "enabled", "false" if choices["location-off"] else "true")

    layout = str(choices.get("input-layout", "")).strip()
    if layout:
        gset("org.gnome.desktop.input-sources", "sources", f"[('xkb', '{layout}')]")

    git_name = str(choices.get("git-user-name", "")).strip()
    git_email = str(choices.get("git-user-email", "")).strip()
    if Path("/usr/bin/git").exists():
        if git_name:
            subprocess.run(["/usr/bin/git", "config", "--global", "user.name", git_name], check=False)
        if git_email:
            subprocess.run(["/usr/bin/git", "config", "--global", "user.email", git_email], check=False)

    if choices.get("flathub", True) and Path("/usr/bin/flatpak").exists():
        subprocess.run(
            [
                "/usr/bin/flatpak",
                "remote-add",
                "--user",
                "--if-not-exists",
                "flathub",
                "https://dl.flathub.org/repo/flathub.flatpakrepo",
            ],
            check=False,
        )

    env_dir = config_home / "environment.d"
    ssh_conf = env_dir / "10-quartz-ssh-agent.conf"
    if choices.get("ssh-agent", True):
        env_dir.mkdir(parents=True, exist_ok=True)
        ssh_conf.write_text("SSH_AUTH_SOCK=${XDG_RUNTIME_DIR}/ssh-agent.socket\n", encoding="utf-8")
        if Path("/usr/bin/systemctl").exists():
            subprocess.run(["/usr/bin/systemctl", "--user", "enable", "--now", "ssh-agent.socket"], check=False)
    elif ssh_conf.exists():
        ssh_conf.unlink(missing_ok=True)

    stamp.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp.write_text("applied=1\n", encoding="utf-8")

    if choices.get("launch-security-center", False) and Path("/usr/bin/quartz-security-center").exists():
        subprocess.Popen(["/usr/bin/quartz-security-center"], start_new_session=True)

    if Path("/usr/share/gnome-shell/extensions/quartz-controls@quartz.os").is_dir() and Path("/usr/bin/gnome-extensions").exists():
        subprocess.run(["/usr/bin/gnome-extensions", "enable", "quartz-controls@quartz.os"], check=False)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--system", action="store_true")
    parser.add_argument("--user", action="store_true")
    args = parser.parse_args()
    choices = load_choices()
    if args.system:
        apply_system_choices(choices)
    if args.user:
        apply_user_choices(choices)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
