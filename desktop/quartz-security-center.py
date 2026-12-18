#!/usr/bin/env python3
"""Quartz Security Center.

One friendly place to see how this machine is protected: security domains,
kernel isolation, the tamper-evident audit trail, recovery snapshots, platform
events and the settings that control them.

Everything that talks to the platform runs in a background thread, so the
window never freezes while ``quartz`` is collecting information.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, Gtk, Pango

APP_ID = "org.quartz.SecurityCenter"
APP_VERSION = "0.5.0-beta"
QUARTZ_BIN = os.environ.get("QUARTZ_BIN", "/usr/bin/quartz")
AUTO_REFRESH_SECONDS = 15
STALE_AFTER_SECONDS = 12


# ---------------------------------------------------------------------------
# Friendly design system
# ---------------------------------------------------------------------------

DARK_PALETTE = """
@define-color window_bg_color #000000;
@define-color window_fg_color #f4f4f5;
@define-color muted_fg_color #a1a1aa;
@define-color subtle_fg_color #71717a;
@define-color headerbar_bg_color #0b0b0c;
@define-color headerbar_fg_color #e4e4e7;
@define-color sidebar_bg_color #0b0b0c;
@define-color divider_color #1e1e22;
@define-color card_bg_color #121214;
@define-color card_hover_border #323238;
@define-color view_bg_color #161619;
@define-color view_fg_color #f4f4f5;
@define-color view_hover_color rgba(255, 255, 255, 0.06);
@define-color nav_active_bg #1f1f24;
@define-color nav_active_border #32323a;
@define-color borders #242429;
@define-color accent_bg_color #f4f4f5;
@define-color accent_fg_color #09090b;
@define-color success_bg_color #22c55e;
@define-color success_fg_color #86efac;
@define-color destructive_bg_color #ef4444;
@define-color destructive_fg_color #fecaca;
@define-color button_bg_color #18181b;
@define-color button_hover_color #242429;
@define-color popover_bg_color #141417;
@define-color popover_fg_color #f4f4f5;
"""

LIGHT_PALETTE = """
@define-color window_bg_color #ffffff;
@define-color window_fg_color #111113;
@define-color muted_fg_color #52525b;
@define-color subtle_fg_color #71717a;
@define-color headerbar_bg_color #f5f5f7;
@define-color headerbar_fg_color #18181b;
@define-color sidebar_bg_color #f5f5f7;
@define-color divider_color #e4e4e7;
@define-color card_bg_color #fafafa;
@define-color card_hover_border #d4d4d8;
@define-color view_bg_color #f4f4f5;
@define-color view_fg_color #111113;
@define-color view_hover_color rgba(0, 0, 0, 0.05);
@define-color nav_active_bg #e4e4e7;
@define-color nav_active_border #d4d4d8;
@define-color borders #e4e4e7;
@define-color accent_bg_color #18181b;
@define-color accent_fg_color #ffffff;
@define-color success_bg_color #16a34a;
@define-color success_fg_color #15803d;
@define-color destructive_bg_color #dc2626;
@define-color destructive_fg_color #b91c1c;
@define-color button_bg_color #f4f4f5;
@define-color button_hover_color #e4e4e7;
@define-color popover_bg_color #ffffff;
@define-color popover_fg_color #111113;
"""

BASE_CSS = """
window {
    background-color: @window_bg_color;
    color: @window_fg_color;
    font-family: "Inter", "Adwaita Sans", "Cantarell", "Noto Sans", sans-serif;
}
button {
    background-image: none;
    background-color: @button_bg_color;
    color: @window_fg_color;
    border: 1px solid @borders;
    border-radius: 12px;
    box-shadow: none;
    outline: none;
    transition: transform 150ms cubic-bezier(0.22, 1, 0.36, 1),
                background-color 140ms ease,
                border-color 140ms ease,
                box-shadow 140ms ease;
}
button:hover {
    background-color: @button_hover_color;
    border-color: @card_hover_border;
    transform: scale(1.015);
}
button:active {
    transform: scale(0.97);
    transition: transform 70ms cubic-bezier(0.22, 1, 0.36, 1),
                background-color 70ms ease;
}
headerbar {
    background-image: none;
    background-color: @headerbar_bg_color;
    color: @headerbar_fg_color;
    border-bottom: 1px solid @divider_color;
    box-shadow: none;
    min-height: 44px;
    padding: 0 10px;
}
headerbar button {
    background-image: none;
    background-color: transparent;
    color: @muted_fg_color;
    border: 1px solid transparent;
    border-radius: 10px;
    box-shadow: none;
}
headerbar button:hover {
    background-color: @view_hover_color;
    color: @window_fg_color;
    border-color: transparent;
    transform: scale(1.03);
}
headerbar button:active {
    transform: scale(0.95);
}
.header-breadcrumb {
    font-size: 13px;
    font-weight: 600;
    color: @window_fg_color;
}
.header-breadcrumb-muted {
    font-size: 13px;
    font-weight: 500;
    color: @subtle_fg_color;
}

.sidebar {
    background-color: @sidebar_bg_color;
    border-right: 1px solid @divider_color;
    padding: 12px 10px 12px 10px;
}
.new-domain-btn {
    background-color: @button_bg_color;
    color: @window_fg_color;
    border: 1px solid @borders;
    border-radius: 14px;
    margin: 0 4px;
    padding: 8px 12px;
    font-size: 13px;
    font-weight: 600;
}
.new-domain-btn:hover {
    background-color: @button_hover_color;
    border-color: @card_hover_border;
}
.sidebar-section {
    font-size: 11px;
    font-weight: 600;
    color: @subtle_fg_color;
    padding: 8px 8px 2px 8px;
}
.nav-list {
    background: transparent;
}
.nav-list row {
    border-radius: 14px;
    border: 1px solid transparent;
    padding: 1px 2px;
    margin: 2px 6px;
    transition: background-color 140ms ease,
                border-color 140ms ease,
                transform 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.nav-list row:hover {
    background-color: @view_hover_color;
    transform: scale(1.015);
}
.nav-list row:active {
    transform: scale(0.975);
    transition-duration: 70ms;
}
.nav-list row:selected {
    background-color: @nav_active_bg;
    border: 1px solid @nav_active_border;
}
.nav-row {
    padding: 7px 9px;
}
.nav-row > image {
    color: @muted_fg_color;
    opacity: 0.9;
}
.nav-list row:selected .nav-row > image {
    color: @window_fg_color;
    opacity: 1.0;
}
.nav-label {
    font-size: 13px;
    font-weight: 550;
    color: @muted_fg_color;
}
.nav-list row:selected .nav-label {
    color: @window_fg_color;
    font-weight: 650;
}
.sidebar-footer {
    border-top: 1px solid @divider_color;
    padding-top: 10px;
}
.dot {
    min-width: 9px;
    min-height: 9px;
    border-radius: 999px;
    background-color: @window_fg_color;
    opacity: 0.45;
}
.dot-good {
    background-color: #2ec27e;
    opacity: 1.0;
}
.dot-warn {
    background-color: #e5a50a;
    opacity: 1.0;
}
.dot-bad {
    background-color: @destructive_bg_color;
    opacity: 1.0;
}
.page {
    padding: 24px 28px 32px 28px;
}
.settings-page {
    padding: 18px 24px 28px 24px;
}
settings-page,
.settings-page > * {
    background-color: transparent;
}
.settings-page .page-title {
    font-size: 22px;
}
.settings-page .card {
    background-color: @card_bg_color;
    border-radius: 16px;
}
.settings-page .hero {
    border-radius: 16px;
}
.settings-page .status-bar,
.settings-page headerbar {
    background-color: transparent;
}
.page-title {
    font-size: 26px;
    font-weight: 800;
    letter-spacing: -0.02em;
}
.page-subtitle {
    font-size: 13px;
    color: @window_fg_color;
    opacity: 0.68;
    line-height: 1.35;
}
.card {
    background-color: @card_bg_color;
    border: 1px solid @borders;
    border-radius: 16px;
    padding: 16px;
    box-shadow: none;
    transition: border-color 160ms ease, background-color 160ms ease;
}
.card:hover {
    border-color: @card_hover_border;
}
.hero {
    background-color: @card_bg_color;
    border: 1px solid @borders;
    border-radius: 16px;
    padding: 20px 22px;
}
.hero-title {
    font-size: 23px;
    font-weight: 800;
}
.hero-sub {
    font-size: 13px;
    color: @window_fg_color;
    opacity: 0.76;
}
.card-title {
    font-size: 14px;
    font-weight: 700;
}
.card-subtitle {
    font-size: 12px;
    color: @window_fg_color;
    opacity: 0.68;
}
.section-title {
    font-size: 11px;
    font-weight: 800;
    color: @window_fg_color;
    opacity: 0.68;
}
.muted {
    color: @window_fg_color;
    opacity: 0.68;
}
.small {
    font-size: 11px;
}
.mono {
    font-family: monospace;
    font-size: 11px;
}
.pill {
    border-radius: 999px;
    padding: 2px 10px;
    font-size: 11px;
    font-weight: 700;
    border: 1px solid transparent;
}
.tone-good {
    background-color: alpha(@success_bg_color, 0.16);
    color: @success_fg_color;
    border-color: alpha(@success_bg_color, 0.32);
}
.tone-warn {
    background-color: alpha(#e5a50a, 0.16);
    color: @window_fg_color;
    border-color: alpha(#e5a50a, 0.32);
}
.tone-bad {
    background-color: alpha(@destructive_bg_color, 0.16);
    color: @destructive_fg_color;
    border-color: alpha(@destructive_bg_color, 0.32);
}
.tone-neutral {
    background-color: @view_bg_color;
    color: @window_fg_color;
    border-color: @borders;
}
.kv-key {
    color: @window_fg_color;
    opacity: 0.68;
    font-size: 12px;
}
.kv-value {
    font-size: 13px;
}
.metric-icon {
    color: @accent_bg_color;
    padding-top: 2px;
}
.metric-value {
    font-size: 16px;
    font-weight: 700;
    color: @window_fg_color;
}
.metric-good {
    border-color: alpha(@success_bg_color, 0.32);
}
.metric-warn {
    border-color: alpha(#e5a50a, 0.32);
}
.metric-bad {
    border-color: alpha(@destructive_bg_color, 0.32);
}
.domain-card {
    transition: all 120ms ease;
}
.domain-card:hover {
    border-color: @accent_bg_color;
    background-color: @view_hover_color;
}
button.primary-button {
    background-image: none;
    background-color: @accent_bg_color;
    color: @accent_fg_color;
    border: 1px solid transparent;
    border-radius: 12px;
    padding: 8px 14px;
    font-weight: 700;
    box-shadow: none;
}
button.primary-button:hover {
    background-color: @accent_bg_color;
    filter: brightness(1.06);
}
button.danger-button {
    background-image: none;
    background-color: @destructive_bg_color;
    color: @destructive_fg_color;
    border: 1px solid transparent;
    border-radius: 9px;
    padding: 7px 14px;
    font-weight: 700;
}
button.danger-button:hover {
    background-color: @destructive_bg_color;
    filter: brightness(1.06);
}
button.flat-button {
    background-image: none;
    background-color: @button_bg_color;
    border: 1px solid @borders;
    border-radius: 9px;
    padding: 6px 12px;
}
button.flat-button:hover {
    background-color: @button_hover_color;
}
entry {
    background-color: @view_bg_color;
    color: @view_fg_color;
    border: 1px solid @borders;
    border-radius: 9px;
    padding: 8px 10px;
}
entry:focus {
    border-color: @accent_bg_color;
    box-shadow: 0 0 0 2px alpha(@accent_bg_color, 0.18);
}
dropdown > button {
    background-image: none;
    background-color: @view_bg_color;
    color: @view_fg_color;
    border: 1px solid @borders;
    border-radius: 9px;
    padding: 7px 10px;
}
.status-bar {
    background-color: @window_bg_color;
    border-top: 1px solid @borders;
    padding: 7px 16px;
}
.status-bar label {
    color: @window_fg_color;
}
statusbar,
popover,
menu,
dropdown {
    background-color: @popover_bg_color;
    color: @popover_fg_color;
}
.empty-title {
    font-size: 16px;
    font-weight: 700;
}
.empty-sub {
    font-size: 12px;
    color: @window_fg_color;
    opacity: 0.68;
}
.event-row {
    padding: 8px 0;
    border-bottom: 1px solid @borders;
}
.tile {
    background-color: @card_bg_color;
    border: 1px solid @borders;
    border-radius: 12px;
    padding: 14px;
}
.progress-thin {
    min-height: 6px;
}
"""


# ---------------------------------------------------------------------------
# Command helpers
# ---------------------------------------------------------------------------


@dataclass
class CommandResult:
    args: list[str]
    code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.code == 0

    @property
    def text(self) -> str:
        return (self.stdout or self.stderr).strip()

    def json(self):
        try:
            return json.loads(self.stdout)
        except (TypeError, ValueError):
            return None


def quartz(*args: str) -> list[str]:
    return [QUARTZ_BIN, *args]


def quartz_privileged(*args: str) -> list[str]:
    if os.geteuid() != 0 and shutil.which("pkexec"):
        return ["pkexec", QUARTZ_BIN, *args]
    return [QUARTZ_BIN, *args]


def run_command(args: list[str], timeout: float = 8.0) -> CommandResult:
    try:
        completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return CommandResult(list(args), completed.returncode, completed.stdout, completed.stderr)
    except FileNotFoundError:
        return CommandResult(list(args), 127, "", f"{args[0]} is not installed")
    except subprocess.TimeoutExpired:
        return CommandResult(list(args), 124, "", f"{' '.join(args)} timed out")
    except OSError as exc:
        return CommandResult(list(args), 126, "", str(exc))


def run_async(args: list[str], on_done, timeout: float = 8.0) -> None:
    """Run a command in the background and deliver its result on the GTK loop."""

    def worker() -> None:
        GLib.idle_add(on_done, run_command(args, timeout))

    threading.Thread(target=worker, daemon=True).start()


def open_settings(panel: str | None = None) -> None:
    """Open GNOME Settings, optionally on a specific panel, with graceful fallback."""
    candidates: list[list[str]] = []
    binary = shutil.which("gnome-control-center")
    if binary and panel:
        candidates.append([binary, panel])
    if binary:
        candidates.append([binary])
    candidates.append(["gio", "open", "settings://"])

    def worker() -> None:
        for command in candidates:
            if shutil.which(command[0]) is None:
                continue
            try:
                proc = subprocess.Popen(command, start_new_session=True)
            except OSError:
                continue
            # A wrong panel id exits immediately; fall through to plain Settings.
            time.sleep(0.35)
            if proc.poll() in (None, 0):
                return

    threading.Thread(target=worker, daemon=True).start()


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def human_bytes(value) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


def human_time(value) -> str:
    if not isinstance(value, str):
        return str(value)
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - stamp.astimezone(timezone.utc)
        seconds = delta.total_seconds()
        if seconds < 60:
            return "just now"
        if seconds < 3600:
            return f"{int(seconds // 60)} min ago"
        if seconds < 86_400:
            return f"{int(seconds // 3600)} h ago"
        return stamp.astimezone().strftime("%d %b %H:%M")
    except (ValueError, TypeError):
        return value


def human_event(kind) -> str:
    if isinstance(kind, str):
        return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", kind)
    if isinstance(kind, dict) and kind:
        name, extra = next(iter(kind.items()))
        suffix = f" ({extra})" if extra else ""
        return human_event(name) + suffix
    return str(kind)


def api_version(value) -> str:
    if isinstance(value, dict):
        return f"v{value.get('major', 0)}.{value.get('minor', 0)}"
    return str(value)


def network_label(value) -> str:
    if isinstance(value, dict) and value:
        name, hosts = next(iter(value.items()))
        if name == "EgressProxyAllowList":
            return "Proxy allow-list" + (f" ({len(hosts)} host(s))" if hosts else " (no hosts)")
        return human_event(name)
    return human_event(value)


def tier_label(value) -> str:
    return human_event(value) if isinstance(value, str) else str(value)


def state_tone(state: str) -> str:
    if state in ("Active", "Ready"):
        return "good"
    if state in ("Degraded", "Quarantined"):
        return "warn"
    if state in ("Destroyed", "Terminating", "Archived"):
        return "bad"
    return "neutral"


def event_icon(kind) -> str:
    name = next(iter(kind)) if isinstance(kind, dict) and kind else str(kind)
    for prefix, icon in (
        ("Domain", "drive-harddisk-symbolic"),
        ("Execution", "system-run-symbolic"),
        ("Process", "system-run-symbolic"),
        ("Principal", "avatar-default-symbolic"),
        ("Authorization", "security-high-symbolic"),
        ("Capability", "dialog-password-symbolic"),
        ("Delegation", "emblem-system-symbolic"),
        ("Resource", "utilities-system-monitor-symbolic"),
        ("Canary", "security-high-symbolic"),
        ("Audit", "document-open-recent-symbolic"),
        ("Persistence", "drive-harddisk-symbolic"),
        ("Correction", "document-edit-symbolic"),
        ("Backend", "emblem-system-symbolic"),
    ):
        if name.startswith(prefix):
            return icon
    return "emblem-system-symbolic"


# ---------------------------------------------------------------------------
# Small widget builders
# ---------------------------------------------------------------------------


def make_label(
    text: str = "",
    css: str | None = None,
    *,
    wrap: bool = False,
    xalign: float = 0.0,
    ellipsize: bool = False,
) -> Gtk.Label:
    label = Gtk.Label(label=text, xalign=xalign)
    if wrap:
        label.set_wrap(True)
        label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    if ellipsize:
        label.set_ellipsize(Pango.EllipsizeMode.END)
        label.set_hexpand(True)
    if css:
        for name in css.split():
            label.add_css_class(name)
    return label


def make_icon(name: str, size: int = 16) -> Gtk.Image:
    icon = Gtk.Image.new_from_icon_name(name)
    icon.set_pixel_size(size)
    return icon


def make_button(
    text: str | None = None,
    icon_name: str | None = None,
    css: str | None = None,
    tooltip: str | None = None,
) -> Gtk.Button:
    button = Gtk.Button()
    if text is not None:
        button.set_label(text)
    elif icon_name is not None:
        button.set_child(make_icon(icon_name, 16))
    if css:
        for name in css.split():
            button.add_css_class(name)
    if tooltip:
        button.set_tooltip_text(tooltip)
    return button


def pill(text: str, tone: str = "neutral") -> Gtk.Label:
    label = make_label(text, f"pill tone-{tone}")
    label.set_valign(Gtk.Align.CENTER)
    return label


def stack_row(*children, spacing: int = 10, hexpand: bool = False) -> Gtk.Box:
    row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=spacing)
    if hexpand:
        row.set_hexpand(True)
    for child in children:
        row.append(child)
    return row


def spacer() -> Gtk.Box:
    box = Gtk.Box()
    box.set_hexpand(True)
    return box


def kv_row(key: str, value: str, tone: str | None = None) -> Gtk.Box:
    row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
    key_label = make_label(key, "kv-key")
    key_label.set_size_request(180, -1)
    row.append(key_label)
    if tone:
        row.append(pill(value, tone))
    else:
        row.append(make_label(value, "kv-value", wrap=True))
    return row


class Card(Gtk.Box):
    """A rounded section with an optional title and subtitle."""

    def __init__(self, title: str | None = None, subtitle: str | None = None, icon_name: str | None = None):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.add_css_class("card")
        if title is not None:
            header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            if icon_name:
                header.append(make_icon(icon_name, 18))
            titles = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            titles.append(make_label(title, "card-title"))
            if subtitle:
                titles.append(make_label(subtitle, "card-subtitle", wrap=True))
            header.append(titles)
            self.append(header)
        self.body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.append(self.body)

    def add(self, widget: Gtk.Widget) -> Gtk.Widget:
        self.body.append(widget)
        return widget


def clear_container(container: Gtk.Widget) -> None:
    while (child := container.get_first_child()) is not None:
        container.remove(child)


def empty_state(icon_name: str, title: str, subtitle: str, action: Gtk.Widget | None = None) -> Gtk.Box:
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    box.set_valign(Gtk.Align.CENTER)
    icon = make_icon(icon_name, 42)
    icon.add_css_class("empty-icon")
    icon.set_halign(Gtk.Align.CENTER)
    box.append(icon)
    heading = make_label(title, "empty-title", xalign=0.5)
    heading.set_halign(Gtk.Align.CENTER)
    box.append(heading)
    sub = make_label(subtitle, "empty-sub", wrap=True, xalign=0.5)
    sub.set_halign(Gtk.Align.CENTER)
    box.append(sub)
    if action is not None:
        action.set_halign(Gtk.Align.CENTER)
        box.append(action)
    return box


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------


class Page(Gtk.ScrolledWindow):
    page_name = "page"
    page_title = "Page"
    page_icon = "emblem-system-symbolic"

    def __init__(self, window: "SecurityCenterWindow"):
        super().__init__()
        self.window = window
        self.refreshed_at = 0.0
        self.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        self.body.add_css_class("page")
        if getattr(window, "embedded", False):
            self.body.add_css_class("settings-page")
        self.body.set_halign(Gtk.Align.CENTER)
        self.body.set_size_request(780, -1)
        self.set_child(self.body)

    def refresh(self) -> None:
        self.refreshed_at = time.monotonic()

    def on_shown(self) -> None:
        if time.monotonic() - self.refreshed_at > STALE_AFTER_SECONDS:
            self.refresh()

    def add_header(self, title: str, subtitle: str) -> None:
        header = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        header.append(make_label(title, "page-title"))
        header.append(make_label(subtitle, "page-subtitle", wrap=True))
        self.body.append(header)


class OverviewPage(Page):
    page_name = "overview"
    page_title = "Overview"
    page_icon = "go-home-symbolic"

    def __init__(self, window: "SecurityCenterWindow"):
        super().__init__(window)
        self.add_header("Your system at a glance", "A plain-language summary of what is protecting this machine right now.")

        self.hero = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.hero.add_css_class("hero")
        self.hero_title = make_label("Checking your system...", "hero-title")
        self.hero_sub = make_label(
            "Collecting the latest security status from the platform.",
            "hero-sub",
            wrap=True,
        )
        self.hero_pills = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.hero.append(self.hero_title)
        self.hero.append(self.hero_sub)
        self.hero.append(self.hero_pills)
        self.body.append(self.hero)

        self.metrics = Gtk.Grid(column_homogeneous=True, column_spacing=10, row_spacing=10)
        self.metric_domains = self._metric_card("drive-harddisk-symbolic", "Domains", "Checking...")
        self.metric_isolation = self._metric_card("security-high-symbolic", "Isolation", "Checking...")
        self.metric_audit = self._metric_card("document-open-recent-symbolic", "Audit trail", "Checking...")
        self.metrics.attach(self.metric_domains, 0, 0, 1, 1)
        self.metrics.attach(self.metric_isolation, 1, 0, 1, 1)
        self.metrics.attach(self.metric_audit, 2, 0, 1, 1)
        self.body.append(self.metrics)

        actions = Card("Quick actions", "Things you may want to do next.", "system-run-symbolic")
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        domains = make_button("Manage domains", "drive-harddisk-symbolic", "primary-button")
        domains.connect("clicked", lambda _b: self.window.go("domains"))
        settings = make_button("Open GNOME Settings", "preferences-system-symbolic", "flat-button")
        settings.connect("clicked", lambda _b: open_settings())
        recheck = make_button("Re-check everything", "view-refresh-symbolic", "flat-button")
        recheck.connect("clicked", lambda _b: self.refresh())
        row.append(domains)
        row.append(settings)
        row.append(recheck)
        actions.add(row)
        self.body.append(actions)

        self.activity = Card("Recent activity", "The newest platform events, explained.", "document-open-recent-symbolic")
        self.activity_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        self.activity.add(self.activity_list)
        self.body.append(self.activity)

        explainer = Card("What is a domain?", None, "security-high-symbolic")
        explainer.add(
            make_label(
                "A domain is a supervised sandbox for an app or an agent. Each one gets its own "
                "process view, resource limits and network policy, so a problem in one domain "
                "cannot quietly spread to the rest of your computer. Create as many as you like; "
                "the ones you create live under Domains.",
                "muted",
                wrap=True,
            )
        )
        self.body.append(explainer)

    def refresh(self) -> None:
        super().refresh()
        self.hero_title.set_text("Checking your system...")
        self.hero_sub.set_text("Collecting the latest security status from the platform.")
        run_async(quartz("daemon-status", "--json"), self._on_daemon)
        run_async(quartz("domain", "list", "--json"), self._on_domains)
        run_async(quartz("probe", "--json"), self._on_probe)
        run_async(quartz("events", "--json"), self._on_events)

    def _metric_card(self, icon_name: str, title: str, value: str) -> Gtk.Box:
        card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        card.add_css_class("card")
        icon = make_icon(icon_name, 20)
        icon.add_css_class("metric-icon")
        card.append(icon)
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        label = make_label(title, "kv-key")
        value_label = make_label(value, "metric-value")
        text.append(label)
        text.append(value_label)
        card.append(text)
        card.value_label = value_label
        return card

    def _set_pills(self, entries: list[tuple[str, str]]) -> None:
        clear_container(self.hero_pills)
        for text, tone in entries:
            self.hero_pills.append(pill(text, tone))

    def _on_daemon(self, result: CommandResult) -> bool:
        data = result.json()
        if result.ok and isinstance(data, dict):
            backend = data.get("backend", {})
            name = backend.get("backend_name", "Linux backend") if isinstance(backend, dict) else str(backend)
            self.window.set_daemon_online(True, name)
        else:
            self.window.set_daemon_online(False, result.text or "Daemon not reachable")
        return False

    def _on_domains(self, result: CommandResult) -> bool:
        data = result.json()
        if not result.ok or not isinstance(data, list):
            self.hero_title.set_text("The platform is not reachable")
            self.hero_sub.set_text(
                result.text or "Start quartzd, then press Re-check everything."
            )
            self._set_pills([("Daemon offline", "bad")])
            return False
        active = sum(1 for d in data if d.get("actual_state") in ("Active", "Ready"))
        degraded = sum(1 for d in data if d.get("actual_state") in ("Degraded", "Quarantined"))
        if degraded:
            self.hero_title.set_text("A few things need your attention")
            self.hero_sub.set_text(
                f"{degraded} domain(s) are degraded or quarantined. Open Domains to review them."
            )
        else:
            self.hero_title.set_text("Your system is protected")
            self.hero_sub.set_text(
                "Domains are healthy and the platform is answering. Review the details below."
            )
        self.metric_domains.value_label.set_text(f"{len(data)} total · {active} active")
        self.metric_domains.add_css_class("metric-good" if not degraded else "metric-warn")
        self._set_pills(
            [
                (f"{len(data)} domain(s)", "good" if not degraded else "warn"),
                (f"{active} running", "good" if active else "neutral"),
            ]
        )
        return False

    def _on_probe(self, result: CommandResult) -> bool:
        data = result.json()
        if not result.ok or not isinstance(data, dict):
            return False
        controls = [
            data.get("namespaces"),
            data.get("cgroups_v2"),
            data.get("seccomp"),
            data.get("landlock"),
            data.get("netns_egress_proxy"),
        ]
        strong = sum(1 for value in controls if value == "Enforced")
        limited = sum(1 for value in controls if value == "Degraded")
        if strong == len(controls):
            self.hero_pills.append(pill("Isolation protected", "good"))
            self.metric_isolation.value_label.set_text("All controls enforced")
            self.metric_isolation.add_css_class("metric-good")
        elif limited:
            self.hero_pills.append(pill("Isolation limited", "warn"))
            self.metric_isolation.value_label.set_text("Some controls limited")
            self.metric_isolation.add_css_class("metric-warn")
        else:
            self.hero_pills.append(pill("Isolation unavailable", "bad"))
            self.metric_isolation.value_label.set_text("Needs attention")
            self.metric_isolation.add_css_class("metric-bad")
        return False

    def _on_events(self, result: CommandResult) -> bool:
        clear_container(self.activity_list)
        data = result.json()
        if not result.ok or not isinstance(data, list):
            self.activity_list.append(
                make_label(result.text or "No audit trail is available yet.", "muted", wrap=True)
            )
            return False
        if not data:
            self.activity_list.append(
                make_label("Nothing has happened yet. Events appear here as the platform works.", "muted", wrap=True)
            )
            return False
        self.metric_audit.value_label.set_text(f"{len(data)} recorded events")
        self.metric_audit.add_css_class("metric-good")
        for event in list(reversed(data))[:5]:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("event-row")
            row.append(make_icon(event_icon(event.get("event_type")), 16))
            text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
            text.set_hexpand(True)
            text.append(make_label(human_event(event.get("event_type", "Event")), "kv-value"))
            text.append(make_label(human_time(event.get("timestamp", "")), "muted small"))
            row.append(text)
            self.activity_list.append(row)
        return False


class DomainsPage(Page):
    page_name = "domains"
    page_title = "Domains"
    page_icon = "drive-harddisk-symbolic"

    def __init__(self, window: "SecurityCenterWindow"):
        super().__init__(window)
        self.domains: list[dict] = []
        self._busy = False

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        titles = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        titles.set_hexpand(True)
        titles.append(make_label("Domains", "page-title"))
        titles.append(
            make_label(
                "Supervised sandboxes for your apps and agents. Each card shows what it can do right now.",
                "page-subtitle",
                wrap=True,
            )
        )
        header.append(titles)
        new_button = make_button("New domain", "document-new-symbolic", "primary-button")
        new_button.connect("clicked", self._on_new_domain)
        header.append(new_button)
        self.body.append(header)

        self.banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.banner.add_css_class("card")
        self.banner_label = make_label("", "muted", wrap=True)
        self.banner_label.set_hexpand(True)
        self.banner.append(self.banner_label)
        self.banner.set_visible(False)
        self.body.append(self.banner)

        self.list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.body.append(self.list_box)

    def refresh(self) -> None:
        super().refresh()
        if self._busy:
            return
        self._busy = True
        run_async(quartz("domain", "list", "--json"), self._on_loaded)

    def _on_loaded(self, result: CommandResult) -> bool:
        self._busy = False
        clear_container(self.list_box)
        data = result.json()
        if not result.ok or not isinstance(data, list):
            self.banner.set_visible(True)
            self.banner_label.set_text(
                result.text
                or "The platform daemon is not running, so domains cannot be listed."
            )
            self.list_box.append(
                empty_state(
                    "dialog-warning-symbolic",
                    "The platform is offline",
                    "Start quartzd, then refresh this page.",
                )
            )
            return False
        self.banner.set_visible(False)
        self.domains = data
        if not data:
            create = make_button("Create your first domain", "document-new-symbolic", "primary-button")
            create.connect("clicked", self._on_new_domain)
            self.list_box.append(
                empty_state(
                    "drive-harddisk-symbolic",
                    "No domains yet",
                    "A domain keeps an app or agent contained. It only takes a moment to create one.",
                    create,
                )
            )
            return False
        for domain in data:
            self.list_box.append(self._domain_card(domain))
        return False

    def _domain_card(self, domain: dict) -> Gtk.Widget:
        spec = domain.get("spec", {}) if isinstance(domain.get("spec"), dict) else {}
        label = spec.get("label") or "Unnamed domain"
        domain_id = str(domain.get("id", ""))
        desired = domain.get("desired_state", "?")
        actual = domain.get("actual_state", "?")
        canary = domain.get("last_canary") or {}

        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=9)
        card.add_css_class("card domain-card")

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        top.append(make_icon("drive-harddisk-symbolic", 18))
        title = make_label(str(label), "card-title")
        title.set_hexpand(True)
        top.append(title)
        top.append(pill(tier_label(spec.get("requested_tier", "Standard")), "neutral"))
        top.append(pill(f"Actual: {human_event(actual)}", state_tone(str(actual))))
        if canary:
            top.append(
                pill("Canary passed" if canary.get("passed") else "Canary failed",
                     "good" if canary.get("passed") else "bad")
            )
        else:
            top.append(pill("Not checked yet", "neutral"))
        card.append(top)

        meta = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        meta.append(make_label(domain_id, "mono muted", ellipsize=True))
        meta.append(pill(f"Wanted: {human_event(desired)}", "neutral"))
        meta.append(pill(network_label(spec.get("network_mode", "DefaultDeny")), "neutral"))
        card.append(meta)

        if canary.get("details"):
            card.append(make_label(str(canary["details"]), "muted small", wrap=True))

        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        check = make_button("Check", "security-high-symbolic", "flat-button", "Run the isolation canary")
        check.connect("clicked", lambda _b, d=domain: self._run_action(["domain", "canary", str(d.get("id"))], "Canary check"))
        actions.append(check)

        if actual in ("Active", "Ready"):
            freeze = make_button("Freeze", "media-playback-pause-symbolic", "flat-button", "Pause the domain")
            freeze.connect("clicked", lambda _b, d=domain: self._run_action(["domain", "freeze", str(d.get("id"))], "Freeze"))
            actions.append(freeze)
        elif actual == "Suspended":
            resume = make_button("Resume", "media-playback-start-symbolic", "flat-button", "Resume the domain")
            resume.connect("clicked", lambda _b, d=domain: self._run_action(["domain", "resume", str(d.get("id"))], "Resume"))
            actions.append(resume)

        quarantine = make_button("Quarantine", "security-medium-symbolic", "flat-button", "Isolate and freeze this domain")
        quarantine.connect("clicked", lambda _b, d=domain: self._run_action(["domain", "quarantine", str(d.get("id"))], "Quarantine"))
        actions.append(quarantine)

        details = make_button("Details", "dialog-information-symbolic", "flat-button")
        details.connect("clicked", lambda _b, d=domain: self._show_details(d))
        actions.append(details)

        terminate = make_button("Terminate", "user-trash-symbolic", "danger-button")
        terminate.connect("clicked", lambda _b, d=domain: self._confirm_terminate(d))
        actions.append(terminate)

        actions.set_halign(Gtk.Align.END)
        card.append(actions)
        return card

    def _run_action(self, args: list[str], label: str) -> None:
        if self._busy:
            self.window.notify("Please wait for the current action to finish.", "warn")
            return
        self._busy = True
        self.window.notify(f"{label}: working...", "neutral")

        def done(result: CommandResult) -> bool:
            self._busy = False
            if result.ok:
                self.window.notify(f"{label} completed.", "good")
            else:
                self.window.notify(f"{label} failed: {result.text}", "bad")
            self.refresh()
            return False

        run_async(quartz(*args), done, timeout=20)

    def _confirm_terminate(self, domain: dict) -> None:
        spec = domain.get("spec", {}) if isinstance(domain.get("spec"), dict) else {}
        label = spec.get("label") or domain.get("id")
        confirm_dialog(
            self.window,
            "Terminate domain?",
            f"This permanently removes \u201c{label}\u201d and stops everything running inside it. "
            "Files in shared workspaces are not deleted.",
            "Terminate",
            lambda: self._run_action(["domain", "terminate", str(domain.get("id"))], "Terminate"),
        )

    def _show_details(self, domain: dict) -> None:
        spec = domain.get("spec", {}) if isinstance(domain.get("spec"), dict) else {}
        budget = spec.get("budget", {}) if isinstance(spec.get("budget"), dict) else {}
        canary = domain.get("last_canary") or {}
        dialog = dialog_window(self.window, f"Domain: {spec.get('label', 'details')}", 640)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        content.append(kv_row("Identifier", str(domain.get("id", ""))))
        content.append(kv_row("Isolation tier", tier_label(spec.get("requested_tier", "Standard"))))
        content.append(kv_row("Wanted state", human_event(domain.get("desired_state", "?"))))
        content.append(kv_row("Actual state", human_event(domain.get("actual_state", "?")), state_tone(str(domain.get("actual_state", "")))))
        content.append(kv_row("Generation", str(domain.get("generation", "?"))))
        content.append(kv_row("Network policy", network_label(spec.get("network_mode", "DefaultDeny"))))
        content.append(kv_row("Created", human_time(domain.get("created_at", ""))))
        content.append(kv_row("Updated", human_time(domain.get("updated_at", ""))))
        content.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
        content.append(make_label("Resource budget", "card-title"))
        content.append(kv_row("CPU", f"{budget.get('cpu_millicores', '-')} millicores"))
        content.append(kv_row("Memory", human_bytes(budget.get("memory_bytes", 0))))
        content.append(kv_row("Processes", str(budget.get("max_pids", "-"))))
        content.append(kv_row("Storage", human_bytes(budget.get("storage_bytes", 0))))
        content.append(kv_row("Wall clock", f"{budget.get('wall_clock_secs', '-')} s"))
        content.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
        content.append(make_label("Isolation canary", "card-title"))
        if canary:
            content.append(kv_row("Result", "Passed" if canary.get("passed") else "Failed", "good" if canary.get("passed") else "bad"))
            content.append(kv_row("Host files hidden", "Yes" if canary.get("host_path_denied") else "No", "good" if canary.get("host_path_denied") else "warn"))
            content.append(kv_row("Network confined", "Yes" if canary.get("network_loopback_denied") else "No", "good" if canary.get("network_loopback_denied") else "warn"))
            content.append(kv_row("Privilege escalation blocked", "Yes" if canary.get("privilege_escalation_denied") else "No", "good" if canary.get("privilege_escalation_denied") else "warn"))
            content.append(kv_row("Read-only mounts protected", "Yes" if canary.get("readonly_mount_write_denied") else "No", "good" if canary.get("readonly_mount_write_denied") else "warn"))
            content.append(kv_row("Details", str(canary.get("details", ""))))
        else:
            content.append(make_label("The canary has not been run for this domain yet.", "muted", wrap=True))
        if domain.get("residuals"):
            content.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
            content.append(make_label("Leftover resources", "card-title"))
            for residual in domain["residuals"]:
                content.append(kv_row("Residual", str(residual), "warn"))

        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        buttons.set_halign(Gtk.Align.END)
        copy = make_button("Copy ID", "edit-copy-symbolic", "flat-button")
        copy.connect("clicked", lambda _b: self.window.copy_text(str(domain.get("id", ""))))
        snapshot = make_button("Snapshot", "document-save-symbolic", "flat-button")
        snapshot.connect(
            "clicked",
            lambda _b: (
                dialog.close(),
                self._run_action(["domain", "snapshot", str(domain.get("id")), "--label", "manual"], "Snapshot"),
            ),
        )
        restore = make_button("Restore", "document-revert-symbolic", "flat-button")
        restore.connect(
            "clicked",
            lambda _b: (
                dialog.close(),
                confirm_dialog(
                    self.window,
                    "Restore domain?",
                    "The domain is quarantined and its state is replaced with the 'manual' snapshot. "
                    "Running work inside it stops.",
                    "Restore",
                    lambda: self._run_action(["domain", "restore", str(domain.get("id")), "--label", "manual"], "Restore"),
                ),
            ),
        )
        close = make_button("Close", None, "primary-button")
        close.connect("clicked", lambda _b: dialog.close())
        buttons.append(copy)
        buttons.append(snapshot)
        buttons.append(restore)
        buttons.append(close)
        content.append(buttons)

        dialog.set_child(content)
        dialog.present()

    def _on_new_domain(self, _button=None) -> None:
        dialog = dialog_window(self.window, "Create a domain", 460)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        content.append(
            make_label(
                "Give the domain a short name. It is shown in lists and in the audit trail.",
                "muted",
                wrap=True,
            )
        )
        label_entry = Gtk.Entry()
        label_entry.set_placeholder_text("e.g. browser-work")
        content.append(make_label("Name", "kv-key"))
        content.append(label_entry)
        content.append(make_label("Isolation tier", "kv-key"))
        tier = Gtk.DropDown.new_from_strings(["standard", "strict", "degraded"])
        content.append(tier)
        degraded = Gtk.CheckButton(label="Allow a reduced profile if kernel controls are unavailable")
        degraded.set_active(False)
        content.append(degraded)

        spinner = Gtk.Spinner()
        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        buttons.set_halign(Gtk.Align.END)
        cancel = make_button("Cancel", None, "flat-button")
        cancel.connect("clicked", lambda _b: dialog.close())
        create = make_button("Create & provision", "document-new-symbolic", "primary-button")
        buttons.append(spinner)
        buttons.append(cancel)
        buttons.append(create)
        content.append(buttons)
        dialog.set_child(content)

        def do_create(_button=None) -> None:
            name = label_entry.get_text().strip()
            if not name:
                self.window.notify("Give the domain a name first.", "warn")
                return
            item = tier.get_selected_item()
            tier_name = item.get_string() if item else "standard"
            args = ["domain", "create", name, "--tier", tier_name]
            if degraded.get_active() or tier_name == "degraded":
                args.append("--allow-degraded")
            create.set_sensitive(False)
            spinner.start()

            def done(result: CommandResult) -> bool:
                spinner.stop()
                create.set_sensitive(True)
                if result.ok:
                    dialog.close()
                    self.window.notify(f"Domain \u201c{name}\u201d created.", "good")
                    self.refresh()
                else:
                    self.window.notify(f"Could not create the domain: {result.text}", "bad")
                return False

            run_async(quartz(*args), done, timeout=30)

        create.connect("clicked", do_create)
        label_entry.connect("activate", do_create)
        dialog.present()
        label_entry.grab_focus()


class IsolationPage(Page):
    page_name = "isolation"
    page_title = "Isolation"
    page_icon = "security-high-symbolic"

    CONTROLS = (
        ("namespaces", "Process isolation", "Keeps every workload in its own view of the system."),
        ("cgroups_v2", "Resource limits", "Caps CPU, memory and process counts."),
        ("seccomp", "System-call filter", "Blocks dangerous kernel calls."),
        ("landlock", "Filesystem sandbox", "Restricts which files a workload can touch."),
        ("netns_egress_proxy", "Network isolation", "Controls what a workload can reach."),
        ("rootless", "Rootless operation", "Runs without host administrator power."),
        ("pidfd", "Process tracking", "Follows processes without PID-reuse races."),
    )

    HARDENING = (
        ("kernel.kptr_restrict", 2, "Kernel pointers hidden", "Makes kernel addresses opaque to attackers."),
        ("kernel.dmesg_restrict", 1, "Kernel logs restricted", "Only administrators can read the kernel ring buffer."),
        ("kernel.unprivileged_bpf_disabled", 1, "Unprivileged BPF blocked", "Stops unprivileged packet filters from reaching the kernel."),
        ("kernel.yama.ptrace_scope", 2, "Process tracing restricted", "One process cannot inspect another unless it is a parent."),
        ("fs.protected_hardlinks", 1, "Hard links protected", "Prevents link-based attacks on files you own."),
        ("fs.protected_symlinks", 1, "Symbolic links protected", "Prevents symlink races in shared directories."),
        ("net.ipv4.conf.all.rp_filter", 1, "Spoofed packets dropped", "Reverse-path filtering rejects forged source addresses."),
    )

    def __init__(self, window: "SecurityCenterWindow"):
        super().__init__(window)
        self.add_header(
            "Isolation & hardening",
            "What the kernel is doing to keep workloads apart, and the small settings that make it stronger.",
        )
        self.caps_card = Card("Kernel isolation", "Reported honestly by the Linux backend.", "security-high-symbolic")
        self.caps_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.caps_card.add(self.caps_list)
        self.body.append(self.caps_card)

        self.daemon_card = Card("Platform daemon", "quartzd coordinates domains and the audit trail.", "system-run-symbolic")
        self.daemon_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.daemon_card.add(self.daemon_list)
        self.body.append(self.daemon_card)

        self.hardening_card = Card(
            "Kernel hardening",
            "Live values from /proc/sys. A shield means the recommended value is active.",
            "preferences-system-symbolic",
        )
        self.hardening_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.hardening_card.add(self.hardening_list)
        self.body.append(self.hardening_card)

        refresh = make_button("Re-check", "view-refresh-symbolic", "flat-button")
        refresh.connect("clicked", lambda _b: self.refresh())
        refresh.set_halign(Gtk.Align.START)
        self.body.append(refresh)

    def refresh(self) -> None:
        super().refresh()
        run_async(quartz("probe", "--json"), self._on_probe)
        run_async(quartz("daemon-status", "--json"), self._on_daemon)
        self._render_hardening()

    def _on_probe(self, result: CommandResult) -> bool:
        clear_container(self.caps_list)
        data = result.json() if result.ok else None
        if not isinstance(data, dict):
            self.caps_list.append(make_label(result.text or "The backend did not answer.", "muted", wrap=True))
            return False
        self.caps_list.append(kv_row("Backend", str(data.get("backend_name", "unknown"))))
        for key, title, description in self.CONTROLS:
            value = data.get(key, "Unsupported")
            tone = {"Enforced": "good", "Degraded": "warn", "Unsupported": "bad"}.get(value, "neutral")
            wording = {"Enforced": "Protected", "Degraded": "Limited", "Unsupported": "Unavailable"}.get(value, str(value))
            row = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
            top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            top.append(make_label(title, "kv-value"))
            top.append(spacer())
            top.append(pill(wording, tone))
            row.append(top)
            row.append(make_label(description, "muted small", wrap=True))
            self.caps_list.append(row)
        if data.get("supports_freeze"):
            self.caps_list.append(kv_row("Freeze support", "Available", "good"))
        else:
            self.caps_list.append(kv_row("Freeze support", "Not available (uses process signals)", "warn"))
        return False

    def _on_daemon(self, result: CommandResult) -> bool:
        clear_container(self.daemon_list)
        data = result.json() if result.ok else None
        if not isinstance(data, dict):
            self.daemon_list.append(kv_row("Status", "Not running", "bad"))
            self.daemon_list.append(make_label(result.text or "Start quartzd to manage domains.", "muted", wrap=True))
            return False
        backend = data.get("backend", {})
        self.daemon_list.append(kv_row("Status", "Running", "good"))
        self.daemon_list.append(kv_row("API version", api_version(data.get("api_version"))))
        self.daemon_list.append(kv_row("Connected user", f"uid {data.get('peer_uid', '?')}"))
        if isinstance(backend, dict):
            self.daemon_list.append(kv_row("Backend", str(backend.get("backend_name", "Linux backend"))))
        return False

    def _render_hardening(self) -> None:
        clear_container(self.hardening_list)
        for key, expected, title, description in self.HARDENING:
            path = Path("/proc/sys") / key.replace(".", "/")
            try:
                raw = path.read_text(encoding="utf-8").strip()
                value = int(raw)
            except (OSError, ValueError):
                raw = "unreadable"
                value = None
            if value is None:
                tone, wording = "neutral", f"Unknown ({raw})"
            elif key == "kernel.yama.ptrace_scope":
                tone, wording = ("good", "Restricted") if value >= expected else ("warn", f"Scope {value}")
            elif value >= expected:
                tone, wording = "good", f"On ({value})"
            else:
                tone, wording = "warn", f"Off ({value})"
            row = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
            top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            top.append(make_label(title, "kv-value"))
            top.append(spacer())
            top.append(pill(wording, tone))
            row.append(top)
            row.append(make_label(f"{description}  \u00b7  {key}", "muted small", wrap=True))
            self.hardening_list.append(row)


class AuditPage(Page):
    page_name = "audit"
    page_title = "Audit & Recovery"
    page_icon = "document-open-recent-symbolic"

    def __init__(self, window: "SecurityCenterWindow"):
        super().__init__(window)
        self.add_header(
            "Audit & recovery",
            "The tamper-evident record of what happened, plus the snapshots that let you go back.",
        )
        self.audit_card = Card("Audit trail", "Every platform event is chained so edits are detectable.", "document-open-recent-symbolic")
        self.audit_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.audit_card.add(self.audit_list)
        self.body.append(self.audit_card)

        self.store_card = Card("Immutable package store", "Content-addressed packages and generations.", "drive-harddisk-symbolic")
        self.store_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.store_card.add(self.store_list)
        self.body.append(self.store_card)

        self.snapshot_card = Card("Recovery snapshots", "Timeshift and Btrfs are checked on the host.", "document-save-symbolic")
        self.snapshot_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.snapshot_card.add(self.snapshot_list)
        self.body.append(self.snapshot_card)

        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        verify = make_button("Verify as Administrator", "view-refresh-symbolic", "flat-button")
        verify.connect("clicked", lambda _b: self.refresh(elevated=True))
        bundle = make_button("Export support bundle", "document-save-symbolic", "primary-button")
        bundle.connect("clicked", lambda _b: self._export_bundle())
        actions.append(verify)
        actions.append(bundle)
        self.body.append(actions)

    def refresh(self, elevated: bool = False) -> None:
        super().refresh()
        if os.geteuid() == 0 or elevated:
            run_async(quartz_privileged("verify-audit"), self._on_audit, timeout=20)
            run_async(quartz_privileged("pkg", "verify"), self._on_store, timeout=30)
        else:
            clear_container(self.audit_list)
            self.audit_list.append(kv_row("Chain", "Administrator required", "warn"))
            self.audit_list.append(
                make_label(
                    "Click 'Verify as Administrator' below to verify the tamper-evident audit chain.",
                    "muted small",
                    wrap=True,
                )
            )
            clear_container(self.store_list)
            self.store_list.append(kv_row("Store", "Administrator required", "warn"))
            self.store_list.append(
                make_label(
                    "Click 'Verify as Administrator' below to verify immutable package blobs.",
                    "muted small",
                    wrap=True,
                )
            )
        self._render_snapshots()

    def _on_audit(self, result: CommandResult) -> bool:
        clear_container(self.audit_list)
        if result.ok:
            match = re.search(r"(\d+) events, head=(\S+)", result.text)
            count = match.group(1) if match else "?"
            head = match.group(2) if match else "?"
            self.audit_list.append(kv_row("Chain", "Verified", "good"))
            self.audit_list.append(kv_row("Events", count))
            self.audit_list.append(kv_row("Head hash", head))
            self.audit_list.append(
                make_label(
                    "Every event links to the one before it, so a removed or edited event would break the chain.",
                    "muted small",
                    wrap=True,
                )
            )
        else:
            self.audit_list.append(kv_row("Chain", "Could not verify", "bad"))
            self.audit_list.append(make_label(result.text or "No audit store is available yet.", "muted", wrap=True))
        return False

    def _on_store(self, result: CommandResult) -> bool:
        clear_container(self.store_list)
        if result.ok:
            self.store_list.append(make_label(result.text, "kv-value", wrap=True))
            self.store_list.append(
                make_label(
                    "Each blob is named after its own SHA-256 hash; a modified file no longer matches its name.",
                    "muted small",
                    wrap=True,
                )
            )
        else:
            self.store_list.append(kv_row("Verification", "Failed", "bad"))
            self.store_list.append(make_label(result.text, "muted", wrap=True))
        return False

    def _render_snapshots(self) -> None:
        clear_container(self.snapshot_list)
        timeshift = Path("/etc/timeshift/timeshift.json")
        if timeshift.is_file():
            self.snapshot_list.append(kv_row("Timeshift", "Configured", "good"))
            try:
                data = json.loads(timeshift.read_text(encoding="utf-8"))
                if data.get("schedule_daily") in ("true", True):
                    self.snapshot_list.append(kv_row("Daily snapshots", "On", "good"))
                else:
                    self.snapshot_list.append(kv_row("Daily snapshots", "Off", "warn"))
                self.snapshot_list.append(kv_row("Mode", "Btrfs" if data.get("btrfs_mode") in ("true", True) else "Rsync"))
            except (OSError, ValueError):
                self.snapshot_list.append(make_label("The Timeshift configuration could not be read.", "muted", wrap=True))
        else:
            self.snapshot_list.append(kv_row("Timeshift", "Not configured", "warn"))
        subvols = run_command(["/sbin/btrfs", "subvolume", "list", "/"], timeout=4)
        if subvols.ok and subvols.stdout.strip():
            count = len([line for line in subvols.stdout.splitlines() if line.strip()])
            self.snapshot_list.append(kv_row("Btrfs subvolumes", str(count)))
        else:
            self.snapshot_list.append(kv_row("Btrfs subvolumes", "None or not on Btrfs", "neutral"))

    def _export_bundle(self) -> None:
        self.window.notify("Collecting a sanitized support bundle...", "neutral")

        def done(result: CommandResult) -> bool:
            if not result.ok:
                self.window.notify(f"Support bundle failed: {result.text}", "bad")
                return False
            destination = Path.home() / ".config" / "quartz" / "support-bundle.json"
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(result.text + "\n", encoding="utf-8")
            except OSError as exc:
                self.window.notify(f"Could not save the support bundle: {exc}", "bad")
                return False
            self.window.notify(f"Saved a sanitized support bundle to {destination}", "good")
            return False

        run_async(quartz("support-bundle"), done, timeout=20)


class EventsPage(Page):
    page_name = "events"
    page_title = "Events"
    page_icon = "view-list-symbolic"

    def __init__(self, window: "SecurityCenterWindow"):
        super().__init__(window)
        self.events: list[dict] = []
        self.filter = ""

        self.add_header("Events & projects", "A readable history of what the platform did, and the projects it manages.")
        search_card = Card("Search", None, "edit-find-symbolic")
        self.search = Gtk.Entry()
        self.search.set_placeholder_text("Filter by event type, domain or project...")
        self.search.connect("changed", self._on_filter_changed)
        search_card.add(self.search)
        self.body.append(search_card)

        self.events_card = Card("Platform events", None, "view-list-symbolic")
        self.count_label = make_label("", "muted small")
        self.events_card.add(self.count_label)
        self.events_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.events_card.add(self.events_box)
        self.body.append(self.events_card)

        self.projects_card = Card("Projects", "Created by you with the quartz project command.", "folder-documents-symbolic")
        self.projects_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.projects_card.add(self.projects_box)
        self.body.append(self.projects_card)

    def refresh(self) -> None:
        super().refresh()
        run_async(quartz("events", "--json"), self._on_events, timeout=20)
        run_async(quartz("project", "list", "--json"), self._on_projects)

    def _on_filter_changed(self, entry: Gtk.Entry) -> None:
        self.filter = entry.get_text().strip().lower()
        self._render_events()

    def _on_events(self, result: CommandResult) -> bool:
        data = result.json()
        self.events = data if result.ok and isinstance(data, list) else []
        if not result.ok:
            self.count_label.set_text(result.text or "The audit trail is unavailable.")
        self._render_events()
        return False

    def _render_events(self) -> None:
        clear_container(self.events_box)
        shown = 0
        for event in reversed(self.events):
            title = human_event(event.get("event_type", "Event"))
            haystack = f"{title} {json.dumps(event.get('payload', {}))}".lower()
            if self.filter and self.filter not in haystack:
                continue
            shown += 1
            if shown > 200:
                break
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("event-row")
            row.append(make_icon(event_icon(event.get("event_type")), 16))
            text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
            text.set_hexpand(True)
            text.append(make_label(title, "kv-value"))
            payload = event.get("payload", {})
            summary = ""
            if isinstance(payload, dict):
                interesting = [
                    f"{key.replace('_', ' ')}: {value}"
                    for key, value in payload.items()
                    if key in ("domain_id", "label", "action", "op", "operation", "reason", "outcome")
                ]
                summary = "  \u00b7  ".join(interesting[:3])
            if summary:
                text.append(make_label(summary, "muted small", wrap=True))
            row.append(text)
            row.append(make_label(human_time(event.get("timestamp", "")), "muted small"))
            self.events_box.append(row)
        self.count_label.set_text(
            f"Showing {min(shown, 200)} of {len(self.events)} events"
            + (f" matching \u201c{self.filter}\u201d" if self.filter else "")
        )

    def _on_projects(self, result: CommandResult) -> bool:
        clear_container(self.projects_box)
        data = result.json() if result.ok else None
        if not isinstance(data, list):
            self.projects_box.append(make_label(result.text or "Projects are unavailable.", "muted", wrap=True))
            return False
        if not data:
            self.projects_box.append(make_label("No projects yet. Create one with: quartz project create <name>", "muted", wrap=True))
            return False
        for project in data:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.append(make_icon("folder-documents-symbolic", 16))
            row.append(make_label(str(project.get("name", "Project")), "kv-value"))
            row.append(spacer())
            row.append(make_label(str(project.get("id", "")), "mono muted", ellipsize=True))
            self.projects_box.append(row)
        return False


class NetworkPage(Page):
    page_name = "network"
    page_title = "Network & Boot"
    page_icon = "network-wired-symbolic"

    SOCKET_HINTS = {
        "platform.sock": "Platform control (quartzd)",
        "projects.sock": "Project service",
        "status.sock": "System diagnostics",
    }

    def __init__(self, window: "SecurityCenterWindow"):
        super().__init__(window)
        self.add_header("Network & boot integrity", "How this machine started, what is listening, and the default isolation tier.")

        self.boot_card = Card("Boot integrity", "The foundations that make tampering harder.", "computer-symbolic")
        self.boot_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.boot_card.add(self.boot_list)
        self.body.append(self.boot_card)

        self.tier_card = Card("Default isolation tier", "Used when a new domain does not ask for a specific tier.", "security-high-symbolic")
        tier_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.tier_dd = Gtk.DropDown.new_from_strings(["standard", "strict", "degraded"])
        current = read_default_tier()
        self.tier_dd.set_selected(["standard", "strict", "degraded"].index(current))
        apply = make_button("Apply", "object-select-symbolic", "primary-button")
        apply.connect("clicked", self._on_apply_tier)
        tier_row.append(self.tier_dd)
        tier_row.append(apply)
        self.tier_card.add(tier_row)
        self.tier_current_label = make_label(f"Currently saved: {current}", "muted small")
        self.tier_card.add(self.tier_current_label)
        self.body.append(self.tier_card)

        self.sockets_card = Card("Platform sockets", "Local services in /run/quartz, reachable only by local processes.", "network-local-symbolic")
        self.sockets_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.sockets_card.add(self.sockets_list)
        self.body.append(self.sockets_card)

        refresh = make_button("Re-check", "view-refresh-symbolic", "flat-button")
        refresh.connect("clicked", lambda _b: self.refresh())
        refresh.set_halign(Gtk.Align.START)
        self.body.append(refresh)

    def refresh(self) -> None:
        super().refresh()
        self._render_boot()
        self._render_sockets()

    def _render_boot(self) -> None:
        clear_container(self.boot_list)
        uefi = Path("/sys/firmware/efi").is_dir()
        secure_boot = None
        efivars = Path("/sys/firmware/efi/efivars")
        if efivars.is_dir():
            for entry in efivars.glob("SecureBoot-*"):
                try:
                    data = entry.read_bytes()
                    secure_boot = bool(data and data[-1] == 1)
                except OSError:
                    pass
                break
        tpm = Path("/dev/tpmrm0").exists() or Path("/dev/tpm0").exists()
        encrypted = False
        try:
            mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace")
            encrypted = "/dev/mapper/" in mounts or "crypt" in mounts
        except OSError:
            pass
        self.boot_list.append(kv_row("Firmware", "UEFI" if uefi else "Legacy BIOS", "good" if uefi else "neutral"))
        if secure_boot is None:
            self.boot_list.append(kv_row("Secure Boot", "Not reported by firmware", "neutral"))
        else:
            self.boot_list.append(kv_row("Secure Boot", "Enabled" if secure_boot else "Disabled", "good" if secure_boot else "warn"))
        self.boot_list.append(kv_row("TPM 2.0", "Present" if tpm else "Not detected", "good" if tpm else "warn"))
        self.boot_list.append(kv_row("Root encryption", "Encrypted" if encrypted else "Not detected", "good" if encrypted else "warn"))

    def _render_sockets(self) -> None:
        clear_container(self.sockets_list)
        directory = Path("/run/quartz")
        if not directory.is_dir():
            self.sockets_list.append(make_label("The runtime directory does not exist yet. Start quartzd.", "muted", wrap=True))
            return
        for entry in sorted(directory.iterdir()):
            hint = self.SOCKET_HINTS.get(entry.name, "Local platform service")
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.append(make_icon("network-local-symbolic", 16))
            row.append(make_label(entry.name, "mono"))
            row.append(spacer())
            row.append(make_label(hint, "muted small"))
            self.sockets_list.append(row)
        helper = Path("/run/quartz-t2/t2-helper.sock")
        if helper.exists():
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.append(make_icon("dialog-password-symbolic", 16))
            row.append(make_label(helper.name, "mono"))
            row.append(spacer())
            row.append(make_label("Privileged helper (signed bundles only)", "muted small"))
            self.sockets_list.append(row)

    def _on_apply_tier(self, _button) -> None:
        item = self.tier_dd.get_selected_item()
        tier = item.get_string() if item else "standard"
        written = None
        etc_target = Path("/etc/quartz/default-tier")
        try:
            etc_target.parent.mkdir(parents=True, exist_ok=True)
            etc_target.write_text(tier + "\n", encoding="utf-8")
            written = etc_target
        except OSError:
            if shutil.which("pkexec"):
                res = run_command(
                    [
                        "pkexec",
                        "/bin/sh",
                        "-c",
                        'mkdir -p /etc/quartz && printf "%s\\n" "$1" > /etc/quartz/default-tier',
                        "_",
                        tier,
                    ],
                    timeout=30,
                )
                if res.ok:
                    written = etc_target
        if written is None:
            user_target = Path.home() / ".config" / "quartz" / "default-tier"
            try:
                user_target.parent.mkdir(parents=True, exist_ok=True)
                user_target.write_text(tier + "\n", encoding="utf-8")
                written = user_target
            except OSError:
                written = None
        if written is None:
            self.window.notify(f"Could not save the default tier \u201c{tier}\u201d.", "bad")
        else:
            self.tier_current_label.set_text(f"Currently saved: {tier}")
            self.window.notify(f"Default isolation tier saved as \u201c{tier}\u201d in {written}.", "good")


class SettingsPage(Page):
    page_name = "settings"
    page_title = "Settings"
    page_icon = "preferences-system-symbolic"

    TILES = (
        ("Appearance", "Wallpaper, accent colors and dark mode.", "background", "preferences-desktop-theme-symbolic"),
        ("Privacy", "Screen lock, file history and location.", "privacy", "preferences-system-privacy-symbolic"),
        ("Network", "Wired, Wi-Fi and VPN connections.", "network", "network-wired-symbolic"),
        ("Wi-Fi", "Wireless networks and saved access points.", "wifi", "network-wireless-symbolic"),
        ("Power", "Battery, charging and performance.", "power", "battery-symbolic"),
        ("Keyboard", "Layouts, repeat keys and shortcuts.", "keyboard", "input-keyboard-symbolic"),
        ("Displays", "Resolution, scale and arrangement.", "display", "video-display-symbolic"),
        ("Sound", "Volume, output and input devices.", "sound", "audio-volume-high-symbolic"),
        ("Bluetooth", "Pair and manage nearby devices.", "bluetooth", "bluetooth-symbolic"),
        ("System", "Users, date & time, region and about.", "system", "preferences-system-symbolic"),
    )

    def __init__(self, window: "SecurityCenterWindow"):
        super().__init__(window)
        self.add_header(
            "Settings",
            "Security Center works alongside GNOME Settings. These shortcuts open the exact panel you need.",
        )

        intro = Card("Open GNOME Settings", "One window for all of your desktop preferences.", "preferences-system-symbolic")
        open_all = make_button("Open GNOME Settings", "preferences-system-symbolic", "primary-button")
        open_all.connect("clicked", lambda _b: open_settings())
        intro.add(open_all)
        intro.add(
            make_label(
                "On GNOME releases that support external settings panels, Quartz Security Center also appears "
                "inside Settings. On newer releases, use the shortcuts below or launch it from the app grid.",
                "muted small",
                wrap=True,
            )
        )
        self.body.append(intro)

        grid = Gtk.Grid(column_homogeneous=True, column_spacing=12, row_spacing=12)
        for index, (title, subtitle, panel, icon) in enumerate(self.TILES):
            tile = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            tile.add_css_class("tile")
            head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            head.append(make_icon(icon, 20))
            head.append(make_label(title, "card-title"))
            tile.append(head)
            tile.append(make_label(subtitle, "card-subtitle", wrap=True))
            button = make_button("Open", "go-next-symbolic", "flat-button")
            button.set_halign(Gtk.Align.END)
            button.connect("clicked", lambda _b, p=panel: open_settings(p))
            tile.append(button)
            grid.attach(tile, index % 2, index // 2, 1, 1)
        self.body.append(grid)

        about = Card("About Security Center", None, "help-about-symbolic")
        about.add(kv_row("Version", APP_VERSION))
        about.add(kv_row("Platform CLI", QUARTZ_BIN))
        about.add(
            make_label(
                "Security Center is a thin, read-mostly client. Every change goes through the "
                "platform daemon and is recorded in the audit trail.",
                "muted small",
                wrap=True,
            )
        )
        self.body.append(about)


# ---------------------------------------------------------------------------
# Dialogs
# ---------------------------------------------------------------------------


def dialog_window(parent: Gtk.Window, title: str, width: int = 480) -> Gtk.Window:
    dialog = Gtk.Window(transient_for=parent, modal=True, title=title)
    dialog.set_default_size(width, -1)
    dialog.set_resizable(True)
    return dialog


def confirm_dialog(
    parent: Gtk.Window,
    title: str,
    message: str,
    confirm_label: str,
    on_confirm,
) -> None:
    dialog = dialog_window(parent, title, 440)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
    for side in ("top", "bottom", "start", "end"):
        getattr(box, f"set_margin_{side}")(18)
    box.append(make_label(title, "card-title"))
    box.append(make_label(message, "muted", wrap=True))
    buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    buttons.set_halign(Gtk.Align.END)
    cancel = make_button("Cancel", None, "flat-button")
    cancel.connect("clicked", lambda _b: dialog.close())
    confirm = make_button(confirm_label, None, "danger-button")
    confirm.connect("clicked", lambda _b: (dialog.close(), on_confirm()))
    buttons.append(cancel)
    buttons.append(confirm)
    box.append(buttons)
    dialog.set_child(box)
    dialog.present()


# ---------------------------------------------------------------------------
# Window
# ---------------------------------------------------------------------------


def read_default_tier() -> str:
    for path in (Path("/etc/quartz/default-tier"), Path.home() / ".config" / "quartz" / "default-tier"):
        if path.is_file():
            value = path.read_text(encoding="utf-8").strip().lower()
            if value in ("standard", "strict", "degraded"):
                return value
    return "standard"


class SecurityCenterWindow(Gtk.ApplicationWindow):
    PAGES = (
        ("overview", OverviewPage),
        ("domains", DomainsPage),
        ("isolation", IsolationPage),
        ("audit", AuditPage),
        ("events", EventsPage),
        ("network", NetworkPage),
        ("settings", SettingsPage),
    )

    def __init__(self, app: Gtk.Application, embedded: bool = False):
        super().__init__(application=app, title="Security Center")
        self.embedded = embedded
        self.set_default_size(920, 680 if embedded else 760)
        self._status_timeout = 0
        self._daemon_busy = False
        self._css_provider = None
        self._desktop_settings = None
        self._dark_mode = self._detect_system_dark()
        self.pages: dict[str, Page] = {}
        self.current = "overview"
        if not self.embedded:
            self._build_header()
        self._build_layout()
        self._install_css()
        self._watch_system_theme()
        self.go("overview")
        GLib.timeout_add_seconds(AUTO_REFRESH_SECONDS, self._tick)

    # -- construction --------------------------------------------------

    def _detect_system_dark(self) -> bool:
        try:
            gsettings = Gio.Settings.new("org.gnome.desktop.interface")
            scheme = gsettings.get_string("color-scheme")
            if scheme == "prefer-light":
                return False
            if scheme == "prefer-dark":
                return True
        except Exception:
            pass
        settings = Gtk.Settings.get_default()
        if settings is not None:
            enum_cls = getattr(Gtk, "InterfaceColorScheme", None)
            if enum_cls is not None:
                try:
                    val = settings.get_property("gtk-interface-color-scheme")
                    if val == getattr(enum_cls, "LIGHT", None):
                        return False
                    if val == getattr(enum_cls, "DARK", None):
                        return True
                except (TypeError, AttributeError):
                    pass
            try:
                return bool(settings.get_property("gtk-application-prefer-dark-theme"))
            except (TypeError, AttributeError):
                pass
        return True

    def _apply_theme(self) -> None:
        palette = DARK_PALETTE if self._dark_mode else LIGHT_PALETTE
        display = Gdk.Display.get_default()
        if display is None:
            return
        if self._css_provider is None:
            self._css_provider = Gtk.CssProvider()
            Gtk.StyleContext.add_provider_for_display(
                display, self._css_provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )
        self._css_provider.load_from_data((palette + "\n" + BASE_CSS).encode("utf-8"))
        settings = Gtk.Settings.get_default()
        if settings is not None:
            try:
                settings.set_property("gtk-application-prefer-dark-theme", self._dark_mode)
            except (TypeError, AttributeError):
                pass
        if hasattr(self, "theme_btn"):
            icon = "weather-clear-symbolic" if self._dark_mode else "weather-clear-night-symbolic"
            tip = "Switch to Light theme" if self._dark_mode else "Switch to Dark theme"
            self.theme_btn.set_child(make_icon(icon, 16))
            self.theme_btn.set_tooltip_text(tip)

    def _toggle_theme(self, _button=None) -> None:
        self._dark_mode = not self._dark_mode
        self._apply_theme()

    def _watch_system_theme(self) -> None:
        try:
            self._desktop_settings = Gio.Settings.new("org.gnome.desktop.interface")
            self._desktop_settings.connect("changed::color-scheme", self._on_system_theme_changed)
        except Exception:
            self._desktop_settings = None
        settings = Gtk.Settings.get_default()
        if settings is not None:
            try:
                settings.connect("notify::gtk-interface-color-scheme", self._on_system_theme_changed)
            except TypeError:
                pass

    def _on_system_theme_changed(self, *_args) -> None:
        new_dark = self._detect_system_dark()
        if new_dark != self._dark_mode:
            self._dark_mode = new_dark
            self._apply_theme()

    def _install_css(self) -> None:
        self._apply_theme()

    def _build_header(self) -> None:
        header = Gtk.HeaderBar()
        refresh = make_button(None, "view-refresh-symbolic", None, "Refresh this page (F5)")
        refresh.connect("clicked", lambda _b: self._refresh_current(force=True))
        header.pack_start(refresh)

        crumb = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        crumb.append(make_label("Quartz", "header-breadcrumb-muted"))
        crumb.append(make_label("/", "header-breadcrumb-muted"))
        self.header_crumb = make_label("Security Center", "header-breadcrumb")
        crumb.append(self.header_crumb)
        header.set_title_widget(crumb)

        settings = make_button(None, "preferences-system-symbolic", None, "Open GNOME Settings")
        settings.connect("clicked", lambda _b: open_settings())
        header.pack_end(settings)

        self.theme_btn = make_button(None, "weather-clear-symbolic", None, "Switch to Light theme")
        self.theme_btn.connect("clicked", self._toggle_theme)
        header.pack_end(self.theme_btn)
        self.set_titlebar(header)

    def _build_layout(self) -> None:
        shell = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        self.set_child(shell)

        sidebar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        sidebar.add_css_class("sidebar")
        if self.embedded:
            sidebar.set_visible(False)
        sidebar.set_size_request(236, -1)

        new_dom_btn = make_button("New Domain", "list-add-symbolic", "new-domain-btn", "Create an isolated domain")
        new_dom_btn.connect("clicked", lambda _b: self._quick_new_domain())
        sidebar.append(new_dom_btn)
        sidebar.append(make_label("Workspace", "sidebar-section"))

        self.nav = Gtk.ListBox()
        self.nav.add_css_class("nav-list")
        self.nav.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.nav.connect("row-selected", self._on_nav_selected)
        for name, page_class in self.PAGES:
            row = Gtk.ListBoxRow()
            content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            content.add_css_class("nav-row")
            content.append(make_icon(page_class.page_icon, 16))
            content.append(make_label(page_class.page_title, "nav-label"))
            row.set_child(content)
            self.nav.append(row)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_vexpand(True)
        scroller.set_child(self.nav)
        sidebar.append(scroller)

        footer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        footer.add_css_class("sidebar-footer")
        daemon_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.daemon_dot = Gtk.Box()
        self.daemon_dot.add_css_class("dot")
        daemon_row.append(self.daemon_dot)
        self.daemon_label = make_label("Checking daemon...", "muted small", ellipsize=True)
        daemon_row.append(self.daemon_label)
        footer.append(daemon_row)
        footer.append(make_label("quartz platform v0.1", "muted small"))
        sidebar.append(footer)
        shell.append(sidebar)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        right.set_hexpand(True)
        right.set_vexpand(True)
        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.stack.set_transition_duration(180)
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.stack.set_transition_duration(140)
        self.stack.set_vexpand(True)
        for name, page_class in self.PAGES:
            page = page_class(self)
            self.pages[name] = page
            self.stack.add_named(page, name)
        right.append(self.stack)

        self.status_revealer = Gtk.Revealer()
        self.status_revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_UP)
        self.status_revealer.set_transition_duration(200)
        self.status_label = make_label("", "small")
        self.status_label.set_hexpand(True)
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        bar.add_css_class("status-bar")
        bar.append(self.status_label)
        self.status_revealer.set_child(bar)
        if not self.embedded:
            right.append(self.status_revealer)
        shell.append(right)

        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self._on_key)
        self.add_controller(keys)

    # -- navigation ------------------------------------------------------

    def _quick_new_domain(self) -> None:
        self.go("domains")
        page = self.pages.get("domains")
        if page is not None and hasattr(page, "_on_new_domain"):
            page._on_new_domain()

    def go(self, name: str, refresh: bool = True) -> None:
        if name not in self.pages:
            return
        self.current = name
        self.stack.set_visible_child_name(name)
        if hasattr(self, "header_crumb"):
            self.header_crumb.set_text(f"Security Center \u00b7 {self.pages[name].page_title}")
        for index, (page_name, _) in enumerate(self.PAGES):
            if page_name == name:
                row = self.nav.get_row_at_index(index)
                if row is not None and self.nav.get_selected_row() is not row:
                    self.nav.select_row(row)
                break
        if refresh:
            self._refresh_current()

    def _on_nav_selected(self, _listbox: Gtk.ListBox, row: Gtk.ListBoxRow | None) -> None:
        if row is None:
            return
        name = self.PAGES[row.get_index()][0]
        if name != self.current:
            self.go(name)

    def _on_key(self, _controller, keyval, _keycode, state) -> bool:
        if keyval == Gdk.KEY_F5:
            self._refresh_current(force=True)
            return True
        if keyval == Gdk.KEY_q and state & Gdk.ModifierType.CONTROL_MASK:
            self.close()
            return True
        return False

    def _refresh_current(self, force: bool = False) -> None:
        page = self.pages.get(self.current)
        if page is None:
            return
        if force or time.monotonic() - page.refreshed_at > STALE_AFTER_SECONDS:
            page.refresh()
        self._refresh_daemon_status()

    def _tick(self) -> bool:
        if not self.get_visible():
            return True
        self._refresh_current()
        return True

    # -- shared status -----------------------------------------------------

    def _refresh_daemon_status(self) -> None:
        if self._daemon_busy:
            return
        self._daemon_busy = True
        run_async(quartz("daemon-status", "--json"), self._on_daemon_status)

    def _on_daemon_status(self, result: CommandResult) -> bool:
        self._daemon_busy = False
        data = result.json() if result.ok else None
        if isinstance(data, dict):
            backend = data.get("backend", {})
            name = backend.get("backend_name", "Linux backend") if isinstance(backend, dict) else "Linux backend"
            self.set_daemon_online(True, str(name))
        else:
            self.set_daemon_online(False, "Daemon offline")
        return False

    def set_daemon_online(self, online: bool, detail: str) -> None:
        for name in ("dot-good", "dot-warn", "dot-bad"):
            self.daemon_dot.remove_css_class(name)
        self.daemon_dot.add_css_class("dot-good" if online else "dot-bad")
        self.daemon_label.set_text(detail if online else (detail or "Daemon offline"))

    def notify(self, text: str, tone: str = "neutral") -> None:
        self.status_label.set_text(text)
        for name in ("tone-good", "tone-warn", "tone-bad", "tone-neutral"):
            self.status_label.remove_css_class(name)
        self.status_label.add_css_class(f"tone-{tone}")
        self.status_revealer.set_reveal_child(True)
        if self._status_timeout:
            GLib.source_remove(self._status_timeout)
        self._status_timeout = GLib.timeout_add_seconds(6, self._hide_status)

    def _hide_status(self) -> bool:
        self.status_revealer.set_reveal_child(False)
        self._status_timeout = 0
        return False

    def copy_text(self, text: str) -> None:
        display = Gdk.Display.get_default()
        if display is not None:
            display.get_clipboard().set(text)
            self.notify("Copied to the clipboard.", "good")


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------


class SecurityCenterApp(Gtk.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID)
        self.requested_page: str | None = None
        self.embedded = False
        self.window: SecurityCenterWindow | None = None

    def do_activate(self) -> None:  # noqa: N802 - GTK naming
        settings = Gtk.Settings.get_default()
        if settings is not None:
            try:
                settings.set_property("gtk-application-prefer-dark-theme", True)
            except Exception:
                pass
        if self.window is None:
            self.window = SecurityCenterWindow(self, embedded=self.embedded)
        self.window.present()
        if self.requested_page:
            self.window.go(self.requested_page)
            self.requested_page = None


def parse_args(argv: list[str]) -> tuple[str | None, bool, int]:
    page = None
    embedded = False
    iterator = iter(argv[1:])
    for arg in iterator:
        if arg == "--settings":
            page = "settings"
            embedded = True
        elif arg == "--embedded":
            embedded = True
        elif arg in ("--page",):
            page = next(iterator, None)
        elif arg.startswith("--page="):
            page = arg.split("=", 1)[1]
        elif arg in ("-h", "--help"):
            print(
                "Usage: quartz-security-center [--settings] [--embedded] [--page NAME]\n\n"
                "Pages: overview, domains, isolation, audit, events, network, settings\n\n"
                "The Security Center is a friendly front end for the quartz platform CLI.\n"
                "It never changes anything without asking, and every change goes through\n"
                "the platform daemon and its audit trail."
            )
            return None, False, 0
        elif arg in ("--version",):
            print(f"quartz-security-center {APP_VERSION}")
            return None, False, 0
        else:
            print(f"Unknown option: {arg}", file=sys.stderr)
            return None, False, 2
    return page, embedded, -1


def main(argv: list[str]) -> int:
    page, embedded, status = parse_args(argv)
    if status >= 0:
        return status
    app = SecurityCenterApp()
    app.requested_page = page
    app.embedded = embedded
    return app.run([argv[0]])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
