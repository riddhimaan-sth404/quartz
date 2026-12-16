#!/usr/bin/env python3
"""Quartz Unified Live Installer (GTK4).

A single-file GTK4 application so the ISO pipeline can keep installing one
entrypoint. The file is organised in layers: design tokens, pure helpers,
system actions, reusable widgets, and the wizard window.
"""
import fcntl
import json
import math
import os
import platform
import pty
import random
import re
import shutil
import signal
import struct
import subprocess
import termios
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from string import Template

import gi

import cairo

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, Gtk, Pango

APP_ID = "org.quartz.Installer"
config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")

NICK_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
RESERVED_NAMES = {"localhost", "localdomain", "localhost.localdomain"}


# ---------------------------------------------------------------------------
# Design tokens
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Tokens:
    canvas: str = "#09090B"
    canvas_mid: str = "#111114"
    slate: str = "#18181D"
    glass: str = "#111115"
    hairline: str = "#27272A"
    text: str = "#F4F4F5"
    muted: str = "#A1A1AA"
    cyan: str = "#3B82F6"
    violet: str = "#3B82F6"
    blue: str = "#2563EB"
    success: str = "#10B981"
    warning: str = "#F59E0B"
    danger: str = "#EF4444"


T = Tokens()
_css_provider = None
# Pure-black variant used by the AMOLED appearance option. Surfaces keep a
# 1px hairline so controls stay visible on an OLED panel without lifting the
# background off true black.
AMOLED = Tokens(
    canvas="#000000",
    canvas_mid="#000000",
    slate="#050505",
    glass="#050506",
    hairline="#17171A",
    text="#FAFAFA",
    muted="#8F8F98",
    cyan="#3B82F6",
    violet="#3B82F6",
    blue="#2563EB",
    success="#10B981",
    warning="#F59E0B",
    danger="#EF4444",
)

WALLPAPERS = [
    ("aurora", "Aurora", "Teal light ribbons over deep water"),
    ("midnight", "Midnight", "Quiet blue gradients for long sessions"),
    ("violet", "Violet", "Warm violet haze with fine orbs"),
    ("glacier", "Glacier", "Cool ice tones and pale strands"),
    ("moss", "Moss", "Deep green calm for focused work"),
    ("ember", "Ember", "Sunset copper with slow embers"),
    ("rose", "Rose", "Soft magenta dusk with a dark core"),
    ("solar", "Solar", "Gold horizon for warm displays"),
    ("carbon", "Carbon", "Near-black texture made for AMOLED"),
]

ACCENTS = [
    ("blue", "#3B82F6"),
    ("teal", "#14B8A6"),
    ("green", "#22C55E"),
    ("yellow", "#EAB308"),
    ("orange", "#F97316"),
    ("red", "#EF4444"),
    ("pink", "#EC4899"),
    ("purple", "#A855F7"),
    ("slate", "#64748B"),
]

DESKTOP_CHOICES = [
    (
        "gnome",
        "Desktop Environments",
        "GNOME (Default)",
        "Wayland desktop with GDM and Quartz controls",
        ("gdm", "gnome-shell", "gnome-control-center", "nautilus", "xdg-desktop-portal-gnome", "pipewire", "wireplumber"),
        "gdm",
    ),
    (
        "kde",
        "Desktop Environments",
        "KDE Plasma",
        "Feature-rich Wayland desktop with SDDM",
        ("sddm", "plasma-desktop", "konsole", "dolphin", "xdg-desktop-portal-kde", "pipewire", "wireplumber"),
        "sddm",
    ),
    (
        "xfce",
        "Desktop Environments",
        "XFCE",
        "Lightweight traditional desktop with LightDM",
        ("lightdm", "lightdm-gtk-greeter", "xfce4", "xfce4-goodies", "pipewire", "wireplumber"),
        "lightdm",
    ),
    (
        "cinnamon",
        "Desktop Environments",
        "Cinnamon",
        "Classic desktop layout with LightDM",
        ("lightdm", "lightdm-gtk-greeter", "cinnamon", "nemo", "pipewire", "wireplumber"),
        "lightdm",
    ),
    (
        "hyprland",
        "Window Managers",
        "Hyprland",
        "Dynamic tiling Wayland compositor",
        ("sddm", "hyprland", "waybar", "wofi", "foot", "xdg-desktop-portal-hyprland", "pipewire", "wireplumber"),
        "sddm",
    ),
    (
        "sway",
        "Window Managers",
        "Sway",
        "i3-compatible Wayland tiling compositor",
        ("sddm", "sway", "waybar", "foot", "xdg-desktop-portal-wlr", "pipewire", "wireplumber"),
        "sddm",
    ),
    (
        "i3",
        "Window Managers",
        "i3wm",
        "Minimal X11 tiling window manager",
        ("lightdm", "lightdm-gtk-greeter", "i3-wm", "i3status", "dmenu", "xorg-server", "pipewire", "wireplumber"),
        "lightdm",
    ),
    (
        "none",
        "Headless",
        "No Desktop (TTY / Server)",
        "Minimal CLI system booting to multi-user.target",
        (),
        "",
    ),
]


def desktop_choice_by_id(desktop_id: str) -> tuple[str, str, str, str, tuple[str, ...], str]:
    for entry in DESKTOP_CHOICES:
        if entry[0] == desktop_id:
            return entry
    return DESKTOP_CHOICES[0]


_CSS_TEMPLATE = Template(
    """
window {
    background-color: $canvas;
    color: $text;
    font-family: "Adwaita Sans", "Inter", "Cantarell", "Noto Sans", sans-serif;
    font-size: 14px;
}

.quartz-root {
    background-color: transparent;
}

.quartz-canvas-base {
    background-color: $canvas;
}

.quartz-scrim {
    background-image: linear-gradient(to bottom,
        rgba(4, 5, 8, 0.62),
        rgba(4, 5, 8, 0.78));
}

.quartz-scrim-amoled {
    background-image: linear-gradient(to bottom,
        rgba(0, 0, 0, 0.80),
        rgba(0, 0, 0, 0.92));
}

.quartz-wall-thumb {
    border-radius: 11px;
    border: 1px solid rgba(255, 255, 255, 0.12);
    padding: 3px;
    background-color: #0A0A0C;
}

.quartz-wall-thumb:hover {
    border-color: rgba(255, 255, 255, 0.28);
}

.quartz-wall-thumb-selected {
    border-color: $blue;
    box-shadow: 0 0 0 1px rgba(59, 130, 246, 0.45);
}

.quartz-wall-name {
    font-size: 10px;
    color: $muted;
}

.quartz-wall-name-selected {
    color: $text;
}

.quartz-brand-slot {
    min-height: 36px;
    padding: 2px 4px 6px 4px;
    border-bottom: 1px solid $hairline;
}

.quartz-brand-title {
    font-size: 15px;
    font-weight: 700;
    color: $text;
}

.quartz-brand-sub {
    font-size: 11px;
    color: $muted;
}

.quartz-dot {
    min-width: 18px;
    min-height: 18px;
    border-radius: 999px;
    border: 1px solid rgba(255, 255, 255, 0.25);
}

.quartz-shell {
    background-color: $canvas_mid;
    border: 1px solid $hairline;
    border-radius: 14px;
}

.quartz-left-pane {
    background-color: #0D0D10;
    border-right: 1px solid $hairline;
    border-top-left-radius: 14px;
    border-bottom-left-radius: 14px;
    padding: 18px 14px;
}

.quartz-right-pane {
    background-color: #0D0D10;
    border-left: 1px solid $hairline;
    border-top-right-radius: 14px;
    border-bottom-right-radius: 14px;
    padding: 18px 14px;
}

.quartz-stepper {
    padding: 4px 0;
}

.quartz-step-row {
    background-color: transparent;
    border-radius: 10px;
    padding: 8px 10px;
    border: 1px solid transparent;
    transition: all 140ms ease;
}

.quartz-step-row:hover {
    background-color: #16161B;
    border-color: #27272A;
}

.quartz-step-row-active {
    background-color: #181820;
    border-color: $blue;
}

.quartz-step-row-done {
    background-color: #111614;
    border-color: #1E2E26;
}

.quartz-step-badge {
    min-width: 24px;
    min-height: 24px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    background-color: #18181B;
    border: 1px solid #27272A;
    color: $muted;
}

.quartz-step-badge-active {
    background-color: $blue;
    border-color: $blue;
    color: #FFFFFF;
}

.quartz-step-badge-done {
    background-color: #064E3B;
    border-color: $success;
    color: #A7F3D0;
}

.quartz-step-title {
    font-size: 13px;
    font-weight: 700;
    color: $muted;
}

.quartz-step-title-active {
    color: $text;
}

.quartz-step-title-done {
    color: #D1FAE5;
}

.quartz-step-sub {
    font-size: 11px;
    color: #7D8B99;
}

.quartz-content {
    padding: 18px 24px 8px 24px;
}

.quartz-page {
    padding: 0 2px 4px 2px;
}

.quartz-page-title {
    font-size: 27px;
    font-weight: 800;
    color: $text;
}

.quartz-page-sub {
    font-size: 14px;
    color: $muted;
}

.quartz-section-label {
    font-size: 11px;
    font-weight: 800;
    color: #7D8AA3;
}

.quartz-card {
    background-color: $glass;
    border: 1px solid $hairline;
    border-radius: 16px;
    padding: 18px;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04),
                0 8px 24px rgba(0, 0, 0, 0.20);
}

.quartz-section-card {
    padding: 13px 18px 16px 18px;
}

.quartz-card-interactive:hover {
    background-color: rgba(26, 38, 60, 0.78);
    border-color: rgba(255, 255, 255, 0.14);
}

.quartz-card-selected {
    border-color: rgba(123, 97, 255, 0.55);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05),
                0 0 0 1px rgba(123, 97, 255, 0.18),
                0 8px 24px rgba(0, 0, 0, 0.22);
}

.quartz-icon-tile {
    border-radius: 10px;
    background-color: rgba(123, 97, 255, 0.14);
    border: 1px solid rgba(123, 97, 255, 0.26);
    color: #C4B5FD;
}

.quartz-muted {
    color: $muted;
    font-size: 12px;
}

.quartz-section-title {
    font-size: 15px;
    font-weight: 700;
    color: $text;
}

.quartz-accent {
    color: #A5B4FC;
    font-weight: 700;
}

entry {
    background-color: rgba(8, 13, 23, 0.72);
    color: $text;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 10px;
    padding: 10px 12px;
    min-height: 22px;
    transition: all 150ms ease;
}

entry:hover {
    border-color: rgba(255, 255, 255, 0.20);
}

entry:focus {
    border-color: rgba(123, 97, 255, 0.75);
    box-shadow: 0 0 0 3px rgba(123, 97, 255, 0.16);
    background-color: rgba(10, 16, 28, 0.85);
}

entry.quartz-input-error {
    border-color: rgba(248, 113, 113, 0.70);
    box-shadow: 0 0 0 3px rgba(248, 113, 113, 0.12);
}

.quartz-float-label {
    color: #CBD5E1;
    font-size: 12px;
    font-weight: 600;
    padding-left: 2px;
}

.quartz-field-help {
    font-size: 11px;
    color: $muted;
    padding-left: 2px;
}

.quartz-field-error {
    color: $danger;
}

.quartz-field-ok {
    color: $success;
}

button {
    border-radius: 10px;
    padding: 8px 14px;
    font-weight: 600;
    transition: all 150ms ease;
}

button:focus {
    box-shadow: 0 0 0 3px rgba(123, 97, 255, 0.24);
}

.quartz-btn-primary {
    background-color: $blue;
    color: #FFFFFF;
    border: 1px solid #3B82F6;
    border-radius: 999px;
    padding: 10px 24px;
    font-weight: 700;
}

.quartz-btn-primary:hover {
    background-color: #1D4ED8;
    border-color: #60A5FA;
}

.quartz-btn-primary:active {
    background-color: #1E40AF;
}

.quartz-btn-primary:disabled {
    opacity: 0.45;
}

.quartz-btn-secondary {
    background-color: rgba(255, 255, 255, 0.05);
    color: $text;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 999px;
    padding: 9px 18px;
}

.quartz-btn-secondary:hover {
    background-color: rgba(255, 255, 255, 0.09);
    border-color: rgba(255, 255, 255, 0.20);
}

.quartz-btn-ghost {
    background-color: transparent;
    color: $muted;
    border: 1px solid transparent;
}

.quartz-btn-ghost:hover {
    background-color: rgba(255, 255, 255, 0.05);
    color: $text;
}

.quartz-icon-btn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 6px;
    color: $muted;
}

.quartz-icon-btn:hover {
    background-color: rgba(255, 255, 255, 0.06);
    color: $text;
}

.quartz-footer {
    padding: 12px 24px;
    border-top: 1px solid $hairline;
    background-color: #0D0D10;
    border-bottom-right-radius: 14px;
}

.quartz-pill {
    background-color: rgba(123, 97, 255, 0.10);
    border: 1px solid rgba(123, 97, 255, 0.24);
    border-radius: 999px;
    padding: 4px 12px;
    color: #C4B5FD;
    font-size: 11px;
    font-weight: 700;
}

.quartz-pill-success {
    background-color: rgba(52, 211, 153, 0.10);
    border: 1px solid rgba(52, 211, 153, 0.26);
    color: #A7F3D0;
}

.quartz-segmented {
    background-color: rgba(255, 255, 255, 0.035);
    border: 1px solid $hairline;
    border-radius: 12px;
    padding: 3px;
}

.quartz-seg-btn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 9px;
    padding: 6px 12px;
    color: $muted;
    font-weight: 600;
    font-size: 12px;
}

.quartz-seg-btn:hover {
    color: $text;
    background-color: rgba(255, 255, 255, 0.04);
}

.quartz-seg-btn-selected {
    background-color: rgba(123, 97, 255, 0.16);
    border-color: rgba(123, 97, 255, 0.30);
    color: #E9E5FF;
}

.quartz-choice {
    background-color: rgba(255, 255, 255, 0.028);
    border: 1px solid $hairline;
    border-radius: 14px;
    padding: 14px;
}

.quartz-choice:hover {
    background-color: rgba(255, 255, 255, 0.05);
    border-color: rgba(255, 255, 255, 0.14);
}

.quartz-choice-selected {
    background-color: rgba(123, 97, 255, 0.10);
    border-color: rgba(123, 97, 255, 0.55);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05),
                0 0 0 1px rgba(123, 97, 255, 0.18);
}

.quartz-choice-title {
    font-size: 14px;
    font-weight: 700;
    color: $text;
}

.quartz-choice-check {
    color: #A5B4FC;
    opacity: 0;
    transition: all 150ms ease;
}

.quartz-choice-selected .quartz-choice-check {
    opacity: 1;
}

.quartz-badge {
    background-color: rgba(0, 240, 255, 0.10);
    border: 1px solid rgba(0, 240, 255, 0.24);
    border-radius: 999px;
    padding: 1px 8px;
    color: #A5F3FC;
    font-size: 10px;
    font-weight: 700;
}

.quartz-swatch {
    min-width: 34px;
    min-height: 34px;
    border-radius: 999px;
    padding: 4px;
    background-color: rgba(255, 255, 255, 0.03);
    border: 1px solid rgba(255, 255, 255, 0.10);
}

.quartz-swatch:hover {
    border-color: rgba(255, 255, 255, 0.24);
}

.quartz-swatch-selected {
    border-color: rgba(255, 255, 255, 0.75);
    box-shadow: 0 0 0 2px rgba(123, 97, 255, 0.35);
}

.quartz-switch-row {
    padding: 10px 0;
    border-bottom: 1px solid rgba(255, 255, 255, 0.055);
}

.quartz-switch-title {
    font-size: 13px;
    font-weight: 600;
    color: $text;
}

switch {
    background-color: rgba(148, 163, 184, 0.22);
    border-radius: 999px;
    min-width: 46px;
    min-height: 26px;
    padding: 2px;
    border: 1px solid rgba(255, 255, 255, 0.18);
    transition: all 150ms cubic-bezier(0.2, 0, 0, 1);
}

switch image {
    opacity: 0;
}

switch slider {
    background-color: #E2E8F0;
    border-radius: 999px;
    min-width: 20px;
    min-height: 20px;
    box-shadow: 0 2px 4px rgba(0, 0, 0, 0.40);
}

switch:checked {
    background-color: $blue;
    border-color: #60A5FA;
}

switch:checked slider {
    background-color: #FFFFFF;
}

checkbutton {
    color: $text;
    padding: 3px 0;
}

checkbutton check {
    border-radius: 5px;
    border: 1px solid rgba(255, 255, 255, 0.22);
    background-color: rgba(8, 13, 23, 0.80);
    min-width: 16px;
    min-height: 16px;
    transition: all 140ms ease;
}

checkbutton:hover check {
    border-color: #A5B4FC;
}

checkbutton check:checked,
checkbutton check:indeterminate {
    background-color: $violet;
    border-color: #A5B4FC;
    color: #FFFFFF;
}

.quartz-progress-phase {
    font-size: 14px;
    font-weight: 700;
    color: $text;
}

.quartz-progress-percent {
    font-size: 26px;
    font-weight: 800;
    color: $text;
}

.quartz-dl-percent {
    font-size: 12px;
    font-weight: 800;
    color: #A5F3FC;
}

progressbar.quartz-progress {
    min-height: 12px;
    padding: 0;
    margin: 0;
}

progressbar.quartz-progress trough {
    background-color: #18181D;
    border: 1px solid #27272A;
    border-radius: 999px;
    min-height: 12px;
    padding: 0;
}

progressbar.quartz-progress progress {
    background-color: #3B82F6;
    border: none;
    border-radius: 999px;
    min-height: 12px;
    margin: 0;
}

progressbar.quartz-progress-thin,
progressbar.quartz-progress-thin trough,
progressbar.quartz-progress-thin progress {
    min-height: 6px;
}

.quartz-log {
    background-color: rgba(5, 9, 16, 0.92);
    border: 1px solid rgba(255, 255, 255, 0.07);
    border-radius: 12px;
    padding: 10px;
}

.quartz-log-title {
    font-size: 12px;
    font-weight: 700;
    color: $muted;
}

.quartz-log-badge {
    background-color: rgba(251, 191, 36, 0.14);
    border: 1px solid rgba(251, 191, 36, 0.28);
    border-radius: 999px;
    padding: 1px 7px;
    color: $warning;
    font-size: 10px;
    font-weight: 700;
}

.quartz-log-status {
    font-size: 11px;
    color: $muted;
}

textview {
    background-color: transparent;
    color: #CBD5E1;
}

textview text {
    background-color: transparent;
}

.quartz-tip-title {
    font-size: 14px;
    font-weight: 700;
    color: $text;
}

.quartz-tip-dot {
    min-width: 8px;
    min-height: 8px;
    margin: 0 2px;
    border-radius: 999px;
    background-color: rgba(161, 161, 170, 0.35);
    transition: all 200ms ease;
}

.quartz-tip-dot-active {
    min-width: 18px;
    background-color: $blue;
}

button {
    outline: none;
    box-shadow: none;
    background-image: none;
}

button:focus,
button:focus-visible {
    outline: none;
    box-shadow: none;
}

.quartz-completion {
    min-width: 84px;
    min-height: 84px;
    border-radius: 999px;
    background-color: #0D261C;
    border: 1px solid $success;
}

.quartz-completion-check {
    color: $success;
}

.quartz-completion-pop {
    animation: quartz-pop 420ms cubic-bezier(0.16, 1, 0.3, 1);
}

@keyframes quartz-pop {
    0% {
        opacity: 0;
        transform: scale(0.6);
    }
    100% {
        opacity: 1;
        transform: scale(1);
    }
}

.quartz-info-banner {
    background-color: rgba(59, 130, 246, 0.10);
    border: 1px solid rgba(96, 165, 250, 0.28);
    border-radius: 12px;
    padding: 10px 14px;
    color: #BFDBFE;
    font-size: 12px;
}

.quartz-error-banner {
    background-color: rgba(239, 68, 68, 0.12);
    border: 1px solid rgba(248, 113, 113, 0.35);
    border-radius: 12px;
    padding: 10px 14px;
    color: #FECACA;
    font-size: 12px;
    font-weight: 600;
}

.quartz-warn-banner {
    background-color: rgba(251, 191, 36, 0.10);
    border: 1px solid rgba(251, 191, 36, 0.30);
    border-radius: 12px;
    padding: 10px 14px;
    color: #FDE68A;
    font-size: 12px;
}

.quartz-summary-row {
    padding: 8px 0;
    border-bottom: 1px solid rgba(255, 255, 255, 0.055);
}

.quartz-summary-label {
    font-size: 12px;
    color: $muted;
}

.quartz-summary-value {
    font-size: 13px;
    font-weight: 600;
    color: $text;
}

.quartz-chip {
    background-color: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 999px;
    padding: 2px 8px;
    font-size: 10px;
    color: $muted;
}

dropdown > button {
    background-color: rgba(8, 13, 23, 0.72);
    color: $text;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 10px;
    padding: 8px 12px;
}

dropdown > button:hover {
    border-color: rgba(255, 255, 255, 0.20);
}

popover > contents {
    background-color: $canvas_mid;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 12px;
    color: $text;
}

scrollbar {
    background-color: transparent;
}

scrollbar slider {
    background-color: rgba(255, 255, 255, 0.12);
    border-radius: 999px;
    min-width: 5px;
    min-height: 5px;
    margin: 2px;
}

scrollbar slider:hover {
    background-color: rgba(255, 255, 255, 0.22);
}

tooltip {
    background-color: $canvas_mid;
    color: $text;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 8px;
}

spinner {
    color: $cyan;
}

scrolledwindow {
    background-color: transparent;
}

viewport {
    background-color: transparent;
}

/* -- At-a-glance rail and interactive affordances ----------------------- */

.quartz-topbar {
    padding: 12px 24px 0 24px;
}

.quartz-rail-note {
    font-size: 10px;
    font-weight: 800;
    color: #6B7280;
    letter-spacing: 0.08em;
}

.quartz-rail-chip {
    background-color: rgba(255, 255, 255, 0.035);
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-radius: 999px;
    padding: 4px 11px;
    color: #D4D4D8;
    font-size: 11px;
    font-weight: 600;
    min-height: 0;
}

.quartz-rail-chip:hover {
    background-color: rgba(59, 130, 246, 0.13);
    border-color: rgba(96, 165, 250, 0.42);
    color: #FFFFFF;
}

.quartz-rail-chip label {
    font-size: 11px;
}

.quartz-rail-chip image {
    color: #93C5FD;
}

.quartz-rail-chip-accent {
    background-color: rgba(59, 130, 246, 0.12);
    border-color: rgba(96, 165, 250, 0.30);
    color: #BFDBFE;
}

.quartz-rail-chip-warn {
    background-color: rgba(245, 158, 11, 0.12);
    border-color: rgba(251, 191, 36, 0.32);
    color: #FDE68A;
}

.quartz-help-btn {
    background-color: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(255, 255, 255, 0.13);
    border-radius: 999px;
    padding: 3px 9px;
    min-height: 24px;
    color: $text;
    font-size: 11px;
    font-weight: 600;
}

.quartz-help-btn:hover {
    background-color: rgba(59, 130, 246, 0.18);
    border-color: rgba(96, 165, 250, 0.45);
}

/* -- Holographic 3D panels ---------------------------------------------- */

.quartz-holo-panel {
    background-color: rgba(13, 17, 25, 0.88);
    border: 1px solid rgba(96, 165, 250, 0.22);
    border-radius: 16px;
    padding: 0;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05),
                0 14px 34px rgba(0, 0, 0, 0.28);
}

.quartz-holo-panel:hover {
    border-color: rgba(96, 165, 250, 0.38);
}

.quartz-drive-map {
    background-color: rgba(13, 17, 25, 0.88);
    border: 1px solid rgba(96, 165, 250, 0.22);
    border-radius: 16px;
    padding: 12px 14px 10px 14px;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05),
                0 14px 34px rgba(0, 0, 0, 0.28);
}

.quartz-drive-map-meta {
    color: #A1A1AA;
    font-size: 11px;
}

.quartz-holo-scene {
    border-radius: 16px;
    background-color: transparent;
}

.quartz-holo-badge {
    background-color: rgba(8, 13, 23, 0.72);
    border: 1px solid rgba(96, 165, 250, 0.30);
    border-radius: 999px;
    padding: 3px 10px;
    color: #BFDBFE;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 0.06em;
}

.quartz-holo-live {
    color: #34D399;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 0.06em;
}

.quartz-live-dot {
    min-width: 6px;
    min-height: 6px;
    border-radius: 999px;
    background-color: #34D399;
    box-shadow: 0 0 8px rgba(52, 211, 153, 0.8);
}

.quartz-holo-reset {
    background-color: rgba(8, 13, 23, 0.72);
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 8px;
    padding: 4px;
    color: #A1A1AA;
}

.quartz-holo-reset:hover {
    color: #FFFFFF;
    border-color: rgba(96, 165, 250, 0.45);
}

.quartz-holo-hint {
    background-color: rgba(8, 13, 23, 0.72);
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-radius: 999px;
    padding: 3px 9px;
    color: #A1A1AA;
    font-size: 10px;
}

.quartz-holo-caption {
    color: #D4D4D8;
    font-size: 11px;
    font-weight: 600;
}

.quartz-holo-sub {
    color: #71717A;
    font-size: 10px;
}

/* -- Quick jump tiles --------------------------------------------------- */

.quartz-quick-tile {
    background-color: rgba(255, 255, 255, 0.030);
    border: 1px solid rgba(255, 255, 255, 0.085);
    border-radius: 13px;
    padding: 12px;
    min-height: 0;
}

.quartz-quick-tile:hover {
    background-color: rgba(59, 130, 246, 0.11);
    border-color: rgba(96, 165, 250, 0.42);
}

.quartz-quick-tile:active {
    background-color: rgba(59, 130, 246, 0.18);
}

.quartz-quick-title {
    color: $text;
    font-size: 13px;
    font-weight: 700;
}

.quartz-quick-body {
    color: $muted;
    font-size: 11px;
}

.quartz-hero-title {
    font-size: 24px;
    font-weight: 800;
    color: $text;
}

.quartz-hero-kicker {
    color: #93C5FD;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 0.08em;
}

.quartz-link-btn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 2px 4px;
    color: #93C5FD;
    font-size: 11px;
    font-weight: 700;
}

.quartz-link-btn:hover {
    background-color: rgba(59, 130, 246, 0.12);
    border-color: rgba(96, 165, 250, 0.26);
    color: #DBEAFE;
}

.quartz-shortcut-key {
    background-color: rgba(255, 255, 255, 0.06);
    border: 1px solid rgba(255, 255, 255, 0.14);
    border-radius: 6px;
    padding: 1px 7px;
    color: #E4E4E7;
    font-family: "Adwaita Mono", monospace;
    font-size: 11px;
    font-weight: 700;
}

.quartz-shortcut-row {
    padding: 7px 0;
    border-bottom: 1px solid rgba(255, 255, 255, 0.055);
}

.quartz-term-panel {
    background-color: rgba(11, 15, 25, 0.96);
    border: 1px solid rgba(148, 163, 184, 0.30);
    border-radius: 12px;
    box-shadow: 0 20px 56px rgba(0, 0, 0, 0.72);
}

.quartz-term-header {
    background-color: rgba(255, 255, 255, 0.05);
    border-bottom: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 12px 12px 0 0;
    padding: 6px 10px;
}

.quartz-term-maximized {
    border-radius: 0;
    border-width: 0;
}

.quartz-term-maximized .quartz-term-header {
    border-radius: 0;
}

.quartz-win-btn {
    min-width: 28px;
    min-height: 28px;
    padding: 0;
    border-radius: 999px;
    background-color: rgba(255, 255, 255, 0.08);
    border: 1px solid rgba(255, 255, 255, 0.06);
    color: #E2E8F0;
}

.quartz-win-btn:hover {
    background-color: rgba(255, 255, 255, 0.16);
}

.quartz-win-btn-close:hover {
    background-color: rgba(239, 68, 68, 0.85);
    color: #FFFFFF;
}

.quartz-term-dock {
    background-color: rgba(15, 23, 42, 0.94);
    border: 1px solid rgba(148, 163, 184, 0.34);
    border-radius: 999px;
    padding: 6px 14px;
    color: #E2E8F0;
    box-shadow: 0 10px 24px rgba(0, 0, 0, 0.55);
}

.quartz-term-view,
.quartz-term-view text {
    background-color: #090D16;
    color: #E2E8F0;
    font-family: "Adwaita Mono", "DejaVu Sans Mono", monospace;
    font-size: 13px;
}

/* Adaptive layout tiers for small displays and VMs */
.quartz-compact .quartz-left-pane {
    padding: 14px 10px 10px 10px;
}
.quartz-compact .quartz-page-title {
    font-size: 22px;
}
.quartz-compact .quartz-hero-title {
    font-size: 20px;
}
.quartz-compact .quartz-card {
    padding: 14px;
    border-radius: 14px;
}
.quartz-tiny .quartz-left-pane {
    padding: 10px 8px 8px 8px;
}
.quartz-tiny .quartz-brand-title {
    font-size: 15px;
}
.quartz-tiny .quartz-brand-sub {
    font-size: 11px;
}
.quartz-tiny .quartz-page-title {
    font-size: 19px;
}
.quartz-tiny .quartz-hero-title {
    font-size: 17px;
}
.quartz-tiny .quartz-card {
    padding: 10px;
    border-radius: 12px;
}
.quartz-tiny .quartz-step-row {
    padding: 6px 8px;
}
.quartz-tiny .quartz-pill {
    padding: 2px 7px;
    font-size: 11px;
}
.quartz-tiny .quartz-btn-primary,
.quartz-tiny .quartz-btn-secondary,
.quartz-tiny .quartz-btn-ghost {
    padding: 6px 10px;
    font-size: 12px;
}
"""
)


def build_css(tokens: Tokens = T, amoled: bool = False, light: bool = False) -> str:
    css = _CSS_TEMPLATE.substitute(asdict(tokens))
    for name, color in ACCENTS:
        css += f"\n.quartz-dot-{name} {{ background-color: {color}; }}\n"
    if light:
        css += """
.quartz-root,
.quartz-canvas-base,
.quartz-scrim,
.quartz-left-pane,
.quartz-right-pane,
.quartz-shell,
.quartz-main,
.quartz-topbar,
.quartz-context-rail,
.quartz-footer { background-color: #FFFFFF; background-image: none; color: #09090B; }
.quartz-shell { border-color: #E4E4E7; box-shadow: none; }
.quartz-left-pane { border-right: 1px solid #E4E4E7; }
.quartz-right-pane { border-left: 1px solid #E4E4E7; }
.quartz-topbar,
.quartz-context-rail { border-bottom: 1px solid #E4E4E7; }
.quartz-footer { border-top: 1px solid #E4E4E7; }
.quartz-brand-title,
.quartz-page-title,
.quartz-section-title,
.quartz-hero-title,
.quartz-tip-title,
.quartz-quick-title,
.quartz-term-title,
.quartz-summary-value,
.quartz-switch-title,
.quartz-step-title,
.quartz-keycap,
window,
label { color: #09090B; }
.quartz-btn-primary,
.quartz-btn-primary label { color: #FFFFFF; }
.quartz-brand-sub,
.quartz-muted,
.quartz-page-sub,
.quartz-step-sub,
.quartz-quick-sub,
.quartz-summary-label,
.quartz-rail-note { color: #52525B; }
.quartz-quick-tile { background-color: #F4F4F5; border: 1px solid #E4E4E7; color: #09090B; }
.quartz-quick-tile:hover { background-color: #E4E4E7; }
.quartz-rail-chip { background-color: #F4F4F5; border: 1px solid #E4E4E7; color: #18181B; }
.quartz-rail-chip:hover { background-color: #E4E4E7; color: #09090B; }
.quartz-rail-chip-accent { background-color: #EFF6FF; border-color: #93C5FD; color: #1D4ED8; }
.quartz-rail-chip-warn { background-color: #FFFBEB; border-color: #FCD34D; color: #92400E; }
.quartz-info-banner { background-color: #F4F4F5; border: 1px solid #E4E4E7; color: #18181B; }
.quartz-warn-banner { background-color: #FFFBEB; border: 1px solid #FCD34D; color: #92400E; }
.quartz-keycap { background-color: #E4E4E7; border: 1px solid #D4D4D8; }
.quartz-card { background-color: #F8F8FA; border: 1px solid #E4E4E7; box-shadow: none; color: #09090B; }
.quartz-card-interactive:hover { background-color: #F1F1F5; border-color: #D4D4D8; }
.quartz-step-row { color: #27272A; }
.quartz-step-row:hover { background-color: #F4F4F5; border-color: #E4E4E7; }
.quartz-step-row-active { background-color: #EFF6FF; border-color: #2563EB; }
.quartz-step-row-done { background-color: #F0FDF4; border-color: #BBF7D0; }
.quartz-step-badge { background-color: #FFFFFF; border-color: #D4D4D8; color: #27272A; }
.quartz-chip,
.quartz-help-btn,
.quartz-stage-pill,
.quartz-pill { background-color: #F4F4F5; border: 1px solid #E4E4E7; color: #18181B; }
.quartz-chip:hover,
.quartz-help-btn:hover { background-color: #E4E4E7; }
.quartz-btn-secondary,
.quartz-btn-ghost { background-color: #F4F4F5; border: 1px solid #D4D4D8; color: #18181B; }
.quartz-btn-secondary:hover,
.quartz-btn-ghost:hover { background-color: #E4E4E7; }
.quartz-entry, entry { background-color: #FFFFFF; border: 1px solid #D4D4D8; color: #09090B; }
.quartz-term-panel { background-color: #FFFFFF; border: 1px solid #D4D4D8; box-shadow: 0 18px 48px rgba(0, 0, 0, 0.16); }
.quartz-term-header { background-color: #F4F4F5; border-bottom: 1px solid #E4E4E7; }
.quartz-term-view,
.quartz-term-view text { background-color: #FFFFFF; color: #09090B; }
.quartz-win-btn { background-color: #E4E4E7; border-color: #D4D4D8; color: #18181B; }
.quartz-win-btn:hover { background-color: #D4D4D8; }
.quartz-win-btn-close:hover { background-color: #EF4444; color: #FFFFFF; }
.quartz-term-dock { background-color: #FFFFFF; border-color: #D4D4D8; color: #09090B; }
"""
    elif amoled:
        # Pure black monochrome installer surfaces.
        css += """
.quartz-root,
.quartz-canvas-base,
.quartz-scrim,
.quartz-left-pane,
.quartz-right-pane,
.quartz-shell,
.quartz-main,
.quartz-topbar,
.quartz-context-rail,
.quartz-footer { background-color: #000000; background-image: none; }
.quartz-left-pane { border-right: 1px solid #1C1C1F; }
.quartz-right-pane { border-left: 1px solid #1C1C1F; }
.quartz-topbar,
.quartz-context-rail { border-bottom: 1px solid #1C1C1F; }
.quartz-footer { border-top: 1px solid #1C1C1F; }
.quartz-step-row:hover { background-color: #0B0B0C; border-color: #232326; }
.quartz-step-row-active { background-color: #0B0B0C; border-color: $blue; }
.quartz-step-row-done { background-color: #050706; border-color: #122A20; }
.quartz-step-badge { background-color: #080809; border-color: #1D1D20; }
.quartz-card { background-color: #050506; border: 1px solid #1C1C1F; box-shadow: none; }
.quartz-card-interactive:hover { background-color: #0C0C0E; }
.quartz-info-banner { background-color: #08080A; }
.quartz-holo-panel { background-color: #000000; border-color: rgba(96, 165, 250, 0.26); }
.quartz-holo-panel:hover { border-color: rgba(96, 165, 250, 0.44); }
.quartz-quick-tile { background-color: #050506; border-color: #1A1A1E; }
.quartz-quick-tile:hover { background-color: #0B0B0D; }
.quartz-term-panel { background-color: #000000; border: 1px solid #262626; }
.quartz-term-header { background-color: #0A0A0A; border-bottom: 1px solid #262626; }
.quartz-term-view,
.quartz-term-view text { background-color: #000000; color: #F4F4F5; }
.quartz-term-dock { background-color: #0A0A0A; border-color: #262626; color: #F4F4F5; }
""".replace("$blue", AMOLED.blue)
    return css


def apply_theme_css(amoled: bool = True, light: bool = False) -> None:
    """(Re)install the application stylesheet for the selected scheme."""
    global _css_provider
    display = Gdk.Display.get_default()
    if display is None:
        return
    if _css_provider is not None:
        Gtk.StyleContext.remove_provider_for_display(display, _css_provider)
    settings = Gtk.Settings.get_default()
    if settings is not None:
        scheme = getattr(Gtk, "InterfaceColorScheme", None)
        if scheme is not None:
            try:
                settings.set_property(
                    "gtk-interface-color-scheme", scheme.LIGHT if light else scheme.DARK
                )
            except (TypeError, AttributeError):
                settings.set_property("gtk-application-prefer-dark-theme", not light)
        else:
            settings.set_property("gtk-application-prefer-dark-theme", not light)
    provider = Gtk.CssProvider()
    provider.load_from_string(
        build_css(AMOLED if (amoled and not light) else T, amoled=amoled and not light, light=light)
    )
    Gtk.StyleContext.add_provider_for_display(
        display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )
    _css_provider = provider


# ---------------------------------------------------------------------------
# Catalogues
# ---------------------------------------------------------------------------

PROFILE_CATALOG = [
    {
        "id": "gamer",
        "title": "Gamer",
        "subtitle": "Steam, Proton compatibility, performance overlays & emulation",
        "icon": "applications-games-symbolic",
        "subprofiles": [
            ("PC Gaming Core", "Steam, GameMode, MangoHud & Gamescope", ["steam", "gamemode", "mangohud", "gamescope"]),
            ("Proton & Compatibility", "Wine, Winetricks & Vulkan ICD loaders", ["wine", "winetricks", "vulkan-icd-loader", "lib32-vulkan-icd-loader"]),
            ("Emulation & Launchers", "Lutris, RetroArch & Bottles", ["lutris", "retroarch", "bottles"]),
        ],
    },
    {
        "id": "programmer",
        "title": "Programmer",
        "subtitle": "Compilers, toolchains, IDEs, containers & databases",
        "icon": "applications-engineering-symbolic",
        "subprofiles": [
            ("Systems & Toolchains", "GCC, Clang, Rust, Go, Python, CMake, Ninja, GDB & LLDB", ["gcc", "clang", "rust", "go", "python", "cmake", "ninja", "gdb", "lldb"]),
            ("Editors, IDEs & CLI", "Neovim, Zed, VS Code, Git, ripgrep, fd & tmux", ["neovim", "zed", "code", "git", "ripgrep", "fd", "tmux"]),
            ("Containers & DevOps", "Podman, Buildah, kubectl, Helm & Docker Compose", ["podman", "buildah", "kubectl", "helm", "docker-compose"]),
            ("Web & Databases", "Node.js, npm, PostgreSQL & SQLite", ["nodejs", "npm", "postgresql", "sqlite"]),
        ],
    },
    {
        "id": "creator",
        "title": "Creator & Media",
        "subtitle": "2D/3D graphics, video editing, streaming & audio",
        "icon": "applications-multimedia-symbolic",
        "subprofiles": [
            ("2D & 3D Graphics", "GIMP, Inkscape, Blender & Krita", ["gimp", "inkscape", "blender", "krita"]),
            ("Video & Audio Studio", "OBS Studio, Kdenlive, Audacity & FFmpeg", ["obs-studio", "kdenlive", "audacity", "ffmpeg"]),
        ],
    },
    {
        "id": "security",
        "title": "Security & Research",
        "subtitle": "Packet inspection, reverse engineering & sandboxing",
        "icon": "security-high-symbolic",
        "subprofiles": [
            ("Network Analysis", "Wireshark, Nmap, tcpdump & strace", ["wireshark-qt", "nmap", "tcpdump", "strace"]),
            ("Reverse Engineering & Sandbox", "Radare2, Ghidra, Bubblewrap & Firejail", ["radare2", "ghidra", "bubblewrap", "firejail"]),
        ],
    },
    {
        "id": "productivity",
        "title": "Productivity & Office",
        "subtitle": "Office suite, knowledge base, browser & mail",
        "icon": "x-office-document-symbolic",
        "subprofiles": [
            ("Office & Notes", "LibreOffice Fresh & Obsidian", ["libreoffice-fresh", "obsidian"]),
            ("Web & Mail", "Firefox & Thunderbird", ["firefox", "thunderbird"]),
        ],
    },
]


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    subtitle: str
    icon: str


STEPS = [
    Step("welcome", "Welcome", "Computer name", "go-home-symbolic"),
    Step("storage", "Storage", "Disk and filesystem", "drive-harddisk-symbolic"),
    Step("account", "Account", "User and passwords", "avatar-default-symbolic"),
    Step("appearance", "Appearance", "Theme and region", "preferences-desktop-symbolic"),
    Step("security", "Security", "Tier and snapshots", "security-high-symbolic"),
    Step("profiles", "Software", "Optional packages", "system-software-install-symbolic"),
    Step("finish", "Review", "Confirm and install", "system-reboot-symbolic"),
]

PAGE_ICONS = {
    "Install Quartz": "quartz-welcome-symbolic",
    "Welcome to Quartz": "quartz-welcome-symbolic",
    "Where should we install?": "quartz-disk-symbolic",
    "Create your account": "quartz-account-symbolic",
    "Make it feel like home": "quartz-desktop-symbolic",
    "Privacy & safety": "quartz-privacy-symbolic",
    "Apps & developer tools": "quartz-software-symbolic",
    "Ready to install": "quartz-finish-symbolic",
    "Installing Quartz": "quartz-install-symbolic",
    "Setting up Quartz": "quartz-install-symbolic",
    "You're all set": "quartz-finish-symbolic",
}

SECTION_ICONS = {
    "Name this computer": "quartz-account-symbolic",
    "About this machine": "quartz-sliders-symbolic",
    "Available drives": "quartz-disk-symbolic",
    "Filesystem format": "quartz-disk-symbolic",
    "Safety check": "quartz-lock-symbolic",
    "About you": "quartz-account-symbolic",
    "Administrator access": "quartz-lock-symbolic",
    "Shell & power": "quartz-terminal-symbolic",
    "Git profile (optional)": "quartz-git-symbolic",
    "Quick extras": "quartz-sliders-symbolic",
    "Theme & color": "quartz-theme-symbolic",
    "Display": "quartz-desktop-symbolic",
    "Keyboard": "quartz-keyboard-symbolic",
    "Region & time": "quartz-desktop-symbolic",
    "Comfort": "quartz-sliders-symbolic",
    "App isolation": "quartz-privacy-symbolic",
    "Privacy": "quartz-lock-symbolic",
    "Recovery snapshots": "quartz-disk-symbolic",
    "You & your device": "quartz-account-symbolic",
    "Where to install": "quartz-disk-symbolic",
    "Look & region": "quartz-desktop-symbolic",
    "Privacy & safety": "quartz-privacy-symbolic",
    "Apps & tools": "quartz-software-symbolic",
    "Developer setup": "quartz-terminal-symbolic",
    "Using Axon (package manager)": "quartz-software-symbolic",
}

KEYBOARD_LAYOUTS = [
    ("us", "English (US)"),
    ("gb", "English (UK)"),
    ("de", "German"),
    ("fr", "French"),
    ("es", "Spanish"),
    ("it", "Italian"),
    ("br", "Portuguese (Brazil)"),
    ("dvorak", "Dvorak"),
]

TIMEZONES = [
    "UTC",
    "America/New_York",
    "America/Chicago",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Berlin",
    "Asia/Kolkata",
    "Asia/Tokyo",
]

LOCALES = [
    ("en_US.UTF-8", "English (US) — UTF-8"),
    ("en_GB.UTF-8", "English (UK) — UTF-8"),
    ("de_DE.UTF-8", "German — UTF-8"),
    ("fr_FR.UTF-8", "French — UTF-8"),
    ("ja_JP.UTF-8", "Japanese — UTF-8"),
]

FEATURE_TIPS = [
    (
        "security-high-symbolic",
        "Domains, not just containers",
        "Quartz isolates agent workloads in dynamic domains using namespaces, cgroups and policy instead of trusting a single process boundary.",
    ),
    (
        "drive-harddisk-symbolic",
        "Recovery that stays out of your way",
        "Btrfs snapshots let you roll back a bad change without reinstalling. Enable daily recovery points here or later in the Security Center.",
    ),
    (
        "system-software-install-symbolic",
        "Meet Axon, your package manager",
        "Install, search, or roll back Arch and AUR apps cleanly with 'axon install <pkg>', 'axon search <q>', and 'axon sync' — backed by the immutable store.",
    ),
    (
        "system-software-install-symbolic",
        "Your tools, preassembled",
        "Software profiles install a coherent toolchain instead of a pile of packages, so a fresh machine is useful in minutes rather than hours.",
    ),
    (
        "security-high-symbolic",
        "Private by default",
        "No account is required, telemetry is off by default, and location services stay off until you explicitly ask for them.",
    ),
]


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def validate_nickname(value: str) -> tuple[bool, str]:
    if not value:
        return True, "Optional. Used as the device hostname and shown in system settings."
    if len(value) > 63:
        return False, "Use 63 characters or fewer."
    if not NICK_RE.match(value):
        return False, "Start with a letter or digit; use letters, digits or '-' only."
    if value.lower() in RESERVED_NAMES:
        return False, "That name is reserved by the network stack. Pick another."
    return True, "Looks good. This name will identify your device."


USERNAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


def validate_username(value: str) -> tuple[bool, str]:
    if not value:
        return False, "Choose a login name."
    if value == "root":
        return False, "root is not allowed as the desktop user."
    if not USERNAME_RE.match(value):
        return False, "Use 1-32 lowercase letters, digits, '_' or '-', starting with a letter."
    return True, "This will be your login name."


def password_strength(value: str) -> tuple[float, str]:
    """Rough entropy score for the password meter, from 0 to 1."""
    if not value:
        return 0.0, "Enter a password."
    pools = 0
    if re.search(r"[a-z]", value):
        pools += 26
    if re.search(r"[A-Z]", value):
        pools += 26
    if re.search(r"[0-9]", value):
        pools += 10
    if re.search(r"[^A-Za-z0-9]", value):
        pools += 33
    bits = len(value) * math.log2(max(2, pools))
    if bits < 40:
        return min(0.33, bits / 120.0), "Weak"
    if bits < 70:
        return min(0.66, bits / 120.0), "Fair"
    return min(1.0, bits / 120.0), "Strong"


@dataclass
class DiskInfo:
    path: str
    size: int
    model: str
    transport: str
    removable: bool
    partitions: int = 0
    operating_systems: list[str] = field(default_factory=list)
    partition_details: list[str] = field(default_factory=list)
    partition_layout: list[tuple[str, int, str]] = field(default_factory=list)


def parse_disks_json(text: str) -> list[DiskInfo]:
    """Extract whole disks and their partitions from `lsblk -J` output."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    disks = []
    for device in data.get("blockdevices", []):
        if device.get("type") != "disk":
            continue
        if str(device.get("ro", "0")) in ("1", "true", "True"):
            continue
        children = device.get("children") or []
        systems = []
        details = []
        layout = []
        for child in children:
            c_name = child.get("name") or ""
            c_size = int(child.get("size") or 0)
            fstype = (child.get("fstype") or "").lower()
            label = (child.get("label") or "").strip()
            if fstype and fstype not in systems:
                systems.append(fstype)
            part_desc = f"{c_name} ({human_bytes(c_size)} {fstype or 'unformatted'}{f' [{label}]' if label else ''})"
            details.append(part_desc)
            layout.append((c_name, c_size, fstype or "unformatted"))
            for grandchild in child.get("children") or []:
                inner = (grandchild.get("fstype") or "").lower()
                if inner and inner not in systems:
                    systems.append(inner)
        disks.append(
            DiskInfo(
                path=f"/dev/{device.get('name')}",
                size=int(device.get("size") or 0),
                model=(device.get("model") or "Disk").strip(),
                transport=(device.get("tran") or "").strip(),
                removable=str(device.get("rm", "0")) in ("1", "true", "True"),
                partitions=len(children),
                operating_systems=systems,
                partition_details=details,
                partition_layout=layout,
            )
        )
    disks.sort(key=lambda disk: disk.path)
    return disks


def live_media_disk(media: str) -> str:
    """Whole-disk name backing the mounted installation medium, if any."""
    try:
        source = subprocess.run(
            ["findmnt", "-n", "-o", "SOURCE", media],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        ).stdout.strip()
        if not source:
            return ""
        parent = subprocess.run(
            ["lsblk", "-dnro", "PKNAME", source],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        ).stdout.strip()
        return parent
    except (OSError, subprocess.SubprocessError):
        return ""


def list_target_disks(media: str) -> list[DiskInfo]:
    try:
        result = subprocess.run(
            ["lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE,MODEL,TRAN,RM,RO,FSTYPE,LABEL"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    disks = parse_disks_json(result.stdout)
    excluded = live_media_disk(media)
    return [disk for disk in disks if not excluded or disk.path != f"/dev/{excluded}"]


def validate_email(value: str) -> tuple[bool, str]:
    if not value:
        return True, "Optional. Sets Git's global user.email for this account."
    if not EMAIL_RE.match(value):
        return False, "Enter a valid email address, for example jane@example.com."
    return True, "Valid email address."


def human_bytes(size: float) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    value = float(max(0, size))
    for unit in units:
        if value < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} PiB"


def format_eta(seconds: float | None) -> str:
    if seconds is None or not math.isfinite(seconds) or seconds < 0:
        return "Estimating..."
    total = int(seconds)
    if total < 60:
        return f"{total}s remaining"
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s remaining"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m remaining"


@dataclass
class InstallEvent:
    kind: str
    text: str = ""
    package: str = ""
    index: int = 0
    total: int = 0
    fraction: float = 0.0


def parse_install_line(line: str) -> InstallEvent:
    """Turn one privileged-script output line into a structured event."""
    line = line.strip()
    if line.startswith("/sbin/tar: "):
        line = line.removeprefix("/sbin/tar: ").strip()
    elif line.startswith("tar: "):
        line = line.removeprefix("tar: ").strip()
    if line == "QUARTZ_STAGE SYNC":
        return InstallEvent(kind="sync")
    if line.startswith("QUARTZ_STAGE INSTALL "):
        parts = line.split(maxsplit=3)
        if len(parts) == 4 and "/" in parts[2]:
            index_s, total_s = parts[2].split("/", 1)
            try:
                return InstallEvent(
                    kind="install",
                    package=parts[3],
                    index=int(index_s),
                    total=max(1, int(total_s)),
                )
            except ValueError:
                pass
    if line.startswith("QUARTZ_STAGE FAILED "):
        return InstallEvent(kind="error", text=line.removeprefix("QUARTZ_STAGE FAILED "))
    if line.startswith("QUARTZ_STAGE "):
        return InstallEvent(kind="stage", text=line.removeprefix("QUARTZ_STAGE "))
    if line.startswith("QUARTZ_EXTRACT_TOTAL "):
        try:
            return InstallEvent(kind="extract_total", total=max(1, int(line.split()[1])))
        except (IndexError, ValueError):
            pass
    if line.startswith("QUARTZ_EXTRACT "):
        try:
            return InstallEvent(kind="extract", index=max(0, int(line.split()[1])))
        except (IndexError, ValueError):
            pass
    if line.startswith("QUARTZ_DL "):
        parts = line.split()
        if len(parts) >= 5 and "/" in parts[1]:
            try:
                sub_i, sub_t = (int(x) for x in parts[1].split("/", 1))
                pct = min(100, max(0, int(parts[4])))
                sub_t = max(1, sub_t)
                fraction = ((max(1, sub_i) - 1) + pct / 100.0) / sub_t
                return InstallEvent(
                    kind="download",
                    text=f"{parts[2]} {parts[3]}",
                    index=max(1, sub_i),
                    total=sub_t,
                    fraction=max(0.0, min(1.0, fraction)),
                )
            except ValueError:
                pass
    if line.startswith("QUARTZ_WARN "):
        return InstallEvent(kind="warn", text=line.removeprefix("QUARTZ_WARN "))
    return InstallEvent(kind="log", text=line)


def compose_download_fraction(stage_index: int, stage_total: int, package_fraction: float) -> float:
    """Combine a package group's progress with the overall package list.

    `quartz pkg install` is invoked once per selected package, and each run
    reports progress within its own dependency set. This places that local
    progress inside the whole run so the download bar never restarts.
    """
    package_fraction = max(0.0, min(1.0, package_fraction))
    if stage_total <= 0:
        return package_fraction
    stage_index = max(1, min(stage_index or 1, stage_total))
    overall = ((stage_index - 1) + package_fraction) / stage_total
    return max(0.0, min(1.0, overall))


@dataclass
class StorageInfo:
    total: int = 0
    used: int = 0
    free: int = 0
    filesystem: str = ""
    device: str = ""
    btrfs: bool = False


def _read_proc_meminfo() -> tuple[int, int]:
    total = 0
    avail = 0
    free = 0
    buffers = 0
    cached = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            key = parts[0].rstrip(":")
            val_bytes = int(parts[1]) * 1024
            if key == "MemTotal":
                total = val_bytes
            elif key == "MemAvailable":
                avail = val_bytes
            elif key == "MemFree":
                free = val_bytes
            elif key == "Buffers":
                buffers = val_bytes
            elif key == "Cached":
                cached = val_bytes
    except (OSError, ValueError):
        return 0, 0
    if not avail:
        avail = free + buffers + cached
    return total, min(avail, total) if total else avail


def detect_host_label() -> str:
    invalid = {"", "(none)", "none", "localhost", "localhost.localdomain"}
    node = platform.node().strip()
    if node.lower() in invalid:
        node = ""
    if not node:
        try:
            etc_host = Path("/etc/hostname").read_text(encoding="utf-8", errors="replace").strip()
            if etc_host.lower() not in invalid:
                node = etc_host
        except OSError:
            pass
    dmi_parts: list[str] = []
    dmi_invalid = {
        "",
        "to be filled by o.e.m.",
        "system product name",
        "system manufacturer",
        "default string",
        "none",
    }
    for path in (
        Path("/sys/class/dmi/id/sys_vendor"),
        Path("/sys/class/dmi/id/product_name"),
    ):
        try:
            val = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if val.lower() not in dmi_invalid and val not in dmi_parts:
            if not dmi_parts or not val.lower().startswith(dmi_parts[0].lower()):
                dmi_parts.append(val)
    if not dmi_parts:
        try:
            dt_model = Path("/proc/device-tree/model").read_text(encoding="utf-8", errors="replace").strip("\x00 \n")
            if dt_model:
                dmi_parts.append(dt_model)
        except OSError:
            pass
    hardware = " ".join(dmi_parts).strip()
    if node and hardware:
        return f"{node} ({hardware})"
    return node or hardware or "quartz-live"


def read_storage_info() -> StorageInfo:
    info = StorageInfo()
    try:
        result = subprocess.run(
            ["findmnt", "-n", "-o", "SOURCE,FSTYPE", "/"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if result.returncode == 0:
            parts = result.stdout.strip().split()
            if parts:
                info.device = parts[0]
            if len(parts) > 1:
                info.filesystem = parts[1]
    except (OSError, subprocess.SubprocessError):
        pass
    is_ephemeral_live = info.filesystem.lower() in {"", "rootfs", "tmpfs", "ramfs", "initramfs"}
    if is_ephemeral_live:
        mem_total, mem_avail = _read_proc_meminfo()
        if mem_total > 0:
            info.total = mem_total
            info.free = mem_avail
            info.used = max(0, mem_total - mem_avail)
            info.device = info.device or "Live RAM"
            info.filesystem = info.filesystem or "tmpfs"
    if info.total == 0:
        try:
            usage = shutil.disk_usage("/")
            info.total, info.used, info.free = usage.total, usage.used, usage.free
        except OSError:
            pass
    info.btrfs = info.filesystem == "btrfs" or Path("/etc/timeshift/timeshift.json").is_file()
    return info


def animations_enabled() -> bool:
    settings = Gtk.Settings.get_default()
    if settings is None:
        return True
    try:
        return bool(settings.get_property("gtk-enable-animations"))
    except TypeError:
        return True


def tabular(label: Gtk.Label) -> Gtk.Label:
    try:
        attrs = Pango.AttrList()
        attrs.insert(Pango.attr_font_features_new("tnum=1"))
        label.set_attributes(attrs)
    except (AttributeError, TypeError):
        pass
    return label


def themed_icon(name: str) -> Gtk.Image:
    display = Gdk.Display.get_default()
    if display is not None:
        theme = Gtk.IconTheme.get_for_display(display)
        if not theme.has_icon(name):
            name = "application-x-executable-symbolic"
    return Gtk.Image.new_from_icon_name(name)


# ---------------------------------------------------------------------------
# System actions
# ---------------------------------------------------------------------------


def gset(schema: str, key: str, value: str) -> None:
    subprocess.run(["/usr/bin/gsettings", "set", schema, key, value], check=False)


def gget(schema: str, key: str) -> str | None:
    """Read a key as serialised GVariant text, or None when unavailable."""
    try:
        result = subprocess.run(
            ["/usr/bin/gsettings", "get", schema, key],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


# Neutralised while setup runs so the desktop cannot be reached. Values are
# serialised GVariant text accepted by `gsettings set`.
LOCKDOWN_KEYS: list[tuple[str, str, str]] = [
    ("org.gnome.mutter", "overlay-key", "''"),
    ("org.gnome.shell.keybindings", "toggle-overview", "[]"),
    ("org.gnome.shell.keybindings", "toggle-application-view", "[]"),
    ("org.gnome.shell.keybindings", "toggle-message-tray", "[]"),
    ("org.gnome.shell.keybindings", "open-application-menu", "[]"),
    ("org.gnome.desktop.interface", "enable-hot-corners", "false"),
    ("org.gnome.desktop.wm.keybindings", "switch-applications", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-applications-backward", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-windows", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-windows-backward", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-group", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-group-backward", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-panels", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-panels-backward", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-input-source", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-input-source-backward", "[]"),
    ("org.gnome.desktop.wm.keybindings", "close", "[]"),
    ("org.gnome.desktop.wm.keybindings", "minimize", "[]"),
    ("org.gnome.desktop.wm.keybindings", "maximize", "[]"),
    ("org.gnome.desktop.wm.keybindings", "panel-run-dialog", "[]"),
    ("org.gnome.desktop.wm.keybindings", "activate-window-menu", "[]"),
    ("org.gnome.desktop.wm.keybindings", "show-desktop", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-to-workspace-left", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-to-workspace-right", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-to-workspace-up", "[]"),
    ("org.gnome.desktop.wm.keybindings", "switch-to-workspace-down", "[]"),
    ("org.gnome.desktop.wm.keybindings", "move-to-workspace-left", "[]"),
    ("org.gnome.desktop.wm.keybindings", "move-to-workspace-right", "[]"),
    ("org.gnome.desktop.wm.keybindings", "move-to-workspace-up", "[]"),
    ("org.gnome.desktop.wm.keybindings", "move-to-workspace-down", "[]"),
    ("org.gnome.mutter.keybindings", "toggle-tiled-left", "[]"),
    ("org.gnome.mutter.keybindings", "toggle-tiled-right", "[]"),
    ("org.gnome.settings-daemon.plugins.media-keys", "terminal", "[]"),
    ("org.gnome.settings-daemon.plugins.media-keys", "screensaver", "[]"),
    ("org.gnome.desktop.screensaver", "lock-enabled", "false"),
    ("org.gnome.desktop.session", "idle-delay", "uint32 0"),
]


def session_lockdown_supported() -> bool:
    if os.environ.get("QUARTZ_FORCE_LOCKDOWN") == "1":
        return True
    return "gnome" in os.environ.get("XDG_CURRENT_DESKTOP", "").lower()


class SessionLockdown:
    """Temporarily neutralise GNOME shortcuts and restore them afterwards.

    Originals are persisted so a crashed installer can be recovered on the
    next login instead of leaving the desktop permanently locked.
    """

    def __init__(self):
        self._original: list[tuple[str, str, str]] = []
        self._locked = False
        self._file = config_home / "quartz" / "session-lockdown.json"

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        if pid <= 0:
            return False
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        return True

    def restore_stale(self) -> None:
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(data, dict) or self._pid_alive(int(data.get("pid", 0))):
            return
        for schema, key, value in data.get("keys", []):
            gset(schema, key, value)
        try:
            self._file.unlink()
        except OSError:
            pass

    def start(self) -> None:
        if self._locked or not session_lockdown_supported():
            return
        self.restore_stale()
        original = []
        for schema, key, locked in LOCKDOWN_KEYS:
            current = gget(schema, key)
            if current is None:
                continue
            original.append((schema, key, current))
            gset(schema, key, locked)
        self._original = original
        self._locked = True
        try:
            self._file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._file.write_text(
                json.dumps({"pid": os.getpid(), "keys": original}),
                encoding="utf-8",
            )
        except OSError:
            pass

    def restore(self) -> None:
        if not self._locked:
            return
        for schema, key, value in self._original:
            gset(schema, key, value)
        self._original = []
        self._locked = False
        try:
            self._file.unlink()
        except OSError:
            pass


def backend_path() -> Path:
    """Locate the installation backend, installed or beside this script."""
    installed = Path("/usr/libexec/quartz-install-backend.sh")
    if installed.is_file():
        return installed
    return Path(__file__).with_name("install-backend.sh")


def icon_asset_dir() -> Path:
    installed = Path("/usr/share/quartz/installer/icons")
    if installed.is_dir():
        return installed
    return Path(__file__).with_name("icons")


def wallpaper_asset_dir() -> Path:
    installed = Path("/usr/share/quartz/installer/wallpapers")
    if installed.is_dir():
        return installed
    return Path(__file__).with_name("wallpapers")


def wallpaper_path(name: str) -> Path:
    return wallpaper_asset_dir() / f"quartz-{name}.png"


def wallpaper_thumb_path(name: str) -> Path:
    directory = wallpaper_asset_dir()
    thumb = directory / f"thumb-quartz-{name}.png"
    return thumb if thumb.is_file() else wallpaper_path(name)


def register_icons() -> None:
    """Make the installer's own SVG icon set available to GTK."""
    display = Gdk.Display.get_default()
    if display is None:
        return
    directory = icon_asset_dir()
    if directory.is_dir():
        Gtk.IconTheme.get_for_display(display).add_search_path(str(directory))


def media_root() -> str:
    return os.environ.get("QUARTZ_MEDIA", "/run/media")


def backend_command(plan: "ApplyPlan") -> list[str]:
    """Command that installs the system; pkexec only when not already root."""
    runner = ["/usr/bin/pkexec"] if os.geteuid() != 0 and Path("/usr/bin/pkexec").exists() else []
    command = runner + [
        "/bin/sh",
        str(backend_path()),
        "--disk",
        plan.disk,
        "--media",
        media_root(),
        "--username",
        plan.username,
        "--hostname",
        plan.nickname or "quartz",
        "--fs",
        plan.root_fs,
        "--timezone",
        plan.timezone,
        "--locale",
        plan.locale,
        "--shell",
        plan.shell,
        "--tier",
        plan.tier,
        "--desktop-json",
        "/run/quartz-installer-choices.json",
    ]
    if plan.snapshots:
        command.append("--timeshift")
    else:
        command.append("--no-timeshift")
    if plan.online:
        if plan.pkg_pairs:
            command += ["--pkg-list", "/run/quartz-installer-packages.txt"]
        command += ["--desktop-env", plan.desktop_env or "gnome"]
        if plan.desktop_packages:
            command += ["--desktop-pkgs", ",".join(plan.desktop_packages)]
    else:
        command.append("--offline")
    if plan.root_part:
        command += ["--root-part", plan.root_part]
        command += ["--format-root", "1" if plan.format_root else "0"]
    if plan.esp_part:
        command += ["--esp-part", plan.esp_part]
        command += ["--format-esp", "1" if plan.format_esp else "0"]
    if plan.home_part:
        command += ["--home-part", plan.home_part]
        command += ["--format-home", "1" if plan.format_home else "0"]
    if plan.encrypt_disk:
        command.append("--encrypt")
    return command


@dataclass
class ApplyPlan:
    nickname: str = ""
    disk: str = ""
    root_fs: str = "btrfs"
    root_part: str = ""
    esp_part: str = ""
    home_part: str = ""
    format_root: bool = True
    format_esp: bool = True
    format_home: bool = False
    encrypt_disk: bool = False
    encrypt_passphrase: str = ""
    timezone: str = "UTC"
    locale: str = "en_US.UTF-8"
    username: str = ""
    user_password: str = ""
    root_password: str = ""
    bundles: list[str] = field(default_factory=list)
    pkg_pairs: list[tuple[str, str]] = field(default_factory=list)
    online: bool = False
    scheme: str = "prefer-dark"
    amoled: bool = False
    wallpaper: str = "aurora"
    accent: str = "blue"
    win_layout: str = ":minimize,maximize,close"
    scale: str = "1.0"
    clock: str = "24h"
    night_light: bool = False
    hot_corners: bool = True
    telemetry_off: bool = True
    location_off: bool = True
    snapshots: bool = True
    launch_security: bool = True
    git_name: str = ""
    git_email: str = ""
    power: str = "balanced"
    tier: str = "standard"
    flatpak: bool = True
    ssh_agent: bool = True
    shell: str = "/bin/bash"
    input_layout: str = "us"
    desktop_env: str = "gnome"
    desktop_packages: tuple[str, ...] = ()


def desktop_choices(plan: ApplyPlan) -> dict:
    """Desktop preferences stored for the installed system's first boot."""
    return {
        "color-scheme": plan.scheme,
        "desktop-env": plan.desktop_env,
        "amoled": plan.amoled,
        "wallpaper": plan.wallpaper,
        "accent-color": plan.accent,
        "text-scaling-factor": plan.scale,
        "clock-format": plan.clock,
        "button-layout": plan.win_layout,
        "night-light": plan.night_light,
        "hot-corners": plan.hot_corners,
        "telemetry-off": plan.telemetry_off,
        "location-off": plan.location_off,
        "daily-snapshots": plan.snapshots,
        "git-user-name": plan.git_name,
        "git-user-email": plan.git_email,
        "power-profile": plan.power,
        "domain-tier": plan.tier,
        "flathub": plan.flatpak,
        "ssh-agent": plan.ssh_agent,
        "shell": plan.shell,
        "input-layout": plan.input_layout,
        "launch-security-center": plan.launch_security,
    }


# ---------------------------------------------------------------------------
# Widgets
# ---------------------------------------------------------------------------


class CanvasBackdrop(Gtk.Overlay):
    """Full-window wallpaper backdrop with a readable scrim."""

    def __init__(self, wallpaper: str = "aurora"):
        super().__init__()
        self.add_css_class("quartz-canvas-base")
        self.set_hexpand(True)
        self.set_vexpand(True)
        self.picture = Gtk.Picture()
        self.picture.set_content_fit(Gtk.ContentFit.COVER)
        self.picture.set_can_shrink(True)
        self.picture.set_hexpand(True)
        self.picture.set_vexpand(True)
        self.set_child(self.picture)
        self.scrim = Gtk.Box()
        self.scrim.add_css_class("quartz-scrim")
        self.scrim.set_hexpand(True)
        self.scrim.set_vexpand(True)
        self.add_overlay(self.scrim)
        self.set_wallpaper(wallpaper)

    def set_wallpaper(self, name: str) -> None:
        # Solid pure black / pure white backdrop replaces the purple wallpaper.
        self.picture.set_visible(False)


class GlassCard(Gtk.Box):
    def __init__(self, spacing: int = 12, interactive: bool = False):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)
        self.add_css_class("quartz-card")
        if interactive:
            self.add_css_class("quartz-card-interactive")

    def set_selected(self, selected: bool) -> None:
        if selected:
            self.add_css_class("quartz-card-selected")
        else:
            self.remove_css_class("quartz-card-selected")


class IconTile(Gtk.Box):
    def __init__(self, icon_name: str, size: int = 36, icon_size: int = 16):
        super().__init__()
        self.add_css_class("quartz-icon-tile")
        self.set_size_request(size, size)
        self.set_hexpand(False)
        self.set_vexpand(False)
        self.set_halign(Gtk.Align.CENTER)
        self.set_valign(Gtk.Align.CENTER)
        image = themed_icon(icon_name)
        image.set_pixel_size(icon_size)
        image.set_halign(Gtk.Align.CENTER)
        image.set_valign(Gtk.Align.CENTER)
        image.set_hexpand(True)
        image.set_vexpand(True)
        self.append(image)


class Stepper(Gtk.Box):
    """Navigable vertical step list displayed in the left-hand pane."""

    def __init__(self, steps: list[Step], on_select=None):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.add_css_class("quartz-stepper")
        self._on_select = on_select
        self._rows: list[Gtk.Button] = []
        self._badges: list[Gtk.Label] = []
        self._titles: list[Gtk.Label] = []
        for index, step in enumerate(steps):
            btn = Gtk.Button()
            btn.add_css_class("quartz-step-row")
            btn.set_has_frame(False)
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            badge = Gtk.Label(label=str(index + 1))
            badge.add_css_class("quartz-step-badge")
            badge.set_halign(Gtk.Align.CENTER)
            badge.set_valign(Gtk.Align.CENTER)
            text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1, hexpand=True)
            title = Gtk.Label(label=step.title, xalign=0)
            title.add_css_class("quartz-step-title")
            sub = Gtk.Label(label=step.subtitle, xalign=0, wrap=True)
            sub.add_css_class("quartz-step-sub")
            text.append(title)
            text.append(sub)
            row.append(badge)
            row.append(text)
            btn.set_child(row)
            btn.connect("clicked", self._handle_click, index)
            self.append(btn)
            self._rows.append(btn)
            self._badges.append(badge)
            self._titles.append(title)
        self.set_current(0)

    def _handle_click(self, _btn, index: int) -> None:
        if self._on_select is not None:
            self._on_select(index)

    def set_current(self, index: int) -> None:
        for i, row in enumerate(self._rows):
            badge = self._badges[i]
            title = self._titles[i]
            row.remove_css_class("quartz-step-row-active")
            row.remove_css_class("quartz-step-row-done")
            badge.remove_css_class("quartz-step-badge-active")
            badge.remove_css_class("quartz-step-badge-done")
            title.remove_css_class("quartz-step-title-active")
            title.remove_css_class("quartz-step-title-done")
            if i < index:
                badge.set_text("✓")
                row.add_css_class("quartz-step-row-done")
                badge.add_css_class("quartz-step-badge-done")
                title.add_css_class("quartz-step-title-done")
            elif i == index:
                badge.set_text(str(i + 1))
                row.add_css_class("quartz-step-row-active")
                badge.add_css_class("quartz-step-badge-active")
                title.add_css_class("quartz-step-title-active")
            else:
                badge.set_text(str(i + 1))


class FloatingEntry(Gtk.Box):
    """Input field with a clean static label above the entry (no overlap)."""

    def __init__(
        self,
        label: str,
        placeholder: str = "",
        validator=None,
        initial: str = "",
        help_text: str = "",
        strip: bool = True,
    ):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self._validator = validator
        self._help_default = help_text
        self._placeholder = placeholder
        self._strip = strip
        self._touched = False
        self._timeout = 0
        self._valid = True

        self.float_label = Gtk.Label(label=label, xalign=0)
        self.float_label.add_css_class("quartz-float-label")
        self.append(self.float_label)

        self.entry = Gtk.Entry()
        self.entry.set_placeholder_text(placeholder)
        self.entry.set_text(initial)
        pin_widget_cursor(self.entry, "text", fallback="xterm")
        self.append(self.entry)

        self.help = Gtk.Label(label=help_text, xalign=0, wrap=True)
        self.help.add_css_class("quartz-field-help")
        self.help.set_visible(bool(help_text))
        self.append(self.help)

        self.entry.connect("changed", self._on_changed)
        focus = Gtk.EventControllerFocus()
        focus.connect("leave", self._on_focus_leave)
        self.entry.add_controller(focus)
        if initial:
            self._validate(show=False)

    def _on_changed(self, _entry) -> None:
        if self._timeout:
            GLib.source_remove(self._timeout)
        self._timeout = GLib.timeout_add(300, self._debounced)

    def _debounced(self) -> bool:
        self._timeout = 0
        self._validate(show=self._touched or bool(self.entry.get_text()))
        return GLib.SOURCE_REMOVE

    def _on_focus_leave(self, _controller) -> None:
        self._touched = True
        self._validate(show=True)

    def _validate(self, show: bool = True) -> bool:
        raw = self.entry.get_text()
        value = raw.strip() if self._strip else raw
        ok, message = True, self._help_default
        if self._validator is not None:
            ok, message = self._validator(value)
        self._valid = ok
        if not show:
            return ok
        self.entry.remove_css_class("quartz-input-error")
        self.help.remove_css_class("quartz-field-error")
        self.help.remove_css_class("quartz-field-ok")
        if not ok:
            self.entry.add_css_class("quartz-input-error")
            self.help.add_css_class("quartz-field-error")
            self.help.set_text(message)
            self.help.set_visible(True)
        else:
            if value:
                self.help.add_css_class("quartz-field-ok")
            self.help.set_text(message if value else self._help_default)
            self.help.set_visible(bool(message))
        return ok

    def is_valid(self) -> bool:
        return self._validate(show=False)

    def show_validation(self) -> bool:
        self._touched = True
        return self._validate(show=True)

    def get_text(self) -> str:
        raw = self.entry.get_text()
        return raw.strip() if self._strip else raw


class SegmentedControl(Gtk.Box):
    def __init__(self, options: list[tuple[str, str]], on_changed=None):
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=2)
        self.add_css_class("quartz-segmented")
        self._on_changed = on_changed
        self._buttons: list[tuple[str, Gtk.ToggleButton]] = []
        group = None
        for value, label in options:
            button = Gtk.ToggleButton(label=label)
            button.add_css_class("quartz-seg-btn")
            if group is None:
                group = button
            else:
                button.set_group(group)
            button.connect("toggled", self._on_toggled)
            self.append(button)
            self._buttons.append((value, button))
        if self._buttons:
            self._buttons[0][1].set_active(True)
        self._sync()

    def _on_toggled(self, button: Gtk.ToggleButton) -> None:
        self._sync()
        if button.get_active() and self._on_changed is not None:
            self._on_changed(self.get_selected())

    def _sync(self) -> None:
        for _value, button in self._buttons:
            if button.get_active():
                button.add_css_class("quartz-seg-btn-selected")
            else:
                button.remove_css_class("quartz-seg-btn-selected")

    def get_selected(self):
        for value, button in self._buttons:
            if button.get_active():
                return value
        return self._buttons[0][0] if self._buttons else None

    def set_selected(self, value) -> None:
        for item_value, button in self._buttons:
            if item_value == value:
                button.set_active(True)
                return


class ChoiceCard(Gtk.ToggleButton):
    def __init__(
        self,
        value: str,
        title: str,
        body: str = "",
        icon_name: str | None = None,
        badge: str | None = None,
    ):
        super().__init__()
        self.value = value
        self.add_css_class("quartz-choice")
        content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        if icon_name:
            content.append(IconTile(icon_name, 36, 16))
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3, hexpand=True)
        title_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        title_label = Gtk.Label(label=title, xalign=0, hexpand=True)
        title_label.add_css_class("quartz-choice-title")
        title_row.append(title_label)
        if badge:
            badge_label = Gtk.Label(label=badge)
            badge_label.add_css_class("quartz-badge")
            badge_label.set_valign(Gtk.Align.CENTER)
            title_row.append(badge_label)
        text.append(title_row)
        if body:
            body_label = Gtk.Label(label=body, xalign=0, wrap=True)
            body_label.add_css_class("quartz-muted")
            text.append(body_label)
        content.append(text)
        check = Gtk.Image.new_from_icon_name("object-select-symbolic")
        check.add_css_class("quartz-choice-check")
        check.set_valign(Gtk.Align.CENTER)
        content.append(check)
        self.set_child(content)
        self.connect("toggled", self._on_toggled)

    def _on_toggled(self, button: Gtk.ToggleButton) -> None:
        if button.get_active():
            button.add_css_class("quartz-choice-selected")
        else:
            button.remove_css_class("quartz-choice-selected")


class ColorDot(Gtk.Box):
    def __init__(self, name: str, size: int = 18):
        super().__init__()
        self.add_css_class("quartz-dot")
        self.add_css_class(f"quartz-dot-{name}")
        self.set_size_request(size, size)
        self.set_halign(Gtk.Align.CENTER)
        self.set_valign(Gtk.Align.CENTER)


class AccentSwatch(Gtk.ToggleButton):
    def __init__(self, name: str):
        super().__init__()
        self.name = name
        self.add_css_class("quartz-swatch")
        self.set_tooltip_text(name.replace("-", " ").title())
        self.set_child(ColorDot(name, 18))
        self.connect("toggled", self._on_toggled)

    def _on_toggled(self, button: Gtk.ToggleButton) -> None:
        if button.get_active():
            button.add_css_class("quartz-swatch-selected")
        else:
            button.remove_css_class("quartz-swatch-selected")


class WallpaperSwatch(Gtk.ToggleButton):
    """Selectable thumbnail for the desktop wallpaper."""

    def __init__(self, name: str, title: str, subtitle: str):
        super().__init__()
        self.name = name
        self.add_css_class("quartz-wall-thumb")
        self.set_tooltip_text(subtitle)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        picture = Gtk.Picture()
        picture.set_filename(str(wallpaper_thumb_path(name)))
        picture.set_content_fit(Gtk.ContentFit.COVER)
        picture.set_can_shrink(True)
        picture.set_size_request(112, 58)
        box.append(picture)
        label = Gtk.Label(label=title, xalign=0)
        label.add_css_class("quartz-wall-name")
        box.append(label)
        self.label = label
        self.set_child(box)
        self.connect("toggled", self._on_toggled)

    def _on_toggled(self, button: Gtk.ToggleButton) -> None:
        if button.get_active():
            button.add_css_class("quartz-wall-thumb-selected")
            self.label.add_css_class("quartz-wall-name-selected")
        else:
            button.remove_css_class("quartz-wall-thumb-selected")
            self.label.remove_css_class("quartz-wall-name-selected")


class SwitchRow(Gtk.Box):
    def __init__(self, title: str, description: str = "", active: bool = False, on_changed=None):
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        self.add_css_class("quartz-switch-row")
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        title_label = Gtk.Label(label=title, xalign=0)
        title_label.add_css_class("quartz-switch-title")
        text.append(title_label)
        if description:
            desc = Gtk.Label(label=description, xalign=0, wrap=True)
            desc.add_css_class("quartz-muted")
            text.append(desc)
        self.append(text)
        self.switch = Gtk.Switch(active=active)
        self.switch.set_valign(Gtk.Align.CENTER)
        if on_changed is not None:
            self.switch.connect("state-set", lambda _sw, state: (on_changed(state), False)[1])
        self.append(self.switch)

    def get_active(self) -> bool:
        return self.switch.get_active()

    def set_active(self, active: bool) -> None:
        self.switch.set_active(active)


class GradientProgress(Gtk.Overlay):
    """Progress bar with a gradient fill and an opacity-only sheen."""

    def __init__(self, height: int = 14, shimmer: bool = True, thin: bool = False):
        super().__init__()
        self._fraction = 0.0
        self._target = 0.0
        self._timeout = 0
        self.set_hexpand(True)
        self.set_size_request(-1, height)
        self.bar = Gtk.ProgressBar()
        self.bar.add_css_class("quartz-progress")
        if thin or height <= 8:
            self.bar.add_css_class("quartz-progress-thin")
        self.bar.set_valign(Gtk.Align.CENTER)
        self.bar.set_show_text(False)
        self.set_child(self.bar)

    def set_fraction(self, value: float) -> None:
        self._target = max(0.0, min(1.0, value))
        if self._timeout == 0:
            self._timeout = GLib.timeout_add(50, self._tick)

    def stop(self) -> None:
        if self._timeout:
            GLib.source_remove(self._timeout)
            self._timeout = 0

    def _tick(self) -> bool:
        delta = self._target - self._fraction
        if abs(delta) < 0.004:
            self._fraction = self._target
            self.bar.set_fraction(self._fraction)
            self._timeout = 0
            return GLib.SOURCE_REMOVE
        self._fraction += delta * 0.25
        self.bar.set_fraction(self._fraction)
        return GLib.SOURCE_CONTINUE


class ProgressPanel(GlassCard):
    def __init__(self):
        super().__init__(spacing=12)
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.phase = Gtk.Label(label="Preparing...", xalign=0, hexpand=True)
        self.phase.add_css_class("quartz-progress-phase")
        self.percent = Gtk.Label(label="0%")
        self.percent.add_css_class("quartz-progress-percent")
        tabular(self.percent)
        header.append(self.phase)
        header.append(self.percent)
        self.append(header)

        self.bar = GradientProgress(14, shimmer=True)
        self.append(self.bar)

        meta = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.eta = Gtk.Label(label="Estimating...", xalign=0, hexpand=True)
        self.eta.add_css_class("quartz-muted")
        tabular(self.eta)
        self.counter = Gtk.Label(label="")
        self.counter.add_css_class("quartz-muted")
        tabular(self.counter)
        meta.append(self.eta)
        meta.append(self.counter)
        self.append(meta)

        self.dl_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.download = Gtk.Label(label="", xalign=0, wrap=True, hexpand=True)
        self.download.add_css_class("quartz-muted")
        self.dl_eta = Gtk.Label(label="")
        self.dl_eta.add_css_class("quartz-muted")
        tabular(self.dl_eta)
        self.dl_percent = Gtk.Label(label="")
        self.dl_percent.add_css_class("quartz-dl-percent")
        tabular(self.dl_percent)
        self.dl_row.append(self.download)
        self.dl_row.append(self.dl_eta)
        self.dl_row.append(self.dl_percent)
        self.dl_row.set_visible(False)
        self.append(self.dl_row)
        self.dl_bar = GradientProgress(6, shimmer=True)
        self.dl_bar.set_visible(False)
        self.append(self.dl_bar)

        self.auth_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.spinner = Gtk.Spinner()
        self.auth_label = Gtk.Label(label="Waiting for administrator authorization...", xalign=0)
        self.auth_label.add_css_class("quartz-muted")
        self.auth_row.append(self.spinner)
        self.auth_row.append(self.auth_label)
        self.auth_row.set_visible(False)
        self.append(self.auth_row)
        self._started = time.monotonic()

    def start(self) -> None:
        self._started = time.monotonic()

    def set_progress(self, fraction: float, phase: str | None = None, counter: str | None = None) -> None:
        fraction = max(0.0, min(1.0, fraction))
        self.bar.set_fraction(fraction)
        self.percent.set_text(f"{int(round(fraction * 100))}%")
        if phase:
            self.phase.set_text(phase)
        if counter is not None:
            self.counter.set_text(counter)
        elapsed = max(0.0, time.monotonic() - self._started)
        if fraction >= 1:
            self.eta.set_text("Complete")
        elif fraction > 0.05 and elapsed > 2:
            self.eta.set_text(format_eta(elapsed * (1 - fraction) / fraction))
        else:
            self.eta.set_text("Estimating...")

    def set_download(self, fraction: float, text: str, eta: str = "") -> None:
        self.dl_row.set_visible(True)
        self.dl_bar.set_visible(True)
        self.dl_bar.set_fraction(fraction)
        self.download.set_text(text)
        self.dl_percent.set_text(f"{int(round(fraction * 100))}%")
        self.dl_eta.set_text(eta)

    def set_auth_waiting(self, waiting: bool) -> None:
        self.auth_row.set_visible(waiting)
        if waiting:
            self.spinner.start()
        else:
            self.spinner.stop()

    def finish(self, ok: bool = True) -> None:
        self.phase.set_text("Installation complete" if ok else "Completed with warnings")
        self.percent.set_text("100%")
        self.eta.set_text("Complete")
        self.bar.set_fraction(1.0)
        self.dl_bar.set_fraction(1.0)
        self.set_auth_waiting(False)


class LogDrawer(Gtk.Box):
    def __init__(self):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self._warnings = 0
        self._open = False

        self.toggle = Gtk.Button()
        self.toggle.add_css_class("quartz-btn-ghost")
        self.toggle.connect("clicked", self._on_toggle)
        toggle_content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        toggle_content.append(Gtk.Image.new_from_icon_name("utilities-terminal-symbolic"))
        self.toggle_label = Gtk.Label(label="View installation log")
        toggle_content.append(self.toggle_label)
        self.warn_badge = Gtk.Label(label="0")
        self.warn_badge.add_css_class("quartz-log-badge")
        self.warn_badge.set_visible(False)
        toggle_content.append(self.warn_badge)
        self.chevron = Gtk.Image.new_from_icon_name("pan-down-symbolic")
        toggle_content.append(self.chevron)
        self.toggle.set_child(toggle_content)
        self.append(self.toggle)

        self.revealer = Gtk.Revealer()
        self.revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_DOWN)
        self.revealer.set_transition_duration(250)
        panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        panel.add_css_class("quartz-log")

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        title = Gtk.Label(label="INSTALLATION LOG", xalign=0, hexpand=True)
        title.add_css_class("quartz-log-title")
        header.append(title)
        self.status = Gtk.Label(label="")
        self.status.add_css_class("quartz-log-status")
        header.append(self.status)
        copy_btn = Gtk.Button(label="Copy")
        copy_btn.add_css_class("quartz-btn-ghost")
        copy_btn.connect("clicked", self._on_copy)
        header.append(copy_btn)
        save_btn = Gtk.Button(label="Save")
        save_btn.add_css_class("quartz-btn-ghost")
        save_btn.connect("clicked", self._on_save)
        header.append(save_btn)
        panel.append(header)

        self.scroll = Gtk.ScrolledWindow()
        self.scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.scroll.set_min_content_height(180)
        self.scroll.set_vexpand(True)
        self.view = Gtk.TextView()
        pin_widget_cursor(self.view, "text", fallback="xterm")
        self.view.set_editable(False)
        self.view.set_monospace(True)
        self.view.set_wrap_mode(Gtk.WrapMode.NONE)
        self.view.set_cursor_visible(False)
        self.buffer = self.view.get_buffer()
        self.tag_warn = self.buffer.create_tag("warn", foreground="#FBBF24")
        self.tag_error = self.buffer.create_tag("error", foreground="#F87171")
        self.tag_ok = self.buffer.create_tag("ok", foreground="#34D399")
        self.tag_muted = self.buffer.create_tag("muted", foreground="#94A3B8")
        self.scroll.set_child(self.view)
        panel.append(self.scroll)
        self.revealer.set_child(panel)
        self.append(self.revealer)

    def _on_toggle(self, _button) -> None:
        self.set_open(not self._open)

    def set_open(self, open_: bool) -> None:
        self._open = open_
        self.revealer.set_reveal_child(open_)
        self.toggle_label.set_text("Hide installation log" if open_ else "View installation log")
        self.chevron.set_from_icon_name("pan-up-symbolic" if open_ else "pan-down-symbolic")

    def is_open(self) -> bool:
        return self._open

    def append_log(self, text: str, level: str = "info") -> None:
        tag = {
            "warn": self.tag_warn,
            "error": self.tag_error,
            "ok": self.tag_ok,
            "muted": self.tag_muted,
        }.get(level)
        prefix = {"warn": "[warn] ", "error": "[error] ", "ok": "[ok] "}.get(level, "")
        end = self.buffer.get_end_iter()
        payload = prefix + text + "\n"
        if tag is not None:
            self.buffer.insert_with_tags(end, payload, tag)
        else:
            self.buffer.insert(end, payload)
        if self.buffer.get_line_count() > 2000:
            start = self.buffer.get_start_iter()
            cut = start.copy()
            cut.forward_lines(500)
            self.buffer.delete(start, cut)
        adjustment = self.scroll.get_vadjustment()
        if adjustment.get_value() + adjustment.get_page_size() >= adjustment.get_upper() - 30:
            GLib.idle_add(self._scroll_to_end)

    def _scroll_to_end(self) -> bool:
        adjustment = self.scroll.get_vadjustment()
        adjustment.set_value(max(0.0, adjustment.get_upper() - adjustment.get_page_size()))
        return GLib.SOURCE_REMOVE

    def clear(self) -> None:
        self.buffer.set_text("")
        self._warnings = 0
        self.warn_badge.set_visible(False)

    def bump_warning(self) -> None:
        self._warnings += 1
        self.warn_badge.set_text(str(self._warnings))
        self.warn_badge.set_visible(True)

    def plain_text(self) -> str:
        return self.buffer.get_text(self.buffer.get_start_iter(), self.buffer.get_end_iter(), False)

    def _on_copy(self, _button) -> None:
        try:
            display = Gdk.Display.get_default()
            if display is None:
                raise RuntimeError("no display")
            clipboard = display.get_clipboard()
            text = self.plain_text()
            if hasattr(clipboard, "set_text"):
                clipboard.set_text(text)
            else:
                clipboard.set(text)
            self.status.set_text("Copied")
        except Exception:
            self.status.set_text("Copy failed")

    def _on_save(self, _button) -> None:
        target = Path.home() / "quartz-installer.log"
        try:
            target.write_text(self.plain_text(), encoding="utf-8")
            self.status.set_text(f"Saved {target.name}")
        except OSError:
            self.status.set_text("Save failed")


class FeatureCarousel(GlassCard):
    def __init__(self, tips: list[tuple[str, str, str]]):
        super().__init__(spacing=10)
        self._tips = tips
        self._index = 0
        self._timeout = 0
        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.stack.set_transition_duration(450)
        for index, (icon, title, body) in enumerate(tips):
            page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            row.append(IconTile(icon, 36, 16))
            title_label = Gtk.Label(label=title, xalign=0, hexpand=True)
            title_label.add_css_class("quartz-tip-title")
            row.append(title_label)
            page.append(row)
            body_label = Gtk.Label(label=body, xalign=0, wrap=True)
            body_label.add_css_class("quartz-muted")
            page.append(body_label)
            self.stack.add_named(page, f"tip{index}")
        self.append(self.stack)

        dots = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        dots.set_halign(Gtk.Align.CENTER)
        self._dots: list[Gtk.Box] = []
        for index, _tip in enumerate(tips):
            dot = Gtk.Box()
            dot.set_size_request(8, 8)
            dot.set_valign(Gtk.Align.CENTER)
            dot.add_css_class("quartz-tip-dot")
            dot.set_tooltip_text(f"Show tip {index + 1}")
            click = Gtk.GestureClick()
            click.connect("pressed", self._on_dot_clicked, index)
            dot.add_controller(click)
            dots.append(dot)
            self._dots.append(dot)
        self.append(dots)
        self._update_dots()

    def _on_dot_clicked(self, _gesture, _n_press, _x, _y, index: int) -> None:
        self._show(index)

    def _show(self, index: int) -> None:
        self._index = index % len(self._tips)
        self.stack.set_visible_child_name(f"tip{self._index}")
        self._update_dots()

    def _update_dots(self) -> None:
        for index, dot in enumerate(self._dots):
            if index == self._index:
                dot.add_css_class("quartz-tip-dot-active")
                dot.set_size_request(18, 8)
            else:
                dot.remove_css_class("quartz-tip-dot-active")
                dot.set_size_request(8, 8)

    def start(self) -> None:
        if not animations_enabled() or self._timeout:
            return
        self._timeout = GLib.timeout_add_seconds(6, self._advance)

    def stop(self) -> None:
        if self._timeout:
            GLib.source_remove(self._timeout)
            self._timeout = 0

    def _advance(self) -> bool:
        self._index = (self._index + 1) % len(self._tips)
        self.stack.set_visible_child_name(f"tip{self._index}")
        self._update_dots()
        return GLib.SOURCE_CONTINUE


class CompletionBadge(Gtk.Box):
    def __init__(self):
        super().__init__()
        self.add_css_class("quartz-completion")
        self.set_halign(Gtk.Align.CENTER)
        self.set_valign(Gtk.Align.CENTER)
        self.set_size_request(84, 84)
        self.check = Gtk.Image.new_from_icon_name("object-select-symbolic")
        self.check.set_pixel_size(34)
        self.check.add_css_class("quartz-completion-check")
        self.check.set_halign(Gtk.Align.CENTER)
        self.check.set_valign(Gtk.Align.CENTER)
        self.check.set_hexpand(True)
        self.check.set_vexpand(True)
        self.append(self.check)

    def play(self) -> None:
        if animations_enabled():
            self.check.remove_css_class("quartz-completion-pop")
            self.check.add_css_class("quartz-completion-pop")


class ProfileCard(GlassCard):
    def __init__(self, profile: dict, on_group, on_sub):
        super().__init__(spacing=10)
        self.profile = profile
        self._expanded = False

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        header.append(IconTile(profile["icon"], 36, 16))
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        title = Gtk.Label(label=profile["title"], xalign=0)
        title.add_css_class("quartz-section-title")
        subtitle = Gtk.Label(label=profile["subtitle"], xalign=0, wrap=True)
        subtitle.add_css_class("quartz-muted")
        text.append(title)
        text.append(subtitle)
        header.append(text)

        self.group_cb = Gtk.CheckButton()
        self.group_cb.set_valign(Gtk.Align.CENTER)
        self.group_cb.set_tooltip_text("Select the entire profile")
        self.group_cb.connect("toggled", on_group, profile["id"])
        header.append(self.group_cb)

        self.expand_btn = Gtk.Button()
        self.expand_btn.add_css_class("quartz-icon-btn")
        self.expand_icon = Gtk.Image.new_from_icon_name("pan-down-symbolic")
        self.expand_btn.set_child(self.expand_icon)
        self.expand_btn.set_tooltip_text("Show sub-profiles")
        self.expand_btn.connect("clicked", self._toggle_expand)
        header.append(self.expand_btn)
        self.append(header)

        self.revealer = Gtk.Revealer()
        self.revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_DOWN)
        self.revealer.set_transition_duration(220)
        sub_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        sub_box.set_margin_top(4)
        self.sub_checks: list[tuple[str, list[str], Gtk.CheckButton]] = []
        for sub_name, sub_desc, pkgs in profile["subprofiles"]:
            row = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            cb = Gtk.CheckButton(label=sub_name)
            cb.set_margin_start(4)
            cb.connect("toggled", on_sub, profile["id"])
            row.append(cb)
            desc = Gtk.Label(label=sub_desc, xalign=0, wrap=True)
            desc.add_css_class("quartz-muted")
            desc.set_margin_start(28)
            row.append(desc)
            chips = Gtk.Label(label=", ".join(pkgs), xalign=0, wrap=True)
            chips.add_css_class("quartz-muted")
            chips.set_margin_start(28)
            row.append(chips)
            sub_box.append(row)
            self.sub_checks.append((sub_name, pkgs, cb))
        self.revealer.set_child(sub_box)
        self.append(self.revealer)

    def _toggle_expand(self, _button) -> None:
        self._expanded = not self._expanded
        self.revealer.set_reveal_child(self._expanded)
        self.expand_icon.set_from_icon_name("pan-up-symbolic" if self._expanded else "pan-down-symbolic")


# ---------------------------------------------------------------------------
# Holographic 3D widgets
# ---------------------------------------------------------------------------


def _hex_rgb(value: str) -> tuple[float, float, float]:
    value = value.lstrip("#")
    return tuple(int(value[index : index + 2], 16) / 255.0 for index in (0, 2, 4))


def _blend(
    left: tuple[float, float, float],
    right: tuple[float, float, float],
    amount: float,
) -> tuple[float, float, float]:
    amount = max(0.0, min(1.0, amount))
    return tuple(left[i] + (right[i] - left[i]) * amount for i in range(3))


class HoloScene(Gtk.DrawingArea):
    """A tiny interactive 3D renderer drawn with Cairo.

    The scene is a real perspective projection (not a static illustration):
    dragging rotates it with inertia, the wheel zooms, arrow keys nudge the
    view, and clicking triggers the panel action. It is deliberately
    dependency-free so the live ISO can show it before any package store is
    available.
    """

    def __init__(
        self,
        mode: str = "core",
        height: int = 240,
        accent: str = "#3B82F6",
        on_activate=None,
    ):
        super().__init__()
        self.mode = mode
        self._accent = _hex_rgb(accent)
        self._dark = True
        self._amoled = False
        self._on_activate = on_activate
        self._yaw = 0.55 if mode == "core" else -0.45
        self._pitch = -0.28
        self._zoom = 1.0
        self._velocity = [0.0, 0.0]
        self._dragging = False
        self._drag_offset = (0.0, 0.0)
        self._click_moved = False
        self._pulse = 0.0
        self._hovering = False
        self._tick_id = 0
        self._last_frame = 0.0
        self._time = 0.0
        self._disk_path = ""
        self._disk_parts = 0

        self.set_size_request(-1, height)
        self.set_hexpand(True)
        self.set_vexpand(False)
        self.add_css_class("quartz-holo-scene")
        self.set_draw_func(self._draw)
        self.set_focusable(True)
        self.set_tooltip_text(
            "Drag to rotate the model. Scroll to zoom. Press arrow keys to nudge the view."
        )
        try:
            self.set_cursor(load_fixed_cursor("grab", fallback="default"))
        except (TypeError, AttributeError):
            pass

        self._build_geometry()

        drag = Gtk.GestureDrag()
        drag.connect("drag-begin", self._on_drag_begin)
        drag.connect("drag-update", self._on_drag_update)
        drag.connect("drag-end", self._on_drag_end)
        self.add_controller(drag)

        click = Gtk.GestureClick()
        click.connect("released", self._on_click)
        self.add_controller(click)

        motion = Gtk.EventControllerMotion()
        motion.connect("enter", self._on_enter)
        motion.connect("leave", self._on_leave)
        self.add_controller(motion)

        scroll = Gtk.EventControllerScroll.new(Gtk.EventControllerScrollFlags.VERTICAL)
        scroll.connect("scroll", self._on_scroll)
        self.add_controller(scroll)

        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self._on_key)
        self.add_controller(keys)

        self.connect("map", self._on_map)
        self.connect("unmap", self._on_unmap)
        self.connect("destroy", self._on_destroy)

    # -- geometry ---------------------------------------------------------

    def _build_geometry(self) -> None:
        phi = (1.0 + math.sqrt(5.0)) / 2.0
        raw = [
            (-1, phi, 0),
            (1, phi, 0),
            (-1, -phi, 0),
            (1, -phi, 0),
            (0, -1, phi),
            (0, 1, phi),
            (0, -1, -phi),
            (0, 1, -phi),
            (phi, 0, -1),
            (phi, 0, 1),
            (-phi, 0, -1),
            (-phi, 0, 1),
        ]
        norm = math.sqrt(1.0 + phi * phi)
        self._vertices = [(x / norm, y / norm, z / norm) for x, y, z in raw]
        self._edges = []
        for left in range(len(self._vertices)):
            for right in range(left + 1, len(self._vertices)):
                ax, ay, az = self._vertices[left]
                bx, by, bz = self._vertices[right]
                distance = math.sqrt(
                    (ax - bx) ** 2 + (ay - by) ** 2 + (az - bz) ** 2
                )
                if distance < 0.72:
                    self._edges.append((left, right))
        self._faces = []
        edge_set = {tuple(sorted(edge)) for edge in self._edges}
        for a in range(len(self._vertices)):
            for b in range(a + 1, len(self._vertices)):
                for c in range(b + 1, len(self._vertices)):
                    if (
                        tuple(sorted((a, b))) in edge_set
                        and tuple(sorted((b, c))) in edge_set
                        and tuple(sorted((a, c))) in edge_set
                    ):
                        self._faces.append((a, b, c))

        rng = random.Random(20261213)
        self._particles = []
        for _ in range(52):
            # Even-ish distribution over a shell around the core.
            u = rng.uniform(-1.0, 1.0)
            theta = rng.uniform(0.0, math.tau)
            radius = rng.uniform(1.45, 2.15)
            ring = math.sqrt(max(0.0, 1.0 - u * u))
            self._particles.append(
                (
                    radius * ring * math.cos(theta),
                    radius * u,
                    radius * ring * math.sin(theta),
                    rng.uniform(0.0, math.tau),
                )
            )
        self._orbit = [
            (
                1.62 * math.cos(index * math.tau / 48),
                0.18 * math.sin(index * math.tau / 12),
                1.62 * math.sin(index * math.tau / 48),
            )
            for index in range(48)
        ]

    # -- interaction ------------------------------------------------------

    def set_accent(self, color: str) -> None:
        try:
            self._accent = _hex_rgb(color)
        except (ValueError, TypeError):
            return
        self.queue_draw()

    def set_scheme(self, dark: bool, amoled: bool = False) -> None:
        self._dark = bool(dark)
        self._amoled = bool(amoled)
        self.queue_draw()

    def set_disk(self, path: str, partitions: int = 0) -> None:
        self._disk_path = path
        self._disk_parts = partitions
        self.flash()

    def flash(self) -> None:
        self._pulse = 1.0
        self.queue_draw()

    def reset_view(self) -> None:
        self._yaw = 0.55 if self.mode == "core" else -0.45
        self._pitch = -0.28
        self._zoom = 1.0
        self._velocity = [0.0, 0.0]
        self.flash()

    def _on_drag_begin(self, _gesture, _x, _y) -> None:
        self._dragging = True
        self._drag_offset = (0.0, 0.0)
        self._click_moved = False
        self._velocity = [0.0, 0.0]
        self._ensure_ticking()
        try:
            self.set_cursor(load_fixed_cursor("grabbing", fallback="grab"))
        except (TypeError, AttributeError):
            pass

    def _on_drag_update(self, _gesture, offset_x, offset_y) -> None:
        delta_x = offset_x - self._drag_offset[0]
        delta_y = offset_y - self._drag_offset[1]
        self._drag_offset = (offset_x, offset_y)
        if abs(delta_x) + abs(delta_y) > 0.3:
            self._click_moved = True
        self._yaw += delta_x * 0.011
        self._pitch = max(-1.05, min(1.05, self._pitch + delta_y * 0.009))
        self._velocity = [delta_x * 0.011 * 0.72, delta_y * 0.009 * 0.72]
        self.queue_draw()

    def _on_drag_end(self, _gesture, _offset_x, _offset_y) -> None:
        self._dragging = False
        try:
            self.set_cursor(load_fixed_cursor("grab", fallback="default"))
        except (TypeError, AttributeError):
            pass

    def _on_click(self, _gesture, _n_press, _x, _y) -> None:
        if self._click_moved:
            self._click_moved = False
            return
        self.flash()
        if self._on_activate is not None:
            self._on_activate()

    def _on_enter(self, _controller, _x, _y) -> None:
        self._hovering = True
        if animations_enabled():
            self._ensure_ticking()
        self.queue_draw()

    def _on_leave(self, _controller) -> None:
        self._hovering = False
        self.queue_draw()

    def _on_scroll(self, _controller, _dx, dy) -> bool:
        self._zoom = max(0.62, min(1.85, self._zoom * (1.0 - dy * 0.07)))
        self.queue_draw()
        return True

    def _on_key(self, _controller, keyval, _keycode, _state) -> bool:
        step = 0.12
        if keyval == Gdk.KEY_Left:
            self._yaw -= step
        elif keyval == Gdk.KEY_Right:
            self._yaw += step
        elif keyval == Gdk.KEY_Up:
            self._pitch = max(-1.05, self._pitch - step)
        elif keyval == Gdk.KEY_Down:
            self._pitch = min(1.05, self._pitch + step)
        elif keyval in (Gdk.KEY_plus, Gdk.KEY_equal):
            self._zoom = min(1.85, self._zoom + 0.1)
        elif keyval == Gdk.KEY_minus:
            self._zoom = max(0.62, self._zoom - 0.1)
        elif keyval in (Gdk.KEY_Return, Gdk.KEY_space):
            self.flash()
            if self._on_activate is not None:
                self._on_activate()
            return True
        else:
            return False
        self.queue_draw()
        return True

    # -- animation --------------------------------------------------------

    def _ensure_ticking(self) -> None:
        if self._tick_id == 0 and animations_enabled():
            self._tick_id = self.add_tick_callback(self._on_tick)

    def _on_map(self, _widget) -> None:
        self._ensure_ticking()

    def _on_unmap(self, _widget) -> None:
        if self._tick_id:
            self.remove_tick_callback(self._tick_id)
            self._tick_id = 0

    def _on_destroy(self, _widget) -> None:
        self._on_unmap(self)

    def _on_tick(self, _widget, frame_clock):
        if not self.get_mapped() or not animations_enabled():
            self._tick_id = 0
            return GLib.SOURCE_REMOVE
        now = frame_clock.get_frame_time() / 1_000_000.0
        delta = min(0.05, now - self._last_frame) if self._last_frame else 1 / 60
        self._last_frame = now
        self._time += delta
        if not self._dragging:
            self._yaw += self._velocity[0] + (0.16 if self.mode != "device" else 0.10) * delta
            self._pitch += self._velocity[1]
            self._pitch = max(-1.05, min(1.05, self._pitch))
            self._velocity[0] *= 0.93
            self._velocity[1] *= 0.93
        self._pulse = max(0.0, self._pulse - delta * 1.7)
        self.queue_draw()
        return GLib.SOURCE_CONTINUE

    # -- projection and drawing ------------------------------------------

    def _rotate(self, x: float, y: float, z: float) -> tuple[float, float, float]:
        cos_y, sin_y = math.cos(self._yaw), math.sin(self._yaw)
        x, z = x * cos_y + z * sin_y, -x * sin_y + z * cos_y
        cos_p, sin_p = math.cos(self._pitch), math.sin(self._pitch)
        y, z = y * cos_p - z * sin_p, y * sin_p + z * cos_p
        return x, y, z

    def _project(
        self, x: float, y: float, z: float, width: float, height: float
    ) -> tuple[float, float, float]:
        x, y, z = self._rotate(x, y, z)
        camera = 3.05
        focal = min(width, height) * 1.18 * self._zoom
        denominator = max(0.35, camera + z)
        return (
            width / 2.0 + x * focal / denominator,
            height / 2.0 - y * focal / denominator,
            z,
        )

    def _draw(self, _area, cr, width: int, height: int) -> None:
        if width <= 0 or height <= 0:
            return
        red, green, blue = self._accent
        if self._amoled:
            base = (0, 0, 0)
        else:
            base = (9, 9, 11) if self._dark else (242, 244, 248)
        backdrop = cairo.RadialGradient(
            width * 0.5,
            height * 0.42,
            0,
            width * 0.5,
            height * 0.42,
            max(width, height) * 0.74,
        )
        backdrop.add_color_stop_rgba(
            0, red * 0.55 + base[0] / 255 * 0.45, green * 0.55 + base[1] / 255 * 0.45,
            blue * 0.55 + base[2] / 255 * 0.45, 0.55,
        )
        backdrop.add_color_stop_rgba(0.62, base[0] / 255, base[1] / 255, base[2] / 255, 0.94)
        backdrop.add_color_stop_rgba(1, base[0] / 255, base[1] / 255, base[2] / 255, 1.0)
        cr.set_source(backdrop)
        cr.paint()

        self._draw_floor(cr, width, height, red, green, blue)
        if self.mode == "disk":
            self._draw_disk(cr, width, height, red, green, blue)
        elif self.mode == "device":
            self._draw_device(cr, width, height, red, green, blue)
        else:
            self._draw_core(cr, width, height, red, green, blue)
        self._draw_particles(cr, width, height, red, green, blue)
        self._draw_orbit(cr, width, height, red, green, blue)
        self._draw_annotations(cr, width, height, red, green, blue)

        if self._pulse > 0.01:
            cr.set_line_width(1.4)
            cr.set_source_rgba(red, green, blue, self._pulse * 0.28)
            radius = (1.0 - self._pulse) * min(width, height) * 0.32
            cr.arc(width / 2, height / 2, max(1.0, radius), 0, math.tau)
            cr.stroke()

    def _draw_annotations(self, cr, width, height, red, green, blue) -> None:
        """Small data labels that explain what each 3D part represents.

        The models are not decorative: they mirror the setting being edited
        (isolation domains, the selected disk, or the desktop being themed),
        so each anchor names the thing the viewer is looking at.
        """
        labels: list[tuple[float, float, float, str]] = []
        if self.mode == "core":
            picks = [(0, "filesystem"), (3, "processes"), (8, "network"), (10, "audit")]
            for index, text in picks:
                x, y, z = self._vertices[index]
                labels.append((x * 1.02, y * 1.02, z * 1.02, text))
        elif self.mode == "disk":
            if self._disk_parts:
                labels.append((0.0, 0.96, 0.0, f"{self._disk_parts} partitions"))
            labels.extend(
                [
                    (1.30, 0.62, 0.10, "boot"),
                    (1.30, 0.26, 0.10, "root"),
                    (1.30, -0.14, 0.10, "home"),
                ]
            )
        else:
            labels.extend(
                [
                    (-0.60, -0.10, -0.09, "apps"),
                    (0.30, 0.27, -0.09, "shell"),
                    (-0.60, 0.28, -0.09, "settings"),
                ]
            )

        cr.select_font_face(
            "Adwaita Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD
        )
        cr.set_font_size(8.5)
        for x, y, z, text in labels:
            point = self._project(x, y, z, width, height)
            anchor_x = min(max(point[0], 34.0), width - 34.0)
            anchor_y = min(max(point[1] - 16.0, 14.0), height - 28.0)
            extents = cr.text_extents(text)
            pad_x, pad_y = 6.0, 3.0
            box_w = extents.width + pad_x * 2
            box_h = extents.height + pad_y * 2
            left = min(max(anchor_x - box_w / 2, 4.0), width - box_w - 4.0)
            top = anchor_y - box_h / 2
            cr.set_source_rgba(4.0 / 255, 6.0 / 255, 10.0 / 255, 0.72)
            self._rounded_rect(cr, left, top, box_w, box_h, 5.0)
            cr.fill()
            cr.set_line_width(0.8)
            cr.set_source_rgba(red, green, blue, 0.36)
            self._rounded_rect(cr, left, top, box_w, box_h, 5.0)
            cr.stroke()
            cr.set_source_rgba(
                min(1.0, red + 0.45), min(1.0, green + 0.45), min(1.0, blue + 0.45), 0.92
            )
            cr.move_to(left + pad_x, top + pad_y + extents.height - 1.0)
            cr.show_text(text)

    @staticmethod
    def _rounded_rect(cr, x: float, y: float, width: float, height: float, radius: float) -> None:
        radius = min(radius, width / 2, height / 2)
        cr.new_sub_path()
        cr.arc(x + width - radius, y + radius, radius, -math.pi / 2, 0)
        cr.arc(x + width - radius, y + height - radius, radius, 0, math.pi / 2)
        cr.arc(x + radius, y + height - radius, radius, math.pi / 2, math.pi)
        cr.arc(x + radius, y + radius, radius, math.pi, 3 * math.pi / 2)
        cr.close_path()

    def _draw_floor(self, cr, width, height, red, green, blue) -> None:
        cr.set_line_width(0.7)
        alpha = 0.10 if self._dark else 0.08
        for index in range(-4, 5):
            x = index * 0.55
            start = self._project(x, -1.55, -2.2, width, height)
            end = self._project(x, -1.55, 2.2, width, height)
            cr.set_source_rgba(red, green, blue, alpha * 0.55)
            cr.move_to(start[0], start[1])
            cr.line_to(end[0], end[1])
            cr.stroke()
        for index in range(-4, 5):
            z = index * 0.55
            start = self._project(-2.2, -1.55, z, width, height)
            end = self._project(2.2, -1.55, z, width, height)
            cr.set_source_rgba(red, green, blue, alpha * 0.55)
            cr.move_to(start[0], start[1])
            cr.line_to(end[0], end[1])
            cr.stroke()
        cr.set_line_width(1.1)
        cr.set_source_rgba(red, green, blue, alpha * 1.6)
        cr.arc(width / 2, height * 0.78, min(width, height) * 0.27, 0, math.tau)
        cr.stroke()

    def _draw_orbit(self, cr, width, height, red, green, blue) -> None:
        projected = [
            self._project(x, y, z, width, height) for x, y, z in self._orbit
        ]
        cr.set_line_width(1.0)
        for index, point in enumerate(projected):
            after = projected[(index + 1) % len(projected)]
            depth = max(0.0, min(1.0, (1.7 - point[2]) / 3.4))
            cr.set_source_rgba(red, green, blue, 0.10 + depth * 0.36)
            cr.move_to(point[0], point[1])
            cr.line_to(after[0], after[1])
            cr.stroke()
        for point in projected:
            depth = max(0.0, min(1.0, (1.7 - point[2]) / 3.4))
            cr.set_source_rgba(
                min(1.0, red + 0.25), min(1.0, green + 0.25), min(1.0, blue + 0.25),
                0.18 + depth * 0.65,
            )
            cr.arc(point[0], point[1], 1.1 + depth * 1.2, 0, math.tau)
            cr.fill()

    def _draw_particles(self, cr, width, height, red, green, blue) -> None:
        for x, y, z, phase in self._particles:
            point = self._project(x, y, z, width, height)
            if not (0 <= point[0] <= width and 0 <= point[1] <= height):
                continue
            depth = max(0.0, min(1.0, (2.2 - point[2]) / 4.4))
            twinkle = 0.65 + 0.35 * math.sin(self._time * 1.8 + phase)
            cr.set_source_rgba(
                min(1.0, red + 0.35), min(1.0, green + 0.35), min(1.0, blue + 0.35),
                (0.10 + depth * 0.55) * twinkle,
            )
            cr.arc(point[0], point[1], 0.7 + depth * 1.3, 0, math.tau)
            cr.fill()

    def _draw_core(self, cr, width, height, red, green, blue) -> None:
        projected = [
            self._project(x, y, z, width, height) for x, y, z in self._vertices
        ]
        faces = []
        for face in self._faces:
            depth = sum(projected[index][2] for index in face) / 3.0
            faces.append((depth, face))
        faces.sort(key=lambda item: item[0], reverse=True)
        for depth, face in faces:
            near = max(0.0, min(1.0, (1.35 - depth) / 2.7))
            cr.set_source_rgba(red, green, blue, 0.025 + near * 0.10)
            cr.move_to(projected[face[0]][0], projected[face[0]][1])
            for index in face[1:]:
                cr.line_to(projected[index][0], projected[index][1])
            cr.close_path()
            cr.fill()

        edges = []
        for left, right in self._edges:
            depth = (projected[left][2] + projected[right][2]) / 2.0
            edges.append((depth, left, right))
        edges.sort(key=lambda item: item[0], reverse=True)
        for depth, left, right in edges:
            near = max(0.0, min(1.0, (1.35 - depth) / 2.7))
            cr.set_line_width(0.55 + near * 1.55)
            cr.set_source_rgba(
                min(1.0, red + 0.18), min(1.0, green + 0.18), min(1.0, blue + 0.18),
                0.08 + near * 0.62,
            )
            cr.move_to(projected[left][0], projected[left][1])
            cr.line_to(projected[right][0], projected[right][1])
            cr.stroke()

        for index, point in enumerate(projected):
            depth = max(0.0, min(1.0, (1.35 - point[2]) / 2.7))
            glow = cairo.RadialGradient(
                point[0], point[1], 0, point[0], point[1], 9.0 + depth * 13.0
            )
            glow.add_color_stop_rgba(0, red, green, blue, 0.45 + depth * 0.35)
            glow.add_color_stop_rgba(1, red, green, blue, 0.0)
            cr.set_source(glow)
            cr.arc(point[0], point[1], 9.0 + depth * 13.0, 0, math.tau)
            cr.fill()
            cr.set_source_rgba(
                min(1.0, red + 0.45), min(1.0, green + 0.45), min(1.0, blue + 0.45),
                0.55 + depth * 0.45,
            )
            cr.arc(point[0], point[1], 1.8 + depth * 2.4, 0, math.tau)
            cr.fill()

        center = self._project(0, 0, 0, width, height)
        glow = cairo.RadialGradient(
            center[0], center[1], 0, center[0], center[1], 54
        )
        glow.add_color_stop_rgba(0, min(1.0, red + 0.3), min(1.0, green + 0.3), min(1.0, blue + 0.3), 0.24)
        glow.add_color_stop_rgba(1, red, green, blue, 0.0)
        cr.set_source(glow)
        cr.arc(center[0], center[1], 54, 0, math.tau)
        cr.fill()

    def _draw_disk(self, cr, width, height, red, green, blue) -> None:
        layers = [-0.52, -0.12, 0.28, 0.62]
        for layer in layers:
            circle = [
                self._project(
                    1.24 * math.cos(index * math.tau / 56),
                    layer,
                    1.24 * math.sin(index * math.tau / 56),
                    width,
                    height,
                )
                for index in range(56)
            ]
            near = max(0.0, min(1.0, (0.8 - layer) / 1.6))
            cr.set_source_rgba(red, green, blue, 0.035 + near * 0.055)
            cr.move_to(circle[0][0], circle[0][1])
            for point in circle[1:]:
                cr.line_to(point[0], point[1])
            cr.close_path()
            cr.fill()
            cr.set_line_width(0.8 + near * 0.8)
            cr.set_source_rgba(red, green, blue, 0.18 + near * 0.42)
            cr.move_to(circle[0][0], circle[0][1])
            for point in circle[1:]:
                cr.line_to(point[0], point[1])
            cr.close_path()
            cr.stroke()
            for spoke in range(12):
                angle = spoke * math.tau / 12
                inner = self._project(
                    0.34 * math.cos(angle), layer, 0.34 * math.sin(angle), width, height
                )
                outer = self._project(
                    1.2 * math.cos(angle), layer, 1.2 * math.sin(angle), width, height
                )
                cr.set_source_rgba(red, green, blue, 0.07 + near * 0.16)
                cr.set_line_width(0.6)
                cr.move_to(inner[0], inner[1])
                cr.line_to(outer[0], outer[1])
                cr.stroke()

        top = self._project(0, 0.62, 0, width, height)
        bottom = self._project(0, -0.52, 0, width, height)
        cr.set_source_rgba(red, green, blue, 0.5)
        cr.set_line_width(1.3)
        cr.move_to(top[0], top[1])
        cr.line_to(bottom[0], bottom[1])
        cr.stroke()
        for endpoint in (top, bottom):
            cr.arc(endpoint[0], endpoint[1], 3.0, 0, math.tau)
            cr.fill()

        arm_start = self._project(1.68, 0.04, 0.18, width, height)
        arm_mid = self._project(1.15, 0.24, 0.08, width, height)
        arm_end = self._project(0.74, 0.30, 0.0, width, height)
        cr.set_line_width(2.4)
        cr.set_source_rgba(red, green, blue, 0.62)
        cr.move_to(arm_start[0], arm_start[1])
        cr.line_to(arm_mid[0], arm_mid[1])
        cr.line_to(arm_end[0], arm_end[1])
        cr.stroke()
        cr.arc(arm_end[0], arm_end[1], 4.2, 0, math.tau)
        cr.set_source_rgba(min(1.0, red + 0.3), min(1.0, green + 0.3), min(1.0, blue + 0.3), 0.9)
        cr.fill()

    def _draw_device(self, cr, width, height, red, green, blue) -> None:
        def quad(points, fill_alpha, line_alpha):
            projected_points = [
                self._project(x, y, z, width, height) for x, y, z in points
            ]
            cr.set_source_rgba(red, green, blue, fill_alpha)
            cr.move_to(projected_points[0][0], projected_points[0][1])
            for point in projected_points[1:]:
                cr.line_to(point[0], point[1])
            cr.close_path()
            cr.fill()
            cr.set_line_width(1.2)
            cr.set_source_rgba(red, green, blue, line_alpha)
            cr.move_to(projected_points[0][0], projected_points[0][1])
            for point in projected_points[1:]:
                cr.line_to(point[0], point[1])
            cr.close_path()
            cr.stroke()
            return projected_points

        quad(
            [(-0.98, -0.62, 0.06), (0.98, -0.62, 0.06),
             (0.98, 0.62, 0.06), (-0.98, 0.62, 0.06)],
            0.06, 0.45,
        )
        screen = quad(
            [(-0.84, -0.49, -0.03), (0.84, -0.49, -0.03),
             (0.84, 0.49, -0.03), (-0.84, 0.49, -0.03)],
            0.28, 0.55,
        )
        # A simple 3D UI inside the screen: sidebar, heading and two cards.
        quad(
            [(-0.74, -0.39, -0.06), (-0.47, -0.39, -0.06),
             (-0.47, 0.39, -0.06), (-0.74, 0.39, -0.06)],
            0.10, 0.22,
        )
        quad(
            [(-0.38, 0.24, -0.07), (0.30, 0.24, -0.07),
             (0.30, 0.32, -0.07), (-0.38, 0.32, -0.07)],
            0.22, 0.30,
        )
        for row, (left, top) in enumerate(((-0.38, -0.06), (-0.02, -0.06))):
            quad(
                [(left, top, -0.08), (left + 0.28, top, -0.08),
                 (left + 0.28, top + 0.16, -0.08), (left, top + 0.16, -0.08)],
                0.10 + row * 0.03, 0.30,
            )
        # Floating pointer/glow over the first card.
        pointer = self._project(-0.23, 0.04, -0.12, width, height)
        glow = cairo.RadialGradient(
            pointer[0], pointer[1], 0, pointer[0], pointer[1], 24
        )
        glow.add_color_stop_rgba(0, red, green, blue, 0.65)
        glow.add_color_stop_rgba(1, red, green, blue, 0.0)
        cr.set_source(glow)
        cr.arc(pointer[0], pointer[1], 24, 0, math.tau)
        cr.fill()
        cr.set_source_rgba(min(1.0, red + 0.4), min(1.0, green + 0.4), min(1.0, blue + 0.4), 0.9)
        cr.arc(screen[0][0] + 8, screen[0][1] + 8, 2.4, 0, math.tau)
        cr.fill()


class HoloPanel(Gtk.Box):
    """A framed 3D scene with a small heads-up display."""

    def __init__(
        self,
        mode: str,
        badge: str,
        height: int = 230,
        caption: str = "",
        subcaption: str = "",
        accent: str = "#3B82F6",
        on_activate=None,
    ):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add_css_class("quartz-holo-panel")
        self._on_activate = on_activate
        self.scene = HoloScene(mode, height, accent, on_activate)
        self.overlay = Gtk.Overlay()
        self.overlay.set_child(self.scene)
        self.overlay.set_hexpand(True)
        self.overlay.set_vexpand(False)

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        top.set_margin_top(10)
        top.set_margin_start(10)
        top.set_margin_end(10)
        top.set_valign(Gtk.Align.START)
        top.set_hexpand(True)
        self.badge = Gtk.Label(label=badge.upper())
        self.badge.add_css_class("quartz-holo-badge")
        top.append(self.badge)
        live = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
        live.set_valign(Gtk.Align.CENTER)
        dot = Gtk.Box()
        dot.add_css_class("quartz-live-dot")
        dot.set_size_request(6, 6)
        live.append(dot)
        live_label = Gtk.Label(label="LIVE")
        live_label.add_css_class("quartz-holo-live")
        live.append(live_label)
        top.append(live)
        top.append(Gtk.Box(hexpand=True))
        reset = Gtk.Button()
        reset.add_css_class("quartz-holo-reset")
        reset.set_tooltip_text("Reset the 3D view")
        reset.set_child(Gtk.Image.new_from_icon_name("view-refresh-symbolic"))
        reset.connect("clicked", lambda _button: self.scene.reset_view())
        top.append(reset)
        self.overlay.add_overlay(top)

        bottom = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        bottom.set_margin_bottom(10)
        bottom.set_margin_start(12)
        bottom.set_margin_end(12)
        bottom.set_halign(Gtk.Align.FILL)
        bottom.set_valign(Gtk.Align.END)
        bottom_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.caption = Gtk.Label(label=caption, xalign=0, hexpand=True)
        self.caption.add_css_class("quartz-holo-caption")
        self.caption.set_ellipsize(Pango.EllipsizeMode.END)
        self.caption.set_max_width_chars(38)
        self.subcaption = Gtk.Label(label=subcaption, xalign=0)
        self.subcaption.add_css_class("quartz-holo-sub")
        self.subcaption.set_visible(bool(subcaption))
        self.subcaption.set_ellipsize(Pango.EllipsizeMode.END)
        hint = Gtk.Label(label="Drag · scroll")
        hint.add_css_class("quartz-holo-hint")
        hint.set_valign(Gtk.Align.END)
        bottom_row.append(self.caption)
        bottom_row.append(hint)
        bottom.append(bottom_row)
        bottom.append(self.subcaption)
        self.overlay.add_overlay(bottom)

        self.append(self.overlay)

    def set_caption(self, text: str, sub: str = "") -> None:
        self.caption.set_text(text)
        self.subcaption.set_text(sub)
        self.subcaption.set_visible(bool(sub))

    def set_accent(self, color: str) -> None:
        self.scene.set_accent(color)

    def set_scheme(self, dark: bool, amoled: bool = False) -> None:
        self.scene.set_scheme(dark, amoled)

    def flash(self) -> None:
        self.scene.flash()


class DriveMap(Gtk.Box):
    """A functional 2D map of the selected disk's partitions.

    Partitions are drawn to scale, so the installer shows exactly what will be
    erased instead of an abstract illustration.
    """

    COLORS = {
        "ntfs": (249, 115, 22),
        "vfat": (16, 185, 129),
        "fat32": (16, 185, 129),
        "btrfs": (59, 130, 246),
        "ext4": (139, 92, 246),
        "xfs": (20, 184, 166),
        "swap": (239, 68, 68),
        "crypto_luks": (234, 179, 8),
    }

    def __init__(self, height: int = 148, accent: str = "#3B82F6"):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.add_css_class("quartz-drive-map")
        self._accent = _hex_rgb(accent)
        self._disk: DiskInfo | None = None
        self._height = height
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        badge = Gtk.Label(label="TARGET DRIVE")
        badge.add_css_class("quartz-holo-badge")
        header.append(badge)
        header.append(Gtk.Box(hexpand=True))
        self.meta = Gtk.Label(label="No drive selected")
        self.meta.add_css_class("quartz-drive-map-meta")
        header.append(self.meta)
        self.append(header)

        self.area = Gtk.DrawingArea()
        self.area.set_size_request(-1, height)
        self.area.set_hexpand(True)
        self.area.set_draw_func(self._draw)
        self.append(self.area)

        self.caption = Gtk.Label(label="Select a drive on the left to see its partition map.", xalign=0, wrap=True)
        self.caption.add_css_class("quartz-holo-caption")
        self.append(self.caption)

    def set_disk(self, disk: DiskInfo | None) -> None:
        self._disk = disk
        if disk is None:
            self.meta.set_text("No drive selected")
            self.caption.set_text("Select a drive on the left to see its partition map.")
        else:
            self.meta.set_text(f"{disk.path} · {human_bytes(disk.size)}")
            if disk.partition_layout:
                self.caption.set_text(
                    f"{len(disk.partition_layout)} existing partition(s). Installing will erase this drive."
                )
            else:
                self.caption.set_text("Empty drive. Installing will create the EFI and root partitions.")
        self.area.queue_draw()

    def _draw(self, _area, cr, width: int, height: int) -> None:
        if width <= 0 or height <= 0:
            return
        red, green, blue = self._accent
        cr.select_font_face("Adwaita Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
        if self._disk is None:
            cr.set_font_size(13)
            cr.set_source_rgba(0.63, 0.63, 0.67, 0.9)
            text = "No installable drive selected"
            extents = cr.text_extents(text)
            cr.move_to((width - extents.width) / 2, height / 2)
            cr.show_text(text)
            return

        disk = self._disk
        pad = 8.0
        bar_x = pad
        bar_w = max(1.0, width - pad * 2)
        bar_h = 30.0
        bar_y = height / 2 - bar_h / 2 + 4
        layout = [item for item in disk.partition_layout if item[1] > 0]
        total = disk.size or sum(item[1] for item in layout) or 1

        if not layout:
            self._rounded(cr, bar_x, bar_y, bar_w, bar_h, 7)
            cr.set_source_rgba(red, green, blue, 0.14)
            cr.fill()
            cr.set_source_rgba(red, green, blue, 0.45)
            cr.set_line_width(1.0)
            self._rounded(cr, bar_x, bar_y, bar_w, bar_h, 7)
            cr.stroke()
            cr.set_font_size(10)
            cr.set_source_rgba(0.78, 0.78, 0.82, 0.95)
            text = "Empty · ready for Quartz"
            extents = cr.text_extents(text)
            cr.move_to(bar_x + (bar_w - extents.width) / 2, bar_y + bar_h / 2 + 3.5)
            cr.show_text(text)
            self._draw_footer(cr, width, bar_y + bar_h + 18, f"{human_bytes(total)} · no partitions")
            return

        gap = 2.0
        usable = bar_w - gap * max(0, len(layout) - 1)
        x = bar_x
        labels = []
        for index, (name, size, fstype) in enumerate(layout):
            segment = max(3.0, usable * size / total)
            color = self.COLORS.get(fstype, self._accent)
            self._rounded(cr, x, bar_y, segment, bar_h, 5)
            cr.set_source_rgba(color[0] / 255, color[1] / 255, color[2] / 255, 0.72)
            cr.fill()
            cr.set_source_rgba(1, 1, 1, 0.18)
            cr.set_line_width(0.8)
            self._rounded(cr, x, bar_y, segment, bar_h, 5)
            cr.stroke()
            if segment >= 58:
                labels.append((x, segment, name.replace("/dev/", ""), human_bytes(size), fstype))
            x += segment + gap

        for x, segment, name, size, fstype in labels:
            center = x + segment / 2
            cr.set_font_size(9.5)
            cr.set_source_rgba(0.96, 0.96, 0.98, 0.96)
            extents = cr.text_extents(name)
            if extents.width < segment - 6:
                cr.move_to(center - extents.width / 2, bar_y + 12)
                cr.show_text(name)
                cr.set_font_size(8.5)
                cr.set_source_rgba(0.72, 0.72, 0.76, 0.95)
                meta = f"{size} · {fstype}" if fstype != "unformatted" else size
                extents = cr.text_extents(meta)
                if extents.width < segment - 6:
                    cr.move_to(center - extents.width / 2, bar_y + 24)
                    cr.show_text(meta)

        self._draw_footer(
            cr,
            width,
            bar_y + bar_h + 18,
            f"{human_bytes(total)} · {len(layout)} partition(s)",
        )

    def _draw_footer(self, cr, width: int, y: float, text: str) -> None:
        cr.set_font_size(9.5)
        cr.set_source_rgba(0.63, 0.63, 0.67, 0.95)
        extents = cr.text_extents(text)
        cr.move_to(max(8.0, (width - extents.width) / 2), min(y, 9999))
        cr.show_text(text)

    @staticmethod
    def _rounded(cr, x: float, y: float, width: float, height: float, radius: float) -> None:
        radius = min(radius, width / 2, height / 2)
        cr.new_sub_path()
        cr.arc(x + width - radius, y + radius, radius, -math.pi / 2, 0)
        cr.arc(x + width - radius, y + height - radius, radius, 0, math.pi / 2)
        cr.arc(x + radius, y + height - radius, radius, math.pi / 2, math.pi)
        cr.arc(x + radius, y + radius, radius, math.pi, 3 * math.pi / 2)
        cr.close_path()


class QuickTile(Gtk.Button):
    """A large, friendly shortcut used on the welcome page."""

    def __init__(self, icon: str, title: str, body: str, on_click=None):
        super().__init__()
        self.add_css_class("quartz-quick-tile")
        self.set_hexpand(True)
        content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        content.append(IconTile(icon, 32, 15))
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1, hexpand=True)
        title_label = Gtk.Label(label=title, xalign=0)
        title_label.add_css_class("quartz-quick-title")
        body_label = Gtk.Label(label=body, xalign=0, wrap=True)
        body_label.add_css_class("quartz-quick-body")
        text.append(title_label)
        text.append(body_label)
        content.append(text)
        arrow = Gtk.Image.new_from_icon_name("go-next-symbolic")
        arrow.set_valign(Gtk.Align.CENTER)
        content.append(arrow)
        self.set_child(content)
        if on_click is not None:
            self.connect("clicked", lambda _button: on_click())

    def set_selected(self, selected: bool) -> None:
        if selected:
            self.add_css_class("quartz-card-selected")
        else:
            self.remove_css_class("quartz-card-selected")


class ContextChip(Gtk.Button):
    def __init__(self, icon: str, text: str, on_click=None):
        super().__init__()
        self.add_css_class("quartz-rail-chip")
        self.set_tooltip_text("Open this setting")
        self.icon = Gtk.Image.new_from_icon_name(icon)
        self.icon.set_pixel_size(12)
        self.label = Gtk.Label(label=text)
        content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
        content.append(self.icon)
        content.append(self.label)
        self.set_child(content)
        if on_click is not None:
            self.connect("clicked", lambda _button: on_click())

    def set_value(self, text: str, icon: str | None = None, tone: str | None = None) -> None:
        self.label.set_text(text)
        if icon:
            self.icon.set_from_icon_name(icon)
        for css in ("quartz-rail-chip-accent", "quartz-rail-chip-warn"):
            self.remove_css_class(css)
        if tone:
            self.add_css_class(f"quartz-rail-chip-{tone}")


class ContextRail(Gtk.Box):
    """Always-visible summary where every chip jumps to the matching page."""

    def __init__(self, on_jump, on_help, on_toggle_theme=None):
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=7)
        self.add_css_class("quartz-topbar")
        note = Gtk.Label(label="SUMMARY")
        note.add_css_class("quartz-rail-note")
        note.set_valign(Gtk.Align.CENTER)
        self.append(note)

        self.chips: dict[str, ContextChip] = {}
        definitions = [
            ("source", "quartz-disk-symbolic", "Offline", lambda: on_jump("profiles")),
            ("drive", "drive-harddisk-symbolic", "No drive", lambda: on_jump("storage")),
            ("account", "avatar-default-symbolic", "No account", lambda: on_jump("account")),
            ("look", "preferences-desktop-symbolic", "Dark · Blue", lambda: on_jump("appearance")),
            ("tier", "security-high-symbolic", "Standard", lambda: on_jump("security")),
            ("apps", "system-software-install-symbolic", "Apps: included", lambda: on_jump("profiles")),
        ]
        for key, icon, text, callback in definitions:
            chip = ContextChip(icon, text, callback)
            self.chips[key] = chip
            self.append(chip)

        self.append(Gtk.Box(hexpand=True))
        self.theme_icon = Gtk.Image.new_from_icon_name("quartz-theme-light-symbolic")
        self.theme_icon.set_pixel_size(15)
        self.theme_btn = Gtk.Button()
        self.theme_btn.set_child(self.theme_icon)
        self.theme_btn.add_css_class("quartz-help-btn")
        self.theme_btn.set_tooltip_text("Switch to light mode")
        if on_toggle_theme is not None:
            self.theme_btn.connect("clicked", lambda _button: on_toggle_theme())
        self.append(self.theme_btn)
        self.help_btn = Gtk.Button(label="? Tips")
        self.help_btn.add_css_class("quartz-help-btn")
        self.help_btn.set_tooltip_text("Show keyboard shortcuts and a quick tour (F1)")
        self.help_btn.connect("clicked", lambda _button: on_help())
        self.append(self.help_btn)

    def update(
        self,
        source: str,
        drive: str,
        account: str,
        look: str,
        tier: str,
        apps: str,
        drive_ready: bool = True,
        source_online: bool = False,
    ) -> None:
        self.chips["source"].set_value(
            source,
            "network-wireless-symbolic" if source_online else "quartz-disk-symbolic",
            "accent" if source_online else None,
        )
        self.chips["drive"].set_value(
            drive, "drive-harddisk-symbolic", None if drive_ready else "warn"
        )
        self.chips["account"].set_value(account, "avatar-default-symbolic")
        self.chips["look"].set_value(look, "preferences-desktop-symbolic")
        self.chips["tier"].set_value(tier, "security-high-symbolic")
        self.chips["apps"].set_value(apps, "system-software-install-symbolic")


# ---------------------------------------------------------------------------
# Wizard window
# ---------------------------------------------------------------------------


class InstallerWindow(Gtk.ApplicationWindow):
    def __init__(self, app: Gtk.Application):
        super().__init__(application=app, title="Quartz Installer")
        mon_w, mon_h = self._monitor_geometry()
        self._layout_mode = self._compute_layout_mode(mon_w, mon_h)
        self._compact_layout = self._layout_mode != "wide"
        self.set_default_size(min(1280, max(640, mon_w)), min(800, max(480, mon_h)))
        self.set_deletable(False)
        self.fullscreen()
        pin_widget_cursor(self, "default")
        self._layout_grids: list[tuple[Gtk.Grid, Gtk.Widget, Gtk.Widget]] = []
        self._watched_monitor = None
        self._watched_monitor_handler = 0
        self._allow_close = False
        self._syncing_checks = False
        self.installing = False
        self.install_done = False
        self.visited = {0}
        self._current_step = 0
        self._current_page = "welcome"
        self._editing_from_review = False
        self.scheme_selected = "amoled"
        self.installer_light = False
        self.accent_selected = "blue"
        self.wallpaper_selected = "aurora"
        self.media_root = os.environ.get("QUARTZ_MEDIA", "/run/media")
        self._apply_unattended_profile()
        self.tier_selected = "standard"
        # Offline by default: install only what the medium already provides.
        self.online_install = False
        self.desktop_env_selected = "gnome"
        self.desktop_sidepane_open = False
        self.desktop_choice_cards: dict[str, ChoiceCard] = {}
        self.sub_checks: list[tuple[str, str, list[str], Gtk.CheckButton, Gtk.CheckButton]] = []
        self.group_map: dict[str, tuple[Gtk.CheckButton, list[Gtk.CheckButton]]] = {}
        self.review_values: dict[str, Gtk.Label] = {}
        self.connect("close-request", self._on_close_request)
        self._build_ui()
        self._select_step(0, "welcome")
        self._apply_layout_mode()
        self._watch_monitor_geometry()
        pin_tree_cursors(self)
        self._validate_inputs()

        # Lock the session down until the installer is completed or exited.
        self._lockdown = SessionLockdown()
        self._lockdown.start()
        self._inhibit = app.inhibit(
            self,
            Gtk.ApplicationInhibitFlags.LOGOUT
            | Gtk.ApplicationInhibitFlags.SWITCH
            | Gtk.ApplicationInhibitFlags.SUSPEND
            | Gtk.ApplicationInhibitFlags.IDLE,
            "Quartz installer is running",
        )

    # -- construction -----------------------------------------------------

    def _apply_unattended_profile(self) -> None:
        """Preselect a safe unattended profile when explicitly requested.

        VMware/VirtualBox unattended features often provide answer files and
        kernel arguments. We honour ``quartz.auto=1`` only when the ISO also
        contains an enabled profile. Disk erase remains blocked unless the
        profile's destructive_confirmation value is false (it is true by
        design in the shipped template).
        """
        try:
            cmdline = Path("/proc/cmdline").read_text(encoding="utf-8", errors="replace")
        except OSError:
            cmdline = ""
        if "quartz.auto=1" not in cmdline:
            return
        candidates = (
            Path(self.media_root, "setup", "unattended-profile.json"),
            Path("/run", "quartz-unattended.json"),
        )
        profile = None
        for path in candidates:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                profile = data
                break
        if not profile or profile.get("enabled") is not True:
            return
        self.scheme_selected = (
            "amoled" if profile.get("scheme") == "amoled"
            else "light" if profile.get("scheme") == "default"
            else "dark"
        )
        accent = str(profile.get("accent", "blue"))
        if accent in dict(ACCENTS):
            self.accent_selected = accent
        wallpaper = str(profile.get("wallpaper", "midnight"))
        if wallpaper in dict((name, title) for name, title, _sub in WALLPAPERS):
            self.wallpaper_selected = wallpaper
        tier = str(profile.get("tier", "standard"))
        if tier in ("standard", "strict", "degraded"):
            self.tier_selected = tier
        self.online_install = False

    def _monitor_geometry(self) -> tuple[int, int]:
        display = Gdk.Display.get_default()
        if display is None:
            return (1280, 800)
        monitors = display.get_monitors()
        if monitors.get_n_items() == 0:
            return (1280, 800)
        monitor = monitors.get_item(0)
        geom = monitor.get_geometry()
        width = int(getattr(geom, "width", 1280) or 1280)
        height = int(getattr(geom, "height", 800) or 800)
        return (width, height)

    @staticmethod
    def _compute_layout_mode(width: int, height: int) -> str:
        if width < 960 or height < 640:
            return "tiny"
        if width < 1500 or height < 860:
            return "compact"
        return "wide"

    def _clamped_dialog_size(self, desired_w: int, desired_h: int) -> tuple[int, int]:
        mon_w, mon_h = self._monitor_geometry()
        return (
            max(320, min(desired_w, mon_w - 40)),
            max(240, min(desired_h, mon_h - 40)),
        )

    def _detect_compact_layout(self) -> bool:
        mon_w, mon_h = self._monitor_geometry()
        return self._compute_layout_mode(mon_w, mon_h) != "wide"

    def _apply_layout_mode(self) -> None:
        mon_w, mon_h = self._monitor_geometry()
        mode = self._compute_layout_mode(mon_w, mon_h)
        self._layout_mode = mode
        self._compact_layout = mode != "wide"
        for cls in ("quartz-compact", "quartz-tiny"):
            self.remove_css_class(cls)
        if mode == "compact":
            self.add_css_class("quartz-compact")
        elif mode == "tiny":
            self.add_css_class("quartz-compact")
            self.add_css_class("quartz-tiny")
        if hasattr(self, "shell"):
            margin = 4 if mode == "tiny" else (8 if mode == "compact" else 16)
            for side in ("top", "bottom", "start", "end"):
                getattr(self.shell, f"set_margin_{side}")(margin)
        if hasattr(self, "left_pane"):
            pane_w = 164 if mode == "tiny" else (204 if mode == "compact" else 252)
            self.left_pane.set_size_request(pane_w, -1)
        for grid, first, second in getattr(self, "_layout_grids", []):
            grid.set_column_homogeneous(not self._compact_layout)
            grid.remove(first)
            grid.remove(second)
            grid.attach(first, 0, 0, 1, 1)
            if self._compact_layout:
                grid.attach(second, 0, 1, 1, 1)
            else:
                grid.attach(second, 1, 0, 1, 1)

    def _watch_monitor_geometry(self) -> None:
        display = Gdk.Display.get_default()
        if display is None:
            return
        monitors = display.get_monitors()
        if monitors.get_n_items() == 0:
            return
        monitor = monitors.get_item(0)
        if self._watched_monitor is monitor:
            return
        if self._watched_monitor is not None and self._watched_monitor_handler:
            try:
                self._watched_monitor.disconnect(self._watched_monitor_handler)
            except TypeError:
                pass
        self._watched_monitor = monitor
        self._watched_monitor_handler = monitor.connect(
            "notify::geometry", lambda _m, _p: self._apply_layout_mode()
        )

    def _attach_page_columns(
        self, grid: Gtk.Grid, first: Gtk.Widget, second: Gtk.Widget
    ) -> None:
        self._layout_grids.append((grid, first, second))
        grid.set_column_homogeneous(not self._compact_layout)
        grid.attach(first, 0, 0, 1, 1)
        if self._compact_layout:
            grid.attach(second, 0, 1, 1, 1)
        else:
            grid.attach(second, 1, 0, 1, 1)

    def _build_ui(self) -> None:
        root = Gtk.Overlay()
        root.add_css_class("quartz-root")
        self.backdrop = CanvasBackdrop(self.wallpaper_selected)
        root.set_child(self.backdrop)

        shell = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        shell.add_css_class("quartz-shell")
        shell.set_halign(Gtk.Align.FILL)
        shell.set_valign(Gtk.Align.FILL)
        shell.set_hexpand(True)
        shell.set_vexpand(True)
        shell_margin = 8 if self._compact_layout else 16
        for side in ("top", "bottom", "start", "end"):
            getattr(shell, f"set_margin_{side}")(shell_margin)
        root.add_overlay(shell)
        self.set_child(root)
        self.root_overlay = root
        self.shell = shell

        # === Left Navigation Pane: Reserved Minimal Header + Scrollable Steps + Status ===
        left_pane = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        pane_w = 164 if self._layout_mode == "tiny" else (204 if self._layout_mode == "compact" else 252)
        left_pane.set_size_request(pane_w, -1)
        left_pane.add_css_class("quartz-left-pane")
        self.left_pane = left_pane

        brand_slot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        brand_slot.add_css_class("quartz-brand-slot")
        brand_logo_path = icon_asset_dir() / "quartz-logo-symbolic.svg"
        if brand_logo_path.is_file():
            brand_logo = Gtk.Image.new_from_file(str(brand_logo_path))
            brand_logo.set_pixel_size(26)
            brand_logo.set_valign(Gtk.Align.CENTER)
            brand_slot.append(brand_logo)
        brand_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        brand_title = Gtk.Label(label="Quartz", xalign=0)
        brand_title.add_css_class("quartz-brand-title")
        brand_sub = Gtk.Label(label="System installer", xalign=0)
        brand_sub.add_css_class("quartz-brand-sub")
        brand_text.append(brand_title)
        brand_text.append(brand_sub)
        brand_slot.append(brand_text)
        left_pane.append(brand_slot)

        pane_scroller = Gtk.ScrolledWindow()
        pane_scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        pane_scroller.set_vexpand(True)
        self.stepper = Stepper(STEPS, on_select=self._on_step_clicked)
        pane_scroller.set_child(self.stepper)
        left_pane.append(pane_scroller)

        term_btn = Gtk.Button(label="Open Terminal (Shell)")
        term_btn.add_css_class("quartz-btn-secondary")
        term_btn.set_tooltip_text("Open a live root shell to configure disks, partitions, or network manually (Shift+F10)")
        term_btn.connect("clicked", lambda _b: self._launch_terminal())
        left_pane.append(term_btn)

        status_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.step_pill = Gtk.Label(label=f"Step 1 of {len(STEPS)}", xalign=0, hexpand=True)
        self.step_pill.add_css_class("quartz-stage-pill")
        status_box.append(self.step_pill)
        self.theme_icon = Gtk.Image.new_from_icon_name("quartz-theme-light-symbolic")
        self.theme_icon.set_pixel_size(15)
        self.theme_btn = Gtk.Button()
        self.theme_btn.set_child(self.theme_icon)
        self.theme_btn.add_css_class("quartz-help-btn")
        self.theme_btn.set_tooltip_text("Switch to light mode")
        self.theme_btn.connect("clicked", lambda _button: self._toggle_installer_theme())
        status_box.append(self.theme_btn)
        self.help_btn = Gtk.Button(label="? Tips")
        self.help_btn.add_css_class("quartz-help-btn")
        self.help_btn.set_tooltip_text("Show keyboard shortcuts and a quick tour (F1)")
        self.help_btn.connect("clicked", lambda _button: self._show_help())
        status_box.append(self.help_btn)
        left_pane.append(status_box)
        shortcut_hint = Gtk.Label(
            label="F1 Help  ·  1–7 Jump  ·  Shift+F10 Terminal",
            xalign=0,
            wrap=True,
        )
        shortcut_hint.add_css_class("quartz-muted")
        left_pane.append(shortcut_hint)
        shell.append(left_pane)

        # === Right Main Area: Page Stack + Footer ===
        main_area = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0, hexpand=True, vexpand=True)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        content.add_css_class("quartz-content")
        content.set_vexpand(True)
        content.set_hexpand(True)
        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.SLIDE_LEFT_RIGHT)
        self.stack.set_transition_duration(250)
        self.stack.set_vexpand(True)
        self.stack.set_hexpand(True)
        self.stack.add_named(self._build_welcome_page(), "welcome")
        self.stack.add_named(self._build_storage_page(), "storage")
        self.stack.add_named(self._build_account_page(), "account")
        self.stack.add_named(self._build_appearance_page(), "appearance")
        self.stack.add_named(self._build_security_page(), "security")
        self.stack.add_named(self._build_profiles_page(), "profiles")
        self.stack.add_named(self._build_review_page(), "review")
        self.stack.add_named(self._build_installing_page(), "installing")
        self.stack.add_named(self._build_ready_page(), "ready")
        content.append(self.stack)
        main_area.append(content)

        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        footer.add_css_class("quartz-footer")
        self.footer_status = Gtk.Label(label="")
        self.footer_status.add_css_class("quartz-muted")
        self.footer_status.set_valign(Gtk.Align.CENTER)
        footer.append(self.footer_status)
        footer.append(Gtk.Box(hexpand=True))
        self.back_btn = Gtk.Button(label="Back")
        self.back_btn.add_css_class("quartz-btn-secondary")
        self.back_btn.connect("clicked", self.on_back)
        footer.append(self.back_btn)
        self.next_btn = Gtk.Button(label="Continue")
        self.next_btn.add_css_class("quartz-btn-primary")
        self.next_btn.connect("clicked", self.on_next)
        footer.append(self.next_btn)
        main_area.append(footer)
        shell.append(main_area)

        self.desktop_sidepane_revealer = Gtk.Revealer()
        self.desktop_sidepane_revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_LEFT)
        self.desktop_sidepane_revealer.set_transition_duration(220)
        self.desktop_sidepane_revealer.set_reveal_child(False)
        self.desktop_sidepane_revealer.set_visible(False)
        self.desktop_sidepane_revealer.set_child(self._build_desktop_sidepane())
        shell.append(self.desktop_sidepane_revealer)

        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self._on_key_pressed)
        self.add_controller(keys)

    def _page_scaffold(
        self, title: str, subtitle: str, icon: str | None = None
    ) -> tuple[Gtk.ScrolledWindow, Gtk.Box]:
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_vexpand(True)
        scroller.set_hexpand(True)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("quartz-page")
        icon = icon or PAGE_ICONS.get(title)
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        if icon:
            header.append(IconTile(icon, 44, 20))
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        title_label = Gtk.Label(label=title, xalign=0, wrap=True)
        title_label.add_css_class("quartz-page-title")
        sub_label = Gtk.Label(label=subtitle, xalign=0, wrap=True)
        sub_label.add_css_class("quartz-page-sub")
        text.append(title_label)
        text.append(sub_label)
        header.append(text)
        box.append(header)
        scroller.set_child(box)
        return scroller, box

    def _section(self, title: str, subtitle: str = "") -> GlassCard:
        card = GlassCard(spacing=8)
        card.add_css_class("quartz-section-card")
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        header.set_valign(Gtk.Align.CENTER)
        icon_name = SECTION_ICONS.get(title)
        if icon_name:
            icon = themed_icon(icon_name)
            icon.set_pixel_size(15)
            icon.set_halign(Gtk.Align.CENTER)
            icon.set_valign(Gtk.Align.CENTER)
            header.append(icon)
        title_label = Gtk.Label(label=title.upper(), xalign=0)
        title_label.set_valign(Gtk.Align.CENTER)
        title_label.add_css_class("quartz-section-label")
        header.append(title_label)
        card.append(header)
        if subtitle:
            sub = Gtk.Label(label=subtitle, xalign=0, wrap=True)
            sub.add_css_class("quartz-muted")
            card.append(sub)
        return card

    def _labeled_control(self, label: str, widget: Gtk.Widget) -> Gtk.Box:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        text = Gtk.Label(label=label, xalign=0)
        text.add_css_class("quartz-muted")
        box.append(text)
        box.append(widget)
        return box

    # -- pages ------------------------------------------------------------

    def _build_welcome_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "Install Quartz",
            "Configure your system using the steps on the left, then review and install.",
        )

        if os.path.exists("/run/quartz-nvidia-missing"):
            warn = self._section(
                "No NVIDIA GPU detected",
                "You selected the NVIDIA proprietary boot option, but no NVIDIA GPU was found. Falling back to open-source drivers.",
            )
            box.append(warn)

        cols = Gtk.Grid(column_homogeneous=True, column_spacing=14, row_spacing=12)

        left_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, hexpand=True)
        identity = self._section("Name this computer", "Hostname shown on your local network.")
        self.nick_entry = FloatingEntry(
            "Computer name",
            placeholder="e.g. quartz-laptop",
            validator=validate_nickname,
            help_text="Optional. Letters, numbers, or hyphens.",
        )
        identity.append(self.nick_entry)
        left_col.append(identity)

        storage = read_storage_info()
        mem_total, mem_avail = _read_proc_meminfo()
        is_live = storage.filesystem.lower() in {"", "rootfs", "tmpfs", "ramfs", "initramfs"}
        if is_live:
            media_root = getattr(self, "media_root", os.environ.get("QUARTZ_MEDIA", "/run/media"))
            disks = list_target_disks(media_root)
            if len(disks) == 1:
                storage_value = f"{human_bytes(disks[0].size)} ({disks[0].path})"
            elif disks:
                storage_value = f"{human_bytes(sum(d.size for d in disks))} ({len(disks)} drives)"
            else:
                storage_value = "No target drives detected"
        else:
            storage_value = (
                f"{human_bytes(storage.free)} free of {human_bytes(storage.total)}"
                if storage.total
                else "Unavailable"
            )
        memory_value = (
            f"{human_bytes(mem_avail)} free of {human_bytes(mem_total)}"
            if mem_total
            else "Unavailable"
        )
        overview = self._section("About this machine")
        grid = Gtk.Grid(column_spacing=12, row_spacing=8)
        rows = [
            ("computer-symbolic", "Host", detect_host_label()),
            ("application-x-executable-symbolic", "Kernel", platform.release() or "unknown"),
            ("drive-harddisk-symbolic", "Storage", storage_value),
            ("media-memory-symbolic", "Memory", memory_value),
            ("security-high-symbolic", "Recovery", "Btrfs snapshots ready" if storage.btrfs else "Standard filesystem"),
        ]
        for r_idx, (icon_name, label, value) in enumerate(rows):
            tile = IconTile(icon_name, 32, 15)
            tile.set_halign(Gtk.Align.START)
            grid.attach(tile, 0, r_idx, 1, 1)
            name = Gtk.Label(label=label, xalign=0)
            name.add_css_class("quartz-muted")
            name.set_size_request(78, -1)
            name.set_valign(Gtk.Align.CENTER)
            grid.attach(name, 1, r_idx, 1, 1)
            value_label = Gtk.Label(label=value, xalign=0, wrap=True, hexpand=True)
            value_label.add_css_class("quartz-summary-value")
            value_label.set_valign(Gtk.Align.CENTER)
            grid.attach(value_label, 2, r_idx, 1, 1)
        overview.append(grid)
        overview_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        if is_live and shutil.which("wpa_supplicant") and shutil.which("iw"):
            wifi_btn = Gtk.Button(label="Connect to Wi-Fi")
            wifi_btn.add_css_class("quartz-link-btn")
            wifi_btn.set_tooltip_text("Connect a wireless network interface for online install")
            wifi_btn.connect("clicked", lambda _b: self._open_wifi_dialog())
            overview_actions.append(wifi_btn)
        overview_actions.append(Gtk.Box(hexpand=True))
        copy_report = Gtk.Button(label="Copy system report")
        copy_report.add_css_class("quartz-link-btn")
        copy_report.set_tooltip_text("Copy host, kernel, storage and recovery details to the clipboard")
        copy_report.connect("clicked", self._copy_system_report)
        overview_actions.append(copy_report)
        overview.append(overview_actions)
        self._attach_page_columns(cols, left_col, overview)

        box.append(cols)
        return scroller

    def _build_appearance_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "Make it feel like home",
            "Pick a theme, accent color, display scaling, and your keyboard and time zone.",
        )

        cols = Gtk.Grid(column_homogeneous=True, column_spacing=14, row_spacing=12)

        left_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, hexpand=True)
        theme = self._section("Theme & color")
        theme_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.dark_choice = ChoiceCard("dark", "Dark", "Deep slate surfaces.", "weather-clear-night-symbolic")
        self.light_choice = ChoiceCard("light", "Light", "Bright daylight look.", "weather-clear-symbolic")
        self.amoled_choice = ChoiceCard(
            "amoled",
            "AMOLED",
            "True black, made for OLED panels.",
            "video-display-symbolic",
            badge="New",
        )
        self.light_choice.set_group(self.dark_choice)
        self.amoled_choice.set_group(self.dark_choice)
        self.dark_choice.connect("toggled", self._on_scheme_toggled)
        self.light_choice.connect("toggled", self._on_scheme_toggled)
        self.amoled_choice.connect("toggled", self._on_scheme_toggled)
        self.dark_choice.set_active(True)
        theme_row.append(self.dark_choice)
        theme_row.append(self.light_choice)
        theme_row.append(self.amoled_choice)
        theme.append(theme_row)

        accent_label = Gtk.Label(label="Accent color", xalign=0)
        accent_label.add_css_class("quartz-muted")
        theme.append(accent_label)
        accent_flow = Gtk.FlowBox()
        accent_flow.set_selection_mode(Gtk.SelectionMode.NONE)
        accent_flow.set_max_children_per_line(9)
        accent_flow.set_column_spacing(8)
        accent_flow.set_row_spacing(8)
        self.accent_buttons: list[tuple[str, AccentSwatch]] = []
        group = None
        for name, _color in ACCENTS:
            swatch = AccentSwatch(name)
            if group is None:
                group = swatch
            else:
                swatch.set_group(group)
            swatch.connect("toggled", self._on_accent_toggled, name)
            accent_flow.append(swatch)
            self.accent_buttons.append((name, swatch))
        self.accent_buttons[0][1].set_active(True)
        theme.append(accent_flow)
        left_col.append(theme)

        display = self._section("Display")
        self.scale_seg = SegmentedControl([("1.0", "100%"), ("1.15", "115%"), ("1.25", "125%")])
        display.append(self._labeled_control("Text scaling", self.scale_seg))
        self.clock_seg = SegmentedControl([("24h", "24-hour"), ("12h", "12-hour")])
        display.append(self._labeled_control("Clock format", self.clock_seg))
        self.winbtns_seg = SegmentedControl([("full", "Min + Max + Close"), ("close", "Close only")])
        display.append(self._labeled_control("Window buttons", self.winbtns_seg))
        left_col.append(display)

        walls = self._section(
            "Wallpaper",
            "Bundled on the medium and installed with the system. Click one to preview it live.",
        )
        wall_flow = Gtk.FlowBox()
        wall_flow.set_selection_mode(Gtk.SelectionMode.NONE)
        wall_flow.set_max_children_per_line(5)
        wall_flow.set_min_children_per_line(5)
        wall_flow.set_column_spacing(8)
        wall_flow.set_row_spacing(8)
        wall_flow.set_homogeneous(True)
        self.wallpaper_buttons: list[tuple[str, WallpaperSwatch]] = []
        wall_group = None
        for name, title, subtitle in WALLPAPERS:
            swatch = WallpaperSwatch(name, title, subtitle)
            if wall_group is None:
                wall_group = swatch
            else:
                swatch.set_group(wall_group)
            swatch.connect("toggled", self._on_wallpaper_toggled, name)
            wall_flow.append(swatch)
            self.wallpaper_buttons.append((name, swatch))
        for name, swatch in self.wallpaper_buttons:
            if name == self.wallpaper_selected:
                swatch.set_active(True)
                break
        walls.append(wall_flow)
        left_col.append(walls)

        right_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, hexpand=True)

        keyboard = self._section("Keyboard")
        self.layout_dd = Gtk.DropDown.new_from_strings([label for _value, label in KEYBOARD_LAYOUTS])
        self.layout_dd.set_selected(0)
        keyboard.append(self._labeled_control("Layout", self.layout_dd))
        test_entry = FloatingEntry("Try typing here", placeholder="Test your keyboard layout...")
        keyboard.append(test_entry)
        right_col.append(keyboard)

        region = self._section("Region & time")
        self.tz_dd = Gtk.DropDown.new_from_strings(TIMEZONES)
        self.tz_dd.set_selected(0)
        region.append(self._labeled_control("Time zone", self.tz_dd))
        self.locale_dd = Gtk.DropDown.new_from_strings([label for _val, label in LOCALES])
        self.locale_dd.set_selected(0)
        region.append(self._labeled_control("Language & format", self.locale_dd))
        right_col.append(region)

        extras = self._section("Comfort")
        self.hot_corners = SwitchRow(
            "Top-left hot corner",
            "Show the window overview when moving to the top-left.",
            True,
        )
        self.night_light = SwitchRow("Night light", "Gently warm screen colors after sunset.", False)
        extras.append(self.hot_corners)
        extras.append(self.night_light)
        right_col.append(extras)
        self._attach_page_columns(cols, left_col, right_col)

        box.append(cols)
        return scroller

    def _build_security_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "Privacy & safety",
            "Choose how strictly apps are isolated and whether daily recovery snapshots are enabled.",
        )

        cols = Gtk.Grid(column_homogeneous=True, column_spacing=14, row_spacing=12)

        tier = self._section(
            "App isolation",
            "Default boundary for supervised workloads (changeable anytime in Security Center).",
        )
        self.tier_cards: dict[str, ChoiceCard] = {}
        group = None
        tiers = [
            ("standard", "Standard", "Balanced namespaces and cgroups for everyday work.", "Recommended"),
            ("strict", "Strict", "Tight confinement for every domain; extra prompts may appear.", None),
            ("degraded", "Degraded", "Fallback mode when kernel features are unavailable.", None),
        ]
        for value, title, body, badge in tiers:
            card = ChoiceCard(value, title, body, "security-high-symbolic", badge)
            if group is None:
                group = card
            else:
                card.set_group(group)
            card.connect("toggled", self._on_tier_toggled, value)
            tier.append(card)
            self.tier_cards[value] = card
        self.tier_cards["standard"].set_active(True)
        how_btn = Gtk.Button(label="How isolation works")
        how_btn.add_css_class("quartz-btn-ghost")
        how_btn.set_halign(Gtk.Align.START)
        how_btn.connect("clicked", lambda _button: self._show_core_dialog())
        tier.append(how_btn)

        right_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, hexpand=True)
        privacy = self._section("Privacy")
        self.telemetry_off = SwitchRow(
            "Keep telemetry & crash reports off",
            "No background usage stats or automatic error uploads.",
            True,
        )
        self.location_off = SwitchRow(
            "Keep location services off",
            "Apps must ask before accessing your location.",
            True,
        )
        self.launch_security = SwitchRow(
            "Open Security Center on first login",
            "Review domains and hardening status right away.",
            True,
        )
        privacy.append(self.telemetry_off)
        privacy.append(self.location_off)
        privacy.append(self.launch_security)
        right_col.append(privacy)

        storage = read_storage_info()
        self.storage_btrfs = storage.btrfs
        recovery = self._section("Recovery snapshots")
        drive_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        drive_row.append(IconTile("drive-harddisk-symbolic", 32, 15))
        drive_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1, hexpand=True)
        drive_title = Gtk.Label(label=storage.device or "Live environment", xalign=0)
        drive_title.add_css_class("quartz-section-title")
        drive_meta = Gtk.Label(
            label=(
                f"{storage.filesystem or 'unknown'} - {human_bytes(storage.free)} free of {human_bytes(storage.total)}"
                if storage.total
                else "Storage info unavailable"
            ),
            xalign=0,
            wrap=True,
        )
        drive_meta.add_css_class("quartz-muted")
        drive_text.append(drive_title)
        drive_text.append(drive_meta)
        drive_row.append(drive_text)
        fs_badge = Gtk.Label(label=storage.filesystem.upper() or "OS")
        fs_badge.add_css_class("quartz-badge")
        fs_badge.set_valign(Gtk.Align.CENTER)
        drive_row.append(fs_badge)
        recovery.append(drive_row)

        usage = GradientProgress(6, shimmer=False)
        if storage.total:
            usage.set_fraction(storage.used / storage.total)
        recovery.append(usage)

        self.snapshots = SwitchRow(
            "Daily recovery snapshots",
            "Keep Btrfs / Timeshift points to roll back safely.",
            True,
        )
        recovery.append(self.snapshots)
        right_col.append(recovery)
        self._attach_page_columns(cols, tier, right_col)

        box.append(cols)
        return scroller

    def _build_profiles_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "Apps & developer tools",
            "Choose any extra software bundles you'd like pre-installed. Everything here is optional.",
        )

        source = self._section(
            "Installation source",
            "Offline is fastest and needs no network. Online can download extra software during installation.",
        )
        source_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.offline_choice = ChoiceCard(
            "offline",
            "Offline",
            "Everything on this medium, installed in minutes. No network needed.",
            "quartz-disk-symbolic",
            "Recommended",
        )
        self.online_choice = ChoiceCard(
            "online",
            "Online",
            "Download extra apps and bundles while installing.",
            "network-wireless-symbolic",
        )
        self.online_choice.set_group(self.offline_choice)
        self.offline_choice.connect("toggled", self._on_source_toggled)
        self.online_choice.connect("toggled", self._on_source_toggled)
        source_row.append(self.offline_choice)
        source_row.append(self.online_choice)
        source.append(source_row)

        self.offline_note = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.offline_note.add_css_class("quartz-info-banner")
        self.offline_note_title = Gtk.Label(xalign=0, wrap=True)
        self.offline_note_title.add_css_class("quartz-choice-title")
        self.offline_note_body = Gtk.Label(xalign=0, wrap=True)
        self.offline_note_body.add_css_class("quartz-muted")
        self.offline_note.append(self.offline_note_title)
        self.offline_note.append(self.offline_note_body)
        source.append(self.offline_note)
        self._update_offline_note()

        self.desktop_select_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.desktop_select_row.add_css_class("quartz-card")
        desktop_select_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        desktop_select_title = Gtk.Label(label="Desktop or Window Manager", xalign=0)
        desktop_select_title.add_css_class("quartz-choice-title")
        self.desktop_selected_label = Gtk.Label(
            label="Selected: GNOME (Default)",
            xalign=0,
            wrap=True,
        )
        self.desktop_selected_label.add_css_class("quartz-muted")
        desktop_select_text.append(desktop_select_title)
        desktop_select_text.append(self.desktop_selected_label)
        self.desktop_select_row.append(desktop_select_text)

        self.desktop_select_btn = Gtk.Button(label="Select a desktop…")
        self.desktop_select_btn.add_css_class("quartz-btn-secondary")
        self.desktop_select_btn.set_valign(Gtk.Align.CENTER)
        self.desktop_select_btn.connect("clicked", self._on_toggle_desktop_sidepane)
        self.desktop_select_row.append(self.desktop_select_btn)
        self.desktop_select_row.set_visible(False)
        source.append(self.desktop_select_row)

        if Path(media_root(), "setup", "netinstall").is_file():
            netinstall_note = Gtk.Label(
                label=(
                    "This medium omits the desktop packages. An offline installation would be "
                    "incomplete, so Online is preselected."
                ),
                xalign=0,
                wrap=True,
            )
            netinstall_note.add_css_class("quartz-warn-banner")
            source.append(netinstall_note)
            self.online_choice.set_active(True)
            self.online_install = True
        else:
            self.offline_choice.set_active(True)
        box.append(source)

        summary_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.bundle_summary = Gtk.Label(label="No extra packages selected", xalign=0)
        self.bundle_summary.add_css_class("quartz-pill")
        summary_row.append(self.bundle_summary)
        summary_row.append(Gtk.Box(hexpand=True))
        select_all = Gtk.Button(label="Select all")
        select_all.add_css_class("quartz-btn-ghost")
        select_all.connect("clicked", self._select_all_profiles)
        summary_row.append(select_all)
        clear = Gtk.Button(label="Clear")
        clear.add_css_class("quartz-btn-ghost")
        clear.connect("clicked", self._clear_profiles)
        summary_row.append(clear)
        box.append(summary_row)

        cols = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12, homogeneous=True)
        left_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, hexpand=True)
        right_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, hexpand=True)
        for idx, profile in enumerate(PROFILE_CATALOG):
            card = ProfileCard(profile, self._on_group_toggled, self._on_subgroup_toggled)
            card.set_valign(Gtk.Align.START)
            child_cbs = [cb for _name, _pkgs, cb in card.sub_checks]
            self.group_map[profile["id"]] = (card.group_cb, child_cbs)
            for sub_name, pkgs, cb in card.sub_checks:
                self.sub_checks.append((profile["id"], sub_name, pkgs, cb, card.group_cb))
            if idx % 2 == 0:
                left_col.append(card)
            else:
                right_col.append(card)
        cols.append(left_col)
        cols.append(right_col)
        box.append(cols)

        axon_hint = Gtk.Label(
            label="Powered by Axon: after setup, manage apps anytime with 'axon sync', 'axon search <app>', 'axon install <app>', and 'axon list'.",
            xalign=0,
            wrap=True,
        )
        axon_hint.add_css_class("quartz-info-banner")
        box.append(axon_hint)
        self._apply_source_mode()
        self.update_selection_summary()
        return scroller

    def _build_storage_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "Where should we install?",
            "Pick the drive for Quartz. Everything on the chosen drive will be replaced.",
        )
        self.media_root = os.environ.get("QUARTZ_MEDIA", "/run/media")
        self.selected_disk: DiskInfo | None = None
        self.disk_cards: list[tuple[DiskInfo, ChoiceCard]] = []

        warning = Gtk.Label(xalign=0, wrap=True)
        warning.add_css_class("quartz-warn-banner")
        warning.set_text(
            "Heads up: installing erases all files and partitions on the selected drive. "
            "Your live USB/ISO drive is hidden for safety."
        )
        box.append(warning)

        cols = Gtk.Grid(column_homogeneous=True, column_spacing=14, row_spacing=12)

        drives_card = self._section("Available drives", "Select a target drive below.")
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        header.append(Gtk.Box(hexpand=True))
        part_btn = Gtk.Button(label="Partition Tool")
        part_btn.add_css_class("quartz-btn-ghost")
        part_btn.set_tooltip_text("Open cfdisk in a terminal to inspect or edit partitions")
        part_btn.connect("clicked", self._on_open_partition_tool)
        header.append(part_btn)
        refresh = Gtk.Button(label="Refresh")
        refresh.add_css_class("quartz-btn-ghost")
        refresh.connect("clicked", self._on_refresh_disks)
        header.append(refresh)
        drives_card.append(header)
        self.disk_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        drives_card.append(self.disk_list)
        self._refresh_disks()

        right_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, hexpand=True)
        self.disk_holo = DriveMap(height=150, accent=T.blue)
        right_col.append(self.disk_holo)

        fs_card = self._section(
            "Filesystem format",
            "Btrfs enables compression and Timeshift recovery snapshots.",
        )
        self.fs_seg = SegmentedControl(
            [("btrfs", "Btrfs (Timeshift)"), ("ext4", "ext4"), ("xfs", "XFS")]
        )
        fs_card.append(self._labeled_control("Root filesystem", self.fs_seg))

        enc_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        enc_lbl = Gtk.Label(label="Encrypt system drive (LUKS2)", xalign=0, hexpand=True)
        self.encrypt_switch = Gtk.Switch()
        self.encrypt_switch.set_valign(Gtk.Align.CENTER)
        enc_row.append(enc_lbl)
        enc_row.append(self.encrypt_switch)
        fs_card.append(enc_row)

        self.encrypt_pass_entry = FloatingEntry(
            "Encryption passphrase",
            placeholder="At least 8 characters",
            validator=lambda v: (True, "")
            if not self.encrypt_switch.get_active() or len(v) >= 8
            else (False, "Use at least 8 characters for LUKS2 encryption."),
            help_text="Required at every boot to unlock the system drive.",
        )
        self.encrypt_pass_entry.entry.set_visibility(False)
        self.encrypt_pass_entry.entry.set_input_purpose(Gtk.InputPurpose.PASSWORD)
        self.encrypt_pass_entry.set_visible(False)
        self.encrypt_pass_entry.entry.connect("changed", lambda _e: self._validate_inputs())

        def _on_encrypt_toggled(sw, _param) -> None:
            self.encrypt_pass_entry.set_visible(sw.get_active())
            self._validate_inputs()

        self.encrypt_switch.connect("notify::active", _on_encrypt_toggled)
        fs_card.append(self.encrypt_pass_entry)
        right_col.append(fs_card)

        self.custom_root_part = ""
        self.custom_esp_part = ""
        self.custom_home_part = ""
        self.custom_format_root = True
        self.custom_format_esp = True
        self.custom_format_home = False

        self.custom_part_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.custom_part_box.add_css_class("quartz-info-banner")
        self.custom_part_label = Gtk.Label(label="", xalign=0, wrap=True, hexpand=True)
        reset_part_btn = Gtk.Button(label="Erase Whole Disk Instead")
        reset_part_btn.add_css_class("quartz-btn-ghost")
        reset_part_btn.connect("clicked", self._on_reset_custom_partitions)
        self.custom_part_box.append(self.custom_part_label)
        self.custom_part_box.append(reset_part_btn)
        self.custom_part_box.set_visible(False)
        right_col.append(self.custom_part_box)

        confirm = self._section(
            "Safety check",
            "Type the exact path of the drive you picked to unlock installation.",
        )
        self.disk_confirm = FloatingEntry(
            "Confirm drive path",
            placeholder="/dev/sda",
            validator=self._validate_disk_confirmation,
            help_text="Type the path shown on the left (e.g. /dev/sda).",
        )
        self.disk_confirm.entry.connect("changed", lambda _e: self._validate_inputs())
        confirm.append(self.disk_confirm)
        right_col.append(confirm)
        self._attach_page_columns(cols, drives_card, right_col)

        box.append(cols)
        return scroller

    def _validate_disk_confirmation(self, value: str) -> tuple[bool, str]:
        if self.selected_disk is None:
            return False, "Select a disk first."
        if value != self.selected_disk.path:
            return False, f"Type {self.selected_disk.path} exactly to confirm."
        if self.custom_root_part:
            return True, f"Confirmed. Using custom root {self.custom_root_part}."
        return True, "Confirmed. This disk will be erased."

    def _on_reset_custom_partitions(self, _button=None) -> None:
        self.custom_root_part = ""
        self.custom_esp_part = ""
        self.custom_home_part = ""
        self.custom_format_root = True
        self.custom_format_esp = True
        self.custom_format_home = False
        self.custom_part_box.set_visible(False)
        self.disk_confirm.entry.set_text("")
        self._validate_inputs()

    def _on_refresh_disks(self, _button=None) -> None:
        self.disk_confirm.entry.set_text("")
        self._refresh_disks()
        self._validate_inputs()

    def _refresh_disks(self) -> None:
        for child in list(self.disk_list):
            self.disk_list.remove(child)
        self.disk_cards = []
        self.selected_disk = None
        disks = list_target_disks(self.media_root)
        if not disks:
            empty = Gtk.Label(label="No installable disks were found.", xalign=0)
            empty.add_css_class("quartz-muted")
            self.disk_list.append(empty)
            if hasattr(self, "disk_holo"):
                self.disk_holo.set_disk(None)
            return
        if hasattr(self, "disk_holo"):
            self.disk_holo.set_disk(None)
        group = None
        for disk in disks:
            bus = disk.transport or "unknown bus"
            if disk.partition_details:
                part_summary = ", ".join(disk.partition_details)
                body = f"{human_bytes(disk.size)} - {bus} - {disk.partitions} partition(s):\n{part_summary}"
            else:
                systems = ", ".join(disk.operating_systems) if disk.operating_systems else "Empty"
                body = f"{human_bytes(disk.size)} - {bus} - {disk.partitions} partition(s) - existing: {systems}"
            card = ChoiceCard(disk.path, f"{disk.model}  ({disk.path})", body, "quartz-disk-symbolic")
            if "usb" in disk.transport or disk.removable:
                card.set_tooltip_text("Removable disk")
            if group is None:
                group = card
            else:
                card.set_group(group)
            card.connect("toggled", self._on_disk_toggled, disk)
            self.disk_list.append(card)
            self.disk_cards.append((disk, card))

    def _on_disk_toggled(self, button: ChoiceCard, disk: DiskInfo) -> None:
        if not button.get_active():
            return
        self.selected_disk = disk
        if hasattr(self, "disk_holo"):
            self.disk_holo.set_disk(disk)
        if not getattr(self, "_applying_custom_parts", False):
            self.custom_root_part = ""
            self.custom_esp_part = ""
            self.custom_home_part = ""
            self.custom_format_root = True
            self.custom_format_esp = True
            self.custom_format_home = False
            self.custom_part_box.set_visible(False)
            self.disk_confirm.entry.set_text("")
        self._validate_inputs()

    def _build_account_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "Create your account",
            "Set up your personal login, administrator access, shell, and optional Git details.",
        )

        cols = Gtk.Grid(column_homogeneous=True, column_spacing=14, row_spacing=12)

        left_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, hexpand=True)
        account = self._section("About you", "Used to sign in to your desktop.")
        self.username_entry = FloatingEntry(
            "Username",
            placeholder="e.g. alex",
            validator=validate_username,
            help_text="Lowercase letters, numbers, '_' or '-'.",
        )
        account.append(self.username_entry)
        self.password_entry = FloatingEntry(
            "Password",
            placeholder="At least 8 characters",
            validator=lambda v: (
                len(v) >= 8,
                "Looks good." if len(v) >= 8 else ("Use at least 8 characters." if v else "Required."),
            ),
            strip=False,
        )
        self.password_entry.entry.set_visibility(False)
        self.password_entry.entry.set_input_purpose(Gtk.InputPurpose.PASSWORD)
        account.append(self.password_entry)
        self.password_confirm = FloatingEntry(
            "Confirm password",
            placeholder="Repeat your password",
            validator=lambda v: (
                bool(v) and v == self.password_entry.get_text(),
                ("Passwords match." if v == self.password_entry.get_text() else "Passwords do not match.")
                if v
                else "Repeat the password.",
            ),
            strip=False,
        )
        self.password_confirm.entry.set_visibility(False)
        self.password_confirm.entry.set_input_purpose(Gtk.InputPurpose.PASSWORD)
        account.append(self.password_confirm)
        self.strength_bar = GradientProgress(6, shimmer=False)
        account.append(self.strength_bar)
        self.strength_label = Gtk.Label(label="", xalign=0)
        self.strength_label.add_css_class("quartz-muted")
        account.append(self.strength_label)
        self.username_entry.entry.connect("changed", lambda _e: self._validate_inputs())
        self.password_entry.entry.connect("changed", self._on_password_changed)
        self.password_confirm.entry.connect("changed", lambda _e: self._validate_inputs())
        left_col.append(account)

        admin = self._section("Administrator access")
        self.same_root_pw = SwitchRow(
            "Use the same password for admin",
            "Recommended for single-user machines.",
            True,
            on_changed=self._on_same_root_toggled,
        )
        admin.append(self.same_root_pw)
        self.root_password_entry = FloatingEntry(
            "Admin password",
            placeholder="At least 8 characters",
            validator=lambda v: (
                self.same_root_pw.get_active() or len(v) >= 8,
                "Use at least 8 characters." if v else "Required.",
            ),
            strip=False,
        )
        self.root_password_entry.set_sensitive(False)
        self.root_password_entry.entry.set_visibility(False)
        self.root_password_entry.entry.set_input_purpose(Gtk.InputPurpose.PASSWORD)
        self.root_password_entry.entry.connect("changed", lambda _e: self._validate_inputs())
        admin.append(self.root_password_entry)
        left_col.append(admin)

        right_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, hexpand=True)
        shell = self._section("Shell & power")
        self.shell_seg = SegmentedControl(
            [("/bin/bash", "Bash"), ("/usr/bin/zsh", "Zsh"), ("/usr/bin/fish", "Fish")]
        )
        shell.append(self._labeled_control("Default shell", self.shell_seg))
        self.power_seg = SegmentedControl(
            [("balanced", "Balanced"), ("performance", "Performance"), ("power-saver", "Saver")]
        )
        shell.append(self._labeled_control("Power profile", self.power_seg))
        right_col.append(shell)

        git = self._section("Git profile (optional)", "Pre-fills user.name and user.email for commits.")
        self.git_name_entry = FloatingEntry(
            "Full name",
            placeholder="e.g. Alex Rivera",
        )
        self.git_email_entry = FloatingEntry(
            "Email address",
            placeholder="e.g. alex@example.com",
            validator=validate_email,
        )
        self.git_email_entry.entry.connect("changed", lambda _e: self._validate_inputs())
        git.append(self.git_name_entry)
        git.append(self.git_email_entry)
        right_col.append(git)

        extras = self._section("Quick extras")
        self.flatpak = SwitchRow(
            "Enable Flathub",
            "Ready to install desktop apps via Flatpak.",
            True,
        )
        self.ssh_agent = SwitchRow(
            "Start SSH agent",
            "Remember SSH keys during your desktop session.",
            True,
        )
        extras.append(self.flatpak)
        extras.append(self.ssh_agent)
        right_col.append(extras)
        self._attach_page_columns(cols, left_col, right_col)

        box.append(cols)
        return scroller

    def _build_review_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "Ready to install",
            "Take a quick look at your choices before we begin.",
        )

        self.review_error = Gtk.Label(xalign=0, wrap=True, visible=False)
        self.review_error.add_css_class("quartz-error-banner")
        box.append(self.review_error)

        cols = Gtk.Grid(column_homogeneous=True, column_spacing=12, row_spacing=10)

        left_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, hexpand=True)
        identity = self._section("You & your device")
        identity.append(self._review_row("Computer name", "device", 0))
        identity.append(self._review_row("Account", "account", 2))
        left_col.append(identity)

        storage = self._section("Where to install")
        storage.append(self._review_row("Target drive", "disk", 1))
        left_col.append(storage)

        privacy = self._section("Privacy & safety")
        privacy.append(self._review_row("Isolation tier", "tier", 4))
        privacy.append(self._review_row("Telemetry", "telemetry", 4))
        privacy.append(self._review_row("Location", "location", 4))
        privacy.append(self._review_row("Snapshots", "snapshots", 4))
        left_col.append(privacy)

        right_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, hexpand=True)
        desktop = self._section("Look & region")
        desktop.append(self._review_row("Theme", "theme", 3))
        desktop.append(self._review_row("Accent", "accent", 3))
        desktop.append(self._review_row("Wallpaper", "wallpaper", 3))
        desktop.append(self._review_row("Display", "display", 3))
        desktop.append(self._review_row("Keyboard", "keyboard", 3))
        right_col.append(desktop)

        software = self._section("Apps & tools")
        software.append(self._review_row("Profiles", "profiles", 5))
        software.append(self._review_row("Packages", "packages", 5))
        software.append(self._review_row("Package source", "source", 5))
        right_col.append(software)

        developer = self._section("Developer setup")
        developer.append(self._review_row("Shell", "shell", 2))
        developer.append(self._review_row("Power", "power", 2))
        developer.append(self._review_row("Git", "git", 2))
        developer.append(self._review_row("Extras", "extras", 2))
        right_col.append(developer)
        self._attach_page_columns(cols, left_col, right_col)

        box.append(cols)

        note = Gtk.Label(
            label=(
                "Clicking Install Quartz will erase the chosen drive, copy your system, and set up "
                "your selected tools. This usually takes a few minutes."
            ),
            xalign=0,
            wrap=True,
        )
        note.add_css_class("quartz-info-banner")
        box.append(note)
        return scroller

    def _build_installing_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "Installing Quartz",
            "We're applying your choices and installing the selected software. Keep this window open.",
        )
        self.progress_panel = ProgressPanel()
        box.append(self.progress_panel)
        self.carousel = FeatureCarousel(FEATURE_TIPS)
        box.append(self.carousel)
        self.log_drawer = LogDrawer()
        box.append(self.log_drawer)
        note = Gtk.Label(label="Do not power off the device while the installation is running.", xalign=0, wrap=True)
        note.add_css_class("quartz-warn-banner")
        box.append(note)
        return scroller

    def _build_ready_page(self) -> Gtk.Widget:
        scroller, box = self._page_scaffold(
            "You're all set",
            "Your desktop is configured and the selected software is installed.",
        )
        self.completion = CompletionBadge()
        box.append(self.completion)
        self.ready_title = Gtk.Label(label="Quartz is ready", xalign=0)
        self.ready_title.add_css_class("quartz-page-title")
        box.append(self.ready_title)

        self.ready_summary = GlassCard(spacing=10)
        self.ready_packages = Gtk.Label(label="", xalign=0, wrap=True)
        self.ready_packages.add_css_class("quartz-summary-value")
        self.ready_profiles = Gtk.Label(label="", xalign=0, wrap=True)
        self.ready_profiles.add_css_class("quartz-muted")
        self.ready_summary.append(self.ready_packages)
        self.ready_summary.append(self.ready_profiles)
        box.append(self.ready_summary)

        first_boot = self._section(
            "Your first boot",
            "Choices made here are applied automatically the first time you sign in.",
        )
        first_grid = Gtk.Grid(column_spacing=14, row_spacing=8, column_homogeneous=True)
        tips = [
            ("avatar-default-symbolic", "Sign in", "Use the account and password you just created."),
            ("security-high-symbolic", "Review isolation", "Security Center shows domains, audit events and network rules."),
            ("system-software-update-symbolic", "Manage apps", "Use Axon or the app grid to add and remove software."),
            ("drive-harddisk-symbolic", "Recovery", "Daily Btrfs snapshots are available through Timeshift."),
        ]
        for index, (icon_name, title, body) in enumerate(tips):
            cell = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            cell.append(IconTile(icon_name, 34, 15))
            text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
            label = Gtk.Label(label=title, xalign=0)
            label.add_css_class("quartz-switch-title")
            detail = Gtk.Label(label=body, xalign=0, wrap=True)
            detail.add_css_class("quartz-muted")
            text.append(label)
            text.append(detail)
            cell.append(text)
            first_grid.attach(cell, index % 2, index // 2, 1, 1)
        first_boot.append(first_grid)
        box.append(first_boot)

        axon_card = self._section("Using Axon (package manager)")
        axon_cmds = Gtk.Label(
            label=(
                "Sync repos:   axon sync\n"
                "Search apps:  axon search <name>\n"
                "Install app:  axon install <name>\n"
                "Remove app:   axon remove <name>\n"
                "List apps:    axon list"
            ),
            xalign=0,
            wrap=True,
        )
        axon_cmds.add_css_class("quartz-muted")
        axon_card.append(axon_cmds)
        box.append(axon_card)

        self.ready_warning = Gtk.Label(xalign=0, wrap=True, visible=False)
        self.ready_warning.add_css_class("quartz-warn-banner")
        box.append(self.ready_warning)

        self.security_btn = Gtk.Button(label="Open Security Center")
        self.security_btn.add_css_class("quartz-btn-secondary")
        self.security_btn.set_visible(False)
        self.security_btn.connect("clicked", self._open_security_center)
        box.append(self.security_btn)

        hint = Gtk.Label(
            label="You can revisit these settings later in GNOME Settings and the Quartz Security Center.",
            xalign=0,
            wrap=True,
        )
        hint.add_css_class("quartz-muted")
        box.append(hint)
        return scroller

    def _review_row(self, label: str, key: str, step: int) -> Gtk.Box:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        row.add_css_class("quartz-summary-row")
        name = Gtk.Label(label=label, xalign=0)
        name.add_css_class("quartz-summary-label")
        name.set_size_request(110, -1)
        value = Gtk.Label(label="", xalign=0, wrap=True, hexpand=True)
        value.add_css_class("quartz-summary-value")
        edit = Gtk.Button(label="Edit")
        edit.add_css_class("quartz-btn-ghost")
        edit.connect("clicked", lambda _button: self._edit_from_review(step))
        row.append(name)
        row.append(value)
        row.append(edit)
        self.review_values[key] = value
        return row

    # -- navigation -------------------------------------------------------

    def _on_step_clicked(self, index: int) -> None:
        if self.installing or self._current_page in ("installing", "ready"):
            return
        self._editing_from_review = False
        self._select_step(index)

    def _jump_to_page(self, page: str) -> None:
        if self.installing or self._current_page in ("installing", "ready"):
            return
        for index, step in enumerate(STEPS):
            if step.id == page:
                self._editing_from_review = False
                self._select_step(index, page)
                return
        if page == "review":
            self._editing_from_review = False
            self._select_step(len(STEPS) - 1, "review")

    def _select_step(self, index: int, page: str | None = None) -> None:
        index = max(0, min(len(STEPS) - 1, index))
        self._current_step = index
        self.visited.add(index)
        if page is None:
            page = STEPS[index].id if index < len(STEPS) - 1 else "review"
        if page in ("review", "installing", "ready"):
            index = len(STEPS) - 1
            self._current_step = index
        self.stepper.set_current(index)
        self.step_pill.set_text(f"Step {index + 1} of {len(STEPS)}")
        self.stack.set_visible_child_name(page)
        self._current_page = page
        if page == "review":
            self._refresh_review()
        if page == "installing":
            self.carousel.start()
        if page == "ready":
            self.carousel.stop()
            self.completion.play()
        self._update_footer()
        self._update_context_rail()
        self._validate_inputs()

    def _update_footer(self) -> None:
        page = self._current_page
        if self.installing or page == "installing":
            self.footer_status.set_text("Installing. Do not power off your device.")
            self.footer_status.set_visible(True)
            self.back_btn.set_visible(False)
            self.next_btn.set_visible(True)
            self.next_btn.set_label("Installing...")
            self.next_btn.set_sensitive(False)
        elif page == "ready":
            self.footer_status.set_visible(False)
            self.back_btn.set_visible(False)
            self.next_btn.set_visible(True)
            self.next_btn.set_label("Reboot now")
            self.next_btn.set_sensitive(True)
        elif page == "review":
            self.footer_status.set_visible(False)
            self.back_btn.set_visible(True)
            self.back_btn.set_sensitive(True)
            self.next_btn.set_visible(True)
            self.next_btn.set_label("Install Quartz")
            self.next_btn.set_sensitive(self._validate_inputs())
        else:
            self.footer_status.set_visible(False)
            self.back_btn.set_visible(self._current_step > 0)
            self.back_btn.set_sensitive(self._current_step > 0)
            self.next_btn.set_visible(True)
            self.next_btn.set_label("Continue")
            self.next_btn.set_sensitive(self._validate_inputs())

    def _update_context_rail(self) -> None:
        if not hasattr(self, "context_rail"):
            return
        source = "Online install" if self.online_install else "Offline medium"
        if getattr(self, "selected_disk", None) is not None:
            drive = f"{self.selected_disk.path} · {human_bytes(self.selected_disk.size)}"
            drive_ready = True
        else:
            drive = "Choose a drive"
            drive_ready = False
        username = self.username_entry.get_text() if hasattr(self, "username_entry") else ""
        account = username or "No account yet"
        theme = {"dark": "Dark", "amoled": "AMOLED", "light": "Light"}.get(
            self.scheme_selected, "Dark"
        )
        look = f"{theme} · {self.accent_selected.title()}"
        tier = self.tier_selected.title()
        if hasattr(self, "sub_checks"):
            bundles, pkg_pairs = self.selected_items()
            if self.online_install:
                apps = f"{len(pkg_pairs)} apps" if pkg_pairs else "No extras"
            else:
                apps = "Included offline"
        else:
            apps = "Included offline"
        self.context_rail.update(
            source,
            drive,
            account,
            look,
            tier,
            apps,
            drive_ready=drive_ready,
            source_online=self.online_install,
        )

    def _sync_appearance_preview(self) -> None:
        return

    def _cycle_accent(self) -> None:
        names = [name for name, _color in ACCENTS]
        try:
            index = names.index(self.accent_selected)
        except ValueError:
            index = 0
        next_name = names[(index + 1) % len(names)]
        for name, button in self.accent_buttons:
            if name == next_name:
                button.set_active(True)
                break
        self._sync_appearance_preview()

    def _open_wifi_dialog(self) -> None:
        ifaces = []
        try:
            for name in sorted(os.listdir("/sys/class/net")):
                if os.path.isdir(f"/sys/class/net/{name}/wireless"):
                    ifaces.append(name)
        except OSError:
            pass
        dlg = Gtk.Window(transient_for=self, modal=True, title="Connect to Wi-Fi")
        dlg.set_default_size(420, 260)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_margin_top(16)
        box.set_margin_bottom(16)
        box.set_margin_start(16)
        box.set_margin_end(16)

        if not ifaces:
            box.append(Gtk.Label(label="No wireless network interfaces were detected.", xalign=0, wrap=True))
            close_b = Gtk.Button(label="Close")
            close_b.connect("clicked", lambda _b: dlg.close())
            box.append(close_b)
            dlg.set_child(box)
            dlg.present()
            return

        iface_dd = Gtk.DropDown.new_from_strings(ifaces)
        ssid_entry = Gtk.Entry(placeholder_text="Network SSID")
        pass_entry = Gtk.PasswordEntry()
        pass_entry.set_show_peek_icon(True)
        status_lbl = Gtk.Label(label="", xalign=0, wrap=True)
        status_lbl.add_css_class("quartz-muted")

        box.append(Gtk.Label(label="Wireless interface", xalign=0))
        box.append(iface_dd)
        box.append(Gtk.Label(label="Wi-Fi SSID", xalign=0))
        box.append(ssid_entry)
        box.append(Gtk.Label(label="Passphrase (leave blank for open network)", xalign=0))
        box.append(pass_entry)
        box.append(status_lbl)

        btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
        cancel_b = Gtk.Button(label="Cancel")
        cancel_b.connect("clicked", lambda _b: dlg.close())
        conn_b = Gtk.Button(label="Connect")
        conn_b.add_css_class("suggested-action")
        btns.append(cancel_b)
        btns.append(conn_b)
        box.append(btns)
        dlg.set_child(box)

        def do_connect(_b) -> None:
            iface = ifaces[iface_dd.get_selected()]
            ssid = ssid_entry.get_text().strip()
            psk = pass_entry.get_text()
            if not ssid:
                status_lbl.set_text("Enter an SSID.")
                return
            conn_b.set_sensitive(False)
            status_lbl.set_text(f"Connecting {iface} to {ssid}...")

            def worker() -> None:
                subprocess.run(["ip", "link", "set", iface, "up"], check=False)
                cfg = "/run/quartz-wpa.conf"
                with open(cfg, "w", encoding="utf-8") as fh:
                    if psk:
                        res = subprocess.run(["wpa_passphrase", ssid, psk], capture_output=True, text=True, check=False)
                        fh.write(res.stdout)
                    else:
                        fh.write(f'network={{\n    ssid="{ssid}"\n    key_mgmt=NONE\n}}\n')
                subprocess.run(["pkill", "-f", f"wpa_supplicant.*{iface}"], check=False)
                subprocess.run(["wpa_supplicant", "-B", "-i", iface, "-c", cfg], check=False)
                dhcp = subprocess.run(
                    ["udhcpc", "-t", "5", "-T", "2", "-n", "-q", "-i", iface, "-s", "/etc/udhcpc.script"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                GLib.idle_add(finish, dhcp.returncode == 0, dhcp.stderr.strip())

            def finish(ok: bool, err: str) -> bool:
                if ok:
                    status_lbl.set_text(f"Connected {iface} to {ssid}.")
                    GLib.timeout_add(900, lambda: (dlg.close(), False)[1])
                else:
                    conn_b.set_sensitive(True)
                    status_lbl.set_text(f"Connection failed: {err or 'check SSID/passphrase'}")
                return False

            threading.Thread(target=worker, daemon=True).start()

        conn_b.connect("clicked", do_connect)
        pin_tree_cursors(dlg)
        dlg.present()

    def _copy_system_report(self, _button=None) -> None:
        storage = read_storage_info()
        mem_total, mem_avail = _read_proc_meminfo()
        target = (
            f"{self.selected_disk.path} ({human_bytes(self.selected_disk.size)})"
            if getattr(self, "selected_disk", None) is not None
            else "not selected"
        )
        report = "\n".join(
            [
                "Quartz system report",
                f"Host: {detect_host_label()}",
                f"Kernel: {platform.release()} ({platform.machine()})",
                f"Platform: {platform.platform()}",
                f"Memory: {human_bytes(mem_avail)} free of {human_bytes(mem_total)}",
                f"Live storage: {storage.device or 'unknown'} · {storage.filesystem or 'unknown'} · "
                f"{human_bytes(storage.free)} free of {human_bytes(storage.total)}",
                f"Target drive: {target}",
                f"Source: {'online' if self.online_install else 'offline medium'}",
                f"Installation tier: {self.tier_selected}",
            ]
        )
        try:
            display = Gdk.Display.get_default()
            if display is None:
                raise RuntimeError("no display")
            clipboard = display.get_clipboard()
            if hasattr(clipboard, "set_text"):
                clipboard.set_text(report)
            else:
                clipboard.set(text=report)
            if hasattr(self, "help_btn"):
                self.help_btn.set_label("Copied system report")
        except Exception:
            if hasattr(self, "help_btn"):
                self.help_btn.set_label("Copy failed")
        GLib.timeout_add(1800, self._restore_help_label)

    def _restore_help_label(self) -> bool:
        if hasattr(self, "help_btn"):
            self.help_btn.set_label("? Tips")
        return GLib.SOURCE_REMOVE

    def _show_help(self) -> None:
        win = Gtk.Window(
            title="Installer help",
            transient_for=self,
            modal=True,
            default_width=620,
            default_height=560,
        )
        win.add_css_class("quartz-canvas-base")
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        outer.set_margin_top(18)
        outer.set_margin_bottom(18)
        outer.set_margin_start(20)
        outer.set_margin_end(20)
        title = Gtk.Label(label="You are in control", xalign=0)
        title.add_css_class("quartz-page-title")
        subtitle = Gtk.Label(
            label=(
                "Move through setup in any order. Nothing is written to disk until you press "
                "Install Quartz on the final review page."
            ),
            xalign=0,
            wrap=True,
        )
        subtitle.add_css_class("quartz-muted")
        outer.append(title)
        outer.append(subtitle)

        card = GlassCard(spacing=2)
        rows = [
            ("Enter", "Continue to the next step"),
            ("Esc", "Go back one step"),
            ("1 – 7", "Jump straight to any setup step"),
            ("F1 or ?", "Open this help"),
            ("Shift + F10", "Open a live root terminal"),
            ("Ctrl + L", "Show or hide the installation log"),
        ]
        for keys, description in rows:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            row.add_css_class("quartz-shortcut-row")
            key_label = Gtk.Label(label=keys)
            key_label.add_css_class("quartz-shortcut-key")
            key_label.set_size_request(118, -1)
            row.append(key_label)
            text = Gtk.Label(label=description, xalign=0, wrap=True, hexpand=True)
            row.append(text)
            card.append(row)
        outer.append(card)

        tip = Gtk.Label(
            label=(
                "Tip: use the step list on the left (or press 1 – 7) to jump between setup pages, "
                "and toggle dark or light mode from the bottom-left bar. On the Software step, "
                "selecting Online reveals the Select a desktop sidepane for desktop environments, "
                "window managers, or a headless TTY install."
            ),
            xalign=0,
            wrap=True,
        )
        tip.add_css_class("quartz-info-banner")
        outer.append(tip)

        close = Gtk.Button(label="Got it")
        close.add_css_class("quartz-btn-primary")
        close.set_halign(Gtk.Align.END)
        close.connect("clicked", lambda _button: win.close())
        outer.append(close)
        win.set_child(outer)
        pin_tree_cursors(win)
        win.present()

    def _show_core_dialog(self) -> None:
        win = Gtk.Window(
            title="Inside Quartz",
            transient_for=self,
            modal=True,
            default_width=760,
            default_height=720,
        )
        win.add_css_class("quartz-canvas-base")
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        outer.set_margin_top(16)
        outer.set_margin_bottom(16)
        outer.set_margin_start(18)
        outer.set_margin_end(18)
        title = Gtk.Label(label="Isolation you can see", xalign=0)
        title.add_css_class("quartz-page-title")
        subtitle = Gtk.Label(
            label=(
                "Quartz treats each workload as its own domain. Namespaces, cgroups, "
                "an egress proxy and a policy engine cooperate instead of trusting one boundary."
            ),
            xalign=0,
            wrap=True,
        )
        subtitle.add_css_class("quartz-muted")
        outer.append(title)
        outer.append(subtitle)

        boundaries = GlassCard(spacing=10)
        layers = [
            (
                "folder-symbolic",
                "Filesystem",
                "Each domain sees only its own mount view; host paths are never shared by default.",
            ),
            (
                "application-x-executable-symbolic",
                "Processes",
                "PID and IPC namespaces keep workloads from inspecting or signalling each other.",
            ),
            (
                "network-wired-symbolic",
                "Network",
                "Outbound traffic passes an allow-list proxy; loopback and raw sockets are denied.",
            ),
            (
                "utilities-system-monitor-symbolic",
                "Resources",
                "CPU, memory and I/O budgets are enforced with cgroups instead of good intentions.",
            ),
            (
                "security-high-symbolic",
                "Audit",
                "Every lifecycle action is appended to a tamper-evident audit chain.",
            ),
        ]
        for icon_name, heading, body in layers:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.append(IconTile(icon_name, 34, 15))
            text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
            label = Gtk.Label(label=heading, xalign=0)
            label.add_css_class("quartz-switch-title")
            detail = Gtk.Label(label=body, xalign=0, wrap=True)
            detail.add_css_class("quartz-muted")
            text.append(label)
            text.append(detail)
            row.append(text)
            boundaries.append(row)
        outer.append(boundaries)
        points = Gtk.Label(
            label=(
                "•  Filesystem, process and network views are namespaced per domain.\n"
                "•  CPU, memory and I/O limits are enforced with cgroups and budgets.\n"
                "•  Outbound traffic goes through an allow-list proxy, and loopback is denied by default.\n"
                "•  Every lifecycle action is recorded in the tamper-evident audit chain."
            ),
            xalign=0,
            wrap=True,
        )
        points.add_css_class("quartz-muted")
        outer.append(points)

        close = Gtk.Button(label="Back to setup")
        close.add_css_class("quartz-btn-primary")
        close.set_halign(Gtk.Align.END)
        close.connect("clicked", lambda _button: win.close())
        outer.append(close)
        win.set_child(outer)
        pin_tree_cursors(win)
        win.present()

    def _on_same_root_toggled(self, active: bool) -> None:
        self.root_password_entry.set_sensitive(not active)
        self._validate_inputs()

    def _account_valid(self) -> bool:
        if not hasattr(self, "username_entry"):
            return True
        password = self.password_entry.get_text()
        root_ok = (
            self.same_root_pw.get_active()
            or len(self.root_password_entry.get_text()) >= 8
        )
        return (
            self.username_entry.is_valid()
            and len(password) >= 8
            and password == self.password_confirm.get_text()
            and root_ok
            and self.git_email_entry.is_valid()
        )

    def _all_valid(self) -> bool:
        return (
            self.nick_entry.is_valid()
            and self.git_email_entry.is_valid()
            and self._page_valid("storage")
            and self._account_valid()
        )

    def _page_valid(self, page: str) -> bool:
        if page == "welcome":
            return self.nick_entry.is_valid()
        if page == "storage":
            return (
                self.selected_disk is not None
                and self.disk_confirm.get_text() == self.selected_disk.path
                and (
                    not getattr(self, "encrypt_switch", None)
                    or not self.encrypt_switch.get_active()
                    or len(self.encrypt_pass_entry.get_text()) >= 8
                )
            )
        if page == "account":
            return self._account_valid()
        if page in ("appearance", "security", "profiles"):
            return True
        return self._all_valid()

    def _page_hint(self, page: str) -> str:
        if page == "welcome" and not self.nick_entry.is_valid():
            return "Enter a valid device hostname."
        if page == "storage":
            if self.selected_disk is None:
                return "Select a target disk."
            if self.disk_confirm.get_text() != self.selected_disk.path:
                return f"Type {self.selected_disk.path} to confirm."
        if page == "account":
            if not self.username_entry.is_valid():
                return "Enter a valid login name."
            pw = self.password_entry.get_text()
            if len(pw) < 8:
                return "Password must be at least 8 characters."
            if pw != self.password_confirm.get_text():
                return "Passwords do not match."
            if not self.same_root_pw.get_active() and len(self.root_password_entry.get_text()) < 8:
                return "Root password must be at least 8 characters."
            if not self.git_email_entry.is_valid():
                return "Enter a valid Git email address."
        return ""

    def _validate_inputs(self) -> bool:
        valid = self._page_valid(self._current_page)
        if not self.installing and self._current_page not in ("ready", "installing"):
            self.next_btn.set_sensitive(valid)
            if hasattr(self, "footer_status"):
                self.footer_status.set_text("" if valid else self._page_hint(self._current_page))
        self._update_context_rail()
        self._sync_appearance_preview()
        return valid

    def on_next(self, _button=None) -> None:
        if self.installing:
            return
        if self._current_page == "ready":
            self._enter_desktop()
            return
        if self._current_page == "review":
            self.on_apply()
            return
        if not self._validate_inputs():
            page = self._current_page
            if page == "welcome":
                self.nick_entry.show_validation()
            elif page == "storage":
                self.disk_confirm.show_validation()
            elif page == "account":
                self.username_entry.show_validation()
                self.password_entry.show_validation()
                self.password_confirm.show_validation()
                self.root_password_entry.show_validation()
                self.git_email_entry.show_validation()
            return
        if self._editing_from_review:
            self._editing_from_review = False
            self._select_step(len(STEPS) - 1, "review")
            return
        if self._current_step < len(STEPS) - 1:
            self._select_step(self._current_step + 1)

    def on_back(self, _button=None) -> None:
        if self.installing or self._current_page == "ready":
            return
        if self._current_page == "review":
            self._select_step(5, "profiles")
            return
        if self._editing_from_review:
            self._editing_from_review = False
            self._select_step(len(STEPS) - 1, "review")
            return
        if self._current_step > 0:
            self._select_step(self._current_step - 1)

    def _edit_from_review(self, step: int) -> None:
        self._editing_from_review = True
        self._select_step(step, STEPS[step].id)

    def _on_open_partition_tool(self, _button=None) -> None:
        self._open_partition_tool_dialog()

    def _open_partition_tool_dialog(self) -> None:
        disks = list_target_disks(self.media_root)
        if not disks:
            self._launch_terminal()
            return

        dlg_w, dlg_h = self._clamped_dialog_size(860, 560)
        win = Gtk.Window(
            title="Easy Partition Tool",
            transient_for=self,
            default_width=dlg_w,
            default_height=dlg_h,
        )
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        root.set_margin_top(14)
        root.set_margin_bottom(14)
        root.set_margin_start(14)
        root.set_margin_end(14)

        top_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        top_bar.append(Gtk.Label(label="Drive:", xalign=0))
        disk_labels = [f"{d.model} ({d.path}) - {human_bytes(d.size)}" for d in disks]
        disk_dd = Gtk.DropDown.new_from_strings(disk_labels)
        disk_dd.set_hexpand(True)
        if self.selected_disk is not None:
            for idx, d in enumerate(disks):
                if d.path == self.selected_disk.path:
                    disk_dd.set_selected(idx)
                    break
        top_bar.append(disk_dd)

        auto_btn = Gtk.Button(label="Auto-Setup Drive (Guided)")
        auto_btn.add_css_class("quartz-btn-primary")
        top_bar.append(auto_btn)

        adv_btn = Gtk.Button(label="Advanced (cfdisk)")
        adv_btn.add_css_class("quartz-btn-ghost")
        top_bar.append(adv_btn)
        root.append(top_bar)

        hint = Gtk.Label(
            label="Pick a partition to use for System (/) and EFI Boot (/boot/efi), or click Auto-Setup Drive for a 1-click GPT layout.",
            xalign=0,
            wrap=True,
        )
        hint.add_css_class("quartz-muted")
        root.append(hint)

        bar_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        bar_box.set_size_request(-1, 34)
        root.append(bar_box)

        scroller = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
        part_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        scroller.set_child(part_list)
        root.append(scroller)

        status_lbl = Gtk.Label(label="", xalign=0, wrap=True)
        status_lbl.add_css_class("quartz-muted")
        root.append(status_lbl)

        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        add_btn = Gtk.Button(label="+ New Partition")
        add_btn.add_css_class("quartz-btn-secondary")
        edit_btn = Gtk.Button(label="Assign / Format")
        edit_btn.add_css_class("quartz-btn-secondary")
        del_btn = Gtk.Button(label="- Delete")
        del_btn.add_css_class("quartz-btn-ghost")
        spacer = Gtk.Box(hexpand=True)
        cancel_btn = Gtk.Button(label="Cancel")
        cancel_btn.add_css_class("quartz-btn-ghost")
        apply_btn = Gtk.Button(label="Use These Partitions")
        apply_btn.add_css_class("quartz-btn-primary")
        for b in (add_btn, edit_btn, del_btn, spacer, cancel_btn, apply_btn):
            btn_row.append(b)
        root.append(btn_row)
        win.set_child(root)

        state: dict = {
            "parts": [],
            "selected": None,
            "roles": {},
            "format": {},
            "fs": {},
        }
        if self.custom_root_part:
            state["roles"][self.custom_root_part] = "/"
            state["format"][self.custom_root_part] = self.custom_format_root
            state["fs"][self.custom_root_part] = self.fs_seg.get_selected() or "btrfs"
        if self.custom_esp_part:
            state["roles"][self.custom_esp_part] = "/boot/efi"
        if self.custom_home_part:
            state["roles"][self.custom_home_part] = "/home"

        def current_disk() -> DiskInfo:
            return disks[disk_dd.get_selected()]

        def read_partitions(disk_path: str) -> list[dict]:
            res = subprocess.run(
                ["lsblk", "-J", "-b", "-o", "NAME,PATH,SIZE,FSTYPE,PARTN,PARTTYPENAME,MOUNTPOINT", disk_path],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if res.returncode != 0 or not res.stdout.strip():
                return []
            try:
                data = json.loads(res.stdout)
            except ValueError:
                return []
            devs = data.get("blockdevices", [])
            if not devs:
                return []
            return devs[0].get("children", []) or []

        def refresh_view() -> None:
            for child in list(bar_box):
                bar_box.remove(child)
            for child in list(part_list):
                part_list.remove(child)
            d = current_disk()
            parts = read_partitions(d.path)
            state["parts"] = parts
            if not parts:
                lbl = Gtk.Label(
                    label="This drive has no partitions yet. Click 'Auto-Setup Drive (Guided)' or '+ New Partition'.",
                    xalign=0,
                    wrap=True,
                )
                lbl.add_css_class("quartz-muted")
                part_list.append(lbl)
                bar_lbl = Gtk.Label(label=f"Unallocated: {human_bytes(d.size)}", hexpand=True)
                bar_lbl.add_css_class("quartz-card")
                bar_box.append(bar_lbl)
                state["selected"] = None
                return

            used_bytes = sum(int(p.get("size") or 0) for p in parts)
            for p in parts:
                sz = int(p.get("size") or 0)
                fs = p.get("fstype") or "unformatted"
                name = p.get("name") or p.get("path")
                chip = Gtk.Label(label=f"{name}\n{fs} ({human_bytes(sz)})", hexpand=True)
                chip.add_css_class("quartz-card")
                bar_box.append(chip)
            if d.size > used_bytes + (8 * 1024 * 1024):
                free_b = d.size - used_bytes
                chip = Gtk.Label(label=f"Free\n{human_bytes(free_b)}", hexpand=True)
                chip.add_css_class("quartz-muted")
                bar_box.append(chip)

            group = None
            first_path = None
            for p in parts:
                ppath = p.get("path") or f"/dev/{p.get('name')}"
                if first_path is None:
                    first_path = ppath
                sz = int(p.get("size") or 0)
                fs = state["fs"].get(ppath) or p.get("fstype") or "unformatted"
                role = state["roles"].get(ppath, "Unused")
                fmt = "Format" if state["format"].get(ppath, role == "/") else "Keep"
                title = f"{ppath}  ({human_bytes(sz)})"
                subtitle = f"Filesystem: {fs}  ·  Mount: {role}  ·  {fmt}"
                card = ChoiceCard(ppath, title, subtitle, "quartz-disk-symbolic")
                if group is None:
                    group = card
                else:
                    card.set_group(group)
                if state["selected"] == ppath:
                    card.set_active(True)
                card.connect("toggled", lambda b, path=ppath: state.__setitem__("selected", path) if b.get_active() else None)
                part_list.append(card)
            if state["selected"] is None and first_path:
                state["selected"] = first_path
                if group is not None:
                    group.set_active(True)

        def on_auto_setup(_b=None) -> None:
            d = current_disk()
            status_lbl.set_text(f"Partitioning {d.path} with GPT (128 MiB EFI + Root)...")
            for part in state["parts"]:
                pp = part.get("path") or f"/dev/{part.get('name')}"
                if pp:
                    subprocess.run(["umount", "-R", pp], stderr=subprocess.DEVNULL, check=False)
                    subprocess.run(["swapoff", pp], stderr=subprocess.DEVNULL, check=False)
            script = "label: gpt\nsize=128MiB, type=uefi\ntype=linux\n"
            res = subprocess.run(["/sbin/sfdisk", "--lock=yes", d.path], input=script, text=True, capture_output=True)
            if res.returncode != 0:
                status_lbl.set_text(f"Partitioning failed: {res.stderr.strip()}")
                return
            subprocess.run(["/sbin/blockdev", "--rereadpt", d.path], check=False)
            time.sleep(0.5)
            parts = read_partitions(d.path)
            if len(parts) >= 2:
                esp_p = parts[0].get("path")
                root_p = parts[1].get("path")
                mkfs_res = subprocess.run(["/sbin/mkfs.fat", "-F", "32", esp_p], capture_output=True, text=True, check=False)
                if mkfs_res.returncode != 0:
                    status_lbl.set_text(f"EFI format failed: {mkfs_res.stderr.strip()}")
                    return
                state["roles"] = {esp_p: "/boot/efi", root_p: "/"}
                state["format"] = {root_p: True, esp_p: False}
                state["fs"] = {esp_p: "vfat", root_p: self.fs_seg.get_selected() or "btrfs"}
                status_lbl.set_text(f"Ready: {esp_p} -> /boot/efi, {root_p} -> /")
            refresh_view()

        def on_add_part(_b=None) -> None:
            d = current_disk()
            dlg = Gtk.Window(title="New Partition", transient_for=win, modal=True, default_width=380)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
            box.set_margin_top(14)
            box.set_margin_bottom(14)
            box.set_margin_start(14)
            box.set_margin_end(14)
            size_entry = Gtk.Entry()
            pin_widget_cursor(size_entry, "text", fallback="xterm")
            size_entry.set_placeholder_text("Size in MiB (leave blank for all free space)")
            fs_dd = Gtk.DropDown.new_from_strings(["btrfs", "ext4", "xfs", "vfat (EFI)"])
            role_dd = Gtk.DropDown.new_from_strings(["/", "/boot/efi", "/home", "Unused"])
            box.append(Gtk.Label(label="Size (MiB, optional):", xalign=0))
            box.append(size_entry)
            box.append(Gtk.Label(label="Filesystem:", xalign=0))
            box.append(fs_dd)
            box.append(Gtk.Label(label="Use as (Mount point):", xalign=0))
            box.append(role_dd)
            ok_b = Gtk.Button(label="Create Partition")
            ok_b.add_css_class("quartz-btn-primary")
            box.append(ok_b)
            dlg.set_child(box)

            def do_create(_btn=None) -> None:
                sz = size_entry.get_text().strip()
                if sz and (not sz.isdigit() or int(sz) <= 0):
                    status_lbl.set_text("Enter a positive partition size in MiB, or leave blank for all free space.")
                    return
                fs_choice = ["btrfs", "ext4", "xfs", "vfat"][fs_dd.get_selected()]
                role_choice = ["/", "/boot/efi", "/home", "Unused"][role_dd.get_selected()]
                ptype = "uefi" if (fs_choice == "vfat" or role_choice == "/boot/efi") else "linux"
                line = f"size={sz}MiB, type={ptype}\n" if sz else f"type={ptype}\n"
                if not state["parts"]:
                    line = "label: gpt\n" + line
                    cmd = ["/sbin/sfdisk", "--lock=yes", d.path]
                else:
                    cmd = ["/sbin/sfdisk", "--append", "--lock=yes", d.path]
                res = subprocess.run(cmd, input=line, text=True, capture_output=True)
                if res.returncode != 0:
                    status_lbl.set_text(f"Create failed: {res.stderr.strip()}")
                    dlg.close()
                    return
                subprocess.run(["/sbin/blockdev", "--rereadpt", d.path], check=False)
                time.sleep(0.5)
                new_parts = read_partitions(d.path)
                if new_parts:
                    new_p = new_parts[-1].get("path")
                    mkfs_cmd: list[str] | None = None
                    if fs_choice == "vfat":
                        mkfs_cmd = ["/sbin/mkfs.fat", "-F", "32", new_p]
                    elif fs_choice == "ext4":
                        mkfs_cmd = ["/sbin/mke2fs", "-q", "-t", "ext4", new_p]
                    elif fs_choice == "xfs" and os.path.exists("/sbin/mkfs.xfs"):
                        mkfs_cmd = ["/sbin/mkfs.xfs", "-f", new_p]
                    elif fs_choice == "btrfs" and os.path.exists("/sbin/mkfs.btrfs"):
                        mkfs_cmd = ["/sbin/mkfs.btrfs", "-f", new_p]
                    if mkfs_cmd is not None:
                        mkfs_res = subprocess.run(mkfs_cmd, capture_output=True, text=True, check=False)
                        if mkfs_res.returncode != 0:
                            status_lbl.set_text(f"Format failed on {new_p}: {mkfs_res.stderr.strip()}")
                            dlg.close()
                            refresh_view()
                            return
                    if role_choice != "Unused":
                        for k, v in list(state["roles"].items()):
                            if v == role_choice:
                                del state["roles"][k]
                        state["roles"][new_p] = role_choice
                        state["format"][new_p] = role_choice == "/"
                        state["fs"][new_p] = fs_choice
                dlg.close()
                refresh_view()

            ok_b.connect("clicked", do_create)
            pin_tree_cursors(dlg)
            dlg.present()

        def on_edit_part(_b=None) -> None:
            ppath = state.get("selected")
            if not ppath:
                status_lbl.set_text("Select a partition first.")
                return
            dlg = Gtk.Window(title=f"Configure {ppath}", transient_for=win, modal=True, default_width=360)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
            box.set_margin_top(14)
            box.set_margin_bottom(14)
            box.set_margin_start(14)
            box.set_margin_end(14)
            role_opts = ["/", "/boot/efi", "/home", "Unused"]
            role_dd = Gtk.DropDown.new_from_strings(role_opts)
            cur_role = state["roles"].get(ppath, "Unused")
            if cur_role in role_opts:
                role_dd.set_selected(role_opts.index(cur_role))
            fs_opts = ["btrfs", "ext4", "xfs", "vfat"]
            fs_dd = Gtk.DropDown.new_from_strings(fs_opts)
            cur_fs = state["fs"].get(ppath, "btrfs")
            if cur_fs in fs_opts:
                fs_dd.set_selected(fs_opts.index(cur_fs))
            fmt_cb = Gtk.CheckButton(label="Format partition before installing")
            # Keep data by default: only the root partition is formatted unless
            # the person explicitly asks for it.
            fmt_cb.set_active(state["format"].get(ppath, False))
            save_b = Gtk.Button(label="Save")
            save_b.add_css_class("quartz-btn-primary")
            for w in (Gtk.Label(label="Mount point:", xalign=0), role_dd, Gtk.Label(label="Filesystem:", xalign=0), fs_dd, fmt_cb, save_b):
                box.append(w)
            dlg.set_child(box)

            def do_save(_btn=None) -> None:
                r_val = role_opts[role_dd.get_selected()]
                f_val = fs_opts[fs_dd.get_selected()]
                if r_val == "Unused":
                    state["roles"].pop(ppath, None)
                else:
                    for k, v in list(state["roles"].items()):
                        if v == r_val:
                            del state["roles"][k]
                    state["roles"][ppath] = r_val
                state["fs"][ppath] = f_val
                state["format"][ppath] = fmt_cb.get_active()
                dlg.close()
                refresh_view()

            save_b.connect("clicked", do_save)
            pin_tree_cursors(dlg)
            dlg.present()

        def on_del_part(_b=None) -> None:
            ppath = state.get("selected")
            d = current_disk()
            if not ppath:
                return
            # Partition names are not just digits on NVMe/mmc devices
            # (nvme0n1p2 -> 2, not 012). Ask lsblk for the real number.
            selected = next(
                (p for p in state["parts"] if (p.get("path") or f"/dev/{p.get('name')}") == ppath),
                None,
            )
            num = str(selected.get("partn")) if selected and selected.get("partn") else ""
            if not num:
                match = re.search(r"(\d+)$", ppath)
                num = match.group(1) if match else ""
            if not num:
                return
            subprocess.run(["/sbin/sfdisk", "--delete", d.path, num], check=False)
            subprocess.run(["/sbin/blockdev", "--rereadpt", d.path], check=False)
            state["roles"].pop(ppath, None)
            state["selected"] = None
            time.sleep(0.4)
            refresh_view()

        def on_apply_parts(_b=None) -> None:
            d = current_disk()
            root_p = next((p for p, r in state["roles"].items() if r == "/"), "")
            esp_p = next((p for p, r in state["roles"].items() if r == "/boot/efi"), "")
            home_p = next((p for p, r in state["roles"].items() if r == "/home"), "")
            if not root_p:
                status_lbl.set_text("Please assign at least one partition as '/' (System Root).")
                return
            self._applying_custom_parts = True
            try:
                self._refresh_disks()
                for disk, card in self.disk_cards:
                    if disk.path == d.path:
                        card.set_active(True)
                        self.selected_disk = disk
                        break
                self.custom_root_part = root_p
                self.custom_esp_part = esp_p
                self.custom_home_part = home_p
                self.custom_format_root = state["format"].get(root_p, True)
                self.custom_format_esp = state["format"].get(esp_p, False) if esp_p else False
                self.custom_format_home = state["format"].get(home_p, False) if home_p else False
                chosen_fs = state["fs"].get(root_p)
                if chosen_fs in ("btrfs", "ext4", "xfs"):
                    self.fs_seg.set_selected(chosen_fs)
                summary = f"Custom partitions: / -> {root_p}"
                if esp_p:
                    summary += f" · /boot/efi -> {esp_p}"
                if home_p:
                    summary += f" · /home -> {home_p}"
                self.custom_part_label.set_text(summary)
                self.custom_part_box.set_visible(True)
                self.disk_confirm.entry.set_text(d.path)
            finally:
                self._applying_custom_parts = False
            self._validate_inputs()
            win.close()

        disk_dd.connect("notify::selected", lambda _dd, _p: refresh_view())
        auto_btn.connect("clicked", on_auto_setup)
        adv_btn.connect("clicked", lambda _b: self._launch_terminal([shutil.which("cfdisk") or "/sbin/cfdisk", current_disk().path]))
        add_btn.connect("clicked", on_add_part)
        edit_btn.connect("clicked", on_edit_part)
        del_btn.connect("clicked", on_del_part)
        cancel_btn.connect("clicked", lambda _b: win.close())
        apply_btn.connect("clicked", on_apply_parts)

        refresh_view()
        pin_tree_cursors(win)
        win.present()

    def _launch_terminal(self, command: list[str] | None = None) -> None:
        env = os.environ.copy()
        env["PATH"] = "/bin:/sbin:/usr/bin:/usr/sbin"
        env.setdefault("SHELL", "/bin/sh")
        env.setdefault("HOME", "/root")
        if env.get("LANG", "C") in ("", "C", "POSIX"):
            env["LANG"] = "C.UTF-8"
        if env.get("LC_ALL", "C") in ("", "C", "POSIX"):
            env["LC_ALL"] = "C.UTF-8"
        env["TERM"] = env.get("TERM") or "xterm-256color"
        if command is None:
            self._open_builtin_terminal(None, env)
            return
        for terminal in ("foot", "kgx", "gnome-terminal", "xterm"):
            path = shutil.which(terminal, path=env["PATH"])
            if not path:
                continue
            argv = [path]
            if command:
                if terminal in ("foot", "xterm"):
                    argv.extend(command)
                else:
                    argv.append("--")
                    argv.extend(command)
            elif terminal == "foot":
                argv.append("/bin/sh")
            try:
                proc = subprocess.Popen(argv, env=env, start_new_session=True)
                time.sleep(0.15)
                if proc.poll() not in (None, 0):
                    continue
            except OSError:
                continue
            return
        self._open_builtin_terminal(command, env)

    def _open_builtin_terminal(
        self, command: list[str] | None = None, env: dict[str, str] | None = None
    ) -> None:
        # Floating draggable overlay inside the installer window so dragging
        # works even inside cage (which has no window manager titlebars).
        mon_w, mon_h = self._monitor_geometry()
        win_w = self.get_width() or mon_w
        win_h = self.get_height() or mon_h
        term_w, term_h = self._clamped_dialog_size(860, 520)
        term_w = max(360, min(term_w, max(360, win_w - 24)))
        term_h = max(220, min(term_h, max(220, win_h - 24)))
        start_x = max(8, (win_w - term_w) // 2)
        start_y = max(8, (win_h - term_h) // 2)

        fixed = Gtk.Fixed()
        fixed.set_hexpand(True)
        fixed.set_vexpand(True)
        fixed.set_halign(Gtk.Align.FILL)
        fixed.set_valign(Gtk.Align.FILL)

        panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        panel.add_css_class("quartz-term-panel")
        panel.set_size_request(term_w, term_h)
        panel.set_overflow(Gtk.Overflow.HIDDEN)

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        header.add_css_class("quartz-term-header")
        title_lbl = Gtk.Label(
            label="Quartz Live Shell",
            xalign=0.5,
            hexpand=True,
        )
        title_lbl.add_css_class("quartz-muted")

        min_btn = Gtk.Button()
        min_btn.set_child(Gtk.Image.new_from_icon_name("window-minimize-symbolic"))
        min_btn.set_valign(Gtk.Align.CENTER)
        min_btn.set_halign(Gtk.Align.CENTER)
        min_btn.add_css_class("quartz-win-btn")
        min_btn.set_tooltip_text("Minimize")

        max_icon = Gtk.Image.new_from_icon_name("window-maximize-symbolic")
        max_btn = Gtk.Button()
        max_btn.set_child(max_icon)
        max_btn.set_valign(Gtk.Align.CENTER)
        max_btn.set_halign(Gtk.Align.CENTER)
        max_btn.add_css_class("quartz-win-btn")
        max_btn.set_tooltip_text("Maximize")

        close_btn = Gtk.Button()
        close_btn.set_child(Gtk.Image.new_from_icon_name("window-close-symbolic"))
        close_btn.set_valign(Gtk.Align.CENTER)
        close_btn.set_halign(Gtk.Align.CENTER)
        close_btn.add_css_class("quartz-win-btn")
        close_btn.add_css_class("quartz-win-btn-close")
        close_btn.set_tooltip_text("Close")

        header.append(title_lbl)
        header.append(min_btn)
        header.append(max_btn)
        header.append(close_btn)
        panel.append(header)

        dock_btn = Gtk.Button(label="Quartz Live Shell")
        dock_btn.add_css_class("quartz-term-dock")
        dock_btn.set_halign(Gtk.Align.START)
        dock_btn.set_valign(Gtk.Align.END)
        dock_btn.set_margin_start(16)
        dock_btn.set_margin_bottom(16)
        dock_btn.set_visible(False)
        self.root_overlay.add_overlay(dock_btn)

        scroller = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        view = Gtk.TextView(
            editable=False,
            cursor_visible=True,
            monospace=True,
            wrap_mode=Gtk.WrapMode.CHAR,
        )
        view.add_css_class("quartz-term-view")
        view.set_left_margin(10)
        view.set_right_margin(10)
        view.set_top_margin(8)
        view.set_bottom_margin(8)
        view.set_focusable(True)
        pin_widget_cursor(view, "text", fallback="xterm")
        buf = view.get_buffer()
        scroller.set_child(view)
        panel.append(scroller)

        fixed.put(panel, start_x, start_y)
        pin_tree_cursors(panel)
        pin_tree_cursors(dock_btn)
        self.root_overlay.add_overlay(fixed)

        pos = [float(start_x), float(start_y)]
        drag_origin = [float(start_x), float(start_y)]
        dragging = [False]
        maximized = [False]
        restore_rect = [float(start_x), float(start_y), term_w, term_h]
        drag = Gtk.GestureDrag()

        def on_drag_begin(_g, x: float, y: float) -> None:
            if maximized[0]:
                dragging[0] = False
                return
            lx = x - pos[0]
            ly = y - pos[1]
            hdr_h = max(36.0, float(header.get_height() or 38))
            if 0.0 <= lx <= float(term_w - 110) and 0.0 <= ly <= hdr_h:
                dragging[0] = True
                drag_origin[0], drag_origin[1] = pos[0], pos[1]
            else:
                dragging[0] = False

        def on_drag_update(_g, offset_x: float, offset_y: float) -> None:
            if not dragging[0] or maximized[0]:
                return
            cur_w = self.get_width() or win_w
            cur_h = self.get_height() or win_h
            max_x = max(0.0, float(cur_w - term_w))
            max_y = max(0.0, float(cur_h - term_h))
            nx = max(0.0, min(max_x, drag_origin[0] + offset_x))
            ny = max(0.0, min(max_y, drag_origin[1] + offset_y))
            pos[0], pos[1] = nx, ny
            fixed.move(panel, nx, ny)

        def on_drag_end(_g, _ox: float, _oy: float) -> None:
            dragging[0] = False

        def toggle_maximize(_w=None) -> None:
            if maximized[0]:
                maximized[0] = False
                panel.remove_css_class("quartz-term-maximized")
                rx, ry, rw, rh = restore_rect
                panel.set_size_request(rw, rh)
                pos[0], pos[1] = rx, ry
                fixed.move(panel, rx, ry)
                max_icon.set_from_icon_name("window-maximize-symbolic")
                max_btn.set_tooltip_text("Maximize")
            else:
                restore_rect[0], restore_rect[1], restore_rect[2], restore_rect[3] = (
                    pos[0], pos[1], term_w, term_h
                )
                maximized[0] = True
                panel.add_css_class("quartz-term-maximized")
                cur_w = self.get_width() or win_w
                cur_h = self.get_height() or win_h
                panel.set_size_request(cur_w, cur_h)
                pos[0], pos[1] = 0.0, 0.0
                fixed.move(panel, 0.0, 0.0)
                max_icon.set_from_icon_name("window-restore-symbolic")
                max_btn.set_tooltip_text("Restore")
            view.grab_focus()

        def minimize_term(_w=None) -> None:
            fixed.set_visible(False)
            dock_btn.set_visible(True)

        def restore_term(_w=None) -> None:
            dock_btn.set_visible(False)
            fixed.set_visible(True)
            view.grab_focus()

        header_click = Gtk.GestureClick()
        header_click.connect("pressed", lambda _g, n_press, _x, _y: toggle_maximize() if n_press == 2 else None)
        header.add_controller(header_click)

        drag.connect("drag-begin", on_drag_begin)
        drag.connect("drag-update", on_drag_update)
        drag.connect("drag-end", on_drag_end)
        fixed.add_controller(drag)
        min_btn.connect("clicked", minimize_term)
        max_btn.connect("clicked", toggle_maximize)
        dock_btn.connect("clicked", restore_term)

        ansi_re = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
        master_fd, slave_fd = pty.openpty()
        os.set_blocking(master_fd, False)
        argv = command if command else ["/bin/sh", "-i"]
        term_env = (env or os.environ.copy()).copy()
        term_env.setdefault("TERM", "xterm-256color")
        def make_ctty() -> None:
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            try:
                os.close(master_fd)
            except OSError:
                pass

        proc = subprocess.Popen(
            argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=term_env,
            preexec_fn=make_ctty,
        )
        os.close(slave_fd)

        closed = [False]

        def write_pty(data: bytes) -> None:
            if closed[0]:
                return
            try:
                os.write(master_fd, data)
            except OSError:
                pass

        def append_text(text: str) -> None:
            # Handle clear-screen sequences emitted by clear / Ctrl+L.
            if "\x1b[2J" in text or "\x1b[3J" in text or "\x0c" in text:
                buf.set_text("")
            clean = ansi_re.sub("", text).replace("\r\n", "\n").replace("\r", "")
            clean = clean.replace("\x0c", "")
            chunk: list[str] = []
            for ch in clean:
                if ch in ("\x08", "\x7f"):
                    if chunk:
                        buf.insert(buf.get_end_iter(), "".join(chunk))
                        chunk.clear()
                    end_it = buf.get_end_iter()
                    prev_it = end_it.copy()
                    if prev_it.backward_char():
                        buf.delete(prev_it, end_it)
                else:
                    chunk.append(ch)
            if chunk:
                buf.insert(buf.get_end_iter(), "".join(chunk))
            end_it = buf.get_end_iter()
            buf.place_cursor(end_it)
            mark = buf.create_mark(None, end_it, False)
            view.scroll_to_mark(mark, 0.0, False, 0.0, 1.0)

        def on_pty_io(_source, _cond) -> bool:
            try:
                data = os.read(master_fd, 4096)
            except BlockingIOError:
                return True
            except OSError:
                return False
            if not data:
                return False
            append_text(data.decode("utf-8", errors="replace"))
            return True

        watch_id = GLib.io_add_watch(
            master_fd, GLib.IOCondition.IN | GLib.IOCondition.HUP, on_pty_io
        )

        def cleanup() -> None:
            if closed[0]:
                return
            closed[0] = True
            try:
                GLib.source_remove(watch_id)
            except (ValueError, TypeError):
                pass
            try:
                os.close(master_fd)
            except OSError:
                pass
            if proc.poll() is None:
                proc.terminate()
            self.root_overlay.remove_overlay(fixed)
            self.root_overlay.remove_overlay(dock_btn)

        def send_int(_w=None) -> None:
            try:
                os.killpg(proc.pid, signal.SIGINT)
            except OSError:
                write_pty(b"\x03")
            view.grab_focus()

        def on_term_key(_ctrl, keyval: int, _keycode: int, state) -> bool:
            ctrl_down = bool(state & Gdk.ModifierType.CONTROL_MASK)
            if ctrl_down and Gdk.KEY_a <= keyval <= Gdk.KEY_z:
                write_pty(bytes([keyval - Gdk.KEY_a + 1]))
                return True
            if ctrl_down and Gdk.KEY_A <= keyval <= Gdk.KEY_Z:
                write_pty(bytes([keyval - Gdk.KEY_A + 1]))
                return True
            special = {
                Gdk.KEY_Return: b"\r",
                Gdk.KEY_KP_Enter: b"\r",
                Gdk.KEY_BackSpace: b"\x7f",
                Gdk.KEY_Tab: b"\t",
                Gdk.KEY_ISO_Left_Tab: b"\x1b[Z",
                Gdk.KEY_Escape: b"\x1b",
                Gdk.KEY_Up: b"\x1b[A",
                Gdk.KEY_Down: b"\x1b[B",
                Gdk.KEY_Right: b"\x1b[C",
                Gdk.KEY_Left: b"\x1b[D",
                Gdk.KEY_Home: b"\x1b[H",
                Gdk.KEY_End: b"\x1b[F",
                Gdk.KEY_Delete: b"\x1b[3~",
            }
            if keyval in special:
                write_pty(special[keyval])
                return True
            codepoint = Gdk.keyval_to_unicode(keyval)
            if codepoint >= 32:
                write_pty(chr(codepoint).encode("utf-8"))
                return True
            return False

        key_ctrl = Gtk.EventControllerKey()
        key_ctrl.connect("key-pressed", on_term_key)
        view.add_controller(key_ctrl)

        click_ctrl = Gtk.GestureClick()
        click_ctrl.connect("pressed", lambda _g, _n, _x, _y: view.grab_focus())
        view.add_controller(click_ctrl)

        close_btn.connect("clicked", lambda _b: cleanup())
        view.grab_focus()

    def _on_key_pressed(self, _controller, keyval, _keycode, state) -> bool:
        if keyval == Gdk.KEY_F10 and state & Gdk.ModifierType.SHIFT_MASK:
            self._launch_terminal()
            return True
        if keyval == Gdk.KEY_F1 or keyval == Gdk.KEY_question:
            self._show_help()
            return True
        focus = self.get_focus()
        editing = isinstance(focus, (Gtk.Entry, Gtk.TextView, Gtk.DropDown, Gtk.SpinButton))
        if not editing and Gdk.KEY_1 <= keyval <= Gdk.KEY_7:
            index = keyval - Gdk.KEY_1
            if index < len(STEPS) and not self.installing and self._current_page != "ready":
                self._editing_from_review = False
                self._select_step(index)
                return True
        if keyval == Gdk.KEY_Escape:
            if self._current_page == "installing" and self.log_drawer.is_open():
                self.log_drawer.set_open(False)
                return True
            if not self.installing and self._current_page != "ready":
                self.on_back()
                return True
            return False
        if keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter) and not (state & Gdk.ModifierType.SHIFT_MASK):
            if isinstance(focus, (Gtk.Entry, Gtk.DropDown, Gtk.CheckButton, Gtk.ToggleButton, Gtk.Switch)):
                return False
            self.on_next()
            return True
        if keyval == Gdk.KEY_l and state & Gdk.ModifierType.CONTROL_MASK:
            if self._current_page == "installing":
                self.log_drawer.set_open(not self.log_drawer.is_open())
                return True
        return False

    def _on_close_request(self, _window) -> bool:
        return not self._allow_close

    def _release_session(self) -> None:
        self._lockdown.restore()
        app = self.get_application()
        if app is not None and self._inhibit:
            app.uninhibit(self._inhibit)
            self._inhibit = 0

    # -- selection state --------------------------------------------------

    def _toggle_installer_theme(self) -> None:
        self.installer_light = not self.installer_light
        apply_theme_css(amoled=not self.installer_light, light=self.installer_light)
        if hasattr(self, "theme_icon"):
            self.theme_icon.set_from_icon_name(
                "quartz-theme-dark-symbolic" if self.installer_light else "quartz-theme-light-symbolic"
            )
            self.theme_btn.set_tooltip_text(
                "Switch to dark mode" if self.installer_light else "Switch to light mode"
            )

    def _on_scheme_toggled(self, button: ChoiceCard) -> None:
        if button.get_active():
            self.scheme_selected = button.value
            light = self.scheme_selected == "light"
            amoled = self.scheme_selected == "amoled"
            self.installer_light = light
            apply_theme_css(amoled=amoled or not light, light=light)
            if hasattr(self, "theme_icon"):
                self.theme_icon.set_from_icon_name(
                    "quartz-theme-dark-symbolic" if light else "quartz-theme-light-symbolic"
                )
                self.theme_btn.set_tooltip_text(
                    "Switch to dark mode" if light else "Switch to light mode"
                )
            if amoled:
                self.add_css_class("quartz-amoled")
                self.backdrop.scrim.add_css_class("quartz-scrim-amoled")
            else:
                self.remove_css_class("quartz-amoled")
                self.backdrop.scrim.remove_css_class("quartz-scrim-amoled")
            self._update_context_rail()

    def _on_wallpaper_toggled(self, button: WallpaperSwatch, name: str) -> None:
        if not button.get_active():
            return
        self.wallpaper_selected = name
        if hasattr(self, "backdrop"):
            self.backdrop.set_wallpaper(name)
        self._update_context_rail()

    def _sync_holo_schemes(self) -> None:
        return

    def _on_accent_toggled(self, button: AccentSwatch, name: str) -> None:
        if button.get_active():
            self.accent_selected = name
            self._sync_appearance_preview()
            self._update_context_rail()

    def _on_tier_toggled(self, button: ChoiceCard, value: str) -> None:
        if button.get_active():
            self.tier_selected = value
            self._update_context_rail()

    def _offline_catalog(self) -> dict:
        """Software bundled on the medium, summarized at ISO build time."""
        try:
            data = json.loads(
                Path(media_root(), "setup", "offline-catalog.json").read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _update_offline_note(self) -> None:
        catalog = self._offline_catalog()
        profiles = catalog.get("profiles") or []
        count = catalog.get("package_count")
        highlights: list[str] = []
        for profile in profiles:
            if isinstance(profile, dict):
                for package in (profile.get("packages") or [])[:3]:
                    if package not in highlights:
                        highlights.append(package)
        if profiles:
            detail = (
                f"{count} package(s) across {', '.join(str(p.get('name')) for p in profiles if isinstance(p, dict) and p.get('name'))} "
                "are already part of this image."
                if count
                else "The desktop and bundled apps are already part of this image."
            )
            if highlights:
                detail += " Included: " + ", ".join(highlights[:8]) + "."
        else:
            detail = "The desktop and core applications are already part of this image."
        self.offline_note_title.set_text("Everything you need is on this medium")
        self.offline_note_body.set_text(detail + " Nothing is downloaded.")

    def _build_desktop_sidepane(self) -> Gtk.Widget:
        pane = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        pane.set_size_request(290, -1)
        pane.add_css_class("quartz-right-pane")

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        header_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        title = Gtk.Label(label="Select a desktop", xalign=0)
        title.add_css_class("quartz-brand-title")
        subtitle = Gtk.Label(label="Online install environment", xalign=0)
        subtitle.add_css_class("quartz-brand-sub")
        header_text.append(title)
        header_text.append(subtitle)
        header.append(header_text)

        close_btn = Gtk.Button.new_from_icon_name("window-close-symbolic")
        close_btn.add_css_class("quartz-btn-secondary")
        close_btn.set_tooltip_text("Hide desktop sidepane")
        close_btn.connect("clicked", lambda _b: self._set_desktop_sidepane_open(False))
        header.append(close_btn)
        pane.append(header)

        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_vexpand(True)
        list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)

        categories: list[str] = []
        grouped: dict[str, list[tuple[str, str, str, str, tuple[str, ...], str]]] = {}
        for entry in DESKTOP_CHOICES:
            cat = entry[1]
            if cat not in grouped:
                categories.append(cat)
                grouped[cat] = []
            grouped[cat].append(entry)

        group_head: ChoiceCard | None = None
        for cat in categories:
            section = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            cat_label = Gtk.Label(label=cat.upper(), xalign=0)
            cat_label.add_css_class("quartz-section-label")
            section.append(cat_label)
            for desk_id, _cat, label, desc, _pkgs, _dm in grouped[cat]:
                icon_name = (
                    "utilities-terminal-symbolic"
                    if desk_id == "none"
                    else ("view-grid-symbolic" if _cat == "Window Managers" else "computer-symbolic")
                )
                card = ChoiceCard(desk_id, label, desc, icon_name)
                if group_head is None:
                    group_head = card
                else:
                    card.set_group(group_head)
                card.set_active(desk_id == self.desktop_env_selected)
                card.connect("toggled", self._on_desktop_env_toggled)
                self.desktop_choice_cards[desk_id] = card
                section.append(card)
            list_box.append(section)

        scroller.set_child(list_box)
        pane.append(scroller)
        return pane

    def _set_desktop_sidepane_open(self, open_pane: bool) -> None:
        allow = bool(self.online_install and open_pane)
        self.desktop_sidepane_open = allow
        revealer = getattr(self, "desktop_sidepane_revealer", None)
        if revealer is not None:
            if allow:
                revealer.set_visible(True)
                revealer.set_reveal_child(True)
            else:
                revealer.set_reveal_child(False)
                revealer.set_visible(False)
        if hasattr(self, "desktop_select_btn"):
            self.desktop_select_btn.set_label(
                "Hide desktop pane" if allow else "Select a desktop…"
            )

    def _on_toggle_desktop_sidepane(self, _button: Gtk.Button) -> None:
        if not self.online_install:
            return
        self._set_desktop_sidepane_open(not self.desktop_sidepane_open)

    def _on_desktop_env_toggled(self, button: ChoiceCard) -> None:
        if not button.get_active():
            return
        self.desktop_env_selected = button.value
        choice = desktop_choice_by_id(self.desktop_env_selected)
        if hasattr(self, "desktop_selected_label"):
            self.desktop_selected_label.set_text(f"Selected: {choice[2]}")
        if self._current_page == "review":
            self._refresh_review()

    def _apply_source_mode(self) -> None:
        online = self.online_install
        self.offline_note.set_visible(not online)
        if hasattr(self, "desktop_select_row"):
            self.desktop_select_row.set_visible(online)
        if not online:
            self._set_desktop_sidepane_open(False)
        else:
            self._set_desktop_sidepane_open(self.desktop_sidepane_open)
        for checkbox in self.sub_checks:
            checkbox[3].set_sensitive(online)
        for group_cb, children in self.group_map.values():
            group_cb.set_sensitive(online)
            for checkbox in children:
                checkbox.set_sensitive(online)
        if not online:
            self._clear_profiles(None)
        self.update_selection_summary()
        self._update_context_rail()

    def _on_source_toggled(self, button: ChoiceCard) -> None:
        if not button.get_active():
            return
        self.online_install = button.value == "online"
        if self.online_install:
            self.desktop_sidepane_open = True
        self._apply_source_mode()
        if self._current_page == "review":
            self._refresh_review()

    def _on_password_changed(self, _entry) -> None:
        value = self.password_entry.get_text()
        fraction, label = password_strength(value)
        self.strength_bar.set_fraction(fraction)
        self.strength_label.set_text(label if value else "")
        if self.password_confirm._touched or self.password_confirm.get_text():
            self.password_confirm._validate(show=True)
        self._validate_inputs()

    def _on_group_toggled(self, group_cb: Gtk.CheckButton, prof_id: str) -> None:
        if self._syncing_checks:
            return
        self._syncing_checks = True
        try:
            if group_cb.get_inconsistent():
                group_cb.set_inconsistent(False)
                group_cb.set_active(True)
            state = group_cb.get_active()
            _group, children = self.group_map[prof_id]
            for cb in children:
                cb.set_active(state)
        finally:
            self._syncing_checks = False
        self.update_selection_summary()

    def _on_subgroup_toggled(self, _cb: Gtk.CheckButton, prof_id: str) -> None:
        if self._syncing_checks:
            return
        self._syncing_checks = True
        try:
            group_cb, children = self.group_map[prof_id]
            active_count = sum(1 for child in children if child.get_active())
            if active_count == 0:
                group_cb.set_inconsistent(False)
                group_cb.set_active(False)
            elif active_count == len(children):
                group_cb.set_inconsistent(False)
                group_cb.set_active(True)
            else:
                group_cb.set_inconsistent(True)
        finally:
            self._syncing_checks = False
        self.update_selection_summary()

    def _select_all_profiles(self, _button) -> None:
        self._syncing_checks = True
        try:
            for group_cb, children in self.group_map.values():
                group_cb.set_inconsistent(False)
                group_cb.set_active(True)
                for cb in children:
                    cb.set_active(True)
        finally:
            self._syncing_checks = False
        self.update_selection_summary()

    def _clear_profiles(self, _button) -> None:
        self._syncing_checks = True
        try:
            for group_cb, children in self.group_map.values():
                group_cb.set_inconsistent(False)
                group_cb.set_active(False)
                for cb in children:
                    cb.set_active(False)
        finally:
            self._syncing_checks = False
        self.update_selection_summary()

    def selected_items(self) -> tuple[list[str], list[tuple[str, str]]]:
        bundles = []
        pkg_pairs = []
        seen = set()
        for prof_id, sub_name, pkgs, cb, _group in self.sub_checks:
            if cb.get_active():
                bundles.append(f"{prof_id}:{sub_name}")
                for pkg in pkgs:
                    if pkg not in seen:
                        seen.add(pkg)
                        pkg_pairs.append((prof_id, pkg))
        return bundles, pkg_pairs

    def update_selection_summary(self) -> None:
        # Called while the page is still being built (toggling the default
        # source fires signals before the summary widgets exist).
        if not hasattr(self, "bundle_summary"):
            return
        bundles, pkg_pairs = self.selected_items()
        if not self.online_install:
            count = self._offline_catalog().get("package_count")
            self.bundle_summary.set_text(
                f"Offline image: {count} package(s) included"
                if count
                else "Offline image: desktop included"
            )
        elif not pkg_pairs:
            self.bundle_summary.set_text("No packages selected")
        else:
            self.bundle_summary.set_text(f"{len(bundles)} profiles - {len(pkg_pairs)} packages")
        self._update_context_rail()
        if self._current_page == "review" and self.review_values:
            self._refresh_review()

    def _refresh_review(self) -> None:
        if not self.review_values:
            return
        bundles, pkg_pairs = self.selected_items()
        scheme = {"dark": "Dark", "amoled": "AMOLED", "light": "Light"}.get(
            self.scheme_selected, "Dark"
        )
        accent = self.accent_selected.title()
        win_buttons = "Min/Max/Close" if self.winbtns_seg.get_selected() == "full" else "Close only"
        display = f"{self.scale_seg.get_selected()}x - {self.clock_seg.get_selected()} - {win_buttons}"
        layout_index = self.layout_dd.get_selected()
        if layout_index < 0 or layout_index >= len(KEYBOARD_LAYOUTS):
            layout_index = 0
        self.review_values["device"].set_text(self.nick_entry.get_text() or "quartz")
        self.review_values["account"].set_text(self.username_entry.get_text() or "Not set")
        if self.selected_disk is None:
            self.review_values["disk"].set_text("Not selected")
        else:
            fs_sel = (self.fs_seg.get_selected() or "btrfs").upper()
            self.review_values["disk"].set_text(
                f"{self.selected_disk.path} ({fs_sel}) - {human_bytes(self.selected_disk.size)} ({self.selected_disk.model})"
            )
        self.review_values["theme"].set_text(scheme)
        self.review_values["accent"].set_text(accent)
        self.review_values["wallpaper"].set_text(
            dict((name, title) for name, title, _sub in WALLPAPERS).get(
                self.wallpaper_selected, self.wallpaper_selected.title()
            )
        )
        self.review_values["display"].set_text(display)
        self.review_values["keyboard"].set_text(KEYBOARD_LAYOUTS[layout_index][1])
        self.review_values["tier"].set_text(self.tier_selected)
        self.review_values["telemetry"].set_text("Disabled" if self.telemetry_off.get_active() else "Enabled")
        self.review_values["location"].set_text("Off" if self.location_off.get_active() else "On")
        self.review_values["snapshots"].set_text("Daily" if self.snapshots.get_active() else "Off")
        if self.online_install:
            self.review_values["profiles"].set_text(", ".join(bundles) if bundles else "None")
            self.review_values["packages"].set_text(f"{len(pkg_pairs)} package(s)")
        else:
            included = self._offline_catalog().get("package_count")
            self.review_values["profiles"].set_text("Included in the offline image")
            self.review_values["packages"].set_text(
                f"{included} package(s) included" if included else "Desktop included"
            )
        if self.online_install:
            desk_title = desktop_choice_by_id(self.desktop_env_selected)[2]
            self.review_values["source"].set_text(
                f"Online downloads during install ({desk_title})"
            )
        else:
            self.review_values["source"].set_text("Offline - medium only")
        self.review_values["shell"].set_text(self.shell_seg.get_selected() or "/bin/bash")
        self.review_values["power"].set_text(self.power_seg.get_selected() or "balanced")
        git_bits = [value for value in (self.git_name_entry.get_text(), self.git_email_entry.get_text()) if value]
        self.review_values["git"].set_text(" - ".join(git_bits) if git_bits else "Not set")
        extras = []
        if self.flatpak.get_active():
            extras.append("Flathub")
        if self.ssh_agent.get_active():
            extras.append("SSH agent")
        self.review_values["extras"].set_text(", ".join(extras) if extras else "None")

    # -- install ----------------------------------------------------------

    def _build_plan(self) -> ApplyPlan:
        bundles, pkg_pairs = self.selected_items()
        layout_index = self.layout_dd.get_selected()
        if layout_index < 0 or layout_index >= len(KEYBOARD_LAYOUTS):
            layout_index = 0
        tz_idx = self.tz_dd.get_selected()
        if tz_idx < 0 or tz_idx >= len(TIMEZONES):
            tz_idx = 0
        loc_idx = self.locale_dd.get_selected()
        if loc_idx < 0 or loc_idx >= len(LOCALES):
            loc_idx = 0
        return ApplyPlan(
            nickname=self.nick_entry.get_text(),
            disk=self.selected_disk.path if self.selected_disk else "",
            root_fs=self.fs_seg.get_selected() or "btrfs",
            root_part=getattr(self, "custom_root_part", ""),
            esp_part=getattr(self, "custom_esp_part", ""),
            home_part=getattr(self, "custom_home_part", ""),
            format_root=getattr(self, "custom_format_root", True),
            format_esp=getattr(self, "custom_format_esp", True),
            format_home=getattr(self, "custom_format_home", False),
            encrypt_disk=bool(getattr(self, "encrypt_switch", None) and self.encrypt_switch.get_active()),
            encrypt_passphrase=self.encrypt_pass_entry.get_text() if getattr(self, "encrypt_switch", None) and self.encrypt_switch.get_active() else "",
            timezone=TIMEZONES[tz_idx],
            locale=LOCALES[loc_idx][0],
            username=self.username_entry.get_text(),
            user_password=self.password_entry.get_text(),
            root_password=(
                self.password_entry.get_text()
                if self.same_root_pw.get_active()
                else self.root_password_entry.get_text()
            ),
            bundles=bundles,
            pkg_pairs=pkg_pairs,
            online=self.online_install,
            desktop_env=self.desktop_env_selected if self.online_install else "gnome",
            desktop_packages=(
                desktop_choice_by_id(self.desktop_env_selected)[4]
                if self.online_install
                else ()
            ),
            scheme=(
                "prefer-dark"
                if self.scheme_selected in ("dark", "amoled")
                else "default"
            ),
            amoled=self.scheme_selected == "amoled",
            wallpaper=self.wallpaper_selected,
            accent=self.accent_selected,
            win_layout=":minimize,maximize,close" if self.winbtns_seg.get_selected() == "full" else ":close",
            scale=self.scale_seg.get_selected() or "1.0",
            clock=self.clock_seg.get_selected() or "24h",
            night_light=self.night_light.get_active(),
            hot_corners=self.hot_corners.get_active(),
            telemetry_off=self.telemetry_off.get_active(),
            location_off=self.location_off.get_active(),
            snapshots=self.snapshots.get_active(),
            launch_security=self.launch_security.get_active(),
            git_name=self.git_name_entry.get_text(),
            git_email=self.git_email_entry.get_text(),
            power=self.power_seg.get_selected() or "balanced",
            tier=self.tier_selected,
            flatpak=self.flatpak.get_active(),
            ssh_agent=self.ssh_agent.get_active(),
            shell=self.shell_seg.get_selected() or "/bin/bash",
            input_layout=KEYBOARD_LAYOUTS[layout_index][0],
        )

    def on_apply(self, _button=None) -> None:
        if self.installing or not self._validate_inputs():
            return
        self._begin_install(self._build_plan())

    def _begin_install(self, plan: ApplyPlan) -> None:
        self.installing = True
        self.review_error.set_visible(False)
        self._current_step = len(STEPS) - 1
        self._current_page = "installing"
        self.stepper.set_current(self._current_step)
        self.step_pill.set_text("Installing")
        self.stack.set_visible_child_name("installing")
        self._update_footer()
        self.progress_panel.start()
        self.progress_panel.set_progress(0.0, "Preparing the installation...", "")
        self.carousel.start()
        self.log_drawer.clear()
        self.log_drawer.append_log("Starting the Quartz installation...", "muted")

        self._stage_index = 0
        self._stage_total = 0
        self._dl_overall = 0.0
        self._dl_started = time.monotonic()
        self._extract_total = 0
        self._extract_index = 0
        self._overall_fraction = 0.0

        def worker() -> None:
            try:
                Path("/run/quartz-installer-choices.json").write_text(
                    json.dumps(desktop_choices(plan), indent=2), encoding="utf-8"
                )
                if plan.pkg_pairs and plan.online:
                    Path("/run/quartz-installer-packages.txt").write_text(
                        "".join(f"{profile}\t{package}\n" for profile, package in plan.pkg_pairs),
                        encoding="utf-8",
                    )
            except OSError as exc:
                GLib.idle_add(self._append_log, f"Could not stage installer choices: {exc}", "error")
                GLib.idle_add(self._finish_apply, plan.bundles, False, False)
                return

            had_warnings = False
            last_error = ""
            GLib.idle_add(self._set_overall, 0.01, "Starting the installation...", "")
            try:
                proc = subprocess.Popen(
                    backend_command(plan),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                )
            except OSError as exc:
                msg = f"Could not launch the installation backend: {exc}"
                GLib.idle_add(self._append_log, msg, "error")
                GLib.idle_add(self._finish_apply, plan.bundles, False, False, msg)
                return
            if proc.stdin is not None:
                try:
                    creds = f"{plan.user_password}\n{plan.root_password}\n"
                    if plan.encrypt_disk:
                        creds += f"{plan.encrypt_passphrase}\n"
                    proc.stdin.write(creds)
                    proc.stdin.flush()
                except OSError:
                    pass
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            if proc.stdout is not None:
                for raw_line in proc.stdout:
                    line = raw_line.strip()
                    if not line:
                        continue
                    event = parse_install_line(line)
                    if event.kind in ("sync", "install", "download", "stage", "extract", "extract_total"):
                        GLib.idle_add(self._apply_progress_event, event)
                    elif event.kind == "warn":
                        had_warnings = True
                        GLib.idle_add(self._append_log, event.text, "warn")
                        GLib.idle_add(self._bump_warning)
                    elif event.kind == "error":
                        had_warnings = True
                        last_error = event.text
                        GLib.idle_add(self._append_log, event.text, "error")
                        GLib.idle_add(self._bump_warning)
                    else:
                        GLib.idle_add(self._append_log, event.text, "info")
            rc = proc.wait()
            if rc in (126, 127) and os.geteuid() != 0:
                GLib.idle_add(self._finish_apply, plan.bundles, False, True, "")
                return
            if rc != 0:
                msg = last_error or f"The installation backend exited with status {rc}."
                GLib.idle_add(self._append_log, f"The installation backend exited with status {rc}.", "error")
                GLib.idle_add(self._finish_apply, plan.bundles, False, False, msg)
                return
            GLib.idle_add(self._finish_apply, plan.bundles, not had_warnings, False, "")

        threading.Thread(target=worker, daemon=True).start()

    STAGE_LABELS = {
        "CHECKINGTARGET": ("Checking the target disk...", 0.02),
        "PREPARINGDISK": ("Partitioning the disk...", 0.04),
        "FORMATTING": ("Creating filesystems...", 0.07),
        "INSTALLING": ("Copying the Quartz filesystem...", 0.10),
        "CONFIGURING": ("Configuring users and system files...", 0.82),
        "PACKAGES": ("Installing selected software...", 0.86),
        "BOOTLOADER": ("Installing the bootloader...", 0.95),
        "DONE": ("Installation complete", 1.0),
    }

    def _apply_progress_event(self, event: InstallEvent) -> bool:
        """Update the progress widgets for one installer event."""
        if event.kind == "stage":
            phase = event.text.split()[0] if event.text.split() else ""
            label, fraction = self.STAGE_LABELS.get(
                phase, (event.text.title(), self._overall_fraction)
            )
            self._overall_fraction = fraction
            self._set_overall(fraction, label, "")
        elif event.kind == "extract_total":
            self._extract_total = event.total
        elif event.kind == "extract":
            self._extract_index = event.index
            if self._extract_total:
                fraction = 0.10 + 0.68 * min(1.0, event.index / self._extract_total)
                counter = f"{event.index}/{self._extract_total} archive records"
            else:
                fraction = min(0.78, 0.10 + event.index * 0.0005)
                counter = f"{event.index} archive records"
            self._overall_fraction = fraction
            self._set_overall(fraction, "Copying the Quartz filesystem...", counter)
        elif event.kind == "sync":
            self._set_overall(0.87, "Syncing package repositories...", "")
        elif event.kind == "install":
            self._stage_index = event.index
            self._stage_total = event.total
            fraction = 0.86 + 0.06 * ((max(1, event.index) - 1) / max(1, event.total))
            self._overall_fraction = fraction
            self._set_overall(
                fraction,
                f"Installing {event.package}...",
                f"{event.index}/{event.total} packages",
            )
            self._set_download(self._dl_overall, f"Resolving {event.package}...", "")
        elif event.kind == "download":
            overall = compose_download_fraction(
                self._stage_index, self._stage_total, event.fraction
            )
            self._dl_overall = max(self._dl_overall, overall)
            elapsed = max(0.0, time.monotonic() - self._dl_started)
            eta = ""
            if self._dl_overall > 0.02 and elapsed > 2:
                eta = format_eta(elapsed * (1 - self._dl_overall) / self._dl_overall)
            label = event.text
            if event.total:
                label = f"{label} - package {event.index}/{event.total}"
            self._overall_fraction = max(self._overall_fraction, 0.86 + 0.09 * self._dl_overall)
            counter = f"{self._stage_index}/{self._stage_total} packages" if self._stage_total else ""
            self._set_overall(self._overall_fraction, f"Downloading {event.text}...", counter)
            self._set_download(self._dl_overall, label, eta)
        return GLib.SOURCE_REMOVE

    def _set_overall(self, fraction: float, phase: str, counter: str) -> bool:
        self.progress_panel.set_progress(fraction, phase, counter)
        return GLib.SOURCE_REMOVE

    def _set_download(self, fraction: float, text: str, eta: str = "") -> bool:
        self.progress_panel.set_download(fraction, text, eta)
        return GLib.SOURCE_REMOVE

    def _set_auth_waiting(self, waiting: bool) -> bool:
        self.progress_panel.set_auth_waiting(waiting)
        return GLib.SOURCE_REMOVE

    def _append_log(self, text: str, level: str = "info") -> bool:
        self.log_drawer.append_log(text, level)
        return GLib.SOURCE_REMOVE

    def _bump_warning(self) -> bool:
        self.log_drawer.bump_warning()
        return GLib.SOURCE_REMOVE

    def _finish_apply(
        self,
        bundles: list[str],
        ok: bool,
        allow_retry: bool = False,
        failure_message: str = "",
    ) -> bool:
        self.installing = False
        self.progress_panel.set_auth_waiting(False)
        self.carousel.stop()
        if allow_retry:
            self.progress_panel.set_progress(0.0, "Authentication required", "")
            self._current_page = "review"
            self.stack.set_visible_child_name("review")
            self.stepper.set_current(len(STEPS) - 1)
            self.step_pill.set_text(f"Step {len(STEPS)} of {len(STEPS)}")
            self.review_error.set_text(
                "Administrator authentication failed or was cancelled. Press Install to try again."
            )
            self.review_error.set_visible(True)
            self._refresh_review()
            self._update_footer()
            return GLib.SOURCE_REMOVE
        if failure_message:
            self.install_done = False
            self._allow_close = False
            self.progress_panel.finish(False)
            self.progress_panel.set_progress(
                self._overall_fraction,
                "Installation failed",
                "Review the error below and the installation log.",
            )
            self._current_page = "review"
            self.stack.set_visible_child_name("review")
            self.stepper.set_current(len(STEPS) - 1)
            self.step_pill.set_text("Failed")
            self.review_error.set_text(
                f"Installation failed: {failure_message}\n"
                "Open the terminal (Shift+F10) to inspect the system, or adjust your settings and try again."
            )
            self.review_error.set_visible(True)
            self._refresh_review()
            self._update_footer()
            return GLib.SOURCE_REMOVE

        self.progress_panel.finish(ok)
        self._show_ready(ok)
        return GLib.SOURCE_REMOVE

    def _show_ready(self, ok: bool) -> None:
        self.install_done = True
        self._allow_close = True
        self._current_step = len(STEPS) - 1
        self._current_page = "ready"
        self.stepper.set_current(self._current_step)
        self.step_pill.set_text("Complete")
        bundles, pkg_pairs = self.selected_items()
        self.ready_title.set_text("Quartz is ready" if ok else "Quartz is ready, with warnings")
        if not self.online_install:
            self.ready_packages.set_text("Your desktop and bundled apps were installed from the offline medium.")
        else:
            self.ready_packages.set_text(
                f"{len(pkg_pairs)} package(s) across {len(bundles)} profile(s) installed."
                if pkg_pairs
                else "No extra packages were selected."
            )
        self.ready_profiles.set_text(
            "Your choices were saved to the installed system and are applied on first boot."
        )
        if ok:
            self.ready_warning.set_visible(False)
        else:
            self.ready_warning.set_text(
                "Some steps reported warnings. Open the installation log to review them before rebooting."
            )
            self.ready_warning.set_visible(True)
        self.security_btn.set_visible(False)
        self.stack.set_visible_child_name("ready")
        self.completion.play()
        self._update_footer()

    def _open_security_center(self, _button=None) -> None:
        if Path("/usr/bin/quartz-security-center").exists():
            subprocess.Popen(["/usr/bin/quartz-security-center"], start_new_session=True)

    def _enter_desktop(self) -> None:
        self._release_session()
        for command in (
            ["/usr/bin/systemctl", "reboot"],
            ["/sbin/reboot"],
            ["/bin/reboot", "-f"],
            ["/bin/busybox", "reboot", "-f"],
            ["/sbin/poweroff"],
            ["/bin/poweroff", "-f"],
        ):
            if Path(command[0]).exists():
                result = subprocess.run(command, check=False)
                if result.returncode == 0:
                    return

    def on_skip(self, _button=None) -> None:
        self._release_session()
        self.close()


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------


_CURSOR_CACHE: dict[str, Gdk.Cursor | None] = {}


def load_fixed_cursor(name: str, fallback: str = "default") -> Gdk.Cursor | None:
    """Load an exact 1:1 Xcursor bitmap as a Gdk.Cursor texture.

    GTK 4.24 on Wayland can fall back to oversized built-in cursors from
    /org/gtk/libgdk/cursor/%s; supplying a Gdk.MemoryTexture guarantees the
    compositor receives the exact bitmap dimensions (16x16).
    """
    if name in _CURSOR_CACHE:
        return _CURSOR_CACHE[name]
    theme = os.environ.get("XCURSOR_THEME", "QuartzCursor").strip() or "QuartzCursor"
    cursor_dir = Path("/usr/share/icons") / theme / "cursors"
    for candidate in (name, fallback, "default", "left_ptr"):
        path = cursor_dir / candidate
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) < 16 or data[:4] != b"Xcur":
            continue
        _magic, header, _ver, ntoc = struct.unpack_from("<4sIII", data, 0)
        for i in range(ntoc):
            ctype, _subtype, pos = struct.unpack_from("<III", data, header + i * 12)
            if ctype != 0xfffd0002:
                continue
            _hdr, _t, _st, _v, w, h, xhot, yhot, _delay = struct.unpack_from("<IIIIIIIII", data, pos)
            pix = data[pos + 36 : pos + 36 + w * h * 4]
            if len(pix) != w * h * 4:
                continue
            tex = Gdk.MemoryTexture.new(
                w, h, Gdk.MemoryFormat.B8G8R8A8, GLib.Bytes.new(pix), w * 4
            )
            cursor = Gdk.Cursor.new_from_texture(tex, xhot, yhot)
            _CURSOR_CACHE[name] = cursor
            return cursor
    _CURSOR_CACHE[name] = None
    return None


def pin_widget_cursor(widget: Gtk.Widget, name: str, fallback: str = "default") -> None:
    """Apply an exact QuartzCursor texture and re-pin it if GTK resets it in C."""
    cursor = load_fixed_cursor(name, fallback=fallback)
    if cursor is None:
        return

    def pin_one(target: Gtk.Widget) -> None:
        guard = [False]

        def apply(_w=None, _p=None) -> None:
            if guard[0]:
                return
            if target.get_cursor() is cursor:
                return
            guard[0] = True
            try:
                target.set_cursor(cursor)
            finally:
                guard[0] = False

        apply()
        target.connect("notify::cursor", apply)

    pin_one(widget)
    # Gtk.Entry wraps an inner GtkText child that manages its own "text" cursor.
    if isinstance(widget, Gtk.Entry):
        child = widget.get_first_child()
        while child is not None:
            if child.__class__.__name__ == "Text" or "Text" in child.__class__.__name__:
                pin_one(child)
            child = child.get_next_sibling()


def pin_tree_cursors(root: Gtk.Widget) -> None:
    """Recursively pin every widget in a tree to exact QuartzCursor textures.

    Prevents GTK4 from ever falling back to oversized built-in cursors on
    buttons, dropdowns, switches, checkbuttons, popovers, or text widgets.
    """
    visited: set[int] = set()

    def walk(w: Gtk.Widget) -> None:
        wid = id(w)
        if wid in visited:
            return
        visited.add(wid)
        cls_name = w.__class__.__name__
        if isinstance(w, (Gtk.Entry, Gtk.TextView)) or cls_name == "Text":
            pin_widget_cursor(w, "text", fallback="xterm")
        elif isinstance(w, (Gtk.Button, Gtk.ToggleButton, Gtk.CheckButton, Gtk.Switch, Gtk.DropDown)):
            pin_widget_cursor(w, "pointer", fallback="default")
        else:
            pin_widget_cursor(w, "default")
        child = w.get_first_child()
        while child is not None:
            walk(child)
            child = child.get_next_sibling()

    walk(root)


def configure_cursor(settings: Gtk.Settings) -> None:
    """Keep GTK4's cursor theme/size identical to the compositor's hardware cursor."""
    theme = os.environ.get("XCURSOR_THEME", "QuartzCursor").strip() or "QuartzCursor"
    try:
        size = max(12, min(48, int(os.environ.get("XCURSOR_SIZE", "22"))))
    except ValueError:
        size = 22
    try:
        settings.set_property("gtk-cursor-theme-name", theme)
        settings.set_property("gtk-cursor-theme-size", size)
    except (TypeError, AttributeError):
        pass


def apply_dark_theme() -> None:
    settings = Gtk.Settings.get_default()
    if settings is not None:
        configure_cursor(settings)
        # GTK 4.20+ replaced the boolean with an enum; keep working on older
        # GTK releases (the live medium and the installed desktop differ).
        scheme = getattr(Gtk, "InterfaceColorScheme", None)
        if scheme is not None:
            try:
                settings.set_property("gtk-interface-color-scheme", scheme.DARK)
            except (TypeError, AttributeError):
                settings.set_property("gtk-application-prefer-dark-theme", True)
        else:
            settings.set_property("gtk-application-prefer-dark-theme", True)
    register_icons()
    apply_theme_css(amoled=True, light=False)


def activate(app: Gtk.Application) -> None:
    apply_dark_theme()
    win = app.get_active_window()
    if win is None:
        win = InstallerWindow(app)
    win.present()


def main() -> int:
    # QUARTZ_SETUP_SMOKE=1 is used by the headless UI smoke test; it quits
    # after the window has rendered.
    smoke = os.environ.get("QUARTZ_SETUP_SMOKE") == "1"
    # A previous run may have crashed while the session was locked down.
    SessionLockdown().restore_stale()
    app = Gtk.Application(application_id=APP_ID)
    app.connect("activate", activate)
    if smoke:
        GLib.timeout_add(2500, app.quit)
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
