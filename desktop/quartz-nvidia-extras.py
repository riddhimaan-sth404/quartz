#!/usr/bin/env python3
"""Prompt offline-installed NVIDIA users to install CUDA, OptiX, and NGX once online."""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk  # noqa: E402

PENDING_MARKER = "/var/lib/quartz/nvidia-compute-pending"
INSTALL_HELPER = "/usr/libexec/quartz-install-nvidia-extras.sh"


def is_online() -> bool:
    for host, port in (("1.1.1.1", 443), ("9.9.9.9", 443)):
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            continue
    return False


class NvidiaExtrasWindow(Gtk.ApplicationWindow):
    def __init__(self, app: Gtk.Application) -> None:
        super().__init__(application=app, title="NVIDIA Compute Extras Available")
        self.set_default_size(460, 210)
        self.set_resizable(False)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(20)
        box.set_margin_bottom(20)
        box.set_margin_start(20)
        box.set_margin_end(20)

        title = Gtk.Label(label="Install NVIDIA CUDA, OptiX & NGX Extras", xalign=0)
        title.add_css_class("title-3")
        body = Gtk.Label(
            label=(
                "Quartz was installed offline with the NVIDIA desktop driver. "
                "You are now online—install the full NVIDIA compute stack "
                "(CUDA, OptiX, and NGX) in one click?"
            ),
            xalign=0,
            wrap=True,
        )
        self.status = Gtk.Label(label="", xalign=0)
        self.status.add_css_class("dim-label")

        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        actions.set_halign(Gtk.Align.END)
        later_btn = Gtk.Button(label="Remind Me Later")
        later_btn.connect("clicked", lambda _b: self.close())
        self.install_btn = Gtk.Button(label="Install Now")
        self.install_btn.add_css_class("suggested-action")
        self.install_btn.connect("clicked", self._on_install)
        actions.append(later_btn)
        actions.append(self.install_btn)

        box.append(title)
        box.append(body)
        box.append(self.status)
        box.append(actions)
        self.set_child(box)

    def _on_install(self, _btn: Gtk.Button) -> None:
        self.install_btn.set_sensitive(False)
        self.status.set_text("Installing NVIDIA compute extras...")

        def run_install() -> None:
            res = subprocess.run(
                ["pkexec", INSTALL_HELPER],
                capture_output=True,
                text=True,
                check=False,
            )
            GLib.idle_add(self._on_done, res.returncode, res.stderr.strip())

        import threading

        threading.Thread(target=run_install, daemon=True).start()

    def _on_done(self, rc: int, err: str) -> bool:
        if rc == 0:
            self.status.set_text("NVIDIA compute extras installed.")
            GLib.timeout_add(1200, lambda: (self.close(), False)[1])
        else:
            self.install_btn.set_sensitive(True)
            self.status.set_text(f"Installation failed: {err or f'exit {rc}'}")
        return False


def main() -> int:
    if not os.path.exists(PENDING_MARKER):
        return 0

    app = Gtk.Application(application_id="org.quartz.NvidiaExtras")
    shown = {"value": False}

    def check_and_present() -> bool:
        if not os.path.exists(PENDING_MARKER):
            app.quit()
            return False
        if not shown["value"] and is_online():
            shown["value"] = True
            win = NvidiaExtrasWindow(app)
            win.present()
            return False
        return True

    def on_activate(_app: Gtk.Application) -> None:
        app.hold()
        if check_and_present():
            GLib.timeout_add_seconds(30, check_and_present)

    app.connect("activate", on_activate)
    return app.run(sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
