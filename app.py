#!/usr/bin/python3
"""Ubuntu GNOME indicator and compact live traffic panel."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def clean_desktop_environment(env: dict[str, str]) -> tuple[dict[str, str], bool]:
    """Remove bundled Snap GTK/module paths before loading system GTK."""
    snap_root = env.get("SNAP", "")
    snap_home = env.pop("SNAP_REAL_HOME", "")
    used_snap_environment = bool(snap_root) or any(
        "/snap/" in env.get(name, "")
        for name in (
            "GTK_PATH", "GTK_EXE_PREFIX", "GTK_DATA_PREFIX", "GDK_PIXBUF_MODULEDIR",
            "GDK_PIXBUF_MODULE_FILE", "GIO_MODULE_DIR", "GSETTINGS_SCHEMA_DIR",
            "GTK_IM_MODULE_FILE", "LOCPATH", "LD_LIBRARY_PATH", "LD_PRELOAD",
        )
    )
    for name in (
        "GTK_PATH", "GTK_EXE_PREFIX", "GTK_DATA_PREFIX", "GDK_PIXBUF_MODULEDIR",
        "GDK_PIXBUF_MODULE_FILE", "GIO_MODULE_DIR", "GSETTINGS_SCHEMA_DIR",
        "GTK_IM_MODULE_FILE", "LOCPATH", "LD_LIBRARY_PATH", "LD_PRELOAD",
    ):
        if "/snap/" in env.get(name, "") or (snap_root and name in ("LD_LIBRARY_PATH", "LD_PRELOAD")):
            env.pop(name, None)
    for name in tuple(env):
        if name.startswith("SNAP_") or name == "SNAP":
            env.pop(name, None)

    home = env.get("HOME", "")
    if snap_home:
        home = snap_home
    elif home and snap_root and home.startswith(snap_root):
        home = os.path.expanduser("~")
    if home:
        env["HOME"] = home
        for name, fallback in (
            ("XDG_DATA_HOME", ".local/share"),
            ("XDG_CONFIG_HOME", ".config"),
            ("XDG_CACHE_HOME", ".cache"),
        ):
            if "/snap/" in env.get(name, ""):
                env[name] = os.path.join(home, fallback)
    if "/snap/" in env.get("XDG_DATA_DIRS", ""):
        data_dirs = [part for part in env["XDG_DATA_DIRS"].split(":") if "/snap/" not in part]
        env["XDG_DATA_DIRS"] = ":".join(data_dirs) or "/usr/local/share:/usr/share"
    return env, used_snap_environment


# GTK modules loaded from VS Code's Snap can pull in incompatible Snap libraries.
# Restart once with a clean environment so even the dynamic loader sees no Snap paths.
_clean_env, _had_snap_env = clean_desktop_environment(os.environ.copy())
if _had_snap_env:
    os.execve(sys.executable, [sys.executable, *sys.argv], _clean_env)
os.environ.clear()
os.environ.update(_clean_env)

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("AyatanaAppIndicator3", "0.1")
from gi.repository import AyatanaAppIndicator3, Gdk, Gtk, GLib


SOCKET_PATH = "/run/netmeter.sock"
CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "netmeter"
SETTINGS_PATH = CONFIG_DIR / "settings.json"
DEFAULT_SETTINGS = {
    "refresh_seconds": 1,
    "summary_refresh_seconds": 15,
    "sort_by": "total",
    "default_page": "live",
    "keep_on_top": False,
    "show_interface_comparison": True,
    "excluded_processes": [],
}


def parse_excluded_processes(value: str | list[str]) -> list[str]:
    """Normalize comma- or newline-separated process names for filtering."""
    if isinstance(value, str):
        names = value.replace("\n", ",").split(",")
    elif isinstance(value, list):
        names = value
    else:
        return []
    result = []
    seen = set()
    for name in names:
        if not isinstance(name, str):
            continue
        normalized = name.strip().casefold()
        if normalized and normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def load_settings() -> dict:
    settings = DEFAULT_SETTINGS.copy()
    try:
        stored = json.loads(SETTINGS_PATH.read_text())
        if stored.get("refresh_seconds") in (1, 2, 5):
            settings["refresh_seconds"] = stored["refresh_seconds"]
        if stored.get("summary_refresh_seconds") in (15, 30, 60):
            settings["summary_refresh_seconds"] = stored["summary_refresh_seconds"]
        if stored.get("sort_by") in ("total", "download", "upload"):
            settings["sort_by"] = stored["sort_by"]
        if stored.get("default_page") in ("live", "today", "history", "domains"):
            settings["default_page"] = stored["default_page"]
        if isinstance(stored.get("keep_on_top"), bool):
            settings["keep_on_top"] = stored["keep_on_top"]
        if isinstance(stored.get("show_interface_comparison"), bool):
            settings["show_interface_comparison"] = stored["show_interface_comparison"]
        settings["excluded_processes"] = parse_excluded_processes(
            stored.get("excluded_processes", [])
        )
    except (OSError, json.JSONDecodeError, AttributeError):
        pass
    return settings


def format_bytes(value: float) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    amount = float(max(value, 0))
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} TB"


def format_rate(value: float) -> str:
    return f"{format_bytes(value)}/s"


def format_signed_bytes(value: float) -> str:
    if value > 0:
        return f"+{format_bytes(value)}"
    if value < 0:
        return f"−{format_bytes(abs(value))}"
    return "0 B"


def read_snapshot(excluded_processes: list[str] | None = None) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(0.5)
        client.connect(SOCKET_PATH)
        request = {
            "command": "snapshot",
            "excluded_processes": excluded_processes or [],
        }
        client.sendall(json.dumps(request).encode() + b"\n")
        chunks = []
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    return json.loads(b"".join(chunks).split(b"\n", 1)[0])


def read_history(
    range_seconds: int, process_id: str, excluded_processes: list[str] | None = None
) -> dict:
    query = {
        "command": "history",
        "range_seconds": range_seconds,
        "excluded_processes": excluded_processes or [],
    }
    if process_id and process_id != "all":
        pid, start_ticks = process_id.split(":", 1)
        query.update(pid=int(pid), start_ticks=int(start_ticks))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(1)
        client.connect(SOCKET_PATH)
        client.sendall(json.dumps(query).encode() + b"\n")
        chunks = []
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    return json.loads(b"".join(chunks).split(b"\n", 1)[0])


def read_today(excluded_processes: list[str] | None = None) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(1)
        client.connect(SOCKET_PATH)
        request = {"command": "today", "excluded_processes": excluded_processes or []}
        client.sendall(json.dumps(request).encode() + b"\n")
        chunks = []
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    return json.loads(b"".join(chunks).split(b"\n", 1)[0])


def read_domains() -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(1)
        client.connect(SOCKET_PATH)
        client.sendall(b'{"command":"domains"}\n')
        chunks = []
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    return json.loads(b"".join(chunks).split(b"\n", 1)[0])


def clear_saved_history() -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(SOCKET_PATH)
        client.sendall(b'{"command":"clear_history"}\n')
        chunks = []
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    return json.loads(b"".join(chunks).split(b"\n", 1)[0])


def compact_saved_history() -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(60)
        client.connect(SOCKET_PATH)
        client.sendall(b'{"command":"compact_history"}\n')
        chunks = []
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    return json.loads(b"".join(chunks).split(b"\n", 1)[0])


CSS = b"""
window { background-color: #f3f6fb; color: #172033; }
.panel { background-color: #f3f6fb; padding: 14px; }
.title { font-size: 20px; font-weight: 700; color: #172033; }
.subtitle { font-size: 11px; color: #647187; }
.card, .chart-card {
  background-color: #ffffff;
  border: 1px solid #e1e7f0;
  border-radius: 14px;
  padding: 13px;
}
.card-label { font-size: 10px; font-weight: 600; color: #647187; }
.card-value { font-size: 22px; font-weight: 700; color: #172033; }
.card-download .card-label, .card-download .card-value { color: #1769aa; }
.card-upload .card-label, .card-upload .card-value { color: #bd5b24; }
.interface-comparison {
  background-color: #ffffff;
  border: 1px solid #e1e7f0;
  border-radius: 12px;
  padding: 9px 11px;
}
.comparison-title { font-size: 11px; font-weight: 700; color: #253149; }
.comparison-values { font-size: 10px; color: #536178; }
.comparison-difference { font-size: 10px; font-weight: 600; color: #315fba; }
.current-leader {
  background-color: #edf4ff;
  border: 1px solid #cddcf3;
  border-radius: 12px;
  padding: 11px 13px;
}
.current-leader-name { font-size: 13px; font-weight: 700; color: #20385e; }
.current-leader-rate { font-size: 11px; font-weight: 600; color: #315fba; }
.current-leader-detail { font-size: 10px; color: #647187; }
.section-title { font-size: 13px; font-weight: 700; color: #253149; }
.process {
  background-color: #ffffff;
  border: 1px solid #e3e9f1;
  border-radius: 11px;
  padding: 9px 11px;
}
.process:hover { background-color: #f8faff; border-color: #c8d7ee; }
.process-name { font-size: 12px; font-weight: 600; color: #202c40; }
.process-detail { font-size: 10px; color: #647187; }
.panel textview.exclusion-editor,
.panel textview.exclusion-editor text {
  background-color: #ffffff;
  color: #26344c;
  text-shadow: none;
}
.panel textview.exclusion-editor {
  border: 1px solid #d7dfeb;
  border-radius: 8px;
}
.notebook { background-color: #f3f6fb; }
.notebook header { background-color: #e7edf6; border-radius: 11px; padding: 4px; }
.notebook header tab {
  background-color: transparent;
  border: 0;
  border-radius: 8px;
  padding: 8px 12px;
}
.notebook header tab label { color: #536178; font-size: 11px; font-weight: 600; }
.notebook header tab:checked { background-color: #315fba; }
.notebook header tab:checked label { color: #ffffff; }
.notebook stack { background-color: transparent; }
.chart-card { padding: 12px; }
.legend { font-size: 10px; font-weight: 600; }
.legend-download { color: #1769aa; }
.legend-upload { color: #bd5b24; }
.panel button {
  background-image: none;
  background-color: #ffffff;
  color: #26344c;
  border: 1px solid #d7dfeb;
  border-radius: 9px;
  box-shadow: none;
  padding: 6px 10px;
}
.panel button:hover { background-color: #edf3fc; border-color: #b7c9e5; }
.panel button:active { background-color: #dfe9f7; }
.panel button.destructive-action { background-color: #fff1f0; color: #a52822; border-color: #f0c7c3; }
.panel button.destructive-action:hover { background-color: #ffe3e0; border-color: #e7aaa5; }
.panel combobox,
.panel combobox button,
.panel combobox button box,
.panel combobox cellview,
.panel combobox cellview text {
  background-image: none;
  background-color: #ffffff;
  color: #26344c;
  text-shadow: none;
}
.panel combobox button {
  border: 1px solid #d7dfeb;
  border-radius: 9px;
  box-shadow: none;
}
.panel combobox button cellview,
.panel combobox button cellview.view,
.panel combobox button cellview text {
  background-color: transparent;
}
.panel combobox button:hover {
  background-color: #eaf1fc;
  border-color: #9bb4dc;
  color: #1d3e70;
}
.panel combobox button:hover box,
.panel combobox button:hover cellview,
.panel combobox button:hover cellview.view,
.panel combobox button:hover cellview text {
  background-image: none;
  background-color: #dce8fa;
  color: #1d3e70;
}
.panel combobox button:focus {
  background-color: #f3f7ff;
  border-color: #6489c4;
  color: #1d3e70;
}
.panel combobox button:focus box,
.panel combobox button:focus cellview,
.panel combobox button:focus cellview.view,
.panel combobox button:focus cellview text {
  background-image: none;
  background-color: #e8f0fd;
  color: #1d3e70;
}
.panel combobox button:active {
  background-color: #dce8fa;
  border-color: #7898c8;
}
.panel combobox button:active box,
.panel combobox button:active cellview,
.panel combobox button:active cellview.view,
.panel combobox button:active cellview text {
  background-image: none;
  background-color: #cbdcf5;
  color: #1d3e70;
}
.panel combobox menu,
.panel combobox menu menuitem,
.panel combobox menu menuitem label {
  background-image: none;
  background-color: #ffffff;
  color: #26344c;
  text-shadow: none;
}
.panel combobox menu menuitem:hover,
.panel combobox menu menuitem:selected,
.panel combobox menu menuitem:hover label,
.panel combobox menu menuitem:selected label {
  background-color: #315fba;
  color: #ffffff;
}
menu.process-exclusion-menu,
menu.process-exclusion-menu menuitem,
menu.process-exclusion-menu menuitem label {
  background-image: none;
  background-color: #ffffff;
  color: #26344c;
  text-shadow: none;
}
menu.process-exclusion-menu menuitem:hover,
menu.process-exclusion-menu menuitem:selected,
menu.process-exclusion-menu menuitem:hover label,
menu.process-exclusion-menu menuitem:selected label {
  background-color: #315fba;
  color: #ffffff;
}
.panel switch:checked { background-color: #315fba; }
.panel scrolledwindow { background-color: transparent; border: 0; }
.error { color: #a32020; }
"""


class NetmeterApp:
    def __init__(self, panel_mode: bool = False) -> None:
        self.panel_mode = panel_mode
        self.settings = load_settings()
        application_id = "io.netmeter.Panel" if panel_mode else "io.netmeter.Desktop"
        self.app = Gtk.Application(application_id=application_id)
        # Keep the application alive while it owns its indicator or panel.
        self.app.hold()
        self.app.connect("activate", self.activate)
        if panel_mode:
            signal.signal(signal.SIGUSR1, lambda *_: GLib.idle_add(self.show_window))
        self.window: Gtk.Window | None = None
        self.indicator = None
        self.panel_process: subprocess.Popen | None = None
        self.download_value = None
        self.upload_value = None
        self.total_value = None
        self.interface_comparison_title = None
        self.interface_comparison_values = None
        self.interface_comparison_difference = None
        self.interface_comparison_card = None
        self.current_leader_name = None
        self.current_leader_rate = None
        self.current_leader_detail = None
        self.status_label = None
        self.process_box = None
        self.last_error = ""
        self.range_combo = None
        self.process_combo = None
        self.history_chart = None
        self.history_summary = None
        self.today_summary = None
        self.today_process_box = None
        self.domains_box = None
        self.domains_summary = None
        self.domains_note = None
        self.domains_note_text = (
            "Atribución aproximada según DNS observado. DNS cifrado, respuestas IPv6 con extensiones, "
            "UDP sin conexión, VPN o varios dominios en una IP pueden limitarla; si no hay nombre, "
            "se muestra la IP cuando está disponible."
        )
        self.domains_timer_started = False
        self.today_timer_started = False
        self.history_samples: list[dict] = []
        self.history_processes: list[dict] = []
        self.history_range = 3600
        self.history_timer_started = False
        self.process_changed_handler = None
        self.notebook = None
        self.live_timer_id = None
        self.today_timer_id = None
        self.domains_timer_id = None
        self.history_timer_id = None
        self.excluded_processes_timeout_id = None
        self.live_refresh_combo = None
        self.summary_refresh_combo = None
        self.sort_combo = None
        self.default_page_combo = None
        self.keep_on_top_switch = None
        self.show_interface_comparison_switch = None
        self.excluded_processes_buffer = None
        self.settings_status = None
        self.live_hint_label = None

    def activate(self, _app: Gtk.Application) -> None:
        if self.window:
            self.window.show_all()
            self.window.deiconify()
            self.window.present()
            return

        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        self.window = Gtk.Window(title="Netmeter")
        self.window.set_default_size(440, 490)
        self.window.set_resizable(True)
        self.window.set_position(Gtk.WindowPosition.CENTER)
        self.window.set_keep_above(self.settings["keep_on_top"])
        self.window.connect("delete-event", self.hide_window)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=9)
        root.get_style_context().add_class("panel")
        notebook = Gtk.Notebook()
        self.notebook = notebook
        notebook.get_style_context().add_class("notebook")
        notebook.set_scrollable(True)
        self.window.add(notebook)

        heading = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        title = Gtk.Label(label="Consumo de internet", xalign=0)
        title.get_style_context().add_class("title")
        heading.pack_start(title, False, False, 0)
        self.status_label = Gtk.Label(label="Conectando con el servicio…", xalign=0)
        self.status_label.get_style_context().add_class("subtitle")
        heading.pack_start(self.status_label, False, False, 0)
        root.pack_start(heading, False, False, 0)

        cards = Gtk.Box(spacing=10)
        self.download_value = self.make_card(cards, "↓  Descarga", "download")
        self.upload_value = self.make_card(cards, "↑  Subida", "upload")
        root.pack_start(cards, False, False, 0)

        total_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        total_row.get_style_context().add_class("card")
        total_label = Gtk.Label(label="Acumulado desde el inicio", xalign=0)
        total_label.get_style_context().add_class("card-label")
        self.total_value = Gtk.Label(label="—", xalign=1)
        self.total_value.get_style_context().add_class("section-title")
        total_row.pack_start(total_label, True, True, 0)
        total_row.pack_start(self.total_value, False, False, 0)
        root.pack_start(total_row, False, False, 0)

        comparison_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        comparison_card.get_style_context().add_class("interface-comparison")
        comparison_card.set_no_show_all(not self.settings["show_interface_comparison"])
        comparison_card.set_visible(self.settings["show_interface_comparison"])
        self.interface_comparison_card = comparison_card
        self.interface_comparison_title = Gtk.Label(
            label="Comparación con la interfaz de Ubuntu", xalign=0
        )
        self.interface_comparison_title.get_style_context().add_class("comparison-title")
        self.interface_comparison_values = Gtk.Label(
            label="Esperando contadores de red…", xalign=0
        )
        self.interface_comparison_values.get_style_context().add_class("comparison-values")
        self.interface_comparison_values.set_line_wrap(True)
        self.interface_comparison_difference = Gtk.Label(label="", xalign=0)
        self.interface_comparison_difference.get_style_context().add_class("comparison-difference")
        self.interface_comparison_difference.set_line_wrap(True)
        comparison_card.pack_start(self.interface_comparison_title, False, False, 0)
        comparison_card.pack_start(self.interface_comparison_values, False, False, 0)
        comparison_card.pack_start(self.interface_comparison_difference, False, False, 0)
        self.interface_comparison_values.set_tooltip_text(
            "Contadores acumulados desde que inició Netmeter en la interfaz predeterminada."
        )
        self.interface_comparison_difference.set_tooltip_text(
            "La interfaz también cuenta cabeceras de red y tráfico que Netmeter puede no atribuir a un proceso."
        )
        root.pack_start(comparison_card, False, False, 0)

        leader_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        leader_card.get_style_context().add_class("current-leader")
        leader_heading = Gtk.Label(label="Mayor consumo ahora", xalign=0)
        leader_heading.get_style_context().add_class("card-label")
        self.current_leader_name = Gtk.Label(label="Esperando actividad de red…", xalign=0)
        self.current_leader_name.get_style_context().add_class("current-leader-name")
        self.current_leader_name.set_line_wrap(True)
        self.current_leader_rate = Gtk.Label(label="—", xalign=0)
        self.current_leader_rate.get_style_context().add_class("current-leader-rate")
        self.current_leader_detail = Gtk.Label(label="", xalign=0)
        self.current_leader_detail.get_style_context().add_class("current-leader-detail")
        leader_card.pack_start(leader_heading, False, False, 0)
        leader_card.pack_start(self.current_leader_name, False, False, 0)
        leader_card.pack_start(self.current_leader_rate, False, False, 0)
        leader_card.pack_start(self.current_leader_detail, False, False, 0)
        root.pack_start(leader_card, False, False, 0)

        row_heading = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        section = Gtk.Label(label="Procesos", xalign=0)
        section.get_style_context().add_class("section-title")
        sort_hint = Gtk.Label(label="clic derecho para excluir", xalign=1)
        sort_hint.get_style_context().add_class("subtitle")
        row_heading.pack_start(section, True, True, 0)
        row_heading.pack_start(sort_hint, False, False, 0)
        root.pack_start(row_heading, False, False, 0)

        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_min_content_height(90)
        self.process_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        scroller.add(self.process_box)
        root.pack_start(scroller, True, True, 0)

        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        live_interval = self.settings["refresh_seconds"]
        unit = "segundo" if live_interval == 1 else "segundos"
        self.live_hint_label = Gtk.Label(
            label=f"Actualización cada {live_interval} {unit} · historial de 7 días", xalign=0
        )
        self.live_hint_label.get_style_context().add_class("subtitle")
        footer.pack_start(self.live_hint_label, True, True, 0)
        close_button = Gtk.Button(label="Cerrar" if self.panel_mode else "Ocultar")
        close_button.connect("clicked", self.close_panel)
        footer.pack_start(close_button, False, False, 0)
        root.pack_start(footer, False, False, 0)

        notebook.append_page(root, Gtk.Label(label="En vivo"))
        notebook.append_page(self.build_today_page(), Gtk.Label(label="Hoy"))
        notebook.append_page(self.build_history_page(), Gtk.Label(label="Historial"))
        notebook.append_page(self.build_domains_page(), Gtk.Label(label="Dominios"))
        notebook.append_page(self.build_settings_page(), Gtk.Label(label="Configuración"))
        notebook.connect("switch-page", self.on_page_switch)
        start_page = {"live": 0, "today": 1, "history": 2, "domains": 3}[self.settings["default_page"]]
        notebook.set_current_page(start_page)
        self.on_page_switch(notebook, notebook.get_nth_page(start_page), start_page)

        self.window.show_all()
        if self.panel_mode:
            self.window.present()
        else:
            self.window.hide()
            self.indicator = AyatanaAppIndicator3.Indicator.new(
                "netmeter", "io.netmeter.Netmeter-symbolic", AyatanaAppIndicator3.IndicatorCategory.SYSTEM_SERVICES
            )
            self.indicator.set_icon_theme_path("/usr/share/icons/hicolor/symbolic/apps")
            self.indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
            menu = Gtk.Menu()
            show_item = Gtk.MenuItem(label="Mostrar consumo de internet")
            show_item.connect("activate", self.open_panel)
            quit_item = Gtk.MenuItem(label="Salir")
            quit_item.connect("activate", lambda *_: self.app.quit())
            menu.append(show_item)
            menu.append(quit_item)
            menu.show_all()
            self.indicator.set_menu(menu)

        self.live_timer_id = GLib.timeout_add_seconds(
            self.settings["refresh_seconds"], self.refresh
        )
        self.refresh()

    @staticmethod
    def make_card(parent: Gtk.Box, label: str, direction: str) -> Gtk.Label:
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
        card.set_hexpand(True)
        card.get_style_context().add_class("card")
        card.get_style_context().add_class(f"card-{direction}")
        label_widget = Gtk.Label(label=label, xalign=0)
        label_widget.get_style_context().add_class("card-label")
        value = Gtk.Label(label="—", xalign=0)
        value.get_style_context().add_class("card-value")
        card.pack_start(label_widget, False, False, 0)
        card.pack_start(value, False, False, 0)
        parent.pack_start(card, True, True, 0)
        return value

    def build_settings_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        page.get_style_context().add_class("panel")
        title = Gtk.Label(label="Configuración", xalign=0)
        title.get_style_context().add_class("title")
        page.pack_start(title, False, False, 0)
        note = Gtk.Label(
            label="Estos intervalos cambian la actualización visual. "
            "El servicio sigue midiendo en segundo plano.",
            xalign=0,
        )
        note.get_style_context().add_class("subtitle")
        note.set_line_wrap(True)
        page.pack_start(note, False, False, 0)

        self.live_refresh_combo = Gtk.ComboBoxText()
        for seconds, label in ((1, "Cada segundo"), (2, "Cada 2 segundos"), (5, "Cada 5 segundos")):
            self.live_refresh_combo.append(str(seconds), label)
        self.live_refresh_combo.set_active_id(str(self.settings["refresh_seconds"]))
        self.add_setting_row(page, "Actualizar la vista En vivo", self.live_refresh_combo)

        self.summary_refresh_combo = Gtk.ComboBoxText()
        for seconds, label in ((15, "Cada 15 segundos"), (30, "Cada 30 segundos"), (60, "Cada minuto")):
            self.summary_refresh_combo.append(str(seconds), label)
        self.summary_refresh_combo.set_active_id(str(self.settings["summary_refresh_seconds"]))
        self.add_setting_row(page, "Actualizar Hoy, Historial y Dominios", self.summary_refresh_combo)

        self.sort_combo = Gtk.ComboBoxText()
        for key, label in (("total", "Consumo total"), ("download", "Más descarga"), ("upload", "Más subida")):
            self.sort_combo.append(key, label)
        self.sort_combo.set_active_id(self.settings["sort_by"])
        self.add_setting_row(page, "Ordenar procesos por", self.sort_combo)

        self.default_page_combo = Gtk.ComboBoxText()
        for key, label in (("live", "En vivo"), ("today", "Hoy"), ("history", "Historial"), ("domains", "Dominios")):
            self.default_page_combo.append(key, label)
        self.default_page_combo.set_active_id(self.settings["default_page"])
        self.add_setting_row(page, "Pestaña al abrir el panel", self.default_page_combo)

        self.keep_on_top_switch = Gtk.Switch()
        self.keep_on_top_switch.set_active(self.settings["keep_on_top"])
        self.add_setting_row(page, "Mantener la ventana encima", self.keep_on_top_switch)

        self.show_interface_comparison_switch = Gtk.Switch()
        self.show_interface_comparison_switch.set_active(
            self.settings["show_interface_comparison"]
        )
        self.add_setting_row(
            page,
            "Mostrar comparación con Ubuntu",
            self.show_interface_comparison_switch,
        )

        exclusion_label = Gtk.Label(label="Excluir procesos del conteo por proceso", xalign=0)
        exclusion_label.get_style_context().add_class("section-title")
        page.pack_start(exclusion_label, False, False, 2)
        excluded_processes_view = Gtk.TextView()
        excluded_processes_view.get_style_context().add_class("exclusion-editor")
        excluded_processes_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        excluded_processes_view.set_size_request(-1, 58)
        self.excluded_processes_buffer = excluded_processes_view.get_buffer()
        self.excluded_processes_buffer.set_text(", ".join(self.settings["excluded_processes"]))
        page.pack_start(excluded_processes_view, False, False, 0)
        exclusion_note = Gtk.Label(
            label=(
                "Escribe los nombres que aparecen en la lista de procesos, separados por comas o líneas "
                "(por ejemplo, openvpn). No distingue mayúsculas. Se ocultan y restan de En vivo, Hoy e Historial; "
                "los datos guardados se conservan. Dominios no cambia."
            ),
            xalign=0,
        )
        exclusion_note.get_style_context().add_class("subtitle")
        exclusion_note.set_line_wrap(True)
        page.pack_start(exclusion_note, False, False, 0)

        page.pack_start(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL), False, False, 4)
        storage_title = Gtk.Label(label="Almacenamiento", xalign=0)
        storage_title.get_style_context().add_class("section-title")
        page.pack_start(storage_title, False, False, 0)
        storage_note = Gtk.Label(
            label="Reconstruye la base conservando los últimos 7 días o borra todo el historial. "
            "La medición en vivo y las preferencias no se pierden.",
            xalign=0,
        )
        storage_note.get_style_context().add_class("subtitle")
        storage_note.set_line_wrap(True)
        page.pack_start(storage_note, False, False, 0)
        compact_button = Gtk.Button(label="Reconstruir base · conservar últimos 7 días")
        compact_button.set_halign(Gtk.Align.START)
        compact_button.connect("clicked", self.on_compact_history_clicked)
        page.pack_start(compact_button, False, False, 0)
        clear_button = Gtk.Button(label="Borrar historial guardado")
        clear_button.get_style_context().add_class("destructive-action")
        clear_button.set_halign(Gtk.Align.START)
        clear_button.connect("clicked", self.on_clear_history_clicked)
        page.pack_start(clear_button, False, False, 0)

        self.settings_status = Gtk.Label(label="Los cambios se guardan automáticamente.", xalign=0)
        self.settings_status.get_style_context().add_class("subtitle")
        page.pack_start(self.settings_status, False, False, 0)

        self.live_refresh_combo.connect("changed", self.on_settings_changed)
        self.summary_refresh_combo.connect("changed", self.on_settings_changed)
        self.sort_combo.connect("changed", self.on_settings_changed)
        self.default_page_combo.connect("changed", self.on_settings_changed)
        self.keep_on_top_switch.connect("notify::active", self.on_settings_changed)
        self.show_interface_comparison_switch.connect("notify::active", self.on_settings_changed)
        self.excluded_processes_buffer.connect("changed", self.on_excluded_processes_changed)
        excluded_processes_view.connect("focus-out-event", self.on_settings_changed)
        settings_scroller = Gtk.ScrolledWindow()
        settings_scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        settings_scroller.set_min_content_height(220)
        settings_scroller.add(page)
        return settings_scroller

    def on_compact_history_clicked(self, *_args) -> None:
        dialog = Gtk.MessageDialog(
            transient_for=self.window,
            flags=Gtk.DialogFlags.MODAL,
            message_type=Gtk.MessageType.QUESTION,
            buttons=Gtk.ButtonsType.CANCEL,
            text="¿Reconstruir la base y conservar los últimos 7 días?",
        )
        dialog.format_secondary_text(
            "Se conservará el historial reciente de procesos y dominios, y se eliminarán los datos anteriores. "
            "Las preferencias y la medición en vivo no cambiarán."
        )
        dialog.add_button("Reconstruir base", Gtk.ResponseType.ACCEPT)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        response = dialog.run()
        dialog.destroy()
        if response != Gtk.ResponseType.ACCEPT:
            return

        self.settings_status.set_text("Reconstruyendo la base de datos…")
        try:
            result = compact_saved_history()
            if result.get("status") != "ok":
                self.settings_status.set_text(
                    result.get("message", "No se pudo reconstruir la base de datos.")
                )
                return
            self.settings_status.set_text(
                "Base reconstruida con el historial de los últimos 7 días."
            )
            self.refresh_today()
            self.refresh_history()
            self.refresh_domains()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self.settings_status.set_text(f"No se pudo reconstruir la base: {exc}")

    def on_clear_history_clicked(self, *_args) -> None:
        dialog = Gtk.MessageDialog(
            transient_for=self.window,
            flags=Gtk.DialogFlags.MODAL,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.CANCEL,
            text="¿Borrar todo el historial guardado?",
        )
        dialog.format_secondary_text(
            "Se eliminarán el historial de gráficos, los totales de Hoy y el consumo por dominio. "
            "La medición en vivo seguirá funcionando y el historial nuevo empezará a acumularse de inmediato."
        )
        confirm_button = dialog.add_button("Borrar historial", Gtk.ResponseType.ACCEPT)
        confirm_button.get_style_context().add_class("destructive-action")
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        response = dialog.run()
        dialog.destroy()
        if response != Gtk.ResponseType.ACCEPT:
            return

        self.settings_status.set_text("Borrando historial…")
        try:
            result = clear_saved_history()
            if result.get("status") != "ok":
                self.settings_status.set_text(result.get("message", "No se pudo borrar el historial."))
                return
            if result.get("space_reclaimed"):
                self.settings_status.set_text("Historial borrado y espacio de la base recuperado.")
            else:
                self.settings_status.set_text("Historial borrado. SQLite no pudo reducir el archivo esta vez.")
            self.refresh_today()
            self.refresh_history()
            self.refresh_domains()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self.settings_status.set_text(f"No se pudo borrar el historial: {exc}")

    @staticmethod
    def add_setting_row(page: Gtk.Box, label_text: str, control: Gtk.Widget) -> None:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        label = Gtk.Label(label=label_text, xalign=0)
        label.set_hexpand(True)
        row.pack_start(label, True, True, 0)
        row.pack_end(control, False, False, 0)
        page.pack_start(row, False, False, 0)

    def on_settings_changed(self, *_args) -> None:
        if self.excluded_processes_timeout_id:
            GLib.source_remove(self.excluded_processes_timeout_id)
            self.excluded_processes_timeout_id = None
        self.settings.update(
            {
                "refresh_seconds": int(self.live_refresh_combo.get_active_id()),
                "summary_refresh_seconds": int(self.summary_refresh_combo.get_active_id()),
                "sort_by": self.sort_combo.get_active_id(),
                "default_page": self.default_page_combo.get_active_id(),
                "keep_on_top": self.keep_on_top_switch.get_active(),
                "show_interface_comparison": self.show_interface_comparison_switch.get_active(),
                "excluded_processes": parse_excluded_processes(
                    self.excluded_processes_buffer.get_text(
                        *self.excluded_processes_buffer.get_bounds(), True
                    )
                ),
            }
        )
        if self.window:
            self.window.set_keep_above(self.settings["keep_on_top"])
        self.interface_comparison_card.set_no_show_all(
            not self.settings["show_interface_comparison"]
        )
        self.interface_comparison_card.set_visible(
            self.settings["show_interface_comparison"]
        )
        live_interval = self.settings["refresh_seconds"]
        unit = "segundo" if live_interval == 1 else "segundos"
        self.live_hint_label.set_text(
            f"Actualización cada {live_interval} {unit} · historial de 7 días"
        )
        self.apply_refresh_settings()
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            temp_path = SETTINGS_PATH.with_suffix(".tmp")
            temp_path.write_text(json.dumps(self.settings, indent=2) + "\n")
            temp_path.replace(SETTINGS_PATH)
            self.settings_status.set_text("Preferencias guardadas.")
        except OSError as exc:
            self.settings_status.set_text(f"No se pudieron guardar las preferencias: {exc}")

        if self.notebook and self.notebook.get_current_page() == 0:
            self.refresh()
        elif self.notebook and self.notebook.get_current_page() == 1:
            self.refresh_today()
        elif self.notebook and self.notebook.get_current_page() == 2:
            self.refresh_history()
        elif self.notebook and self.notebook.get_current_page() == 3:
            self.refresh_domains()

    def on_excluded_processes_changed(self, *_args) -> None:
        if self.excluded_processes_timeout_id:
            GLib.source_remove(self.excluded_processes_timeout_id)
        self.excluded_processes_timeout_id = GLib.timeout_add(
            400, self.save_excluded_processes
        )

    def save_excluded_processes(self) -> bool:
        self.excluded_processes_timeout_id = None
        self.on_settings_changed()
        return GLib.SOURCE_REMOVE

    def apply_refresh_settings(self) -> None:
        if self.live_timer_id:
            GLib.source_remove(self.live_timer_id)
        self.live_timer_id = GLib.timeout_add_seconds(
            self.settings["refresh_seconds"], self.refresh
        )
        if self.today_timer_id:
            GLib.source_remove(self.today_timer_id)
            self.today_timer_id = GLib.timeout_add_seconds(
                self.settings["summary_refresh_seconds"], self.refresh_today_timer
            )
        if self.domains_timer_id:
            GLib.source_remove(self.domains_timer_id)
            self.domains_timer_id = GLib.timeout_add_seconds(
                self.settings["summary_refresh_seconds"], self.refresh_domains_timer
            )
        if self.history_timer_id:
            GLib.source_remove(self.history_timer_id)
            self.history_timer_id = GLib.timeout_add_seconds(
                self.settings["summary_refresh_seconds"], self.refresh_history_timer
            )

    def show_window(self, *_args) -> None:
        if self.window:
            self.window.show_all()
            self.window.deiconify()
            self.window.present()

    def open_panel(self, *_args) -> None:
        if self.panel_process and self.panel_process.poll() is None:
            try:
                self.panel_process.send_signal(signal.SIGUSR1)
                return
            except ProcessLookupError:
                self.panel_process = None
        env, _ = clean_desktop_environment(os.environ.copy())
        self.panel_process = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--panel"],
            env=env,
            close_fds=True,
            start_new_session=True,
        )

    def close_panel(self, *_args) -> None:
        if self.panel_mode:
            self.app.quit()
        elif self.window:
            self.window.hide()

    def hide_window(self, *_args) -> bool:
        self.close_panel()
        return True

    def refresh(self) -> bool:
        try:
            data = read_snapshot(self.settings["excluded_processes"])
            self.last_error = ""
            self.status_label.set_text(data.get("message", "Midiendo"))
            self.status_label.get_style_context().remove_class("error")
            if data.get("status") == "error":
                self.status_label.get_style_context().add_class("error")
            self.download_value.set_text(format_rate(data.get("received_bps", 0)))
            self.upload_value.set_text(format_rate(data.get("sent_bps", 0)))
            self.total_value.set_text(
                f"↓ {format_bytes(data.get('received_bytes', 0))}   ↑ {format_bytes(data.get('sent_bytes', 0))}"
            )
            self.render_interface_comparison(data)
            self.render_current_leader(data.get("top_process"))
            self.render_processes(data.get("processes", []))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self.status_label.set_text("Servicio no disponible · ejecuta install.sh")
            self.status_label.get_style_context().add_class("error")
            if self.last_error != str(exc):
                self.last_error = str(exc)
                self.render_current_leader(None)
                self.render_processes([])
        return True

    def render_interface_comparison(self, data: dict) -> None:
        if not self.interface_comparison_title:
            return
        comparison = data.get("interface_comparison", {})
        if comparison.get("status") != "ok":
            self.interface_comparison_title.set_text("Comparación con la interfaz de Ubuntu")
            self.interface_comparison_values.set_text(
                "No se encontró una interfaz de ruta predeterminada disponible."
            )
            self.interface_comparison_difference.set_text("")
            return

        names = ", ".join(comparison.get("interfaces", [])) or "interfaz desconocida"
        system_received = comparison.get("received_bytes", 0)
        system_sent = comparison.get("sent_bytes", 0)
        netmeter_received = data.get("received_bytes", 0)
        netmeter_sent = data.get("sent_bytes", 0)
        self.interface_comparison_title.set_text(f"Interfaz de Ubuntu · {names}")
        self.interface_comparison_values.set_text(
            f"Ubuntu  ↓ {format_bytes(system_received)}  ↑ {format_bytes(system_sent)}\n"
            f"Netmeter  ↓ {format_bytes(netmeter_received)}  ↑ {format_bytes(netmeter_sent)}"
        )
        self.interface_comparison_difference.set_text(
            "Diferencia (Ubuntu − Netmeter):  "
            f"↓ {format_signed_bytes(comparison.get('received_difference_bytes', 0))}  "
            f"↑ {format_signed_bytes(comparison.get('sent_difference_bytes', 0))}"
        )

    def render_current_leader(self, process: dict | None) -> None:
        if not self.current_leader_name:
            return
        if not process:
            self.current_leader_name.set_text("Sin tráfico en este momento")
            self.current_leader_rate.set_text("0 B/s")
            self.current_leader_detail.set_text("El ranking se actualiza con la vista En vivo.")
            return

        received_bps = max(float(process.get("received_bps", 0)), 0)
        sent_bps = max(float(process.get("sent_bps", 0)), 0)
        total_bps = received_bps + sent_bps
        self.current_leader_name.set_text(
            f"{process.get('name', 'Proceso desconocido')}  ·  PID {process.get('pid', '?')}"
        )
        self.current_leader_rate.set_text(f"{format_rate(total_bps)} en total")
        self.current_leader_detail.set_text(
            f"↓ {format_rate(received_bps)}   ↑ {format_rate(sent_bps)}"
        )

    def build_today_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        page.get_style_context().add_class("panel")
        heading = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        title = Gtk.Label(label="Consumo de hoy", xalign=0)
        title.get_style_context().add_class("title")
        subtitle = Gtk.Label(label="Desde la medianoche · ordenado por consumo total", xalign=0)
        subtitle.get_style_context().add_class("subtitle")
        heading.pack_start(title, False, False, 0)
        heading.pack_start(subtitle, False, False, 0)
        page.pack_start(heading, False, False, 0)

        self.today_summary = Gtk.Label(label="Cargando consumo de hoy…", xalign=0)
        self.today_summary.get_style_context().add_class("section-title")
        self.today_summary.get_style_context().add_class("card")
        page.pack_start(self.today_summary, False, False, 0)

        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_min_content_height(170)
        self.today_process_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        scroller.add(self.today_process_box)
        page.pack_start(scroller, True, True, 0)
        return page

    def build_domains_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        page.get_style_context().add_class("panel")
        heading = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        title = Gtk.Label(label="Dominios que más consumieron", xalign=0)
        title.get_style_context().add_class("title")
        subtitle = Gtk.Label(label="Consumo desde la medianoche · ordenado por total", xalign=0)
        subtitle.get_style_context().add_class("subtitle")
        heading.pack_start(title, False, False, 0)
        heading.pack_start(subtitle, False, False, 0)
        page.pack_start(heading, False, False, 0)

        note = Gtk.Label(
            label=self.domains_note_text,
            xalign=0,
        )
        note.get_style_context().add_class("subtitle")
        note.set_line_wrap(True)
        self.domains_note = note
        page.pack_start(note, False, False, 0)

        self.domains_summary = Gtk.Label(label="Cargando consumo por dominio…", xalign=0)
        self.domains_summary.get_style_context().add_class("section-title")
        self.domains_summary.get_style_context().add_class("card")
        page.pack_start(self.domains_summary, False, False, 0)

        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_min_content_height(160)
        self.domains_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        scroller.add(self.domains_box)
        page.pack_start(scroller, True, True, 0)
        return page

    def build_history_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        page.get_style_context().add_class("panel")
        heading = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        title = Gtk.Label(label="Historial de tráfico", xalign=0)
        title.get_style_context().add_class("title")
        subtitle = Gtk.Label(label="Muestras guardadas mientras el servicio está activo", xalign=0)
        subtitle.get_style_context().add_class("subtitle")
        heading.pack_start(title, False, False, 0)
        heading.pack_start(subtitle, False, False, 0)
        page.pack_start(heading, False, False, 0)

        controls = Gtk.Box(spacing=8)
        self.range_combo = Gtk.ComboBoxText()
        self.range_combo.append("3600", "Última hora")
        self.range_combo.append("86400", "Últimas 24 h")
        self.range_combo.append("604800", "Últimos 7 días")
        self.range_combo.set_active_id("3600")
        self.range_combo.connect("changed", self.on_history_controls_changed)
        self.process_combo = Gtk.ComboBoxText()
        self.process_combo.append("all", "Todos los procesos")
        self.process_combo.set_active_id("all")
        self.process_changed_handler = self.process_combo.connect(
            "changed", self.on_history_controls_changed
        )
        self.process_combo.set_hexpand(True)
        controls.pack_start(self.range_combo, False, False, 0)
        controls.pack_start(self.process_combo, True, True, 0)
        page.pack_start(controls, False, False, 0)

        chart_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        chart_card.get_style_context().add_class("chart-card")
        legend = Gtk.Box(spacing=16)
        for text, style in (("● Descarga", "legend-download"), ("● Subida", "legend-upload")):
            label = Gtk.Label(label=text, xalign=0)
            label.get_style_context().add_class("legend")
            label.get_style_context().add_class(style)
            legend.pack_start(label, False, False, 0)
        chart_card.pack_start(legend, False, False, 0)
        self.history_chart = Gtk.DrawingArea()
        self.history_chart.set_size_request(340, 190)
        self.history_chart.connect("draw", self.draw_history_chart)
        chart_card.pack_start(self.history_chart, True, True, 0)
        page.pack_start(chart_card, True, True, 0)

        self.history_summary = Gtk.Label(label="Todavía no hay muestras guardadas.", xalign=0)
        self.history_summary.get_style_context().add_class("subtitle")
        self.history_summary.set_line_wrap(True)
        page.pack_start(self.history_summary, False, False, 0)
        return page

    def on_page_switch(self, _notebook, _page, page_number: int) -> None:
        if page_number == 1:
            GLib.idle_add(self.refresh_today_once)
            if not self.today_timer_started:
                self.today_timer_id = GLib.timeout_add_seconds(
                    self.settings["summary_refresh_seconds"], self.refresh_today_timer
                )
                self.today_timer_started = True
        elif page_number == 2:
            # Defer socket I/O and widget updates until GTK finishes switching pages.
            GLib.idle_add(self.refresh_history_once)
            if not self.history_timer_started:
                self.history_timer_id = GLib.timeout_add_seconds(
                    self.settings["summary_refresh_seconds"], self.refresh_history_timer
                )
                self.history_timer_started = True
        elif page_number == 3:
            GLib.idle_add(self.refresh_domains_once)
            if not self.domains_timer_started:
                self.domains_timer_id = GLib.timeout_add_seconds(
                    self.settings["summary_refresh_seconds"], self.refresh_domains_timer
                )
                self.domains_timer_started = True

    def refresh_history_once(self) -> bool:
        self.refresh_history()
        return GLib.SOURCE_REMOVE

    def refresh_today_once(self) -> bool:
        self.refresh_today()
        return GLib.SOURCE_REMOVE

    def refresh_today_timer(self) -> bool:
        if self.window and self.window.get_visible() and self.notebook.get_current_page() == 1:
            self.refresh_today()
        return True

    def refresh_domains_once(self) -> bool:
        self.refresh_domains()
        return GLib.SOURCE_REMOVE

    def refresh_domains_timer(self) -> bool:
        if self.window and self.window.get_visible() and self.notebook.get_current_page() == 3:
            self.refresh_domains()
        return True

    def refresh_domains(self) -> None:
        if not self.domains_box:
            return
        try:
            data = read_domains()
            if self.domains_note and data.get("dns_capture") == "error":
                self.domains_note.set_text(
                    data.get("dns_message", "No se pudo capturar DNS; se mostrarán IPs disponibles.")
                    + " La asociación también puede ser aproximada por DNS cifrado, VPN o IPs compartidas."
                )
            elif self.domains_note:
                self.domains_note.set_text(self.domains_note_text)
            for child in self.domains_box.get_children():
                self.domains_box.remove(child)
            rows = data.get("destinations", [])
            received_total = sum(row.get("received_bytes", 0) for row in rows)
            sent_total = sum(row.get("sent_bytes", 0) for row in rows)
            self.domains_summary.set_text(
                f"Hoy   ↓ {format_bytes(received_total)}   ↑ {format_bytes(sent_total)}   ·   "
                f"{len(rows)} destinos"
            )
            if not rows:
                empty = Gtk.Label(
                    label="Todavía no se ha registrado tráfico con destino identificable hoy.",
                    xalign=0,
                )
                empty.get_style_context().add_class("subtitle")
                empty.set_line_wrap(True)
                empty.set_margin_top(10)
                self.domains_box.pack_start(empty, False, False, 0)
            for row in rows:
                item = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                item.get_style_context().add_class("process")
                labels = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
                labels.set_hexpand(True)
                name = Gtk.Label(label=row.get("destination", "Destino desconocido"), xalign=0)
                name.get_style_context().add_class("process-name")
                name.set_ellipsize(3)
                received = int(row.get("received_bytes", 0))
                sent = int(row.get("sent_bytes", 0))
                detail = Gtk.Label(
                    label=(
                        f"↓ {format_bytes(received)}   ↑ {format_bytes(sent)}   ·   "
                        f"Total {format_bytes(received + sent)}"
                    ),
                    xalign=0,
                )
                detail.get_style_context().add_class("process-detail")
                labels.pack_start(name, False, False, 0)
                labels.pack_start(detail, False, False, 0)
                item.pack_start(labels, True, True, 0)
                self.domains_box.pack_start(item, False, False, 0)
            self.domains_box.show_all()
        except Exception as exc:
            print(f"Netmeter: no se pudo cargar el consumo por dominio: {exc}", file=sys.stderr)
            self.domains_summary.set_text("No se pudo leer el consumo por dominio. Comprueba el servicio.")

    def refresh_today(self) -> None:
        if not self.today_process_box:
            return
        try:
            data = read_today(self.settings["excluded_processes"])
            self.today_summary.set_text(
                f"Total de hoy   ↓ {format_bytes(data.get('received_bytes', 0))}   "
                f"↑ {format_bytes(data.get('sent_bytes', 0))}"
            )
            for child in self.today_process_box.get_children():
                self.today_process_box.remove(child)
            rows = data.get("processes", [])
            rows.sort(key=self.process_sort_value, reverse=True)
            if not rows:
                empty = Gtk.Label(label="Todavía no se ha registrado tráfico hoy", xalign=0)
                empty.get_style_context().add_class("subtitle")
                empty.set_margin_top(10)
                self.today_process_box.pack_start(empty, False, False, 0)
            for row in rows:
                item = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                item.get_style_context().add_class("process")
                labels = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
                labels.set_hexpand(True)
                name = Gtk.Label(label=f"{row['name']}  ·  PID {row['pid']}", xalign=0)
                name.get_style_context().add_class("process-name")
                total = row["received_bytes"] + row["sent_bytes"]
                detail = Gtk.Label(
                    label=(
                        f"↓ {format_bytes(row['received_bytes'])}   "
                        f"↑ {format_bytes(row['sent_bytes'])}   ·   "
                        f"Total {format_bytes(total)}"
                    ),
                    xalign=0,
                )
                detail.get_style_context().add_class("process-detail")
                labels.pack_start(name, False, False, 0)
                labels.pack_start(detail, False, False, 0)
                item.pack_start(labels, True, True, 0)
                self.today_process_box.pack_start(item, False, False, 0)
            self.today_process_box.show_all()
        except Exception as exc:
            print(f"Netmeter: no se pudo cargar el consumo de hoy: {exc}", file=sys.stderr)
            self.today_summary.set_text("No se pudo leer el consumo de hoy. Comprueba el servicio.")

    def refresh_history_timer(self) -> bool:
        if (
            self.window
            and self.window.get_visible()
            and self.history_timer_started
            and self.notebook.get_current_page() == 2
        ):
            self.refresh_history()
        return True

    def on_history_controls_changed(self, *_args) -> None:
        if self.history_chart and self.range_combo.get_active_id():
            self.refresh_history()

    def refresh_history(self) -> None:
        if not self.history_chart or not self.range_combo.get_active_id():
            return
        try:
            self.history_range = int(self.range_combo.get_active_id())
            selected = self.process_combo.get_active_id() or "all"
            excluded_processes = self.settings["excluded_processes"]
            data = read_history(self.history_range, selected, excluded_processes)
            self.history_samples = data.get("samples", [])
            processes = data.get("processes", [])
            new_ids = [f"{p['pid']}:{p['start_ticks']}" for p in processes]
            old_ids = [p.get("id") for p in self.history_processes]
            self.history_processes = [dict(p, id=process_id) for p, process_id in zip(processes, new_ids)]
            if new_ids != old_ids:
                self.process_combo.handler_block(self.process_changed_handler)
                self.process_combo.remove_all()
                self.process_combo.append("all", "Todos los procesos")
                for process in self.history_processes:
                    self.process_combo.append(
                        process["id"], f"{process['name']} · PID {process['pid']}"
                    )
                selection_was_removed = selected != "all" and selected not in new_ids
                if selection_was_removed:
                    selected = "all"
                self.process_combo.set_active_id(selected)
                self.process_combo.handler_unblock(self.process_changed_handler)
                if selection_was_removed:
                    self.history_samples = read_history(
                        self.history_range, "all", excluded_processes
                    ).get("samples", [])
            self.update_history_summary(selected)
            self.history_chart.queue_draw()
        except Exception as exc:
            print(f"Netmeter: no se pudo cargar el historial: {exc}", file=sys.stderr)
            self.history_samples = []
            self.history_summary.set_text("No se pudo leer el historial. Comprueba que el servicio esté activo.")
            self.history_chart.queue_draw()

    def update_history_summary(self, _selected: str) -> None:
        received = sum(point["received_bytes"] for point in self.history_samples)
        sent = sum(point["sent_bytes"] for point in self.history_samples)
        if not (received or sent):
            self.history_summary.set_text(
                "Todavía no hay muestras para este período. El historial empieza al acumular tráfico con el servicio activo."
            )
            return
        period = {3600: "última hora", 86400: "últimas 24 horas", 604800: "últimos 7 días"}.get(self.history_range, "período")
        self.history_summary.set_text(
            f"En la {period}:  ↓ {format_bytes(received)} descargados   ↑ {format_bytes(sent)} subidos"
        )

    def draw_history_chart(self, _widget, cr) -> bool:
        allocation = self.history_chart.get_allocation()
        width, height = allocation.width, allocation.height
        left, right, top, bottom = 58, 12, 12, 38
        plot_width = max(width - left - right, 1)
        plot_height = max(height - top - bottom, 1)
        cr.set_source_rgb(1, 1, 1)
        cr.paint()
        samples = self.history_samples
        max_value = max(
            (max(point["received_bytes"], point["sent_bytes"]) for point in samples),
            default=0,
        )
        cr.select_font_face("Sans", 0, 0)
        cr.set_font_size(9)
        if max_value <= 0:
            cr.set_source_rgb(0.42, 0.45, 0.49)
            cr.set_font_size(12)
            cr.move_to(left + 8, top + plot_height / 2)
            cr.show_text("Sin tráfico en este período")
            return False
        max_value *= 1.15
        for step in range(5):
            y = top + plot_height * step / 4
            value = max_value * (4 - step) / 4
            cr.set_source_rgb(0.89, 0.91, 0.93)
            cr.set_line_width(1)
            cr.move_to(left, y)
            cr.line_to(width - right, y)
            cr.stroke()
            cr.set_source_rgb(0.42, 0.45, 0.49)
            cr.move_to(2, y + 3)
            cr.show_text(format_bytes(value))
        for idx in (0, len(samples) // 2, len(samples) - 1):
            if 0 <= idx < len(samples):
                stamp = datetime.fromtimestamp(samples[idx]["timestamp"])
                fmt = "%H:%M" if self.history_range == 3600 else ("%d/%m %H:%M" if self.history_range == 86400 else "%d/%m")
                x = left + plot_width * idx / max(len(samples) - 1, 1)
                cr.set_source_rgb(0.42, 0.45, 0.49)
                cr.move_to(max(left, x - 18), height - 12)
                cr.show_text(stamp.strftime(fmt))
        for field, color in (("received_bytes", (0.12, 0.48, 0.82)), ("sent_bytes", (0.95, 0.48, 0.18))):
            cr.set_source_rgb(*color)
            cr.set_line_width(2)
            for idx, point in enumerate(samples):
                x = left + plot_width * idx / max(len(samples) - 1, 1)
                y = top + plot_height * (1 - point[field] / max_value)
                if idx == 0:
                    cr.move_to(x, y)
                else:
                    cr.line_to(x, y)
            cr.stroke()
        return False

    def render_processes(self, rows: list[dict]) -> None:
        rows = sorted(rows, key=self.process_sort_value, reverse=True)
        for child in self.process_box.get_children():
            self.process_box.remove(child)
        if not rows:
            empty = Gtk.Label(label="Aún no hay tráfico de procesos", xalign=0)
            empty.get_style_context().add_class("subtitle")
            empty.set_margin_top(10)
            self.process_box.pack_start(empty, False, False, 0)
        for row in rows:
            item = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            item.get_style_context().add_class("process")
            labels = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            labels.set_hexpand(True)
            name = Gtk.Label(label=f"{row['name']}  ·  PID {row['pid']}", xalign=0)
            name.get_style_context().add_class("process-name")
            detail = Gtk.Label(
                label=(
                    f"↓ {format_bytes(row['received_bytes'])} ({format_rate(row['received_bps'])})   "
                    f"↑ {format_bytes(row['sent_bytes'])} ({format_rate(row['sent_bps'])})"
                ),
                xalign=0,
            )
            detail.get_style_context().add_class("process-detail")
            labels.pack_start(name, False, False, 0)
            labels.pack_start(detail, False, False, 0)
            item.pack_start(labels, True, True, 0)
            row_event = Gtk.EventBox()
            row_event.set_visible_window(False)
            row_event.add_events(Gdk.EventMask.BUTTON_PRESS_MASK)
            row_event.connect(
                "button-press-event", self.on_process_row_button_press, row["name"]
            )
            row_event.add(item)
            self.process_box.pack_start(row_event, False, False, 0)
        self.process_box.show_all()

    def on_process_row_button_press(self, _widget, event, process_name: str) -> bool:
        if event.button != 3:
            return False
        menu = Gtk.Menu()
        menu.get_style_context().add_class("process-exclusion-menu")
        action = Gtk.MenuItem(label=f"Excluir «{process_name}» de las vistas por proceso")
        action.connect("activate", self.exclude_process, process_name)
        menu.append(action)
        menu.show_all()
        menu.popup(None, None, None, None, event.button, event.time)
        return True

    def exclude_process(self, _item, process_name: str) -> None:
        excluded = parse_excluded_processes(
            [*self.settings["excluded_processes"], process_name]
        )
        if excluded == self.settings["excluded_processes"]:
            return
        self.settings["excluded_processes"] = excluded
        self.excluded_processes_buffer.set_text(", ".join(excluded))
        self.on_settings_changed()

    def process_sort_value(self, row: dict) -> int:
        if self.settings["sort_by"] == "download":
            return row["received_bytes"]
        if self.settings["sort_by"] == "upload":
            return row["sent_bytes"]
        return row["received_bytes"] + row["sent_bytes"]


if __name__ == "__main__":
    panel_mode = "--panel" in sys.argv
    argv = [arg for arg in sys.argv if arg != "--panel"]
    NetmeterApp(panel_mode=panel_mode).app.run(argv)
