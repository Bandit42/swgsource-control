"""
SWG Source Control - desktop app for SWG Source (swg-main) server owners.

Connects to the SWG Source Control service on your server over HTTPS. The
first time you connect it shows the server's certificate fingerprint; once you
trust it, the app only talks to that exact certificate (so nobody in between
can pretend to be your server).

Run:      python swgsource_control.py
Preview:  python swgsource_control.py --demo   (sample data, no server needed)

License: MIT (see LICENSE).
"""

import base64
import hashlib
import http.client
import json
import os
import ssl
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from urllib.parse import urlencode, urlparse

APP_NAME = "SWG Source Control"
APP_VERSION = "0.1.0"
STATUS_REFRESH_MS = 10_000
LOG_REFRESH_MS = 3_000
PAGE_REFRESH_MS = 60_000

BG = "#0d1117"
PANEL = "#141b26"
PANEL_2 = "#1b2433"
LINE = "#2a3648"
TEXT = "#dce3ee"
MUTED = "#8090a8"
ACCENT = "#4fb3ff"
GREEN = "#35d08a"
RED = "#ff6370"
AMBER = "#f5b041"

IS_WINDOWS = sys.platform.startswith("win")
FONT = "Segoe UI" if IS_WINDOWS else "DejaVu Sans"
MONO = "Consolas" if IS_WINDOWS else "DejaVu Sans Mono"


# ---------------------------------------------------------------- profiles (saved connections)
def data_path():
    base = os.environ.get("APPDATA") or os.path.expanduser("~/.config")
    folder = os.path.join(base, "SWGSourceControl")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, "profiles.json")


def _dpapi(data, protect):
    """Encrypt/decrypt with Windows DPAPI (only this Windows user can decrypt)."""
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = Blob()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("DPAPI call failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def encode_key(key):
    if not key:
        return ""
    if IS_WINDOWS:
        return "dpapi:" + base64.b64encode(_dpapi(key.encode(), True)).decode()
    return "plain:" + key


def decode_key(stored):
    try:
        if stored.startswith("dpapi:"):
            return _dpapi(base64.b64decode(stored[6:]), False).decode()
        if stored.startswith("plain:"):
            return stored[6:]
    except (OSError, ValueError):
        pass
    return ""


def load_profiles():
    try:
        with open(data_path(), encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data.get("profiles"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"last": "", "profiles": {}}


def save_profiles(data):
    tmp = data_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, data_path())


# ---------------------------------------------------------------- API client
class ApiError(Exception):
    pass


class LoginNeeded(ApiError):
    pass


class PinMismatch(ApiError):
    def __init__(self, seen):
        super().__init__("certificate changed")
        self.seen = seen


def fingerprint(der):
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


class Client:
    def __init__(self, url, pin=""):
        u = urlparse(url if "://" in url else "https://" + url)
        if u.scheme != "https" or not u.hostname:
            raise ApiError("The server address must look like https://your-server:8790")
        self.host, self.port = u.hostname, u.port or 8790
        self.pin = pin or ""
        self.token = ""
        self.last_fp = ""

    def _connect(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # trust is decided by the pinned fingerprint below
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=20, context=ctx)
        conn.connect()
        fp = fingerprint(conn.sock.getpeercert(binary_form=True))
        self.last_fp = fp
        if self.pin and fp != self.pin:
            conn.close()
            raise PinMismatch(fp)
        return conn

    def request(self, method, path, body=None, auth=True):
        if auth and not self.pin:
            raise ApiError("The server certificate has not been trusted yet.")
        try:
            conn = self._connect()
            headers = {"Content-Type": "application/json", "User-Agent": "SWGSourceControl/" + APP_VERSION}
            if auth and self.token:
                headers["Authorization"] = "Bearer " + self.token
            conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            conn.close()
        except PinMismatch:
            raise
        except ssl.SSLError as e:
            raise ApiError("Secure connection failed: %s" % e)
        except (OSError, http.client.HTTPException) as e:
            raise ApiError("Cannot reach %s:%d (%s). Is the service running and the port open?" % (self.host, self.port, e))
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise ApiError("The server sent an unexpected answer (HTTP %d)." % resp.status)
        if resp.status == 401 and data.get("login_required"):
            raise LoginNeeded(data.get("message", "Login needed."))
        if not data.get("success"):
            raise ApiError(data.get("message") or "Request failed (HTTP %d)." % resp.status)
        return data

    # --- endpoints
    def probe(self):
        """Connect without a pin check result requirement; returns (info, fingerprint)."""
        saved, self.pin = self.pin, ""
        try:
            info = self.request("GET", "/api/info", auth=False)
        finally:
            self.pin = saved
        return info, self.last_fp

    def info(self):
        return self.request("GET", "/api/info", auth=False)

    def login(self, key, totp=""):
        self.token = self.request("POST", "/api/login", {"key": key, "totp": totp}, auth=False)["token"]

    def status(self):
        return self.request("GET", "/api/status")

    def control(self, action):
        return self.request("POST", "/api/control", {"action": action})

    def action(self, action_id):
        return self.request("GET", "/api/action?" + urlencode({"id": action_id}))

    def settings(self):
        return self.request("GET", "/api/settings")

    def save_settings(self, changes):
        return self.request("POST", "/api/settings", {"changes": changes})

    def logs(self):
        return self.request("GET", "/api/logs")

    def log(self, name, lines):
        return self.request("GET", "/api/log?" + urlencode({"name": name, "lines": lines}))


class DemoClient(Client):
    """Sample data so the app can be previewed without a server."""

    def __init__(self):
        self.pin, self.token, self.last_fp = "DEMO", "demo", "DEMO"
        self.start = time.time() - 3 * 3600 - 125
        self.online = True
        self.values = {"xpMultiplier": "1", "idleLogoutTimeSec": "1800", "Death_Watch": "1", "Geonosian": "1",
                       "goldenTicket": "false", "rlsEnabled": "true", "rlsDropChance": "0.05"}
        self.act = None

    def probe(self):
        return self.info(), "DEMO"

    def info(self):
        return {"success": True, "server_name": "Demo Galaxy", "version": "0.1.0", "totp_required": False}

    def login(self, key, totp=""):
        pass

    def status(self):
        return {"success": True, "server_name": "Demo Galaxy", "online": self.online, "processes": 11 if self.online else 0,
                "uptime_seconds": int(time.time() - self.start) if self.online else None, "players": 14 if self.online else None,
                "memory_used_pct": 48, "disk_free_gb": 212, "commands": ["restart", "start", "stop"], "action_running": None}

    def control(self, action):
        self.act = (action, time.time())
        return {"success": True, "id": "demo_" + action, "message": action.capitalize() + " command started."}

    def action(self, action_id):
        action, t0 = self.act
        done = time.time() - t0 > 3
        if done:
            self.online = action != "stop"
            if action != "stop" and self.online:
                self.start = time.time()
        lines = ["$ ./%sServer.sh" % action, "working..."] + (["finished"] if done else [])
        return {"success": True, "done": done, "exit": 0 if done else None, "lines": lines}

    def settings(self):
        cat = [("Bonus", [("xpMultiplier", "XP Multiplier", "float", None, 0.1, 20, "Multiplies experience gained. 1 = normal.")]),
               ("Gameplay Basics", [("idleLogoutTimeSec", "Idle Logout Time (seconds)", "int", None, 30, 3600, "Idle time before logout.")]),
               ("Dungeon Toggles", [("Death_Watch", "Death Watch Bunker", "enum", ["1", "0"], None, None, "Opens the Death Watch Bunker."),
                                    ("Geonosian", "Geonosian Bunker", "enum", ["1", "0"], None, None, "Opens the Geonosian Bunker.")]),
               ("Golden Ticket Event", [("goldenTicket", "Golden Ticket Lottery", "enum", ["true", "false"], None, None, "Lottery event on/off.")]),
               ("Rare Loot", [("rlsEnabled", "Rare Loot System Enabled", "enum", ["true", "false"], None, None, "Rare loot on/off."),
                              ("rlsDropChance", "Drop Chance", "float", None, 0, 1, "Base chance (0-1) for a rare loot roll.")])]
        return {"success": True, "categories": [
            {"name": c, "settings": [{"key": k, "label": l, "type": t, "options": o, "min": mn, "max": mx, "help": h,
                                      "value": self.values[k]} for k, l, t, o, mn, mx, h in items]} for c, items in cat]}

    def save_settings(self, changes):
        self.values.update(changes)
        return {"success": True, "message": "Saved %d setting(s)." % len(changes), "restart_needed": True}

    def logs(self):
        return {"success": True, "logs": ["central", "login"]}

    def log(self, name, lines):
        now = time.strftime("%H:%M:%S")
        return {"success": True, "lines": ["[%s] %s: Current Population: 14" % (now, name), "[%s] %s: heartbeat ok" % (now, name)]}


# ---------------------------------------------------------------- small widgets
def fmt_uptime(seconds):
    if seconds is None:
        return "—"
    seconds = int(seconds)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    return ("%dd " % d if d else "") + "%dh %dm %ds" % (h, m, s)


class StatTile(tk.Frame):
    def __init__(self, master, label):
        super().__init__(master, bg=PANEL_2, highlightbackground=LINE, highlightthickness=1)
        tk.Label(self, text=label.upper(), bg=PANEL_2, fg=MUTED, font=(FONT, 8, "bold")).pack(anchor="w", padx=12, pady=(10, 0))
        self.value = tk.Label(self, text="—", bg=PANEL_2, fg=TEXT, font=(FONT, 17, "bold"))
        self.value.pack(anchor="w", padx=12, pady=(2, 10))

    def set(self, text, color=TEXT):
        self.value.config(text=text, fg=color)


def button(master, text, command, color, width=11):
    return tk.Button(master, text=text, command=command, bg=color, fg="#0d1117", activebackground=color,
                     activeforeground="#000", relief="flat", font=(FONT, 10, "bold"), width=width, cursor="hand2",
                     bd=0, padx=8, pady=7, highlightthickness=0, disabledforeground="#55606f")


def flat_button(master, text, command):
    return tk.Button(master, text=text, command=command, bg=PANEL_2, fg=TEXT, relief="flat", activebackground=LINE,
                     activeforeground=TEXT, font=(FONT, 9), cursor="hand2", padx=10, pady=4, bd=0, highlightthickness=0)


# ---------------------------------------------------------------- connection dialog
class ConnectDialog(tk.Toplevel):
    def __init__(self, master, profiles):
        super().__init__(master)
        self.title("Connect to a server")
        self.configure(bg=PANEL)
        self.resizable(False, False)
        self.transient(master)
        self.result = None
        self.profiles = profiles
        names = sorted(profiles["profiles"])
        self.v_name = tk.StringVar(value=profiles.get("last") or (names[0] if names else "My server"))
        self.v_url = tk.StringVar()
        self.v_key = tk.StringVar()
        self.v_remember = tk.BooleanVar(value=True)
        pad = {"padx": 14, "pady": 4}

        def row(r, label, widget):
            tk.Label(self, text=label, bg=PANEL, fg=MUTED, font=(FONT, 9, "bold")).grid(row=r, column=0, sticky="w", **pad)
            widget.grid(row=r, column=1, sticky="we", **pad)

        self.cb = ttk.Combobox(self, textvariable=self.v_name, values=names, width=38)
        self.cb.bind("<<ComboboxSelected>>", lambda e: self._fill())
        row(0, "Profile name", self.cb)
        row(1, "Server address", tk.Entry(self, textvariable=self.v_url, width=40, bg=PANEL_2, fg=TEXT, insertbackground=TEXT, relief="flat"))
        row(2, "Owner key", tk.Entry(self, textvariable=self.v_key, width=40, show="•", bg=PANEL_2, fg=TEXT, insertbackground=TEXT, relief="flat"))
        tk.Checkbutton(self, text="Remember the owner key on this PC (encrypted for your Windows user)", variable=self.v_remember,
                       bg=PANEL, fg=TEXT, selectcolor=PANEL_2, activebackground=PANEL, activeforeground=TEXT).grid(row=3, column=1, sticky="w", padx=14)
        tk.Label(self, text="Example address: https://192.168.1.10:8790  (the installer prints it)", bg=PANEL, fg=MUTED,
                 font=(FONT, 8)).grid(row=4, column=1, sticky="w", padx=14)
        self.pin_label = tk.Label(self, text="", bg=PANEL, fg=MUTED, font=(FONT, 8), wraplength=360, justify="left")
        self.pin_label.grid(row=5, column=1, sticky="w", padx=14, pady=(6, 0))
        bar = tk.Frame(self, bg=PANEL)
        bar.grid(row=6, column=0, columnspan=2, sticky="e", padx=14, pady=12)
        flat_button(bar, "Forget certificate", self._forget_pin).pack(side="left", padx=4)
        flat_button(bar, "Delete profile", self._delete).pack(side="left", padx=4)
        button(bar, "Connect", self._ok, ACCENT).pack(side="left", padx=(10, 0))
        self.bind("<Return>", lambda e: self._ok())
        self._fill()
        self.grab_set()

    def _fill(self):
        p = self.profiles["profiles"].get(self.v_name.get(), {})
        self.v_url.set(p.get("url", self.v_url.get() or "https://"))
        self.v_key.set(decode_key(p.get("key", "")))
        self.pin_label.config(text=("Trusted certificate: " + p["pin"][:23] + "…") if p.get("pin") else "Certificate: not trusted yet (you'll be asked when you connect).")

    def _forget_pin(self):
        p = self.profiles["profiles"].get(self.v_name.get())
        if p and p.get("pin") and messagebox.askyesno(APP_NAME, "Forget the trusted certificate for this profile?\n\n"
                                                      "Only do this if you re-installed the service or made a new certificate. "
                                                      "You'll be asked to check the new fingerprint.", parent=self):
            p["pin"] = ""
            save_profiles(self.profiles)
            self._fill()

    def _delete(self):
        name = self.v_name.get()
        if name in self.profiles["profiles"] and messagebox.askyesno(APP_NAME, "Delete the profile '%s'?" % name, parent=self):
            del self.profiles["profiles"][name]
            save_profiles(self.profiles)
            names = sorted(self.profiles["profiles"])
            self.cb.config(values=names)
            self.v_name.set(names[0] if names else "My server")
            self._fill()

    def _ok(self):
        name, url, key = self.v_name.get().strip(), self.v_url.get().strip(), self.v_key.get().strip()
        if not name or len(url) < 10 or not key:
            messagebox.showerror(APP_NAME, "Fill in the profile name, server address and owner key.", parent=self)
            return
        if "://" not in url:
            url = "https://" + url
        p = self.profiles["profiles"].setdefault(name, {})
        if p.get("url") and p["url"] != url:
            p["pin"] = ""  # different server, so trust it again
        p["url"] = url
        p["key"] = encode_key(key) if self.v_remember.get() else ""
        self.profiles["last"] = name
        save_profiles(self.profiles)
        self.result = (name, url, key)
        self.destroy()


# ---------------------------------------------------------------- main window
class App(tk.Tk):
    def __init__(self, demo=False):
        super().__init__()
        self.demo = demo
        self.title(APP_NAME + ("  (preview - sample data)" if demo else ""))
        self.geometry("1060x700")
        self.minsize(900, 600)
        self.configure(bg=BG)
        self.profiles = load_profiles()
        self.profile = None
        self.owner_key = ""
        self.client = DemoClient() if demo else None
        self.connected = False
        self._uptime_base = None
        self._setting_vars, self._setting_original, self._labels = {}, {}, {}
        self._action_id = None
        self._style()
        self._build()
        self.after(1000, self._tick_uptime)
        self.after(STATUS_REFRESH_MS, self._status_loop)
        self.after(LOG_REFRESH_MS, self._log_loop)
        self.after(PAGE_REFRESH_MS, self._page_loop)
        self.after(150, self._start)

    # ---- styling
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL_2, font=(FONT, 10))
        s.configure("TNotebook", background=BG, borderwidth=0, bordercolor=BG, lightcolor=BG, darkcolor=BG)
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(18, 8), font=(FONT, 10, "bold"),
                    borderwidth=0, bordercolor=BG, lightcolor=PANEL, darkcolor=PANEL, focuscolor=PANEL)
        s.map("TNotebook.Tab", background=[("selected", PANEL_2)], foreground=[("selected", ACCENT)],
              lightcolor=[("selected", PANEL_2)], expand=[("selected", (0, 0, 0, 0))])
        s.configure("TCombobox", fieldbackground=PANEL_2, background=PANEL_2, foreground=TEXT, arrowcolor=TEXT,
                    bordercolor=LINE, lightcolor=PANEL_2, darkcolor=PANEL_2)
        s.map("TCombobox", fieldbackground=[("readonly", PANEL_2)], foreground=[("readonly", TEXT)],
              selectbackground=[("readonly", PANEL_2)], selectforeground=[("readonly", TEXT)], background=[("readonly", PANEL_2)])
        self.option_add("*TCombobox*Listbox.background", PANEL_2)
        self.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.option_add("*TCombobox*Listbox.selectBackground", LINE)
        self.option_add("*TCombobox*Listbox.selectForeground", ACCENT)
        s.configure("Vertical.TScrollbar", background=PANEL_2, troughcolor=PANEL, bordercolor=PANEL,
                    lightcolor=PANEL_2, darkcolor=PANEL_2, arrowcolor=MUTED, gripcount=0)

    # ---- layout
    def _build(self):
        top = tk.Frame(self, bg=PANEL)
        top.pack(fill="x")
        tk.Label(top, text="SWG SOURCE CONTROL", bg=PANEL, fg=ACCENT, font=(FONT, 14, "bold")).pack(side="left", padx=18, pady=12)
        self.server_label = tk.Label(top, text="", bg=PANEL, fg=MUTED, font=(FONT, 11))
        self.server_label.pack(side="left")
        flat_button(top, "⚙  Connection", self.change_connection).pack(side="right", padx=14)
        self.conn_label = tk.Label(top, text="● not connected", bg=PANEL, fg=MUTED, font=(FONT, 9, "bold"))
        self.conn_label.pack(side="right", padx=6)

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=14, pady=14)
        self.tab_dash, self.tab_settings, self.tab_logs = (tk.Frame(self.nb, bg=BG) for _ in range(3))
        self.nb.add(self.tab_dash, text="  Dashboard  ")
        self.nb.add(self.tab_settings, text="  Settings  ")
        self.nb.add(self.tab_logs, text="  Logs  ")
        self.nb.bind("<<NotebookTabChanged>>", lambda e: self._refresh_tab())
        self._build_dashboard()
        self._build_settings()
        self._build_logs()
        self.statusbar = tk.Label(self, text="Ready.", bg=PANEL, fg=MUTED, anchor="w", font=(FONT, 9), padx=14, pady=5)
        self.statusbar.pack(fill="x", side="bottom")

    def _build_dashboard(self):
        f = self.tab_dash
        head = tk.Frame(f, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        head.pack(fill="x", pady=(10, 12))
        self.badge = tk.Label(head, text="  —  ", bg=LINE, fg=TEXT, font=(FONT, 11, "bold"), padx=10, pady=6)
        self.badge.pack(side="left", padx=16, pady=16)
        info = tk.Frame(head, bg=PANEL)
        info.pack(side="left")
        self.galaxy_label = tk.Label(info, text="", bg=PANEL, fg=TEXT, font=(FONT, 14, "bold"))
        self.galaxy_label.pack(anchor="w")
        self.status_sub = tk.Label(info, text="Not connected.", bg=PANEL, fg=MUTED, font=(FONT, 10))
        self.status_sub.pack(anchor="w")

        tiles = tk.Frame(f, bg=BG)
        tiles.pack(fill="x")
        self.t_players, self.t_uptime, self.t_procs, self.t_mem, self.t_disk = (
            StatTile(tiles, n) for n in ("Players online", "Uptime", "Server processes", "Memory used", "Disk free"))
        for i, t in enumerate((self.t_players, self.t_uptime, self.t_procs, self.t_mem, self.t_disk)):
            t.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            tiles.columnconfigure(i, weight=1)

        ctl = tk.Frame(f, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        ctl.pack(fill="x", pady=12)
        tk.Label(ctl, text="SERVER CONTROL", bg=PANEL, fg=MUTED, font=(FONT, 9, "bold")).pack(anchor="w", padx=16, pady=(12, 6))
        row = tk.Frame(ctl, bg=PANEL)
        row.pack(anchor="w", padx=16, pady=(0, 14))
        self.btn = {
            "start": button(row, "▶  Start", lambda: self.control("start"), GREEN),
            "stop": button(row, "■  Stop", lambda: self.control("stop"), RED),
            "restart": button(row, "⟳  Restart", lambda: self.control("restart"), AMBER),
        }
        self._btn_color = {"start": GREEN, "stop": RED, "restart": AMBER}
        for name, b in self.btn.items():
            b.pack(side="left", padx=(0, 10))
            self._enable(name, False)
        flat_button(row, "Refresh", self.refresh_status).pack(side="left", padx=(10, 0))

        out = tk.Frame(f, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        out.pack(fill="both", expand=True)
        self.action_title = tk.Label(out, text="COMMAND OUTPUT", bg=PANEL, fg=MUTED, font=(FONT, 9, "bold"))
        self.action_title.pack(anchor="w", padx=16, pady=(10, 4))
        self.action_text = tk.Text(out, bg="#0a0e14", fg=TEXT, font=(MONO, 9), relief="flat", height=8, wrap="none")
        self.action_text.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.action_text.insert("end", "Output from Start / Stop / Restart shows here.")
        self.action_text.config(state="disabled")

    def _build_settings(self):
        f = self.tab_settings
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", pady=(10, 8))
        tk.Label(bar, text="Only settings that exist in your server's .cfg files are shown. Changes need a server restart.",
                 bg=BG, fg=MUTED, font=(FONT, 9)).pack(side="left")
        button(bar, "Save changes", self.save_settings, ACCENT, width=13).pack(side="right")
        flat_button(bar, "Reload", self.load_settings).pack(side="right", padx=8)
        body = tk.Frame(f, bg=BG)
        body.pack(fill="both", expand=True)
        self.cat_list = tk.Listbox(body, bg=PANEL, fg=TEXT, selectbackground=PANEL_2, selectforeground=ACCENT, relief="flat",
                                   font=(FONT, 10, "bold"), width=26, activestyle="none", highlightthickness=0, bd=0, exportselection=False)
        self.cat_list.pack(side="left", fill="y")
        self.cat_list.bind("<<ListboxSelect>>", lambda e: self._show_category())
        holder = tk.Frame(body, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        holder.pack(side="left", fill="both", expand=True, padx=(12, 0))
        self.form_canvas = tk.Canvas(holder, bg=PANEL, highlightthickness=0)
        sb = ttk.Scrollbar(holder, orient="vertical", command=self.form_canvas.yview)
        self.form_canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.form_canvas.pack(side="left", fill="both", expand=True)
        self.form = tk.Frame(self.form_canvas, bg=PANEL)
        self._form_win = self.form_canvas.create_window((0, 0), window=self.form, anchor="nw")
        self.form.bind("<Configure>", lambda e: self.form_canvas.configure(scrollregion=self.form_canvas.bbox("all")))
        self.form_canvas.bind("<Configure>", lambda e: self.form_canvas.itemconfig(self._form_win, width=e.width))
        self._categories = []

    def _build_logs(self):
        f = self.tab_logs
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", pady=(10, 8))
        tk.Label(bar, text="Log:", bg=BG, fg=MUTED, font=(FONT, 9, "bold")).pack(side="left")
        self.v_log = tk.StringVar()
        self.log_cb = ttk.Combobox(bar, textvariable=self.v_log, state="readonly", width=28)
        self.log_cb.pack(side="left", padx=8)
        self.log_cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_log())
        tk.Label(bar, text="Lines:", bg=BG, fg=MUTED, font=(FONT, 9, "bold")).pack(side="left", padx=(12, 0))
        self.v_lines = tk.StringVar(value="200")
        ttk.Combobox(bar, textvariable=self.v_lines, values=["100", "200", "500", "1000"], state="readonly", width=6).pack(side="left", padx=8)
        self.v_follow = tk.BooleanVar(value=True)
        tk.Checkbutton(bar, text="Auto-refresh", variable=self.v_follow, bg=BG, fg=TEXT, selectcolor=PANEL_2,
                       activebackground=BG, activeforeground=TEXT).pack(side="left", padx=12)
        flat_button(bar, "Refresh", self.refresh_log).pack(side="right")
        self.log_text = tk.Text(f, bg="#0a0e14", fg=TEXT, font=(MONO, 9), relief="flat", wrap="none")
        self.log_text.pack(fill="both", expand=True)
        self.log_text.config(state="disabled")

    # ---- helpers
    def say(self, text, color=MUTED):
        self.statusbar.config(text=time.strftime("%H:%M:%S  ") + text, fg=color)

    def run_bg(self, fn, on_ok, on_err=None):
        def worker():
            try:
                result = fn()
            except LoginNeeded:
                self.after(0, self._session_expired)
                return
            except PinMismatch as exc:
                self.after(0, lambda s=exc.seen: self._pin_changed(s))
                return
            except ApiError as exc:
                message = str(exc)
            except Exception as exc:  # keep the window alive whatever happens
                message = "Unexpected error: %s: %s" % (type(exc).__name__, exc)
            else:
                self.after(0, lambda r=result: on_ok(r))
                return
            self.after(0, lambda m=message: (on_err or self.show_error)(m))
        threading.Thread(target=worker, daemon=True).start()

    def show_error(self, msg):
        self.say(msg, RED)

    def _set_text(self, widget, lines, keep_scroll=False):
        at_end = widget.yview()[1] > 0.98
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", "\n".join(lines))
        widget.config(state="disabled")
        if at_end or not keep_scroll:
            widget.see("end")

    # ---- connection
    def _start(self):
        if self.demo:
            self.connected = True
            self._after_login({"server_name": "Demo Galaxy"})
            return
        last = self.profiles.get("last")
        p = self.profiles["profiles"].get(last)
        if p and p.get("url") and decode_key(p.get("key", "")):
            self.connect(last, p["url"], decode_key(p["key"]))
        else:
            self.change_connection()

    def change_connection(self):
        if self.demo:
            messagebox.showinfo(APP_NAME, "This is the preview with sample data. Run without --demo to connect to a server.")
            return
        d = ConnectDialog(self, self.profiles)
        self.wait_window(d)
        if d.result:
            self.connect(*d.result)

    def connect(self, name, url, key):
        self.profile, self.owner_key, self.connected = name, key, False
        try:
            client = Client(url, self.profiles["profiles"][name].get("pin", ""))
        except ApiError as e:
            return self.show_error(str(e))
        self.client = client
        self.conn_label.config(text="● connecting…", fg=MUTED)
        self.say("Connecting to %s…" % url)

        def step():
            if not client.pin:
                info, fp = client.probe()
                return ("trust", info, fp)
            return ("ok", client.info(), client.last_fp)

        self.run_bg(step, self._connected_step, self._connect_failed)

    def _connect_failed(self, msg):
        self.conn_label.config(text="● offline", fg=RED)
        self.show_error(msg)

    def _connected_step(self, res):
        kind, info, fp = res
        if kind == "trust":
            ok = messagebox.askyesno(APP_NAME, "First connection to '%s'.\n\nThe server's certificate fingerprint is:\n\n%s\n\n"
                                     "Check that it matches the fingerprint the installer printed on your server "
                                     "(or run:  sudo openssl x509 -in /etc/swgsource-control/tls/cert.pem -noout -fingerprint -sha256).\n\n"
                                     "Trust this server?" % (info.get("server_name", "server"), fp))
            if not ok:
                self.conn_label.config(text="● not trusted", fg=AMBER)
                return self.say("Connection cancelled: certificate not trusted.", AMBER)
            self.profiles["profiles"][self.profile]["pin"] = fp
            save_profiles(self.profiles)
            self.client.pin = fp
        self._login(info)

    def _login(self, info):
        totp = ""
        if info.get("totp_required"):
            totp = simpledialog.askstring(APP_NAME, "You're connecting from outside the server's trusted networks.\n\n"
                                          "Enter the 6-digit code from your authenticator app:", parent=self)
            if not totp:
                self.conn_label.config(text="● not logged in", fg=AMBER)
                return self.say("Login cancelled.", AMBER)
        self.run_bg(lambda: self.client.login(self.owner_key, totp.strip()), lambda r: self._after_login(info), self._connect_failed)

    def _after_login(self, info):
        self.connected = True
        self.conn_label.config(text="● connected", fg=GREEN)
        self.server_label.config(text=info.get("server_name", ""))
        self.galaxy_label.config(text=info.get("server_name", ""))
        self.say("Connected.", GREEN)
        self.refresh_status()
        self.load_settings()
        self.load_log_list()

    def _session_expired(self):
        if not self.connected:
            return
        self.connected = False
        self.conn_label.config(text="● logging in again…", fg=AMBER)
        self.run_bg(self.client.info, self._login, self._connect_failed)

    def _pin_changed(self, seen):
        self.connected = False
        self.conn_label.config(text="● CERTIFICATE CHANGED", fg=RED)
        messagebox.showerror(APP_NAME, "WARNING: the server's certificate is not the one you trusted.\n\nTrusted:\n%s\n\nNow:\n%s\n\n"
                             "If you re-installed the service or made a new certificate, use Connection → Forget certificate. "
                             "Otherwise something may be intercepting the connection - do not continue." % (self.client.pin, seen))

    # ---- dashboard
    def refresh_status(self):
        if self.connected:
            self.run_bg(self.client.status, self._show_status, self._status_failed)

    def _status_failed(self, msg):
        self.conn_label.config(text="● offline", fg=RED)
        self.show_error(msg)

    def _show_status(self, s):
        self.conn_label.config(text="● connected", fg=GREEN)
        online = s.get("online")
        self.badge.config(text="  ONLINE  " if online else "  OFFLINE  ", bg=GREEN if online else RED, fg="#0d1117")
        running = s.get("action_running")
        self.status_sub.config(text=("A command is running: " + running) if running else
                               ("Accepting connections." if online else "The server is not accepting connections."))
        self.t_players.set("—" if s.get("players") is None else str(s["players"]), ACCENT)
        self._uptime_base = (s.get("uptime_seconds"), time.monotonic()) if s.get("uptime_seconds") is not None else None
        self.t_uptime.set(fmt_uptime(s.get("uptime_seconds")))
        self.t_procs.set(str(s.get("processes", "—")))
        mem = s.get("memory_used_pct")
        self.t_mem.set("—" if mem is None else "%d%%" % mem, RED if (mem or 0) >= 90 else TEXT)
        disk = s.get("disk_free_gb")
        self.t_disk.set("—" if disk is None else "%d GB" % disk, RED if disk is not None and disk < 5 else TEXT)
        cmds = set(s.get("commands", []))
        for name in self.btn:
            self._enable(name, name in cmds and not running and not self._action_id)

    def _enable(self, name, on):
        c = self._btn_color[name] if on else LINE
        self.btn[name].config(state="normal" if on else "disabled", bg=c, activebackground=c)

    def _tick_uptime(self):
        if self._uptime_base:
            base, t0 = self._uptime_base
            self.t_uptime.set(fmt_uptime(base + time.monotonic() - t0))
        self.after(1000, self._tick_uptime)

    def control(self, action):
        warn = {"stop": "Stop the server? Everyone online will be disconnected.",
                "restart": "Restart the server? Everyone online will be disconnected.",
                "start": "Start the server?"}[action]
        if not messagebox.askyesno(APP_NAME, warn):
            return
        for name in self.btn:
            self._enable(name, False)
        self.run_bg(lambda: self.client.control(action), self._action_started, self._action_failed)

    def _action_failed(self, msg):
        self.show_error(msg)
        self.refresh_status()

    def _action_started(self, r):
        self._action_id = r["id"]
        self.action_title.config(text="COMMAND OUTPUT  —  running…", fg=AMBER)
        self.say(r.get("message", "Started."), GREEN)
        self.after(1000, self._poll_action)

    def _poll_action(self):
        if not self._action_id:
            return
        self.run_bg(lambda: self.client.action(self._action_id), self._show_action, self._action_poll_failed)

    def _action_poll_failed(self, msg):
        self.show_error(msg)
        self.after(3000, self._poll_action)

    def _show_action(self, r):
        self._set_text(self.action_text, r.get("lines", []))
        if r.get("done"):
            ok = r.get("exit") == 0
            self.action_title.config(text="COMMAND OUTPUT  —  finished" + ("" if ok else " (exit: %s)" % r.get("exit")),
                                     fg=GREEN if ok else RED)
            self._action_id = None
            self.refresh_status()
        else:
            self.after(1500, self._poll_action)

    # ---- settings
    def _settings_dirty(self):
        return any(v.get().strip() != self._setting_original.get(k) for k, v in self._setting_vars.items())

    def load_settings(self):
        if self.connected:
            self.run_bg(self.client.settings, self._show_settings)

    def _show_settings(self, data):
        self._categories = data.get("categories", [])
        self._setting_vars, self._setting_original, self._labels = {}, {}, {}
        for c in self._categories:
            for s in c["settings"]:
                self._setting_vars[s["key"]] = tk.StringVar(value=s["value"])
                self._setting_original[s["key"]] = s["value"]
                self._labels[s["key"]] = s["label"]
        sel = self.cat_list.curselection()
        self.cat_list.delete(0, "end")
        for c in self._categories:
            self.cat_list.insert("end", "  " + c["name"])
        if self._categories:
            self.cat_list.selection_set(sel[0] if sel and sel[0] < len(self._categories) else 0)
        self._show_category()

    def _show_category(self):
        for w in self.form.winfo_children():
            w.destroy()
        sel = self.cat_list.curselection()
        if not sel:
            tk.Label(self.form, text="No editable settings were found in this server's .cfg files.", bg=PANEL, fg=MUTED).pack(padx=16, pady=16)
            return
        cat = self._categories[sel[0]]
        tk.Label(self.form, text=cat["name"], bg=PANEL, fg=ACCENT, font=(FONT, 13, "bold")).pack(anchor="w", padx=18, pady=(14, 6))
        for s in cat["settings"]:
            row = tk.Frame(self.form, bg=PANEL)
            row.pack(fill="x", padx=18, pady=6)
            left = tk.Frame(row, bg=PANEL)
            left.pack(side="left", fill="x", expand=True)
            tk.Label(left, text=s["label"], bg=PANEL, fg=TEXT, font=(FONT, 10, "bold")).pack(anchor="w")
            hint = s.get("help", "")
            if s["type"] in ("int", "float") and s.get("min") is not None:
                hint += "  (%s – %s)" % (s["min"], s["max"])
            tk.Label(left, text=hint, bg=PANEL, fg=MUTED, font=(FONT, 9), wraplength=520, justify="left").pack(anchor="w")
            var = self._setting_vars[s["key"]]
            if s["type"] == "enum":
                w = ttk.Combobox(row, textvariable=var, values=s.get("options") or [], state="readonly", width=14)
            else:
                w = tk.Entry(row, textvariable=var, width=16, bg=PANEL_2, fg=TEXT, insertbackground=TEXT, relief="flat")
            w.pack(side="right", padx=(12, 0))
        self.form_canvas.yview_moveto(0)

    def save_settings(self):
        changes = {k: v.get().strip() for k, v in self._setting_vars.items() if v.get().strip() != self._setting_original.get(k)}
        if not changes:
            return self.say("No changes to save.")
        listing = "\n".join("• %s: %s → %s" % (self._labels[k], self._setting_original[k], v) for k, v in changes.items())
        if not messagebox.askyesno(APP_NAME, "Save these changes?\n\n%s\n\nThe server keeps a backup of each file." % listing):
            return
        self.run_bg(lambda: self.client.save_settings(changes), self._settings_saved, self._settings_failed)

    def _settings_saved(self, r):
        msg = r.get("message", "Saved.")
        if r.get("restart_needed"):
            msg += "\n\nRestart the server for the changes to take effect."
        messagebox.showinfo(APP_NAME, msg)
        self.say("Settings saved.", GREEN)
        self.load_settings()

    def _settings_failed(self, msg):
        messagebox.showerror(APP_NAME, msg)
        self.show_error(msg)

    # ---- logs
    def load_log_list(self):
        if self.connected:
            self.run_bg(self.client.logs, self._show_log_list)

    def _show_log_list(self, r):
        names = r.get("logs", [])
        self.log_cb.config(values=names)
        if names and self.v_log.get() not in names:
            self.v_log.set(names[0])
        if not names:
            self._set_text(self.log_text, ["No logs are set up. Add them under [logs] in /etc/swgsource-control/config.ini."])
        self.refresh_log()

    def refresh_log(self):
        name = self.v_log.get()
        if self.connected and name:
            self.run_bg(lambda: self.client.log(name, self.v_lines.get()),
                        lambda r: self._set_text(self.log_text, r.get("lines", []), keep_scroll=True))

    # ---- refresh loops
    def _refresh_tab(self):
        tab = self.nb.select()
        if tab == str(self.tab_dash):
            self.refresh_status()
        elif tab == str(self.tab_settings) and not self._settings_dirty():
            self.load_settings()
        elif tab == str(self.tab_logs):
            self.refresh_log()

    def _status_loop(self):
        if not self._action_id:
            self.refresh_status()
        self.after(STATUS_REFRESH_MS, self._status_loop)

    def _log_loop(self):
        if self.v_follow.get() and self.nb.select() == str(self.tab_logs):
            self.refresh_log()
        self.after(LOG_REFRESH_MS, self._log_loop)

    def _page_loop(self):
        if self.nb.select() == str(self.tab_settings) and not self._settings_dirty():
            self.load_settings()
        self.after(PAGE_REFRESH_MS, self._page_loop)


def main():
    App(demo="--demo" in sys.argv).mainloop()


if __name__ == "__main__":
    main()
