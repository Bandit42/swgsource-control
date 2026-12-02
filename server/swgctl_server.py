#!/usr/bin/env python3
"""
SWG Source Control - server service.

A small HTTPS service that lets the SWG Source Control desktop app see the
status of an SWG Source (swg-main) server, start/stop/restart it, read its
logs and edit whitelisted settings in its .cfg files.

Python 3.6+ standard library only. Configuration: /etc/swgsource-control/config.ini
(or the path in SWGCTL_CONFIG). See config.example.ini.

Security model
  * HTTPS only (self-signed certificate; the app pins its fingerprint).
  * Login with the owner key. From outside the trusted networks a 2FA code
    (TOTP) is required as well. Login gives a session token (12 h default).
  * 5 failed logins from one address in 15 minutes locks that address out
    for 15 minutes.
  * Only the commands written in config.ini can ever be run; nothing from a
    request is passed to a shell.
  * Every login and every change is written to the audit log.

License: MIT (see LICENSE).
"""

import base64
import configparser
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlparse

VERSION = "0.1.0"
CONFIG_PATH = os.environ.get("SWGCTL_CONFIG", "/etc/swgsource-control/config.ini")
HERE = os.path.dirname(os.path.abspath(__file__))
MAX_BODY = 256 * 1024
FAIL_LIMIT = 5
FAIL_WINDOW = 15 * 60


# ---------------------------------------------------------------- config

def load_config(path):
    cp = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
    cp.optionxform = str  # keep key case (log names, catalog keys)
    if not cp.read(path):
        sys.exit("Cannot read config file %s" % path)
    return cp


class Settings(object):
    def __init__(self, cp):
        g = cp.get
        self.listen = g("service", "listen", fallback="0.0.0.0")
        self.port = cp.getint("service", "port", fallback=8790)
        self.cert = g("service", "cert")
        self.key = g("service", "key")
        self.state_dir = g("service", "state_dir", fallback="/var/lib/swgsource-control")
        self.server_name = g("service", "server_name", fallback="SWG Source server")

        self.owner_key_sha256 = g("security", "owner_key_sha256").strip().lower()
        self.totp_secret = g("security", "totp_secret", fallback="").strip().replace(" ", "").upper()
        self.require_totp_outside = cp.getboolean("security", "require_totp_outside_trusted", fallback=True)
        self.session_hours = cp.getfloat("security", "session_hours", fallback=12)
        nets = g("security", "trusted_networks", fallback="127.0.0.1/32, ::1/128")
        self.trusted = [ipaddress.ip_network(n.strip(), strict=False) for n in nets.split(",") if n.strip()]

        self.swg_main = g("server", "swg_main")
        self.cfg_dir = g("server", "cfg_dir", fallback=os.path.join(self.swg_main, "exe", "linux"))
        self.status_host = g("server", "status_host", fallback="127.0.0.1")
        self.status_port = cp.getint("server", "status_port", fallback=44451)
        self.process_names = [p.strip() for p in g("server", "process_names", fallback=(
            # Names as Linux shows them (cut to 15 characters); same list as "ant stop" in swg-main build.xml
            "TaskManager,LoginServer,CentralServer,ChatServer,CommoditiesServ,ConnectionServe,CustomerService,"
            "LogServer,MetricsServer,PlanetServer,ServerConsole,SwgDatabaseServ,SwgGameServer,TransferServer")).split(",") if p.strip()]
        self.uptime_process = g("server", "uptime_process", fallback="TaskManager")
        self.population_log = g("server", "population_log", fallback="").strip()

        self.commands = {}
        if cp.has_section("commands"):
            for name in ("start", "stop", "restart"):
                cmd = g("commands", name, fallback="").strip()
                if cmd:
                    self.commands[name] = cmd
        self.command_dir = g("commands", "working_dir", fallback=self.swg_main) if cp.has_section("commands") else self.swg_main
        # Commands run through a login shell so PATH/JAVA_HOME etc. match what the owner gets over SSH.
        self.command_shell = g("commands", "shell", fallback="/bin/bash -lc").split()

        self.logs = {}
        if cp.has_section("logs"):
            for name, path in cp.items("logs"):
                if path.strip():
                    self.logs[name] = path.strip()

        catalog_path = g("settings", "catalog", fallback=os.path.join(HERE, "settings_catalog.json"))
        with open(catalog_path, encoding="utf-8") as f:
            self.catalog = {k: v for k, v in json.load(f).items() if not k.startswith("_")}
        self.cfg_files = {"localOptions": "localOptions.cfg", "rare_loot": "rare_loot.cfg", "space_gcw": "space_gcw.cfg",
                          "space_rare_loot": "space_rare_loot.cfg"}
        if cp.has_section("settings_files"):
            for k, v in cp.items("settings_files"):
                self.cfg_files[k] = v.strip()


# ---------------------------------------------------------------- helpers

def totp_now(secret_b32, step_offset=0, at=None):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    counter = int((at or time.time()) // 30) + step_offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[o:o + 4])[0] & 0x7FFFFFFF) % 1000000
    return "%06d" % code


def totp_ok(secret_b32, code):
    code = (code or "").strip()
    if not secret_b32 or not re.fullmatch(r"\d{6}", code):
        return False
    return any(hmac.compare_digest(totp_now(secret_b32, d), code) for d in (-1, 0, 1))


def tail_lines(path, lines=200, max_bytes=200000):
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - max_bytes))
        data = f.read()
    text = data.decode("utf-8", errors="replace")
    out = text.splitlines()
    if size > max_bytes and out:
        out = out[1:]  # first line is probably cut
    return out[-lines:]


def proc_scan(names):
    """Return {name: [pids]} for running processes whose comm is in names."""
    found = {n: [] for n in names}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/comm" % pid) as f:
                comm = f.read().strip()
        except OSError:
            continue
        if comm in found:
            found[comm].append(int(pid))
    return found


def process_age(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            fields = f.read().rsplit(")", 1)[1].split()
        start_ticks = int(fields[19])
        with open("/proc/uptime") as f:
            up = float(f.read().split()[0])
        return int(up - start_ticks / os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError, IndexError):
        return None


# --- .cfg editing (same rules as the original First Order Gaming editor:
#     last occurrence of a key in its [section] wins; only existing lines are
#     replaced, nothing is ever appended; every write is backed up first) ---

SECTION_RE = re.compile(r"^\[(\w+)\]")


def cfg_read(lines, section, key):
    current, value = None, None
    key_re = re.compile(r"^" + re.escape(key) + r"\s*=\s*(.*)$")
    for line in lines:
        t = line.strip()
        m = SECTION_RE.match(t)
        if m:
            current = m.group(1)
            continue
        if section in (None, "", "*") or current == section:
            m = key_re.match(t)
            if m:
                value = m.group(1).strip()
    return value


def cfg_write(lines, section, key, new_value):
    current, last = None, None
    key_re = re.compile(r"^" + re.escape(key) + r"\s*=")
    for i, line in enumerate(lines):
        t = line.strip()
        m = SECTION_RE.match(t)
        if m:
            current = m.group(1)
            continue
        if (section in (None, "", "*") or current == section) and key_re.match(t):
            last = i
    if last is None:
        return False
    ending = "\r\n" if lines[last].endswith("\r\n") else ("\n" if lines[last].endswith("\n") else "")
    indent = lines[last][:len(lines[last]) - len(lines[last].lstrip())]
    lines[last] = "%s%s=%s%s" % (indent, key, new_value, ending)
    return True


BOOL_ALIASES = {"1": "true", "0": "false", "true": "1", "false": "0"}


def enum_options(options, current):
    """Some servers write on/off keys as 1/0 and others as true/false.
    Show (and accept) whichever form the file already uses."""
    if current not in options and set(options) <= set(BOOL_ALIASES):
        alt = [BOOL_ALIASES[o] for o in options]
        if current in alt:
            return alt
    return options


def validate(defn, raw):
    raw = (raw or "").strip()
    t = defn["type"]
    if t == "int":
        if not re.fullmatch(r"\d+", raw):
            return None
        v = int(raw)
        return str(v) if defn["min"] <= v <= defn["max"] else None
    if t == "float":
        try:
            v = float(raw)
        except ValueError:
            return None
        if not (defn["min"] <= v <= defn["max"]):
            return None
        s = ("%.4f" % v).rstrip("0").rstrip(".")
        return s or "0"
    if t == "enum":
        return raw if raw in enum_options(defn["options"], raw) else None
    return None


# ---------------------------------------------------------------- service state

class Service(object):
    def __init__(self, settings):
        self.s = settings
        self.sessions = {}
        self.failures = {}
        self.lock = threading.Lock()
        self.actions = {}
        self.action_running = None
        os.makedirs(os.path.join(self.s.state_dir, "backups"), exist_ok=True)
        os.makedirs(os.path.join(self.s.state_dir, "actions"), exist_ok=True)

    # -- audit
    def audit(self, ip, event, **extra):
        rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "ip": ip, "event": event}
        rec.update(extra)
        try:
            with open(os.path.join(self.s.state_dir, "audit.log"), "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        except OSError:
            pass

    # -- auth
    def trusted(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr in n for n in self.s.trusted if n.version == addr.version)

    def locked_out(self, ip):
        now = time.time()
        with self.lock:
            fails = [t for t in self.failures.get(ip, []) if now - t < FAIL_WINDOW]
            self.failures[ip] = fails
            return len(fails) >= FAIL_LIMIT

    def record_failure(self, ip):
        with self.lock:
            self.failures.setdefault(ip, []).append(time.time())

    def login(self, ip, key, code):
        if self.locked_out(ip):
            return None, "Too many failed logins from your address. Wait 15 minutes."
        key_ok = hmac.compare_digest(hashlib.sha256((key or "").encode()).hexdigest(), self.s.owner_key_sha256)
        need_totp = self.s.require_totp_outside and not self.trusted(ip)
        if need_totp and not self.s.totp_secret:
            return None, "2FA is required outside the trusted networks but no 2FA secret is set on the server."
        if not key_ok or (need_totp and not totp_ok(self.s.totp_secret, code)):
            self.record_failure(ip)
            time.sleep(1)
            self.audit(ip, "login_failed", totp_required=need_totp)
            return None, ("Owner key or 2FA code not accepted." if need_totp else "Owner key not accepted.")
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = (time.time() + self.s.session_hours * 3600, ip)
        self.audit(ip, "login", totp_used=need_totp)
        return token, None

    def session_ok(self, token):
        with self.lock:
            entry = self.sessions.get(token or "")
            if not entry:
                return False
            if entry[0] < time.time():
                del self.sessions[token]
                return False
            return True

    # -- status
    def status(self):
        s = self.s
        online = False
        try:
            with socket.create_connection((s.status_host, s.status_port), timeout=2):
                online = True
        except OSError:
            pass
        procs = proc_scan(s.process_names)
        count = sum(len(v) for v in procs.values())
        uptime = None
        if online and procs.get(s.uptime_process):
            uptime = process_age(min(procs[s.uptime_process]))
        players = None
        if s.population_log and online:
            try:
                for line in reversed(tail_lines(s.population_log, 400)):
                    m = re.search(r"Current Population:\s*(\d+)", line)
                    if m:
                        players = int(m.group(1))
                        break
            except OSError:
                pass
        mem = None
        try:
            info = {}
            with open("/proc/meminfo") as f:
                for line in f:
                    k, v = line.split(":", 1)
                    info[k] = int(v.split()[0])
            mem = int(round(100 * (1 - info["MemAvailable"] / float(info["MemTotal"]))))
        except (OSError, KeyError, ValueError, ZeroDivisionError):
            pass
        try:
            disk = int(shutil.disk_usage(s.swg_main).free // (1024 ** 3))
        except OSError:
            disk = None
        return {"success": True, "server_name": s.server_name, "online": online, "processes": count,
                "uptime_seconds": uptime, "players": players, "memory_used_pct": mem, "disk_free_gb": disk,
                "commands": sorted(s.commands), "action_running": self.action_running}

    # -- commands (run in the background; output goes to an action log)
    def run_command(self, ip, name):
        cmd = self.s.commands.get(name)
        if cmd is None:
            return None, "The '%s' command is not set in config.ini." % name
        with self.lock:
            if self.action_running:
                return None, "Another command is still running (%s)." % self.action_running
            action_id = time.strftime("%Y%m%d_%H%M%S") + "_" + name
            self.action_running = action_id
        log_path = os.path.join(self.s.state_dir, "actions", action_id + ".log")
        self.audit(ip, "command", name=name, action_id=action_id)

        def worker():
            code = None
            try:
                with open(log_path, "w", encoding="utf-8") as out:
                    out.write("$ %s\n" % cmd)
                    out.flush()
                    proc = subprocess.Popen(self.s.command_shell + [cmd], cwd=self.s.command_dir, stdout=out,
                                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                            start_new_session=True)
                    try:
                        code = proc.wait(timeout=1800)
                    except subprocess.TimeoutExpired:
                        code = "timeout (still running after 30 minutes)"
            except OSError as e:
                code = "could not run: %s" % e
            with self.lock:
                self.actions[action_id] = code
                self.action_running = None
            self.audit(ip, "command_done", name=name, action_id=action_id, exit=code)

        with self.lock:
            self.actions[action_id] = None
        threading.Thread(target=worker, daemon=True).start()
        return action_id, None

    def action(self, action_id):
        if not re.fullmatch(r"\d{8}_\d{6}_(start|stop|restart)", action_id or ""):
            return None
        path = os.path.join(self.s.state_dir, "actions", action_id + ".log")
        if not os.path.exists(path):
            return None
        with self.lock:
            done = action_id in self.actions and self.actions[action_id] is not None
            code = self.actions.get(action_id)
        return {"success": True, "id": action_id, "done": done, "exit": code, "lines": tail_lines(path, 200)}

    # -- settings
    def _cfg_path(self, file_key):
        name = self.s.cfg_files.get(file_key)
        return os.path.join(self.s.cfg_dir, name) if name else None

    def _read_file(self, path):
        with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
            return f.read().splitlines(True)

    def settings(self):
        cache = {}
        cats, order = {}, []
        for key, d in self.s.catalog.items():
            fk = d.get("file", "localOptions")
            if fk not in cache:
                p = self._cfg_path(fk)
                try:
                    cache[fk] = self._read_file(p) if p else None
                except OSError:
                    cache[fk] = None
            lines = cache[fk]
            value = cfg_read(lines, d.get("section"), key) if lines else None
            if value is None:
                continue  # this server's files do not have this setting
            if d["category"] not in cats:
                cats[d["category"]] = []
                order.append(d["category"])
            cats[d["category"]].append({"key": key, "label": d["label"], "help": d.get("help", ""),
                                        "type": d["type"],
                                        "options": enum_options(d["options"], value) if d["type"] == "enum" else None, "min": d.get("min"),
                                        "max": d.get("max"), "value": value})
        return {"success": True, "categories": [{"name": c, "settings": cats[c]} for c in order]}

    def save_settings(self, ip, changes):
        if not isinstance(changes, dict) or not changes:
            return {"success": False, "message": "Nothing to save."}, 400
        by_file, bad = {}, []
        for key, raw in changes.items():
            d = self.s.catalog.get(key)
            if d is None:
                bad.append("unknown setting " + str(key))
                continue
            v = validate(d, str(raw))
            if v is None:
                bad.append(d["label"])
                continue
            by_file.setdefault(d.get("file", "localOptions"), {})[key] = (d.get("section"), v, d["label"])
        if bad:
            return {"success": False, "message": "Invalid value(s) for: %s. Nothing was saved." % ", ".join(bad)}, 400
        for fk in by_file:
            p = self._cfg_path(fk)
            if not p or not os.access(p, os.R_OK | os.W_OK):
                return {"success": False, "message": "Aborted, nothing changed: %s is not writable by the service." % p}, 500
        saved, failed = [], []
        stamp = time.strftime("%Y%m%d_%H%M%S") + "_%03d" % (int(time.time() * 1000) % 1000)
        for fk, items in by_file.items():
            p = self._cfg_path(fk)
            lines = self._read_file(p)
            changed = []
            for key, (sec, v, label) in items.items():
                cur = cfg_read(lines, sec, key)
                if cur in BOOL_ALIASES and v in BOOL_ALIASES and (cur in ("true", "false")) != (v in ("true", "false")):
                    v = BOOL_ALIASES[v]  # keep the form the file already uses
                if cfg_write(lines, sec, key, v):
                    changed.append(label)
            if not changed:
                continue
            backup = os.path.join(self.s.state_dir, "backups", "%s.%s.bak" % (os.path.basename(p), stamp))
            try:
                shutil.copy2(p, backup)
                content = "".join(lines)
                staged = backup + ".staged"
                with open(staged, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                    f.write(content)
                with open(staged, encoding="utf-8", errors="surrogateescape", newline="") as f:
                    if f.read() != content:
                        raise OSError("staged copy did not verify")
                with open(p, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                    f.write(content)
                os.remove(staged)
                saved.extend(changed)
            except OSError as e:
                failed.append("%s (%s; backup at %s)" % (os.path.basename(p), e, backup))
        self.audit(ip, "settings_saved", saved=saved, failed=failed)
        if failed:
            return {"success": False, "message": "Some changes failed: " + "; ".join(failed)}, 500
        return {"success": True, "message": "Saved %s. Backups are in %s." % (", ".join(saved) or "nothing",
                                                                            os.path.join(self.s.state_dir, "backups")),
                "restart_needed": bool(saved)}, 200


# ---------------------------------------------------------------- HTTP layer

class Handler(BaseHTTPRequestHandler):
    server_version = "SWGSourceControl/" + VERSION
    sys_version = ""

    def log_message(self, fmt, *args):  # keep the journal quiet; audit.log has the events
        pass

    @property
    def svc(self):
        return self.server.svc

    def client_ip(self):
        return self.client_address[0]

    def send_json(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            return {}
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8"))
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def authed(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if self.svc.session_ok(token):
            return True
        self.send_json({"success": False, "message": "Not logged in or session expired.", "login_required": True}, 401)
        return False

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/api/info":
            return self.send_json({"success": True, "product": "SWG Source Control", "version": VERSION,
                                   "server_name": self.svc.s.server_name,
                                   "totp_required": self.svc.s.require_totp_outside and not self.svc.trusted(self.client_ip())})
        if not self.authed():
            return
        if u.path == "/api/status":
            return self.send_json(self.svc.status())
        if u.path == "/api/settings":
            return self.send_json(self.svc.settings())
        if u.path == "/api/logs":
            return self.send_json({"success": True, "logs": sorted(self.svc.s.logs)})
        if u.path == "/api/log":
            name = (q.get("name") or [""])[0]
            path = self.svc.s.logs.get(name)
            if not path:
                return self.send_json({"success": False, "message": "Unknown log."}, 404)
            try:
                n = max(10, min(1000, int((q.get("lines") or ["200"])[0])))
            except ValueError:
                n = 200
            try:
                return self.send_json({"success": True, "name": name, "lines": tail_lines(path, n)})
            except OSError as e:
                return self.send_json({"success": False, "message": "Cannot read %s: %s" % (path, e.strerror)})
        if u.path == "/api/action":
            res = self.svc.action((q.get("id") or [""])[0])
            return self.send_json(res if res else {"success": False, "message": "Unknown action."}, 200 if res else 404)
        self.send_json({"success": False, "message": "Not found."}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        ip = self.client_ip()
        if u.path == "/api/login":
            b = self.body_json()
            token, err = self.svc.login(ip, str(b.get("key", "")), str(b.get("totp", "")))
            if err:
                return self.send_json({"success": False, "message": err}, 429 if "Too many" in err else 401)
            return self.send_json({"success": True, "token": token, "expires_in": int(self.svc.s.session_hours * 3600)})
        if not self.authed():
            return
        b = self.body_json()
        if u.path == "/api/control":
            action = str(b.get("action", ""))
            if action not in ("start", "stop", "restart"):
                return self.send_json({"success": False, "message": "Unknown action."}, 400)
            action_id, err = self.svc.run_command(ip, action)
            if err:
                return self.send_json({"success": False, "message": err}, 409)
            return self.send_json({"success": True, "message": "%s command started." % action.capitalize(), "id": action_id})
        if u.path == "/api/settings":
            data, code = self.svc.save_settings(ip, b.get("changes"))
            return self.send_json(data, code)
        if u.path == "/api/logout":
            auth = self.headers.get("Authorization", "")
            with self.svc.lock:
                self.svc.sessions.pop(auth[7:], None)
            return self.send_json({"success": True})
        self.send_json({"success": False, "message": "Not found."}, 404)


class ThreadingServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    settings = Settings(load_config(CONFIG_PATH))
    family = socket.AF_INET6 if ":" in settings.listen else socket.AF_INET
    ThreadingServer.address_family = family
    httpd = ThreadingServer((settings.listen, settings.port), Handler)
    httpd.svc = Service(settings)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(settings.cert, settings.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print("SWG Source Control %s listening on https://%s:%d" % (VERSION, settings.listen, settings.port), flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
