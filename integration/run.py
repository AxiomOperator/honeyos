#!/usr/bin/env python3
"""HoneyOS integration suite: attack a running HoneyOS with real tools.

Every check does what an attacker on the LAN would do -- log in with ssh,
brute-force with hydra, browse SMB shares with smbclient and impacket, connect
with xfreerdp, ask for a DNS zone transfer -- and then asks the HoneyOS API
whether the honeypot recorded it.  A final nmap -sV scan fails the suite if any
banner or certificate names HoneyOS.

Run it from the tools image (integration/Dockerfile), which has every client
installed.  Configuration is by environment variable:

  TARGET          host or IP of the HoneyOS box (required)
  PORT_MODE       standard (22, 80, ... as published by docker-compose.yml,
                  the default) or internal (2222, 8080, ... inside the
                  container, for a tools container on the compose network)
  PORT_<NAME>     override one port, e.g. PORT_SSH=2200
  API_URL         HoneyOS API base URL (default https://TARGET:7778)
  SETUP_TOKEN     used to create the admin password on a fresh install
  ADMIN_PASSWORD  admin password: created with SETUP_TOKEN on a fresh
                  install, or used to log in to one that is already set up
  ONLY            comma-separated check names to run (default: all)
  REPORT_JSON     write the results to this file as JSON too

Exit status: 0 when no check FAILed (XFAIL and SKIP are allowed), 1 otherwise.

Running this against a real install records its attacks as real events.
"""

from __future__ import annotations

import ftplib
import http.cookiejar
import importlib.util
import json
import os
import random
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
import re
from dataclasses import dataclass
from typing import Callable

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

STANDARD_PORTS = {
    "ssh": 22, "http": 80, "https": 443, "telnet": 23, "ftp": 21,
    "mysql": 3306, "postgresql": 5432, "dns": 53, "smb": 445, "rdp": 3389,
}
INTERNAL_PORTS = {
    "ssh": 2222, "http": 8080, "https": 8443, "telnet": 2323, "ftp": 2121,
    "mysql": 3307, "postgresql": 5433, "dns": 5353, "smb": 4450, "rdp": 3390,
}

TARGET = os.environ.get("TARGET", "").strip()
PORT_MODE = os.environ.get("PORT_MODE", "standard").strip().lower()
_base_ports = INTERNAL_PORTS if PORT_MODE == "internal" else STANDARD_PORTS
PORTS = {name: int(os.environ.get(f"PORT_{name.upper()}", port))
         for name, port in _base_ports.items()}
API_URL = os.environ.get("API_URL", f"https://{TARGET}:7778").rstrip("/")
SETUP_TOKEN = os.environ.get("SETUP_TOKEN", "").strip()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "").strip()
ONLY = {c.strip() for c in os.environ.get("ONLY", "").split(",") if c.strip()}
REPORT_JSON = os.environ.get("REPORT_JSON", "").strip()

# Unique per run, so a check only ever matches the events it caused.
RUN = "it" + "".join(random.choice("0123456789abcdef") for _ in range(6))

EVENT_WAIT_SECONDS = 25


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

PASS, FAIL, XFAIL, SKIP = "PASS", "FAIL", "XFAIL", "SKIP"


class Skip(Exception):
    """The check cannot run here (tool missing, not applicable)."""


class ExpectedFailure(Exception):
    """A known, documented gap: reported as XFAIL, does not fail the suite."""


@dataclass
class Result:
    name: str
    status: str
    detail: str
    seconds: float = 0.0


@dataclass
class Check:
    name: str
    func: Callable[["Api"], str]
    description: str
    order: int = 0


CHECKS: list[Check] = []


def check(name: str, description: str, order: int = 50):
    """Register a check.  Higher ``order`` runs later: noisy checks (brute
    force, the nmap scan) go last so a throttle block they trigger cannot
    hide the quieter checks' events."""
    def wrap(func):
        CHECKS.append(Check(name, func, description, order))
        return func
    return wrap


# ---------------------------------------------------------------------------
# HoneyOS API client
# ---------------------------------------------------------------------------

class Api:
    def __init__(self, base: str):
        self.base = base
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # the dashboard cert is self-signed
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self.jar),
        )

    def request(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self.opener.open(req, timeout=20) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw) if raw else None
            except ValueError:
                payload = raw.decode(errors="replace")
            return exc.code, payload

    def get(self, path: str):
        status, payload = self.request("GET", path)
        if status != 200:
            raise RuntimeError(f"GET {path} -> {status}: {payload}")
        return payload

    def authenticate(self) -> str:
        status, info = self.request("GET", "/api/auth/status")
        if status != 200 or not isinstance(info, dict):
            raise RuntimeError(f"/api/auth/status -> {status}: {info}")
        if info.get("authenticated"):
            return "already authenticated"
        if not info.get("has_admin"):
            if not SETUP_TOKEN:
                raise RuntimeError("fresh install: set SETUP_TOKEN (from the HoneyOS log)")
            password = ADMIN_PASSWORD or ("It-" + RUN + "-" + RUN)
            status, payload = self.request("POST", "/api/auth/setup",
                                           {"password": password, "setup_token": SETUP_TOKEN})
            if status != 201:
                raise RuntimeError(f"setup -> {status}: {payload}")
            return "created the admin password with the setup token"
        if not ADMIN_PASSWORD:
            raise RuntimeError("admin already configured: set ADMIN_PASSWORD")
        status, payload = self.request("POST", "/api/auth/login", {"password": ADMIN_PASSWORD})
        if status != 200:
            raise RuntimeError(f"login -> {status}: {payload}")
        return "logged in"

    def events(self, protocol: str | None = None, event_type: str | None = None) -> list[dict]:
        params = ["per_page=200"]
        if protocol:
            params.append(f"protocol={protocol}")
        if event_type:
            params.append(f"event_type={event_type}")
        return self.get("/api/events?" + "&".join(params))["items"]

    def wait_for(self, pred: Callable[[dict], bool], protocol: str | None = None,
                 event_type: str | None = None, timeout: float = EVENT_WAIT_SECONDS,
                 minimum: int = 1) -> list[dict]:
        """Poll until at least *minimum* events match *pred*; return them
        (possibly fewer, if the time runs out)."""
        deadline = time.monotonic() + timeout
        found: list[dict] = []
        while True:
            found = [e for e in self.events(protocol, event_type) if pred(e)]
            if len(found) >= minimum or time.monotonic() > deadline:
                return found
            time.sleep(1)


def details(event: dict) -> dict:
    d = event.get("details")
    return d if isinstance(d, dict) else {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def run(cmd: list[str], timeout: float = 60, stdin: str | None = None,
        env: dict | None = None) -> subprocess.CompletedProcess:
    if shutil.which(cmd[0]) is None:
        raise Skip(f"{cmd[0]} is not installed")
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                          timeout=timeout, env={**os.environ, **(env or {})})


def tail(text: str, lines: int = 3) -> str:
    return " | ".join(t.strip() for t in text.strip().splitlines()[-lines:])


def require(cond: bool, message: str) -> None:
    if not cond:
        raise AssertionError(message)


def wordlist(*words: str) -> str:
    fd, path = tempfile.mkstemp(prefix="honeyos-it-", suffix=".txt")
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(words) + "\n")
    return path


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------

SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
    "-o", "PreferredAuthentications=password,keyboard-interactive",
    "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=10",
    "-o", "NumberOfPasswordPrompts=1", "-o", "LogLevel=ERROR",
]


@check("ssh_login_exec", "sshpass + ssh password login, then `ssh host cmd`")
def ssh_login_exec(api: Api) -> str:
    user, pw, marker = f"{RUN}ssh", f"Pw-{RUN}", f"mark-{RUN}"
    rc_seen = []
    # The login policy accepts attempt N (2-4) on a connection, like a
    # server being guessed at, so answer every password prompt on the same
    # connection the way a brute-forcer does.  sshpass gives up at the
    # second prompt, so ssh reads the password from an askpass script.
    askpass = os.path.join(tempfile.mkdtemp(), "askpass.sh")
    with open(askpass, "w") as fh:
        fh.write(f"#!/bin/sh\necho '{pw}'\n")
    os.chmod(askpass, 0o700)
    env = {**os.environ, "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force",
           "DISPLAY": ":0"}
    for _ in range(3):
        # ssh keeps the first value given for an option: this overrides SSH_OPTS.
        r = run(["setsid", "ssh", "-o", "NumberOfPasswordPrompts=6", *SSH_OPTS,
                 "-p", str(PORTS["ssh"]), f"{user}@{TARGET}",
                 f"uname -a; echo {marker}"], timeout=60, env=env)
        rc_seen.append(r.returncode)
        if r.returncode == 0:
            break
    auths = api.wait_for(lambda e: details(e).get("username") == user, "ssh", "authentication")
    require(auths, f"no SSH authentication event for {user} (ssh exit codes {rc_seen})")
    require(any(details(e).get("password") == pw for e in auths),
            f"SSH password not captured: {[details(e) for e in auths][:2]}")
    cmds = api.wait_for(lambda e: marker in str(details(e).get("command", "")), "ssh", "command")
    require(cmds, f"exec command not recorded (ssh exit codes {rc_seen}; "
                  f"login {'succeeded' if 0 in rc_seen else 'never succeeded'})")
    require(any(details(e).get("exec") for e in cmds), "command event lacks exec=True")
    return f"{len(auths)} auth event(s); exec command recorded after {len(rc_seen)} connection(s)"


@check("ssh_hydra", "hydra brute force against SSH", order=80)
def ssh_hydra(api: Api) -> str:
    user = f"{RUN}hyd"
    words = ["123456", "password", "admin", "root", "letmein", f"Hy-{RUN}"]
    path = wordlist(*words)
    r = run(["hydra", "-I", "-t", "2", "-W", "1", "-f", "-l", user, "-P", path,
             "-s", str(PORTS["ssh"]), TARGET, "ssh"], timeout=180)
    auths = api.wait_for(lambda e: details(e).get("username") == user, "ssh", "authentication")
    require(auths, f"no SSH auth events for hydra user {user}: {tail(r.stdout + r.stderr)}")
    tried = {details(e).get("password") for e in auths}
    require(tried <= set(words), f"captured passwords not from the wordlist: {tried}")
    found = "found a login" if "login:" in r.stdout else "found no login"
    return f"{len(auths)} attempt(s) captured; hydra {found}"


# ---------------------------------------------------------------------------
# FTP
# ---------------------------------------------------------------------------

def _ftp_login(user: str, pw: str) -> tuple[ftplib.FTP, int]:
    """Log in, repeating USER/PASS on one connection until accepted (the
    login policy accepts attempt 2-4).  Returns the session and the number
    of attempts it took."""
    ftp = ftplib.FTP()
    ftp.connect(TARGET, PORTS["ftp"], timeout=15)
    last = None
    for attempt in range(1, 7):
        try:
            ftp.login(user, pw)
            return ftp, attempt
        except ftplib.error_perm as exc:
            last = exc
    ftp.close()
    raise AssertionError(f"FTP login never accepted in 6 attempts: {last}")


@check("ftp_login_list", "FTP login (retrying on one connection) and PASV directory listing")
def ftp_login_list(api: Api) -> str:
    user, pw = f"{RUN}ftp", f"Ftp-{RUN}"
    ftp, attempts = _ftp_login(user, pw)
    try:
        listing = ftp.nlst()
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()
    auths = api.wait_for(lambda e: details(e).get("username") == user, "ftp", "authentication")
    require(auths, "no FTP auth event")
    require(all(details(a).get("password") == pw for a in auths),
            f"FTP password not captured exactly: {details(auths[0])}")
    return (f"credentials captured ({len(auths)} attempt event(s), accepted on attempt "
            f"{attempts}); listing returned {len(listing)} entr(y/ies)")


@check("ftp_bounce_refused", "FTP PORT bounce to another host is refused and logged")
def ftp_bounce_refused(api: Api) -> str:
    ftp, _ = _ftp_login(f"{RUN}bnc", "anything")
    try:
        reply = ftp.sendcmd("PORT 10,0,0,5,30,82")  # 10.0.0.5:7762
    except ftplib.error_perm as exc:
        reply = str(exc)
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()
    require(reply.startswith("5"), f"PORT to a foreign host was accepted: {reply!r}")
    ev = api.wait_for(lambda e: details(e).get("target_host") == "10.0.0.5",
                      "ftp", "ftp_bounce_attempt")
    require(ev, "bounce refused but no ftp_bounce_attempt event")
    return f"refused with {reply!r}; logged as {ev[0].get('severity')} severity"


@check("ftp_hydra", "hydra brute force against FTP", order=81)
def ftp_hydra(api: Api) -> str:
    user = f"{RUN}fhy"
    words = ["123456", "password", "ftp", "anonymous", f"Fh-{RUN}"]
    path = wordlist(*words)
    r = run(["hydra", "-I", "-t", "2", "-W", "1", "-f", "-l", user, "-P", path,
             "-s", str(PORTS["ftp"]), TARGET, "ftp"], timeout=180)
    auths = api.wait_for(lambda e: details(e).get("username") == user, "ftp", "authentication")
    require(auths, f"no FTP auth events for hydra user {user}: {tail(r.stdout + r.stderr)}")
    return f"{len(auths)} attempt(s) captured"


# ---------------------------------------------------------------------------
# Telnet
# ---------------------------------------------------------------------------

def _read_until(sock: socket.socket, needles: tuple[bytes, ...], timeout: float = 15) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        # IAC negotiation bytes can sit before the prompt; search past them.
        if any(n in buf for n in needles):
            return buf
    raise AssertionError(f"never saw {needles!r}; got {buf[-120:]!r}")


@check("telnet_crlf_login", "telnet login with CR LF line endings, then a command")
def telnet_crlf_login(api: Api) -> str:
    user, pw = f"{RUN}tel", f"Tel-{RUN}"
    with socket.create_connection((TARGET, PORTS["telnet"]), timeout=15) as s:
        _read_until(s, (b"login:",))
        # The login policy accepts attempt 2-4: keep answering the prompts.
        for _ in range(6):
            s.sendall(user.encode() + b"\r\n")
            _read_until(s, (b"assword:",))
            s.sendall(pw.encode() + b"\r\n")
            got = _read_until(s, (b"$ ", b"# ", b"> ", b"login:"))
            if not got.rstrip().endswith(b"login:"):
                break
        else:
            raise AssertionError("telnet login never accepted in 6 attempts")
        s.sendall(b"uname -a\r\n")
        time.sleep(1)
        s.sendall(b"exit\r\n")
    auths = api.wait_for(lambda e: details(e).get("username") == user, "telnet", "authentication")
    require(auths, "no Telnet authentication event")
    got = {details(a).get("password") for a in auths}
    require(got == {pw}, f"password captured as {got!r}, sent {pw!r}")
    cmds = api.wait_for(lambda e: "uname -a" in str(details(e).get("command", "")),
                        "telnet", "command")
    require(cmds, "the command after login was not recorded")
    return "username, exact password and command captured"


# ---------------------------------------------------------------------------
# Databases
# ---------------------------------------------------------------------------

@check("mysql_client_login", "mariadb/mysql client login and query")
def mysql_client_login(api: Api) -> str:
    user, pw = f"{RUN}my", f"My-{RUN}"
    client = "mariadb" if shutil.which("mariadb") else "mysql"
    r = run([client, "--protocol=TCP", "-h", TARGET, "-P", str(PORTS["mysql"]),
             "-u", user, f"-p{pw}", "--connect-timeout=10", "--skip-ssl",
             "-e", "select @@version; show databases;"], timeout=40)
    auths = api.wait_for(lambda e: details(e).get("username") == user, "mysql", "authentication")
    require(auths, f"no MySQL auth event: rc={r.returncode} {tail(r.stderr)}")
    queries = api.wait_for(lambda e: "version" in json.dumps(details(e)).lower(),
                           "mysql", "query", timeout=8)
    return (f"login captured (client rc={r.returncode}); "
            f"{'query recorded' if queries else 'no query event (client may have stopped at login)'}")


@check("postgresql_client_login", "psql login (cleartext password) and query")
def postgresql_client_login(api: Api) -> str:
    user, pw = f"{RUN}pg", f"Pg-{RUN}"
    r = run(["psql", f"host={TARGET} port={PORTS['postgresql']} user={user} "
                     f"dbname=postgres sslmode=disable connect_timeout=10",
             "-c", "select version();"], timeout=40, env={"PGPASSWORD": pw})
    auths = api.wait_for(lambda e: details(e).get("username") == user,
                         "postgresql", "authentication")
    require(auths, f"no PostgreSQL auth event: rc={r.returncode} {tail(r.stderr)}")
    got = details(auths[0]).get("password")
    require(got == pw, f"password captured as {got!r}, sent {pw!r}")
    return f"username and password captured (client rc={r.returncode})"


# ---------------------------------------------------------------------------
# SMB
# ---------------------------------------------------------------------------

def _smb_auth(api: Api, user: str) -> list[dict]:
    return api.wait_for(lambda e: str(details(e).get("username", "")).lower() == user.lower(),
                        "smb", "authentication")


@check("smb_smbclient", "smbclient -L share listing with a password (NetNTLMv2)")
def smb_smbclient(api: Api) -> str:
    user, pw = f"{RUN}smb", f"Smb-{RUN}"
    r = run(["smbclient", "-L", f"//{TARGET}", "-p", str(PORTS["smb"]),
             "-U", f"WORKGROUP\\{user}%{pw}", "-m", "SMB3", "-t", "15"], timeout=45)
    auths = _smb_auth(api, user)
    require(auths, f"no SMB auth event: rc={r.returncode} {tail(r.stdout + r.stderr)}")
    h = next((details(e).get("ntlm_hash") for e in auths if details(e).get("ntlm_hash")), None)
    require(h, f"auth event has no ntlm_hash: {details(auths[0])}")
    require(h.lower().startswith(user.lower() + "::"), f"hash not in hashcat format: {h[:60]}")
    version = details(auths[0]).get("ntlm_version", "?")
    return f"{version} hash captured (smbclient rc={r.returncode})"


_IMPACKET_SNIPPET = r"""
import sys
from impacket.smbconnection import SMBConnection
host, port, user, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
conn = SMBConnection(host, host, sess_port=port, timeout=15)
conn.login(user, pw, "WORKGROUP")
print("dialect", hex(conn.getDialect()))
print("shares", [s["shi1_netname"][:-1] for s in conn.listShares()])
"""


@check("smb_impacket", "impacket SMBConnection login + share listing")
def smb_impacket(api: Api) -> str:
    user, pw = f"{RUN}imp", f"Imp-{RUN}"
    if importlib.util.find_spec("impacket") is None:
        raise Skip("impacket is not installed")
    r = run([sys.executable, "-c", _IMPACKET_SNIPPET, TARGET, str(PORTS["smb"]), user, pw],
            timeout=45)
    auths = _smb_auth(api, user)
    require(auths, f"no SMB auth event: rc={r.returncode} {tail(r.stdout + r.stderr)}")
    require(any(details(e).get("ntlm_hash") for e in auths),
            f"auth event has no ntlm_hash: {details(auths[0])}")
    return f"hash captured; impacket: {tail(r.stdout or r.stderr, 2)}"


# ---------------------------------------------------------------------------
# RDP
# ---------------------------------------------------------------------------

def _xfreerdp() -> list[str]:
    exe = shutil.which("xfreerdp3") or shutil.which("xfreerdp")
    if not exe:
        raise Skip("xfreerdp is not installed")
    prefix = ["xvfb-run", "-a"] if shutil.which("xvfb-run") and not os.environ.get("DISPLAY") else []
    return [*prefix, exe]


def _rdp_attempt(api: Api, sec: str | None, tag: str) -> tuple[list[dict], subprocess.CompletedProcess]:
    user, pw = f"{RUN}{tag}", f"Rdp-{RUN}"
    cmd = [*_xfreerdp(), f"/v:{TARGET}:{PORTS['rdp']}", f"/u:{user}", f"/p:{pw}",
           "/d:WORKGROUP", "/cert:ignore", "/auth-only", "/timeout:15000"]
    if sec:
        cmd.append(f"/sec:{sec}")
    try:
        r = run(cmd, timeout=60)
    except subprocess.TimeoutExpired as exc:
        r = subprocess.CompletedProcess(cmd, -1, exc.stdout or "", exc.stderr or "timeout")
    auths = api.wait_for(lambda e: details(e).get("username") == user, "rdp", "authentication",
                         timeout=12)
    return [e for e in auths if details(e).get("password") == pw] or auths, r


@check("rdp_default", "xfreerdp with default negotiation (TLS, like mstsc)")
def rdp_default(api: Api) -> str:
    auths, r = _rdp_attempt(api, None, "rdd")
    require(auths, f"no RDP credentials captured: rc={r.returncode} {tail(r.stdout + r.stderr)}")
    require(details(auths[0]).get("password"), f"no password: {details(auths[0])}")
    return f"credentials captured (client rc={r.returncode})"


@check("rdp_tls", "xfreerdp /sec:tls")
def rdp_tls(api: Api) -> str:
    auths, r = _rdp_attempt(api, "tls", "rdt")
    require(auths, f"no RDP credentials captured: rc={r.returncode} {tail(r.stdout + r.stderr)}")
    return f"credentials captured (client rc={r.returncode})"


@check("rdp_nla", "xfreerdp /sec:nla (CredSSP) -> NetNTLMv2 hash captured")
def rdp_nla(api: Api) -> str:
    # RDP_NLA_MODE=fallback (default) offers TLS first, to get a plaintext
    # password; a client that insists on NLA abandons that, and its next
    # attempt is given NLA.  So allow a second try.
    for attempt in (1, 2):
        auths, r = _rdp_attempt(api, "nla", f"rn{attempt}")
        hashes = [e for e in auths if details(e).get("ntlm_hash")]
        if hashes:
            d = details(hashes[0])
            require(d.get("auth_method") == "CredSSP", f"unexpected auth_method: {d}")
            return f"{d.get('ntlm_version', 'NetNTLM')} hash captured on attempt {attempt}"
    raise AssertionError(f"no NTLM hash captured over NLA after 2 attempts: rc={r.returncode} "
                         f"{tail(r.stdout + r.stderr)}")


@check("rdp_standard_security", "xfreerdp /sec:rdp (Standard RDP Security)")
def rdp_standard_security(api: Api) -> str:
    auths, r = _rdp_attempt(api, "rdp", "rds")
    require(auths, f"no RDP credentials over Standard RDP Security: rc={r.returncode} "
                   f"{tail(r.stdout + r.stderr)}")
    require(details(auths[0]).get("password"), f"no password: {details(auths[0])}")
    return f"credentials captured (client rc={r.returncode})"


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

QTYPE = {"A": 1, "HINFO": 13, "AXFR": 252, "ANY": 255}
FLAG_TC = 0x0200


def dns_udp(name: str, qtype: int) -> bytes:
    tid = random.randrange(65536)
    q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\x00"
    q += struct.pack("!HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(8)
        s.sendto(q, (TARGET, PORTS["dns"]))
        resp, _ = s.recvfrom(65535)
    require(resp[:2] == q[:2], "DNS reply has the wrong transaction id")
    return resp


def dns_header(resp: bytes) -> dict:
    tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp[:12])
    return {"flags": flags, "rcode": flags & 0xF, "tc": bool(flags & FLAG_TC),
            "qd": qd, "an": an, "ns": ns, "ar": ar}


def _skip_name(buf: bytes, off: int) -> int:
    while True:
        n = buf[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def dns_first_answer_type(resp: bytes) -> int | None:
    h = dns_header(resp)
    if not h["an"]:
        return None
    off = 12
    for _ in range(h["qd"]):
        off = _skip_name(resp, off) + 4
    off = _skip_name(resp, off)
    return struct.unpack("!H", resp[off:off + 2])[0]


@check("dns_query", "dig A record and a raw UDP A query")
def dns_query(api: Api) -> str:
    name = f"{RUN}.corp.local"
    r = run(["dig", f"@{TARGET}", "-p", str(PORTS["dns"]), name, "A", "+short",
             "+time=5", "+tries=1"], timeout=20)
    require(r.returncode == 0 and r.stdout.strip(), f"dig got no answer: {tail(r.stdout + r.stderr)}")
    h = dns_header(dns_udp("dc01.corp.local", QTYPE["A"]))
    require(h["an"] >= 1 and h["rcode"] == 0, f"raw A query: {h}")
    ev = api.wait_for(lambda e: details(e).get("query_name", "").lower() == name.lower(),
                      "dns", "dns_query")
    require(ev, "dig query not logged")
    return f"answered {r.stdout.strip()!r}; logged"


@check("dns_axfr_udp_refused", "AXFR over UDP is truncated and empty (no amplification)")
def dns_axfr_udp_refused(api: Api) -> str:
    resp = dns_udp("corp.local", QTYPE["AXFR"])
    h = dns_header(resp)
    require(h["an"] == 0, f"AXFR over UDP returned {h['an']} records ({len(resp)} bytes)")
    require(h["tc"] or h["rcode"] == 5, f"neither TC nor REFUSED set: {h}")
    ev = api.wait_for(lambda e: details(e).get("transport") == "udp", "dns", "dns_zone_transfer")
    require(ev, "UDP zone transfer attempt not logged")
    return f"{len(resp)}-byte reply, TC={h['tc']}, rcode={h['rcode']}; logged"


@check("dns_axfr_tcp_allowed", "AXFR over TCP with dig still returns the fake zone")
def dns_axfr_tcp_allowed(api: Api) -> str:
    r = run(["dig", f"@{TARGET}", "-p", str(PORTS["dns"]), "corp.local", "AXFR",
             "+time=8", "+tries=1"], timeout=30)
    records = [ln for ln in r.stdout.splitlines() if ln and not ln.startswith(";")]
    require(len(records) >= 5, f"AXFR over TCP gave {len(records)} records: {tail(r.stdout + r.stderr)}")
    ev = api.wait_for(lambda e: details(e).get("transport") == "tcp", "dns", "dns_zone_transfer")
    require(ev, "TCP zone transfer not logged")
    require(ev[0].get("severity") == "high", f"TCP zone transfer severity {ev[0].get('severity')}")
    return f"{len(records)} records over TCP; logged high"


@check("dns_any_minimal", "ANY over UDP gets one minimal answer (RFC 8482)")
def dns_any_minimal(api: Api) -> str:
    resp = dns_udp("corp.local", QTYPE["ANY"])
    h = dns_header(resp)
    require(h["an"] <= 1, f"ANY over UDP returned {h['an']} records ({len(resp)} bytes)")
    rtype = dns_first_answer_type(resp)
    require(rtype in (None, QTYPE["HINFO"]), f"ANY answer type {rtype}, expected HINFO")
    return f"{len(resp)}-byte reply with {h['an']} answer(s)"


# ---------------------------------------------------------------------------
# HTTP / HTTPS
# ---------------------------------------------------------------------------

def _http_checks(api: Api, scheme: str, protocol: str) -> str:
    base = f"{scheme}://{TARGET}:{PORTS[protocol]}"
    ua = f"Mozilla/5.0 (X11; Linux x86_64) {RUN}-{protocol}"
    curl = ["curl", "-sS", "-k", "--max-time", "15", "-A", ua, "-o", "/dev/null",
            "-w", "%{http_code}"]
    codes = {}
    codes["GET"] = run([*curl, base + "/"], timeout=30).stdout.strip()
    codes["POST"] = run([*curl, "-d", f"username=admin&password=Pw-{RUN}",
                         base + "/login"], timeout=30).stdout.strip()
    codes["HEAD"] = run([*curl, "-I", base + "/"], timeout=30).stdout.strip()
    codes["OPTIONS"] = run([*curl, "-X", "OPTIONS", base + "/"], timeout=30).stdout.strip()
    require(all(c and c != "000" for c in codes.values()), f"no response: {codes}")
    require(all(c != "501" for c in codes.values()), f"method not implemented: {codes}")
    headers = run(["curl", "-sS", "-k", "-I", "--max-time", "15", base + "/"], timeout=30).stdout
    require("honeyos" not in headers.lower(), "response headers name HoneyOS")
    evs = api.wait_for(lambda e: ua in (e.get("user_agent") or ""), protocol, "http_request",
                       minimum=4)
    methods = {details(e).get("method") for e in evs}
    require({"GET", "POST", "HEAD", "OPTIONS"} <= methods, f"logged methods {methods}, codes {codes}")
    require(any(details(e).get("credential_attempt") for e in evs),
            "POSTed password not flagged as a credential attempt")
    return f"status codes {codes}; all four methods logged"


@check("http_methods", "curl GET/POST/HEAD/OPTIONS over HTTP")
def http_methods(api: Api) -> str:
    return _http_checks(api, "http", "http")


@check("https_methods", "curl GET/POST/HEAD/OPTIONS over HTTPS")
def https_methods(api: Api) -> str:
    return _http_checks(api, "https", "https")


# ---------------------------------------------------------------------------
# Fingerprinting
# ---------------------------------------------------------------------------

@check("nmap_no_honeyos_fingerprint", "nmap -sV + ssl-cert/banner: nothing names HoneyOS",
       order=90)
def nmap_no_honeyos_fingerprint(api: Api) -> str:
    target_ip = socket.gethostbyname(TARGET)
    # One port at a time, one probe at a time: a default parallel scan opens
    # more than MAX_CONNECTIONS_PER_IP connections at once, the throttle
    # blocks the scanner, and the blocked services show up as "tcpwrapped"
    # -- unfingerprinted, so a banner naming HoneyOS would go unseen.
    lines: list[str] = []
    for proto in ("ssh", "http", "https", "telnet", "ftp", "mysql", "postgresql",
                  "dns", "smb", "rdp"):
        r = run(["nmap", "-Pn", "-n", "-sV", "--version-intensity", "5",
                 "--max-parallelism", "1", "--max-retries", "1",
                 "--script", "ssl-cert,banner", "-p", str(PORTS[proto]), target_ip],
                timeout=300)
        require(r.returncode == 0, f"nmap failed on {proto}: {tail(r.stderr)}")
        # Ignore nmap's own lines that echo the target or its arguments.
        lines += [ln for ln in r.stdout.splitlines()
                  if not ln.startswith(("Starting Nmap", "Nmap scan report", "Nmap done"))]
    wrapped = [ln.split("/")[0] for ln in lines if re.search(r"\stcpwrapped\b", ln)]
    hits = [ln.strip() for ln in lines if "honeyos" in ln.lower()]
    require(not hits, "fingerprint names HoneyOS: " + " | ".join(hits[:5]))
    services = [m.group(1).strip() for ln in lines
                if (m := re.match(r"^\d+/tcp\s+open\s+(.*)$", ln))]
    require(not wrapped, f"port(s) {', '.join(wrapped)} closed the connection at once "
                         "(tcpwrapped): blocked by the throttle, or not answering like the "
                         "service; nothing names HoneyOS in the rest: " + "; ".join(services)[:200])
    return f"{len(services)} open service(s), none name HoneyOS: " + "; ".join(services)[:300]


@check("nmap_parallel_not_blocked", "default parallel nmap -sV: no port tcpwrapped",
       order=91)
def nmap_parallel_not_blocked(api: Api) -> str:
    """An attacker's normal scan is parallel.  The per-IP connection limit
    must only refuse the extra connection, never block the scanner -- a block
    shows as "tcpwrapped" (a tell) and stops the honeypot seeing the attack."""
    target_ip = socket.gethostbyname(TARGET)
    ports = ",".join(str(PORTS[p]) for p in ("ssh", "http", "https", "telnet", "ftp",
                                             "mysql", "postgresql", "smb", "rdp"))
    r = run(["nmap", "-Pn", "-n", "-sV", "-p", ports, target_ip], timeout=600)
    require(r.returncode == 0, f"nmap failed: {tail(r.stderr)}")
    wrapped = [ln.split("/")[0] for ln in r.stdout.splitlines()
               if re.search(r"\stcpwrapped\b", ln)]
    require(not wrapped, f"port(s) {', '.join(wrapped)} tcpwrapped under a parallel scan")
    # A second scan right after must see the same: nothing was blocked.
    r2 = run(["nmap", "-Pn", "-n", "-sT", "-p", ports, target_ip], timeout=300)
    closed = [ln.split("/")[0] for ln in r2.stdout.splitlines()
              if re.match(r"^\d+/tcp\s+(closed|filtered)", ln)]
    require(not closed, f"port(s) {', '.join(closed)} not open on a rescan: scanner was blocked")
    return f"{ports.count(',') + 1} ports fingerprinted in parallel, none tcpwrapped or blocked"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    if not TARGET:
        print("Set TARGET to the HoneyOS host.", file=sys.stderr)
        return 2
    selected = sorted((c for c in CHECKS if not ONLY or c.name in ONLY), key=lambda c: c.order)
    print(f"HoneyOS integration suite  run={RUN}  target={TARGET}  "
          f"ports={PORT_MODE}  api={API_URL}")
    api = Api(API_URL)
    try:
        print("API:", api.authenticate())
    except Exception as exc:
        print(f"Cannot use the HoneyOS API: {exc}", file=sys.stderr)
        return 2

    results: list[Result] = []
    for c in selected:
        start = time.monotonic()
        print(f"... {c.name}: {c.description}", flush=True)
        try:
            detail = c.func(api)
            status = PASS
        except Skip as exc:
            status, detail = SKIP, str(exc)
        except ExpectedFailure as exc:
            status, detail = XFAIL, str(exc)
        except AssertionError as exc:
            status, detail = FAIL, str(exc)
        except Exception as exc:  # a crash in a check is a failure, with context
            status = FAIL
            detail = f"{type(exc).__name__}: {exc} @ {traceback.format_exc().splitlines()[-3].strip()}"
        res = Result(c.name, status, detail, time.monotonic() - start)
        results.append(res)
        print(f"    {res.status}: {res.detail}", flush=True)

    width = max(len(r.name) for r in results) if results else 10
    print("\n" + "=" * 78)
    print(f"{'CHECK'.ljust(width)}  STATUS  TIME   DETAIL")
    print("-" * 78)
    for r in results:
        print(f"{r.name.ljust(width)}  {r.status.ljust(6)}  {r.seconds:5.1f}s {r.detail[:200]}")
    print("=" * 78)
    counts = {s: sum(r.status == s for r in results) for s in (PASS, FAIL, XFAIL, SKIP)}
    print("  ".join(f"{k}={v}" for k, v in counts.items()))

    if REPORT_JSON:
        with open(REPORT_JSON, "w") as fh:
            json.dump({"run": RUN, "target": TARGET, "port_mode": PORT_MODE,
                       "results": [r.__dict__ for r in results]}, fh, indent=2)
    return 1 if counts[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
