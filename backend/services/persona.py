"""
Device personas: one coherent identity shared by every honeypot.

Separately configured banners give a honeypot away: an SSH server claiming
Ubuntu next to an SMB server claiming Windows Server 2019 and a TLS
certificate for a third hostname is an obvious fake.  A persona bundles the
hostname, NetBIOS names, service banners, version strings, login page and
certificate names of one believable device, and ``PERSONA`` (env, default
``ubuntu-server``) applies it to every honeypot.

A honeypot's own config keys (``banner``, ``server_header``,
``version_string``, ``server_name``, ...) still override the persona, except
for the stock values older versions seeded into every install, which are
treated as "not set" so existing installs follow the persona too.

Login pages are plain, generic HTML written for this project: no vendor
logos, artwork or copied markup.

Public API
----------
``list_personas()`` -> ``[{"id", "label", "description"}]`` in display order.

``get_persona(name=None)`` -> a deep copy of one persona (``Config.PERSONA``
when *name* is None; the default persona if the name is unknown)::

    {
      "id": str, "label": str, "description": str,
      "hostname": str,            # short host name, e.g. "nas01"
      "domain": str,              # DNS domain, e.g. "corp.local"
      "fqdn": str,                # hostname.domain
      "netbios_name": str,        # upper-case NetBIOS name
      "netbios_domain": str,      # workgroup / NetBIOS domain
      "os": str,                  # human-readable OS description
      "ssh": {"version", "user", "home", "prompt", "motd", "uname",
              "commands": {cmd: output}, "unknown_command"},
      "telnet": {"banner", "login_prompt", "prompt", "user"},
      "ftp": {"banner"},
      "http": {"server", "error_style" ("apache" | "nginx" | "iis"),
               "title", "login_page" (HTML)},
      "tls": {"cn", "san": [str]},
      "mysql": {"version", "version_comment", "hostname"},
      "postgresql": {"version", "platform"},
      "smb": {"server_name", "domain", "os_version": [major, minor, build]},
      "rdp": {"server_name", "os_version": [major, minor, build]},
      "dns": {"version", "hostname", "domain"},
    }

``for_protocol(protocol, config=None)`` -> the persona's section for
*protocol* with the honeypot's config overrides applied (the shape above,
keyed by the section's own field names).
"""

from __future__ import annotations

import copy
import html
import logging
import os

logger = logging.getLogger(__name__)

DEFAULT_PERSONA = "ubuntu-server"


# ---------------------------------------------------------------------------
# Login page template (generic; no vendor assets)
# ---------------------------------------------------------------------------

def _login_page(*, title: str, heading: str, subtitle: str, accent: str,
                background: str, user_label: str = "Username",
                footer: str = "") -> str:
    esc = html.escape
    foot = f'\n  <p class="foot">{esc(footer)}</p>' if footer else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
  body {{ font-family: "Segoe UI", Arial, sans-serif; background: {background};
         display: flex; justify-content: center; align-items: center;
         min-height: 100vh; margin: 0; color: #333; }}
  .box {{ background: #fff; padding: 36px 40px; border-radius: 6px; width: 320px;
          box-shadow: 0 4px 18px rgba(0,0,0,.15); }}
  h1 {{ font-size: 20px; margin: 0 0 4px; color: {accent}; }}
  p.sub {{ margin: 0 0 22px; font-size: 13px; color: #777; }}
  label {{ display: block; font-size: 12px; color: #555; margin-top: 12px; }}
  input {{ width: 100%; padding: 9px; margin-top: 4px; box-sizing: border-box;
           border: 1px solid #ccc; border-radius: 3px; }}
  button {{ width: 100%; margin-top: 22px; padding: 10px; border: 0;
            border-radius: 3px; background: {accent}; color: #fff; cursor: pointer; }}
  p.foot {{ margin: 18px 0 0; font-size: 11px; color: #999; text-align: center; }}
</style>
</head>
<body>
<div class="box">
  <h1>{esc(heading)}</h1>
  <p class="sub">{esc(subtitle)}</p>
  <form method="POST" action="/login">
    <label for="username">{esc(user_label)}</label>
    <input id="username" type="text" name="username" autocomplete="username" required>
    <label for="password">Password</label>
    <input id="password" type="password" name="password" autocomplete="current-password" required>
    <button type="submit">Sign in</button>
  </form>{foot}
</div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Shared shell fragments
# ---------------------------------------------------------------------------

_LINUX_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)


def _linux_commands(hostname: str, uname: str, user: str, home: str,
                    ip: str, uptime: str) -> dict[str, str]:
    uid = "uid=0(root) gid=0(root) groups=0(root)" if user == "root" else \
        f"uid=1026({user}) gid=100(users) groups=100(users),101(administrators)"
    return {
        "whoami": f"{user}\n",
        "id": f"{uid}\n",
        "uname -a": f"{uname}\n",
        "uname": "Linux\n",
        "hostname": f"{hostname}\n",
        "pwd": f"{home}\n",
        "ls": "backup  scripts  notes.txt\n",
        "ls -la": (
            "total 24\n"
            f"drwx------ 4 {user} {user} 4096 Mar  3 08:12 .\n"
            f"drwxr-xr-x 3 root  root  4096 Jan 14 10:41 ..\n"
            f"-rw------- 1 {user} {user} 1873 Mar  3 08:12 .bash_history\n"
            f"drwxr-xr-x 2 {user} {user} 4096 Feb 20 16:05 backup\n"
            f"-rw-r--r-- 1 {user} {user}  312 Feb 11 09:30 notes.txt\n"
            f"drwxr-xr-x 2 {user} {user} 4096 Jan 14 10:44 scripts\n"
        ),
        "cat /etc/passwd": _LINUX_PASSWD,
        "ifconfig": (
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            f"        inet {ip}  netmask 255.255.255.0  broadcast {ip.rsplit('.', 1)[0]}.255\n"
        ),
        "uptime": f"{uptime}\n",
    }


# ---------------------------------------------------------------------------
# Personas
# ---------------------------------------------------------------------------

def _ubuntu_server() -> dict:
    host, dom = "srv-app01", "corp.local"
    uname = ("Linux srv-app01 5.15.0-105-generic #115-Ubuntu SMP Mon Apr 15 "
             "09:52:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux")
    return {
        "label": "Ubuntu Linux server",
        "description": "A generic Ubuntu 22.04 application server (the default).",
        "hostname": host, "domain": dom,
        "netbios_name": "SRV-APP01", "netbios_domain": "WORKGROUP",
        "os": "Ubuntu 22.04.4 LTS",
        "ssh": {
            "version": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
            "user": "root", "home": "/root",
            "prompt": "{user}@{hostname}:~# ",
            "motd": ("Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\n\n"
                     " * Documentation:  https://help.ubuntu.com\n\n"
                     "Last login: Mon Mar  3 08:12:44 2025 from 10.0.0.12\n"),
            "uname": uname,
            "commands": _linux_commands(host, uname, "root", "/root", "10.0.0.21",
                                        " 08:12:01 up 42 days,  3:17,  1 user,  "
                                        "load average: 0.08, 0.03, 0.01"),
            "unknown_command": "{cmd}: command not found\n",
        },
        "telnet": {"banner": "Ubuntu 22.04.4 LTS", "login_prompt": "{hostname} login: ",
                   "prompt": "{user}@{hostname}:~$ ", "user": "admin"},
        "ftp": {"banner": "220 (vsFTPd 3.0.5)"},
        "http": {
            "server": "Apache/2.4.52 (Ubuntu)", "error_style": "apache",
            "title": "Sign in",
            "login_page": _login_page(title="Sign in", heading="Sign in",
                                      subtitle="Internal application portal",
                                      accent="#2b6cb0", background="#eef1f5"),
        },
        "mysql": {"version": "8.0.36-0ubuntu0.22.04.1", "version_comment": "(Ubuntu)"},
        "postgresql": {"version": "14.11 (Ubuntu 14.11-0ubuntu0.22.04.1)",
                       "platform": "x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit"},
        "smb": {"server_name": "SRV-APP01", "domain": "WORKGROUP", "os_version": [6, 1, 0]},
        "rdp": {"server_name": "SRV-APP01", "os_version": [6, 1, 7601]},
        "dns": {"version": "dnsmasq-2.90", "hostname": "ns1"},
    }


def _synology_nas() -> dict:
    host, dom = "nas01", "local"
    uname = "Linux nas01 4.4.302+ #69057 SMP Fri Jan 12 17:02:28 CST 2024 x86_64 GNU/Linux"
    return {
        "label": "NAS appliance (DSM-style)",
        "description": "A small-office network storage appliance with a web admin page.",
        "hostname": host, "domain": dom,
        "netbios_name": "NAS01", "netbios_domain": "WORKGROUP",
        "os": "Linux 4.4 (NAS firmware)",
        "ssh": {
            "version": "SSH-2.0-OpenSSH_8.2",
            "user": "admin", "home": "/var/services/homes/admin",
            "prompt": "{user}@{hostname}:~$ ",
            "motd": "\nUsing terminal commands to modify system configs, execute external "
                    "binary\nfiles, add files, or install unauthorized third-party apps may "
                    "lead to system\ndamages or unexpected behavior, or cause data loss.\n\n",
            "uname": uname,
            "commands": _linux_commands(host, uname, "admin", "/var/services/homes/admin",
                                        "192.168.1.20", " 21:44:10 up 118 days,  6:02,  "
                                        "0 users,  load average: 0.31, 0.27, 0.22"),
            "unknown_command": "-sh: {cmd}: command not found\n",
        },
        "telnet": {"banner": "", "login_prompt": "{hostname} login: ",
                   "prompt": "{user}@{hostname}:~$ ", "user": "admin"},
        "ftp": {"banner": "220 nas01 FTP server ready."},
        "http": {
            "server": "nginx", "error_style": "nginx",
            "title": "nas01 - Sign in",
            "login_page": _login_page(title="nas01 - Sign in", heading="nas01",
                                      subtitle="Sign in to manage your storage",
                                      accent="#1e6fd9", background="#dfe6ee",
                                      footer="Network storage management"),
        },
        "mysql": {"version": "10.3.32-MariaDB", "version_comment": "Source distribution"},
        "postgresql": {"version": "11.11", "platform": "x86_64-pc-linux-gnu, compiled by gcc (GCC) 12.2.0, 64-bit"},
        "smb": {"server_name": "NAS01", "domain": "WORKGROUP", "os_version": [6, 1, 0]},
        "rdp": {"server_name": "NAS01", "os_version": [6, 1, 0]},
        "dns": {"version": "dnsmasq-2.89", "hostname": "nas01"},
    }


def _qnap_nas() -> dict:
    host, dom = "storage01", "local"
    uname = "Linux storage01 5.10.60 #1 SMP Thu Feb 1 02:11:39 CST 2024 x86_64 GNU/Linux"
    return {
        "label": "NAS appliance (QTS-style)",
        "description": "A rack-mount storage appliance with a BusyBox shell.",
        "hostname": host, "domain": dom,
        "netbios_name": "STORAGE01", "netbios_domain": "WORKGROUP",
        "os": "Linux 5.10 (NAS firmware)",
        "ssh": {
            "version": "SSH-2.0-OpenSSH_8.0",
            "user": "admin", "home": "/share/homes/admin",
            "prompt": "[~] # ",
            "motd": "",
            "uname": uname,
            "commands": _linux_commands(host, uname, "admin", "/share/homes/admin",
                                        "192.168.1.30", " 10:03:55 up 61 days, 22:40,  "
                                        "load average: 0.52, 0.44, 0.40"),
            "unknown_command": "-sh: {cmd}: not found\n",
        },
        "telnet": {"banner": "", "login_prompt": "{hostname} login: ",
                   "prompt": "[~] # ", "user": "admin"},
        "ftp": {"banner": "220 ProFTPD Server ready."},
        "http": {
            "server": "Apache", "error_style": "apache",
            "title": "Storage Manager",
            "login_page": _login_page(title="Storage Manager", heading="Storage Manager",
                                      subtitle="storage01", accent="#0b7a75",
                                      background="#e7eeee"),
        },
        "mysql": {"version": "10.5.8-MariaDB", "version_comment": "MariaDB Server"},
        "postgresql": {"version": "12.6", "platform": "x86_64-pc-linux-gnu, compiled by gcc (GCC) 12.2.0, 64-bit"},
        "smb": {"server_name": "STORAGE01", "domain": "WORKGROUP", "os_version": [6, 1, 0]},
        "rdp": {"server_name": "STORAGE01", "os_version": [6, 1, 0]},
        "dns": {"version": "dnsmasq-2.85", "hostname": "storage01"},
    }


def _windows_file_server() -> dict:
    host, dom = "fs01", "corp.local"
    ver = "Microsoft Windows [Version 10.0.17763.5576]"
    return {
        "label": "Windows file server",
        "description": "A domain-joined Windows Server 2019 file server with IIS.",
        "hostname": host, "domain": dom,
        "netbios_name": "FS01", "netbios_domain": "CORP",
        "os": "Windows Server 2019 Standard 17763",
        "ssh": {
            "version": "SSH-2.0-OpenSSH_for_Windows_8.1",
            "user": "administrator", "home": "C:\\Users\\Administrator",
            "prompt": "C:\\Users\\Administrator>",
            "motd": f"{ver}\n(c) 2018 Microsoft Corporation. All rights reserved.\n\n",
            "uname": "",
            "commands": {
                "whoami": "corp\\administrator\n",
                "hostname": "FS01\n",
                "ver": f"\n{ver}\n",
                "cd": "C:\\Users\\Administrator\n",
                "dir": (" Volume in drive C has no label.\n"
                        " Volume Serial Number is 6A2E-91C4\n\n"
                        " Directory of C:\\Users\\Administrator\n\n"
                        "03/03/2025  08:12 AM    <DIR>          .\n"
                        "03/03/2025  08:12 AM    <DIR>          ..\n"
                        "01/14/2025  10:41 AM    <DIR>          Desktop\n"
                        "02/20/2025  04:05 PM    <DIR>          Documents\n"
                        "01/14/2025  10:41 AM    <DIR>          Downloads\n"
                        "               0 File(s)              0 bytes\n"
                        "               5 Dir(s)  48,213,229,568 bytes free\n"),
                "ipconfig": ("\nWindows IP Configuration\n\n\n"
                             "Ethernet adapter Ethernet0:\n\n"
                             "   Connection-specific DNS Suffix  . : corp.local\n"
                             "   IPv4 Address. . . . . . . . . . . : 10.0.0.15\n"
                             "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
                             "   Default Gateway . . . . . . . . . : 10.0.0.1\n"),
                "net user": ("\nUser accounts for \\\\FS01\n\n"
                             "-------------------------------------------------------------------------------\n"
                             "Administrator            backup_svc               DefaultAccount\n"
                             "Guest                    WDAGUtilityAccount\n"
                             "The command completed successfully.\n\n"),
            },
            "unknown_command": ("'{cmd}' is not recognized as an internal or external command,\n"
                                "operable program or batch file.\n"),
        },
        "telnet": {"banner": "Welcome to Microsoft Telnet Service", "login_prompt": "login: ",
                   "prompt": "C:\\Users\\Administrator>", "user": "administrator"},
        "ftp": {"banner": "220 Microsoft FTP Service"},
        "http": {
            "server": "Microsoft-IIS/10.0", "error_style": "iis",
            "title": "Sign In",
            "login_page": _login_page(title="Sign In", heading="Sign in",
                                      subtitle="CORP file services", accent="#0067b8",
                                      background="#f2f2f2", user_label="Domain\\user name"),
        },
        "mysql": {"version": "8.0.36", "version_comment": "MySQL Community Server - GPL"},
        "postgresql": {"version": "15.6",
                       "platform": "x86_64-windows, compiled by msvc-19.37.32822, 64-bit"},
        "smb": {"server_name": "FS01", "domain": "CORP", "os_version": [10, 0, 17763]},
        "rdp": {"server_name": "FS01", "os_version": [10, 0, 17763]},
        "dns": {"version": "Microsoft DNS 10.0.17763 (4732050B)", "hostname": "fs01"},
    }


def _hp_printer() -> dict:
    host, dom = "prn-3f-01", "local"
    return {
        "label": "Network printer",
        "description": "An office laser printer with an embedded web server.",
        "hostname": host, "domain": dom,
        "netbios_name": "PRN3F01", "netbios_domain": "WORKGROUP",
        "os": "Embedded printer firmware",
        "ssh": {
            "version": "SSH-2.0-dropbear_2019.78",
            "user": "admin", "home": "/",
            "prompt": "> ",
            "motd": "Please type \"?\" for HELP\n",
            "uname": "",
            "commands": {
                "?": ("help, exit, quit, show, ipconfig, menu\n"),
                "help": ("help, exit, quit, show, ipconfig, menu\n"),
                "show": ("Model: Color LaserJet\nFirmware: 2409081_000542\n"
                         "Host name: PRN-3F-01\nStatus: Ready\n"),
                "ipconfig": "IP Address: 192.168.1.50\nSubnet Mask: 255.255.255.0\n",
            },
            "unknown_command": "Invalid command. Type \"?\" for HELP\n",
        },
        "telnet": {"banner": "Please type \"?\" for HELP", "login_prompt": "login: ",
                   "prompt": "> ", "user": "admin"},
        "ftp": {"banner": "220 FTP server ready."},
        "http": {
            "server": "Virata-EmWeb/R6_2_1", "error_style": "nginx",
            "title": "Printer Web Configuration",
            "login_page": _login_page(title="Printer Web Configuration",
                                      heading="Administrator Login",
                                      subtitle="PRN-3F-01 - Ready", accent="#0096d6",
                                      background="#f5f5f5"),
        },
        "mysql": {"version": "5.5.62", "version_comment": "MySQL Community Server (GPL)"},
        "postgresql": {"version": "9.6.24", "platform": "x86_64-pc-linux-gnu, compiled by gcc (GCC) 12.2.0, 64-bit"},
        "smb": {"server_name": "PRN3F01", "domain": "WORKGROUP", "os_version": [6, 1, 0]},
        "rdp": {"server_name": "PRN3F01", "os_version": [6, 1, 0]},
        "dns": {"version": "dnsmasq-2.80", "hostname": "prn-3f-01"},
    }


_BUILDERS = {
    "ubuntu-server": _ubuntu_server,
    "synology-nas": _synology_nas,
    "qnap-nas": _qnap_nas,
    "windows-file-server": _windows_file_server,
    "hp-printer": _hp_printer,
}


def _finish(pid: str, p: dict) -> dict:
    """Fill the fields derived from hostname/domain."""
    p["id"] = pid
    fqdn = f"{p['hostname']}.{p['domain']}" if p.get("domain") else p["hostname"]
    p["fqdn"] = fqdn
    p["tls"] = {"cn": fqdn, "san": sorted({fqdn, p["hostname"]})}
    p["mysql"].setdefault("hostname", p["hostname"])
    p["dns"].setdefault("domain", p["domain"] if "." in p["domain"] else "corp.local")
    for section in ("ssh", "telnet"):
        sec = p[section]
        for key in ("prompt", "login_prompt"):
            if key in sec:
                sec[key] = sec[key].replace("{hostname}", p["hostname"]).replace(
                    "{user}", sec.get("user", "root"))
    return p


_PERSONAS: dict[str, dict] = {pid: _finish(pid, build()) for pid, build in _BUILDERS.items()}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def list_personas() -> list[dict]:
    """``[{"id", "label", "description"}]`` for every persona."""
    return [{"id": pid, "label": p["label"], "description": p["description"]}
            for pid, p in _PERSONAS.items()]


def current_persona_name() -> str:
    """The configured persona id (``PERSONA`` env / ``Config.PERSONA``)."""
    try:
        from config import Config
        name = getattr(Config, "PERSONA", "") or ""
    except Exception:  # pragma: no cover - config import failure
        name = ""
    name = (os.environ.get("PERSONA") or name or DEFAULT_PERSONA).strip().lower()
    return name


_warned: set[str] = set()


def get_persona(name: str | None = None) -> dict:
    """A deep copy of persona *name* (default: the configured one)."""
    pid = (name or current_persona_name()).strip().lower()
    if pid not in _PERSONAS:
        if pid not in _warned:
            _warned.add(pid)
            logger.warning("Unknown persona %r; using %s. Known: %s",
                           pid, DEFAULT_PERSONA, ", ".join(_PERSONAS))
        pid = DEFAULT_PERSONA
    return copy.deepcopy(_PERSONAS[pid])


# Values older versions seeded into every honeypot's config.  They are not
# operator choices, so the persona replaces them.
LEGACY_DEFAULTS: dict[str, set[str]] = {
    "banner": {"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
               "Welcome to Gateway Management Console", "220 (vsFTPd 3.0.5)"},
    "server_header": {"Apache/2.4.52 (Ubuntu)"},
    "version_string": {"5.7.38-log", "14.5"},
    "version": {"dnsmasq-2.90"},
    "domain": {"corp.local", "WORKGROUP"},
    "server_name": {"FILESERVER", "DESKTOP-HOS7890"},
}

# honeypot config key -> persona section field, per protocol
_OVERRIDES: dict[str, dict[str, str]] = {
    "ssh": {"banner": "version"},
    "http": {"server_header": "server"},
    "https": {"server_header": "server"},
    "telnet": {"banner": "banner"},
    "ftp": {"banner": "banner"},
    "mysql": {"version_string": "version"},
    "postgresql": {"version_string": "version"},
    "dns": {"version": "version", "domain": "domain", "hostname": "hostname"},
    "smb": {"server_name": "server_name", "domain": "domain"},
    "rdp": {"server_name": "server_name"},
}

_SECTION = {"https": "http"}


def for_protocol(protocol: str, config: dict | None = None,
                 persona: dict | None = None) -> dict:
    """The persona's settings for *protocol*, with explicit (non-legacy)
    honeypot config overrides applied.  Always includes ``hostname``,
    ``fqdn`` and ``persona`` for convenience."""
    p = persona or get_persona()
    section = dict(p.get(_SECTION.get(protocol, protocol), {}))
    for cfg_key, field in _OVERRIDES.get(protocol, {}).items():
        value = (config or {}).get(cfg_key)
        if value in (None, "") or value in LEGACY_DEFAULTS.get(cfg_key, set()):
            continue
        section[field] = value
    section.setdefault("hostname", p["hostname"])
    section["fqdn"] = p["fqdn"]
    section["persona"] = p["id"]
    return section
