"""
FTPHoneypot -- minimal FTP protocol emulation that captures credentials
and file-transfer attempts.
"""

import logging
import os
import posixpath
import socket
import ssl
import threading
from datetime import datetime, timezone

from services import persona as personas
from services.protocols import auth_policy
from services.protocols._common import (
    Deadline,
    LineReader,
    accept_loop,
    bind_tcp,
    local_address,
    safe_process_event,
)
from utils.helpers import classify_auth_severity
from utils.tls import ensure_self_signed_cert

logger = logging.getLogger(__name__)

# Data connections: per-read/write timeout and absolute transfer deadline.
DATA_TIMEOUT_SECONDS = 30
DATA_TRANSFER_SECONDS = 120
# Largest upload captured.
MAX_UPLOAD_BYTES = 1048576
# Lowest port a PORT command may name (vsftpd rejects privileged ports).
MIN_ACTIVE_PORT = 1024


def parse_port_arg(arg: str) -> tuple[str, int] | None:
    """Parse a PORT argument ``h1,h2,h3,h4,p1,p2``; None if malformed.

    Every field must be 0-255, so the port is always 0-65535 (an
    out-of-range value used to raise OverflowError in connect()).
    """
    try:
        nums = [int(x.strip()) for x in arg.split(",")]
    except ValueError:
        return None
    if len(nums) != 6 or any(n < 0 or n > 255 for n in nums):
        return None
    host = ".".join(str(n) for n in nums[:4])
    return host, nums[4] * 256 + nums[5]

# ---------------------------------------------------------------------------
# Fake filesystem tree
# ---------------------------------------------------------------------------
_FAKE_FS: dict = {
    "/": {
        "type": "dir",
        "children": {
            "backups": {"type": "dir", "children": {
                "db-2026-05-28.sql.gz": {"type": "file", "size": 245760},
                "db-2026-05-30.sql.gz": {"type": "file", "size": 251904},
            }},
            "config": {"type": "dir", "children": {
                "app.conf": {"type": "file", "size": 1024},
                "credentials.txt": {"type": "file", "size": 512},
            }},
            "www": {"type": "dir", "children": {
                "index.html": {"type": "file", "size": 4096},
                "upload": {"type": "dir", "children": {}},
            }},
            "readme.txt": {"type": "file", "size": 2048},
            "database.sql": {"type": "file", "size": 15360},
        },
    },
}


def _resolve_path(cwd: str, arg: str) -> str:
    """Resolve *arg* relative to *cwd*, returning an absolute POSIX path.

    Handles ``/absolute``, ``relative``, ``.`` and ``..``.  The result is
    always normalised and never escapes the root ``/``.
    """
    if not arg or arg == ".":
        return cwd
    if arg.startswith("/"):
        raw = arg
    else:
        raw = cwd.rstrip("/") + "/" + arg
    resolved = posixpath.normpath(raw)
    # normpath("//foo") can return "//foo" — force single leading slash
    if not resolved.startswith("/"):
        resolved = "/" + resolved
    return resolved


def _get_node(path: str) -> dict | None:
    """Walk *_FAKE_FS* and return the node at *path*, or ``None``."""
    path = posixpath.normpath(path)
    if path == "/":
        return _FAKE_FS["/"]
    parts = [p for p in path.split("/") if p]
    node = _FAKE_FS["/"]
    for part in parts:
        if node.get("type") != "dir":
            return None
        children = node.get("children", {})
        if part not in children:
            return None
        node = children[part]
    return node


def _format_listing(path: str) -> str:
    """Return an ``ls -l`` style listing for the directory at *path*."""
    node = _get_node(path)
    if node is None or node.get("type") != "dir":
        return ""
    lines: list[str] = []
    children = node.get("children", {})
    for name, info in sorted(children.items()):
        if info["type"] == "dir":
            lines.append(
                f"drwxr-xr-x   2 root  root   4096 May 28 10:30 {name}"
            )
        else:
            size = info.get("size", 0)
            lines.append(
                f"-rw-r--r--   1 root  root  {size:>5} May 28 10:30 {name}"
            )
    return "\r\n".join(lines) + "\r\n" if lines else ""


def _format_nlst(path: str) -> str:
    """Return a plain filename listing (NLST) for the directory at *path*."""
    node = _get_node(path)
    if node is None or node.get("type") != "dir":
        return ""
    names = sorted(node.get("children", {}).keys())
    return "\r\n".join(names) + "\r\n" if names else ""


def _fake_file_content(filename: str, size: int = 0) -> bytes:
    """Generate plausible fake content based on the file extension."""
    lower = filename.lower()
    if lower == "credentials.txt":
        return (
            b"# Internal service credentials -- DO NOT SHARE\n"
            b"admin_user=sysadmin\n"
            b"admin_pass=Pr0d#Secret!42\n"
            b"db_host=10.0.3.12\n"
            b"db_user=app_rw\n"
            b"db_pass=xK9$mQ2wL7!\n"
            b"api_key=sk-live-4f8a2b1c9e3d7f6a0b5c8d2e1f4a7b3c\n"
        )
    if lower.endswith((".sql", ".sql.gz")):
        return (
            b"-- MySQL dump 10.13  Distrib 8.0.36\n"
            b"-- Host: localhost    Database: production\n\n"
            b"CREATE TABLE `users` (\n"
            b"  `id` int NOT NULL AUTO_INCREMENT,\n"
            b"  `email` varchar(255) DEFAULT NULL,\n"
            b"  `password_hash` varchar(255) DEFAULT NULL,\n"
            b"  PRIMARY KEY (`id`)\n"
            b") ENGINE=InnoDB;\n"
        )
    if lower.endswith(".conf"):
        return (
            b"[server]\n"
            b"listen = 0.0.0.0\n"
            b"port = 8080\n"
            b"workers = 4\n"
            b"debug = false\n"
            b"secret_key = change-me-in-production\n"
        )
    if lower.endswith(".html"):
        return (
            b"<!DOCTYPE html>\n<html>\n<head><title>Welcome</title></head>\n"
            b"<body><h1>It works!</h1></body>\n</html>\n"
        )
    # Generic fallback
    target = max(size, 64)
    line = b"The quick brown fox jumps over the lazy dog.\n"
    reps = max(target // len(line), 1)
    return line * reps


# Commands a client may send before logging in (vsftpd's set, roughly).
_PRE_LOGIN_COMMANDS = frozenset({
    "USER", "PASS", "QUIT", "FEAT", "AUTH", "PBSZ", "PROT", "OPTS", "NOOP", "HELP",
})
# Seconds to wait before "530 Login incorrect.", as real servers do.
LOGIN_FAILURE_DELAY = 1.0


class FTPHoneypot:
    """
    Socket-based FTP honeypot implementing the minimum set of FTP
    commands needed to lure and log attackers.
    """

    BANNER = "220 (vsFTPd 3.0.5)\r\n"

    def __init__(self, port, config=None, event_processor=None,
                 session_recorder=None, app=None, connection_throttler=None):
        self.port = port
        self.config = config or {}
        self.event_processor = event_processor
        self.session_recorder = session_recorder
        self.app = app
        self.connection_throttler = connection_throttler
        self._server_socket: socket.socket | None = None
        self._stop_event = threading.Event()
        self._tls_context: ssl.SSLContext | None = None

        self.bound = threading.Event()

        # Banner and system type of the configured device persona.
        self.persona = personas.for_protocol("ftp", self.config)
        banner = (self.persona.get("banner") or self.BANNER).strip()
        self.banner = banner if banner.startswith("220") else f"220 {banner}"
        self.syst = ("215 Windows_NT" if "Microsoft" in banner
                     else "215 UNIX Type: L8")

        # Passive-mode data channel settings.
        # pasv_address: IP to advertise in PASV responses.  Inside Docker the
        # socket's local address is the container IP (unreachable from outside),
        # so set FTP_PASV_ADDRESS or PUBLIC_IP to the host/public IP.  With
        # neither set, the address the client connected to is used -- never an
        # internet lookup, which announced the deployment and advertised a WAN
        # address that LAN attackers could not reach.
        self._pasv_address = (
            self.config.get("pasv_address")
            or os.getenv("FTP_PASV_ADDRESS", "")
            or os.getenv("PUBLIC_IP", "")
        )
        # Fixed port range for PASV data connections.  These must be mapped
        # through Docker (e.g. 40000-40004:40000-40004).  Using ephemeral
        # port 0 doesn't work in Docker because the random port isn't exposed.
        self._pasv_port_min = int(self.config.get("pasv_port_min", 40000))
        self._pasv_port_max = int(self.config.get("pasv_port_max", 40049))

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def run(self) -> None:
        # Prepare a TLS context for AUTH TLS (explicit FTPS) upgrades.
        try:
            cert_path, key_path = ensure_self_signed_cert()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert_path, key_path)
            self._tls_context = ctx
        except Exception as exc:
            logger.warning("FTP: TLS context unavailable, AUTH TLS will be refused: %s", exc)
            self._tls_context = None

        try:
            self._server_socket = bind_tcp(self.port)
        except OSError as exc:
            logger.error("FTP honeypot could not bind port %d: %s", self.port, exc)
            return
        logger.info("FTP honeypot listening on port %d", self.port)
        self.bound.set()
        accept_loop(self._server_socket, self._stop_event, "ftp",
                    self.connection_throttler, self._handle_client)

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_socket:
            try:
                self._server_socket.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Data channel helpers
    # ------------------------------------------------------------------

    def _open_pasv_socket(self) -> tuple[socket.socket, int] | tuple[None, int]:
        """Open a TCP listener for PASV data connections.

        Only uses ports from the configured fixed range (required for Docker,
        where only mapped ports are reachable).  Returns ``(None, 0)`` if the
        entire range is busy — callers must handle this gracefully.
        """
        for port in range(self._pasv_port_min, self._pasv_port_max + 1):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("0.0.0.0", port))
                s.listen(1)
                s.settimeout(10)
                return s, port
            except OSError:
                s.close()

        logger.warning("FTP PASV port range %d-%d exhausted",
                        self._pasv_port_min, self._pasv_port_max)
        return None, 0

    @staticmethod
    def _accept_data(data_sock: socket.socket,
                     expected_ip: str | None) -> socket.socket:
        """Accept the data connection on a PASV listener.

        The peer must be the control connection's client: anyone else
        (port-stealing) is dropped.  The accepted socket gets a timeout --
        accepted sockets are otherwise blocking, so a silent peer would hang
        the control thread forever.
        """
        deadline = Deadline(DATA_TRANSFER_SECONDS, DATA_TIMEOUT_SECONDS)
        while True:
            data_sock.settimeout(deadline.timeout(10))
            conn, peer = data_sock.accept()
            if expected_ip is None or peer[0] == expected_ip:
                conn.settimeout(DATA_TIMEOUT_SECONDS)
                return conn
            logger.warning("FTP data connection from %s rejected (expected %s)",
                           peer[0], expected_ip)
            conn.close()

    @staticmethod
    def _send_via_data(data_sock: socket.socket, payload: bytes,
                       expected_ip: str | None = None) -> None:
        """Accept one connection on *data_sock*, send *payload*, close."""
        try:
            conn = FTPHoneypot._accept_data(data_sock, expected_ip)
            try:
                FTPHoneypot._send_bounded(conn, payload)
            finally:
                conn.close()
        finally:
            data_sock.close()

    @staticmethod
    def _send_bounded(conn: socket.socket, payload: bytes) -> None:
        """sendall() with an absolute deadline: a peer that never reads
        cannot keep the transfer open forever."""
        deadline = Deadline(DATA_TRANSFER_SECONDS, DATA_TIMEOUT_SECONDS)
        view = memoryview(payload)
        while view:
            deadline.apply(conn)
            sent = conn.send(view[:65536])
            view = view[sent:]

    @staticmethod
    def _recv_bounded(conn: socket.socket, max_bytes: int = MAX_UPLOAD_BYTES) -> bytes:
        """Receive up to *max_bytes* within the transfer deadline."""
        deadline = Deadline(DATA_TRANSFER_SECONDS, DATA_TIMEOUT_SECONDS)
        buf = bytearray()
        try:
            while len(buf) < max_bytes:
                deadline.apply(conn)
                chunk = conn.recv(min(65536, max_bytes - len(buf)))
                if not chunk:
                    break
                buf += chunk
        except TimeoutError:
            # Keep what arrived: a stalled upload is still a capture.
            if not buf:
                raise
        return bytes(buf)

    @staticmethod
    def _recv_via_data(data_sock: socket.socket, max_bytes: int = MAX_UPLOAD_BYTES,
                       expected_ip: str | None = None) -> bytes:
        """Accept one connection on *data_sock*, recv up to *max_bytes*, close."""
        try:
            conn = FTPHoneypot._accept_data(data_sock, expected_ip)
            try:
                return FTPHoneypot._recv_bounded(conn, max_bytes)
            finally:
                conn.close()
        finally:
            data_sock.close()

    @staticmethod
    def _connect_active(host: str, port: int) -> socket.socket | None:
        """Connect to the client's PORT address for active-mode transfers.

        Only ever called with an address validated by ``_check_port_target``.
        """
        try:
            s = socket.create_connection((host, port), timeout=5)
            s.settimeout(DATA_TIMEOUT_SECONDS)
            return s
        except (OSError, OverflowError, ValueError):
            return None

    @staticmethod
    def _check_port_target(host: str, port: int, client_ip: str) -> str | None:
        """Why a PORT target is refused, or None if it is acceptable.

        Active mode may only connect back to the client itself on an
        unprivileged port; anything else is an FTP bounce attempt (a port
        scan or SSRF launched from the honeypot).
        """
        if host != client_ip:
            return "foreign_host"
        if not MIN_ACTIVE_PORT <= port <= 65535:
            return "privileged_port"
        return None

    # ------------------------------------------------------------------
    # Connection handler
    # ------------------------------------------------------------------

    def _handle_client(self, client_sock: socket.socket, addr: tuple) -> None:
        from models import db as _db
        session_id = None
        username = ""
        cwd = "/"
        # Pending PASV listener (socket, port) or None
        pasv_sock: socket.socket | None = None
        # Pending PORT target (host, port) or None
        active_addr: tuple[str, int] | None = None
        app_ctx = self.app.app_context() if self.app else None
        if app_ctx:
            app_ctx.push()
        deadline = Deadline()
        try:
            deadline.apply(client_sock)
            client_sock.sendall(f"{self.banner}\r\n".encode())

            # Start session
            if self.session_recorder:
                sess = self.session_recorder.start_session(addr[0], "ftp")
                session_id = sess.id

            authenticated = False
            gate = auth_policy.new_gate("ftp", self.config)
            # Commands are framed by CRLF, not by recv() boundaries: a
            # pipelined "USER a\r\nPASS b\r\n" is two commands.
            reader = LineReader(client_sock, deadline)

            while not self._stop_event.is_set():
                try:
                    raw = reader.readline()
                except (socket.timeout, ConnectionResetError, OSError):
                    break
                if raw is None:
                    break

                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                deadline.apply(client_sock)

                parts = line.split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""

                logger.debug("FTP %s from %s: %s", cmd, addr[0], line)
                cmd_time = datetime.now(timezone.utc)
                reply: str | None = None  # control-channel reply text

                # --- FTP command handling --------------------------------

                if not authenticated and cmd not in _PRE_LOGIN_COMMANDS:
                    reply = "530 Please login with USER and PASS."
                    client_sock.sendall(b"530 Please login with USER and PASS.\r\n")

                elif cmd == "USER":
                    username = arg
                    reply = "331 Password required"
                    client_sock.sendall(b"331 Password required\r\n")

                elif cmd == "PASS":
                    password = arg
                    accepted = gate.attempt(username, password)
                    if accepted:
                        authenticated = True
                        reply = "230 Login successful"
                    else:
                        self._stop_event.wait(LOGIN_FAILURE_DELAY)
                        reply = "530 Login incorrect."
                    client_sock.sendall(f"{reply}\r\n".encode())
                    logger.info("FTP login  user=%s  pass=%s  from=%s  accepted=%s",
                                username, password, addr[0], accepted)

                    if self.event_processor:
                        safe_process_event(self.event_processor, {
                            "event_type": "authentication",
                            "protocol": "ftp",
                            "source_ip": addr[0],
                            "source_port": addr[1],
                            "destination_port": self.port,
                            "severity": classify_auth_severity(username, password),
                            "session_id": session_id,
                            "details": {"username": username, "password": password,
                                        "accepted": accepted, "attempt": gate.attempts},
                        })
                    if gate.exhausted:
                        if self.session_recorder and session_id:
                            self.session_recorder.record_command(
                                session_id, line, cmd_time, output=reply,
                            )
                        break

                elif cmd == "SYST":
                    reply = self.syst
                    client_sock.sendall(f"{self.syst}\r\n".encode())

                elif cmd == "FEAT":
                    feat_lines = ["211-Features:"]
                    if self._tls_context:
                        feat_lines.append(" AUTH TLS")
                        feat_lines.append(" PBSZ")
                        feat_lines.append(" PROT")
                    feat_lines.extend([
                        " EPSV",
                        " MDTM",
                        " PASV",
                        " REST STREAM",
                        " SIZE",
                        " TVFS",
                        " UTF8",
                    ])
                    feat_lines.append("211 End")
                    reply = "\n".join(feat_lines)
                    client_sock.sendall(("\r\n".join(feat_lines) + "\r\n").encode())

                elif cmd == "OPTS":
                    reply = f"200 {arg} OK"
                    client_sock.sendall(f"200 {arg} OK\r\n".encode())

                elif cmd == "AUTH":
                    auth_type = arg.upper()
                    if auth_type in ("TLS", "SSL") and self._tls_context:
                        reply = f"234 Using authentication type {auth_type}"
                        client_sock.sendall(f"234 Using authentication type {auth_type}\r\n".encode())
                        try:
                            client_sock = self._tls_context.wrap_socket(
                                client_sock, server_side=True,
                            )
                            # Plaintext pipelined after AUTH must not be
                            # read as if it arrived over TLS.
                            reader = LineReader(client_sock, deadline)
                            logger.debug("FTP control connection upgraded to TLS for %s", addr[0])
                        except (ssl.SSLError, OSError) as exc:
                            logger.debug("FTP TLS handshake failed for %s: %s", addr[0], exc)
                            break
                    else:
                        reply = f"504 AUTH {auth_type} not supported"
                        client_sock.sendall(f"504 AUTH {auth_type} not supported\r\n".encode())

                elif cmd == "PBSZ":
                    reply = "200 PBSZ=0"
                    client_sock.sendall(b"200 PBSZ=0\r\n")

                elif cmd == "PROT":
                    prot_level = arg.upper()
                    if prot_level in ("P", "C"):
                        reply = f"200 Protection level set to {prot_level}"
                        client_sock.sendall(f"200 Protection level set to {prot_level}\r\n".encode())
                    else:
                        reply = f"504 Protection level {prot_level} not supported"
                        client_sock.sendall(f"504 Protection level {prot_level} not supported\r\n".encode())

                elif cmd == "PWD":
                    reply = f'257 "{cwd}" is current directory'
                    client_sock.sendall(f'257 "{cwd}" is current directory\r\n'.encode())

                elif cmd == "CWD":
                    target = _resolve_path(cwd, arg)
                    node = _get_node(target)
                    if node and node.get("type") == "dir":
                        cwd = target
                        reply = f"250 Directory changed to {cwd}"
                        client_sock.sendall(f"250 Directory changed to {cwd}\r\n".encode())
                    else:
                        reply = "550 No such directory"
                        client_sock.sendall(b"550 No such directory\r\n")

                elif cmd == "CDUP":
                    cwd = posixpath.dirname(cwd) or "/"
                    reply = f'250 Directory changed to {cwd}'
                    client_sock.sendall(f"250 Directory changed to {cwd}\r\n".encode())

                elif cmd == "TYPE":
                    reply = "200 Type set"
                    client_sock.sendall(b"200 Type set\r\n")

                elif cmd == "SIZE":
                    target = _resolve_path(cwd, arg)
                    node = _get_node(target)
                    if node and node.get("type") == "file":
                        sz = node.get("size", 0)
                        reply = f"213 {sz}"
                        client_sock.sendall(f"213 {sz}\r\n".encode())
                    else:
                        reply = "550 File not found"
                        client_sock.sendall(b"550 File not found\r\n")

                elif cmd == "MDTM":
                    target = _resolve_path(cwd, arg)
                    node = _get_node(target)
                    if node and node.get("type") == "file":
                        reply = "213 20260528103000"
                        client_sock.sendall(b"213 20260528103000\r\n")
                    else:
                        reply = "550 File not found"
                        client_sock.sendall(b"550 File not found\r\n")

                elif cmd == "REST":
                    reply = "350 Restart position accepted"
                    client_sock.sendall(b"350 Restart position accepted\r\n")

                elif cmd == "PASV":
                    # Close any previous PASV socket
                    if pasv_sock:
                        try:
                            pasv_sock.close()
                        except OSError:
                            pass
                    active_addr = None
                    pasv_sock, pasv_port = self._open_pasv_socket()
                    if pasv_sock is None:
                        reply = "425 No data ports available"
                        client_sock.sendall(b"425 No data ports available\r\n")
                    else:
                        # Use configured address (for Docker) or the socket's
                        # local address (for bare-metal / dev).
                        pasv_ip = local_address(client_sock, self._pasv_address)
                        ip_parts = pasv_ip.replace(".", ",")
                        p1, p2 = pasv_port >> 8, pasv_port & 0xFF
                        reply = f"227 Entering Passive Mode ({ip_parts},{p1},{p2})"
                        client_sock.sendall(
                            f"227 Entering Passive Mode ({ip_parts},{p1},{p2})\r\n".encode()
                        )

                elif cmd == "PORT":
                    # Parse PORT h1,h2,h3,h4,p1,p2
                    if pasv_sock:
                        try:
                            pasv_sock.close()
                        except OSError:
                            pass
                        pasv_sock = None
                    active_addr = None
                    target = parse_port_arg(arg)
                    refusal = (self._check_port_target(target[0], target[1], addr[0])
                               if target else None)
                    if target is None:
                        reply = "501 Syntax error in PORT"
                        client_sock.sendall(b"501 Syntax error in PORT\r\n")
                    elif refusal:
                        # vsftpd's reply to a bounce attempt.
                        reply = "500 Illegal PORT command."
                        client_sock.sendall(b"500 Illegal PORT command.\r\n")
                        logger.warning("FTP bounce attempt from %s: PORT %s:%d (%s)",
                                       addr[0], target[0], target[1], refusal)
                        safe_process_event(self.event_processor, {
                            "event_type": "ftp_bounce_attempt",
                            "protocol": "ftp",
                            "source_ip": addr[0],
                            "source_port": addr[1],
                            "destination_port": self.port,
                            "severity": "high",
                            "session_id": session_id,
                            "details": {
                                "command": line[:256],
                                "target_host": target[0],
                                "target_port": target[1],
                                "reason": refusal,
                            },
                        })
                    else:
                        active_addr = target
                        reply = "200 PORT command successful. Consider using PASV."
                        client_sock.sendall(
                            b"200 PORT command successful. Consider using PASV.\r\n")

                elif cmd == "EPSV":
                    if pasv_sock:
                        try:
                            pasv_sock.close()
                        except OSError:
                            pass
                    active_addr = None
                    pasv_sock, pasv_port = self._open_pasv_socket()
                    if pasv_sock is None:
                        reply = "425 No data ports available"
                        client_sock.sendall(b"425 No data ports available\r\n")
                    else:
                        reply = f"229 Entering Extended Passive Mode (|||{pasv_port}|)"
                        client_sock.sendall(
                            f"229 Entering Extended Passive Mode (|||{pasv_port}|)\r\n".encode()
                        )

                elif cmd == "LIST" or cmd == "NLST":
                    # Determine which path to list
                    list_path = _resolve_path(cwd, arg) if arg else cwd
                    if cmd == "LIST":
                        listing = _format_listing(list_path).encode()
                    else:
                        listing = _format_nlst(list_path).encode()
                    sent = False

                    if pasv_sock:
                        client_sock.sendall(b"150 Opening data connection\r\n")
                        try:
                            self._send_via_data(pasv_sock, listing, expected_ip=addr[0])
                            sent = True
                        except OSError:
                            pass
                        pasv_sock = None
                    elif active_addr:
                        client_sock.sendall(b"150 Opening data connection\r\n")
                        conn = self._connect_active(*active_addr)
                        if conn:
                            try:
                                self._send_bounded(conn, listing)
                                sent = True
                            except OSError:
                                pass
                            finally:
                                conn.close()
                        active_addr = None

                    if sent:
                        reply = "150 Opening data connection\n226 Transfer complete"
                        client_sock.sendall(b"226 Transfer complete\r\n")
                    else:
                        reply = "425 Can't open data connection"
                        client_sock.sendall(b"425 Can't open data connection\r\n")

                    if self.event_processor:
                        safe_process_event(self.event_processor, {
                            "event_type": "directory_listing",
                            "protocol": "ftp",
                            "source_ip": addr[0],
                            "source_port": addr[1],
                            "destination_port": self.port,
                            "severity": "low",
                            "session_id": session_id,
                            "details": {"command": line, "path": list_path},
                        })

                elif cmd == "RETR":
                    target = _resolve_path(cwd, arg)
                    node = _get_node(target)
                    if node and node.get("type") == "file":
                        content = _fake_file_content(
                            posixpath.basename(target),
                            node.get("size", 0),
                        )
                        sent = False
                        if pasv_sock:
                            client_sock.sendall(b"150 Opening data connection\r\n")
                            try:
                                self._send_via_data(pasv_sock, content, expected_ip=addr[0])
                                sent = True
                            except OSError:
                                pass
                            pasv_sock = None
                        elif active_addr:
                            client_sock.sendall(b"150 Opening data connection\r\n")
                            conn = self._connect_active(*active_addr)
                            if conn:
                                try:
                                    self._send_bounded(conn, content)
                                    sent = True
                                except OSError:
                                    pass
                                finally:
                                    conn.close()
                            active_addr = None

                        if sent:
                            reply = "150 Opening data connection\n226 Transfer complete"
                            client_sock.sendall(b"226 Transfer complete\r\n")
                        else:
                            reply = "425 Can't open data connection"
                            client_sock.sendall(b"425 Can't open data connection\r\n")

                        severity = "medium"
                    else:
                        reply = "550 File not found"
                        client_sock.sendall(b"550 File not found\r\n")
                        severity = "medium"

                    if self.event_processor:
                        safe_process_event(self.event_processor, {
                            "event_type": "file_operation",
                            "protocol": "ftp",
                            "source_ip": addr[0],
                            "source_port": addr[1],
                            "destination_port": self.port,
                            "severity": severity,
                            "session_id": session_id,
                            "details": {"command": "RETR", "argument": arg},
                        })

                    if self.session_recorder and session_id:
                        self.session_recorder.record_file_transfer(
                            session_id, arg, "download"
                        )

                elif cmd == "STOR":
                    # Accept upload — this is the highest-value capture
                    uploaded = b""
                    sent = False
                    if pasv_sock:
                        client_sock.sendall(b"150 Opening data connection\r\n")
                        try:
                            uploaded = self._recv_via_data(pasv_sock, expected_ip=addr[0])
                            sent = True
                        except OSError:
                            pass
                        pasv_sock = None
                    elif active_addr:
                        client_sock.sendall(b"150 Opening data connection\r\n")
                        conn = self._connect_active(*active_addr)
                        if conn:
                            try:
                                uploaded = self._recv_bounded(conn)
                                sent = True
                            except OSError:
                                pass
                            finally:
                                conn.close()
                        active_addr = None

                    if sent:
                        client_sock.sendall(b"226 Transfer complete\r\n")
                        logger.info(
                            "FTP STOR captured %d bytes from %s: %s",
                            len(uploaded), addr[0], arg,
                        )
                        # Build a readable preview for session replay
                        text_preview = ""
                        if uploaded:
                            try:
                                text_preview = uploaded[:512].decode("utf-8", errors="replace")
                            except Exception:
                                text_preview = uploaded[:256].hex()
                        reply = (
                            f"226 Transfer complete\n"
                            f"[Captured {len(uploaded)} bytes]\n"
                            f"{text_preview}"
                        )
                    else:
                        reply = "425 Can't open data connection"
                        client_sock.sendall(b"425 Can't open data connection\r\n")

                    upload_preview = uploaded[:4096].hex() if uploaded else ""
                    if self.event_processor:
                        safe_process_event(self.event_processor, {
                            "event_type": "file_operation",
                            "protocol": "ftp",
                            "source_ip": addr[0],
                            "source_port": addr[1],
                            "destination_port": self.port,
                            "severity": "critical",
                            "session_id": session_id,
                            "details": {
                                "command": "STOR",
                                "argument": arg,
                                "upload_size": len(uploaded),
                                "upload_preview": upload_preview,
                            },
                        })

                    if self.session_recorder and session_id:
                        self.session_recorder.record_file_transfer(
                            session_id, arg, "upload"
                        )

                elif cmd in ("DELE", "MKD", "RMD"):
                    reply = "550 Permission denied"
                    client_sock.sendall(b"550 Permission denied\r\n")
                    severity = "high" if cmd == "DELE" else "medium"

                    if self.event_processor:
                        safe_process_event(self.event_processor, {
                            "event_type": "file_operation",
                            "protocol": "ftp",
                            "source_ip": addr[0],
                            "source_port": addr[1],
                            "destination_port": self.port,
                            "severity": severity,
                            "session_id": session_id,
                            "details": {"command": cmd, "argument": arg},
                        })

                    if self.session_recorder and session_id:
                        direction = "download" if cmd == "RETR" else "upload"
                        self.session_recorder.record_file_transfer(
                            session_id, arg, direction
                        )

                elif cmd == "QUIT":
                    client_sock.sendall(b"221 Goodbye\r\n")
                    # Record before breaking
                    if self.session_recorder and session_id:
                        self.session_recorder.record_command(
                            session_id, line, cmd_time, output="221 Goodbye",
                        )
                    break

                elif cmd == "NOOP":
                    reply = "200 OK"
                    client_sock.sendall(b"200 OK\r\n")

                else:
                    reply = f"502 Command not implemented: {cmd}"
                    client_sock.sendall(f"502 Command not implemented: {cmd}\r\n".encode())

                # Record command with server reply
                if self.session_recorder and session_id:
                    self.session_recorder.record_command(
                        session_id, line, cmd_time, output=reply,
                    )

        except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
            logger.debug("FTP connection lost for %s (scanner/probe)", addr[0])
        except Exception:
            logger.exception("FTP handler error for %s", addr)
        finally:
            if self.connection_throttler:
                self.connection_throttler.track_disconnect(addr[0])
            if pasv_sock:
                try:
                    pasv_sock.close()
                except OSError:
                    pass
            if session_id and self.session_recorder:
                self.session_recorder.end_session(session_id)
            try:
                client_sock.close()
            except OSError:
                pass
            if app_ctx:
                _db.session.remove()
                app_ctx.pop()
