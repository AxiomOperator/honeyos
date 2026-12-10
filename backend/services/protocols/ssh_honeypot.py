"""
SSHHoneypot -- Paramiko-based SSH honeypot that records credentials,
commands, and keystrokes.
"""

import logging
import os
import socket
import threading
from datetime import datetime, timezone

import paramiko

from services import persona as personas
from services.protocols import auth_policy
from services.protocols._common import (
    MAX_LINE_BYTES,
    Deadline,
    accept_loop,
    bind_tcp,
    safe_process_event,
    watchdog,
)
from utils.helpers import classify_auth_severity

logger = logging.getLogger(__name__)


class _ParamikoNoiseFilter(logging.Filter):
    """Turn paramiko's per-connection handshake failures into one line.

    When a client fails the SSH handshake (a port scanner that sends no
    banner, a TLS probe, garbage) paramiko's transport thread logs
    ``Exception (server): ...`` at ERROR followed by the traceback, one
    ERROR record per line.  That is routine for a honeypot: the first line
    is logged at INFO and the traceback that follows it in the same thread
    is dropped.  Other paramiko errors are left alone.
    """

    def __init__(self) -> None:
        super().__init__()
        self._local = threading.local()

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno < logging.ERROR:
            return True
        message = record.getMessage()
        if message.startswith("Exception (server):"):
            self._local.in_traceback = True
            record.levelno, record.levelname = logging.INFO, "INFO"
            record.msg, record.args = "SSH handshake failed: %s", (
                message.split(":", 1)[1].strip(),)
            return True
        # Every later ERROR line from this transport thread is the traceback.
        return not getattr(self._local, "in_traceback", False)


_PARAMIKO_FILTER = _ParamikoNoiseFilter()


def install_paramiko_log_filter() -> None:
    """Attach the noise filter to paramiko's transport logger (idempotent)."""
    log = logging.getLogger("paramiko.transport")
    if _PARAMIKO_FILTER not in log.filters:
        log.addFilter(_PARAMIKO_FILTER)


install_paramiko_log_filter()

# How long a client may take, after the channel opens, to ask for a shell
# or an exec command.
CHANNEL_REQUEST_TIMEOUT = 10

_HOST_KEY: paramiko.RSAKey | None = None
_HOST_KEY_LOCK = threading.Lock()


def _host_key_path() -> str:
    return os.path.join(os.environ.get("HONEYOS_DATA_DIR", "/data"), "ssh_host_rsa_key")


def get_host_key() -> paramiko.RSAKey:
    """The server's RSA host key, persisted across restarts.

    A key regenerated on every start is a honeypot tell (the fingerprint
    changes each time the container restarts), so it is stored in the data
    directory.  Falls back to an in-memory key if that is not writable.
    """
    global _HOST_KEY
    with _HOST_KEY_LOCK:
        if _HOST_KEY is not None:
            return _HOST_KEY
        path = _host_key_path()
        try:
            _HOST_KEY = paramiko.RSAKey(filename=path)
            return _HOST_KEY
        except (OSError, paramiko.SSHException):
            pass
        key = paramiko.RSAKey.generate(2048)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            key.write_private_key_file(path)
            os.chmod(path, 0o600)
        except OSError as exc:
            logger.warning("SSH host key not persisted (%s); it will change on restart", exc)
        _HOST_KEY = key
        return key


class _ServerInterface(paramiko.ServerInterface):
    """Paramiko ServerInterface that records every login attempt and lets
    the auth policy decide which one succeeds."""

    def __init__(self, event_processor, session_recorder, client_addr, app, port,
                 gate: auth_policy.AuthGate | None = None):
        super().__init__()
        self.gate = gate or auth_policy.AuthGate("always", 1)
        self.event_processor = event_processor
        self.session_recorder = session_recorder
        self.client_addr = client_addr
        self.app = app
        self.port = port
        self.username = ""
        self.password = ""
        # Set when the client asks for a shell or an exec command.
        self.request_event = threading.Event()
        self.exec_command: str | None = None

    # -- auth callbacks ---------------------------------------------------

    def check_auth_password(self, username, password):
        accepted = self.gate.attempt(username, password)
        if accepted:
            self.username = username
            self.password = password
        logger.info("SSH auth  user=%s  pass=%s  from=%s  accepted=%s",
                    username, password, self.client_addr[0], accepted)

        if self.event_processor and self.app:
            with self.app.app_context():
                safe_process_event(self.event_processor, {
                    "event_type": "authentication",
                    "protocol": "ssh",
                    "source_ip": self.client_addr[0],
                    "source_port": self.client_addr[1],
                    "destination_port": self.port,
                    "severity": classify_auth_severity(username, password),
                    "details": {"username": username, "password": password,
                                "accepted": accepted, "attempt": self.gate.attempts},
                })

        return paramiko.AUTH_SUCCESSFUL if accepted else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        self.request_event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        """``ssh host 'cmd'`` -- the most common bot pattern.  Accept it so
        the command is recorded and answered instead of refused."""
        if isinstance(command, bytes):
            command = command.decode("utf-8", errors="replace")
        self.exec_command = command[:MAX_LINE_BYTES]
        self.request_event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        return True

    def get_allowed_auths(self, username):
        return "password"


class SSHHoneypot:
    """
    Listens on a TCP port and presents a fake SSH server.

    Each connection gets its own thread with a minimal interactive shell
    that records every keystroke and command.
    """

    FAKE_BANNER = "Ubuntu 22.04 LTS"
    FAKE_HOSTNAME = "server01"

    # Fake command responses
    COMMAND_RESPONSES = {
        "whoami": "root\n",
        "id": "uid=0(root) gid=0(root) groups=0(root)\n",
        "uname -a": "Linux server01 5.15.0-72-generic #79-Ubuntu SMP x86_64 GNU/Linux\n",
        "hostname": "server01\n",
        "pwd": "/root\n",
        "ls": "Desktop  Documents  Downloads\n",
        "ls -la": (
            "total 32\n"
            "drwx------  5 root root 4096 Jan  3 08:12 .\n"
            "drwxr-xr-x 19 root root 4096 Jan  3 08:12 ..\n"
            "-rw-------  1 root root  220 Jan  3 08:12 .bash_logout\n"
            "-rw-------  1 root root 3526 Jan  3 08:12 .bashrc\n"
            "drwxr-xr-x  2 root root 4096 Jan  3 08:12 Desktop\n"
            "drwxr-xr-x  2 root root 4096 Jan  3 08:12 Documents\n"
            "drwxr-xr-x  2 root root 4096 Jan  3 08:12 Downloads\n"
        ),
        "cat /etc/passwd": (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        ),
        "ifconfig": (
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n"
        ),
        "uptime": " 08:12:01 up 42 days,  3:17,  1 user,  load average: 0.08, 0.03, 0.01\n",
    }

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
        self.bound = threading.Event()
        # Banner, prompt and command output of the configured device persona.
        self.persona = personas.for_protocol("ssh", self.config)

    def responses(self) -> dict[str, str]:
        """Command -> output for this persona (falls back to the defaults)."""
        return self.persona.get("commands") or self.COMMAND_RESPONSES

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def run(self) -> None:
        """Bind and accept connections until stopped."""
        get_host_key()  # generate/load before accepting clients
        try:
            self._server_socket = bind_tcp(self.port)
        except OSError as exc:
            logger.error("SSH honeypot could not bind port %d: %s", self.port, exc)
            return
        logger.info("SSH honeypot listening on port %d", self.port)
        self.bound.set()
        accept_loop(self._server_socket, self._stop_event, "ssh",
                    self.connection_throttler, self._handle_client)

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_socket:
            try:
                self._server_socket.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Connection handler
    # ------------------------------------------------------------------

    def _emit_probe_event(self, addr: tuple, transport, exc: BaseException) -> None:
        """``connection`` event for a client that failed the SSH handshake."""
        client_version = ""
        try:
            client_version = (transport.remote_version or "") if transport else ""
        except Exception:
            pass
        safe_process_event(self.event_processor, {
            "event_type": "connection",
            "protocol": "ssh",
            "source_ip": addr[0],
            "source_port": addr[1],
            "destination_port": self.port,
            "severity": "low",
            "details": {
                "handshake_completed": False,
                "client_version": client_version[:200],
                "error": (str(exc) or type(exc).__name__)[:200],
            },
        })

    def _handle_client(self, client_sock: socket.socket, addr: tuple) -> None:
        from models import db as _db
        transport = None
        session_id = None
        handshake_done = False
        deadline = Deadline()
        # Paramiko reads the socket in its own thread, so the absolute
        # deadline is enforced by shutting the socket down when it passes.
        token = watchdog.register(client_sock, deadline.seconds)
        ctx = self.app.app_context() if self.app else None
        if ctx:
            ctx.push()
        try:
            transport = paramiko.Transport(client_sock)
            transport.local_version = (self.persona.get("version")
                                       or "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
            transport.add_server_key(get_host_key())
            server = _ServerInterface(
                self.event_processor, self.session_recorder, addr, self.app, self.port,
                gate=auth_policy.new_gate("ssh", self.config),
            )
            transport.start_server(server=server)
            handshake_done = True

            channel = transport.accept(timeout=20)
            if channel is None:
                return

            if not server.request_event.wait(CHANNEL_REQUEST_TIMEOUT):
                return

            # Start a session record
            if self.session_recorder:
                sess = self.session_recorder.start_session(addr[0], "ssh")
                session_id = sess.id

            if server.exec_command is not None:
                self._run_exec(channel, server.exec_command, addr, session_id)
                return

            # Send the persona's login message and prompt
            motd = self.persona.get("motd", f"Welcome to {self.FAKE_BANNER}\n")
            if motd:
                channel.send(motd.replace("\n", "\r\n"))
            prompt = self.persona.get("prompt") or f"root@{self.FAKE_HOSTNAME}:~# "
            channel.send(prompt)

            command_buffer = ""
            while transport.is_active() and not channel.closed:
                channel.settimeout(deadline.timeout())
                try:
                    data = channel.recv(1024)
                except socket.timeout:
                    break  # idle timeout or session deadline
                if not data:
                    break

                for byte in data:
                    char = chr(byte)

                    # Record keystroke
                    if self.session_recorder and session_id:
                        self.session_recorder.record_keystroke(
                            session_id, char, datetime.now(timezone.utc)
                        )

                    if char in ("\r", "\n"):
                        channel.send("\r\n")
                        cmd = command_buffer.strip()
                        if cmd:
                            self._execute_fake_command(channel, cmd, addr, session_id)
                        command_buffer = ""
                        if channel.closed:
                            break
                        channel.send(prompt)
                    elif char == "\x7f" or char == "\x08":  # backspace
                        if command_buffer:
                            command_buffer = command_buffer[:-1]
                            channel.send("\x08 \x08")
                    elif char == "\x03":  # Ctrl-C
                        channel.send("^C\r\n")
                        command_buffer = ""
                        channel.send(prompt)
                    elif char == "\x04":  # Ctrl-D / EOF
                        break
                    elif len(command_buffer) < MAX_LINE_BYTES:
                        command_buffer += char
                        channel.send(char)

        except (paramiko.SSHException, EOFError, ConnectionResetError, BrokenPipeError,
                OSError) as exc:
            if handshake_done:
                logger.debug("SSH connection lost for %s", addr[0])
            else:
                # A scanner or probe: it connected but never completed the
                # SSH handshake (often it sends no banner at all).
                logger.info("SSH probe from %s: %s", addr[0], exc or type(exc).__name__)
                self._emit_probe_event(addr, transport, exc)
        except Exception:
            logger.exception("SSH handler error for %s", addr)
        finally:
            watchdog.cancel(token)
            if self.connection_throttler:
                self.connection_throttler.track_disconnect(addr[0])
            if session_id and self.session_recorder:
                try:
                    self.session_recorder.end_session(session_id)
                except Exception:
                    logger.exception("Failed to end SSH session %s", session_id)
            if transport:
                try:
                    transport.close()
                except Exception:
                    pass
            try:
                client_sock.close()
            except OSError:
                pass
            if ctx:
                _db.session.remove()
                ctx.pop()

    def _run_exec(self, channel, command: str, addr: tuple,
                  session_id: str | None) -> None:
        """Answer an exec request (``ssh host 'cmd'``) and close the channel."""
        self._execute_fake_command(channel, command, addr, session_id, pty=False)
        if not channel.closed:
            try:
                channel.send_exit_status(0)
            finally:
                channel.close()

    def _fallback_response(self, command: str) -> str:
        """Output for a command the persona has no canned answer for."""
        parts = command.split()
        base_cmd = parts[0] if parts else command
        unix = bool(self.persona.get("uname", "x"))  # non-Unix personas have no uname
        if unix and base_cmd == "cd":
            return ""
        if unix and base_cmd in ("cat", "less", "more"):
            target = parts[-1] if len(parts) > 1 else ""
            return f"{base_cmd}: {target}: No such file or directory\n"
        template = self.persona.get("unknown_command") or "bash: {cmd}: command not found\n"
        return template.replace("{cmd}", base_cmd if unix else command)

    def _execute_fake_command(self, channel, command: str, addr: tuple,
                              session_id: str | None, pty: bool = True) -> None:
        """Process a command and send a fake response."""
        logger.info("SSH command from %s: %s", addr[0], command)
        cmd_time = datetime.now(timezone.utc)

        # Log as event
        safe_process_event(self.event_processor, {
            "event_type": "command",
            "protocol": "ssh",
            "source_ip": addr[0],
            "source_port": addr[1],
            "destination_port": self.port,
            "severity": "medium",
            "session_id": session_id,
            "details": {"command": command} if pty else {"command": command, "exec": True},
        })

        if command in ("exit", "quit", "logout"):
            channel.send("logout\r\n")
            channel.close()
            return

        response = self.responses().get(command)
        if response is None:
            response = self._fallback_response(command)

        channel.send(response.replace("\n", "\r\n") if pty else response)

        # Record command with server response
        if self.session_recorder and session_id:
            self.session_recorder.record_command(
                session_id, command, cmd_time,
                output=response.rstrip("\n") or None,
            )
