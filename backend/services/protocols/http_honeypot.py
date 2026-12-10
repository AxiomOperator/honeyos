"""
HTTPHoneypot -- serves fake web pages and captures all requests.

Hardening against hostile clients:

* ``ThreadingHTTPServer``: one idle or slow client can no longer stall the
  listener for everyone else;
* every connection takes a throttler slot, has a per-read timeout and an
  absolute deadline (enforced by the shared socket watchdog);
* request bodies are capped (``Content-Length`` is validated, never trusted
  as an allocation size);
* TLS (HTTPS subclass) is negotiated per connection in the handler thread,
  with a timeout, instead of inside ``accept()`` on the listener thread.
"""

import html
import logging
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from config import Config
from services import deception
from services import persona as personas
from services.protocols._common import safe_process_event, watchdog

logger = logging.getLogger(__name__)

# Largest request body read and recorded.
MAX_BODY_BYTES = 64 * 1024
# Per-read idle timeout for a connection.
READ_TIMEOUT_SECONDS = 15
# Absolute lifetime of one connection (keep-alive included).
CONNECTION_MAX_SECONDS = 60
# Requests served on one keep-alive connection before closing it.
MAX_REQUESTS_PER_CONNECTION = 100
# Time allowed for a TLS handshake.
TLS_HANDSHAKE_TIMEOUT = 10

SERVER_VERSION = "Apache/2.4.52"
SYS_VERSION = "(Ubuntu)"

LOGIN_PATHS = ("/login", "/admin", "/wp-login.php", "/administrator")


# Default pages served by the honeypot
_LOGIN_PAGE = """<!DOCTYPE html>
<html>
<head><title>Login</title>
<style>
  body { font-family: Arial, sans-serif; background: #f4f4f4; display: flex;
         justify-content: center; align-items: center; height: 100vh; margin: 0; }
  .login-box { background: white; padding: 40px; border-radius: 8px;
               box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 320px; }
  h2 { text-align: center; color: #333; }
  input { width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box;
          border: 1px solid #ddd; border-radius: 4px; }
  button { width: 100%; padding: 10px; background: #007bff; color: white;
           border: none; border-radius: 4px; cursor: pointer; }
</style>
</head>
<body>
<div class="login-box">
  <h2>System Login</h2>
  <form method="POST" action="/login">
    <input type="text" name="username" placeholder="Username" required>
    <input type="password" name="password" placeholder="Password" required>
    <button type="submit">Sign In</button>
  </form>
</div>
</body>
</html>
"""

_LOGIN_RESPONSE = """<!DOCTYPE html>
<html><head><title>Login</title></head>
<body><h2>Invalid credentials. Please try again.</h2>
<a href="/login">Back to login</a>
</body></html>
"""

# Apache's stock error page (mod_core / ap_send_error_response).
_APACHE_ERROR = """<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>{code} {title}</title>
</head><body>
<h1>{title}</h1>
<p>{message}</p>
<hr>
<address>{server} Server at {host} Port {port}</address>
</body></html>
"""

_ERROR_TEXT = {
    400: ("Bad Request",
          "Your browser sent a request that this server could not understand.<br />\n"),
    403: ("Forbidden",
          "You don't have permission to access this resource."),
    404: ("Not Found",
          "The requested URL was not found on this server."),
    405: ("Method Not Allowed",
          "The requested method is not allowed for this URL."),
    408: ("Request Timeout",
          "Server timeout waiting for the HTTP request from the client."),
    411: ("Length Required",
          "A request of the requested method requires a valid Content-length."),
    413: ("Request Entity Too Large",
          "The requested resource does not allow request data with the "
          "requested method or the amount of data provided in the request "
          "exceeds the capacity limit."),
    414: ("Request-URI Too Long",
          "The requested URL's length exceeds the capacity limit for this server."),
    429: ("Too Many Requests",
          "The user has sent too many requests in a given amount of time."),
    431: ("Request Header Fields Too Large",
          "Your browser sent a request that this server could not understand."),
    501: ("Not Implemented",
          "The requested method is not supported for current URL."),
    505: ("HTTP Version Not Supported",
          "The server encountered an internal error or misconfiguration and "
          "was unable to complete your request."),
}


def apache_error_page(code: int, host: str, port: int) -> str:
    """Render the Apache error page for *code*."""
    title, message = _ERROR_TEXT.get(
        code, ("Error", "The server encountered an internal error."))
    return _APACHE_ERROR.format(
        code=code, title=title, message=message,
        server=f"{SERVER_VERSION} {SYS_VERSION}",
        host=html.escape(host), port=port,
    )


_NGINX_ERROR = """<html>
<head><title>{code} {title}</title></head>
<body>
<center><h1>{code} {title}</h1></center>
<hr><center>{server}</center>
</body>
</html>
"""

_IIS_ERROR = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"/>
<title>{code} - {title}</title>
</head>
<body>
<div id="header"><h1>Server Error</h1></div>
<div id="content">
 <div class="content-container"><fieldset>
  <h2>{code} - {title}</h2>
  <h3>{message}</h3>
 </fieldset></div>
</div>
</body>
</html>
"""


def error_page(code: int, host: str, port: int, server: str,
               style: str = "apache") -> str:
    """Render the error page for *code* the way *style*'s server would."""
    title, message = _ERROR_TEXT.get(
        code, ("Error", "The server encountered an internal error."))
    if style == "nginx":
        # nginx prints only the product token, not the full version.
        return _NGINX_ERROR.format(code=code, title=title,
                                   server=html.escape(server.split("/", 1)[0]))
    if style == "iis":
        return _IIS_ERROR.format(code=code, title=title, message=message)
    return _APACHE_ERROR.format(code=code, title=title, message=message,
                                server=html.escape(server),
                                host=html.escape(host), port=port)


# Back-compat: the plain 404 page (host/port filled in per request now).
_NOT_FOUND = apache_error_page(404, "localhost", 80)


class _HoneypotHTTPServer(ThreadingHTTPServer):
    """Threaded server that admits each connection through the throttler,
    bounds its lifetime, and (optionally) negotiates TLS per connection."""

    daemon_threads = True
    request_queue_size = 128
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, honeypot,
                 ssl_context: ssl.SSLContext | None = None):
        self.honeypot = honeypot
        self.ssl_context = ssl_context
        super().__init__(server_address, handler_cls)

    # Runs on the listener thread: must never block or raise.
    def process_request(self, request, client_address):
        throttler = self.honeypot.connection_throttler
        ip = client_address[0]
        try:
            from services.protocols import scan_detector
            scan_detector.observe(ip, self.honeypot.port, self.honeypot.PROTOCOL)
        except Exception:
            logger.debug("scan detection skipped for %s", ip, exc_info=True)
        if throttler is not None and not throttler.track_connect(ip, self.honeypot.PROTOCOL):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            logger.exception("Could not start %s handler for %s",
                             self.honeypot.PROTOCOL, ip)
            self.shutdown_request(request)
            if throttler is not None:
                throttler.track_disconnect(ip)

    # Runs on the per-connection thread.
    def process_request_thread(self, request, client_address):
        throttler = self.honeypot.connection_throttler
        token = watchdog.register(request, CONNECTION_MAX_SECONDS)
        try:
            if self.ssl_context is not None:
                request.settimeout(TLS_HANDSHAKE_TIMEOUT)
                request = self.ssl_context.wrap_socket(request, server_side=True)
                watchdog.cancel(token)
                token = watchdog.register(request, CONNECTION_MAX_SECONDS)
            self.finish_request(request, client_address)
        except (ssl.SSLError, OSError, ConnectionError):
            logger.debug("%s connection from %s ended early",
                         self.honeypot.PROTOCOL, client_address[0])
        except Exception:
            logger.exception("%s handler error for %s",
                             self.honeypot.PROTOCOL, client_address[0])
        finally:
            watchdog.cancel(token)
            self.shutdown_request(request)
            if throttler is not None:
                throttler.track_disconnect(client_address[0])

    def handle_error(self, request, client_address):  # pragma: no cover
        logger.debug("%s error for %s", self.honeypot.PROTOCOL, client_address,
                     exc_info=True)


def _make_handler(honeypot):
    """Build the request handler class bound to *honeypot*."""

    class Handler(BaseHTTPRequestHandler):
        server_version = SERVER_VERSION
        sys_version = SYS_VERSION
        protocol_version = "HTTP/1.1"

        def version_string(self):
            """The persona's Server header."""
            return honeypot.server_header
        timeout = READ_TIMEOUT_SECONDS

        def log_message(self, format, *args):
            logger.debug("%s %s", honeypot.PROTOCOL.upper(), format % args)

        # -- connection loop with a request cap ---------------------------
        def handle(self):
            self.close_connection = True
            self.handle_one_request()
            served = 1
            while not self.close_connection and served < MAX_REQUESTS_PER_CONNECTION:
                self.handle_one_request()
                served += 1

        # -- helpers --------------------------------------------------------
        def _host(self) -> str:
            host = (self.headers.get("Host", "") if getattr(self, "headers", None) else "")
            host = host.rsplit(":", 1)[0] if host and not host.endswith("]") else host
            if not host:
                try:
                    host = self.connection.getsockname()[0]
                except OSError:
                    host = "localhost"
            return host[:255]

        def _send(self, code, content, content_type="text/html; charset=iso-8859-1",
                  head_only=False, extra_headers=None):
            if isinstance(content, str):
                content = content.encode("utf-8", errors="replace")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            for name, value in (extra_headers or {}).items():
                self.send_header(name, value)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if not head_only and self.command != "HEAD":
                self.wfile.write(content)

        def _error(self, code, head_only=False):
            self._send(code, error_page(code, self._host(), honeypot.external_port,
                                        honeypot.server_header, honeypot.error_style),
                       head_only=head_only)

        def send_error(self, code, message=None, explain=None):
            """Apache-style error pages instead of Python's default text."""
            if code >= 400 and code not in (408,):
                self.close_connection = True
            try:
                if code == 501 and getattr(self, "headers", None) is not None:
                    # Unknown method: still worth recording.
                    honeypot._log_request(self, body=None)
                self._error(code)
            except Exception:
                logger.debug("send_error failed", exc_info=True)

        def _check_throttle(self):
            if honeypot.connection_throttler and honeypot.connection_throttler.is_blocked(
                self.client_address[0], honeypot.PROTOCOL
            ):
                self.close_connection = True
                self._error(429)
                return True
            return False

        def _read_body(self) -> bytes | None:
            """Read the request body, or reply with an error and return None.

            Content-Length is validated and capped: it is never used as an
            allocation size, and a negative value can't turn into read(-1).
            """
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                self.close_connection = True
                self._error(411)
                return None
            raw = self.headers.get("Content-Length")
            if raw is None:
                return b""
            try:
                length = int(raw.strip())
            except ValueError:
                length = -1
            if length < 0:
                self.close_connection = True
                self._error(400)
                return None
            if length > MAX_BODY_BYTES:
                body = self.rfile.read(MAX_BODY_BYTES)
                honeypot._log_request(self, body=body, truncated_from=length)
                self.close_connection = True
                self._error(413)
                return None
            return self.rfile.read(length) if length else b""

        # -- methods --------------------------------------------------------
        def _serve_get(self, head_only=False):
            if self._check_throttle():
                return
            honeypot._log_request(self, body=None)

            path = self.path.split("?", 1)[0]
            bait = honeypot._bait.get(self.path) or honeypot._bait.get(path)
            if bait is not None:
                self._send(200, bait[0], content_type=bait[1], head_only=head_only)
            elif path in LOGIN_PATHS:
                self._send(200, honeypot.login_page,
                           content_type="text/html; charset=UTF-8", head_only=head_only)
            else:
                self._error(404, head_only=head_only)

        def do_GET(self):
            self._serve_get()

        def do_HEAD(self):
            self._serve_get(head_only=True)

        def do_POST(self):
            if self._check_throttle():
                return
            body = self._read_body()
            if body is None:
                return
            honeypot._log_request(self, body=body)
            if self.path.split("?", 1)[0] in LOGIN_PATHS:
                self._send(200, _LOGIN_RESPONSE, content_type="text/html; charset=UTF-8")
            else:
                self._error(404)

        def do_PUT(self):
            if self._check_throttle():
                return
            body = self._read_body()
            if body is None:
                return
            honeypot._log_request(self, body=body)
            self._error(403)

        def do_DELETE(self):
            if self._check_throttle():
                return
            honeypot._log_request(self, body=None)
            self._error(403)

        def do_OPTIONS(self):
            if self._check_throttle():
                return
            honeypot._log_request(self, body=None)
            self._send(200, b"", content_type="text/html",
                       extra_headers={"Allow": "GET,POST,OPTIONS,HEAD"})

        def do_TRACE(self):
            # Apache default: TraceEnable off.
            honeypot._log_request(self, body=None)
            self._error(405)

    return Handler


class HTTPHoneypot:
    """
    HTTP honeypot built on the stdlib http.server module.
    """

    PROTOCOL = "http"

    def __init__(self, port, config=None, event_processor=None,
                 session_recorder=None, app=None, connection_throttler=None):
        self.port = port
        self.config = config or {}
        self.event_processor = event_processor
        self.session_recorder = session_recorder
        self.app = app
        self.connection_throttler = connection_throttler
        self._server: _HoneypotHTTPServer | None = None
        self._stop_event = threading.Event()
        self._bait: dict = {}
        self.external_port = Config.EXTERNAL_PORT.get(self.PROTOCOL, port)
        self.bound = threading.Event()
        # Server header, error-page style and login page of the persona.
        self.persona = personas.for_protocol(self.PROTOCOL, self.config)
        self.server_header = self.persona.get("server") or f"{SERVER_VERSION} {SYS_VERSION}"
        self.error_style = self.persona.get("error_style") or "apache"
        self.login_page = self.persona.get("login_page") or _LOGIN_PAGE

    def _ssl_context(self) -> ssl.SSLContext | None:
        return None

    def run(self) -> None:
        self._bait = deception.build_site_for(self.app)
        try:
            ctx = self._ssl_context()
            self._server = _HoneypotHTTPServer(
                ("0.0.0.0", self.port), _make_handler(self), self, ssl_context=ctx,
            )
        except (OSError, ssl.SSLError) as exc:
            logger.error("%s honeypot could not bind port %d: %s",
                         self.PROTOCOL.upper(), self.port, exc)
            return
        self.bound.set()
        logger.info("%s honeypot listening on port %d",
                    self.PROTOCOL.upper(), self.port)
        try:
            self._server.serve_forever(poll_interval=0.5)
        except Exception:
            if not self._stop_event.is_set():
                logger.exception("%s listener crashed", self.PROTOCOL.upper())
        finally:
            try:
                self._server.server_close()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop_event.set()
        server = self._server
        if server:
            threading.Thread(target=server.shutdown, daemon=True).start()

    # ------------------------------------------------------------------
    # Event logging
    # ------------------------------------------------------------------

    def _log_request(self, handler: BaseHTTPRequestHandler, body: bytes | None,
                     truncated_from: int | None = None) -> None:
        client_ip = handler.client_address[0]
        client_port = handler.client_address[1]
        user_agent = handler.headers.get("User-Agent", "")
        path = handler.path
        method = handler.command

        details: dict = {
            "method": method,
            "path": path,
            "headers": dict(handler.headers),
        }
        if truncated_from is not None:
            details["body_truncated"] = True
            details["declared_length"] = truncated_from

        severity = "low"

        if body:
            body_str = body.decode("utf-8", errors="replace")
            details["body"] = body_str[:4096]
            # Credential capture
            if "password" in body_str.lower() or "passwd" in body_str.lower():
                severity = "high"
                details["credential_attempt"] = True

        if path in deception.SENSITIVE_PATHS or path.split("?", 1)[0] in deception.SENSITIVE_PATHS:
            severity = "high"
            details["bait_accessed"] = True

        if self.event_processor and self.app:
            with self.app.app_context():
                safe_process_event(self.event_processor, {
                    "event_type": "http_request",
                    "protocol": self.PROTOCOL,
                    "source_ip": client_ip,
                    "source_port": client_port,
                    "destination_port": self.port,
                    "severity": severity,
                    "user_agent": user_agent,
                    "details": details,
                    "raw_payload": body.decode("utf-8", errors="replace")[:8192] if body else None,
                })
