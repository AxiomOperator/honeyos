"""
CanaryWebhookServer -- standalone HTTP listener for canarytokens.org triggers.

Runs on its own port (Config.WEBHOOK_PORT, default 7779), deliberately
separate from the admin API and every honeypot port, so inbound triggers
never interact with admin authentication and never look like honeypot
traffic.  Authentication is the per-install random path secret
(/canarytokens/<secret>); a miss returns 404.
"""

import hmac
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logger = logging.getLogger(__name__)

# canarytokens.org posts small JSON documents.
MAX_BODY_BYTES = 64 * 1024
# Per-read timeout: a silent client must not hold a handler forever.
READ_TIMEOUT_SECONDS = 10
# Concurrent connections served; further ones are refused immediately.
MAX_CONCURRENT = 32


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a cap on concurrent handler threads, so a
    flood of idle sockets cannot exhaust threads or block real triggers."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            logger.warning("Webhook listener busy; refusing %s", client_address[0])
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            logger.exception("Could not start webhook handler")
            self.shutdown_request(request)
            self._slots.release()

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        logger.debug("Webhook connection error from %s", client_address[0],
                     exc_info=True)


class CanaryWebhookServer:
    def __init__(self, port, app=None, event_processor=None):
        self.port = port
        self.app = app
        self.event_processor = event_processor
        self._server: _BoundedThreadingHTTPServer | None = None
        self.bound = threading.Event()
        self._stop_event = threading.Event()

    # -- Core dispatch (socket-free, unit-testable) ---------------------
    def dispatch(self, path: str, body: bytes) -> tuple[int, dict]:
        """Validate the path secret and record the trigger.
        Returns (status_code, json_body)."""
        from api.webhooks import get_webhook_secret, record_canary_trigger

        prefix = "/canarytokens/"
        if not path.startswith(prefix):
            return 404, {"error": "not found"}
        supplied = path[len(prefix):].split("?", 1)[0]

        if self.app is None or self.event_processor is None:
            return 503, {"error": "unavailable"}

        with self.app.app_context():
            if not hmac.compare_digest(supplied, get_webhook_secret()):
                return 404, {"error": "not found"}
            try:
                payload = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(payload, dict):
                    payload = {}
            except (ValueError, UnicodeDecodeError):
                payload = {}
            record_canary_trigger(payload, self.event_processor)
        return 200, {"status": "ok"}

    def run(self) -> None:
        server = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "nginx"
            sys_version = ""
            timeout = READ_TIMEOUT_SECONDS

            def log_message(self, fmt, *args):
                logger.debug("WEBHOOK %s", fmt % args)

            def do_POST(self):
                try:
                    length = int(self.headers.get("Content-Length", "0").strip() or 0)
                except ValueError:
                    length = -1
                if length < 0:
                    self.close_connection = True
                    self._send(400, {"error": "bad request"})
                    return
                if length > MAX_BODY_BYTES:
                    self.close_connection = True
                    self._send(413, {"error": "payload too large"})
                    return
                body = self.rfile.read(length) if length else b""
                try:
                    code, payload = server.dispatch(self.path, body)
                except Exception:
                    logger.exception("Webhook dispatch failed")
                    code, payload = 500, {"error": "internal"}
                self._send(code, payload)

            def do_GET(self):
                # Nothing to enumerate here; look like an ordinary 404.
                self._send(404, {"error": "not found"})

            def _send(self, code, payload):
                body = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        try:
            self._server = _BoundedThreadingHTTPServer(("0.0.0.0", self.port), Handler)
        except OSError as exc:
            logger.error("Webhook server could not bind port %d: %s", self.port, exc)
            return
        self.bound.set()
        logger.info("Canary webhook listening on port %d", self.port)
        try:
            self._server.serve_forever(poll_interval=0.5)
        except Exception:
            if not self._stop_event.is_set():
                logger.exception("Webhook listener crashed")
        finally:
            try:
                self._server.server_close()
            except Exception:
                pass

    def start(self) -> None:
        threading.Thread(target=self.run, daemon=True, name="webhook").start()

    def stop(self) -> None:
        self._stop_event.set()
        server = self._server
        if server:
            threading.Thread(target=server.shutdown, daemon=True).start()
