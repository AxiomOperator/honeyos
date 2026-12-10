"""
HTTPSHoneypot -- TLS-wrapped HTTP honeypot.

Reuses the HTTP honeypot's pages, logging and hardening, but listens over
TLS with an auto-generated self-signed certificate.  The TLS handshake runs
per connection in the handler thread with a timeout (see
``_HoneypotHTTPServer.process_request_thread``) -- never inside ``accept()``,
where one silent client would block the whole listener.
"""

import logging
import ssl

from services.protocols.http_honeypot import HTTPHoneypot
from utils.tls import ensure_self_signed_cert

logger = logging.getLogger(__name__)


class HTTPSHoneypot(HTTPHoneypot):
    """HTTPS honeypot -- HTTPHoneypot served over TLS."""

    PROTOCOL = "https"

    def _ssl_context(self) -> ssl.SSLContext:
        cert_path, key_path = ensure_self_signed_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        return ctx
