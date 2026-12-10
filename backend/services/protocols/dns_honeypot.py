"""
DNSHoneypot -- fake DNS server that answers all queries with bogus records.

Acts like a misconfigured DNS server to attract reconnaissance.  Supports
both UDP and TCP transports, answers any query type, and allows zone
transfers (AXFR) over TCP to log attacker enumeration activity.

It must never be usable as a reflection/amplification source, so over UDP:

* AXFR/IXFR get an empty, truncated (TC=1) reply -- a real client retries
  over TCP, which cannot be spoofed;
* ANY gets the minimal RFC 8482 answer;
* every reply is truncated to 512 bytes (or the client's EDNS size);
* replies are rate limited per source /24, and RA is never advertised.

Every attempt is still logged.

Pure-stdlib implementation -- parses DNS wire format with ``struct``.
"""

import logging
import socket
import struct
import threading

from services import persona as personas
from services.protocols._common import (
    Deadline,
    RateLimiter,
    accept_loop,
    bind_tcp,
    recv_exact,
    safe_process_event,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# DNS constants
# ---------------------------------------------------------------------------

QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_SOA = 6
QTYPE_PTR = 12
QTYPE_HINFO = 13
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_SRV = 33
QTYPE_OPT = 41
QTYPE_ANY = 255
QTYPE_AXFR = 252
QTYPE_IXFR = 251

QTYPE_NAMES: dict[int, str] = {
    QTYPE_A: "A",
    QTYPE_NS: "NS",
    QTYPE_CNAME: "CNAME",
    QTYPE_SOA: "SOA",
    QTYPE_PTR: "PTR",
    QTYPE_MX: "MX",
    QTYPE_TXT: "TXT",
    QTYPE_AAAA: "AAAA",
    QTYPE_SRV: "SRV",
    QTYPE_ANY: "ANY",
    QTYPE_AXFR: "AXFR",
    QTYPE_IXFR: "IXFR",
}

QCLASS_IN = 1
QCLASS_CH = 3  # CHAOS class (used for version.bind queries)
DEFAULT_TTL = 3600

# Header flag bits
FLAG_QR = 0x8000
FLAG_AA = 0x0400
FLAG_TC = 0x0200
FLAG_RD = 0x0100
FLAG_RA = 0x0080
RCODE_FORMERR = 1

# Classic DNS-over-UDP payload limit, and the most we ever send with EDNS.
UDP_DEFAULT_SIZE = 512
UDP_MAX_SIZE = 1232
EDNS_ADVERTISED_SIZE = 1232

# UDP replies per second per source /24 (burst allows a resolver's retries).
UDP_RATE = 20.0
UDP_BURST = 40.0

# DNS over TCP connection limits.
TCP_SESSION_SECONDS = 60
TCP_IDLE_SECONDS = 15
TCP_MAX_QUERIES = 100

# Compression pointer to the question name, which always starts at offset 12.
_QNAME_PTR = b"\xc0\x0c"

# ---------------------------------------------------------------------------
# DNS wire-format helpers
# ---------------------------------------------------------------------------


def _encode_name(name: str) -> bytes:
    """Encode a domain name into DNS wire format (label sequence).

    Never raises: the root name encodes as a single zero byte, characters
    are encoded as latin-1 (the inverse of ``_decode_name``) and over-long
    labels are truncated to 63 bytes.
    """
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    encoded = bytearray()
    for label in name.split("."):
        raw = label.encode("latin-1", errors="replace")[:63]
        encoded += bytes([len(raw)]) + raw
    encoded += b"\x00"
    return bytes(encoded)


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name from wire format, handling compression pointers."""
    labels: list[str] = []
    jumped = False
    original_offset = offset
    max_jumps = 20

    for _ in range(max_jumps):
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            break
        # Compression pointer
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                original_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        offset += 1
        if offset + length > len(data):
            break
        # latin-1 is lossless for arbitrary label bytes.  "ascii"+"replace"
        # produced U+FFFD, which could not be re-encoded and killed the loop.
        labels.append(data[offset:offset + length].decode("latin-1"))
        offset += length

    name = ".".join(labels)
    return name, original_offset if jumped else offset


def _skip_rr(data: bytes, offset: int) -> tuple[int, int, int]:
    """Skip one resource record.  Returns (rtype, rclass, next_offset)."""
    _, offset = _decode_name(data, offset)
    if offset + 10 > len(data):
        raise ValueError("truncated RR")
    rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
    return rtype, rclass, offset + 10 + rdlen


def _parse_query(data: bytes) -> dict | None:
    """Parse a DNS query message. Returns header info + question section."""
    if len(data) < 12:
        return None

    txn_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!HHHHHH", data[0:12])

    if qdcount < 1:
        return None

    qname, offset = _decode_name(data, 12)
    if offset + 4 > len(data):
        return None

    qtype = struct.unpack("!H", data[offset:offset + 2])[0]
    qclass = struct.unpack("!H", data[offset + 2:offset + 4])[0]
    question_end = offset + 4

    # EDNS(0): find an OPT record to learn the client's UDP payload size.
    edns_size = None
    if qdcount == 1 and arcount:
        try:
            pos = question_end
            for _ in range(min(ancount + nscount + arcount, 16)):
                rtype, rclass, pos = _skip_rr(data, pos)
                if rtype == QTYPE_OPT:
                    edns_size = rclass
                    break
        except (ValueError, struct.error, IndexError):
            edns_size = None

    return {
        "txn_id": txn_id,
        "flags": flags,
        "qdcount": qdcount,
        "qname": qname,
        "qtype": qtype,
        "qclass": qclass,
        "raw_question": data[12:question_end],
        "edns_size": edns_size,
    }


def _build_rr(name: str, rtype: int, rdata: bytes, ttl: int = DEFAULT_TTL) -> bytes:
    """Build a single DNS resource record."""
    encoded_name = _encode_name(name)
    return (
        encoded_name
        + struct.pack("!HHI", rtype, QCLASS_IN, ttl)
        + struct.pack("!H", len(rdata))
        + rdata
    )


def _ip_to_bytes(ip: str) -> bytes:
    """Convert dotted-quad IPv4 to 4 bytes."""
    return socket.inet_aton(ip)


def _build_soa_rdata(mname: str, rname: str, serial: int = 2024010101) -> bytes:
    """Build SOA record RDATA."""
    return (
        _encode_name(mname)
        + _encode_name(rname)
        + struct.pack("!IIIII", serial, 3600, 900, 604800, 86400)
    )


def _build_mx_rdata(preference: int, exchange: str) -> bytes:
    return struct.pack("!H", preference) + _encode_name(exchange)


def _build_srv_rdata(priority: int, weight: int, port: int, target: str) -> bytes:
    return struct.pack("!HHH", priority, weight, port) + _encode_name(target)


def _build_txt_rdata(text: str) -> bytes:
    raw = text.encode("utf-8")
    # TXT is one or more <length><string> chunks (max 255 each)
    parts = b""
    for i in range(0, len(raw), 255):
        chunk = raw[i:i + 255]
        parts += bytes([len(chunk)]) + chunk
    return parts


# ---------------------------------------------------------------------------
# DNSHoneypot
# ---------------------------------------------------------------------------


class DNSHoneypot:
    """
    Fake DNS server listening on both UDP and TCP.

    Answers all queries with fake records from a configurable zone and
    logs every query as an event.
    """

    def __init__(self, port: int, config: dict | None = None,
                 event_processor=None, session_recorder=None, app=None,
                 connection_throttler=None):
        self.port = port
        self.config = config or {}
        self.event_processor = event_processor
        self.session_recorder = session_recorder  # unused -- DNS is stateless
        self.app = app
        self.connection_throttler = connection_throttler
        self._stop_event = threading.Event()
        self._udp_socket: socket.socket | None = None
        self._tcp_socket: socket.socket | None = None
        self._udp_limiter = RateLimiter(UDP_RATE, UDP_BURST)
        self.rate_limited = 0
        self.bound = threading.Event()
        self._bind_lock = threading.Lock()
        self._bind_results: dict[str, bool] = {}
        self._binds_done = threading.Event()

        # --- Build fake zone data ---
        # Zone, version.bind and hostname.bind of the configured persona.
        self.persona = personas.for_protocol("dns", self.config)
        self.domain = self.persona.get("domain") or "corp.local"
        self.version_string = self.persona.get("version") or "dnsmasq-2.90"
        self._zone = self._build_zone()

    # ------------------------------------------------------------------
    # Fake zone
    # ------------------------------------------------------------------

    def _build_zone(self) -> dict[str, list[tuple[int, bytes]]]:
        """
        Build fake zone records.  Returns a dict mapping lowercase FQDN
        to a list of (rtype, rdata) tuples.
        """
        d = self.domain
        zone: dict[str, list[tuple[int, bytes]]] = {}

        def add(name: str, rtype: int, rdata: bytes):
            key = name.lower()
            zone.setdefault(key, []).append((rtype, rdata))

        # SOA
        add(d, QTYPE_SOA, _build_soa_rdata(f"ns1.{d}", f"admin.{d}"))

        # NS
        add(d, QTYPE_NS, _encode_name(f"ns1.{d}"))
        add(d, QTYPE_NS, _encode_name(f"ns2.{d}"))

        # MX
        add(d, QTYPE_MX, _build_mx_rdata(10, f"mail.{d}"))
        add(d, QTYPE_MX, _build_mx_rdata(20, f"mail2.{d}"))

        # TXT
        add(d, QTYPE_TXT, _build_txt_rdata("v=spf1 include:corp.local ~all"))
        add(d, QTYPE_TXT, _build_txt_rdata("google-site-verification=fake12345"))

        # A record for apex
        add(d, QTYPE_A, _ip_to_bytes("10.0.0.1"))

        # AAAA for apex
        add(d, QTYPE_AAAA, socket.inet_pton(socket.AF_INET6, "fd00::1"))

        # Fake hosts
        hosts = {
            "ns1": "10.0.0.2",
            "ns2": "10.0.0.3",
            "mail": "10.0.0.10",
            "mail2": "10.0.0.11",
            "vpn": "10.0.0.20",
            "dc01": "10.0.0.100",
            "dc02": "10.0.0.101",
            "intranet": "10.0.0.50",
            "fileserver": "10.0.0.60",
            "gitlab": "10.0.0.70",
            "jenkins": "10.0.0.71",
            "wiki": "10.0.0.80",
            "backup": "10.0.0.90",
            "monitoring": "10.0.0.91",
            "db01": "10.0.0.110",
            "db02": "10.0.0.111",
            "web01": "10.0.0.120",
            "web02": "10.0.0.121",
            "dev": "10.0.0.200",
            "staging": "10.0.0.201",
        }
        for hostname, ip in hosts.items():
            fqdn = f"{hostname}.{d}"
            add(fqdn, QTYPE_A, _ip_to_bytes(ip))
            add(fqdn, QTYPE_AAAA, socket.inet_pton(
                socket.AF_INET6, f"fd00::{ip.split('.')[-1]}"))

        # SRV records
        add(f"_ldap._tcp.{d}", QTYPE_SRV, _build_srv_rdata(0, 100, 389, f"dc01.{d}"))
        add(f"_kerberos._tcp.{d}", QTYPE_SRV, _build_srv_rdata(0, 100, 88, f"dc01.{d}"))

        # PTR for a few IPs (reverse zone, simplified)
        add("1.0.0.10.in-addr.arpa", QTYPE_PTR, _encode_name(d))
        add("100.0.0.10.in-addr.arpa", QTYPE_PTR, _encode_name(f"dc01.{d}"))

        # CNAME
        add(f"www.{d}", QTYPE_CNAME, _encode_name(f"web01.{d}"))
        add(f"webmail.{d}", QTYPE_CNAME, _encode_name(f"mail.{d}"))

        return zone

    # ------------------------------------------------------------------
    # Response builder
    # ------------------------------------------------------------------

    @staticmethod
    def _question_bytes(query: dict) -> bytes:
        """The question section, echoed byte-for-byte from the query.

        Echoing (rather than re-encoding the parsed name) preserves whatever
        the client sent -- root name, odd bytes, dots inside labels, class --
        and can never raise.
        """
        raw = query.get("raw_question")
        if raw:
            return raw
        return _encode_name(query["qname"]) + struct.pack(
            "!HH", query["qtype"], query.get("qclass", QCLASS_IN))

    @staticmethod
    def _answer_rr(rtype: int, rdata: bytes, rclass: int = QCLASS_IN,
                   ttl: int = DEFAULT_TTL) -> bytes:
        """An answer RR whose owner is the question name (compressed)."""
        return (_QNAME_PTR + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata))
                + rdata)

    def _build_response(self, query: dict, transport: str = "tcp") -> tuple[bytes, int]:
        """
        Build a DNS response for the given parsed query.
        Returns (response_bytes, record_count).

        Over UDP the response never exceeds the client's payload size and
        never carries a zone transfer or a full ANY answer (see module doc).
        """
        txn_id = query["txn_id"]
        qname = query["qname"].lower()
        qtype = query["qtype"]
        qclass = query.get("qclass", QCLASS_IN)
        udp = transport == "udp"

        flags = FLAG_QR | FLAG_AA
        if query["flags"] & FLAG_RD:
            flags |= FLAG_RD
        # RA (recursion available) is deliberately never set.

        if query.get("qdcount", 1) != 1:
            header = struct.pack("!HHHHHH", txn_id, flags | RCODE_FORMERR, 0, 0, 0, 0)
            return header, 0

        question = self._question_bytes(query)
        records: list[bytes] = []

        if qclass == QCLASS_CH and qtype == QTYPE_TXT:
            # CHAOS class queries (version.bind, hostname.bind, etc.)
            txt = None
            if qname in ("version.bind", "version.server"):
                txt = self.version_string
            elif qname in ("hostname.bind", "id.server"):
                txt = self.persona.get("hostname") or "ns1"
            if txt is not None:
                records.append(self._answer_rr(QTYPE_TXT, _build_txt_rdata(txt),
                                               rclass=QCLASS_CH, ttl=0))
        elif qtype in (QTYPE_AXFR, QTYPE_IXFR):
            if udp:
                # Zone transfers are TCP-only: answer TC=1 with no records so
                # a genuine client retries over TCP.  No amplification.
                flags |= FLAG_TC
            else:
                soa_rr = self._get_soa_rr()
                records.append(soa_rr)
                for name, rr_list in self._zone.items():
                    for rtype, rdata in rr_list:
                        if rtype != QTYPE_SOA:
                            records.append(_build_rr(name, rtype, rdata))
                records.append(soa_rr)  # closing SOA
        elif qtype == QTYPE_ANY and udp:
            # RFC 8482: answer ANY over UDP with one synthesized HINFO.
            records.append(self._answer_rr(QTYPE_HINFO, b"\x07RFC8482\x00"))
        else:
            zone_entry = self._zone.get(qname, [])
            if qtype == QTYPE_ANY:
                matched = list(zone_entry)
            else:
                matched = [(rt, rd) for rt, rd in zone_entry if rt == qtype]
            if not matched:
                # Fallback: a generic record for A/AAAA/ANY, empty for
                # other types we don't have.
                if qtype in (QTYPE_A, QTYPE_ANY):
                    matched = [(QTYPE_A, _ip_to_bytes("10.0.0.1"))]
                elif qtype == QTYPE_AAAA:
                    matched = [(QTYPE_AAAA,
                                socket.inet_pton(socket.AF_INET6, "fd00::1"))]
            for rtype, rdata in matched:
                records.append(self._answer_rr(rtype, rdata))

        opt = b""
        if query.get("edns_size") is not None:
            opt = b"\x00" + struct.pack("!HHIH", QTYPE_OPT, EDNS_ADVERTISED_SIZE, 0, 0)

        if udp:
            limit = UDP_DEFAULT_SIZE
            if query.get("edns_size"):
                limit = max(UDP_DEFAULT_SIZE, min(query["edns_size"], UDP_MAX_SIZE))
            size = 12 + len(question) + sum(map(len, records)) + len(opt)
            if size > limit:
                flags |= FLAG_TC
                records = []

        header = struct.pack("!HHHHHH", txn_id, flags, 1, len(records), 0,
                             1 if opt else 0)
        response = header + question + b"".join(records) + opt
        return response, len(records)

    def _get_soa_rr(self) -> bytes:
        """Build the SOA RR for the zone apex."""
        soa_entries = self._zone.get(self.domain.lower(), [])
        for rtype, rdata in soa_entries:
            if rtype == QTYPE_SOA:
                return _build_rr(self.domain, QTYPE_SOA, rdata)
        # Fallback
        return _build_rr(
            self.domain, QTYPE_SOA,
            _build_soa_rdata(f"ns1.{self.domain}", f"admin.{self.domain}"),
        )

    # ------------------------------------------------------------------
    # Event logging
    # ------------------------------------------------------------------

    def _log_event(self, source_ip: str, source_port: int,
                   query_name: str, query_type: str, transport: str,
                   response_records: int, is_zone_transfer: bool,
                   truncated: bool = False) -> None:
        """Log a DNS query event."""
        if not self.event_processor or not self.app:
            return

        event_type = "dns_zone_transfer" if is_zone_transfer else "dns_query"
        # A zone transfer over UDP is never answered and its source address
        # may be spoofed, so only a TCP attempt is "high" severity.
        if is_zone_transfer:
            severity = "medium" if transport == "udp" else "high"
        else:
            severity = "low"

        with self.app.app_context():
            safe_process_event(self.event_processor, {
                "event_type": event_type,
                "protocol": "dns",
                "source_ip": source_ip,
                "source_port": source_port,
                "destination_port": self.port,
                "severity": severity,
                "details": {
                    "query_name": query_name,
                    "query_type": query_type,
                    "transport": transport,
                    "response_records": response_records,
                    "truncated": truncated,
                },
            })

    # ------------------------------------------------------------------
    # UDP listener
    # ------------------------------------------------------------------

    def _run_udp(self) -> None:
        """UDP listener thread."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(1.0)

        try:
            sock.bind(("0.0.0.0", self.port))
        except OSError as exc:
            logger.error("DNS honeypot could not bind UDP port %d: %s", self.port, exc)
            sock.close()
            self._bind_result("udp", False)
            return
        self._udp_socket = sock
        logger.info("DNS honeypot UDP listening on port %d", self.port)
        self._bind_result("udp", True)

        while not self._stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set() or sock.fileno() == -1:
                    break
                # e.g. an ICMP port-unreachable surfacing as ECONNRESET on
                # some platforms: keep serving.
                logger.debug("DNS UDP recv error", exc_info=True)
                continue
            # One bad datagram must never end the listener.
            try:
                self._handle_dns_message(data, addr, "udp")
            except Exception:
                logger.exception("DNS UDP handler error for %s", addr[0])

    def _handle_dns_message(self, data: bytes, addr: tuple,
                            transport: str) -> bytes | None:
        """Parse, respond to, and log a single DNS message."""
        if transport == "udp":
            if not self._udp_limiter.allow(addr[0]):
                self.rate_limited += 1
                return None
            if (self.connection_throttler is not None
                    and self.connection_throttler.is_blocked(addr[0], "dns")):
                return None

        query = _parse_query(data)
        if query is None:
            return None

        qtype = query["qtype"]
        qtype_name = QTYPE_NAMES.get(qtype, str(qtype))
        qname = query["qname"][:255]
        is_zone_transfer = qtype in (QTYPE_AXFR, QTYPE_IXFR)

        response, record_count = self._build_response(query, transport)
        truncated = bool(struct.unpack("!H", response[2:4])[0] & FLAG_TC)

        logger.info(
            "DNS %s query from %s:%d  %r %s  (%d records%s)",
            transport.upper(), addr[0], addr[1], qname, qtype_name,
            record_count, ", truncated" if truncated else "",
        )

        self._log_event(
            source_ip=addr[0],
            source_port=addr[1],
            query_name=qname,
            query_type=qtype_name,
            transport=transport,
            response_records=record_count,
            is_zone_transfer=is_zone_transfer,
            truncated=truncated,
        )

        if transport == "udp" and self._udp_socket:
            try:
                self._udp_socket.sendto(response, addr)
            except OSError:
                logger.debug("DNS UDP send error to %s", addr)

        return response

    # ------------------------------------------------------------------
    # TCP listener
    # ------------------------------------------------------------------

    def _run_tcp(self) -> None:
        """TCP listener thread."""
        try:
            sock = bind_tcp(self.port)
        except OSError as exc:
            logger.error("DNS honeypot could not bind TCP port %d: %s", self.port, exc)
            self._bind_result("tcp", False)
            return
        self._tcp_socket = sock
        logger.info("DNS honeypot TCP listening on port %d", self.port)
        self._bind_result("tcp", True)
        accept_loop(sock, self._stop_event, "dns", self.connection_throttler,
                    self._handle_tcp_client)

    def _handle_tcp_client(self, client_sock: socket.socket,
                           addr: tuple) -> None:
        """Handle one TCP DNS connection (may contain multiple queries)."""
        deadline = Deadline(TCP_SESSION_SECONDS, TCP_IDLE_SECONDS)
        try:
            for _ in range(TCP_MAX_QUERIES):
                if self._stop_event.is_set():
                    break
                # TCP DNS: 2-byte length prefix (RFC 1035 section 4.2.2)
                len_buf = recv_exact(client_sock, 2, deadline)
                if len_buf is None:
                    break

                msg_len = struct.unpack("!H", len_buf)[0]
                if msg_len < 12:
                    break

                msg_data = recv_exact(client_sock, msg_len, deadline)
                if msg_data is None:
                    break

                response = self._handle_dns_message(msg_data, addr, "tcp")
                if response is None:
                    break

                # Send with 2-byte length prefix
                deadline.apply(client_sock)
                client_sock.sendall(struct.pack("!H", len(response)) + response)

        except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
            logger.debug("DNS TCP connection lost for %s (scanner/probe)", addr[0])
        except Exception:
            logger.exception("DNS TCP handler error for %s", addr)
        finally:
            if self.connection_throttler is not None:
                self.connection_throttler.track_disconnect(addr[0])
            try:
                client_sock.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def _bind_result(self, transport: str, ok: bool) -> None:
        with self._bind_lock:
            self._bind_results[transport] = ok
            if ok:
                self.bound.set()
            if len(self._bind_results) == 2:
                self._binds_done.set()

    def run(self) -> None:
        """Start both UDP and TCP listeners."""
        udp_thread = threading.Thread(
            target=self._run_udp,
            name=f"dns-udp-{self.port}",
            daemon=True,
        )
        tcp_thread = threading.Thread(
            target=self._run_tcp,
            name=f"dns-tcp-{self.port}",
            daemon=True,
        )

        udp_thread.start()
        tcp_thread.start()

        self._binds_done.wait(10)
        if not any(self._bind_results.values()):
            # Neither transport bound: return so the manager sees a dead
            # thread instead of a listener that only appears to be running.
            logger.error("DNS honeypot could not bind port %d on UDP or TCP", self.port)
            return

        # Block until stop is requested (so the manager's thread stays alive)
        self._stop_event.wait()

    def stop(self) -> None:
        """Shut down both listeners."""
        self._stop_event.set()
        if self._udp_socket:
            try:
                self._udp_socket.close()
            except OSError:
                pass
        if self._tcp_socket:
            try:
                self._tcp_socket.close()
            except OSError:
                pass
