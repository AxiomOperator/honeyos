"""
SMBHoneypot -- fake SMB/CIFS file server capturing authentication attempts
and share access requests.

Handles both SMB1 and SMB2 negotiation, the NTLMSSP authentication flow
(wrapped in SPNEGO), and tree connect requests.  The NTLM challenge-response
from the client's AUTHENTICATE message is captured in hashcat format
(NetNTLMv1 / NetNTLMv2), with a fresh server challenge per connection.
"""

import logging
import os
import socket
import struct
import threading
import time
from datetime import datetime, timezone

from services.protocols._common import (
    Deadline,
    accept_loop,
    bind_tcp,
    recv_exact,
    safe_process_event,
)
from utils.helpers import classify_auth_severity

logger = logging.getLogger(__name__)

# SMB protocol magic bytes
_SMB1_MAGIC = b"\xffSMB"
_SMB2_MAGIC = b"\xfeSMB"

# SMB1 commands
_SMB1_COM_NEGOTIATE = 0x72
_SMB1_COM_SESSION_SETUP = 0x73
_SMB1_COM_TREE_CONNECT = 0x75

# SMB2 commands
_SMB2_COM_NEGOTIATE = 0x0000
_SMB2_COM_SESSION_SETUP = 0x0001
_SMB2_COM_TREE_CONNECT = 0x0003

# SMB2 dialects we answer with (no 3.x: that needs signing/preauth support).
_SMB2_DIALECT_202 = 0x0202
_SMB2_DIALECT_210 = 0x0210
_SMB2_DIALECT_WILDCARD = 0x02FF
_SUPPORTED_SMB2_DIALECTS = (_SMB2_DIALECT_210, _SMB2_DIALECT_202)

# NT status codes
_STATUS_SUCCESS = 0x00000000
_STATUS_MORE_PROCESSING = 0xC0000016
_STATUS_LOGON_FAILURE = 0xC000006D
_STATUS_ACCESS_DENIED = 0xC0000022
_STATUS_BAD_NETWORK_NAME = 0xC00000CC
_STATUS_NOT_SUPPORTED = 0xC00000BB

# NTLMSSP constants
_NTLMSSP_SIGNATURE = b"NTLMSSP\x00"
_NTLMSSP_NEGOTIATE = 1
_NTLMSSP_CHALLENGE = 2
_NTLMSSP_AUTH = 3

# NTLMSSP negotiate flags
_NTLMSSP_FLAGS = (
    0x00000001  # NEGOTIATE_UNICODE
    | 0x00000002  # NEGOTIATE_OEM
    | 0x00000004  # REQUEST_TARGET
    | 0x00000200  # NEGOTIATE_NTLM
    | 0x00008000  # NEGOTIATE_ALWAYS_SIGN
    | 0x00080000  # NEGOTIATE_NTLM2 (extended session security)
    | 0x00800000  # NEGOTIATE_TARGET_INFO
)

# OIDs (DER content bytes, without tag/length)
_OID_SPNEGO = b"\x2b\x06\x01\x05\x05\x02"                      # 1.3.6.1.5.5.2
_OID_NTLMSSP = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"     # 1.3.6.1.4.1.311.2.2.10

# SMB1 capabilities: extended security, NT status, large files, unicode...
_SMB1_CAPABILITIES = 0x8000F3FD

# Largest SMB message read (NetBIOS allows 128 KiB; we never need more).
MAX_MESSAGE_BYTES = 65536
SESSION_SECONDS = 120
IDLE_SECONDS = 30

# Seconds between 1601-01-01 and the Unix epoch.
_EPOCH_AS_FILETIME = 11644473600


def _filetime_now() -> int:
    return int((time.time() + _EPOCH_AS_FILETIME) * 10_000_000)


# ---------------------------------------------------------------------------
# DER helpers
# ---------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _spnego_neg_token_init() -> bytes:
    """GSS-API InitialContextToken carrying a SPNEGO NegTokenInit that
    offers NTLMSSP (RFC 4178 / RFC 2743)."""
    mech_types = _der(0x30, _der(0x06, _OID_NTLMSSP))
    neg_token_init = _der(0x30, _der(0xA0, mech_types))
    return _der(0x60, _der(0x06, _OID_SPNEGO) + _der(0xA0, neg_token_init))


def _spnego_neg_token_resp(token: bytes | None, state: int) -> bytes:
    """SPNEGO NegTokenResp: negState (0 completed, 1 incomplete, 2 reject),
    supportedMech, and optional responseToken."""
    fields = _der(0xA0, _der(0x0A, bytes([state])))
    if state == 1:
        fields += _der(0xA1, _der(0x06, _OID_NTLMSSP))
    if token:
        fields += _der(0xA2, _der(0x04, token))
    return _der(0xA1, _der(0x30, fields))


# ---------------------------------------------------------------------------
# Honeypot
# ---------------------------------------------------------------------------

class SMBHoneypot:
    """
    Socket-based SMB honeypot implementing negotiate, NTLMSSP auth,
    and tree connect to capture attacker credentials and share access.
    """

    def __init__(self, port, config=None, event_processor=None,
                 session_recorder=None, app=None, connection_throttler=None):
        self.port = port
        self.config = config or {}
        self.event_processor = event_processor
        self.session_recorder = session_recorder
        self.app = app
        self.connection_throttler = connection_throttler
        self.server_name = self.config.get("server_name", "FILESERVER")
        self.domain = self.config.get("domain", "WORKGROUP")
        self._server_socket: socket.socket | None = None
        self._stop_event = threading.Event()
        # A real server's GUID is stable; the NTLM challenge is not.
        self._server_guid = os.urandom(16)
        self.bound = threading.Event()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def run(self) -> None:
        try:
            self._server_socket = bind_tcp(self.port)
        except OSError as exc:
            logger.error("SMB honeypot could not bind port %d: %s", self.port, exc)
            return
        logger.info("SMB honeypot listening on port %d", self.port)
        self.bound.set()
        accept_loop(self._server_socket, self._stop_event, "smb",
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

    @staticmethod
    def _new_ctx() -> dict:
        return {
            "session_id": None,          # recorder session, created lazily
            "challenge": os.urandom(8),  # per-connection NTLM server challenge
            "smb2_session_id": 0,
            "spnego": True,              # wrap NTLMSSP in SPNEGO for this client
        }

    def _handle_client(self, client_sock: socket.socket, addr: tuple) -> None:
        from models import db as _db
        # session_id is created lazily on first auth/share event so that
        # bare negotiate-only connections don't produce 0-command sessions.
        ctx = self._new_ctx()
        smb_version = "unknown"
        deadline = Deadline(SESSION_SECONDS, IDLE_SECONDS)
        app_ctx = self.app.app_context() if self.app else None
        if app_ctx:
            app_ctx.push()
        try:
            while not self._stop_event.is_set():
                # Read NetBIOS session header (4 bytes: type + 3 bytes length)
                header = recv_exact(client_sock, 4, deadline)
                if not header:
                    break

                msg_len = struct.unpack(">I", b"\x00" + header[1:4])[0]
                if msg_len == 0 or msg_len > MAX_MESSAGE_BYTES:
                    break

                payload = recv_exact(client_sock, msg_len, deadline)
                if not payload:
                    break

                # Detect SMB version from magic
                if payload[:4] == _SMB1_MAGIC:
                    smb_version = "SMB1"
                    response = self._handle_smb1(payload, addr, ctx, smb_version)
                elif payload[:4] == _SMB2_MAGIC:
                    smb_version = "SMB2"
                    response = self._handle_smb2(payload, addr, ctx, smb_version)
                else:
                    break

                if response is None:
                    break

                # Send with NetBIOS header
                deadline.apply(client_sock)
                client_sock.sendall(struct.pack(">I", len(response) & 0xFFFFFF) + response)

        except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
            pass
        except Exception:
            logger.exception("SMB handler error for %s", addr)
        finally:
            if self.connection_throttler:
                self.connection_throttler.track_disconnect(addr[0])
            if ctx["session_id"] and self.session_recorder:
                try:
                    self.session_recorder.end_session(ctx["session_id"])
                except Exception:
                    logger.exception("Failed to end SMB session")
            try:
                client_sock.close()
            except OSError:
                pass
            if app_ctx:
                _db.session.remove()
                app_ctx.pop()

    def _ensure_session(self, addr: tuple, ctx: dict) -> str | None:
        """Lazily create a session on first meaningful interaction."""
        if ctx["session_id"] is None and self.session_recorder:
            sess = self.session_recorder.start_session(addr[0], "smb")
            ctx["session_id"] = sess.id
        return ctx["session_id"]

    # ------------------------------------------------------------------
    # SMB1 handling
    # ------------------------------------------------------------------

    def _handle_smb1(self, payload: bytes, addr: tuple,
                     ctx: dict, smb_version: str) -> bytes | None:
        """Handle an SMB1 message and return a response."""
        if len(payload) < 33:
            return None

        command = payload[4]

        if command == _SMB1_COM_NEGOTIATE:
            self._emit_connection_event(addr, ctx, smb_version)
            dialects = self._smb1_dialects(payload)
            # A client offering SMB2 in an SMB1 negotiate gets an SMB2
            # negotiate response, as from a real Windows server.
            if "SMB 2.???" in dialects:
                return self._smb2_negotiate_response(None, _SMB2_DIALECT_WILDCARD)
            if "SMB 2.002" in dialects:
                return self._smb2_negotiate_response(None, _SMB2_DIALECT_202)
            return self._smb1_negotiate_response(payload, dialects)

        elif command == _SMB1_COM_SESSION_SETUP:
            return self._smb1_session_setup(payload, addr, ctx)

        elif command == _SMB1_COM_TREE_CONNECT:
            return self._smb1_tree_connect(payload, addr, ctx)

        return None

    @staticmethod
    def _smb1_dialects(request: bytes) -> list[str]:
        """Dialect strings from an SMB1 NEGOTIATE request, in order."""
        try:
            word_count = request[32]
            offset = 33 + word_count * 2
            byte_count = struct.unpack_from("<H", request, offset)[0]
            data = request[offset + 2:offset + 2 + byte_count]
        except (IndexError, struct.error):
            return []
        dialects = []
        for entry in data.split(b"\x00"):
            if entry[:1] == b"\x02":
                dialects.append(entry[1:].decode("latin-1"))
        return dialects

    @staticmethod
    def _smb1_header(command: int, status: int, request: bytes) -> bytearray:
        header = bytearray(32)
        header[0:4] = _SMB1_MAGIC
        header[4] = command
        struct.pack_into("<I", header, 5, status)
        header[9] = 0x98  # reply, case-insensitive, canonicalized paths
        struct.pack_into("<H", header, 10, 0xC853)  # unicode, NT status, ext. security
        # PID high, signature, TID, PID, UID, MID copied from the request
        if len(request) >= 32:
            header[12:14] = request[12:14]
            header[24:32] = request[24:32]
        return header

    def _smb1_negotiate_response(self, request: bytes,
                                 dialects: list[str] | None = None) -> bytes:
        """SMB1 negotiate response selecting NT LM 0.12 with extended security."""
        if dialects is None:
            dialects = self._smb1_dialects(request)
        try:
            index = dialects.index("NT LM 0.12")
        except ValueError:
            # No dialect we speak: DialectIndex 0xFFFF, no other fields.
            header = self._smb1_header(_SMB1_COM_NEGOTIATE, _STATUS_SUCCESS, request)
            return bytes(header) + b"\x01" + struct.pack("<H", 0xFFFF) + b"\x00\x00"

        header = self._smb1_header(_SMB1_COM_NEGOTIATE, _STATUS_SUCCESS, request)
        security_blob = self._build_spnego_init()

        # Negotiate response word count=17 (34 bytes of parameters)
        params = bytearray(34)
        struct.pack_into("<H", params, 0, index)        # selected dialect
        params[2] = 0x03                                # user security, encrypt pw
        struct.pack_into("<H", params, 3, 50)           # max MPX count
        struct.pack_into("<H", params, 5, 1)            # max VCs
        struct.pack_into("<I", params, 7, 16644)        # max buffer size
        struct.pack_into("<I", params, 11, 65536)       # max raw
        struct.pack_into("<I", params, 15, 0)           # session key
        struct.pack_into("<I", params, 19, _SMB1_CAPABILITIES)
        struct.pack_into("<Q", params, 23, _filetime_now())
        struct.pack_into("<h", params, 31, 0)           # server timezone
        params[33] = 0                                  # challenge length (ext. sec.)

        # With extended security the data is ServerGUID + SecurityBlob.
        data = self._server_guid + security_blob
        resp = bytearray([17])
        resp.extend(params)
        resp.extend(struct.pack("<H", len(data)))
        resp.extend(data)
        return bytes(header) + bytes(resp)

    def _smb1_session_setup(self, payload: bytes, addr: tuple,
                            ctx: dict) -> bytes:
        """Handle SMB1 session setup (NTLMSSP negotiate/auth)."""
        ntlmssp_type = self._find_ntlmssp_type(payload)
        ctx["spnego"] = self._is_spnego(payload)

        if ntlmssp_type == _NTLMSSP_AUTH:
            creds = self._parse_ntlmssp_auth(payload, ctx["challenge"])
            session_id = self._ensure_session(addr, ctx)
            self._emit_auth_event(addr, session_id, creds)
            return self._smb1_session_setup_response(
                payload, _STATUS_LOGON_FAILURE, b""
            )

        blob = self._challenge_token(ctx)
        return self._smb1_session_setup_response(payload, _STATUS_MORE_PROCESSING, blob)

    def _smb1_session_setup_response(self, request: bytes, status: int,
                                     security_blob: bytes) -> bytes:
        """Build SMB1 session setup AndX response (extended security)."""
        header = self._smb1_header(_SMB1_COM_SESSION_SETUP, status, request)
        if status == _STATUS_MORE_PROCESSING and header[28:30] == b"\x00\x00":
            struct.pack_into("<H", header, 28, 0x0800)  # assign a UID

        # Word count=4: AndXCommand, AndXReserved, AndXOffset, Action, BlobLength
        params = struct.pack("<BBHHH", 0xFF, 0, 0, 0, len(security_blob))
        native = "Windows Server 2016 Standard 14393\x00".encode("utf-16-le")
        data = security_blob
        if len(data) % 2 == 0:  # align unicode strings
            data += b"\x00"
        data += native + native
        resp = bytes([4]) + params + struct.pack("<H", len(data)) + data
        return bytes(header) + resp

    def _smb1_tree_connect(self, payload: bytes, addr: tuple,
                           ctx: dict) -> bytes:
        """Handle SMB1 tree connect — log and reject."""
        share_name = self._extract_tree_path(payload)
        session_id = self._ensure_session(addr, ctx)
        self._emit_share_event(addr, session_id, share_name)

        header = self._smb1_header(_SMB1_COM_TREE_CONNECT, _STATUS_BAD_NETWORK_NAME, payload)
        return bytes(header) + b"\x00" + struct.pack("<H", 0)

    # ------------------------------------------------------------------
    # SMB2 handling
    # ------------------------------------------------------------------

    def _handle_smb2(self, payload: bytes, addr: tuple,
                     ctx: dict, smb_version: str) -> bytes | None:
        """Handle an SMB2 message and return a response."""
        if len(payload) < 64:
            return None

        command = struct.unpack_from("<H", payload, 12)[0]

        if command == _SMB2_COM_NEGOTIATE:
            self._emit_connection_event(addr, ctx, smb_version)
            return self._smb2_negotiate_response(payload)

        elif command == _SMB2_COM_SESSION_SETUP:
            return self._smb2_session_setup(payload, addr, ctx)

        elif command == _SMB2_COM_TREE_CONNECT:
            return self._smb2_tree_connect(payload, addr, ctx)

        return None

    @staticmethod
    def _smb2_dialects(request: bytes) -> list[int]:
        """Dialects listed in an SMB2 NEGOTIATE request."""
        try:
            count = struct.unpack_from("<H", request, 64 + 2)[0]
            start = 64 + 36
            return [struct.unpack_from("<H", request, start + 2 * i)[0]
                    for i in range(min(count, 64))]
        except struct.error:
            return []

    @staticmethod
    def _smb2_header(command: int, status: int, request: bytes | None,
                     session_id: int = 0) -> bytearray:
        header = bytearray(64)
        header[0:4] = _SMB2_MAGIC
        struct.pack_into("<H", header, 4, 64)          # structure size
        struct.pack_into("<I", header, 8, status)
        struct.pack_into("<H", header, 12, command)
        struct.pack_into("<H", header, 14, 1)          # credits granted
        struct.pack_into("<I", header, 16, 0x01)       # flags: server-to-redirector
        if request is not None and len(request) >= 64:
            header[24:32] = request[24:32]             # MessageId
            header[32:40] = request[32:40]             # Reserved/ProcessId, TreeId
        struct.pack_into("<Q", header, 40, session_id)
        return header

    @staticmethod
    def _smb2_error_body() -> bytes:
        """SMB2 ERROR response body (StructureSize 9)."""
        return struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"

    def _smb2_negotiate_response(self, request: bytes | None,
                                 dialect: int | None = None) -> bytes:
        """Build an SMB2 negotiate response for the best dialect offered."""
        if dialect is None:
            offered = self._smb2_dialects(request or b"")
            dialect = next((d for d in _SUPPORTED_SMB2_DIALECTS if d in offered), None)
            if dialect is None:
                header = self._smb2_header(_SMB2_COM_NEGOTIATE, _STATUS_NOT_SUPPORTED, request)
                return bytes(header) + self._smb2_error_body()

        header = self._smb2_header(_SMB2_COM_NEGOTIATE, _STATUS_SUCCESS, request)
        security_blob = self._build_spnego_init()

        # Negotiate response: 64 fixed bytes, then the security buffer.
        body = bytearray(64)
        struct.pack_into("<H", body, 0, 65)            # structure size
        struct.pack_into("<H", body, 2, 0x01)          # signing enabled
        struct.pack_into("<H", body, 4, dialect)
        struct.pack_into("<H", body, 6, 0)             # negotiate context count
        body[8:24] = self._server_guid
        struct.pack_into("<I", body, 24, 0x00000007)   # DFS, leasing, large MTU
        struct.pack_into("<I", body, 28, 8388608)      # max transact size
        struct.pack_into("<I", body, 32, 8388608)      # max read size
        struct.pack_into("<I", body, 36, 8388608)      # max write size
        struct.pack_into("<Q", body, 40, _filetime_now())
        struct.pack_into("<Q", body, 48, 0)            # server start time
        struct.pack_into("<H", body, 56, 64 + 64)      # security buffer offset
        struct.pack_into("<H", body, 58, len(security_blob))
        return bytes(header) + bytes(body) + security_blob

    def _smb2_session_setup(self, payload: bytes, addr: tuple,
                            ctx: dict) -> bytes:
        """Handle SMB2 session setup (NTLMSSP flow)."""
        if not ctx["smb2_session_id"]:
            ctx["smb2_session_id"] = int.from_bytes(os.urandom(8), "little") | 1
        ntlmssp_type = self._find_ntlmssp_type(payload)
        ctx["spnego"] = self._is_spnego(payload)

        if ntlmssp_type == _NTLMSSP_AUTH:
            creds = self._parse_ntlmssp_auth(payload, ctx["challenge"])
            session_id = self._ensure_session(addr, ctx)
            self._emit_auth_event(addr, session_id, creds)
            header = self._smb2_header(_SMB2_COM_SESSION_SETUP, _STATUS_LOGON_FAILURE,
                                       payload, ctx["smb2_session_id"])
            return bytes(header) + self._smb2_error_body()

        return self._smb2_session_setup_response(
            payload, _STATUS_MORE_PROCESSING, self._challenge_token(ctx),
            ctx["smb2_session_id"],
        )

    def _smb2_session_setup_response(self, request: bytes, status: int,
                                     security_blob: bytes,
                                     session_id: int = 0) -> bytes:
        """Build SMB2 session setup response (8 fixed bytes + buffer)."""
        header = self._smb2_header(_SMB2_COM_SESSION_SETUP, status, request, session_id)
        body = struct.pack("<HHHH", 9, 0, 64 + 8, len(security_blob))
        return bytes(header) + body + security_blob

    def _smb2_tree_connect(self, payload: bytes, addr: tuple,
                           ctx: dict) -> bytes:
        """Handle SMB2 tree connect — log and reject."""
        share_name = self._extract_tree_path(payload)
        session_id = self._ensure_session(addr, ctx)
        self._emit_share_event(addr, session_id, share_name)

        header = self._smb2_header(_SMB2_COM_TREE_CONNECT, _STATUS_BAD_NETWORK_NAME,
                                   payload, ctx["smb2_session_id"])
        return bytes(header) + self._smb2_error_body()

    # ------------------------------------------------------------------
    # NTLMSSP helpers
    # ------------------------------------------------------------------

    def _build_spnego_init(self) -> bytes:
        """Build the GSS-API/SPNEGO NegTokenInit token advertising NTLMSSP."""
        return _spnego_neg_token_init()

    @staticmethod
    def _is_spnego(payload: bytes) -> bool:
        """Whether the client wrapped its NTLMSSP token in SPNEGO."""
        idx = payload.find(_NTLMSSP_SIGNATURE)
        if idx < 0:
            return True
        # Inside SPNEGO the NTLMSSP token is the content of a DER OCTET
        # STRING, so it is immediately preceded by 04 <len>, 04 81 <len>
        # or 04 82 <len16>.  A raw token is preceded by SMB fields.
        return (
            (idx >= 2 and payload[idx - 2] == 0x04 and payload[idx - 1] < 0x80)
            or (idx >= 3 and payload[idx - 3] == 0x04 and payload[idx - 2] == 0x81)
            or (idx >= 4 and payload[idx - 4] == 0x04 and payload[idx - 3] == 0x82)
        )

    def _challenge_token(self, ctx: dict) -> bytes:
        """The NTLM CHALLENGE, in SPNEGO if the client used SPNEGO."""
        challenge = self._build_ntlmssp_challenge(ctx["challenge"])
        if ctx.get("spnego", True):
            return _spnego_neg_token_resp(challenge, state=1)
        return challenge

    def _build_ntlmssp_challenge(self, challenge: bytes | None = None) -> bytes:
        """Build NTLMSSP Type 2 (challenge) message."""
        if challenge is None:
            challenge = os.urandom(8)
        target_name = self.domain.encode("utf-16-le")

        # Target info (AV pairs)
        target_info = bytearray()
        domain_bytes = self.domain.encode("utf-16-le")
        target_info.extend(struct.pack("<HH", 0x0002, len(domain_bytes)))   # NbDomainName
        target_info.extend(domain_bytes)
        server_bytes = self.server_name.encode("utf-16-le")
        target_info.extend(struct.pack("<HH", 0x0001, len(server_bytes)))   # NbComputerName
        target_info.extend(server_bytes)
        target_info.extend(struct.pack("<HHQ", 0x0007, 8, _filetime_now()))  # Timestamp
        target_info.extend(struct.pack("<HH", 0x0000, 0))                   # EOL

        target_name_offset = 56  # header (48) + version (8)
        target_info_offset = target_name_offset + len(target_name)

        msg = bytearray(_NTLMSSP_SIGNATURE)
        msg.extend(struct.pack("<I", _NTLMSSP_CHALLENGE))
        msg.extend(struct.pack("<HHI", len(target_name), len(target_name), target_name_offset))
        msg.extend(struct.pack("<I", _NTLMSSP_FLAGS | 0x02000000))  # + NEGOTIATE_VERSION
        msg.extend(challenge)
        msg.extend(b"\x00" * 8)  # reserved
        msg.extend(struct.pack("<HHI", len(target_info), len(target_info), target_info_offset))
        msg.extend(struct.pack("<BBHBBBB", 10, 0, 14393, 0, 0, 0, 15))  # version: 10.0.14393
        msg.extend(target_name)
        msg.extend(target_info)
        return bytes(msg)

    def _find_ntlmssp_type(self, payload: bytes) -> int | None:
        """Find NTLMSSP message type in an SMB payload."""
        idx = payload.find(_NTLMSSP_SIGNATURE)
        if idx < 0 or idx + 12 > len(payload):
            return None
        return struct.unpack_from("<I", payload, idx + 8)[0]

    def _parse_ntlmssp_auth(self, payload: bytes, challenge: bytes | None = None) -> dict:
        """Parse NTLMSSP Type 3 (authenticate) and extract credentials.

        When *challenge* (the server challenge sent on this connection) is
        given, the client's response is also returned as a hashcat-format
        NetNTLMv1/v2 hash in ``ntlm_hash`` (mode 5500 / 5600).
        """
        creds: dict = {
            "domain": "",
            "username": "",
            "workstation": "",
        }

        idx = payload.find(_NTLMSSP_SIGNATURE)
        if idx < 0 or idx + 52 > len(payload):
            return creds

        base = idx

        def field(offset: int) -> bytes:
            length, _, off = struct.unpack_from("<HHI", payload, base + offset)
            start = base + off
            if length == 0 or start + length > len(payload):
                return b""
            return payload[start:start + length]

        try:
            lm = field(12)
            nt = field(20)
            creds["domain"] = field(28).decode("utf-16-le", errors="replace")
            creds["username"] = field(36).decode("utf-16-le", errors="replace")
            creds["workstation"] = field(44).decode("utf-16-le", errors="replace")
        except (struct.error, UnicodeDecodeError):
            return creds

        if challenge and creds["username"] and nt:
            user, dom = creds["username"], creds["domain"]
            if len(nt) > 24:
                creds["ntlm_version"] = "NetNTLMv2"
                creds["ntlm_hash"] = (
                    f"{user}::{dom}:{challenge.hex()}:{nt[:16].hex()}:{nt[16:].hex()}"
                )
            elif len(nt) == 24:
                creds["ntlm_version"] = "NetNTLMv1"
                creds["ntlm_hash"] = (
                    f"{user}::{dom}:{lm.hex()}:{nt.hex()}:{challenge.hex()}"
                )

        return creds

    def _extract_tree_path(self, payload: bytes) -> str:
        """Try to extract the share path from a tree connect request."""
        # Look for \\server\share pattern in UTF-16LE
        try:
            marker = b"\x5c\x00\x5c\x00"  # \\  in UTF-16LE
            idx = payload.find(marker)
            if idx >= 0:
                end = payload.find(b"\x00\x00\x00", idx)
                if end > idx:
                    raw = payload[idx:end + 1]  # include one null for alignment
                else:
                    raw = payload[idx:min(idx + 256, len(payload))]
                return raw.decode("utf-16-le", errors="replace").rstrip("\x00")[:256]
        except Exception:
            pass
        return "unknown"

    # ------------------------------------------------------------------
    # Event emission
    # ------------------------------------------------------------------

    def _emit_connection_event(self, addr: tuple, ctx: dict,
                               smb_version: str) -> None:
        safe_process_event(self.event_processor, {
            "event_type": "connection",
            "protocol": "smb",
            "source_ip": addr[0],
            "source_port": addr[1],
            "destination_port": self.port,
            "severity": "low",
            "session_id": ctx["session_id"],
            "details": {
                "smb_version": smb_version,
                "server_name": self.server_name,
            },
        })

    def _emit_auth_event(self, addr: tuple, session_id: str | None,
                         creds: dict) -> None:
        logger.info(
            "SMB auth  domain=%s  user=%s  workstation=%s  from=%s",
            creds.get("domain", ""),
            creds.get("username", ""),
            creds.get("workstation", ""),
            addr[0],
        )

        details = {
            "domain": creds.get("domain", ""),
            "username": creds.get("username", ""),
            "workstation": creds.get("workstation", ""),
        }
        if creds.get("ntlm_hash"):
            details["ntlm_version"] = creds["ntlm_version"]
            details["ntlm_hash"] = creds["ntlm_hash"]

        safe_process_event(self.event_processor, {
            "event_type": "authentication",
            "protocol": "smb",
            "source_ip": addr[0],
            "source_port": addr[1],
            "destination_port": self.port,
            "severity": classify_auth_severity(creds.get("username", ""), None),
            "session_id": session_id,
            "details": details,
        })

        if self.session_recorder and session_id:
            self.session_recorder.record_command(
                session_id,
                f"NTLMSSP_AUTH domain={creds.get('domain', '')} user={creds.get('username', '')}",
                datetime.now(timezone.utc),
                output="STATUS_LOGON_FAILURE (0xC000006D)",
            )

    def _emit_share_event(self, addr: tuple, session_id: str | None,
                          share_name: str) -> None:
        logger.info("SMB share access  share=%s  from=%s", share_name, addr[0])

        safe_process_event(self.event_processor, {
            "event_type": "share_access",
            "protocol": "smb",
            "source_ip": addr[0],
            "source_port": addr[1],
            "destination_port": self.port,
            "severity": "medium",
            "session_id": session_id,
            "details": {"share_name": share_name},
        })

        if self.session_recorder and session_id:
            self.session_recorder.record_command(
                session_id,
                f"TREE_CONNECT {share_name}",
                datetime.now(timezone.utc),
                output="STATUS_BAD_NETWORK_NAME (0xC00000CC)",
            )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _recv_exact(sock: socket.socket, length: int) -> bytes | None:
        """Receive exactly *length* bytes or return None on failure."""
        try:
            return recv_exact(sock, length, Deadline(SESSION_SECONDS, IDLE_SECONDS))
        except OSError:
            return None
