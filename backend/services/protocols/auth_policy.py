"""
When a fake login succeeds.

Accepting the very first password is a well-known honeypot tell: no real
server lets every bot in on its first guess.  A policy decides, per
connection, which attempt is accepted:

* ``after_n``  -- accept on attempt N, N drawn per connection between the
  configured min and max (default 2-4);
* ``wordlist`` -- accept only passwords from the bundled common-password
  list (``data/common_passwords.txt``), like a box with a weak password;
* ``always``   -- accept everything (the old behaviour);
* ``never``    -- reject everything (capture credentials only).

Every attempt is recorded by the honeypot whatever the policy says; the
policy only decides what the client is told.
"""

from __future__ import annotations

import logging
import os
import secrets
from functools import lru_cache

logger = logging.getLogger(__name__)

POLICIES = ("after_n", "wordlist", "always", "never")
DEFAULT_POLICY = "after_n"
# Upper bound on attempts per connection before a protocol hangs up.
MAX_ATTEMPTS_PER_CONNECTION = 6

_WORDLIST_PATH = os.path.join(os.path.dirname(__file__), "data", "common_passwords.txt")


@lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    """The bundled common-password list."""
    try:
        with open(_WORDLIST_PATH, encoding="utf-8") as fh:
            return frozenset(line.strip() for line in fh
                             if line.strip() and not line.startswith("#"))
    except OSError:  # pragma: no cover - packaging error
        logger.error("Common-password list missing at %s", _WORDLIST_PATH)
        return frozenset()


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _config_attr(name: str, default):
    try:
        from config import Config
        return getattr(Config, name, default)
    except Exception:  # pragma: no cover
        return default


class AuthGate:
    """Per-connection login decision.  Not thread-safe (one per connection)."""

    def __init__(self, policy: str, accept_on: int) -> None:
        self.policy = policy
        self.accept_on = accept_on
        self.attempts = 0
        self.accepted = False

    def attempt(self, username: str, password: str) -> bool:
        """Count one attempt and return True if it is accepted."""
        self.attempts += 1
        if self.accepted:
            return True
        if self.policy == "always":
            ok = True
        elif self.policy == "never":
            ok = False
        elif self.policy == "wordlist":
            ok = password in common_passwords()
        else:  # after_n
            ok = self.attempts >= self.accept_on
        self.accepted = ok
        return ok

    @property
    def exhausted(self) -> bool:
        """True once the client has used up its attempts (hang up)."""
        return not self.accepted and self.attempts >= MAX_ATTEMPTS_PER_CONNECTION


def new_gate(protocol: str, config: dict | None = None) -> AuthGate:
    """A gate for one connection to *protocol*.

    The policy comes from the honeypot's config (``auth_policy``) if set,
    else ``<PROTOCOL>_AUTH_POLICY`` (Telnet and FTP default to the SSH
    policy), else ``after_n``.
    """
    cfg = config or {}
    policy = str(cfg.get("auth_policy") or "").strip().lower()
    if not policy:
        policy = str(_config_attr(f"{protocol.upper()}_AUTH_POLICY", "")
                     or os.environ.get(f"{protocol.upper()}_AUTH_POLICY", "")
                     or _config_attr("SSH_AUTH_POLICY", DEFAULT_POLICY)).strip().lower()
    if policy not in POLICIES:
        logger.warning("Unknown auth policy %r for %s; using %s", policy, protocol, DEFAULT_POLICY)
        policy = DEFAULT_POLICY

    lo = int(cfg.get("auth_min_attempts") or _config_attr("SSH_AUTH_MIN_ATTEMPTS",
                                                          _int_env("SSH_AUTH_MIN_ATTEMPTS", 2)))
    hi = int(cfg.get("auth_max_attempts") or _config_attr("SSH_AUTH_MAX_ATTEMPTS",
                                                          _int_env("SSH_AUTH_MAX_ATTEMPTS", 4)))
    lo = max(1, min(lo, MAX_ATTEMPTS_PER_CONNECTION))
    hi = max(lo, min(hi, MAX_ATTEMPTS_PER_CONNECTION))
    accept_on = lo + secrets.randbelow(hi - lo + 1)
    return AuthGate(policy, accept_on)
