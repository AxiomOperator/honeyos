"""Tests for the login acceptance policy shared by SSH, Telnet and FTP."""

from services.protocols import auth_policy
from services.protocols.auth_policy import MAX_ATTEMPTS_PER_CONNECTION, AuthGate, new_gate


def test_always_and_never():
    assert AuthGate("always", 1).attempt("root", "x")
    never = AuthGate("never", 1)
    assert not any(never.attempt("root", str(i)) for i in range(MAX_ATTEMPTS_PER_CONNECTION))
    assert never.exhausted


def test_after_n_accepts_on_nth_attempt():
    gate = AuthGate("after_n", 3)
    assert [gate.attempt("root", "p") for _ in range(3)] == [False, False, True]
    assert gate.accepted and gate.attempts == 3 and not gate.exhausted


def test_wordlist():
    words = auth_policy.common_passwords()
    assert "123456" in words and len(words) > 100
    assert not any(w.startswith("#") for w in words)
    gate = AuthGate("wordlist", 1)
    assert not gate.attempt("root", "x9!Qz-unlikely-pass")
    assert gate.attempt("root", "123456")


def test_new_gate_range_and_config_override():
    for _ in range(50):
        gate = new_gate("ssh", {"auth_policy": "after_n", "auth_min_attempts": 2,
                                "auth_max_attempts": 4})
        assert gate.policy == "after_n" and 2 <= gate.accept_on <= 4
    assert new_gate("ftp", {"auth_policy": "never"}).policy == "never"


def test_unknown_policy_falls_back():
    assert new_gate("telnet", {"auth_policy": "bogus"}).policy == "after_n"


def test_bounds_are_clamped():
    gate = new_gate("ssh", {"auth_policy": "after_n", "auth_min_attempts": 50,
                            "auth_max_attempts": 99})
    assert gate.accept_on == MAX_ATTEMPTS_PER_CONNECTION
