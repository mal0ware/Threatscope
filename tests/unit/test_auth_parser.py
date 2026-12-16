"""Tests for auth.log parser."""

import pytest

from agent.parsers.auth import AuthLogParser
from agent.parsers.base import Severity

_SSH_FAILED = (
    "Apr  9 14:22:01 server sshd[1234]: "
    "Failed password for admin from 192.168.1.100 port 54321 ssh2"
)
_SSH_FAILED_INVALID = (
    "Apr  9 14:22:01 server sshd[1234]: "
    "Failed password for invalid user test from 10.0.0.1 port 60000 ssh2"
)
_SSH_PUBKEY = (
    "Apr  9 14:22:01 server sshd[1234]: "
    "Accepted publickey for deploy from 10.0.0.5 port 22 ssh2"
)
_SSH_ACCEPT_PW = (
    "Apr  9 14:22:01 server sshd[5678]: "
    "Accepted password for root from 192.168.1.1 port 43210 ssh2"
)
_SUDO = (
    "Apr  9 14:22:01 server sudo: admin : "
    "TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/apt update"
)
_INVALID_USER = (
    "Apr  9 03:12:45 server sshd[9999]: "
    "Invalid user oracle from 45.33.32.156 port 51234"
)
_MAX_AUTH = (
    "Apr  9 03:12:45 server sshd[9999]: "
    "maximum authentication attempts exceeded "
    "for admin from 45.33.32.156 port 51234 ssh2"
)


@pytest.fixture
def parser():
    return AuthLogParser()


class TestSSHFailed:
    def test_extracts_fields(self, parser):
        event = parser.parse_line(_SSH_FAILED)

        assert event is not None
        assert event.event_type == "ssh_failed"
        assert event.severity == Severity.MEDIUM
        assert event.source_ip == "192.168.1.100"
        assert event.dest_port == 22
        assert event.metadata["username"] == "admin"
        assert event.metadata["port"] == 54321

    def test_invalid_user_prefix(self, parser):
        event = parser.parse_line(_SSH_FAILED_INVALID)

        assert event is not None
        assert event.event_type == "ssh_failed"
        assert event.source_ip == "10.0.0.1"


class TestSSHSuccess:
    def test_publickey(self, parser):
        event = parser.parse_line(_SSH_PUBKEY)

        assert event is not None
        assert event.event_type == "ssh_success"
        assert event.severity == Severity.INFO
        assert event.source_ip == "10.0.0.5"
        assert event.metadata["username"] == "deploy"

    def test_password(self, parser):
        event = parser.parse_line(_SSH_ACCEPT_PW)

        assert event is not None
        assert event.event_type == "ssh_success"
        assert event.metadata["username"] == "root"


class TestSudo:
    def test_command_extraction(self, parser):
        event = parser.parse_line(_SUDO)

        assert event is not None
        assert event.event_type == "sudo_command"
        assert event.severity == Severity.LOW
        assert event.metadata["username"] == "admin"
        assert "/usr/bin/apt update" in event.metadata["command"]


class TestInvalidUser:
    def test_invalid_user_attempt(self, parser):
        event = parser.parse_line(_INVALID_USER)

        assert event is not None
        assert event.event_type == "ssh_invalid_user"
        assert event.severity == Severity.MEDIUM
        assert event.source_ip == "45.33.32.156"
        assert event.metadata["username"] == "oracle"


class TestBruteForce:
    def test_max_auth_exceeded(self, parser):
        event = parser.parse_line(_MAX_AUTH)

        assert event is not None
        assert event.event_type == "ssh_brute_force"
        assert event.severity == Severity.HIGH
        assert event.source_ip == "45.33.32.156"


class TestEdgeCases:
    def test_unrecognized_line_returns_none(self, parser):
        assert parser.parse_line("some random log output") is None

    def test_empty_string_returns_none(self, parser):
        assert parser.parse_line("") is None

    def test_event_immutability(self, parser):
        event = parser.parse_line(_SSH_FAILED)
        with pytest.raises(AttributeError):
            event.severity = Severity.CRITICAL


class TestSudoFailures:
    def test_pam_failure_is_sudo_failed(self, parser):
        line = (
            "Apr  9 14:22:01 server sudo: pam_unix(sudo:auth): authentication failure; "
            "logname=dave uid=1004 euid=0 tty=/dev/pts/3 ruser=dave rhost=  user=dave"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == "sudo_failed"
        assert event.metadata["username"] == "dave"

    def test_incorrect_password_summary_is_not_a_success(self, parser):
        """This line contains COMMAND= but sudo refused it."""
        line = (
            "Apr  9 14:22:01 server sudo:     dave : 3 incorrect password attempts ; "
            "TTY=pts/3 ; PWD=/home/dave ; USER=root ; COMMAND=/bin/bash"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == "sudo_failed"
        assert event.metadata["username"] == "dave"
        assert event.metadata["reason"] == "bad_password"
        assert event.metadata["command"] == "/bin/bash"

    def test_not_in_sudoers(self, parser):
        line = (
            "Apr  9 14:22:01 server sudo: www-data : user NOT in sudoers ; TTY=unknown ; "
            "PWD=/var/www ; USER=root ; COMMAND=/bin/sh"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == "sudo_failed"
        assert event.metadata["reason"] == "not_in_sudoers"

    def test_sudo_with_pid_tag(self, parser):
        line = (
            "Apr  9 14:22:01 server sudo[4321]:    admin : TTY=pts/0 ; PWD=/root ; "
            "USER=root ; COMMAND=/usr/bin/id"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == "sudo_command"
        assert event.metadata["username"] == "admin"


class TestSSHVariants:
    def test_ipv6_failed_password(self, parser):
        line = (
            "Apr  9 14:22:01 server sshd[1234]: Failed password for root "
            "from 2a03:b0c0:3:d0::1b4f:6001 port 54321 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == "ssh_failed"
        assert event.source_ip == "2a03:b0c0:3:d0::1b4f:6001"
        assert event.metadata["port"] == 54321

    def test_ipv6_accepted(self, parser):
        line = (
            "Apr  9 14:22:01 server sshd[1234]: Accepted publickey for deploy "
            "from fe80::1 port 40000 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == "ssh_success"
        assert event.source_ip == "fe80::1"

    def test_keyboard_interactive_failure(self, parser):
        line = (
            "Apr  9 14:22:01 server sshd[1234]: Failed keyboard-interactive/pam for "
            "invalid user admin from 77.90.185.14 port 50000 ssh2"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == "ssh_failed"
        assert event.metadata["username"] == "admin"

    def test_max_auth_with_error_prefix(self, parser):
        line = (
            "Apr  9 03:12:45 server sshd[9999]: error: maximum authentication attempts "
            "exceeded for root from 45.33.32.156 port 51234 ssh2 [preauth]"
        )
        event = parser.parse_line(line)

        assert event is not None
        assert event.event_type == "ssh_brute_force"
        assert event.source_ip == "45.33.32.156"
