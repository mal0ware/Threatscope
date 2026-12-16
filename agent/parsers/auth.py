"""Parser for /var/log/auth.log — SSH, sudo, PAM events."""

from __future__ import annotations

import re
from datetime import datetime

from .base import LogParser, NormalizedEvent, Severity

__all__ = ["AuthLogParser"]

_TIMESTAMP_RE = r"(\w+\s+\d+\s+[\d:]+)"
_HOST_RE = r"\S+"
_SSHD_RE = rf"{_TIMESTAMP_RE}\s+{_HOST_RE}\s+sshd\[\d+\]:\s+"


class AuthLogParser(LogParser):
    """Parses /var/log/auth.log for SSH, sudo, and PAM events.

    Supports detection of:
    - Failed/successful SSH authentication
    - sudo command execution and refused sudo attempts
    - Brute-force threshold violations
    - Invalid user enumeration attempts
    """

    _SSH_FAILED = re.compile(
        _SSHD_RE + r"Failed password for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)"
    )
    _SSH_SUCCESS = re.compile(
        _SSHD_RE + r"Accepted (?:password|publickey) for (\S+) from ([\d.]+) port (\d+)"
    )
    _SSH_INVALID_USER = re.compile(
        _SSHD_RE + r"Invalid user (\S+) from ([\d.]+) port (\d+)"
    )
    _SUDO_CMD = re.compile(
        rf"{_TIMESTAMP_RE}\s+{_HOST_RE}\s+sudo(?:\[\d+\])?:\s+(\S+)\s+:.*COMMAND=(.*)"
    )
    # sudo's own summary of a refused attempt. These lines also carry
    # COMMAND=, so they must be matched before _SUDO_CMD.
    _SUDO_REFUSED = re.compile(
        rf"{_TIMESTAMP_RE}\s+{_HOST_RE}\s+sudo(?:\[\d+\])?:\s+(\S+)\s+:\s+"
        r"(\d+ incorrect password attempts?|user NOT in sudoers)"
        r"(?:.*COMMAND=(.*))?"
    )
    # One PAM line per mistyped sudo password.
    _SUDO_PAM_FAILURE = re.compile(
        rf"{_TIMESTAMP_RE}\s+{_HOST_RE}\s+sudo(?:\[\d+\])?:\s+"
        r"pam_unix\(sudo:auth\): authentication failure;(.*)"
    )
    _SSH_MAX_AUTH = re.compile(
        _SSHD_RE
        + r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) from ([\d.]+)"
    )

    @staticmethod
    def _parse_timestamp(ts_str: str) -> datetime:
        year = datetime.now().year
        return datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")

    def parse_line(self, line: str) -> NormalizedEvent | None:
        if m := self._SSH_FAILED.search(line):
            return NormalizedEvent(
                timestamp=self._parse_timestamp(m.group(1)),
                source="auth",
                event_type="ssh_failed",
                severity=Severity.MEDIUM,
                raw_message=line.strip(),
                source_ip=m.group(3),
                dest_port=22,
                metadata={"username": m.group(2), "port": int(m.group(4))},
            )

        if m := self._SSH_SUCCESS.search(line):
            return NormalizedEvent(
                timestamp=self._parse_timestamp(m.group(1)),
                source="auth",
                event_type="ssh_success",
                severity=Severity.INFO,
                raw_message=line.strip(),
                source_ip=m.group(3),
                dest_port=22,
                metadata={"username": m.group(2), "port": int(m.group(4))},
            )

        if m := self._SSH_INVALID_USER.search(line):
            return NormalizedEvent(
                timestamp=self._parse_timestamp(m.group(1)),
                source="auth",
                event_type="ssh_invalid_user",
                severity=Severity.MEDIUM,
                raw_message=line.strip(),
                source_ip=m.group(3),
                dest_port=22,
                metadata={"username": m.group(2), "port": int(m.group(4))},
            )

        if m := self._SUDO_REFUSED.search(line):
            reason = "not_in_sudoers" if "NOT in sudoers" in m.group(3) else "bad_password"
            metadata: dict[str, object] = {"username": m.group(2), "reason": reason}
            if m.group(4):
                metadata["command"] = m.group(4).strip()
            return NormalizedEvent(
                timestamp=self._parse_timestamp(m.group(1)),
                source="auth",
                event_type="sudo_failed",
                severity=Severity.MEDIUM,
                raw_message=line.strip(),
                metadata=metadata,
            )

        if m := self._SUDO_PAM_FAILURE.search(line):
            fields = dict(re.findall(r"(\w+)=(\S*)", m.group(2)))
            user = fields.get("ruser") or fields.get("logname") or fields.get("user") or "unknown"
            return NormalizedEvent(
                timestamp=self._parse_timestamp(m.group(1)),
                source="auth",
                event_type="sudo_failed",
                severity=Severity.MEDIUM,
                raw_message=line.strip(),
                metadata={"username": user, "reason": "bad_password"},
            )

        if m := self._SUDO_CMD.search(line):
            return NormalizedEvent(
                timestamp=self._parse_timestamp(m.group(1)),
                source="auth",
                event_type="sudo_command",
                severity=Severity.LOW,
                raw_message=line.strip(),
                metadata={"username": m.group(2), "command": m.group(3).strip()},
            )

        if m := self._SSH_MAX_AUTH.search(line):
            return NormalizedEvent(
                timestamp=self._parse_timestamp(m.group(1)),
                source="auth",
                event_type="ssh_brute_force",
                severity=Severity.HIGH,
                raw_message=line.strip(),
                source_ip=m.group(3),
                dest_port=22,
                metadata={"username": m.group(2)},
            )

        return None
