"""Shared rule constants for the ACID and SOLID checks."""

from __future__ import annotations

import re

_DB_MUTATION_ATTRS: frozenset[str] = frozenset({"commit", "flush", "add", "with_for_update"})


_EXT_IO_PREFIXES: tuple[str, ...] = ("httpx.", "requests.", "smtplib.", "subprocess.")


_SEND_IO_KEYWORDS: tuple[str, ...] = ("email", "mail", "webhook", "sms")


_TOCTOU_ATTRS: frozenset[str] = frozenset(
    {"status", "reversed_by", "failed_login_count", "balance"}
)


_ROUNDTRIP_ATTRS: frozenset[str] = frozenset({"execute", "get", "scalar", "scalars"})


_DB_OBJ_NAMES: frozenset[str] = frozenset({"db", "session", "sess", "conn", "tx", "uow"})


_DIRECT_DB_FUNCS: frozenset[str] = frozenset({"select", "insert", "update", "delete"})


_DIRECT_DB_METHODS: frozenset[str] = frozenset({"execute", "add", "commit", "flush", "delete"})


_SET_CONFIG_FALSE_RE: re.Pattern[str] = re.compile(
    r"set_config\s*\(\s*['\"][^'\"]+['\"]\s*,[^,]+,\s*false\s*\)",
    re.IGNORECASE,
)
