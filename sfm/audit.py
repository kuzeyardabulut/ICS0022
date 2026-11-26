"""
Structured audit logging.

Every security-relevant event is written as one JSON object per line, so the
log can be parsed by monitoring tools. Each record contains:

  ts       ISO-8601 timestamp with UTC offset
  level    INFO / WARNING / ERROR
  event    event name, e.g. "encrypt", "auth", "delete"
  outcome  "success", "failure" or "start"
  session  random identifier of this sfm invocation (correlates its records)
  user     login name of the running user, plus numeric uid
  src      source address: the SSH client address if the user is connected
           over SSH, otherwise "local"
  command  the sfm sub-command
  file / output / bytes / reason   optional context

Secrets (passwords, keys, plaintext) are NEVER passed to this module. Values are
additionally length-limited and stripped of control characters, so a crafted
file name cannot inject fake log lines.

Log destination: ``~/.config/sfm/audit.log`` (or ``$SFM_HOME/audit.log``),
created with mode 0600 inside a 0700 directory. An existing log must be a
regular file owned by the running user; its mode is reset to 0600.
"""
import json
import logging
import os
import secrets
import stat
import time
from pathlib import Path

_ALLOWED_FIELDS = ("command", "file", "output", "bytes", "reason")
_MAX_FIELD_LEN = 512

SESSION_ID = secrets.token_hex(8)


def _user_name() -> str:
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError):
        return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"


def _source_address() -> str:
    """Return the remote address for SSH sessions, else "local".

    SSH_CONNECTION is "client_ip client_port server_ip server_port"; SSH_CLIENT
    is "client_ip client_port server_port". Only the first token is used and
    it is validated as an IP address before being logged.
    """
    import ipaddress
    for var in ("SSH_CONNECTION", "SSH_CLIENT"):
        raw = os.environ.get(var, "").split()
        if raw:
            try:
                return str(ipaddress.ip_address(raw[0]))
            except ValueError:
                return "invalid"
    return "local"


def _clean(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    text = str(value)
    text = "".join(ch if ch.isprintable() else "?" for ch in text)
    if len(text) > _MAX_FIELD_LEN:
        text = text[:_MAX_FIELD_LEN] + "..."
    return text


class _JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(record.created)),
            "level": record.levelname,
            "event": getattr(record, "event", "unknown"),
            "outcome": getattr(record, "outcome", "info"),
            "session": SESSION_ID,
            "user": _user_name(),
            "uid": os.getuid(),
            "src": _source_address(),
        }
        for key in _ALLOWED_FIELDS:
            val = getattr(record, key, None)
            if val is not None:
                entry[key] = _clean(val)
        return json.dumps(entry, ensure_ascii=True)


def log_path() -> Path:
    home = os.environ.get("SFM_HOME")
    base = Path(home) if home else Path.home() / ".config" / "sfm"
    return base / "audit.log"


_logger: logging.Logger | None = None


def get_logger() -> logging.Logger:
    global _logger
    if _logger is not None:
        return _logger
    _logger = logging.getLogger("sfm.audit")
    _logger.setLevel(logging.INFO)
    _logger.propagate = False
    path = log_path()
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            st = os.fstat(fd)
            # Only append to a regular file we own; force mode 0600 in case an
            # older log was created with looser permissions.
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                raise OSError("unsafe audit log")
            if stat.S_IMODE(st.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
        except OSError:
            os.close(fd)
            raise
        handler = logging.StreamHandler(os.fdopen(fd, "a", encoding="utf-8"))
        handler.setFormatter(_JSONFormatter())
        _logger.addHandler(handler)
    except OSError:
        # Logging must never break the tool (or reveal why it failed).
        _logger.addHandler(logging.NullHandler())
    return _logger


def log_event(event: str, outcome: str, *, level: int = logging.INFO, **fields) -> None:
    unknown = set(fields) - set(_ALLOWED_FIELDS)
    if unknown:
        raise ValueError(f"audit field(s) not allowed: {sorted(unknown)}")
    logger = get_logger()
    record = logger.makeRecord("sfm.audit", level, "", 0, event, (), None)
    record.event = event
    record.outcome = outcome
    for k, v in fields.items():
        setattr(record, k, v)
    logger.handle(record)
    for h in logger.handlers:
        h.flush()


def reset():
    global _logger
    if _logger is not None:
        for h in _logger.handlers[:]:
            _logger.removeHandler(h)
            h.close()
        _logger = None
