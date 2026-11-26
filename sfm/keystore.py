"""
Keystore: holds the random 256-bit master key (MK), wrapped with a KEK that is
derived from the master password with Argon2id.

keystore.json
  {"version": 1,
   "kdf":  {"alg": "argon2id", "salt": b64, "t": 3, "m": 65536, "p": 4},
   "wrap": {"nonce": b64, "ct": b64}}      # AES-256-GCM(KEK, MK)

The version and KDF parameters are authenticated as associated data, so editing
them makes unwrapping fail.

Authentication: the password is never stored, not even as a hash. Argon2id
turns password + random 128-bit salt into the KEK, and the KEK must
successfully unwrap (AES-256-GCM decrypt + authenticate) the master key. This
is a salted, memory-hard password verifier: a wrong password fails the GCM tag
check, and the result is the same for "wrong password" and "tampered keystore".

The keystore is read with O_NOFOLLOW, must be a regular file owned by the
running user, must not be group/world-writable and is size-limited.
"""
import base64
import json
import logging
import os
from pathlib import Path

from . import audit, crypto
from .errors import AuthError, SFMError
from .fileio import atomic_write_bytes, read_private_file

VERSION = 1
MAX_KEYSTORE_SIZE = 64 * 1024


def default_path() -> Path:
    home = os.environ.get("SFM_HOME")
    base = Path(home) if home else Path.home() / ".config" / "sfm"
    return base / "keystore.json"


def _b64e(b): return base64.b64encode(b).decode()
def _b64d(s): return base64.b64decode(s, validate=True)


def _aad(kdf: dict) -> bytes:
    return json.dumps({"version": VERSION, "kdf": kdf}, sort_keys=True).encode()


def create(path: Path, password: str, kdf_params=None) -> None:
    if path.exists():
        raise SFMError(f"keystore already exists at {path}")
    params = dict(kdf_params or crypto.DEFAULT_KDF)
    kdf = {"alg": "argon2id", "salt": _b64e(crypto.random_bytes(16)), **params}
    mk = bytearray(crypto.random_bytes(crypto.KEY_SIZE))
    try:
        _write(path, kdf, mk, password, overwrite=False)   # never replace an existing keystore
    finally:
        crypto.wipe(mk)


def _write(path: Path, kdf: dict, mk: bytearray, password: str, *, overwrite: bool) -> None:
    kek = crypto.derive_kek(password, _b64d(kdf["salt"]), kdf["t"], kdf["m"], kdf["p"])
    nonce = crypto.random_bytes(crypto.NONCE_SIZE)
    ct = crypto.seal(kek, nonce, bytes(mk), _aad(kdf))
    crypto.wipe(kek)
    doc = {"version": VERSION, "kdf": kdf, "wrap": {"nonce": _b64e(nonce), "ct": _b64e(ct)}}
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write_bytes(path, json.dumps(doc, indent=2).encode(), overwrite=overwrite)


def _load(path: Path) -> dict:
    if not os.path.lexists(path):
        raise SFMError("no keystore found - run 'sfm init' first")
    raw = read_private_file(path, MAX_KEYSTORE_SIZE)
    try:
        doc = json.loads(raw.decode("utf-8"))
        kdf = doc["kdf"]
        if doc["version"] != VERSION or kdf["alg"] != "argon2id":
            raise ValueError
        for k in ("t", "m", "p"):
            if not isinstance(kdf[k], int) or isinstance(kdf[k], bool):
                raise ValueError
        if len(_b64d(kdf["salt"])) < 16:
            raise ValueError
        if len(_b64d(doc["wrap"]["nonce"])) != crypto.NONCE_SIZE:
            raise ValueError
    except Exception:
        raise SFMError("keystore file is malformed") from None
    for k, minimum in crypto.MIN_KDF.items():
        if kdf[k] < minimum:
            raise SFMError("keystore KDF parameters are below the allowed minimum")
    for k, maximum in crypto.MAX_KDF.items():
        if kdf[k] > maximum:
            raise SFMError("keystore KDF parameters are above the allowed maximum")
    return doc


def unlock(path: Path, password: str) -> bytearray:
    """Return the master key, or raise AuthError."""
    doc = _load(path)
    kdf = doc["kdf"]
    kek = crypto.derive_kek(password, _b64d(kdf["salt"]), kdf["t"], kdf["m"], kdf["p"])
    try:
        mk = crypto.open_(kek, _b64d(doc["wrap"]["nonce"]), _b64d(doc["wrap"]["ct"]), _aad(kdf))
    except crypto.InvalidTag:
        audit.log_event("auth", "failure", level=logging.WARNING,
                        reason="wrong master password or keystore was modified")
        crypto.auth_failure_delay()
        raise AuthError("wrong master password or keystore was modified") from None
    finally:
        crypto.wipe(kek)
    audit.log_event("auth", "success")
    return bytearray(mk)


def change_password(path: Path, old: str, new: str) -> None:
    """Re-wrap the same master key: no file needs to be re-encrypted."""
    mk = unlock(path, old)
    kdf = dict(_load(path)["kdf"])
    kdf["salt"] = _b64e(crypto.random_bytes(16))       # fresh salt
    try:
        _write(path, kdf, mk, new, overwrite=True)
    finally:
        crypto.wipe(mk)
