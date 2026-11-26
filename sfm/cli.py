"""
Command-line interface.

  sfm init                                   create the keystore (new master password)
  sfm encrypt FILE [-o OUT] [--force] [--shred]
  sfm decrypt FILE.sfm [-o OUT] [--force]
  sfm verify FILE.sfm                        check integrity without writing plaintext
  sfm info FILE.sfm                          show header metadata
  sfm delete FILE [--passes N] [--yes]       securely delete a file
  sfm passwd                                 change the master password

Every command except `init` requires the master password. Passwords are only
ever read with getpass (no echo) - never from arguments or environment
variables, so they don't end up in shell history or `ps` output.

All arguments are validated before any key is derived or any file is touched.
"""
import argparse
import getpass
import io
import logging
import sys
import unicodedata
from pathlib import Path

from . import __version__, audit, fileformat, keystore
from .crypto import SecureBuffer
from .errors import SFMError
from .fileio import MAX_PASSES, open_input, safe_output, secure_delete

MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 1024
COMMON = {"password1234", "123456789012", "qwertyuiop12", "passwordpassword",
          "letmeinletmein", "iloveyou1234", "administrator", "changeme1234"}
MAX_PATH_LEN = 4096
MAX_NAME_LEN = 255

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_ABORTED = 0, 1, 2, 130


def _harden_process():
    """Disable core dumps so keys can't end up in a crash dump (POSIX only)."""
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass


# --- input validation -------------------------------------------------------

def _has_control_chars(text: str) -> bool:
    """True for C0/C1 control characters, DEL, and bidi/format characters that
    could hide or reorder text on a terminal (e.g. U+202E RIGHT-TO-LEFT OVERRIDE)."""
    return any(unicodedata.category(c) in ("Cc", "Cf") for c in text)


def validate_path(raw: str, *, must_exist: bool = False, check_parent: bool = False) -> Path:
    if not raw or not raw.strip():
        raise SFMError("file path must not be empty")
    if "\x00" in raw:
        raise SFMError("file path contains null bytes")
    if _has_control_chars(raw):
        raise SFMError("file path contains control characters")
    if len(raw) > MAX_PATH_LEN:
        raise SFMError(f"file path exceeds {MAX_PATH_LEN} characters")
    path = Path(raw)
    if path.name in ("", ".", ".."):
        raise SFMError("file path must name a file")
    if len(path.name.encode("utf-8", "surrogateescape")) > MAX_NAME_LEN:
        raise SFMError(f"file name exceeds {MAX_NAME_LEN} bytes")
    if must_exist and not path.exists() and not path.is_symlink():
        raise SFMError(f"{path}: file not found")
    if check_parent and not path.parent.is_dir():
        raise SFMError(f"{path.parent}: output directory does not exist")
    return path


def _same_file(a: Path, b: Path) -> bool:
    return a.resolve() == b.resolve()


def _resolve_output(src_path: Path, output_arg: str | None, suffix: str) -> Path:
    if output_arg:
        out = validate_path(output_arg, check_parent=True)
    elif suffix and src_path.suffix == suffix:
        out = validate_path(str(src_path.with_suffix("")), check_parent=True)
    elif suffix:
        raise SFMError("cannot guess output name, use -o OUT")
    else:
        out = validate_path(str(src_path.with_name(src_path.name + ".sfm")), check_parent=True)
    if _same_file(out, src_path):
        raise SFMError("output path must differ from input path")
    return out


def _protect_tool_files(path: Path, args) -> None:
    """Never let a file operation target the keystore or the audit log."""
    for protected in (_keystore_path(args), audit.log_path()):
        if _same_file(path, protected):
            raise SFMError(f"{path}: refusing to operate on sfm's own keystore or log")


def validate_password(pw: str) -> str:
    if len(pw) > MAX_PASSWORD_LEN:
        raise SFMError(f"password must be at most {MAX_PASSWORD_LEN} characters")
    if "\x00" in pw or _has_control_chars(pw):
        raise SFMError("password contains control characters")
    return pw


def _ask_password(prompt="Master password: ") -> str:
    return validate_password(getpass.getpass(prompt))


def _ask_new_password() -> str:
    pw = validate_password(getpass.getpass("New master password: "))
    if len(pw) < MIN_PASSWORD_LEN:
        raise SFMError(f"password must be at least {MIN_PASSWORD_LEN} characters")
    if pw.lower() in COMMON or len(set(pw)) < 5:
        raise SFMError("password is too weak")
    if getpass.getpass("Repeat new master password: ") != pw:
        raise SFMError("passwords do not match")
    return pw


def _keystore_path(args) -> Path:
    if args.keystore:
        return validate_path(args.keystore)
    return keystore.default_path()


def _unlock(args) -> SecureBuffer:
    return SecureBuffer(keystore.unlock(_keystore_path(args), _ask_password()))


def _passes(value: str) -> int:
    try:
        n = int(value, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number") from None
    if not 1 <= n <= MAX_PASSES:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_PASSES}")
    return n


def _confirm(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return input(question).strip().lower() == "yes"
    except EOFError:
        return False


# --- commands ---------------------------------------------------------------
# Each command returns a dict of extra audit fields for its "success" record.

def cmd_init(args):
    path = _keystore_path(args)
    if path.exists() or path.is_symlink():
        raise SFMError(f"keystore already exists at {path}")
    keystore.create(path, _ask_new_password())
    print(f"Keystore created at {path}")
    print("Back it up: without it (and the password) your files cannot be decrypted.")
    return {}


def cmd_encrypt(args):
    src_path = validate_path(args.file, must_exist=True)
    if src_path.suffix == ".sfm":
        raise SFMError(f"{src_path}: file is already encrypted (has .sfm extension)")
    _protect_tool_files(src_path, args)
    out = _resolve_output(src_path, args.output, "")
    with _unlock(args) as mk:
        with open_input(src_path) as src, safe_output(out, args.force) as dst:
            info = fileformat.encrypt_stream(mk, src, dst)
    print(f"Encrypted {info['plaintext_bytes']} bytes -> {out}")
    if args.shred:
        secure_delete(src_path)
        audit.log_event("delete", "success", command="encrypt", file=str(src_path),
                        bytes=info["plaintext_bytes"])
        print(f"Original {src_path} was securely deleted.")
    else:
        print("Note: the original file was NOT deleted (use --shred or 'sfm delete').")
    return {"file": str(src_path), "output": str(out), "bytes": info["plaintext_bytes"]}


def cmd_decrypt(args):
    src_path = validate_path(args.file, must_exist=True)
    out = _resolve_output(src_path, args.output, ".sfm")
    _protect_tool_files(out, args)
    with _unlock(args) as mk:
        with open_input(src_path) as src, safe_output(out, args.force) as dst:
            n = fileformat.decrypt_stream(mk, src, dst)
    print(f"Decrypted {n} bytes -> {out}")
    return {"file": str(src_path), "output": str(out), "bytes": n}


def cmd_verify(args):
    src_path = validate_path(args.file, must_exist=True)
    with _unlock(args) as mk:
        with open_input(src_path) as src:
            n = fileformat.decrypt_stream(mk, src, _NullWriter())
    print(f"OK: {src_path} is intact ({n} bytes of plaintext)")
    return {"file": str(src_path), "bytes": n}


def cmd_info(args):
    src_path = validate_path(args.file, must_exist=True)
    with _unlock(args):
        with open_input(src_path) as src:
            h = fileformat.read_header(src)
    print(f"format version : {h['version']}")
    print(f"file id        : {h['file_id'].hex()}")
    print(f"chunk size     : {h['chunk_size']} bytes")
    print("cipher         : AES-256-GCM, per-file key wrapped with master key")
    return {"file": str(src_path)}


def cmd_delete(args):
    path = validate_path(args.file, must_exist=True)
    _protect_tool_files(path, args)
    with _unlock(args):
        pass                                    # authentication only; no key needed
    if not args.yes and not _confirm(f"Permanently delete {path}? Type 'yes' to confirm: "):
        raise SFMError("deletion not confirmed (use --yes in scripts)")
    n = secure_delete(path, args.passes)
    print(f"Securely deleted {path} ({n} bytes overwritten, {args.passes} pass(es)).")
    return {"file": str(path), "bytes": n}


def cmd_passwd(args):
    path = _keystore_path(args)
    old = _ask_password("Current master password: ")
    keystore.change_password(path, old, _ask_new_password())
    print("Master password changed. Existing encrypted files still work.")
    return {}


class _NullWriter(io.RawIOBase):
    def writable(self):
        return True

    def write(self, b):
        return len(b)


def build_parser():
    p = argparse.ArgumentParser(prog="sfm", description="Secure file manager: encrypt, decrypt "
                                "and securely delete files.")
    p.add_argument("--version", action="version", version=f"sfm {__version__}")
    p.add_argument("--keystore", help="path to keystore.json (default: ~/.config/sfm/keystore.json)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a new keystore").set_defaults(func=cmd_init)

    sp = sub.add_parser("encrypt", help="encrypt a file")
    sp.add_argument("file")
    sp.add_argument("-o", "--output", help="output path (default: FILE.sfm)")
    sp.add_argument("--force", action="store_true", help="overwrite existing output")
    sp.add_argument("--shred", action="store_true",
                    help="securely delete the original after successful encryption")
    sp.set_defaults(func=cmd_encrypt)

    sp = sub.add_parser("decrypt", help="decrypt an .sfm file")
    sp.add_argument("file")
    sp.add_argument("-o", "--output", help="output path (default: FILE without .sfm)")
    sp.add_argument("--force", action="store_true", help="overwrite existing output")
    sp.set_defaults(func=cmd_decrypt)

    sp = sub.add_parser("verify", help="check an .sfm file without decrypting to disk")
    sp.add_argument("file")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("info", help="show metadata of an .sfm file")
    sp.add_argument("file")
    sp.set_defaults(func=cmd_info)

    sp = sub.add_parser("delete", help="securely delete a file (overwrite, then unlink)")
    sp.add_argument("file")
    sp.add_argument("--passes", type=_passes, default=1,
                    help=f"number of random overwrite passes, 1-{MAX_PASSES} (default 1)")
    sp.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    sp.set_defaults(func=cmd_delete)

    sub.add_parser("passwd", help="change the master password").set_defaults(func=cmd_passwd)
    return p


def main(argv=None) -> int:
    _harden_process()
    args = build_parser().parse_args(argv)          # exits with 2 on usage errors
    context = {"file": getattr(args, "file", None)}
    try:
        audit.log_event(args.command, "start", command=args.command,
                        **{k: v for k, v in context.items() if v is not None and _printable(v)})
        fields = args.func(args) or {}
        audit.log_event(args.command, "success", command=args.command, **fields)
        return EXIT_OK
    except SFMError as e:
        audit.log_event(args.command, "failure", level=logging.WARNING,
                        command=args.command, reason=str(e))
        print(f"sfm: error: {_safe_text(str(e))}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        audit.log_event(args.command, "failure", level=logging.WARNING,
                        command=args.command, reason="aborted by user")
        print("\nsfm: aborted", file=sys.stderr)
        return EXIT_ABORTED
    except Exception:
        # Never show a traceback or exception text: they can reveal internals.
        audit.log_event(args.command, "failure", level=logging.ERROR,
                        command=args.command, reason="internal error")
        print("sfm: error: unexpected internal error", file=sys.stderr)
        return EXIT_ERROR


def _printable(value: str) -> bool:
    return isinstance(value, str) and "\x00" not in value


def _safe_text(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


if __name__ == "__main__":
    sys.exit(main())
