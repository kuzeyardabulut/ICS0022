"""
Safe file handling.

  * Inputs are opened with O_NOFOLLOW and must be regular files (no symlinks,
    devices or FIFOs) - checked on the open descriptor, not the path (no TOCTOU).
  * Ownership is checked on the open file descriptor (fstat), so the running
    user must own every file it reads, overwrites or deletes.
  * Outputs are written to a private temp file (mode 0600) in the target
    directory, fsync'ed, and only then published atomically.
  * Existing files are never overwritten unless --force is given, and even
    then only regular files owned by the running user.
  * Output is only published after the whole operation succeeded, so a failed
    or tampered decryption leaves no partial plaintext behind.
  * secure_delete() overwrites a file's contents in place before unlinking it.
"""
import os
import secrets
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .errors import SFMError

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_WIPE_BLOCK = 1024 * 1024
MAX_PASSES = 7


def _check_owner(st: os.stat_result, path: Path) -> None:
    if st.st_uid != os.getuid():
        raise SFMError(f"{path}: access denied (you do not own this file)")


def _open_checked(path: Path, flags: int, check_ownership: bool) -> tuple[int, os.stat_result]:
    """Open without following symlinks; require a regular file owned by us."""
    try:
        fd = os.open(path, flags | _NOFOLLOW)
    except FileNotFoundError:
        raise SFMError(f"{path}: file not found") from None
    except IsADirectoryError:
        raise SFMError(f"{path}: not a regular file") from None
    except PermissionError:
        raise SFMError(f"{path}: permission denied") from None
    except OSError:
        raise SFMError(f"{path}: cannot open (symbolic links are not allowed)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SFMError(f"{path}: not a regular file")
        if check_ownership:
            _check_owner(st, path)
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def open_input(path: Path, *, check_ownership: bool = True):
    fd, _ = _open_checked(Path(path), os.O_RDONLY, check_ownership)
    return os.fdopen(fd, "rb")


def read_private_file(path: Path, max_size: int) -> bytes:
    """Read a small file that must be owned by us and not writable by others."""
    fd, st = _open_checked(Path(path), os.O_RDONLY, True)
    with os.fdopen(fd, "rb") as f:
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SFMError(f"{path}: insecure permissions (writable by group or others)")
        data = f.read(max_size + 1)
    if len(data) > max_size:
        raise SFMError(f"{path}: file is too large")
    return data


def _check_existing_target(path: Path) -> None:
    """Before --force replaces a file, make sure it is ours and a regular file."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise SFMError(f"{path}: refusing to write through a symbolic link")
    if not stat.S_ISREG(st.st_mode):
        raise SFMError(f"{path}: refusing to overwrite something that is not a regular file")
    _check_owner(st, path)


@contextmanager
def safe_output(path: Path, overwrite: bool = False):
    """Yield a writable file; publish it to `path` only if the block succeeds."""
    path = Path(path)
    directory = path.parent if str(path.parent) else Path(".")
    if path.is_symlink():
        raise SFMError(f"{path}: refusing to write through a symbolic link")
    if path.exists():
        if not overwrite:
            raise SFMError(f"{path}: already exists (use --force to overwrite)")
        _check_existing_target(path)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".sfm-", suffix=".tmp")  # mode 0600
    try:
        with os.fdopen(fd, "wb") as f:
            yield f
            f.flush()
            os.fsync(f.fileno())
        if overwrite:
            if os.path.lexists(path):
                _check_existing_target(path)
            os.replace(tmp, path)
        else:
            try:
                os.link(tmp, path)          # atomic: fails if path appeared meanwhile
            except FileExistsError:
                raise SFMError(f"{path}: already exists (use --force to overwrite)") from None
            os.unlink(tmp)
        _fsync_dir(directory)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def atomic_write_bytes(path: Path, data: bytes, overwrite: bool = False) -> None:
    with safe_output(path, overwrite=overwrite) as f:
        f.write(data)


def _fsync_dir(directory: Path) -> None:
    try:
        dfd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def _write_all(fd: int, data: bytes | bytearray | memoryview) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def secure_delete(path: Path, passes: int = 1) -> int:
    """Overwrite a file in place with random data, truncate it, rename it to a
    random name and unlink it. Returns the number of bytes overwritten.

    Refuses symlinks, non-regular files, files owned by another user and files
    with more than one hard link (the data would survive under the other name).
    See the user manual for the limits of overwriting on SSDs and journaling or
    copy-on-write filesystems.
    """
    path = Path(path)
    if not 1 <= passes <= MAX_PASSES:
        raise SFMError(f"passes must be between 1 and {MAX_PASSES}")
    fd, st = _open_checked(path, os.O_RDWR, True)
    try:
        if st.st_nlink != 1:
            raise SFMError(f"{path}: file has other hard links, refusing to delete")
        size = st.st_size
        for _ in range(passes):
            os.lseek(fd, 0, os.SEEK_SET)
            remaining = size
            while remaining > 0:
                n = min(_WIPE_BLOCK, remaining)
                _write_all(fd, secrets.token_bytes(n))
                remaining -= n
            os.fsync(fd)
        os.ftruncate(fd, 0)
        os.fsync(fd)
    finally:
        os.close(fd)

    # Replace the name too, then make sure we unlink the inode we wiped.
    directory = path.parent if str(path.parent) else Path(".")
    scrubbed = directory / f".sfm-del-{secrets.token_hex(8)}"
    os.rename(path, scrubbed)
    now = os.lstat(scrubbed)
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
        os.rename(scrubbed, path)
        raise SFMError(f"{path}: file was replaced during deletion, aborted")
    os.unlink(scrubbed)
    _fsync_dir(directory)
    return size
