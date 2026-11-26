"""Tests for secure deletion, audit record format, keystore hardening,
password validation, access control on overwrite and generic error output."""
import json
import os
import stat

import pytest

from sfm import audit, crypto, fileformat, fileio, keystore
from sfm.cli import main

PW = "correct-horse-battery"


def init(answers):
    answers += [PW, PW]
    assert main(["init"]) == 0


def log_entries(tmp):
    path = tmp / "home" / "audit.log"
    return [json.loads(line) for line in path.read_text().splitlines()]


# --- secure deletion --------------------------------------------------------

def test_delete_overwrites_before_unlink(env, monkeypatch):
    tmp, answers = env
    init(answers)
    secret = b"TOP-SECRET-CONTENT" * 1000
    target = tmp / "doc.txt"
    target.write_bytes(secret)
    held = os.open(target, os.O_RDONLY)       # watch the inode while it is wiped
    seen = {}
    real_ftruncate = os.ftruncate

    def spy_ftruncate(fd, length):
        seen["before_truncate"] = os.pread(held, len(secret), 0)
        return real_ftruncate(fd, length)

    monkeypatch.setattr(os, "ftruncate", spy_ftruncate)
    answers.append(PW)
    try:
        assert main(["delete", str(target), "--yes"]) == 0
        assert len(seen["before_truncate"]) == len(secret)
        assert seen["before_truncate"] != secret
        assert b"TOP-SECRET" not in seen["before_truncate"]
        assert os.fstat(held).st_size == 0            # truncated
    finally:
        os.close(held)
    assert not target.exists()
    assert not list(tmp.glob(".sfm-del-*"))           # renamed copy also gone


@pytest.mark.parametrize("passes", ["1", "3", "7"])
def test_delete_passes(env, passes):
    tmp, answers = env
    init(answers)
    (tmp / "f").write_bytes(os.urandom(5000))
    answers.append(PW)
    assert main(["delete", str(tmp / "f"), "--passes", passes, "--yes"]) == 0
    assert not (tmp / "f").exists()


@pytest.mark.parametrize("passes", ["0", "8", "-1", "abc", "2.5"])
def test_delete_invalid_passes_is_usage_error(env, passes):
    tmp, answers = env
    (tmp / "f").write_text("x")
    with pytest.raises(SystemExit) as exc:
        main(["delete", str(tmp / "f"), "--passes", passes, "--yes"])
    assert exc.value.code == 2
    assert (tmp / "f").exists()


def test_delete_requires_correct_password(env):
    tmp, answers = env
    init(answers)
    (tmp / "f").write_text("keep me")
    answers.append("wrong-password!!")
    assert main(["delete", str(tmp / "f"), "--yes"]) == 1
    assert (tmp / "f").read_text() == "keep me"


def test_delete_requires_confirmation(env):
    tmp, answers = env
    init(answers)
    (tmp / "f").write_text("keep me")
    answers.append(PW)
    assert main(["delete", str(tmp / "f")]) == 1      # stdin is not a TTY -> no
    assert (tmp / "f").read_text() == "keep me"


def test_delete_refuses_symlink(env):
    tmp, answers = env
    init(answers)
    (tmp / "victim").write_text("important")
    (tmp / "link").symlink_to(tmp / "victim")
    answers.append(PW)
    assert main(["delete", str(tmp / "link"), "--yes"]) == 1
    assert (tmp / "victim").read_text() == "important"
    assert (tmp / "link").is_symlink()


def test_delete_refuses_hard_linked_file(env):
    tmp, answers = env
    init(answers)
    (tmp / "a").write_text("data")
    os.link(tmp / "a", tmp / "b")
    answers.append(PW)
    assert main(["delete", str(tmp / "a"), "--yes"]) == 1
    assert (tmp / "a").read_text() == "data"


def test_delete_refuses_directory(env):
    tmp, answers = env
    init(answers)
    (tmp / "d").mkdir()
    answers.append(PW)
    assert main(["delete", str(tmp / "d"), "--yes"]) == 1
    assert (tmp / "d").is_dir()


def test_delete_refuses_keystore_and_log(env, capsys):
    tmp, answers = env
    init(answers)
    assert main(["delete", str(keystore.default_path()), "--yes"]) == 1
    assert main(["delete", str(audit.log_path()), "--yes"]) == 1
    assert "refusing to operate" in capsys.readouterr().err
    assert keystore.default_path().exists()


def test_delete_refuses_file_of_other_user(tmp_path, monkeypatch):
    (tmp_path / "f").write_text("theirs")
    monkeypatch.setattr(os, "getuid", lambda: os.stat(tmp_path / "f").st_uid + 1)
    with pytest.raises(fileio.SFMError):
        fileio.secure_delete(tmp_path / "f")
    assert (tmp_path / "f").read_text() == "theirs"


def test_encrypt_shred_removes_original(env):
    tmp, answers = env
    init(answers)
    data = os.urandom(3 * fileformat.CHUNK_SIZE)
    (tmp / "a.bin").write_bytes(data)
    answers.append(PW)
    assert main(["encrypt", str(tmp / "a.bin"), "--shred"]) == 0
    assert not (tmp / "a.bin").exists()
    answers.append(PW)
    assert main(["decrypt", str(tmp / "a.bin.sfm")]) == 0
    assert (tmp / "a.bin").read_bytes() == data


def test_encrypt_shred_keeps_original_on_failure(env):
    tmp, answers = env
    init(answers)
    (tmp / "a.txt").write_text("precious")
    answers.append("wrong-password!!")
    assert main(["encrypt", str(tmp / "a.txt"), "--shred"]) == 1
    assert (tmp / "a.txt").read_text() == "precious"


# --- structured audit log ---------------------------------------------------

def test_audit_record_has_required_fields(env):
    tmp, answers = env
    init(answers)
    (tmp / "a.txt").write_text("x")
    answers.append(PW)
    main(["encrypt", str(tmp / "a.txt")])
    entries = log_entries(tmp)
    for e in entries:
        for field in ("ts", "event", "outcome", "session", "user", "uid", "src"):
            assert field in e, field
        assert e["src"] == "local"
    sessions = {e["session"] for e in entries}
    assert len(sessions) == 1                        # same process -> same session id


def test_audit_source_address_from_ssh(env, monkeypatch):
    tmp, answers = env
    monkeypatch.setenv("SSH_CONNECTION", "203.0.113.7 51514 10.0.0.2 22")
    init(answers)
    assert all(e["src"] == "203.0.113.7" for e in log_entries(tmp))


def test_audit_source_address_rejects_garbage(env, monkeypatch):
    tmp, answers = env
    monkeypatch.setenv("SSH_CONNECTION", '"},{"evil":1 x y z')
    init(answers)
    assert all(e["src"] == "invalid" for e in log_entries(tmp))


def test_audit_never_contains_passwords_even_on_failure(env):
    tmp, answers = env
    init(answers)
    (tmp / "a.txt").write_text("plaintext-marker")
    answers.append("Wrong-Guess-Password-123")
    main(["encrypt", str(tmp / "a.txt")])
    content = (tmp / "home" / "audit.log").read_text()
    assert PW not in content
    assert "Wrong-Guess-Password-123" not in content
    assert "plaintext-marker" not in content


def test_audit_log_is_private(env):
    tmp, answers = env
    init(answers)
    assert stat.S_IMODE((tmp / "home" / "audit.log").stat().st_mode) == 0o600


def test_audit_rejects_unknown_fields():
    with pytest.raises(ValueError):
        audit.log_event("x", "success", password="nope")


def test_audit_values_cannot_inject_lines():
    cleaned = audit._clean('a.txt\n{"event":"fake"}\x1b[2J')
    assert "\n" not in cleaned and "\x1b" not in cleaned


def test_failure_is_logged_with_outcome(env):
    tmp, answers = env
    init(answers)
    answers.append(PW)
    main(["encrypt", str(tmp / "missing.txt")])
    assert ("encrypt", "failure") in [(e["event"], e["outcome"]) for e in log_entries(tmp)]


# --- keystore hardening -----------------------------------------------------

def test_keystore_symlink_rejected(env):
    tmp, answers = env
    init(answers)
    real = keystore.default_path()
    moved = tmp / "real-keystore.json"
    real.rename(moved)
    real.symlink_to(moved)
    (tmp / "a.txt").write_text("x")
    answers.append(PW)
    assert main(["encrypt", str(tmp / "a.txt")]) == 1
    assert not (tmp / "a.txt.sfm").exists()
    with pytest.raises(keystore.SFMError, match="symbolic links"):
        keystore.unlock(real, PW)


def test_keystore_group_writable_rejected(env):
    tmp, answers = env
    init(answers)
    os.chmod(keystore.default_path(), 0o620)
    (tmp / "a.txt").write_text("x")
    answers.append(PW)
    assert main(["encrypt", str(tmp / "a.txt")]) == 1
    with pytest.raises(keystore.SFMError, match="insecure permissions"):
        keystore.unlock(keystore.default_path(), PW)


def test_keystore_oversized_rejected(env):
    tmp, answers = env
    init(answers)
    with open(keystore.default_path(), "ab") as f:
        f.write(b" " * (keystore.MAX_KEYSTORE_SIZE + 1))
    with pytest.raises(keystore.SFMError):
        keystore.unlock(keystore.default_path(), PW)


def test_keystore_absurd_kdf_cost_rejected_before_kdf_runs(env, monkeypatch):
    tmp, answers = env
    init(answers)
    ks = keystore.default_path()
    doc = json.loads(ks.read_text())
    doc["kdf"]["m"] = crypto.MAX_KDF["m"] + 1
    ks.write_text(json.dumps(doc))

    def must_not_run(*a, **k):
        raise AssertionError("KDF ran on untrusted parameters")

    monkeypatch.setattr(crypto, "derive_kek", must_not_run)
    with pytest.raises(keystore.SFMError):
        keystore.unlock(ks, PW)


@pytest.mark.parametrize("bad", ['{"version": 1}', "not json", '{"version":1,"kdf":{"alg":"argon2id",'
                                 '"salt":"AA==","t":"3","m":8,"p":1},"wrap":{}}'])
def test_keystore_malformed_rejected(env, bad):
    tmp, answers = env
    init(answers)
    keystore.default_path().write_text(bad)
    with pytest.raises(keystore.SFMError):
        keystore.unlock(keystore.default_path(), PW)


def test_auth_failure_is_delayed(env, monkeypatch):
    tmp, answers = env
    init(answers)
    calls = []
    monkeypatch.setattr(crypto, "auth_failure_delay", lambda: calls.append(1))
    (tmp / "a.txt").write_text("x")
    answers.append("wrong-password!!")
    main(["encrypt", str(tmp / "a.txt")])
    assert calls == [1]


# --- password validation ----------------------------------------------------

def test_password_too_long_rejected(env):
    tmp, answers = env
    long_pw = "A1b2C3d4" * 200
    answers += [long_pw, long_pw]
    assert main(["init"]) == 1


def test_password_with_control_chars_rejected(env):
    tmp, answers = env
    pw = "good-password\x1b[31m"
    answers += [pw, pw]
    assert main(["init"]) == 1


def test_password_mismatch_rejected(env):
    tmp, answers = env
    answers += [PW, PW + "x"]
    assert main(["init"]) == 1
    assert not keystore.default_path().exists()


def test_info_requires_password(env):
    tmp, answers = env
    init(answers)
    (tmp / "a.txt").write_text("x")
    answers.append(PW)
    main(["encrypt", str(tmp / "a.txt")])
    answers.append("wrong-password!!")
    assert main(["info", str(tmp / "a.txt.sfm")]) == 1
    answers.append(PW)
    assert main(["info", str(tmp / "a.txt.sfm")]) == 0


# --- path validation and access control -------------------------------------

@pytest.mark.parametrize("name", ["evil‮txt.exe", "a\x7fb", "a\x9bb", "tab\tname"])
def test_unsafe_characters_in_path_rejected(env, name, capsys):
    tmp, answers = env
    init(answers)
    (tmp / name).write_text("x")                      # the file really exists
    capsys.readouterr()
    assert main(["encrypt", str(tmp / name)]) == 1
    assert "control characters" in capsys.readouterr().err
    assert not (tmp / (name + ".sfm")).exists()


def test_overlong_file_name_rejected(env, capsys):
    tmp, answers = env
    init(answers)
    capsys.readouterr()
    assert main(["encrypt", str(tmp / ("A" * 300))]) == 1
    assert "file name exceeds 255 bytes" in capsys.readouterr().err


@pytest.mark.parametrize("raw", [".", ".."])
def test_path_must_name_a_file(env, raw, capsys):
    tmp, answers = env
    init(answers)
    capsys.readouterr()
    assert main(["encrypt", raw]) == 1
    assert "must name a file" in capsys.readouterr().err


def test_force_does_not_overwrite_other_users_file(tmp_path, monkeypatch):
    target = tmp_path / "theirs.sfm"
    target.write_text("their data")
    monkeypatch.setattr(os, "getuid", lambda: os.stat(target).st_uid + 1)
    with pytest.raises(fileio.SFMError):
        with fileio.safe_output(target, overwrite=True) as f:
            f.write(b"mine")
    assert target.read_text() == "their data"
    assert not list(tmp_path.glob(".sfm-*.tmp"))


def test_decrypt_cannot_overwrite_keystore(env, capsys):
    tmp, answers = env
    init(answers)
    (tmp / "a.txt").write_text("x")
    answers.append(PW)
    main(["encrypt", str(tmp / "a.txt")])
    before = keystore.default_path().read_bytes()
    answers.append(PW)
    capsys.readouterr()
    assert main(["decrypt", str(tmp / "a.txt.sfm"), "-o", str(keystore.default_path()), "--force"]) == 1
    assert "refusing to operate on sfm's own keystore" in capsys.readouterr().err
    assert keystore.default_path().read_bytes() == before


# --- generic error output ---------------------------------------------------

def test_internal_error_is_generic(env, monkeypatch, capsys):
    tmp, answers = env
    init(answers)
    (tmp / "a.txt").write_text("x")

    def boom(*a, **k):
        raise RuntimeError("internal detail /srv/secret/path")

    monkeypatch.setattr(fileformat, "encrypt_stream", boom)
    answers.append(PW)
    capsys.readouterr()
    assert main(["encrypt", str(tmp / "a.txt")]) == 1
    err = capsys.readouterr().err
    assert err.strip() == "sfm: error: unexpected internal error"
    assert "Traceback" not in err and "/srv/secret" not in err
    assert "/srv/secret" not in (tmp / "home" / "audit.log").read_text()


def test_wrong_password_message_is_generic(env, capsys):
    tmp, answers = env
    init(answers)
    (tmp / "a.txt").write_text("x")
    answers.append("wrong-password!!")
    capsys.readouterr()
    main(["encrypt", str(tmp / "a.txt")])
    err = capsys.readouterr().err
    assert err.strip() == "sfm: error: wrong master password or keystore was modified"


# --- final-review fixes -----------------------------------------------------

def test_secure_buffer_adopts_bytearray_without_copy():
    """The master key bytearray returned by keystore.unlock must itself be wiped,
    not a copy of it (a copy would leave the original key in memory)."""
    key = bytearray(os.urandom(crypto.KEY_SIZE))
    with crypto.SecureBuffer(key) as buf:
        assert buf is key
    assert key == bytearray(crypto.KEY_SIZE)


def test_unlocked_master_key_is_wiped_by_cli(env, monkeypatch):
    tmp, answers = env
    init(answers)
    (tmp / "a.txt").write_text("x")
    returned = []
    real_unlock = keystore.unlock

    def spy(path, password):
        mk = real_unlock(path, password)
        returned.append(mk)
        return mk

    monkeypatch.setattr(keystore, "unlock", spy)
    answers.append(PW)
    assert main(["encrypt", str(tmp / "a.txt")]) == 0
    assert returned and returned[0] == bytearray(crypto.KEY_SIZE)


def test_keystore_create_never_replaces_existing_file(env, monkeypatch):
    """Even if a keystore appears between the existence check and the write
    (race), create() must not replace it."""
    tmp, answers = env
    path = tmp / "ks.json"
    path.write_text("existing")
    os.chmod(path, 0o600)
    real_exists = type(path).exists
    monkeypatch.setattr(type(path), "exists",
                        lambda self: False if self == path else real_exists(self))
    with pytest.raises(keystore.SFMError, match="already exists"):
        keystore.create(path, PW)
    assert path.read_text() == "existing"


def test_audit_log_permissions_are_repaired(env):
    tmp, answers = env
    log = tmp / "home" / "audit.log"
    log.parent.mkdir(mode=0o700, parents=True)
    log.write_text("")
    os.chmod(log, 0o644)
    init(answers)
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert log_entries(tmp)


def test_audit_log_of_other_user_is_not_written(env, monkeypatch):
    tmp, answers = env
    log = tmp / "home" / "audit.log"
    log.parent.mkdir(mode=0o700, parents=True)
    log.write_text("")
    real_uid = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: real_uid + 1)
    audit.log_event("x", "success")             # must not raise, must not write
    assert log.read_text() == ""
