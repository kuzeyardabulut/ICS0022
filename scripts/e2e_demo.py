#!/usr/bin/env python3
"""
End-to-end security demonstration for sfm.

Runs the real `sfm` executable in a pseudo-terminal (so passwords go through
getpass exactly as for a human user, with production Argon2id parameters) in a
throw-away directory, and prints a transcript of every step with its exit code.
It is used for the live demo and to produce docs/TEST_RESULTS.md, part B.

    pip install -e ".[dev]" pexpect
    python scripts/e2e_demo.py            # prints the transcript
    python scripts/e2e_demo.py --check    # exit 1 if any step behaves unexpectedly
"""
import json
import os
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path

import pexpect

PW = "Demo-Passphrase-2026!"
NEW_PW = "Another-Long-Passphrase-77"
WRONG = "not-the-right-password"
SFM = shutil.which("sfm") or str(Path(sys.executable).with_name("sfm"))

failures = []


def heading(title):
    print(f"\n### {title}\n")


def run(args, answers=(), expect_code=0, cwd=None, env=None, show=True):
    """Run sfm with `args`, answering prompts from `answers` in order."""
    shown = " ".join(a if a and a.isprintable() and " " not in a and ";" not in a else repr(a)
                     for a in args)
    child = pexpect.spawn(SFM, list(args), cwd=cwd, env=env, encoding="utf-8",
                          timeout=120, echo=False)
    out = []
    answers = list(answers)
    started = time.monotonic()
    while True:
        i = child.expect([r"[Pp]assword: ", r"Type 'yes' to confirm: ", pexpect.EOF])
        out.append(child.before + (child.after if i < 2 else ""))
        if i == 2:
            break
        reply = answers.pop(0)
        out.append("********" if i == 0 else reply + "\n")
        child.sendline(reply)
    child.close()
    elapsed = time.monotonic() - started
    code = child.exitstatus if child.exitstatus is not None else 128 + (child.signalstatus or 0)
    text = "".join(out).replace("\r\n", "\n").replace("\r", "")
    if show:
        print(f"$ sfm {shown}")
        print(text.rstrip("\n"))
        print(f"[exit {code}]")
    if code != expect_code:
        failures.append(f"sfm {shown}: expected exit {expect_code}, got {code}")
    return code, text, elapsed


def check(cond, what):
    print(f"CHECK: {what}: {'PASS' if cond else 'FAIL'}")
    if not cond:
        failures.append(what)


def main():
    work = Path(tempfile.mkdtemp(prefix="sfm-demo-"))
    home = work / "home"
    env = dict(os.environ, SFM_HOME=str(home), NO_COLOR="1", TERM="dumb")
    env.pop("SSH_CONNECTION", None)
    env.pop("SSH_CLIENT", None)
    os.chdir(work)
    try:
        heading("1. Create a keystore (weak password refused first)")
        run(["init"], ["short"], expect_code=1, env=env)
        run(["init"], [PW, PW], env=env)
        ks = home / "keystore.json"
        mode = stat.S_IMODE(ks.stat().st_mode)
        print(f"keystore mode: {oct(mode)}")
        check(mode == 0o600, "keystore is private (0600)")
        doc = json.loads(ks.read_text())
        print("keystore.json fields:", json.dumps({"kdf": doc["kdf"], "wrap": "<nonce + wrapped key>"}))
        check(PW not in ks.read_text(), "keystore does not contain the password")

        heading("2. Encrypt, inspect, verify and decrypt a file")
        data = os.urandom(300_000) + b"CONFIDENTIAL-MARKER"
        (work / "report.pdf").write_bytes(data)
        run(["encrypt", "report.pdf"], [PW], env=env, cwd=work)
        enc = (work / "report.pdf.sfm").read_bytes()
        check(b"CONFIDENTIAL-MARKER" not in enc, "ciphertext does not contain the plaintext marker")
        check(stat.S_IMODE((work / "report.pdf.sfm").stat().st_mode) == 0o600, ".sfm file is 0600")
        run(["info", "report.pdf.sfm"], [PW], env=env, cwd=work)
        run(["verify", "report.pdf.sfm"], [PW], env=env, cwd=work)
        run(["decrypt", "report.pdf.sfm", "-o", "copy.pdf"], [PW], env=env, cwd=work)
        check((work / "copy.pdf").read_bytes() == data, "decrypted copy is byte-identical")

        heading("3. Wrong password")
        _, _, t = run(["decrypt", "report.pdf.sfm", "-o", "x.pdf"], [WRONG], expect_code=1,
                      env=env, cwd=work)
        check(not (work / "x.pdf").exists(), "no output written after failed authentication")
        print(f"time for failed attempt: {t:.2f} s (Argon2id + 1 s failure delay)")
        check(t >= 1.0, "failed attempt takes at least 1 s")

        heading("4. Tampering with the ciphertext")
        b = bytearray(enc)
        b[200] ^= 0x01
        (work / "tampered.pdf.sfm").write_bytes(bytes(b))
        run(["verify", "tampered.pdf.sfm"], [PW], expect_code=1, env=env, cwd=work)
        run(["decrypt", "tampered.pdf.sfm", "-o", "t.pdf"], [PW], expect_code=1, env=env, cwd=work)
        check(not (work / "t.pdf").exists(), "no partial plaintext after tampering")
        check(not list(work.glob(".sfm-*.tmp")), "temporary files cleaned up")
        (work / "truncated.pdf.sfm").write_bytes(enc[:-100])
        run(["decrypt", "truncated.pdf.sfm", "-o", "u.pdf"], [PW], expect_code=1, env=env, cwd=work)

        heading("5. Input validation and file-system attacks")
        (work / "victim.txt").write_text("do not touch")
        os.symlink(work / "victim.txt", work / "link.txt")
        run(["encrypt", "link.txt"], [PW], expect_code=1, env=env, cwd=work)
        run(["encrypt", "report.pdf", "-o", "link.txt", "--force"], [PW], expect_code=1, env=env, cwd=work)
        check((work / "victim.txt").read_text() == "do not touch", "symlink target unchanged")
        run(["encrypt", "evil\x1b[2Jname.txt"], [], expect_code=1, env=env, cwd=work)
        run(["encrypt", "invoice‮txt.exe"], [], expect_code=1, env=env, cwd=work)
        run(["encrypt", "report.pdf; rm -rf ~"], [], expect_code=1, env=env, cwd=work)
        run(["encrypt", "../../etc/passwd", "-o", "stolen.sfm"], [PW], expect_code=1, env=env, cwd=work)
        run(["encrypt", "report.pdf.sfm"], [], expect_code=1, env=env, cwd=work)
        run(["decrypt", "report.pdf.sfm", "-o", str(ks), "--force"], [], expect_code=1, env=env, cwd=work)
        run(["delete", "report.pdf", "--passes", "99"], [], expect_code=2, env=env, cwd=work)

        heading("6. Secure deletion")
        run(["delete", "copy.pdf"], [PW, "no"], expect_code=1, env=env, cwd=work)
        check((work / "copy.pdf").exists(), "file kept when deletion is not confirmed")
        run(["delete", "copy.pdf", "--passes", "3"], [PW, "yes"], env=env, cwd=work)
        check(not (work / "copy.pdf").exists(), "file removed after confirmed deletion")
        (work / "notes.txt").write_text("meeting notes")
        run(["encrypt", "notes.txt", "--shred"], [PW], env=env, cwd=work)
        check(not (work / "notes.txt").exists() and (work / "notes.txt.sfm").exists(),
              "encrypt --shred leaves only the encrypted file")
        run(["delete", str(ks), "--yes"], [], expect_code=1, env=env, cwd=work)
        check(ks.exists(), "keystore cannot be deleted through sfm")

        heading("7. Change the master password")
        run(["passwd"], [PW, NEW_PW, NEW_PW], env=env)
        run(["decrypt", "notes.txt.sfm"], [PW], expect_code=1, env=env, cwd=work)
        run(["decrypt", "notes.txt.sfm"], [NEW_PW], env=env, cwd=work)
        check((work / "notes.txt").read_text() == "meeting notes", "old files readable with new password")

        heading("8. Audit log")
        log = (home / "audit.log").read_text()
        lines = log.splitlines()
        print(f"{len(lines)} records; last 4:")
        for line in lines[-4:]:
            print(line)
        check(all(json.loads(x)["src"] == "local" for x in lines), "every record has a source address")
        for secret in (PW, NEW_PW, WRONG, "CONFIDENTIAL-MARKER", "meeting notes"):
            check(secret not in log, f"log does not contain {secret!r}")
        check(stat.S_IMODE((home / "audit.log").stat().st_mode) == 0o600, "audit log is 0600")
    finally:
        os.chdir("/")
        shutil.rmtree(work, ignore_errors=True)

    print("\n### Result\n")
    if failures:
        print(f"{len(failures)} unexpected result(s):")
        for f in failures:
            print(" -", f)
    else:
        print("All steps behaved as expected.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
