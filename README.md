# securefm (sfm)

A secure command-line tool that encrypts, decrypts and securely deletes files
on the local machine. ICS0022 Secure Programming course project (Project 1:
Secure File Encryption and Management System).

Files are encrypted with **AES-256-GCM** using a random key per file. Each file
key is wrapped with a master key, which is stored in a keystore that is itself
encrypted with a key derived from the user's master password using **Argon2id**.

| Document | Content |
|---|---|
| [docs/USER_MANUAL.md](docs/USER_MANUAL.md) | installation, every command, error messages, limits |
| [docs/report.pdf](docs/report.pdf) | final report: introduction, implementation, security analysis, conclusion |
| [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) | test cases, traceability to requirements, test and tool output |
| [docs/architecture.png](docs/architecture.png) | components, data flow, key locations, trust boundaries |

## Commands

| Command | Description |
|---|---|
| `sfm init` | create a new keystore (asks for a new master password twice) |
| `sfm encrypt FILE [-o OUT] [--force] [--shred]` | encrypt `FILE` to `FILE.sfm`; `--shred` securely deletes the original afterwards |
| `sfm decrypt FILE.sfm [-o OUT] [--force]` | decrypt to `FILE` (or `OUT`) |
| `sfm verify FILE.sfm` | authenticate every chunk, write nothing |
| `sfm info FILE.sfm` | show header metadata |
| `sfm delete FILE [--passes N] [--yes]` | securely delete: overwrite in place, truncate, rename, unlink |
| `sfm passwd` | change the master password without re-encrypting files |
| `sfm --keystore PATH ...` | use a keystore other than the default |

Every command except `init` asks for the master password. The password is only
read from the terminal with no echo; it is never accepted as an argument or
environment variable.

Exit codes: `0` success, `1` refused or failed, `2` usage error, `130` aborted (Ctrl+C).

Default keystore: `~/.config/sfm/keystore.json` (override with `SFM_HOME` or
`--keystore`). **Back it up**: without it no file can be decrypted.

## Build and run

Requirements: Python 3.11+ on Linux or macOS.

```bash
git clone git@github.com:kuzeyardabulut/ICS0022.git securefm && cd securefm
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

sfm init
echo "hello" > note.txt
sfm encrypt note.txt --shred        # -> note.txt.sfm, original securely deleted
sfm info note.txt.sfm
sfm decrypt note.txt.sfm -o note-copy.txt
sfm delete note-copy.txt
```

Without installing: `python -m sfm --help`.

### Tests and checks

```bash
pytest -q                              # 92 unit and integration tests
python scripts/e2e_demo.py             # end-to-end run through a real terminal (also the live demo)
python -m bandit -r sfm                # static analysis
pip-audit                              # known-vulnerable dependencies
python scripts/make_test_results.py    # regenerate docs/TEST_RESULTS.md from all of the above
```

## Security features

| Requirement | Implementation |
|---|---|
| Encryption | AES-256-GCM, random 256-bit key per file, 64 KiB chunks; header, chunk counter and last-chunk flag authenticated, so modification, truncation, reordering and appended data are detected |
| Secure deletion | overwrite with random data (1-7 passes) + fsync, truncate, rename to a random name, unlink, fsync directory; refuses symlinks, hard-linked files, other users' files |
| Authentication | password never stored; Argon2id (t=3, 64 MiB, p=4) with a random 128-bit salt derives a key that must unwrap the master key; KDF parameters authenticated and bounded; 1 s delay after a failure |
| Secure memory | keys in `bytearray`s inside `SecureBuffer` (mlock, zeroed and unlocked on exit, also on errors); core dumps disabled; keys live for one command only |
| Input validation | paths: empty, NUL, control/bidi characters, length, `.`/`..`; passwords: length, control characters, strength; numeric options range-checked; no shell is ever invoked |
| Access control | every file is opened with `O_NOFOLLOW` and checked with `fstat` on the descriptor: regular file, owned by the running user; `--force` only replaces your own regular files; outputs are 0600; keystore must not be group/world-writable |
| Logging | JSON lines with timestamp, event, outcome, session id, user, uid, source address; field allow-list, control characters stripped, no secrets; log is 0600 and must be owned by the user |
| Error handling | generic messages, no stack traces; unexpected errors print only `unexpected internal error` |

## Project layout

```
sfm/cli.py           argument parsing, input validation, prompts, error handling, exit codes
sfm/keystore.py      master key wrapping with Argon2id + AES-256-GCM
sfm/fileformat.py    .sfm file format, streaming chunked AES-256-GCM
sfm/fileio.py        safe file handling and secure deletion
sfm/crypto.py        the only module that calls crypto libraries (SecureBuffer, mlock)
sfm/audit.py         structured JSON audit logging
tests/               pytest suite (92 tests)
scripts/             end-to-end demo and test-results generator
docs/                report, user manual, test results, architecture diagram
```

## Known limitations

* Python cannot guarantee that secrets are erased from memory (immutable
  `bytes` and `str`, garbage collector, copies inside libraries). The tool keeps
  keys in `bytearray`s, wipes them after use, mlocks them and disables core
  dumps, but this is best effort.
* Overwriting a file cannot reach old copies kept by SSD wear levelling,
  copy-on-write file systems or snapshots. See the user manual, section 4.6.
* File names, sizes and timestamps are not hidden.
* The audit log can be edited by the user who owns it.

## Status

- [x] Checkpoint 1: design, threat model, repository, working core with tests
- [x] Checkpoint 2: core requirements implemented: CLI, encryption, auth, input validation
- [x] Checkpoint 3: near-final: secure memory, logging, access control, full tests, draft report
- [x] Final: secure deletion, hardened keystore and logging, dependency fix, final report, user manual, test results

## Progress notes

### Final (Week 14)

* Final review fixes: `SecureBuffer` now adopts the master-key `bytearray`
  instead of copying it (the copy returned by `keystore.unlock` was never
  wiped); `sfm init` can no longer replace a keystore that appears between the
  check and the write; an existing audit log must be a regular file owned by
  the user and its mode is reset to 0600. Five regression tests added.
* `sfm delete` and `sfm encrypt --shred` implement the secure deletion
  requirement (previously listed as out of scope).
* Audit records now carry the outcome, a per-invocation session id, the user
  name and the source address, as required for structured logging; logged
  values are allow-listed and stripped of control characters.
* The keystore is read without following symlinks, must be owned by the user
  and not group/world-writable, and its KDF cost is bounded from above (DoS).
* Passwords are validated (length, control characters); every command except
  `init` requires authentication; failed authentication is delayed by 1 s.
* `--force` refuses to replace files of other users or non-regular files.
* pip-audit found advisories for cryptography 46.0.7; the pin was raised to
  50.0.2.
* 92 tests; end-to-end demo script; mutation check of the security tests;
  bandit and pip-audit clean.

### Checkpoint 2 (core requirements implemented)

All planned commands are working: `init`, `encrypt`, `decrypt`, `verify`,
`info`, `passwd`. The CLI parses arguments with `argparse`, validates file
paths and command arguments before touching keys or files, and reads the
master password from the terminal with no echo.

**Encryption / decryption.** Files are encrypted with AES-256-GCM using a
random per-file key (DEK). The DEK is wrapped with the master key, which is
stored in a keystore encrypted with Argon2id. Streaming chunked encryption
handles files of any size and detects modification, truncation, reordering
and appended data.

**Authentication.** The master password is verified by attempting to unwrap
the master key with Argon2id + AES-256-GCM. No password hash is stored
separately — a wrong password produces an `InvalidTag` error. KDF
parameters are checked against OWASP minimums so an attacker cannot
downgrade them by editing the keystore.

**Input validation.** Paths are checked for null bytes, emptiness and
length limits. Missing files are caught before the password prompt.
Double-encryption (encrypting a `.sfm` file) and self-overwrite (output
equals input) are rejected. Output directory existence is verified up front.
Symlink inputs and outputs are blocked. Existing files are never overwritten
without `--force`.

**Tests.** 24 pytest tests cover round-trip encryption at multiple sizes,
wrong-password rejection, four tampering scenarios, KDF downgrade
protection, overwrite safety, symlink blocking, permissions, password
changes and all new validation checks.
