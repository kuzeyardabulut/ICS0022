# sfm user manual

`sfm` (securefm) encrypts, decrypts and securely deletes files on your own
computer. This manual covers installation, every command, what the tool
protects against, and what it does not.

## 1. Installation

Requirements: Linux (or macOS) and Python 3.11 or newer.

```bash
git clone git@github.com:kuzeyardabulut/ICS0022.git securefm
cd securefm
python3 -m venv .venv
source .venv/bin/activate
pip install -e .              # the tool
pip install -e ".[dev]"       # plus pytest and pip-audit, for development
sfm --version                 # sfm 1.0.0
```

Without installing the entry point you can also run `python -m sfm ...`.

## 2. Quick start

```bash
sfm init                              # create your keystore, choose a master password
sfm encrypt tax-return.pdf            # -> tax-return.pdf.sfm (original kept)
sfm delete tax-return.pdf             # securely delete the original
sfm decrypt tax-return.pdf.sfm        # -> tax-return.pdf
```

Or encrypt and remove the original in one step:

```bash
sfm encrypt tax-return.pdf --shred
```

## 3. Concepts

* **Master password.** Asked for by every command except `init`. It is typed
  with no echo and is never accepted on the command line or from an environment
  variable, so it does not end up in shell history, `ps` output or scripts.
* **Keystore.** `~/.config/sfm/keystore.json` holds a random 256-bit master key,
  encrypted with a key derived from your password (Argon2id). It does not contain
  the password or a hash of it. **Back it up.** Without the keystore *and* the
  password, your files cannot be decrypted by anyone, including you.
* **Encrypted files** end in `.sfm`. Each one has its own random key. Any change
  to an `.sfm` file (a flipped bit, a missing or added byte, swapped chunks) is
  detected and decryption is refused.
* **Ownership.** You can only encrypt, decrypt, overwrite or delete files you
  own. All files sfm creates are readable and writable by you only (mode 0600).

## 4. Commands

Global options (before the sub-command):

| Option | Meaning |
|---|---|
| `--keystore PATH` | use this keystore instead of the default |
| `--version` | print the version |
| `-h`, `--help` | help for sfm or for a sub-command (`sfm encrypt -h`) |

### 4.1 `sfm init`

Creates a new keystore. You are asked for a new master password twice. The
password must be 12 to 1024 characters long, must not be a common password, must
use at least 5 different characters and must not contain control characters.
Refuses to run if a keystore already exists.

### 4.2 `sfm encrypt FILE [-o OUT] [--force] [--shred]`

Encrypts `FILE` to `FILE.sfm`, or to `OUT`.

* `--force` replaces an existing output file (only a regular file you own).
* `--shred` securely deletes `FILE` after the encrypted copy has been written
  and synced to disk. If encryption fails, the original is left untouched.

Refused: files ending in `.sfm` (already encrypted), symbolic links, directories
and devices, files owned by another user, output equal to input, and the sfm
keystore or audit log.

### 4.3 `sfm decrypt FILE.sfm [-o OUT] [--force]`

Decrypts to `FILE` (the name without `.sfm`) or to `OUT`. The plaintext is
written to a hidden temporary file and only renamed into place after **every**
chunk has been authenticated, so a wrong password or a modified file never
leaves partial plaintext on disk.

### 4.4 `sfm verify FILE.sfm`

Authenticates the whole file without writing any plaintext. Use it to check
backups.

### 4.5 `sfm info FILE.sfm`

Shows the format version, the random file id and the chunk size.

### 4.6 `sfm delete FILE [--passes N] [-y]`

Securely deletes `FILE`:

1. asks for the master password,
2. asks you to type `yes` (skip with `-y`/`--yes`; without a terminal and
   without `--yes`, nothing is deleted),
3. overwrites the contents in place with random data `N` times (1-7, default 1)
   and syncs each pass to disk,
4. truncates the file to zero length,
5. renames it to a random name, so the original file name is also removed from
   the directory,
6. unlinks it and syncs the directory.

Refused: symbolic links, directories, files owned by another user, files with
more than one hard link (the data would survive under the other name), and the
keystore or audit log.

**Limits of overwriting.** On SSDs and flash memory the drive's controller
writes new data to new physical blocks (wear levelling), and copy-on-write or
journaling file systems (btrfs, ZFS, ext4 with `data=journal`) and snapshots
can keep old copies. Overwriting cannot reach those copies. On such systems
the reliable approach is: never store sensitive files unencrypted, use
`sfm encrypt --shred` as early as possible, and use full-disk encryption.
One pass of random data is enough on modern hard disks (NIST SP 800-88); more
passes do not help on SSDs.

### 4.7 `sfm passwd`

Changes the master password. The master key is re-wrapped with a new salt, so
existing `.sfm` files keep working and do not need to be re-encrypted.

## 5. Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | the operation was refused or failed (message on stderr) |
| 2 | invalid command line (usage error) |
| 130 | interrupted with Ctrl+C |

## 6. Error messages

Error messages are deliberately short and never contain stack traces or
internal details. The most common ones:

| Message | Meaning |
|---|---|
| `wrong master password or keystore was modified` | the password is wrong, or keystore.json was changed. The two are deliberately not distinguished. Each failure takes at least one second. |
| `file is corrupted, truncated or was modified` | the `.sfm` file failed authentication; no output was written |
| `file was encrypted with a different keystore, or header was modified` | the file belongs to another keystore |
| `cannot open (symbolic links are not allowed)` | the path is a symbolic link |
| `access denied (you do not own this file)` | the file belongs to another user |
| `already exists (use --force to overwrite)` | the output exists |
| `file path contains control characters` | the path contains invisible or terminal-control characters |
| `insecure permissions (writable by group or others)` | fix with `chmod 600 ~/.config/sfm/keystore.json` |
| `unexpected internal error` | a bug; details are not shown on purpose, see the audit log for the time and command |

## 7. Files and environment

| Path | Content |
|---|---|
| `~/.config/sfm/keystore.json` | wrapped master key and KDF parameters (0600) |
| `~/.config/sfm/audit.log` | audit log, one JSON object per line (0600) |
| `$SFM_HOME` | if set, used instead of `~/.config/sfm` |

## 8. Audit log

Every command writes `start` and `success`/`failure` records, plus an `auth`
record for each password check. Example:

```json
{"ts": "2026-11-26T14:20:10+0200", "level": "INFO", "event": "decrypt", "outcome": "success", "session": "f2efc80bdd23dadc", "user": "pwn", "uid": 1000, "src": "local", "command": "decrypt", "file": "notes.txt.sfm", "output": "notes.txt", "bytes": 13}
```

* `session` is random per invocation and links the records of one command.
* `src` is the SSH client address when you are logged in over SSH, otherwise `local`.
* Passwords, keys and file contents are never logged.

Useful queries (with `jq`):

```bash
jq -c 'select(.outcome=="failure")' ~/.config/sfm/audit.log      # all failures
jq -c 'select(.event=="auth" and .outcome=="failure")' ~/.config/sfm/audit.log
```

## 9. What sfm protects against, and what it does not

Protected: someone who gets your encrypted files or a copy of your disk without
your password; modification, truncation or reordering of encrypted files;
guessing the password offline (Argon2id, 64 MiB, 3 passes); symlink and
file-replacement tricks by other local users; leaving plaintext behind after a
failed decryption; keys being written to swap or core dumps.

Not protected: an attacker who has root on your machine or a keylogger while
you use sfm; file names, sizes and timestamps (they are not encrypted); copies
of plaintext created by other programs (editor backups, thumbnails); deleted
data that the storage hardware keeps (see 4.6). Python cannot guarantee that
every copy of a secret is removed from memory; sfm minimises copies and
wipes the ones it controls.

## 10. Development

```bash
pytest -q                          # 86 unit and integration tests
python scripts/e2e_demo.py         # end-to-end demo through a real terminal
python -m bandit -r sfm            # static analysis
pip-audit                          # known vulnerabilities in dependencies
```
