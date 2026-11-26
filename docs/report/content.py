"""Text of the final report. Rendered by build_report.py."""
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1]

TITLE = {
    "top": [
        ("TALLINN UNIVERSITY OF TECHNOLOGY", 14, True, 0),
        ("School of Information Technologies", 12, False, 0),
    ],
    "middle": [
        ("Kuzey Arda Bulut  252731IVSB", 12, False, 36),
        ("SECUREFM: A SECURE COMMAND-LINE TOOL FOR", 16, True, 0),
        ("FILE ENCRYPTION AND MANAGEMENT", 16, True, 18),
        ("ICS0022 Secure Programming", 12, False, 0),
        ("Project report (Project 1: Secure File Encryption and Management System)", 12, False, 0),
    ],
    "right": ["Lecturer: Ali Ghasempour"],
    "place": "Tallinn 2026",
}


def ABSTRACT_EN(pages, figures, tables):
    return [
        "This report describes securefm (sfm), a command-line tool for Linux that encrypts, decrypts and "
        "securely deletes files. It was developed as the semester project of the course ICS0022 Secure "
        "Programming. The objective was to apply the secure programming principles of the course "
        "(cryptography, secure memory management, input validation, access control, logging and error "
        "handling) to a small but complete application, and to show with tests that each control works.",
        "Files are encrypted with AES-256-GCM in authenticated 64 KiB chunks under a random key per file. File "
        "keys are wrapped with a master key, which is protected by a key derived from the user's password with "
        "Argon2id. Files are opened without following symbolic links and are checked on the open file "
        "descriptor, and decrypted output is published atomically only after every chunk has been "
        "authenticated. Secure deletion overwrites a file's contents in place before unlinking it. Every "
        "security-relevant event is written to a structured JSON audit log that never contains secrets.",
        "The security analysis is based on a threat model with three threat actors and fourteen threats. The "
        "implementation is verified by 92 automated tests, an end-to-end run through a real terminal, a "
        "mutation check showing that the security tests fail when the control they test is removed, static "
        "analysis with Bandit and a dependency audit with pip-audit, which found a vulnerable version of the "
        "cryptography library that was then upgraded. The main remaining limitations come from the platform: "
        "Python cannot guarantee that secrets are erased from memory, and overwriting cannot reliably sanitise "
        "flash storage.",
        f"The report is in English and contains {pages} pages, 5 chapters, {figures} figure and {tables} tables.",
    ]


def ABSTRACT_ET(pages, figures, tables):
    return [
        "Käesolev aruanne kirjeldab tööriista securefm (sfm), mis krüpteerib, dekrüpteerib ja kustutab "
        "turvaliselt faile Linuxi käsureal. Tööriist valmis aine ICS0022 Turvaline programmeerimine "
        "semestriprojektina. Eesmärk oli rakendada kursusel käsitletud turvalise programmeerimise põhimõtteid "
        "(krüptograafia, mälu turvaline haldamine, sisendi valideerimine, juurdepääsukontroll, logimine ja "
        "veakäsitlus) väikeses, kuid terviklikus rakenduses ning näidata testidega, et iga turvameede toimib.",
        "Failid krüpteeritakse algoritmiga AES-256-GCM autenditud 64 KiB plokkidena, kasutades igale failile "
        "eraldi juhuslikku võtit. Failivõtmed on krüpteeritud ülemvõtmega, mida kaitseb kasutaja paroolist "
        "Argon2id-funktsiooniga tuletatud võti. Faile avatakse sümbolinke järgimata ja neid kontrollitakse "
        "avatud failideskriptori kaudu; dekrüpteeritud väljund avaldatakse atomaarselt alles pärast kõigi "
        "plokkide autentimist. Turvaline kustutamine kirjutab faili sisu enne eemaldamist üle. Kõik "
        "turvalisuse seisukohalt olulised sündmused salvestatakse struktureeritud JSON-auditilogisse, mis ei "
        "sisalda kunagi saladusi.",
        "Turvaanalüüs põhineb ohumudelil, milles on kolm ründajat ja neliteist ohtu. Lahendust kontrollivad "
        "92 automaattesti, otsast lõpuni käivitus päris terminalis, mutatsioonikontroll, staatiline analüüs "
        "tööriistaga Bandit ning sõltuvuste audit tööriistaga pip-audit, mis leidis teegi cryptography "
        "haavatava versiooni, mis seejärel uuendati. Peamised allesjäävad piirangud tulenevad platvormist: "
        "Python ei suuda tagada saladuste kustutamist mälust ning ülekirjutamine ei puhasta usaldusväärselt "
        "välkmälu.",
        f"Aruanne on kirjutatud inglise keeles ning sisaldab {pages} lehekülge, 5 peatükki, {figures} joonist "
        f"ja {tables} tabelit.",
    ]


ABBREVIATIONS = [
    ("AAD", "Additional authenticated data: data that an AEAD cipher authenticates but does not encrypt"),
    ("AEAD", "Authenticated encryption with associated data"),
    ("AES", "Advanced Encryption Standard"),
    ("Argon2id", "Memory-hard password hashing and key derivation function (RFC 9106)"),
    ("CLI", "Command-line interface"),
    ("CSPRNG", "Cryptographically secure pseudo-random number generator"),
    ("CWE", "Common Weakness Enumeration"),
    ("DEK", "Data encryption key: the random key that encrypts one file"),
    ("GCM", "Galois/Counter Mode, an AEAD mode for block ciphers"),
    ("KDF", "Key derivation function"),
    ("KEK", "Key encryption key: the key derived from the master password"),
    ("MK", "Master key: random key, wrapped by the KEK, that wraps every DEK"),
    ("OWASP", "Open Worldwide Application Security Project"),
    ("SSD", "Solid-state drive"),
    ("STRIDE", "Threat categories: spoofing, tampering, repudiation, information disclosure, denial of "
               "service, elevation of privilege"),
    ("TOCTOU", "Time-of-check to time-of-use race condition"),
]

ARCH = DOCS / "architecture.png"

BODY = [
    # ------------------------------------------------------------------ 1
    ("heading", "1 Introduction", 1),
    ("para", "Personal computers hold files that their owners would not want anyone else to read: tax "
             "returns, scanned identity documents, private keys, medical records. These files are exposed "
             "when a laptop is lost or stolen, when a disk or backup is copied, or when other people have "
             "accounts on the same machine. Encrypting the files at rest addresses this, but the encryption "
             "tool then becomes part of the attack surface. A tool that handles file paths carelessly can be "
             "made to overwrite or reveal the wrong file, one that logs too much leaks what it protects, and "
             "one that leaves the plaintext original on disk protects nothing."),
    ("para", "securefm (sfm) is a command-line tool that encrypts, decrypts and securely deletes files for "
             "a single user on Linux. It was developed as the semester project of ICS0022 Secure "
             "Programming (Project 1, Secure File Encryption and Management System). The main interest of "
             "the project is not the encryption algorithm, which comes from a well-reviewed library, but "
             "everything around it: how keys are derived and kept, how files are opened and replaced, how "
             "input is validated, what is logged and what an error message may say."),
    ("heading", "1.1 Objectives", 2),
    ("para", "The project requirements define six security objectives. The tool must:"),
    ("bullets", [
        "encrypt and decrypt files, and securely delete files, through clear command-line options;",
        "handle memory securely, without memory corruption and with key material kept for as short a time "
        "as possible;",
        "authenticate the user with a password that is stored only as a salted, slow hash or verifier;",
        "validate and sanitise all input, such as file names and passwords, to prevent injection and "
        "path-based attacks;",
        "enforce per-user ownership on every file operation;",
        "log significant actions in a structured format (event, user or session, time, source address, "
        "outcome) without logging secrets, and show users only generic error messages.",
    ]),
    ("para", "A further objective, set by the assessment criteria, is that each control is demonstrated: "
             "every security claim in this report is backed by an automated test or by the recorded "
             "end-to-end run in docs/TEST_RESULTS.md."),
    ("heading", "1.2 Scope", 2),
    ("para", "In scope are single files of any size on a local Linux file system, used by the owner of the "
             "files. Out of scope are directories as a unit, sharing encrypted files between users, "
             "protection against an attacker with root privileges or a keylogger on the machine while the "
             "tool runs, and hiding file names, sizes and timestamps."),
    ("heading", "1.3 Structure of the report", 2),
    ("para", "Chapter 2 describes the requirements, the choice of language and libraries, the architecture "
             "and the threat model. Chapter 3 explains how each component is implemented and which security "
             "technique it uses. Chapter 4 analyses the remaining vulnerabilities, lists the problems found "
             "and fixed during development, and describes the testing. Chapter 5 summarises the results and "
             "what was learned. Appendix 1 explains how to reproduce every result in this report."),

    # ------------------------------------------------------------------ 2
    ("heading", "2 Design", 1),
    ("heading", "2.1 Requirements and where they are met", 2),
    ("table", "Project requirements and the sections that implement them.",
     ["Requirement (project description)", "Implementation", "Section"],
     [
         ["Encrypt and decrypt files", "`sfm encrypt`, `sfm decrypt`, `sfm verify`; AES-256-GCM, per-file key",
          "3.2, 3.3"],
         ["Securely delete files", "`sfm delete`, `sfm encrypt --shred`", "3.8"],
         ["Secure memory management", "SecureBuffer (mlock, zeroing), core dumps disabled, bounded reads",
          "3.5"],
         ["Password authentication, salted hash", "Argon2id with random salt; master-key unwrap as verifier",
          "3.4"],
         ["Input validation and sanitisation", "path, password and option validation; no shell", "3.6"],
         ["Per-user access control", "owner and file-type checks on the open descriptor; 0600 outputs", "3.7"],
         ["Structured logging without secrets", "JSON audit records with session, user, source, outcome", "3.9"],
         ["Generic user-facing errors", "fixed messages, no tracebacks, defined exit codes", "3.10"],
     ], [5.2, 8.3, 1.8]),
    ("heading", "2.2 Language and libraries", 2),
    ("para", "The tool is written in Python 3.11 or newer. Python is memory-safe: every string and buffer "
             "access is bounds-checked, so the buffer overflows and string-handling bugs that the project "
             "description warns about for C (and that functions such as strncpy and snprintf help to avoid) "
             "cannot occur in the tool's own code. The price is less control over where secrets live in "
             "memory; Section 3.5 describes how this is handled and Section 4.4 what remains."),
    ("para", "Two libraries are used, and only through one module (crypto.py):"),
    ("bullets", [
        "**pyca/cryptography** [10] for AES-256-GCM. Its AESGCM class is a high-level AEAD interface over "
        "OpenSSL, so the tool never handles block-cipher modes, padding or tag comparison itself.",
        "**argon2-cffi** [11], the Python binding of the Argon2 reference implementation, for password-based "
        "key derivation. Argon2id is the variant recommended by RFC 9106 [2] and OWASP [3].",
    ]),
    ("para", "Everything else (argument parsing, file handling, logging, random numbers via os.urandom and "
             "secrets) comes from the standard library. Development tools are pytest, pexpect, Bandit and "
             "pip-audit."),
    ("heading", "2.3 Architecture", 2),
    ("para", "Figure 1 shows the components, the data flows, where files and keys are located, and the trust "
             "boundaries. The user and the running sfm process are trusted. Everything on the file system is "
             "untrusted: the tool must assume that any file, including its own keystore, may have been read, "
             "replaced or modified since it was written."),
    ("figure", ARCH, "Architecture of sfm: components, data flow, key locations and trust boundaries."),
    ("para", "The code is split into six modules with one responsibility each. cli.py is the only module "
             "that talks to the user; crypto.py is the only one that calls cryptographic libraries; fileio.py "
             "is the only one that opens, replaces or deletes user files. This makes each security property "
             "the responsibility of a single, small piece of code: for example, all symbolic-link and "
             "ownership checks are in fileio.py (187 lines), and a reviewer does not have to look for file "
             "access anywhere else."),
    ("para", "Every command follows the same order: (1) validate all arguments, (2) ask for the password and "
             "authenticate, (3) perform the operation through fileio.py, (4) write audit records. Invalid "
             "input is therefore rejected before any key is derived or any file is opened."),
    ("heading", "2.4 Threat model", 2),
    ("para", "The assets are the contents of the user's files, the master password, the keys derived from "
             "it, the integrity of encrypted files, and the audit trail. Three threat actors are considered:"),
    ("bullets", [
        "**A1, another local user without root privileges** who can create files and symbolic links in "
        "shared directories (such as /tmp) and race with the tool.",
        "**A2, an offline attacker** who obtains a copy of the disk, a backup or the encrypted files and the "
        "keystore, and can modify them and guess passwords without limit.",
        "**A3, malware or a careless program running as the user** that can modify files the user later "
        "processes, but cannot read the memory of the sfm process.",
    ]),
    ("para", "The operating system, the Python interpreter, the two libraries and the terminal are assumed to "
             "be trusted. Table 2 lists the threats with their STRIDE category, the mitigation and where the "
             "mitigation is verified."),
    ("table", "Threats, mitigations and verification.",
     ["ID", "Threat (STRIDE)", "Mitigation", "Verified by"],
     [
         ["T1", "Encrypted file read by A2 (I)", "AES-256-GCM, random 256-bit key per file", "round-trip tests; "
          "E2E 2"],
         ["T2", "Password guessed offline from a copied keystore (I, E)",
          "Argon2id, 64 MiB, t=3, random salt; 12-character minimum", "E2E 1, 3"],
         ["T3", "Encrypted file modified, truncated, reordered or extended (T)",
          "per-chunk GCM tag; header, counter and last-chunk flag in AAD; no partial output",
          "4 tampering tests; E2E 4"],
         ["T4", "Keystore edited to weaken or abuse the KDF (T, D)",
          "KDF parameters in AAD; lower and upper bounds checked before the KDF runs", "downgrade and "
          "cost tests"],
         ["T5", "Symbolic or hard link redirects a read, write or deletion (T, E)",
          "O_NOFOLLOW; regular files only; link count and inode checks", "symlink and hard-link tests; E2E 5"],
         ["T6", "File swapped between check and use (TOCTOU) (T)",
          "checks on the open descriptor; atomic link/replace; inode re-check on delete", "design; tests above"],
         ["T7", "Tool used on, or overwrites, another user's file (E)",
          "owner check via fstat; --force only on own regular files; outputs 0600", "ownership tests"],
         ["T8", "Keys reach swap, core dumps or stay in memory (I)",
          "SecureBuffer with mlock and zeroing; RLIMIT_CORE=0", "key-wiping tests"],
         ["T9", "Secrets or internals in logs or error messages (I)",
          "field allow-list in the logger; fixed error texts; no tracebacks", "logging and error tests; E2E 8"],
         ["T10", "Control characters in names inject into terminal or log (T, R)",
          "C0/C1/DEL/bidi characters rejected; log values escaped", "validation tests; E2E 5"],
         ["T11", "Plaintext original left behind after encryption (I)",
          "`sfm delete`, `encrypt --shred`", "deletion tests; E2E 6"],
         ["T12", "Online password guessing through the CLI (S)", "Argon2id cost plus 1 s delay per failure",
          "delay test; E2E 3"],
         ["T13", "Misuse goes unnoticed or is denied later (R)",
          "audit records with session, user, source address and outcome", "logging tests; E2E 8"],
         ["T14", "Known vulnerability in a dependency (all)", "pinned versions; pip-audit", "Section 4.3"],
     ], [1.0, 4.8, 6.4, 3.4], 8.5),

    # ------------------------------------------------------------------ 3
    ("heading", "3 Implementation", 1),
    ("heading", "3.1 Overview", 2),
    ("para", "sfm 1.0.0 consists of 1013 lines of Python in the package sfm and 835 lines of tests. It "
             "provides seven commands: init, encrypt, decrypt, verify, info, delete and passwd. The user "
             "manual (docs/USER_MANUAL.md) describes their use; this chapter describes how they work."),
    ("heading", "3.2 Key hierarchy and keystore", 2),
    ("para", "Three levels of keys are used:"),
    ("bullets", [
        "the **KEK**, 256 bits, derived from the master password and a random 128-bit salt with Argon2id "
        "(t = 3 iterations, m = 64 MiB, p = 4 lanes); it exists only in memory;",
        "the **MK**, 256 random bits from the operating system's CSPRNG, stored in the keystore encrypted "
        "with the KEK (AES-256-GCM, random 96-bit nonce);",
        "a **DEK** per file, 256 random bits, stored in the file's header encrypted with the MK.",
    ]),
    ("para", "The keystore is a small JSON file:"),
    ("code", '{"version": 1,\n'
             ' "kdf":  {"alg": "argon2id", "salt": "<16 bytes, base64>", "t": 3, "m": 65536, "p": 4},\n'
             ' "wrap": {"nonce": "<12 bytes, base64>", "ct": "<32-byte MK + 16-byte tag, base64>"}}'),
    ("para", "The version and the KDF parameters are passed to AES-GCM as AAD when the MK is wrapped. An "
             "attacker who edits them (for example to lower the cost and speed up guessing) makes "
             "unwrapping fail. In addition, before the KDF runs, the parameters are checked against a minimum "
             "(the OWASP minimum for Argon2id: t = 2, m = 19 MiB, p = 1 [3]) and a maximum (t = 64, m = 2 GiB, "
             "p = 64), so a modified keystore cannot make the tool allocate unbounded memory either."),
    ("para", "This hierarchy has two practical benefits. Changing the password only re-wraps the MK with a "
             "new KEK and a new salt; no file has to be re-encrypted. And because every file has its own "
             "DEK, each AES key encrypts only one file, which keeps the number of GCM nonces per key far below "
             "the limits of NIST SP 800-38D [1]."),
    ("heading", "3.3 File format and streaming encryption", 2),
    ("para", "An encrypted file consists of a 93-byte header followed by encrypted chunks (Table 3). "
             "Files are processed in 64 KiB chunks, so files of any size are handled with constant memory."),
    ("table", "Header of an .sfm file.",
     ["Field", "Size (bytes)", "Content"],
     [
         ["magic", "4", "`SFM\\x01`"],
         ["version", "1", "format version, currently 1"],
         ["chunk_size", "4", "plaintext bytes per chunk, big-endian (65 536)"],
         ["file_id", "16", "random"],
         ["dek_nonce", "12", "nonce used to wrap the DEK"],
         ["wrapped_dek", "48", "AES-256-GCM(MK, DEK): 32-byte key and 16-byte tag; AAD binds magic, "
                               "version, chunk size and file id"],
         ["nonce_prefix", "8", "random prefix for the chunk nonces"],
     ], [3.2, 2.6, 10.2]),
    ("para", "Chunk number i is encrypted with the DEK, the nonce `prefix || i` (8 + 4 bytes) and the AAD "
             "`header || i || last`, where last is 1 for the final chunk and 0 otherwise. The final chunk is "
             "always present, even if it is empty. This is the STREAM construction of Hoang et al. [4], and "
             "each element of the AAD stops one attack: binding the header prevents mixing chunks or headers "
             "between files; the counter detects reordered, dropped or duplicated chunks; and the last flag "
             "detects truncation at a chunk boundary and data appended after the end, which per-chunk tags "
             "alone would miss. The counter is limited to 2^32 chunks (256 TiB)."),
    ("para", "When decrypting, the tool reads one chunk ahead to know whether the current chunk is the last "
             "one. Plaintext is written to a temporary file that is only published when the final chunk has "
             "been authenticated (Section 3.7), so tampering never leaves partial plaintext on disk."),
    ("heading", "3.4 Authentication", 2),
    ("para", "The master password is never stored, not even as a hash. Authentication succeeds if the KEK "
             "derived from the password correctly unwraps the MK, which AES-GCM verifies with its 128-bit "
             "tag. This is a salted, memory-hard password verifier: it has the same strength as storing an "
             "Argon2id hash, and it binds authentication to the key that is actually needed. A wrong password "
             "and a modified keystore produce the same error ('wrong master password or keystore was "
             "modified'), so the response does not tell an attacker which one occurred."),
    ("para", "Every command except init requires the password, including info and delete, which do not need "
             "a key, because the project requires that the user authenticates to use the tool. The password "
             "is read only with getpass (no echo). It is never accepted as an argument or environment "
             "variable, where it would end up in shell history, in the process list or in scripts."),
    ("para", "After a failed attempt the tool waits one second before exiting. On the development machine one "
             "Argon2id derivation takes about 0.08 s, so the delay dominates and limits guessing through the "
             "tool to about one attempt per second per process. This only protects the online path; against "
             "an attacker who copies the keystore (A2), the real protection is the 64 MiB memory cost per "
             "guess, which makes parallel guessing on GPUs expensive, together with the password rules in "
             "Section 3.6."),
    ("heading", "3.5 Secure memory management", 2),
    ("para", "Because Python checks the bounds of every buffer access, the tool's own code cannot overflow "
             "a buffer. The equivalents of the C advice to use strncpy and snprintf are bounded inputs: the "
             "header is read with a fixed size and parsed with a fixed struct layout; the chunk size from a "
             "header is checked to be between 1 KiB and 16 MiB before any buffer of that size is read; the "
             "keystore is read with a 64 KiB limit; paths and passwords have maximum lengths."),
    ("para", "The remaining memory concern is the lifetime of secrets. The measures are:"),
    ("bullets", [
        "keys are kept in mutable bytearray objects, never in immutable bytes where avoidable, so they can be "
        "overwritten;",
        "the MK is held in a SecureBuffer, a context manager that locks its pages with mlock(2) so they are "
        "never written to swap [9], and that overwrites the buffer with zeros and unlocks it on exit, also "
        "when the operation fails with an exception; a bytearray handed to it is adopted rather than copied, "
        "so no second, unwiped copy of the key is left behind;",
        "the KEK and every DEK are zeroed in finally blocks as soon as they have been used;",
        "core dumps are disabled at start-up with setrlimit(RLIMIT_CORE, 0), so a crash cannot write keys "
        "to disk;",
        "keys exist only for the duration of one command; nothing is cached between invocations.",
    ]),
    ("para", "The tests check these measures directly: they record every SecureBuffer the CLI creates and "
             "assert that its contents are all zeros after encryption, after decryption and after a failed "
             "decryption of a tampered file, and that the very bytearray returned by keystore.unlock is "
             "zeroed after the command. Section 4.4 discusses the copies that Python and the "
             "libraries make and that the tool cannot erase."),
    ("heading", "3.6 Input validation and sanitisation", 2),
    ("para", "All arguments are validated before a password is asked for. Invalid input is rejected with a "
             "message; it is never silently corrected, because a corrected path is a different path from the "
             "one the user meant. File paths are rejected if they:"),
    ("bullets", [
        "are empty or consist only of white space;",
        "contain a NUL byte, any C0 or C1 control character, DEL, or a Unicode format character such as "
        "U+202E RIGHT-TO-LEFT OVERRIDE, which could clear the terminal or disguise a name such as "
        "invoice[U+202E]txt.exe (shown as invoiceexe.txt) on screen and in logs (CWE-150 [12]);",
        "are longer than 4096 characters, or have a final name longer than 255 bytes;",
        "do not name a file ('.', '..');",
        "for encryption, already end in .sfm; or name an output that equals the input, or the tool's own "
        "keystore or audit log.",
    ]),
    ("para", "Passwords are limited to 1024 characters and may not contain control characters. A new password "
             "must have at least 12 characters, at least 5 different characters, must not be on a list of "
             "common passwords, and must be typed twice. The number of overwrite passes for delete is parsed "
             "as a decimal integer and must be between 1 and 7; anything else is a usage error (exit code 2)."),
    ("para", "**Command injection** is excluded by design rather than by filtering: the tool never starts a "
             "shell or another program, so no input is ever interpreted as a command. The end-to-end run "
             "shows the file name `report.pdf; rm -rf ~` being treated as an ordinary, non-existent file."),
    ("para", "**Path traversal** needs a different treatment in a local tool than in a server. The user runs "
             "sfm with their own privileges and may legitimately name any path, including ../ paths, so there "
             "is no base directory to confine. The security boundary is instead the file itself: every file "
             "must be a regular file, must not be a symbolic link and must be owned by the user (Section 3.7). "
             "A traversal such as ../../etc/passwd is therefore refused with 'access denied (you do not own "
             "this file)', and the keystore and audit log are protected by name after resolving the path. An "
             "earlier version computed the resolved path for this purpose but never used it; this is listed "
             "as V9 in Table 4."),
    ("heading", "3.7 Safe file handling and access control", 2),
    ("para", "Checks that are made on a path and then acted on through the same path are vulnerable to "
             "TOCTOU races (CWE-367 [12]): another user can replace the file between the check and the use. "
             "sfm therefore makes its checks on the open file descriptor:"),
    ("bullets", [
        "every input is opened with O_NOFOLLOW, which makes the kernel refuse a symbolic link in the last "
        "path component [8];",
        "fstat on the descriptor must report a regular file (not a directory, device or FIFO) whose owner is "
        "the running user;",
        "outputs are written to a new temporary file in the target directory, created by mkstemp with mode "
        "0600, then flushed and fsync'ed;",
        "without --force, the temporary file is published with link(2), which fails atomically if the name "
        "has appeared in the meantime, so a file is never silently overwritten;",
        "with --force, the existing target must be a regular file owned by the user, which is checked again "
        "immediately before the atomic rename;",
        "the directory is fsync'ed so that the new name survives a crash;",
        "the keystore is read through the same checks and must in addition not be writable by the group or "
        "by other users.",
    ]),
    ("para", "Every file sfm creates (keystore, audit log, .sfm files and decrypted files) is readable and "
             "writable by its owner only."),
    ("heading", "3.8 Secure deletion", 2),
    ("para", "`sfm delete FILE` and `sfm encrypt FILE --shred` remove a file so that its contents cannot be "
             "recovered with ordinary file-recovery tools. The implementation (fileio.secure_delete):"),
    ("bullets", [
        "opens the file read-write with O_NOFOLLOW and checks on the descriptor that it is a regular file, "
        "owned by the user and has exactly one hard link; with more links the data would survive under the "
        "other name;",
        "overwrites the whole file in place with random data, one to seven times, calling fsync after each "
        "pass so that the data reaches the disk instead of only the page cache;",
        "truncates the file to zero length and syncs again;",
        "renames it to a random name, so that the original name is also removed from the directory, and "
        "checks with lstat that the renamed object is still the same inode (device and inode number) that "
        "was overwritten; if not, it renames it back and stops;",
        "unlinks it and syncs the directory.",
    ]),
    ("para", "delete asks for the password and for a typed confirmation ('yes'); without a terminal and "
             "without --yes it deletes nothing. encrypt --shred deletes the original only after the encrypted "
             "file has been written, synced and published, so a failure at any point leaves the original "
             "intact."),
    ("para", "Overwriting has well-known limits. On magnetic disks one pass of random data is sufficient [5], "
             "[6]. On SSDs and other flash storage, the controller writes new data to new physical pages and "
             "the old pages remain readable to someone who reads the chips directly; Wei et al. showed that "
             "per-file overwriting is unreliable on such drives [7]. Copy-on-write file systems (btrfs, ZFS), "
             "data journaling and snapshots can also keep old copies. The user manual explains this and "
             "recommends using encrypt --shred as early as possible together with full-disk encryption."),
    ("heading", "3.9 Structured logging", 2),
    ("para", "Every command writes a start record and a success or failure record to "
             "~/.config/sfm/audit.log, and every password check writes an auth record. Each record is one "
             "JSON object on one line with the fields required by the project: timestamp (ts), event, "
             "outcome, session (a random 64-bit identifier per invocation that links the records of one "
             "command), user and uid, and src, the source address. src is the client address of the SSH "
             "connection when the user is logged in over SSH and 'local' otherwise; the value is parsed and "
             "validated as an IP address before it is logged. An example record:"),
    ("code", '{"ts": "2026-11-26T14:20:10+0200", "level": "INFO", "event": "decrypt", "outcome": "success",\n'
             ' "session": "f2efc80bdd23dadc", "user": "pwn", "uid": 1000, "src": "local", "command": "decrypt",\n'
             ' "file": "notes.txt.sfm", "output": "notes.txt", "bytes": 13}'),
    ("para", "Three measures prevent the log itself from becoming a vulnerability. First, the logger accepts "
             "only an allow-list of fields (command, file, output, bytes, reason) and raises an error for any "
             "other field, so a future change cannot add a password field by mistake (CWE-532). Second, "
             "values are stripped of non-printable characters and limited to 512 characters, and every record "
             "is written with json.dumps, so a file name cannot inject a fake record (CWE-117 [12], OWASP "
             "Logging Cheat Sheet [13]). Third, the log is opened with O_APPEND and O_NOFOLLOW and mode 0600; an existing log must be a "
             "regular file owned by the user (checked with fstat on the descriptor) and its mode is reset to "
             "0600. "
             "If the log cannot be written, the tool continues without it rather than failing or explaining "
             "why."),
    ("heading", "3.10 Error handling and exit codes", 2),
    ("para", "Expected errors are raised as SFMError (with the subclasses AuthError and IntegrityError) "
             "whose message is written to be shown to the user: short, fixed text plus at most the path the "
             "user typed, never a stack trace, an exception text from a library, or key material. Any other "
             "exception is caught at the top level, recorded in the log as 'internal error' and shown as "
             "'sfm: error: unexpected internal error' only. A test injects an exception whose text contains a "
             "file path and checks that neither the terminal nor the log shows it."),
    ("para", "The exit code reports the outcome: 0 for success, 1 for a refused or failed operation, 2 for a "
             "usage error and 130 for an interruption with Ctrl+C. Scripts and monitoring can therefore "
             "distinguish success from failure without parsing text."),

    # ------------------------------------------------------------------ 4
    ("heading", "4 Security analysis and testing", 1),
    ("heading", "4.1 Analysis of the design", 2),
    ("para", "Against the offline attacker A2, the confidentiality of a file rests on AES-256-GCM with a "
             "random key per file and on the master password. Since keys are random and nonces are never "
             "reused under one key (a fresh DEK and nonce prefix per file, a counter per chunk), the "
             "encryption itself is not the weak point; the password is. Argon2id with 64 MiB per guess and "
             "the minimum length of 12 characters make guessing expensive, but a password from a "
             "leaked-password list would still fall quickly. The common-password check covers only a handful "
             "of entries (Section 4.4)."),
    ("para", "Against A2 and A3 modifying files, integrity is complete for .sfm files: every byte of the "
             "header is either authenticated directly (AAD of every chunk) or protects itself (the wrapped "
             "DEK), and every way of changing the body was tested. The keystore is protected by GCM and the "
             "AAD binding, and in addition by structural checks, bounds on its size and parameters and "
             "permission checks, so that a modified keystore fails safely before expensive work is done."),
    ("para", "Against the local user A1, the relevant weaknesses are link following (CWE-59), TOCTOU "
             "(CWE-367) and missing ownership checks (CWE-283). All file access goes through fileio.py, which "
             "checks the descriptor rather than the path. One race remains in principle: secure_delete opens "
             "the file, overwrites it, and then renames and unlinks it by name. If A1 could replace the name "
             "in between, the wrong file would be unlinked; the inode re-check after the rename detects this "
             "and restores the name. A1 also needs write access to the directory for this, which in a "
             "directory owned by the user they do not have."),
    ("heading", "4.2 Vulnerabilities found and fixed during development", 2),
    ("para", "Before the final version, the Checkpoint 3 code was reviewed against the project requirements "
             "and the threat model, and the tests were checked with mutations (Section 4.3). Table 4 lists "
             "what was found and how it was fixed."),
    ("table", "Problems found in the Checkpoint 3 version and their fixes.",
     ["ID", "Problem", "Weakness", "Found by", "Fix"],
     [
         ["V1", "No secure deletion: the requirement was listed as out of scope, so plaintext originals "
                "stayed on disk after encryption", "CWE-226", "requirements review",
          "`sfm delete`, `encrypt --shred` (3.8)"],
         ["V2", "Keystore owner checked on the path, then read through the path, following symbolic links",
          "CWE-59, CWE-367", "code review", "read through the descriptor with O_NOFOLLOW (3.7)"],
         ["V3", "KDF parameters bounded only from below: an edited keystore could request gigabytes of memory "
                "before authentication", "CWE-400", "code review", "upper bounds checked before the KDF "
                                                                    "runs (3.2)"],
         ["V4", "--force could replace a file of another user, or a non-regular file, in a shared directory",
          "CWE-283", "code review", "owner and type check before replacing (3.7)"],
         ["V5", "Only C0 control characters rejected in paths; DEL, C1 and bidi characters could manipulate "
                "the terminal and disguise names", "CWE-150", "review, tests", "reject Unicode categories Cc "
                                                                               "and Cf (3.6)"],
         ["V6", "Log records lacked outcome, session and source address; any field could be logged",
          "CWE-778, CWE-532", "requirements review", "new record format and field allow-list (3.9)"],
         ["V7", "cryptography 46.0.7 had four published advisories, one in the bundled OpenSSL",
          "CWE-1395", "pip-audit", "pin raised to cryptography 50.0.2"],
         ["V8", "Tests that could not fail: two key-wiping tests asserted nothing, some validation tests "
                "passed because the file did not exist", "-", "mutation check", "tests rewritten to assert "
                                                                                "the property"],
         ["V9", "Path check computed the resolved path but never used it, while the progress note claimed a "
                "traversal check", "-", "code review", "dead code removed, policy documented (3.6)"],
         ["V10", "info and passwords: info worked without authentication; passwords had no length or "
                 "character limits", "CWE-306, CWE-20", "requirements review", "authentication for every "
                                                                               "command; password rules"],
         ["V11", "SecureBuffer copied the master key it was given, so the bytearray returned by "
                 "keystore.unlock was never zeroed", "CWE-226, CWE-316", "final code review",
          "SecureBuffer adopts a bytearray instead of copying it (3.5)"],
         ["V12", "sfm init checked that no keystore existed, then wrote with overwrite allowed: a keystore "
                 "created in between would be replaced and its files lost", "CWE-367", "final code review",
          "init publishes with an atomic no-overwrite link"],
         ["V13", "An existing audit log was appended to without checking its owner, type or mode",
          "CWE-276, CWE-732", "final code review", "fstat check on the descriptor; mode reset to 0600 (3.9)"],
     ], [1.0, 6.2, 2.4, 2.4, 4.0], 8.5),
    ("para", "The dependency finding (V7) is worth a remark. Three of the four advisories concern X.509 "
             "certificate verification and PKCS#7 decryption, code that sfm never calls. The fourth, "
             "GHSA-537c-gmf6-5ccf, concerns the copy of OpenSSL that is bundled in the library's wheels and "
             "could therefore affect the AES implementation sfm uses. Rather than argue about reachability, "
             "the version was upgraded and the pin changed to cryptography>=50.0.2,<51."),
    ("heading", "4.3 Testing", 2),
    ("para", "The tool was tested at four levels. The complete output of every run is in docs/TEST_RESULTS.md, "
             "which is generated by scripts/make_test_results.py, together with a table that maps every "
             "requirement to its tests."),
    ("para", "**Unit and integration tests.** 92 pytest tests call the CLI entry point with scripted password "
             "prompts in an isolated directory (Table 5). They use small Argon2 parameters so that the suite "
             "runs in under a second. Ownership is tested by changing the uid the code sees, because the "
             "tests cannot create files owned by another user without root."),
    ("table", "Automated tests by area.",
     ["Area", "Tests", "Examples"],
     [
         ["Encryption and decryption correctness", "5", "round trips of 0 B, 1 B, one chunk, 3 chunks + 7 B; "
                                                         "password change keeps files readable"],
         ["Tampering and integrity", "5", "bit flip, truncation, appended data, dropped last chunk, KDF "
                                          "downgrade"],
         ["Secure deletion", "18", "data overwritten before truncation; passes 1/3/7; invalid passes; "
                                   "confirmation; symlink, hard link, directory, other user, keystore refused"],
         ["Authentication and passwords", "10", "wrong password, delay, weak, too long, control characters, "
                                                "mismatch, info and delete require the password"],
         ["Keystore hardening", "9", "symlink, group-writable, oversized, malformed, excessive KDF cost, never replaced on init"],
         ["Input validation", "17", "empty, NUL, C0/C1/DEL/bidi characters, long names, '.', '..', missing "
                                    "files, double encryption, output equals input"],
         ["File-system safety and access control", "6", "symlinked input and output, overwrite protection, "
                                                         "0600 permissions, other users' files"],
         ["Secure memory", "8", "SecureBuffer zeroing; MK zeroed after encrypt, decrypt and failure; key adopted, not copied"],
         ["Logging", "13", "required fields, SSH source address, failures logged, no secrets, injection, "
                           "0600 enforced, foreign log refused"],
         ["Error handling", "1", "internal error shows a generic message only (plus the generic auth "
                                 "message, counted above)"],
         ["Total", "92", "all passed (0.4 s)"],
     ], [5.2, 1.4, 9.4], 9),
    ("para", "**Delete test.** The most interesting test is the one for secure deletion. It opens a second "
             "descriptor on the file before calling sfm delete and replaces os.ftruncate with a wrapper that "
             "reads the file through that descriptor just before the truncation. The test then asserts that "
             "the content seen at that moment has the original length but does not contain the original "
             "data, that the file is afterwards empty and gone, and that no renamed copy remains."),
    ("para", "**End-to-end run.** scripts/e2e_demo.py runs the installed sfm program in a pseudo-terminal, so "
             "passwords pass through getpass exactly as when a person types them, with the production Argon2id "
             "parameters. It executes 26 commands covering every feature and attack in this report and makes "
             "22 checks on the resulting files and log; all passed. It is also the script for the live "
             "demonstration."),
    ("para", "**Mutation check.** A test suite only shows that a control works if the suite fails when the "
             "control is missing. Nine controls were therefore disabled one at a time in a copy of the code: "
             "the overwrite loop in secure deletion, the hard-link check, the owner check before --force, the "
             "keystore and log protection, the control-character check, the zeroing in SecureBuffer, key "
             "adoption in SecureBuffer, the no-overwrite rule of sfm init and the audit log owner and mode "
             "check. Each mutation made between one and five tests fail. This check found the tests that could not fail "
             "(V8 in Table 4)."),
    ("para", "**Static analysis and dependency audit.** Bandit [14] reports no issues in the 832 lines of code "
             "it scans, without any suppression comments. pip-audit [15] reports no known vulnerabilities in "
             "the dependencies after the upgrade described in Section 4.2."),
    ("heading", "4.4 Remaining risks and limitations", 2),
    ("bullets", [
        "**Secrets in memory.** The password arrives as an immutable Python str, the cryptography library "
        "receives bytes copies of keys, and OpenSSL keeps its own key schedule. sfm cannot erase these "
        "copies. It limits their lifetime to one command, keeps them out of core dumps and keeps the MK "
        "locked in memory, but an attacker who can read the process's memory while it runs will find keys.",
        "**Flash storage and copy-on-write file systems.** Secure deletion cannot reach old physical copies "
        "(Section 3.8).",
        "**Metadata.** File names, sizes and timestamps of .sfm files are not hidden.",
        "**Audit log integrity.** The user who owns the log can edit it. A production tool would forward "
        "records to syslog or a remote collector.",
        "**Weak passwords.** The list of common passwords is small; checking against a large breached-password "
        "list, as NIST SP 800-63B recommends [16], would be better.",
        "**Single point of failure.** Losing the keystore or forgetting the password makes all files "
        "unrecoverable. There is deliberately no recovery mechanism, which the user manual states clearly.",
        "**Platform.** The protections rely on POSIX features (O_NOFOLLOW, fstat ownership, mlock, "
        "setrlimit) and are only tested on Linux.",
    ]),

    # ------------------------------------------------------------------ 5
    ("heading", "5 Conclusion", 1),
    ("para", "sfm meets the six security requirements of the project. Files are protected with authenticated "
             "encryption under a three-level key hierarchy; the password is verified through a salted, "
             "memory-hard KDF and never stored; keys are kept in locked, wiped buffers for one command only; "
             "all input is validated before it is used; every file operation checks the file type and the "
             "owner on the open descriptor; files can be securely deleted; and a structured audit log records "
             "every operation without recording any secret. Each of these properties is demonstrated by tests "
             "that were themselves checked to fail when the property is removed."),
    ("para", "The main lessons of the project are the following."),
    ("bullets", [
        "**The cipher is the easy part.** The algorithm came from a library in one line; the effort went into "
        "the file format (truncation is invisible to per-chunk tags), file handling and error paths.",
        "**Check the object, not the name.** Every file-system check that is made on a path and then acted "
        "on through the path is a race. Opening first and checking the descriptor removed a whole class of "
        "problems.",
        "**Fail closed and say little.** Rejecting unusual input instead of cleaning it, refusing to delete "
        "without confirmation, and showing fixed error messages made the behaviour simpler to reason about "
        "and to test.",
        "**Tests must be able to fail.** Two tests from an earlier checkpoint passed whether or not keys were "
        "wiped. Disabling each control on purpose is a cheap way to find such tests.",
        "**Dependencies are part of the attack surface.** A version that was current when the project started "
        "had four advisories by the end of the semester.",
    ]),
    ("para", "The main challenges were the limits of the platform: Python offers no reliable way to erase "
             "secrets, and storage hardware decides whether overwritten data is really gone. Both were "
             "addressed as far as possible and documented honestly rather than hidden. Testing interactive "
             "password prompts and ownership checks without root also required some care (scripted getpass, "
             "a pseudo-terminal for the end-to-end run, a substituted uid)."),
    ("para", "Possible future work includes encrypting directories as one archive, hiding file names, "
             "checking new passwords against a breached-password list, forwarding the audit log to an "
             "append-only remote store, and offering an optional, user-controlled key backup."),

    # ------------------------------------------------------------------ references
    ("heading", "References", 1),
    ("para", "[1] M. Dworkin, \"Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) "
             "and GMAC,\" NIST Special Publication 800-38D, National Institute of Standards and Technology, "
             "2007.", "left"),
    ("para", "[2] A. Biryukov, D. Dinu, D. Khovratovich and S. Josefsson, \"Argon2 Memory-Hard Function for "
             "Password Hashing and Proof-of-Work Applications,\" RFC 9106, IETF, 2021.", "left"),
    ("para", "[3] OWASP Foundation, \"Password Storage Cheat Sheet,\" OWASP Cheat Sheet Series. [Online]. "
             "Available: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
     "left"),
    ("para", "[4] V. T. Hoang, R. Reyhanitabar, P. Rogaway and D. Vizár, \"Online Authenticated-Encryption and "
             "its Nonce-Reuse Misuse-Resistance,\" in Advances in Cryptology - CRYPTO 2015, LNCS 9215, "
             "Springer, 2015, pp. 493-517.", "left"),
    ("para", "[5] R. Kissel, A. Regenscheid, M. Scholl and K. Stine, \"Guidelines for Media Sanitization,\" "
             "NIST Special Publication 800-88 Revision 1, National Institute of Standards and Technology, "
             "2014.", "left"),
    ("para", "[6] P. Gutmann, \"Secure Deletion of Data from Magnetic and Solid-State Memory,\" in Proc. 6th "
             "USENIX Security Symposium, San Jose, CA, 1996.", "left"),
    ("para", "[7] M. Wei, L. M. Grupp, F. E. Spada and S. Swanson, \"Reliably Erasing Data from Flash-Based "
             "Solid State Drives,\" in Proc. 9th USENIX Conference on File and Storage Technologies (FAST "
             "'11), San Jose, CA, 2011.", "left"),
    ("para", "[8] The Linux man-pages project, \"open(2) - open and possibly create a file.\" [Online]. "
             "Available: https://man7.org/linux/man-pages/man2/open.2.html", "left"),
    ("para", "[9] The Linux man-pages project, \"mlock(2) - lock and unlock memory.\" [Online]. Available: "
             "https://man7.org/linux/man-pages/man2/mlock.2.html", "left"),
    ("para", "[10] Python Cryptographic Authority, \"cryptography: Authenticated encryption (AESGCM).\" "
             "[Online]. Available: https://cryptography.io/en/latest/hazmat/primitives/aead/", "left"),
    ("para", "[11] H. Schlawack, \"argon2-cffi: Argon2 for Python.\" [Online]. Available: "
             "https://argon2-cffi.readthedocs.io/", "left"),
    ("para", "[12] The MITRE Corporation, \"Common Weakness Enumeration\": CWE-20, CWE-59, CWE-117, CWE-150, "
             "CWE-226, CWE-283, CWE-306, CWE-367, CWE-400, CWE-532, CWE-778, CWE-1395. [Online]. Available: "
             "https://cwe.mitre.org/", "left"),
    ("para", "[13] OWASP Foundation, \"Logging Cheat Sheet,\" OWASP Cheat Sheet Series. [Online]. Available: "
             "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html", "left"),
    ("para", "[14] PyCQA, \"Bandit: a tool designed to find common security issues in Python code.\" "
             "[Online]. Available: https://bandit.readthedocs.io/", "left"),
    ("para", "[15] Python Packaging Authority, \"pip-audit.\" [Online]. Available: "
             "https://github.com/pypa/pip-audit", "left"),
    ("para", "[16] P. A. Grassi et al., \"Digital Identity Guidelines: Authentication and Lifecycle "
             "Management,\" NIST Special Publication 800-63B, National Institute of Standards and Technology, "
             "2017.", "left"),

    # ------------------------------------------------------------------ appendices
    ("heading", "Appendix 1 - Reproducing the results", 1),
    ("para", "All results in this report can be reproduced from the repository on a Linux machine with "
             "Python 3.11 or newer:"),
    ("code", "git clone git@github.com:kuzeyardabulut/ICS0022.git securefm && cd securefm\n"
             "python3 -m venv .venv && source .venv/bin/activate\n"
             "pip install -e \".[dev]\"\n"
             "\n"
             "pytest -v                              # 92 tests (Table 5)\n"
             "python scripts/e2e_demo.py             # end-to-end run (Section 4.3)\n"
             "python -m bandit -r sfm -f txt         # static analysis\n"
             "pip-audit                              # dependency audit\n"
             "python scripts/make_test_results.py    # all of the above -> docs/TEST_RESULTS.md\n"
             "python docs/architecture.py            # Figure 1\n"
             "python docs/report/build_report.py     # this report (needs python-docx and LibreOffice)"),
    ("heading", "Appendix 2 - Excerpt of the end-to-end run", 1),
    ("para", "The following excerpt from docs/TEST_RESULTS.md shows authentication failure, tampering "
             "detection, file-system attacks and secure deletion with the real program. Typed passwords are "
             "replaced by asterisks."),
    ("code", "$ sfm decrypt report.pdf.sfm -o x.pdf\n"
             "Master password: ********\n"
             "sfm: error: wrong master password or keystore was modified\n"
             "[exit 1]\n"
             "CHECK: no output written after failed authentication: PASS\n"
             "time for failed attempt: 1.34 s (Argon2id + 1 s failure delay)\n"
             "\n"
             "$ sfm decrypt tampered.pdf.sfm -o t.pdf\n"
             "Master password: ********\n"
             "sfm: error: file is corrupted, truncated or was modified\n"
             "[exit 1]\n"
             "CHECK: no partial plaintext after tampering: PASS\n"
             "\n"
             "$ sfm encrypt report.pdf -o link.txt --force\n"
             "Master password: ********\n"
             "sfm: error: link.txt: refusing to write through a symbolic link\n"
             "[exit 1]\n"
             "$ sfm encrypt 'invoice\\u202etxt.exe'\n"
             "sfm: error: file path contains control characters\n"
             "[exit 1]\n"
             "$ sfm encrypt ../../etc/passwd -o stolen.sfm\n"
             "Master password: ********\n"
             "sfm: error: ../../etc/passwd: access denied (you do not own this file)\n"
             "[exit 1]\n"
             "\n"
             "$ sfm delete copy.pdf --passes 3\n"
             "Master password: ********\n"
             "Permanently delete copy.pdf? Type 'yes' to confirm: yes\n"
             "Securely deleted copy.pdf (300019 bytes overwritten, 3 pass(es)).\n"
             "[exit 0]"),
]
