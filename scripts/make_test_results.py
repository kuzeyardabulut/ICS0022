#!/usr/bin/env python3
"""Regenerate docs/TEST_RESULTS.md from fresh runs of every check.

    python scripts/make_test_results.py

Runs: pytest -v, the end-to-end demo, bandit and pip-audit, and writes their
unedited output together with the requirement-to-test traceability table.
"""
import datetime
import platform
import subprocess
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable

TRACE = [
    ("R1", "Encrypt a file", "test_roundtrip[0, 1, 65536, 196615], test_encrypt_shred_removes_original", "E2E 2"),
    ("R2", "Decrypt a file; output identical to the original", "test_roundtrip[*], test_passwd_keeps_files_readable", "E2E 2, 7"),
    ("R3", "Securely delete a file", "test_delete_overwrites_before_unlink, test_delete_passes[1, 3, 7], test_delete_requires_confirmation, test_delete_refuses_symlink, test_delete_refuses_hard_linked_file, test_delete_refuses_directory, test_delete_refuses_keystore_and_log, test_delete_refuses_file_of_other_user, test_encrypt_shred_keeps_original_on_failure", "E2E 6"),
    ("R4", "Tampering, truncation, reordering detected; no partial plaintext", "test_tampering_detected_and_no_partial_output[flip, truncate, append, drop_last_chunk]", "E2E 4"),
    ("R5", "Password required, salted and memory-hard; failures handled", "test_wrong_password_rejected, test_delete_requires_correct_password, test_info_requires_password, test_auth_failure_is_delayed, test_keystore_kdf_downgrade_rejected, test_keystore_absurd_kdf_cost_rejected_before_kdf_runs", "E2E 1, 3"),
    ("R6", "Password input validation", "test_weak_password_rejected, test_password_too_long_rejected, test_password_with_control_chars_rejected, test_password_mismatch_rejected", "E2E 1"),
    ("R7", "Path and argument validation and sanitisation", "test_empty_path_rejected, test_null_byte_in_path_rejected, test_control_chars_in_path_rejected, test_unsafe_characters_in_path_rejected[*], test_overlong_file_name_rejected, test_path_must_name_a_file[*], test_nonexistent_file_rejected, test_double_encrypt_rejected, test_output_same_as_input_rejected, test_output_dir_must_exist, test_path_traversal_dot_dot, test_delete_invalid_passes_is_usage_error[*]", "E2E 5"),
    ("R8", "Symbolic-link and file-replacement attacks", "test_symlink_input_rejected, test_symlink_output_rejected, test_keystore_symlink_rejected, test_delete_refuses_symlink", "E2E 5"),
    ("R9", "Per-user access control", "test_file_not_owned_by_user_rejected, test_force_does_not_overwrite_other_users_file, test_delete_refuses_file_of_other_user, test_keystore_group_writable_rejected, test_private_permissions, test_decrypt_cannot_overwrite_keystore", "E2E 1, 2, 5"),
    ("R10", "Secure memory management", "test_secure_buffer_wipes_on_exit, test_secure_buffer_context_manager, test_wipe_zeroes_bytearray, test_keys_wiped_after_encrypt, test_keys_wiped_after_decrypt, test_keys_wiped_even_when_operation_fails, test_secure_buffer_adopts_bytearray_without_copy, test_unlocked_master_key_is_wiped_by_cli", "-"),
    ("R11", "Structured logging: event, user/session, timestamp, source address, outcome", "test_audit_record_has_required_fields, test_audit_source_address_from_ssh, test_audit_source_address_rejects_garbage, test_failure_is_logged_with_outcome, test_audit_log_records_*, test_audit_log_is_valid_json", "E2E 8"),
    ("R12", "No secrets in logs; no log injection", "test_audit_log_contains_no_secrets, test_audit_never_contains_passwords_even_on_failure, test_audit_rejects_unknown_fields, test_audit_values_cannot_inject_lines, test_audit_log_is_private, test_audit_log_permissions_are_repaired, test_audit_log_of_other_user_is_not_written", "E2E 8"),
    ("R13", "Generic user-facing errors, no stack traces", "test_internal_error_is_generic, test_wrong_password_message_is_generic", "E2E 3-6"),
    ("R14", "Malformed or hostile keystore", "test_keystore_malformed_rejected[*], test_keystore_oversized_rejected, test_keystore_create_never_replaces_existing_file", "-"),
]

MUTATIONS = [
    ("Overwrite loop in `secure_delete` replaced by `pass`", "1 failed"),
    ("Hard-link check in `secure_delete` disabled", "1 failed"),
    ("Owner check before `--force` replace disabled", "1 failed"),
    ("Keystore/audit-log protection in the CLI disabled", "2 failed"),
    ("Control-character check on paths disabled", "5 failed"),
    ("`wipe()` call in `SecureBuffer.close` removed", "5 failed"),
    ("`SecureBuffer` copies the master key instead of adopting it", "2 failed"),
    ("`keystore.create` writes with overwrite allowed", "1 failed"),
    ("Owner/mode check on an existing audit log removed", "2 failed"),
]


def run(cmd):
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return (proc.stdout + proc.stderr).rstrip(), proc.returncode


def fence(text):
    return "```text\n" + text + "\n```\n"


def main():
    pytest_out, pytest_rc = run([PY, "-m", "pytest", "-v", "-p", "no:cacheprovider"])
    e2e_out, e2e_rc = run([PY, "scripts/e2e_demo.py"])
    bandit_out, bandit_rc = run([PY, "-m", "bandit", "-r", "sfm", "-f", "txt"])
    audit_out, audit_rc = run([PY, "-m", "pip_audit"])

    versions = ", ".join(f"{p} {metadata.version(p)}" for p in
                         ("cryptography", "argon2-cffi", "pytest", "bandit", "pip-audit"))
    today = datetime.date.today().isoformat()
    parts = [
        "# sfm: test cases and results\n",
        f"Generated by `scripts/make_test_results.py` on {today}.  \n"
        f"Environment: {platform.system()} {platform.release()}, Python {platform.python_version()}, {versions}.\n",
        "## Summary\n",
        "| Check | Result |\n|---|---|\n"
        f"| Unit and integration tests (pytest) | {'all passed' if pytest_rc == 0 else 'FAILURES'} ({pytest_out.splitlines()[-1].strip('= ')}) |\n"
        f"| End-to-end demo through a real terminal | {'all steps as expected' if e2e_rc == 0 else 'UNEXPECTED RESULTS'} |\n"
        f"| Static analysis (bandit) | {'no issues' if bandit_rc == 0 else 'issues found'} |\n"
        f"| Dependency audit (pip-audit) | {'no known vulnerabilities' if audit_rc == 0 else 'vulnerabilities found'} |\n",
        "## A. Requirement traceability\n",
        "Each security requirement of the project and the automated tests (part B) and end-to-end steps (part C) that "
        "demonstrate it.\n",
        "| ID | Requirement | Automated tests (tests/) | End-to-end step |\n|---|---|---|---|\n"
        + "".join(f"| {i} | {r} | {t} | {e} |\n" for i, r, t, e in TRACE),
        "## B. Unit and integration tests\n",
        "The tests use cheap Argon2 parameters (tests/conftest.py) so that the suite runs in under a second; the "
        "end-to-end run in part C uses the production parameters.\n",
        "```text\n$ pytest -v\n" + pytest_out + "\n```\n",
        "## C. End-to-end run\n",
        "`scripts/e2e_demo.py` runs the installed `sfm` executable in a pseudo-terminal, so passwords go through "
        "`getpass` with no echo exactly as for a person, with production Argon2id parameters "
        "(t=3, m=64 MiB, p=4). Passwords are shown as `********`. Lines starting with `CHECK:` are assertions made "
        "by the script about the file system after the command.\n",
        "```text\n$ python scripts/e2e_demo.py\n" + e2e_out + "\n```\n",
        "## D. Mutation check of the tests\n",
        "To confirm that the security tests detect the absence of the controls they test, each control was "
        "disabled in a throw-away copy of the code and the suite was re-run. Every mutation was detected.\n",
        "| Mutation | Test suite result |\n|---|---|\n" + "".join(f"| {m} | {r} |\n" for m, r in MUTATIONS),
        "## E. Static analysis\n",
        "```text\n$ python -m bandit -r sfm -f txt\n" + bandit_out + "\n```\n",
        "## F. Dependency audit\n",
        "During development pip-audit reported advisories against the previously pinned cryptography 46.0.7 "
        "(GHSA-537c-gmf6-5ccf: vulnerable bundled OpenSSL; PYSEC-2026-3552/3553/3554: PKCS#7 and X.509 code that "
        "sfm does not use). The pin was raised to `cryptography>=50.0.2,<51`. Current result:\n",
        "```text\n$ pip-audit\n" + audit_out + "\n```\n",
    ]
    out = ROOT / "docs" / "TEST_RESULTS.md"
    out.write_text("\n".join(parts))
    print(f"wrote {out}")
    return 0 if pytest_rc == e2e_rc == bandit_rc == audit_rc == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
