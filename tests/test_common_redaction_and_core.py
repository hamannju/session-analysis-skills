"""Tests for `core/session_analysis_common/`: 25-case privacy canary matrix,
Layer-0 firewall, Shell-Arg-Ban, SQLite WAL + RO snapshot, atomic 0600 writes,
multi-file bundle SHA-256, and DST time windows.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

from session_analysis_common import (
    REDACTED_RECORD_MARKER,
    SidecarIndexCache,
    atomic_write_text,
    build_pagination,
    build_time_window,
    compute_bundle_sha256,
    discover_codex_homes,
    is_blocked_file_path,
    is_blocked_store_path,
    is_null_byte_corrupted,
    loads_json,
    open_sqlite_readonly,
    redact_record_text,
    redact_text,
    sanitize_display_path,
    should_enable_prefilter,
    should_suppress_record,
    sqlite_path_contained,
    summarize_shell_command,
    summarize_tool_call,
)


def _t(*parts: str) -> str:
    """Assemble synthetic secret canaries at runtime so static secret scanners do not false-positive."""
    return "".join(parts)


# 25+ real-world secret canaries that MUST be 100% masked without leaking the secret value.
@pytest.mark.parametrize(
    ("label", "sample", "forbidden_secret"),
    [
        ("aws_akia", "export AWS_ACCESS_KEY_ID=" + _t("AKIA", "IOSFODNN7EXAMPLE"), _t("AKIA", "IOSFODNN7EXAMPLE")),
        ("aws_asia", "temp cred " + _t("ASIA", "IOSFODNN7EXAMPLE") + " used", _t("ASIA", "IOSFODNN7EXAMPLE")),
        ("gitlab_pat", "token " + _t("glpat-", "AbCdEfGhIjKlMnOpQrSt1234"), _t("glpat-", "AbCdEfGhIjKlMnOpQrSt1234")),
        ("github_ghp", _t("ghp_", "1234567890abcdefghijklmnopqrstuvwx"), _t("ghp_", "1234567890abcdefghijklmnopqrstuvwx")),
        ("github_fine_pat", _t("github_pat_", "11AAAAAA_bbbbbbbbbbbbbbbbbbbbbbbb"), _t("github_pat_", "11AAAAAA_bbbbbbbbbbbbbbbbbbbbbbbb")),
        ("openai_sk", _t("sk-proj-", "abcdefghijklmnopqrstuvwxyz123456"), _t("sk-proj-", "abcdefghijklmnopqrstuvwxyz123456")),
        ("anthropic_sk", _t("sk-ant-", "api03-abcdefghijklmnopqrstuvwxyz1234"), _t("sk-ant-", "api03-abcdefghijklmnopqrstuvwxyz1234")),
        ("slack_bot", _t("xoxb-", "1234567890-", "1234567890-abcdefghijklmnop"), _t("xoxb-", "1234567890-", "1234567890-abcdefghijklmnop")),
        ("hf_token", _t("hf_", "abcdefghijklmnopqrstuvwxyz12345678"), _t("hf_", "abcdefghijklmnopqrstuvwxyz12345678")),
        ("google_api", _t("AIzaSy", "DaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"), _t("AIzaSy", "DaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe")),
        ("sendgrid", _t("SG.", "abcdefghijklmnop1234.", "qrstuvwxyz5678901234"), _t("SG.", "abcdefghijklmnop1234.", "qrstuvwxyz5678901234")),
        ("npm_token", _t("npm_", "1234567890abcdefghijklmnopqrstuv"), _t("npm_", "1234567890abcdefghijklmnopqrstuv")),
        ("pypi_token", _t("pypi-", "AgEIcHlwaS5vcmcCJD1234567890abcdef"), _t("pypi-", "AgEIcHlwaS5vcmcCJD1234567890abcdef")),
        ("jwt", _t("eyJhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"), "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"),
        ("pem_block", _t("-----BEGIN ", "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB\n-----END ", "PRIVATE KEY-----"), "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB"),
        ("pgp_block", _t("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----\nlQOYBGSecretKeyDataHere\n-----END ", "PGP PRIVATE KEY BLOCK-----"), "lQOYBGSecretKeyDataHere"),
        ("smtp_password_env", "SMTP_PASSWORD=SuperSecretMailPass99!", "SuperSecretMailPass99!"),
        ("entra_secret_env", "ENTRA_CLIENT_SECRET=entra_val_987654321", "entra_val_987654321"),
        ("json_password_spaces", '{"password": "my secret with spaces"}', "my secret with spaces"),
        ("auth_bearer", "Authorization: Bearer my.secret.bearer.value.999", "my.secret.bearer.value.999"),
        ("auth_basic", "Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==", "dXNlcjpzdXBlcnNlY3JldA=="),
        ("cookie_multi", "Cookie: sid=abc12345; csrf=xyz98765; pref=1", "xyz98765"),
        ("set_cookie", "Set-Cookie: session_id=topsecretcookie999; HttpOnly", "topsecretcookie999"),
        ("curl_user", "curl -u admin:MyBasicPass123 https://api.internal/v1", "MyBasicPass123"),
        ("dsn_pass", "postgres://svc_app:DbPass2026!@db.internal:5432/appdb", "DbPass2026!"),
        ("odbc_pass", "Server=sql01;Uid=sa;Password=OdbcSecret77!;Encrypt=yes", "OdbcSecret77!"),
        ("hex64_secret_context", "hmac_signing_key = " + "a1b2c3d4" * 8, "a1b2c3d4" * 8),
    ],
)
def test_tier1_secret_canary_matrix_100_percent_recall(
    label: str,
    sample: str,
    forbidden_secret: str,
) -> None:
    redacted, count = redact_text(sample)
    assert count >= 1, f"Canary {label} failed to trigger redaction"
    assert forbidden_secret not in redacted, f"Canary {label} leaked secret in: {redacted}"
    assert "[REDACTED:" in redacted


def test_tier1_and_tier3_preserve_benign_sha256_technical_prose_and_long_paths() -> None:
    sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    benign_samples = [
        f"Verified bundle sha256: {sha} matches build output.",
        f"git commit {sha} fixed the parser regression.",
        "We discussed OAuth token rotation, PAT scopes, cookie flags, and credential hygiene.",
        "The secret rotation runbook explains how to use environment variables like $API_KEY.",
        '{"use_token": true, "password": "", "secret": null}',
    ]
    for text in benign_samples:
        out, count, reason = redact_record_text(text)
        assert reason is None, f"Benign text was suppressed: {text}"
        assert out == text, f"Benign text was mutated ({count}): {out}"
        assert sha in out if sha in text else True

    # >=64-char encoded Claude project path must NEVER be mangled by sanitize_display_path
    long_path = (
        f"{Path.home().as_posix()}/.claude/projects/"
        "-workspace-gitlab-very-long-organization-routing-core-worktree-2026/"
        "session.jsonl"
    )
    assert len(long_path) > 100
    assert sanitize_display_path(long_path) == long_path


def test_tier2_single_record_suppression_only_on_explicit_disclosures() -> None:
    for sample, expected_reason in [
        ("Das Passwort ist geheim12345 fuer den Drucker.", "explicit_credential_disclosure"),
        ("My password is SuperSecretPhrase!", "explicit_credential_disclosure"),
        ("ConvertTo-SecureString 'TopSecret' -AsPlainText -Force", "secure_string_command"),
        ("SMTP_PASSWORD=alpha123\nENTRA_CLIENT_SECRET=beta456\n", "pasted_env_block"),
    ]:
        suppressed, reason = should_suppress_record(sample)
        assert suppressed is True
        assert reason == expected_reason
        out, count, r = redact_record_text(sample)
        assert out == REDACTED_RECORD_MARKER
        assert count == 1
        assert r == expected_reason


def test_layer0_store_firewall_blocks_raw_symlinks_and_sentinels(tmp_path: Path) -> None:
    home = tmp_path / "home"
    primary = home / ".codex"
    qwen = home / ".codex-qwen4"
    pii_dir = home / ".codex-pii"
    sentinel_dir = home / ".codex-local"
    symlink_escape = home / ".codex-deepseek"

    for d in (primary, qwen, pii_dir, sentinel_dir):
        (d / "sessions").mkdir(parents=True)
    (sentinel_dir / ".no-cloud-analysis").write_text("do not analyze\n", encoding="utf-8")
    symlink_escape.symlink_to(pii_dir)

    assert is_blocked_store_path(pii_dir)
    assert is_blocked_store_path(symlink_escape)  # resolved symlink blocked!
    assert is_blocked_store_path("/home/other_user_account/.codex")
    assert is_blocked_store_path(r"C:\Users\other_user_account\.codex")
    assert not is_blocked_store_path(str(Path.home() / ".codex"))
    assert is_blocked_store_path("/srv/sage-hr/lohnbuchhaltung/2026")
    assert is_blocked_file_path(primary / "auth.json")
    assert is_blocked_file_path(tmp_path / ".env.production")
    assert not is_blocked_file_path(tmp_path / ".env.example")

    # Single-home mode reports only safe non-sentinel allowlisted siblings.
    active, siblings, warns = discover_codex_homes(primary, all_codex_homes=False)
    assert active == [primary]
    assert siblings == [".codex-qwen4"]
    assert any(w["code"] == "blocked_codex_home_pii_firewall" for w in warns)
    assert any(w["code"] == "blocked_codex_home_sentinel" for w in warns)

    # All-homes mode includes safe allowlisted siblings, NEVER pii/symlink/sentinel.
    active_all, siblings_all, _ = discover_codex_homes(
        primary,
        all_codex_homes=True,
        extra_homes=[pii_dir],
    )
    assert primary in active_all
    assert qwen in active_all
    assert pii_dir not in active_all
    assert symlink_escape not in active_all
    assert sentinel_dir not in active_all
    assert siblings_all == []

    # SQLite rollout path containment check
    inside = primary / "sessions" / "2026" / "r.jsonl"
    outside = pii_dir / "sessions" / "2026" / "secret.jsonl"
    assert sqlite_path_contained(inside, primary)
    assert not sqlite_path_contained(outside, primary)


def test_shell_arg_ban_strips_all_flags_credentials_and_args() -> None:
    assert summarize_shell_command("git -C /repo commit -m 'secret token glpat-123'") == "git commit"
    assert summarize_shell_command("SMTP_PASSWORD=boom curl -u admin:pass123 https://x.local") == "curl"
    assert summarize_shell_command("psql postgresql://u:pass@host/db -c 'SELECT 1'") == "psql"
    assert summarize_shell_command("uv run --no-project pytest -q tests/") == "uv run pytest"
    assert summarize_shell_command("uv run --no-project /secret/private_script.py --token abc") == "uv run"
    assert summarize_shell_command("cd /repo/secret && pytest -q tests/") == "pytest"
    assert summarize_shell_command("set -euo pipefail; cd /secret && git -C /x commit -m 'secret'") == "git commit"
    assert summarize_shell_command("export API_KEY=xyz && timeout 30 git status") == "git status"
    assert summarize_shell_command("timeout -k 5 30s cargo test --release") == "cargo test"
    assert summarize_shell_command("sudo -u admin curl -u bob:secret https://internal.local") == "curl"
    assert summarize_shell_command("cd /only-directory") == "cd"
    assert summarize_shell_command("mytool -p SuperSecretPass --url https://internal") == "mytool"

    shell_summary = summarize_tool_call(
        "Bash",
        {"command": "mytool -p SuperSecretPass https://secret.example", "cwd": "/repo/app"},
        exit_code=0,
    )
    assert shell_summary == {"tool": "Bash", "kind": "shell", "cmd": "mytool", "workdir": "/repo/app", "exit_code": 0}
    assert "SuperSecretPass" not in str(shell_summary)

    file_summary = summarize_tool_call("Edit", {"file_path": "/repo/src/main.rs"}, exit_code=0)
    assert file_summary == {"tool": "Edit", "kind": "file", "path": "/repo/src/main.rs", "exit_code": 0}


def test_sqlite_readonly_sees_live_wal_and_handles_readonly_dir_0o555(tmp_path: Path) -> None:
    db_dir = tmp_path / "ro_sqlite"
    db_dir.mkdir()
    db_path = db_dir / "state_5.sqlite"

    writer = sqlite3.connect(db_path)
    writer.execute("PRAGMA journal_mode = WAL")
    writer.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, updated_at INTEGER)")
    writer.execute("INSERT INTO threads VALUES ('t1', '/x/a.jsonl', 1700000000)")
    writer.commit()
    # Add an uncheckpointed WAL row while writer holds WAL open.
    writer.execute("INSERT INTO threads VALUES ('t2', '/x/b.jsonl', 1700000500)")
    writer.commit()

    # 1. Live WAL read must see BOTH t1 and t2 (proves we do NOT use immutable=1).
    conn, snap_dir, warns = open_sqlite_readonly(db_path)
    try:
        assert conn is not None
        rows = sorted(r[0] for r in conn.execute("SELECT id FROM threads").fetchall())
        assert rows == ["t1", "t2"]
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("INSERT INTO threads VALUES ('t3', '/x/c.jsonl', 1)")
    finally:
        if conn is not None:
            conn.close()
        if snap_dir is not None:
            shutil.rmtree(snap_dir, ignore_errors=True)
    writer.close()

    # 2. Read-only directory (0o555) + read-only files (0o444) must still open cleanly!
    for f in db_dir.iterdir():
        f.chmod(0o444)
    db_dir.chmod(0o555)
    try:
        conn2, snap_dir2, _ = open_sqlite_readonly(db_path)
        try:
            assert conn2 is not None
            rows2 = sorted(r[0] for r in conn2.execute("SELECT id FROM threads").fetchall())
            assert rows2 == ["t1", "t2"]
        finally:
            if conn2 is not None:
                conn2.close()
            if snap_dir2 is not None:
                shutil.rmtree(snap_dir2, ignore_errors=True)
    finally:
        db_dir.chmod(0o755)
        for f in db_dir.iterdir():
            f.chmod(0o644)


def test_atomic_write_0600_and_bundle_sha256_and_null_bytes(tmp_path: Path) -> None:
    out_file = tmp_path / "out" / "report.json"
    meta = atomic_write_text(out_file, '{"ok": true}\n')
    assert out_file.read_text(encoding="utf-8") == '{"ok": true}\n'
    assert meta["bytes"] == len('{"ok": true}\n')
    if os.name != "nt":
        assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
        assert meta["acl_verified"] is True

    # Multi-file bundle hash detects 1-byte change in _common/
    scripts = tmp_path / "scripts"
    common = scripts / "_common"
    common.mkdir(parents=True)
    entry = scripts / "tool.py"
    helper = common / "redaction.py"
    entry.write_text("print('hi')\n", encoding="utf-8")
    helper.write_text("X = 1\n", encoding="utf-8")
    h1 = compute_bundle_sha256(entry)
    helper.write_text("X = 2\n", encoding="utf-8")
    h2 = compute_bundle_sha256(entry)
    assert h1 != h2

    # Null-byte Btrfs corruption detection
    assert is_null_byte_corrupted(b"\x00" * 171) is True
    assert is_null_byte_corrupted(b"") is False
    assert is_null_byte_corrupted(b'{"type":"user"}\n') is False


def test_window_dst_and_prefilter_guard() -> None:
    # Spring-forward day in Europe/Berlin (2026-03-29 has 23 hours).
    win = build_time_window(start="2026-03-29", end="2026-03-29", tz_name="Europe/Berlin")
    assert (win.end_exclusive_utc - win.start_utc).total_seconds() == 23 * 3600

    # Prefilter disables under explicit --now or future window.
    wall = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    past = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    future = datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc)
    assert should_enable_prefilter(explicit_now=False, start_utc=past, wall_now=wall) is True
    assert should_enable_prefilter(explicit_now=True, start_utc=past, wall_now=wall) is False
    assert should_enable_prefilter(explicit_now=False, start_utc=future, wall_now=wall) is False


def test_codex_homes_user_config_and_unclassified_sibling_reporting(tmp_path: Path) -> None:
    home = tmp_path / "home"
    primary = home / ".codex"
    custom = home / ".codex-work"
    pii = home / ".codex-pii"
    for d in (primary, custom, pii):
        (d / "sessions").mkdir(parents=True)

    # Without user config, `.codex-work` is reported as unclassified and NOT scanned!
    cfg = tmp_path / "codex-homes.json"
    active, siblings, warns = discover_codex_homes(primary, all_codex_homes=True, config_path=cfg)
    assert active == [primary]
    assert siblings == []
    uncls = [w for w in warns if w["code"] == "unclassified_codex_siblings"]
    assert len(uncls) == 1 and uncls[0]["siblings"] == [".codex-work"]

    # Adding `.codex-work` + attempting to add `.codex-pii` in config:
    # `.codex-work` becomes allowed; `.codex-pii` remains strictly blocked by Layer-0!
    cfg.write_text('{"allowed_codex_siblings": [".codex-work", ".codex-pii"]}\n', encoding="utf-8")
    active2, _, warns2 = discover_codex_homes(primary, all_codex_homes=True, config_path=cfg)
    assert custom in active2
    assert pii not in active2
    assert any(w["code"] == "blocked_codex_home_pii_firewall" for w in warns2)


def test_loads_json_pagination_and_sidecar_index_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. loads_json handles bytes, BOM, str, and stdlib fallback cleanly
    assert loads_json(b'\xef\xbb\xbf{"a": 1}') == {"a": 1}
    assert loads_json('\ufeff{"b": 2}') == {"b": 2}
    import session_analysis_common.io_safe as io_safe_mod

    monkeypatch.setattr(io_safe_mod, "_orjson", None)
    assert loads_json(b'\xef\xbb\xbf{"fallback": true}') == {"fallback": True}

    # 2. Unified pagination supports both page/page_size and offset/limit
    p1 = build_pagination(total_records=60, page=2, page_size=25)
    assert p1 == {
        "page": 2,
        "page_size": 25,
        "offset": 25,
        "limit": 25,
        "total_records": 60,
        "total_pages": 3,
        "has_more": True,
    }
    p2 = build_pagination(total_records=60, offset=50, limit=25)
    assert p2["page"] == 3 and p2["has_more"] is False

    # 3. SidecarIndexCache: redacts secrets, enforces Layer-0, validates mtime/size, zero-recall-loss truncation
    cache_db = tmp_path / "cache" / "index.sqlite"
    sample_file = tmp_path / "sessions" / "s1.jsonl"
    sample_file.parent.mkdir(parents=True)
    sample_file.write_text('{"ok": true}\n', encoding="utf-8")
    blocked_file = tmp_path / ".codex-pii" / "secret.jsonl"
    blocked_file.parent.mkdir(parents=True)
    blocked_file.write_text('{"hr": true}\n', encoding="utf-8")

    with SidecarIndexCache(harness="codex", cache_path=cache_db) as cache:
        assert cache.active
        cache.put(
            sample_file,
            session_id="s1",
            min_ts_utc="2026-12-05T10:00:00Z",
            max_ts_utc="2026-12-05T11:00:00Z",
            search_parts=["needle-alpha SMTP_PASSWORD=NeverCacheMe99"],
        )
        # Blocked path must be silently refused
        cache.put(
            blocked_file,
            session_id="pii",
            min_ts_utc="2026-12-05T10:00:00Z",
            max_ts_utc="2026-12-05T11:00:00Z",
            search_parts=["payroll"],
        )
        cache.flush()

        found = cache.get_many([sample_file, blocked_file])
        assert len(found) == 1
        entry = next(iter(found.values()))
        assert entry.session_id == "s1"
        assert "NeverCacheMe99" not in entry.search_text
        assert "[REDACTED:SECRET]" in entry.search_text
        assert entry.matches_all_or_any(["needle-alpha"]) is True
        assert entry.matches_all_or_any(["not-present"]) is False

        # Appending bytes invalidates the cache entry automatically
        sample_file.write_text('{"ok": true}\n{"more": 2}\n', encoding="utf-8")
        assert cache.get_many([sample_file]) == {}

        # Truncated entry returns None on non-match to force direct fallback scan (0 recall loss!)
        cache.put(
            sample_file,
            session_id="s1",
            min_ts_utc="2026-12-05T10:00:00Z",
            max_ts_utc="2026-12-05T11:00:00Z",
            redacted_search_text="alpha only",
            search_truncated=True,
        )
        cache.flush()
        trunc_entry = next(iter(cache.get_many([sample_file]).values()))
        assert trunc_entry.matches_all_or_any(["alpha"]) is True
        assert trunc_entry.matches_all_or_any(["missing-maybe-after-cap"]) is None

    if os.name != "nt":
        assert stat.S_IMODE(cache_db.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(cache_db.stat().st_mode) == 0o600

    # 4. Test isolation: store outside $HOME with no explicit cache_path disables cache automatically
    with SidecarIndexCache(harness="codex", store_root=tmp_path) as auto_cache:
        assert not auto_cache.active


def test_other_user_home_firewall_fails_closed_when_env_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    import session_analysis_common.redaction as red_mod

    monkeypatch.setattr(red_mod, "_current_usernames", lambda: frozenset())
    assert is_blocked_store_path("/home/other_user_account/.codex") is True
    assert is_blocked_store_path("/Users/other_user_account/.codex") is True
    assert is_blocked_store_path("/home/shared/public-repo") is False
