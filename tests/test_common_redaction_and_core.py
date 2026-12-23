"""Tests for `core/session_analysis_common/`: 25-case privacy canary matrix,
Layer-0 firewall, Shell-Arg-Ban, SQLite WAL + RO snapshot, atomic 0600 writes,
multi-file bundle SHA-256, and DST time windows.
"""

from __future__ import annotations

import io
import os
import shutil
import sqlite3
import stat
import sys
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from session_analysis_common import (
    CACHE_SCHEMA_VERSION,
    REDACTED_RECORD_MARKER,
    ArchiveCorruptError,
    SidecarIndexCache,
    agy_archive_contains_any_ascii_term,
    atomic_write_text,
    build_pagination,
    build_time_window,
    compute_bundle_sha256,
    discover_agy_archives,
    discover_codex_homes,
    emit_cli_output,
    file_contains_any_ascii_term,
    is_blocked_file_path,
    is_blocked_or_sentinel_path,
    is_blocked_store_path,
    is_null_byte_corrupted,
    loads_json,
    open_sqlite_readonly,
    open_zstd_reader,
    open_zstd_writer,
    prepare_redacted_search_text,
    read_agy_archive_front,
    redact_record_text,
    redact_text,
    sanitize_display_path,
    sanitize_title,
    should_enable_prefilter,
    should_suppress_record,
    sqlite_path_contained,
    summarize_shell_command,
    summarize_tool_call,
    zstd_backend,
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
        ("dsn_empty_user", "redis://:RedisPass99!@cache.internal:6379/0", "RedisPass99!"),
        ("odbc_pass", "Server=sql01;Uid=sa;Password=OdbcSecret77!;Encrypt=yes", "OdbcSecret77!"),
        ("hex64_secret_context", "hmac_signing_key = " + "a1b2c3d4" * 8, "a1b2c3d4" * 8),
        ("de_passwort_unquoted", "Passwort: Sommer2026Geheim", "Sommer2026Geheim"),
        ("de_kennwort_unquoted", "Kennwort: Winter2026Geheim", "Winter2026Geheim"),
        ("json_password_single_quote", '{"password": "abc\'Secret42"}', "abc'Secret42"),
        ("single_quoted_double_quote", "password='abc\"Secret42'", 'abc"Secret42'),
        ("json_auth_bearer", '{"Authorization": "Bearer json.secret.tok.42"}', "json.secret.tok.42"),
        ("json_proxy_auth_basic", "{'Proxy-Authorization': 'Basic dXNlcjpwYXNz'}", "dXNlcjpwYXNz"),
        ("curl_user_compact", "curl -uadmin:CompactPass99 https://api.internal/v1", "CompactPass99"),
        ("curl_user_long_eq", "curl --user=admin:LongEqPass99 https://api.internal/v1", "LongEqPass99"),
        ("curl_user_dquoted_space", 'curl -u "admin:my space pass" https://api.internal/v1', "my space pass"),
        ("curl_user_squoted_space", "curl -u 'admin:my single pass' https://api.internal/v1", "my single pass"),
        ("sshpass_short", "sshpass -p SshSecret42 ssh ops@host.internal", "SshSecret42"),
        ("sshpass_quoted", 'sshpass -p "Ssh Space 42" ssh ops@host.internal', "Ssh Space 42"),
        ("mysql_long_eq", "mysql -u root --password=MysqlSecret42 appdb", "MysqlSecret42"),
        ("mysql_long_space", "mysql -u root --password MysqlSpace42 appdb", "MysqlSpace42"),
        ("mysql_short_compact", "mysql -u root -pMysqlShort42 appdb", "MysqlShort42"),
        ("psql_long_eq", "psql -h db --password=PsqlSecret42 appdb", "PsqlSecret42"),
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


def test_layer0_store_firewall_blocks_raw_symlinks_and_sentinels(tmp_path: Path, make_symlink) -> None:
    home = tmp_path / "home"
    primary = home / ".codex"
    qwen = home / ".codex-qwen4"
    pii_dir = home / ".codex-pii"
    sentinel_dir = home / ".codex-local"
    symlink_escape = home / ".codex-deepseek"

    for d in (primary, qwen, pii_dir, sentinel_dir):
        (d / "sessions").mkdir(parents=True)
    (sentinel_dir / ".no-cloud-analysis").write_text("do not analyze\n", encoding="utf-8")
    make_symlink(symlink_escape, pii_dir)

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

    # 2. Unified pagination supports both page/page_size and offset/limit with next_offset
    p1 = build_pagination(total_records=60, page=2, page_size=25)
    assert p1 == {
        "page": 2,
        "page_size": 25,
        "offset": 25,
        "limit": 25,
        "next_offset": 50,
        "total_records": 60,
        "total_pages": 3,
        "has_more": True,
    }
    p2 = build_pagination(total_records=60, offset=50, limit=25)
    assert p2["page"] == 3 and p2["has_more"] is False and p2["next_offset"] is None
    p3 = build_pagination(total_records=5, offset=1, limit=2)
    assert p3["offset"] == 1 and p3["limit"] == 2 and p3["has_more"] is True and p3["next_offset"] == 3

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


def test_redaction_symlink_sentinel_redos_and_benign_cli_flags(tmp_path: Path, make_symlink) -> None:
    # 1. Symlink bypass: safe filename pointing to `.env` or `auth.json` MUST be blocked.
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    link_to_env = tmp_path / "safe_rollout.jsonl"
    make_symlink(link_to_env, env_file)
    assert is_blocked_file_path(link_to_env) is True

    auth_file = tmp_path / "auth.json"
    auth_file.write_text("{}\n", encoding="utf-8")
    link_to_auth = tmp_path / "normal.jsonl"
    make_symlink(link_to_auth, auth_file)
    assert is_blocked_file_path(link_to_auth) is True

    # 2. Subdir + `.no-cloud-analysis` ancestor sentinel helper.
    root = tmp_path / "store"
    sentinel_parent = root / "private_proj"
    nested_dir = sentinel_parent / "sub" / "deep"
    nested_dir.mkdir(parents=True)
    nested_file = nested_dir / "session.jsonl"
    nested_file.write_text("{}\n", encoding="utf-8")
    (sentinel_parent / ".no-cloud-analysis").write_text("no\n", encoding="utf-8")

    safe_dir = root / "public_proj" / "sub"
    safe_dir.mkdir(parents=True)
    safe_file = safe_dir / "session.jsonl"
    safe_file.write_text("{}\n", encoding="utf-8")

    escape_link = safe_dir / "escape.jsonl"
    make_symlink(escape_link, nested_file)

    assert is_blocked_or_sentinel_path(nested_file, stop_at=root) is True
    assert is_blocked_or_sentinel_path(nested_dir, stop_at=root) is True
    assert is_blocked_or_sentinel_path(sentinel_parent, stop_at=root) is True
    assert is_blocked_or_sentinel_path(escape_link, stop_at=root) is True
    assert is_blocked_or_sentinel_path(safe_file, stop_at=root) is False
    assert is_blocked_or_sentinel_path(nested_file) is True

    # 3. Quadratic ReDoS regression guard (was 58.7s; must finish in < 0.05s).
    for payload in (
        "-" * 32000 + " = x",
        "-" * 32000 + " = x; password=SecretValue99",
        "a" * 32000 + " = x; password=SecretValue99",
    ):
        t0 = time.perf_counter()
        redacted, _ = redact_text(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.05, f"ReDoS regression: took {elapsed:.3f}s"
        assert "SecretValue99" not in redacted

    # 4. Benign CLI ports and URLs with `@` in path must NOT be mangled.
    benign_psql = "psql -h db.internal -p 5432 -U postgres appdb"
    assert redact_text(benign_psql) == (benign_psql, 0)
    benign_mysql_port = "mysql -h db.internal -P 3306 -u readonly appdb"
    assert redact_text(benign_mysql_port) == (benign_mysql_port, 0)
    benign_url = "https://api.example.com:8443/users/alice@example.com/profile"
    assert redact_text(benign_url) == (benign_url, 0)

    # 5. sanitize_title redacts inline secrets and suppresses explicit disclosures.
    assert sanitize_title("Refactor parser") == "Refactor parser"
    assert "SecretToken99" not in sanitize_title("Debug password=SecretToken99")
    assert sanitize_title("Das Passwort ist geheim12345") == REDACTED_RECORD_MARKER


def test_envelope_write_stdin_quote_aware_lexer_and_safe_emit(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. `write_stdin` MUST NEVER parse `chars` as a shell command.
    stdin_summary = summarize_tool_call(
        "write_stdin",
        {"chars": "SuperSecretPass99\n", "session_id": 42},
        exit_code=0,
    )
    assert stdin_summary == {"tool": "write_stdin", "kind": "other", "exit_code": 0}
    assert "SuperSecretPass99" not in str(stdin_summary)

    # Regular shell tools also ignore `chars`.
    bash_chars_only = summarize_tool_call("Bash", {"chars": "SuperSecretPass99\n"})
    assert bash_chars_only == {"tool": "Bash", "kind": "shell", "cmd": "<shell>"}
    assert "SuperSecretPass99" not in str(bash_chars_only)

    # 2. Quote-aware lexer never splits inside single/double quotes, backticks, or `$(...)`.
    assert summarize_shell_command("export X='abc;Sommer2026Geheim' && git status") == "git status"
    assert summarize_shell_command('export PASS="line1\nSuperSecretPass99" && pytest -q') == "pytest"
    assert summarize_shell_command('PASS="line1\nSuperSecretPass99" pytest -q') == "pytest"
    assert summarize_shell_command('export X="a\\"b;Secret99" && git diff') == "git diff"
    assert summarize_shell_command('export X="abc\\\\"; git status') == "git status"
    assert summarize_shell_command("export X=`echo a; Secret99` && cargo test") == "cargo test"
    assert summarize_shell_command('export X=$(echo "hi)"; Secret99) && git log') == "git log"
    assert summarize_shell_command("#SuperSecretComment\ngit status") == "git status"
    assert summarize_shell_command("echo a | grep 'x;Secret99' && pytest") == "echo"

    # Unclosed quotes fail closed to `<shell>` (never leak fragments as executables).
    assert summarize_shell_command("export X='unclosed; SuperSecretPass99") == "<shell>"
    assert summarize_shell_command('cd /repo && export PASS="unclosed\nSuperSecretPass99') == "<shell>"
    assert summarize_shell_command('echo "unclosed; Secret99') == "<shell>"

    # Length-bounded scan stays fast on huge payloads and fails closed if preamble quote exceeds cap.
    t0 = time.perf_counter()
    long_py = summarize_shell_command('python -c "' + ("x" * 50000) + '"')
    assert time.perf_counter() - t0 < 0.05
    assert long_py == "python"
    assert summarize_shell_command('export X="' + ("x" * 5000) + '" && pytest') == "<shell>"

    # 3. emit_cli_output survives CP1252 encoding and BrokenPipeError cleanly.
    raw_out = io.BytesIO()
    cp1252_stdout = io.TextIOWrapper(raw_out, encoding="cp1252", errors="strict")
    raw_err = io.BytesIO()
    cp1252_stderr = io.TextIOWrapper(raw_err, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", cp1252_stdout)
    monkeypatch.setattr(sys, "stderr", cp1252_stderr)
    emit_cli_output(
        payload_text='{"msg": "Hello 🚀 Straße"}\n',
        output_path=None,
        summary_lines=["[test|locate|ok] 🚀", "top: a", "NEXT: none"],
        mode_is_json_stdout=True,
    )
    assert "🚀" in raw_out.getvalue().decode("utf-8")
    assert "Straße" in raw_out.getvalue().decode("utf-8")

    class _BrokenPipeStream:
        encoding = "utf-8"

        def write(self, _s: str) -> int:
            raise BrokenPipeError()

        def flush(self) -> None:
            raise BrokenPipeError()

    monkeypatch.setattr(sys, "stdout", _BrokenPipeStream())
    monkeypatch.setattr(sys, "stderr", _BrokenPipeStream())
    emit_cli_output(
        payload_text='{"ok": true}\n',
        output_path=None,
        summary_lines=["line1"],
        mode_is_json_stdout=True,
    )


def test_sidecar_cache_v3_migration_inode_stat_sig_privacy_and_locks(tmp_path: Path) -> None:
    assert CACHE_SCHEMA_VERSION == 3

    # 1. Existing parent dir permissions MUST NOT be mutated to 0o700.
    existing_parent = tmp_path / "shared_dir"
    existing_parent.mkdir()
    if os.name != "nt":
        existing_parent.chmod(0o755)
    v2_db = existing_parent / "index.sqlite"

    # Seed a legacy v2 schema (lacking `ino` column) and verify clean migration.
    legacy = sqlite3.connect(v2_db)
    legacy.execute(
        """CREATE TABLE file_index (
            harness TEXT NOT NULL, path TEXT NOT NULL, mtime_ns INTEGER NOT NULL,
            size_bytes INTEGER NOT NULL, cache_ver INTEGER NOT NULL,
            session_id TEXT NOT NULL DEFAULT '', min_ts_utc TEXT NOT NULL DEFAULT '',
            max_ts_utc TEXT NOT NULL DEFAULT '', cwd TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL DEFAULT '', meta_json TEXT NOT NULL DEFAULT '{}',
            search_text TEXT NOT NULL DEFAULT '', search_truncated INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL, PRIMARY KEY (harness, path)
        )"""
    )
    legacy.execute(
        "INSERT INTO file_index VALUES ('codex','/old/a.jsonl',1,1,2,'old','','','','','{}','',0,1)"
    )
    legacy.commit()
    legacy.close()

    f1 = tmp_path / "sessions" / "s1.jsonl"
    f1.parent.mkdir(parents=True)
    f1.write_text('{"a": 1}\n', encoding="utf-8")

    with SidecarIndexCache(harness="codex", cache_path=v2_db) as cache:
        assert cache.active
        if os.name != "nt":
            assert stat.S_IMODE(existing_parent.stat().st_mode) == 0o755

        # 2. Title/cwd/meta sanitization + search_truncated preservation + Tier-2 suppression flag.
        text_sup, trunc_sup = prepare_redacted_search_text(
            ["safe line", "Das Passwort ist geheim12345 fuer den Server"]
        )
        assert trunc_sup is True
        assert "geheim12345" not in text_sup

        st1 = f1.stat()
        cache.put(
            f1,
            session_id="s1",
            min_ts_utc="2026-12-05T10:00:00Z",
            max_ts_utc="2026-12-05T11:00:00Z",
            cwd="/srv/sage-hr/payroll",
            title="Fix SMTP_PASSWORD=TitleSecret99",
            meta={
                "touched_paths": ["/repo/src/ok.py", "/repo/.env", "/srv/sage-hr/lohn.csv"],
                "note": "token=MetaSecret88",
            },
            search_parts=["hello world"],
            search_truncated=True,
            stat_sig=(st1.st_mtime_ns, st1.st_size, st1.st_ino),
        )
        cache.flush()

        # Verify sanitized fields + search_truncated=True preserved (not overwritten to False).
        got = cache.get_many([f1])
        assert len(got) == 1
        entry = next(iter(got.values()))
        assert entry.cwd == "[REDACTED:BLOCKED_PATH]"
        assert "TitleSecret99" not in entry.title
        assert entry.meta["touched_paths"] == ["/repo/src/ok.py"]
        assert "MetaSecret88" not in entry.meta["note"]
        assert entry.search_truncated is True

        # 3. `include_search_text=False` skips search_text blob and marks search_truncated=True.
        light = next(iter(cache.get_many([f1], include_search_text=False).values()))
        assert light.search_text == ""
        assert light.search_truncated is True
        assert light.matches_all_or_any(["hello"]) is None

        # 4. Inode change with identical mtime_ns and size_bytes invalidates cache entry!
        replacement = f1.with_name("s1.jsonl.new")
        replacement.write_text('{"a": 2}\n', encoding="utf-8")
        os.utime(replacement, ns=(st1.st_atime_ns, st1.st_mtime_ns))
        os.replace(replacement, f1)
        st_replaced = f1.stat()
        assert st_replaced.st_size == st1.st_size
        assert st_replaced.st_mtime_ns == st1.st_mtime_ns
        if st_replaced.st_ino != st1.st_ino:
            assert cache.get_many([f1]) == {}

        # 5. Concurrent older stat_sig MUST NOT overwrite newer cache entry.
        cache.put(
            f1,
            session_id="newer",
            min_ts_utc="2026-12-05T10:00:00Z",
            max_ts_utc="2026-12-05T12:00:00Z",
            search_parts=["newer content"],
            stat_sig=(st_replaced.st_mtime_ns, st_replaced.st_size, st_replaced.st_ino),
        )
        cache.flush()
        cache.put(
            f1,
            session_id="older",
            min_ts_utc="2026-12-05T10:00:00Z",
            max_ts_utc="2026-12-05T11:00:00Z",
            search_parts=["older content"],
            stat_sig=(st_replaced.st_mtime_ns - 1_000_000, st_replaced.st_size, st_replaced.st_ino),
        )
        cache.flush()
        still_newer = next(iter(cache.get_many([f1]).values()))
        assert still_newer.session_id == "newer"

        # 6. Pre-read stat_sig when file grows during read does NOT freeze stale cache entry.
        f2 = tmp_path / "sessions" / "s2.jsonl"
        f2.write_text('{"v": 1}\n', encoding="utf-8")
        pre_st = f2.stat()
        f2.write_text('{"v": 1}\n{"v": 2}\n', encoding="utf-8")
        cache.put(
            f2,
            session_id="s2-stale",
            min_ts_utc="2026-12-05T10:00:00Z",
            max_ts_utc="2026-12-05T11:00:00Z",
            search_parts=["only v1"],
            stat_sig=(pre_st.st_mtime_ns, pre_st.st_size, pre_st.st_ino),
        )
        cache.flush()
        assert cache.get_many([f2]) == {}

        # 7. Sentinel ancestor directory is refused by cache.
        sent_dir = tmp_path / "sent_root" / "sub"
        sent_dir.mkdir(parents=True)
        (tmp_path / "sent_root" / ".no-cloud-analysis").write_text("no\n", encoding="utf-8")
        sent_file = sent_dir / "s.jsonl"
        sent_file.write_text("{}\n", encoding="utf-8")
        cache.put(
            sent_file,
            session_id="blocked",
            min_ts_utc="2026-12-05T10:00:00Z",
            max_ts_utc="2026-12-05T11:00:00Z",
        )
        cache.flush()
        assert cache.get_many([sent_file]) == {}

    # 8. Lock contention: persistent lock increments write_errors and retains pending items until unlocked.
    lock_db = tmp_path / "lock_cache" / "index.sqlite"
    with SidecarIndexCache(harness="codex", cache_path=lock_db) as cache_lock:
        assert cache_lock.conn is not None
        cache_lock.conn.execute("PRAGMA busy_timeout = 10")
        cache_lock._retry_backoff_base = 0.005

        blocker = sqlite3.connect(lock_db, isolation_level=None)
        blocker.execute("BEGIN EXCLUSIVE")
        try:
            cache_lock.put(
                f1,
                session_id="locked_item",
                min_ts_utc="2026-12-05T10:00:00Z",
                max_ts_utc="2026-12-05T11:00:00Z",
                search_parts=["queued while locked"],
            )
            cache_lock.flush()
            st_locked = cache_lock.stats()
            assert st_locked["write_errors"] >= 1
            assert st_locked["writes"] == 0
            assert st_locked["pending"] == 1
        finally:
            blocker.execute("ROLLBACK")
            blocker.close()

        # Once unlocked, the retained pending item flushes cleanly!
        cache_lock.flush()
        st_after = cache_lock.stats()
        assert st_after["writes"] == 1
        assert st_after["pending"] == 0
        assert next(iter(cache_lock.get_many([f1]).values())).session_id == "locked_item"


def test_archive_corrupt_errors_newest_agy_and_json_prefilter_recall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import session_analysis_common.archive as archive_mod

    assert issubclass(ArchiveCorruptError, OSError)

    # Build valid, truncated, corrupt, and 0-byte `.zst` files.
    valid_zst = tmp_path / "valid.jsonl.zst"
    with open_zstd_writer(valid_zst) as w:
        w.write((b'{"msg": "hello world"}\n') * 500)
    raw_valid = valid_zst.read_bytes()

    trunc_zst = tmp_path / "truncated.jsonl.zst"
    trunc_zst.write_bytes(raw_valid[: max(1, len(raw_valid) // 2)])

    garbage_zst = tmp_path / "garbage.jsonl.zst"
    garbage_zst.write_bytes(b"definitely not a valid zstd frame")

    empty_zst = tmp_path / "empty.jsonl.zst"
    empty_zst.write_bytes(b"")

    backends_to_test = [zstd_backend()]
    if shutil.which("zstd") and "cli" not in backends_to_test:
        backends_to_test.append("cli")

    for backend in backends_to_test:
        if backend == "none":
            continue
        monkeypatch.setattr(archive_mod, "zstd_backend", lambda b=backend: b)
        for bad in (trunc_zst, garbage_zst, empty_zst):
            with pytest.raises(ArchiveCorruptError), open_zstd_reader(bad) as fh:
                fh.read()
        # Early prefix stop on a valid archive must NOT raise!
        with open_zstd_reader(valid_zst) as fh:
            prefix = fh.read(16)
        assert prefix.startswith(b'{"msg":')

    monkeypatch.undo()

    # Corrupt tar inside valid zstd raises ArchiveCorruptError in read_agy_archive_front.
    bad_tar_zst = tmp_path / "bad.tar.zst"
    with open_zstd_writer(bad_tar_zst) as w:
        w.write(b"not a tar header at all" * 50)
    with pytest.raises(ArchiveCorruptError):
        read_agy_archive_front(bad_tar_zst, "cid-bad")

    # discover_agy_archives: newer month (2026/03) MUST win over older month (2026/01)
    # even when 2026/01 has a newer filesystem mtime!
    arch_root = tmp_path / "archive"
    old_p = arch_root / "agy" / "2026" / "01" / "cid-dup.tar.zst"
    new_p = arch_root / "agy" / "2026" / "03" / "cid-dup.tar.zst"
    old_p.parent.mkdir(parents=True)
    new_p.parent.mkdir(parents=True)
    new_p.write_bytes(raw_valid)
    old_p.write_bytes(raw_valid)
    os.utime(old_p, (time.time() + 100, time.time() + 100))
    found = discover_agy_archives(arch_root)
    assert found["cid-dup"] == new_p

    # file_contains_any_ascii_term: zero recall loss on `\u` escapes, German `ß`/`ss`, quotes/backslash, and corrupt zst.
    f_esc = tmp_path / "escaped.jsonl"
    f_esc.write_text('{"text": "found need\\u006ce here"}\n', encoding="utf-8")
    assert file_contains_any_ascii_term(f_esc, ["needle"]) is True

    f_german = tmp_path / "german.jsonl"
    f_german.write_text('{"text": "Hauptstraße 12"}\n', encoding="utf-8")
    assert file_contains_any_ascii_term(f_german, ["hauptstrasse"]) is True

    f_plain = tmp_path / "plain.jsonl"
    f_plain.write_text('{"text": "alpha beta gamma"}\n', encoding="utf-8")
    assert file_contains_any_ascii_term(f_plain, ["absent"]) is False
    assert file_contains_any_ascii_term(f_plain, ['quoted"term']) is True
    assert file_contains_any_ascii_term(f_plain, ["back\\slash"]) is True
    assert file_contains_any_ascii_term(trunc_zst, ["anything"]) is True

    # agy_archive_contains_any_ascii_term matches the exact same JSON-escape & German ß guards.
    agy_tar = tmp_path / "cid-esc.tar.zst"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        payload = b'{"text": "need\\u006ce Hauptstra\xc3\x9fe"}\n'
        info = tarfile.TarInfo("brain/cid-esc/.system_generated/logs/transcript.jsonl")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    with open_zstd_writer(agy_tar) as w:
        w.write(buf.getvalue())
    assert agy_archive_contains_any_ascii_term(agy_tar, "cid-esc", ["needle"]) is True
    assert agy_archive_contains_any_ascii_term(agy_tar, "cid-esc", ["hauptstrasse"]) is True


def test_io_safe_surrogates_wal_no_pollution_and_dst_gap_rejection(tmp_path: Path) -> None:
    # 1. loads_json sanitizes lone UTF-16 surrogates while preserving valid surrogate pairs.
    sanitized = loads_json(r'{"bad": "hi\ud800there", "\udfff": ["ok\ud83d\ude00"]}')
    assert sanitized["bad"] == "hi\ufffdthere"
    assert sanitized["\ufffd"] == ["ok😀"]
    sanitized["bad"].encode("utf-8")  # Must never raise UnicodeEncodeError!

    sanitized_bytes = loads_json(b'{"k": "\\ud800"}')
    assert sanitized_bytes == {"k": "\ufffd"}
    sanitized_bytes["k"].encode("utf-8")

    # 2. open_sqlite_readonly NEVER creates -wal/-shm in a writable WAL-mode source dir!
    wal_dir = tmp_path / "wal_store"
    wal_dir.mkdir()
    wal_db = wal_dir / "state.sqlite"
    writer = sqlite3.connect(wal_db)
    writer.execute("PRAGMA journal_mode = WAL")
    writer.execute("CREATE TABLE items (id TEXT)")
    writer.execute("INSERT INTO items VALUES ('ok')")
    writer.commit()
    writer.close()

    # After clean close, header stays WAL (bytes 18/19 == 2) and -shm/-wal are gone.
    assert not Path(f"{wal_db}-shm").exists()
    assert not Path(f"{wal_db}-wal").exists()

    conn, snap_dir, warns = open_sqlite_readonly(wal_db)
    try:
        assert conn is not None
        assert snap_dir is not None  # Took snapshot instead of polluting wal_dir!
        assert conn.execute("SELECT id FROM items").fetchall() == [("ok",)]
        assert not Path(f"{wal_db}-shm").exists()
        assert not Path(f"{wal_db}-wal").exists()
        assert any(w["code"] == "sqlite_ro_snapshot_fallback" for w in warns)
    finally:
        if conn is not None:
            conn.close()
        if snap_dir is not None:
            shutil.rmtree(snap_dir, ignore_errors=True)

    # 3. build_time_window rejects non-existent DST gap and ambiguous fall-back local times.
    with pytest.raises(ValueError, match="does not exist"):
        build_time_window(start="2026-03-29T02:30:00", end="2026-03-30", tz_name="Europe/Berlin")
    with pytest.raises(ValueError, match="ambiguous"):
        build_time_window(start="2026-10-25T02:30:00", end="2026-10-26", tz_name="Europe/Berlin")

    # Explicit UTC offset on fall-back time is accepted cleanly.
    win_amb = build_time_window(
        start="2026-10-25T02:30:00+02:00",
        end="2026-10-25T02:30:00+01:00",
        tz_name="Europe/Berlin",
    )
    assert (win_amb.end_exclusive_utc - win_amb.start_utc).total_seconds() == 3600


def test_sidecar_cache_and_archive_isolate_tempdir_inside_home_windows_layout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Simulate Windows where `tempfile.gettempdir()` lives inside `Path.home()`."""
    import tempfile
    from session_analysis_common.archive import resolve_archive_root

    fake_home = tmp_path / "Users" / "dev"
    fake_temp = fake_home / "AppData" / "Local" / "Temp"
    temp_store = fake_temp / "pytest-run" / ".codex"
    real_store = fake_home / ".codex"
    real_archive = fake_home / ".local" / "share" / "session-archive"
    temp_home = fake_temp / "pytest-home"
    temp_archive = temp_home / ".local" / "share" / "session-archive"

    for d in (temp_store, real_store, real_archive, temp_archive):
        d.mkdir(parents=True)

    monkeypatch.delenv("SESSION_ANALYSIS_CACHE_PATH", raising=False)
    monkeypatch.delenv("SESSION_ANALYSIS_NO_CACHE", raising=False)
    monkeypatch.delenv("SESSION_ARCHIVE_DIR", raising=False)
    monkeypatch.delenv("SESSION_ANALYSIS_NO_ARCHIVE", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(fake_temp))

    # 1. Temp fixture under `%USERPROFILE%\AppData\Local\Temp` MUST NOT activate real `~/.cache`.
    with SidecarIndexCache(harness="codex", store_root=temp_store) as tmp_cache:
        assert not tmp_cache.active
    assert not (fake_home / ".cache" / "session-analysis" / "index.sqlite").exists()

    # 2. Real store directly under `$HOME` (outside temp dir) DOES activate cache normally.
    with SidecarIndexCache(harness="codex", store_root=real_store) as real_cache:
        assert real_cache.active
        assert real_cache.db_path == fake_home / ".cache" / "session-analysis" / "index.sqlite"

    # 3. `resolve_archive_root` without explicit `home` MUST ignore temp stores inside `$HOME`.
    assert resolve_archive_root(store_root=temp_store) is None
    assert resolve_archive_root(store_root=real_store) == real_archive

    # 4. Explicit synthetic `home` inside temp dir still discovers that synthetic home's archive.
    assert resolve_archive_root(store_root=temp_home / ".codex", home=temp_home) == temp_archive
