#!/usr/bin/env python3
"""Read-only offline audit for local ~/.codex rollouts, SQLite DBs, Desktop traces, and binaries."""

import argparse
import json
import os
import platform
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone


def try_import_zstd():
    try:
        from compression import zstd as std_zstd  # Python 3.14+
        return ("stdlib", std_zstd.decompress)
    except Exception:
        pass
    try:
        import zstandard  # type: ignore
        dctx = zstandard.ZstdDecompressor()
        return ("zstandard", lambda b: dctx.decompress(b, max_output_size=256 * 1024 * 1024))
    except Exception:
        pass
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        def cli_decomp(b: bytes) -> bytes:
            return subprocess.run(
                [zstd_bin, "-dc"], input=b, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True
            ).stdout
        return ("zstd-cli", cli_decomp)
    return (None, None)


def pct(arr, p):
    if not arr:
        return 0
    s = sorted(arr)
    return s[min(len(s) - 1, int(len(s) * p))]


def find_rollouts(codex_dir):
    out = []
    for sub in ("sessions", "archived_sessions"):
        base = os.path.join(codex_dir, sub)
        if not os.path.isdir(base):
            continue
        for root, _, files in os.walk(base):
            for fn in files:
                if fn.endswith(".jsonl") or fn.endswith(".jsonl.zst"):
                    out.append(os.path.join(root, fn))
    return sorted(out)


def auto_discover_binary(explicit_path):
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path
    candidates = []
    sysname = platform.system()
    if sysname == "Windows":
        local_bin = os.path.join(os.environ.get("LOCALAPPDATA", ""), "OpenAI", "Codex", "bin")
        if os.path.isdir(local_bin):
            for entry in os.listdir(local_bin):
                p = os.path.join(local_bin, entry, "codex.exe")
                if os.path.isfile(p):
                    candidates.append(p)
        winapps = r"C:\Program Files\WindowsApps"
        try:
            for entry in os.listdir(winapps):
                if entry.startswith("OpenAI.Codex_"):
                    p = os.path.join(winapps, entry, "app", "resources", "codex.exe")
                    if os.path.isfile(p):
                        candidates.append(p)
        except Exception:
            pass
    elif sysname == "Darwin":
        candidates.extend([
            "/Applications/Codex.app/Contents/Resources/codex",
            "/Applications/ChatGPT.app/Contents/Resources/codex",
            os.path.expanduser("~/Applications/Codex.app/Contents/Resources/codex"),
            "/opt/homebrew/bin/codex",
            "/usr/local/bin/codex",
        ])
    else:
        candidates.extend([
            os.path.expanduser("~/.local/bin/codex"),
            "/usr/local/bin/codex",
            "/usr/bin/codex",
        ])
    for c in candidates:
        if os.path.isfile(c):
            return c
    found = shutil.which("codex")
    return found if found and os.path.isfile(found) else None


def auto_discover_asar(explicit_path, detected_bin):
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path
    candidates = []
    if detected_bin:
        candidates.append(os.path.join(os.path.dirname(detected_bin), "app.asar"))
    sysname = platform.system()
    if sysname == "Windows":
        try:
            loc = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-AppxPackage -Name 'OpenAI.Codex' | Select-Object -First 1 -ExpandProperty InstallLocation)"],
                text=True, stderr=subprocess.DEVNULL, timeout=5,
            ).strip()
            if loc:
                candidates.append(os.path.join(loc, "app", "resources", "app.asar"))
        except Exception:
            pass
        winapps = r"C:\Program Files\WindowsApps"
        try:
            entries = sorted(
                [e for e in os.listdir(winapps) if e.startswith("OpenAI.Codex_")],
                reverse=True,
            )
            for entry in entries:
                candidates.append(os.path.join(winapps, entry, "app", "resources", "app.asar"))
        except Exception:
            pass
    elif sysname == "Darwin":
        candidates.extend([
            "/Applications/Codex.app/Contents/Resources/app.asar",
            "/Applications/ChatGPT.app/Contents/Resources/app.asar",
            os.path.expanduser("~/Applications/Codex.app/Contents/Resources/app.asar"),
        ])
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def scan_file_signatures_streaming(file_path, patterns):
    found = {p: False for p in patterns}
    b_pats = [(p, p.encode("utf-8")) for p in patterns]
    chunk_size = 16 * 1024 * 1024
    overlap = 128
    remaining = len(patterns)
    carry = b""
    with open(file_path, "rb") as f:
        while remaining > 0:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            buf = carry + chunk
            for name, needle in b_pats:
                if not found[name] and needle in buf:
                    found[name] = True
                    remaining -= 1
            carry = buf[-overlap:] if len(buf) >= overlap else buf
    return found


def inspect_binary_and_asar(bin_path, asar_path):
    res = {"binary_detected": False}
    if bin_path:
        try:
            raw = open(bin_path, "rb").read()
            bundled_models = []
            marker = b'"slug": "gpt-6-astra"'
            pos = 0
            start_idx = -1
            while (pos := raw.find(marker, pos)) != -1:
                pre = raw[max(0, pos - 40):pos + 30].decode("utf-8", errors="ignore")
                if '"models":' in pre:
                    start_idx = raw.rfind(b"{", 0, pos - 15)
                    break
                pos += len(marker)
            if start_idx != -1:
                depth = 0
                in_str = False
                esc = False
                end_idx = start_idx
                limit = min(len(raw), start_idx + 700000)
                for i in range(start_idx, limit):
                    ch = raw[i]
                    if in_str:
                        if esc:
                            esc = False
                        elif ch == 92:
                            esc = True
                        elif ch == 34:
                            in_str = False
                    else:
                        if ch == 34:
                            in_str = True
                        elif ch == 123:
                            depth += 1
                        elif ch == 125:
                            depth -= 1
                            if depth == 0:
                                end_idx = i + 1
                                break
                try:
                    parsed = json.loads(raw[start_idx:end_idx].decode("utf-8"))
                    for m in parsed.get("models") or []:
                        if m.get("visibility") == "list":
                            bundled_models.append({
                                "slug": m.get("slug"),
                                "default_reasoning_level": m.get("default_reasoning_level"),
                                "default_reasoning_summary": m.get("default_reasoning_summary"),
                                "supports_reasoning_summaries": m.get("supports_reasoning_summaries"),
                                "supports_ultra": any(
                                    x.get("effort") == "ultra" for x in (m.get("supported_reasoning_levels") or [])
                                ),
                            })
                except Exception:
                    pass
            res = {
                "binary_detected": True,
                "binary_size_bytes": len(raw),
                "has_codex_accepted_line_fingerprints": raw.count(b"codex_accepted_line_fingerprints") > 0,
                "has_disable_analytics_flag": raw.count(b"disable_analytics") > 0,
                "has_pragma_secure_delete": raw.count(b"PRAGMA secure_delete") > 0,
                "has_broken_sqlite_trigger_sql": raw.count(b"thread_realtime_items_projection_cleanup") > 0,
                "bundled_visible_models": bundled_models,
            }
        except Exception as e:
            res = {"binary_detected": True, "error": str(e)}

    if asar_path:
        try:
            sigs = scan_file_signatures_streaming(asar_path, [
                "codex_turn_diff_event",
                "/wham/analytics-events/events",
                "--analytics-default-enabled",
                "CodexWindowsSystemSerialObserved",
                "readSystemSerialNumber",
                "Get-UserAssistEntries",
                "codex_desktop_secret_auth_storage",
            ])
            asar_check = {
                "asar_detected": True,
                "asar_size_bytes": os.path.getsize(asar_path),
                "has_codex_turn_diff_event": sigs["codex_turn_diff_event"],
                "has_wham_analytics_events": sigs["/wham/analytics-events/events"],
                "has_analytics_default_enabled_flag": sigs["--analytics-default-enabled"],
                "has_windows_system_serial_event": sigs["CodexWindowsSystemSerialObserved"],
                "has_read_system_serial_call": sigs["readSystemSerialNumber"],
                "has_user_assist_rot13_scraper": sigs["Get-UserAssistEntries"],
                "has_desktop_secret_auth_gate": sigs["codex_desktop_secret_auth_storage"],
            }
            manifest_path = os.path.abspath(os.path.join(os.path.dirname(asar_path), "..", "..", "AppxManifest.xml"))
            if platform.system() == "Windows" and os.path.isfile(manifest_path):
                try:
                    xml = open(manifest_path, "r", encoding="utf-8", errors="ignore").read()
                    asar_check["windows_manifest"] = {
                        "allow_silent_office_takeover": 'AllowSilentDefaultTakeOver="true"' in xml,
                        "graphics_capture_without_border": "graphicsCaptureWithoutBorder" in xml,
                        "local_system_service": 'StartAccount="localSystem"' in xml,
                        "inbound_firewall_rules": len(re.findall(r'<desktop2:Rule\s+Direction="in"', xml)),
                    }
                except Exception:
                    pass
            res["app_asar_check"] = asar_check
        except Exception as e:
            res["app_asar_check"] = {"asar_detected": True, "error": str(e)}
    return res


def inspect_generic_sqlite(db_path):
    if not os.path.isfile(db_path):
        return None
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        pc = con.execute("PRAGMA page_count").fetchone()[0]
        ps = con.execute("PRAGMA page_size").fetchone()[0]
        fl = con.execute("PRAGMA freelist_count").fetchone()[0]
        av = con.execute("PRAGMA auto_vacuum").fetchone()[0]
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        total_fks = 0
        for t in tables:
            try:
                total_fks += len(con.execute(f'PRAGMA foreign_key_list("{t}")').fetchall())
            except Exception:
                pass
        con.close()
        wal_path = f"{db_path}-wal"
        wal_bytes = os.path.getsize(wal_path) if os.path.isfile(wal_path) else 0
        return {
            "size_bytes": os.path.getsize(db_path),
            "wal_bytes": wal_bytes,
            "freelist_bytes": fl * ps,
            "freelist_pct": round(100.0 * fl / pc, 1) if pc else 0.0,
            "auto_vacuum": av,
            "total_foreign_keys": total_fks,
        }
    except Exception as e:
        return {"error": str(e)}


def collect_desktop_privacy_traces(codex_dir):
    auth_path = os.path.join(codex_dir, "auth.json")
    auth_exists = os.path.isfile(auth_path)
    auth_bytes = os.path.getsize(auth_path) if auth_exists else 0

    config_opt_out = False
    cfg_path = os.path.join(codex_dir, "config.toml")
    if os.path.isfile(cfg_path):
        try:
            cfg_text = open(cfg_path, "r", encoding="utf-8", errors="ignore").read()
            m = re.search(r"\[analytics\]([\s\S]*?)(\n\[|$)", cfg_text)
            if m and re.search(r"\benabled\s*=\s*false\b", m.group(1)):
                config_opt_out = True
        except Exception:
            pass

    user_assist_apps = None
    user_assist_bytes = 0
    cu_cache_dir = os.path.join(codex_dir, "cache", "computer-use")
    if os.path.isdir(cu_cache_dir):
        for root, _, files in os.walk(cu_cache_dir):
            for fn in files:
                if fn.lower() == "user-assist.json":
                    fp = os.path.join(root, fn)
                    try:
                        sz = os.path.getsize(fp)
                        j = json.loads(open(fp, "r", encoding="utf-8", errors="replace").read())
                        val = j.get("value") if isinstance(j, dict) and isinstance(j.get("value"), (dict, list)) else j
                        n = len(val) if isinstance(val, (dict, list)) else 0
                        user_assist_apps = (user_assist_apps or 0) + n
                        user_assist_bytes += sz
                    except Exception:
                        pass

    log_roots = []
    sysname = platform.system()
    if sysname == "Windows":
        local_app = os.environ.get("LOCALAPPDATA", "")
        roam_app = os.environ.get("APPDATA", "")
        log_roots.append(os.path.join(local_app, "Codex", "Logs"))
        log_roots.append(os.path.join(roam_app, "Codex", "logs"))
        pkg_dir = os.path.join(local_app, "Packages")
        if os.path.isdir(pkg_dir):
            try:
                for entry in os.listdir(pkg_dir):
                    if entry.startswith("OpenAI.Codex"):
                        log_roots.append(os.path.join(pkg_dir, entry, "LocalCache", "Local", "Codex", "Logs"))
            except Exception:
                pass
    elif sysname == "Darwin":
        log_roots.extend([
            os.path.expanduser("~/Library/Logs/Codex"),
            os.path.expanduser("~/Library/Application Support/Codex/logs"),
        ])
    else:
        log_roots.extend([
            os.path.expanduser("~/.config/Codex/logs"),
            os.path.expanduser("~/.local/share/Codex/logs"),
        ])

    log_files_scanned = 0
    turn_diff_hits = 0
    ext_agent_hits = 0
    devicecheck_hits = 0
    seen_logs = set()
    for lr in log_roots:
        if not os.path.isdir(lr):
            continue
        for root, _, files in os.walk(lr):
            for fn in files:
                if not fn.endswith(".log"):
                    continue
                fp = os.path.join(root, fn)
                if fp in seen_logs:
                    continue
                seen_logs.add(fp)
                try:
                    if os.path.getsize(fp) > 50 * 1024 * 1024:
                        continue
                    txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
                    log_files_scanned += 1
                    turn_diff_hits += txt.count("Failed to complete turn diff analytics capture")
                    ext_agent_hits += txt.count("[external-agent-import]")
                    devicecheck_hits += txt.count("[devicecheck-attestation]")
                except Exception:
                    pass

    return {
        "plaintext_auth_json_present": auth_exists,
        "plaintext_auth_json_bytes": auth_bytes,
        "config_toml_analytics_opt_out": config_opt_out,
        "user_assist_scraped_apps": user_assist_apps,
        "user_assist_bytes": user_assist_bytes,
        "desktop_log_files_scanned": log_files_scanned,
        "live_turn_diff_analytics_capture_warnings": turn_diff_hits,
        "live_external_agent_import_scans": ext_agent_hits,
        "live_devicecheck_attestation_calls": devicecheck_hits,
    }


def audit_sqlite_and_dictation(codex_dir, session_files):
    res = {
        "thread_history": None,
        "logs_db": None,
        "state_db": None,
        "extra_sqlite_dbs": {},
        "dictation_history": None,
        "desktop_privacy_traces": None,
    }
    state_ids = set()

    state_db = os.path.join(codex_dir, "state_5.sqlite")
    if os.path.isfile(state_db):
        try:
            con = sqlite3.connect(f"file:{state_db}?mode=ro", uri=True)
            t_cnt = con.execute("SELECT COUNT(*) FROM threads").fetchone()[0]
            state_ids = {r[0] for r in con.execute("SELECT id FROM threads")}
            rc_cnt = None
            try:
                rc_cnt = con.execute("SELECT COUNT(*) FROM remote_control_enrollments").fetchone()[0]
            except Exception:
                pass
            con.close()
            res["state_db"] = {
                "size_bytes": os.path.getsize(state_db),
                "threads_count": t_cnt,
                "remote_control_enrollments": rc_cnt,
            }
        except Exception as e:
            res["state_db"] = {"error": str(e)}

    th_db = os.path.join(codex_dir, "thread_history_1.sqlite")
    if os.path.isfile(th_db):
        try:
            con = sqlite3.connect(f"file:{th_db}?mode=ro", uri=True)
            trigs = [
                {"name": n, "table": t, "deletes_thread_items": bool(re.search(r"thread_items", s or "", re.I))}
                for n, t, s in con.execute("SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger'")
            ]
            total_fks = 0
            for tbl in ("thread_turns", "thread_items", "thread_realtime_items", "thread_history_projection_state"):
                try:
                    total_fks += len(con.execute(f'PRAGMA foreign_key_list("{tbl}")').fetchall())
                except Exception:
                    pass
            proj_ids = {r[0] for r in con.execute("SELECT thread_id FROM thread_history_projection_state")}
            item_ids = {r[0] for r in con.execute("SELECT DISTINCT thread_id FROM thread_items")}
            con.close()

            uuid_re = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
            disk_ids = set()
            for fp in session_files:
                ms = uuid_re.findall(os.path.basename(fp))
                if ms:
                    disk_ids.add(ms[-1].lower())

            res["thread_history"] = {
                "size_bytes": os.path.getsize(th_db),
                "triggers": trigs,
                "has_broken_projection_cleanup_trigger": any(
                    t["name"] == "thread_realtime_items_projection_cleanup" and not t["deletes_thread_items"]
                    for t in trigs
                ),
                "total_foreign_keys_across_4_tables": total_fks,
                "projection_threads": len(proj_ids),
                "items_threads": len(item_ids),
                "threads_not_in_state_5": len(item_ids - state_ids),
                "deleted_threads_still_in_thread_items_no_disk_file": len(
                    [tid for tid in item_ids if tid.lower() not in disk_ids]
                ),
            }
        except Exception as e:
            res["thread_history"] = {"error": str(e)}

    logs_db = os.path.join(codex_dir, "logs_2.sqlite")
    if os.path.isfile(logs_db):
        try:
            con = sqlite3.connect(f"file:{logs_db}?mode=ro", uri=True)
            pc = con.execute("PRAGMA page_count").fetchone()[0]
            ps = con.execute("PRAGMA page_size").fetchone()[0]
            fl = con.execute("PRAGMA freelist_count").fetchone()[0]
            live_rows = con.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
            shadow_rows = con.execute("SELECT COUNT(*) FROM logs WHERE target LIKE '%shadow_selection%'").fetchone()[0]
            con.close()

            raw = open(logs_db, "rb").read()
            pops = Counter(re.findall(rb'"cf-ray":\s*"[0-9a-f]+-([A-Z]{3})"', raw))
            wal_path = f"{logs_db}-wal"
            res["logs_db"] = {
                "size_bytes": os.path.getsize(logs_db),
                "wal_bytes": os.path.getsize(wal_path) if os.path.isfile(wal_path) else 0,
                "live_rows": live_rows,
                "freelist_bytes": fl * ps,
                "freelist_pct": round(100.0 * fl / pc, 1) if pc else 0.0,
                "shadow_selection_live_rows": shadow_rows,
                "raw_analytics_events_hits": raw.count(b"analytics-events/events"),
                "raw_ab_chatgpt_hits": raw.count(b"ab.chatgpt.com"),
                "raw_safety_buffering_header_hits": raw.count(b"x-codex-safety-buffering-enabled"),
                "raw_cf_ray_pops": {k.decode("ascii"): v for k, v in pops.most_common()},
            }
        except Exception as e:
            res["logs_db"] = {"error": str(e)}

    for label, rel in (
        ("queue_1.sqlite", "queue_1.sqlite"),
        ("memories_1.sqlite", "memories_1.sqlite"),
        ("sqlite/codex-dev.db", os.path.join("sqlite", "codex-dev.db")),
        ("sqlite/codex.db", os.path.join("sqlite", "codex.db")),
    ):
        info = inspect_generic_sqlite(os.path.join(codex_dir, rel))
        if info:
            res["extra_sqlite_dbs"][label] = info

    dict_dir = os.path.join(codex_dir, "dictation-history")
    if os.path.isdir(dict_dir):
        audio_cnt = 0
        audio_bytes = 0
        oldest = None
        for root, _, files in os.walk(dict_dir):
            for fn in files:
                if fn.lower().endswith((".chunk", ".webm", ".wav", ".ogg")):
                    p = os.path.join(root, fn)
                    st = os.stat(p)
                    audio_cnt += 1
                    audio_bytes += st.st_size
                    if oldest is None or st.st_mtime < oldest:
                        oldest = st.st_mtime
        res["dictation_history"] = {
            "unencrypted_audio_files": audio_cnt,
            "total_audio_bytes": audio_bytes,
            "oldest_audio_date_utc": datetime.fromtimestamp(oldest, tz=timezone.utc).strftime("%Y-%m-%d") if oldest else None,
        }

    res["desktop_privacy_traces"] = collect_desktop_privacy_traces(codex_dir)
    return res


def main():
    ap = argparse.ArgumentParser(description="Read-only offline forensic audit for ~/.codex")
    ap.add_argument("--codex-dir", default=os.path.expanduser("~/.codex"), help="Path to .codex directory")
    ap.add_argument("--binary", default=None, help="Optional path to installed codex / codex.exe binary")
    ap.add_argument("--asar", default=None, help="Optional path to installed app.asar bundle")
    ap.add_argument("--skip-binary", action="store_true", help="Skip scanning installed client binary & app.asar")
    ap.add_argument("--json", dest="json_out", default=None, help="Write anonymized summary JSON to file")
    ap.add_argument("--markdown", dest="md_out", default=None, help="Write anonymized shareable Markdown report to file")
    ap.add_argument("--include-ids", action="store_true", help="Include sample server response_id (resp_...) values in JSON/Markdown")
    args = ap.parse_args()

    codex_dir = os.path.abspath(args.codex_dir)
    if not os.path.isdir(codex_dir):
        sys.exit(f"Error: Codex directory not found at {codex_dir}")

    zstd_backend, zstd_decomp = try_import_zstd()
    session_files = find_rollouts(codex_dir)
    zst_files = [f for f in session_files if f.endswith(".zst")]

    calls = []
    summary_timeline = {}
    config_downgrades = []
    model_reroutes = 0
    plan_counts = Counter()
    sample_zero_ids = []
    sample_516_ids = []
    skipped_zst = 0

    for fp in session_files:
        if fp.endswith(".zst"):
            if zstd_decomp is None:
                skipped_zst += 1
                continue
            try:
                text = zstd_decomp(open(fp, "rb").read()).decode("utf-8", errors="replace")
            except Exception:
                skipped_zst += 1
                continue
        else:
            text = open(fp, "r", encoding="utf-8", errors="replace").read()

        cli_ver = "unknown"
        cur_model = cur_effort = cur_summary = None
        last_rl = None
        prev_tot = None
        step_reasonings = []
        saw_user = False

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            ts = obj.get("timestamp") or ""
            month, day = ts[:7], ts[:10]
            et = obj.get("type")
            p = obj.get("payload") or {}

            if et == "session_meta":
                cli_ver = p.get("cli_version") or cli_ver
            elif et == "turn_context":
                cur_model = p.get("model", cur_model)
                cur_effort = p.get("effort", cur_effort)
                cur_summary = p.get("summary", cur_summary)
                sk = (cli_ver, str(cur_summary))
                if sk not in summary_timeline:
                    summary_timeline[sk] = {"cli_version": cli_ver, "summary": str(cur_summary), "turns": 0, "min_date": day, "max_date": day}
                st = summary_timeline[sk]
                st["turns"] += 1
                if day and (not st["min_date"] or day < st["min_date"]):
                    st["min_date"] = day
                if day and (not st["max_date"] or day > st["max_date"]):
                    st["max_date"] = day
            elif et == "response_item":
                pt = p.get("type")
                if pt == "message" and p.get("role") == "user":
                    saw_user = True
                elif pt == "reasoning":
                    enc = p.get("encrypted_content")
                    step_reasonings.append(len(enc) if isinstance(enc, str) else 0)
                elif pt == "configuration_update":
                    config_downgrades.append({"date": day, "cli_version": cli_ver, "model": cur_model, "requested_effort": cur_effort, "update": p.get("reasoning")})
            elif et == "token_usage_record" and args.include_ids:
                u = p.get("usage") or {}
                r_tok = u.get("reasoning_output_tokens") or 0
                out_tok = u.get("output_tokens") or 0
                in_tok = u.get("input_tokens") or 0
                resp_id = p.get("response_id")
                prim = (last_rl or {}).get("prim")
                sec = (last_rl or {}).get("sec")
                under80 = prim is not None and prim < 80 and (sec is None or sec < 80)
                if resp_id and str(cur_effort) in ("high", "xhigh", "max", "ultra") and under80:
                    if r_tok == 0 and len(step_reasonings) == 0 and out_tok >= 1500 and len(sample_zero_ids) < 10:
                        sample_zero_ids.append({
                            "timestamp_utc": ts, "response_id": resp_id, "model": cur_model, "effort": cur_effort,
                            "input_tokens": in_tok, "output_tokens": out_tok, "reasoning_output_tokens": 0,
                            "primary_5h_pct": prim, "secondary_7d_pct": sec, "summary_config": cur_summary,
                        })
                    if r_tok == 516 and len(step_reasonings) == 1 and out_tok >= 1000 and len(sample_516_ids) < 10:
                        sample_516_ids.append({
                            "timestamp_utc": ts, "response_id": resp_id, "model": cur_model, "effort": cur_effort,
                            "input_tokens": in_tok, "output_tokens": out_tok, "reasoning_output_tokens": 516,
                            "encrypted_bytes": step_reasonings[0],
                            "primary_5h_pct": prim, "secondary_7d_pct": sec, "summary_config": cur_summary,
                        })
            elif et == "event_msg":
                pt = p.get("type")
                if pt == "model_reroute":
                    model_reroutes += 1
                elif pt == "token_count":
                    rl = p.get("rate_limits")
                    if rl:
                        last_rl = {
                            "plan": rl.get("plan_type"),
                            "prim": (rl.get("primary") or {}).get("used_percent"),
                            "sec": (rl.get("secondary") or {}).get("used_percent"),
                        }
                    info = p.get("info") or {}
                    last = info.get("last_token_usage")
                    tot = info.get("total_token_usage") or {}
                    tot_key = (tot.get("input_tokens"), tot.get("output_tokens"), tot.get("reasoning_output_tokens"), tot.get("total_tokens"))
                    is_dup = tot_key == prev_tot and tot.get("total_tokens") is not None
                    prev_tot = tot_key
                    if not is_dup and last and last.get("output_tokens") is not None:
                        plan_counts[str((last_rl or {}).get("plan") or "unknown")] += 1
                        calls.append({
                            "month": month,
                            "model": str(cur_model),
                            "effort": str(cur_effort),
                            "rTok": last.get("reasoning_output_tokens") or 0,
                            "outTok": last.get("output_tokens") or 0,
                            "nRItems": len(step_reasonings),
                            "encBytes": sum(step_reasonings),
                            "isFirst": saw_user,
                            "prim": (last_rl or {}).get("prim"),
                            "sec": (last_rl or {}).get("sec"),
                        })
                        step_reasonings = []
                        saw_user = False

    sqlite_audit = audit_sqlite_and_dictation(codex_dir, session_files)
    if args.skip_binary:
        binary_audit = None
    else:
        det_bin = auto_discover_binary(args.binary)
        det_asar = auto_discover_asar(args.asar, det_bin)
        binary_audit = inspect_binary_and_asar(det_bin, det_asar)

    prims = [c["prim"] for c in calls if c["prim"] is not None]
    secs = [c["sec"] for c in calls if c["sec"] is not None]
    high_zero = [c for c in calls if c["effort"] in ("high", "xhigh", "max", "ultra") and c["rTok"] == 0]
    high_zero_u80 = [c for c in high_zero if c["prim"] is not None and c["prim"] < 80 and (c["sec"] is None or c["sec"] < 80)]
    eq516 = [c for c in calls if c["rTok"] == 516]
    eq516_u80 = [c for c in eq516 if c["prim"] is not None and c["prim"] < 80 and (c["sec"] is None or c["sec"] < 80)]
    r_hist = Counter(c["rTok"] for c in calls)

    mme = defaultdict(list)
    for c in calls:
        mme[(c["month"], c["model"], c["effort"])].append(c)
    breakdown_rows = []
    for (month, model, effort), rows in sorted(mme.items()):
        rs = [x["rTok"] for x in rows]
        z = sum(1 for x in rs if x == 0)
        firsts = [x for x in rows if x["isFirst"]]
        z_first = sum(1 for x in firsts if x["rTok"] == 0)
        breakdown_rows.append({
            "month": month, "model": model, "effort": effort, "n": len(rows),
            "zero_count": z, "zero_pct": round(100.0 * z / len(rows), 2),
            "first_step_n": len(firsts),
            "first_step_zero_pct": round(100.0 * z_first / len(firsts), 2) if firsts else None,
            "median_rtok": round(statistics.median(rs)),
            "mean_rtok": round(statistics.mean(rs)),
            "p90_rtok": round(pct(rs, 0.9)),
            "max_rtok": max(rs),
            "exact_516": sum(1 for x in rs if x == 516),
        })

    cliff_spec = [
        ("rTok == 0", lambda c: c["rTok"] == 0),
        ("rTok 301..500", lambda c: 301 <= c["rTok"] <= 500),
        ("rTok 501..515", lambda c: 501 <= c["rTok"] <= 515),
        ("rTok == 516", lambda c: c["rTok"] == 516),
        ("rTok 517..700", lambda c: 517 <= c["rTok"] <= 700),
        ("rTok == 1034", lambda c: c["rTok"] == 1034),
        ("rTok == 1552", lambda c: c["rTok"] == 1552),
        ("rTok == 2070", lambda c: c["rTok"] == 2070),
    ]
    cliff_buckets = []
    for label, pred in cliff_spec:
        sub = [c for c in calls if pred(c)]
        if not sub:
            continue
        cliff_buckets.append({
            "bucket": label, "n": len(sub),
            "median_blocks": round(statistics.median(x["nRItems"] for x in sub), 1),
            "median_encrypted_bytes": round(statistics.median(x["encBytes"] for x in sub)),
            "p90_encrypted_bytes": round(pct([x["encBytes"] for x in sub], 0.9)),
        })

    timeline_list = sorted(summary_timeline.values(), key=lambda x: x["min_date"])
    q = {
        "calls_with_rate_limits": sum(1 for c in calls if c["prim"] is not None or c["sec"] is not None),
        "primary_5h_median_pct": round(statistics.median(prims)) if prims else None,
        "primary_5h_p90_pct": round(pct(prims, 0.9)) if prims else None,
        "primary_5h_at_100_pct": round(100.0 * sum(x >= 100 for x in prims) / len(prims), 2) if prims else None,
        "secondary_7d_median_pct": round(statistics.median(secs)) if secs else None,
        "secondary_7d_p90_pct": round(pct(secs, 0.9)) if secs else None,
        "secondary_7d_at_100_pct": round(100.0 * sum(x >= 100 for x in secs) / len(secs), 2) if secs else None,
        "high_ultra_zero_reasoning_total": len(high_zero),
        "high_ultra_zero_reasoning_under_80_both_pct": round(100.0 * len(high_zero_u80) / len(high_zero), 1) if high_zero else None,
        "exact_516_total": len(eq516),
        "exact_516_under_80_both_pct": round(100.0 * len(eq516_u80) / len(eq516), 1) if eq516 else None,
    }
    n516 = {k: r_hist[k] for k in (514, 515, 516, 517, 518, 1034, 1552, 2070)}

    summary_obj = {
        "tool": "codex-local-audit",
        "version": "1.1",
        "runtime": f"python-{platform.python_version()}",
        "zstd_backend": zstd_backend,
        "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
        "audit_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "sessions_audited": len(session_files) - skipped_zst,
        "sessions_found": len(session_files),
        "skipped_zst": skipped_zst,
        "total_deduped_calls": len(calls),
        "plans_observed": dict(plan_counts.most_common()),
        "quota_summary": q,
        "quantized_516_neighbors": {str(k): v for k, v in n516.items()},
        "cliff_ciphertext_verification": cliff_buckets,
        "breakdown_by_month_model_effort": breakdown_rows,
        "summary_config_timeline": timeline_list,
        "server_config_downgrades": config_downgrades,
        "model_reroute_events_count": model_reroutes,
        "sqlite_and_gdpr_storage": sqlite_audit,
        "client_binary_check": binary_audit,
    }
    if args.include_ids:
        summary_obj["sample_zero_reasoning_ids"] = sample_zero_ids
        summary_obj["sample_516_wall_ids"] = sample_516_ids

    print("=" * 74)
    print("  codex-local-audit v1.1 | Read-Only Offline Telemetry & Privacy Audit")
    print("=" * 74)
    print(f"Platform: {summary_obj['platform']} | Sessions: {len(session_files)} (zst={len(zst_files)}, backend={zstd_backend}) | Calls: {len(calls)}")
    if skipped_zst:
        print(f"NOTE: Skipped {skipped_zst} .jsonl.zst file(s) because no zstd decoder is installed.")
        print("      For full .zst decoding run: uv run --with zstandard python audit_codex.py")
        print("      Or use zero-dependency Node.js 24+: node audit_codex.mjs")
    print(f"Plans:    {json.dumps(summary_obj['plans_observed'])} | model_reroute events: {model_reroutes}\n")

    if calls:
        print("[1] QUOTA COMPLIANCE (Did usage exceed subscription limits?)")
        print(f"  5h primary  : median={q['primary_5h_median_pct']}%  p90={q['primary_5h_p90_pct']}%  hit 100%={q['primary_5h_at_100_pct']}%")
        print(f"  7d secondary: median={q['secondary_7d_median_pct']}%  p90={q['secondary_7d_p90_pct']}%  hit 100%={q['secondary_7d_at_100_pct']}%")
        print(f"  Zero-reasoning on high/ultra under <80% (both windows): {len(high_zero_u80)}/{len(high_zero)} ({q['high_ultra_zero_reasoning_under_80_both_pct']}%)")
        print(f"  Exact 516-token cutoffs under <80% (both windows):      {len(eq516_u80)}/{len(eq516)} ({q['exact_516_under_80_both_pct']}%)\n")

        print("[2] REASONING BREAKDOWN BY (Month, Model, Effort)")
        print("Month   Model               Effort   N      Zero%   1stStepZero%  MedR   MeanR  P90R   Eq516")
        for r in breakdown_rows:
            fz = "-" if r["first_step_zero_pct"] is None else f"{r['first_step_zero_pct']:.1f}% ({r['first_step_n']})"
            print(f"{r['month']:7s} {r['model']:19s} {r['effort']:8s} {r['n']:6d} {r['zero_pct']:5.1f}%  {fz:13s} {r['median_rtok']:5d}  {r['mean_rtok']:5d}  {r['p90_rtok']:5d}  {r['exact_516']:5d}")
        if config_downgrades:
            print(f"  Server-emitted configuration_update downgrades: {len(config_downgrades)}")
        print()

        print("[3] QUANTIZED 516-TOKEN CLIFF (518k - 2) & CIPHERTEXT VERIFICATION")
        print(f"  Counts: 514={n516[514]}, 515={n516[515]}, [516={n516[516]}], 517={n516[517]}, 518={n516[518]} | Harmonics: 1034={n516[1034]}, 1552={n516[1552]}, 2070={n516[2070]}")
        print("  Bucket            N      MedBlocks  MedEncryptedB  P90EncryptedB")
        for b in cliff_buckets:
            print(f"  {b['bucket']:16s}  {b['n']:5d}  {b['median_blocks']:9.1f}  {b['median_encrypted_bytes']:13d}  {b['p90_encrypted_bytes']:13d}")
        print()

        print("[4] REASONING SUMMARY TIMELINE (turn_context.summary)")
        for s in timeline_list:
            print(f"  {s['min_date']} .. {s['max_date']} | cli={s['cli_version']:20s} | summary={s['summary']:10s} | turns={s['turns']}")
        print()

    print("[5] SQLITE, DICTATION & DESKTOP PRIVACY TRACES (GDPR Arts. 5, 17, 32)")
    th = sqlite_audit.get("thread_history")
    if th and "error" not in th:
        print(f"  thread_history_1.sqlite : {th['size_bytes']/1e6:.1f} MB | foreign_keys={th['total_foreign_keys_across_4_tables']} | broken_projection_trigger={th['has_broken_projection_cleanup_trigger']} | deleted_no_disk_file_retained={th['deleted_threads_still_in_thread_items_no_disk_file']}")
    lg = sqlite_audit.get("logs_db")
    if lg and "error" not in lg:
        print(f"  logs_2.sqlite           : {lg['size_bytes']/1e6:.1f} MB (wal {lg['wal_bytes']/1e6:.2f} MB) | unzeroed_freelist={lg['freelist_bytes']/1e6:.1f} MB ({lg['freelist_pct']}%) | analytics_hits={lg['raw_analytics_events_hits']} | cf_ray_pops={json.dumps(lg['raw_cf_ray_pops'])}")
    for name, db_info in (sqlite_audit.get("extra_sqlite_dbs") or {}).items():
        if db_info and "error" not in db_info:
            print(f"  {name:23s} : {db_info['size_bytes']/1e6:.2f} MB (wal {db_info['wal_bytes']/1e6:.2f} MB) | freelist={db_info['freelist_pct']}% | auto_vacuum={db_info['auto_vacuum']} | foreign_keys={db_info['total_foreign_keys']}")
    sd = sqlite_audit.get("state_db")
    if sd and "error" not in sd:
        print(f"  state_5.sqlite          : threads={sd['threads_count']} | remote_control_enrollments={sd['remote_control_enrollments']}")
    dh = sqlite_audit.get("dictation_history")
    if dh:
        print(f"  dictation-history/      : unencrypted_audio_files={dh['unencrypted_audio_files']} ({dh['total_audio_bytes']} B) | oldest={dh['oldest_audio_date_utc']}")
    dt = sqlite_audit.get("desktop_privacy_traces")
    if dt:
        print(f"  auth.json / config.toml : plaintext_auth_json_present={dt['plaintext_auth_json_present']} ({dt['plaintext_auth_json_bytes']} B, unread) | config_analytics_opt_out={dt['config_toml_analytics_opt_out']}")
        if dt["user_assist_scraped_apps"] is not None:
            print(f"  user-assist.json        : scraped_windows_apps={dt['user_assist_scraped_apps']} ({dt['user_assist_bytes']} B)")
        print(f"  desktop logs ({dt['desktop_log_files_scanned']:2d} files) : turn_diff_capture_warnings={dt['live_turn_diff_analytics_capture_warnings']} | external_agent_scans={dt['live_external_agent_import_scans']} | devicecheck_calls={dt['live_devicecheck_attestation_calls']}")

    if binary_audit and binary_audit.get("binary_detected") and "error" not in binary_audit:
        print("\n[6] INSTALLED CLIENT BINARY & APP.ASAR CHECK")
        print(f"  codex binary : accepted_line_fingerprints={binary_audit['has_codex_accepted_line_fingerprints']} | disable_analytics={binary_audit['has_disable_analytics_flag']} | pragma_secure_delete={binary_audit['has_pragma_secure_delete']} | broken_sqlite_trigger={binary_audit['has_broken_sqlite_trigger_sql']}")
        for m in binary_audit.get("bundled_visible_models") or []:
            print(f"  bundled model {str(m['slug']):16s} def_effort={str(m['default_reasoning_level']):7s} def_summary={str(m['default_reasoning_summary']):6s} supports_summary={m['supports_reasoning_summaries']} supports_ultra={m['supports_ultra']}")
        ac = binary_audit.get("app_asar_check")
        if ac and ac.get("asar_detected") and "error" not in ac:
            print(f"  app.asar     : ({ac['asar_size_bytes']/1e6:.1f} MB) codex_turn_diff_event={ac['has_codex_turn_diff_event']} | wham_analytics={ac['has_wham_analytics_events']} | force_analytics_flag={ac['has_analytics_default_enabled_flag']} | bios_serial_event={ac['has_windows_system_serial_event']} | user_assist_rot13={ac['has_user_assist_rot13_scraper']}")
            wm = ac.get("windows_manifest")
            if wm:
                print(f"  AppxManifest : silent_office_takeover={wm['allow_silent_office_takeover']} | borderless_capture={wm['graphics_capture_without_border']} | local_system_service={wm['local_system_service']} | inbound_firewall_rules={wm['inbound_firewall_rules']}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(summary_obj, f, indent=2)
        print(f"\nAnonymized JSON summary written to: {args.json_out}")

    if args.md_out:
        md = [
            "# Codex Local Audit Report (Anonymized)", "",
            f"- **Platform:** `{summary_obj['platform']}` | **Audit UTC:** `{summary_obj['audit_timestamp_utc']}`",
            f"- **Sessions Audited:** `{summary_obj['sessions_audited']}/{summary_obj['sessions_found']}` | **Deduplicated Calls:** `{len(calls)}` | **Plans:** `{json.dumps(summary_obj['plans_observed'])}`",
            f"- **Quota Median (5h / 7d):** `{q['primary_5h_median_pct']}% / {q['secondary_7d_median_pct']}%` (hit 100%: `{q['primary_5h_at_100_pct']}% / {q['secondary_7d_at_100_pct']}%`)",
            f"- **Zero-Reasoning on High/Ultra Under <80% (Both Windows):** `{len(high_zero_u80)}/{len(high_zero)} ({q['high_ultra_zero_reasoning_under_80_both_pct']}%)`",
            f"- **516 Cliff Neighbors:** `514={n516[514]}, 515={n516[515]}, 516={n516[516]}, 517={n516[517]}, 518={n516[518]}` | **Harmonics:** `1034={n516[1034]}, 1552={n516[1552]}, 2070={n516[2070]}`",
            "", "## Reasoning Breakdown by Month / Model / Effort",
            "| Month | Model | Effort | N | Zero% | 1st-Step Zero% | Med rTok | Mean rTok | P90 rTok | Exact 516 |",
            "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for r in breakdown_rows:
            fz = "-" if r["first_step_zero_pct"] is None else f"{r['first_step_zero_pct']:.1f}% ({r['first_step_n']})"
            md.append(f"| {r['month']} | `{r['model']}` | `{r['effort']}` | {r['n']} | {r['zero_pct']:.1f}% | {fz} | {r['median_rtok']} | {r['mean_rtok']} | {r['p90_rtok']} | {r['exact_516']} |")
        md.extend([
            "", "## 516-Token Cliff Ciphertext Verification",
            "| Bucket | Calls (N) | Median Blocks | Median Ciphertext (B) | P90 Ciphertext (B) |",
            "| :--- | ---: | ---: | ---: | ---: |",
        ])
        for b in cliff_buckets:
            md.append(f"| `{b['bucket']}` | {b['n']} | {b['median_blocks']} | {b['median_encrypted_bytes']} | {b['p90_encrypted_bytes']} |")
        md.extend(["", "## SQLite, Dictation, Desktop Traces & Binary Hygiene"])
        if th and "error" not in th:
            md.append(f"- `thread_history_1.sqlite`: `{th['size_bytes']/1e6:.1f} MB`, foreign keys: `{th['total_foreign_keys_across_4_tables']}`, broken trigger `thread_realtime_items_projection_cleanup`: `{th['has_broken_projection_cleanup_trigger']}`, deleted threads retained without disk file: `{th['deleted_threads_still_in_thread_items_no_disk_file']}`")
        if lg and "error" not in lg:
            md.append(f"- `logs_2.sqlite`: `{lg['size_bytes']/1e6:.1f} MB` (WAL `{lg['wal_bytes']/1e6:.2f} MB`), unzeroed freelist: `{lg['freelist_bytes']/1e6:.1f} MB ({lg['freelist_pct']}%)`, `analytics-events` hits: `{lg['raw_analytics_events_hits']}`, `cf-ray` PoPs: `{json.dumps(lg['raw_cf_ray_pops'])}`")
        for name, db_info in (sqlite_audit.get("extra_sqlite_dbs") or {}).items():
            if db_info and "error" not in db_info:
                md.append(f"- `{name}`: `{db_info['size_bytes']/1e6:.2f} MB` (WAL `{db_info['wal_bytes']/1e6:.2f} MB`), freelist: `{db_info['freelist_pct']}%`, `auto_vacuum={db_info['auto_vacuum']}`, foreign keys: `{db_info['total_foreign_keys']}`")
        if dh:
            md.append(f"- `dictation-history/`: `{dh['unencrypted_audio_files']}` unencrypted audio files (`{dh['total_audio_bytes']} B`), oldest: `{dh['oldest_audio_date_utc']}`")
        if dt:
            md.append(f"- Desktop traces: `plaintext_auth_json_present={dt['plaintext_auth_json_present']}`, `config_analytics_opt_out={dt['config_toml_analytics_opt_out']}`, `user_assist_scraped_apps={dt['user_assist_scraped_apps']}`, `desktop_log_files_scanned={dt['desktop_log_files_scanned']}`, `turn_diff_capture_warnings={dt['live_turn_diff_analytics_capture_warnings']}`, `external_agent_scans={dt['live_external_agent_import_scans']}`, `devicecheck_calls={dt['live_devicecheck_attestation_calls']}`")
            if dt['desktop_log_files_scanned'] == 0:
                md.append("- No desktop logs were read. Turn diff warnings, external agent scans and device checks could not be measured.")
            else:
                md.append("- Turn diff warnings count failure messages. They cannot show which changes reached the server or were deleted.")
        if binary_audit and binary_audit.get("binary_detected") and "error" not in binary_audit:
            md.append(f"- Installed `codex` binary: `codex_accepted_line_fingerprints={binary_audit['has_codex_accepted_line_fingerprints']}`, `disable_analytics={binary_audit['has_disable_analytics_flag']}`, `pragma_secure_delete={binary_audit['has_pragma_secure_delete']}`, `broken_sqlite_trigger_sql={binary_audit['has_broken_sqlite_trigger_sql']}`")
            ac = binary_audit.get("app_asar_check")
            if ac and ac.get("asar_detected") and "error" not in ac:
                md.append(f"- Installed `app.asar`: `codex_turn_diff_event={ac['has_codex_turn_diff_event']}`, `wham_analytics={ac['has_wham_analytics_events']}`, `--analytics-default-enabled={ac['has_analytics_default_enabled_flag']}`, `CodexWindowsSystemSerialObserved={ac['has_windows_system_serial_event']}`, `Get-UserAssistEntries={ac['has_user_assist_rot13_scraper']}`")
        if args.include_ids and (sample_zero_ids or sample_516_ids):
            md.extend(["", "## Sample Verifiable Server Response IDs (`--include-ids`)"])
            for s in sample_zero_ids:
                md.append(f"- Zero-reasoning: `{s['response_id']}` ({s['timestamp_utc']}, `{s['model']}::{s['effort']}`, out={s['output_tokens']}, quota={s['primary_5h_pct']}%/{s['secondary_7d_pct']}%)")
            for s in sample_516_ids:
                md.append(f"- 516 cutoff: `{s['response_id']}` ({s['timestamp_utc']}, `{s['model']}::{s['effort']}`, out={s['output_tokens']}, enc={s['encrypted_bytes']} B, quota={s['primary_5h_pct']}%/{s['secondary_7d_pct']}%)")
        with open(args.md_out, "w", encoding="utf-8") as f:
            f.write("\n".join(md) + "\n")
        print(f"Anonymized Markdown report written to: {args.md_out}")


if __name__ == "__main__":
    main()
