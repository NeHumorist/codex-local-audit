#!/usr/bin/env node
// Read-only offline audit for local ~/.codex rollouts, SQLite DBs, Desktop traces, and binaries.
// Never reads auth.json contents, makes zero network calls, and never prints prompts, code, or paths.

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";

const args = process.argv.slice(2);
let codexDir = path.join(os.homedir(), ".codex");
let jsonOut = null;
let mdOut = null;
let binaryPath = null;
let asarPath = null;
let skipBinary = false;
let includeIds = false;

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--codex-dir" && args[i + 1]) codexDir = path.resolve(args[++i]);
  else if (args[i] === "--json" && args[i + 1]) jsonOut = path.resolve(args[++i]);
  else if (args[i] === "--markdown" && args[i + 1]) mdOut = path.resolve(args[++i]);
  else if (args[i] === "--binary" && args[i + 1]) binaryPath = path.resolve(args[++i]);
  else if (args[i] === "--asar" && args[i + 1]) asarPath = path.resolve(args[++i]);
  else if (args[i] === "--skip-binary") skipBinary = true;
  else if (args[i] === "--include-ids") includeIds = true;
  else if (args[i] === "--help" || args[i] === "-h") {
    console.log(`codex-local-audit v1.1 (Node.js) — Read-Only Offline Forensic Audit

Usage: node audit_codex.mjs [options]
  --codex-dir <dir>   Path to .codex directory (default: ~/.codex)
  --binary <file>     Path to installed codex / codex.exe binary (auto-detected if omitted)
  --asar <file>       Path to installed app.asar bundle (auto-detected if omitted)
  --skip-binary       Skip scanning installed client binary & app.asar
  --json <file>       Write anonymized summary JSON to <file>
  --markdown <file>   Write anonymized shareable Markdown report to <file>
  --include-ids       Include sample server response_id (resp_...) values in JSON/Markdown
                      (off by default for public sharing; useful for private DSAR/regulator filings)
  -h, --help          Show this help message`);
    process.exit(0);
  }
}

if (typeof zlib.zstdDecompressSync !== "function") {
  console.error("Error: Node.js 22.15+ / 24+ (with built-in zlib.zstdDecompressSync) is required.");
  console.error("Alternative: run 'uv run --with zstandard python audit_codex.py'");
  process.exit(1);
}

if (!fs.existsSync(codexDir)) {
  console.error(`Error: Codex directory not found at ${codexDir}`);
  process.exit(1);
}

const inc = (m, k, v = 1) => m.set(k, (m.get(k) || 0) + v);
function median(arr) {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}
function pct(arr, p) {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(s.length * p))];
}

function walkRollouts(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) walkRollouts(p, out);
    else if (ent.name.endsWith(".jsonl") || ent.name.endsWith(".jsonl.zst")) out.push(p);
  }
  return out;
}

const sessionFiles = [
  ...walkRollouts(path.join(codexDir, "sessions")),
  ...walkRollouts(path.join(codexDir, "archived_sessions")),
].sort();

const calls = [];
const summaryTimeline = new Map();
const configDowngrades = [];
const modelReroutes = [];
const planCounts = new Map();
const sampleZeroIds = [];
const sample516Ids = [];
let decompressErrors = 0;

for (const fp of sessionFiles) {
  let text;
  try {
    const buf = fs.readFileSync(fp);
    text = fp.endsWith(".zst") ? zlib.zstdDecompressSync(buf).toString("utf8") : buf.toString("utf8");
  } catch {
    decompressErrors++;
    continue;
  }

  let cliVer = "unknown";
  let curModel = null;
  let curEffort = null;
  let curSummary = null;
  let lastRL = null;
  let prevTotKey = null;
  let stepReasonings = [];
  let sawUser = false;

  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    let obj;
    try { obj = JSON.parse(line); } catch { continue; }

    const ts = obj.timestamp || "";
    const month = ts.slice(0, 7);
    const day = ts.slice(0, 10);
    const et = obj.type;
    const p = obj.payload || {};

    if (et === "session_meta") {
      cliVer = p.cli_version || cliVer;
    } else if (et === "turn_context") {
      curModel = p.model ?? curModel;
      curEffort = p.effort ?? curEffort;
      curSummary = p.summary ?? curSummary;
      const sk = `${cliVer}|${curSummary}`;
      if (!summaryTimeline.has(sk)) {
        summaryTimeline.set(sk, { cli_version: cliVer, summary: String(curSummary), turns: 0, min_date: day, max_date: day });
      }
      const st = summaryTimeline.get(sk);
      st.turns++;
      if (day && (!st.min_date || day < st.min_date)) st.min_date = day;
      if (day && (!st.max_date || day > st.max_date)) st.max_date = day;
    } else if (et === "response_item") {
      const pt = p.type;
      if (pt === "message" && p.role === "user") {
        sawUser = true;
      } else if (pt === "reasoning") {
        const encLen = typeof p.encrypted_content === "string" ? p.encrypted_content.length : 0;
        const sl = Array.isArray(p.summary) ? p.summary : [];
        const hasSum = sl.some((x) => x && typeof x.text === "string" && x.text.trim().length > 0);
        stepReasonings.push({ encLen, hasSum });
      } else if (pt === "configuration_update") {
        configDowngrades.push({
          date: day,
          cli_version: cliVer,
          model: curModel,
          requested_effort: curEffort,
          update: p.reasoning || null,
        });
      }
    } else if (et === "token_usage_record" && includeIds) {
      const u = p.usage || {};
      const rTok = u.reasoning_output_tokens ?? 0;
      const outTok = u.output_tokens ?? 0;
      const inTok = u.input_tokens ?? 0;
      const respId = p.response_id;
      const prim = lastRL?.prim;
      const sec = lastRL?.sec;
      const under80 = prim != null && prim < 80 && (sec == null || sec < 80);
      if (respId && ["high", "xhigh", "max", "ultra"].includes(String(curEffort)) && under80) {
        if (rTok === 0 && stepReasonings.length === 0 && outTok >= 1500 && sampleZeroIds.length < 10) {
          sampleZeroIds.push({
            timestamp_utc: ts, response_id: respId, model: curModel, effort: curEffort,
            input_tokens: inTok, output_tokens: outTok, reasoning_output_tokens: 0,
            primary_5h_pct: prim, secondary_7d_pct: sec, summary_config: curSummary,
          });
        }
        if (rTok === 516 && stepReasonings.length === 1 && outTok >= 1000 && sample516Ids.length < 10) {
          sample516Ids.push({
            timestamp_utc: ts, response_id: respId, model: curModel, effort: curEffort,
            input_tokens: inTok, output_tokens: outTok, reasoning_output_tokens: 516,
            encrypted_bytes: stepReasonings[0].encLen,
            primary_5h_pct: prim, secondary_7d_pct: sec, summary_config: curSummary,
          });
        }
      }
    } else if (et === "event_msg") {
      const pt = p.type;
      if (pt === "model_reroute") {
        modelReroutes.push({ date: day, from: p.from_model, to: p.to_model, reason: p.reason });
      } else if (pt === "token_count") {
        if (p.rate_limits) {
          lastRL = {
            plan: p.rate_limits.plan_type ?? null,
            prim: p.rate_limits.primary?.used_percent ?? null,
            sec: p.rate_limits.secondary?.used_percent ?? null,
          };
        }
        const info = p.info || {};
        const last = info.last_token_usage;
        const tot = info.total_token_usage || {};
        const totKey = `${tot.input_tokens}|${tot.output_tokens}|${tot.reasoning_output_tokens}|${tot.total_tokens}`;
        const isDup = totKey === prevTotKey && tot.total_tokens != null;
        prevTotKey = totKey;

        if (!isDup && last && last.output_tokens != null) {
          inc(planCounts, String(lastRL?.plan ?? "unknown"));
          calls.push({
            month,
            model: String(curModel),
            effort: String(curEffort),
            summaryCfg: String(curSummary),
            rTok: last.reasoning_output_tokens ?? 0,
            outTok: last.output_tokens ?? 0,
            inTok: last.input_tokens ?? 0,
            nRItems: stepReasonings.length,
            encBytes: stepReasonings.reduce((a, b) => a + b.encLen, 0),
            hasSum: stepReasonings.some((x) => x.hasSum),
            isFirstAfterUser: sawUser,
            prim: lastRL?.prim ?? null,
            sec: lastRL?.sec ?? null,
          });
          stepReasonings = [];
          sawUser = false;
        }
      }
    }
  }
}

const withRL = calls.filter((c) => c.prim != null || c.sec != null);
const prims = withRL.map((c) => c.prim).filter((x) => x != null);
const secs = withRL.map((c) => c.sec).filter((x) => x != null);

const highEfforts = new Set(["high", "xhigh", "max", "ultra"]);
const highZero = calls.filter((c) => highEfforts.has(c.effort) && c.rTok === 0);
const highZeroUnder80 = highZero.filter((c) => c.prim != null && c.prim < 80 && (c.sec == null || c.sec < 80));

const exact516 = calls.filter((c) => c.rTok === 516);
const exact516Under80 = exact516.filter((c) => c.prim != null && c.prim < 80 && (c.sec == null || c.sec < 80));

const rHist = new Map();
for (const c of calls) inc(rHist, c.rTok);

const mme = new Map();
for (const c of calls) {
  const k = `${c.month}|${c.model}|${c.effort}`;
  if (!mme.has(k)) mme.set(k, []);
  mme.get(k).push(c);
}
const breakdownRows = [];
for (const [k, rows] of [...mme.entries()].sort()) {
  const [month, model, effort] = k.split("|");
  const rs = rows.map((x) => x.rTok);
  const z = rs.filter((x) => x === 0).length;
  const firsts = rows.filter((x) => x.isFirstAfterUser);
  const zFirst = firsts.filter((x) => x.rTok === 0).length;
  const eq516 = rs.filter((x) => x === 516).length;
  breakdownRows.push({
    month,
    model,
    effort,
    n: rows.length,
    zero_count: z,
    zero_pct: Number(((100 * z) / rows.length).toFixed(2)),
    first_step_n: firsts.length,
    first_step_zero_pct: firsts.length ? Number(((100 * zFirst) / firsts.length).toFixed(2)) : null,
    median_rtok: Math.round(median(rs)),
    mean_rtok: Math.round(rs.reduce((a, b) => a + b, 0) / rs.length),
    p90_rtok: Math.round(pct(rs, 0.9)),
    max_rtok: Math.max(...rs),
    exact_516: eq516,
  });
}

const cliffBucketsSpec = [
  ["rTok == 0", (c) => c.rTok === 0],
  ["rTok 301..500", (c) => c.rTok >= 301 && c.rTok <= 500],
  ["rTok 501..515", (c) => c.rTok >= 501 && c.rTok <= 515],
  ["rTok == 516", (c) => c.rTok === 516],
  ["rTok 517..700", (c) => c.rTok >= 517 && c.rTok <= 700],
  ["rTok == 1034", (c) => c.rTok === 1034],
  ["rTok == 1552", (c) => c.rTok === 1552],
  ["rTok == 2070", (c) => c.rTok === 2070],
];
const cliffBuckets = [];
for (const [label, pred] of cliffBucketsSpec) {
  const sub = calls.filter(pred);
  if (!sub.length) continue;
  cliffBuckets.push({
    bucket: label,
    n: sub.length,
    median_blocks: Number(median(sub.map((x) => x.nRItems)).toFixed(1)),
    median_encrypted_bytes: Math.round(median(sub.map((x) => x.encBytes))),
    p90_encrypted_bytes: Math.round(pct(sub.map((x) => x.encBytes), 0.9)),
  });
}

function inspectGenericSqlite(dbPath) {
  if (!fs.existsSync(dbPath)) return null;
  try {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const pc = db.prepare("PRAGMA page_count").get().page_count;
    const ps = db.prepare("PRAGMA page_size").get().page_size;
    const fl = db.prepare("PRAGMA freelist_count").get().freelist_count;
    const av = db.prepare("PRAGMA auto_vacuum").get().auto_vacuum;
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
    let totalFks = 0;
    for (const t of tables) {
      try { totalFks += db.prepare(`PRAGMA foreign_key_list("${t}")`).all().length; } catch {}
    }
    db.close();
    const walPath = `${dbPath}-wal`;
    const walBytes = fs.existsSync(walPath) ? fs.statSync(walPath).size : 0;
    return {
      size_bytes: fs.statSync(dbPath).size,
      wal_bytes: walBytes,
      freelist_bytes: fl * ps,
      freelist_pct: pc ? Number(((100 * fl) / pc).toFixed(1)) : 0,
      auto_vacuum: av,
      total_foreign_keys: totalFks,
    };
  } catch (e) {
    return { error: e.message };
  }
}

const sqliteAudit = {
  thread_history: null,
  logs_db: null,
  state_db: null,
  extra_sqlite_dbs: {},
  dictation_history: null,
  desktop_privacy_traces: null,
};

const stateDbPath = path.join(codexDir, "state_5.sqlite");
const stateThreadIds = new Set();
if (fs.existsSync(stateDbPath)) {
  try {
    const db = new DatabaseSync(stateDbPath, { readOnly: true });
    const tCnt = db.prepare("SELECT COUNT(*) AS c FROM threads").get().c;
    for (const r of db.prepare("SELECT id FROM threads").all()) stateThreadIds.add(r.id);
    let rcCnt = null;
    try { rcCnt = db.prepare("SELECT COUNT(*) AS c FROM remote_control_enrollments").get().c; } catch {}
    sqliteAudit.state_db = {
      size_bytes: fs.statSync(stateDbPath).size,
      threads_count: tCnt,
      remote_control_enrollments: rcCnt,
    };
    db.close();
  } catch (e) {
    sqliteAudit.state_db = { error: e.message };
  }
}

const thDbPath = path.join(codexDir, "thread_history_1.sqlite");
if (fs.existsSync(thDbPath)) {
  try {
    const db = new DatabaseSync(thDbPath, { readOnly: true });
    const triggers = db
      .prepare("SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger'")
      .all()
      .map((r) => ({ name: r.name, table: r.tbl_name, deletes_thread_items: /thread_items/i.test(r.sql || "") }));
    const tables = ["thread_turns", "thread_items", "thread_realtime_items", "thread_history_projection_state"];
    let totalForeignKeys = 0;
    for (const t of tables) {
      try { totalForeignKeys += db.prepare(`PRAGMA foreign_key_list("${t}")`).all().length; } catch {}
    }
    const projIds = new Set(db.prepare("SELECT thread_id FROM thread_history_projection_state").all().map((r) => r.thread_id));
    const itemThreadIds = new Set(db.prepare("SELECT DISTINCT thread_id FROM thread_items").all().map((r) => r.thread_id));
    const uuidRe = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
    const diskIds = new Set();
    for (const fp of sessionFiles) {
      const ms = path.basename(fp).match(uuidRe);
      if (ms) diskIds.add(ms[ms.length - 1].toLowerCase());
    }
    const orphansNotInState = [...itemThreadIds].filter((id) => !stateThreadIds.has(id));
    const orphansDeletedFromDisk = [...itemThreadIds].filter((id) => !diskIds.has(id.toLowerCase()));
    sqliteAudit.thread_history = {
      size_bytes: fs.statSync(thDbPath).size,
      triggers,
      has_broken_projection_cleanup_trigger: triggers.some(
        (t) => t.name === "thread_realtime_items_projection_cleanup" && !t.deletes_thread_items
      ),
      total_foreign_keys_across_4_tables: totalForeignKeys,
      projection_threads: projIds.size,
      items_threads: itemThreadIds.size,
      threads_not_in_state_5: orphansNotInState.length,
      deleted_threads_still_in_thread_items_no_disk_file: orphansDeletedFromDisk.length,
    };
    db.close();
  } catch (e) {
    sqliteAudit.thread_history = { error: e.message };
  }
}

const logsDbPath = path.join(codexDir, "logs_2.sqlite");
if (fs.existsSync(logsDbPath)) {
  try {
    const db = new DatabaseSync(logsDbPath, { readOnly: true });
    const pc = db.prepare("PRAGMA page_count").get().page_count;
    const ps = db.prepare("PRAGMA page_size").get().page_size;
    const fl = db.prepare("PRAGMA freelist_count").get().freelist_count;
    const liveRows = db.prepare("SELECT COUNT(*) AS c FROM logs").get().c;
    const shadowRows = db
      .prepare("SELECT COUNT(*) AS c FROM logs WHERE target LIKE '%shadow_selection%'")
      .get().c;
    db.close();

    const raw = fs.readFileSync(logsDbPath);
    const countBytes = (needle) => {
      const nb = Buffer.from(needle, "ascii");
      let idx = 0, c = 0;
      while ((idx = raw.indexOf(nb, idx)) !== -1) { c++; idx += nb.length; }
      return c;
    };
    const popCounts = new Map();
    const rawLatin = raw.toString("latin1");
    for (const m of rawLatin.matchAll(/"cf-ray":\s*"[0-9a-f]+-([A-Z]{3})"/g)) {
      inc(popCounts, m[1]);
    }
    const walPath = `${logsDbPath}-wal`;
    sqliteAudit.logs_db = {
      size_bytes: fs.statSync(logsDbPath).size,
      wal_bytes: fs.existsSync(walPath) ? fs.statSync(walPath).size : 0,
      live_rows: liveRows,
      freelist_bytes: fl * ps,
      freelist_pct: pc ? Number(((100 * fl) / pc).toFixed(1)) : 0,
      shadow_selection_live_rows: shadowRows,
      raw_analytics_events_hits: countBytes("analytics-events/events"),
      raw_ab_chatgpt_hits: countBytes("ab.chatgpt.com"),
      raw_safety_buffering_header_hits: countBytes("x-codex-safety-buffering-enabled"),
      raw_cf_ray_pops: Object.fromEntries([...popCounts.entries()].sort((a, b) => b[1] - a[1])),
    };
  } catch (e) {
    sqliteAudit.logs_db = { error: e.message };
  }
}

for (const [label, rel] of [
  ["queue_1.sqlite", "queue_1.sqlite"],
  ["memories_1.sqlite", "memories_1.sqlite"],
  ["sqlite/codex-dev.db", path.join("sqlite", "codex-dev.db")],
  ["sqlite/codex.db", path.join("sqlite", "codex.db")],
]) {
  const info = inspectGenericSqlite(path.join(codexDir, rel));
  if (info) sqliteAudit.extra_sqlite_dbs[label] = info;
}

const dictDir = path.join(codexDir, "dictation-history");
if (fs.existsSync(dictDir)) {
  let audioCount = 0;
  let audioBytes = 0;
  let oldestMs = Infinity;
  const walkDict = (d) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name);
      if (ent.isDirectory()) walkDict(p);
      else if (/\.(chunk|webm|wav|ogg)$/i.test(ent.name)) {
        const st = fs.statSync(p);
        audioCount++;
        audioBytes += st.size;
        if (st.mtimeMs < oldestMs) oldestMs = st.mtimeMs;
      }
    }
  };
  walkDict(dictDir);
  sqliteAudit.dictation_history = {
    unencrypted_audio_files: audioCount,
    total_audio_bytes: audioBytes,
    oldest_audio_date_utc: Number.isFinite(oldestMs) ? new Date(oldestMs).toISOString().slice(0, 10) : null,
  };
}

function collectDesktopPrivacyTraces() {
  const authPath = path.join(codexDir, "auth.json");
  const authExists = fs.existsSync(authPath);
  const authBytes = authExists ? fs.statSync(authPath).size : 0;

  let configOptOut = false;
  const cfgPath = path.join(codexDir, "config.toml");
  if (fs.existsSync(cfgPath)) {
    try {
      const cfgText = fs.readFileSync(cfgPath, "utf8");
      const secMatch = cfgText.match(/\[analytics\]([\s\S]*?)(\n\[|$)/);
      if (secMatch && /\benabled\s*=\s*false\b/.test(secMatch[1])) configOptOut = true;
    } catch {}
  }

  let userAssistApps = null;
  let userAssistBytes = 0;
  const cuCacheDir = path.join(codexDir, "cache", "computer-use");
  if (fs.existsSync(cuCacheDir)) {
    const walkUA = (d) => {
      for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, ent.name);
        if (ent.isDirectory()) walkUA(p);
        else if (ent.name.toLowerCase() === "user-assist.json") {
          try {
            const st = fs.statSync(p);
            const j = JSON.parse(fs.readFileSync(p, "utf8"));
            const val = j && typeof j.value === "object" && j.value !== null ? j.value : j;
            const n = Array.isArray(val) ? val.length : (val && typeof val === "object" ? Object.keys(val).length : 0);
            userAssistApps = (userAssistApps || 0) + n;
            userAssistBytes += st.size;
          } catch {}
        }
      }
    };
    walkUA(cuCacheDir);
  }

  const logRoots = [];
  if (process.platform === "win32") {
    const localApp = process.env.LOCALAPPDATA || "";
    const roamApp = process.env.APPDATA || "";
    logRoots.push(path.join(localApp, "Codex", "Logs"));
    logRoots.push(path.join(roamApp, "Codex", "logs"));
    const pkgDir = path.join(localApp, "Packages");
    if (fs.existsSync(pkgDir)) {
      try {
        for (const ent of fs.readdirSync(pkgDir, { withFileTypes: true })) {
          if (ent.isDirectory() && ent.name.startsWith("OpenAI.Codex")) {
            logRoots.push(path.join(pkgDir, ent.name, "LocalCache", "Local", "Codex", "Logs"));
          }
        }
      } catch {}
    }
  } else if (process.platform === "darwin") {
    logRoots.push(
      path.join(os.homedir(), "Library", "Logs", "Codex"),
      path.join(os.homedir(), "Library", "Application Support", "Codex", "logs")
    );
  } else {
    logRoots.push(
      path.join(os.homedir(), ".config", "Codex", "logs"),
      path.join(os.homedir(), ".local", "share", "Codex", "logs")
    );
  }

  let logFilesScanned = 0;
  let turnDiffCaptureHits = 0;
  let externalAgentScanHits = 0;
  let devicecheckHits = 0;
  const seenLogs = new Set();
  const walkLogs = (d) => {
    if (!fs.existsSync(d)) return;
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name);
      if (ent.isDirectory()) walkLogs(p);
      else if (ent.name.endsWith(".log") && !seenLogs.has(p)) {
        seenLogs.add(p);
        try {
          const st = fs.statSync(p);
          if (st.size > 50 * 1024 * 1024) continue;
          const txt = fs.readFileSync(p, "utf8");
          logFilesScanned++;
          const countIn = (needle) => {
            let idx = 0, c = 0;
            while ((idx = txt.indexOf(needle, idx)) !== -1) { c++; idx += needle.length; }
            return c;
          };
          turnDiffCaptureHits += countIn("Failed to complete turn diff analytics capture");
          externalAgentScanHits += countIn("[external-agent-import]");
          devicecheckHits += countIn("[devicecheck-attestation]");
        } catch {}
      }
    }
  };
  for (const r of logRoots) walkLogs(r);

  return {
    plaintext_auth_json_present: authExists,
    plaintext_auth_json_bytes: authBytes,
    config_toml_analytics_opt_out: configOptOut,
    user_assist_scraped_apps: userAssistApps,
    user_assist_bytes: userAssistBytes,
    desktop_log_files_scanned: logFilesScanned,
    live_turn_diff_analytics_capture_warnings: turnDiffCaptureHits,
    live_external_agent_import_scans: externalAgentScanHits,
    live_devicecheck_attestation_calls: devicecheckHits,
  };
}
sqliteAudit.desktop_privacy_traces = collectDesktopPrivacyTraces();

function autoDiscoverBinary() {
  if (binaryPath && fs.existsSync(binaryPath)) return binaryPath;
  const candidates = [];
  if (process.platform === "win32") {
    const localBin = path.join(process.env.LOCALAPPDATA || "", "OpenAI", "Codex", "bin");
    if (fs.existsSync(localBin)) {
      for (const ent of fs.readdirSync(localBin, { withFileTypes: true })) {
        if (ent.isDirectory()) {
          const p = path.join(localBin, ent.name, "codex.exe");
          if (fs.existsSync(p)) candidates.push(p);
        }
      }
    }
    const winApps = "C:\\Program Files\\WindowsApps";
    try {
      for (const ent of fs.readdirSync(winApps, { withFileTypes: true })) {
        if (ent.isDirectory() && ent.name.startsWith("OpenAI.Codex_")) {
          const p = path.join(winApps, ent.name, "app", "resources", "codex.exe");
          if (fs.existsSync(p)) candidates.push(p);
        }
      }
    } catch {}
  } else if (process.platform === "darwin") {
    candidates.push(
      "/Applications/Codex.app/Contents/Resources/codex",
      "/Applications/ChatGPT.app/Contents/Resources/codex",
      path.join(os.homedir(), "Applications/Codex.app/Contents/Resources/codex"),
      "/opt/homebrew/bin/codex",
      "/usr/local/bin/codex"
    );
  } else {
    candidates.push(
      path.join(os.homedir(), ".local/bin/codex"),
      "/usr/local/bin/codex",
      "/usr/bin/codex"
    );
  }
  const existing = candidates.find((p) => fs.existsSync(p));
  if (existing) return existing;
  try {
    const cmd = process.platform === "win32" ? "where.exe" : "which";
    const found = execFileSync(cmd, ["codex"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find((p) => p && fs.existsSync(p));
    if (found) return found;
  } catch {}
  return null;
}

function autoDiscoverAsar(detectedBin) {
  if (asarPath && fs.existsSync(asarPath)) return asarPath;
  const candidates = [];
  if (detectedBin) {
    candidates.push(path.join(path.dirname(detectedBin), "app.asar"));
  }
  if (process.platform === "win32") {
    try {
      const loc = execFileSync(
        "powershell",
        ["-NoProfile", "-Command", "(Get-AppxPackage -Name 'OpenAI.Codex' | Select-Object -First 1 -ExpandProperty InstallLocation)"],
        { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 5000 }
      ).trim();
      if (loc) candidates.push(path.join(loc, "app", "resources", "app.asar"));
    } catch {}
    const winApps = "C:\\Program Files\\WindowsApps";
    try {
      const dirs = fs.readdirSync(winApps, { withFileTypes: true })
        .filter((e) => e.isDirectory() && e.name.startsWith("OpenAI.Codex_"))
        .map((e) => e.name)
        .sort()
        .reverse();
      for (const name of dirs) {
        candidates.push(path.join(winApps, name, "app", "resources", "app.asar"));
      }
    } catch {}
  } else if (process.platform === "darwin") {
    candidates.push(
      "/Applications/Codex.app/Contents/Resources/app.asar",
      "/Applications/ChatGPT.app/Contents/Resources/app.asar",
      path.join(os.homedir(), "Applications/Codex.app/Contents/Resources/app.asar")
    );
  }
  return candidates.find((p) => fs.existsSync(p)) || null;
}

function scanFileSignaturesStreaming(filePath, patterns) {
  const found = Object.fromEntries(patterns.map((p) => [p, false]));
  const bufs = patterns.map((p) => [p, Buffer.from(p, "utf8")]);
  const chunkSize = 16 * 1024 * 1024;
  const overlap = 128;
  const readBuf = Buffer.allocUnsafe(chunkSize + overlap);
  const fd = fs.openSync(filePath, "r");
  try {
    let carryLen = 0;
    let remaining = patterns.length;
    while (remaining > 0) {
      const bytesRead = fs.readSync(fd, readBuf, carryLen, chunkSize, null);
      if (bytesRead === 0) break;
      const slice = readBuf.subarray(0, carryLen + bytesRead);
      for (const [name, needle] of bufs) {
        if (!found[name] && slice.indexOf(needle) !== -1) {
          found[name] = true;
          remaining--;
        }
      }
      if (bytesRead < chunkSize) break;
      carryLen = Math.min(overlap, slice.length);
      slice.copy(readBuf, 0, slice.length - carryLen, slice.length);
    }
  } finally {
    fs.closeSync(fd);
  }
  return found;
}

let binaryAudit = null;
if (!skipBinary) {
  const bin = autoDiscoverBinary();
  const asar = autoDiscoverAsar(bin);
  if (bin) {
    try {
      const buf = fs.readFileSync(bin);
      const countStr = (s) => {
        const nb = Buffer.from(s, "utf8");
        let idx = 0, c = 0;
        while ((idx = buf.indexOf(nb, idx)) !== -1) { c++; idx += nb.length; }
        return c;
      };
      let bundledModels = [];
      const marker = Buffer.from('"slug": "gpt-6-astra"');
      let p = 0;
      let startIdx = -1;
      while ((p = buf.indexOf(marker, p)) !== -1) {
        const pre = buf.subarray(Math.max(0, p - 40), p + 30).toString("utf8");
        if (pre.includes('"models":')) {
          startIdx = buf.lastIndexOf(Buffer.from("{"), p - 15);
          break;
        }
        p += marker.length;
      }
      if (startIdx !== -1) {
        let depth = 0, inStr = false, esc = false, endIdx = startIdx;
        for (let i = startIdx; i < Math.min(buf.length, startIdx + 700000); i++) {
          const ch = buf[i];
          if (inStr) {
            if (esc) esc = false;
            else if (ch === 92) esc = true;
            else if (ch === 34) inStr = false;
          } else {
            if (ch === 34) inStr = true;
            else if (ch === 123) depth++;
            else if (ch === 125) { depth--; if (depth === 0) { endIdx = i + 1; break; } }
          }
        }
        try {
          const parsed = JSON.parse(buf.subarray(startIdx, endIdx).toString("utf8"));
          bundledModels = (parsed.models || [])
            .filter((m) => m.visibility === "list")
            .map((m) => ({
              slug: m.slug,
              default_reasoning_level: m.default_reasoning_level,
              default_reasoning_summary: m.default_reasoning_summary,
              supports_reasoning_summaries: m.supports_reasoning_summaries,
              supports_ultra: (m.supported_reasoning_levels || []).some((x) => x.effort === "ultra"),
            }));
        } catch {}
      }
      binaryAudit = {
        binary_detected: true,
        binary_size_bytes: buf.length,
        has_codex_accepted_line_fingerprints: countStr("codex_accepted_line_fingerprints") > 0,
        has_disable_analytics_flag: countStr("disable_analytics") > 0,
        has_pragma_secure_delete: countStr("PRAGMA secure_delete") > 0,
        has_broken_sqlite_trigger_sql: countStr("thread_realtime_items_projection_cleanup") > 0,
        bundled_visible_models: bundledModels,
      };
    } catch (e) {
      binaryAudit = { binary_detected: true, error: e.message };
    }
  } else {
    binaryAudit = { binary_detected: false };
  }

  if (asar) {
    try {
      const sigs = scanFileSignaturesStreaming(asar, [
        "codex_turn_diff_event",
        "/wham/analytics-events/events",
        "--analytics-default-enabled",
        "CodexWindowsSystemSerialObserved",
        "readSystemSerialNumber",
        "Get-UserAssistEntries",
        "codex_desktop_secret_auth_storage",
      ]);
      const asarCheck = {
        asar_detected: true,
        asar_size_bytes: fs.statSync(asar).size,
        has_codex_turn_diff_event: sigs["codex_turn_diff_event"],
        has_wham_analytics_events: sigs["/wham/analytics-events/events"],
        has_analytics_default_enabled_flag: sigs["--analytics-default-enabled"],
        has_windows_system_serial_event: sigs["CodexWindowsSystemSerialObserved"],
        has_read_system_serial_call: sigs["readSystemSerialNumber"],
        has_user_assist_rot13_scraper: sigs["Get-UserAssistEntries"],
        has_desktop_secret_auth_gate: sigs["codex_desktop_secret_auth_storage"],
      };
      const manifestPath = path.resolve(path.dirname(asar), "..", "..", "AppxManifest.xml");
      if (process.platform === "win32" && fs.existsSync(manifestPath)) {
        try {
          const xml = fs.readFileSync(manifestPath, "utf8");
          asarCheck.windows_manifest = {
            allow_silent_office_takeover: xml.includes('AllowSilentDefaultTakeOver="true"'),
            graphics_capture_without_border: xml.includes("graphicsCaptureWithoutBorder"),
            local_system_service: xml.includes('StartAccount="localSystem"'),
            inbound_firewall_rules: (xml.match(/<desktop2:Rule\s+Direction="in"/g) || []).length,
          };
        } catch {}
      }
      binaryAudit.app_asar_check = asarCheck;
    } catch (e) {
      binaryAudit.app_asar_check = { asar_detected: true, error: e.message };
    }
  }
}

const summaryObj = {
  tool: "codex-local-audit",
  version: "1.1",
  runtime: `node-${process.version}`,
  platform: `${process.platform}-${process.arch}`,
  audit_timestamp_utc: new Date().toISOString(),
  sessions_audited: sessionFiles.length,
  decompress_errors: decompressErrors,
  total_deduped_calls: calls.length,
  plans_observed: Object.fromEntries([...planCounts.entries()].sort((a, b) => b[1] - a[1])),
  quota_summary: {
    calls_with_rate_limits: withRL.length,
    primary_5h_median_pct: prims.length ? Math.round(median(prims)) : null,
    primary_5h_p90_pct: prims.length ? Math.round(pct(prims, 0.9)) : null,
    primary_5h_at_100_pct: prims.length ? Number(((100 * prims.filter((x) => x >= 100).length) / prims.length).toFixed(2)) : null,
    secondary_7d_median_pct: secs.length ? Math.round(median(secs)) : null,
    secondary_7d_p90_pct: secs.length ? Math.round(pct(secs, 0.9)) : null,
    secondary_7d_at_100_pct: secs.length ? Number(((100 * secs.filter((x) => x >= 100).length) / secs.length).toFixed(2)) : null,
    high_ultra_zero_reasoning_total: highZero.length,
    high_ultra_zero_reasoning_under_80_both_pct: highZero.length
      ? Number(((100 * highZeroUnder80.length) / highZero.length).toFixed(1))
      : null,
    exact_516_total: exact516.length,
    exact_516_under_80_both_pct: exact516.length
      ? Number(((100 * exact516Under80.length) / exact516.length).toFixed(1))
      : null,
  },
  quantized_516_neighbors: {
    514: rHist.get(514) || 0,
    515: rHist.get(515) || 0,
    516: rHist.get(516) || 0,
    517: rHist.get(517) || 0,
    518: rHist.get(518) || 0,
    1034: rHist.get(1034) || 0,
    1552: rHist.get(1552) || 0,
    2070: rHist.get(2070) || 0,
  },
  cliff_ciphertext_verification: cliffBuckets,
  breakdown_by_month_model_effort: breakdownRows,
  summary_config_timeline: [...summaryTimeline.values()].sort((a, b) => a.min_date.localeCompare(b.min_date)),
  server_config_downgrades: configDowngrades,
  model_reroute_events_count: modelReroutes.length,
  sqlite_and_gdpr_storage: sqliteAudit,
  client_binary_check: binaryAudit,
  ...(includeIds ? { sample_zero_reasoning_ids: sampleZeroIds, sample_516_wall_ids: sample516Ids } : {}),
};

console.log("==========================================================================");
console.log("  codex-local-audit v1.1 | Read-Only Offline Telemetry & Privacy Audit    ");
console.log("==========================================================================");
console.log(`Platform: ${summaryObj.platform} | Sessions: ${sessionFiles.length} | Calls: ${calls.length}`);
console.log(`Plans:    ${JSON.stringify(summaryObj.plans_observed)} | model_reroute events: ${modelReroutes.length}`);
console.log("");

console.log("[1] QUOTA COMPLIANCE (Did usage exceed subscription limits?)");
const q = summaryObj.quota_summary;
console.log(`  5h primary  : median=${q.primary_5h_median_pct}%  p90=${q.primary_5h_p90_pct}%  hit 100%=${q.primary_5h_at_100_pct}%`);
console.log(`  7d secondary: median=${q.secondary_7d_median_pct}%  p90=${q.secondary_7d_p90_pct}%  hit 100%=${q.secondary_7d_at_100_pct}%`);
console.log(`  Zero-reasoning on high/ultra under <80% (both windows): ${highZeroUnder80.length}/${highZero.length} (${q.high_ultra_zero_reasoning_under_80_both_pct}%)`);
console.log(`  Exact 516-token cutoffs under <80% (both windows):      ${exact516Under80.length}/${exact516.length} (${q.exact_516_under_80_both_pct}%)`);
console.log("");

console.log("[2] REASONING BREAKDOWN BY (Month, Model, Effort)");
console.log("Month   Model               Effort   N      Zero%   1stStepZero%  MedR   MeanR  P90R   Eq516");
for (const r of breakdownRows) {
  const fz = r.first_step_zero_pct == null ? "-" : `${r.first_step_zero_pct.toFixed(1)}% (${r.first_step_n})`;
  console.log(
    `${r.month.padEnd(7)} ${r.model.padEnd(19)} ${r.effort.padEnd(8)} ${String(r.n).padStart(6)} ${r.zero_pct.toFixed(1).padStart(5)}%  ${fz.padEnd(13)} ${String(r.median_rtok).padStart(5)}  ${String(r.mean_rtok).padStart(5)}  ${String(r.p90_rtok).padStart(5)}  ${String(r.exact_516).padStart(5)}`
  );
}
if (configDowngrades.length) {
  console.log(`  Server-emitted configuration_update downgrades: ${configDowngrades.length}`);
}
console.log("");

console.log("[3] QUANTIZED 516-TOKEN CLIFF (518k - 2) & CIPHERTEXT VERIFICATION");
const n516 = summaryObj.quantized_516_neighbors;
console.log(`  Counts: 514=${n516[514]}, 515=${n516[515]}, [516=${n516[516]}], 517=${n516[517]}, 518=${n516[518]} | Harmonics: 1034=${n516[1034]}, 1552=${n516[1552]}, 2070=${n516[2070]}`);
console.log("  Bucket            N      MedBlocks  MedEncryptedB  P90EncryptedB");
for (const b of cliffBuckets) {
  console.log(
    `  ${b.bucket.padEnd(16)}  ${String(b.n).padStart(5)}  ${String(b.median_blocks).padStart(9)}  ${String(b.median_encrypted_bytes).padStart(13)}  ${String(b.p90_encrypted_bytes).padStart(13)}`
  );
}
console.log("");

console.log("[4] REASONING SUMMARY TIMELINE (turn_context.summary)");
for (const s of summaryObj.summary_config_timeline) {
  console.log(`  ${s.min_date} .. ${s.max_date} | cli=${s.cli_version.padEnd(20)} | summary=${s.summary.padEnd(10)} | turns=${s.turns}`);
}
console.log("");

console.log("[5] SQLITE, DICTATION & DESKTOP PRIVACY TRACES (GDPR Arts. 5, 17, 32)");
if (sqliteAudit.thread_history && !sqliteAudit.thread_history.error) {
  const th = sqliteAudit.thread_history;
  console.log(`  thread_history_1.sqlite : ${(th.size_bytes / 1e6).toFixed(1)} MB | foreign_keys=${th.total_foreign_keys_across_4_tables} | broken_projection_trigger=${th.has_broken_projection_cleanup_trigger} | deleted_no_disk_file_retained=${th.deleted_threads_still_in_thread_items_no_disk_file}`);
}
if (sqliteAudit.logs_db && !sqliteAudit.logs_db.error) {
  const lg = sqliteAudit.logs_db;
  console.log(`  logs_2.sqlite           : ${(lg.size_bytes / 1e6).toFixed(1)} MB (wal ${(lg.wal_bytes / 1e6).toFixed(2)} MB) | unzeroed_freelist=${(lg.freelist_bytes / 1e6).toFixed(1)} MB (${lg.freelist_pct}%) | analytics_hits=${lg.raw_analytics_events_hits} | cf_ray_pops=${JSON.stringify(lg.raw_cf_ray_pops)}`);
}
for (const [name, dbInfo] of Object.entries(sqliteAudit.extra_sqlite_dbs)) {
  if (dbInfo && !dbInfo.error) {
    console.log(`  ${name.padEnd(23)} : ${(dbInfo.size_bytes / 1e6).toFixed(2)} MB (wal ${(dbInfo.wal_bytes / 1e6).toFixed(2)} MB) | freelist=${dbInfo.freelist_pct}% | auto_vacuum=${dbInfo.auto_vacuum} | foreign_keys=${dbInfo.total_foreign_keys}`);
  }
}
if (sqliteAudit.state_db && !sqliteAudit.state_db.error) {
  console.log(`  state_5.sqlite          : threads=${sqliteAudit.state_db.threads_count} | remote_control_enrollments=${sqliteAudit.state_db.remote_control_enrollments}`);
}
if (sqliteAudit.dictation_history) {
  const dh = sqliteAudit.dictation_history;
  console.log(`  dictation-history/      : unencrypted_audio_files=${dh.unencrypted_audio_files} (${dh.total_audio_bytes} B) | oldest=${dh.oldest_audio_date_utc}`);
}
const dt = sqliteAudit.desktop_privacy_traces;
if (dt) {
  console.log(`  auth.json / config.toml : plaintext_auth_json_present=${dt.plaintext_auth_json_present} (${dt.plaintext_auth_json_bytes} B, unread) | config_analytics_opt_out=${dt.config_toml_analytics_opt_out}`);
  if (dt.user_assist_scraped_apps != null) {
    console.log(`  user-assist.json        : scraped_windows_apps=${dt.user_assist_scraped_apps} (${dt.user_assist_bytes} B)`);
  }
  console.log(`  desktop logs (${String(dt.desktop_log_files_scanned).padStart(2)} files) : turn_diff_capture_warnings=${dt.live_turn_diff_analytics_capture_warnings} | external_agent_scans=${dt.live_external_agent_import_scans} | devicecheck_calls=${dt.live_devicecheck_attestation_calls}`);
}

if (binaryAudit && binaryAudit.binary_detected && !binaryAudit.error) {
  console.log("");
  console.log("[6] INSTALLED CLIENT BINARY & APP.ASAR CHECK");
  console.log(`  codex binary : accepted_line_fingerprints=${binaryAudit.has_codex_accepted_line_fingerprints} | disable_analytics=${binaryAudit.has_disable_analytics_flag} | pragma_secure_delete=${binaryAudit.has_pragma_secure_delete} | broken_sqlite_trigger=${binaryAudit.has_broken_sqlite_trigger_sql}`);
  for (const m of binaryAudit.bundled_visible_models) {
    console.log(`  bundled model ${m.slug.padEnd(16)} def_effort=${String(m.default_reasoning_level).padEnd(7)} def_summary=${String(m.default_reasoning_summary).padEnd(6)} supports_summary=${m.supports_reasoning_summaries} supports_ultra=${m.supports_ultra}`);
  }
  const ac = binaryAudit.app_asar_check;
  if (ac && ac.asar_detected && !ac.error) {
    console.log(`  app.asar     : (${(ac.asar_size_bytes / 1e6).toFixed(1)} MB) codex_turn_diff_event=${ac.has_codex_turn_diff_event} | wham_analytics=${ac.has_wham_analytics_events} | force_analytics_flag=${ac.has_analytics_default_enabled_flag} | bios_serial_event=${ac.has_windows_system_serial_event} | user_assist_rot13=${ac.has_user_assist_rot13_scraper}`);
    if (ac.windows_manifest) {
      const wm = ac.windows_manifest;
      console.log(`  AppxManifest : silent_office_takeover=${wm.allow_silent_office_takeover} | borderless_capture=${wm.graphics_capture_without_border} | local_system_service=${wm.local_system_service} | inbound_firewall_rules=${wm.inbound_firewall_rules}`);
    }
  }
}

if (jsonOut) {
  fs.writeFileSync(jsonOut, JSON.stringify(summaryObj, null, 2), "utf8");
  console.log(`\nAnonymized JSON summary written to: ${jsonOut}`);
}

if (mdOut) {
  const md = [];
  md.push("# Codex Local Audit Report (Anonymized)");
  md.push("");
  md.push(`- **Platform:** \`${summaryObj.platform}\` | **Audit UTC:** \`${summaryObj.audit_timestamp_utc}\``);
  md.push(`- **Sessions Audited:** \`${sessionFiles.length}\` | **Deduplicated Calls:** \`${calls.length}\` | **Plans:** \`${JSON.stringify(summaryObj.plans_observed)}\``);
  md.push(`- **Quota Median (5h / 7d):** \`${q.primary_5h_median_pct}% / ${q.secondary_7d_median_pct}%\` (hit 100%: \`${q.primary_5h_at_100_pct}% / ${q.secondary_7d_at_100_pct}%\`)`);
  md.push(`- **Zero-Reasoning on High/Ultra Under <80% (Both Windows):** \`${highZeroUnder80.length}/${highZero.length} (${q.high_ultra_zero_reasoning_under_80_both_pct}%)\``);
  md.push(`- **516 Cliff Neighbors:** \`514=${n516[514]}, 515=${n516[515]}, 516=${n516[516]}, 517=${n516[517]}, 518=${n516[518]}\` | **Harmonics:** \`1034=${n516[1034]}, 1552=${n516[1552]}, 2070=${n516[2070]}\``);
  md.push("");
  md.push("## Reasoning Breakdown by Month / Model / Effort");
  md.push("| Month | Model | Effort | N | Zero% | 1st-Step Zero% | Med rTok | Mean rTok | P90 rTok | Exact 516 |");
  md.push("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
  for (const r of breakdownRows) {
    const fz = r.first_step_zero_pct == null ? "-" : `${r.first_step_zero_pct.toFixed(1)}% (${r.first_step_n})`;
    md.push(`| ${r.month} | \`${r.model}\` | \`${r.effort}\` | ${r.n} | ${r.zero_pct.toFixed(1)}% | ${fz} | ${r.median_rtok} | ${r.mean_rtok} | ${r.p90_rtok} | ${r.exact_516} |`);
  }
  md.push("");
  md.push("## 516-Token Cliff Ciphertext Verification");
  md.push("| Bucket | Calls (N) | Median Blocks | Median Ciphertext (B) | P90 Ciphertext (B) |");
  md.push("| :--- | ---: | ---: | ---: | ---: |");
  for (const b of cliffBuckets) {
    md.push(`| \`${b.bucket}\` | ${b.n} | ${b.median_blocks} | ${b.median_encrypted_bytes} | ${b.p90_encrypted_bytes} |`);
  }
  md.push("");
  md.push("## SQLite, Dictation, Desktop Traces & Binary Hygiene");
  if (sqliteAudit.thread_history && !sqliteAudit.thread_history.error) {
    const th = sqliteAudit.thread_history;
    md.push(`- \`thread_history_1.sqlite\`: \`${(th.size_bytes / 1e6).toFixed(1)} MB\`, foreign keys: \`${th.total_foreign_keys_across_4_tables}\`, broken trigger \`thread_realtime_items_projection_cleanup\`: \`${th.has_broken_projection_cleanup_trigger}\`, deleted threads retained without disk file: \`${th.deleted_threads_still_in_thread_items_no_disk_file}\``);
  }
  if (sqliteAudit.logs_db && !sqliteAudit.logs_db.error) {
    const lg = sqliteAudit.logs_db;
    md.push(`- \`logs_2.sqlite\`: \`${(lg.size_bytes / 1e6).toFixed(1)} MB\` (WAL \`${(lg.wal_bytes / 1e6).toFixed(2)} MB\`), unzeroed freelist: \`${(lg.freelist_bytes / 1e6).toFixed(1)} MB (${lg.freelist_pct}%)\`, \`analytics-events\` hits: \`${lg.raw_analytics_events_hits}\`, \`cf-ray\` PoPs: \`${JSON.stringify(lg.raw_cf_ray_pops)}\``);
  }
  for (const [name, dbInfo] of Object.entries(sqliteAudit.extra_sqlite_dbs)) {
    if (dbInfo && !dbInfo.error) {
      md.push(`- \`${name}\`: \`${(dbInfo.size_bytes / 1e6).toFixed(2)} MB\` (WAL \`${(dbInfo.wal_bytes / 1e6).toFixed(2)} MB\`), freelist: \`${dbInfo.freelist_pct}%\`, \`auto_vacuum=${dbInfo.auto_vacuum}\`, foreign keys: \`${dbInfo.total_foreign_keys}\``);
    }
  }
  if (sqliteAudit.dictation_history) {
    const dh = sqliteAudit.dictation_history;
    md.push(`- \`dictation-history/\`: \`${dh.unencrypted_audio_files}\` unencrypted audio files (\`${dh.total_audio_bytes} B\`), oldest: \`${dh.oldest_audio_date_utc}\``);
  }
  if (dt) {
    md.push(`- Desktop traces: \`plaintext_auth_json_present=${dt.plaintext_auth_json_present}\`, \`config_analytics_opt_out=${dt.config_toml_analytics_opt_out}\`, \`user_assist_scraped_apps=${dt.user_assist_scraped_apps}\`, \`desktop_log_files_scanned=${dt.desktop_log_files_scanned}\`, \`turn_diff_capture_warnings=${dt.live_turn_diff_analytics_capture_warnings}\`, \`external_agent_scans=${dt.live_external_agent_import_scans}\`, \`devicecheck_calls=${dt.live_devicecheck_attestation_calls}\``);
    if (dt.desktop_log_files_scanned === 0) {
      md.push("- No desktop logs were read. Turn diff warnings, external agent scans and device checks could not be measured.");
    } else {
      md.push("- Turn diff warnings count failure messages. They cannot show which changes reached the server or were deleted.");
    }
  }
  if (binaryAudit && binaryAudit.binary_detected && !binaryAudit.error) {
    md.push(`- Installed \`codex\` binary: \`codex_accepted_line_fingerprints=${binaryAudit.has_codex_accepted_line_fingerprints}\`, \`disable_analytics=${binaryAudit.has_disable_analytics_flag}\`, \`pragma_secure_delete=${binaryAudit.has_pragma_secure_delete}\`, \`broken_sqlite_trigger_sql=${binaryAudit.has_broken_sqlite_trigger_sql}\``);
    const ac = binaryAudit.app_asar_check;
    if (ac && ac.asar_detected && !ac.error) {
      md.push(`- Installed \`app.asar\`: \`codex_turn_diff_event=${ac.has_codex_turn_diff_event}\`, \`wham_analytics=${ac.has_wham_analytics_events}\`, \`--analytics-default-enabled=${ac.has_analytics_default_enabled_flag}\`, \`CodexWindowsSystemSerialObserved=${ac.has_windows_system_serial_event}\`, \`Get-UserAssistEntries=${ac.has_user_assist_rot13_scraper}\``);
    }
  }
  if (includeIds && (sampleZeroIds.length || sample516Ids.length)) {
    md.push("");
    md.push("## Sample Verifiable Server Response IDs (`--include-ids`)");
    for (const s of sampleZeroIds) {
      md.push(`- Zero-reasoning: \`${s.response_id}\` (${s.timestamp_utc}, \`${s.model}::${s.effort}\`, out=${s.output_tokens}, quota=${s.primary_5h_pct}%/${s.secondary_7d_pct}%)`);
    }
    for (const s of sample516Ids) {
      md.push(`- 516 cutoff: \`${s.response_id}\` (${s.timestamp_utc}, \`${s.model}::${s.effort}\`, out=${s.output_tokens}, enc=${s.encrypted_bytes} B, quota=${s.primary_5h_pct}%/${s.secondary_7d_pct}%)`);
    }
  }
  fs.writeFileSync(mdOut, md.join("\n") + "\n", "utf8");
  console.log(`Anonymized Markdown report written to: ${mdOut}`);
}
