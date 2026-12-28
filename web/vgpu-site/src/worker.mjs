// Cloudflare Worker + SQLite Durable Object backend for https://vgpu.nodus-compute.ai
// Pure zero-dependency ES Module (.mjs). Never stores raw client IP addresses.

import { INSTALL_SH } from "./install_script.mjs";
import { renderLandingHTML } from "./ui_landing.mjs";
import { renderFleetHTML, renderTelemetryDocsHTML } from "./ui_fleet.mjs";
import {
  renderGuidesIndexHTML,
  renderGuideDetailHTML,
  renderGuideNotFoundHTML,
  renderRobotsTxt,
  renderSitemapXml,
  renderLlmsTxt,
  renderLlmsFullTxt,
} from "./ui_guides.mjs";

const TELEMETRY_SCHEMA = "open_vgpu.telemetry.v1";
const FLEET_NODE_SCHEMA = "open_vgpu.fleet.node.v1";

const MAX_TELEMETRY_BYTES = 32 * 1024;
const MAX_FLEET_SYNC_BYTES = 256 * 1024;
const MAX_REGISTER_BYTES = 16 * 1024;
const MAX_NODES_PER_FLEET = 256;
const NODE_ONLINE_WINDOW_SEC = 180;

const ALLOWED_SURFACES = new Set(["cli", "k8s_plugin", "daemon", "ui", "fleet_link"]);
const ALLOWED_TIERS = new Set(["oss", "fabric_shared", "fabric_enterprise"]);
const INSTALL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/;

const BOT_OR_CI_UA_RE =
  /bot|spider|crawler|slurp|bingpreview|facebookexternalhit|uptimerobot|pingdom|statuscake|datadog|prometheus|kube-probe|healthcheck|github-actions|gitlab-ci|circleci|buildkite|jenkins|travis/i;

const HTML_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self' https://vgpu.nodus-compute.ai https://cloudflareinsights.com",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Max-Age": "86400",
};

const BASE_SECURITY_HEADERS = {
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
};

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...BASE_SECURITY_HEADERS,
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function htmlResponse(html, status = 200, extraHeaders = {}) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": HTML_CSP,
      ...BASE_SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function randomHex(byteLength) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function sha256Hex(input) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(String(input)));
  const bytes = new Uint8Array(digest);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function constantTimeBearerMatch(authHeader, expectedSecret) {
  if (typeof expectedSecret !== "string" || expectedSecret.length === 0) {
    return false;
  }
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) {
    return false;
  }
  const candidate = authHeader.slice(7).trim();
  if (candidate.length === 0) {
    return false;
  }
  const candBytes = encoder.encode(candidate);
  const expBytes = encoder.encode(expectedSecret);
  const [candHashBuf, expHashBuf] = await Promise.all([
    crypto.subtle.digest("SHA-256", candBytes),
    crypto.subtle.digest("SHA-256", expBytes),
  ]);
  const candHash = new Uint8Array(candHashBuf);
  const expHash = new Uint8Array(expHashBuf);
  let diff = candBytes.byteLength ^ expBytes.byteLength;
  for (let i = 0; i < 32; i++) {
    diff |= candHash[i] ^ expHash[i];
  }
  return diff === 0;
}

function extractBearerToken(request) {
  const hdr = request.headers.get("authorization") || "";
  if (!hdr.startsWith("Bearer ")) return null;
  const tok = hdr.slice(7).trim();
  return tok.length > 0 ? tok : null;
}

async function readBoundedBodyText(request, maxBytes) {
  const clHeader = request.headers.get("content-length");
  if (clHeader !== null) {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} bytes` };
    }
  }
  if (!request.body) {
    return { ok: true, text: "" };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          try {
            await reader.cancel();
          } catch {
            // ignore cancel error
          }
          return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} bytes` };
        }
        chunks.push(value);
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: decoder.decode(merged) };
}

async function readBoundedJson(request, maxBytes, allowEmpty = false) {
  const raw = await readBoundedBodyText(request, maxBytes);
  if (!raw.ok) return raw;
  const trimmed = raw.text.trim();
  if (trimmed.length === 0) {
    if (allowEmpty) return { ok: true, data: {} };
    return { ok: false, status: 400, error: "Empty JSON request body" };
  }
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, status: 400, error: "Malformed JSON body" };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "JSON payload must be an object" };
  }
  return { ok: true, data: parsed };
}

function clampInt(val, min, max) {
  return Math.max(min, Math.min(max, Math.trunc(val)));
}

function clampNum(val, min, max) {
  return Math.max(min, Math.min(max, Number(val)));
}

function cleanString(val, maxLen, fallback = "") {
  if (val === undefined || val === null) return fallback;
  return String(val).trim().slice(0, maxLen);
}

function utcDayString(epochSec) {
  return new Date(epochSec * 1000).toISOString().slice(0, 10);
}

function estimateGpuHourlyRateUsd(modelName) {
  const upper = String(modelName || "").toUpperCase();
  if (upper.includes("B200") || upper.includes("B300")) return 4.5;
  if (upper.includes("H200")) return 2.8;
  if (upper.includes("H100")) return 2.1;
  if (upper.includes("A100")) return 1.35;
  if (upper.includes("L40S") || upper.includes("A6000") || upper.includes("PRO 6000")) return 0.95;
  if (upper.includes("4090") || upper.includes("3090")) return 0.55;
  return 1.2;
}

function isAutomatedOrCiInstallerRequest(request, url) {
  const ciParam = (url.searchParams.get("ci") || "").toLowerCase();
  if (ciParam === "1" || ciParam === "true" || ciParam === "yes") {
    return true;
  }
  const xCi = (request.headers.get("x-ci") || request.headers.get("ci") || "").toLowerCase();
  if (xCi === "1" || xCi === "true" || xCi === "yes") {
    return true;
  }
  if (request.headers.get("x-github-actions")) {
    return true;
  }
  const ua = request.headers.get("user-agent") || "";
  if (BOT_OR_CI_UA_RE.test(ua)) {
    return true;
  }
  return false;
}

function validateTelemetryPayload(body) {
  if (body.schema !== undefined && body.schema !== TELEMETRY_SCHEMA) {
    return { ok: false, error: `Unsupported telemetry schema; expected ${TELEMETRY_SCHEMA}` };
  }
  if (typeof body.install_id !== "string" || !INSTALL_ID_RE.test(body.install_id.trim())) {
    return { ok: false, error: "install_id must be an 8..128 character alphanumeric/hex identifier" };
  }
  const install_id = body.install_id.trim();

  if (body.version !== undefined && typeof body.version !== "string") {
    return { ok: false, error: "version must be a string" };
  }
  const version = cleanString(body.version, 32, "unknown") || "unknown";

  let surface = "cli";
  if (body.surface !== undefined) {
    if (typeof body.surface !== "string" || !ALLOWED_SURFACES.has(body.surface)) {
      return { ok: false, error: "surface must be one of cli, k8s_plugin, daemon, ui, fleet_link" };
    }
    surface = body.surface;
  }

  if (body.command !== undefined && typeof body.command !== "string") {
    return { ok: false, error: "command must be a string" };
  }
  const command = cleanString(body.command, 64, "");

  if (body.os !== undefined && typeof body.os !== "string") {
    return { ok: false, error: "os must be a string" };
  }
  const os = (cleanString(body.os, 32, "unknown") || "unknown").toLowerCase();

  if (body.arch !== undefined && typeof body.arch !== "string") {
    return { ok: false, error: "arch must be a string" };
  }
  const arch = (cleanString(body.arch, 32, "unknown") || "unknown").toLowerCase();

  let gpu_count = 0;
  if (body.gpu_count !== undefined && body.gpu_count !== null) {
    if (typeof body.gpu_count !== "number" || !Number.isFinite(body.gpu_count)) {
      return { ok: false, error: "gpu_count must be a finite number" };
    }
    gpu_count = clampInt(body.gpu_count, 0, 4096);
  }

  let total_vram_mib = 0;
  if (body.total_vram_mib !== undefined && body.total_vram_mib !== null) {
    if (typeof body.total_vram_mib !== "number" || !Number.isFinite(body.total_vram_mib)) {
      return { ok: false, error: "total_vram_mib must be a finite number" };
    }
    total_vram_mib = clampInt(body.total_vram_mib, 0, 1073741824);
  }

  let active_slices = 0;
  if (body.active_slices !== undefined && body.active_slices !== null) {
    if (typeof body.active_slices !== "number" || !Number.isFinite(body.active_slices)) {
      return { ok: false, error: "active_slices must be a finite number" };
    }
    active_slices = clampInt(body.active_slices, 0, 65536);
  }

  let gpu_models = [];
  if (body.gpu_models !== undefined && body.gpu_models !== null) {
    if (!Array.isArray(body.gpu_models)) {
      return { ok: false, error: "gpu_models must be an array of strings" };
    }
    for (let i = 0; i < Math.min(16, body.gpu_models.length); i++) {
      const item = body.gpu_models[i];
      if (typeof item !== "string") {
        return { ok: false, error: "gpu_models entries must be strings" };
      }
      const cleaned = item.trim().slice(0, 96);
      if (cleaned.length > 0) gpu_models.push(cleaned);
    }
  }

  let tier = "oss";
  if (body.tier !== undefined) {
    if (typeof body.tier !== "string" || !ALLOWED_TIERS.has(body.tier)) {
      return { ok: false, error: "tier must be oss, fabric_shared, or fabric_enterprise" };
    }
    tier = body.tier;
  }

  let is_ci = 0;
  if (body.ci !== undefined) {
    if (typeof body.ci !== "boolean") {
      return { ok: false, error: "ci must be a boolean" };
    }
    is_ci = body.ci ? 1 : 0;
  }

  return {
    ok: true,
    record: {
      install_id,
      version,
      surface,
      command,
      os,
      arch,
      gpu_count,
      gpu_models,
      total_vram_mib,
      active_slices,
      tier,
      is_ci,
    },
  };
}

function parseObservedEpochSec(rawObservedAt, nowSec) {
  if (rawObservedAt === undefined || rawObservedAt === null) {
    return nowSec;
  }
  if (typeof rawObservedAt === "number" && Number.isFinite(rawObservedAt) && rawObservedAt > 0) {
    const sec = rawObservedAt > 1e11 ? Math.floor(rawObservedAt / 1000) : Math.floor(rawObservedAt);
    return Math.min(sec, nowSec + 60);
  }
  if (typeof rawObservedAt === "string" && rawObservedAt.trim().length > 0) {
    const asNum = Number(rawObservedAt);
    if (Number.isFinite(asNum) && asNum > 0) {
      const sec = asNum > 1e11 ? Math.floor(asNum / 1000) : Math.floor(asNum);
      return Math.min(sec, nowSec + 60);
    }
    const parsedMs = Date.parse(rawObservedAt);
    if (Number.isFinite(parsedMs) && parsedMs > 0) {
      return Math.min(Math.floor(parsedMs / 1000), nowSec + 60);
    }
  }
  return null;
}

function validateFleetSyncPayload(body, nowSec) {
  if (body.schema !== undefined && body.schema !== FLEET_NODE_SCHEMA) {
    return { ok: false, error: `Unsupported fleet sync schema; expected ${FLEET_NODE_SCHEMA}` };
  }
  if (typeof body.node_id !== "string" || body.node_id.trim().length === 0 || body.node_id.trim().length > 128) {
    return { ok: false, error: "node_id must be a non-empty string up to 128 chars" };
  }
  const node_id = body.node_id.trim();

  if (body.hostname !== undefined && typeof body.hostname !== "string") {
    return { ok: false, error: "hostname must be a string" };
  }
  const hostname = cleanString(body.hostname, 256, node_id) || node_id;

  const surface = ALLOWED_SURFACES.has(body.surface) ? body.surface : cleanString(body.surface, 32, "daemon") || "daemon";
  const version = cleanString(body.version, 32, "0.3.3") || "0.3.3";
  const tier = ALLOWED_TIERS.has(body.tier) ? body.tier : cleanString(body.tier, 32, "oss") || "oss";

  const observedSec = parseObservedEpochSec(body.observed_at, nowSec);
  if (observedSec === null) {
    return { ok: false, error: "observed_at must be a valid epoch timestamp or ISO-8601 date" };
  }

  let denials = 0;
  if (body.denials !== undefined && body.denials !== null) {
    if (typeof body.denials !== "number" || !Number.isFinite(body.denials)) {
      return { ok: false, error: "denials must be a finite number" };
    }
    denials = clampInt(body.denials, 0, 1000000000);
  }

  if (!Array.isArray(body.gpus) || body.gpus.length > 64) {
    return { ok: false, error: "gpus must be an array of up to 64 GPU descriptors" };
  }

  const gpus = [];
  for (let i = 0; i < body.gpus.length; i++) {
    const g = body.gpus[i];
    if (g === null || typeof g !== "object" || Array.isArray(g)) {
      return { ok: false, error: `gpus[${i}] must be an object` };
    }
    const index =
      typeof g.index === "number" && Number.isFinite(g.index) ? clampInt(g.index, 0, 63) : i;
    const uuid = cleanString(g.uuid, 96, `GPU-${index}`) || `GPU-${index}`;
    const name = cleanString(g.name, 128, "NVIDIA GPU") || "NVIDIA GPU";
    const rawTotal = g.total_mb ?? g.memory_total_mb;
    const total_mb =
      typeof rawTotal === "number" && Number.isFinite(rawTotal)
        ? clampInt(rawTotal, 0, 16777216)
        : 0;
    const rawAlloc = g.allocatable_mb ?? total_mb;
    const allocatable_mb =
      typeof rawAlloc === "number" && Number.isFinite(rawAlloc) && rawAlloc > 0
        ? clampInt(rawAlloc, 0, 16777216)
        : total_mb;

    if (g.slices !== undefined && !Array.isArray(g.slices)) {
      return { ok: false, error: `gpus[${i}].slices must be an array` };
    }
    const rawSlices = Array.isArray(g.slices) ? g.slices.slice(0, 256) : [];
    const slices = [];
    let sliceReservedSum = 0;

    for (let s = 0; s < rawSlices.length; s++) {
      const sl = rawSlices[s];
      if (sl === null || typeof sl !== "object" || Array.isArray(sl)) {
        return { ok: false, error: `gpus[${i}].slices[${s}] must be an object` };
      }
      const slice_id = cleanString(sl.slice_id ?? sl.id, 128, `slc_${index}_${s}`) || `slc_${index}_${s}`;
      const slName = cleanString(sl.name, 160, slice_id) || slice_id;
      const owner = cleanString(sl.owner ?? sl.pod, 160, "local") || "local";
      const rawMem = sl.mem_limit_mb ?? sl.reserved_mb ?? sl.memory_mb ?? 0;
      const reserved_mb =
        typeof rawMem === "number" && Number.isFinite(rawMem) ? clampInt(rawMem, 0, 16777216) : 0;
      const rawUsed = sl.mem_used_mb ?? sl.used_mb;
      const used_mb =
        typeof rawUsed === "number" && Number.isFinite(rawUsed)
          ? clampInt(rawUsed, 0, 16777216)
          : reserved_mb;
      const rawComp = sl.compute_pct ?? sl.compute_reserved_pct ?? 0;
      const compute_pct =
        typeof rawComp === "number" && Number.isFinite(rawComp) ? clampNum(rawComp, 0, 100) : 0;
      const policy = cleanString(sl.policy, 64, "hard_cap") || "hard_cap";
      const state = cleanString(sl.state ?? sl.status, 32, "running") || "running";

      sliceReservedSum += reserved_mb;
      slices.push({
        id: slice_id,
        slice_id,
        name: slName,
        owner,
        mem_limit_mb: reserved_mb,
        reserved_mb,
        memory_mb: reserved_mb,
        mem_used_mb: used_mb,
        used_mb,
        compute_pct,
        policy,
        state,
      });
    }

    const reserved_mb =
      typeof g.reserved_mb === "number" && Number.isFinite(g.reserved_mb)
        ? clampInt(g.reserved_mb, 0, 16777216)
        : sliceReservedSum;
    const rawGpuUsed = g.used_mb ?? g.memory_used_mb;
    const used_mb =
      typeof rawGpuUsed === "number" && Number.isFinite(rawGpuUsed)
        ? clampInt(rawGpuUsed, 0, 16777216)
        : sliceReservedSum;
    const free_mb =
      typeof g.free_mb === "number" && Number.isFinite(g.free_mb)
        ? clampInt(g.free_mb, 0, 16777216)
        : Math.max(0, allocatable_mb - reserved_mb);
    const compute_reserved_pct =
      typeof g.compute_reserved_pct === "number" && Number.isFinite(g.compute_reserved_pct)
        ? clampNum(g.compute_reserved_pct, 0, 100)
        : 0;
    const rawUtil = g.utilization_pct ?? g.utilization_gpu_pct;
    const utilization_pct =
      typeof rawUtil === "number" && Number.isFinite(rawUtil)
        ? clampNum(rawUtil, 0, 100)
        : 0;
    const temperature_c =
      typeof g.temperature_c === "number" && Number.isFinite(g.temperature_c)
        ? clampNum(g.temperature_c, 0, 150)
        : 0;
    const rawPower = g.power_w ?? g.power_draw_w;
    const power_w =
      typeof rawPower === "number" && Number.isFinite(rawPower)
        ? clampNum(rawPower, 0, 5000)
        : 0;
    const numa_node =
      typeof g.numa_node === "number" && Number.isFinite(g.numa_node)
        ? clampInt(g.numa_node, -1, 64)
        : 0;
    const healthy = g.healthy !== undefined ? Boolean(g.healthy) : true;

    gpus.push({
      index,
      uuid,
      name,
      total_mb,
      allocatable_mb,
      reserved_mb,
      used_mb,
      free_mb,
      compute_reserved_pct,
      utilization_pct,
      temperature_c,
      power_w,
      numa_node,
      healthy,
      slices,
    });
  }

  return {
    ok: true,
    node: {
      node_id,
      hostname,
      surface,
      version,
      tier,
      updated_at: observedSec,
      denials,
      gpus,
    },
  };
}

export class OpenVGPUHub {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env || {};
    this._schemaReady = false;
  }

  ensureSchema() {
    if (this._schemaReady) return;
    const sql = this.ctx.storage.sql;

    sql.exec(`
      CREATE TABLE IF NOT EXISTS installs (
        install_id TEXT PRIMARY KEY,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        ping_count INTEGER NOT NULL DEFAULT 1,
        version TEXT NOT NULL,
        surface TEXT NOT NULL,
        last_command TEXT NOT NULL,
        os TEXT NOT NULL,
        arch TEXT NOT NULL,
        gpu_count INTEGER NOT NULL,
        gpu_models_json TEXT NOT NULL,
        total_vram_mib INTEGER NOT NULL,
        active_slices INTEGER NOT NULL,
        tier TEXT NOT NULL,
        is_ci INTEGER NOT NULL,
        country TEXT NOT NULL,
        asn_org TEXT NOT NULL
      )
    `);

    sql.exec(`
      CREATE INDEX IF NOT EXISTS idx_installs_ci_last_seen
      ON installs (is_ci, last_seen DESC)
    `);

    sql.exec(`
      CREATE TABLE IF NOT EXISTS daily_rollups (
        day TEXT NOT NULL,
        is_ci INTEGER NOT NULL,
        pings INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, is_ci)
      )
    `);

    sql.exec(`
      CREATE TABLE IF NOT EXISTS daily_active_installs (
        day TEXT NOT NULL,
        install_id TEXT NOT NULL,
        is_ci INTEGER NOT NULL,
        gpu_count INTEGER NOT NULL,
        active_slices INTEGER NOT NULL,
        PRIMARY KEY (day, install_id)
      )
    `);

    sql.exec(`
      CREATE TABLE IF NOT EXISTS installer_downloads_daily (
        day TEXT PRIMARY KEY,
        downloads INTEGER NOT NULL DEFAULT 0
      )
    `);

    sql.exec(`
      CREATE TABLE IF NOT EXISTS fleets (
        fleet_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        write_token_sha256 TEXT NOT NULL UNIQUE,
        view_key_sha256 TEXT NOT NULL UNIQUE,
        view_key TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )
    `);

    sql.exec(`
      CREATE TABLE IF NOT EXISTS fleet_nodes (
        fleet_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        hostname TEXT NOT NULL,
        surface TEXT NOT NULL,
        version TEXT NOT NULL,
        tier TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        denials INTEGER NOT NULL DEFAULT 0,
        gpus_json TEXT NOT NULL,
        PRIMARY KEY (fleet_id, node_id)
      )
    `);

    sql.exec(`
      CREATE INDEX IF NOT EXISTS idx_fleet_nodes_updated
      ON fleet_nodes (fleet_id, updated_at DESC)
    `);

    this._schemaReady = true;
  }

  aggregateTopGpuModels(rows, limit = 12) {
    const modelCounts = new Map();
    for (const row of rows) {
      let models = [];
      try {
        models = JSON.parse(row.gpu_models_json || "[]");
      } catch {
        models = [];
      }
      if (!Array.isArray(models) || models.length === 0) continue;
      const weight = models.length === 1 ? Math.max(1, Number(row.gpu_count || 1)) : 1;
      for (const m of models) {
        if (typeof m === "string" && m.length > 0) {
          modelCounts.set(m, (modelCounts.get(m) || 0) + weight);
        }
      }
    }
    return Array.from(modelCounts.entries())
      .map(([model, count]) => ({ model, count }))
      .sort((a, b) => b.count - a.count || a.model.localeCompare(b.model))
      .slice(0, limit);
  }

  queryPublicStats(nowSec) {
    this.ensureSchema();
    const sql = this.ctx.storage.sql;
    const cutoff7d = nowSec - 7 * 86400;
    const cutoff30d = nowSec - 30 * 86400;

    const totalRow = sql
      .exec("SELECT COUNT(*) AS cnt FROM installs WHERE is_ci = 0")
      .toArray()[0];
    const w7Row = sql
      .exec(
        `SELECT
           COUNT(*) AS active_7d,
           COALESCE(SUM(gpu_count), 0) AS gpus_7d,
           COALESCE(SUM(active_slices), 0) AS slices_7d
         FROM installs
         WHERE is_ci = 0 AND last_seen >= ?`,
        cutoff7d
      )
      .toArray()[0];
    const w30Row = sql
      .exec("SELECT COUNT(*) AS active_30d FROM installs WHERE is_ci = 0 AND last_seen >= ?", cutoff30d)
      .toArray()[0];

    const dlRow = sql
      .exec("SELECT COALESCE(SUM(downloads), 0) AS total FROM installer_downloads_daily")
      .toArray()[0];
    const fleetsRow = sql.exec("SELECT COUNT(*) AS cnt FROM fleets").toArray()[0];

    const surfaceRows = sql
      .exec("SELECT surface, COUNT(*) AS cnt FROM installs WHERE is_ci = 0 GROUP BY surface")
      .toArray();
    const surfaces = { cli: 0, k8s_plugin: 0, daemon: 0, ui: 0, fleet_link: 0 };
    for (const r of surfaceRows) {
      if (r.surface && Object.prototype.hasOwnProperty.call(surfaces, r.surface)) {
        surfaces[r.surface] = Number(r.cnt || 0);
      }
    }

    const modelRows = sql
      .exec("SELECT gpu_count, gpu_models_json FROM installs WHERE is_ci = 0")
      .toArray();
    const top_gpu_models = this.aggregateTopGpuModels(modelRows, 10);

    return {
      ok: true,
      human_installs_total: Number(totalRow?.cnt || 0),
      active_installs_7d: Number(w7Row?.active_7d || 0),
      active_installs_30d: Number(w30Row?.active_30d || 0),
      physical_gpus_7d: Number(w7Row?.gpus_7d || 0),
      active_slices_7d: Number(w7Row?.slices_7d || 0),
      install_sh_downloads: Number(dlRow?.total || 0),
      fleets_registered: Number(fleetsRow?.cnt || 0),
      top_gpu_models,
      surfaces,
    };
  }

  queryAdminStats(nowSec) {
    this.ensureSchema();
    const sql = this.ctx.storage.sql;
    const cutoff1d = nowSec - 86400;
    const cutoff7d = nowSec - 7 * 86400;
    const cutoff30d = nowSec - 30 * 86400;

    const dauRow = sql
      .exec("SELECT COUNT(*) AS cnt FROM installs WHERE is_ci = 0 AND last_seen >= ?", cutoff1d)
      .toArray()[0];
    const wauRow = sql
      .exec(
        `SELECT
           COUNT(*) AS cnt,
           COALESCE(SUM(gpu_count), 0) AS gpus_7d,
           COALESCE(SUM(active_slices), 0) AS slices_7d,
           COALESCE(SUM(total_vram_mib), 0) AS vram_mib_7d
         FROM installs
         WHERE is_ci = 0 AND last_seen >= ?`,
        cutoff7d
      )
      .toArray()[0];
    const mauRow = sql
      .exec("SELECT COUNT(*) AS cnt FROM installs WHERE is_ci = 0 AND last_seen >= ?", cutoff30d)
      .toArray()[0];

    const humanTotals = sql
      .exec(
        `SELECT
           COUNT(*) AS installs_total,
           COALESCE(SUM(ping_count), 0) AS pings_total,
           COALESCE(SUM(gpu_count), 0) AS gpus_total
         FROM installs
         WHERE is_ci = 0`
      )
      .toArray()[0];

    const ciTotals = sql
      .exec(
        `SELECT
           COUNT(*) AS ci_installs,
           COALESCE(SUM(ping_count), 0) AS ci_pings
         FROM installs
         WHERE is_ci = 1`
      )
      .toArray()[0];

    const dlTotalRow = sql
      .exec("SELECT COALESCE(SUM(downloads), 0) AS total FROM installer_downloads_daily")
      .toArray()[0];
    const dlByDayRows = sql
      .exec("SELECT day, downloads FROM installer_downloads_daily ORDER BY day DESC LIMIT 30")
      .toArray()
      .map((r) => ({ day: String(r.day), downloads: Number(r.downloads || 0) }));

    const fleetsRow = sql.exec("SELECT COUNT(*) AS cnt FROM fleets").toArray()[0];

    const versions = {};
    for (const r of sql
      .exec("SELECT version, COUNT(*) AS cnt FROM installs WHERE is_ci = 0 GROUP BY version ORDER BY cnt DESC")
      .toArray()) {
      versions[String(r.version)] = Number(r.cnt || 0);
    }

    const surfaces = { cli: 0, k8s_plugin: 0, daemon: 0, ui: 0, fleet_link: 0 };
    for (const r of sql
      .exec("SELECT surface, COUNT(*) AS cnt FROM installs WHERE is_ci = 0 GROUP BY surface")
      .toArray()) {
      surfaces[String(r.surface)] = Number(r.cnt || 0);
    }

    const tiers = {};
    for (const r of sql
      .exec("SELECT tier, COUNT(*) AS cnt FROM installs WHERE is_ci = 0 GROUP BY tier")
      .toArray()) {
      tiers[String(r.tier)] = Number(r.cnt || 0);
    }

    const os_arch = {};
    for (const r of sql
      .exec("SELECT os, arch, COUNT(*) AS cnt FROM installs WHERE is_ci = 0 GROUP BY os, arch ORDER BY cnt DESC")
      .toArray()) {
      os_arch[`${r.os}/${r.arch}`] = Number(r.cnt || 0);
    }

    const modelRows = sql
      .exec("SELECT gpu_count, gpu_models_json FROM installs WHERE is_ci = 0")
      .toArray();
    const top_gpu_models = this.aggregateTopGpuModels(modelRows, 16);

    const top_asn_orgs = sql
      .exec(
        `SELECT asn_org, COUNT(*) AS cnt
         FROM installs
         WHERE is_ci = 0 AND asn_org != ''
         GROUP BY asn_org
         ORDER BY cnt DESC
         LIMIT 16`
      )
      .toArray()
      .map((r) => ({ asn_org: String(r.asn_org), count: Number(r.cnt || 0) }));

    // Build 14-day daily time series
    const days14 = [];
    for (let d = 13; d >= 0; d--) {
      days14.push(utcDayString(nowSec - d * 86400));
    }
    const minDay = days14[0];

    const rollupMap = new Map();
    for (const r of sql
      .exec("SELECT day, is_ci, pings FROM daily_rollups WHERE day >= ?", minDay)
      .toArray()) {
      rollupMap.set(`${r.day}:${r.is_ci}`, Number(r.pings || 0));
    }

    const activeDayMap = new Map();
    for (const r of sql
      .exec(
        `SELECT
           day,
           COUNT(*) AS dau,
           COALESCE(SUM(gpu_count), 0) AS gpus,
           COALESCE(SUM(active_slices), 0) AS slices
         FROM daily_active_installs
         WHERE is_ci = 0 AND day >= ?
         GROUP BY day`,
        minDay
      )
      .toArray()) {
      activeDayMap.set(String(r.day), {
        dau: Number(r.dau || 0),
        gpus: Number(r.gpus || 0),
        slices: Number(r.slices || 0),
      });
    }

    const dlDayMap = new Map();
    for (const r of dlByDayRows) {
      dlDayMap.set(r.day, r.downloads);
    }

    const daily_series_14d = days14.map((day) => {
      const act = activeDayMap.get(day) || { dau: 0, gpus: 0, slices: 0 };
      return {
        day,
        human_dau: act.dau,
        human_pings: rollupMap.get(`${day}:0`) || 0,
        ci_pings: rollupMap.get(`${day}:1`) || 0,
        physical_gpus: act.gpus,
        active_slices: act.slices,
        install_sh_downloads: dlDayMap.get(day) || 0,
      };
    });

    const recent_installs = sql
      .exec(
        `SELECT
           install_id, first_seen, last_seen, ping_count, version, surface,
           last_command, os, arch, gpu_count, gpu_models_json,
           total_vram_mib, active_slices, tier, is_ci, country, asn_org
         FROM installs
         ORDER BY last_seen DESC
         LIMIT 25`
      )
      .toArray()
      .map((r) => {
        let gpu_models = [];
        try {
          gpu_models = JSON.parse(r.gpu_models_json || "[]");
        } catch {
          gpu_models = [];
        }
        return {
          install_id: String(r.install_id),
          first_seen: Number(r.first_seen),
          last_seen: Number(r.last_seen),
          ping_count: Number(r.ping_count),
          version: String(r.version),
          surface: String(r.surface),
          last_command: String(r.last_command),
          os: String(r.os),
          arch: String(r.arch),
          gpu_count: Number(r.gpu_count),
          gpu_models,
          total_vram_mib: Number(r.total_vram_mib),
          active_slices: Number(r.active_slices),
          tier: String(r.tier),
          ci: Number(r.is_ci) === 1,
          country: String(r.country || ""),
          asn_org: String(r.asn_org || ""),
        };
      });

    const totalVramGib7d =
      Math.round((Number(wauRow?.vram_mib_7d || 0) / 1024) * 100) / 100;

    return {
      ok: true,
      dau: Number(dauRow?.cnt || 0),
      wau: Number(wauRow?.cnt || 0),
      mau: Number(mauRow?.cnt || 0),
      human_installs_total: Number(humanTotals?.installs_total || 0),
      human_pings_total: Number(humanTotals?.pings_total || 0),
      ci_installs_total: Number(ciTotals?.ci_installs || 0),
      ci_pings_total: Number(ciTotals?.ci_pings || 0),
      physical_gpus_total: Number(humanTotals?.gpus_total || 0),
      physical_gpus_7d: Number(wauRow?.gpus_7d || 0),
      active_slices_7d: Number(wauRow?.slices_7d || 0),
      total_vram_gib_7d: totalVramGib7d,
      install_sh_downloads_total: Number(dlTotalRow?.total || 0),
      install_sh_downloads_by_day: dlByDayRows,
      fleets_registered: Number(fleetsRow?.cnt || 0),
      versions,
      surfaces,
      tiers,
      os_arch,
      top_gpu_models,
      top_asn_orgs,
      daily_series_14d,
      recent_installs,
    };
  }

  async handleTelemetryPing(request, nowSec) {
    const bodyRes = await readBoundedJson(request, MAX_TELEMETRY_BYTES, false);
    if (!bodyRes.ok) {
      return jsonResponse({ ok: false, error: bodyRes.error }, bodyRes.status);
    }
    const validated = validateTelemetryPayload(bodyRes.data);
    if (!validated.ok) {
      return jsonResponse({ ok: false, error: validated.error }, 400);
    }

    // Extract ONLY non-PII Cloudflare edge country & ASN organization (NEVER client IP!)
    const cf = request.cf || {};
    const country = cleanString(
      cf.country || request.headers.get("x-internal-cf-country"),
      8,
      ""
    ).toUpperCase();
    const asn_org = cleanString(
      cf.asOrganization || request.headers.get("x-internal-cf-asn-org"),
      96,
      ""
    );

    const rec = validated.record;
    const day = utcDayString(nowSec);
    const gpuModelsJson = JSON.stringify(rec.gpu_models);

    this.ensureSchema();
    const sql = this.ctx.storage.sql;

    sql.exec(
      `INSERT INTO installs (
         install_id, first_seen, last_seen, ping_count,
         version, surface, last_command, os, arch,
         gpu_count, gpu_models_json, total_vram_mib, active_slices,
         tier, is_ci, country, asn_org
       ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(install_id) DO UPDATE SET
         last_seen = excluded.last_seen,
         ping_count = installs.ping_count + 1,
         version = excluded.version,
         surface = excluded.surface,
         last_command = excluded.last_command,
         os = excluded.os,
         arch = excluded.arch,
         gpu_count = excluded.gpu_count,
         gpu_models_json = excluded.gpu_models_json,
         total_vram_mib = excluded.total_vram_mib,
         active_slices = excluded.active_slices,
         tier = excluded.tier,
         is_ci = excluded.is_ci,
         country = CASE WHEN excluded.country != '' THEN excluded.country ELSE installs.country END,
         asn_org = CASE WHEN excluded.asn_org != '' THEN excluded.asn_org ELSE installs.asn_org END`,
      rec.install_id,
      nowSec,
      nowSec,
      rec.version,
      rec.surface,
      rec.command,
      rec.os,
      rec.arch,
      rec.gpu_count,
      gpuModelsJson,
      rec.total_vram_mib,
      rec.active_slices,
      rec.tier,
      rec.is_ci,
      country,
      asn_org
    );

    sql.exec(
      `INSERT INTO daily_rollups (day, is_ci, pings)
       VALUES (?, ?, 1)
       ON CONFLICT(day, is_ci) DO UPDATE SET pings = daily_rollups.pings + 1`,
      day,
      rec.is_ci
    );

    sql.exec(
      `INSERT INTO daily_active_installs (day, install_id, is_ci, gpu_count, active_slices)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(day, install_id) DO UPDATE SET
         is_ci = excluded.is_ci,
         gpu_count = MAX(daily_active_installs.gpu_count, excluded.gpu_count),
         active_slices = MAX(daily_active_installs.active_slices, excluded.active_slices)`,
      day,
      rec.install_id,
      rec.is_ci,
      rec.gpu_count,
      rec.active_slices
    );

    return jsonResponse({ ok: true, schema: TELEMETRY_SCHEMA }, 200);
  }

  async handleFleetRegister(request, origin, nowSec) {
    const bodyRes = await readBoundedJson(request, MAX_REGISTER_BYTES, true);
    if (!bodyRes.ok) {
      return jsonResponse({ ok: false, error: bodyRes.error }, bodyRes.status);
    }
    if (bodyRes.data.name !== undefined && typeof bodyRes.data.name !== "string") {
      return jsonResponse({ ok: false, error: "name must be a string" }, 400);
    }
    const name = cleanString(bodyRes.data.name, 80, "My GPU Fleet") || "My GPU Fleet";

    const fleet_id = "flt_" + randomHex(8);
    const write_token = "ovgpu_wt_" + randomHex(24);
    const view_key = "ovgpu_vk_" + randomHex(24);

    const [write_token_sha256, view_key_sha256] = await Promise.all([
      sha256Hex(write_token),
      sha256Hex(view_key),
    ]);

    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO fleets (
         fleet_id, name, write_token_sha256, view_key_sha256, view_key, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      fleet_id,
      name,
      write_token_sha256,
      view_key_sha256,
      view_key,
      nowSec,
      nowSec
    );

    return jsonResponse(
      {
        ok: true,
        fleet_id,
        name,
        write_token,
        view_key,
        dashboard_url: `${origin}/fleet#key=${view_key}`,
      },
      201,
      { "Cache-Control": "no-store" }
    );
  }

  async lookupFleetByWriteToken(request) {
    const token = extractBearerToken(request);
    if (!token) return null;
    const tokenSha = await sha256Hex(token);
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        "SELECT fleet_id, name, view_key, updated_at FROM fleets WHERE write_token_sha256 = ?",
        tokenSha
      )
      .toArray();
    return rows[0] || null;
  }

  async lookupFleetByViewOrWriteToken(request) {
    const token = extractBearerToken(request);
    if (!token) return null;
    const tokenSha = await sha256Hex(token);
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT fleet_id, name, view_key, updated_at, write_token_sha256, view_key_sha256
         FROM fleets
         WHERE view_key_sha256 = ? OR write_token_sha256 = ?`,
        tokenSha,
        tokenSha
      )
      .toArray();
    if (!rows[0]) return null;
    return {
      fleet: rows[0],
      role: rows[0].write_token_sha256 === tokenSha ? "write" : "view",
    };
  }

  async handleFleetViewKey(request, origin) {
    const fleet = await this.lookupFleetByWriteToken(request);
    if (!fleet) {
      return jsonResponse({ ok: false, error: "Invalid or missing fleet write_token" }, 401, {
        "Cache-Control": "no-store",
      });
    }
    return jsonResponse(
      {
        ok: true,
        fleet_id: String(fleet.fleet_id),
        name: String(fleet.name),
        view_key: String(fleet.view_key),
        dashboard_url: `${origin}/fleet#key=${fleet.view_key}`,
      },
      200,
      { "Cache-Control": "no-store" }
    );
  }

  async handleFleetSync(request, origin, nowSec) {
    const fleet = await this.lookupFleetByWriteToken(request);
    if (!fleet) {
      return jsonResponse({ ok: false, error: "Invalid or missing fleet write_token" }, 401, {
        "Cache-Control": "no-store",
      });
    }

    const bodyRes = await readBoundedJson(request, MAX_FLEET_SYNC_BYTES, false);
    if (!bodyRes.ok) {
      return jsonResponse({ ok: false, error: bodyRes.error }, bodyRes.status);
    }

    const validated = validateFleetSyncPayload(bodyRes.data, nowSec);
    if (!validated.ok) {
      return jsonResponse({ ok: false, error: validated.error }, 400);
    }

    const node = validated.node;
    const sql = this.ctx.storage.sql;

    sql.exec(
      `INSERT INTO fleet_nodes (
         fleet_id, node_id, hostname, surface, version, tier, updated_at, denials, gpus_json
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(fleet_id, node_id) DO UPDATE SET
         hostname = excluded.hostname,
         surface = excluded.surface,
         version = excluded.version,
         tier = excluded.tier,
         updated_at = excluded.updated_at,
         denials = excluded.denials,
         gpus_json = excluded.gpus_json`,
      fleet.fleet_id,
      node.node_id,
      node.hostname,
      node.surface,
      node.version,
      node.tier,
      node.updated_at,
      node.denials,
      JSON.stringify(node.gpus)
    );

    // Cap max nodes per fleet at 256 (evict oldest stale if exceeded)
    const countRow = sql
      .exec("SELECT COUNT(*) AS cnt FROM fleet_nodes WHERE fleet_id = ?", fleet.fleet_id)
      .toArray()[0];
    const nodeCount = Number(countRow?.cnt || 0);
    if (nodeCount > MAX_NODES_PER_FLEET) {
      const excess = nodeCount - MAX_NODES_PER_FLEET;
      sql.exec(
        `DELETE FROM fleet_nodes
         WHERE fleet_id = ?
           AND node_id IN (
             SELECT node_id FROM fleet_nodes
             WHERE fleet_id = ?
             ORDER BY updated_at ASC, node_id ASC
             LIMIT ?
           )`,
        fleet.fleet_id,
        fleet.fleet_id,
        excess
      );
    }

    sql.exec("UPDATE fleets SET updated_at = ? WHERE fleet_id = ?", nowSec, fleet.fleet_id);

    const activeCutoff = nowSec - NODE_ONLINE_WINDOW_SEC;
    const activeRow = sql
      .exec(
        "SELECT COUNT(*) AS cnt FROM fleet_nodes WHERE fleet_id = ? AND updated_at >= ?",
        fleet.fleet_id,
        activeCutoff
      )
      .toArray()[0];

    return jsonResponse(
      {
        ok: true,
        fleet_id: String(fleet.fleet_id),
        nodes_active: Number(activeRow?.cnt || 0),
        dashboard_url: `${origin}/fleet#key=${fleet.view_key}`,
      },
      200,
      { "Cache-Control": "no-store" }
    );
  }

  async handleFleetState(request, nowSec) {
    const auth = await this.lookupFleetByViewOrWriteToken(request);
    if (!auth) {
      return jsonResponse({ ok: false, error: "Invalid or missing fleet token" }, 401, {
        "Cache-Control": "no-store",
      });
    }

    const { fleet } = auth;
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT node_id, hostname, surface, version, tier, updated_at, denials, gpus_json
         FROM fleet_nodes
         WHERE fleet_id = ?
         ORDER BY hostname ASC, node_id ASC`,
        fleet.fleet_id
      )
      .toArray();

    let nodes_online = 0;
    let physical_gpus = 0;
    let healthy_gpus = 0;
    let active_slices = 0;
    let gpus_with_slices = 0;
    let total_vram_mb = 0;
    let allocatable_vram_mb = 0;
    let reserved_vram_mb = 0;
    let used_vram_mb = 0;
    let free_vram_mb = 0;
    let stranded_vram_mb = 0;
    let contained_denials = 0;
    let hourlySavingsUsd = 0;

    const nodes = rows.map((row) => {
      const updatedAt = Number(row.updated_at || 0);
      const age_seconds = Math.max(0, nowSec - updatedAt);
      const online = age_seconds <= NODE_ONLINE_WINDOW_SEC;
      if (online) nodes_online += 1;

      const denials = Number(row.denials || 0);
      contained_denials += denials;

      let gpus = [];
      try {
        gpus = JSON.parse(row.gpus_json || "[]");
      } catch {
        gpus = [];
      }

      for (const gpu of gpus) {
        physical_gpus += 1;
        if (gpu.healthy !== false) healthy_gpus += 1;

        const sliceCount = Array.isArray(gpu.slices) ? gpu.slices.length : 0;
        active_slices += sliceCount;

        const tMb = Number(gpu.total_mb || 0);
        const aMb = Number(gpu.allocatable_mb ?? tMb);
        const rMb = Number(gpu.reserved_mb || 0);
        const uMb = Number(gpu.used_mb || 0);
        const fMb = Number(gpu.free_mb ?? Math.max(0, aMb - rMb));

        total_vram_mb += tMb;
        allocatable_vram_mb += aMb;
        reserved_vram_mb += rMb;
        used_vram_mb += uMb;
        free_vram_mb += fMb;

        if (sliceCount >= 1) {
          gpus_with_slices += 1;
          stranded_vram_mb += Math.max(0, aMb - rMb);
          const rate = estimateGpuHourlyRateUsd(gpu.name);
          hourlySavingsUsd += Math.max(0, sliceCount - 1) * rate;
        }
      }

      return {
        node_id: String(row.node_id),
        hostname: String(row.hostname),
        surface: String(row.surface),
        version: String(row.version),
        tier: String(row.tier),
        updated_at: updatedAt,
        age_seconds,
        online,
        denials,
        gpus,
      };
    });

    const packing_ratio =
      active_slices > 0
        ? Math.round(Math.max(1, active_slices / Math.max(1, gpus_with_slices)) * 100) / 100
        : physical_gpus > 0
          ? 1
          : 0;

    const estimated_hourly_savings_usd = Math.round(hourlySavingsUsd * 100) / 100;

    return jsonResponse(
      {
        ok: true,
        fleet_id: String(fleet.fleet_id),
        name: String(fleet.name),
        updated_at: Number(fleet.updated_at || nowSec),
        summary: {
          nodes_total: nodes.length,
          nodes_online,
          physical_gpus,
          healthy_gpus,
          active_slices,
          packing_ratio,
          total_vram_mb,
          allocatable_vram_mb,
          reserved_vram_mb,
          used_vram_mb,
          free_vram_mb,
          stranded_vram_mb,
          contained_denials,
          estimated_hourly_savings_usd,
        },
        nodes,
      },
      200,
      { "Cache-Control": "no-store" }
    );
  }

  async handleFleetDeleteNode(request, rawNodeId, nowSec) {
    const auth = await this.lookupFleetByViewOrWriteToken(request);
    if (!auth) {
      return jsonResponse({ ok: false, error: "Invalid or missing fleet write_token" }, 401, {
        "Cache-Control": "no-store",
      });
    }
    if (auth.role !== "write") {
      return jsonResponse(
        { ok: false, error: "Forbidden: read-only view_key cannot delete fleet nodes" },
        403,
        { "Cache-Control": "no-store" }
      );
    }

    let nodeId = rawNodeId;
    try {
      nodeId = decodeURIComponent(rawNodeId);
    } catch {
      return jsonResponse({ ok: false, error: "Malformed node_id path segment" }, 400);
    }
    nodeId = nodeId.trim();
    if (!nodeId || nodeId.length > 128) {
      return jsonResponse({ ok: false, error: "Invalid node_id" }, 400);
    }

    const sql = this.ctx.storage.sql;
    const existing = sql
      .exec(
        "SELECT 1 AS found FROM fleet_nodes WHERE fleet_id = ? AND node_id = ?",
        auth.fleet.fleet_id,
        nodeId
      )
      .toArray();

    sql.exec(
      "DELETE FROM fleet_nodes WHERE fleet_id = ? AND node_id = ?",
      auth.fleet.fleet_id,
      nodeId
    );
    sql.exec("UPDATE fleets SET updated_at = ? WHERE fleet_id = ?", nowSec, auth.fleet.fleet_id);

    return jsonResponse(
      {
        ok: true,
        fleet_id: String(auth.fleet.fleet_id),
        node_id: nodeId,
        deleted: existing.length > 0,
      },
      200,
      { "Cache-Control": "no-store" }
    );
  }

  async fetch(request) {
    this.ensureSchema();
    const url = new URL(request.url);
    const { pathname, origin } = url;
    const method = request.method.toUpperCase();
    const nowSec = Math.floor(Date.now() / 1000);

    if (method === "POST" && pathname === "/internal/install-download") {
      const day = utcDayString(nowSec);
      this.ctx.storage.sql.exec(
        `INSERT INTO installer_downloads_daily (day, downloads)
         VALUES (?, 1)
         ON CONFLICT(day) DO UPDATE SET downloads = installer_downloads_daily.downloads + 1`,
        day
      );
      return jsonResponse({ ok: true });
    }

    if (method === "POST" && pathname === "/api/v1/telemetry/ping") {
      return this.handleTelemetryPing(request, nowSec);
    }

    if (method === "GET" && pathname === "/api/v1/telemetry/public") {
      return jsonResponse(this.queryPublicStats(nowSec), 200);
    }

    if (method === "GET" && pathname === "/api/v1/telemetry/admin") {
      return jsonResponse(this.queryAdminStats(nowSec), 200, { "Cache-Control": "no-store" });
    }

    if (method === "POST" && pathname === "/api/v1/fleet/register") {
      return this.handleFleetRegister(request, origin, nowSec);
    }

    if (method === "POST" && pathname === "/api/v1/fleet/view-key") {
      return this.handleFleetViewKey(request, origin);
    }

    if (method === "POST" && pathname === "/api/v1/fleet/sync") {
      return this.handleFleetSync(request, origin, nowSec);
    }

    if (method === "GET" && pathname === "/api/v1/fleet/state") {
      return this.handleFleetState(request, nowSec);
    }

    if (method === "DELETE" && pathname.startsWith("/api/v1/fleet/nodes/")) {
      const rawNodeId = pathname.slice("/api/v1/fleet/nodes/".length);
      return this.handleFleetDeleteNode(request, rawNodeId, nowSec);
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  }
}

function getHubStub(env) {
  if (!env || !env.HUB) return null;
  const id = env.HUB.idFromName("global");
  return env.HUB.get(id);
}

function buildSanitizedHubRequest(request) {
  const headers = new Headers();
  const contentType = request.headers.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const contentLength = request.headers.get("content-length");
  if (contentLength) headers.set("content-length", contentLength);
  const auth = request.headers.get("authorization");
  if (auth) headers.set("authorization", auth);

  // Forward ONLY non-PII Cloudflare edge metadata (country & ASN org); strip all IP headers
  const cf = request.cf;
  if (cf && typeof cf === "object") {
    if (typeof cf.country === "string" && cf.country.trim()) {
      headers.set("x-internal-cf-country", cf.country.trim().slice(0, 8));
    }
    if (typeof cf.asOrganization === "string" && cf.asOrganization.trim()) {
      headers.set("x-internal-cf-asn-org", cf.asOrganization.trim().slice(0, 96));
    }
  }

  const method = request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD";
  return new Request(request.url, {
    method,
    headers,
    body: hasBody ? request.body : undefined,
    duplex: hasBody ? "half" : undefined,
  });
}

async function fetchPublicStatsFromHub(env, origin) {
  const stub = getHubStub(env);
  if (!stub) return {};
  try {
    const res = await stub.fetch(new Request(`${origin}/api/v1/telemetry/public`, { method: "GET" }));
    if (!res.ok) return {};
    return await res.json();
  } catch {
    return {};
  }
}

export default {
  async fetch(request, env = {}, _ctx = {}) {
    const url = new URL(request.url);
    const { pathname, origin } = url;
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          ...BASE_SECURITY_HEADERS,
          ...CORS_HEADERS,
        },
      });
    }

    if ((method === "GET" || method === "HEAD") && pathname === "/healthz") {
      return jsonResponse({ ok: true, service: "open-vgpu-edge" }, 200, {
        "Cache-Control": "no-store",
      });
    }

    if ((method === "GET" || method === "HEAD") && pathname === "/") {
      const publicStats = await fetchPublicStatsFromHub(env, origin);
      return htmlResponse(renderLandingHTML(publicStats), 200, {
        "Cache-Control": "public, max-age=60",
      });
    }

    if ((method === "GET" || method === "HEAD") && (pathname === "/fleet" || pathname === "/fleet/")) {
      return htmlResponse(renderFleetHTML(), 200, {
        "Cache-Control": "no-store",
      });
    }

    if (
      (method === "GET" || method === "HEAD") &&
      (pathname === "/telemetry" || pathname === "/telemetry/")
    ) {
      const publicStats = await fetchPublicStatsFromHub(env, origin);
      return htmlResponse(renderTelemetryDocsHTML(publicStats), 200, {
        "Cache-Control": "public, max-age=60",
      });
    }

    if ((method === "GET" || method === "HEAD") && (pathname === "/guides" || pathname === "/guides/")) {
      return htmlResponse(method === "HEAD" ? null : renderGuidesIndexHTML(), 200, {
        "Cache-Control": "public, max-age=300",
      });
    }

    if ((method === "GET" || method === "HEAD") && pathname.startsWith("/guides/")) {
      const rawSlug = pathname.slice("/guides/".length).replace(/\/+$/, "");
      let slug = rawSlug;
      try {
        slug = decodeURIComponent(rawSlug);
      } catch {
        slug = rawSlug;
      }
      const guideHtml = slug && !slug.includes("/") ? renderGuideDetailHTML(slug) : null;
      if (guideHtml) {
        return htmlResponse(method === "HEAD" ? null : guideHtml, 200, {
          "Cache-Control": "public, max-age=300",
        });
      }
      const accept = (request.headers.get("accept") || "").toLowerCase();
      if (accept.includes("application/json")) {
        return jsonResponse({ ok: false, error: "Guide not found", slug }, 404, {
          "Cache-Control": "no-store",
        });
      }
      return htmlResponse(method === "HEAD" ? null : renderGuideNotFoundHTML(slug), 404, {
        "Cache-Control": "no-store",
      });
    }

    if ((method === "GET" || method === "HEAD") && pathname === "/robots.txt") {
      return new Response(method === "HEAD" ? null : renderRobotsTxt(), {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          ...BASE_SECURITY_HEADERS,
        },
      });
    }

    if ((method === "GET" || method === "HEAD") && pathname === "/sitemap.xml") {
      return new Response(method === "HEAD" ? null : renderSitemapXml(), {
        status: 200,
        headers: {
          "Content-Type": "application/xml; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          ...BASE_SECURITY_HEADERS,
        },
      });
    }

    if ((method === "GET" || method === "HEAD") && pathname === "/llms.txt") {
      return new Response(method === "HEAD" ? null : renderLlmsTxt(), {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          ...BASE_SECURITY_HEADERS,
          ...CORS_HEADERS,
        },
      });
    }

    if ((method === "GET" || method === "HEAD") && pathname === "/llms-full.txt") {
      return new Response(method === "HEAD" ? null : renderLlmsFullTxt(), {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          ...BASE_SECURITY_HEADERS,
          ...CORS_HEADERS,
        },
      });
    }

    if ((method === "GET" || method === "HEAD") && pathname === "/install.sh") {
      if (method === "GET" && !isAutomatedOrCiInstallerRequest(request, url)) {
        const stub = getHubStub(env);
        if (stub) {
          try {
            await stub.fetch(
              new Request(`${origin}/internal/install-download`, { method: "POST" })
            );
          } catch {
            // Never fail serving install.sh if telemetry DO is degraded
          }
        }
      }
      return new Response(method === "HEAD" ? null : INSTALL_SH, {
        status: 200,
        headers: {
          "Content-Type": "text/x-shellscript; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          ...BASE_SECURITY_HEADERS,
          ...CORS_HEADERS,
        },
      });
    }

    if (pathname === "/api/v1/telemetry/admin") {
      if (method !== "GET") {
        return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
      }
      const authorized = await constantTimeBearerMatch(
        request.headers.get("authorization"),
        env?.ADMIN_BEARER_TOKEN
      );
      if (!authorized) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401, {
          "Cache-Control": "no-store",
          "WWW-Authenticate": 'Bearer realm="open-vgpu-admin"',
        });
      }
    }

    if (pathname.startsWith("/api/v1/")) {
      const stub = getHubStub(env);
      if (!stub) {
        return jsonResponse({ ok: false, error: "Durable Object HUB binding unavailable" }, 503);
      }
      const doReq = buildSanitizedHubRequest(request);
      return stub.fetch(doReq);
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  },
};
