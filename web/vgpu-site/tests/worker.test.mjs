// Comprehensive automated test suite for https://vgpu.nodus-compute.ai Cloudflare Worker & SQLite DO.
// Uses Node v24 built-in `node:sqlite` (DatabaseSync) to execute 100% real SQLite queries!

import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { spawnSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";

import worker, { OpenVGPUHub } from "../src/worker.mjs";
import { GUIDES } from "../src/ui_guides.mjs";

const ORIGIN = "https://vgpu.nodus-compute.ai";
// Synthetic non-secret test token (does not match any production secret pattern)
const TEST_ADMIN_TOKEN = "test-admin-token-0123456789abcdef";

/**
 * Wraps Node v24 `DatabaseSync` (`:memory:`) to emulate Cloudflare Workers Durable Object
 * `ctx.storage.sql.exec(query, ...bindings)` returning an iterable cursor with `.toArray()`.
 */
function createTestEnv(overrides = {}) {
  const db = new DatabaseSync(":memory:");

  const sqlStorage = {
    exec(query, ...bindings) {
      for (let i = 0; i < bindings.length; i++) {
        const b = bindings[i];
        const valid =
          b === null ||
          typeof b === "string" ||
          (typeof b === "number" && Number.isFinite(b)) ||
          b instanceof Uint8Array;
        if (!valid) {
          throw new TypeError(
            `Invalid Cloudflare DO SQLite binding at index ${i}: ${typeof b} (${String(b)})`
          );
        }
      }
      const stmt = db.prepare(query);
      const rawRows = stmt.all(...bindings);
      const rows = rawRows.map((r) => ({ ...r }));
      return {
        toArray() {
          return rows;
        },
        one() {
          if (rows.length !== 1) {
            throw new Error(`Expected 1 row, got ${rows.length}`);
          }
          return rows[0];
        },
        [Symbol.iterator]() {
          return rows[Symbol.iterator]();
        },
      };
    },
  };

  const instances = new Map();
  const env = {
    ADMIN_BEARER_TOKEN: TEST_ADMIN_TOKEN,
    ...overrides,
    HUB: {
      idFromName(name) {
        return `do_id_${name}`;
      },
      get(id) {
        const key = String(id);
        if (!instances.has(key)) {
          const ctx = {
            id: key,
            storage: { sql: sqlStorage },
            blockConcurrencyWhile: async (fn) => fn(),
          };
          instances.set(key, new OpenVGPUHub(ctx, env));
        }
        const hub = instances.get(key);
        return {
          fetch(req) {
            return hub.fetch(req);
          },
        };
      },
    },
  };

  return { env, db };
}

async function callWorker(env, path, init = {}, cfMeta = undefined) {
  const req = new Request(`${ORIGIN}${path}`, init);
  if (cfMeta !== undefined) {
    Object.defineProperty(req, "cf", { value: cfMeta, enumerable: true });
  }
  return worker.fetch(req, env, { waitUntil() {} });
}

function extractInlineScripts(html) {
  const scripts = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = re.exec(html)) !== null) {
    scripts.push({ attrs: match[1] || "", code: match[2] || "" });
  }
  return scripts;
}

// 1. Health & Security Headers
test("1. GET /healthz returns 200 OK with service metadata and security headers", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/healthz");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  const body = await res.json();
  assert.deepEqual(body, { ok: true, service: "open-vgpu-edge" });
});

// 2. GET / Landing Page, CSP, and Slicer/Competitor Content
test("2. GET / renders landing portal with self-contained CSP, no-referrer, slicer & competitor matrix", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /text\/html/);
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  const csp = res.headers.get("content-security-policy") || "";
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);

  const html = await res.text();
  assert.match(html, /Slice every GPU\. Pack 4–8× more AI workloads/);
  assert.match(html, /vLLM Qwen3-32B/);
  assert.match(html, /GRPO RL Rollout/);
  assert.match(html, /Whisper-v3 Voice/);
  assert.match(html, /PyTorch Dev Sandbox/);
  assert.match(html, /Simulate Rogue OOM Spike/);
  assert.match(html, /SkyPilot/);
  assert.match(html, /dstack/);
  assert.match(html, /HAMi/);
  // Verify zero external CDN stylesheets or scripts
  assert.doesNotMatch(html, /<script[^>]+src=["']https?:\/\//i);
  assert.doesNotMatch(html, /<link[^>]+href=["']https?:\/\//i);
});

// 3. GET /fleet Live Console & Demo Cluster Mode
test("3. GET /fleet renders fleet console with Demo Cluster, 5-metric strip, no-store, and no-referrer", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/fleet");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.match(res.headers.get("content-security-policy") || "", /default-src 'self'/);

  const html = await res.text();
  assert.match(html, /DEMO CLUSTER · 3 Nodes · 8 GPUs · 23 Fractional Slices/);
  assert.match(html, /Physical GPUs/);
  assert.match(html, /Active Fractional Slices/);
  assert.match(html, /Packing Density/);
  assert.match(html, /Est\. Savings/);
  assert.match(html, /Stranded Allocatable VRAM/);
  assert.match(html, /\+ New Slice on GPU/);
  assert.match(html, /open-vgpu link/);
});

// 4. GET /telemetry Privacy & Opt-Out Docs
test("4. GET /telemetry renders privacy contract, zero-IP policy, and opt-out documentation", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/telemetry");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.match(res.headers.get("content-security-policy") || "", /default-src 'self'/);

  const html = await res.text();
  assert.match(html, /OPEN_VGPU_NO_TELEMETRY=1/);
  assert.match(html, /DO_NOT_TRACK=1/);
  assert.match(html, /Zero Client IP Addresses/);
  assert.match(html, /open_vgpu\.telemetry\.v1/);
});

// 5. GET /install.sh Content & Headers
test("5. GET /install.sh serves POSIX shell installer pointing to vgpu.nodus-compute.ai", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/install.sh", {
    headers: { "User-Agent": "curl/8.7.1" },
  });
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /text\/x-shellscript/);
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  const script = await res.text();
  assert.match(script, /^#!\/bin\/sh/);
  assert.match(script, /https:\/\/vgpu\.nodus-compute\.ai/);
  assert.match(script, /libopenvgpu\.so/);
});

// 6. Compile every <script> block in GET /, GET /fleet, GET /telemetry via node:vm
test("6. Every inline <script> block in GET /, GET /fleet, and GET /telemetry compiles cleanly in vm.Script", async () => {
  const { env } = createTestEnv();
  for (const route of ["/", "/fleet", "/telemetry"]) {
    const res = await callWorker(env, route);
    const html = await res.text();
    const scripts = extractInlineScripts(html);
    assert.ok(scripts.length >= 1, `Expected at least 1 <script> block on ${route}`);
    scripts.forEach((s, idx) => {
      assert.doesNotMatch(s.attrs, /\bsrc=/i, `Inline script on ${route} must not load external src`);
      assert.doesNotThrow(
        () => new vm.Script(s.code, { filename: `${route}#script-${idx}.js` }),
        `Syntax error in ${route} <script> #${idx}`
      );
    });
  }
});

// 7. Verify /fleet script uses strictly safe DOM textContent (never innerHTML)
test("7. GET /fleet client JavaScript never uses innerHTML or outerHTML or document.write", async () => {
  const { env } = createTestEnv();
  const html = await (await callWorker(env, "/fleet")).text();
  const scripts = extractInlineScripts(html);
  assert.equal(scripts.length, 1);
  assert.doesNotMatch(scripts[0].code, /\.innerHTML\b/);
  assert.doesNotMatch(scripts[0].code, /\.outerHTML\b/);
  assert.doesNotMatch(scripts[0].code, /document\.write\b/);
  assert.doesNotMatch(scripts[0].code, /insertAdjacentHTML\b/);
});

// 8. CORS Preflight
test("8. OPTIONS /api/v1/telemetry/ping returns 204 with CORS headers", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/api/v1/telemetry/ping", { method: "OPTIONS" });
  assert.equal(res.status, 204);
  assert.equal(res.headers.get("access-control-allow-origin"), "*");
  assert.match(res.headers.get("access-control-allow-methods") || "", /POST/);
  assert.match(res.headers.get("access-control-allow-headers") || "", /Authorization/);
});

// 9. Telemetry Ping + Zero-IP Verification in Real SQLite
test("9. POST /api/v1/telemetry/ping records human install + CF country/ASN while never storing client IP", async () => {
  const { env, db } = createTestEnv();
  const clientIp = "203.0.113.199";

  const res = await callWorker(
    env,
    "/api/v1/telemetry/ping",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": clientIp,
        "X-Forwarded-For": clientIp,
      },
      body: JSON.stringify({
        schema: "open_vgpu.telemetry.v1",
        install_id: "inst_hopper_prod_0001",
        version: "0.3.3",
        surface: "cli",
        command: "slice.run",
        os: "linux",
        arch: "x86_64",
        gpu_count: 4,
        gpu_models: ["NVIDIA H100 80GB HBM3"],
        total_vram_mib: 327680,
        active_slices: 9,
        tier: "oss",
        ci: false,
      }),
    },
    { country: "US", asOrganization: "CoreWeave Inc." }
  );

  assert.equal(res.status, 200);
  assert.equal(res.headers.get("access-control-allow-origin"), "*");
  const data = await res.json();
  assert.deepEqual(data, { ok: true, schema: "open_vgpu.telemetry.v1" });

  // Inspect raw SQLite row directly to prove client IP was never stored
  const row = db.prepare("SELECT * FROM installs WHERE install_id = ?").get("inst_hopper_prod_0001");
  assert.equal(row.country, "US");
  assert.equal(row.asn_org, "CoreWeave Inc.");
  assert.equal(row.ping_count, 1);
  assert.equal(row.gpu_count, 4);
  assert.equal(row.active_slices, 9);
  assert.ok(!JSON.stringify(row).includes(clientIp), "Client IP must never appear in SQLite");
});

// 10. Repeat Ping Deduplication
test("10. Repeat pings from same install_id increment ping_count while human_installs_total stays 1", async () => {
  const { env, db } = createTestEnv();
  const payload = {
    schema: "open_vgpu.telemetry.v1",
    install_id: "inst_dedup_abcdef12",
    version: "0.3.2",
    surface: "daemon",
    command: "daemon.heartbeat",
    os: "linux",
    arch: "x86_64",
    gpu_count: 2,
    gpu_models: ["NVIDIA A100-SXM4-80GB"],
    total_vram_mib: 163840,
    active_slices: 5,
    tier: "oss",
    ci: false,
  };

  for (let i = 0; i < 3; i++) {
    const r = await callWorker(env, "/api/v1/telemetry/ping", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(i === 2 ? { ...payload, version: "0.3.3", active_slices: 7 } : payload),
    });
    assert.equal(r.status, 200);
  }

  const row = db.prepare("SELECT ping_count, version, active_slices FROM installs WHERE install_id = ?").get("inst_dedup_abcdef12");
  assert.equal(row.ping_count, 3);
  assert.equal(row.version, "0.3.3");
  assert.equal(row.active_slices, 7);

  const pub = await (await callWorker(env, "/api/v1/telemetry/public")).json();
  assert.equal(pub.human_installs_total, 1);
  assert.equal(pub.active_installs_7d, 1);
  assert.equal(pub.physical_gpus_7d, 2);
  assert.equal(pub.active_slices_7d, 7);
});

// 11. Multi-Install Aggregation & CI Strict Isolation
test("11. Multi-install aggregation & ci:true strict isolation from GET /api/v1/telemetry/public", async () => {
  const { env } = createTestEnv();

  // Human install #1: 4x H100 via k8s_plugin
  await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      schema: "open_vgpu.telemetry.v1",
      install_id: "human_k8s_cluster_01",
      version: "0.3.3",
      surface: "k8s_plugin",
      command: "plugin.serve",
      os: "linux",
      arch: "x86_64",
      gpu_count: 4,
      gpu_models: ["NVIDIA H100 80GB HBM3"],
      total_vram_mib: 327680,
      active_slices: 14,
      tier: "fabric_shared",
      ci: false,
    }),
  });

  // Human install #2: 2x RTX 4090 via cli
  await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      schema: "open_vgpu.telemetry.v1",
      install_id: "human_cli_workstation_02",
      version: "0.3.3",
      surface: "cli",
      command: "slice.run",
      os: "linux",
      arch: "aarch64",
      gpu_count: 2,
      gpu_models: ["NVIDIA GeForce RTX 4090"],
      total_vram_mib: 49152,
      active_slices: 6,
      tier: "oss",
      ci: false,
    }),
  });

  // CI runner install: 8x H100 with ci: true (MUST NOT pollute public metrics!)
  for (let i = 0; i < 4; i++) {
    await callWorker(env, "/api/v1/telemetry/ping", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        schema: "open_vgpu.telemetry.v1",
        install_id: "gha_ci_ephemeral_99",
        version: "0.3.3",
        surface: "cli",
        command: "pytest",
        os: "linux",
        arch: "x86_64",
        gpu_count: 8,
        gpu_models: ["NVIDIA H100 80GB HBM3"],
        total_vram_mib: 655360,
        active_slices: 32,
        tier: "oss",
        ci: true,
      }),
    });
  }

  const pub = await (await callWorker(env, "/api/v1/telemetry/public")).json();
  assert.equal(pub.ok, true);
  assert.equal(pub.human_installs_total, 2);
  assert.equal(pub.active_installs_7d, 2);
  assert.equal(pub.active_installs_30d, 2);
  assert.equal(pub.physical_gpus_7d, 6); // 4 + 2 (excludes CI's 8!)
  assert.equal(pub.active_slices_7d, 20); // 14 + 6 (excludes CI's 32!)
  assert.equal(pub.surfaces.k8s_plugin, 1);
  assert.equal(pub.surfaces.cli, 1);
  assert.equal(pub.surfaces.daemon, 0);
  assert.deepEqual(pub.top_gpu_models, [
    { model: "NVIDIA H100 80GB HBM3", count: 4 },
    { model: "NVIDIA GeForce RTX 4090", count: 2 },
  ]);
});

// 12. Telemetry Validation & Bound Clamping (400)
test("12. POST /api/v1/telemetry/ping rejects malformed payloads with 400 and clamps numeric bounds", async () => {
  const { env } = createTestEnv();

  // Malformed JSON
  const rBadJson = await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    body: "{not-valid-json",
  });
  assert.equal(rBadJson.status, 400);

  // Missing install_id
  const rNoId = await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    body: JSON.stringify({ schema: "open_vgpu.telemetry.v1", gpu_count: 1 }),
  });
  assert.equal(rNoId.status, 400);

  // Too-short install_id (<8 chars)
  const rShortId = await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    body: JSON.stringify({ install_id: "short1" }),
  });
  assert.equal(rShortId.status, 400);

  // Invalid surface
  const rBadSurface = await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    body: JSON.stringify({ install_id: "valid_id_12345", surface: "unknown_surface" }),
  });
  assert.equal(rBadSurface.status, 400);

  // Invalid gpu_count type
  const rBadType = await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    body: JSON.stringify({ install_id: "valid_id_12345", gpu_count: "four" }),
  });
  assert.equal(rBadType.status, 400);

  // Out-of-range numeric values should clamp safely
  const manyModels = Array.from({ length: 25 }, (_, idx) => `Model-${idx}-${"X".repeat(120)}`);
  const rClamp = await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    body: JSON.stringify({
      schema: "open_vgpu.telemetry.v1",
      install_id: "clamped_install_01",
      gpu_count: 999999,
      active_slices: 999999,
      total_vram_mib: -500,
      gpu_models: manyModels,
    }),
  });
  assert.equal(rClamp.status, 200);
  const pub = await (await callWorker(env, "/api/v1/telemetry/public")).json();
  assert.equal(pub.physical_gpus_7d, 4096);
  assert.equal(pub.active_slices_7d, 65536);
});

// 13. Telemetry Oversize Rejection (413)
test("13. POST /api/v1/telemetry/ping rejects bodies exceeding 32 KB with 413", async () => {
  const { env } = createTestEnv();
  const hugeBody = JSON.stringify({
    schema: "open_vgpu.telemetry.v1",
    install_id: "oversize_install_01",
    command: "x".repeat(40 * 1024),
  });
  const res = await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: hugeBody,
  });
  assert.equal(res.status, 413);
});

// 14. Admin Telemetry Auth & Full Operator Breakdown
test("14. GET /api/v1/telemetry/admin enforces constant-time bearer auth (401) and returns full operator breakdown (200)", async () => {
  const { env } = createTestEnv();
  const { env: envNoSecret } = createTestEnv({ ADMIN_BEARER_TOKEN: "" });

  await callWorker(
    env,
    "/api/v1/telemetry/ping",
    {
      method: "POST",
      body: JSON.stringify({
        schema: "open_vgpu.telemetry.v1",
        install_id: "admin_human_node_01",
        version: "0.3.3",
        surface: "k8s_plugin",
        command: "plugin.run",
        os: "linux",
        arch: "x86_64",
        gpu_count: 8,
        gpu_models: ["NVIDIA H200 141GB"],
        total_vram_mib: 1155072,
        active_slices: 24,
        tier: "fabric_shared",
        ci: false,
      }),
    },
    { country: "DE", asOrganization: "Hetzner Online GmbH" }
  );

  await callWorker(env, "/api/v1/telemetry/ping", {
    method: "POST",
    body: JSON.stringify({
      schema: "open_vgpu.telemetry.v1",
      install_id: "admin_ci_node_01",
      version: "0.3.3",
      surface: "cli",
      gpu_count: 1,
      ci: true,
    }),
  });

  // Missing token -> 401
  assert.equal((await callWorker(env, "/api/v1/telemetry/admin")).status, 401);

  // Wrong token -> 401
  assert.equal(
    (
      await callWorker(env, "/api/v1/telemetry/admin", {
        headers: { Authorization: "Bearer wrong-token-value" },
      })
    ).status,
    401
  );

  // Unconfigured ADMIN_BEARER_TOKEN -> 401 even with header
  assert.equal(
    (
      await callWorker(envNoSecret, "/api/v1/telemetry/admin", {
        headers: { Authorization: "Bearer anything" },
      })
    ).status,
    401
  );

  // Valid token -> 200 full breakdown
  const okRes = await callWorker(env, "/api/v1/telemetry/admin", {
    headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
  });
  assert.equal(okRes.status, 200);
  const admin = await okRes.json();
  assert.equal(admin.ok, true);
  assert.equal(admin.dau, 1);
  assert.equal(admin.wau, 1);
  assert.equal(admin.mau, 1);
  assert.equal(admin.ci_installs_total, 1);
  assert.equal(admin.ci_pings_total, 1);
  assert.equal(admin.physical_gpus_total, 8);
  assert.equal(admin.physical_gpus_7d, 8);
  assert.equal(admin.active_slices_7d, 24);
  assert.equal(admin.total_vram_gib_7d, 1128);
  assert.equal(admin.versions["0.3.3"], 1);
  assert.equal(admin.surfaces.k8s_plugin, 1);
  assert.equal(admin.tiers.fabric_shared, 1);
  assert.equal(admin.os_arch["linux/x86_64"], 1);
  assert.deepEqual(admin.top_asn_orgs, [{ asn_org: "Hetzner Online GmbH", count: 1 }]);
  assert.equal(admin.daily_series_14d.length, 14);
  assert.equal(admin.recent_installs.length, 2);
  assert.ok(!("ip" in admin.recent_installs[0]));
});

// 15. Hosted Installer Download Counter & CI/Bot Filtering
test("15. GET /install.sh increments install_sh_downloads for curl/sh and skips ?ci=1 or CI/bot headers", async () => {
  const { env } = createTestEnv();

  // Human curl + sh fetches -> +2
  await callWorker(env, "/install.sh", { headers: { "User-Agent": "curl/8.6.0" } });
  await callWorker(env, "/install.sh", { headers: { "User-Agent": "sh" } });

  // CI query param -> skipped
  await callWorker(env, "/install.sh?ci=1", { headers: { "User-Agent": "curl/8.6.0" } });

  // CI header -> skipped
  await callWorker(env, "/install.sh", {
    headers: { "User-Agent": "curl/8.6.0", "X-CI": "1" },
  });

  // Known bot / CI User-Agent -> skipped
  await callWorker(env, "/install.sh", {
    headers: { "User-Agent": "GitHub-Actions-Runner/2.320.0" },
  });
  await callWorker(env, "/install.sh", {
    headers: { "User-Agent": "kube-probe/1.32" },
  });

  const pub = await (await callWorker(env, "/api/v1/telemetry/public")).json();
  assert.equal(pub.install_sh_downloads, 2);
});

// 16. Fleet Registration & SHA-256 Write-Token Hashing in SQLite
test("16. POST /api/v1/fleet/register creates cryptographic tokens and hashes write_token in SQLite", async () => {
  const { env, db } = createTestEnv();
  const res = await callWorker(env, "/api/v1/fleet/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: "prod-hopper-west" }),
  });

  assert.equal(res.status, 201);
  const reg = await res.json();
  assert.equal(reg.ok, true);
  assert.equal(reg.name, "prod-hopper-west");
  assert.match(reg.fleet_id, /^flt_[0-9a-f]{16}$/);
  assert.match(reg.write_token, /^ovgpu_wt_[0-9a-f]{48}$/);
  assert.match(reg.view_key, /^ovgpu_vk_[0-9a-f]{48}$/);
  assert.equal(reg.dashboard_url, `${ORIGIN}/fleet#key=${reg.view_key}`);

  // Verify raw write_token is NEVER stored in SQLite
  const row = db.prepare("SELECT * FROM fleets WHERE fleet_id = ?").get(reg.fleet_id);
  assert.ok(row);
  assert.match(row.write_token_sha256, /^[0-9a-f]{64}$/);
  assert.match(row.view_key_sha256, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(row).includes(reg.write_token), "Raw write_token must not be stored");
});

// 17. Full Fleet Lifecycle E2E (2 Nodes Sync -> State Summary Math -> Savings & Stranded VRAM)
test("17. Fleet lifecycle E2E: multi-node sync & exact packing/stranded-VRAM/hourly-savings calculation", async () => {
  const { env } = createTestEnv();
  const reg = await (
    await callWorker(env, "/api/v1/fleet/register", {
      method: "POST",
      body: JSON.stringify({ name: "nodus-e2e-cluster" }),
    })
  ).json();

  // Node 1: 1x H100 (81920 MiB) with 4 slices totaling 61440 MiB reserved (20480 MiB stranded), rate $2.10/hr -> saves 3 * 2.10 = $6.30/hr
  const sync1 = await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${reg.write_token}`,
    },
    body: JSON.stringify({
      schema: "open_vgpu.fleet.node.v1",
      node_id: "node-1",
      hostname: "h100-worker-1",
      surface: "daemon",
      version: "0.3.3",
      tier: "fabric_shared",
      denials: 3,
      gpus: [
        {
          index: 0,
          uuid: "GPU-H100-001",
          name: "NVIDIA H100 80GB HBM3",
          total_mb: 81920,
          allocatable_mb: 81920,
          reserved_mb: 61440,
          used_mb: 54000,
          free_mb: 20480,
          compute_reserved_pct: 80,
          utilization_pct: 76,
          temperature_c: 63,
          power_w: 520,
          numa_node: 0,
          healthy: true,
          slices: [
            { slice_id: "s1", name: "vllm-qwen", owner: "prod/qwen", reserved_mb: 24576, used_mb: 22000, compute_pct: 30, policy: "green-context" },
            { slice_id: "s2", name: "grpo-rl", owner: "train/rl", reserved_mb: 16384, used_mb: 14000, compute_pct: 20, policy: "vmm-balloon" },
            { slice_id: "s3", name: "whisper", owner: "voice/asr", reserved_mb: 12288, used_mb: 11000, compute_pct: 15, policy: "hard_cap" },
            { slice_id: "s4", name: "sandbox", owner: "dev/nb", reserved_mb: 8192, used_mb: 7000, compute_pct: 15, policy: "hard_cap" },
          ],
        },
      ],
    }),
  });
  assert.equal(sync1.status, 200);
  const sync1Body = await sync1.json();
  assert.equal(sync1Body.nodes_active, 1);
  assert.equal(sync1Body.dashboard_url, reg.dashboard_url);

  // Node 2: 2x A100 (81920 MiB each): GPU 0 has 3 slices (53248 MiB reserved, 28672 MiB stranded, saves 2 * 1.35 = $2.70/hr); GPU 1 has 0 slices (0 stranded, $0 savings)
  const sync2 = await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${reg.write_token}`,
    },
    body: JSON.stringify({
      schema: "open_vgpu.fleet.node.v1",
      node_id: "node-2",
      hostname: "a100-k8s-worker-2",
      surface: "k8s_plugin",
      version: "0.3.3",
      tier: "oss",
      denials: 1,
      gpus: [
        {
          index: 0,
          uuid: "GPU-A100-001",
          name: "NVIDIA A100-SXM4-80GB",
          total_mb: 81920,
          allocatable_mb: 81920,
          reserved_mb: 53248,
          used_mb: 45000,
          free_mb: 28672,
          compute_reserved_pct: 70,
          utilization_pct: 65,
          temperature_c: 57,
          power_w: 295,
          numa_node: 0,
          healthy: true,
          slices: [
            { slice_id: "a1", name: "pod-embed", owner: "k8s/embed", reserved_mb: 20480, used_mb: 18000, compute_pct: 25, policy: "binpack" },
            { slice_id: "a2", name: "pod-rerank", owner: "k8s/rerank", reserved_mb: 16384, used_mb: 14000, compute_pct: 25, policy: "binpack" },
            { slice_id: "a3", name: "pod-ocr", owner: "k8s/ocr", reserved_mb: 16384, used_mb: 13000, compute_pct: 20, policy: "binpack" },
          ],
        },
        {
          index: 1,
          uuid: "GPU-A100-002",
          name: "NVIDIA A100-SXM4-80GB",
          total_mb: 81920,
          allocatable_mb: 81920,
          reserved_mb: 0,
          used_mb: 0,
          free_mb: 81920,
          compute_reserved_pct: 0,
          utilization_pct: 0,
          temperature_c: 36,
          power_w: 62,
          numa_node: 1,
          healthy: true,
          slices: [],
        },
      ],
    }),
  });
  assert.equal(sync2.status, 200);

  // Query state using read-only view_key
  const stateRes = await callWorker(env, "/api/v1/fleet/state", {
    headers: { Authorization: `Bearer ${reg.view_key}` },
  });
  assert.equal(stateRes.status, 200);
  const state = await stateRes.json();

  assert.equal(state.ok, true);
  assert.equal(state.fleet_id, reg.fleet_id);
  assert.equal(state.summary.nodes_total, 2);
  assert.equal(state.summary.nodes_online, 2);
  assert.equal(state.summary.physical_gpus, 3);
  assert.equal(state.summary.healthy_gpus, 3);
  assert.equal(state.summary.active_slices, 7);
  // 7 slices across 2 sliced GPUs -> 7 / 2 = 3.5
  assert.equal(state.summary.packing_ratio, 3.5);
  // Stranded VRAM = 20480 (H100) + 28672 (A100 #0) = 49152 MiB (idle A100 #1 has 0 slices so not stranded)
  assert.equal(state.summary.stranded_vram_mb, 49152);
  assert.equal(state.summary.contained_denials, 4);
  // Savings = (4 - 1)*2.10 + (3 - 1)*1.35 = 6.30 + 2.70 = $9.00/hr
  assert.equal(state.summary.estimated_hourly_savings_usd, 9.0);
});

// 18. Capability Boundary Enforcement (view_key vs write_token)
test("18. Read-only view_key is rejected on POST /fleet/sync (401), POST /fleet/view-key (401), and DELETE /fleet/nodes (403)", async () => {
  const { env } = createTestEnv();
  const reg = await (
    await callWorker(env, "/api/v1/fleet/register", { method: "POST" })
  ).json();

  // view_key cannot sync
  const syncAttempt = await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${reg.view_key}`,
    },
    body: JSON.stringify({ node_id: "n1", gpus: [] }),
  });
  assert.equal(syncAttempt.status, 401);

  // view_key cannot call view-key recovery
  const vkAttempt = await callWorker(env, "/api/v1/fleet/view-key", {
    method: "POST",
    headers: { Authorization: `Bearer ${reg.view_key}` },
  });
  assert.equal(vkAttempt.status, 401);

  // view_key attempting DELETE /api/v1/fleet/nodes/:id MUST return 403 Forbidden
  const delAttempt = await callWorker(env, "/api/v1/fleet/nodes/node-1", {
    method: "DELETE",
    headers: { Authorization: `Bearer ${reg.view_key}` },
  });
  assert.equal(delAttempt.status, 403);

  // Bogus token on DELETE returns 401 Unauthorized
  const bogusDel = await callWorker(env, "/api/v1/fleet/nodes/node-1", {
    method: "DELETE",
    headers: { Authorization: "Bearer ovgpu_wt_invalid" },
  });
  assert.equal(bogusDel.status, 401);
});

// 19. POST /api/v1/fleet/view-key Dashboard URL Recovery
test("19. POST /api/v1/fleet/view-key recovers view_key and dashboard_url from write_token", async () => {
  const { env } = createTestEnv();
  const reg = await (
    await callWorker(env, "/api/v1/fleet/register", {
      method: "POST",
      body: JSON.stringify({ name: "recovery-fleet" }),
    })
  ).json();

  const res = await callWorker(env, "/api/v1/fleet/view-key", {
    method: "POST",
    headers: { Authorization: `Bearer ${reg.write_token}` },
  });
  assert.equal(res.status, 200);
  const recovered = await res.json();
  assert.equal(recovered.fleet_id, reg.fleet_id);
  assert.equal(recovered.view_key, reg.view_key);
  assert.equal(recovered.dashboard_url, reg.dashboard_url);
});

// 20. Stale Node Detection (>180s) & Node Deletion with write_token
test("20. Stale node (>180s) reports online:false and DELETE /api/v1/fleet/nodes/:node_id removes it with write_token", async () => {
  const { env } = createTestEnv();
  const reg = await (
    await callWorker(env, "/api/v1/fleet/register", { method: "POST" })
  ).json();

  const staleObservedSec = Math.floor(Date.now() / 1000) - 240;

  // Sync stale node-1 (240s old) + fresh node-2
  await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: { Authorization: `Bearer ${reg.write_token}` },
    body: JSON.stringify({
      schema: "open_vgpu.fleet.node.v1",
      node_id: "node-1",
      hostname: "stale-worker",
      observed_at: staleObservedSec,
      gpus: [{ index: 0, name: "NVIDIA RTX 4090", total_mb: 24576, slices: [] }],
    }),
  });

  await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: { Authorization: `Bearer ${reg.write_token}` },
    body: JSON.stringify({
      schema: "open_vgpu.fleet.node.v1",
      node_id: "node-2",
      hostname: "fresh-worker",
      gpus: [{ index: 0, name: "NVIDIA B200", total_mb: 196608, slices: [{ slice_id: "b1", reserved_mb: 49152 }, { slice_id: "b2", reserved_mb: 49152 }] }],
    }),
  });

  const st1 = await (
    await callWorker(env, "/api/v1/fleet/state", {
      headers: { Authorization: `Bearer ${reg.view_key}` },
    })
  ).json();
  assert.equal(st1.summary.nodes_total, 2);
  assert.equal(st1.summary.nodes_online, 1);
  // B200 with 2 slices -> (2 - 1) * $4.50 = $4.50/hr
  assert.equal(st1.summary.estimated_hourly_savings_usd, 4.5);

  const staleNode = st1.nodes.find((n) => n.node_id === "node-1");
  assert.equal(staleNode.online, false);
  assert.ok(staleNode.age_seconds >= 239);

  // Decommission node-1 using write_token
  const delRes = await callWorker(env, "/api/v1/fleet/nodes/node-1", {
    method: "DELETE",
    headers: { Authorization: `Bearer ${reg.write_token}` },
  });
  assert.equal(delRes.status, 200);
  const delBody = await delRes.json();
  assert.equal(delBody.deleted, true);

  const st2 = await (
    await callWorker(env, "/api/v1/fleet/state", {
      headers: { Authorization: `Bearer ${reg.write_token}` },
    })
  ).json();
  assert.equal(st2.summary.nodes_total, 1);
  assert.equal(st2.nodes[0].node_id, "node-2");
});

// 21. Hostile XSS & SQL Injection Payload Safety
test("21. Hostile XSS and SQLi payloads in hostname, GPU name, and slice.name roundtrip safely without corruption", async () => {
  const { env } = createTestEnv();
  const reg = await (
    await callWorker(env, "/api/v1/fleet/register", {
      method: "POST",
      body: JSON.stringify({ name: "<script>alert('fleet')</script>" }),
    })
  ).json();

  const xssHost = "<img src=x onerror=alert(1)>";
  const xssSlice = "<script>evil()</script>";
  const sqliOwner = "'; DROP TABLE fleet_nodes; --";

  const syncRes = await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: { Authorization: `Bearer ${reg.write_token}` },
    body: JSON.stringify({
      schema: "open_vgpu.fleet.node.v1",
      node_id: "xss-node-01",
      hostname: xssHost,
      gpus: [
        {
          index: 0,
          name: "NVIDIA H100 <svg onload=alert(9)>",
          total_mb: 81920,
          slices: [
            {
              slice_id: "slc_xss",
              name: xssSlice,
              owner: sqliOwner,
              reserved_mb: 16384,
            },
          ],
        },
      ],
    }),
  });
  assert.equal(syncRes.status, 200);

  const stateRes = await callWorker(env, "/api/v1/fleet/state", {
    headers: { Authorization: `Bearer ${reg.view_key}` },
  });
  assert.equal(stateRes.status, 200);
  assert.match(stateRes.headers.get("content-type") || "", /application\/json/);
  assert.equal(stateRes.headers.get("x-content-type-options"), "nosniff");

  const state = await stateRes.json();
  assert.equal(state.nodes.length, 1);
  assert.equal(state.nodes[0].hostname, xssHost);
  assert.equal(state.nodes[0].gpus[0].slices[0].name, xssSlice);
  assert.equal(state.nodes[0].gpus[0].slices[0].owner, sqliOwner);
});

// 22. Fleet Sync Oversize (413) & 256-Node Eviction Cap
test("22. POST /api/v1/fleet/sync rejects >256 KB bodies with 413 and evicts oldest node beyond 256 nodes", async () => {
  const { env } = createTestEnv();
  const reg = await (
    await callWorker(env, "/api/v1/fleet/register", { method: "POST" })
  ).json();

  // >256 KB payload -> 413
  const bigRes = await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: { Authorization: `Bearer ${reg.write_token}` },
    body: JSON.stringify({
      node_id: "big-node",
      padding: "A".repeat(270 * 1024),
      gpus: [],
    }),
  });
  assert.equal(bigRes.status, 413);

  // Sync 257 nodes; oldest (node-0000) must be evicted so fleet stays capped at 256
  const baseSec = Math.floor(Date.now() / 1000) - 1000;
  for (let i = 0; i < 257; i++) {
    const id = `node-${String(i).padStart(4, "0")}`;
    const r = await callWorker(env, "/api/v1/fleet/sync", {
      method: "POST",
      headers: { Authorization: `Bearer ${reg.write_token}` },
      body: JSON.stringify({
        node_id: id,
        observed_at: baseSec + i,
        gpus: [],
      }),
    });
    assert.equal(r.status, 200);
  }

  const st = await (
    await callWorker(env, "/api/v1/fleet/state", {
      headers: { Authorization: `Bearer ${reg.view_key}` },
    })
  ).json();
  assert.equal(st.summary.nodes_total, 256);
  assert.equal(
    st.nodes.some((n) => n.node_id === "node-0000"),
    false,
    "Oldest node-0000 should be evicted when 257th node registers"
  );
  assert.equal(
    st.nodes.some((n) => n.node_id === "node-0256"),
    true,
    "Newest node-0256 must be retained"
  );
});

// 23. POSIX /bin/sh Syntax Verification of Hosted GET /install.sh
test("23. GET /install.sh passes POSIX /bin/sh -n syntax check cleanly", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/install.sh", { headers: { "User-Agent": "curl/8.7.1" } });
  const scriptText = await res.text();
  const check = spawnSync("/bin/sh", ["-n"], { input: scriptText, encoding: "utf-8" });
  assert.equal(check.status, 0, `POSIX sh -n failed: ${check.stderr}`);
});

// 24. Runtime Execution of Landing Slicer & Fleet Console Client Scripts in VM Sandbox
test("24. Client scripts on GET / and GET /fleet execute interactively without runtime exceptions", async () => {
  const { env } = createTestEnv();

  function buildMinimalDomFromHtml(html, initialHash = "", fetchImpl = async () => ({ ok: false, status: 404, json: async () => ({}) })) {
    const byIdMap = new Map();
    const allElements = [];

    function makeNode(tag, attrs = {}) {
      const listeners = {};
      const classSet = new Set((attrs.class || "").split(/\s+/).filter(Boolean));
      const el = {
        tagName: tag.toUpperCase(),
        id: attrs.id || "",
        value: attrs.value || "",
        hidden: "hidden" in attrs,
        colSpan: 1,
        style: {},
        children: [],
        firstChild: null,
        textContent: "",
        title: "",
        classList: {
          add(c) { classSet.add(c); },
          remove(c) { classSet.delete(c); },
          toggle(c, force) {
            if (force === undefined) {
              if (classSet.has(c)) classSet.delete(c);
              else classSet.add(c);
            } else if (force) {
              classSet.add(c);
            } else {
              classSet.delete(c);
            }
          },
          contains(c) { return classSet.has(c); },
        },
        get className() {
          return Array.from(classSet).join(" ");
        },
        set className(v) {
          classSet.clear();
          String(v || "").split(/\s+/).filter(Boolean).forEach((x) => classSet.add(x));
        },
        getAttribute(name) {
          return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null;
        },
        setAttribute(name, val) {
          attrs[name] = String(val);
        },
        appendChild(child) {
          this.children.push(child);
          this.firstChild = this.children[0] || null;
          return child;
        },
        removeChild(child) {
          const idx = this.children.indexOf(child);
          if (idx !== -1) this.children.splice(idx, 1);
          this.firstChild = this.children[0] || null;
          return child;
        },
        querySelectorAll(sel) {
          if (sel.startsWith(".")) {
            const cls = sel.slice(1);
            return this.children.filter((c) => c.classList && c.classList.contains(cls));
          }
          return [];
        },
        addEventListener(type, fn) {
          listeners[type] = listeners[type] || [];
          listeners[type].push(fn);
        },
        click() {
          (listeners.click || []).forEach((fn) => fn.call(this, { target: this, preventDefault() {} }));
        },
      };
      allElements.push(el);
      if (el.id) byIdMap.set(el.id, el);
      return el;
    }

    // Parse tags with id or class from HTML so getElementById and querySelectorAll find real buttons/containers
    const tagRe = /<([a-zA-Z0-9]+)\b([^>]*)>/g;
    let m;
    while ((m = tagRe.exec(html)) !== null) {
      const tag = m[1];
      const attrStr = m[2] || "";
      const attrs = {};
      const attrRe = /([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g;
      let am;
      while ((am = attrRe.exec(attrStr)) !== null) {
        attrs[am[1]] = am[2] ?? "";
      }
      if (attrs.id || attrs.class) {
        makeNode(tag, attrs);
      }
    }

    const docListeners = {};
    const winListeners = {};
    const windowObj = {
      location: { pathname: "/", hash: initialHash },
      addEventListener(type, fn) {
        winListeners[type] = winListeners[type] || [];
        winListeners[type].push(fn);
      },
    };
    const documentObj = {
      getElementById(id) {
        if (!byIdMap.has(id)) {
          byIdMap.set(id, makeNode("div", { id }));
        }
        return byIdMap.get(id);
      },
      querySelectorAll(sel) {
        if (sel.startsWith(".")) {
          const cls = sel.slice(1);
          return allElements.filter((e) => e.classList.contains(cls));
        }
        return [];
      },
      createElement(tag) {
        return makeNode(tag);
      },
      createTextNode(txt) {
        return { textContent: String(txt) };
      },
      addEventListener(type, fn) {
        docListeners[type] = docListeners[type] || [];
        docListeners[type].push(fn);
      },
    };

    const sandbox = {
      window: windowObj,
      document: documentObj,
      navigator: { clipboard: { writeText: async () => {} } },
      history: { replaceState() { windowObj.location.hash = ""; } },
      URLSearchParams,
      fetch: fetchImpl,
      setTimeout: () => 1,
      clearTimeout: () => {},
      setInterval: () => 1,
      clearInterval: () => {},
      Date,
      Math,
      Number,
      String,
      Boolean,
      Array,
      Object,
      parseInt,
      encodeURIComponent,
      decodeURIComponent,
    };

    return { sandbox, byIdMap, allElements };
  }

  // Execute GET / interactive silicon slicer
  const landingHtml = await (await callWorker(env, "/")).text();
  const landingScript = extractInlineScripts(landingHtml)[0].code;
  const landingDom = buildMinimalDomFromHtml(landingHtml);
  vm.runInNewContext(landingScript, landingDom.sandbox);

  assert.match(landingDom.byIdMap.get("cfg-output").textContent, /open-vgpu slice run/);
  // Toggle Nodus Fabric mode + Kubernetes YAML tab + Add Slice + Simulate Rogue OOM Spike
  const fabricBtn = landingDom.allElements.find((e) => e.getAttribute("data-mode") === "fabric");
  fabricBtn.click();
  assert.match(landingDom.byIdMap.get("slicer-engine-badge").textContent, /135\.6% VMM/);

  const k8sTab = landingDom.allElements.find((e) => e.getAttribute("data-cfg") === "k8s");
  k8sTab.click();
  assert.match(landingDom.byIdMap.get("cfg-output").textContent, /open-vgpu\.nodus\.ai\/memory-mb/);

  landingDom.byIdMap.get("add-slice-btn").click();
  landingDom.byIdMap.get("sim-oom-btn").click();
  assert.equal(landingDom.byIdMap.get("oom-receipt").hidden, false);
  assert.equal(landingDom.byIdMap.get("denials-counter").textContent, "Contained OOM denials: 1");

  // Execute GET /fleet in Demo Cluster mode and verify 3.83x density & 23 slices
  const fleetHtml = await (await callWorker(env, "/fleet")).text();
  const fleetScript = extractInlineScripts(fleetHtml)[0].code;
  const fleetDom = buildMinimalDomFromHtml(fleetHtml, "");
  vm.runInNewContext(fleetScript, fleetDom.sandbox);

  assert.equal(fleetDom.byIdMap.get("m-gpus").textContent, "8");
  assert.equal(fleetDom.byIdMap.get("m-slices").textContent, "23");
  assert.equal(fleetDom.byIdMap.get("m-density").textContent, "3.83×");
  assert.equal(fleetDom.byIdMap.get("fabric-advisor").hidden, false);
});

test("25. Cross-runtime wire compat: Python CLI (mem_limit_mb/memory_total_mb) & Go K8s (mem_limit_mb/mem_used_mb) normalize identically", async () => {
  const { env } = createTestEnv();
  const reg = await (await callWorker(env, "/api/v1/fleet/register", { method: "POST", body: JSON.stringify({ name: "CrossRuntime" }) })).json();

  // Python CLI wire shape
  await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: { Authorization: `Bearer ${reg.write_token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      schema: "open_vgpu.fleet.node.v1",
      node_id: "py-node-1",
      hostname: "py-node-1",
      surface: "cli",
      gpus: [{
        index: 0,
        uuid: "GPU-py-0",
        name: "NVIDIA H100 80GB HBM3",
        memory_total_mb: 81920,
        memory_used_mb: 28672,
        slices: [{ slice_id: "slc-1", name: "vllm-qwen3-32b", mem_limit_mb: 28672 }],
      }],
    }),
  });

  // Go K8s Device Plugin wire shape
  await callWorker(env, "/api/v1/fleet/sync", {
    method: "POST",
    headers: { Authorization: `Bearer ${reg.write_token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      schema: "open_vgpu.fleet.node.v1",
      node_id: "k8s-node-2",
      hostname: "k8s-node-2",
      surface: "k8s_plugin",
      gpus: [{
        index: 0,
        uuid: "GPU-k8s-0",
        name: "NVIDIA A100-SXM4-80GB",
        total_mb: 81920,
        allocatable_mb: 80896,
        slices: [{ id: "uid-1", name: "sglang-llama-70b", mem_limit_mb: 36864, mem_used_mb: 35000, compute_pct: 50 }],
      }],
    }),
  });

  const st = await (await callWorker(env, "/api/v1/fleet/state", {
    headers: { Authorization: `Bearer ${reg.view_key}` },
  })).json();
  const byId = Object.fromEntries(st.nodes.map((n) => [n.node_id, n]));
  assert.equal(byId["py-node-1"].gpus[0].total_mb, 81920);
  assert.equal(byId["py-node-1"].gpus[0].allocatable_mb, 81920);
  assert.equal(byId["py-node-1"].gpus[0].slices[0].mem_limit_mb, 28672);
  assert.equal(byId["py-node-1"].gpus[0].slices[0].reserved_mb, 28672);
  assert.equal(byId["k8s-node-2"].gpus[0].slices[0].mem_limit_mb, 36864);
  assert.equal(byId["k8s-node-2"].gpus[0].slices[0].reserved_mb, 36864);
  assert.equal(byId["k8s-node-2"].gpus[0].slices[0].used_mb, 35000);
});

// 26. GET /guides Index & Landing Page Discovery Links
test("26. GET /guides renders AEO migration hub with all 8 guides, HTML_CSP, JSON-LD, and landing nav discovery", async () => {
  const { env } = createTestEnv();

  const landingHtml = await (await callWorker(env, "/")).text();
  assert.match(landingHtml, /href="\/guides">Migration Guides<\/a>/);

  const res = await callWorker(env, "/guides");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /text\/html/);
  assert.equal(res.headers.get("cache-control"), "public, max-age=300");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.match(res.headers.get("content-security-policy") || "", /default-src 'self'/);

  const html = await res.text();
  assert.equal(GUIDES.length, 8);
  for (const g of GUIDES) {
    assert.ok(html.includes(`/guides/${g.slug}`), `Missing link to /guides/${g.slug} on /guides`);
  }
  assert.ok(html.includes('<link rel="canonical" href="https://vgpu.nodus-compute.ai/guides">'));
  assert.doesNotMatch(html, /<script[^>]+src=["']https?:\/\//i);
  assert.doesNotMatch(html, /<link(?![^>]*\brel=["']canonical["'])[^>]+href=["']https?:\/\//i);

  const scripts = extractInlineScripts(html);
  const ldScripts = scripts.filter((s) => /application\/ld\+json/i.test(s.attrs));
  const jsScripts = scripts.filter((s) => !/application\/ld\+json/i.test(s.attrs));
  assert.equal(ldScripts.length, 1);
  const parsedLd = JSON.parse(ldScripts[0].code);
  assert.equal(parsedLd["@context"], "https://schema.org");
  assert.ok(Array.isArray(parsedLd["@graph"]));

  jsScripts.forEach((s, idx) => {
    assert.doesNotThrow(() => new vm.Script(s.code, { filename: `/guides#script-${idx}.js` }));
  });

  // Trailing slash and HEAD support
  const headRes = await callWorker(env, "/guides/", { method: "HEAD" });
  assert.equal(headRes.status, 200);
  assert.equal(await headRes.text(), "");
});

// 27. GET /guides/:slug Semantic HTML5, Meta Tags, and Valid JSON-LD (TechArticle, HowTo, FAQPage, BreadcrumbList)
test("27. GET /guides/migrate-from-hami-core and all 8 guide slugs render semantic HTML5 and valid JSON-LD schemas", async () => {
  const { env } = createTestEnv();

  for (const g of GUIDES) {
    const res = await callWorker(env, `/guides/${g.slug}`);
    assert.equal(res.status, 200, `Expected 200 for /guides/${g.slug}`);
    assert.equal(res.headers.get("cache-control"), "public, max-age=300");
    assert.match(res.headers.get("content-security-policy") || "", /default-src 'self'/);

    const html = await res.text();
    for (const tag of ["<header", "<nav", "<main", "<article", "<aside", "<table"]) {
      assert.ok(html.includes(tag), `Missing semantic ${tag}> in /guides/${g.slug}`);
    }
    assert.ok(html.includes(`<link rel="canonical" href="https://vgpu.nodus-compute.ai/guides/${g.slug}">`));
    assert.match(html, /property="og:title"/);
    assert.match(html, /name="twitter:card"/);
    assert.match(html, /open-vgpu security-audit/);

    const scripts = extractInlineScripts(html);
    const ldScripts = scripts.filter((s) => /application\/ld\+json/i.test(s.attrs));
    const jsScripts = scripts.filter((s) => !/application\/ld\+json/i.test(s.attrs));
    assert.equal(ldScripts.length, 1, `Expected 1 JSON-LD block in /guides/${g.slug}`);

    const ld = JSON.parse(ldScripts[0].code);
    const types = new Set((ld["@graph"] || []).map((item) => item["@type"]));
    assert.ok(types.has("TechArticle"), `Missing TechArticle JSON-LD in ${g.slug}`);
    assert.ok(types.has("HowTo"), `Missing HowTo JSON-LD in ${g.slug}`);
    assert.ok(types.has("FAQPage"), `Missing FAQPage JSON-LD in ${g.slug}`);
    assert.ok(types.has("BreadcrumbList"), `Missing BreadcrumbList JSON-LD in ${g.slug}`);

    jsScripts.forEach((s, idx) => {
      assert.doesNotThrow(() => new vm.Script(s.code, { filename: `/guides/${g.slug}#script-${idx}.js` }));
    });
  }
});

// 28. Unknown /guides/:slug 404 Handling (HTML & JSON + XSS Escaping)
test("28. GET /guides/unknown-guide returns clean 404 HTML or JSON and safely escapes XSS slugs", async () => {
  const { env } = createTestEnv();

  const html404 = await callWorker(env, "/guides/%3Cscript%3Ealert(1)%3C%2Fscript%3E");
  assert.equal(html404.status, 404);
  assert.match(html404.headers.get("content-type") || "", /text\/html/);
  const text404 = await html404.text();
  assert.ok(!text404.includes("<script>alert(1)</script>"), "Unescaped XSS slug leaked in 404 HTML");
  assert.match(text404, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);

  const json404 = await callWorker(env, "/guides/nonexistent-guide", {
    headers: { Accept: "application/json" },
  });
  assert.equal(json404.status, 404);
  const body404 = await json404.json();
  assert.deepEqual(body404, { ok: false, error: "Guide not found", slug: "nonexistent-guide" });
});

// 29. GET /robots.txt AI Search Crawler Permissions & Admin Disallow
test("29. GET /robots.txt explicitly allows AI answer engine crawlers and disallows /api/v1/telemetry/admin", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/robots.txt");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /text\/plain/);
  assert.equal(res.headers.get("cache-control"), "public, max-age=300");

  const txt = await res.text();
  for (const bot of [
    "OAI-SearchBot",
    "GPTBot",
    "ChatGPT-User",
    "PerplexityBot",
    "ClaudeBot",
    "anthropic-ai",
    "Google-Extended",
    "Googlebot",
    "Bingbot",
  ]) {
    assert.ok(txt.includes(`User-agent: ${bot}`), `Missing ${bot} in /robots.txt`);
  }
  assert.match(txt, /Disallow: \/api\/v1\/telemetry\/admin/);
  assert.match(txt, /Sitemap: https:\/\/vgpu\.nodus-compute\.ai\/sitemap\.xml/);
});

// 30. GET /sitemap.xml XML Validity & Complete Route Coverage
test("30. GET /sitemap.xml returns valid XML listing /, /guides, all 8 guide slugs, /fleet, /telemetry, /llms.txt, and /llms-full.txt", async () => {
  const { env } = createTestEnv();
  const res = await callWorker(env, "/sitemap.xml");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /application\/xml/);
  assert.equal(res.headers.get("cache-control"), "public, max-age=300");

  const xml = await res.text();
  assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
  for (const expectedPath of [
    "/",
    "/guides",
    ...GUIDES.map((g) => `/guides/${g.slug}`),
    "/fleet",
    "/telemetry",
    "/llms.txt",
    "/llms-full.txt",
  ]) {
    assert.ok(
      xml.includes(`<loc>https://vgpu.nodus-compute.ai${expectedPath}</loc>`),
      `Missing ${expectedPath} in /sitemap.xml`
    );
  }
});

// 31. GET /llms.txt & GET /llms-full.txt Machine-Readable Agent Playbooks
test("31. GET /llms.txt and GET /llms-full.txt serve machine-readable agent migration playbooks", async () => {
  const { env } = createTestEnv();

  const resShort = await callWorker(env, "/llms.txt");
  assert.equal(resShort.status, 200);
  assert.match(resShort.headers.get("content-type") || "", /text\/plain/);
  assert.equal(resShort.headers.get("cache-control"), "public, max-age=300");
  const shortTxt = await resShort.text();
  assert.match(shortTxt, /https:\/\/vgpu\.nodus-compute\.ai\/llms-full\.txt/);
  assert.match(shortTxt, /open-vgpu security-audit/);

  const resFull = await callWorker(env, "/llms-full.txt");
  assert.equal(resFull.status, 200);
  assert.match(resFull.headers.get("content-type") || "", /text\/plain/);
  assert.equal(resFull.headers.get("cache-control"), "public, max-age=300");
  const fullTxt = await resFull.text();
  assert.match(fullTxt, /CUDA_DEVICE_MEMORY_LIMIT_0/);
  assert.match(fullTxt, /oci:\/\/ghcr\.io\/nodus-compute\/charts\/open-vgpu/);
  assert.match(fullTxt, /open-vgpu security-audit --manifest/);
  for (const g of GUIDES) {
    assert.ok(fullTxt.includes(`/guides/${g.slug}`), `Missing ${g.slug} in /llms-full.txt`);
  }
});



