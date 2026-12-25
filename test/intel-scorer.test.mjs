import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  RepoValidationError,
  buildGitHubApiUrls,
  parseGitHubRepo,
} from "../src/repo-parser.mjs";
import {
  GitHubApiError,
  MAX_OUTPUT_BYTES,
  auditGitHubRepo,
  classifyLicense,
  classifyMaintenanceStatus,
  computeBusFactor,
  computeReleaseCadenceDays,
  enforceBudget,
} from "../src/intel-scorer.mjs";
import { CHARGE_EVENT_AUDITED, runGitHubRepoIntel } from "../src/main.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const FIXED_NOW = Date.parse("2026-12-25T00:00:00.000Z");

function daysAgoIso(days) {
  return new Date(FIXED_NOW - days * 86_400_000).toISOString();
}

function makeMockFetch(routes, captured = []) {
  return async (url, init) => {
    captured.push({ url, headers: init?.headers || {} });
    const matchKey = Object.keys(routes).find((k) => url === k || url.startsWith(k));
    const entry = matchKey ? routes[matchKey] : { status: 404, body: { message: "Not Found" } };
    return {
      status: entry.status ?? 200,
      headers: {
        get: (name) => {
          const low = String(name).toLowerCase();
          return entry.headers?.[low] ?? null;
        },
      },
      json: async () => entry.body,
    };
  };
}

function healthyRoutes(owner = "acme", repo = "awesome-lib") {
  const base = `https://api.github.com/repos/${owner}/${repo}`;
  return {
    [`${base}/releases`]: {
      status: 200,
      body: [
        { draft: false, published_at: daysAgoIso(5) },
        { draft: false, published_at: daysAgoIso(19) },
        { draft: false, published_at: daysAgoIso(33) },
        { draft: true, published_at: daysAgoIso(1) },
      ],
    },
    [`${base}/commits`]: {
      status: 200,
      body: Array.from({ length: 18 }, (_, i) => ({ sha: `sha${i}` })),
    },
    [`${base}/contributors`]: {
      status: 200,
      body: [
        { login: "alice", contributions: 280 },
        { login: "bob", contributions: 260 },
        { login: "carol", contributions: 240 },
        { login: "dave", contributions: 220 },
      ],
    },
    [`${base}/community/profile`]: {
      status: 200,
      body: {
        files: {
          security: { html_url: "https://github.com/acme/awesome-lib/security/policy" },
          code_of_conduct: { html_url: "https://github.com/acme/awesome-lib/blob/main/CODE_OF_CONDUCT.md" },
          contributing: { html_url: "https://github.com/acme/awesome-lib/blob/main/CONTRIBUTING.md" },
        },
      },
    },
    [base]: {
      status: 200,
      body: {
        stargazers_count: 12400,
        forks_count: 820,
        open_issues_count: 42,
        subscribers_count: 180,
        archived: false,
        fork: false,
        pushed_at: daysAgoIso(2),
        license: { spdx_id: "MIT" },
      },
    },
  };
}

test("1. parses valid owner/repo and https://github.com URLs including trailing slash and .git", () => {
  assert.deepEqual(parseGitHubRepo("apify/apify-sdk-js"), {
    owner: "apify",
    repo: "apify-sdk-js",
    fullName: "apify/apify-sdk-js",
    url: "https://github.com/apify/apify-sdk-js",
  });
  assert.deepEqual(parseGitHubRepo("https://github.com/OpenZeppelin/stellar-contracts.git/"), {
    owner: "OpenZeppelin",
    repo: "stellar-contracts",
    fullName: "OpenZeppelin/stellar-contracts",
    url: "https://github.com/OpenZeppelin/stellar-contracts",
  });
  const urls = buildGitHubApiUrls(parseGitHubRepo("apify/apify-sdk-js"), FIXED_NOW);
  assert.equal(urls.repo, "https://api.github.com/repos/apify/apify-sdk-js");
});

test("2. blocks SSRF hosts, non-https schemes, credentials, queries, traversal, and path injection", () => {
  const badInputs = [
    "",
    "   ",
    "only-owner",
    "a/b/c",
    "../secret/repo",
    "owner/..",
    "owner/repo..evil",
    "owner/repo%2f..%2fadmin",
    "http://github.com/owner/repo",
    "https://github.com.evil.com/owner/repo",
    "https://api.github.com/repos/owner/repo",
    "https://user:pass@github.com/owner/repo",
    "https://github.com/owner/repo?tab=readme",
    "https://github.com/owner/repo#readme",
    "https://github.com/owner/repo/issues",
    "javascript:alert(1)",
    "owner/repo\nX-Injected: true",
    "owner/repo\\admin",
    "owner/.git",
  ];
  for (const raw of badInputs) {
    assert.throws(() => parseGitHubRepo(raw), RepoValidationError, `Expected rejection for: ${JSON.stringify(raw)}`);
  }
});

test("3. scores active, high-star, permissive, well-governed repo as A+ adopt (<2.5 KB)", async () => {
  const card = await auditGitHubRepo("acme/awesome-lib", {
    fetchImpl: makeMockFetch(healthyRoutes()),
    nowMs: FIXED_NOW,
  });
  assert.equal(card.repo, "acme/awesome-lib");
  assert.equal(card.healthScore, 100);
  assert.equal(card.grade, "A+");
  assert.equal(card.maintenanceStatus, "active");
  assert.equal(card.busFactorRisk, "low");
  assert.equal(card.topContributorSharePct, 28);
  assert.equal(card.licenseCategory, "permissive");
  assert.equal(card.releaseCadenceDays, 14);
  assert.equal(card.securitySignals.hasSecurityPolicy, true);
  assert.equal(card.warnings.length, 0);
  assert.ok(card.recommendation.startsWith("adopt:"));
  assert.ok(Buffer.byteLength(JSON.stringify(card), "utf8") <= MAX_OUTPUT_BYTES);
});

test("4. detects critical single-maintainer bus-factor concentration", async () => {
  const routes = healthyRoutes("solo", "one-dev");
  routes["https://api.github.com/repos/solo/one-dev/contributors"] = {
    status: 200,
    body: [{ login: "only-maintainer", contributions: 950 }],
  };
  const card = await auditGitHubRepo("solo/one-dev", {
    fetchImpl: makeMockFetch(routes),
    nowMs: FIXED_NOW,
  });
  assert.equal(card.busFactorRisk, "critical");
  assert.equal(card.topContributorSharePct, 100);
  assert.ok(card.warnings.some((w) => w.startsWith("bus_factor_critical:")));
  assert.ok(card.recommendation.startsWith("caution:"));
});

test("5. caps archived repo healthScore at <=25 and recommends avoid", async () => {
  const routes = healthyRoutes("old", "legacy");
  routes["https://api.github.com/repos/old/legacy"].body.archived = true;
  routes["https://api.github.com/repos/old/legacy"].body.pushed_at = daysAgoIso(400);
  const card = await auditGitHubRepo("old/legacy", {
    fetchImpl: makeMockFetch(routes),
    nowMs: FIXED_NOW,
  });
  assert.equal(card.maintenanceStatus, "archived");
  assert.equal(card.securitySignals.archived, true);
  assert.ok(card.healthScore <= 25);
  assert.ok(card.warnings.some((w) => w.startsWith("archived_repo:")));
  assert.ok(card.recommendation.startsWith("avoid:"));
});

test("6. classifies slowing (46-180d) and stale (>180d) maintenance status accurately", () => {
  const slowing = classifyMaintenanceStatus({ archived: false, pushed_at: daysAgoIso(90) }, 0, FIXED_NOW);
  assert.equal(slowing.maintenanceStatus, "slowing");
  assert.equal(slowing.daysSinceLastPush, 90);

  const stale = classifyMaintenanceStatus({ archived: false, pushed_at: daysAgoIso(250) }, 1, FIXED_NOW);
  assert.equal(stale.maintenanceStatus, "stale");
  assert.equal(stale.daysSinceLastPush, 250);

  const activeByCommits = classifyMaintenanceStatus({ archived: false, pushed_at: daysAgoIso(60) }, 5, FIXED_NOW);
  assert.equal(activeByCommits.maintenanceStatus, "active");
});

test("7. flags strong copyleft licenses (GPL-3.0, AGPL-3.0) with disclosure warning", async () => {
  assert.deepEqual(classifyLicense({ spdx_id: "GPL-3.0" }), {
    licenseSpdx: "GPL-3.0",
    licenseCategory: "copyleft",
  });
  const routes = healthyRoutes("gnu", "agpl-svc");
  routes["https://api.github.com/repos/gnu/agpl-svc"].body.license = { spdx_id: "AGPL-3.0" };
  const card = await auditGitHubRepo("gnu/agpl-svc", {
    fetchImpl: makeMockFetch(routes),
    nowMs: FIXED_NOW,
  });
  assert.equal(card.licenseCategory, "copyleft");
  assert.ok(card.warnings.some((w) => w.startsWith("copyleft_license: AGPL-3.0")));
  assert.ok(card.recommendation.startsWith("adopt-with-review:"));
});

test("8. classifies weak-copyleft licenses (LGPL-3.0, MPL-2.0) separately", () => {
  assert.deepEqual(classifyLicense({ spdx_id: "LGPL-3.0" }), {
    licenseSpdx: "LGPL-3.0",
    licenseCategory: "weak-copyleft",
  });
  assert.deepEqual(classifyLicense({ spdx_id: "MPL-2.0" }), {
    licenseSpdx: "MPL-2.0",
    licenseCategory: "weak-copyleft",
  });
});

test("9. flags missing license (none) and NOASSERTION (custom) with warnings", async () => {
  const noneRoutes = healthyRoutes("unlicensed", "proj");
  noneRoutes["https://api.github.com/repos/unlicensed/proj"].body.license = null;
  const noneCard = await auditGitHubRepo("unlicensed/proj", {
    fetchImpl: makeMockFetch(noneRoutes),
    nowMs: FIXED_NOW,
  });
  assert.equal(noneCard.licenseCategory, "none");
  assert.equal(noneCard.licenseSpdx, null);
  assert.ok(noneCard.warnings.some((w) => w.startsWith("no_license:")));
  assert.ok(noneCard.recommendation.startsWith("avoid:"));

  const customRoutes = healthyRoutes("corp", "custom-lic");
  customRoutes["https://api.github.com/repos/corp/custom-lic"].body.license = { spdx_id: "NOASSERTION" };
  const customCard = await auditGitHubRepo("corp/custom-lic", {
    fetchImpl: makeMockFetch(customRoutes),
    nowMs: FIXED_NOW,
  });
  assert.equal(customCard.licenseCategory, "custom");
  assert.ok(customCard.warnings.some((w) => w.startsWith("custom_license:")));
});

test("10. computes median release cadence ignoring drafts and handles <2 releases", () => {
  const res = computeReleaseCadenceDays([
    { draft: false, published_at: daysAgoIso(1) },
    { draft: false, published_at: daysAgoIso(11) }, // 10d
    { draft: false, published_at: daysAgoIso(31) }, // 20d
    { draft: false, published_at: daysAgoIso(231) }, // 200d outlier
    { draft: true, published_at: daysAgoIso(0) },
  ]);
  assert.equal(res.releasesCount, 4);
  assert.equal(res.releaseCadenceDays, 20);

  const single = computeReleaseCadenceDays([{ draft: false, published_at: daysAgoIso(10) }]);
  assert.equal(single.releaseCadenceDays, null);
  assert.equal(single.releasesCount, 1);

  assert.deepEqual(computeBusFactor([]), { busFactorRisk: "unknown", topContributorSharePct: null });
});

test("11. primary 404 throws NOT_FOUND and runGitHubRepoIntel never charges", async () => {
  const charged = [];
  const pushed = [];
  const summary = await runGitHubRepoIntel(
    { repos: ["missing/nope"] },
    {
      fetchImpl: makeMockFetch({}),
      pushData: async (x) => pushed.push(x),
      charge: async (e) => {
        charged.push(e);
        return { eventChargeLimitReached: false };
      },
      log: { info: () => {}, warn: () => {} },
    },
  );
  assert.equal(summary.results.length, 0);
  assert.equal(summary.errors.length, 1);
  assert.equal(summary.errors[0].errorCode, "NOT_FOUND");
  assert.equal(charged.length, 0);
  assert.equal(pushed.length, 0);
});

test("12. primary 403 rate-limit throws RATE_LIMITED with reset timestamp and never charges", async () => {
  const base = "https://api.github.com/repos/busy/repo";
  await assert.rejects(
    () =>
      auditGitHubRepo("busy/repo", {
        fetchImpl: makeMockFetch({
          [base]: {
            status: 403,
            headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1766624400" },
            body: { message: "API rate limit exceeded" },
          },
        }),
      }),
    (err) => err instanceof GitHubApiError && err.code === "RATE_LIMITED" && err.rateLimitReset === "1766624400",
  );
});

test("13. degrades gracefully when secondary endpoints return 403/404/409", async () => {
  const base = "https://api.github.com/repos/huge/monorepo";
  const card = await auditGitHubRepo("huge/monorepo", {
    fetchImpl: makeMockFetch({
      [`${base}/releases`]: { status: 404, body: {} },
      [`${base}/commits`]: { status: 409, body: { message: "Git Repository is empty." } },
      [`${base}/contributors`]: { status: 403, body: { message: "The history or contributor list is too large" } },
      [`${base}/community/profile`]: { status: 404, body: {} },
      [base]: {
        status: 200,
        body: {
          stargazers_count: 50000,
          forks_count: 10000,
          open_issues_count: 15000, // 0.3 > 0.25 -> penalty
          subscribers_count: 900,
          archived: false,
          fork: true,
          pushed_at: daysAgoIso(1),
          license: { spdx_id: "Apache-2.0" },
        },
      },
    }),
    nowMs: FIXED_NOW,
  });
  assert.equal(card.busFactorRisk, "unknown");
  assert.equal(card.metrics.commitsLast90d, 0);
  assert.equal(card.securitySignals.isFork, true);
  assert.ok(card.warnings.some((w) => w.includes("contributors unavailable")));
  assert.ok(card.warnings.some((w) => w.includes("high_issue_ratio")));
  assert.ok(card.warnings.some((w) => w.includes("fork_repo")));
});

test("14. sends Bearer authorization header when optional githubToken is provided", async () => {
  const captured = [];
  await auditGitHubRepo("acme/awesome-lib", {
    githubToken: "ghp_test_token_12345",
    fetchImpl: makeMockFetch(healthyRoutes(), captured),
    nowMs: FIXED_NOW,
  });
  assert.ok(captured.length === 5);
  for (const req of captured) {
    assert.equal(req.headers.Authorization, "Bearer ghp_test_token_12345");
    assert.equal(req.headers.Accept, "application/vnd.github+json");
  }
});

test("15. enforces <=2.5 KB budget, stops on eventChargeLimitReached, and validates .actor/*.json", async () => {
  const oversized = enforceBudget({
    repo: "x/y",
    warnings: Array.from({ length: 12 }, (_, i) => `warning_${i}_` + "a".repeat(120)),
    recommendation: "caution: " + "b".repeat(200),
    tokenOptimizedMarkdown: "m".repeat(3000),
  });
  assert.ok(Buffer.byteLength(JSON.stringify(oversized), "utf8") <= MAX_OUTPUT_BYTES);

  const charged = [];
  const summary = await runGitHubRepoIntel(
    { repos: ["acme/awesome-lib", "acme/second-lib"] },
    {
      fetchImpl: makeMockFetch({
        ...healthyRoutes("acme", "awesome-lib"),
        ...healthyRoutes("acme", "second-lib"),
      }),
      nowMs: FIXED_NOW,
      charge: async (e) => {
        charged.push(e);
        return { eventChargeLimitReached: true };
      },
      log: { info: () => {}, warn: () => {} },
    },
  );
  assert.equal(summary.limitReached, true);
  assert.equal(summary.chargedCount, 1);
  assert.equal(charged[0].eventName, CHARGE_EVENT_AUDITED);

  for (const f of ["actor.json", "input_schema.json", "dataset_schema.json", "pay_per_event.json"]) {
    const parsed = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor", f), "utf8"));
    assert.ok(parsed);
  }
});
