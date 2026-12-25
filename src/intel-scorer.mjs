/**
 * Zero-browser GitHub Repository Health, Bus-Factor & Supply-Chain Risk Scorer.
 * Fetches metadata from allowlisted GitHub REST API endpoints and produces a
 * deterministic <2.5 KB JSON scorecard tuned for AI agents and MCP servers.
 */

import { buildGitHubApiUrls, parseGitHubRepo } from "./repo-parser.mjs";

export const MAX_OUTPUT_BYTES = 2500;
export const DEFAULT_TIMEOUT_MS = 8000;

const MS_PER_DAY = 86_400_000;

const PERMISSIVE_LICENSES = new Set([
  "MIT",
  "MIT-0",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "Unlicense",
  "CC0-1.0",
  "0BSD",
  "Zlib",
  "BSL-1.0",
  "WTFPL",
  "BlueOak-1.0.0",
  "Artistic-2.0",
]);

const WEAK_COPYLEFT_LICENSES = new Set([
  "LGPL-2.1",
  "LGPL-2.1-only",
  "LGPL-2.1-or-later",
  "LGPL-3.0",
  "LGPL-3.0-only",
  "LGPL-3.0-or-later",
  "MPL-2.0",
  "EPL-1.0",
  "EPL-2.0",
  "CDDL-1.0",
  "MS-PL",
]);

const STRONG_COPYLEFT_LICENSES = new Set([
  "GPL-2.0",
  "GPL-2.0-only",
  "GPL-2.0-or-later",
  "GPL-3.0",
  "GPL-3.0-only",
  "GPL-3.0-or-later",
  "AGPL-3.0",
  "AGPL-3.0-only",
  "AGPL-3.0-or-later",
  "SSPL-1.0",
  "EUPL-1.2",
  "CPAL-1.0",
  "OSL-3.0",
]);

export class GitHubApiError extends Error {
  constructor(code, message, { status = 0, rateLimitReset = null } = {}) {
    super(message);
    this.name = "GitHubApiError";
    this.code = code;
    this.status = status;
    this.rateLimitReset = rateLimitReset;
  }
}

function getHeader(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === "function") {
    return headers.get(name) ?? headers.get(name.toLowerCase()) ?? null;
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return null;
}

async function fetchGitHubJson(url, { fetchImpl, headers, timeoutMs }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: "GET",
      signal: controller.signal,
      headers,
    });
    const status = res.status;
    const remaining = getHeader(res.headers, "x-ratelimit-remaining");
    const reset = getHeader(res.headers, "x-ratelimit-reset");
    const isRateLimited = status === 429 || (status === 403 && remaining === "0");

    if (status === 204) {
      return { ok: true, status, data: null, isRateLimited: false, reset };
    }

    let data = null;
    if (typeof res.json === "function") {
      try {
        data = await res.json();
      } catch {
        data = null;
      }
    } else if (typeof res.text === "function") {
      try {
        const text = await res.text();
        data = text ? JSON.parse(text) : null;
      } catch {
        data = null;
      }
    }

    const msgRateLimited =
      status === 403 && typeof data?.message === "string" && /rate limit/i.test(data.message);

    return {
      ok: status >= 200 && status < 300,
      status,
      data,
      isRateLimited: isRateLimited || msgRateLimited,
      reset,
    };
  } catch (err) {
    if (err?.name === "AbortError") {
      return { ok: false, status: 0, data: null, isRateLimited: false, reset: null, error: "TIMEOUT" };
    }
    return {
      ok: false,
      status: 0,
      data: null,
      isRateLimited: false,
      reset: null,
      error: err?.message || "NETWORK_ERROR",
    };
  } finally {
    clearTimeout(timer);
  }
}

export function classifyLicense(licenseObj) {
  if (!licenseObj || !licenseObj.spdx_id) {
    return { licenseSpdx: null, licenseCategory: "none" };
  }
  const spdx = String(licenseObj.spdx_id).trim();
  if (!spdx) return { licenseSpdx: null, licenseCategory: "none" };
  if (spdx === "NOASSERTION" || spdx === "OTHER") {
    return { licenseSpdx: spdx, licenseCategory: "custom" };
  }
  if (PERMISSIVE_LICENSES.has(spdx)) {
    return { licenseSpdx: spdx, licenseCategory: "permissive" };
  }
  if (WEAK_COPYLEFT_LICENSES.has(spdx)) {
    return { licenseSpdx: spdx, licenseCategory: "weak-copyleft" };
  }
  if (STRONG_COPYLEFT_LICENSES.has(spdx)) {
    return { licenseSpdx: spdx, licenseCategory: "copyleft" };
  }
  return { licenseSpdx: spdx, licenseCategory: "unknown" };
}

export function classifyMaintenanceStatus(repo, commitsLast90d, nowMs = Date.now()) {
  if (repo?.archived === true) {
    return { maintenanceStatus: "archived", daysSinceLastPush: daysBetween(repo?.pushed_at || repo?.updated_at, nowMs) };
  }
  const days = daysBetween(repo?.pushed_at || repo?.updated_at, nowMs);
  if (days === null) {
    return { maintenanceStatus: "stale", daysSinceLastPush: null };
  }
  if (days <= 45 || commitsLast90d >= 3) {
    return { maintenanceStatus: "active", daysSinceLastPush: days };
  }
  if (days <= 180) {
    return { maintenanceStatus: "slowing", daysSinceLastPush: days };
  }
  return { maintenanceStatus: "stale", daysSinceLastPush: days };
}

function daysBetween(isoDate, nowMs) {
  if (!isoDate) return null;
  const ts = Date.parse(isoDate);
  if (!Number.isFinite(ts)) return null;
  return Math.max(0, Math.round((nowMs - ts) / MS_PER_DAY));
}

export function computeBusFactor(contributors) {
  if (!Array.isArray(contributors) || contributors.length === 0) {
    return { busFactorRisk: "unknown", topContributorSharePct: null };
  }
  const counts = contributors
    .map((c) => (typeof c?.contributions === "number" && c.contributions > 0 ? c.contributions : 0))
    .filter((n) => n > 0)
    .sort((a, b) => b - a);

  if (counts.length === 0) {
    return { busFactorRisk: "unknown", topContributorSharePct: null };
  }
  const total = counts.reduce((acc, n) => acc + n, 0);
  const topSharePct = Math.round((counts[0] / total) * 1000) / 10;

  let busFactorRisk = "low";
  if (counts.length === 1 || topSharePct >= 80) busFactorRisk = "critical";
  else if (topSharePct >= 60) busFactorRisk = "high";
  else if (topSharePct >= 40) busFactorRisk = "medium";

  return { busFactorRisk, topContributorSharePct: topSharePct };
}

export function computeReleaseCadenceDays(releases) {
  if (!Array.isArray(releases)) return { releaseCadenceDays: null, releasesCount: 0 };
  const timestamps = releases
    .filter((r) => r && r.draft !== true)
    .map((r) => Date.parse(r.published_at || r.created_at || ""))
    .filter((ts) => Number.isFinite(ts))
    .sort((a, b) => b - a);

  const releasesCount = timestamps.length;
  if (releasesCount < 2) {
    return { releaseCadenceDays: null, releasesCount };
  }

  const intervals = [];
  for (let i = 0; i < timestamps.length - 1; i += 1) {
    intervals.push(Math.max(0, (timestamps[i] - timestamps[i + 1]) / MS_PER_DAY));
  }
  intervals.sort((a, b) => a - b);
  const mid = Math.floor(intervals.length / 2);
  const median = intervals.length % 2 === 1 ? intervals[mid] : (intervals[mid - 1] + intervals[mid]) / 2;
  return { releaseCadenceDays: Math.round(median * 10) / 10, releasesCount };
}

export function computeGrade(score) {
  if (score >= 90) return "A+";
  if (score >= 80) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

function buildRecommendation({ healthScore, maintenanceStatus, busFactorRisk, licenseCategory }) {
  if (maintenanceStatus === "archived") {
    return "avoid: repository is archived and no longer maintained";
  }
  if (licenseCategory === "none") {
    return "avoid: no license declared (all rights reserved by default)";
  }
  if (licenseCategory === "copyleft") {
    return "adopt-with-review: strong copyleft license may require source disclosure";
  }
  if (maintenanceStatus === "stale") {
    return "caution: repository appears stale (>180 days without pushes)";
  }
  if (busFactorRisk === "critical") {
    return "caution: critical single-maintainer bus-factor concentration";
  }
  if (healthScore >= 80 && licenseCategory === "permissive") {
    return "adopt: healthy, actively maintained permissive repository";
  }
  if (healthScore >= 65) {
    return "adopt-with-review: solid health score; verify specific risk signals";
  }
  return "caution: review maintenance, license, and governance gaps before adopting";
}

export function scoreRepository({
  parsedRepo,
  repoData,
  releases,
  commits,
  contributors,
  communityProfile,
  partialWarnings = [],
  nowMs = Date.now(),
}) {
  const warnings = [...partialWarnings];

  const stars = Number.isFinite(repoData?.stargazers_count) ? repoData.stargazers_count : 0;
  const forks = Number.isFinite(repoData?.forks_count) ? repoData.forks_count : 0;
  const openIssues = Number.isFinite(repoData?.open_issues_count) ? repoData.open_issues_count : 0;
  const watchers = Number.isFinite(repoData?.subscribers_count)
    ? repoData.subscribers_count
    : Number.isFinite(repoData?.watchers_count)
      ? repoData.watchers_count
      : 0;
  const commitsLast90d = Array.isArray(commits) ? commits.length : 0;
  const archived = repoData?.archived === true;
  const isFork = repoData?.fork === true;

  const { maintenanceStatus, daysSinceLastPush } = classifyMaintenanceStatus(repoData, commitsLast90d, nowMs);
  const { busFactorRisk, topContributorSharePct } = computeBusFactor(contributors);
  const { licenseSpdx, licenseCategory } = classifyLicense(repoData?.license);
  const { releaseCadenceDays, releasesCount } = computeReleaseCadenceDays(releases);

  const files = communityProfile?.files || {};
  const hasSecurityPolicy = Boolean(files.security);
  const hasCodeOfConduct = Boolean(files.code_of_conduct);
  const hasContributing = Boolean(files.contributing);
  const openIssuesPerStar = stars > 0 ? Math.round((openIssues / stars) * 1000) / 1000 : 0;

  let score = 0;

  // 1. Maintenance activity (35 pts)
  if (maintenanceStatus === "archived") {
    score += 0;
    warnings.push("archived_repo: read-only archived repository");
  } else if (maintenanceStatus === "active") {
    score += 28;
    if (commitsLast90d >= 10) score += 7;
    else if (commitsLast90d >= 4) score += 4;
    else if (commitsLast90d >= 1) score += 2;
  } else if (maintenanceStatus === "slowing") {
    score += 18;
    warnings.push(`slowing_maintenance: last push ${daysSinceLastPush}d ago`);
  } else {
    score += 5;
    warnings.push(`stale_repo: last push ${daysSinceLastPush ?? "unknown"}d ago`);
  }

  // 2. Bus factor / contributor diversity (20 pts)
  const busPts = { low: 20, medium: 15, high: 8, critical: 3, unknown: 10 };
  score += busPts[busFactorRisk];
  if (busFactorRisk === "critical") {
    warnings.push(`bus_factor_critical: top contributor holds ${topContributorSharePct}% of sampled commits`);
  } else if (busFactorRisk === "high") {
    warnings.push(`bus_factor_high: top contributor holds ${topContributorSharePct}% of sampled commits`);
  }

  // 3. License clarity & commercial friendliness (20 pts)
  const licPts = { permissive: 20, "weak-copyleft": 14, custom: 8, unknown: 8, copyleft: 5, none: 0 };
  score += licPts[licenseCategory];
  if (licenseCategory === "copyleft") {
    warnings.push(`copyleft_license: ${licenseSpdx} may require source disclosure`);
  } else if (licenseCategory === "none") {
    warnings.push("no_license: all rights reserved by default");
  } else if (licenseCategory === "custom") {
    warnings.push(`custom_license: ${licenseSpdx} requires manual legal review`);
  }

  // 4. Release cadence (10 pts)
  if (releaseCadenceDays !== null && releaseCadenceDays <= 60) score += 10;
  else if (releaseCadenceDays !== null && releaseCadenceDays <= 180) score += 7;
  else if (releaseCadenceDays !== null) score += 4;
  else if (releasesCount === 1) score += 3;
  else score += 1;

  // 5. Security & governance posture (15 pts, -5 high open-issue ratio penalty)
  if (hasSecurityPolicy) score += 6;
  else warnings.push("missing_security_policy: no SECURITY.md detected");
  if (hasCodeOfConduct) score += 3;
  if (hasContributing) score += 3;
  if (!isFork) score += 3;
  else warnings.push("fork_repo: repository is a fork");

  if (stars >= 50 && openIssuesPerStar > 0.25) {
    score -= 5;
    warnings.push(`high_issue_ratio: openIssues/stars=${openIssuesPerStar}`);
  }

  if (archived && score > 25) {
    score = 25;
  }

  const healthScore = Math.max(0, Math.min(100, Math.round(score)));
  const grade = computeGrade(healthScore);
  const recommendation = buildRecommendation({
    healthScore,
    maintenanceStatus,
    busFactorRisk,
    licenseCategory,
  });

  return {
    repo: parsedRepo.fullName,
    url: parsedRepo.url,
    healthScore,
    grade,
    maintenanceStatus,
    busFactorRisk,
    topContributorSharePct,
    licenseSpdx,
    licenseCategory,
    releaseCadenceDays,
    metrics: {
      stars,
      forks,
      openIssues,
      watchers,
      commitsLast90d,
      releasesCount,
      daysSinceLastPush,
    },
    securitySignals: {
      archived,
      isFork,
      hasSecurityPolicy,
      hasCodeOfConduct,
      hasContributing,
      openIssuesPerStar,
    },
    warnings: warnings.slice(0, 8),
    recommendation,
  };
}

function renderMarkdown(card) {
  const lines = [
    `### GitHub Intel: ${card.repo} — **${card.healthScore}/100 (${card.grade})**`,
    `Status: ${card.maintenanceStatus} | Bus Factor: ${card.busFactorRisk}${card.topContributorSharePct !== null ? ` (${card.topContributorSharePct}%)` : ""} | License: ${card.licenseSpdx || "NONE"} (${card.licenseCategory})`,
    `Stars: ${card.metrics.stars} | Forks: ${card.metrics.forks} | 90d Commits: ${card.metrics.commitsLast90d} | Cadence: ${card.releaseCadenceDays !== null ? `${card.releaseCadenceDays}d` : "n/a"}`,
    `Security: SECURITY.md=${card.securitySignals.hasSecurityPolicy} | Fork=${card.securitySignals.isFork} | Archived=${card.securitySignals.archived}`,
    `**Verdict:** ${card.recommendation}`,
  ];
  if (card.warnings.length > 0) {
    lines.push(`**Warnings:** ${card.warnings.slice(0, 3).join("; ")}`);
  }
  return lines.join("\n");
}

function byteLen(obj) {
  return Buffer.byteLength(JSON.stringify(obj), "utf8");
}

export function enforceBudget(card, maxBytes = MAX_OUTPUT_BYTES) {
  let guard = 0;
  while (byteLen(card) > maxBytes && guard < 100) {
    guard += 1;
    if (card.warnings.length > 2) {
      card.warnings.pop();
    } else if (card.tokenOptimizedMarkdown && card.tokenOptimizedMarkdown.length > 100) {
      card.tokenOptimizedMarkdown = `${card.tokenOptimizedMarkdown.slice(0, card.tokenOptimizedMarkdown.length - 80)}...`;
    } else if (card.recommendation && card.recommendation.length > 60) {
      card.recommendation = `${card.recommendation.slice(0, card.recommendation.length - 20)}...`;
    } else {
      break;
    }
  }
  return card;
}

/**
 * Fetches GitHub REST API data for a single validated repository and returns a <2.5 KB scorecard.
 * Throws RepoValidationError on unsafe/malformed inputs, or GitHubApiError on primary 404/rate-limit.
 */
export async function auditGitHubRepo(rawRepo, options = {}) {
  const parsedRepo = parseGitHubRepo(rawRepo);
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const nowMs = options.nowMs ?? Date.now();
  const githubToken = typeof options.githubToken === "string" ? options.githubToken.trim() : "";

  const headers = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "apify-mcp-github-repo-intel/1.0 (+https://github.com/AideaFuture)",
  };
  if (githubToken) {
    headers.Authorization = `Bearer ${githubToken}`;
  }

  const urls = buildGitHubApiUrls(parsedRepo, nowMs);
  const reqOpts = { fetchImpl, headers, timeoutMs };

  const primary = await fetchGitHubJson(urls.repo, reqOpts);
  if (!primary.ok) {
    if (primary.status === 404) {
      throw new GitHubApiError("NOT_FOUND", `Repository not found: ${parsedRepo.fullName}`, { status: 404 });
    }
    if (primary.isRateLimited) {
      throw new GitHubApiError(
        "RATE_LIMITED",
        `GitHub API rate limit reached while querying ${parsedRepo.fullName}${primary.reset ? ` (reset=${primary.reset})` : ""}`,
        { status: primary.status, rateLimitReset: primary.reset },
      );
    }
    throw new GitHubApiError(
      primary.error === "TIMEOUT" ? "TIMEOUT" : "API_ERROR",
      `Failed to fetch ${parsedRepo.fullName} (HTTP ${primary.status || "ERR"})`,
      { status: primary.status },
    );
  }

  const [releasesRes, commitsRes, contributorsRes, communityRes] = await Promise.all([
    fetchGitHubJson(urls.releases, reqOpts),
    fetchGitHubJson(urls.commits, reqOpts),
    fetchGitHubJson(urls.contributors, reqOpts),
    fetchGitHubJson(urls.communityProfile, reqOpts),
  ]);

  const partialWarnings = [];
  const unwrapArray = (res, label) => {
    if (res.ok && Array.isArray(res.data)) return res.data;
    if (res.status === 204 || res.status === 409) return []; // Empty repo or no content
    partialWarnings.push(`partial_data: ${label} unavailable (HTTP ${res.status || res.error || "ERR"})`);
    return [];
  };

  const releases = unwrapArray(releasesRes, "releases");
  const commits = unwrapArray(commitsRes, "commits");
  const contributors = unwrapArray(contributorsRes, "contributors");

  let communityProfile = null;
  if (communityRes.ok && communityRes.data && typeof communityRes.data === "object") {
    communityProfile = communityRes.data;
  } else {
    partialWarnings.push(`partial_data: community_profile unavailable (HTTP ${communityRes.status || communityRes.error || "ERR"})`);
  }

  const scorecard = scoreRepository({
    parsedRepo,
    repoData: primary.data || {},
    releases,
    commits,
    contributors,
    communityProfile,
    partialWarnings,
    nowMs,
  });

  if (options.includeMarkdownSummary !== false) {
    scorecard.tokenOptimizedMarkdown = renderMarkdown(scorecard);
  }

  return enforceBudget(scorecard);
}
