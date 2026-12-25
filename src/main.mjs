/**
 * Apify Actor entrypoint for `apify-mcp-github-repo-intel`.
 * Bills custom PPE event `repo-intel-audited` ($0.01) ONLY after a valid repository scorecard
 * is computed & pushed (invalid inputs, 404s, and rate-limited primary lookups are never billed).
 */

import { DEFAULT_TIMEOUT_MS, auditGitHubRepo } from "./intel-scorer.mjs";

export const CHARGE_EVENT_AUDITED = "repo-intel-audited";
export const CHARGE_EVENT_ACTOR_START = "actor-start";

export const DEFAULT_LOCAL_INPUT = Object.freeze({
  repos: ["apify/apify-sdk-js"],
  timeoutMs: DEFAULT_TIMEOUT_MS,
  includeMarkdownSummary: true,
});

export async function runGitHubRepoIntel(rawInput, deps = {}) {
  const input = {
    repos: Array.isArray(rawInput?.repos) ? rawInput.repos : [],
    githubToken: typeof rawInput?.githubToken === "string" ? rawInput.githubToken : "",
    timeoutMs: rawInput?.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    includeMarkdownSummary: rawInput?.includeMarkdownSummary !== false,
  };

  if (input.repos.length === 0) {
    throw new Error("Input 'repos' must be a non-empty array of 'owner/repo' or 'https://github.com/owner/repo'");
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const log = deps.log || console;
  const audit = deps.auditGitHubRepo || auditGitHubRepo;

  if (deps.chargeActorStart) {
    try {
      const startCharge = await charge({ eventName: CHARGE_EVENT_ACTOR_START, count: 1 });
      if (startCharge?.eventChargeLimitReached) {
        return { results: [], errors: [], chargedCount: 0, limitReached: true };
      }
    } catch {
      // Synthetic apify-actor-start may be active in Apify Console instead.
    }
  }

  const results = [];
  const errors = [];
  let chargedCount = 0;
  let limitReached = false;

  for (const rawRepo of input.repos) {
    try {
      const scorecard = await audit(rawRepo, {
        githubToken: input.githubToken,
        timeoutMs: input.timeoutMs,
        includeMarkdownSummary: input.includeMarkdownSummary,
        fetchImpl: deps.fetchImpl,
        nowMs: deps.nowMs,
      });

      await pushData(scorecard);
      results.push(scorecard);

      const chargeRes = await charge({ eventName: CHARGE_EVENT_AUDITED, count: 1 });
      chargedCount += 1;
      if (chargeRes?.eventChargeLimitReached) {
        limitReached = true;
        log.info?.(`[github-intel] Charge limit reached after ${chargedCount} repo(s); stopping cleanly.`);
        break;
      }
    } catch (err) {
      const rec = {
        repo: String(rawRepo),
        errorCode: err?.code || "ERROR",
        errorMessage: err?.message || String(err),
      };
      errors.push(rec);
      log.warn?.(`[github-intel] Skipped ${rec.repo} (${rec.errorCode}): ${rec.errorMessage}`);
    }
  }

  return { results, errors, chargedCount, limitReached };
}

async function main() {
  if (process.argv.includes("--local")) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const summary = await runGitHubRepoIntel(input, {
      pushData: async (item) => console.log(JSON.stringify(item, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] audited=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount}`,
    );
    if (summary.results.length === 0 && summary.errors.length > 0) process.exitCode = 1;
    return;
  }

  const { Actor } = await import("apify");
  await Actor.init();
  try {
    const input = (await Actor.getInput()) || DEFAULT_LOCAL_INPUT;
    const summary = await runGitHubRepoIntel(input, {
      pushData: (item) => Actor.pushData(item),
      charge: ({ eventName, count }) => Actor.charge({ eventName, count }),
      chargeActorStart: process.env.PPE_CHARGE_ACTOR_START === "1",
      log: {
        info: (m) => console.log(m),
        warn: (m) => console.warn(m),
      },
    });
    console.log(
      `[done] audited=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount} limitReached=${summary.limitReached}`,
    );
  } finally {
    await Actor.exit();
  }
}

const invokedDirectly =
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop());

if (invokedDirectly) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
