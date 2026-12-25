# MCP GitHub Repo Health, Bus-Factor & Supply-Chain Intel

> **Should your AI coding agent adopt this dependency?**
> Zero-browser (**`<1s`**), SSRF-immune Apify Actor & MCP tool that audits any public GitHub repository for maintenance health, bus-factor concentration, license compliance, release cadence, and supply-chain security signals — returning a compact **`<2.5 KB` JSON scorecard** ready for LLM/MCP context windows.

![Runtime](https://img.shields.io/badge/runtime-zero--browser%20Node.js%2022-emerald)
![Latency](https://img.shields.io/badge/latency-%3C1s%20per%20repo-blue)
![Security](https://img.shields.io/badge/SSRF-immune%20allowlisted%20host-green)
![Payload](https://img.shields.io/badge/output-%3C2.5%20KB%20MCP--ready-purple)
![License](https://img.shields.io/badge/license-MIT-yellow)

---

## What It Audits (100-Point Deterministic Rubric)

| Signal | Points | Details |
| :--- | ---: | :--- |
| Maintenance Activity | **35** | `active` (`<=45d` or `>=3` commits in 90d, up to 35), `slowing` (`46–180d`, 18), `stale` (`>180d`, 5), `archived` (0 & total capped at `<=25`). |
| Bus-Factor Risk | **20** | Concentration of top-10 sampled contributions: `low` (`<40%`, 20), `medium` (`40–59.9%`, 15), `high` (`60–79.9%`, 8), `critical` (single maintainer or `>=80%`, 3), `unknown` (10). |
| License Clarity | **20** | `permissive` (MIT/Apache-2.0/BSD/ISC, 20), `weak-copyleft` (LGPL/MPL/EPL, 14), `custom` / `unknown` (8), `copyleft` (GPL/AGPL/SSPL, 5), `none` (0). |
| Release Cadence | **10** | Median interval between non-draft releases: `<=60d` (10), `61–180d` (7), `>180d` (4), 1 release (3), 0 releases (1). |
| Security & Governance | **15** | `SECURITY.md` (6), `CODE_OF_CONDUCT` (3), `CONTRIBUTING` (3), non-fork (3). High open-issues/stars ratio (`>0.25` at `>=50` stars) incurs `-5`. |

Grades: `A+` (`90–100`), `A` (`80–89`), `B` (`70–79`), `C` (`55–69`), `D` (`40–54`), `F` (`<40`).

---

## Security & Billing Guarantees

- **Zero Path Injection / Zero SSRF**: Strictly accepts `owner/repo` or `https://github.com/owner/repo`. Rejects non-`https` schemes, non-`github.com` hosts, credentials, query/fragment injection, traversal (`..`), percent-encoded slashes, and control characters. All outbound calls target fixed origin `https://api.github.com/repos/{owner}/{repo}`.
- **Graceful Degradation**: If secondary endpoints (`contributors`, `community/profile`, `commits`, `releases`) hit HTTP 403/404/409/204 or timeout, the audit succeeds with a `partial_data` warning instead of failing.
- **Honest Pay-Per-Event Billing**: Invalid inputs, HTTP `404` repos, and rate-limited primary lookups (`403`/`429`) are **never charged**.

---

## Pay-Per-Event Pricing

| Event Name | Description | Price (USD) |
| :--- | :--- | ---: |
| `actor-start` | Lightweight zero-browser Actor initialization | `$0.001` |
| **`repo-intel-audited`** *(primary)* | Per successfully audited GitHub repository returning a `<2.5 KB` JSON scorecard | **`$0.01`** |

---

## Input & Output Example

**Input:**
```json
{
  "repos": ["apify/apify-sdk-js", "https://github.com/sindresorhus/ky"],
  "timeoutMs": 8000,
  "includeMarkdownSummary": true
}
```

*(Pass optional `githubToken` as a secret input to raise GitHub REST API limits from 60/hr to 5,000/hr.)*

**Output (`<2.5 KB` JSON):**
```json
{
  "repo": "acme/awesome-lib",
  "url": "https://github.com/acme/awesome-lib",
  "healthScore": 97,
  "grade": "A+",
  "maintenanceStatus": "active",
  "busFactorRisk": "low",
  "topContributorSharePct": 28,
  "licenseSpdx": "MIT",
  "licenseCategory": "permissive",
  "releaseCadenceDays": 14,
  "metrics": {
    "stars": 12400,
    "forks": 820,
    "openIssues": 42,
    "watchers": 180,
    "commitsLast90d": 24,
    "releasesCount": 6,
    "daysSinceLastPush": 2
  },
  "securitySignals": {
    "archived": false,
    "isFork": false,
    "hasSecurityPolicy": true,
    "hasCodeOfConduct": true,
    "hasContributing": true,
    "openIssuesPerStar": 0.003
  },
  "warnings": [],
  "recommendation": "adopt: healthy, actively maintained permissive repository"
}
```

---

## Connect via Apify MCP Server

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com?actors=aideafuture/apify-mcp-github-repo-intel"
    }
  }
}
```

---

## Local Verification

Core parsing, scoring, fetching, and tests use **pure Node.js 20+ built-ins** with zero external dependencies required locally (`apify` SDK is lazy-imported only in Apify Cloud mode).

```bash
npm run check
npm test
npm run local -- --input='{"repos":["apify/apify-sdk-js"]}'
```

## License

[MIT](./LICENSE) © 2026 AideaFuture
