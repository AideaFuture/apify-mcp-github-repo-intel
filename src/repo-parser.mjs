/**
 * Strict GitHub repository input parser & validator.
 * Accepts ONLY:
 *   - `owner/repo`
 *   - `https://github.com/owner/repo` (optional trailing `/` or `.git`)
 * Prevents SSRF, host spoofing, credential injection, query/fragment smuggling,
 * path traversal (`..`), percent-encoded segments, and control characters.
 */

export const GITHUB_API_ORIGIN = "https://api.github.com";

const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
// Rejects ASCII control characters and whitespace anywhere in the raw input.
const UNSAFE_CHARS_RE = /[\u0000-\u001f\u007f\\\s?#]/;

export class RepoValidationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "RepoValidationError";
    this.code = code;
  }
}

function validateSegmentPair(ownerRaw, repoRaw, originalInput) {
  let owner = String(ownerRaw ?? "");
  let repo = String(repoRaw ?? "");

  if (repo.endsWith(".git")) {
    repo = repo.slice(0, -4);
  }

  if (!owner || !repo) {
    throw new RepoValidationError("INVALID_REPO", `Invalid GitHub repository: ${originalInput}`);
  }
  if (owner.includes("%") || repo.includes("%")) {
    throw new RepoValidationError("PATH_INJECTION", `Percent-encoded characters are forbidden: ${originalInput}`);
  }
  if (!OWNER_RE.test(owner)) {
    throw new RepoValidationError("INVALID_OWNER", `Invalid GitHub owner '${owner}'`);
  }
  if (
    !REPO_RE.test(repo) ||
    repo === "." ||
    repo === ".." ||
    repo.includes("..") ||
    repo.startsWith(".") ||
    repo.endsWith(".")
  ) {
    throw new RepoValidationError("INVALID_REPO_NAME", `Invalid GitHub repository name '${repo}'`);
  }

  return {
    owner,
    repo,
    fullName: `${owner}/${repo}`,
    url: `https://github.com/${owner}/${repo}`,
  };
}

/**
 * Parses and strictly validates a GitHub repository identifier.
 * @param {string} rawInput
 * @returns {{ owner: string, repo: string, fullName: string, url: string }}
 */
export function parseGitHubRepo(rawInput) {
  if (typeof rawInput !== "string") {
    throw new RepoValidationError("INVALID_REPO", "Repository identifier must be a string");
  }
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new RepoValidationError("INVALID_REPO", "Repository identifier cannot be empty");
  }
  if (UNSAFE_CHARS_RE.test(trimmed)) {
    throw new RepoValidationError("PATH_INJECTION", `Unsafe characters in repository input: ${trimmed}`);
  }

  if (trimmed.includes("://")) {
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new RepoValidationError("INVALID_URL", `Malformed URL: ${trimmed}`);
    }
    if (parsed.protocol !== "https:") {
      throw new RepoValidationError("BLOCKED_SCHEME", `Only https://github.com URLs are allowed (got ${parsed.protocol})`);
    }
    if (parsed.username || parsed.password) {
      throw new RepoValidationError("BLOCKED_CREDENTIALS", "Embedded URL credentials are forbidden");
    }
    if (parsed.port) {
      throw new RepoValidationError("BLOCKED_PORT", "Custom URL ports are forbidden");
    }
    const host = parsed.hostname.toLowerCase();
    if (host !== "github.com" && host !== "www.github.com") {
      throw new RepoValidationError("BLOCKED_HOST", `Only github.com is allowed (got ${host})`);
    }
    if (parsed.search || parsed.hash) {
      throw new RepoValidationError("PATH_INJECTION", "Query strings and fragments are forbidden");
    }
    const parts = parsed.pathname.replace(/^\/+|\/+$/g, "").split("/");
    if (parts.length !== 2) {
      throw new RepoValidationError(
        "INVALID_REPO_PATH",
        `Expected https://github.com/owner/repo path, got '${parsed.pathname}'`,
      );
    }
    return validateSegmentPair(parts[0], parts[1], trimmed);
  }

  // Reject bare scheme attempts such as `javascript:alert(1)` or `file:/etc/passwd`
  if (trimmed.includes(":")) {
    throw new RepoValidationError("BLOCKED_SCHEME", `Unexpected scheme/colon in input: ${trimmed}`);
  }

  const parts = trimmed.replace(/^\/+|\/+$/g, "").split("/");
  if (trimmed.startsWith("/") || parts.length !== 2) {
    throw new RepoValidationError("INVALID_REPO", `Expected 'owner/repo' or 'https://github.com/owner/repo', got '${trimmed}'`);
  }

  return validateSegmentPair(parts[0], parts[1], trimmed);
}

/**
 * Builds canonical allowlisted GitHub REST API URLs for a validated repo descriptor.
 */
export function buildGitHubApiUrls({ owner, repo }, nowMs = Date.now()) {
  const safeOwner = encodeURIComponent(owner);
  const safeRepo = encodeURIComponent(repo);
  const base = `${GITHUB_API_ORIGIN}/repos/${safeOwner}/${safeRepo}`;
  const sinceIso = new Date(nowMs - 90 * 86_400_000).toISOString();
  return {
    repo: base,
    releases: `${base}/releases?per_page=10`,
    commits: `${base}/commits?per_page=30&since=${encodeURIComponent(sinceIso)}`,
    contributors: `${base}/contributors?per_page=10&anon=false`,
    communityProfile: `${base}/community/profile`,
  };
}
