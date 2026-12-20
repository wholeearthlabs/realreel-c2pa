#!/usr/bin/env node
// Release gate for the web-signer and transcoder services. Reads the open code
// scanning alerts that Trivy raises on the published images
// (.github/workflows/scan-images.yml), and fails when one has been open longer
// than its severity allows and is not in the accepted-risk list: 30 days for
// CRITICAL and HIGH, 90 for MEDIUM, 180 for LOW. A deploy runs it first
// (scripts/deploy-service.sh, GATE=1).
//
// The accepted-risk list is a JSON file outside this repository, named by
// ACCEPTED_VULNERABILITIES: [{ "id": "<CVE or GHSA>", "package": "...",
// "accepted": "YYYY-MM-DD", "reason": "..." }].
//
// Exit codes: 0 pass · 1 overdue alerts · 2 can't read the alerts or the list.
// Token: GITHUB_TOKEN or GH_TOKEN, else `gh auth token`. Only people with write
// access to the repository can read its code scanning alerts.

import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const WINDOW_DAYS = { critical: 30, high: 30, medium: 90, low: 180 };
const REPO = process.env.GITHUB_REPOSITORY ?? "wholeearthlabs/realreel-c2pa";

function fail(message) {
  console.error(message);
  process.exit(2);
}

function token() {
  const env = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (env) return env;
  try {
    return execFileSync("gh", ["auth", "token"], { encoding: "utf8" }).trim();
  } catch {
    fail("No GitHub token: set GITHUB_TOKEN or run `gh auth login`.");
  }
}

function acceptedRisks() {
  const path = process.env.ACCEPTED_VULNERABILITIES;
  if (!path) return [];
  let entries;
  try {
    entries = JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    fail(`Can't read ACCEPTED_VULNERABILITIES (${path}): ${e.message}`);
  }
  for (const e of entries) {
    if (!e.id || !e.package || !e.accepted || !e.reason) fail(`Malformed accepted-risk entry: ${JSON.stringify(e)}`);
  }
  return entries;
}

async function openAlerts() {
  const headers = {
    authorization: `Bearer ${token()}`,
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
  };
  const rows = [];
  let url = `https://api.github.com/repos/${REPO}/code-scanning/alerts?state=open&tool_name=Trivy&per_page=100`;
  while (url) {
    const res = await fetch(url, { headers });
    if (!res.ok) {
      fail(
        `Can't read code scanning alerts for ${REPO}: HTTP ${res.status} ${await res.text()}\n` +
          "If no scan has run yet, run the Scan images workflow first.",
      );
    }
    rows.push(...(await res.json()));
    url = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get("link") ?? "")?.[1];
  }
  return rows;
}

// One vulnerability raises an alert per image and per path. The clock runs from
// the first.
const byKey = new Map();
for (const a of await openAlerts()) {
  const row = {
    id: a.rule.id,
    pkg: /Package: (\S+)/.exec(a.most_recent_instance?.message?.text ?? "")?.[1] ?? "(unknown)",
    severity: a.rule.security_severity_level ?? "critical",
    created_at: a.created_at,
    url: a.html_url,
  };
  const key = `${row.id} ${row.pkg}`;
  const prev = byKey.get(key);
  if (!prev || row.created_at < prev.created_at) byKey.set(key, row);
}

const accepted = acceptedRisks();
const now = Date.now();
let overdue = 0;
let acceptedCount = 0;
for (const row of [...byKey.values()].sort((a, b) => a.created_at.localeCompare(b.created_at))) {
  const age = Math.floor((now - Date.parse(row.created_at)) / 86_400_000);
  const left = (WINDOW_DAYS[row.severity] ?? WINDOW_DAYS.critical) - age;
  if (accepted.some((e) => e.id === row.id && e.package === row.pkg)) {
    acceptedCount += 1;
    console.log(`ACCEPTED   ${row.id}  ${row.pkg}`);
    continue;
  }
  if (left < 0) overdue += 1;
  const state = left < 0 ? "OVERDUE   " : `${String(left).padStart(3)}d left`;
  console.log(`${state}  ${row.id}  ${row.severity.padEnd(8)} ${row.pkg}  ${row.url}`);
}

if (overdue > 0) {
  console.error(
    `\nFAIL: ${overdue} alert(s) open past their window. Fix them, dismiss them with a reason ` +
      "on GitHub, or add them to the accepted-risk list.",
  );
  process.exit(1);
}
console.log(`\nPASS: ${byKey.size - acceptedCount} open, ${acceptedCount} accepted, none overdue.`);
