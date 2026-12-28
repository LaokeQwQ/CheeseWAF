#!/usr/bin/env node
/**
 * Fail CI on high/critical npm audit findings, with an explicit allowlist.
 *
 * Allowlisted advisories must include:
 *  - why the risk is accepted for CheeseWAF today
 *  - the follow-up that removes the allowlist entry
 *
 * Currently empty: the React Router 8 migration removed the last exception.
 */
import { spawnSync } from "node:child_process";

/** @type {Record<string, { reason: string; followUp: string }>} */
const ALLOWLIST = {};

function runNpmAudit() {
  const options = { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 16 * 1024 * 1024 };
  // Windows ships npm as a .cmd shim. Only pass a constant command to the shell.
  return process.platform === "win32"
    ? spawnSync("npm audit --json --include=dev", { ...options, shell: true })
    : spawnSync("npm", ["audit", "--json", "--include=dev"], options);
}

function evaluateAudit({ status, stdout, error }) {
  // Exit 1 can mean findings OR a registry error. Only accept a complete report.
  if (error || (status !== 0 && status !== 1)) {
    throw new Error(`npm audit failed to run (${error?.code ?? status ?? "interrupted"})`);
  }
  let report;
  try {
    report = JSON.parse(stdout);
  } catch {
    throw new Error("npm audit produced invalid JSON");
  }
  const vulns = report?.vulnerabilities;
  if (report?.error || !vulns || typeof vulns !== "object" || Array.isArray(vulns)
    || (status === 1 && Object.keys(vulns).length === 0)) {
    throw new Error("npm audit did not return a usable report");
  }
  const blocking = [];
  const allowed = [];

  for (const [name, entry] of Object.entries(vulns)) {
    const severity = String(entry?.severity ?? "").toLowerCase();
    if (!["info", "low", "moderate", "high", "critical"].includes(severity)) {
      throw new Error("npm audit reported an invalid severity");
    }
    if (severity !== "high" && severity !== "critical") {
      continue;
    }
    const via = Array.isArray(entry.via) ? entry.via : [];
    const ghsas = via
      .map((item) => (typeof item === "object" && item ? item.url || item.source || item.title : item))
      .filter(Boolean)
      .map(String);

    const ids = new Set();
    for (const item of via) {
      if (typeof item === "object" && item) {
        if (item.url && String(item.url).includes("GHSA-")) {
          const m = String(item.url).match(/GHSA-[a-z0-9-]+/i);
          if (m) ids.add(m[0].toUpperCase());
        }
        if (item.source && String(item.source).startsWith("GHSA-")) {
          ids.add(String(item.source).toUpperCase());
        }
      }
    }
    // Also parse advisory strings
    for (const g of ghsas) {
      const m = String(g).match(/GHSA-[a-z0-9-]+/i);
      if (m) ids.add(m[0].toUpperCase());
    }

    if (ids.size === 0) {
      // Nested "via" entries may only name a parent package (no GHSA object).
      blocking.push({ name, severity, ids: ["(no-ghsa)"], via: ghsas });
      continue;
    }

    const allAllowed = [...ids].every((id) => ALLOWLIST[id.toUpperCase()]);
    if (allAllowed) {
      allowed.push({ name, severity, ids: [...ids] });
      continue;
    }
    blocking.push({ name, severity, ids: [...ids], via: ghsas });
  }

  return { allowed, blocking };
}

function main() {
  const { allowed, blocking } = evaluateAudit(runNpmAudit());
  if (allowed.length) {
    console.log("Allowed high/critical findings (documented):");
    for (const item of allowed) {
      for (const id of item.ids) {
        const meta = ALLOWLIST[String(id).toUpperCase()];
        if (meta) {
          console.log(`- ${item.name} ${id}: ${meta.reason}`);
          console.log(`  follow-up: ${meta.followUp}`);
        }
      }
    }
  }

  if (blocking.length) {
    console.error("Blocking high/critical npm audit findings:");
    for (const item of blocking) {
      console.error(`- ${item.name} (${item.severity}) ids=${item.ids.join(",")}`);
    }
    return 1;
  }

  console.log("web npm audit gate passed (no unallowlisted high/critical).");
  return 0;
}

try {
  process.exitCode = main();
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
