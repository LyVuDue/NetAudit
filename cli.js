#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { auditCiscoConfig, renderHtmlReport, generateRemediationScript, auditFleetDirectory } = require("./engine");

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    console.log("Usage: node cli.js <cisco-config.txt> [--json] [--html report.html] [--fix hardening.ios] [--min-score 80]\n       node cli.js --fleet <configs-folder> [--json]");
    process.exit(0);
  }

  const asJson = args.includes("--json");
  const isFleet = args.includes("--fleet");
  const used = new Set();
  function getVal(flag) {
    const idx = args.indexOf(flag);
    if (idx === -1 || !args[idx + 1]) return null;
    used.add(idx); used.add(idx + 1);
    return args[idx + 1];
  }
  const htmlOut = getVal("--html");
  const fixOut = getVal("--fix");
  const minStr = getVal("--min-score");
  const minScore = minStr !== null ? Number(minStr) : 75;
  const positional = args.filter((a, i) => !used.has(i) && !a.startsWith("-"));
  const filePath = positional[0];

  if (!filePath || !fs.existsSync(filePath)) {
    console.error(`[ERROR] File not found: ${filePath || "(missing)"}`);
    process.exit(3);
  }

  if (isFleet || fs.statSync(filePath).isDirectory()) {
    const fleet = auditFleetDirectory(filePath);
    if (asJson) console.log(JSON.stringify(fleet, null, 2));
    else {
      console.log(`\n=== NetAudit Fleet Compliance (${fleet.deviceCount} devices) ===`);
      console.log(`Average Score: ${fleet.averageScore}/100 | Total Critical: ${fleet.totalCritical}`);
      for (const d of fleet.devices) {
        console.log(`  [${d.grade}] ${d.score}/100 | ${d.hostname} (${d.file}) — ${d.findingCount} findings`);
      }
    }
    process.exit(fleet.averageScore < minScore ? 2 : 0);
  }

  const raw = fs.readFileSync(filePath, "utf8");
  const report = auditCiscoConfig(raw);

  if (htmlOut) fs.writeFileSync(htmlOut, renderHtmlReport(report), "utf8");
  if (fixOut) fs.writeFileSync(fixOut, generateRemediationScript(report), "utf8");

  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\n=== NetAudit — ${report.meta.hostname} (${report.meta.deviceType}) ===`);
    console.log(`Score: ${report.score}/100 (Grade ${report.grade}) | Critical: ${report.counts.CRITICAL}, High: ${report.counts.HIGH}, Medium: ${report.counts.MEDIUM}, Low: ${report.counts.LOW}, Pass: ${report.counts.PASS}`);
    for (const f of report.findings) {
      console.log(`  [${f.severity}] ${f.id} (${f.cis} / NIST ${f.nist}): ${f.title}`);
    }
    if (htmlOut) console.log(`\nHTML Report saved: ${path.resolve(htmlOut)}`);
    if (fixOut) console.log(`IOS Hardening Script saved: ${path.resolve(fixOut)}`);
  }

  process.exit(report.score < minScore ? 2 : 0);
}

main();
