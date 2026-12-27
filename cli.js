#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const { auditCiscoConfig, renderHtmlReport } = require("./engine");

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    console.log("Usage: node cli.js <cisco-config.txt> [--json] [--html report.html] [--min-score 80]");
    process.exit(0);
  }

  const filePath = args[0];
  if (!fs.existsSync(filePath)) {
    console.error(`[ERROR] File not found: ${filePath}`);
    process.exit(3);
  }

  const asJson = args.includes("--json");
  const htmlIdx = args.indexOf("--html");
  const htmlOut = htmlIdx !== -1 ? args[htmlIdx + 1] : null;
  const minIdx = args.indexOf("--min-score");
  const minScore = minIdx !== -1 ? Number(args[minIdx + 1]) : 75;

  const raw = fs.readFileSync(filePath, "utf8");
  const report = auditCiscoConfig(raw);

  if (htmlOut) {
    fs.writeFileSync(htmlOut, renderHtmlReport(report), "utf8");
  }

  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\n=== NetAudit Pro — ${report.meta.hostname} (${report.meta.deviceType}) ===`);
    console.log(`Score: ${report.score}/100 (Grade ${report.grade}) | Critical: ${report.counts.CRITICAL}, High: ${report.counts.HIGH}, Medium: ${report.counts.MEDIUM}, Low: ${report.counts.LOW}, Pass: ${report.counts.PASS}`);
    for (const f of report.findings) {
      console.log(`  [${f.severity}] ${f.id} (${f.cis}): ${f.title}`);
    }
    if (htmlOut) console.log(`\nHTML Report saved: ${path.resolve(htmlOut)}`);
  }

  process.exit(report.score < minScore ? 2 : 0);
}

main();
