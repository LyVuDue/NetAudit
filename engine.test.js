"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { auditCiscoConfig, renderHtmlReport, generateRemediationScript, compareConfigs, auditFleetDirectory } = require("./engine");
const { safeFilename } = require("./server");

test("detects Orphaned ACL (L3-4.3), ACL Shadowing (L3-4.4), and audits multi-device Fleet directory", () => {
  const shadowedCfg = [
    "hostname R-EDGE",
    "access-list 110 permit ip any any log",
    "access-list 110 deny tcp any any eq 23",
  ].join("\n");
  const r = auditCiscoConfig(shadowedCfg);
  const ids = new Set(r.findings.map((f) => f.id));
  assert.ok(ids.has("L3-4.3"), "Must flag unbound Orphaned ACL 110");
  assert.ok(ids.has("L3-4.4"), "Must flag shadowed deny rule below permit ip any any");

  const fleet = auditFleetDirectory(path.join(__dirname, "samples"));
  assert.equal(fleet.deviceCount, 2);
  assert.ok(fleet.averageScore >= 40 && fleet.averageScore <= 60);
});

test("generateRemediationScript builds ready-to-apply IOS hardening script and compareConfigs tracks improvements", () => {
  const vuln = fs.readFileSync(path.join(__dirname, "samples", "vulnerable-switch.cfg"), "utf8");
  const hard = fs.readFileSync(path.join(__dirname, "samples", "hardened-core.cfg"), "utf8");
  const script = generateRemediationScript(auditCiscoConfig(vuln));
  assert.ok(script.includes("configure terminal"));
  assert.ok(script.includes("write memory"));
  assert.ok(script.includes("ip ssh version 2"));

  const diff = compareConfigs(vuln, hard);
  assert.ok(diff.scoreDelta > 70);
  assert.ok(diff.fixed.length >= 15);
  assert.equal(diff.regressions.length, 0);
});

test("safeFilename prevents HTTP header injection in Content-Disposition", () => {
  assert.equal(safeFilename('SW-1"\r\nX-Evil: 1'), "SW-1___X-Evil__1");
  assert.equal(safeFilename("CORE-R1.ute"), "CORE-R1.ute");
});

test("CIS-1.6 accepts valid single-argument exec-timeout and 0 30 seconds", () => {
  const cfg = [
    "hostname R1",
    "enable algorithm-type scrypt secret StrongSecret2026!",
    "line con 0",
    " exec-timeout 5",
    "line vty 0 4",
    " transport input ssh",
    " exec-timeout 0 30",
    "line vty 5 15",
    " transport input none",
    " exec-timeout 5 0",
  ].join("\n");
  const report = auditCiscoConfig(cfg);
  assert.ok(report.passed.some((p) => p.id === "CIS-1.1"), "CIS-1.1 must accept enable algorithm-type scrypt secret");
  assert.ok(report.passed.some((p) => p.id === "CIS-1.4"), "CIS-1.4 must accept transport input none on unused VTY lines");
  assert.ok(report.passed.some((p) => p.id === "CIS-1.6"));
});

test("multi-line banner body text is not misparsed as active IOS commands", () => {
  const base = fs.readFileSync(path.join(__dirname, "samples", "hardened-core.cfg"), "utf8");
  const withTrickyBanner = base.replace(
    "CANH BAO: He thong noi bo congty.ute. Truy cap trai phep bi nghiem cam!",
    "enable password weak\nsnmp-server community public RO\nip http server"
  );
  const report = auditCiscoConfig(withTrickyBanner);
  assert.equal(report.score, 100);
});

test("Vulnerable switch scores low and detects Critical/High findings", () => {
  const cfg = fs.readFileSync(path.join(__dirname, "samples", "vulnerable-switch.cfg"), "utf8");
  const report = auditCiscoConfig(cfg);
  assert.equal(report.meta.hostname, "SW-BRANCH-VULN");
  assert.equal(report.meta.deviceType, "Cisco Switch (L2/L3)");
  assert.ok(report.score < 30, `Expected low score, got ${report.score}`);
  assert.ok(report.counts.CRITICAL >= 4, "Should catch enable password, SSHv2, Telnet, weak SNMP");
  const ids = report.findings.map((f) => f.id);
  assert.ok(ids.includes("CIS-1.1"));
  assert.ok(ids.includes("CIS-1.4"));
  assert.ok(ids.includes("CIS-2.1"));
  assert.ok(ids.includes("L2-3.1"));
  assert.ok(ids.includes("L2-3.2"));
});

test("Hardened enterprise CORE scores A+ (100/100)", () => {
  const cfg = fs.readFileSync(path.join(__dirname, "samples", "hardened-core.cfg"), "utf8");
  const report = auditCiscoConfig(cfg);
  assert.equal(report.meta.hostname, "CORE-ENTERPRISE-HARDENED");
  assert.equal(report.score, 100);
  assert.equal(report.grade, "A+");
  assert.equal(report.findings.length, 0);
});

test("HTML executive report renders cleanly with hostname and score", () => {
  const cfg = fs.readFileSync(path.join(__dirname, "samples", "vulnerable-switch.cfg"), "utf8");
  const report = auditCiscoConfig(cfg);
  const html = renderHtmlReport(report);
  assert.ok(html.includes("SW-BRANCH-VULN"));
  assert.ok(html.includes("CIS Benchmark Score"));
});
