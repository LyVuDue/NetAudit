"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { auditCiscoConfig, renderHtmlReport, generateRemediationScript, compareConfigs, auditFleetDirectory } = require("./engine");

const HOST = "127.0.0.1";
const PORT = Number(process.env.PORT || 4101);
const SAMPLES_DIR = path.join(__dirname, "samples");

function setSecurityHeaders(res) {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

function sendJson(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function readBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function isLocalOrigin(req, host) {
  const origin = req.headers.origin;
  return !origin || origin === `http://${host}`;
}

function safeFilename(name) {
  return String(name || "device").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 64);
}

const server = http.createServer(async (req, res) => {
  setSecurityHeaders(res);
  const host = req.headers.host || "";
  if (!/^127\.0\.0\.1:\d+$/.test(host)) {
    return sendJson(res, 403, { error: "Local loopback access only" });
  }
  if (req.method === "POST" && !isLocalOrigin(req, host)) {
    return sendJson(res, 403, { error: "Cross-origin POST blocked" });
  }

  try {
    const u = new URL(req.url, `http://${host}`);
    if (req.method === "GET" && u.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(path.join(__dirname, "index.html"), "utf8"));
    }
    if (req.method === "GET" && u.pathname === "/api/samples") {
      const files = fs.existsSync(SAMPLES_DIR) ? fs.readdirSync(SAMPLES_DIR).filter((f) => f.endsWith(".cfg") || f.endsWith(".txt")) : [];
      return sendJson(res, 200, { samples: files });
    }
    if (req.method === "GET" && u.pathname.startsWith("/api/sample/")) {
      const name = path.basename(decodeURIComponent(u.pathname.replace("/api/sample/", "")));
      const fp = path.join(SAMPLES_DIR, name);
      if (!fs.existsSync(fp)) return sendJson(res, 404, { error: "Sample not found" });
      return sendJson(res, 200, { name, content: fs.readFileSync(fp, "utf8") });
    }
    if (req.method === "POST" && u.pathname === "/api/audit") {
      const body = JSON.parse((await readBody(req)) || "{}");
      const report = auditCiscoConfig(body.config || "");
      report.remediationScript = generateRemediationScript(report);
      return sendJson(res, 200, report);
    }
    if (req.method === "POST" && u.pathname === "/api/diff") {
      const body = JSON.parse((await readBody(req)) || "{}");
      return sendJson(res, 200, compareConfigs(body.before || "", body.after || ""));
    }
    if (req.method === "POST" && u.pathname === "/api/fleet") {
      const body = JSON.parse((await readBody(req)) || "{}");
      const rawDir = String(body.path || "").trim().replace(/^["']|["']$/g, "") || SAMPLES_DIR;
      return sendJson(res, 200, auditFleetDirectory(rawDir));
    }
    if (req.method === "POST" && u.pathname === "/api/remediation-script") {
      const body = JSON.parse((await readBody(req)) || "{}");
      const report = auditCiscoConfig(body.config || "");
      const script = generateRemediationScript(report);
      res.writeHead(200, {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": `attachment; filename="Hardening-${safeFilename(report.meta.hostname)}.ios"`,
      });
      return res.end(script);
    }
    if (req.method === "POST" && u.pathname === "/api/export-html") {
      const body = JSON.parse((await readBody(req)) || "{}");
      const report = auditCiscoConfig(body.config || "");
      const html = renderHtmlReport(report);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Disposition": `attachment; filename="NetAudit-${safeFilename(report.meta.hostname)}.html"`,
      });
      return res.end(html);
    }
    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    sendJson(res, 400, { error: err.message });
  }
});

function openBrowser(url) {
  if (process.platform === "win32") {
    const child = spawn("powershell.exe", ["-NoProfile", "-Command", `Start-Process -FilePath '${url}'`], { detached: true, stdio: "ignore", windowsHide: true });
    child.on("error", () => {});
    child.unref();
  }
}

if (require.main === module) {
  const url = `http://${HOST}:${PORT}`;
  server.on("error", (err) => {
    if (err.code === "EADDRINUSE") {
      console.log(`NetAudit is already running at ${url}`);
      if (process.argv.includes("--open")) openBrowser(url);
      process.exit(0);
    }
    throw err;
  });
  server.listen(PORT, HOST, () => {
    console.log(`NetAudit running at ${url}`);
    if (process.argv.includes("--open")) openBrowser(url);
  });
}

module.exports = { server, safeFilename };
