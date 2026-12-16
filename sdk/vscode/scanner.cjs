const { spawn } = require("node:child_process");
const fs = require("node:fs/promises");
const path = require("node:path");

const maxReportBytes = 32 * 1024 * 1024;
const maxDiagnostics = 10000;

function scanWorkspace(root, executable, advisoryDatabase, signal) {
  if (executable !== "sentra" && !path.isAbsolute(executable)) {
    return Promise.reject(new Error("Set Sentra to an absolute executable path or use sentra on PATH."));
  }
  const args = ["fs", "--format", "json"];
  if (advisoryDatabase) {
    args.push("--db", path.resolve(root, advisoryDatabase));
  }
  args.push("--", root);

  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, { cwd: root, shell: false, signal, stdio: ["ignore", "pipe", "ignore"] });
    const chunks = [];
    let size = 0;
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("The Sentra scan timed out."));
    }, 120000);
    child.stdout.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxReportBytes) {
        child.kill("SIGKILL");
        reject(new Error("The Sentra report exceeded the editor limit."));
        return;
      }
      chunks.push(chunk);
    });
    child.on("error", reject);
    child.on("close", (status) => {
      clearTimeout(timer);
      if (status !== 0 && status !== 1) {
        reject(new Error("Sentra could not complete the scan."));
        return;
      }
      try {
        const report = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (report.schema_version !== 1) {
          throw new Error("unsupported schema");
        }
        resolve(report);
      } catch {
        reject(new Error("Sentra returned an invalid report."));
      }
    });
  });
}

function within(root, filename) {
  const relative = path.relative(root, filename);
  return relative !== "" && relative !== ".." &&
    !relative.startsWith(".." + path.sep) && !path.isAbsolute(relative);
}

async function diagnosticsForReport(root, report) {
  const resolvedRoot = await fs.realpath(root);
  const locations = new Map();
  const diagnostics = [];
  const categories = [
    [report.findings, (item) => [item.path, item.line, item.rule, "Potential credential", "warning"]],
    [report.misconfigurations, (item) => [item.path, 1, item.rule, item.message, item.severity]],
    [report.vulnerabilities, (item) => [item.package?.source, 1, item.id, `Advisory for ${item.package?.name ?? "package"}`, item.severity]],
  ];

  for (const [items, project] of categories) {
    for (const item of Array.isArray(items) ? items : []) {
      if (diagnostics.length >= maxDiagnostics) {
        return diagnostics;
      }
      if (!item || item.waiver) {
        continue;
      }
      const [source, line, rule, message, severity] = project(item);
      if (typeof source !== "string" || path.isAbsolute(source) || /^[A-Za-z]:/.test(source) ||
          source.includes("\\") || source.includes("\0") || typeof rule !== "string" || typeof message !== "string") {
        continue;
      }
      if (!locations.has(source)) {
        const filename = path.resolve(resolvedRoot, source);
        let resolved;
        if (within(resolvedRoot, filename)) {
          try {
            const candidate = await fs.realpath(filename);
            if (within(resolvedRoot, candidate) && (await fs.stat(candidate)).isFile()) {
              resolved = candidate;
            }
          } catch {
            // Reports can include sources that no longer exist in the workspace.
          }
        }
        locations.set(source, resolved);
      }
      const filename = locations.get(source);
      if (filename) {
        diagnostics.push({
          filename,
          line: Number.isSafeInteger(line) && line > 0 ? line - 1 : 0,
          rule,
          message,
          severity,
        });
      }
    }
  }
  return diagnostics;
}

module.exports = { scanWorkspace, diagnosticsForReport };
