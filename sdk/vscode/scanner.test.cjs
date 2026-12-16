const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { diagnosticsForReport, scanWorkspace } = require("./scanner.cjs");

async function workspace(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "sentra-editor-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return root;
}

test("only maps active findings on files inside the workspace", async (t) => {
  const parent = await workspace(t);
  const root = path.join(parent, "workspace");
  await fs.mkdir(root);
  await fs.writeFile(path.join(root, "config.txt"), "fixture");
  await fs.writeFile(path.join(parent, "outside.txt"), "fixture");
  if (process.platform !== "win32") {
    await fs.symlink(path.join(parent, "outside.txt"), path.join(root, "link.txt"));
  }

  const findings = await diagnosticsForReport(root, {
    findings: [
      { path: "config.txt", line: 4, rule: "fixture" },
      { path: "../outside.txt", line: 1, rule: "traversal" },
      { path: "link.txt", line: 1, rule: "symlink" },
      { path: "config.txt", line: 1, rule: "ignored", waiver: { id: "exception" } },
    ],
    misconfigurations: [
      { path: "config.txt", rule: "configuration", message: "Policy setting", severity: "high" },
    ],
  });
  assert.deepEqual(findings.map(({ rule, line }) => ({ rule, line })), [
    { rule: "fixture", line: 3 },
    { rule: "configuration", line: 0 },
  ]);
});

test("runs the built Sentra CLI and stays within redacted diagnostics", {
  skip: !process.env.SENTRA_TEST_BINARY,
}, async (t) => {
  const root = await workspace(t);
  await fs.writeFile(path.join(root, "settings.env"), "# fixture\n-----BEGIN PRIVATE KEY-----\n");
  const report = await scanWorkspace(root, process.env.SENTRA_TEST_BINARY, "", new AbortController().signal);
  const diagnostics = await diagnosticsForReport(root, report);
  assert.equal(diagnostics.length, 1);
  assert.equal(diagnostics[0].rule, "private-key");
  assert.equal(diagnostics[0].line, 1);
  assert.equal(diagnostics[0].message, "Potential credential");
  assert.ok(!JSON.stringify(report).includes("-----BEGIN PRIVATE KEY-----"));
});
