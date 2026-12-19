"use strict";

const byID = (id) => document.getElementById(id);
const fileInput = byID("file");
const section = byID("section");
const search = byID("search");
const previous = byID("prev");
const next = byID("next");
const pageSize = 40;
let currentPage = 0;
let sections = [];
let selection = 0;

function node(tag, value) {
  const element = document.createElement(tag);
  element.textContent = value ?? "—";
  return element;
}

function records(value) {
  return Array.isArray(value) ? value.filter((item) => item && typeof item === "object") : [];
}

function inventory(value) {
  if (value?.bomFormat === "CycloneDX" && typeof value.specVersion === "string") {
    return records(value.components);
  }
  if (typeof value?.spdxVersion === "string" && value.spdxVersion.startsWith("SPDX-")) {
    return records(value.packages).map((item) => ({name: item.name, version: item.versionInfo, ecosystem: "—"}));
  }
  throw new Error("Choose a Sentra JSON report, CycloneDX JSON, or SPDX JSON file.");
}

function openReport(value) {
  const isScan = value?.schema_version === 1 &&
    (Array.isArray(value.packages) || value.packages === null) &&
    (Array.isArray(value.findings) || value.findings === null);
  const packages = isScan ? records(value.packages) : inventory(value);
  const vulnerabilities = records(value.vulnerabilities);
  const secrets = records(value.findings);
  const configuration = records(value.misconfigurations);
  sections = [
    {name: "Packages", columns: ["Package", "Version", "Ecosystem / type", "Source"], rows: packages,
      cells: (item) => [item.name, item.version, item.ecosystem ?? item.type, item.source]},
  ];
  const metrics = [["Packages", packages.length]];
  if (isScan) {
    sections.unshift({name: "Vulnerabilities", columns: ["Advisory", "Package", "Installed", "Severity", "Fixed version"], rows: vulnerabilities,
      cells: (item) => [item.id, item.package?.name, item.package?.version, item.severity, item.fixed_version],
      empty: Array.isArray(value.vulnerabilities) ? "No advisory matches in this report." : "Advisory matching was not run for this report."});
    sections.push(
      {name: "Potential secrets", columns: ["Rule", "File", "Line"], rows: secrets, cells: (item) => [item.rule, item.path, item.line]},
      {name: "Misconfigurations", columns: ["Rule", "File", "Severity", "Message"], rows: configuration,
        cells: (item) => [item.rule, item.path, item.severity, item.message]},
    );
    const mobile = records(value.mobile);
    if (mobile.length) {
      sections.unshift({name: "Mobile artifacts", columns: ["Format", "Package ID", "Manifest", "Decoded", "Permissions"], rows: mobile,
        cells: (item) => [item.format, item.package_id, item.manifest, item.manifest_decoded ? "Yes" : "No",
          Array.isArray(item.permissions) ? item.permissions.filter((permission) => typeof permission === "string").join(", ") : ""]});
      metrics.push(["Mobile artifacts", mobile.length]);
    }
    metrics.push(["Advisory matches", Array.isArray(value.vulnerabilities) ? vulnerabilities.length : "Not run"],
      ["Potential secrets", secrets.length], ["Misconfigurations", configuration.length],
      ["Oversized files skipped", value.skipped_large_files ?? 0]);
    if (value.unsupported_advisory_ranges > 0) metrics.push(["Unsupported advisory ranges", value.unsupported_advisory_ranges]);
  }
  byID("metrics").replaceChildren(...metrics.map(([name, count]) => {
    const card = document.createElement("div");
    card.append(node("dt", name), node("dd", count));
    return card;
  }));
  section.replaceChildren(...sections.map(({name, rows}, index) => {
    const option = node("option", name + " (" + rows.length + ")");
    option.value = index;
    return option;
  }));
  search.value = "";
  currentPage = 0;
  byID("empty").hidden = true;
  byID("report").hidden = false;
  render();
}

function render() {
  const view = sections[Number(section.value)];
  const query = search.value.trim().toLowerCase();
  const rows = view.rows.map(view.cells).filter((cells) => cells.some((cell) =>
    (typeof cell === "string" || typeof cell === "number") && String(cell).toLowerCase().includes(query)));
  const start = currentPage * pageSize;
  const end = Math.min(start + pageSize, rows.length);
  previous.disabled = start === 0;
  next.disabled = end >= rows.length;
  byID("page").textContent = rows.length ? (start + 1) + "–" + end + " of " + rows.length : "0 results";
  if (!rows.length) {
    byID("results").replaceChildren(node("p", query ? "No results match this filter." : view.empty ?? "No records in this section."));
    return;
  }
  const table = document.createElement("table");
  const heading = table.createTHead().insertRow();
  for (const column of view.columns) {
    const cell = node("th", column);
    cell.scope = "col";
    heading.append(cell);
  }
  const body = table.createTBody();
  for (const row of rows.slice(start, end)) {
    body.insertRow().append(...row.map((value) => node("td",
      typeof value === "string" || typeof value === "number" ? value : undefined)));
  }
  byID("results").replaceChildren(table);
}

fileInput.addEventListener("change", async () => {
  const file = fileInput.files[0];
  if (!file) return;
  setDownloads();
  const request = ++selection;
  byID("report").hidden = true;
  byID("status").textContent = "Reading " + file.name + "…";
  try {
    if (file.size > 32 * 1024 * 1024) throw new Error("Choose a report of 32 MiB or less.");
    const contents = await file.text();
    if (request !== selection) return;
    openReport(JSON.parse(contents));
    byID("status").textContent = file.name + " · Opened locally";
  } catch (error) {
    if (request !== selection) return;
    byID("empty").hidden = false;
    byID("status").textContent = error instanceof SyntaxError ? "The selected file is not valid JSON." : error.message;
  } finally {
    if (request === selection) fileInput.value = "";
  }
});
for (const input of [section, search]) {
  input.addEventListener("input", () => { currentPage = 0; render(); });
}
previous.addEventListener("click", () => { currentPage--; render(); });
next.addEventListener("click", () => { currentPage++; render(); });

const scanForm = byID("repo-scan");
const download = byID("download");
const downloadReport = byID("download-report");
let currentSBOM;
let currentReport;

function setDownloads(report, sbom) {
  currentReport = report;
  currentSBOM = sbom;
  downloadReport.hidden = report === undefined;
  download.hidden = sbom === undefined;
}
const kind = byID("scan-kind");
const target = byID("target");
const configurations = {
  github: ["Public GitHub repository URL", "Sentra scans the default branch of a public HTTPS GitHub repository."],
  fs: ["Project directory", "Use an absolute path on the machine running Sentra."],
  repo: ["Git repository directory", "Scan the committed tree at a revision.", [["ref", "Git revision", "HEAD"]]],
  staged: ["Git repository directory", "Scan added or changed files in the Git index."],
  changes: ["Git repository directory", "Scan changed files between two local Git revisions.",
    [["from", "Base revision (required)", "main", true], ["to", "Target revision", "HEAD"]]],
  "docker-local": ["Docker image reference", "Scan an existing image using the dashboard host’s Docker connection."],
  "docker-pull": ["Registry image reference", "Pull the image into Docker, then scan it. The pulled image stays in Docker."],
  image: ["Image archive or OCI directory", "Use a local Docker or OCI archive or an OCI layout. Registry URLs are not image scan inputs.",
    [["ref", "Image tag", "app:latest"], ["platform", "Platform", "linux/amd64"]]],
  rootfs: ["Root filesystem directory", "Use an unpacked Linux root filesystem directory."],
  vm: ["Disk image file", "Sentra uses installed filesystem and disk utilities when the format requires them."],
  archive: ["Archive file", "Use a supported local package or filesystem archive, such as a ZIP or JAR."],
  rpm: ["RPM file", "Read package metadata without installing the RPM."],
  mobile: ["Mobile app file", "Use a local APK, AAB, or IPA."],
  binary: ["Go executable file", "Read embedded build metadata without running the executable."],
  iac: ["Infrastructure file or directory", "Scan supported Terraform, CloudFormation, and Kubernetes configuration."],
  kubernetes: ["Manifest or export file", "Read Kubernetes JSON or YAML from disk."],
  "kubernetes-live": ["Kubeconfig context", "Uses the dashboard host’s kubectl credentials to list workloads.",
    [["namespace", "Namespace", "Defaults to the context namespace"], ["allNamespaces", "All namespaces", "", false, true]]],
  sbom: ["SBOM file", "Read CycloneDX or SPDX from disk and match against the configured database."],
};

function configureScan() {
  const [label, help, fields = []] = configurations[kind.value];
  byID("target-label").textContent = label;
  byID("target-help").textContent = help;
  target.type = kind.value === "github" ? "url" : "text";
  const placeholders = {
    github: "https://github.com/owner/repository",
    "docker-local": "frikky/shuffle:app_sdk",
    "docker-pull": "frikky/shuffle:app_sdk",
    "kubernetes-live": "kind-sentra",
  };
  target.placeholder = placeholders[kind.value] ?? "/absolute/path";
  byID("run-scan").textContent = kind.value === "docker-pull" ? "Pull and scan" : "Run scan";
  target.value = "";
  byID("scan-options").replaceChildren(...fields.map(([name, title, placeholder, required, checkbox]) => {
    const field = document.createElement("input");
    field.name = name;
    field.type = checkbox ? "checkbox" : "text";
    field.placeholder = placeholder;
    field.required = Boolean(required);
    const label = node("label", title);
    label.append(field);
    return label;
  }));
}

if (location.hostname === "127.0.0.1") {
  scanForm.hidden = false;
  configureScan();
}
kind.addEventListener("change", configureScan);

scanForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  ++selection;
  const request = {kind: kind.value, target: target.value};
  for (const field of byID("scan-options").querySelectorAll("input")) {
    request[field.name] = field.type === "checkbox" ? field.checked : field.value.trim();
  }
  const button = byID("run-scan");
  button.disabled = true;
  kind.disabled = true;
  target.disabled = true;
  fileInput.disabled = true;
  setDownloads();
  byID("report").hidden = true;
  byID("empty").hidden = true;
  byID("status").textContent = "Scanning the selected target…";
  try {
    const response = await fetch("/api/scan", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(request),
    });
    if (response.status === 404 || response.status === 501) {
      throw new Error("Start the viewer with sentra dashboard to run scans.");
    }
    if (!response.ok) throw new Error(await response.text());
    const {report, sbom} = await response.json();
    openReport(report);
    setDownloads(report, sbom);
    byID("status").textContent = "Scan complete · " + request.target;
  } catch (error) {
    byID("empty").hidden = false;
    byID("status").textContent = error.message;
  } finally {
    button.disabled = false;
    kind.disabled = false;
    target.disabled = false;
    fileInput.disabled = false;
  }
});
function downloadJSON(result, filename) {
  if (!result) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], {type: "application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

downloadReport.addEventListener("click", () => downloadJSON(currentReport, "sentra-report.json"));
download.addEventListener("click", () => downloadJSON(currentSBOM, "sentra-sbom.cdx.json"));
