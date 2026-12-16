const byID = (id) => document.getElementById(id);
const $ = {
  login: byID("login"), token: byID("token"), error: byID("login-error"),
  account: byID("account"), identity: byID("identity"), signIn: byID("sign-in"),
  workspace: byID("workspace"), audit: byID("audit-tab"), heading: byID("heading"),
  description: byID("description"), dialog: byID("waiver-dialog"), items: byID("items"), detail: byID("detail"),
  status: byID("status"), more: byID("more"), refresh: byID("refresh"),
};
const sections = {
  projects: ["Projects", "Browse organization teams, assets, and scan findings."],
  reports: ["Scan reports", "Inspect packages, vulnerabilities, and configuration findings."],
  "runtime-captures": ["Runtime captures", "Inspect signed observations from enrolled hosts."],
  waivers: ["Waivers", "Review time-limited exceptions and export the approved policy."],
  agents: ["Managed agents", "Inspect an enrolled host and publish its collection policy."],
  "rego-policies": ["Rego policies", "Propose scan gates and review the generated Rego before approval."],
  audit: ["Audit log", "Review recorded uploads for this tenant."],
};
let bearer = "";
let section = "reports";
let records = [];
let cursor = "";
let generation = 0;
let permissions = {};
let waiverTarget;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

async function api(path, body, method = body === undefined ? "GET" : "POST") {
  const headers = {Accept: "application/json"};
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    headers,
    method,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
    redirect: "error",
  });
  if (!response.ok) throw new Error(response.status === 401 || response.status === 403 ? "This credential cannot access the requested data." : `Request failed (HTTP ${response.status}).`);
  return response.status === 204 ? undefined : response.json();
}

function date(value) {
  const parsed = new Date(value);
  return Number.isNaN(parsed.valueOf()) ? "Unknown time" : parsed.toLocaleString();
}

function count(items) {
  return Array.isArray(items) ? items.length : 0;
}

function table(headers, values) {
  if (values.length === 0) return element("p", "No matching records.");
  const output = element("table");
  const top = element("thead");
  const header = element("tr");
  for (const value of headers) header.append(element("th", value));
  top.append(header);
  output.append(top);
  const body = element("tbody");
  for (const tuple of values.slice(0, 100)) {
    const row = element("tr");
    for (const value of tuple) {
      const cell = element("td");
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? "";
      row.append(cell);
    }
    body.append(row);
  }
  output.append(body);
  if (values.length > 100) {
    const footer = element("caption", `Showing 100 of ${values.length} entries`);
    output.prepend(footer);
  }
  return output;
}

function metrics(values) {
  const row = element("div");
  for (const [label, value] of values) row.append(element("span", `${value} ${label}`, "metric"));
  return row;
}

function showReport(data) {
  const findings = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
  const issues = Array.isArray(data.misconfigurations) ? data.misconfigurations : [];
  const secrets = Array.isArray(data.findings) ? data.findings : [];
  $.detail.append(metrics([["packages", count(data.packages)], ["vulnerabilities", findings.length], ["misconfigurations", issues.length], ["secret findings", secrets.length]]));
  if (findings.length) {
    $.detail.append(element("h2", "Vulnerabilities"), table(["Advisory", "Package", "Risk", "Fixed version", "Action"], findings.map((f) => [
      f?.id, f?.package?.name, f?.waiver ? "Waived" : f?.risk?.score, f?.fixed_version,
      f?.waiver ? "" : requestButton({
        kind: "vulnerability", rule: f?.id, path: f?.package?.source, ecosystem: f?.package?.ecosystem,
        package: f?.package?.name, version: f?.package?.version,
      }),
    ])));
  }
  if (issues.length) {
    $.detail.append(element("h2", "Misconfigurations"), table(["Rule", "Location", "Severity", "Action"], issues.map((f) => [
      f?.rule, [f?.path, f?.pointer].filter(Boolean).join(" "), f?.waiver ? "Waived" : f?.severity,
      f?.waiver ? "" : requestButton({
        kind: "misconfiguration", rule: f?.rule, path: f?.path, pointer: f?.pointer, document: f?.document,
      }),
    ])));
  }
  if (secrets.length) {
    $.detail.append(element("h2", "Secret findings"), table(["Rule", "File", "Line"], secrets.map((f) => [f?.rule, f?.path, f?.line])));
  }
}

function showRuntime(data) {
  const observations = Array.isArray(data.observations) ? data.observations : [];
  $.detail.append(element("h2", data.host || "Runtime capture"));
  $.detail.append(element("p", `Captured ${date(data.captured_at)}`));
  $.detail.append(metrics([[observations.length === 1 ? "process" : "processes", observations.length], ["failed", data.failed ?? 0]]));
  $.detail.append(table(["Mode", "Executable SHA-256", "Libraries", "Unreadable"], observations.map((obs) => [obs?.mode, obs?.executable_sha256, count(obs?.library_sha256), obs?.unreadable_libraries ?? 0])));
}

function requestButton(target) {
  if (!permissions.request_waiver || !target?.rule || !target?.path) return "";
  const button = element("button", "Request waiver", "quiet");
  button.type = "button";
  button.addEventListener("click", () => {
    waiverTarget = target;
    byID("waiver-target").textContent = `${target.rule} · ${target.path}`;
    byID("waiver-reason").value = "";
    byID("waiver-expires").value = "";
    byID("waiver-error").hidden = true;
    $.dialog.showModal();
  });
  return button;
}

function showWaiver(record) {
  const state = record.decision ? (record.decision.approved ? "Approved" : "Rejected") : "Pending";
  $.detail.replaceChildren(element("h2", state + " waiver"), table(["Field", "Value"], [
    ["Rule", record.request.target.rule], ["Location", record.request.target.path], ["Reason", record.request.reason],
    ["Requested by", record.requested_by], ["Expires", date(record.request.expires_at)],
    ...(!record.decision ? [] : [["Decided by", record.decision.actor], ["Decision reason", record.decision.reason]]),
  ]));
  if (!record.decision && permissions.decide_waiver && permissions.actor !== record.requested_by) {
    const reason = element("textarea");
    reason.placeholder = "Decision reason";
    reason.setAttribute("aria-label", "Decision reason");
    reason.maxLength = 1024;
    const actions = element("div", undefined, "actions");
    for (const approved of [true, false]) {
      const button = element("button", approved ? "Approve" : "Reject", approved ? "primary" : "quiet");
      button.addEventListener("click", async () => {
        if (!reason.value.trim()) {
          reason.focus();
          return;
        }
        for (const control of actions.querySelectorAll("button")) control.disabled = true;
        try {
          const updated = await api(`/v1/waivers/${encodeURIComponent(record.id)}/decision`, {approved, reason: reason.value});
          if (bearer && section === "waivers" && $.detail.contains(actions)) showWaiver(updated);
        } catch (error) {
          actions.after(element("p", error.message, "notice"));
        } finally {
          for (const control of actions.querySelectorAll("button")) control.disabled = false;
        }
      });
      actions.append(button);
    }
    $.detail.append(reason, actions);
  }
}

function showRego(proposal) {
  const review = proposal.decision;
  const summary = table(["Field", "Value"], [
    ["Status", review ? (review.approved ? "Approved" : "Rejected") : "Pending review"],
    ["Proposed by", proposal.actor], ["Reason", proposal.reason], ["SHA-256", proposal.sha256],
    ...(review ? [["Reviewed by", review.actor], ["Review reason", review.reason]] : []),
  ]);
  $.detail.replaceChildren(element("h2", "Policy proposal"), summary, element("pre", proposal.source, "policy-source"));
  if (review || !permissions.approve_policy || permissions.actor === proposal.actor) return;
  const reviewForm = element("form", undefined, "agent-form");
  const reason = element("textarea");
  reason.required = true;
  reason.maxLength = 1024;
  field(reviewForm, "policy-review-reason", "Review reason", reason);
  for (const [label, value] of [["Approve policy", "yes"], ["Reject policy", "no"]]) {
    const button = element("button", label, value === "yes" ? "primary" : "quiet");
    button.value = value;
    reviewForm.append(button);
  }
  reviewForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!reason.value.trim() || !event.submitter) return;
    const buttons = [...reviewForm.querySelectorAll("button")];
    buttons.forEach((button) => button.disabled = true);
    try {
      const updated = await api(`/v1/rego-policies/${proposal.id}/decision`, {
        approved: event.submitter.value === "yes", reason: reason.value, sha256: proposal.sha256,
      });
      if ($.detail.contains(reviewForm)) {
        const index = records.findIndex((record) => record.id === updated.id);
        if (index >= 0) records[index] = updated;
        updateList();
        showRego(updated);
      }
    } catch (error) {
      if ($.detail.contains(reviewForm)) $.status.textContent = error.message;
    } finally {
      buttons.forEach((button) => button.disabled = false);
    }
  });
  $.detail.append(reviewForm);
}

function newRegoProposal() {
  const form = element("form", undefined, "agent-form");
  form.append(element("h2", "Propose a scan policy"));
  const choices = [
    ["block_secrets", "Block potential secrets"],
    ["block_vulnerabilities", "Block unwaived vulnerabilities"],
    ["block_misconfigurations", "Block unwaived misconfigurations"],
  ];
  const controls = new Map();
  for (const [name, label] of choices) {
    const control = element("input");
    control.type = "checkbox";
    controls.set(name, control);
    field(form, name, label, control);
  }
  const reason = element("textarea");
  reason.required = true;
  reason.maxLength = 1024;
  field(form, "policy-proposal-reason", "Reason for the change", reason);
  const submit = element("button", "Submit for review", "primary");
  form.append(submit);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!reason.value.trim()) return;
    submit.disabled = true;
    try {
      const proposal = await api("/v1/rego-policies", {
        rules: Object.fromEntries([...controls].map(([name, control]) => [name, control.checked])),
        reason: reason.value,
      });
      if ($.detail.contains(form)) {
        await load();
        if (section === "rego-policies") {
          showRego(proposal);
          $.status.textContent = "Policy submitted for review.";
        }
      }
    } catch (error) {
      if ($.detail.contains(form)) $.status.textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  });
  $.detail.replaceChildren(form);
}

async function inspect(item, button) {
  const ticket = ++generation;
  for (const record of $.items.querySelectorAll("button")) record.removeAttribute("aria-selected");
  button.setAttribute("aria-selected", "true");
  $.detail.replaceChildren(element("p", "Loading record…"));
  try {
    if (section === "rego-policies") {
      showRego(item);
      return;
    }
    if (section === "waivers") {
      showWaiver(item.waiver);
      return;
    }
    if (section === "audit") {
      const event = item.audit;
      $.detail.replaceChildren(element("h2", "Audit event"), table(["Field", "Value"], [
        ["Action", event.action], ["Actor", event.actor], ["Object", event.object], ["Recorded", date(event.recorded_at)],
      ]));
      return;
    }
    const kind = section;
    const data = await api(`/v1/${kind}/${encodeURIComponent(item.id)}`);
    if (ticket !== generation) return;
    const pieces = [element("h2", kind === "reports" ? "Scan report" : "Process observations"), element("p", item.id, "mono")];
    $.detail.replaceChildren(...pieces);
    if (kind === "reports") showReport(data);
    else showRuntime(data);
  } catch (error) {
    if (ticket === generation) $.detail.replaceChildren(element("p", error.message, "notice"));
  }
}

function updateList() {
  const buttons = [];
  if (section === "rego-policies" && permissions.propose_policy) {
    const create = element("button", "Propose policy", "primary");
    create.addEventListener("click", () => {
      ++generation;
      newRegoProposal();
    });
    buttons.push(create);
  }
  const entries = records.map((item) => {
    const button = element("button", undefined, "record");
    const name = item.rules ? item.reason : item.audit ? `${item.audit.action} · ${item.audit.actor}` :
      item.waiver ? item.waiver.request.target.rule : item.host || item.id.slice(0, 16);
    button.append(element("span", name, "mono"), element("span", date(item.created_at || item.stored_at)));
    button.addEventListener("click", () => inspect(item, button));
    return button;
  });
  if (!entries.length) entries.push(element("p", "No records are stored for this section."));
  $.items.replaceChildren(...buttons, ...entries);
}

function field(form, name, caption, control) {
  control.id = name;
  const label = element("label", caption);
  label.htmlFor = name;
  form.append(label, control);
}

function agentPolicyForm(host, record) {
  const policy = record.policy;
  const form = element("form", undefined, "agent-form");
  const enabled = element("input");
  enabled.type = "checkbox";
  enabled.checked = policy?.enabled ?? false;
  const interval = element("input");
  interval.type = "number";
  interval.required = true;
  interval.min = "1";
  interval.max = "3600";
  interval.value = policy?.interval_seconds ?? 30;
  const digests = element("textarea");
  digests.rows = 5;
  digests.maxLength = 16 * 65;
  digests.value = (policy?.executable_sha256 ?? []).join("\n");
  field(form, "agent-enabled", "Enable collection", enabled);
  field(form, "agent-interval", "Interval in seconds", interval);
  field(form, "agent-digests", "Allowed executable SHA-256 digests, one per line", digests);
  const submit = element("button", "Publish next revision", "primary");
  form.append(submit);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const pins = digests.value.trim().split(/\s+/).filter(Boolean);
    if (pins.length > 16 || (enabled.checked && !pins.length) || new Set(pins).size !== pins.length ||
        pins.some((value) => !/^[a-f0-9]{64}$/.test(value))) {
      $.status.textContent = "Enter up to 16 distinct lowercase SHA-256 digests. Enabled collection needs at least one.";
      return;
    }
    submit.disabled = true;
    try {
      const path = `/v1/agents/${encodeURIComponent(host)}`;
      await api(path + "/policy", {revision: (policy?.revision ?? 0) + 1, enabled: enabled.checked,
        interval_seconds: Number(interval.value), executable_sha256: pins}, "PUT");
      const updated = await api(path);
      if ($.detail.contains(form)) {
        agentPolicyForm(host, updated);
        $.status.textContent = "Policy published.";
      }
    } catch (error) {
      if ($.detail.contains(form)) $.status.textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  });
  $.detail.replaceChildren(element("h2", host), table(["Field", "Value"], [
    ["Certificate SHA-256", record.registration.certificate_sha256],
    ["Policy revision", policy?.revision ?? "Unpublished"],
  ]), form);
}

function loadAgentControls() {
  const form = element("form", undefined, "agent-form");
  const input = element("input");
  input.required = true;
  input.pattern = "[A-Za-z0-9][A-Za-z0-9._\\-]{0,62}";
  field(form, "agent-host", "Enrolled host name", input);
  form.append(element("button", "Load policy", "primary"));
  $.items.replaceChildren(form);
  $.detail.replaceChildren(element("p", "Enter a host name to view its policy."));
  $.status.textContent = "";
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const ticket = ++generation;
    const host = input.value;
    $.status.textContent = "Loading…";
    try {
      const record = await api(`/v1/agents/${encodeURIComponent(host)}`);
      if (ticket !== generation) return;
      agentPolicyForm(host, record);
      $.status.textContent = "";
    } catch (error) {
      if (ticket === generation) {
        $.detail.replaceChildren();
        $.status.textContent = error.message;
      }
    }
  });
}

async function projectPage(path, target, render, empty, after = "") {
  const ticket = ++generation;
  try {
    const result = await api(path + "?after=" + encodeURIComponent(after));
    if (ticket !== generation) return;
    const controls = result.items.length ? render(result.items) : [];
    if (!controls.length) controls.push(element("p", empty));
    if (result.next) {
      const next = element("button", "Next page", "quiet");
      next.addEventListener("click", () => projectPage(path, target, render, empty, result.next));
      controls.push(next);
    }
    target.replaceChildren(...controls);
    $.status.textContent = "";
  } catch (error) {
    if (ticket === generation) $.status.textContent = error.message;
  }
}

function projectButton(name, detail, select) {
  const button = element("button", undefined, "record");
  button.append(element("span", name), element("span", detail));
  button.addEventListener("click", select);
  return button;
}

async function browseProjects(ticket) {
  try {
    const org = await api("/v1/organization");
    if (ticket !== generation) return;
    const workspace = element("div");
    $.detail.replaceChildren(element("h2", org.name), workspace);
    const teams = Object.entries(org.teams).sort(([a], [b]) => a.localeCompare(b));
    const controls = [];
    for (const [teamID, team] of teams) {
      for (const [projectID, name] of Object.entries(team.projects).sort(([a], [b]) => a.localeCompare(b))) {
        const base = `/v1/teams/${encodeURIComponent(teamID)}/projects/${encodeURIComponent(projectID)}/assets`;
        controls.push(projectButton(name, team.name, () => {
          const assets = element("div");
          workspace.replaceChildren(element("h3", name), assets);
          projectPage(base, assets, (items) => items.map((asset) => projectButton(asset.id, asset.kind, () => {
            const scans = element("div");
            const scanPath = base + "/" + encodeURIComponent(asset.id) + "/scans";
            workspace.replaceChildren(element("h3", asset.id), element("p", asset.reference), scans);
            projectPage(scanPath, scans, (items) => items.map((scan) => projectButton(scan.id.slice(0, 16), date(scan.recorded_at), () => {
              const findings = element("div");
              workspace.replaceChildren(element("h3", "Scan findings"), element("p", scan.id, "mono"), findings);
              projectPage(scanPath + "/" + encodeURIComponent(scan.id) + "/findings", findings,
                (items) => [table(["Finding", "Location", "Severity", "Risk"],
                  items.map((finding) => [finding.rule, [finding.path, finding.locator].filter(Boolean).join(" · "),
                    finding.severity, finding.risk ?? "—"]))],
                "No findings were recorded for this scan.");
            })), "No scans were submitted for this asset.");
          })), "No assets are registered for this project.");
        }));
      }
    }
    $.items.replaceChildren(...(controls.length ? controls : [element("p", "No projects are available.")]));
    $.status.textContent = "";
  } catch (error) {
    if (ticket === generation) $.status.textContent = error.message;
  }
}

async function load(append = false) {
  const ticket = ++generation;
  if (!append) {
    records = [];
    cursor = "";
    $.items.replaceChildren();
    $.detail.replaceChildren(element("p", "Select a record to inspect its details."));
  }
  $.more.hidden = true;
  if (section === "projects") {
    await browseProjects(ticket);
    return;
  }
  if (section === "agents") {
    loadAgentControls();
    return;
  }
  $.status.textContent = "Loading…";
  try {
    const query = new URLSearchParams({limit: "25"});
    if (append && cursor) query.set("after", cursor);
    const page = await api(`/v1/${section}?${query}`);
    if (ticket !== generation) return;
    records.push(...page.items);
    cursor = page.next;
    updateList();
    $.status.textContent = "";
    $.more.hidden = !cursor;
  } catch (error) {
    if (ticket === generation) $.status.textContent = error.message;
  }
}

document.querySelectorAll("[data-section]").forEach((button) => {
  button.addEventListener("click", () => {
    section = button.dataset.section;
    for (const tab of document.querySelectorAll("[data-section]")) tab.removeAttribute("aria-current");
    button.setAttribute("aria-current", "page");
    const [heading, description] = sections[section];
    $.heading.textContent = heading;
    $.description.textContent = description;
    load();
  });
});

async function connect() {
  const account = await api("/v1/session");
  permissions = account;
  $.identity.textContent = `${account.tenant} / ${account.actor}`;
  for (const tab of document.querySelectorAll("[data-section]")) tab.hidden = Boolean(account.project_only);
  const projects = document.querySelector('[data-section="projects"]');
  projects.hidden = !account.organization;
  $.audit.hidden = !account.audit;
  byID("agents-tab").hidden = !account.manage_agents;
  $.signIn.hidden = true;
  $.account.hidden = false;
  $.workspace.hidden = false;
  (account.project_only ? projects : document.querySelector('[data-section="reports"]')).click();
}

api("/auth/options").then(({sso}) => {
  if (sso) {
    byID("sso-option").hidden = false;
    connect().catch(() => {});
  }
}).catch(() => {});

$.login.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $.login.querySelector("button");
  button.disabled = true;
  $.error.hidden = true;
  bearer = $.token.value.trim();
  $.token.value = "";
  try {
    await connect();
  } catch (error) {
    bearer = "";
    $.error.textContent = error.message;
    $.error.hidden = false;
    $.token.focus();
  } finally {
    button.disabled = false;
  }
});

byID("logout").addEventListener("click", async () => {
  if (!bearer) {
    try {
      const response = await fetch("/auth/logout", {method: "POST"});
      if (!response.ok) throw new Error("Sign-out failed.");
    } catch {
      $.status.textContent = "Sign-out failed. Try again.";
      return;
    }
  }
  ++generation;
  bearer = "";
  permissions = {};
  records = [];
  cursor = "";
  $.items.replaceChildren();
  $.detail.replaceChildren();
  $.workspace.hidden = true;
  $.account.hidden = true;
  $.signIn.hidden = false;
  $.token.focus();
});
$.more.addEventListener("click", () => load(true));
$.refresh.addEventListener("click", () => load());

byID("waiver-cancel").addEventListener("click", () => $.dialog.close());
byID("waiver-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.currentTarget.querySelector('button[type="submit"]');
  const errorNode = byID("waiver-error");
  errorNode.hidden = true;
  button.disabled = true;
  try {
    const expires_at = new Date(byID("waiver-expires").value).toISOString();
    await api("/v1/waivers", {target: waiverTarget, reason: byID("waiver-reason").value, expires_at});
    $.dialog.close();
    $.status.textContent = "Waiver request submitted.";
  } catch (error) {
    errorNode.textContent = error.message;
    errorNode.hidden = false;
  } finally {
    button.disabled = false;
  }
});
