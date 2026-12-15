"use strict";

const PILLARS = ["Reliability", "Security", "Cost Optimization", "Operational Excellence", "Performance Efficiency"];
const PRIORITIES = ["High", "Medium", "Low", "Off"];
const CRITICALITY = ["Mission-critical", "Business-critical", "Standard", "Non-production"];
const view = document.getElementById("view");
let currency = "USD";

// ---------- helpers ----------

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") el.className = value;
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "html") el.innerHTML = value; // Only server-sanitized Markdown HTML.
    else el.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

async function api(path, options = {}) {
  const init = { ...options, headers: { "Content-Type": "application/json", ...(options.headers || {}) } };
  if (init.method && init.method !== "GET") init.headers["X-WAF-Client"] = "dashboard";
  const response = await fetch(path, init);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail || body);
    const error = new Error(detail || `HTTP ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return body;
}

const money = (value) => (value || value === 0)
  ? new Intl.NumberFormat(undefined, { style: "currency", currency, maximumFractionDigits: value >= 100 ? 0 : 2 }).format(value)
  : "—";
const slug = (text) => text.toLowerCase().replace(/[^a-z]+/g, "-");
const pillarBadge = (pillar) => h("span", { class: `badge pillar ${slug(pillar)}` }, pillar);
const severityBadge = (severity) => h("span", { class: `badge ${severity.toLowerCase()}` }, severity);
const ago = (iso) => {
  const minutes = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 48 * 60) return `${Math.round(minutes / 60)} h ago`;
  return `${Math.round(minutes / 1440)} days ago`;
};

function toast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (el.hidden = true), 5000);
}

function setView(...children) {
  view.replaceChildren(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
  view.focus({ preventScroll: true });
}

function emptyState(message, action) {
  return h("div", { class: "panel empty" }, h("p", {}, message), action || null);
}

function scanFirst(error) {
  if (error.status === 404) {
    return emptyState("No scan yet. Run a scan to review your environment against the five pillars.",
      h("button", { class: "primary", onclick: startScan }, "Run scan"));
  }
  return emptyState(`Couldn't load data: ${error.message}`);
}

function bar(segments, total) {
  const track = h("div", { class: "track" });
  for (const [cls, value] of segments) {
    const seg = h("div", { class: `seg ${cls}`, title: `${cls}: ${value}` });
    seg.style.width = `${total ? (value / total) * 100 : 0}%`;
    track.append(seg);
  }
  return track;
}

function recommendationLink(item) {
  return `#/recommendation/${encodeURIComponent(item.source)}/${encodeURIComponent(item.rule_id)}`;
}

// ---------- scan ----------

async function startScan() {
  try {
    await api("/api/scan", { method: "POST", body: "{}" });
    toast("Scan started. It takes about a minute.");
    pollScan();
  } catch (error) {
    toast(`Couldn't start the scan: ${error.message}`);
  }
}

async function pollScan() {
  const button = document.getElementById("scan-button");
  button.disabled = true;
  button.textContent = "Scanning…";
  try {
    for (;;) {
      const status = await api("/api/scan/status");
      if (!status.running) {
        if (status.error) toast(`Scan failed: ${status.error}`);
        else toast("Scan complete.");
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 4000));
    }
  } finally {
    button.disabled = false;
    button.textContent = "Run scan";
    route();
  }
}

// ---------- overview ----------

function sparkline(points) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "sparkline");
  svg.setAttribute("viewBox", "0 0 300 80");
  svg.setAttribute("preserveAspectRatio", "none");
  if (points.length < 2) return svg;
  const max = Math.max(...points), min = Math.min(...points);
  const coords = points.map((value, i) => [
    (i / (points.length - 1)) * 290 + 5,
    75 - ((value - min) / (max - min || 1)) * 65,
  ]);
  const line = document.createElementNS(ns, "polyline");
  line.setAttribute("points", coords.map((c) => c.join(",")).join(" "));
  svg.append(line);
  const last = document.createElementNS(ns, "circle");
  last.setAttribute("cx", coords.at(-1)[0]);
  last.setAttribute("cy", coords.at(-1)[1]);
  last.setAttribute("r", 3);
  svg.append(last);
  return svg;
}

async function renderOverview() {
  const data = await api("/api/summary");
  if (data.scan_status && data.scan_status.running) pollScan();
  if (!data.summary) {
    setView(scanFirst({ status: 404 }));
    return;
  }
  const s = data.summary;
  currency = s.estimated_monthly_savings.currency || "USD";
  const totals = Object.values(s.findings_by_pillar).reduce((acc, p) => acc + p.High, 0);
  const kpis = h("div", { class: "grid kpis" },
    kpi("Resources scanned", s.resources_scanned, `${s.resource_types_scanned} resource types`),
    kpi("Findings", s.total_findings, `${totals} high severity`),
    kpi("Spend, last 30 days", s.spend_last_30_days ? money(s.spend_last_30_days.amount) : "—", "Azure Cost Management"),
    kpi("Estimated savings", `${money(s.estimated_monthly_savings.amount)}/mo`, "Advisor estimates and idle resources"),
    costTargetKpi(s.cost_target));

  const pillarPanel = h("div", { class: "panel bars" }, h("div", { class: "spread" }, h("h2", {}, "Findings by pillar"),
    h("div", { class: "legend" }, h("span", { class: "high" }, "High"), h("span", { class: "medium" }, "Medium"), h("span", { class: "low" }, "Low"))));
  const maxTotal = Math.max(...Object.values(s.findings_by_pillar).map((p) => p.total), 1);
  for (const pillar of PILLARS) {
    const p = s.findings_by_pillar[pillar];
    const priority = s.profile ? s.profile.goals[pillar] : "Medium";
    const label = h("div", {}, pillar, h("div", { class: "small muted" }, `Goal priority: ${priority}`));
    const track = bar([["high", p.High], ["medium", p.Medium], ["low", p.Low]], maxTotal);
    pillarPanel.append(h("div", { class: "bar-row" }, label, track, h("strong", {}, p.total)));
  }

  const top = h("div", { class: "panel" }, h("div", { class: "spread" }, h("h2", {}, "Top recommendations for your goals"),
    h("a", { href: "#/recommendations" }, "View all")));
  const list = h("table", {}, h("tbody", {}, s.top_recommendations.map((item, i) =>
    h("tr", { class: "clickable", tabindex: 0, onclick: () => (location.hash = recommendationLink(item)), onkeydown: (e) => e.key === "Enter" && (location.hash = recommendationLink(item)) },
      h("td", { class: "muted" }, i + 1),
      h("td", {}, h("div", {}, item.recommendation), h("div", { class: "row small muted" }, pillarBadge(item.pillar),
        `${item.affected_resources} resource${item.affected_resources === 1 ? "" : "s"}`,
        item.quick_win ? h("span", { class: "badge quick" }, "Quick win") : null)),
      h("td", { class: "small" }, `${item.impact} impact`, h("br"), `${item.effort} effort`),
      h("td", {}, item.monthly_savings ? `${money(item.monthly_savings)}/mo` : "")))));
  top.append(list);

  const history = data.history || [];
  const historyPanel = h("div", { class: "panel" }, h("h2", {}, "Scan history"),
    history.length > 1
      ? h("div", {}, h("div", { class: "small muted" }, "High-severity findings per scan"), sparkline(history.slice().reverse().map((e) => e.high)))
      : h("p", { class: "muted small" }, "Trends appear after two or more scans. A scheduled scan runs daily."),
    h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Scan"), h("th", {}, "Findings"), h("th", {}, "High"), h("th", {}, "Savings"))),
      h("tbody", {}, history.slice(0, 6).map((e) => h("tr", {}, h("td", {}, ago(e.completed_at)), h("td", {}, e.findings), h("td", {}, e.high), h("td", {}, `${money(e.monthly_savings)}/mo`))))));

  const collectors = h("div", { class: "panel" }, h("h2", {}, "Data sources"),
    h("table", {}, h("tbody", {}, s.collectors.map((c) => h("tr", {},
      h("td", {}, c.ok ? "✅" : "⚠️"), h("td", {}, c.name), h("td", { class: "small muted" }, c.error || c.notes || `${c.findings} findings`), h("td", { class: "small muted" }, `${c.duration_s}s`))))));

  setView(
    h("div", { class: "spread" }, h("div", {}, h("h1", {}, "Overview"), h("p", { class: "muted" },
      `Scan of ${s.subscriptions.length} subscription${s.subscriptions.length === 1 ? "" : "s"}, ranked against your goals.`))),
    s.profile && s.profile.is_default ? h("div", { class: "callout info section" }, "You're using default goals. ",
      h("a", { href: "#/profile" }, "Set your goals and applications"), " to tailor priorities.") : null,
    h("div", { class: "section" }, kpis),
    h("div", { class: "grid two section" }, top, pillarPanel),
    h("div", { class: "grid two section" }, historyPanel, collectors));
}

function kpi(label, value, hint) {
  return h("div", { class: "panel kpi" }, h("div", { class: "label" }, label), h("div", { class: "value" }, value), h("div", { class: "hint" }, hint));
}

function costTargetKpi(target) {
  if (!target) return kpi("Cost target", "—", "Set a target under Goals & apps");
  const panel = kpi(`Toward ${target.target_percent}% cost target`, `${target.identified_percent}%`, `Gap: ${target.gap_percent} points`);
  const progress = h("div", { class: "progress" });
  const fill = h("div", { class: "seg" });
  fill.style.width = `${Math.min(100, (target.identified_percent / target.target_percent) * 100)}%`;
  progress.append(fill);
  panel.append(progress);
  return panel;
}

// ---------- recommendations ----------

const filters = { pillar: "", application: "", theme: "", quick_wins: false };

async function renderRecommendations() {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value);
  const [data, profile, themes] = await Promise.all([
    api(`/api/recommendations?${params}`), api("/api/profile"), api("/api/architecture").catch(() => []),
  ]);
  const select = (key, label, options) => h("div", { class: "field" }, h("label", { for: `f-${key}` }, label),
    h("select", { id: `f-${key}`, onchange: (e) => { filters[key] = e.target.value; route(); } },
      h("option", { value: "" }, "All"),
      options.map(([value, text]) => h("option", { value, selected: filters[key] === value }, text))));
  const filterBar = h("div", { class: "filters" },
    select("pillar", "Pillar", PILLARS.map((p) => [p, p])),
    select("application", "Application", profile.profile.applications.map((a) => [a.name, a.name])),
    select("theme", "Theme", themes.map((t) => [t.theme_id, t.theme])),
    h("label", { class: "row" }, h("input", { type: "checkbox", checked: filters.quick_wins, onchange: (e) => { filters.quick_wins = e.target.checked; route(); } }), "Quick wins only"));

  const rows = data.items.map((item, i) => h("tr", {
    class: "clickable", tabindex: 0,
    onclick: () => (location.hash = recommendationLink(item)),
    onkeydown: (e) => e.key === "Enter" && (location.hash = recommendationLink(item)),
  },
    h("td", { class: "muted" }, i + 1),
    h("td", {}, h("div", {}, item.recommendation), h("div", { class: "small muted" }, item.theme)),
    h("td", {}, pillarBadge(item.pillar)),
    h("td", {}, severityBadge(item.severity)),
    h("td", {}, h("strong", {}, item.score)),
    h("td", { class: "small" }, `${item.impact} / ${item.effort}`, item.quick_win ? h("div", {}, h("span", { class: "badge quick" }, "Quick win")) : null),
    h("td", {}, item.affected_resources),
    h("td", {}, item.monthly_savings ? `${money(item.monthly_savings)}/mo` : ""),
    h("td", { class: "small" }, item.applications.slice(0, 3).join(", "), item.applications.length > 3 ? ` +${item.applications.length - 3}` : ""),
    h("td", {}, item.tradeoffs.conflicts_with_goals.length ? h("span", { class: "badge conflict", title: "Works against a High-priority goal" },
      `⚠ ${item.tradeoffs.conflicts_with_goals.map((c) => c.pillar).join(", ")}`) : "")));

  setView(
    h("h1", {}, "Recommendations"),
    h("p", { class: "muted" }, "Grouped across resources and ranked by severity, your goal priorities, application criticality, breadth, savings, and effort."),
    filterBar,
    h("div", { class: "panel" }, data.items.length ? h("table", {},
      h("thead", {}, h("tr", {}, ["#", "Recommendation", "Pillar", "Severity", "Score", "Impact / effort", "Resources", "Savings", "Applications", "Goal conflict"].map((t) => h("th", {}, t)))),
      h("tbody", {}, rows)) : h("p", { class: "muted" }, "No recommendations match these filters.")));
}

async function renderRecommendation(source, ruleId) {
  const item = await api(`/api/recommendations/detail?source=${encodeURIComponent(source)}&rule_id=${encodeURIComponent(ruleId)}`);
  const representative = item.findings[0];
  const conflicts = item.tradeoffs.conflicts_with_goals;
  const header = h("div", { class: "panel" },
    h("a", { href: "#/recommendations", class: "small" }, "← All recommendations"),
    h("h1", { class: "section" }, item.recommendation),
    h("div", { class: "row" }, pillarBadge(item.pillar), severityBadge(item.severity), h("span", { class: "badge" }, item.theme),
      h("span", { class: "badge" }, `Score ${item.score}`), h("span", { class: "badge" }, `${item.impact} impact`),
      h("span", { class: "badge", title: item.effort_basis }, `${item.effort} effort`),
      item.quick_win ? h("span", { class: "badge quick" }, "Quick win") : null,
      h("span", { class: "badge" }, item.source)),
    item.description && item.description !== item.recommendation ? h("p", {}, item.description) : null,
    item.guidance ? h("p", { class: "muted" }, item.guidance) : null,
    item.learn_more_url ? h("a", { href: item.learn_more_url, target: "_blank", rel: "noopener noreferrer" }, "Learn more") : null);

  const why = h("div", { class: "panel" }, h("h2", {}, "Why it's ranked here"), h("ul", { class: "plain" }, item.why.map((w) => h("li", {}, w))));
  const tradeoffs = h("div", { class: "panel stack" }, h("h2", {}, "Trade-offs"),
    h("div", { class: "row" }, h("span", { class: "muted small" }, "Improves:"), item.tradeoffs.improves.map(pillarBadge)),
    item.tradeoffs.may_cost.length ? h("div", { class: "row" }, h("span", { class: "muted small" }, "May cost:"), item.tradeoffs.may_cost.map(pillarBadge)) : null,
    h("p", {}, item.tradeoffs.note),
    conflicts.length ? h("div", { class: "callout" }, h("strong", {}, "Works against your goals: "),
      conflicts.map((c) => `${c.pillar}${c.objective ? ` (${c.objective})` : ""}`).join("; ")) : null,
    item.affected_resources_monthly_cost ? h("p", { class: "small muted" }, `Affected resources cost ${money(item.affected_resources_monthly_cost)} over the last 30 days.`) : null);

  const resources = h("div", { class: "panel" }, h("h2", {}, `Affected resources (${item.findings.length})`),
    h("table", {}, h("thead", {}, h("tr", {}, ["Resource", "Resource group", "Applications", "30-day cost", "Finding"].map((t) => h("th", {}, t)))),
      h("tbody", {}, item.findings.slice(0, 100).map((f) => h("tr", {},
        h("td", {}, f.resource || "—", h("div", { class: "small muted" }, f.resource_type)),
        h("td", {}, f.resource_group || "—"),
        h("td", { class: "small" }, f.applications.join(", ")),
        h("td", {}, f.monthly_cost ? money(f.monthly_cost) : ""),
        h("td", { class: "small" }, h("code", {}, f.id), f.title !== item.recommendation ? h("div", { class: "muted" }, f.title) : null))))));

  const remediation = h("div", { class: "panel", id: "remediation" });
  setView(header, h("div", { class: "grid two section" }, why, tradeoffs), h("div", { class: "section" }, remediation), h("div", { class: "section" }, resources));
  loadRemediation(remediation, representative.id, false);
}

async function loadRemediation(panel, findingId, start, refresh = false) {
  panel.replaceChildren(h("div", { class: "spread" }, h("h2", {}, "Remediation"), h("span", { class: "small muted" }, `Based on finding ${findingId}`)));
  let state;
  try {
    state = start
      ? await api(`/api/remediation/${encodeURIComponent(findingId)}`, { method: "POST", body: JSON.stringify({ refresh }) })
      : await api(`/api/remediation/${encodeURIComponent(findingId)}`);
  } catch (error) {
    panel.append(h("p", { class: "error" }, error.message));
    return;
  }
  if (state.status === "generating") {
    panel.append(h("p", {}, h("span", { class: "spinner" }), "The agent is reading the resource's live configuration and checking Microsoft Learn. This takes about a minute…"));
    setTimeout(() => document.body.contains(panel) && loadRemediation(panel, findingId, false), 5000);
    return;
  }
  if (state.status === "error") panel.append(h("p", { class: "error" }, state.error));
  if (state.status !== "ready") {
    panel.append(h("p", { class: "muted" }, "Generate portal steps, Azure CLI commands, and a Bicep change for this recommendation. The agent proposes changes; it never applies them."),
      h("button", { class: "primary", onclick: () => loadRemediation(panel, findingId, true) }, "Generate remediation"));
    return;
  }
  const labels = { portal: "Azure portal", cli: "Azure CLI", bicep: "Bicep", notes: "Notes & trade-offs" };
  const keys = Object.keys(labels).filter((k) => state.tabs[k]);
  const body = h("div", { class: "markdown" });
  const tabs = h("div", { class: "remediation-tabs", role: "tablist" });
  const show = (key) => {
    body.innerHTML = state.tabs[key]; // Sanitized on the server.
    for (const button of tabs.children) button.classList.toggle("active", button.dataset.key === key);
  };
  for (const key of keys) {
    const button = h("button", { type: "button", role: "tab", onclick: () => show(key) }, labels[key]);
    button.dataset.key = key;
    tabs.append(button);
  }
  panel.append(tabs, body, h("div", { class: "row small muted section" },
    `Generated ${state.generated_at ? ago(state.generated_at) : ""}.`,
    h("button", { class: "link", onclick: () => loadRemediation(panel, findingId, true, true) }, "Regenerate")));
  if (keys.length) show(keys[0]);
}

// ---------- applications ----------

async function renderApplications() {
  const data = await api("/api/applications");
  if (!data.applications.length) {
    setView(h("h1", {}, "Applications"), emptyState("No applications defined yet.", h("a", { href: "#/profile" }, "Define applications")));
    return;
  }
  const cards = data.applications.map((app) => {
    const pillarTotals = Object.entries(app.findings_by_pillar).map(([pillar, counts]) =>
      h("span", { class: "row small" }, pillarBadge(pillar), Object.values(counts).reduce((a, b) => a + b, 0)));
    return h("div", { class: "panel stack" },
      h("div", { class: "spread" }, h("h2", {}, app.application),
        h("span", { class: `badge ${app.criticality === "Mission-critical" ? "crit" : ""}` }, app.criticality)),
      app.description ? h("p", { class: "muted small" }, app.description) : null,
      h("div", { class: "grid kpis" },
        miniStat("Resources", app.resources), miniStat("30-day spend", money(app.spend_last_30_days)),
        miniStat("Findings", app.findings), miniStat("Savings", `${money(app.estimated_monthly_savings)}/mo`)),
      h("div", { class: "chips" }, pillarTotals),
      app.goal_conflicts.length ? h("div", { class: "small" }, h("span", { class: "badge conflict" }, `⚠ Trade-offs against: ${app.goal_conflicts.join(", ")}`)) : null,
      h("h3", {}, "Top recommendations"),
      h("ol", { class: "plain" }, app.top_recommendations.slice(0, 3).map((item) =>
        h("li", {}, h("a", { href: recommendationLink(item) }, item.recommendation), h("span", { class: "small muted" }, ` · score ${item.score}`)))),
      h("div", { class: "small muted" }, `Scope: ${app.resource_groups.join(", ") || "tags"}`),
      h("a", { class: "small", href: "#/recommendations", onclick: () => { filters.application = app.application; } }, "All recommendations for this application →"));
  });
  setView(h("h1", {}, "Applications"),
    h("p", { class: "muted" }, `Findings grouped by application. ${data.unassigned_findings} findings aren't assigned to an application.`),
    h("div", { class: "grid cards" }, cards));
}

function miniStat(label, value) {
  return h("div", {}, h("div", { class: "small muted" }, label), h("div", {}, h("strong", {}, value)));
}

// ---------- architecture ----------

async function renderArchitecture() {
  const themes = await api("/api/architecture");
  const cards = themes.map((t) => h("div", { class: "panel stack" },
    h("div", { class: "spread" }, h("h2", {}, t.theme), h("span", { class: "badge" }, `Score ${t.score}`)),
    h("div", { class: "grid kpis" }, miniStat("Findings", t.findings), miniStat("Resources", t.resources),
      miniStat("Resource cost", money(t.affected_resources_monthly_cost)), miniStat("Typical effort", t.typical_effort)),
    h("div", { class: "chips" }, Object.keys(t.findings_by_pillar).map(pillarBadge)),
    h("p", { class: "small" }, t.tradeoff),
    t.goal_conflicts.length ? h("div", { class: "callout small" }, `Works against your High-priority ${t.goal_conflicts.join(", ")} goal.`) : null,
    t.applications.length ? h("div", { class: "small muted" }, `Applications: ${t.applications.join(", ")}`) : null,
    h("h3", {}, "Top recommendations"),
    h("ul", { class: "plain" }, t.top_recommendations.map((r) => h("li", { class: "small" }, `${r.recommendation} (${r.affected_resources})`))),
    h("a", { class: "small", href: "#/recommendations", onclick: () => { filters.theme = t.theme_id; } }, "View recommendations →")));
  setView(h("h1", {}, "Architecture"),
    h("p", { class: "muted" }, "Cross-cutting patterns across your estate, with the trade-offs of addressing each one."),
    h("div", { class: "grid cards" }, cards));
}

// ---------- profile ----------

async function renderProfile() {
  const data = await api("/api/profile");
  const profile = data.profile;
  const groups = data.resource_groups;
  const goals = h("table", { class: "profile-grid" },
    h("thead", {}, h("tr", {}, h("th", {}, "Pillar"), h("th", {}, "Priority"), h("th", {}, "Objective (your words)"))),
    h("tbody", {}, PILLARS.map((pillar) => h("tr", {},
      h("td", {}, pillarBadge(pillar)),
      h("td", {}, h("select", { "data-pillar": pillar, "aria-label": `${pillar} priority` },
        PRIORITIES.map((p) => h("option", { value: p, selected: profile.goals[pillar].priority === p }, p)))),
      h("td", {}, h("input", { type: "text", "data-objective": pillar, value: profile.goals[pillar].objective || "", maxlength: 500, "aria-label": `${pillar} objective` }))))));
  const target = h("input", { type: "number", min: 0, max: 100, step: 1, id: "cost-target", value: profile.cost_reduction_target_percent ?? "" });

  const list = h("div", {});
  const groupList = h("datalist", { id: "rg-list" }, groups.map((g) => h("option", { value: g })));
  const addApp = (app) => list.append(appRow(app));
  profile.applications.forEach(addApp);

  const suggestions = data.candidates ? h("div", { class: "panel section" }, h("h2", {}, "Suggested applications"),
    h("p", { class: "small muted" }, "From resource groups and application-like tags in the latest scan."),
    h("table", {}, h("tbody", {}, data.candidates.resource_group_candidates.filter((c) => !c.already_defined).slice(0, 10).map((c) => h("tr", {},
      h("td", {}, c.resource_group), h("td", { class: "small muted" }, `${c.resources} resources · ${money(c.spend_last_30_days)} · ${Object.values(c.findings).reduce((a, b) => a + b, 0)} findings`),
      h("td", {}, h("button", { class: "link", onclick: (e) => { addApp({ name: c.resource_group, criticality: "Standard", resource_groups: [c.resource_group], tags: {} }); e.target.disabled = true; } }, "Add"))))))) : null;

  const save = async () => {
    const payload = { goals: {}, cost_reduction_target_percent: target.value === "" ? null : Number(target.value), applications: [] };
    for (const pillar of PILLARS) {
      payload.goals[pillar] = {
        priority: view.querySelector(`[data-pillar="${pillar}"]`).value,
        objective: view.querySelector(`[data-objective="${pillar}"]`).value.trim(),
      };
    }
    for (const row of list.querySelectorAll(".app-row")) {
      const value = (name) => row.querySelector(`[name="${name}"]`).value.trim();
      const tags = value("tag_key") ? { [value("tag_key")]: value("tag_value") || "*" } : {};
      const rgs = value("resource_groups").split(",").map((s) => s.trim()).filter(Boolean);
      if (!value("name")) continue;
      payload.applications.push({ name: value("name"), criticality: value("criticality"), resource_groups: rgs, tags, description: value("description") });
    }
    try {
      await api("/api/profile", { method: "PUT", body: JSON.stringify(payload) });
      toast("Goals saved. Recommendations are re-ranked.");
    } catch (error) {
      toast(`Couldn't save: ${error.message}`);
    }
  };

  setView(h("div", { class: "spread" }, h("div", {}, h("h1", {}, "Goals & applications"),
    h("p", { class: "muted" }, "Your goals drive how recommendations are ranked. The agent reads the same profile in chat.")),
    h("button", { class: "primary", onclick: save }, "Save")),
    h("div", { class: "panel section" }, h("h2", {}, "Pillar goals"), goals,
      h("div", { class: "row section" }, h("label", { for: "cost-target" }, "Monthly cost-reduction target (%)"), target)),
    h("div", { class: "panel section" }, h("div", { class: "spread" }, h("h2", {}, "Applications"),
      h("button", { onclick: () => addApp({ name: "", criticality: "Standard", resource_groups: [], tags: {} }) }, "Add application")),
      h("p", { class: "small muted" }, "Scope each application by resource groups (comma-separated) and/or a tag. Criticality boosts the ranking of its findings."),
      groupList, list),
    suggestions);
}

function appRow(app) {
  const [tagKey, tagValue] = Object.entries(app.tags || {})[0] || ["", ""];
  const field = (label, input) => h("div", { class: "field" }, h("label", {}, label), input);
  const row = h("div", { class: "app-row" },
    field("Name", h("input", { name: "name", value: app.name, maxlength: 80, required: true })),
    field("Criticality", h("select", { name: "criticality" }, CRITICALITY.map((c) => h("option", { value: c, selected: app.criticality === c }, c)))),
    field("Resource groups", h("input", { name: "resource_groups", value: (app.resource_groups || []).join(", "), list: "rg-list" })),
    field("Tag (key = value)", h("div", { class: "row" }, h("input", { name: "tag_key", value: tagKey, placeholder: "key" }), h("input", { name: "tag_value", value: tagValue, placeholder: "value or *" }))),
    h("button", { class: "link", type: "button", "aria-label": "Remove application", onclick: () => row.remove() }, "Remove"),
    h("input", { type: "hidden", name: "description", value: app.description || "" }));
  return row;
}

// ---------- chat ----------

const chat = {
  panel: document.getElementById("chat"),
  log: document.getElementById("chat-log"),
  form: document.getElementById("chat-form"),
  input: document.getElementById("chat-input"),
  toggle: document.getElementById("chat-toggle"),
  get conversation() { return sessionStorage.getItem("waf-conversation"); },
  set conversation(value) { value ? sessionStorage.setItem("waf-conversation", value) : sessionStorage.removeItem("waf-conversation"); },
};

function openChat(open) {
  chat.panel.hidden = !open;
  chat.toggle.setAttribute("aria-expanded", String(open));
  if (open) chat.input.focus();
}

chat.toggle.addEventListener("click", () => openChat(chat.panel.hidden));
document.getElementById("chat-close").addEventListener("click", () => openChat(false));
document.getElementById("chat-new").addEventListener("click", () => {
  chat.conversation = null;
  chat.log.replaceChildren(h("p", { class: "muted small" }, "New conversation."));
});
chat.input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); chat.form.requestSubmit(); }
});
chat.form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const message = chat.input.value.trim();
  if (!message) return;
  chat.input.value = "";
  chat.log.append(h("div", { class: "msg user" }, message));
  const pending = h("div", { class: "msg agent" }, h("span", { class: "spinner" }), "Thinking…");
  chat.log.append(pending);
  chat.log.scrollTop = chat.log.scrollHeight;
  try {
    const reply = await api("/api/chat", { method: "POST", body: JSON.stringify({ message, conversation_id: chat.conversation }) });
    chat.conversation = reply.conversation_id;
    pending.replaceChildren(h("div", { class: "markdown", html: reply.html }));
  } catch (error) {
    pending.replaceChildren(h("span", { class: "error" }, error.message));
  }
  chat.log.scrollTop = chat.log.scrollHeight;
});

// ---------- routing ----------

async function route() {
  const [, page = "overview", ...rest] = (location.hash || "#/overview").split("/");
  for (const link of document.querySelectorAll(".tabs a")) {
    link.classList.toggle("active", link.dataset.route === page || (page === "recommendation" && link.dataset.route === "recommendations"));
  }
  view.replaceChildren(h("p", { class: "muted" }, h("span", { class: "spinner" }), "Loading…"));
  try {
    if (page === "recommendations") await renderRecommendations();
    else if (page === "recommendation") await renderRecommendation(decodeURIComponent(rest[0]), decodeURIComponent(rest.slice(1).join("/")));
    else if (page === "applications") await renderApplications();
    else if (page === "architecture") await renderArchitecture();
    else if (page === "profile") await renderProfile();
    else await renderOverview();
  } catch (error) {
    setView(scanFirst(error));
  }
  refreshMeta();
}

async function refreshMeta() {
  try {
    const status = await api("/api/scan/status");
    const meta = document.getElementById("scan-meta");
    meta.textContent = status.running ? "Scan in progress…" : status.finished_at ? `Last scan ${ago(status.finished_at)}` : "Read-only review of your Azure environment";
  } catch { /* ignore */ }
}

document.getElementById("scan-button").addEventListener("click", startScan);
window.addEventListener("hashchange", route);
api("/api/me").then((me) => {
  document.getElementById("user").textContent = me.name;
  if (!me.agent_configured) chat.toggle.disabled = true;
}).catch(() => {});
route();
