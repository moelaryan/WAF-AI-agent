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
    kpi("Estimated savings", `${money(s.estimated_monthly_savings.amount)}/mo`, "Advisor, utilization, and idle resources"),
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

  const tracked = (data.tracking && data.tracking.by_status) || {};
  const trackingNote = Object.keys(tracked).length ? h("div", { class: "callout info section" },
    ["In progress", "Fixed", "Accepted risk", "Dismissed", "Resolved"].filter((st) => tracked[st]).map((st) => `${tracked[st]} ${st.toLowerCase()}`).join(" · "),
    data.tracking.resolved_in_latest_scan ? ` · ${data.tracking.resolved_in_latest_scan} resolved in the latest scan` : "",
    data.tracking.review_due.length ? ` · ${data.tracking.review_due.length} accepted risks due for review` : "",
    " ", h("a", { href: "#/tracking" }, "View tracking")) : null;
  const scope = `Scan of ${s.subscriptions.length} subscription${s.subscriptions.length === 1 ? "" : "s"}`
    + (s.management_groups && s.management_groups.length ? ` (including management group${s.management_groups.length === 1 ? "" : "s"} ${s.management_groups.join(", ")})` : "")
    + (s.regions && s.regions.length ? ` in ${s.regions.join(", ")}` : "") + ", ranked against your goals.";

  setView(
    h("div", { class: "spread" }, h("div", {}, h("h1", {}, "Overview"), h("p", { class: "muted" }, scope))),
    s.profile && s.profile.is_default ? h("div", { class: "callout info section" }, "You're using default goals. ",
      h("a", { href: "#/profile" }, "Set your goals and applications"), " to tailor priorities.") : null,
    trackingNote,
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

const filters = { pillar: "", application: "", theme: "", lens: "", quick_wins: false, include_suppressed: false };
const STATUSES = ["In progress", "Fixed", "Accepted risk", "Dismissed", "Open"];
const statusBadge = (status) => (!status || status === "Open") ? null : h("span", { class: `badge status ${slug(status)}` }, status);

async function renderRecommendations() {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value);
  const [data, profile, themes, lenses] = await Promise.all([
    api(`/api/recommendations?${params}`), api("/api/profile"), api("/api/architecture").catch(() => []), api("/api/lenses").catch(() => []),
  ]);
  const select = (key, label, options, any = "All") => h("div", { class: "field" }, h("label", { for: `f-${key}` }, label),
    h("select", { id: `f-${key}`, onchange: (e) => { filters[key] = e.target.value; route(); } },
      h("option", { value: "" }, any),
      options.map(([value, text]) => h("option", { value, selected: filters[key] === value }, text))));
  const filterBar = h("div", { class: "filters" },
    select("pillar", "Pillar", PILLARS.map((p) => [p, p])),
    select("application", "Application", profile.profile.applications.map((a) => [a.name, a.name])),
    select("theme", "Theme", themes.map((t) => [t.theme_id, t.theme])),
    select("lens", "Workload lens", lenses.map((l) => [l.id, l.name]), "None"),
    h("label", { class: "row" }, h("input", { type: "checkbox", checked: filters.quick_wins, onchange: (e) => { filters.quick_wins = e.target.checked; route(); } }), "Quick wins only"),
    h("label", { class: "row" }, h("input", { type: "checkbox", checked: filters.include_suppressed, onchange: (e) => { filters.include_suppressed = e.target.checked; route(); } }), "Show accepted and dismissed"));

  const rows = data.items.map((item, i) => h("tr", {
    class: "clickable", tabindex: 0,
    onclick: () => (location.hash = recommendationLink(item)),
    onkeydown: (e) => e.key === "Enter" && (location.hash = recommendationLink(item)),
  },
    h("td", { class: "muted" }, i + 1),
    h("td", {}, h("div", {}, item.recommendation), h("div", { class: "row small muted" }, item.theme, statusBadge(item.status))),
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
    h("p", { class: "muted" }, "Grouped across resources and ranked by severity, your goal priorities, application criticality, breadth, savings, and effort.",
      data.hidden_findings ? ` ${data.hidden_findings} findings marked accepted risk or dismissed are hidden.` : ""),
    filterBar,
    data.lens ? lensNote(data.lens) : null,
    h("div", { class: "panel" }, data.items.length ? h("table", {},
      h("thead", {}, h("tr", {}, ["#", "Recommendation", "Pillar", "Severity", "Score", "Impact / effort", "Resources", "Savings", "Applications", "Goal conflict"].map((t) => h("th", {}, t)))),
      h("tbody", {}, rows)) : h("p", { class: "muted" }, "No recommendations match these filters.")));
}

function lensNote(lens) {
  const weights = Object.entries(lens.pillar_weights || {}).map(([pillar, weight]) => `${pillar} x${weight}`).join(", ");
  return h("div", { class: "callout info small" },
    h("strong", {}, `${lens.name} lens: `), lens.description,
    weights ? ` Pillar weights: ${weights}.` : "", " ",
    h("a", { href: lens.guidance_url, target: "_blank", rel: "noopener noreferrer" }, "Well-Architected guidance"));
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
    h("table", {}, h("thead", {}, h("tr", {}, ["", "Resource", "Resource group", "Applications", "30-day cost", "Status", "Finding"].map((t) => h("th", {}, t)))),
      h("tbody", {}, item.findings.slice(0, 100).map((f) => h("tr", {},
        h("td", {}, h("input", { type: "checkbox", "data-finding": f.id, "aria-label": `Select ${f.resource || f.id}` })),
        h("td", {}, f.resource || "—", h("div", { class: "small muted" }, [f.resource_type, f.location].filter(Boolean).join(" · "))),
        h("td", {}, f.resource_group || "—"),
        h("td", { class: "small" }, f.applications.join(", ")),
        h("td", {}, f.monthly_cost ? money(f.monthly_cost) : ""),
        h("td", { class: "small" }, statusBadge(f.status) || "Open", f.tracking && f.tracking.note ? h("div", { class: "muted" }, f.tracking.note) : null,
          f.tracking && f.tracking.review_by ? h("div", { class: "muted" }, `Review by ${f.tracking.review_by}`) : null),
        h("td", { class: "small" }, h("code", {}, f.id), f.title !== item.recommendation ? h("div", { class: "muted" }, f.title) : null))))));

  const remediation = h("div", { class: "panel", id: "remediation" });
  setView(header, h("div", { class: "grid two section" }, why, tradeoffs), h("div", { class: "section" }, trackingPanel(item)),
    h("div", { class: "section" }, remediation), h("div", { class: "section" }, resources));
  loadRemediation(remediation, representative.id, false);
}

function trackingPanel(item) {
  const counts = Object.entries(item.status_counts || {});
  const status = h("select", { "aria-label": "New status" }, STATUSES.map((s) => h("option", { value: s }, s)));
  const note = h("input", { type: "text", maxlength: 500, size: 60, placeholder: "Reason or note (required for accepted risk and dismissed)", "aria-label": "Reason or note" });
  const reviewBy = h("input", { type: "date", "aria-label": "Review by" });
  const reviewField = h("label", { class: "row small" }, "Review by (optional)", reviewBy);
  const sync = () => { reviewField.hidden = status.value !== "Accepted risk"; };
  status.addEventListener("change", sync);
  sync();
  const apply = async () => {
    const selected = [...view.querySelectorAll("[data-finding]:checked")].map((c) => c.dataset.finding);
    const body = { status: status.value, note: note.value.trim(), ...(selected.length ? { finding_ids: selected } : { source: item.source, rule_id: item.rule_id }) };
    if (status.value === "Accepted risk" && reviewBy.value) body.review_by = reviewBy.value;
    try {
      const result = await api("/api/tracking", { method: "PUT", body: JSON.stringify(body) });
      toast(`Marked ${result.updated} finding${result.updated === 1 ? "" : "s"} ${result.status}.`);
      route();
    } catch (error) {
      toast(`Couldn't update the status: ${error.message}`);
    }
  };
  return h("div", { class: "panel stack" },
    h("div", { class: "spread" }, h("h2", {}, "Status"), h("a", { href: "#/tracking", class: "small" }, "All tracked findings →")),
    h("div", { class: "row" }, counts.map(([s, n]) => h("span", { class: `badge status ${slug(s)}` }, `${s}: ${n}`))),
    h("p", { class: "small muted" }, "Applies to the resources you check below, or to all of them. The next scan verifies Fixed: gone means Resolved, still there means it reopens. Accepted risk and dismissed leave the rankings."),
    h("div", { class: "row" }, status, note), reviewField,
    h("div", {}, h("button", { class: "primary", onclick: apply }, "Update status")));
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

// ---------- topology ----------

const SVG_NS = "http://www.w3.org/2000/svg";
const TOPO_TIERS = [["edge", "Edge"], ["compute", "Compute"], ["data", "Data & services"], ["external", "External"],
  ["network", "Network"], ["monitoring", "Monitoring"], ["other", "Other"]];
const TOPO_ISSUES = [["single_points_of_failure", "Single points of failure"], ["shared_dependencies", "Shared dependencies"],
  ["cross_region", "Cross-region dependencies"], ["failing_calls", "Failing calls"], ["slow_calls", "Slow calls"]];
const TOPO_NETWORK_KINDS = new Set(["in-subnet", "part-of", "peered-with", "nsg", "network-interface", "public-ip", "private-link", "vnet-integration", "telemetry"]);
const TOPO = { w: 180, h: 46, gx: 24, gy: 44, top: 44, left: 132, perRow: 7 };
const topoState = { application: "", network: false };

function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value !== null && value !== undefined && value !== false) el.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

const clip = (text, length) => (text.length > length ? `${text.slice(0, length - 1)}…` : text);

function edgeClass(edge) {
  if (edge.kind === "observed-call") return edge.failing ? "observed failing" : "observed";
  return TOPO_NETWORK_KINDS.has(edge.kind) ? "network" : "config";
}

function edgeSummary(edge) {
  const ev = edge.evidence || {};
  if (edge.kind === "observed-call") {
    return `${ev.calls} calls, ${ev.failures} failed (${((ev.failure_rate || 0) * 100).toFixed(1)}%), p95 ${ev.p95_ms} ms over ${ev.days || 7} days`;
  }
  if (edge.kind === "rbac-access") return [ev.role, ev.via].filter(Boolean).join(" via ");
  if (edge.kind === "routes-to") return ev.address || "";
  return "";
}

// Rows by tier (wrapped at TOPO.perRow), with nodes ordered by the average position of their neighbors to reduce crossings.
// Resources that others are hosted on (App Service plans, Container Apps environments, SQL servers) get their own row below.
function layoutTopology(nodes, edges) {
  const hosts = new Set(edges.filter((e) => e.kind === "hosted-on").map((e) => e.target));
  const rows = [];
  for (const [tier, label] of TOPO_TIERS) {
    const groups = [[nodes.filter((n) => n.tier === tier && !hosts.has(n.id)), label],
      [nodes.filter((n) => n.tier === tier && hosts.has(n.id)), tier === "compute" ? "Hosting" : ""]];
    let first = true;
    for (const [items, groupLabel] of groups) {
      for (let i = 0; i < items.length; i += TOPO.perRow) {
        rows.push({ tier, label: i === 0 && (first || groupLabel) ? (groupLabel || label) : "", items: items.slice(i, i + TOPO.perRow) });
        first = false;
      }
    }
  }
  const neighbors = new Map(nodes.map((n) => [n.id, []]));
  for (const e of edges) {
    if (neighbors.has(e.source) && neighbors.has(e.target)) {
      neighbors.get(e.source).push(e.target);
      neighbors.get(e.target).push(e.source);
    }
  }
  const pos = new Map();
  const place = () => rows.forEach((row, r) => row.items.forEach((n, i) => {
    pos.set(n.id, { x: TOPO.left + i * (TOPO.w + TOPO.gx), y: TOPO.top + r * (TOPO.h + TOPO.gy), row: r });
  }));
  place();
  for (let pass = 0; pass < 3; pass += 1) {
    for (const row of rows) {
      const key = (n) => {
        const xs = neighbors.get(n.id).map((id) => pos.get(id)).filter((p) => p && p.row !== pos.get(n.id).row).map((p) => p.x);
        return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : pos.get(n.id).x;
      };
      const keys = new Map(row.items.map((n) => [n.id, key(n)]));
      row.items.sort((a, b) => keys.get(a.id) - keys.get(b.id) || a.name.localeCompare(b.name));
    }
    place();
  }
  return { rows, pos };
}

function edgePath(a, b) {
  const ax = a.x + TOPO.w / 2;
  const bx = b.x + TOPO.w / 2;
  if (a.row === b.row) {
    const y = a.y;
    return `M ${ax} ${y} C ${ax} ${y - 34}, ${bx} ${y - 34}, ${bx} ${y}`;
  }
  const down = b.y > a.y;
  const y1 = down ? a.y + TOPO.h : a.y;
  const y2 = down ? b.y : b.y + TOPO.h;
  const mid = (y1 + y2) / 2;
  return `M ${ax} ${y1} C ${ax} ${mid}, ${bx} ${mid}, ${bx} ${y2}`;
}

function topologyDiagram(data, onSelect) {
  const { rows, pos } = layoutTopology(data.nodes, data.edges);
  const columns = Math.max(1, ...rows.map((r) => r.items.length));
  const width = TOPO.left + columns * (TOPO.w + TOPO.gx);
  const height = TOPO.top * 2 + rows.length * (TOPO.h + TOPO.gy);
  const marker = (id, cls) => svg("marker", { id, viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "7", markerHeight: "7", orient: "auto-start-reverse" },
    svg("path", { d: "M 0 0 L 10 5 L 0 10 z", class: `topo-arrow ${cls}` }));
  const root = svg("svg", { class: "topology-svg", viewBox: `0 0 ${width} ${height}`, width, height, role: "group",
    "aria-label": `Dependency diagram with ${data.nodes.length} resources and ${data.edges.length} dependencies` },
  svg("defs", {}, marker("topo-arrow-config", "config"), marker("topo-arrow-observed", "observed"),
    marker("topo-arrow-failing", "failing"), marker("topo-arrow-network", "network")));

  rows.forEach((row, r) => {
    if (!row.label) return;
    const span = rows.slice(r).findIndex((other, i) => i > 0 && (other.tier !== row.tier || other.label));
    const count = span === -1 ? rows.length - r : span;
    const y = TOPO.top + r * (TOPO.h + TOPO.gy) - TOPO.gy / 4;
    root.append(svg("rect", { class: `topo-band tier-${row.tier}`, x: 4, y, width: width - 8, height: count * (TOPO.h + TOPO.gy) - TOPO.gy / 2, rx: 8 }),
      svg("text", { class: "topo-band-label", x: 14, y: y + 18 }, row.label));
  });

  const edgeEls = [];
  const edgeLayer = svg("g", { class: "topo-edges" });
  for (const e of data.edges) {
    const a = pos.get(e.source);
    const b = pos.get(e.target);
    if (!a || !b) continue;
    const cls = edgeClass(e);
    const el = svg("path", { class: `topo-edge ${cls}`, d: edgePath(a, b), "marker-end": `url(#topo-arrow-${cls.split(" ").pop()})` },
      svg("title", {}, `${e.kind}${edgeSummary(e) ? `: ${edgeSummary(e)}` : ""}`));
    edgeEls.push([e, el]);
    edgeLayer.append(el);
  }
  root.append(edgeLayer);

  const nodeEls = new Map();
  for (const n of data.nodes) {
    const p = pos.get(n.id);
    const classes = ["topo-node", `tier-${n.tier}`, n.redundancy ? "spof" : "", n.in_scope ? "" : "outside"].filter(Boolean).join(" ");
    const g = svg("g", { class: classes, transform: `translate(${p.x} ${p.y})`, tabindex: 0, role: "button",
      "aria-label": `${n.name}, ${n.type_label}` },
    svg("title", {}, `${n.name}\n${n.type_label}${n.location ? ` · ${n.location}` : ""}${n.redundancy ? `\nNo redundancy: ${n.redundancy}` : ""}`),
    svg("rect", { width: TOPO.w, height: TOPO.h, rx: 8 }),
    svg("text", { class: "topo-name", x: 10, y: 19 }, clip(n.name, 23)),
    svg("text", { class: "topo-type", x: 10, y: 36 }, clip(`${n.type_label}${n.location ? ` · ${n.location}` : ""}`, 30)),
    n.finding_count ? svg("g", { class: "topo-count" }, svg("circle", { cx: TOPO.w - 12, cy: 12, r: 9 }),
      svg("text", { x: TOPO.w - 12, y: 16 }, n.finding_count > 99 ? "99+" : n.finding_count)) : null);
    g.addEventListener("click", () => onSelect(n.id));
    g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); onSelect(n.id); } });
    nodeEls.set(n.id, g);
    root.append(g);
  }

  root.highlight = (id) => {
    root.classList.toggle("has-selection", Boolean(id));
    const related = new Set([id]);
    for (const [e, el] of edgeEls) {
      const on = e.source === id || e.target === id;
      el.classList.toggle("related", on);
      if (on) { related.add(e.source); related.add(e.target); }
    }
    for (const [nid, el] of nodeEls) {
      el.classList.toggle("selected", nid === id);
      el.classList.toggle("related", related.has(nid));
    }
    const el = nodeEls.get(id);
    if (el) el.scrollIntoView({ block: "nearest", inline: "center", behavior: "smooth" });
  };
  return root;
}

function topologyDetails(data, id) {
  const node = data.nodes.find((n) => n.id === id);
  if (!node) return h("p", { class: "muted small" }, "Select a resource in the diagram to see its dependencies and findings.");
  const names = new Map(data.nodes.map((n) => [n.id, n.name]));
  const edgeItem = (e, otherId) => h("li", { class: "small" }, h("strong", {}, names.get(otherId) || otherId), ` · ${e.kind}`,
    edgeSummary(e) ? h("div", { class: "muted" }, edgeSummary(e)) : null, e.failing ? h("span", { class: "badge high" }, "Failing") : null);
  const outgoing = data.edges.filter((e) => e.source === id);
  const incoming = data.edges.filter((e) => e.target === id);
  return h("div", { class: "stack" },
    h("h2", {}, node.name),
    h("div", { class: "row small" }, h("span", { class: "badge" }, node.type_label), node.location ? h("span", { class: "badge" }, node.location) : null,
      node.in_scope ? null : h("span", { class: "badge" }, "Outside scan scope")),
    node.applications.length ? h("div", { class: "small muted" }, `Applications: ${node.applications.join(", ")}`) : null,
    node.redundancy ? h("div", { class: "callout small" }, `No redundancy: this ${node.type_label} ${node.redundancy}.`) : null,
    h("h3", {}, `Findings (${node.finding_count})`),
    node.findings.length ? h("ul", { class: "plain" }, node.findings.map((f) => h("li", { class: "small row" }, severityBadge(f.severity),
      h("a", { href: recommendationLink({ source: f.source, rule_id: f.rule_id }) }, f.title)))) : h("p", { class: "muted small" }, "None."),
    h("h3", {}, `Depends on (${outgoing.length})`),
    outgoing.length ? h("ul", { class: "plain" }, outgoing.map((e) => edgeItem(e, e.target))) : h("p", { class: "muted small" }, "Nothing."),
    h("h3", {}, `Used by (${incoming.length})`),
    incoming.length ? h("ul", { class: "plain" }, incoming.map((e) => edgeItem(e, e.source))) : h("p", { class: "muted small" }, "Nothing."),
    h("div", { class: "small muted code-id" }, node.id));
}

async function renderTopology() {
  const params = new URLSearchParams({ network: topoState.network });
  if (topoState.application) params.set("application", topoState.application);
  let data;
  try {
    data = await api(`/api/topology?${params}`);
  } catch (error) {
    if (error.status === 404 && topoState.application) {
      topoState.application = "";
      return renderTopology();
    }
    throw error;
  }
  const header = [h("h1", {}, "Topology"),
    h("p", { class: "muted" }, "How resources depend on each other: configuration from Resource Graph, managed identity access, and calls observed by Application Insights. Arrows point from a resource to what it depends on.")];
  if (!data.available) {
    setView(header, emptyState(data.note, h("button", { class: "primary", onclick: startScan }, "Run scan")));
    return;
  }
  const controls = h("div", { class: "filters" },
    h("div", { class: "field" }, h("label", { for: "topo-app" }, "Application"),
      h("select", { id: "topo-app", onchange: (e) => { topoState.application = e.target.value; route(); } },
        h("option", { value: "" }, "All resources"),
        data.applications.map((name) => h("option", { value: name, selected: topoState.application === name }, name)))),
    h("label", { class: "row" }, h("input", { type: "checkbox", checked: topoState.network,
      onchange: (e) => { topoState.network = e.target.checked; route(); } }), "Show network and monitoring detail"));
  const legend = h("div", { class: "row small topo-legend" },
    h("span", { class: "swatch config" }), "Configured", h("span", { class: "swatch observed" }), "Observed call",
    h("span", { class: "swatch failing" }), "Failing call", h("span", { class: "swatch network" }), "Network",
    h("span", { class: "swatch spof" }), "No redundancy", h("span", { class: "swatch outside" }), "Outside scan scope");

  const details = h("div", { class: "panel topo-details" });
  let diagram = null;
  const select = (id) => {
    details.replaceChildren(topologyDetails(data, id));
    if (diagram) diagram.highlight(id);
  };
  const issueCount = TOPO_ISSUES.reduce((total, [key]) => total + (data.issues[key] || []).length, 0);
  const issues = h("div", { class: "panel stack" }, h("h2", {}, `Topology issues (${issueCount})`),
    issueCount ? null : h("p", { class: "muted small" }, "No shared single points of failure, shared dependencies, cross-region dependencies, or failing calls found."),
    TOPO_ISSUES.filter(([key]) => (data.issues[key] || []).length).map(([key, label]) => h("div", { class: "stack" },
      h("h3", {}, `${label} (${data.issues[key].length})`),
      h("ul", { class: "plain topo-issues" }, data.issues[key].map((issue) => h("li", { class: "stack" },
        h("div", { class: "row" }, severityBadge(issue.severity), statusBadge(issue.status),
          h("a", { href: recommendationLink({ source: "Topology analysis", rule_id: issue.rule_id }) }, issue.resource),
          data.nodes.some((n) => n.id === issue.resource_id.toLowerCase())
            ? h("button", { class: "link small", type: "button", onclick: () => select(issue.resource_id.toLowerCase()) }, "Show in diagram") : null),
        h("div", { class: "small muted" }, issue.summary),
        issue.paths && issue.paths.length ? h("div", { class: "small" }, `Paths: ${issue.paths.join("; ")}`) : null))))));

  const notes = [...(data.notes || [])];
  if (data.truncated) notes.push(`The stored graph was trimmed to stay small (${Object.entries(data.truncated).map(([k, v]) => `${v} ${k}`).join(", ")} left out).`);
  const body = data.nodes.length
    ? h("div", { class: "topo-layout" },
      h("div", { class: "panel topo-canvas" }, (diagram = topologyDiagram(data, select))),
      details)
    : emptyState(topoState.application ? "No dependencies found for this application's resources." : "No dependencies found in the scanned scope.");
  details.replaceChildren(topologyDetails(data, ""));
  setView(header, controls, legend,
    h("p", { class: "small muted" }, `${data.counts.nodes} resources and ${data.counts.edges} dependencies${topoState.network ? "" : " (network and monitoring detail hidden)"}.`),
    body, issues,
    notes.length ? h("ul", { class: "plain small muted" }, notes.map((n) => h("li", {}, n))) : null);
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
  const scopePanel = h("div", { class: "panel section", id: "scope" }, h("h2", {}, "Scan scope"),
    h("p", { class: "muted" }, h("span", { class: "spinner" }), "Checking which subscriptions the dashboard and agent can read…"));

  const list = h("div", {});
  const groupList = h("div", { hidden: true },
    h("datalist", { id: "rg-list" }, groups.map((g) => h("option", { value: g }))),
    h("datalist", { id: "sub-list" }, (data.subscriptions || []).map((s) => h("option", { value: s }))),
    h("datalist", { id: "region-list" }, (data.regions || []).map((r) => h("option", { value: r }))),
    h("datalist", { id: "type-list" }, (data.resource_types || []).map((t) => h("option", { value: t }))));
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
      const rgs = splitList(value("resource_groups"));
      if (!value("name")) continue;
      payload.applications.push({
        name: value("name"), criticality: value("criticality"), resource_groups: rgs, tags, description: value("description"),
        subscriptions: splitList(value("subscriptions")), regions: splitList(value("regions")), resource_types: splitList(value("resource_types")),
      });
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
    scopePanel,
    h("div", { class: "panel section" }, h("h2", {}, "Pillar goals"), goals,
      h("div", { class: "row section" }, h("label", { for: "cost-target" }, "Monthly cost-reduction target (%)"), target)),
    h("div", { class: "panel section" }, h("div", { class: "spread" }, h("h2", {}, "Applications"),
      h("button", { onclick: () => addApp({ name: "", criticality: "Standard", resource_groups: [], tags: {} }) }, "Add application")),
      h("p", { class: "small muted" }, "Resource groups (comma-separated), a tag, and subscriptions select an application's resources; regions and resource types narrow them, or alone select every matching resource. Criticality boosts the ranking of its findings."),
      groupList, list),
    suggestions);
  loadScope(scopePanel);
}

function appRow(app) {
  const [tagKey, tagValue] = Object.entries(app.tags || {})[0] || ["", ""];
  const field = (label, input) => h("div", { class: "field" }, h("label", {}, label), input);
  const list = (name, values, placeholder, datalist) => h("input", { name, value: (values || []).join(", "), placeholder, list: datalist });
  const row = h("div", { class: "app-row" },
    field("Name", h("input", { name: "name", value: app.name, maxlength: 80, required: true })),
    field("Criticality", h("select", { name: "criticality" }, CRITICALITY.map((c) => h("option", { value: c, selected: app.criticality === c }, c)))),
    field("Resource groups", list("resource_groups", app.resource_groups, "", "rg-list")),
    field("Tag (key = value)", h("div", { class: "row" }, h("input", { name: "tag_key", value: tagKey, placeholder: "key" }), h("input", { name: "tag_value", value: tagValue, placeholder: "value or *" }))),
    field("Subscriptions", list("subscriptions", app.subscriptions, "subscription IDs", "sub-list")),
    field("Only in regions", list("regions", app.regions, "e.g. eastus2", "region-list")),
    field("Only resource types", list("resource_types", app.resource_types, "e.g. microsoft.web/sites", "type-list")),
    h("button", { class: "link", type: "button", "aria-label": "Remove application", onclick: () => row.remove() }, "Remove"),
    h("input", { type: "hidden", name: "description", value: app.description || "" }));
  return row;
}

const splitList = (text) => text.split(",").map((s) => s.trim()).filter(Boolean);

// ---------- scan scope ----------

function accessBadge(identity) {
  const labels = { ready: "Ready", "missing roles": `Missing ${identity.missing.join(", ")}`, "no access": "No access", unknown: "Unknown" };
  const cls = identity.status === "ready" ? "ok" : identity.status === "unknown" ? "" : "conflict";
  return h("span", { class: `badge ${cls}`, title: identity.missing.join(", ") }, labels[identity.status] || identity.status);
}

function scopeRow(s) {
  return h("tr", {},
    h("td", {}, h("input", { type: "checkbox", "data-sub": s.subscription_id, checked: s.selected, "aria-label": `Scan ${s.name || s.subscription_id}` })),
    h("td", {}, s.name || "—", h("div", { class: "small muted" }, s.subscription_id)),
    h("td", { class: "small" }, s.state),
    h("td", {}, accessBadge(s.identities.dashboard)),
    h("td", {}, accessBadge(s.identities.agent)));
}

function managementGroupRow(g) {
  const subs = g.subscriptions || [];
  return h("tr", {},
    h("td", {}, h("input", { type: "checkbox", "data-mg": g.management_group_id, checked: !!g.selected, "aria-label": `Scan management group ${g.name || g.management_group_id}` })),
    h("td", {}, g.name || "—", h("div", { class: "small muted" }, g.management_group_id)),
    h("td", { class: "small", title: subs.map((s) => s.name || s.subscription_id).join(", ") },
      g.identities ? `${subs.length} visible` : "Not checked"),
    h("td", {}, g.identities ? accessBadge(g.identities.dashboard) : "—"),
    h("td", {}, g.identities ? accessBadge(g.identities.agent) : "—"));
}

async function loadScope(panel) {
  let data;
  try {
    data = await api("/api/scope");
  } catch (error) {
    panel.replaceChildren(h("h2", {}, "Scan scope"), h("p", { class: "error" }, `Couldn't check subscriptions: ${error.message}`));
    return;
  }
  const tbody = h("tbody", {}, data.subscriptions.map(scopeRow));
  const commands = data.subscriptions.filter((s) => s.selected && s.commands.length).flatMap((s) => s.commands);
  const regions = h("div", { class: "chips" }, data.available_regions.length
    ? data.available_regions.map((r) => h("label", { class: "row small" },
      h("input", { type: "checkbox", "data-region": r.region, checked: data.regions.includes(r.region) }), `${r.region} (${r.resources})`))
    : h("span", { class: "small muted" }, "Regions appear after the first scan."));

  const addInput = h("input", { placeholder: "00000000-0000-0000-0000-000000000000", "aria-label": "Subscription ID to add", size: 40 });
  const addResult = h("div", { class: "small" });
  const add = async () => {
    const id = addInput.value.trim().toLowerCase();
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id)) {
      addResult.replaceChildren(h("span", { class: "error" }, "Enter a subscription ID (GUID)."));
      return;
    }
    addResult.replaceChildren(h("span", { class: "spinner" }), "Checking access…");
    try {
      const access = await api("/api/scope/check", { method: "POST", body: JSON.stringify({ subscription_id: id }) });
      if (!panel.querySelector(`[data-sub="${id}"]`)) {
        tbody.append(scopeRow({ subscription_id: id, name: "", state: "Added", selected: true, ...access }));
      }
      addResult.replaceChildren(access.ready
        ? h("p", {}, "Both identities can read this subscription. Save the scope to include it.")
        : h("div", {}, h("p", {}, "Added to the list. Before scanning it, an Owner or User Access Administrator of the subscription runs:"),
          h("pre", {}, h("code", {}, access.commands.join("\n")))));
    } catch (error) {
      addResult.replaceChildren(h("span", { class: "error" }, error.message));
    }
  };
  const save = async () => {
    const subscription_ids = [...panel.querySelectorAll("[data-sub]")].filter((c) => c.checked).map((c) => c.dataset.sub);
    const management_group_ids = [...panel.querySelectorAll("[data-mg]")].filter((c) => c.checked).map((c) => c.dataset.mg);
    const selectedRegions = [...panel.querySelectorAll("[data-region]")].filter((c) => c.checked).map((c) => c.dataset.region);
    try {
      await api("/api/scope", { method: "PUT", body: JSON.stringify({ subscription_ids, management_group_ids, regions: selectedRegions }) });
      toast("Scan scope saved. Run a scan to apply it.");
      loadScope(panel);
    } catch (error) {
      toast(`Couldn't save the scope: ${error.message}`);
    }
  };

  const groups = data.management_groups || [];
  const groupIds = new Set(groups.map((g) => g.management_group_id.toLowerCase()));
  const mgBody = h("tbody", {}, [
    ...groups.map((g) => managementGroupRow({ ...g, selected: true })),
    ...(data.available_management_groups || []).filter((g) => !groupIds.has(g.management_group_id.toLowerCase()))
      .map((g) => managementGroupRow({ ...g, selected: false })),
  ]);
  const mgCommands = groups.filter((g) => g.commands.length).flatMap((g) => g.commands);
  const mgInput = h("input", { placeholder: "management-group-id", "aria-label": "Management group ID to add", size: 30 });
  const mgResult = h("div", { class: "small" });
  const addGroup = async () => {
    const id = mgInput.value.trim();
    if (!/^[A-Za-z0-9\-_.()]{1,90}$/.test(id)) {
      mgResult.replaceChildren(h("span", { class: "error" }, "Enter a management group ID (not its display name)."));
      return;
    }
    mgResult.replaceChildren(h("span", { class: "spinner" }), "Checking access…");
    try {
      const access = await api("/api/scope/check-management-group", { method: "POST", body: JSON.stringify({ management_group_id: id }) });
      const existing = [...panel.querySelectorAll("[data-mg]")].find((c) => c.dataset.mg.toLowerCase() === id.toLowerCase());
      if (existing) existing.closest("tr").replaceWith(managementGroupRow({ ...access, selected: true }));
      else mgBody.append(managementGroupRow({ ...access, selected: true }));
      mgResult.replaceChildren(access.ready
        ? h("p", {}, `Both identities can read this management group (${access.subscriptions.length} subscriptions visible). Save the scope to include it.`)
        : h("div", {}, h("p", {}, "Added to the list. Roles assigned on the management group apply to every subscription under it. An Owner or User Access Administrator of the group runs:"),
          h("pre", {}, h("code", {}, access.commands.join("\n")))));
    } catch (error) {
      mgResult.replaceChildren(h("span", { class: "error" }, error.message));
    }
  };

  // replaceChildren renders null as the text "null", so drop the optional sections that are absent.
  panel.replaceChildren(...[
    h("div", { class: "spread" }, h("h2", {}, "Scan scope"), h("button", { onclick: save }, "Save scope")),
    h("p", { class: "small muted" }, data.using_default
      ? "No selection saved yet: scans use the subscriptions set at deployment (WAF_SUBSCRIPTION_IDS). Select subscriptions and save to choose your own."
      : "Scans, the daily scan job, and the agent use this selection. Clear every box and save to go back to the deployment default."),
    h("table", {}, h("thead", {}, h("tr", {}, ["Scan", "Subscription", "State", "Dashboard access", "Agent access"].map((t) => h("th", {}, t)))), tbody),
    commands.length ? h("div", { class: "callout section" }, h("p", {}, "Some selected subscriptions are missing read-only roles. An Owner or User Access Administrator runs:"),
      h("pre", {}, h("code", {}, commands.join("\n")))) : null,
    h("h3", { class: "section" }, "Add a subscription the dashboard can't see yet"),
    h("div", { class: "row" }, addInput, h("button", { onclick: add }, "Check access")), addResult,
    h("h3", { class: "section" }, "Management groups"),
    h("p", { class: "small muted" }, "Scans also cover every enabled subscription under a selected management group, including ones added later."),
    mgBody.children.length
      ? h("table", {}, h("thead", {}, h("tr", {}, ["Scan", "Management group", "Subscriptions", "Dashboard access", "Agent access"].map((t) => h("th", {}, t)))), mgBody)
      : h("p", { class: "small muted" }, "The dashboard can't see any management groups. Add one by ID to check access."),
    mgCommands.length ? h("div", { class: "callout section" }, h("p", {}, "Some selected management groups are missing read-only roles. An Owner or User Access Administrator runs:"),
      h("pre", {}, h("code", {}, mgCommands.join("\n")))) : null,
    h("div", { class: "row" }, mgInput, h("button", { onclick: addGroup }, "Check access")), mgResult,
    h("h3", { class: "section" }, "Regions"),
    h("p", { class: "small muted" }, "Leave every region unchecked to scan all of them. Global resources are always included."),
    regions].filter(Boolean));
}

// ---------- tracking ----------

const trackingFilter = { status: "" };

async function renderTracking() {
  const query = trackingFilter.status ? `?status=${encodeURIComponent(trackingFilter.status)}` : "";
  const data = await api(`/api/tracking${query}`);
  const counts = data.by_status || {};
  const chips = h("div", { class: "filters" }, ["In progress", "Fixed", "Accepted risk", "Dismissed", "Resolved", "Open"].map((s) =>
    h("button", { type: "button", class: trackingFilter.status === s ? "primary" : "", "aria-pressed": trackingFilter.status === s ? "true" : "false",
      onclick: () => { trackingFilter.status = trackingFilter.status === s ? "" : s; route(); } }, `${s} (${counts[s] || 0})`)));
  const rows = data.items.map((r) => h("tr", {},
    h("td", {}, statusBadge(r.effective_status) || "Open",
      r.effective_status !== r.status ? h("div", { class: "small muted" }, "Review date passed") : null),
    h("td", {}, r.title || r.finding_id, h("div", { class: "small muted" }, r.resource_name, " · ", h("code", {}, r.finding_id))),
    h("td", {}, r.pillar ? pillarBadge(r.pillar) : ""),
    h("td", { class: "small" }, r.note || "", r.review_by ? h("div", { class: "muted" }, `Review by ${r.review_by}`) : null),
    h("td", { class: "small" }, ago(r.updated_at), h("div", { class: "muted" }, r.updated_by))));
  setView(
    h("h1", {}, "Tracking"),
    h("p", { class: "muted" }, "Decisions recorded on findings. Each scan verifies findings marked Fixed: gone means Resolved, still there means they reopen. Accepted risk comes back when its review date passes."),
    data.resolved_in_latest_scan ? h("div", { class: "callout info section" }, `${data.resolved_in_latest_scan} tracked findings were resolved in the latest scan.`) : null,
    data.review_due.length ? h("div", { class: "callout section" }, `${data.review_due.length} accepted risks are due for review.`) : null,
    chips,
    h("div", { class: "panel" }, rows.length
      ? h("table", {}, h("thead", {}, h("tr", {}, ["Status", "Finding", "Pillar", "Reason or note", "Updated"].map((t) => h("th", {}, t)))), h("tbody", {}, rows))
      : h("p", { class: "muted" }, "Nothing tracked yet. Open a recommendation and set a status, or ask the agent.")));
}

// ---------- IaC review ----------

async function renderIacList() {
  const data = await api("/api/iac/reviews");
  const languages = data.languages || {};
  const terraformBaselines = data.terraform_baselines || {};
  const terraformReady = !!(languages.terraform && languages.terraform.available);
  const bicepReady = !languages.bicep || languages.bicep.available;
  const fileInput = h("input", { type: "file", id: "iac-file", accept: ".zip,.bicep,.bicepparam,.json,.tf,.tfvars" });
  const lensInfo = Object.fromEntries((data.lenses || []).map((l) => [l.baseline, l]));
  const ruleSetGroups = [["Pillars", (v) => !v.startsWith("Lens.") && v !== "Azure.MCSB.v1"], ["Workload lenses", (v) => v.startsWith("Lens.")],
    ["Security benchmark", (v) => v === "Azure.MCSB.v1"]];
  const lens = h("select", { id: "iac-lens", "aria-label": "Rule set" },
    ruleSetGroups.map(([group, test]) => h("optgroup", { label: group },
      Object.entries(data.baselines).filter(([value]) => test(value)).map(([value, label]) =>
        h("option", { value, title: lensInfo[value] ? lensInfo[value].description : null }, value in terraformBaselines ? label : `${label} (Bicep and ARM only)`)))));
  const status = h("div", { class: "small muted", role: "status" });
  const submit = async (start) => {
    status.replaceChildren(h("span", { class: "spinner" }), "Starting the review…");
    try {
      const result = await start();
      location.hash = `#/iac/${encodeURIComponent(result.review_id)}`;
    } catch (error) {
      status.replaceChildren(h("span", { class: "error" }, error.message));
    }
  };
  const upload = () => {
    const file = fileInput.files[0];
    if (!file) { status.textContent = "Choose a file first."; return; }
    submit(async () => {
      const params = new URLSearchParams({ name: file.name, baseline: lens.value });
      const response = await fetch(`/api/iac/reviews?${params}`, {
        method: "POST", body: file, headers: { "Content-Type": "application/octet-stream", "X-WAF-Client": "dashboard" },
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof body.detail === "string" ? body.detail : `HTTP ${response.status}`);
      return body;
    });
  };
  const sample = (language) => submit(() => api(`/api/iac/reviews/sample?${new URLSearchParams({ baseline: lens.value, language })}`, { method: "POST", body: "{}" }));
  const missing = Object.values(languages).filter((l) => !l.available).map((l) => l.reason);

  const form = h("div", { class: "panel stack" },
    h("h2", {}, "Review infrastructure as code before you deploy"),
    h("p", { class: "muted small" }, "Upload a .zip of your Bicep or Terraform project, a single .bicep, .bicepparam, or .tf file, or an ARM template. Bicep and ARM templates are compiled and checked with PSRule for Azure, whose rules map to the Well-Architected pillars; required parameters without values get labeled placeholders. Terraform is scanned statically with Trivy's Azure checks (no init, plan, or module downloads; modules must be local folders in the upload), mapped to pillars, and variables come from terraform.tfvars or *.auto.tfvars. Results are ranked against your goals. Don't upload files that contain secrets."),
    data.available ? (missing.length ? h("div", { class: "callout info small" }, missing.join(" ")) : null)
      : h("div", { class: "callout" }, data.unavailable_reason || "IaC review isn't available on this server."),
    h("div", { class: "filters" },
      h("div", { class: "field" }, h("label", { for: "iac-file" }, "Files"), fileInput),
      h("div", { class: "field" }, h("label", { for: "iac-lens" }, "Rule set (lens)"), lens),
      h("button", { class: "primary", type: "button", onclick: upload, disabled: !data.available }, "Review"),
      h("button", { type: "button", onclick: () => sample("bicep"), disabled: !bicepReady || !data.available }, "Try the Bicep sample"),
      h("button", { type: "button", onclick: () => sample("terraform"), disabled: !terraformReady }, "Try the Terraform sample")),
    h("p", { class: "small muted" }, "For Terraform, \"All pillars\" runs every Trivy Azure check and a pillar keeps the checks mapped to it; the Microsoft cloud security benchmark is Bicep and ARM only. A workload lens, modelled on the Well-Architected workload guidance, runs every check, keeps the results on the resource types that workload uses, and weights the pillars it emphasizes in the ranking."),
    status);

  const rows = data.reviews.map((r) => h("tr", {
    class: "clickable", tabindex: 0,
    onclick: () => (location.hash = `#/iac/${encodeURIComponent(r.review_id)}`),
    onkeydown: (e) => e.key === "Enter" && (location.hash = `#/iac/${encodeURIComponent(r.review_id)}`),
  },
    h("td", {}, r.name, h("div", { class: "small muted" }, r.language === "terraform" ? "Terraform" : "Bicep / ARM")),
    h("td", { class: "small" }, (r.language === "terraform" ? terraformBaselines : data.baselines)[r.baseline] || r.baseline || ""),
    h("td", { class: "small" }, r.created_at ? ago(r.created_at) : ""),
    h("td", {}, r.status === "running" ? h("span", {}, h("span", { class: "spinner" }), "Running") :
      r.status === "completed" ? "Completed" : h("span", { class: "error" }, "Failed")),
    h("td", {}, r.failures ?? ""), h("td", {}, r.high ?? ""), h("td", {}, r.resources ?? "")));
  const list = h("div", { class: "panel section" }, h("h2", {}, "Recent reviews"),
    rows.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Name", "Rule set", "When", "Status", "Failed checks", "High", "Resources"].map((t) => h("th", {}, t)))),
      h("tbody", {}, rows)) : h("p", { class: "muted" }, "No reviews yet."));
  setView(h("h1", {}, "IaC review"), form, list);
}

async function renderIacReview(reviewId) {
  const status = await api(`/api/iac/reviews/${encodeURIComponent(reviewId)}/status`).catch(() => null);
  const back = h("a", { href: "#/iac", class: "small" }, "← All reviews");
  if (status && status.status === "running") {
    const running = status.language === "terraform" ? "Scanning the Terraform with Trivy. This takes under a minute…"
      : "Compiling the templates and running PSRule for Azure. This takes about a minute…";
    setView(back, h("div", { class: "panel section" }, h("p", {}, h("span", { class: "spinner" }), running)));
    setTimeout(() => location.hash === `#/iac/${encodeURIComponent(reviewId)}` && route(), 4000);
    return;
  }
  let r;
  try {
    r = await api(`/api/iac/reviews/${encodeURIComponent(reviewId)}`);
  } catch (error) {
    setView(back, h("div", { class: "panel section error" }, (status && status.error) || error.message));
    return;
  }
  const terraform = r.language === "terraform";
  const header = h("div", { class: "panel stack" },
    h("a", { href: "#/iac", class: "small" }, "← All reviews"),
    h("h1", {}, r.name),
    h("div", { class: "row" }, h("span", { class: "badge" }, terraform ? "Terraform" : "Bicep / ARM"), h("span", { class: "badge" }, r.lens),
      h("span", { class: "badge" }, `${r.file_list.length} files`),
      h("span", { class: "badge" }, `${r.resources} resources evaluated`), h("span", { class: "badge" }, `${r.rules_failed} rules failed`),
      h("span", { class: "badge" }, `${r.rules_passed} checks passed`),
      h("span", { class: "badge", title: Object.entries(r.tools || {}).map(([k, v]) => `${k} ${v}`).join(", ") }, `${r.duration_s}s`)),
    r.workload_lens ? lensNote(r.workload_lens) : null,
    r.error ? h("div", { class: "callout" }, h("strong", {}, "Review failed: "), r.error) : null,
    r.compile_errors.length ? h("div", { class: "callout" }, h("strong", {}, terraform ? "Parser warnings: " : "Didn't compile: "), h("ul", { class: "plain" }, r.compile_errors.map((e) => h("li", { class: "small" }, e)))) : null,
    Object.keys(r.parameters_assumed).length ? h("div", { class: "callout info small" },
      h("strong", {}, terraform ? "Variables without a value (checks that depend on them may not run): " : "Placeholder values were used for: "),
      Object.entries(r.parameters_assumed).map(([file, names]) => `${file}: ${names.join(", ")}`).join("; "),
      terraform ? ". Add a terraform.tfvars file to review with real values." : ". Add a .bicepparam file to review with real values.") : null,
    (r.notes || []).length ? h("div", { class: "small muted" }, r.notes.join(" ")) : null,
    r.errors.length ? h("details", { class: "small" }, h("summary", {}, `${r.errors.length} rule or expansion errors`), h("ul", { class: "plain" }, r.errors.map((e) => h("li", {}, e)))) : null);

  const pillarPanel = h("div", { class: "panel bars" }, h("div", { class: "spread" }, h("h2", {}, "Failed checks by pillar"),
    h("div", { class: "legend" }, h("span", { class: "high" }, "High"), h("span", { class: "medium" }, "Medium"), h("span", { class: "low" }, "Low"))));
  const maxTotal = Math.max(...Object.values(r.findings_by_pillar).map((p) => p.total), 1);
  for (const pillar of PILLARS) {
    const p = r.findings_by_pillar[pillar];
    pillarPanel.append(h("div", { class: "bar-row" }, h("div", {}, pillar), bar([["high", p.High], ["medium", p.Medium], ["low", p.Low]], maxTotal), h("strong", {}, p.total)));
  }
  const resourcePanel = h("div", { class: "panel" }, h("h2", {}, "Resources evaluated"),
    h("table", {}, h("tbody", {}, r.resource_list.slice(0, 40).map((res) => h("tr", {},
      h("td", {}, res.name, h("div", { class: "small muted" }, res.type)),
      h("td", { class: "small" }, res.template, res.module_path.length ? h("div", { class: "muted" }, `module ${res.module_path.join(" / ")}`) : null))))));

  const recs = h("div", { class: "panel" }, h("h2", {}, "Failed checks, ranked for your goals"),
    r.recommendations.length ? h("table", {},
      h("thead", {}, h("tr", {}, ["#", "Check", "Pillar", "Severity", "Score", "Effort", "Resources", "Goal conflict"].map((t) => h("th", {}, t)))),
      h("tbody", {}, r.recommendations.flatMap((item, i) => {
        const detail = h("tr", { hidden: true }, h("td", {}), h("td", { colspan: 7 },
          h("p", { class: "small" }, item.tradeoffs.note),
          h("table", {}, h("tbody", {}, item.targets.map((t) => h("tr", {},
            h("td", { class: "small" }, t.resource, h("div", { class: "muted" }, t.type)),
            h("td", { class: "small" }, t.line ? `${t.template}:${t.line}` : t.template, t.module_path && t.module_path.length ? h("div", { class: "muted" }, `module ${t.module_path.join(" / ")}`) : null),
            h("td", { class: "small" }, (t.reasons || []).join(" ")))))),
          h("a", { class: "small", href: item.docs_url || `https://azure.github.io/PSRule.Rules.Azure/en/rules/${encodeURIComponent(item.rule)}/`, target: "_blank", rel: "noopener noreferrer" }, `${item.rule} documentation`)));
        const toggle = () => { detail.hidden = !detail.hidden; };
        const row = h("tr", { class: "clickable", tabindex: 0, onclick: toggle, onkeydown: (e) => e.key === "Enter" && toggle() },
          h("td", { class: "muted" }, i + 1),
          h("td", {}, h("div", {}, item.recommendation), h("div", { class: "small muted" }, item.rule)),
          h("td", {}, pillarBadge(item.pillar)), h("td", {}, severityBadge(item.severity)), h("td", {}, h("strong", {}, item.score)),
          h("td", { class: "small" }, item.effort), h("td", {}, item.affected_resources),
          h("td", {}, item.tradeoffs.conflicts_with_goals.length ? h("span", { class: "badge conflict" }, `⚠ ${item.tradeoffs.conflicts_with_goals.map((c) => c.pillar).join(", ")}`) : ""));
        return [row, detail];
      }))) : h("p", { class: "muted" }, "No failed checks for this rule set."));

  const agentPanel = h("div", { class: "panel", id: "agent-review" });
  const files = h("div", { class: "panel" }, h("h2", {}, "Files"), h("ul", { class: "plain" }, r.file_list.map((path) => {
    const pre = h("pre", { hidden: true });
    const show = async () => {
      if (!pre.hidden) { pre.hidden = true; return; }
      const source = await api(`/api/iac/reviews/${encodeURIComponent(reviewId)}/source?path=${encodeURIComponent(path)}`);
      pre.textContent = source.text;
      pre.hidden = false;
    };
    return h("li", {}, h("button", { class: "link", type: "button", onclick: show }, path),
      r.entry_points.includes(path) ? h("span", { class: "badge small" }, "entry point") : null, pre);
  })));

  setView(header, h("div", { class: "grid two section" }, pillarPanel, resourcePanel), h("div", { class: "section" }, agentPanel),
    h("div", { class: "section" }, recs), h("div", { class: "section" }, files));
  if (r.status === "completed") loadAgentReview(agentPanel, reviewId, false);
  else agentPanel.remove();
}

async function loadAgentReview(panel, reviewId, start, refresh = false) {
  panel.replaceChildren(h("div", { class: "spread" }, h("h2", {}, "Agent architecture review"), h("span", { class: "small muted" }, "AI-generated from the rule results and your files")));
  const url = `/api/iac/reviews/${encodeURIComponent(reviewId)}/agent-review`;
  let state;
  try {
    state = start ? await api(url, { method: "POST", body: JSON.stringify({ refresh }) }) : await api(url);
  } catch (error) {
    panel.append(h("p", { class: "error" }, error.message));
    return;
  }
  if (state.status === "generating") {
    panel.append(h("p", {}, h("span", { class: "spinner" }), "The agent is reading the results and your files. This takes about a minute…"));
    setTimeout(() => document.body.contains(panel) && loadAgentReview(panel, reviewId, false), 5000);
    return;
  }
  if (state.status === "error") panel.append(h("p", { class: "error" }, state.error));
  if (state.status !== "ready") {
    panel.append(h("p", { class: "muted" }, "Get a summary of the architecture, the top risks for your goals, minimal changes to your Bicep or Terraform, and the trade-offs."),
      h("button", { class: "primary", onclick: () => loadAgentReview(panel, reviewId, true) }, "Generate agent review"));
    return;
  }
  const labels = { summary: "Summary", risks: "Top risks", changes: "Recommended changes", tradeoffs: "Trade-offs & gaps" };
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
  panel.append(tabs, body, h("div", { class: "row small muted section" }, `Generated ${state.generated_at ? ago(state.generated_at) : ""}.`,
    h("button", { class: "link", onclick: () => loadAgentReview(panel, reviewId, true, true) }, "Regenerate")));
  if (keys.length) show(keys[0]);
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
    else if (page === "topology") await renderTopology();
    else if (page === "iac" && rest[0]) await renderIacReview(decodeURIComponent(rest[0]));
    else if (page === "iac") await renderIacList();
    else if (page === "profile") await renderProfile();
    else if (page === "tracking") await renderTracking();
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
