"use strict";

(() => {
  const el = (id) => document.getElementById(id);
  const LIST = "/api/v1/imported-alerts";
  const STATE = "/api/v1/imported-alert-sources/current/state";
  const MODE = "/api/v1/offline-preview";
  const severityNames = {critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unknown"};
  const outcomeNames = {
    never_attempted: "Never attempted", success_empty: "Successful · empty",
    success_nonempty: "Successful · nonempty", authorization_error: "Authorization error",
    transport_error: "Transport error", invalid_data: "Invalid data",
    unsupported_schema: "Unsupported schema", capacity_exceeded: "Capacity exceeded",
    retention_gap: "Retention gap", cursor_unverifiable: "Cursor unverifiable",
    publication_error: "Publication error"
  };
  let requestId = 0;
  let detailId = 0;
  let activeRequest = null;
  let detailRequest = null;
  let mode = "unknown";
  let sourceState = null;
  let selectedWindow = "24";
  let appliedFilters = null;
  let page = 0;
  let pageTokens = [null];
  let nextToken = null;
  let generationId = null;
  let selectedId = null;

  function put(id, value) { el(id).textContent = String(value); }
  function node(tag, className = "", value = null) {
    const item = document.createElement(tag);
    if (className) item.className = className;
    if (value !== null) item.textContent = String(value);
    return item;
  }
  function utc(value) {
    const date = new Date(value);
    return Number.isFinite(date.getTime())
      ? new Intl.DateTimeFormat("en-GB", {dateStyle: "medium", timeStyle: "medium", timeZone: "UTC"}).format(date) + " UTC"
      : "Unavailable";
  }
  function bounded(value, max = 140) {
    const content = String(value ?? "Unavailable");
    return content.length > max ? content.slice(0, max - 1) + "…" : content;
  }
  function icon(name, className = "") {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    svg.classList.add("ui-icon");
    if (className) svg.classList.add(className);
    svg.setAttribute("aria-hidden", "true");
    use.setAttribute("href", `/static/blueguard-icons.svg#${name}`);
    svg.append(use);
    return svg;
  }
  function badge(value, className) { return node("span", className, value); }
  function status(message, kind = "info") {
    put("imported-status", message);
    el("imported-status").dataset.kind = kind;
  }
  function modeLabel(value) {
    mode = value;
    if (value === "offline_fixture") {
      put("imported-mode", "OFFLINE FIXTURE");
      put("global-provenance", "Offline fixture");
      put("imported-provenance", "Offline fixture");
    } else if (value === "normal") {
      put("imported-mode", "READ-ONLY IMPORTED");
      put("global-provenance", "Imported contract");
      put("imported-provenance", "Imported contract");
    } else {
      put("imported-mode", "MODE UNVERIFIED");
      put("global-provenance", "Provenance unverified");
      put("imported-provenance", "Unverified");
    }
  }
  function assurance(state) {
    put("imported-acquisition", outcomeNames[state.acquisition_outcome] || state.acquisition_outcome);
    put("imported-freshness", state.publication_freshness);
    put("imported-health", state.source_health === "unknown"
      ? "Unknown · no observation"
      : `${state.source_health} · ${utc(state.source_health_observed_at_utc)}`);
    el("imported-source").value = state.source_instance_id;
  }
  function clearAssurance(label = "Unavailable") {
    put("imported-acquisition", label);
    put("imported-freshness", label);
    put("imported-health", label === "Unconfigured" ? "Unknown" : label);
    el("imported-source").value = "";
  }
  function empty(message) {
    const body = el("imported-body");
    body.replaceChildren();
    const row = node("tr");
    const cell = node("td", "loading", message);
    cell.colSpan = 6;
    row.append(cell);
    body.append(row);
  }
  function closeDetail() {
    ++detailId;
    if (detailRequest) detailRequest.abort();
    detailRequest = null;
    selectedId = null;
    el("imported-detail").classList.remove("is-open");
    el("imported-backdrop").hidden = true;
    put("imported-detail-title", "Investigation");
    put("imported-detail-content", "Select an alert to inspect its supported structured details. No raw event payload is exposed.");
    for (const row of el("imported-body").querySelectorAll("tr[aria-selected]")) row.setAttribute("aria-selected", "false");
  }
  function clearVisual() {
    closeDetail();
    sourceState = null;
    modeLabel("unknown");
    clearAssurance("Checking…");
    put("imported-page-label", "No current alert page");
    put("imported-generation", "No current generation");
    put("imported-page-number", "Page —");
    el("imported-prev").disabled = true;
    el("imported-next").disabled = true;
    empty("Checking imported source…");
  }
  function invalidate(message, kind = "error") {
    modeLabel("unknown");
    clearAssurance();
    sourceState = null;
    appliedFilters = null;
    page = 0;
    pageTokens = [null];
    nextToken = null;
    generationId = null;
    closeDetail();
    put("imported-page-label", "No current alert page");
    put("imported-generation", "No current generation");
    put("imported-page-number", "Page —");
    el("imported-prev").disabled = true;
    el("imported-next").disabled = true;
    empty("Imported alerts unavailable.");
    status(message, kind);
  }
  function controller() {
    const value = new AbortController();
    const timer = setTimeout(() => value.abort(), 8000);
    return {
      signal: value.signal,
      abort: () => {clearTimeout(timer); value.abort();},
      finish: () => clearTimeout(timer)
    };
  }
  async function json(url, signal) {
    const response = await fetch(url, {cache: "no-store", signal});
    const size = Number(response.headers.get("content-length"));
    if (Number.isFinite(size) && size > 1_000_000) throw new Error("response_too_large");
    let raw = "";
    if (response.body) {
      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8", {fatal: true});
      let bytes = 0;
      while (true) {
        const part = await reader.read();
        if (part.done) break;
        bytes += part.value.byteLength;
        if (bytes > 1_000_000) {await reader.cancel(); throw new Error("response_too_large");}
        raw += decoder.decode(part.value, {stream: true});
      }
      raw += decoder.decode();
    } else {
      raw = await response.text();
      if (new TextEncoder().encode(raw).length > 1_000_000) throw new Error("response_too_large");
    }
    if (!response.ok) {
      let code = "http_error";
      try {
        const parsed = JSON.parse(raw);
        if (typeof parsed.detail === "string" && parsed.detail.length <= 64) code = parsed.detail;
      } catch (_) { /* A typed fallback is enough for the UI. */ }
      const error = new Error(code);
      error.status = response.status;
      throw error;
    }
    return JSON.parse(raw);
  }
  function verifiedMode(value) {
    if (!value || value.schema_version !== 1 ||
        !["normal", "offline_fixture"].includes(value.mode) ||
        Object.keys(value).sort().join(",") !== "mode,schema_version") {
      throw new Error("invalid_mode");
    }
    return value.mode;
  }
  function verifiedState(value) {
    if (!value || value.schema_version !== 1 ||
        typeof value.source_instance_id !== "string" ||
        typeof value.acquisition_outcome !== "string" ||
        !["current", "stale", "unavailable"].includes(value.publication_freshness) ||
        !["available", "unavailable", "unknown"].includes(value.source_health) ||
        !(value.generation_id === null || typeof value.generation_id === "string")) {
      throw new Error("invalid_source_state");
    }
    return value;
  }
  function verifiedPage(value, state, limit) {
    if (!value || value.schema_version !== 1 || !Array.isArray(value.items) ||
        value.items.length > Number(limit) ||
        typeof value.generation_id !== "string" ||
        value.generation_id !== state.generation_id ||
        typeof value.published_at_utc !== "string" ||
        !(value.next_page_token === null ||
          (typeof value.next_page_token === "string" && value.next_page_token.length <= 1024)) ||
        value.items.some(item => !item || item.provenance !== "imported" ||
          typeof item.canonical_event_id !== "string" ||
          typeof item.rule_id !== "string" ||
          typeof item.event_at_utc !== "string" ||
          typeof item.source_instance_id !== "string" ||
          !(item.normalized_severity in severityNames))) {
      throw new Error("invalid_alert_page");
    }
    return value;
  }
  function setWindow(value) {
    selectedWindow = value;
    for (const button of document.querySelectorAll("[data-imported-window]")) {
      button.setAttribute("aria-pressed", String(button.dataset.importedWindow === value));
    }
  }
  function readFilters(state) {
    const from = el("imported-from").value;
    const to = el("imported-to").value;
    const rule = el("imported-rule").value.trim();
    if (new TextEncoder().encode(rule).length > 80) throw new Error("invalid_rule_filter");
    const result = {
      source_instance_id: state.source_instance_id,
      severity: el("imported-severity").value,
      rule_id: rule,
      from_utc: "", to_utc: "",
      limit: el("imported-limit").value
    };
    if (selectedWindow === "custom") {
      if (!from || !to) throw new Error("invalid_time_filter");
      const start = Date.parse(from + "Z");
      const end = Date.parse(to + "Z");
      if (!Number.isFinite(start) || !Number.isFinite(end) ||
          start >= end || end - start > 86_400_000) throw new Error("invalid_time_filter");
      result.from_utc = new Date(start).toISOString();
      result.to_utc = new Date(end).toISOString();
    } else if (selectedWindow !== "24") {
      const end = Date.parse(state.last_publication_at_utc);
      if (!Number.isFinite(end)) throw new Error("invalid_source_state");
      result.from_utc = new Date(end - Number(selectedWindow) * 3_600_000).toISOString();
      result.to_utc = new Date(end).toISOString();
    }
    return result;
  }
  function query(filters, token) {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value);
    if (token) params.set("page_token", token);
    return `${LIST}?${params}`;
  }
  function field(list, label, value) {
    const row = node("div", "investigation-field");
    row.append(node("dt", "", label), node("dd", "", value ?? "Unavailable"));
    list.append(row);
  }
  function group(parent, title, values) {
    const section = node("section", "investigation-group");
    section.append(node("h3", "", title));
    const list = node("dl", "investigation-list");
    for (const [label, value] of values) field(list, label, value);
    section.append(list);
    parent.append(section);
  }
  function renderDetail(alert) {
    const content = el("imported-detail-content");
    content.replaceChildren();
    put("imported-detail-title", bounded(alert.summary || `Rule ${alert.rule_id}`, 100));
    const hero = node("div", "investigation-hero");
    hero.append(icon(`severity-${alert.normalized_severity}`, `severity-${alert.normalized_severity}`));
    const heroCopy = node("div", "investigation-hero-copy");
    heroCopy.append(node("span", "investigation-rule", `RULE ${alert.rule_id}`));
    const tags = node("div", "investigation-tags");
    tags.append(badge(severityNames[alert.normalized_severity], `badge-severity badge-${alert.normalized_severity}`));
    tags.append(badge(mode === "offline_fixture" ? "OFFLINE FIXTURE" : "IMPORTED", "provenance-tag small"));
    tags.append(badge("READ-ONLY", "read-only-tag"));
    heroCopy.append(tags);
    hero.append(heroCopy);
    content.append(hero);
    const summary = node("div", "investigation-summary");
    summary.append(node("span", "section-label", "EVENT SUMMARY"));
    summary.append(node("p", "", bounded(alert.summary || "No summary supplied", 512)));
    content.append(summary);
    group(content, "Severity", [
      ["Original", alert.original_severity ? `${alert.original_severity.value} · ${alert.original_severity.scale}` : "Unavailable"],
      ["Normalized", severityNames[alert.normalized_severity]]
    ]);
    const context = [
      ["Event time", utc(alert.event_at_utc)],
      ["Source", `${alert.source_type} / ${alert.source_instance_id}`],
      ["Rule ID", alert.rule_id]
    ];
    if (alert.agent_id) context.push(["Agent ID", alert.agent_id]);
    if (alert.network) for (const [key, value] of Object.entries(alert.network)) {
      context.push([key.replaceAll("_", " "), value]);
    }
    group(content, "Event context", context);
    const technical = node("details", "investigation-technical");
    technical.append(node("summary", "", "Technical identifiers"));
    const identifiers = node("dl", "investigation-list");
    for (const [label, value] of [
      ["Source event ID", bounded(alert.source_event_id, 256)],
      ["Canonical event ID", alert.canonical_event_id],
      ["Source ingestion", alert.source_ingested_at_utc ? utc(alert.source_ingested_at_utc) : "Unavailable"],
      ["Acquired", utc(alert.acquired_at_utc)],
      ["Normalization policy", alert.normalization_policy_version],
      ["Normalization reasons", alert.normalization_reasons?.length ? alert.normalization_reasons.join(", ") : "None"]
    ]) field(identifiers, label, value);
    technical.append(identifiers);
    content.append(technical);
    el("imported-detail").classList.add("is-open");
    el("imported-backdrop").hidden = false;
  }
  async function selectAlert(alert, row) {
    if (mode === "unknown" || !sourceState || !generationId) return;
    selectedId = alert.canonical_event_id;
    for (const item of el("imported-body").querySelectorAll("tr[aria-selected]")) item.setAttribute("aria-selected", "false");
    row.setAttribute("aria-selected", "true");
    put("imported-detail-title", "Loading detail…");
    put("imported-detail-content", "Checking the read-only alert detail…");
    el("imported-detail").classList.add("is-open");
    el("imported-backdrop").hidden = false;
    el("imported-detail").focus();
    const id = ++detailId;
    if (detailRequest) detailRequest.abort();
    const request = controller();
    detailRequest = request;
    try {
      const full = await json(`${LIST}/${encodeURIComponent(alert.canonical_event_id)}`, request.signal);
      if (id !== detailId || selectedId !== alert.canonical_event_id) return;
      if (!full || full.provenance !== "imported" ||
          full.canonical_event_id !== alert.canonical_event_id ||
          JSON.stringify(full) !== JSON.stringify(alert)) {
        throw new Error("detail_mismatch");
      }
      renderDetail(full);
    } catch (error) {
      if (id === detailId) {
        put("imported-detail-title", "Detail unavailable");
        put("imported-detail-content", error.name === "AbortError"
          ? "Detail request timed out. Select the alert again."
          : "Detail changed or could not be read. Refresh the alert list.");
      }
    } finally {request.finish();}
  }
  function renderPage(result, targetPage) {
    page = targetPage;
    generationId = result.generation_id;
    nextToken = result.next_page_token;
    if (nextToken) pageTokens[page + 1] = nextToken;
    put("imported-generation", `Generation ${generationId.slice(0, 8)} · ${utc(result.published_at_utc)}`);
    put("imported-page-number", `Page ${page + 1}`);
    put("imported-page-label", `${result.items.length} alert${result.items.length === 1 ? "" : "s"} on this page`);
    el("imported-prev").disabled = page === 0;
    el("imported-next").disabled = !nextToken;
    if (!result.items.length) {
      empty("No alerts match this query. An empty page does not establish source health.");
      status("Successful empty query", "empty");
      return;
    }
    const body = el("imported-body");
    body.replaceChildren();
    for (const alert of result.items) {
      const row = node("tr");
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      row.setAttribute("aria-selected", "false");
      row.setAttribute("aria-label", `Inspect rule ${alert.rule_id} at ${utc(alert.event_at_utc)}`);
      const title = node("td");
      const primary = node("div", "alert-primary");
      const symbol = node("span", `alert-symbol severity-${alert.normalized_severity}`);
      symbol.append(icon(`severity-${alert.normalized_severity}`));
      const copy = node("span", "alert-copy");
      copy.append(node("strong", "", bounded(alert.summary || `Rule ${alert.rule_id}`, 95)));
      copy.append(node("small", "", alert.agent_id ? `Agent ${bounded(alert.agent_id, 80)}` : `Event ${bounded(alert.source_event_id, 80)}`));
      primary.append(symbol, copy);
      title.append(primary);
      const severity = node("td");
      severity.append(badge(severityNames[alert.normalized_severity], `badge-severity badge-${alert.normalized_severity}`));
      severity.append(node("small", "original-severity", alert.original_severity
        ? `Original ${alert.original_severity.value} · ${alert.original_severity.scale}`
        : "Original unavailable"));
      const source = node("td", "source-cell", bounded(alert.source_instance_id, 64));
      const rule = node("td", "rule-cell", alert.rule_id);
      const time = node("td", "time-cell", utc(alert.event_at_utc));
      const provenance = node("td");
      provenance.append(badge(mode === "offline_fixture" ? "OFFLINE FIXTURE" : "IMPORTED", "provenance-tag small"));
      row.append(title, severity, source, rule, time, provenance);
      row.addEventListener("click", () => selectAlert(alert, row));
      row.addEventListener("keydown", event => {
        if (event.key === "Enter" || event.key === " ") {event.preventDefault(); selectAlert(alert, row);}
      });
      body.append(row);
    }
    status(mode === "offline_fixture" ? "Offline fixture · read-only" : "Imported contract · read-only", "success");
  }
  async function load({reset = false, targetPage = 0} = {}) {
    const id = ++requestId;
    if (activeRequest) activeRequest.abort();
    const request = controller();
    activeRequest = request;
    if (reset) {
      page = 0;
      pageTokens = [null];
      nextToken = null;
      generationId = null;
      appliedFilters = null;
      targetPage = 0;
    }
    clearVisual();
    status("Checking imported source…");
    let stage = "mode";
    try {
      const identified = verifiedMode(await json(MODE, request.signal));
      if (id !== requestId) return;
      modeLabel(identified);
      stage = "state";
      const state = verifiedState(await json(STATE, request.signal));
      if (id !== requestId) return;
      sourceState = state;
      assurance(state);
      if (state.publication_freshness === "unavailable") {
        page = 0; pageTokens = [null]; nextToken = null; generationId = null;
        put("imported-page-label", "No readable publication");
        empty("No readable imported publication.");
        status(`Publication unavailable · ${state.publication_reason}`, "warning");
        return;
      }
      if (targetPage > 0 && generationId && state.generation_id !== generationId) {
        throw new Error("stale_generation");
      }
      stage = "filters";
      if (reset || !appliedFilters) appliedFilters = readFilters(state);
      stage = "list";
      const result = verifiedPage(await json(query(appliedFilters, pageTokens[targetPage]), request.signal), state, appliedFilters.limit);
      if (id !== requestId) return;
      renderPage(result, targetPage);
    } catch (error) {
      if (id !== requestId) return;
      if (stage === "state" && error.status === 503 && error.message === "source_unconfigured" && mode === "normal") {
        invalidate("No imported source is configured. Use the explicit offline fixture preview for sample alerts.", "warning");
        modeLabel("normal");
        put("imported-mode", "SOURCE UNCONFIGURED");
        put("global-provenance", "Source unconfigured");
        put("imported-provenance", "Normal runtime · unconfigured");
        clearAssurance("Unconfigured");
        put("imported-freshness", "Unavailable");
        empty("Imported alerts unavailable: source unconfigured.");
      } else {
        const message = error.name === "AbortError"
          ? "Request timed out. Current indicators cleared."
          : stage === "mode"
            ? "Provenance identification unavailable. No alerts can be shown."
            : stage === "state"
              ? "Source state unavailable. Current indicators cleared."
              : error.message === "stale_generation" || error.status === 409
                ? "Publication changed. Refresh from page 1."
                : error.message === "invalid_time_filter"
                  ? "Enter an increasing UTC range of at most 24 hours."
                  : error.message === "invalid_rule_filter"
                    ? "Rule ID exceeds 80 UTF-8 bytes."
                    : "Alert query unavailable. Current indicators cleared.";
        invalidate(message);
      }
    } finally {request.finish();}
  }
  function navigate() {
    const hash = location.hash.slice(1);
    const imported = !hash || hash === "imported-alerts";
    el("imported-alerts").hidden = !imported;
    el("legacy-overview").hidden = imported;
    const current = imported ? "imported-alerts" : (["zeek-connections", "telemetry-quality"].includes(hash) ? hash : "overview");
    const names = {"imported-alerts": "Imported Alerts", overview: "Overview", "zeek-connections": "Zeek Connections", "telemetry-quality": "Telemetry Quality"};
    put("current-view-label", names[current]);
    for (const item of document.querySelectorAll("[data-nav]")) {
      item.classList.toggle("selected", item.dataset.nav === current);
      if (item.dataset.nav === current) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    }
    document.querySelector(".sidebar").classList.remove("mobile-open");
    el("mobile-nav-toggle").setAttribute("aria-expanded", "false");
    if (!imported) closeDetail();
    if (!imported && hash && hash !== "overview") requestAnimationFrame(() => el(hash)?.scrollIntoView());
  }

  for (const button of document.querySelectorAll("[data-imported-window]")) {
    button.addEventListener("click", () => {setWindow(button.dataset.importedWindow); load({reset: true});});
  }
  for (const input of [el("imported-from"), el("imported-to")]) {
    input.addEventListener("input", () => setWindow("custom"));
  }
  el("imported-filters").addEventListener("submit", event => {event.preventDefault(); load({reset: true});});
  el("imported-clear").addEventListener("click", () => {
    el("imported-filters").reset();
    el("imported-advanced").open = false;
    setWindow("24");
    load({reset: true});
  });
  el("imported-refresh").addEventListener("click", () => load({reset: true}));
  el("imported-prev").addEventListener("click", () => {if (page > 0) load({targetPage: page - 1});});
  el("imported-next").addEventListener("click", () => {if (nextToken) load({targetPage: page + 1});});
  el("imported-close").addEventListener("click", closeDetail);
  el("imported-backdrop").addEventListener("click", closeDetail);
  window.addEventListener("keydown", event => {if (event.key === "Escape") closeDetail();});
  el("mobile-nav-toggle").addEventListener("click", () => {
    const open = document.querySelector(".sidebar").classList.toggle("mobile-open");
    el("mobile-nav-toggle").setAttribute("aria-expanded", String(open));
  });
  window.addEventListener("hashchange", navigate);
  navigate();
  setWindow("24");
  load({reset: true});
})();
