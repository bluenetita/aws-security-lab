"use strict";

// Execute with a modern JavaScript runtime by calling runBlueGuardUITests(source).
// It runs the shipped UI script against a small deterministic DOM and fetch model.
async function runBlueGuardUITests(source) {
  const assert = (condition, message) => {if (!condition) throw new Error(message);};
  const MODE = "/api/v1/offline-preview";
  const STATE = "/api/v1/imported-alert-sources/current/state";
  const LIST = "/api/v1/imported-alerts";
  const stamp = "2026-12-03T17:15:00.000000Z";
  const sourceState = {
    schema_version: 1, source_instance_id: "blueguard-offline-fixture",
    acquisition_outcome: "success_nonempty", publication_freshness: "current",
    publication_reason: "none", source_health: "unknown",
    source_health_observed_at_utc: null, generation_id: "generation-one",
    last_publication_at_utc: stamp
  };
  const alert = (number, severity = "critical") => ({
    schema_version: 1, source_type: "wazuh_indexer",
    source_instance_id: "blueguard-offline-fixture",
    source_event_id: `sample-${number}`,
    canonical_event_id: `bgid1_${String(number).padStart(64, "0")}`,
    rule_id: `BG-${1000 + number}`, event_at_utc: stamp,
    source_ingested_at_utc: null, acquired_at_utc: stamp,
    original_severity: {scale: "wazuh_rule_level", value: 15},
    normalization_policy_version: "wazuh-level-v1",
    normalized_severity: severity, summary: `Controlled alert sample ${number}`,
    provenance: "imported", agent_id: `LAB-${number}`, network: null,
    confidence: null, quality_ref: null, source_ref: null,
    normalization_reasons: []
  });
  const page = (items, next = null) => ({
    schema_version: 1, generation_id: "generation-one", published_at_utc: stamp,
    items, next_page_token: next
  });
  const response = (status, body) => ({
    status, ok: status >= 200 && status < 300,
    headers: {get: () => null}, body: null,
    text: async () => JSON.stringify(body)
  });
  const flush = async () => {for (let index = 0; index < 70; index++) await Promise.resolve();};

  function environment(responder, options = {}) {
    class Element {
      constructor(tag = "div") {
        this.tagName = tag.toUpperCase(); this.children = []; this.attributes = {};
        this.listeners = {}; this.dataset = {}; this.value = ""; this.hidden = false;
        this.disabled = false; this.open = false; this._text = "";
        const classes = new Set();
        this.classList = {
          add: (...values) => values.forEach(value => classes.add(value)),
          remove: (...values) => values.forEach(value => classes.delete(value)),
          toggle: value => {if (classes.has(value)) {classes.delete(value); return false;} classes.add(value); return true;},
          contains: value => classes.has(value)
        };
      }
      set textContent(value) {this._text = String(value); this.children = [];}
      get textContent() {return this._text + this.children.map(child => child.textContent).join("");}
      append(...items) {this.children.push(...items);}
      replaceChildren(...items) {this._text = ""; this.children = [...items];}
      setAttribute(key, value) {this.attributes[key] = String(value);}
      getAttribute(key) {return this.attributes[key] ?? null;}
      removeAttribute(key) {delete this.attributes[key];}
      addEventListener(type, callback) {(this.listeners[type] ||= []).push(callback);}
      async dispatch(type, data = {}) {
        const event = {key: data.key, preventDefault() {}, ...data};
        for (const listener of this.listeners[type] || []) await listener(event);
      }
      querySelectorAll(selector) {
        if (selector !== "tr[aria-selected]") return [];
        const found = [];
        const visit = current => {
          for (const child of current.children) {
            if (child.tagName === "TR" && child.getAttribute("aria-selected") !== null) found.push(child);
            visit(child);
          }
        };
        visit(this);
        return found;
      }
      focus() {}
      scrollIntoView() {}
      reset() {}
    }
    const ids = new Map();
    const get = id => {if (!ids.has(id)) ids.set(id, new Element()); return ids.get(id);};
    get("imported-limit").value = options.limit || "20";
    for (const id of ["imported-severity", "imported-rule", "imported-from", "imported-to"]) get(id).value = "";
    const navigation = ["overview", "imported-alerts", "zeek-connections", "telemetry-quality"].map(value => {
      const item = new Element("a"); item.dataset.nav = value; return item;
    });
    const windows = ["1", "6", "24"].map(value => {
      const item = new Element("button"); item.dataset.importedWindow = value; return item;
    });
    const sidebar = new Element("aside");
    const document = {
      getElementById: get,
      createElement: tag => new Element(tag),
      createElementNS: (_namespace, tag) => new Element(tag),
      querySelector: selector => selector === ".sidebar" ? sidebar : null,
      querySelectorAll: selector => selector === "[data-nav]" ? navigation
        : selector === "[data-imported-window]" ? windows : []
    };
    const window = new Element("window");
    const location = {hash: ""};
    const timers = new Map();
    let timerId = 0;
    class MockAbortController {
      constructor() {
        const listeners = [];
        this.signal = {aborted: false, addEventListener: (_type, callback) => listeners.push(callback)};
        this.listeners = listeners;
      }
      abort() {
        if (this.signal.aborted) return;
        this.signal.aborted = true;
        for (const callback of this.listeners) callback();
      }
    }
    const requests = [];
    const fetch = (url, init) => {
      requests.push({url, init});
      return responder(url, init, requests.length);
    };
    const encoder = class {encode(value) {return Array.from(value);}};
    const decoder = class {decode(value) {return String(value);}};
    class MockParams {
      constructor(query = "") {
        this.values = new Map();
        for (const pair of query.split("&")) {
          if (!pair) continue;
          const [key, value] = pair.split("=");
          this.values.set(decodeURIComponent(key), decodeURIComponent(value || ""));
        }
      }
      set(key, value) {this.values.set(key, String(value));}
      get(key) {return this.values.get(key) ?? null;}
      has(key) {return this.values.has(key);}
      toString() {return [...this.values].map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`).join("&");}
    }
    new Function(
      "document", "window", "location", "fetch", "AbortController",
      "TextEncoder", "TextDecoder", "URLSearchParams", "setTimeout", "clearTimeout", "requestAnimationFrame",
      source
    )(
      document, window, location, fetch, MockAbortController, encoder, decoder, MockParams,
      callback => {timers.set(++timerId, callback); return timerId;},
      id => timers.delete(id), callback => callback()
    );
    return {
      get, windows, requests,
      fireTimers: () => {for (const callback of [...timers.values()]) callback(); timers.clear();},
      click: async id => {await get(id).dispatch("click"); await flush();},
      submit: async () => {await get("imported-filters").dispatch("submit"); await flush();}
    };
  }
  function responder(mode, items = [alert(1)], status = 200) {
    return url => {
      if (url === MODE) return Promise.resolve(response(status, {schema_version: 1, mode}));
      if (url === STATE) return Promise.resolve(response(200, sourceState));
      if (url.startsWith(LIST + "/")) return Promise.resolve(response(200, items[0]));
      if (url.startsWith(LIST + "?")) return Promise.resolve(response(200, page(items)));
      throw new Error(`Unexpected request: ${url}`);
    };
  }

  // Both modes need a positive, exact marker before any alert is rendered.
  for (const [mode, expected] of [["normal", "IMPORTED"], ["offline_fixture", "OFFLINE FIXTURE"]]) {
    const env = environment(responder(mode));
    await flush();
    assert(env.get("imported-body").textContent.includes(expected), `${mode} provenance label missing: ${env.get("imported-status").textContent}; ${env.get("imported-body").textContent}; ${env.requests.map(item => item.url).join(",")}`);
    assert(env.get("imported-freshness").textContent === "current", `${mode} freshness missing`);
    assert(env.get("imported-health").textContent.includes("Unknown"), `${mode} invented source health`);
    assert(env.requests.every(item => !item.init.method || item.init.method === "GET"), "Non-read-only request");
  }
  for (const failing of [
    () => Promise.resolve(response(500, {detail: "server_error"})),
    () => Promise.resolve(response(200, {mode: "normal"})),
    () => Promise.resolve(response(200, {schema_version: 1, mode: "unexpected"}))
  ]) {
    const env = environment(url => url === MODE ? failing() : responder("normal")(url));
    await flush();
    assert(env.requests.length === 1, "Mode failure reached source or list API");
    assert(env.get("imported-body").textContent.includes("unavailable"), "Mode failure left alerts visible");
    assert(env.get("imported-mode").textContent === "MODE UNVERIFIED", "Mode failure became normal");
    assert(env.get("imported-generation").textContent === "No current generation", "Mode failure left generation current");
  }
  {
    const env = environment((_url, init) => new Promise((_resolve, reject) => {
      init.signal.addEventListener("abort", () => {const error = new Error("timeout"); error.name = "AbortError"; reject(error);});
    }));
    env.fireTimers();
    await flush();
    assert(env.get("imported-status").textContent.includes("timed out"), "Timeout not reported");
    assert(env.get("imported-mode").textContent === "MODE UNVERIFIED", "Timeout exposed provenance");
  }
  {
    let phase = "success";
    const env = environment(url => {
      if (url === MODE) return Promise.resolve(response(200, {schema_version: 1, mode: "offline_fixture"}));
      if (url === STATE) return Promise.resolve(response(200, sourceState));
      if (url.startsWith(LIST + "/")) return Promise.resolve(response(200, alert(1)));
      if (url.startsWith(LIST + "?")) return Promise.resolve(
        phase === "failed" ? response(500, {detail: "server_error"}) : response(200, page([alert(1)]))
      );
      throw new Error("Unexpected request");
    });
    await flush();
    await env.get("imported-body").children[0].dispatch("click");
    await flush();
    assert(env.get("imported-detail-title").textContent.includes("Controlled alert"), "Detail failed to open");
    phase = "failed";
    await env.click("imported-refresh");
    assert(env.get("imported-acquisition").textContent === "Unavailable", "Failed refresh retained acquisition");
    assert(env.get("imported-freshness").textContent === "Unavailable", "Failed refresh retained freshness");
    assert(env.get("imported-generation").textContent === "No current generation", "Failed refresh retained generation");
    assert(env.get("imported-page-label").textContent === "No current alert page", "Failed refresh retained count");
    assert(env.get("imported-detail-title").textContent === "Investigation", "Failed refresh retained selection");
    assert(env.get("imported-next").disabled, "Failed refresh retained pagination");
    phase = "recovered";
    await env.click("imported-refresh");
    assert(env.get("imported-body").textContent.includes("OFFLINE FIXTURE"), "Recovery failed");
    assert(env.get("imported-freshness").textContent === "current", "Recovery did not restore assurance");
  }
  for (const failedStage of ["mode", "state"]) {
    let phase = "success";
    const env = environment(url => {
      if (url === MODE) return Promise.resolve(phase === "failed" && failedStage === "mode"
        ? response(500, {detail: "server_error"})
        : response(200, {schema_version: 1, mode: "offline_fixture"}));
      if (url === STATE) return Promise.resolve(phase === "failed" && failedStage === "state"
        ? response(500, {detail: "server_error"}) : response(200, sourceState));
      if (url.startsWith(LIST + "?")) return Promise.resolve(response(200, page([alert(1)])));
      throw new Error("Unexpected request");
    });
    await flush();
    assert(env.get("imported-body").textContent.includes("OFFLINE FIXTURE"), "Fixture setup failed");
    phase = "failed";
    await env.click("imported-refresh");
    assert(env.get("imported-mode").textContent === "MODE UNVERIFIED", `${failedStage} failure kept fixture mode current`);
    assert(env.get("imported-freshness").textContent === "Unavailable", `${failedStage} failure kept freshness current`);
    assert(env.get("imported-generation").textContent === "No current generation", `${failedStage} failure kept generation current`);
    assert(!env.get("imported-body").textContent.includes("IMPORTED"), `${failedStage} failure exposed a misleading alert`);
  }
  {
    const env = environment(url => url === MODE
      ? Promise.resolve(response(200, {schema_version: 1, mode: "normal"}))
      : url === STATE
        ? Promise.resolve(response(200, sourceState))
        : Promise.resolve(response(200, page([]))));
    await flush();
    assert(env.get("imported-status").textContent === "Successful empty query", "Empty success conflated with failure");
    assert(env.get("imported-freshness").textContent === "current", "Empty result erased valid state");
    assert(env.get("imported-body").textContent.includes("No alerts match"), "Empty result message missing");
  }
  {
    const env = environment(url => url === MODE
      ? Promise.resolve(response(200, {schema_version: 1, mode: "normal"}))
      : Promise.resolve(response(503, {detail: "source_unconfigured"})));
    await flush();
    assert(env.get("imported-mode").textContent === "SOURCE UNCONFIGURED", "Unconfigured source not distinct");
    assert(env.get("imported-freshness").textContent === "Unavailable", "Unconfigured source claimed freshness");
  }
  {
    let oldMode;
    const env = environment((url, _init, count) => {
      if (url === MODE && count === 1) return new Promise(resolve => {oldMode = resolve;});
      return responder("normal")(url);
    });
    await env.click("imported-refresh");
    assert(env.get("imported-body").textContent.includes("IMPORTED"), "New request did not complete");
    oldMode(response(200, {schema_version: 1, mode: "offline_fixture"}));
    await flush();
    assert(env.get("imported-mode").textContent === "READ-ONLY IMPORTED", "Stale mode replaced current response");
    assert(!env.get("imported-body").textContent.includes("OFFLINE FIXTURE"), "Stale fixture label reached table");
  }
  {
    const env = environment(url => {
      if (url === MODE) return Promise.resolve(response(200, {schema_version: 1, mode: "offline_fixture"}));
      if (url === STATE) return Promise.resolve(response(200, sourceState));
      const query = url.split("?")[1] || "";
      if (query.includes("severity=critical")) return Promise.resolve(response(200, page([alert(1)])));
      if (query.includes("page_token=")) return Promise.resolve(response(200, page([alert(6), alert(7), alert(8), alert(9)])));
      return Promise.resolve(response(200, page([alert(1), alert(2), alert(3), alert(4), alert(5)], "next-token")));
    }, {limit: "5"});
    await flush();
    assert(!env.get("imported-next").disabled, "Next page unavailable");
    await env.click("imported-next");
    assert(env.get("imported-page-number").textContent === "Page 2", "Pagination did not advance");
    env.get("imported-severity").value = "critical";
    await env.submit();
    assert(env.get("imported-page-number").textContent === "Page 1", "Filter did not reset page");
    assert(env.requests.some(item => item.url.includes("severity=critical")), "Severity filter not sent");
    env.get("imported-from").value = "2026-12-03T16:00:00";
    env.get("imported-to").value = "2026-12-03T17:00:00";
    await env.get("imported-from").dispatch("input");
    await env.submit();
    assert(env.requests.some(item => item.url.includes("from_utc=") && item.url.includes("to_utc=")), "UTC filter not sent");
  }
  return "PASS: executable frontend state-transition scenarios";
}
