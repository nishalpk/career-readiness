const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
require("./soc.js");
const soc = globalThis.MiniSOC;
const text = records => records.map(entry => JSON.stringify(entry)).join("\n");
const rows = () => soc.decode(text(soc.demo()));
const mockWazuh = (event, rule) => ({ id: "166000.001", rule: { id: rule.id }, data: event, agent: { name: "WinLab" } });

test("12 synthetic events produce one alert per rule; seven controls stay quiet", () => {
  const state = soc.initialState();
  assert.deepEqual(soc.ingest(state, rows()), { events: 12, alerts: 5 });
  assert.deepEqual(Object.values(state.alerts).map(a => a.ruleId).sort(), soc.rules.map(r => r.id));
  assert.deepEqual(soc.ingest(state, rows()), { events: 0, alerts: 0 });
  assert.deepEqual(Object.values(state.alerts).map(a => a.eventId).sort(),
    ["lab-002", "lab-003", "lab-004", "lab-005", "lab-007"]);
});

test("Wazuh imports validate rule evidence and preserve source IDs without duplicating alerts", () => {
  const state = soc.initialState();
  soc.ingest(state, rows());
  const rule = soc.rules[3];
  const event = soc.demo()[3];
  const alert = mockWazuh(event, rule);
  assert.deepEqual(soc.ingest(state, soc.decode(text([alert]))), { events: 0, alerts: 0 });
  assert.deepEqual(state.alerts["lab-004:110104"].sources[1],
    { origin: "Wazuh alert file", managerId: "166000.001", agent: "WinLab" });
  assert.throws(() => soc.decode(text([mockWazuh({ ...event, click_result: "blocked" }, rule)])), /conditions/);
  assert.throws(() => soc.decode(text([mockWazuh(event, { id: "121212" })])), /No relevant/);
});

test("conflicting imports reject the whole batch and leave existing alert evidence intact", () => {
  const state = soc.initialState();
  soc.ingest(state, rows());
  const original = soc.demo()[3];
  const before = JSON.stringify(state);
  assert.throws(() => soc.ingest(state, soc.decode(text([
    { ...original, event_id: "lab-fresh" }, { ...original, click_result: "blocked" }
  ]))), /Conflicting records/);
  assert.equal(JSON.stringify(state), before);
  assert.throws(() => soc.decode("{"), /line 1/);
});

test("incident linking pivots on shared IDs and excludes unrelated messages", () => {
  const state = soc.initialState();
  soc.ingest(state, rows());
  const hit = state.alerts["lab-004:110104"];
  const incident = soc.createIncident(state, hit);
  assert.equal(soc.linkRelated(state, incident), 3);
  assert.equal(soc.linkRelated(state, incident), 0);
  assert.equal(soc.createIncident(state, state.alerts["lab-003:110102"]), incident);
  assert.ok(!incident.alertIds.includes("lab-005:110103"));
  assert.deepEqual(soc.related(state, state.evidence[hit.eventId]).map(event => event.event_id),
    ["lab-002", "lab-003", "lab-004", "lab-007"]);
});

test("shipped Wazuh rules and JSONL fixtures match the local rule definitions", () => {
  const load = name => fs.readFileSync(path.join(__dirname, "lab", name), "utf8");
  const xml = load("mini_soc_rules.xml");
  const fixtures = soc.decode(load("email-events.jsonl"));
  assert.deepEqual(fixtures.map(row => row.event), soc.demo());
  for (const rule of soc.rules) {
    const snippet = xml.split('<rule id="' + rule.id + '"')[1].split("</rule>")[0];
    for (const [key, value] of Object.entries(rule.when)) {
      assert.ok(snippet.includes('<field name="' + key + '" type="pcre2">^' + value + '$</field>'));
    }
  }
});

test("console can generate, triage, investigate, save and export an escaped incident report", async () => {
  const handlers = {};
  const make = () => ({ addEventListener: (id, cb) => { handlers[id] = cb; }, focus() {} });
  const nodes = Object.fromEntries(["#screen", "#feedback", "#file", "#alert-rows",
    "#alert-detail", "#alert-count"].map(id => [id, make()]));
  const screen = nodes["#screen"];
  let exported, stored;
  const env = {
    MiniSOC: soc, Blob, setTimeout() {}, clearTimeout() {},
    FormData: class { constructor(form) { return Object.entries(form.values); } },
    localStorage: { getItem: () => stored, setItem: (_key, value) => { stored = value; } },
    document: {
      addEventListener: (id, cb) => { handlers[id] = cb; },
      querySelector: id => nodes[id],
      querySelectorAll: () => [],
      createElement: () => ({ click() {} })
    },
    URL: { createObjectURL(blob) { exported = blob; return "blob:test"; } }
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "console.js"), "utf8"), env);
  const click = dataset => handlers.click({ target: { closest: () => ({ dataset }) } });
  const submit = (id, values) => handlers.submit({ target: { id, values }, preventDefault() {} });
  assert.match(screen.innerHTML, /Alert queue/);
  click({ action: "demo" });
  assert.equal((nodes["#alert-rows"].innerHTML.match(/data-alert=/g) || []).length, 5);
  click({ alert: "lab-004:110104" });
  assert.match(nodes["#alert-detail"].innerHTML, /finance@northstar\.example/);
  submit("alert-form", { status: "Investigating", disposition: "True positive", notes: "<test note>" });
  click({ action: "incident-open" });
  click({ action: "link" });
  submit("case-form", { title: "Payroll case", owner: "Analyst", status: "Contained",
    summary: "Observed click", scope: "Finance mailbox", containment: "Simulated session review", recovery: "Await validation" });
  assert.match(screen.innerHTML, /4 alerts/);
  click({ action: "export" });
  const report = await exported.text();
  assert.match(report, /Executive summary/);
  assert.match(report, /&lt;test note&gt;/);
  assert.match(report, /110104/);
  assert.match(report, /Evidence timeline/);
  assert.match(report, /Browser synthetic lab/);
  assert.doesNotMatch(report, /Supplier statement/);
  assert.equal(JSON.parse(stored).incidents["INC-001"].status, "Contained");
});
