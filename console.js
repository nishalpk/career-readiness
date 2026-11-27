(() => {
  const soc = globalThis.MiniSOC;
  const screen = document.querySelector("#screen");
  const feedback = document.querySelector("#feedback");
  const file = document.querySelector("#file");
  const alertStates = ["New", "Investigating", "Closed"];
  const dispositions = ["Undetermined", "True positive", "False positive", "Benign activity"];
  const caseStates = ["Investigating", "Contained", "Resolved"];
  const caseFields = [["owner", "Incident owner"], ["summary", "Executive summary / assessment"], ["scope", "Scope and business impact"],
    ["containment", "Containment and eradication"], ["recovery", "Recovery and follow-up"]];
  let state = soc.initialState();
  let view = "alerts", activeAlert = "", query = "", severity = "", status = "", timer;
  try {
    const stored = JSON.parse(localStorage.getItem(soc.storeKey));
    if (stored?.evidence && stored?.alerts && stored?.incidents) state = stored;
  } catch { /* A fresh session can also run without browser storage. */ }

  const h = value => String(value ?? "").replace(/[&<>"']/g, char =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
  const btn = (action, label, primary = false) => '<button class="button' + (primary ? " primary" : "") +
    '" type="button" data-action="' + action + '">' + label + "</button>";
  const heading = (title, subtitle) => "<h1>" + title + '</h1><p class="subtitle">' + subtitle + "</p>";
  const badge = value => '<span class="badge ' + h(value.toLowerCase()) + '">' + h(value) + "</span>";
  const alerts = () => Object.values(state.alerts);
  const getEvent = alert => state.evidence[alert.eventId];
  const rule = alert => soc.tracking.get(alert.ruleId);
  const stamp = value => value ? value.replace("T", " ").replace(/(?:\.\d{3})?Z$/, " UTC") : "";
  const options = (values, selected) => values.map(value =>
    '<option' + (value === selected ? " selected" : "") + ">" + h(value) + "</option>").join("");
  const dl = entries => '<dl class="details">' + entries.map(([key, value]) =>
    "<dt>" + h(key) + "</dt><dd>" + h(value || "—") + "</dd>").join("") + "</dl>";
  const input = (key, title, value, required = false) => "<label>" + title +
    '<input maxlength="160" name="' + key + '" value="' + h(value) + '"' + (required ? " required" : "") + "></label>";
  const area = (key, title, value) => "<label>" + title +
    '<textarea name="' + key + '" maxlength="5000">' + h(value) + "</textarea></label>";
  const select = (key, title, values, selected) => "<label>" + title + '<select name="' + key + '">' +
    options(values, selected) + "</select></label>";

  function note(text) {
    feedback.textContent = text;
    clearTimeout(timer);
    timer = setTimeout(() => { feedback.textContent = ""; }, 5500);
  }

  function save(text) {
    try {
      localStorage.setItem(soc.storeKey, JSON.stringify(state));
      if (text) note(text);
    } catch { note("Changes are available for this session. Browser storage is unavailable."); }
  }

  function render() {
    document.querySelectorAll("[data-view]").forEach(node => {
      node.classList.toggle("active", node.dataset.view === view);
      node.setAttribute("aria-current", node.dataset.view === view ? "page" : "false");
    });
    screen.innerHTML = ({ alerts: alertPage, incidents: incidentPage, lab: labPage })[view]();
    if (view === "alerts") updateQueue();
  }

  function alertPage() {
    const values = alerts();
    const metrics = [["Events ingested", Object.keys(state.evidence).length], ["New alerts", values.filter(a => a.status === "New").length],
      ["Open critical alerts", values.filter(a => rule(a).severity === "Critical" && a.status !== "Closed").length],
      ["Open incidents", Object.values(state.incidents).filter(c => c.status !== "Resolved").length]];
    return heading("Alert queue", "Triage email, link and mailbox activity.") + '<div class="metrics">' +
      metrics.map(([label, count]) => '<div class="metric"><span class="meta">' + label +
        "</span><strong>" + count + "</strong></div>").join("") +
      '</div><div class="split"><section class="panel"><div class="heading-row"><h2>Email alerts</h2><span class="meta" id="alert-count"></span></div>' +
      '<div class="filters"><input id="query" type="search" aria-label="Search alerts" placeholder="Search sender, recipient or rule" value="' + h(query) +
      '"><select id="severity" aria-label="Severity"><option value="">All severities</option>' + options(["Critical", "High", "Medium"], severity) +
      '</select><select id="alert-status" aria-label="Alert status"><option value="">All statuses</option>' + options(alertStates, status) +
      '</select></div><div id="alert-rows"></div></section><section class="panel" id="alert-detail" aria-label="Alert details"></section></div>';
  }

  function updateQueue() {
    const q = query.trim().toLowerCase();
    const visible = alerts().filter(alert => {
      const detection = rule(alert), event = getEvent(alert);
      return (!severity || severity === detection.severity) && (!status || status === alert.status) &&
        [detection.title, event.sender, event.recipient, event.subject, alert.id]
          .some(value => String(value || "").toLowerCase().includes(q));
    }).sort((a, b) => getEvent(b).observed_at.localeCompare(getEvent(a).observed_at) || a.id.localeCompare(b.id));
    const rows = document.querySelector("#alert-rows");
    rows.innerHTML = visible.map(alert => {
      const event = getEvent(alert), detection = rule(alert);
      return '<button type="button" class="row" data-alert="' + h(alert.id) + '" aria-pressed="' + (activeAlert === alert.id) +
        '"><span class="row-title">' + h(detection.title) + badge(detection.severity) + '</span><span class="meta">' +
        h(event.recipient + " · " + stamp(event.observed_at) + " · " + alert.status) + "</span></button>";
    }).join("") || '<p class="empty">' + (alerts().length ? "No alerts match these filters." : "Generate demo alerts or import telemetry to populate the queue.") + "</p>";
    document.querySelector("#alert-count").textContent = visible.length + " shown";
    document.querySelector("#alert-detail").innerHTML = state.alerts[activeAlert]
      ? alertDetail(state.alerts[activeAlert]) : '<p class="empty">Select an alert to inspect its evidence and start an investigation.</p>';
  }

  function evidenceRows(events) {
    return '<ol class="evidence">' + events.map(event => '<li><strong>' + h(event.kind.replaceAll("_", " ")) + "</strong> · " +
      h(event.recipient) + '<br><span class="meta">' + h(stamp(event.observed_at) + " · " + event.event_id + " · " +
        event.origins.join(", ")) + "</span></li>").join("") + "</ol>";
  }

  function sourceLabel(source) {
    return [source.origin, source.agent && "Agent " + source.agent, source.managerId && "Alert " + source.managerId].filter(Boolean).join(" · ");
  }

  function alertDetail(alert) {
    const event = getEvent(alert), detection = rule(alert);
    return '<div class="heading-row"><h2>' + h(detection.title) + "</h2>" + badge(detection.severity) + "</div>" +
      dl([["Subject", event.subject], ["From", event.sender], ["To", event.recipient], ["Observed", stamp(event.observed_at)],
        ["Rule", detection.id], ["Event", event.event_id], ["Campaign", event.campaign_id], ["Alert source", alert.sources.map(sourceLabel).join(" | ")],
        ["Matched fields", Object.entries(detection.when).map(([key, value]) => key + "=" + value).join(" · ")]]) +
      '<p class="banner">' + h(detection.response) + '</p><form id="alert-form"><div class="form-row">' +
      select("status", "Triage status", alertStates, alert.status) + select("disposition", "Disposition", dispositions, alert.disposition) +
      "</div>" + area("notes", "Investigation notes", alert.notes) +
      '<div class="tools"><button class="button" type="submit">Save triage</button>' + btn("incident-open", "Open incident", true) +
      '</div></form><div class="section"><h3>Related evidence</h3>' + evidenceRows(soc.related(state, event)) + "</div>";
  }

  function incidentPage() {
    const cases = Object.values(state.incidents).reverse();
    const selected = state.incidents[state.activeIncident];
    return heading("Incidents", "Document scope, decisions and response actions for the incident report.") +
      '<div class="split"><section class="panel"><h2>Incident register</h2>' +
      (cases.map(item => '<button type="button" class="row" data-incident="' + h(item.id) + '" aria-pressed="' + (item === selected) +
        '"><span class="row-title">' + h(item.title) + '</span><span class="meta">' +
        h(item.id + " · " + item.status + " · " + item.alertIds.length + " alerts") + "</span></button>").join("") ||
      '<p class="empty">Open an incident from an alert to begin.</p>') +
      '</section><section class="panel">' + (selected ? incidentDetail(selected) : '<p class="empty">Select an incident to view its investigation.</p>') + "</section></div>";
  }

  function incidentEvidence(item) {
    const map = new Map();
    for (const id of item.alertIds) {
      for (const event of soc.related(state, getEvent(state.alerts[id]))) map.set(event.event_id, event);
    }
    return [...map.values()].sort((a, b) => a.observed_at.localeCompare(b.observed_at));
  }

  function incidentDetail(item) {
    const linked = '<ul class="evidence">' + item.alertIds.map(id => {
      const alert = state.alerts[id];
      return '<li><button type="button" class="button" data-jump="' + h(id) + '">' + h(rule(alert).title) +
        '</button> <span class="meta">' + h(getEvent(alert).recipient) + "</span></li>";
    }).join("") + "</ul>";
    return '<div class="heading-row"><h2>' + h(item.id) + "</h2>" + badge(item.status) + '</div><form id="case-form">' +
      input("title", "Incident title", item.title, true) + '<div class="form-row">' +
      input("owner", "Incident owner", item.owner) + select("status", "Case status", caseStates, item.status) +
      "</div>" + caseFields.slice(1).map(([key, title]) => area(key, title, item[key])).join("") +
      '<div class="tools"><button type="submit" class="button primary">Save incident</button>' + btn("export", "Export report") +
      '</div></form><div class="section"><div class="heading-row"><h3>Linked alerts</h3>' + btn("link", "Link related alerts") + "</div>" +
      linked + '<h3>Evidence timeline</h3>' + evidenceRows(incidentEvidence(item)) +
      '<h3>Case activity</h3><ol class="evidence">' + item.activity.map(entry =>
        "<li>" + h(entry.message) + '<br><span class="meta">' + h(stamp(entry.time)) + "</span></li>").join("") + "</ol></div>";
  }

  function labPage() {
    return heading("Lab &amp; architecture", "Run the email security lab and verify how events become alerts and incident evidence.") +
      '<div class="lab"><section class="panel"><h2>Event flow</h2>' +
      '<ol class="flow"><li>Windows Eval VM</li><li>Wazuh agent</li><li>Wazuh manager</li><li>OpenSearch-based indexer</li></ol>' +
      '<p>In the full lab, Windows writes harmless email-security fixtures. Wazuh evaluates its rules and indexes alerts for the dashboard. Export the manager alert file and import it into this console to investigate and report.</p>' +
      '<p>The built-in demo runs the same rule conditions locally using synthetic metadata.</p><div class="tools">' +
      btn("demo", "Generate demo alerts", true) + btn("fixtures", "Download Windows fixture JSONL") +
      '</div></section><section class="panel"><h2>Detection rules</h2><ul class="evidence">' +
      soc.rules.map(item => "<li><strong>" + item.id + " · " + h(item.title) + "</strong> " + badge(item.severity) +
        '<br><code>' + h(Object.entries(item.when).map(([k, v]) => k + "=" + v).join(" · ")) + "</code></li>").join("") +
      '</ul></section><section class="panel"><h2>Lab files</h2><p>Open <code>README.md</code> in the project folder for VirtualBox deployment, Windows log collection, Wazuh rule verification and the report walkthrough.</p></section></div>';
  }

  function download(name, content, type) {
    const url = URL.createObjectURL(new Blob([content], { type }));
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function report(item) {
    const rows = item.alertIds.map(id => {
      const alert = state.alerts[id], event = getEvent(alert);
      return "<tr>" + [id, rule(alert).title, rule(alert).severity, event.recipient, alert.status,
        alert.disposition, alert.sources.map(sourceLabel).join(" | "), alert.notes].map(v => "<td>" + h(v || "—") + "</td>").join("") + "</tr>";
    }).join("");
    const events = incidentEvidence(item).map(event => {
      const details = Object.entries(event).filter(([key]) => !["observed_at", "event_id", "origins"].includes(key));
      return "<li><strong>" + h(stamp(event.observed_at) + " · " + event.event_id) + "</strong> · " +
        h(event.origins.join(", ")) + "<br>" + h(details.filter(([,value]) => value).map(([key,value]) => key + "=" + value).join(" · ")) + "</li>";
    }).join("");
    const style = "body{font:15px/1.5 system-ui;margin:32px auto;max-width:1150px;padding:0 20px;color:#172b43}h2{border-top:1px solid #bac8d9;padding-top:9px}p{white-space:pre-wrap}table{border-collapse:collapse;width:100%;font-size:12px}td,th{border:1px solid #bac8d9;padding:6px;text-align:left;overflow-wrap:anywhere}li{margin-bottom:8px;overflow-wrap:anywhere}@media print{body{margin:0}tr,li{break-inside:avoid}thead{display:table-header-group}}";
    const body = "<h1>" + h(item.title) + "</h1><p>" + h(item.id + " · " + item.status + " · Opened " + stamp(item.created)) +
      "</p><p>Owner: " + h(item.owner || "Unassigned") + "</p>" + caseFields.slice(1).map(([key, title]) =>
        "<h2>" + title + "</h2><p>" + h(item[key] || "Pending analyst entry") + "</p>").join("") +
      "<h2>Linked alerts and dispositions</h2><table><thead><tr>" +
      ["Alert", "Detection", "Severity", "Recipient", "Status", "Disposition", "Source", "Analyst notes"].map(s => "<th>" + s + "</th>").join("") +
      "</tr></thead><tbody>" + rows + "</tbody></table><h2>Evidence timeline (UTC)</h2><ol>" + events +
      "</ol><h2>Case activity (UTC)</h2><ol>" + item.activity.map(entry => "<li>" + h(stamp(entry.time) + " · " + entry.message) +
        "</li>").join("") + "</ol><p>Lab provenance follows the source labels above. Synthetic activity represents fictional test events.</p>";
    download(item.id + "-incident-report.html", '<!doctype html><html lang="en"><meta charset="utf-8"><title>' + h(item.id) +
      " incident report</title><style>" + style + "</style><body>" + body + "</body></html>", "text/html");
  }

  function loadRows(rows, label) {
    const counts = soc.ingest(state, rows);
    save(label + " · " + counts.events + " new events · " + counts.alerts + " new alerts");
    view = "alerts";
    query = severity = status = "";
    render();
  }

  document.addEventListener("click", event => {
    const button = event.target.closest("button");
    if (!button) return;
    const data = button.dataset;
    if (data.view) { view = data.view; render(); }
    if (data.alert || data.jump) {
      activeAlert = data.alert || data.jump;
      view = "alerts";
      if (data.jump) { query = severity = status = ""; render(); } else updateQueue();
      document.querySelector("#alert-detail button")?.focus();
    }
    if (data.incident) { state.activeIncident = data.incident; save(); render(); }
    switch (data.action) {
      case "demo": loadRows(soc.demo().map(event => ({ event, origin: "Browser synthetic lab" })), "Synthetic lab"); break;
      case "import": file.click(); break;
      case "fixtures": download("email-events.jsonl", soc.demo().map(event => JSON.stringify(event)).join("\n") + "\n",
        "application/x-ndjson"); break;
      case "incident-open": {
        const item = soc.createIncident(state, state.alerts[activeAlert]);
        state.activeIncident = item.id;
        save("Opened " + item.id);
        view = "incidents";
        render();
        break;
      }
      case "link": {
        const added = soc.linkRelated(state, state.incidents[state.activeIncident]);
        save(added ? "Linked " + added + " related alerts." : "All related alerts are already linked.");
        render();
        break;
      }
      case "export": report(state.incidents[state.activeIncident]); break;
    }
  });
  screen.addEventListener("input", event => {
    if (event.target.id === "query") { query = event.target.value; updateQueue(); }
  });
  screen.addEventListener("change", event => {
    if (event.target.id === "severity") { severity = event.target.value; updateQueue(); }
    if (event.target.id === "alert-status") { status = event.target.value; updateQueue(); }
  });
  screen.addEventListener("submit", event => {
    event.preventDefault();
    const form = event.target;
    const values = Object.fromEntries([...new FormData(form)].map(([key, value]) => [key, value.trim()]));
    if (form.id === "alert-form") {
      Object.assign(state.alerts[activeAlert], values);
      save("Triage saved.");
      updateQueue();
    }
    if (form.id === "case-form") {
      if (!values.title) return note("Enter an incident title.");
      const item = state.incidents[state.activeIncident];
      const change = item.status !== values.status ? "Status changed to " + values.status : "Incident assessment updated";
      Object.assign(item, values);
      item.activity.push({ time: new Date().toISOString(), message: change });
      save("Incident saved.");
      render();
    }
  });
  file.addEventListener("change", async () => {
    const selected = file.files[0];
    file.value = "";
    if (!selected) return;
    try {
      if (selected.size > 4_000_000) throw Error("Choose a JSONL file under 4 MB.");
      loadRows(soc.decode(await selected.text()), "Import complete");
    } catch (error) { note(error.message); }
  });
  render();
})();
