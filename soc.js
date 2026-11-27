((root) => {
  const rules = [
    { id: "110101", title: "DMARC failure reached inbox", severity: "High", level: 10,
      when: { kind: "message", dmarc: "fail", delivery: "delivered" },
      response: "Trace the message across recipient mailboxes. Review authentication and delivery-policy exceptions." },
    { id: "110102", title: "External impersonation indicator", severity: "High", level: 10,
      when: { kind: "message", dmarc: "pass", delivery: "delivered", sender_external: "yes", identity_match: "protected_name", reply_mismatch: "yes" },
      response: "Verify the sender through a trusted directory and check for other recipients or replies." },
    { id: "110103", title: "Attachment flagged by sandbox", severity: "Medium", level: 8,
      when: { kind: "message", attachment_verdict: "malicious", delivery: "quarantined" },
      response: "Keep the attachment quarantined. Confirm the verdict and search for earlier delivered copies." },
    { id: "110104", title: "User clicked link with malicious verdict", severity: "Critical", level: 12,
      when: { kind: "url_click", url_verdict: "malicious", click_result: "allowed" },
      response: "Confirm the click and review sign-in activity. Record any affected sessions and escalate suspected compromise." },
    { id: "110105", title: "External mailbox forwarding observed", severity: "High", level: 10,
      when: { kind: "mailbox_audit", operation: "forwarding_enabled", forwarding_scope: "external", approved_change: "no" },
      response: "Check approval records, preserve mailbox audit evidence and request removal if forwarding was unauthorized." }
  ];
  const eventFields = [
    "event_id", "observed_at", "kind", "campaign_id", "message_id", "sender", "recipient", "subject",
    "dmarc", "delivery", "sender_external", "identity_match", "reply_mismatch", "attachment_verdict",
    "url_verdict", "click_result", "operation", "forwarding_scope", "approved_change"
  ];
  const kinds = new Set(["message", "url_click", "mailbox_audit"]);
  const tracking = new Map(rules.map(rule => [rule.id, rule]));
  const storeKey = "mini-soc-v1";

  function initialState() {
    return { evidence: {}, alerts: {}, incidents: {}, activeIncident: "" };
  }

  function recordFields(record, line) {
    const event = Object.fromEntries(eventFields.filter(field => typeof record?.[field] === "string" && record[field].trim())
      .map(field => [field, record[field].trim().slice(0, 300)]));
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}$/.test(event.event_id || "") ||
        !kinds.has(event.kind) || !event.recipient || !/^\d{4}-\d\d-\d\dT/.test(event.observed_at || "") ||
        !Number.isFinite(Date.parse(event.observed_at))) {
      throw Error("Invalid mini SOC event on line " + line + ". Expected event ID, ISO date, kind and recipient.");
    }
    event.observed_at = new Date(event.observed_at).toISOString();
    return event;
  }

  function match(event, rule) {
    return Object.entries(rule.when).every(([field, value]) => event[field] === value);
  }

  function decode(text) {
    if (text.length > 4_000_000) throw Error("Choose a JSONL file under 4 MB.");
    const rows = text.replace(/^\uFEFF/, "").split(/\r?\n/).flatMap((line, i) => {
      if (!line.trim()) return [];
      let raw;
      try { raw = JSON.parse(line); } catch { throw Error("Invalid JSON on line " + (i + 1) + "."); }
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw Error("Invalid record on line " + (i + 1) + ".");
      if (raw.rule && raw.data) {
        const rule = tracking.get(String(raw.rule.id));
        if (!rule) return [];
        const event = recordFields(raw.data, i + 1);
        if (!match(event, rule)) throw Error("Wazuh alert conditions do not match its data on line " + (i + 1) + ".");
        return [{ event, origin: "Wazuh alert file", rule,
          managerId: typeof raw.id === "string" ? raw.id.slice(0, 120) : "",
          agent: typeof raw.agent?.name === "string" ? raw.agent.name.slice(0, 120) : "" }];
      }
      return [{ event: recordFields(raw, i + 1), origin: "Imported telemetry" }];
    });
    if (!rows.length) throw Error("No relevant mini SOC records found.");
    return rows;
  }

  function ingest(state, rows) {
    let events = 0, alerts = 0;
    const seen = new Map();
    for (const { event } of rows) {
      const id = event.event_id;
      const existing = seen.get(id) || (Object.hasOwn(state.evidence, id) && state.evidence[id]);
      if (existing && eventFields.some(field => existing[field] !== event[field])) {
        throw Error("Conflicting records share event ID " + id + ".");
      }
      seen.set(id, event);
    }
    for (const { event, origin, rule, managerId, agent } of rows) {
      const eventId = event.event_id;
      const existing = Object.hasOwn(state.evidence, eventId) && state.evidence[eventId];
      if (!existing) {
        state.evidence[eventId] = { ...event, origins: [origin] };
        events++;
      } else if (!existing.origins.includes(origin)) {
        existing.origins.push(origin);
      }
      for (const found of rule ? [rule] : rules.filter(item => match(event, item))) {
        const id = eventId + ":" + found.id;
        if (!state.alerts[id]) {
          state.alerts[id] = { id, eventId, ruleId: found.id, status: "New", disposition: "Undetermined", notes: "", sources: [] };
          alerts++;
        }
        const source = { origin, managerId: managerId || "", agent: agent || "" };
        const sources = state.alerts[id].sources;
        if (!sources.some(item => item.origin === source.origin && item.managerId === source.managerId && item.agent === source.agent)) sources.push(source);
      }
    }
    return { events, alerts };
  }

  function related(state, event) {
    return Object.values(state.evidence).filter(item => item.event_id === event.event_id ||
      (event.message_id && item.message_id === event.message_id) ||
      (event.campaign_id && item.campaign_id === event.campaign_id))
      .sort((a, b) => a.observed_at.localeCompare(b.observed_at) || a.event_id.localeCompare(b.event_id));
  }

  function createIncident(state, alert, stamp = new Date().toISOString()) {
    const event = state.evidence[alert.eventId];
    const existing = Object.values(state.incidents).find(item => item.alertIds.includes(alert.id));
    if (existing) return existing;
    const id = "INC-" + String(Object.keys(state.incidents).length + 1).padStart(3, "0");
    const incident = { id, title: event.subject || tracking.get(alert.ruleId).title,
      status: "Investigating", created: stamp, owner: "", summary: "", scope: "", containment: "", recovery: "",
      alertIds: [alert.id], activity: [{ time: stamp, message: "Incident opened from " + alert.id }] };
    state.incidents[id] = incident;
    return incident;
  }

  function linkRelated(state, incident, stamp = new Date().toISOString()) {
    const evidence = new Set(incident.alertIds.flatMap(id =>
      related(state, state.evidence[state.alerts[id].eventId]).map(event => event.event_id)));
    const linked = new Set(incident.alertIds);
    const ids = Object.values(state.alerts).filter(alert => evidence.has(alert.eventId) && !linked.has(alert.id)).map(a => a.id);
    incident.alertIds.push(...ids);
    if (ids.length) incident.activity.push({ time: stamp, message: "Linked " + ids.length + " related alerts" });
    return ids.length;
  }

  function demo() {
    const base = { kind: "message", campaign_id: "", message_id: "", sender: "notices@updates.example",
      recipient: "analyst@northstar.example", subject: "", dmarc: "pass", delivery: "delivered",
      sender_external: "yes", identity_match: "ordinary", reply_mismatch: "no", attachment_verdict: "clean" };
    const wave = { campaign_id: "demo-finance-01", message_id: "message-1001", sender: "payroll@billing-notice.example",
      subject: "Updated payroll cutoff", dmarc: "fail", identity_match: "protected_name", reply_mismatch: "yes" };
    const examples = [
      { subject: "Service desk maintenance" },
      { ...wave, recipient: "finance@northstar.example" },
      { ...wave, message_id: "message-1002", recipient: "payroll@northstar.example", dmarc: "pass" },
      { ...wave, kind: "url_click", recipient: "finance@northstar.example", url_verdict: "malicious", click_result: "allowed" },
      { campaign_id: "demo-attachment-01", message_id: "message-2001", subject: "Supplier statement", attachment_verdict: "malicious", delivery: "quarantined" },
      { subject: "Rejected sender test", dmarc: "fail", delivery: "rejected" },
      { ...wave, kind: "mailbox_audit", recipient: "finance@northstar.example", operation: "forwarding_enabled", forwarding_scope: "external", approved_change: "no" },
      { kind: "mailbox_audit", subject: "Approved forwarding change", operation: "forwarding_enabled", forwarding_scope: "external", approved_change: "yes" },
      { kind: "url_click", subject: "Blocked link test", url_verdict: "malicious", click_result: "blocked" },
      { subject: "Benefits enrolment", sender_external: "no", identity_match: "protected_name", reply_mismatch: "yes" },
      { subject: "Monthly purchase summary" },
      { subject: "Internal training reminder", sender_external: "no" }
    ];
    return examples.map((fields, i) => recordFields({ ...base, ...fields,
      event_id: "lab-" + String(i + 1).padStart(3, "0"),
      observed_at: new Date(Date.UTC(2026, 10, 26, 9, i * 3)).toISOString() }, i + 1));
  }

  root.MiniSOC = { rules, tracking, storeKey, initialState, decode, ingest, related, createIncident, linkRelated, demo, match };
})(globalThis);
