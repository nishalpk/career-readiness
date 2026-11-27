const fs = require("node:fs");
const path = require("node:path");
require("../soc.js");
const { rules, demo } = globalThis.MiniSOC;
const esc = value => value.replace(/[&<>"']/g, c =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]);
const xml = ['<group name="mini_soc,email_security,">',
  ...rules.map(rule => [
    '  <rule id="' + rule.id + '" level="' + rule.level + '">',
    "    <decoded_as>json</decoded_as>",
    ...Object.entries(rule.when).map(([key, value]) =>
      '    <field name="' + key + '" type="pcre2">^' + esc(value) + '$</field>'),
    "    <description>" + esc(rule.title) + "</description>",
    "  </rule>"
  ].join("\n")),
  "</group>", ""
].join("\n");
const fixtures = demo().map(event => JSON.stringify(event)).join("\n") + "\n";
fs.writeFileSync(path.join(__dirname, "mini_soc_rules.xml"), xml);
fs.writeFileSync(path.join(__dirname, "email-events.jsonl"), fixtures);
