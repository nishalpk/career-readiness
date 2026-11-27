# CybSec Mini SOC

CybSec is an email-security operations lab. It demonstrates event collection, alert generation, analyst triage, incident investigation and reporting. The demo uses fictional metadata and reserved example domains. It sends no email and contains no executable attachment or active phishing URL.

## Run the console

Extract the entire ZIP and open `index.html` in Chrome or Edge. A consistent localhost origin is useful for retaining cases across sessions. If Python is installed, run `python -m http.server 8000 --bind 127.0.0.1` in the extracted directory and visit `http://127.0.0.1:8000`. Browser storage keeps cases and notes on that origin. Export completed reports before clearing site data or moving between origins.

1. Select **Generate demo alerts**. The console processes 12 events and generates five alerts, one for each rule. The other seven events are controls that should stay quiet.
2. Open **User clicked link with malicious verdict**. Inspect matched fields, sender, recipient and related evidence. Set the triage status and disposition and save a note about what the evidence supports.
3. Select **Open incident**, then **Link related alerts**. For that example, four alerts belong to the payroll campaign. The sandboxed supplier attachment is a separate event.
4. Record the owner, executive summary, scope and business impact, containment, and recovery. Save the incident. Use **Export report** to download HTML. Open the report and use the browser print dialogue to save it as PDF.
5. In the report, distinguish observed fixture events from analyst judgments. The fixture shows a click and an unapproved forwarding change. Whether credentials were stolen or messages were disclosed is unverified.

The console uses browser-local storage and an offline demo. It does not connect directly to mailbox providers or accept containment commands. Import only authorized event data with the project schema and use redacted telemetry when presenting.

## Lab architecture

```mermaid
flowchart TD
    W["Windows evaluation VM"] -->|Synthetic JSONL| A["Wazuh agent"]
    A -->|Agent events| M["Wazuh manager and email rules"]
    M -->|Filebeat| I["Wazuh indexer"]
    I --> D["Wazuh dashboard"]
    M -->|Selected alerts JSONL| C["CybSec investigation console"]
    C --> R["Printable incident report"]
```

VirtualBox hosts both VMs on an isolated host-only network. The Wazuh appliance contains the manager, Filebeat, OpenSearch-based indexer and dashboard. The browser console imports manager alerts via file transfer. It doesn't require Wazuh credentials. The demo path evaluates the same rule conditions without VMs.

## Run the full VirtualBox lab

1. Import the official [Wazuh OVA](https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html) into VirtualBox and install a [Windows Enterprise evaluation VM](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise). Put both on the same host-only network. Use temporary NAT for installation if needed. Keep dashboard and agent listeners off public networks and change appliance default passwords. Use matching Wazuh appliance and Windows agent releases.
2. Install the [Windows Wazuh agent](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html) using the Wazuh manager's host-only IP. In the Wazuh dashboard confirm the agent is active. Standard agent and enrollment ports are TCP 1514 and 1515 respectively.
3. On Windows, copy the `lab` directory to `C:MiniSOClab`. Create the initially empty log as administrator and add the provided `windows-localfile.xml` block inside the installed agent's existing `<ossec_config>` element, typically in `C:Program Files (x86)ossec-agentossec.conf`. Restart the Windows agent using an elevated PowerShell.

```powershell
New-Item -ItemType Directory -Force -Path C:\MiniSOC\logs
if (-not (Test-Path C:\MiniSOC\logs\email-events.jsonl)) {
    New-Item -ItemType File -Path C:\MiniSOC\logs\email-events.jsonl
}
Restart-Service -Name WazuhSvc
```

4. Copy `lab/mini_soc_rules.xml` and `lab/email-events.jsonl` to the Wazuh manager. In a shell in that transfer directory, confirm rule IDs 110101–110105 are unused. Install the custom rules, replay the fixtures into `wazuh-logtest`, then restart the manager.

```sh
sudo install -o root -g wazuh -m 0640 mini_soc_rules.xml /var/ossec/etc/rules/mini_soc_rules.xml
sudo /var/ossec/bin/wazuh-logtest < email-events.jsonl
sudo systemctl restart wazuh-manager
```

Look for the five rule IDs below in the rule matching phase. Other default rules may produce unrelated alerts. Before making any claims, record the five matches and verify that the intended negative controls do not match any of those IDs. See [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html).

5. On the Windows VM, append a fresh fixture batch. Record the printed run ID.

```powershell
& C:\MiniSOC\lab\Send-MiniSocEvents.ps1
```

6. In the Wazuh dashboard, set the time window to the last 15 minutes and search for the rule IDs or the run ID prefix in `data.event_id`. The expected result is five matching alerts from the Windows agent. If no results arrive, check the active agent, Windows log path, agent restart, manager rule test and dashboard time window. Confirm the manager writes JSON alerts before diagnosing an indexing issue. [Wazuh alert management](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html)
7. Export only this run from the manager; substitute the printed run ID for `RUN_ID`. Copy the resulting file to the analyst workstation and choose **Import JSONL**.

```sh
sudo jq -c --arg prefix 'RUN_ID-' '
  select((.rule.id | tostring) | test("^11010[1-5]$"))
  | select((.data.event_id // "") | startswith($prefix))
' /var/ossec/logs/alerts/alerts.json > mini-soc-wazuh-alerts.jsonl
```

Importing the Windows raw fixture log as well is optional. Identical event/rule pairs merge and retain source labels. The live alert file alone gives you the flagged events and their original Wazuh alert IDs and agent names. Raw JSONL must use the fields in `lab/email-events.jsonl`; the console does not classify arbitrary email files.

## Expected alerts

| Rule | Trigger | Negative control |
|---|---|---|
| 110101 | DMARC failed and mail was delivered | DMARC failed and mail was rejected |
| 110102 | Delivered external mail with DMARC pass, protected display-name match and reply mismatch | Internal mail with the same display-name and reply mismatch |
| 110103 | Simulated malicious attachment verdict on a quarantined message | Delivered message with a clean attachment verdict |
| 110104 | Simulated malicious link verdict and an allowed click | Malicious link verdict and a blocked click |
| 110105 | External mailbox forwarding without approval | External forwarding with approval |

## Incident reporting format

| Report section | What to enter or capture |
|---|---|
| Executive summary | What happened, incident state, incident owner and key uncertainty |
| Scope and business impact | Affected inboxes, observed activity, possible impact and what remains unconfirmed |
| Evidence and alert dispositions | Rule IDs, event IDs, analyst notes, Wazuh alert IDs when imported and a UTC timeline |
| Containment and eradication | Actions taken, actions proposed, and action owner. Record lab decisions as simulated. |
| Recovery and follow-up | Validation, remaining risk, recommended changes and closure criteria |

For the capstone, demonstrate the Windows agent and dashboard when available, show all five rule results, investigate the payroll campaign, and present the exported incident report. Cite browser synthetic and VM lab evidence separately.

Open `lab/sample-incident-report.html` to see a completed report exported from the browser demo.

## Local verification

Run `node --test mini-soc.test.cjs` with Node.js. Run `node lab/build.cjs` after modifying detection rules or fixtures. The shipped XML and JSONL are generated from the same definitions as the browser. Deployment verification requires a Wazuh manager and a Windows guest.
