# SOC Incident Investigation & Response

## Project Overview

This project demonstrates a practical Security Operations Center (SOC) investigation workflow using Windows endpoint telemetry, Splunk Cloud, Sysmon, threat-intelligence platforms, and the MITRE ATT&CK framework.

The investigation focuses on collecting endpoint evidence, analyzing observed network connections, enriching external IP addresses, reconstructing an activity timeline, assessing potential impact, and documenting appropriate SOC Analyst L1 response decisions.

**Important:** This project documents a controlled endpoint investigation. No confirmed malicious incident or endpoint compromise was established.

## Project Objectives

- Collect and analyze Windows endpoint telemetry using Sysmon.
- Investigate process creation, file activity, and outbound network connections.
- Use Splunk Cloud to search and correlate endpoint events.
- Identify and enrich observed external IP addresses using threat-intelligence platforms.
- Reconstruct an investigation timeline using Process GUID correlation.
- Assess potential security impact based on available evidence.
- Map observed behaviors to relevant MITRE ATT&CK techniques with appropriate limitations.
- Understand SOC Analyst L1 responsibilities and escalation boundaries.
- Document evidence preservation and incident response decisions.

## Lab Environment

| Component | Details |
|---|---|
| Operating System | Windows 11 |
| Hostname | `DESKTOP-5GCNF6M` |
| SIEM Platform | Splunk Cloud |
| Endpoint Monitoring | Sysmon |
| Log Forwarding | Splunk Universal Forwarder |
| Endpoint Log Source | Windows Sysmon Operational Log |
| Investigation Tool | Splunk Search Processing Language (SPL) |
| Threat Intelligence | VirusTotal, AbuseIPDB, ARIN RDAP |
| Framework | MITRE ATT&CK |

## Investigation Workflow

Section 01: Incident Scenario & Investigation Triage  
→ Section 02: IOC Investigation & Threat Intelligence  
→ Section 03: Incident Timeline & Impact Assessment  
→ Section 04: Incident Response & Remediation  
→ Section 05: Final Investigation Reporting

## Project Structure

```text
SOC-Incident-Investigation-and-Response/
│
├── README.md
│
├── 01-Incident-Scenario-and-Investigation-Triage/
│   ├── README.md
│   └── Screenshots/
│       ├── 01_Sysmon_Event_Distribution.png
│       ├── 02_Controlled_PowerShell_Network_Connection.png
│       ├── 03_PowerShell_Process_Network_Correlation.png
│       └── 04_Benign_Connectivity_Test.png
│
├── 02-IOC-Investigation-and-Threat-Intelligence/
│   ├── README.md
│   └── Screenshots/
│       ├── 05_VirusTotal_IP_Reputation.png
│       ├── 06_AbuseIPDB_IP_Reputation.png
│       ├── 07_ARIN_WHOIS_IP_Registration.png
│       ├── 08_Reverse_DNS_Lookup.png
│       └── 09_VirusTotal_Second_IP_Reputation.png
│
├── 03-Incident-Timeline-and-Impact-Assessment/
│   ├── README.md
│   └── Screenshots/
│       ├── 10_Incident_Timeline_Correlation.png
│       └── 11_External_Connection_Verification.png
│
├── 04-Incident-Response-and-Remediation/
│   ├── README.md
│   └── Screenshots/
│       └── 12_Evidence_Preservation_Sysmon_Logs.png
│
├── 05-Final-Investigation-Report-and-MITRE-Mapping/
│   └── README.md
│
└── Reports/
    ├── SOC_Incident_Investigation_Report.docx
    └── SOC_Incident_Investigation_Report.pdf
```

## Investigation Sections

### Section 01 – Incident Scenario & Investigation Triage

- Verified Sysmon telemetry collection.
- Enabled Sysmon event forwarding to Splunk Cloud.
- Generated controlled PowerShell connectivity activity.
- Investigated process creation and outbound network events.
- Identified observable external IP addresses.

**Outcome:** Established an endpoint investigation baseline without claiming a confirmed security incident.

### Section 02 – IOC Investigation & Threat Intelligence

- Investigated the observed external IP addresses.
- Checked IP reputation using VirusTotal.
- Reviewed abuse reports using AbuseIPDB.
- Examined network registration information through ARIN RDAP.
- Performed reverse DNS lookups.
- Documented threat-intelligence findings and limitations.

**Outcome:** Enriched the observed IP addresses and documented their Cloudflare infrastructure association and available reputation information.

### Section 03 – Incident Timeline & Impact Assessment

- Correlated Sysmon events using Process GUID.
- Examined process creation, file creation, network connection, and process termination events.
- Reconstructed the observed activity timeline.
- Assessed potential endpoint impact.
- Documented investigation limitations.

**Outcome:** Established a correlated endpoint activity timeline and found no confirmed evidence of compromise.

### Section 04 – Incident Response & Remediation

- Evaluated appropriate SOC Analyst L1 response decisions.
- Assessed endpoint isolation and network blocking requirements.
- Documented evidence preservation.
- Defined SOC L1 and L2 responsibilities.
- Reviewed observed behaviors against MITRE ATT&CK.
- Documented monitoring and escalation recommendations.

**Outcome:** Applied evidence-based response decisions without unnecessary containment actions.

### Section 05 – Final Investigation Report and MITRE Mapping

- Consolidated investigation findings.
- Documented the MITRE ATT&CK mapping.
- Prepared the final investigation report.
- Recorded evidence, limitations, response decisions, and final disposition.

**Outcome:** Produced a consolidated investigation report in PDF and editable Word formats.

## Key Investigation Findings

| Attribute | Finding |
|---|---|
| Investigated Process | `powershell.exe` |
| Process Correlation | Sysmon Process GUID |
| Observed IP 1 | `104.20.23.154` |
| Observed IP 2 | `172.66.147.243` |
| Destination Port | TCP 443 |
| Infrastructure Provider | Cloudflare |
| VirusTotal Detection | 0/92 for both IP addresses |
| AbuseIPDB Confidence | 0% for the first IP |
| Confirmed Malicious Activity | None |
| Confirmed Endpoint Compromise | None |
| Investigation Severity | Informational / Low |

## MITRE ATT&CK Mapping

The observed process and network behaviors were reviewed against the MITRE ATT&CK framework.

| Technique ID | Technique | Tactic | Investigation Relevance |
|---|---|---|---|
| T1059.001 | PowerShell | Execution | The investigated endpoint process was `powershell.exe`. |
| T1071 | Application Layer Protocol | Command and Control | Outbound TCP connections to external IP addresses were observed, but application-layer protocol and C2 behavior were not independently established. |

**Mapping Limitation:** These mappings describe behavioral similarities for investigation and documentation purposes. They do not establish that adversarial techniques were used. The PowerShell activity originated from a controlled test, and the observed network connections were not confirmed as command-and-control communications.

## Important IOC Context

The external IP addresses investigated in this project were observed during a controlled PowerShell connectivity-testing session.

They were not obtained from a confirmed malicious incident or independently identified attacker infrastructure.

Their association with the specific requested test domain was not established.

Threat-intelligence results provide additional context but do not independently prove that all observed activity was benign.

## Investigation Limitations

- The investigation originated from controlled connectivity testing rather than a confirmed security incident.
- The observed external IP addresses were associated with shared Cloudflare infrastructure.
- The specific domains associated with the observed IP addresses were not independently established.
- No confirmed malware execution, credential theft, persistence, lateral movement, or data exfiltration was identified.
- No endpoint isolation or network blocking was performed because the available evidence did not justify those actions.
- Conclusions are limited to the available endpoint telemetry and threat-intelligence information.

## Skills Demonstrated

- Windows endpoint monitoring.
- Sysmon event analysis.
- Splunk Cloud and SPL investigations.
- Process GUID correlation.
- Network connection investigation.
- IOC enrichment and threat intelligence.
- VirusTotal and AbuseIPDB analysis.
- Timeline reconstruction.
- MITRE ATT&CK mapping.
- SOC Analyst L1 incident triage.
- Evidence preservation.
- Incident response decision-making.
- Investigation documentation and reporting.

## Final Conclusion

This project demonstrated a practical SOC Analyst investigation workflow involving endpoint telemetry collection, process and network correlation, IOC enrichment, timeline reconstruction, impact assessment, MITRE ATT&CK mapping, evidence preservation, and response decision-making.

It also demonstrated an important SOC principle: suspicious-looking activity should not automatically be classified as malicious.

Investigation findings and response decisions must be supported by evidence, with appropriate consideration of uncertainty, operational impact, and escalation boundaries.

**Final Assessment: Informational / Low — No confirmed malicious activity or endpoint compromise established.**
