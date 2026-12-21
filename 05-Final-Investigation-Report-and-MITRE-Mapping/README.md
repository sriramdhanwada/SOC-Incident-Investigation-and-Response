# Section 05 – Final Investigation Report

## Objective

The objective of this section was to consolidate the investigation findings into a formal SOC incident investigation report.

The report documents endpoint telemetry, observed network connections, threat-intelligence results, investigation timeline, impact assessment, MITRE ATT&CK mapping, response decisions, and final disposition.

## Investigation Summary

| Attribute | Details |
|---|---|
| Project | SOC Incident Investigation & Response |
| Endpoint | Windows 11 |
| Hostname | `DESKTOP-5GCNF6M` |
| SIEM | Splunk Cloud |
| Endpoint Telemetry | Sysmon |
| Investigated Process | `powershell.exe` |
| Investigation Severity | Informational / Low |
| Confirmed Malicious Activity | None |
| Confirmed Endpoint Compromise | None |

## Report Contents

The final investigation report consolidates the following areas:

1. Executive Summary
2. Investigation Scope and Objectives
3. Lab Environment and Telemetry Sources
4. Endpoint Evidence Collection
5. Observed External Network Connections
6. IOC Investigation and Threat Intelligence
7. Incident Timeline Reconstruction
8. Impact Assessment
9. MITRE ATT&CK Mapping
10. SOC L1 Response and Remediation Decisions
11. Investigation Limitations
12. Final Assessment and Conclusion
13. Evidence Register

## Key Investigation Findings

- Sysmon telemetry was collected and investigated through Splunk Cloud.
- PowerShell process activity was correlated using its Process GUID.
- Two external IP addresses were identified during the controlled PowerShell connectivity-testing session:
  - `104.20.23.154`
  - `172.66.147.243`
- Both IP addresses were associated with Cloudflare infrastructure.
- VirusTotal reported 0/92 vendor detections for both IP addresses.
- AbuseIPDB reported a 0% abuse confidence score for the first IP address.
- The observed connections used TCP destination port 443.
- The application-layer protocol and association with the requested test domain were not independently established.
- No confirmed malicious activity, credential theft, persistence, lateral movement, or endpoint compromise was identified.

## MITRE ATT&CK Mapping

The observed process and network activity were reviewed against the MITRE ATT&CK framework.

| Technique ID | Technique | Tactic | Relevance |
|---|---|---|---|
| T1059.001 | PowerShell | Execution | The investigated process was `powershell.exe`. |
| T1071 | Application Layer Protocol | Command and Control | Outbound TCP connections to external IP addresses were observed, but application-layer protocol and C2 behavior were not independently established. |

**Mapping Limitation:** These mappings describe behavioral similarities for investigation and documentation purposes. They do not establish that adversarial techniques were used. The PowerShell activity originated from a controlled test, and the connections were not confirmed as command-and-control communications.

## Important IOC Context

The external IP addresses investigated in this report were observed during the controlled PowerShell connectivity-testing session.
a
They were not obtained from a confirmed malicious incident or independently identified attacker infrastructure. Their association with the specific requested domain was not established.

The threat-intelligence results provide additional context but do not independently prove that all activity was benign.

## Final Assessment

The investigation was assigned an **Informational / Low** severity.

No confirmed malicious activity or endpoint compromise was established from the available evidence.

No endpoint isolation, IP blocking, file deletion, or credential reset was performed because the collected evidence did not justify those actions.

The investigation was documented and can be reopened if additional suspicious evidence emerges.

## Investigation Limitations

- The activity originated from a controlled connectivity test rather than a confirmed security incident.
- The observed IP addresses were associated with shared Cloudflare infrastructure.
- The specific domains associated with the observed IP addresses were not independently established.
- No confirmed malicious payload, malware execution, or attacker-controlled infrastructure was identified.
- The investigation conclusions are limited to the telemetry and threat-intelligence information available during the investigation.

## Final Report Files

The complete investigation report is available in PDF and editable Word formats.

- [SOC Incident Investigation Report – PDF](../Reports/SOC_Incident_Investigation_Report.pdf)
- [SOC Incident Investigation Report – DOCX](../Reports/SOC_Incident_Investigation_Report.docx)

## Conclusion

This project demonstrated a practical SOC Analyst investigation workflow involving endpoint telemetry collection, process and network correlation, IOC enrichment, timeline reconstruction, impact assessment, MITRE ATT&CK mapping, evidence preservation, and response decision-making.

It also demonstrated the importance of distinguishing suspicious-looking activity from confirmed malicious behavior and making response decisions based on evidence.
