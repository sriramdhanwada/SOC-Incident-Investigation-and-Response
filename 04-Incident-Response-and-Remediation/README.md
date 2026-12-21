# Section 04 – Incident Response & Remediation

## Objective

The objective of this section was to document appropriate SOC Analyst L1 response decisions based on the evidence collected during the investigation.

The response focused on evidence preservation, risk assessment, containment decisions, MITRE ATT&CK mapping, escalation boundaries, and recommendations for continued monitoring.

**Important:** The previous sections did not establish a confirmed security incident or endpoint compromise. Therefore, no disruptive containment or remediation actions were performed.

## Lab Environment

| Component | Details |
|---|---|
| Endpoint | Windows 11 |
| Hostname | `DESKTOP-5GCNF6M` |
| SIEM | Splunk Cloud |
| Endpoint Telemetry | Sysmon |
| Investigation Source | Sysmon Operational Logs |
| Response Level | SOC Analyst L1 |

## 1. Initial SOC L1 Response Assessment

Based on the available evidence, the investigation identified two outbound TCP connections initiated by PowerShell.

Both destination IP addresses were associated with Cloudflare infrastructure, and the available VirusTotal results showed no security-vendor detections.

The activity was associated with a controlled PowerShell connectivity-testing session.

### Response Assessment

| Attribute | Finding |
|---|---|
| Investigation Severity | Informational / Low |
| Affected Endpoint | `DESKTOP-5GCNF6M` |
| Associated User | `DESKTOP-5GCNF6M\[local-user]` (redacted for privacy) |
| Observed Process | `powershell.exe` |
| External Connections | Two TCP connections |
| Destination Ports | 443 |
| Confirmed Malicious Activity | None |
| Confirmed Compromise | None |
| Immediate Containment Required | No |

**L1 Decision:** Based on the available evidence, immediate endpoint isolation or network blocking was not justified.

## 2. SOC L1 and L2 Responsibilities

Understanding the responsibilities of different SOC tiers is important when making incident response decisions.

| SOC Analyst L1 | SOC Analyst L2 |
|---|---|
| Initial activity and alert triage | Advanced incident investigation |
| Collect relevant logs and evidence | Perform deeper forensic analysis |
| Conduct preliminary IOC checks | Perform advanced threat hunting |
| Document investigation findings | Determine incident scope and root cause |
| Apply approved response procedures | Coordinate advanced containment and remediation |
| Escalate suspicious activity | Handle complex security incidents |

In this investigation, the available evidence did not justify immediate escalation as a confirmed security incident.

However, additional suspicious evidence would warrant reassessment and escalation according to organizational procedures.

## 3. Containment Decision

Containment actions were evaluated but not performed because the investigation did not establish malicious activity.

| Potential Action | Decision | Reason |
|---|---|---|
| Endpoint Isolation | Not performed | No confirmed compromise |
| Block `104.20.23.154` | Not performed | Shared Cloudflare infrastructure; no confirmed malicious activity |
| Block `172.66.147.243` | Not performed | Shared Cloudflare infrastructure; no confirmed malicious activity |
| Delete Temporary Files | Not performed | No evidence established that the files were malicious |
| Disable PowerShell | Not performed | No evidence justified restricting legitimate administrative functionality |
| Reset User Credentials | Not performed | No evidence of credential theft, unauthorized access, or account compromise was identified |

Blocking shared CDN infrastructure based solely on the observed IP addresses could disrupt legitimate services.

Similarly, deleting files, resetting credentials, or isolating the endpoint without sufficient evidence could cause unnecessary operational impact.

## 4. MITRE ATT&CK Mapping

The observed process and network activity were reviewed against the MITRE ATT&CK framework.

| Technique ID | Technique | Tactic | Relevance |
|---|---|---|---|
| T1059.001 | PowerShell | Execution | The investigated process was `powershell.exe`. |
| T1071 | Application Layer Protocol | Command and Control | Outbound TCP connections to external IP addresses were observed, but application-layer protocol and C2 behavior were not independently established. |

**Mapping Limitation:** These mappings describe behavioral similarities for investigation and documentation purposes. They do not establish that adversarial techniques were used. The PowerShell activity originated from a controlled test, and the observed connections were not confirmed as command-and-control communications.

## 5. Evidence Preservation

The original Sysmon events were retained in Splunk Cloud for investigation and potential future review.

The evidence included:

- Process creation records (Event ID 1).
- File creation records (Event ID 11).
- Network connection records (Event ID 3).
- Process termination records (Event ID 5).
- Process GUID and associated endpoint details.
- Observed destination IP addresses.
- Threat-intelligence investigation results.
- Reconstructed investigation timeline.

The following SPL query was used to retrieve relevant events associated with the investigated PowerShell process.

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| rex field=_raw "<Data Name='ProcessGuid'>(?<ProcessGuid>[^<]+)</Data>"
| rex field=_raw "<Data Name='UtcTime'>(?<UtcTime>[^<]+)</Data>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)</Data>"
| rex field=_raw "<Data Name='TargetFilename'>(?<TargetFilename>[^<]+)</Data>"
| rex field=_raw "<Data Name='DestinationIp'>(?<DestinationIp>[^<]+)</Data>"
| rex field=_raw "<Data Name='DestinationPort'>(?<DestinationPort>[^<]+)</Data>"
| search ProcessGuid="{3c71ce34-fe8a-6b1f-3292-010000007a00}"
| table UtcTime EventID Image TargetFilename DestinationIp DestinationPort ProcessGuid
| sort UtcTime
```

This query provided a consolidated view of the relevant Sysmon evidence.

**Screenshot:** `12_Evidence_Preservation_Sysmon_Logs.png`

## 6. SOC L1 Responsibilities and L2 Handover

Although immediate escalation was not required, the investigation findings were documented so that relevant evidence could be provided to SOC Analyst L2 if additional suspicious activity emerged.

### Investigation Handover Summary

| Attribute | Details |
|---|---|
| Source Endpoint | `DESKTOP-5GCNF6M` |
| Associated User | `DESKTOP-5GCNF6M\[local-user]` (redacted) |
| Process | `powershell.exe` |
| Process GUID | `{3c71ce34-fe8a-6b1f-3292-010000007a00}` |
| Destination 1 | `104.20.23.154:443` |
| Destination 2 | `172.66.147.243:443` |
| Protocol | TCP |
| Infrastructure Provider | Cloudflare |
| VirusTotal Results | 0/92 for both IP addresses |
| Investigation Severity | Informational / Low |
| Confirmed Compromise | None |

### Information to Provide During Escalation

If further suspicious activity is identified, the L1 analyst should provide:

- Relevant Sysmon event records.
- Process GUID and process details.
- Associated endpoint and redacted user information.
- Destination IP addresses and timestamps.
- Threat-intelligence investigation results.
- Reconstructed activity timeline.
- Actions already performed and outstanding concerns.

## 7. Recommended Monitoring and Follow-up

Although no immediate containment was required, continued monitoring is recommended.

Recommended monitoring activities:

- Monitor unusual PowerShell process execution.
- Review unexpected outbound network connections.
- Investigate newly observed suspicious destination IP addresses.
- Monitor unusual process creation and file activity.
- Reassess the investigation if new indicators or suspicious behavior emerge.

Any future containment or remediation action should be based on additional evidence and appropriate organizational procedures.

## 8. Final Response Decision

| Response Area | Final Decision |
|---|---|
| Endpoint Isolation | Not required based on current evidence |
| IP Blocking | Not performed |
| File Deletion | Not performed |
| Credential Reset | Not required based on current evidence |
| Evidence Preservation | Completed through retained Splunk telemetry and investigation records |
| Immediate L2 Escalation | Not required based on current evidence |
| Continued Monitoring | Recommended |
| Final Assessment | Informational / Low |

### Final Disposition

No confirmed malicious activity or endpoint compromise was established during the investigation.

The activity was consistent with controlled PowerShell connectivity testing. However, the specific hosted domains associated with the observed Cloudflare IP addresses were not independently confirmed.

The investigation can be closed with an Informational / Low assessment based on the available evidence, while retaining the investigation records and reopening the case if additional suspicious indicators emerge.

## 9. Lessons Learned

- Incident response decisions should be based on collected evidence rather than assumptions.
- External IP addresses should be investigated before considering network blocking.
- Shared infrastructure requires careful assessment to avoid disrupting legitimate services.
- Process GUID correlation helps preserve context during endpoint investigations.
- Evidence should be retained to support further investigation and escalation.
- SOC Analyst L1 must understand when to investigate independently and when to escalate to L2.
- MITRE ATT&CK mappings describe observed behaviors but do not independently prove malicious activity.

## Conclusion

This section demonstrated the importance of evidence-based incident response and appropriate SOC Analyst L1 decision-making.

The investigation emphasized that containment actions should not be performed solely because an external connection or unfamiliar IP address was observed.

Evidence preservation, accurate documentation, appropriate escalation boundaries, MITRE ATT&CK knowledge, and continued monitoring are essential parts of an effective SOC incident response process.
