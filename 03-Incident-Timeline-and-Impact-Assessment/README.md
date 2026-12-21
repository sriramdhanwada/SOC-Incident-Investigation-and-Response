# Section 03 – Incident Timeline & Impact Assessment

## Objective

The objective of this section was to reconstruct the endpoint activity timeline by correlating Sysmon events associated with the investigated PowerShell process.

The investigation focused on process creation, file activity, outbound network connections, process termination, and potential endpoint impact.

## Investigation Environment

| Component | Details |
|---|---|
| Operating System | Windows 11 |
| Hostname | `DESKTOP-5GCNF6M` |
| SIEM Platform | Splunk Cloud |
| Endpoint Monitoring | Sysmon |
| Log Source | Microsoft-Windows-Sysmon/Operational |
| Investigation Tool | Splunk SPL |

## 1. Process GUID Correlation

The investigation used the following Process GUID to correlate related Sysmon events:

`{3c71ce34-fe8a-6b1f-3292-010000007a00}`

The GUID was associated with the investigated PowerShell process.

The following Sysmon event types were examined:

| Event ID | Description | Investigation Purpose |
|---|---|---|
| 1 | Process Creation | Identify PowerShell process execution |
| 11 | File Create | Examine files created by the process |
| 3 | Network Connection | Investigate outbound connections |
| 5 | Process Terminated | Identify process termination |

## 2. Splunk Investigation Query

The following SPL query was used to retrieve events associated with the investigated Process GUID.

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| rex field=_raw "<Data Name='ProcessGuid'>(?<ProcessGuid>[^<]+)</Data>"
| search ProcessGuid="{3c71ce34-fe8a-6b1f-3292-010000007a00}"
| table _time EventID ProcessGuid _raw
| sort _time
```

This query helped correlate process creation, file activity, network connections, and process termination using a common Process GUID.

## 3. Reconstructed Investigation Timeline

The following timeline was reconstructed from the available Sysmon events.

| Activity | Sysmon Event ID | Splunk `_time` (UTC) | Sysmon `UtcTime` (UTC) |
|---|---:|---|---|
| PowerShell process creation | 1 | 14:34:50.902 | 14:34:50.892 |
| File creation | 11 | 14:34:51.422 | Not independently extracted |
| File creation | 11 | 14:34:51.438 | Not independently extracted |
| File creation | 11 | 14:34:51.529 | Not independently extracted |
| File creation | 11 | 14:34:51.533 | Not independently extracted |
| Connection to `104.20.23.154:443` | 3 | 14:36:45.391 | 14:36:55.889 |
| Connection to `172.66.147.243:443` | 3 | 15:31:58.164 | 15:32:08.858 |
| PowerShell process termination | 5 | 15:32:13.669 | Not independently verified |

**Timestamp note:** Splunk `_time` and Sysmon `UtcTime` are separate timestamp fields. They are retained independently rather than treated as interchangeable. The reason for the observed differences was not independently established.

## 4. External Network Connection Verification

Two outbound TCP connections were identified in Sysmon Event ID 3.

| Attribute | Connection 1 | Connection 2 |
|---|---|---|
| Process | `powershell.exe` | `powershell.exe` |
| Destination IP | `104.20.23.154` | `172.66.147.243` |
| Destination Port | 443 | 443 |
| Protocol | TCP | TCP |
| Initiated | True | True |
| Destination Hostname | Not established | Not established |

Both IP addresses were subsequently investigated using threat-intelligence platforms and associated with Cloudflare infrastructure.

**Important IOC Context:** These IP addresses were observed during the controlled PowerShell connectivity-testing session. They were not obtained from a confirmed malicious incident or independently identified attacker infrastructure. Their association with the specific requested test domain was not established.

**Screenshots:**
- `10_Incident_Timeline_Correlation.png`
- `11_External_Connection_Verification.png`

## 5. Impact Assessment

The available endpoint telemetry was reviewed to identify evidence of potential compromise or unauthorized activity.

| Investigation Area | Finding |
|---|---|
| Process Execution | PowerShell process identified |
| File Activity | Four file creation events observed |
| Network Activity | Two outbound TCP connections observed |
| Malware Execution | Not established |
| Credential Theft | No evidence identified |
| Persistence | No evidence identified |
| Lateral Movement | No evidence identified |
| Unauthorized Access | Not established |
| Data Exfiltration | No evidence identified |
| Confirmed Endpoint Compromise | None |

The observed file creation events included PowerShell-related temporary and shell activity files. Their presence alone did not establish malicious behavior.

The investigation did not establish malware execution, credential theft, persistence, lateral movement, unauthorized access, or data exfiltration.

## 6. MITRE ATT&CK Context

The process and network observations from this timeline were reviewed against the MITRE ATT&CK framework.

| Technique ID | Technique | Tactic | Investigation Relevance |
|---|---|---|---|
| T1059.001 | PowerShell | Execution | The investigated endpoint process was `powershell.exe`. |
| T1071 | Application Layer Protocol | Command and Control | Outbound TCP connections were observed, but application-layer protocol and C2 behavior were not independently established. |

**Mapping Limitation:** These mappings describe behavioral similarities for investigation and documentation purposes. They do not establish that adversarial techniques were used. The PowerShell activity originated from a controlled test, and the observed connections were not confirmed as command-and-control communications.

The final mapping and response assessment are documented in Section 04 and the consolidated investigation report in Section 05.

## 7. Investigation Limitations

- The activity originated from a controlled PowerShell connectivity test rather than a confirmed security incident.
- The observed IP addresses were associated with shared Cloudflare infrastructure.
- The specific domains associated with the observed IP addresses were not independently established.
- The application-layer protocol of the observed outbound connections was not independently confirmed.
- Windows Security Event Log findings were not separately preserved or independently verified for this assessment.
- Event ID 11 Sysmon `UtcTime` values were not extracted in the available investigation view.
- Event ID 5 Sysmon `UtcTime` was not independently verified.
- The cause of the differences between Splunk `_time` and Sysmon `UtcTime` was not established.

## Outcome

- Correlated Sysmon Event IDs 1, 3, 5, and 11 using Process GUID.
- Reconstructed the available PowerShell activity timeline.
- Identified two external network connections.
- Reviewed file creation activity associated with the investigated process.
- Assessed potential endpoint impact.
- Documented the limitations of the available telemetry.
- Provided behavioral context for the MITRE ATT&CK mapping documented in subsequent sections.

## Conclusion

This section demonstrated how a SOC Analyst can reconstruct endpoint activity using Sysmon telemetry and Splunk Cloud.

Process GUID correlation provided a consistent way to examine related process, file, network, and termination events.

The available evidence did not establish a confirmed security incident or endpoint compromise. The findings were carried forward into the incident response assessment and final investigation report.
