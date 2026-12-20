# Section 01 – Incident Scenario & Investigation Triage

## Objective

The objective of this section was to establish endpoint visibility and investigate controlled PowerShell activity using Sysmon and Splunk Cloud.

The investigation focused on collecting endpoint telemetry, identifying process activity, examining outbound network connections, and establishing an evidence baseline for further investigation.

**Important:** No automated security alert or confirmed malicious incident was generated during this exercise. This was an analyst-initiated investigation of controlled endpoint activity.

## Lab Environment

| Component | Details |
|---|---|
| Operating System | Windows 11 |
| Hostname | `DESKTOP-5GCNF6M` |
| SIEM Platform | Splunk Cloud |
| Endpoint Monitoring | Sysmon |
| Log Forwarding | Splunk Universal Forwarder |
| Log Source | Microsoft-Windows-Sysmon/Operational |
| Investigation Tool | Splunk Search Processing Language (SPL) |

## 1. Sysmon Telemetry Verification

Sysmon was running on the Windows endpoint, and its Operational event log was configured for collection through the Splunk Universal Forwarder.

The following Sysmon event types were available for investigation:

| Event ID | Event Description | Investigation Purpose |
|---|---|---|
| 1 | Process Creation | Identify process execution |
| 3 | Network Connection | Investigate outbound network activity |
| 5 | Process Terminated | Identify process termination |
| 11 | File Create | Examine file creation activity |

The Sysmon event distribution was reviewed in Splunk Cloud to verify endpoint telemetry availability.

**Screenshot:** `01_Sysmon_Event_Distribution.png`

## 2. Controlled PowerShell Connectivity Test

A controlled connectivity test was performed using Windows PowerShell.

The following commands were used:

```powershell
Get-Date -Format o

Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing |
Select-Object StatusCode
```

The request returned HTTP status code `200`, confirming that the connectivity test completed successfully.

This activity was performed for telemetry generation and investigation purposes. It was not a malware execution or confirmed attack simulation.

**Screenshot:** `04_Benign_Connectivity_Test.png`

## 3. PowerShell Network Activity Investigation

Sysmon Event ID 3 was used to investigate outbound network connections associated with the PowerShell process.

The investigation identified two external IP addresses:

| Destination IP | Destination Port | Protocol |
|---|---:|---|
| `104.20.23.154` | 443 | TCP |
| `172.66.147.243` | 443 | TCP |

Both connections were associated with the same investigated PowerShell Process GUID:

`{3c71ce34-fe8a-6b1f-3292-010000007a00}`

The observed connections were associated with Cloudflare infrastructure during subsequent threat-intelligence investigation.

**Important IOC Context:** These IP addresses were observed during the controlled PowerShell connectivity-testing session. They were not obtained from a confirmed malicious incident or independently identified attacker infrastructure. Their association with the specific requested test domain was not established.

**Screenshot:** `02_Controlled_PowerShell_Network_Connection.png`

## 4. Process and Network Correlation

Sysmon Event IDs 1, 3, 5, and 11 were examined to understand the activity associated with the investigated PowerShell process.

The Process GUID was used to correlate the available process, file, network, and termination events.

This correlation provided additional context about the endpoint activity without independently establishing malicious behavior.

**Screenshot:** `03_PowerShell_Process_Network_Correlation.png`

## 5. Initial Investigation Assessment

The available evidence was reviewed to determine whether immediate incident response actions were justified.

| Attribute | Finding |
|---|---|
| Investigation Type | Analyst-initiated endpoint investigation |
| Observed Process | `powershell.exe` |
| Network Activity | Two outbound TCP connections |
| Destination Port | 443 |
| Automated Security Alert | None |
| Confirmed Malicious Activity | None |
| Confirmed Endpoint Compromise | None |
| Investigation Severity | Informational / Low |

No confirmed malicious activity or endpoint compromise was established.

The investigation therefore continued with IOC enrichment and further evidence analysis rather than immediate containment.

## 6. MITRE ATT&CK Context

The endpoint and network observations collected in this section provide evidence for the behavioral review documented later in the project.

The MITRE ATT&CK mappings are presented in:

- **Section 04 – Incident Response & Remediation**
- **Section 05 – Final Investigation Report**

The presence of PowerShell execution and outbound network connections does not independently establish adversarial activity or command-and-control communication.

The ATT&CK mappings are therefore treated as behavioral references with explicit evidence limitations, not as confirmation of a security incident.

## Outcome

- Verified Sysmon telemetry collection through Splunk Cloud.
- Investigated PowerShell process activity.
- Identified two external IP addresses from controlled connectivity testing.
- Correlated endpoint events using Process GUID.
- Established an evidence baseline for subsequent IOC investigation.
- Documented the absence of a confirmed malicious incident or endpoint compromise.

## Conclusion

This section established endpoint visibility and demonstrated how a SOC Analyst can use Sysmon and Splunk Cloud to investigate process execution and outbound network activity.

The findings were carried forward into the subsequent IOC investigation, timeline reconstruction, impact assessment, and response documentation.

The investigation remained evidence-based and did not classify controlled connectivity testing as confirmed malicious activity.
