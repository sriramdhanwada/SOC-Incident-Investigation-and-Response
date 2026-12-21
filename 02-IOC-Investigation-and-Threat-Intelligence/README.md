# Section 02 – IOC Investigation & Threat Intelligence

## Objective

The objective of this section was to investigate the external IP addresses identified during Section 01 and enrich them using publicly available threat-intelligence sources.

The investigation focused on IP reputation, abuse reports, network ownership, reverse DNS information, and the limitations of interpreting shared infrastructure.

**Important:** The investigated IP addresses originated from a controlled PowerShell connectivity-testing session, not a confirmed malicious incident.

## 1. Observed Indicators

Two external IP addresses were identified from the investigated PowerShell process activity.

| Indicator | Value |
|---|---|
| IP Address 1 | `104.20.23.154` |
| IP Address 2 | `172.66.147.243` |
| Protocol | TCP |
| Destination Port | 443 |
| Associated Process | `powershell.exe` |
| Infrastructure Provider | Cloudflare |

Both IP addresses were investigated independently using threat-intelligence sources.

## 2. VirusTotal Investigation – First IP

The first IP address, `104.20.23.154`, was checked using VirusTotal.

### Findings

| Attribute | Result |
|---|---|
| IP Address | `104.20.23.154` |
| Detection Ratio | 0/92 |
| Community Score | -2 |
| ASN | AS13335 |
| Network Provider | Cloudflare, Inc. |
| Network Range Displayed | `104.20.0.0/18` |

No security-vendor detections were reported in the available results.

The community score is a separate community-feedback indicator and should not be interpreted as a vendor malware detection.

VirusTotal also displayed files communicating with this IP address. This does not establish that those files were malicious.

**Screenshot:** `05_VirusTotal_IP_Reputation.png`

## 3. AbuseIPDB Investigation

The same IP address was investigated using AbuseIPDB.

### Findings

| Attribute | Result |
|---|---|
| IP Address | `104.20.23.154` |
| Abuse Confidence Score | 0% |
| Total Reports | 6 |
| Reporting Users | 5 |
| Latest Report | Approximately 4 weeks earlier |
| ISP | Cloudflare, Inc. |
| Usage Type | Content Delivery Network |
| ASN | AS13335 |
| Classification | Neutral Activity |

The available results showed a 0% abuse confidence score.

Although historical reports existed, the displayed classification and infrastructure information did not establish malicious activity associated with the investigated session.

**Screenshot:** `06_AbuseIPDB_IP_Reputation.png`

## 4. ARIN RDAP / WHOIS Investigation

ARIN registration information was examined to identify the network allocation associated with the first IP address.

### Findings

| Attribute | Result |
|---|---|
| IP Address | `104.20.23.154` |
| Registry | ARIN |
| Network Range | `104.16.0.0 – 104.31.255.255` |
| CIDR | `104.16.0.0/12` |

The registration information provided network allocation context.

The VirusTotal displayed range (`104.20.0.0/18`) and ARIN registration range (`104.16.0.0/12`) represent different levels of network allocation information. They should not be treated as contradictory results or as proof of a specific routing announcement.

**Screenshot:** `07_ARIN_WHOIS_IP_Registration.png`

## 5. Reverse DNS Investigation

Reverse DNS lookups were performed for `104.20.23.154`.

The following lookups were attempted:

```bash
nslookup 104.20.23.154

nslookup 154.23.20.104.in-addr.arpa 1.1.1.1
```

Both lookups returned NXDOMAIN.

No PTR record was obtained through the tested resolvers.

**Limitation:** The absence of a reverse DNS record does not establish that an IP address is malicious or that no forward DNS records exist.

**Screenshot:** `08_Reverse_DNS_Lookup.png`

## 6. VirusTotal Investigation – Second IP

The second IP address, `172.66.147.243`, was also investigated using VirusTotal.

### Findings

| Attribute | Result |
|---|---|
| IP Address | `172.66.147.243` |
| Detection Ratio | 0/92 |
| Community Score | -1 |
| ASN | AS13335 |
| Network Provider | Cloudflare, Inc. |
| Network Range Displayed | `172.66.128.0/19` |

No security-vendor detections were reported in the available results.

The community score is not equivalent to a security-vendor detection, and the files communicating with the IP do not establish malicious activity.

**Screenshot:** `09_VirusTotal_Second_IP_Reputation.png`

## 7. IOC Investigation Summary

| Attribute | `104.20.23.154` | `172.66.147.243` |
|---|---|---|
| Provider | Cloudflare | Cloudflare |
| ASN | AS13335 | AS13335 |
| VirusTotal | 0/92 | 0/92 |
| Community Score | -2 | -1 |
| AbuseIPDB | 0% | Not independently checked |
| Reverse DNS | NXDOMAIN | Not independently checked |
| Investigation Result | No confirmed malicious activity | No confirmed malicious activity |

## 8. MITRE ATT&CK Context

Threat-intelligence enrichment provides supporting context for investigating observed indicators, but IP reputation alone does not establish a MITRE ATT&CK technique.

The results from this section were considered alongside the endpoint process and network telemetry during the behavioral review documented in:

- **Section 04 – Incident Response & Remediation**
- **Section 05 – Final Investigation Report**

The project uses the following documented behavioral mappings:

| Technique ID | Technique | Investigation Context |
|---|---|---|
| T1059.001 | PowerShell | Based on the observed PowerShell process execution. |
| T1071 | Application Layer Protocol | Outbound TCP connections were observed, but application-layer protocol and C2 behavior were not independently established. |

**Mapping Limitation:** These mappings do not establish malicious activity. The observed IP addresses were associated with a controlled connectivity-testing session, and no confirmed attacker infrastructure or command-and-control activity was identified.

## 9. Important IOC Context

The investigated IP addresses were obtained from the controlled PowerShell connectivity-testing session described in Section 01.

They were not obtained from a confirmed malicious incident or independently identified attacker infrastructure.

Their association with the specific requested test domain was not established.

The threat-intelligence results provide reputation and infrastructure context but do not independently prove that all observed activity was benign.

## 10. Investigation Limitations

- The IP addresses originated from controlled connectivity testing.
- Both IP addresses were associated with shared Cloudflare infrastructure.
- VirusTotal showed no security-vendor detections in the available results.
- AbuseIPDB showed a 0% abuse confidence score for the first IP.
- Reverse DNS lookups for the first IP returned NXDOMAIN.
- No file hashes were extracted because no file was downloaded or executed during the controlled test.
- No confirmed malicious domain or attacker-controlled infrastructure was identified.

## Outcome

- Investigated both observed external IP addresses.
- Reviewed VirusTotal reputation information.
- Examined AbuseIPDB reports for the first IP.
- Reviewed ARIN network registration information.
- Performed reverse DNS lookups.
- Documented the limitations of IP reputation and shared infrastructure.
- Provided threat-intelligence context for the later MITRE ATT&CK behavioral review.

## Conclusion

This section demonstrated how a SOC Analyst can enrich observed IP addresses using public threat-intelligence sources.

The results provided additional context about network ownership, reputation, and historical reporting.

However, the available information did not establish malicious activity or confirm that the observed connections represented command-and-control communication.

The findings were carried forward into the incident timeline, impact assessment, and response documentation.
