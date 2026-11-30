# Wazuh SIEM/XDR – Endpoint Security Monitoring, Threat Detection and Automated Incident Response

## Project overview

I built this SOC lab to get hands-on experience with Wazuh and understand how a SOC analyst monitors endpoints, investigates alerts and verifies remediation. I deployed Wazuh on Ubuntu, connected my Windows 11 endpoint and tested seven security monitoring and response workflows.

## Key results

| Test | Result |
|---|---|
| File integrity monitoring | Creation, modification and deletion detected |
| Security configuration assessment | Minimum password length increased from 0 to 14; one failed check passed |
| Vulnerability management | Scanner-reported findings reduced from 58 to 21 (63.79%) |
| Critical findings | Reduced from 3 to 0 in the follow-up scan |
| Malware detection | EICAR detected and quarantined by Microsoft Defender |
| Custom detection | Rule 100100 triggered at level 12 |
| Event correlation | Detection and remediation alerts observed approximately five seconds apart |
| Active Response | Custom Bash script automatically logged the incident |

## Lab environment

| Component | Configuration |
|---|---|
| SIEM/XDR | Wazuh 4.14.11 |
| Server | Ubuntu, running in Oracle VirtualBox |
| Endpoint | Windows 11 Home Single Language |
| Agent ID | 001 |
| Endpoint protection | Microsoft Defender Antivirus |
| Tools | PowerShell, Bash, XML, JSON, jq, Windows Event Viewer |

![Wazuh dashboard](screenshots/01-wazuh-dashboard.png)

[Connected Windows agent](screenshots/02-wazuh-agent-connected.png)

## Lab architecture

```mermaid
flowchart TD
    A[Windows 11 endpoint] --> B[Wazuh agent]
    D[Microsoft Defender events] --> B
    D --> Q[Defender quarantine]
    B --> M[Wazuh manager on Ubuntu]
    M --> I[Wazuh indexer]
    I --> V[Wazuh dashboard]
    M -->|Rule 100100| R[Active Response Bash script]
    R --> L[Incident response log]
```

The agent forwards endpoint information and security events to Wazuh. I use the dashboard to investigate alerts. Microsoft Defender handles quarantine independently, while my custom response script records incidents on the server.
The configuration files included in this repository are reference snippets from my lab setup, not complete replacements for the Wazuh configuration files.

## 1. File Integrity Monitoring (FIM)

I configured real-time monitoring for `C:\SOC-Lab\FIM-Test` in the Windows agent's syscheck configuration. I then created, modified and deleted a test file to see how Wazuh reported each change.

[Agent FIM configuration](configurations/agent-fim.xml) | [Monitoring verification](screenshots/04-wazuh-fim-monitoring-verified.png)

| Activity | Rule ID | Alert level |
|---|---:|---:|
| Creation | 554 | 5 |
| Modification | 550 | 7 |
| Deletion | 553 | 7 |

![File modification alert](screenshots/06-wazuh-fim-file-modified.png)

I checked the file path, old and new hashes, file size, event timestamps and rule details. The alert included MITRE ATT&CK technique T1565.001 (Stored Data Manipulation, Impact). This mapping does not mean my test file changes were malicious.

[Creation evidence](screenshots/05-wazuh-fim-file-created.png) | [Deletion evidence](screenshots/07-wazuh-fim-file-deleted.png) | [Alert investigation](screenshots/08-wazuh-fim-alert-investigation.png) | [Changed attributes](screenshots/09-wazuh-fim-changed-attributes.png)

## 2. Security Configuration Assessment (SCA)

I ran the CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0 assessment in Wazuh. Check 26003 failed because the minimum password length was set to zero characters.

I checked the existing policy and changed it from an administrator PowerShell session:

```powershell
net accounts
net accounts /minpwlen:14
net accounts
```

After restarting the Wazuh agent and allowing reassessment, I confirmed that the check passed.

| Metric | Before | After |
|---|---:|---:|
| Passed | 122 | 123 |
| Failed | 351 | 350 |
| Not applicable | 9 | 9 |
| Displayed score | 25% | 26% |
| Minimum password length | 0 | 14 |

![SCA after remediation](screenshots/sca-dashboard-after.png)

[Baseline](screenshots/sca-baseline-assessment.png) | [Failed check](screenshots/sca-password-policy-before.png) | [Updated policy](screenshots/sca-password-policy-powershell-after.png) | [Passed check](screenshots/sca-password-policy-after.png)

I addressed one security control, not the entire benchmark. Some Enterprise benchmark checks may not apply to my Windows Home endpoint.

## 3. Vulnerability Detection and Remediation

Wazuh initially reported 58 vulnerability findings. I filtered the critical findings and investigated a Visual Studio Code vulnerability reported by the scanner.

| Scanner detail | Value |
|---|---|
| CVE | CVE-2026-81376 |
| CVSS | 9.6 |
| Severity | Critical |
| Type | Security feature bypass |
| Attack vector | Network |
| Installed version | 1.120.0 |

![Vulnerability baseline](screenshots/vulnerability-dashboard-before.png)

I updated VS Code from 1.120.0 to 1.148.0, restarted the agent and allowed the inventory to refresh. I then filtered the inventory using:

```text
vulnerability.id: "CVE-2026-81376"
```

The query returned no matching findings.

| Severity | Before | After |
|---|---:|---:|
| Critical | 3 | 0 |
| High | 39 | 14 |
| Medium | 15 | 6 |
| Low | 1 | 1 |
| Total | 58 | 21 |

![Vulnerability results after update](screenshots/vulnerability-dashboard-after-remediation.png)

[Inventory](screenshots/vulnerability-inventory-before.png) | [CVE details](screenshots/vulnerability-cve-details-01.png) | [CVSS evidence](screenshots/vulnerability-cvss-score-01.png) | [Version before](screenshots/vscode-version-before-update.png) | [Version after](screenshots/vscode-version-after-update.png) | [CVE verification](screenshots/vulnerability-cve-remediation-verified.png)

The total number of scanner-reported findings decreased by 37 (63.79%). These results are based on Wazuh inventory data; I did not independently verify exploitability or test exploits. There were still 21 findings after the update.

## 4. Malware Detection using Windows Defender

I configured the agent to collect the Microsoft-Windows-Windows Defender/Operational event channel. To test detection safely, I used the harmless EICAR antivirus test file instead of actual malware.

[Defender agent configuration](configurations/agent-defender.xml)

| Event ID | Meaning |
|---|---|
| 1116 | Malware detection |
| 1117 | Remediation action |

![Wazuh malware alert](screenshots/eicar-wazuh-alert-events.png)

I investigated the threat name (`Virus:DOS/EICAR_Test_File`), severity, agent ID, timestamps and rule details. The remediation event showed quarantine, error code `0x00000000` and no additional actions required.

[Defender detection](screenshots/eicar-defender-detection.png) | [Windows events](screenshots/eicar-windows-event-logs.png) | [Threat details](screenshots/eicar-alert-threat-details.png) | [Remediation evidence](screenshots/eicar-remediation-action-details.png)

## 5. Custom Detection Rules

I wanted to understand how Wazuh rules work rather than relying only on the default alerts. I added a custom rule to `/var/ossec/etc/rules/local_rules.xml`.

| Parameter | Value |
|---|---|
| Rule ID | 100100 |
| Parent rule | 62123 |
| Alert level | 12 |
| Group | custom_malware |

[Custom rule XML](rules/local_rules.xml)

The rule uses the threat name and severity from the Defender event in its description. It assigns level 12 to events matching the parent rule; it does not independently filter for severe threats only.

I validated the rule, tested it with EICAR and retained relevant compliance mappings. Those mappings are metadata, not evidence of compliance.

![Custom detection](screenshots/wazuh-custom-rule-final-detection.png)

[Rule validation](screenshots/wazuh-custom-rule-validation.png) | [Decoder analysis](screenshots/wazuh-custom-rule-decoder-analysis.png) | [Final validation](screenshots/wazuh-custom-rule-final-validation.png) | [Compliance metadata](screenshots/wazuh-custom-rule-compliance-verified.png)

## 6. Threat Hunting and Event Correlation

I used the Threat Hunting module to find the detection and remediation events associated with the same Defender detection ID.

```text
agent.id: "001" AND data.win.eventdata.detectionID: "{37971805-EEA8-4FAD-BBF7-3C9668C10CC9}"
```

| Time (IST) | Activity | Rule | Level |
|---|---|---:|---:|
| 19:19:03 | Detection | 100100 | 12 |
| 19:19:08 | Remediation | 62124 | 3 |

![Related events](screenshots/wazuh-custom-rule-event-correlation.png)

Both alerts shared the same detection ID. I checked the remediation details and confirmed that Defender had quarantined the test file. The alert timestamps were approximately five seconds apart. This was manual correlation using DQL, not an automated correlation rule.

[Detection and remediation](screenshots/wazuh-custom-rule-detection-remediation.png) | [Quarantine evidence](screenshots/wazuh-custom-rule-quarantine-verified.png) | [Correlation verification](screenshots/wazuh-custom-rule-correlation-confirmed.png)

## 7. Automated Incident Response

I created a Bash script on the Wazuh server to automatically record malware incidents. The script uses jq to read the JSON alert and logs the UTC timestamp, rule ID, agent name, threat name and action.

- Script: `/var/ossec/active-response/bin/malware-response.sh`
- Log: `/var/ossec/logs/active-responses.log`
- [Script source](scripts/malware-response.sh)
- [Manager configuration](configurations/manager-active-response.xml)

I checked the script syntax and permissions, tested it manually, backed up the manager configuration, and configured Active Response to run the script on the server when rule 100100 triggered. I validated the configuration before restarting the manager.

| Setting | Value |
|---|---|
| Command | malware-response |
| Executable | malware-response.sh |
| Location | server |
| Trigger rule | 100100 |
| Timeout allowed | no |

I repeated the EICAR test and confirmed that the script ran without manual execution.

![Automated incident logging](screenshots/wazuh-active-response-automated-execution.png)

```text
2026-11-29 15:51:37 UTC malware-response: Rule=100100 Agent=Zephyrus Threat=Virus:DOS/EICAR_Test_File Action=Incident_Logged
```

[Script permissions](screenshots/wazuh-active-response-script-permissions.png) | [Manual test](screenshots/wazuh-active-response-manual-test.png) | [Configuration backup](screenshots/wazuh-active-response-config-backup.png) | [Validation](screenshots/wazuh-active-response-config-validation.png) | [Manager restart](screenshots/wazuh-active-response-manager-restart.png) | [Dashboard correlation](screenshots/wazuh-active-response-dashboard-correlation.png) | [Event correlation](screenshots/wazuh-active-response-event-correlation.png) | [Quarantine verification](screenshots/wazuh-active-response-quarantine-verified.png)

The script automates incident logging only. Microsoft Defender performs quarantine; the script does not remove malware or isolate the endpoint.
## Incident Investigation Report

I documented the complete malware investigation separately, including the incident timeline, alert analysis, event correlation, automated response and quarantine verification.

[View Malware Incident Investigation Report](reports/malware-incident-report.md)

## What I learned

This project gave me practical experience with SIEM deployment, endpoint monitoring, alert investigation, security configuration assessment, vulnerability management, custom detection rules, DQL, MITRE ATT&CK mappings, Bash scripting and JSON parsing. I also learned why it is important to verify remediation rather than assume an alert means a threat has been handled.

## Limitations and future improvements

This is a single-endpoint lab, not a production SOC. I tested antivirus detection with EICAR, addressed one password policy control, and focused vulnerability remediation on VS Code. The Active Response script is a basic logging implementation. The Enterprise benchmark may not fully apply to Windows Home.

In future, I would like to monitor more Windows and Linux endpoints, integrate additional log sources and threat intelligence, develop more detection rules and test additional response actions in a controlled lab.

## References and further reading

- [Wazuh documentation](https://documentation.wazuh.com/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Microsoft Learn](https://learn.microsoft.com/)
- [EICAR](https://www.eicar.org/)
- [NIST National Vulnerability Database](https://nvd.nist.gov/)
