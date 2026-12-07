# Windows Security Log Investigation Using Splunk

## Project Overview

This project investigates Windows Security Event Logs using Splunk Enterprise to identify suspicious authentication activity, unauthorized account changes, privilege escalation, and potentially malicious process execution.

The investigation focuses on understanding how Windows security events can help a Security Operations Center (SOC) analyst detect and investigate suspicious activity.

## Objectives

- Investigate successful and failed logon events.
- Identify suspicious source IP addresses.
- Examine account creation and group membership changes.
- Investigate special privilege assignments.
- Analyze process creation events.
- Build an incident timeline from related security events.

## Tools and Technologies

- Splunk Enterprise
- Windows Security Event Logs
- SPL (Search Processing Language)
- GitHub

## Windows Event IDs Investigated

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4672 | Special privileges assigned |
| 4688 | Process creation |
| 4720 | User account created |
| 4728 | Member added to a security-enabled global group |
| 4732 | Member added to a security-enabled local group |

## Key Investigation Findings

The investigation identified:

- Repeated failed logon activity involving the account `rthompson`.
- Source IP `203.0.113.50` associated with suspicious failed logons.
- Successful logon events from the same source IP following the failed logon activity.
- A suspicious account creation event involving the account `hacker`.
- Suspicious group membership changes involving privileged groups.
- Process creation events containing commands and executables flagged as malicious in the dataset.

These findings are indicators requiring investigation and validation; they should not automatically be treated as proof of a real-world compromise.

## Investigation Approach

1. Imported the Windows Security Log CSV dataset into Splunk.
2. Identified available event IDs and their distribution.
3. Investigated failed and successful authentication events.
4. Examined source IP addresses and logon types.
5. Reviewed account creation and privilege-related events.
6. Investigated suspicious process creation activity.
7. Correlated related events to construct an incident timeline.

## Repository Structure

```text
windows-security-log-investigation/
├── README.md
├── reports/
│   ├── Windows_Security_Log_Investigation_Report.docx
│   └── Windows_Security_Log_Investigation_Report.pdf
├── queries/
│   └── splunk_queries.md
└── evidence/
    └── screenshots/
```

## Skills Demonstrated

- Security log analysis
- Splunk searching and investigation
- SPL query development
- Authentication monitoring
- Privilege escalation investigation
- Process activity analysis
- Incident timeline reconstruction
- Security documentation

## Disclaimer

This project uses a public security-log dataset for educational purposes. Findings reflect the records and labels contained in that dataset and do not establish that an actual organization or system was compromised.
