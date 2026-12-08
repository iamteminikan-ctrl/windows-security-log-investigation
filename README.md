# Windows Security Log Investigation Using Splunk

## Project Overview
This project uses Splunk Enterprise to investigate a Windows Security training dataset and identify suspicious authentication activity, privilege assignments, process creation, account changes, and service installation.

- **Dataset:** `windows_security_logs.csv`
- **Splunk index:** `main`
- **Host:** `WIN-FIN-001`
- **Account investigated:** `rthompson`
- **Key date:** 15 March 2024

*Note: Findings are based on simulated training data, not a live production system.*

## Key Findings

| Event ID | Investigation | Finding |
|---|---|---|
| 4624 | Successful logons | Three focused successful logons associated with `203.0.113.50` |
| 4625 | Failed logons | 158 failed logons for `rthompson` on 15 March |
| 4672 | Special privileges | `rthompson` received special privileges |
| 4688 | Process creation | Nine process records included suspicious tools such as `mimikatz.exe`, `procdump.exe`, and `psexec.exe` |
| 4720 | Account creation | The `hacker` account was created |
| 4732 | Group membership | `hacker` was added to the local Administrators group |
| 7045 | Service installation | `WindowsUpdater` was installed using `C:\Windows\Temp\malware.exe` |

## Investigation Summary

The records show a suspected compromise sequence involving repeated failed logons, successful authentication, special privilege assignment, suspicious process creation, a new account, administrator-group membership changes, and a suspicious service installation.

These findings are consistent with malicious activity in the training dataset but do not independently confirm that every process or service executed successfully.

## Tools and Techniques

- Splunk Enterprise
- SPL (Search Processing Language)
- Windows Security Event IDs
- Event filtering, deduplication, aggregation, and timeline analysis

## Evidence

Screenshots of the Splunk investigations are stored in the `evidence/` folder, covering authentication, privilege assignments, process creation, account creation, group membership changes, and service installation.

## Conclusion

This project demonstrates how Splunk can be used to investigate Windows Security events, identify suspicious activity, correlate related events, and document findings using a SOC-style investigation workflow.

## Limitations

- The dataset is simulated training data.
- `dedup _raw` is a search-time operation and does not delete indexed events.
- Process and service execution were not independently verified.
