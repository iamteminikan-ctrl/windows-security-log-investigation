Windows Security Log Investigation Using Splunk
Overview
This project investigates a supplied Windows Security event-log training dataset in Splunk Enterprise. It examines authentication activity, special-privilege assignments, process creation, account creation, group membership changes and service installation.

Dataset: windows_security_logs.csv
Splunk index: main
Host investigated: WIN-FIN-001
Primary account: rthompson
Key date: 15 March 2024
These findings describe records in a training dataset, not activity independently verified on a real production system.

Dataset and method
The CSV was searched using the lowercase field event_id. Other observed fields include _time, user, computer, source_ip, logon_type and _raw. Searches often used dedup _raw. This is a search-time operation: it does not delete indexed events, and identical raw records may sometimes be legitimate repeated events.
Findings
Event ID	Meaning	Observed result
4624	Successful logon	Three focused records for rthompson from 203.0.113.50 on 15 March; five total in the daily user breakdown
4625	Failed logon	158 records for rthompson on 15 March; repeated attempts associated with 203.0.113.50
4672	Special privileges assigned	One record for rthompson; raw event lists SeDebugPrivilege, SeTcbPrivilege, SeBackupPrivilege
4688	Process creation	Nine records for rthompson, including mimikatz.exe, procdump.exe, net.exe, schtasks.exe, powershell.exe, certutil.exe, psexec.exe and mmc.exe
4720	User account created	rthompson created hacker; dataset classification: MALICIOUS
4732	Local group membership	hacker added to local Administrators; dataset classification: MALICIOUS
7045	Service installed	WindowsUpdater, path C:\Windows\Temp\malware.exe, Automatic, Win32OwnProcess; dataset classification: MALICIOUS


Overall deduplicated searches returned 3,003 Event ID 4624 records and 975 Event ID 4625 records. A separate failed-logon source-IP summary showed 157 records for 203.0.113.50; this is a different search scope from the 158 failed-logon records for rthompson on 15 March, so the two counts must not be conflated.
Incident sequence observed on 15 March 2024
- Repeated failed logons (4625) associated with 203.0.113.50.
- Three focused successful-logon records (4624) from that source IP; raw descriptions state successful logon after brute-force activity.
- A special-privilege assignment (4672) for rthompson.
- Process-creation records (4688) with suspicious process and command descriptions.
- Creation of the hacker account (4720).
- Addition of hacker to local Administrators (4732).
- Installation of WindowsUpdater pointing to C:\Windows\Temp\malware.exe (7045).
The records are consistent with a suspected compromise scenario in the dataset. They do not independently prove that every command completed successfully or that the installed service subsequently executed.
SPL query reference
Daily event-ID breakdown for rthompson
index=main source="windows_security_logs.csv"
user="rthompson"
earliest="03/15/2024:00:00:00"
latest="03/16/2024:00:00:00"
| dedup _raw
| stats count by event_id
| sort event_id
Process creation on 15 March
index=main source="windows_security_logs.csv"
event_id=4688 user="rthompson"
earliest="03/15/2024:00:00:00"
latest="03/16/2024:00:00:00"
| dedup _raw
| table _time user computer _raw
| sort _time
Account creation
index=main source="windows_security_logs.csv" event_id=4720
| dedup _raw
| table _time user computer _raw
| sort _time
Group membership changes
index=main source="windows_security_logs.csv" (event_id=4728 OR event_id=4732)
| dedup _raw
| table _time user computer _raw
| sort _time
Service installation
index=main source="windows_security_logs.csv" event_id=7045
| dedup _raw
| table _time user computer _raw
| sort _time
Focused service record
index=main source="windows_security_logs.csv"
event_id=7045 user="rthompson"
| dedup _raw
| table _time user computer _raw
Evidence checklist
Confirm that these screenshots are present in evidence/. The previously shared GitHub folder screenshot showed multiple evidence files, but the current live folder has not been independently rechecked during this update.
- [ ] 4625_failed_logon_events.png
- [ ] 4625_top_failed_logon_users.png
- [ ] 4625_failed_logons_by_source_ip.png
- [ ] 4624_successful_logon_events.png
- [ ] 01_rthompson_special_privilege_assignment_4672.png
- [ ] 02_malicious_process_execution_4688.png
- [ ] 03_process_classification_summary_4688.png
- [ ] 04_suspicious_account_creation_4720.png
- [ ] 05_suspicious_group_membership_4732.png
- [ ] 06_malicious_service_installation_7045.png
- [ ] 07_incident_timeline_rthompson.png (optional)
Ensure each filename matches the screenshot content. In particular, a group-membership screenshot (4728/4732) must not be labelled as account creation (4720).
Conclusion
The strongest linked indicators are the failed and successful authentication records associated with 203.0.113.50, suspicious process creation, creation of hacker, addition of that account to local Administrators, and installation of the WindowsUpdater service. This demonstrates a practical Splunk workflow for investigating Windows security events while preserving the distinction between observed records and analyst interpretation.
Limitations
- The source is a training dataset, not live endpoint telemetry.
- MALICIOUS and Normal labels are taken from the raw dataset descriptions.
- dedup _raw does not remove events from the index.
- Process execution and subsequent service runtime were not independently validated.
