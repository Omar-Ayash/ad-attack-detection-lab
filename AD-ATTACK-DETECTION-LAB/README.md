# AD Attack Detection Lab

**In one sentence:** I built a small Active Directory network on my laptop, ran harmless versions of four real attacker techniques against it, found the evidence they leave in the Windows logs, and wrote and tested a detection for each one.

**Who this is for:** SOC and detection roles. The project shows how I read logs, connect events into a story, write detection queries, and test them honestly, including where they fail.

---

## Start here (2 minutes)

1. Look at the lab diagram: `docs/lab-diagram.png`
2. Read one write-up, for example `detections/T1021.002_admin_share.txt`. Every write-up has the same structure, so one is enough to see how I work.
3. Look at the summary table: `Attack_Evidence_Table.xlsx`

---

## What I built

An isolated network (no internet access, 192.168.56.0/24) with three machines, all virtual and running on one laptop:

| Machine | What it is | Why it is there |
|---|---|---|
| **DC01** | Windows Server 2022, the domain controller for `AdLab.local` | Handles logins, Kerberos tickets and Group Policy, so it holds most of the evidence |
| **WS01** | Windows 10 workstation joined to the domain | Where the "attacker" commands are run |
| **SIEM01** | Elasticsearch and Kibana 8.19 | Collects the logs from both Windows machines so I can search them |

Logging setup:
- **Audit policy** set through Group Policy, so Windows records the events I need. I validated 13 Windows Security event IDs by triggering each one on purpose.
- **Sysmon** on both machines, which records which programs ran and what they did. I started from the SwiftOnSecurity configuration and added a rule for access to `lsass.exe`.
- **Winlogbeat** on both machines, sending the Security, Sysmon, PowerShell, System and Defender logs to Elasticsearch.

---

## Techniques covered

| Technique | MITRE ATT&CK ID | What the attacker does | Status | Main evidence |
|---|---|---|---|---|
| Scheduled Task | T1053.005 | Creates a task so a program runs later or at every boot | Done | Security 4698, Sysmon 1 and 11 |
| Windows Service | T1543.003 | Installs a service that runs their program | Done | System 7045, Security 4697, Sysmon 1 and 13 |
| SMB / Admin Shares | T1021.002 | Uses an administrator account to open `C$` or `ADMIN$` on another machine | Done | Security 5140 and 4624 |
| Kerberoasting | T1558.003 | Requests Kerberos tickets for service accounts, to crack them offline | Done | Security 4769 (several different service accounts in a short time) |
| Group Policy Modification | T1484.001 | Edits a Group Policy Object to change many machines at once | In progress | Security 5136 and 5137 |
| LSASS Memory | T1003.001 | Reads the memory of the process that holds credentials | In progress | Sysmon 10, Defender log |

---

## How I worked each technique

1. **Hypothesis first.** I write what I expect to see, and I label every test as *benign*, *suspicious* or *my call*, before running anything.
2. **Run a safe version** of the technique in the lab.
3. **Find the evidence.** I work out which machine records which event, and check that it is actually audited.
4. **Pivot.** I connect events using the logon session, the process, the source address and the seconds between events.
5. **Look at normal.** I count what normal activity looks like, so I know what a rule has to ignore.
6. **Write the detection,** with a reason for each condition.
7. **Test with predictions.** I write down whether the rule should fire before I run it, and I include break tests that try to defeat my own rule.
8. **Tune and document** the false positives, the blind spots, and a severity score.

Each write-up follows the Alerting and Detection Strategy format from Palantir: goal, categorization, hypothesis, technical context, evidence, detection, validation, false positives, blind spots, priority and response.

---

## What I found along the way

- **Windows does not log everything by default.** Group Policy edits only appeared in the logs after I added an auditing entry on the directory object, and Sysmon's default configuration records nothing for access to LSASS.
- **The same item can look different in different logs.** A service path appears as `\??\C:\ProgramData\...` in Sysmon but as `C:\ProgramData\...` in the System log, so an allow-list has to be built per log source.
- **An allow-list can be evaded** if it matches part of a path. A folder named `System32` created anywhere would have been trusted. Entries must be anchored to the start of the path.
- **A filter can fail silently.** In Kerberos events the account name looks like `DC01$@ADLAB.LOCAL`, so a filter for names ending in `$` matched nothing.
- **Service tickets were RC4 in my lab** while a computer-account ticket was AES, because of how the accounts were configured. RC4 alone was not a reliable signal, so the detection relies on the burst pattern.

---

## Limitations

I'd rather be clear about these than have them found later:
- It is a small lab with one workstation, so there is no real baseline of normal activity.
- The detections are saved Kibana searches. I did not deploy them as live alert rules.
- All tests are harmless simulations in an isolated environment. These are not results against real attackers.
- Some things stay invisible: offline password cracking, for example, leaves no log.

---

## What is in this repository

```
README.md
Attack_Evidence_Table.xlsx      one row per technique: evidence, detection, false positives, tuning
docs/                           lab diagram and build notes
detections/                     one write-up per technique
queries/                        the KQL for each saved search
config/                         Sysmon config, Winlogbeat config, audit policy settings
evidence/                       screenshots
```

---

## Next steps

- Finish the Group Policy modification and LSASS write-ups
- Add remediation steps (contain, eradicate, recover) and an analyst playbook for each detection
- **Map each detection and logging control to the UAE Information Assurance Regulation** control families, to show how the technical work supports governance and compliance requirements

---

## Quick glossary

- **SIEM:** a system that collects logs from many machines and lets you search them (here, Elasticsearch and Kibana).
- **Sysmon:** a free Microsoft tool that records detailed activity on a Windows machine.
- **KQL:** the search language used in Kibana.
- **MITRE ATT&CK:** a public catalogue of how attackers behave, with an ID for each technique.
- **Pivot:** following a shared value (such as a logon ID) from one event to related events.
- **Baseline:** a picture of what normal activity looks like.
- **False positive / false negative:** a harmless event the rule flagged / an attack the rule missed.

---

## Disclaimer

Everything here was done in a lab I own, using built-in commands and harmless test objects. Do not run these tests against systems you do not own or have written permission to test.

## Credits

MITRE ATT&CK; SwiftOnSecurity `sysmon-config` (licensed Creative Commons Attribution 4.0, and the attribution is kept in the config file header); Elastic; Palantir's Alerting and Detection Strategy framework.

## Author

Omar Ayash. [LinkedIn link] | [email]
