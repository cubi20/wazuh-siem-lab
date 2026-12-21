# Wazuh SIEM Lab: Detecting an SSH Brute-Force Attack

A home lab where I deployed Wazuh, ran a controlled SSH brute-force attack from Kali Linux and followed how the SIEM turned dozens of low-severity events into a high-severity, MITRE-mapped alert. Then I triaged the resulting alerts as a SOC analyst would.

Spanish version: [README.es.md](README.es.md)

## Lab architecture

| Role | System | IP (host-only) | Purpose |
|---|---|---|---|
| SIEM manager | Wazuh OVA 4.14.7 (Amazon Linux) | 192.168.56.10 | Collects, analyzes and classifies events; hosts the dashboard |
| Endpoint and attacker | Kali Linux 2026.2 | 192.168.56.102 | Runs the Wazuh agent and launches the attack |

Both VMs run on VirtualBox with two adapters: NAT for internet access and an isolated host-only network (192.168.56.0/24).

![Lab running: Wazuh server and Kali attacker](Informe_lab_siem/img/02-lab-hydra.png)

## Setup

- Imported the Wazuh OVA and sized it (8 GB RAM, 4 vCPU).
- Set a static IP on the manager with systemd-networkd.
- Rotated the default indexer admin password with wazuh-passwords-tool.sh.
- Installed the Wazuh agent on Kali and confirmed it was active.

## Attack simulation

Hydra against the manager's SSH service with a short wordlist, inside the isolated network:

~~~bash
hydra -l wazuh-user -P /tmp/pass.txt ssh://192.168.56.10 -t 4
~~~

All activity targeted machines I own, in an isolated lab, for learning purposes.

## Detection and correlation

Wazuh logged every failed attempt (level 5) and correlated the pattern into level 8 and level 10 alerts.

![Threat Hunting view showing escalation from level 5 to 8 and 10](Informe_lab_siem/img/01-eventos-escalada.png)

| Rule | ID | Level | Meaning |
|---|---|---|---|
| sshd: authentication failed | 5760 | 5 | Single failed login |
| unix_chkpwd: Password check failed | 5557 | 5 | Failed password check |
| PAM: User login failed | 5503 | 5 | Failure at PAM level |
| syslog: User authentication failure | 2501 | 5 | Authentication failure in syslog |
| Maximum authentication attempts exceeded | 5758 | 8 | SSH attempt limit reached |
| syslog: User missed the password more than one time | 2502 | 10 | Repeated failures |
| Multiple authentication failures | 40111 | 10 | Brute force detected |

Rule 40111 fires on 12 authentication failures from the same source IP within 160 seconds. That threshold is what separates an attack from a typo. Wazuh maps it to MITRE ATT&CK Brute Force (T1110, Credential Access) and to compliance controls such as PCI DSS 10.2.4 and 10.2.5 and NIST 800-53 AC.7 and AU.14.

![Rule 40111 details: frequency, MITRE and compliance](Informe_lab_siem/img/03-regla-40111-correlacion.png)

## Alert triage

| Alert | Level | Verdict | Action |
|---|---|---|---|
| Multiple authentication failures (40111) | 10 | True positive | Escalate: clear brute-force pattern from one IP |
| Maximum authentication attempts exceeded (5758) | 8 | True positive | Investigate with 40111; confirms the limit was hit |
| sshd: authentication failed (5760) | 5 | True positive, low impact alone | Do not escalate on its own; meaningful only in aggregate |
| Successful sudo to ROOT (Kali agent) | 3 | Benign: expected admin activity | Close: my own configuration session, matching user, time and source |

## What I learned

- The difference between an event and a correlated alert.
- How frequency, time window and same-source grouping turn noise into an actionable signal.
- Triage means closing expected activity as confidently as escalating real attacks.
- How a single detection maps to MITRE ATT&CK and to regulatory controls.

## Next steps

- File Integrity Monitoring and the vulnerability detection module.
- A custom correlation rule.
- Sysmon on a Windows endpoint for richer telemetry.
