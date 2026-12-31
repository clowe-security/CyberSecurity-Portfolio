# IT & Security Operations Playbook

## Overview

Seven applied labs covering IT support, networking, and security operations, built around a home lab (Windows Server 2022 Active Directory domain) and mapped to NIST controls and CompTIA A+/Network+/Security+ objectives.

Labs 1, 2, 4 and 5 were hands-on, with screenshots in the lab book. Lab 3 documents a recovery procedure, Lab 6 is a tabletop exercise, and Lab 7 is a written risk assessment.

---

## Lab Environment

| Component | Technology |
|---|---|
| Domain Controller | Windows Server 2022 Standard – LAB-DC01.lab.local |
| Domain | Active Directory – lab.local |
| Analysis Platform | macOS Terminal |
| Virtualization | VMware Fusion |
| Tooling | Nmap, Wireshark, GPG, AD Users & Computers, Group Policy Management |

---

## Labs Completed

### Lab 1 – Network Discovery and Exposure Analysis (Nmap)
**Tools:** Nmap, macOS Terminal | **NIST:** ID.AM, ID.RA | RA-5, CM-7

Host discovery, TCP SYN scans, service enumeration, and OS detection against the lab network, to identify exposed services and their attack surface.

```bash
nmap -sn 192.168.x.0/24          # Host discovery
nmap -sS -sV 192.168.x.x         # Service detection
nmap -O 192.168.x.x              # OS fingerprinting
```

---

### Lab 2 – Packet Capture and Traffic Analysis (Wireshark)
**Tools:** Wireshark | **NIST:** PR.DS, DE.CM | SC-8

Captured live network traffic and filtered for unencrypted HTTP sessions, to show the risk of cleartext data in transit and the case for enforcing TLS.

---

### Lab 3 – Endpoint Troubleshooting and OS Recovery
**Tools:** Windows Recovery Environment, Windows Server 2022 | **NIST:** PR.IP, RC.RP | CP-10, SI-7

Documents the recovery procedure for a corrupted boot sector: disk integrity checks and boot record repair. No real corruption was present.

```cmd
sfc /scannow
chkdsk C: /f /r
bootrec /fixmbr
bootrec /fixboot
bootrec /rebuildbcd
```

---

### Lab 4 – Identity and Access Management (Active Directory)
**Tools:** Active Directory Users and Computers, Group Policy Management Editor | **NIST:** PR.AC | AC-2, AC-6

A full AD DS deployment: server preparation, domain promotion, OU structure, user provisioning, RBAC group assignment, and policy configuration, all on live Windows Server 2022 infrastructure.

**What was built:**
- Domain promoted: LAB-DC01 → lab.local forest root
- OUs created: IT_Staff, Help_Desk
- Users provisioned: jsmith (IT_Staff), jdoe (Help_Desk)
- RBAC groups: IT_Staff (elevated), HD_ReadOnly (least privilege)
- Password policy: 12-char minimum, complexity enabled, 90-day max age, 24-password history
- Lockout policy: 5 invalid attempts, 10-minute lockout duration

---

### Lab 5 – Encryption at Rest (GPG)
**Tools:** GPG, macOS Terminal | **NIST:** PR.DS | SC-12, SC-13, SC-28

Generated an RSA key pair, encrypted a file at rest with the public key, and decrypted it with the private key.

```bash
gpg --gen-key
gpg --output file.gpg --encrypt --recipient user@lab.local file.txt
gpg --output decrypted.txt --decrypt file.gpg
```

---

### Lab 6 – Incident Response Simulation (Ransomware Tabletop)
**Tools:** Windows Event Viewer, Task Manager, Registry Editor, VM Snapshot | **NIST:** RS, RC | IR-4, IR-8
**Scenario:** NIST SP 800-61 lifecycle tabletop, simulated ransomware infection

| Phase | Action | Tool | Time |
|---|---|---|---|
| Identification | Anomalous process detected | Event Viewer / Task Manager | T+0 |
| Containment | Host isolated from network | VM network adapter disabled | T+10 min |
| Eradication | Process terminated, persistence checked | Task Manager, Registry Editor | T+25 min |
| Recovery | Snapshot restored, integrity verified | VM Snapshot Manager | T+45 min |
| Lessons Learned | Gaps documented, checklist updated | Written report | T+60 min |

---

### Lab 7 – Risk Assessment and Documentation
**NIST:** ID.RA | RA-3, PM-9

Translated the technical findings from Labs 1–6 into a business risk register with likelihood, impact, existing controls, and mitigations, the kind of GRC documentation relevant to analyst and compliance roles.

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| HTTP in use (unencrypted) | Medium | Medium | Enforce TLS |
| Weak password policy | Medium | High | GPO: 12+ characters (done). MFA planned |
| No centralized logging | High | High | Deploy SIEM |
| No EDR coverage | Medium | High | Evaluate EDR solution |

---

## ITIL 4 Integration

Service management principles run through the playbook: Service Value Chain mapping and a Continual Improvement Register.

---

## Framework Alignment Summary

| Framework | Role |
|---|---|
| NIST CSF | Security risk management across Identify, Protect, Detect, Respond, and Recover |
| NIST SP 800-53 | Specific control references per lab |
| ITIL 4 | Service management and governance structure |
| CompTIA A+ / Network+ / Security+ | Technical execution competencies |

---

## Full Lab Documentation

📄 [LAB_BOOK.md](./LAB_BOOK.md) – View the full playbook directly on GitHub, with lab screenshots, findings, and NIST alignment tables.

