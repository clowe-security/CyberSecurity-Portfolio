# Cameron Lowe | Security Engineering Portfolio

Army veteran working in corporate security at a satellite broadband company, moving into detection and security engineering. I build security tooling in Python and AWS, test it until it breaks, and write up what failed and how I fixed it.

**Target roles:** Security Engineer, Detection Engineer, SOC Analyst, Cloud Security

**Location:** Puget Sound, WA

**Contact:** [LinkedIn](https://linkedin.com/in/cameron-lowe-cyber) | cameron.d.lowe2@gmail.com

---

## Projects

| Project | What it does | Stack | Status |
|---|---|---|---|
| [Vulnerable Notes App](https://github.com/clowe-security/vulnerable-notes-app) | Built a Flask app with real vulnerabilities, then exploited, tested and fixed each one: SQL injection, plaintext passwords, stored XSS, IDOR and SSRF. Commit history shows the hole, the failing test and the fix. | Python, Flask, SQLite, unittest | Complete |
| [TLS and PKI Lab](https://github.com/clowe-security/tls-pki-lab) | Built a private CA with OpenSSL, issued certificates from CSRs, broke validation three ways (untrusted CA, hostname, expiry), compared TLS 1.3 and 1.2 in Wireshark, and demonstrated hashing, AES-GCM and ECDSA in Python. | OpenSSL, Wireshark, Python, curl | Complete |
| [GRC Triage](https://github.com/clowe-security/grc-triage) | Triages compliance concerns with an LLM, enforces routing rules in code, requires human approval, and logs every decision. Evaluated against 13 labeled cases with zero unsafe closeouts on the final version. | Python, Claude API, NIST SP 800-53 | Complete |
| [AWS Cloud Security Lab](aws-cloud-security) | Segmented VPC built with the AWS CLI, with CloudTrail feeding CloudWatch alarms that email on root console logins and IAM privilege changes. Both detections validated with controlled tests. | AWS VPC, EC2, IAM, CloudTrail, CloudWatch, SNS, AWS CLI | Complete |
| [SIEM Home Lab](siem-home-lab) | Splunk on an Active Directory domain controller with three detections mapped to MITRE ATT&CK: brute force (T1110), account creation (T1136) and privileged group changes (T1098). Brute force alert validated with live triggered events. | Splunk, SPL, Windows Server 2022, Active Directory | Complete |
| [Security Scripts](https://github.com/clowe-security/security-scripts) | Python SSH brute-force login detector that parses auth logs, with unit tests. | Python | Complete |
| [IT and Security Operations Playbook](it-security-playbook) | Seven labs on an AD domain: Nmap exposure scanning, Wireshark traffic analysis, AD and Group Policy IAM, GPG encryption, a ransomware tabletop on the NIST 800-61 lifecycle, and a risk register. | Nmap, Wireshark, GPG, Active Directory | Complete |

---

## Certifications

CompTIA CySA+, PenTest+, Security+, Network+, A+, Project+ | ITIL 4 Foundation | LPI Linux Essentials

## Education

B.S. Cybersecurity and Information Assurance, Western Governors University, December 2026

## Skills

**Languages:** Python, SPL, Bash, PowerShell (basic)

**Cloud:** AWS (IAM, EC2, VPC, CloudTrail, CloudWatch, SNS, CLI)

**Security tools:** Splunk, Nmap, Wireshark, GPG, Kali Linux

**Platforms:** Windows Server 2022, Active Directory, Linux, macOS

**Frameworks:** NIST SP 800-53, NIST CSF, MITRE ATT&CK, CIS AWS Benchmark
