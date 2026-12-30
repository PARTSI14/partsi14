<img src="blue-team-banner.svg" alt="Blue Team - Stelios Partsinevelos" width="100%">

## 👋 About me

SOC analyst in transition, with **25+ years in payment systems**: POS, card services and e-commerce at Euronet Merchant Services (EMS), Euronet Card Services, Eurobank and Ergasias Bank. In production I monitor transaction activity for anomalies, triage incidents, escalate them under time pressure and apply **PCI DSS** controls. It is the same loop a SOC runs, on a different kind of data.

My SOC skills come from hands-on labs (BTL1, Hack The Box CDSA path, CySA+) and from the projects on this page: detection rules for real attacks, unit-tested in CI and mapped to MITRE ATT&CK, ATT&CK for ICS, ATLAS and SPARTA.

- 🎯 **Looking for:** SOC Analyst roles (L1 / L2), in Athens or remote
- 🔭 **Currently:** certified in HTB CDSA (Dec 2026), Blue Team Level 1 (BTL1), CompTIA Security+ (SY0-701), Certified Master SOC 2 Implementer, Security Awareness Practitioner and CS50 Cybersecurity (Harvard) · building a [Splunk payment SOC](https://github.com/PARTSI14/splunk-payment-soc-pci-dss) mapped to PCI DSS v4.0 · growing my [detection-as-code](https://github.com/PARTSI14/detection-as-code) pipeline
- 🧭 **Production vs lab:** I keep them apart. Payment-systems work is production experience; SIEM, DFIR and threat hunting come from labs and the projects below.

## ⭐ Featured project

<a href="https://github.com/PARTSI14/detection-as-code"><img src="featured-detection-as-code.png" alt="Featured project detection-as-code: 37 Sigma rules from four attack case studies in one repository, checked by GitHub Actions on every change. 158 test cases, 6 bugs found (4 fixed, 2 accepted), about 30 seconds per run. Converted to Splunk SPL, Sentinel KQL and Elastic." width="100%"></a>
## 🎓 Certifications
<img src="certifications-2026-12.svg" alt="Certified: Blue Team Level 1 (BTL1), CompTIA Security+ (SY0-701), Certified Master SOC 2 Implementer, AWS Security Fundamentals, Microsoft Security, Compliance & Identity Fundamentals, CS50's Introduction to Cybersecurity (Harvard), Certified Security Awareness Practitioner, HTB Certified Defensive Security Analyst (CDSA). In progress: CompTIA CySA+" width="100%">

<sub>✓ certified · ◷ in progress</sub>

## 🔐 Projects

Click a card to open the project. This list updates itself every day from my public repositories.

<!-- PROJECTS:START -->
<p>
<a href="https://github.com/PARTSI14/sentinel-x-splunk"><img src="cards/sentinel-x-splunk.svg" width="49%" alt="sentinel-x-splunk: Splunk SPL detection engineering lab: 1,000 synthetic events, 15 attack scenarios, MITRE ATT&amp;CK mappings and validation of authentication detections with confusion matrices. Work in progress."></a>
<a href="https://github.com/PARTSI14/splunk-payment-soc-pci-dss"><img src="cards/splunk-payment-soc-pci-dss.svg" width="49%" alt="splunk-payment-soc-pci-dss: Splunk SOC for a retail payment network: 12 SPL detections for card testing, terminal tampering and POS RAM scrapers, mapped to PCI DSS v4.0.1 and MITRE ATT&amp;CK"></a>
<a href="https://github.com/PARTSI14/network-topology-discovery"><img src="cards/network-topology-discovery.svg" width="49%" alt="network-topology-discovery: Same Zeek logs, two SIEMs: how well do Splunk (SPL) and Elastic (ES|QL) rebuild a network topology from passive traffic? CIC-IDS2017."></a>
<a href="https://github.com/PARTSI14/greek-gsis-taxisnet-cyberattack-2026"><img src="cards/greek-gsis-taxisnet-cyberattack-2026.svg" width="49%" alt="greek-gsis-taxisnet-cyberattack-2026: Incident analysis, KQL/Sigma detections and hunts for the Dec 2026 cyberattack on Greek GSIS infrastructure (Taxisnet, myAADE). Java4Shell exposure check and credential-stuffing detector."></a>
<a href="https://github.com/PARTSI14/cyberstrikeai-isp-intrusion-detections"><img src="cards/cyberstrikeai-isp-intrusion-detections.svg" width="49%" alt="cyberstrikeai-isp-intrusion-detections: Detections for the AI-assisted Linux intrusion at an ISP (CyberStrikeAI, Microsoft, Dec 2026): incident analysis in IR-report order, hunting checklist, 10 KQL (Defender XDR), 5 Sigma (KQL + SPL), read-only Linux triage script, IOCs &amp; ATT&amp;CK v20 layer."></a>
<a href="https://github.com/PARTSI14/hellenic-mfa-vapor-panda-detections"><img src="cards/hellenic-mfa-vapor-panda-detections.svg" width="49%" alt="hellenic-mfa-vapor-panda-detections: Behaviour-based detections for the Nov 2026 cyberattack on the Greek Ministry of Foreign Affairs: Sigma, KQL, threat hunts, VPN-secret scanner, YARA, IOCs &amp; IR playbook mapped to VAPOR PANDA / ARTEX TTPs."></a>
<a href="https://github.com/PARTSI14/maritime-fortigate-it-ot-detections"><img src="cards/maritime-fortigate-it-ot-detections.svg" width="49%" alt="maritime-fortigate-it-ot-detections: Behaviour-based detections for the 2026 maritime tanker campaign: nation-state actors exploiting Fortinet FortiGate (CVE-2026-24858, FortiBleed) to pivot from ship IT to OT. Sigma, KQL (Sentinel), OT hunts, FortiGate config auditor, vessel IR playbook, MITRE ATT&amp;CK for ICS."></a>
<a href="https://github.com/PARTSI14/detection-as-code"><img src="cards/detection-as-code.svg" width="49%" alt="detection-as-code: 49 Sigma rules, unit-tested (215 cases), ATT&amp;CK-checked and converted to Splunk, Sentinel and Elastic on every commit"></a>
<a href="https://github.com/PARTSI14/sandworm-ukraine-grid-ics-attacks"><img src="cards/sandworm-ukraine-grid-ics-attacks.svg" width="49%" alt="sandworm-ukraine-grid-ics-attacks: Sandworm vs Ukraine's power grid 2016-2022: Industroyer, Industroyer2 and the MicroSCADA LotL attack. ATT&amp;CK for ICS + Enterprise layers (v20.1), 9 Sigma rules + Splunk, IOCs."></a>
<a href="https://github.com/PARTSI14/armory-castle-vcenter-detections"><img src="cards/armory-castle-vcenter-detections.svg" width="49%" alt="armory-castle-vcenter-detections: Detection engineering for the Armory Castle vCenter zero-day (CVE-2026-123890, Nov 2026): 13 Sigma rules + Splunk SPL, ATT&amp;CK v20.1 layer, hunting &amp; hardening checklist for vSphere."></a>
<a href="https://github.com/PARTSI14/hospital-ransomware-nis2-playbook"><img src="cards/hospital-ransomware-nis2-playbook.svg" width="49%" alt="hospital-ransomware-nis2-playbook: Hospital ransomware incident response playbook with NIS2 24h/72h/1-month reporting, templates, ATT&amp;CK v20.1 baseline and Sigma detections. Case study: Greiz-Ronneburg, Nov 2026"></a>
<a href="https://github.com/PARTSI14/cs50-cybersecurity-final-project"><img src="cards/cs50-cybersecurity-final-project.svg" width="49%" alt="cs50-cybersecurity-final-project: CS50 Cybersecurity (Harvard) final project: case study of the January 2025 DeepSeek ClickHouse database exposure, with video presentation."></a>
<a href="https://github.com/PARTSI14/connectwise-m365-kql-detections"><img src="cards/connectwise-m365-kql-detections.svg" width="49%" alt="connectwise-m365-kql-detections: KQL detections for Microsoft Sentinel against the Storm-0940 / ConnectWise Cloud Backup supply-chain attack on Microsoft 365 (Oct 2026): app-identity abuse, role self-assignment, secret planting, response playbook and ATT&amp;CK mapping."></a>
<a href="https://github.com/PARTSI14/eu-commission-ai-cyberattack-2026"><img src="cards/eu-commission-ai-cyberattack-2026.svg" width="49%" alt="eu-commission-ai-cyberattack-2026: Threat intelligence assessment of the AI-assisted cyberattack on the European Commission (Oct–Nov 2026): key judgements with confidence levels, ATT&amp;CK mapping, competing hypotheses and a hunting checklist for AI-driven intrusions"></a>
<a href="https://github.com/PARTSI14/php2shell-detection-engineering"><img src="cards/php2shell-detection-engineering.svg" width="49%" alt="php2shell-detection-engineering: Detection engineering for PHP2Shell (CVE-2026-109618 / CVE-2026-109619): Sigma rules with Splunk queries, a patch-or-isolate response playbook and a MITRE ATT&amp;CK mapping."></a>
<a href="https://github.com/PARTSI14/eu-cold-chain-sabotage-2026"><img src="cards/eu-cold-chain-sabotage-2026.svg" width="49%" alt="eu-cold-chain-sabotage-2026: Analysis of the 2026 European refrigeration sabotage campaign (France, Oct–Nov 2026), mapped to MITRE ATT&amp;CK for ICS and Enterprise, with SOC detection opportunities and countermeasures (NIST 800-53, ISO 27001)."></a>
<a href="https://github.com/PARTSI14/ka-sat-sparta-analysis"><img src="cards/ka-sat-sparta-analysis.svg" width="49%" alt="ka-sat-sparta-analysis: Threat analysis of the 2022 Viasat KA-SAT cyberattack, mapped to SPARTA and MITRE ATT&amp;CK, with SOC detection opportunities and countermeasures (NIST 800-53, ISO 27001)."></a>
</p>
<!-- PROJECTS:END -->

## 🗺️ MITRE ATT&CK Coverage

This map updates itself every day from the ATT&CK Navigator layers in my project repositories.

<img src="attack-coverage.svg" alt="MITRE ATT&CK techniques covered across my projects, by tactic" width="100%">

## 🛡️ Detection Library

Every Sigma, KQL and Splunk rule published in my repositories, counted automatically every day.

<img src="detections.svg" alt="Detection library: Sigma rules, KQL queries and Splunk searches across my projects, with ATT&CK techniques detected by tactic" width="100%">

## 📡 Threat Pulse

What attackers have been doing this week, from public threat intelligence feeds. Refreshed automatically every 6 hours.

<img src="threat-pulse.svg" alt="Threat pulse for the last 7 days: ransomware leak-site claims by country, most scanned ports from SANS ISC, and vulnerabilities newly added to the CISA KEV catalog" width="100%">

## 🛠️ Skills

| Area | Skills |
|---|---|
| **Detection engineering** | Sigma · Splunk SPL · KQL (Sentinel, Elastic) · pySigma · detection-as-code · unit-testing detection rules |
| **SIEM & log analysis** | Splunk · Elastic / Kibana · Microsoft Sentinel · Windows Security & Sysmon logs · Linux auth/syslog · Zeek · Suricata · Wireshark |
| **DFIR & threat hunting** | Velociraptor · Volatility · KAPE · Chainsaw · YARA · CyberChef · NIST SP 800-61 incident response |
| **Threat intelligence** | MITRE ATT&CK (Enterprise and ICS) · ATLAS · SPARTA · CISA KEV · ransomware and scanning feeds |
| **Automation** | Python · GitHub Actions (CI/CD) · Git |
| **Compliance** | PCI DSS (production) · ISO 27001 · NIS2 · GDPR · SOC 2 |

## 📫 Contact

🎯 Open to **SOC Analyst** roles in Athens or remote. The quickest way to reach me is LinkedIn.

[LinkedIn](https://www.linkedin.com/in/stelios-partsinevelos-03bab297) · [Hack The Box](https://profile.hackthebox.com/profile/019f2d58-8d00-73a8-90a1-81812e161e24)

<sub>Banner, emblem and profile graphics © 2026 Stelios Partsinevelos. All rights reserved. Not covered by the MIT license of my project repositories.</sub>

