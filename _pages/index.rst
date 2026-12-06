=================
 Awesome Hacking
=================

Awesome hacking is a curated list of **hacking tools** for hackers, pentesters and security researchers.
Its goal is to collect, classify and make awesome tools easy to find by humans, creating a **toolset** you can
checkout and update with one command.

This is not only a curated list, it is also a complete and updated toolset you can download with one-command! 

You can download all the tools with the following command::

    git clone --recursive https://github.com/jekil/awesome-hacking.git

To update it run the following command::

    git pull

Every kind of **contribution** is really appreciated! Follow the `contribute <https://awesomehacking.org/contribute.html>`_.

*If you enjoy this work, please keep it alive contributing or just sharing it!* - `@jekil <https://twitter.com/jekil>`_

.. contents:: Table of Contents
   :depth: 2
   :backlinks: entry

Code Auditing
=============

Secrets
-------

- `Detect-secrets <https://github.com/Yelp/detect-secrets>`_ - Enterprise-friendly way of detecting and preventing secrets in code.
- `Github-dorks <https://github.com/techgaun/github-dorks>`_ - CLI tool to scan github repos/organizations for potential sensitive information leak.
- `Gitleaks <https://github.com/zricethezav/gitleaks>`_ - A SAST tool for detecting and preventing hardcoded secrets like passwords, api keys, and tokens in git repos. Gitleaks is an easy-to-use, all-in-one solution for detecting secrets, past or present, in your code.
- `Secretz <https://github.com/lc/secretz>`_ - A tool that minimizes the large attack surface of Travis CI. It automatically fetches repos, builds, and logs for any given organization.
- `Shhgit <https://github.com/eth0izzle/shhgit>`_ - Helps secure forward-thinking development, operations, and security teams by finding secrets across their code before it leads to a security breach.
- `TravisLeaks <https://github.com/Shashank-In/TravisLeaks>`_ - A tool to find sensitive keys and passwords in Travis logs.
- `TruffleHog <https://github.com/dxa4481/truffleHog>`_ - Searches through git repositories for high entropy strings, digging deep into commit history.

Static Analysis
---------------

- `Bandit <https://github.com/PyCQA/bandit>`_ - Finds common security issues in Python code.
- `Brakeman <http://brakemanscanner.org>`_ - A static analysis security vulnerability scanner for Ruby on Rails applications.
- `CodeQL <https://codeql.github.com>`_ - Semantic code analysis engine that queries code as data to find vulnerabilities.
- `Detekt <https://github.com/detekt/detekt>`_ - A static code analysis tool for the Kotlin programming language.
- `GoKart <https://github.com/praetorian-inc/gokart>`_ - A static analysis tool for Go that finds vulnerabilities using the SSA (single static assignment) form of Go source code.
- `Gosec <https://github.com/securego/gosec>`_ - Inspects source code for security problems by scanning the Go AST.
- `Joern <https://github.com/joernio/joern>`_ - Open source code analysis platform based on code property graphs.
- `Mariana Trench <https://github.com/facebook/mariana-trench>`_ - Facebook's security focused static analysis tool for Android and Java applications.
- `STACK <https://github.com/xiw/stack>`_ - A static checker for identifying unstable code.
- `Semgrep <https://github.com/semgrep/semgrep>`_ - Lightweight static analysis for many languages that finds bugs and enforces code standards.
- `ShellCheck <https://github.com/koalaman/shellcheck>`_ - A static analysis tool for shell scripts.
- `StaCoAn <https://github.com/vincentcox/StaCoAn>`_ - A crossplatform tool which aids developers, bugbounty hunters and ethical hackers performing static code analysis on mobile applications.

Supply Chain
------------

- `Agent-scan <https://github.com/snyk/agent-scan>`_ - Security scanner for AI agents and MCP servers: tool poisoning, prompt injection and rug pulls (formerly mcp-scan).
- `Bundler-audit <https://github.com/rubysec/bundler-audit>`_ - Patch-level verification for Bundler.
- `Dependency-Check <https://github.com/dependency-check/DependencyCheck>`_ - OWASP software composition analysis that detects publicly disclosed vulnerabilities in dependencies.
- `Grype <https://github.com/anchore/grype>`_ - Vulnerability scanner for container images and filesystems.
- `OSV-Scanner <https://github.com/google/osv-scanner>`_ - Vulnerability scanner for dependencies that uses the OSV database.
- `Retire.js <https://github.com/RetireJS/retire.js>`_ - Scanner that detects JavaScript libraries with known vulnerabilities.
- `Ruby-advisory-db <https://github.com/rubysec/ruby-advisory-db>`_ - A database of vulnerable Ruby Gems.
- `Sbom-tools <https://github.com/sbom-tool/sbom-tools>`_ - Semantic SBOM diff and TUI analysis tool. Compares CycloneDX/SPDX files to component changes, dependency shifts, license conflicts, and vulnerabilities.
- `Syft <https://github.com/anchore/syft>`_ - Generates a software bill of materials from container images and filesystems.
- `Trivy <https://github.com/aquasecurity/trivy>`_ - A simple and comprehensive vulnerability scanner for containers and other artifacts. A software vulnerability is a glitch, flaw, or weakness present in the software or in an Operating System. Trivy detects vulnerabilities of OS packages (Alpine, RHEL, CentOS, etc.) and application dependencies (Bundler, Composer, npm, yarn, etc.). Trivy is easy to use.

Cryptography
============

- `Ciphey <https://github.com/bee-san/Ciphey>`_ - Automatically decrypts encryptions without knowing the key or cipher, decodes encodings and cracks hashes.
- `FeatherDuster <https://github.com/nccgroup/featherduster>`_ - An automated, modular cryptanalysis tool.
- `RSATool <https://github.com/ius/rsatool>`_ - Generate private key with knowledge of p and q.
- `RsaCtfTool <https://github.com/RsaCtfTool/RsaCtfTool>`_ - RSA attack tool that recovers private keys from weak public keys.
- `Stego-toolkit <https://github.com/DominicBreuker/stego-toolkit>`_ - This project is a Docker image useful for solving Steganography challenges as those you can find at CTF platforms like hackthebox.eu. The image comes pre-installed with many popular tools (see list below) and several screening scripts you can use check simple things (for instance, run check_jpg.sh image.jpg to get a report for a JPG file).
- `Stegseek <https://github.com/RickdeJager/stegseek>`_ - Lightning fast steghide cracker that extracts hidden data from files.
- `Xortool <https://github.com/hellman/xortool>`_ - A tool to analyze multi-byte xor cipher.
- `Zsteg <https://github.com/zed-0xff/zsteg>`_ - Detects hidden data in PNG and BMP files.

Defensive Security
==================

Cloud Security
--------------

- `Aws-nuke <https://github.com/rebuy-de/aws-nuke>`_ - Nuke a whole AWS account and delete all its resources.
- `Azucar <https://github.com/nccgroup/azucar/>`_ - Security auditing tool for Azure environments.
- `Cartography <https://github.com/lyft/cartography>`_ - A Python tool that consolidates infrastructure assets and the relationships between them in an intuitive graph view powered by a Neo4j database.
- `Checkov <https://github.com/bridgecrewio/checkov>`_ - Static analysis of infrastructure as code to find cloud misconfigurations.
- `Cloud Custodian <https://github.com/cloud-custodian/cloud-custodian>`_ - Rules engine for cloud security, cost optimization and governance.
- `CloudMapper <https://github.com/duo-labs/cloudmapper>`_ - CloudMapper helps you analyze your Amazon Web Services (AWS) environments.
- `Cloudsplaining <https://github.com/salesforce/cloudsplaining>`_ - AWS IAM security assessment that identifies violations of least privilege.
- `Falco <https://falco.org>`_ - Cloud native runtime security that detects threats in hosts, containers and Kubernetes.
- `Hammer <https://github.com/dowjones/hammer>`_ - Dow Jones Hammer : Protect the cloud with the power of the cloud(AWS).
- `KICS <https://github.com/Checkmarx/kics>`_ - Finds security vulnerabilities and misconfigurations in infrastructure as code.
- `Kube-bench <https://github.com/aquasecurity/kube-bench>`_ - Checks whether Kubernetes is deployed according to the CIS Kubernetes Benchmark.
- `Kubescape <https://github.com/kubescape/kubescape>`_ - Kubernetes security platform for risk analysis, compliance and misconfiguration scanning.
- `Parliament <https://github.com/duo-labs/parliament>`_ - An AWS IAM linting library. It reviews policies looking for problems.
- `Patrolaroid <https://github.com/rpetrich/patrolaroid>`_ - An instant camera for capturing cloud workload risks. It’s a prod-friendly scanner that makes finding security issues in AWS instances and buckets less annoying and disruptive for software engineers and cloud admins.
- `Prowler <https://github.com/prowler-cloud/prowler>`_ - Cloud security assessment, audit and compliance tool for AWS, Azure, GCP and Kubernetes.
- `Security Monkey <https://github.com/Netflix/security_monkey>`_ - Security Monkey monitors AWS, GCP, OpenStack, and GitHub orgs for assets and their changes over time.
- `Steampipe <https://github.com/turbot/steampipe>`_ - Queries cloud APIs and services with SQL.
- `SyntheticSun <https://github.com/jonrau1/SyntheticSun>`_ - A defense-in-depth security automation and monitoring framework which utilizes threat intelligence, machine learning, managed AWS security services and, serverless technologies to continuously prevent, detect and respond to threats.
- `ThreatMapper <https://github.com/deepfence/ThreatMapper>`_ - Hunts for threats in your production platforms, and ranks these threats based on their risk-of-exploit. It uncovers vulnerable software components, exposed secrets and deviations from good security practice.
- `Varna <https://github.com/endgameinc/varna>`_ - Quick and cheap AWS CloudTrail monitoring with Event Query Language (EQL).
- `s3cr3t <https://github.com/axl89/s3cr3t>`_ - Serve files securely from an S3 bucket with expiring links and other restrictions.

Endpoint Detection
------------------

- `AIDE <https://aide.github.io>`_ - Advanced Intrusion Detection Environment is a file and directory integrity checker.
- `CSCGuard <https://github.com/glinares/CSCGuard>`_ - Protects and logs suspicious and malicious usage of .NET CSC.exe and Runtime C# Compilation.
- `ClamAV <https://www.clamav.net>`_ - Open source antivirus engine for detecting trojans, viruses and malware.
- `Duckhunt <https://github.com/pmsosa/duckhunt>`_ - Prevent RubberDucky (or other keystroke injection) attacks.
- `Limacharlie <https://github.com/nextgens/limacharlie>`_ - An endpoint security platform. It is itself a collection of small projects all working together to become the LC platform.
- `OpenEDR <https://github.com/ComodoSecurity/openedr>`_ - A full blown EDR capability. It is one of the most sophisticated, effective EDR code base in the world and with the community’s help it will become even better.
- `Osquery <https://osquery.io>`_ - SQL-powered operating system instrumentation, monitoring and analytics.
- `ProcMon-for-Linux <https://github.com/microsoft/ProcMon-for-Linux>`_ - A Linux reimagining of the classic Procmon tool from the Sysinternals suite of tools for Windows. Procmon provides a convenient and efficient way for Linux developers to trace the syscall activity on the system.
- `Sysmon-config <https://github.com/SwiftOnSecurity/sysmon-config>`_ - Sysmon configuration file template with default high-quality event tracing.
- `Wazuh <https://wazuh.com>`_ - Open source XDR and SIEM platform for endpoint and cloud workloads.
- `Xnumon <https://github.com/droe/xnumon>`_ - Monitor macOS for malicious activity.

Hardening and Auditing
----------------------

- `AttackSurfaceAnalyzer <https://github.com/microsoft/AttackSurfaceAnalyzer>`_ - Attack Surface Analyzer can help you analyze your operating system's security configuration for changes during software installation.
- `Docker Bench for Security <https://hub.docker.com/r/diogomonica/docker-bench-security/>`_ - The Docker Bench for Security checks for all the automatable tests in the CIS Docker 1.6 Benchmark.
- `Get-bADpasswords <https://github.com/improsec/Get-bADpasswords>`_ - Get insights into the actual strength and quality of passwords in Active Directory.
- `Hardentools <https://github.com/securitywithoutborders/hardentools>`_ - A utility that disables a number of risky Windows features.
- `Lithnet Password Protection for Active Directory <https://github.com/lithnet/ad-password-protection>`_ - LPP enhances the options available to an organization wanting to ensure that all their Active Directory accounts have strong passwords.
- `Lynis <https://github.com/CISOfy/lynis>`_ - Security auditing tool for Linux, macOS, and UNIX-based systems. Assists with compliance testing (HIPAA/ISO27001/PCI DSS) and system hardening. Agentless, and installation optional.
- `Osx-config-check <https://github.com/kristovatlas/osx-config-check>`_ - Verify the configuration of your OS X machine.
- `PingCastle <https://www.pingcastle.com>`_ - Active Directory security assessment tool that produces a risk score and report.
- `Secureheaders <https://github.com/twitter/secureheaders>`_ - Security related headers all in one gem.

Network Defense
---------------

- `AdGuardHome <https://github.com/AdguardTeam/AdGuardHome>`_ - Network-wide ads & trackers blocking DNS server.
- `CrowdSec <https://www.crowdsec.net>`_ - Collaborative security engine that detects aggressive behaviors and shares blocklists.
- `Fail2ban <https://github.com/fail2ban/fail2ban>`_ - Bans hosts that cause multiple authentication errors.
- `Grimd <https://github.com/looterz/grimd>`_ - Fast dns proxy that can run anywhere, built to black-hole internet advertisements and malware servers.
- `Mignis <https://github.com/secgroup/Mignis>`_ - A semantic based tool for firewall configuration. It is designed to help writing iptables rules using an more human-readable syntax, without restricting iptables functionalities.
- `Pi-hole <https://github.com/pi-hole/pi-hole>`_ - A DNS sinkhole that protects your devices from unwanted content, without installing any client-side software.

Phishing Detection
------------------

- `EmailScanner <https://github.com/ag-michael/EmailScanner>`_ - An integration application in python that uses \`exchangelib\` to process mail items in Microsoft exchange.
- `Miteru <https://github.com/ninoseki/miteru>`_ - An experimental phishing kit detection tool.
- `PhishDetect <https://github.com/phishdetect/phishdetect>`_ - A library and a platform to detect potential phishing pages. It attempts doing so by identifying suspicious and malicious properties both in the domain names and URL provided, as well as in the HTML content of the page opened.
- `StreamingPhish <https://github.com/wesleyraptor/streamingphish>`_ - Python-based utility that uses supervised machine learning to detect phishing domains from the Certificate Transparency log network.

Distributions
=============

- `Android Tamer <https://androidtamer.com>`_ - Virtual / Live Platform for Android Security professionals.
- `Androl4b <https://github.com/sh4hin/Androl4b>`_ - A Virtual Machine For Assessing Android applications, Reverse Engineering and Malware Analysis.
- `ArchStrike <https://archstrike.org>`_ - An Arch Linux repository for security professionals and enthusiasts.
- `BOSSLive <https://bosslinux.in>`_ - An Indian GNU/Linux distribution developed by CDAC and is customized to suit Indian's digital environment. It supports most of the Indian languages.
- `BackBox <https://backbox.org>`_ - Ubuntu-based distribution for penetration tests and security assessments.
- `BlackArch <https://www.blackarch.org>`_ - Arch Linux-based distribution for penetration testers and security researchers.
- `CAINE <https://www.caine-live.net>`_ - Computer Aided INvestigative Environment, a digital forensics Linux distribution.
- `Commando-vm <https://github.com/fireeye/commando-vm>`_ - Complete Mandiant Offensive VM (Commando VM), the first full Windows-based penetration testing virtual machine distribution. The security community recognizes Kali Linux as the go-to penetration testing platform for those that prefer Linux. Commando VM is for penetration testers that prefer Windows.
- `DEFT Linux <http://www.deftlinux.net>`_ - Suite dedicated to incident response and digital forensics.
- `FLARE <https://github.com/fireeye/flare-vm>`_ - A fully customizable, Windows-based security distribution for malware analysis, incident response, penetration testing, etc.
- `Fedora Security Lab <https://labs.fedoraproject.org/en/security/>`_ - A safe test environment to work on security auditing, forensics, system rescue and teaching security testing methodologies in universities and other organizations.
- `Kali <https://www.kali.org>`_ - A Linux distribution designed for digital forensics and penetration testing.
- `NST <http://networksecuritytoolkit.org>`_ - Network Security Toolkit distribution.
- `Ophcrack <https://ophcrack.sourceforge.io/>`_ - A free Windows password cracker based on rainbow tables. It is a very efficient implementation of rainbow tables done by the inventors of the method. It comes with a Graphical User Interface and runs on multiple platforms.
- `Parrot <https://www.parrotsec.org>`_ - Security GNU/Linux distribution designed with cloud pentesting and IoT security in mind.
- `Pentoo <https://pentoo.org/>`_ - Security-focused livecd based on Gentoo.
- `Qubes OS <https://www.qubes-os.org>`_ - Security-oriented operating system based on isolation through virtual machines.
- `REMnux <https://remnux.org>`_ - Toolkit for assisting malware analysts with reverse-engineering malicious software.
- `SIFT Workstation <https://www.sans.org/tools/sift-workstation/>`_ - SANS collection of free incident response and forensic tools.
- `Security Onion <https://securityonionsolutions.com>`_ - Platform for threat hunting, network security monitoring and log management.
- `Tails <https://tails.net>`_ - Portable operating system that protects against surveillance and censorship, routing traffic through Tor.
- `Vezir-Project <https://github.com/oguzhantopgul/Vezir-Project>`_ - Yet Another Linux Virtual Machine for Mobile Application Pentesting and Mobile Malware Analysis

Forensics
=========

Disk and File
-------------

- `Autopsy <http://www.sleuthkit.org/autopsy/>`_ - A digital forensics platform and graphical interface to The Sleuth Kit and other digital forensics tools.
- `Bad Peggy <https://github.com/llaith-oss/BadPeggy>`_ - Scans JPEG images for damage and other blemishes, and shows the results and image instantly. It allows you to find such broken files quickly, inspect and then either delete or move them to a different location.
- `Depix <https://github.com/beurtschipper/Depix>`_ - Recovers passwords from pixelized screenshots.
- `Docker Explorer <https://github.com/google/docker-explorer>`_ - A tool to help forensicate offline docker acquisitions.
- `Hadoop_framework <https://github.com/sleuthkit/hadoop_framework>`_ - A prototype system that uses Hadoop to process hard drive images.
- `HxD <https://mh-nexus.de/en/hxd/>`_ - A hex editor which, additionally to raw disk editing and modifying of main memory (RAM), handles files of any size.
- `Libfvde <https://github.com/libyal/libfvde>`_ - Library and tools to access FileVault Drive Encryption (FVDE) encrypted volumes.
- `Mac_apt <https://github.com/ydkhatri/mac_apt>`_ - A DFIR (Digital Forensics and Incident Response) tool to process Mac computer full disk images (or live machines) and extract data/metadata useful for forensic investigation. It is a python based framework, which has plugins to process individual artifacts (such as Safari internet history, Network interfaces, Recently accessed files & volumes, ..)
- `OSXCollector <https://github.com/YelpArchive/osxcollector>`_ - A forensic evidence collection & analysis toolkit for OS X.
- `RegRipper3.0 <https://github.com/keydet89/RegRipper3.0>`_ - Alternative to RegRipper
- `RegRippy <https://github.com/airbus-cert/regrippy>`_ - A framework for reading and extracting useful forensics data from Windows registry hives. It is an alternative to RegRipper developed in modern Python 3.
- `Scalpel <https://github.com/sleuthkit/scalpel>`_ - An open source data carving tool.
- `Shellbags <https://github.com/williballenthin/shellbags>`_ - Investigate NT_USER.dat files.
- `Sleuthkit <https://github.com/sleuthkit/sleuthkit>`_ - A library and collection of command line digital forensics tools.
- `TVS_extractor <https://github.com/ITLivLab/TVS_extractor>`_ - Extracts TeamViewer screen captures.
- `Telegram-extractor <https://github.com/tsusanka/telegram-extractor>`_ - Python3 scripts to analyse the data stored in Telegram.
- `Truehunter <https://github.com/adoreste/truehunter>`_ - The goal of Truehunter is to detect encrypted containers using a fast and memory efficient approach without any external dependencies for ease of portability.
- `WinHex <http://www.winhex.com/winhex/>`_ - A hexadecimal editor, helpful in the realm of computer forensics, data recovery, low-level data processing, and IT security.

Incident Response
-----------------

- `Cortex <https://github.com/TheHive-Project/Cortex>`_ - Observable analysis and active response engine for TheHive.
- `DFIR4vSphere <https://github.com/ANSSI-FR/DFIR4vSphere>`_ - Powershell module for VMWare vSphere forensics.
- `Diffy <https://github.com/Netflix-Skunkworks/diffy>`_ - A digital forensics and incident response (DFIR) tool developed by Netflix's Security Intelligence and Response Team (SIRT). Allows a forensic investigator to quickly scope a compromise across cloud instances during an incident, and triage those instances for followup actions.
- `Dissect <https://github.com/fox-it/dissect>`_ - Digital forensics and incident response framework to collect and analyze artefacts from many formats.
- `GRR <https://github.com/google/grr>`_ - GRR Rapid Response: remote live forensics for incident response.
- `Hunter <https://github.com/ThreatHuntingProject/hunter>`_ - A threat hunting / data analysis environment based on Python, Pandas, PySpark and Jupyter Notebook.
- `Jupyter-notebook-for-incident-response <https://github.com/aws-samples/jupyter-notebook-for-incident-response>`_ - A library of Incident Response notebooks using Jupyter. We will show how you can leverage pre-defined notebook files to guide your incident responders in identifying, containing, eradicating, and recovering from an incident.
- `Kube-forensics <https://github.com/keikoproj/kube-forensics>`_ - Allows a cluster administrator to dump the current state of a running pod and all its containers so that security professionals can perform off-line forensic analysis.
- `Loki <https://github.com/Neo23x0/Loki>`_ - Simple IOC and Incident Response Scanner.
- `OS X Auditor <https://github.com/jipegit/osxauditor>`_ - OS X Auditor is a free Mac OS X computer forensics tool.
- `Panorama <https://github.com/AlmCo/Panorama>`_ - It was made to generate a wide report about Windows systems, support and tested on Windows XP SP2 and up.
- `Rt2jira <https://github.com/fireeye/rt2jira>`_ - Convert RT tickets to JIRA tickets.
- `Snoopdigg <https://github.com/botherder/snoopdigg>`_ - Simple utility to ease the process of collecting evidence to find infections.
- `TAPIR <https://github.com/tap-ir/tapir>`_ - Trustable Artifacts Parser for Incident Response is a multi-user, client/server, incident response framework based on the TAP project.
- `UAC <https://github.com/tclahr/uac>`_ - A Live Response collection script for Incident Response that makes use of native binaries and tools to automate the collection of AIX, Android, ESXi, FreeBSD, Linux, macOS, NetBSD, NetScaler, OpenBSD and Solaris systems artifacts.
- `Untitled Goose Tool <https://github.com/cisagov/untitledgoosetool>`_ - A robust and flexible hunt and incident response tool that adds novel authentication and data gathering methods in order to run a full investigation against a customer’s Azure Active Directory (AzureAD), Azure, and M365 environments. Untitled Goose Tool gathers additional telemetry from Microsoft Defender for Endpoint (MDE) and Defender for Internet of Things (IoT) (D4IoT).
- `Velociraptor <https://github.com/Velocidex/velociraptor>`_ - A tool for collecting host based state information using The Velociraptor Query Language (VQL) queries.

Logs and Timeline
-----------------

- `AllthingsTimesketch <https://github.com/blueteam0ps/AllthingsTimesketch>`_ - This repository contains helper scripts and custom configs to get the best out of Google's Timesketch project.
- `Chainsaw <https://github.com/WithSecureLabs/chainsaw>`_ - Provides a powerful ‘first-response’ capability to quickly identify threats within Windows forensic artefacts such as Event Logs and MFTs. Chainsaw offers a generic and fast method of searching through event logs for keywords, and by identifying threats using built-in support for Sigma detection rules, and via custom Chainsaw detection rules.
- `DeepBlueCLI <https://github.com/sans-blue-team/DeepBlueCLI>`_ - PowerShell module for threat hunting via Windows event logs.
- `Event2Timeline <https://github.com/certsocietegenerale/event2timeline>`_ - A free tool based on D3js to graph Microsoft Windows sessions events. It parses both EVTX event logs from post Vista systems (Vista, Windows 7, Windows 8), and CSV exports of the legacy EVT log files.
- `Hayabusa <https://github.com/Yamato-Security/hayabusa>`_ - A sigma-based threat hunting and fast forensics timeline generator for Windows event logs
- `LogonTracer <https://github.com/JPCERTCC/LogonTracer>`_ - Investigate malicious Windows logon by visualizing and analyzing Windows event log.
- `Plaso <https://github.com/log2timeline/plaso>`_ - Plaso (Plaso Langar Að Safna Öllu), or super timeline all the things, is a Python-based engine used by several tools for automatic creation of timelines. Plaso default behavior is to create super timelines but it also supports creating more targeted timelines.
- `Sigma <https://github.com/SigmaHQ/sigma>`_ - Generic signature format for SIEM systems, with thousands of detection rules.
- `Splunk4DFIR <https://github.com/mf1d3l/Splunk4DFIR>`_ - Harness the power of Splunk for your investigations.
- `Timesketch <https://github.com/google/timesketch>`_ - Collaborative forensic timeline analysis.
- `Windows-event-forwarding <https://github.com/palantir/windows-event-forwarding>`_ - A repository for using windows event forwarding for incident detection and response.
- `Zircolite <https://github.com/wagga40/Zircolite>`_ - Standalone Sigma-based detection tool for EVTX, Auditd and JSON logs.

Memory Forensics
----------------

- `AVML <https://github.com/microsoft/avml>`_ - Portable volatile memory acquisition tool for Linux.
- `LiME <https://github.com/jtsylve/LiME>`_ - Linux Memory Extractor: loadable kernel module to acquire volatile memory.
- `MemProcFS <https://github.com/ufrisk/MemProcFS>`_ - An easy and convenient way of viewing physical memory as files in a virtual file system.
- `Mquire <https://github.com/trailofbits/mquire>`_ - Zero-dependency Linux memory forensics PoC — leverages kernel-embedded BTF and kallsyms for type-aware memory analysis without external debug info.
- `Rekall <http://www.rekall-forensic.com>`_ - Memory analysis framework developed by Google.
- `Volatility <https://github.com/volatilityfoundation/volatility3>`_ - Volatility is the world's most widely used framework for extracting digital artifacts from volatile memory (RAM) samples. The extraction techniques are performed completely independent of the system being investigated but offer visibility into the runtime state of the system. The framework is intended to introduce people to the techniques and complexities associated with extracting digital artifacts from volatile memory samples and provide a platform for further work into this exciting area of research.

Mobile
------

- `Android Forensic Toolkit <https://code.google.com/archive/p/aft/>`_ - Allows you to extract SMS records, call history, photos, browsing history, and password from an Android phone.
- `Android backup extractor <https://github.com/nelenkov/android-backup-extractor>`_ - Utility to extract and repack Android backups created with adb backup (ICS+). Largely based on BackupManagerService.java from AOSP.
- `Androidqf <https://github.com/botherder/androidqf>`_ - Android Quick Forensics is a portable tool to simplify the acquisition of relevant forensic data from Android devices. It is the successor of Snoopdroid, re-written in Go and leveraging official adb binaries.
- `MVT <https://github.com/mvt-project/mvt>`_ - MVT is a forensic tool to look for signs of infection in smartphone devices.
- `Mem <https://github.com/MobileForensicsResearch/mem>`_ - Tool used for dumping memory from Android devices.
- `Snoopdroid <https://github.com/botherder/snoopdroid>`_ - Extract packages from an Android device.
- `WhatsApp Media Decrypt <https://github.com/ddz/whatsapp-media-decrypt>`_ - Decrypt WhatsApp encrypted media files.
- `iLEAPP <https://github.com/abrignoni/iLEAPP>`_ - iOS Logs, Events, And Plist Parser.
- `iOSbackup <https://github.com/avibrazil/iOSbackup>`_ - A Python 3 class that reads and extracts files from a password-encrypted iOS backup created by iTunes on Mac and Windows. Compatible with iOS 13.

Network Forensics
-----------------

- `CapTipper <https://github.com/omriher/CapTipper>`_ - A python tool to analyze, explore and revive HTTP malicious traffic.
- `Dnslog <https://github.com/stamparm/dnslog>`_ - Minimalistic DNS logging tool.
- `Dshell <https://github.com/USArmyResearchLab/Dshell>`_ - A network forensic analysis framework.
- `Joy <https://github.com/cisco/joy>`_ - A package for capturing and analyzing network flow data and intraflow data, for network research, forensics, and security monitoring.
- `NetworkMiner <http://www.netresec.com/?page=NetworkMiner>`_ - A Network Forensic Analysis Tool (NFAT).
- `PCredz <https://github.com/lgandx/PCredz>`_ - Extracts credentials, hashes and card numbers from a pcap file or a live interface.
- `Passivedns <https://github.com/gamelinux/passivedns>`_ - A network sniffer that logs all DNS server replies for use in a passive DNS setup.

Hardware Hacking
================

- `Amodem <https://github.com/romanz/amodem>`_ - Audio MODEM Communication Library in Python.
- `ChipWhisperer <https://github.com/newaetech/chipwhisperer>`_ - Toolchain for side-channel power analysis and glitching attacks.
- `Flipper Zero firmware <https://github.com/flipperdevices/flipperzero-firmware>`_ - Firmware of the Flipper Zero multi-tool for radio, RFID, NFC, infrared and hardware hacking.
- `Kbd-audio <https://github.com/ggerganov/kbd-audio>`_ - Tools for capturing and analysing keyboard input paired with microphone capture.
- `LimeSDR-Mini <https://github.com/myriadrf/LimeSDR-Mini>`_ - The LimeSDR-Mini board provides a hardware platform for developing and prototyping high-performance and logic-intensive digital and RF designs using Altera’s MAX10 FPGA and Lime Microsystems transceiver.
- `NSA-B-GONE <https://github.com/zakqwy/NSA-B-GONE>`_ - Thinkpad X220 board that disconnects the webcam and microphone data lines.
- `Proxmark3 <https://github.com/RfidResearchGroup/proxmark3>`_ - RFID and NFC research toolkit, Iceman fork.
- `Rtl_433 <https://github.com/merbanan/rtl_433>`_ - Decodes radio transmissions from devices on the ISM bands with an RTL-SDR.

Honeypot
========

Honeyclients
------------

- `Phoneyc <https://github.com/buffer/phoneyc>`_ - Pure Python honeyclient implementation.
- `Thug <https://github.com/buffer/thug>`_ - Low interaction honeyclient, for investigating malicious websites.

ICS and IoT
-----------

- `Conpot <https://github.com/mushorg/conpot>`_ - ICS/SCADA honeypot.
- `DICOMHawk <https://github.com/honeynet/DICOMHawk>`_ - A powerful and efficient honeypot for DICOM servers, designed to attract and log unauthorized access attempts and interactions. Built using Flask and pynetdicom, DICOMHawk offers a streamlined web interface for monitoring and managing DICOM interactions in real-time.
- `Honeything <https://github.com/omererdem/honeything>`_ - A honeypot for Internet of TR-069 things. It's designed to act as completely a modem/router that has RomPager embedded web server and supports TR-069 (CWMP) protocol.
- `Miniprint <https://github.com/sa7mon/miniprint>`_ - A medium interaction printer honeypot.

Network Services
----------------

- `Amun <https://github.com/zeroq/amun>`_ - Amun was the first python-based low-interaction honeypot, following the concepts of Nepenthes but extending it with more sophisticated emulation and easier maintenance.
- `Bluepot <https://github.com/andrewmichaelsmith/bluepot>`_ - Bluetooth Honeypot.
- `Cowrie <https://www.cowrie.org>`_ - SSH honeypot, based on Kippo.
- `DECEIVE <https://github.com/splunk/DECEIVE>`_ - DECeption with Evaluative Integrated Validation Engine (DECEIVE): Let an LLM do all the hard honeypot work!
- `Dionaea <https://github.com/DinoTools/dionaea>`_ - Honeypot designed to trap malware.
- `ESPot <https://github.com/mycert/ESPot>`_ - An Elasticsearch honeypot written in NodeJS, to capture every attempts to exploit CVE-2014-3120.
- `Elastichoney <https://github.com/jordan-wright/elastichoney>`_ - A Simple Elasticsearch Honeypot.
- `Endlessh <https://github.com/skeeto/endlessh>`_ - An SSH tarpit that very slowly sends an endless, random SSH banner. It keeps SSH clients locked up for hours or even days at a time. The purpose is to put your real SSH server on another port and then let the script kiddies get stuck in this tarpit instead of bothering a real server.
- `Glutton <https://github.com/mushorg/glutton>`_ - All eating honeypot.
- `Heralding <https://github.com/johnnykv/heralding>`_ - Sometimes you just want a simple honeypot that collects credentials, nothing more. Heralding is that honeypot! Currently the following protocols are supported: ftp, telnet, ssh, rdp, http, https, pop3, pop3s, imap, imaps, smtp, vnc, postgresql and socks5.
- `HonTel <https://github.com/stamparm/hontel>`_ - A Honeypot for Telnet service. Basically, it is a Python v2.x application emulating the service inside the chroot environment. Originally it has been designed to be run inside the Ubuntu/Debian environment, though it could be easily adapted to run inside any Linux environment.
- `HoneyPy <https://github.com/foospidy/HoneyPy>`_ - A low to medium interaction honeypot.
- `HoneyTrap <https://github.com/honeytrap/honeytrap>`_ - Advanced Honeypot framework.
- `Honeyd <http://www.honeyd.org>`_ - Create a virtual honeynet.
- `Honeypot <https://github.com/Shmakov/Honeypot>`_ - Low interaction honeypot that displays real time attacks.
- `Kippo <https://github.com/desaster/kippo>`_ - A medium interaction SSH honeypot designed to log brute force attacks and, most importantly, the entire shell interaction performed by the attacker.
- `MTPot <https://github.com/Cymmetria/MTPot>`_ - Open Source Telnet Honeypot.
- `Mailoney <https://github.com/awhitehatter/mailoney>`_ - A SMTP Honeypot I wrote just to have fun learning Python.
- `MongoDB-HoneyProxy <https://github.com/Plazmaz/MongoDB-HoneyProxy>`_ - A honeypot proxy for mongodb. When run, this will proxy and log all traffic to a dummy mongodb server.
- `MysqlPot <https://github.com/schmalle/MysqlPot>`_ - A mysql honeypot, still very very early stage.
- `NoSQLPot <https://github.com/torque59/nosqlpot>`_ - The NoSQL Honeypot Framework.
- `OpenCanary <http://opencanary.org/>`_ - A daemon that runs several canary versions of services that alerts when a service is (ab)used.
- `Shiva <https://github.com/shiva-spampot/shiva>`_ - Spam Honeypot with Intelligent Virtual Analyzer, is an open but controlled relay Spam Honeypot (SpamPot), built on top of Lamson Python framework, with capability of collecting and analyzing all spam thrown at it.
- `Twisted-honeypots <https://github.com/lanjelot/twisted-honeypots>`_ - SSH, FTP and Telnet honeypots based on Twisted.
- `VelLMes <https://github.com/stratosphereips/VelLMes-AI-Deception-Framework>`_ - Creates interactive, dynamic, and realistic honeypots through the use of Large Language Models (LLMs). The VelLMes tool was created from a research project to show the effectiveness of dynamic fake file systems and command responses to keep attackers trapped longer, thus increasing the intelligence collected.
- `Wetland <https://github.com/ohmyadd/wetland>`_ - A high interaction SSH honeypot.

Platforms and Analysis
----------------------

- `Beelzebub <https://github.com/beelzebub-labs/beelzebub>`_ - Low-code honeypot framework that uses an LLM to emulate a high-interaction system.
- `Canarytokens <https://canarytokens.org>`_ - Tokens that alert when an attacker reads a file, opens a URL or uses a credential.
- `GreedyBear <https://github.com/honeynet/GreedyBear>`_ - The project goal is to extract data of the attacks detected by a TPOT or a cluster of them and to generate some feeds that can be used to prevent and detect attacks.
- `HASSH <https://github.com/salesforce/hassh>`_ - SSH client and server fingerprinting method by Salesforce.
- `HFish <https://hfish.io/>`_ - A cross platform honeypot platform developed based on golang, which has been meticulously built for enterprise security.
- `Kippo-graph <https://github.com/ikoniaris/kippo-graph>`_ - Visualize statistics from a Kippo SSH honeypot.
- `Koney <https://github.com/dynatrace-oss/koney>`_ - Koney is a Kubernetes operator that enables you to define so-called deception policies for your cluster. Koney automates the setup, rotation, and teardown of honeytokens and fake API endpoints, and uses eBPF to detect, log, and forward alerts when your traps have been accessed.
- `Maildb <https://github.com/kevthehermit/Maildb>`_ - Python Web App to Parse and Track Email and http Pcap Files.
- `Mnemosyne <https://github.com/johnnykv/mnemosyne>`_ - A normalizer for honeypot data; supports Dionaea.
- `OWASP-Honeypot <https://github.com/zdresearch/OWASP-Honeypot>`_ - An open source software in Python language which designed for creating honeypot and honeynet in an easy and secure way.
- `SpamScope <https://github.com/SpamScope/spamscope>`_ - Fast Advanced Spam Analysis Tool.
- `T-Pot <https://github.com/dtag-dev-sec/tpotce>`_ - The All In One Honeypot Platform.
- `Tango <https://github.com/aplura/Tango>`_ - Honeypot Intelligence with Splunk.

Web Applications
----------------

- `Basic-auth-pot <https://github.com/bjeborn/basic-auth-pot>`_ - HTTP Basic Authentication honeyPot.
- `CitrixHoneypot <https://github.com/MalwareTech/CitrixHoneypot>`_ - Detect and log CVE-2019-19781 scan and exploitation attempts.
- `Django-admin-honeypot <https://github.com/dmpayton/django-admin-honeypot>`_ - A fake Django admin login screen to log and notify admins of attempted unauthorized access.
- `Galah <https://github.com/0x4D31/galah>`_ - LLM-powered web honeypot that answers arbitrary HTTP requests.
- `Glastopf <https://github.com/mushorg/glastopf>`_ - Web Application Honeypot.
- `HonnyPotter <https://github.com/MartinIngesen/HonnyPotter>`_ - A WordPress login honeypot for collection and analysis of failed login attempts.
- `Log4Pot <https://github.com/thomaspatzke/Log4Pot>`_ - A honeypot for the Log4Shell vulnerability (CVE-2021-44228).
- `Nodepot <https://github.com/schmalle/Nodepot>`_ - A nodejs web application honeypot.
- `Phpmyadmin_honeypot <https://github.com/gfoss/phpmyadmin_honeypot>`_ - A simple and effective phpMyAdmin honeypot.
- `Servletpot <https://github.com/schmalle/servletpot>`_ - Web application Honeypot.
- `Shadow Daemon <https://shadowd.zecure.org>`_ - A modular Web Application Firewall / High-Interaction Honeypot for PHP, Perl & Python apps.
- `Smart-honeypot <https://github.com/freak3dot/smart-honeypot>`_ - PHP Script demonstrating a smart honey pot.
- `Snare <https://github.com/mushorg/snare>`_ - Super Next generation Advanced Reactive honEypot
- `StrutsHoneypot <https://github.com/Cymmetria/StrutsHoneypot>`_ - Struts Apache 2 based honeypot as well as a detection module for Apache 2 servers.
- `Tanner <https://github.com/mushorg/tanner>`_ - A remote data analysis and classification service to evaluate HTTP requests and composing the response then served by SNARE. TANNER uses multiple application vulnerability type emulation techniques when providing responses for SNARE. In addition, TANNER provides Dorks for SNARE powering its luring capabilities.
- `Wordpot <https://github.com/gbrindisi/wordpot>`_ - A WordPress Honeypot.
- `Wp-smart-honeypot <https://github.com/freak3dot/wp-smart-honeypot>`_ - WordPress plugin to reduce comment spam with a smarter honeypot.

Malware Analysis
================

Detection and YARA
------------------

- `Arya <https://github.com/claroty/arya>`_ - The Reverse YARA is a unique tool that produces pseudo-malicious files meant to trigger YARA rules. You can think of it like a reverse YARA because it does exactly the opposite - it creates files that matches your rules.
- `BASS <https://github.com/Cisco-Talos/BASS>`_ - BASS Automated Signature Synthesizer.
- `Cobaltstrike <https://github.com/Te-k/cobaltstrike>`_ - Code and yara rules to detect and analyze Cobalt Strike.
- `Kraken <https://github.com/botherder/kraken>`_ - Cross-platform Yara scanner written in Go.
- `Magento-malware-scanner <https://github.com/gwillem/magento-malware-scanner>`_ - A collection of rules and samples to detect Magento malware.
- `Mquery <https://github.com/CERT-Polska/mquery>`_ - YARA malware query accelerator (web frontend).
- `Plyara <https://github.com/plyara/plyara>`_ - Parse YARA rules and operate over them more easily.
- `Tlsh <https://github.com/trendmicro/tlsh>`_ - Trend Micro Locality Sensitive Hash is a fuzzy matching library. Given a byte stream with a minimum length of 50 bytes TLSH generates a hash value which can be used for similarity comparisons. Similar objects will have similar hash values which allows for the detection of similar objects by comparing their hash values. Note that the byte stream should have a sufficient amount of complexity. For example, a byte stream of identical bytes will not generate a hash value.
- `YARA-X <https://github.com/VirusTotal/yara-x>`_ - Rewrite of YARA in Rust, faster and safer.
- `Yara <http://virustotal.github.io/yara/>`_ - Identify and classify malware samples.
- `Yobi <https://github.com/imp0rtp3/Yobi>`_ - Yara Based Detection Engine for web browsers.

Dynamic Analysis
----------------

- `Assemblyline <https://cybercentrecanada.github.io/assemblyline4_docs/>`_ - Scalable file triage and malware analysis framework that integrates dozens of analysis services, antivirus engines and sandboxes.
- `CAPEv2 <https://github.com/kevoreilly/CAPEv2>`_ - Malware Configuration And Payload Extraction.
- `Cuckoo Sandbox <http://www.cuckoosandbox.org>`_ - An automated dynamic malware analysis system.
- `CuckooDroid <https://github.com/idanr1986/cuckoo-droid>`_ - Automated Android Malware Analysis with Cuckoo Sandbox.
- `DRAKVUF Sandbox <https://github.com/CERT-Polska/drakvuf-sandbox>`_ - DRAKVUF Sandbox is an automated black-box malware analysis system with DRAKVUF engine under the hood, which does not require an agent on guest OS.
- `DroidBox <https://github.com/pjlantz/droidbox>`_ - Dynamic analysis of Android apps.
- `Hooker <https://github.com/AndroidHooker/hooker>`_ - An opensource project for dynamic analyses of Android applications.
- `Inspeckage <https://github.com/ac-pm/Inspeckage>`_ - Android Package Inspector - dynamic analysis with api hooks, start unexported activities and more.
- `Jsunpack-n <https://github.com/urule99/jsunpack-n>`_ - Emulates browser functionality when visiting a URL.
- `LiSa <https://github.com/danieluhricek/LiSa>`_ - Sandbox for automated Linux malware analysis.
- `Malzilla <http://malzilla.sourceforge.net>`_ - Web pages that contain exploits often use a series of redirects and obfuscated code to make it more difficult for somebody to follow. MalZilla is a useful program for use in exploring malicious pages. It allows you to choose your own user agent and referrer, and has the ability to use proxies. It shows you the full source of webpages and all the HTTP headers. It gives you various decoders to try and deobfuscate javascript aswell.
- `Pe-sieve <https://github.com/hasherezade/pe-sieve>`_ - Scans a running process to detect and dump injected or modified PE modules and shellcode.
- `PyWinSandbox <https://github.com/karkason/pywinsandbox>`_ - Python Windows Sandbox library. Create a new Windows Sandbox machine, control it with a simple RPyC interface.
- `Uitkyk <https://github.com/brompwnie/uitkyk>`_ - Runtime memory analysis framework to identify Android malware.
- `WScript Emulator <https://github.com/mrpapercut/wscript/>`_ - Emulator/tracer of the Windows Script Host functionality.

Lab
---

- `Al-khaser <https://github.com/LordNoteworthy/al-khaser>`_ - Public malware techniques used in the wild: Virtual Machine, Emulation, Debuggers, Sandbox detection.
- `DNSChef <https://github.com/iphelix/dnschef>`_ - DNS proxy for Penetration Testers and Malware Analysts.
- `DnsRedir <https://github.com/iSECPartners/dnsRedir>`_ - A small DNS server that will respond to certain queries with addresses provided on the command line.
- `FakeNet-NG <https://github.com/fireeye/flare-fakenet-ng>`_ - A next generation dynamic network analysis tool for malware analysts and penetration testers. It is open source and designed for the latest versions of Windows.
- `Google-play-crawler <https://github.com/Akdeniz/google-play-crawler>`_ - Google-play-crawler is simply Java tool for searching android applications on GooglePlay, and also downloading them.
- `Googleplay-api <https://github.com/egirault/googleplay-api>`_ - An unofficial Python API that let you search, browse and download Android apps from Google Play (formerly Android Market).
- `Hidden <https://github.com/JKornev/hidden>`_ - Windows driver with usermode interface which can hide objects of file-system and registry, protect processes and etc.
- `ImaginaryC2 <https://github.com/felixweyne/imaginaryC2>`_ - A python tool which aims to help in the behavioral (network) analysis of malware. Imaginary C2 hosts a HTTP server which captures HTTP requests towards selectively chosen domains/IPs. Additionally, the tool aims to make it easy to replay captured Command-and-Control responses/served payloads.
- `Malboxes <https://github.com/GoSecure/malboxes>`_ - Builds malware analysis Windows VMs so that you don't have to.
- `Node-appland <https://github.com/dweinstein/node-appland>`_ - NodeJS tool to download APKs from appland.
- `Node-aptoide <https://github.com/dweinstein/node-aptoide>`_ - NodeJS to download APKs from aptoide.
- `Node-google-play <https://github.com/dweinstein/node-google-play>`_ - Call Google Play APIs from Node.
- `Pafish <https://github.com/a0rtega/pafish>`_ - A demonstration tool that employs several techniques to detect sandboxes and analysis environments in the same way as malware families do.
- `Sysinternals Suite <https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite>`_ - The Sysinternals Troubleshooting Utilities.

Samples and Source Code
-----------------------

- `Android-malware <https://github.com/ashishb/android-malware>`_ - Collection of android malware samples.
- `AsyncRAT-C-Sharp <https://github.com/NYAN-x-CAT/AsyncRAT-C-Sharp>`_ - Open-Source Remote Administration Tool For Windows C# (RAT).
- `BYOB <https://github.com/malwaredllc/byob>`_ - An open-source project that provides a framework for security researchers and developers to build and operate a basic botnet to deepen their understanding of the sophisticated malware that infects millions of devices every year and spawns modern botnets, in order to improve their ability to develop counter-measures against these threats.
- `BlackHole <https://github.com/hussein-aitlahcen/BlackHole>`_ - C# RAT (Remote Administration Tool).
- `Carberp <https://github.com/hzeroo/Carberp>`_ - Carberp leaked source code.
- `Coldfire <https://github.com/redcode-labs/Coldfire>`_ - Golang malware development library.
- `Endurance-Wiper <https://github.com/IntelBroker/Endurance-Wiper>`_ - A small wiper malware written in C# using the .NET framework.
- `Fancybear <https://github.com/rickey-g/fancybear>`_ - Fancy Bear Source Code.
- `Gopher <https://github.com/gdbinit/gopher>`_ - A OS X crypto ransomware PoC.
- `Maldev <https://github.com/D3Ext/maldev>`_ - Aims to help malware developers, red teamers and anyone who is interested in cybersecurity. It uses native Golang code and some other useful packages like Hooka which I created to perform complex low-level red teaming stuff.
- `Mirai <https://github.com/jgamblin/Mirai-Source-Code>`_ - Leaked Mirai Source Code for Research/IoC Development Purposes.
- `Morris Worm <https://github.com/arialdomartini/morris-worm>`_ - The original Morris Worm source code.
- `RDP_Backdoor <https://github.com/mr-r3b00t/RDP_Backdoor>`_ - Configured RDP backdoors via UTILMAN and SETHC (sticykeys), disables NLA and enabled RDP and firewall fules.
- `SubSeven <https://github.com/DarkCoderSc/SubSeven>`_ - SubSeven Legacy Official Source Code Repository.
- `SvcHostDemo <https://github.com/apriorit/SvcHostDemo>`_ - Demo service that runs in svchost.exe.
- `TinyNuke <https://github.com/rossja/TinyNuke>`_ - Zeus-style banking trojan.
- `TripleCross <https://github.com/h3xduck/TripleCross>`_ - A Linux eBPF rootkit with a backdoor, C2, library injection, execution hijacking, persistence and stealth capabilities.
- `Zerokit <https://github.com/Darkabode/zerokit>`_ - Zerokit/GAPZ rootkit (non buildable and only for researching).
- `Zeus <https://github.com/Visgean/Zeus>`_ - Zeus version 2.0.8.9, leaked in 2011.

Static Analysis
---------------

- `Aa-tools <https://github.com/JPCERTCC/aa-tools>`_ - Artifact analysis tools by JPCERT/CC Analysis Center.
- `Androwarn <https://github.com/maaaaz/androwarn/>`_ - Detect and warn the user about potential malicious behaviours developed by an Android application.
- `CAPA <https://github.com/fireeye/capa>`_ - The FLARE team's open-source tool to identify capabilities in executable files.
- `CFGScanDroid <https://github.com/douggard/CFGScanDroid>`_ - Control Flow Graph Scanning for Android.
- `CobaltStrikeParser <https://github.com/Sentinel-One/CobaltStrikeParser>`_ - Python parser for CobaltStrike Beacon's configuration.
- `CyberChef <https://gchq.github.io/CyberChef/>`_ - The Cyber Swiss Army Knife: a web app for encoding, decoding, encryption, compression and data analysis.
- `Detect It Easy <https://github.com/horsicq/Detect-It-Easy>`_ - Program for determining types of files: compilers, packers and protectors.
- `DroidDetective <https://github.com/user1342/DroidDetective>`_ - A Python tool for analysing Android applications (APKs) for potential malware related behaviour and configurations. When provided with a path to an application (APK file) Droid Detective will make a prediction (using it's ML model) of if the application is malicious.
- `FSquaDRA <https://github.com/zyrikby/FSquaDRA>`_ - Fast detection of repackaged Android applications based on the comparison of resource files included into the package.
- `Floss <https://github.com/fireeye/flare-floss>`_ - FireEye Labs Obfuscated String Solver. Automatically extract obfuscated strings from malware.
- `Irma <https://github.com/quarkslab/irma>`_ - IRMA is an asynchronous & customizable analysis system for suspicious files.
- `Maldrolyzer <https://github.com/maldroid/maldrolyzer>`_ - Simple framework to extract "actionable" data from Android malware (C&Cs, phone numbers, etc).
- `Oletools <https://github.com/decalage2/oletools>`_ - Python tools to analyze MS OLE2 and Office documents, including VBA macros.
- `PE-bear <https://github.com/hasherezade/pe-bear>`_ - Multiplatform reversing tool for PE files.
- `PEfile <https://github.com/erocarrera/pefile>`_ - Read and work with Portable Executable (aka PE) files.
- `PEview <http://wjradburn.com/software/>`_ - A quick and easy way to view the structure and content of 32-bit Portable Executable (PE) and Component Object File Format (COFF) files.
- `Pdfminer <https://euske.github.io/pdfminer/>`_ - A tool for extracting information from PDF documents.
- `Peepdf <http://eternal-todo.com/tools/peepdf-pdf-analysis-tool>`_ - A Python tool to explore PDF files in order to find out if the file can be harmful or not. The aim of this tool is to provide all the necessary components that a security researcher could need in a PDF analysis without using 3 or 4 tools to make all the tasks.
- `PyPDF2 <https://pypdf.readthedocs.io/>`_ - A utility to read and write PDFs with Python.
- `Pybeacon <https://github.com/nccgroup/pybeacon>`_ - A collection of scripts for dealing with Cobalt Strike beacons in Python.
- `Quark-engine <https://github.com/quark-engine/quark-engine>`_ - A trust-worthy, practical tool that's ready to boost up your malware reverse engineering.
- `Stoq <https://stoq.punchcyber.com/>`_ - An open source framework for enterprise level automated analysis.
- `XLMMacroDeobfuscator <https://github.com/DissectMalware/XLMMacroDeobfuscator>`_ - Extracts and deobfuscates Excel 4.0 (XLM) macros.

Network
=======

Capture
-------

- `Arkime <https://arkime.com>`_ - Arkime (formerly Moloch) is an open source, large scale, full packet capturing, indexing and database system.
- `Cloud-pcap <https://github.com/thepacketgeek/cloud-pcap>`_ - Web PCAP storage and analytics.
- `Dnscap <https://www.dns-oarc.net/tools/dnscap>`_ - Network capture utility designed specifically for DNS traffic.
- `Fatt <https://github.com/0x4D31/fatt>`_ - A pyshark based script for extracting network metadata and fingerprints from pcap files and live network traffic.
- `Justniffer <http://justniffer.sourceforge.net/>`_ - Just A Network TCP Packet Sniffer. Justniffer is a network protocol analyzer that captures network traffic and produces logs in a customized way, can emulate Apache web server log files, track response times and extract all "intercepted" files from the HTTP traffic.
- `Netsniff-ng <http://netsniff-ng.org>`_ - A Swiss army knife for your daily Linux network plumbing.
- `OpenFPC <http://www.openfpc.org>`_ - OpenFPC is a set of scripts that combine to provide a lightweight full-packet network traffic recorder and buffering tool. Its design goal is to allow non-expert users to deploy a distributed network traffic recorder on COTS hardware while integrating into existing alert and log tools.
- `Openli <https://github.com/wanduow/openli>`_ - Open Source ETSI compliant Lawful Intercept software.
- `PF_RING <http://www.ntop.org/products/packet-capture/pf_ring/>`_ - PF_RING™ is a Linux kernel module and user-space framework that allows you to process packets at high-rates while providing you a consistent API for packet processing applications.
- `Pcapy <https://www.coresecurity.com/corelabs-research/open-source-tools/pcapy>`_ - A Python extension module that interfaces with the libpcap packet capture library. Pcapy enables python scripts to capture packets on the network. Pcapy is highly effective when used in conjunction with a packet-handling package such as Impacket, which is a collection of Python classes for constructing and dissecting network packets.
- `Pynids <https://jon.oberheide.org/pynids/>`_ - A python wrapper for libnids, a Network Intrusion Detection System library offering sniffing, IP defragmentation, TCP stream reassembly and TCP port scan detection. Let your own python routines examine network conversations.
- `Pypcap <https://github.com/dugsong/pypcap>`_ - This is a simplified object-oriented Python wrapper for libpcap.
- `Tcpdump <https://www.tcpdump.org>`_ - Command-line packet analyzer.
- `Termshark <https://github.com/gcla/termshark>`_ - A terminal UI for tshark, inspired by Wireshark.
- `WebPcap <https://github.com/sparrowprince/WebPcap>`_ - A web-based packet analyzer (client/server architecture). Useful for analyzing distributed applications or embedded devices.
- `Winshark <https://github.com/airbus-cert/Winshark>`_ - A wireshark plugin to instrument ETW.
- `Wireshark <https://www.wireshark.org>`_ - A free and open-source packet analyzer.
- `Zui <https://github.com/superdb/zui>`_ - Desktop application to explore and search pcaps and structured logs.

IDS and Monitoring
------------------

- `EveBox <https://github.com/jasonish/evebox>`_ - A web based Suricata "eve" event viewer for Elastic Search.
- `Nidan <https://github.com/michelep/Nidan>`_ - An active network monitor tool.
- `Ntopng <https://www.ntop.org>`_ - Web-based network traffic monitoring tool.
- `Pytbull <https://pytbull.sourceforge.io/>`_ - A python based flexible IDS/IPS testing framework.
- `RITA <https://github.com/activecm/rita>`_ - Real Intelligence Threat Analytics: detects beaconing and C2 in network traffic from Zeek logs.
- `Scirius <https://github.com/StamusNetworks/scirius/>`_ - A web application for Suricata ruleset management.
- `Sguil <http://bammv.github.io/sguil/index.html>`_ - Sguil (pronounced sgweel) is built by network security analysts for network security analysts. Sguil's main component is an intuitive GUI that provides access to realtime events, session data, and raw packet captures.
- `Snort <https://www.snort.org>`_ - Open source network intrusion prevention system.
- `Suricata <https://suricata.io>`_ - High performance network IDS, IPS and network security monitoring engine.
- `Zeek <https://zeek.org>`_ - A powerful network analysis framework that is much different from the typical IDS you may know (formerly Bro).

Packet Crafting
---------------

- `Construct <http://construct.readthedocs.org>`_ - Declarative data structures for python that allow symmetric parsing and building.
- `Dpkt <https://github.com/kbandla/dpkt>`_ - Fast, simple packet creation / parsing, with definitions for the basic TCP/IP protocols.
- `Hping3 <https://github.com/antirez/hping>`_ - Command-line oriented TCP/IP packet assembler and analyzer.
- `Libdnet <https://github.com/dugsong/libdnet>`_ - Provides a simplified, portable interface to several low-level networking routines, including network address manipulation, kernel arp cache and route table lookup and manipulation, network firewalling, network interface lookup and manipulation, IP tunnelling, and raw IP packet and Ethernet frame transmission.
- `Pig <https://github.com/rafael-santiago/pig>`_ - A Linux packet crafting tool.
- `Scapy <http://www.secdev.org/projects/scapy/>`_ - A python-based interactive packet manipulation program & library.
- `Socat <http://www.dest-unreach.org/socat/>`_ - Multipurpose relay for bidirectional data transfer between two independent channels.

OSINT
=====

- `Blackbird <https://github.com/antoniaci/blackbird>`_ - Searches accounts by username or email across hundreds of sites.
- `Creepy <http://www.geocreepy.com>`_ - A geolocation OSINT tool.
- `Datasploit <https://github.com/dvopsway/datasploit>`_ - A tool to perform various OSINT techniques, aggregate all the raw data, visualise it on a dashboard, and facilitate alerting and monitoring on the data.
- `GHunt <https://github.com/mxrch/GHunt>`_ - Offensive Google framework to investigate Google accounts.
- `Holehe <https://github.com/megadose/holehe>`_ - Checks whether an email address is registered on many sites.
- `Maigret <https://github.com/soxoj/maigret>`_ - Collects a dossier on a person by username from thousands of sites.
- `Maltego <https://www.maltego.com/>`_ - Proprietary software for open source intelligence and forensics, from Paterva.
- `Mass_archive <https://github.com/motherboardgithub/mass_archive>`_ - A basic tool for pushing a web page to multiple archiving services at once.
- `Masto <https://github.com/C3n7ral051nt4g3ncy/Masto>`_ - An OSINT tool written in python to gather intelligence on Mastodon users and instances.
- `Metagoofil <https://github.com/laramies/metagoofil>`_ - Metadata harvester.
- `Operative-framework <https://github.com/graniet/operative-framework>`_ - This is a framework based on fingerprint action, this tool is used for get information on a website or a enterprise target with multiple modules (Viadeo search,Linkedin search, Reverse email whois, Reverse ip whois, SQL file forensics ...).
- `Photon <https://github.com/s0md3v/Photon>`_ - Fast crawler designed for OSINT.
- `Sherlock <https://github.com/sherlock-project/sherlock>`_ - Hunts down social media accounts by username across hundreds of sites.
- `Shodan-seeker <https://github.com/laincode/shodan-seeker>`_ - Command-line tool using Shodan API. Generates and downloads CSV results, diffing of historic scanning results, alerts and monitoring of specific ports/IPs, etc.
- `SpiderFoot <https://github.com/smicallef/spiderfoot>`_ - Automates OSINT collection so that you can focus on analysis.
- `TTSL <https://github.com/dchrastil/TTSL>`_ - Tool to scrape LinkedIn.
- `TheHarvester <http://www.edge-security.com/theharvester.php>`_ - E-mail, subdomain and people names harvester.
- `TorScrapper <https://github.com/scorelab/TorScrapper>`_ - Copy of Fresh Onions is an open source TOR spider / hidden service onion crawler.

Penetration Testing
===================

Active Directory
----------------

- `AADInternals <https://github.com/Gerenios/AADInternals>`_ - AADInternals PowerShell module for administering Azure AD and Office 365.
- `ADFSDump <https://github.com/mandiant/ADFSDump>`_ - A C# tool to dump all sorts of goodies from AD FS.
- `BloodHound <https://github.com/SpecterOps/BloodHound>`_ - Uses graph theory to reveal hidden relationships and attack paths in Active Directory and Entra ID.
- `Certify <https://github.com/GhostPack/Certify>`_ - C# tool to enumerate and abuse misconfigurations in Active Directory Certificate Services.
- `Certipy <https://github.com/ly4k/Certipy>`_ - Tool to enumerate and abuse Active Directory Certificate Services.
- `Coercer <https://github.com/p0dalirius/Coercer>`_ - Coerces a Windows server to authenticate to an arbitrary machine through many RPC methods.
- `CrackMapExec <https://github.com/byt3bl33d3r/CrackMapExec>`_ - A post-exploitation tool that helps automate assessing the security of large Active Directory networks.
- `Enum4linux-ng <https://github.com/cddmp/enum4linux-ng>`_ - Next-generation enumeration of information from Windows and Samba systems.
- `GetVulnerableGPO <https://github.com/gpoguy/GetVulnerableGPO.git>`_ - PowerShell script to find 'vulnerable' security-related GPOs that should be hardended.
- `Impacket <https://github.com/fortra/impacket>`_ - Python classes and example tools for working with network protocols such as SMB, MSRPC, Kerberos and LDAP.
- `Inveigh <https://github.com/Kevin-Robertson/Inveigh>`_ - .NET IPv4/IPv6 machine-in-the-middle tool for penetration testers.
- `Kerbrute <https://github.com/ropnop/kerbrute>`_ - Brute-forces and enumerates valid Active Directory accounts through Kerberos pre-authentication.
- `Krbrelayx <https://github.com/dirkjanm/krbrelayx>`_ - Kerberos relaying and unconstrained delegation abuse toolkit.
- `Ldapdomaindump <https://github.com/dirkjanm/ldapdomaindump>`_ - Active Directory information dumper via LDAP.
- `Mitm6 <https://github.com/dirkjanm/mitm6>`_ - Pwns IPv4 networks by spoofing DHCPv6 and DNS replies over IPv6.
- `NetExec <https://github.com/Pennyw0rth/NetExec>`_ - Network service exploitation tool to assess large Active Directory networks, the maintained successor of CrackMapExec.
- `PetitPotam <https://github.com/topotam/PetitPotam>`_ - PoC to coerce Windows hosts to authenticate to other machines through MS-EFSRPC.
- `Responder <https://github.com/SpiderLabs/Responder>`_ - A LLMNR, NBT-NS and MDNS poisoner, with built-in HTTP/SMB/MSSQL/FTP/LDAP rogue authentication server supporting NTLMv1/NTLMv2/LMv2, Extended Security NTLMSSP and Basic HTTP authentication.
- `Rubeus <https://github.com/GhostPack/Rubeus>`_ - A C# toolset for raw Kerberos interaction and abuses.
- `Sam-the-admin <https://github.com/WazeHell/sam-the-admin>`_ - Exploiting CVE-2021-42278 and CVE-2021-42287 to impersonate DA from standard domain user.
- `SharpDomainSpray <https://github.com/HunnicCyber/SharpDomainSpray>`_ - Basic password spraying tool for internal tests and red teaming.
- `SharpHound <https://github.com/SpecterOps/SharpHound>`_ - C# Data Collector for BloodHound

Cloud and Containers
--------------------

- `AzureHound <https://github.com/SpecterOps/AzureHound>`_ - BloodHound data collector for Microsoft Entra ID and Azure.
- `CCAT <https://github.com/RhinoSecurityLabs/ccat>`_ - Cloud Container Attack Tool (CCAT) is a tool for testing security of container environments.
- `CloudFox <https://github.com/BishopFox/cloudfox>`_ - Finds exploitable attack paths in cloud infrastructure.
- `CloudScraper <https://github.com/jordanpotti/CloudScraper>`_ - Tool to enumerate targets in search of cloud resources. S3 Buckets, Azure Blobs, Digital Ocean Storage Space.
- `Cloudy-kraken <https://github.com/Netflix-Skunkworks/cloudy-kraken>`_ - AWS Red Team Orchestration Framework.
- `Dorothy <https://github.com/elastic/dorothy>`_ - A tool to help security teams test their monitoring and detection capabilities for their Okta environment. Dorothy has several modules to simulate actions that an attacker might take while operating in an Okta environment and actions that security teams should be able to audit. The modules are mapped to the relevant MITRE ATT&CK® tactics, such as persistence, defense evasion, and discovery.
- `Gcpwn <https://github.com/NetSPI/gcpwn>`_ - Enumeration/exploit/analysis/download/etc pentesting framework for GCP; modeled like Pacu for AWS.
- `Gorsair <https://github.com/Ullaakut/Gorsair>`_ - Gorsair hacks its way into remote docker containers that expose their APIs.
- `GraphRunner <https://github.com/dafthack/GraphRunner>`_ - Post-exploitation toolset for the Microsoft Graph API.
- `IAMFinder <https://github.com/prisma-cloud/IAMFinder>`_ - Enumerates and finds users and IAM roles in a target AWS account. With only the AWS account number of the targeted account, IAMFinder is able to identify users and roles in that environment. Upon successfully identifying an IAM role, IAMFinder can also check if this role can be assumed anonymously.
- `IAMhounddog <https://github.com/VirtueSecurity/IAMhounddog>`_ - A tool to help pentesters quickly identify privileged principals and second-order privilege escalation opportunities in unfamiliar AWS accounts.
- `Kube-hunter <https://github.com/aquasecurity/kube-hunter>`_ - Hunt for security weaknesses in Kubernetes clusters.
- `Pacu <https://github.com/RhinoSecurityLabs/pacu>`_ - AWS exploitation framework.
- `Peirates <https://github.com/inguardians/peirates>`_ - A Kubernetes penetration tool, enables an attacker to escalate privilege and pivot through a Kubernetes cluster. It automates known techniques to steal and collect service accounts, obtain further code execution, and gain control of the cluster.
- `PurplePanda <https://github.com/carlospolop/PurplePanda>`_ - This tool fetches resources from different cloud/saas applications focusing on permissions in order to identify privilege escalation paths and dangerous permissions in the cloud/saas configurations. Note that PurplePanda searches both privileges escalation paths within a platform and across platforms.
- `ROADtools <https://github.com/dirkjanm/ROADtools>`_ - Framework to interact with Microsoft Entra ID, with an offline exploration interface.
- `SWAT <https://github.com/elastic/SWAT>`_ - Simple Workspace Attack Tool (SWAT) is a tool for simulating malicious behavior against Google Workspace in reference to the MITRE ATT&CK framework.
- `ScoutSuite <https://github.com/nccgroup/ScoutSuite>`_ - Multi-cloud security auditing tool for AWS, Azure, GCP, Alibaba Cloud and Oracle Cloud (successor of Scout2).
- `Stratus Red Team <https://github.com/DataDog/stratus-red-team>`_ - Granular, actionable adversary emulation for the cloud.

Command and Control
-------------------

- `AdaptixC2 <https://github.com/Adaptix-Framework/AdaptixC2>`_ - Extensible post-exploitation and adversarial emulation framework for penetration testers.
- `Apfell <https://github.com/its-a-feature/Apfell>`_ - A collaborative, multi-platform, red teaming framework.
- `Covenant <https://github.com/cobbr/Covenant>`_ - Covenant is a .NET command and control framework that aims to highlight the attack surface of .NET, make the use of offensive .NET tradecraft easier, and serve as a collaborative command and control platform for red teamers.
- `DBC2 <https://github.com/Arno0x/DBC2>`_ - DropboxC2 is a modular post-exploitation tool, composed of an agent running on the victim's machine, a controler, running on any machine, powershell modules, and Dropbox servers as a means of communication.
- `Empire <http://www.powershellempire.com>`_ - Empire is a pure PowerShell post-exploitation agent.
- `EvilOSX <https://github.com/Marten4n6/EvilOSX>`_ - A pure python, post-exploitation, RAT (Remote Administration Tool) for macOS / OSX.
- `FruityC2 <https://github.com/xtr4nge/FruityC2>`_ - A post-exploitation (and open source) framework based on the deployment of agents on compromised machines. Agents are managed from a web interface under the control of an operator.
- `Havoc Framework <https://github.com/HavocFramework/Havoc>`_ - A modern and malleable post-exploitation command and control framework.
- `Merlin <https://github.com/Ne0nd0g/merlin>`_ - Cross-platform post-exploitation HTTP/2 command and control server and agent written in Go.
- `MicroBackdoor <https://github.com/Cr4sh/MicroBackdoor>`_ - C2 tool for Windows targets with easy customizable code base and small footprint. Micro Backdoor consists from server, client and dropper. It wasn't designed as replacement for your favorite post-exploitation tools but rather as really minimalistic thing with all of the basic features in less than 5000 lines of code.
- `Paragon <https://github.com/KCarretto/paragon>`_ - Red Team engagement platform with the goal of unifying offensive tools behind a simple UI.
- `Poet <https://github.com/mossberg/poet>`_ - Post-exploitation tool.
- `PoshC2 <https://github.com/nettitude/PoshC2>`_ - A proxy aware C2 framework used to aid red teamers with post-exploitation and lateral movement.
- `Pupy <https://github.com/n1nj4sec/pupy>`_ - An opensource, cross-platform (Windows, Linux, OSX, Android) remote administration and post-exploitation tool mainly written in python.
- `Shad0w <https://github.com/bats3c/shad0w>`_ - A post exploitation framework designed to operate covertly on heavily monitored environments.
- `Sliver <https://github.com/BishopFox/sliver>`_ - Open source cross-platform adversary emulation and red team framework.
- `Villain <https://github.com/t3l3machus/Villain>`_ - Command and control framework that manages multiple reverse shells and shares them between sibling servers.
- `Weasel <https://github.com/facebookincubator/WEASEL>`_ - DNS covert channel implant for Red Teams.

Credential Access
-----------------

- `3snake <https://github.com/blendin/3snake>`_ - Tool for extracting information from newly spawned processes.
- `AndrewSpecial <https://github.com/hoangprod/AndrewSpecial>`_ - Dumping lsass' memory stealthily and bypassing "Cilence" since 2019.
- `CredCrack <https://github.com/gojhonny/CredCrack>`_ - A fast and stealthy credential harvester.
- `Creddump <https://github.com/moyix/creddump>`_ - Dump windows credentials.
- `DonPAPI <https://github.com/login-securite/DonPAPI>`_ - Dumps DPAPI-protected secrets remotely across a Windows domain.
- `KeeFarce <https://github.com/denandz/KeeFarce>`_ - Extracts passwords from a KeePass 2.x database, directly from memory.
- `LaZagne <https://github.com/AlessandroZ/LaZagne>`_ - Retrieves passwords stored on a local computer by browsers, mail clients, databases and more.
- `Lsassy <https://github.com/Hackndo/lsassy>`_ - Extract credentials from lsass remotely.
- `Mimikatz <http://blog.gentilkiwi.com/mimikatz>`_ - A little tool to play with Windows security.
- `Mimikittenz <https://github.com/putterpanda/mimikittenz>`_ - A post-exploitation powershell tool for extracting juicy info from memory.
- `Nanodump <https://github.com/fortra/nanodump>`_ - Flexible tool that creates a minidump of the LSASS process.
- `Net-creds <https://github.com/DanMcInerney/net-creds>`_ - Sniffs sensitive data from interface or pcap.
- `PassTheChallenge <https://github.com/ly4k/PassTheChallenge>`_ - Recovering NTLM hashes from Credential Guard.
- `Pypykatz <https://github.com/skelsec/pypykatz>`_ - Mimikatz implementation in pure Python.
- `SafetyKatz <https://github.com/GhostPack/SafetyKatz>`_ - SafetyKatz is a combination of slightly modified version of @gentilkiwi's Mimikatz project and @subTee's .NET PE Load.
- `SharpDPAPI <https://github.com/GhostPack/SharpDPAPI>`_ - C# port of the Mimikatz DPAPI functionality.
- `WCE <http://www.ampliasecurity.com/research/windows-credentials-editor/>`_ - Windows Credentials Editor (WCE) is a security tool to list logon sessions and add, change, list and delete associated credentials.

DoS
---

- `DHCPig <https://github.com/kamorin/DHCPig>`_ - DHCP exhaustion script written in python using scapy network library.
- `LOIC <https://github.com/NewEraCracker/LOIC/>`_ - Low Orbit Ion Cannon - An open source network stress tool, written in C#. Based on Praetox's LOIC project.
- `Memcrashed <https://github.com/649/Memcrashed-DDoS-Exploit>`_ - DDoS attack tool for sending forged UDP packets to vulnerable Memcached servers obtained using Shodan API.
- `Sockstress <https://github.com/defuse/sockstress>`_ - Sockstress (TCP DoS) implementation.
- `T50 <https://t50.sourceforge.net/>`_ - The more fast network stress tool.
- `Torshammer <https://github.com/dotfighter/torshammer>`_ - Tor's hammer. Slow post DDOS tool written in python.
- `UFONet <http://ufonet.03c8.net>`_ - Abuses OSI Layer 7-HTTP to create/manage 'zombies' and to conduct different attacks using; GET/POST, multithreading, proxies, origin spoofing methods, cache evasion techniques, etc.

Evasion
-------

- `Bashfuscator <https://github.com/Bashfuscator/Bashfuscator>`_ - A fully configurable and extendable Bash obfuscation framework. This tool is intended to help both red team and blue team.
- `DefenderCheck <https://github.com/matterpreter/DefenderCheck>`_ - Identifies the bytes that Microsoft Defender flags on.
- `EfiGuard <https://github.com/Mattiwatti/EfiGuard>`_ - Disable PatchGuard and DSE at boot time.
- `Garble <https://github.com/burrowers/garble>`_ - Obfuscate Go builds.
- `Ghost In The Logs <https://github.com/bats3c/ghost-in-the-logs/>`_ - Evade sysmon and windows event logging.
- `HoneypotBuster <https://github.com/JavelinNetworks/HoneypotBuster>`_ - Microsoft PowerShell module designed for red teams that can be used to find honeypots and honeytokens in the network or at the host.
- `Invoke-Obfuscation <https://github.com/danielbohannon/Invoke-Obfuscation>`_ - PowerShell command and script obfuscator.
- `LOLBAS <https://github.com/LOLBAS-Project/LOLBAS>`_ - Living Off The Land Binaries And Scripts - (LOLBins and LOLScripts).
- `PEzor <https://github.com/phra/PEzor>`_ - Open-Source PE Packer.
- `ProcessHider <https://github.com/M00nRise/ProcessHider>`_ - Post-exploitation tool for hiding processes from monitoring applications.
- `Pyprotect <https://github.com/ga0/pyprotect>`_ - A lightweight python code protector, makes your python project harder to reverse engineer.
- `Shark <https://github.com/9176324/Shark>`_ - Turn off PatchGuard in real time for win7 (7600) ~ win10 (18950).
- `SharpBlock <https://github.com/CCob/SharpBlock>`_ - A method of bypassing EDR's active projection DLL's by preventing entry point execution.
- `SignatureGate <https://github.com/florylsk/SignatureGate>`_ - Weaponized version of HellsGate, bypassing AV/EDR/EPPs by abusing opt-in-fix CVE-2013-3900.
- `SysWhispers <https://github.com/jthuraisamy/SysWhispers#syswhispers>`_ - AV/EDR evasion via direct system calls.
- `Veil Framework <https://www.veil-framework.com>`_ - A tool designed to generate metasploit payloads that bypass common anti-virus solutions.

Exploit Development
-------------------

- `Bowcaster Exploit Development Framework <https://github.com/zcutlip/bowcaster>`_ - This framework, implemented in Python, is intended to aid those developing exploits by providing useful set of tools and modules, such as payloads, encoders, connect-back servers, etc. Currently the framework is focused on the MIPS CPU architecture, but the design is intended to be modular enough to support arbitrary architectures.
- `Metasploit Framework <http://www.metasploit.com/>`_ - Exploitation framework.
- `Mona.py <https://www.corelan.be/index.php/2011/07/14/mona-py-the-manual/>`_ - PyCommand for Immunity Debugger that replaces and improves on pvefindaddr.
- `OneGadget <https://github.com/david942j/one_gadget>`_ - A tool for you easy to find the one gadget RCE in libc.so.6.
- `PSKernel-Primitives <https://github.com/FuzzySecurity/PSKernel-Primitives>`_ - Exploit primitives for PowerShell.
- `Pwntools <https://github.com/Gallopsled/pwntools>`_ - CTF framework and exploit development library.
- `ROP Gadget <http://shell-storm.org/project/ROPgadget/>`_ - Framework for ROP exploitation.
- `Ropper <https://github.com/sashs/Ropper>`_ - Display information about files in different file formats and find gadgets to build rop chains for different architectures (x86/x86_64, ARM/ARM64, MIPS, PowerPC, SPARC64). For disassembly ropper uses the awesome Capstone Framework.
- `Routersploit <https://github.com/reverse-shell/routersploit>`_ - Automated penetration testing software for router.
- `ShellcodeCompiler <https://github.com/NytroRST/ShellcodeCompiler>`_ - A program that compiles C/C++ style code into a small, position-independent and NULL-free shellcode for Windows (x86 and x64) and Linux (x86 and x64). It is possible to call any Windows API function or Linux syscall in a user-friendly way.
- `Shellen <https://github.com/merrychap/shellen>`_ - Interactive shellcoding environment to easily craft shellcodes.
- `V0lt <https://github.com/P1kachu/v0lt>`_ - Security CTF Toolkit.
- `expdevBadChars <https://github.com/mgeeky/expdevBadChars>`_ - Bad Characters highlighter for exploit development purposes supporting multiple input formats while comparing.

Exploits
--------

- `Apache-uaf <https://github.com/hannob/apache-uaf>`_ - Apache use after free bug infos / ASAN stack traces.
- `AutoBlue-MS17-010 <https://github.com/3ndG4me/AutoBlue-MS17-010>`_ - An semi-automated fully working, no-bs, non-metasploit version of the public exploit code for MS17-010.
- `BlueGate <https://github.com/ollypwn/BlueGate>`_ - PoC (DoS + scanner) for CVE-2020-0609 & CVE-2020-0610 - RD Gateway RCE.
- `Broadpwn <https://github.com/mailinneberg/Broadpwn>`_ - Broadpwn bug (CVE-2017-9417).
- `CVE-2016-5195 <https://github.com/gbonacini/CVE-2016-5195>`_ - A CVE-2016-5195 exploit example.
- `CVE-2018-8120 <https://github.com/bigric3/cve-2018-8120>`_ - CVE-2018-8120.
- `CVE-2018-8897 <https://github.com/nmulasmajic/CVE-2018-8897>`_ - Implements the POP/MOV SS (CVE-2018-8897) vulnerability by bugchecking the machine (local DoS).
- `CVE-2019-0604 <https://github.com/k8gege/CVE-2019-0604>`_ - cve-2019-0604 SharePoint RCE exploit.
- `CVE-2019-18935 <https://github.com/noperator/CVE-2019-18935>`_ - RCE exploit for a .NET deserialization vulnerability in Telerik UI for ASP.NET AJAX.
- `CVE-2019-6453 <https://github.com/proofofcalc/cve-2019-6453-poc>`_ - Proof of calc for CVE-2019-6453 (Mirc exploit).
- `CVE-2020-10560 <https://github.com/kevthehermit/CVE-2020-10560>`_ - OSSN Arbitrary File Read
- `CVE-2020-11651 <https://github.com/kevthehermit/CVE-2020-11651>`_ - PoC for CVE-2020-11651.
- `CVE-2020-1301 <https://github.com/shubham0d/CVE-2020-1301>`_ - POC exploit for SMBLost vulnerability (CVE-2020-1301)
- `CVE-2020-1350 <https://github.com/tinkersec/cve-2020-1350>`_ - Bash Proof-of-Concept (PoC) script to exploit SIGRed (CVE-2020-1350). Achieves Domain Admin on Domain Controllers running Windows Server 2003 up to Windows Server 2019.
- `CVE-2020-1350-DoS <https://github.com/maxpl0it/CVE-2020-1350-DoS>`_ - A denial-of-service proof-of-concept for CVE-2020-1350.
- `CVE-2020-1472 (VoidSec) <https://github.com/VoidSec/CVE-2020-1472>`_ - Exploit code for CVE-2020-1472 aka Zerologon.
- `CVE-2020-1472 (dirkjanm) <https://github.com/dirkjanm/CVE-2020-1472>`_ - PoC for Zerologon (CVE-2020-1472): sets the domain controller account password to empty, with a script to restore it.
- `CVE-2021-26855_PoC <https://github.com/alt3kx/CVE-2021-26855_PoC>`_ - SSRF payloads (CVE-2021-26855) over Exchange Server 2019.
- `CVE-2021-31166 <https://github.com/0vercl0k/CVE-2021-31166>`_ - Proof of concept for CVE-2021-31166, a remote HTTP.sys use-after-free triggered remotely.
- `CVE-2021-34473 <https://github.com/phamphuqui1998/CVE-2021-34473>`_ - CVE-2021-34473 Microsoft Exchange Server Remote Code Execution Vulnerability.
- `CVE-2022-21894 <https://github.com/Wack0/CVE-2022-21894>`_ - Baton drop (CVE-2022-21894): Secure Boot Security Feature Bypass Vulnerability
- `CVE-2022-25636 <https://github.com/Bonfee/CVE-2022-25636>`_ - Exploit for CVE-2022-25636.
- `CVE-2022-2588 <https://github.com/Markakd/CVE-2022-2588>`_ - Exploit for CVE-2022-2588.
- `CVE-2023-4863 <https://github.com/mistymntncop/CVE-2023-4863>`_ - A POC for CVE-2023-4863.
- `CVE-2024-3400 <https://github.com/h4x0r-dz/CVE-2024-3400>`_ - CVE-2024-3400 Palo Alto OS Command Injection.
- `Chakra-2016-11 <https://github.com/theori-io/chakra-2016-11>`_ - Proof-of-Concept exploit for Edge bugs (CVE-2016-7200 & CVE-2016-7201).
- `Chimay-Red <https://github.com/BigNerd95/Chimay-Red>`_ - Working POC of Mikrotik exploit from Vault 7 CIA Leaks.
- `Copy-fail-CVE-2026-31431 <https://github.com/theori-io/copy-fail-CVE-2026-31431>`_ - Copy Fail (CVE-2026-31431): 9-year-old Linux kernel LPE
- `Desharialize <https://github.com/Voulnet/desharialize>`_ - Easy mode to Exploit CVE-2019-0604 (Sharepoint XML Deserialization Unauthenticated RCE).
- `Dirty-cow-golang <https://github.com/mengzhuo/dirty-cow-golang>`_ - Dirty Cow implement in Go
- `Dirtycow <https://github.com/FireFart/dirtycow>`_ - This exploit uses the pokemon exploit of the dirtycow vulnerability as a base and automatically generates a new passwd line. The user will be prompted for the new password when the binary is run. The original /etc/passwd file is then backed up to /tmp/passwd.bak and overwrites the root account with the generated line. After running the exploit you should be able to login with the newly created user.
- `Dirtycow-vdso <https://github.com/scumjr/dirtycow-vdso>`_ - PoC for Dirty COW (CVE-2016-5195). This PoC relies on ptrace (instead of /proc/self/mem) to patch vDSO.
- `Dirtycow.cr <https://github.com/xlucas/dirtycow.cr>`_ - CVE-2016-5195 exploit written in Crystal
- `Dirtycow.fasm <https://github.com/sivizius/dirtycow.fasm>`_ - Fast dirtycow implementation with privilege escalation for amd64 in flatassembler.
- `ES File Explorer Open Port Vulnerability <https://github.com/fs0c131y/ESFileExplorerOpenPortVuln>`_ - ES File Explorer Open Port Vulnerability - CVE-2019-6447.
- `EtherSploit-IP <https://github.com/thiagoralves/EtherSploit-IP>`_ - Exploiting Allen-Bradley E/IP PLCs.
- `Exchange_SSRF <https://github.com/Jumbo-WJB/Exchange_SSRF>`_ - Some Attacks of Exchange SSRF ProxyLogon&ProxyShell.
- `HexStrike AI <https://github.com/0x4m4/hexstrike-ai>`_ - MCP server that lets AI agents run more than 150 security tools.
- `HolicPOC <https://github.com/leeqwind/HolicPOC>`_ - CVE-2015-2546, CVE-2016-0165, CVE-2016-0167, CVE-2017-0101, CVE-2017-0263, CVE-2018-8120.
- `Kernel Exploits <https://github.com/bcoles/kernel-exploits>`_ - Various kernel exploits.
- `MS17-010 <https://github.com/worawit/MS17-010>`_ - Exploits for MS17-010.
- `Nccfsas <https://github.com/nccgroup/nccfsas>`_ - Holds information released publicly by NCC Group's Full Spectrum Attack Simulation (FSAS) team.
- `PRET <https://github.com/RUB-NDS/PRET>`_ - Printer Exploitation Toolkit. The tool that made dumpster diving obsolete.
- `PentAGI <https://github.com/vxcontrol/pentagi>`_ - Autonomous multi-agent system for penetration testing tasks.
- `PentestGPT <https://github.com/GreyDGL/PentestGPT>`_ - GPT-empowered penetration testing assistant.
- `ProxyLogon <https://github.com/RickGeex/ProxyLogon>`_ - ProxyLogon is the formally generic name for CVE-2021-26855, a vulnerability on Microsoft Exchange Server that allows an attacker bypassing the authentication and impersonating as the admin. We have also chained this bug with another post-auth arbitrary-file-write vulnerability, CVE-2021-27065, to get code execution.
- `Proxyshell-Exchange <https://github.com/mr-r3bot/Proxyshell-Exchange>`_ - Poc script for ProxyShell exploit chain in Exchange Server.
- `Proxyshell-auto <https://github.com/Udyz/proxyshell-auto>`_ - Automatic ProxyShell Exploit.
- `Proxyshell-poc <https://github.com/dmaasland/proxyshell-poc>`_ - Proxyshell POC
- `Qemu-vm-escape <https://github.com/Kira-cxy/qemu-vm-escape>`_ - This is an exploit for CVE-2019-6778, a heap buffer overflow in slirp:tcp_emu().
- `The Exploit Database <https://github.com/offensive-security/exploit-database>`_ - The official Exploit Database repository.
- `Tpwn <https://github.com/kpwn/tpwn>`_ - Xnu local privilege escalation via cve-2015-???? & cve-2015-???? for 10.10.5, 0day at the time
- `Windows-kernel-exploits <https://github.com/SecWiki/windows-kernel-exploits>`_ - List of windows kernel exploits.
- `XiphosResearch Exploits <https://github.com/XiphosResearch/exploits>`_ - Miscellaneous proof of concept exploit code written at Xiphos Research for testing purposes.
- `cve-2020-1054 <https://github.com/0xeb-bp/cve-2020-1054>`_ - LPE for CVE-2020-1054 targeting Windows 7 x64
- `java4shell <https://github.com/ikow/java4shell-poc>`_ - PoC, scanner and detection rules for Java4Shell (CVE-2026-114938), a heap overflow in the OpenJDK AVX-512 Base64 intrinsic leading to pre-auth RCE.

Fuzzing
-------

- `AFL++ <https://github.com/vanhauser-thc/AFLplusplus>`_ - AFL 2.56b with community patches, AFLfast power schedules, qemu 3.1 upgrade + laf-intel support, MOpt mutators, InsTrim instrumentation, unicorn_mode, Redqueen and a lot more.
- `AndroFuzz <https://github.com/jonmetz/AndroFuzz>`_ - A fuzzing utility for Android that focuses on reporting and delivery portions of the fuzzing process.
- `Atheris <https://github.com/google/atheris>`_ - Coverage-guided Python fuzzing engine.
- `Boofuzz <https://github.com/jtpereyda/boofuzz>`_ - A fork and successor of the Sulley Fuzzing Framework.
- `BugId <https://github.com/SkyLined/BugId>`_ - Detect, analyze and uniquely identify crashes in Windows applications.
- `Deepstate <https://github.com/trailofbits/deepstate>`_ - A unit test-like interface for fuzzing and symbolic execution.
- `Driller <https://github.com/shellphish/driller>`_ - Augmenting AFL with symbolic execution.
- `Eclipser <https://github.com/SoftSec-KAIST/Eclipser>`_ - Grey-box Concolic Testing on Binary Code.
- `Frankenstein <https://github.com/seemoo-lab/frankenstein>`_ - Broadcom and Cypress firmware emulation for fuzzing and further full-stack debugging.
- `Fusil <http://fusil.readthedocs.io/>`_ - A Python library used to write fuzzing programs. It helps to start process with a prepared environment (limit memory, environment variables, redirect stdout, etc.), start network client or server, and create mangled files.
- `Fuzzbox <https://github.com/iSECPartners/fuzzbox>`_ - A multi-codec media fuzzing tool.
- `Fuzzlyn <https://github.com/jakobbotsch/Fuzzlyn>`_ - Fuzzer for the .NET toolchains, utilizes Roslyn to generate random C# programs.
- `Fuzzotron <https://github.com/denandz/fuzzotron>`_ - A TCP/UDP based network daemon fuzzer.
- `Honggfuzz <https://honggfuzz.dev/>`_ - Security oriented fuzzer with powerful analysis options. Supports evolutionary, feedback-driven fuzzing based on code coverage (sw and hw).
- `InsTrim <https://github.com/csienslab/instrim>`_ - Lightweight Instrumentation for Coverage-guided Fuzzing.
- `Jazzer <https://github.com/CodeIntelligenceTesting/jazzer>`_ - Coverage-guided in-process fuzzer for the JVM platform.
- `KleeFL <https://github.com/julieeen/kleefl>`_ - Seeding Fuzzers With Symbolic Execution.
- `LAVA <https://github.com/panda-re/lava>`_ - Large-scale Automated Vulnerability Addition.
- `LibAFL <https://github.com/AFLplusplus/LibAFL>`_ - Library to build advanced, fast and modular fuzzers in Rust.
- `MFFA <https://github.com/fuzzing/MFFA>`_ - Media Fuzzing Framework for Android.
- `Melkor-android <https://github.com/anestisb/melkor-android>`_ - An Android port of the melkor ELF fuzzer.
- `Netzob <https://github.com/netzob/netzob>`_ - Netzob is an opensource tool for reverse engineering, traffic generation and fuzzing of communication protocols.
- `Neuzz <https://github.com/Dongdongshe/neuzz>`_ - A neural-network-assisted fuzzer.
- `OneFuzz <https://github.com/microsoft/onefuzz>`_ - Project OneFuzz enables continuous developer-driven fuzzing to proactively harden software prior to release. With a single command, which can be baked into CICD, developers can launch fuzz jobs from a few virtual machines to thousands of cores.
- `Python-AFL <http://jwilk.net/software/python-afl>`_ - American fuzzy lop fork server and instrumentation for pure-Python code.
- `RESTler <https://github.com/microsoft/restler-fuzzer>`_ - Stateful REST API fuzzing tool.
- `RPCForge <https://github.com/sogeti-esec-lab/RPCForge>`_ - Windows RPC Python fuzzer.
- `Radamsa-android <https://github.com/anestisb/radamsa-android>`_ - An Android port of radamsa fuzzer.
- `Razzer <https://github.com/compsec-snu/razzer>`_ - A Kernel fuzzer focusing on race bugs.
- `Retrowrite <https://github.com/HexHive/retrowrite>`_ - Retrofitting compiler passes though binary rewriting.
- `SecLists <https://github.com/danielmiessler/SecLists>`_ - A collection of multiple types of lists used during security assessments.
- `Sienna-locomotive <https://github.com/trailofbits/sienna-locomotive>`_ - A user-friendly fuzzing and crash triage tool for Windows.
- `Sulley <https://github.com/OpenRCE/sulley>`_ - Fuzzer development and fuzz testing framework consisting of multiple extensible components.
- `Syzkaller <https://github.com/google/syzkaller>`_ - Unsupervised coverage-guided kernel fuzzer.
- `T-Fuzz <https://github.com/HexHive/T-Fuzz>`_ - A fuzzing tool based on program transformation.
- `TAOF <https://sourceforge.net/projects/taof/>`_ - The Art of Fuzzing, including ProxyFuzz, a man-in-the-middle non-deterministic network fuzzer.
- `Tlspuffin <https://github.com/tlspuffin/tlspuffin>`_ - A symbolic-model-guided fuzzer for TLS.
- `UTopia <https://github.com/Samsung/UTopia>`_ - UT based automated fuzz driver generation.
- `Unicorefuzz <https://github.com/fgsect/unicorefuzz>`_ - Fuzzing the Kernel Using Unicornafl and AFL++.
- `Unicornafl <https://github.com/AFLplusplus/unicornafl>`_ - Unicorn CPU emulator framework (ARM, AArch64, M68K, Mips, Sparc, X86) adapted to afl++.
- `VUzzer <https://github.com/vusec/vuzzer>`_ - This Project depends heavily on a modeified version of DataTracker, which in turn depends on LibDFT pintool. It has some extra tags added in libdft.
- `Winafl <https://github.com/googleprojectzero/winafl>`_ - A fork of AFL for fuzzing Windows binaries.
- `Winafl_inmemory <https://github.com/s0i37/winafl_inmemory>`_ - WINAFL for blackbox in-memory fuzzing (PIN).
- `Windows IPC Fuzzing Tools <https://www.nccgroup.trust/us/about-us/resources/windows-ipc-fuzzing-tools/>`_ - A collection of tools used to attack applications that use Windows Interprocess Communication mechanisms.
- `Zulu <https://github.com/nccgroup/Zulu.git>`_ - A fuzzer designed for rapid prototyping that normally happens on a client engagement where something needs to be fuzzed within tight timescales.

MITM
----

- `Bettercap <https://bettercap.org/>`_ - A powerful, flexible and portable tool created to perform various types of MITM attacks against a network, manipulate HTTP, HTTPS and TCP traffic in realtime, sniff for credentials and much more.
- `Caplets <https://github.com/bettercap/caplets>`_ - Bettercap scripts (caplets) and proxy modules.
- `Dnsspoof <https://github.com/DanMcInerney/dnsspoof>`_ - DNS spoofer. Drops DNS responses from the router and replaces it with the spoofed DNS response.
- `Dsniff <https://www.monkey.org/~dugsong/dsniff/>`_ - A collection of tools for network auditing and pentesting.
- `Ettercap <http://www.ettercap-project.org>`_ - A comprehensive suite for man in the middle attacks. It features sniffing of live connections, content filtering on the fly and many other interesting tricks. It supports active and passive dissection of many protocols and includes many features for network and host analysis.
- `Evilgrade <https://github.com/infobyte/evilgrade>`_ - The update explotation framework.
- `MITMf <https://github.com/byt3bl33d3r/MITMf>`_ - Framework for Man-In-The-Middle attacks.
- `Mitmproxy <https://mitmproxy.org/>`_ - An interactive, SSL-capable man-in-the-middle proxy for HTTP with a console interface.
- `Mitmsocks4j <https://github.com/Akdeniz/mitmsocks4j>`_ - Man in the Middle SOCKS Proxy for JAVA.
- `Nogotofail <https://github.com/google/nogotofail>`_ - An on-path blackbox network traffic security testing tool.
- `PETEP <https://github.com/Warxim/petep>`_ - PEnetration TEsting Proxy is an open-source Java application for traffic analysis & modification using TCP/UDP proxies. PETEP is a useful tool for performing penetration tests of applications with various application protocols.
- `RDPY <https://github.com/citronneur/rdpy>`_ - RDPY is a pure Python implementation of the Microsoft RDP (Remote Desktop Protocol) protocol (client and server side).
- `Ssh-mitm <https://github.com/jtesta/ssh-mitm>`_ - An SSH/SFTP man-in-the-middle tool that logs interactive sessions and passwords.
- `Sslstrip <https://github.com/moxie0/sslstrip>`_ - A demonstration of the HTTPS stripping attacks.
- `Sslstrip2 <https://github.com/LeonardoNve/sslstrip2>`_ - SSLStrip version to defeat HSTS.
- `Yersinia <http://www.yersinia.net>`_ - A network tool designed to take advantage of some weakeness in different network protocols. It pretends to be a solid framework for analyzing and testing the deployed networks and systems.
- `Zarp <https://github.com/hatRiot/zarp>`_ - Network Attack Tool.

Mobile
------

- `AFE <https://github.com/appknox/AFE>`_ - Android Framework for Exploitation, is a framework for exploiting android based devices.
- `AndroBugs <https://github.com/AndroBugs/AndroBugs_Framework>`_ - An efficient Android vulnerability scanner that helps developers or hackers find potential security vulnerabilities in Android applications.
- `Android-vts <https://github.com/AndroidVTS/android-vts>`_ - Android Vulnerability Test Suite - In the spirit of open data collection, and with the help of the community, let's take a pulse on the state of Android security.
- `Apk-mitm <https://github.com/shroudedcode/apk-mitm>`_ - A CLI application that automatically prepares Android APK files for HTTPS inspection. Inspecting a mobile app's HTTPS traffic using a proxy is probably the easiest way to figure out how it works. However, with the Network Security Configuration introduced in Android 7 and app developers trying to prevent MITM attacks using certificate pinning, getting an app to work with an HTTPS proxy has become quite tedious.
- `Apk.sh <https://github.com/ax/apk.sh>`_ - A Bash script that makes reverse engineering Android apps easier, automating some repetitive tasks like pulling, decoding, rebuilding and patching an APK.
- `AutoDroid <https://github.com/user1342/AutoDroid>`_ - A tool for automating interactions with Android devices - including ADB, AndroGuard, and Frida interactivity.
- `Binder Trace <https://github.com/foundryzero/binder-trace>`_ - A tool for intercepting and parsing Android Binder messages. Think of it as "Wireshark for Binder".
- `CobraDroid <https://github.com/jakev/CobraDroidBeta>`_ - A custom build of the Android operating system geared specifically for application security analysts and for individuals dealing with mobile malware.
- `Drozer <https://github.com/ReversecLabs/drozer>`_ - The Leading Security Assessment Framework for Android.
- `Frida-ios-dump <https://github.com/AloneMonkey/frida-ios-dump>`_ - Pulls a decrypted IPA from a jailbroken device.
- `Grapefruit <https://github.com/ChiChou/grapefruit>`_ - Runtime application instrumentation for iOS based on Frida.
- `Idb <https://github.com/dmayer/idb>`_ - A tool to simplify some common tasks for iOS pentesting and research.
- `Introspy-iOS <http://isecpartners.github.io/Introspy-iOS/>`_ - Security profiling for blackbox iOS.
- `JAADAS <https://github.com/flankerhqd/JAADAS>`_ - Joint Advanced Defect assEsment for android applications.
- `Keychain-Dumper <https://github.com/ptoomey3/Keychain-Dumper/>`_ - A tool to check which keychain items are available to an attacker once an iOS device has been jailbroken.
- `Mobile Security Framework <https://mobsf.github.io/Mobile-Security-Framework-MobSF/>`_ - An intelligent, all-in-one open source mobile application (Android/iOS/Windows) automated pen-testing framework capable of performing static, dynamic analysis and web API testing.
- `NullKia <https://github.com/bad-antics/nullkia>`_ - Mobile Security Framework - Tools in Nim, Crystal, V, D, Red, Odin, Haxe, Zig, Kotlin, Lua, PHP, Python
- `Objection <https://github.com/sensepost/objection>`_ - A runtime mobile exploration toolkit, powered by Frida, built to help you assess the security posture of your mobile applications, without needing a jailbreak.
- `QARK <https://github.com/linkedin/qark/>`_ - QARK by LinkedIn is for app developers to scan app for security issues.
- `RootAVD <https://github.com/0xFireball/root_avd>`_ - Rooting the Android Studio AVDs.
- `SUPER Android Analyzer <https://github.com/SUPERAndroidAnalyzer/super>`_ - A command-line application that can be used in Windows, MacOS X and Linux, that analyzes .apk files in search for vulnerabilities. It does this by decompressing APKs and applying a series of rules to detect those vulnerabilities.
- `SafetyNet Fix <https://github.com/kdrag0n/safetynet-fix>`_ - Google SafetyNet attestation workarounds for Magisk.
- `Uber Apk Signer <https://github.com/patrickfav/uber-apk-signer>`_ - A tool that helps signing, zip aligning and verifying multiple Android application packages (APKs) with either debug or provided release certificates (or multiple). It supports v1, v2 and v3 Android signing scheme. Easy and convenient debug signing with embedded debug keystore. Automatically verifies signature and zipalign after every signing.
- `Uncertify <https://github.com/felHR85/Uncertify>`_ - A tool written in Python that allows to bypass, in an automated way, the most common mechanisms used in Android apps to implement certificate pinning. In addition to that Uncertify can also bypass other OkHttp configuration settings.

Password Cracking
-----------------

- `BozoCrack <https://github.com/juuso/BozoCrack>`_ - A silly & effective MD5 cracker in Ruby.
- `CeWL <https://github.com/digininja/CeWL>`_ - Custom word list generator that spiders a website.
- `Common-substr <https://github.com/SensePost/common-substr>`_ - Simple awk script to extract the most common substrings from an input text. Built for password cracking.
- `Facebook-BruteForce <https://github.com/IAmBlackHacker/Facebook-BruteForce>`_ - Bruteforce attack on Facebook account using python script.
- `ForemanBrute <https://github.com/invicnaper/foremanBrute>`_ - ForemanBrute allows you To bruteForce the login page of Foreman.
- `Haklistgen <https://github.com/hakluke/haklistgen>`_ - Turns any junk text into a usable wordlist for brute-forcing.
- `HashCat <https://hashcat.net/hashcat/>`_ - World's fastest and most advanced password recovery utility.
- `Hashcrack <https://github.com/nccgroup/hashcrack>`_ - Guesses hash types, picks some sensible dictionaries and rules for hashcat.
- `Hob0Rules <https://github.com/praetorian-inc/Hob0Rules>`_ - Password cracking rules for Hashcat based on statistics and industry patterns.
- `John the Ripper <http://www.openwall.com/john/>`_ - A fast password cracker.
- `Kwprocessor <https://github.com/hashcat/kwprocessor>`_ - Advanced keyboard-walk generator with configureable basechars, keymap and routes.
- `Medusa <https://github.com/jmk-foofus/medusa>`_ - Speedy, massively parallel and modular login brute-forcer.
- `Mentalist <https://github.com/sc0tfree/mentalist>`_ - A graphical tool for custom wordlist generation. It utilizes common human paradigms for constructing passwords and can output the full wordlist as well as rules compatible with Hashcat and John the Ripper.
- `NPK <https://github.com/Coalfire-Research/npk>`_ - A mostly-serverless distributed hash cracking platform.
- `Patator <https://github.com/lanjelot/patator>`_ - Patator is a multi-purpose brute-forcer, with a modular design and a flexible usage.
- `RSMangler <https://github.com/digininja/RSMangler>`_ - It will take a wordlist and perform various manipulations on it similar to those done by John the Ripper with a few extras.
- `THC-Hydra <https://github.com/vanhauser-thc/thc-hydra>`_ - A very fast network logon cracker which support many different services.
- `Thor <https://github.com/vrikodar/Thor>`_ - BruteForce SSH Login Credentials much Faster.

Payloads
--------

- `Donut <https://github.com/TheWover/donut>`_ - Generates x86, x64, or AMD64+x86 position-independent shellcode that loads .NET Assemblies, PE files, and other Windows payloads from memory and runs them with parameters.
- `GadgetToJScript <https://github.com/med0x2e/GadgetToJScript>`_ - A tool for generating .NET serialized gadgets that can trigger .NET assembly load/execution when deserialized using BinaryFormatter from JS/VBS/VBA based scripts.
- `Macrome <https://github.com/michaelweber/Macrome>`_ - Excel Macro Document Reader/Writer for Red Teamers & Analysts
- `Malicious-pdf <https://github.com/jonaslejon/malicious-pdf>`_ - Generate ten different malicious pdf files with phone-home functionality. Can be used with Burp Collaborator.
- `Marshalsec <https://github.com/mbechler/marshalsec>`_ - Java unmarshaller security: payload generation for many Java marshalling libraries.
- `PHPGGC <https://github.com/ambionics/phpggc>`_ - Library of PHP unserialize() payloads with a tool to generate them.
- `Shellsploit <https://github.com/b3mb4m/shellsploit-framework>`_ - Let's you generate customized shellcodes, backdoors, injectors for various operating system. And let's you obfuscation every byte via encoders.
- `TheFatRat <https://github.com/Exploit-install/TheFatRat>`_ - An easy tool to generate backdoor with msfvenom (a part from metasploit framework). This tool compiles a malware with popular payload and then the compiled malware can be execute on windows, android, mac . The malware that created with this tool also have an ability to bypass most AV software protection.
- `Unicorn <https://github.com/trustedsec/unicorn>`_ - Unicorn is a simple tool for using a PowerShell downgrade attack and inject shellcode straight into memory. Based on Matthew Graeber's powershell attacks and the powershell bypass technique presented by David Kennedy (TrustedSec) and Josh Kelly at Defcon 18.
- `VBad <https://github.com/Pepitoh/Vbad>`_ - VBA Obfuscation Tools combined with an MS office document generator.
- `Ysoserial <https://github.com/frohoff/ysoserial>`_ - Generates payloads that exploit unsafe Java object deserialization.
- `Ysoserial.net <https://github.com/pwntester/ysoserial.net>`_ - Deserialization payload generator for a variety of .NET formatters.

Post Exploitation
-----------------

- `Backdoorme <https://github.com/Kkevsterrr/backdoorme>`_ - Powerful auto-backdooring utility.
- `Boopkit <https://github.com/kris-nova/boopkit>`_ - Linux eBPF backdoor over TCP. Spawn reverse shells, RCE, on prior privileged access. Less Honkin, More Tonkin.
- `CALDERA <https://github.com/mitre/caldera>`_ - A cyber security framework designed to easily automate adversary emulation, assist manual red-teams, and automate incident response.
- `CatTails <https://github.com/oneNutW0nder/CatTails>`_ - Raw socket library/framework for red team events.
- `DLLInjector <https://github.com/OpenSecurityResearch/dllinjector>`_ - Inject dlls in processes.
- `Enumdb <https://github.com/m8r0wn/enumdb>`_ - MySQL and MSSQL brute force and post exploitation tool to search through databases and extract sensitive information.
- `Evil-WinRM <https://github.com/Hackplayers/evil-winrm>`_ - The ultimate WinRM shell for hacking and pentesting.
- `Fathomless <https://github.com/xor-function/fathomless>`_ - A collection of different programs for network red teaming.
- `Fireaway <https://github.com/tcstool/Fireaway>`_ - Next Generation Firewall Audit and Bypass Tool.
- `HoneyBadger <https://github.com/trustedsec/HoneyBadger>`_ - A collection of Metasploit modules with a plugin to help automate Post-Exploitation actions on target systems using the Metasploit Framework.
- `Infection Monkey <https://github.com/guardicore/monkey>`_ - An open source security tool for testing a data center's resiliency to perimeter breaches and internal server infection. The Monkey uses various methods to self propagate across a data center and reports success to a centralized Monkey Island server.
- `MSDAT <https://github.com/quentinhardy/msdat>`_ - Microsoft SQL Database Attacking Tool is an open source penetration testing tool that tests the security of Microsoft SQL Databases remotely.
- `Nishang <https://github.com/samratashok/nishang>`_ - Offensive PowerShell for red team, penetration testing and offensive security.
- `NoPowerShell <https://github.com/bitsadmin/nopowershell>`_ - PowerShell rebuilt in C# for Red Teaming purposes.
- `Orc <https://github.com/zMarch/Orc>`_ - A post-exploitation framework for Linux written in Bash.
- `P0wnedShell <https://github.com/Cn33liz/p0wnedShell>`_ - PowerShell Runspace Post Exploitation Toolkit.
- `PowerSploit <https://github.com/PowerShellMafia/PowerSploit/>`_ - A PowerShell Post-Exploitation Framework.
- `RedGhost <https://github.com/d4rk007/RedGhost>`_ - Linux post exploitation framework written in bash designed to assist red teams in persistence, reconnaissance, privilege escalation and leaving no trace.
- `RemCom <https://github.com/kavika13/RemCom>`_ - Remote Command Executor: A OSS replacement for PsExec and RunAs - or Telnet without having to install a server.
- `RemoteRecon <https://github.com/xorrior/RemoteRecon>`_ - Remote Recon and Collection.
- `Seatbelt <https://github.com/GhostPack/Seatbelt>`_ - C# project that performs host-survey safety checks relevant from offensive and defensive perspectives.
- `SlackPirate <https://github.com/emtunc/SlackPirate>`_ - Slack Enumeration and Extraction Tool - extract sensitive information from a Slack Workspace.
- `Snaffler <https://github.com/SnaffCon/Snaffler>`_ - Finds credentials and sensitive data in Windows file shares across a domain.
- `SprayWMI <https://github.com/trustedsec/spraywmi>`_ - An easy way to get mass shells on systems that support WMI. Much more effective than PSEXEC as it does not leave remnants on a system.
- `Static-binaries <https://github.com/andrew-d/static-binaries>`_ - Various \*nix tools built as statically-linked binaries.
- `Virtual SAP Death Star <https://github.com/randomstr1ng/virtual-sap-death-star>`_ - Research and PoCs to create a hidden Virtual SAP\* superuser by injecting into the SAP kernel process and to selectively suppress SAP Audit Log events.

Privilege Escalation
--------------------

- `EfsPotato <https://github.com/zcgonvh/EfsPotato>`_ - Exploit for EfsPotato(MS-EFSR EfsRpcOpenFileRaw with SeImpersonatePrivilege local privalege escalation vulnerability).
- `GTFONow <https://github.com/Frissi0n/GTFONow>`_ - Automatic privilege escalation for misconfigured capabilities, sudo and suid binaries.
- `GodPotato <https://github.com/BeichenDream/GodPotato>`_ - Escalates from a Windows service account to SYSTEM by abusing DCOM, on Windows 8 to Server 2022.
- `Linux Exploit Suggester (PenturaLabs) <https://github.com/PenturaLabs/Linux_Exploit_Suggester>`_ - Perl script that suggests Linux kernel exploits based on the operating system release number.
- `Linux Exploit Suggester (mzet-) <https://github.com/mzet-/linux-exploit-suggester>`_ - Linux privilege escalation auditing tool: assesses the kernel's exposure to publicly known exploits.
- `PEASS-ng <https://github.com/carlospolop/PEASS-ng>`_ - Privilege Escalation Awesome Scripts SUITE (with colors).
- `Pspy <https://github.com/DominicBreuker/pspy>`_ - Monitors Linux processes without root permissions, revealing commands run by other users and cron jobs.
- `RottenPotatoNG <https://github.com/breenmachine/RottenPotatoNG>`_ - New version of RottenPotato as a C++ DLL and standalone C++ binary - no need for meterpreter or other tools.
- `Windows Exploit Suggester <https://github.com/GDSSecurity/Windows-Exploit-Suggester>`_ - Detects potential missing patches on the target.

Reconnaissance
--------------

- `ATSCAN <https://github.com/AlisamTechnology/ATSCAN>`_ - Advanced dork Search & Mass Exploit Scanner.
- `Amass <https://github.com/OWASP/Amass>`_ - The OWASP Amass Project performs network mapping of attack surfaces and external asset discovery using open source information gathering and active reconnaissance techniques.
- `Angry IP Scanner <http://angryip.org>`_ - Fast and friendly network scanner.
- `Assetfinder <https://github.com/tomnomnom/assetfinder>`_ - Finds domains and subdomains related to a given domain from public sources.
- `BigBountyRecon <https://github.com/Viralmaniar/BigBountyRecon>`_ - Utilises 58 different techniques using various Google dorks and open source tools to expedite the process of initial reconnaissance on the target organisation.
- `Bluto <https://github.com/darryllane/Bluto>`_ - DNS Recon \| Brute Forcer \| DNS Zone Transfer \| DNS Wild Card Checks \| DNS Wild Card Brute Forcer \| Email Enumeration \| Staff Enumeration \| Compromised Account Checking
- `CloudFail <https://github.com/m0rtem/CloudFail>`_ - Utilize misconfigured DNS and old database records to find hidden IP's behind the CloudFlare network.
- `CloudFlair <https://github.com/christophetd/CloudFlair>`_ - Find origin servers of websites behind CloudFlare by using Internet-wide scan data from Censys.
- `Cloudflare_enum <https://github.com/mandatoryprogrammer/cloudflare_enum>`_ - Cloudflare DNS Enumeration Tool for Pentesters.
- `Cloudmare <https://github.com/MrH0wl/Cloudmare>`_ - A simple tool to find the origin servers of websites protected by Cloudflare, Sucuri, or Incapsula with a misconfiguration DNS.
- `Dnsenum <https://github.com/fwaeytens/dnsenum/>`_ - A perl script that enumerates DNS information.
- `Dnsmap <https://github.com/makefu/dnsmap/>`_ - Passive DNS network mapper.
- `Dnsrecon <https://github.com/darkoperator/dnsrecon/>`_ - DNS Enumeration Script.
- `Dnsspy <https://github.com/4thel00z/dnsspy>`_ - Performs various DNS enumeration attacks.
- `Dnsx <https://github.com/projectdiscovery/dnsx>`_ - Fast multi-purpose DNS toolkit to run many DNS queries and resolve or brute-force subdomains.
- `Dorkify <https://github.com/hhhrrrttt222111/Dorkify>`_ - Google dorking is a hacker technique that uses Google Search to find security holes in the configuration and computer code that websites use. Google Dorking involves using advanced operators in the Google search engine to locate specific strings of text within search results such as finding specific versions of vulnerable Web applications. Users can utilize commands to get other specific search results.
- `EgressCheck Framework <https://github.com/stufus/egresscheck-framework>`_ - Used to check for TCP and UDP egress filtering on both windows and unix client systems.
- `Egressbuster <https://github.com/trustedsec/egressbuster>`_ - A method to check egress filtering and identify if ports are allowed. If they are, you can automatically spawn a shell.
- `Evilscan <https://github.com/eviltik/evilscan>`_ - NodeJS Simple Network Scanner.
- `EyeWitness <https://github.com/FortyNorthSecurity/EyeWitness>`_ - EyeWitness is designed to take screenshots of websites, provide some server header info, and identify default credentials if possible.
- `Gau <https://github.com/lc/gau>`_ - Fetches known URLs of a domain from the Wayback Machine, Common Crawl, OTX and URLScan.
- `Gowitness <https://github.com/sensepost/gowitness>`_ - Website screenshot utility using headless Chrome, with a report viewer.
- `HostHunter <https://github.com/SpiderLabs/HostHunter>`_ - A tool to efficiently discover and extract hostnames providing a large set of target IP addresses. HostHunter utilises simple OSINT techniques to map IP addresses with virtual hostnames. It generates a CSV or TXT file containing the results of the reconnaissance.
- `Httpx <https://github.com/projectdiscovery/httpx>`_ - Fast multi-purpose HTTP toolkit to probe hosts for live web servers, titles, technologies and status codes.
- `IVRE <https://ivre.rocks>`_ - An open-source framework for network recon. It relies on open-source well-known tools to gather data (network intelligence), stores it in a database, and provides tools to analyze it.
- `Knock <https://github.com/guelfoweb/knock>`_ - A python tool designed to enumerate subdomains on a target domain through a wordlist.
- `Masscan <https://github.com/robertdavidgraham/masscan>`_ - TCP port scanner, spews SYN packets asynchronously, scanning entire Internet in under 5 minutes.
- `Massdns <https://github.com/blechschmidt/massdns>`_ - High-performance DNS stub resolver for bulk lookups and subdomain enumeration.
- `Naabu <https://github.com/projectdiscovery/naabu>`_ - Fast port scanner written in Go, designed for reliable enumeration of valid ports.
- `Nmap <https://nmap.org>`_ - Free Security Scanner For Network Exploration & Security Audits.
- `Puredns <https://github.com/d3mondev/puredns>`_ - Fast domain resolver and subdomain brute-forcer that filters out wildcards and DNS poisoning.
- `Recon-ng <https://github.com/lanmaster53/recon-ng>`_ - A full-featured Web Reconnaissance framework written in Python.
- `RustScan <https://github.com/RustScan/RustScan>`_ - The Modern Port Scanner. Find ports quickly (3 seconds at its fastest). Run scripts through our scripting engine (Python, Lua, Shell supported).
- `SMBMap <https://github.com/ShawnDEvans/smbmap>`_ - A handy SMB enumeration tool.
- `SPARTA <https://github.com/SECFORCE/sparta>`_ - Network Infrastructure Penetration Testing Tool.
- `SQLRecon <https://github.com/skahwah/SQLRecon>`_ - A C# MS SQL toolkit designed for offensive reconnaissance and post-exploitation.
- `Spyse.py <https://github.com/zeropwn/spyse.py>`_ - Python API wrapper and command-line client for the tools hosted on spyse.com.
- `SubFinder <https://github.com/subfinder/subfinder>`_ - A subdomain discovery tool that discovers valid subdomains for websites. Designed as a passive framework to be useful for bug bounties and safe for penetration testing.
- `SubQuest <https://github.com/skepticfx/subquest>`_ - Fast, Elegant subdomain scanner using nodejs.
- `Subbrute <https://github.com/TheRook/subbrute>`_ - A DNS meta-query spider that enumerates DNS records, and subdomains.
- `Sublist3r <https://github.com/aboul3la/Sublist3r>`_ - Fast subdomain enumeration tool using search engines and public sources.
- `URLextractor <https://github.com/eschultze/URLextractor>`_ - Information gathering & website reconnaissance.
- `VHostScan <https://github.com/codingo/VHostScan>`_ - A virtual host scanner that performs reverse lookups, can be used with pivot tools, detect catch-all scenarios, aliases and dynamic default pages.
- `Waybackurls <https://github.com/tomnomnom/waybackurls>`_ - Fetches all the URLs the Wayback Machine knows for a domain.
- `Wmap <https://github.com/MaYaSeVeN/Wmap>`_ - Information gathering for web hacking.
- `XRay <https://github.com/evilsocket/xray>`_ - A tool for recon, mapping and OSINT gathering from public networks.
- `ZGrab <https://github.com/zmap/zgrab2>`_ - Go Application Layer Scanner.
- `Zmap <https://zmap.io>`_ - An open-source network scanner that enables researchers to easily perform Internet-wide network studies.

Reporting
---------

- `APTRS <https://github.com/Anof-cyber/APTRS>`_ - Automated Penetration Testing Reporting System is an automated reporting tool in Python and Django. The tool allows Penetration testers to create a report directly without using the Traditional Docx file. It also provides an approach to keeping track of the projects and vulnerabilities.
- `DefectDojo <https://github.com/DefectDojo/django-DefectDojo>`_ - An open-source application vulnerability correlation and security orchestration tool.
- `Dradis <https://dradis.com/ce/>`_ - Colllaboration and reporting for IT Security teams.
- `Faraday <http://www.faradaysec.com>`_ - Collaborative Penetration Test and Vulnerability Management Platform.
- `PwnDoc <https://github.com/pwndoc/pwndoc>`_ - A pentest reporting application making it simple and easy to write your findings and generate a customizable Docx report. The main goal is to have more time to Pwn and less time to Doc by mutualizing data like vulnerabilities between users.
- `SysReptor <https://github.com/Syslifters/sysreptor>`_ - Customizable pentest reporting platform.
- `VECTR <https://github.com/SecurityRiskAdvisors/VECTR>`_ - A tool that facilitates tracking of your red and blue team testing activities to measure detection and prevention capabilities across different attack scenarios.
- `WriteHat <https://github.com/blacklanternsecurity/writehat>`_ - A reporting tool which removes Microsoft Word (and many hours of suffering) from the reporting process. Markdown --> HTML --> PDF. Created by penetration testers, for penetration testers - but can be used to generate any kind of report.

TLS
---

- `Cipherscan <https://github.com/mozilla/cipherscan>`_ - A very simple way to find out which SSL ciphersuites are supported by a target.
- `CryptoLyzer <https://gitlab.com/coroner/cryptolyzer>`_ - Fast, flexible and comprehensive server cryptographic protocol (TLS, SSL, SSH, DNSSEC) and related setting (HTTP headers, DNS records) analyzer and fingerprint (JA3, HASSH tag) generator with Python API and CLI.
- `Rupture <https://github.com/dionyziz/rupture/>`_ - A framework for BREACH and other compression-based crypto attacks.
- `SSLMap <https://github.com/iphelix/sslmap>`_ - TLS/SSL cipher suite scanner.
- `SSLyze <https://github.com/nabla-c0d3/sslyze>`_ - SSL configuration scanner.
- `Testssl.sh <https://github.com/testssl/testssl.sh>`_ - Testing TLS/SSL encryption anywhere on any port.
- `Tls-scan <https://github.com/prbinu/tls-scan>`_ - An Internet scale, blazing fast SSL/TLS scanner (non-blocking, event-driven .
- `Tls_prober <https://github.com/WestpointLtd/tls_prober.git>`_ - Fingerprint a server's SSL/TLS implementation.

Tunneling and Exfiltration
--------------------------

- `ABPTTS <https://github.com/nccgroup/ABPTTS>`_ - A Black Path Toward The Sun uses a Python client script and a web application server page/package to tunnel TCP traffic over an HTTP/HTTPS connection to a web application server. In other words, anywhere that one could deploy a web shell, one should now be able to establish a full TCP tunnel. This permits making RDP, interactive SSH, Meterpreter, and other connections through the web application server.
- `Chisel <https://github.com/jpillora/chisel>`_ - Fast TCP/UDP tunnel transported over HTTP and secured via SSH.
- `DET <https://github.com/sensepost/DET>`_ - (extensible) Data Exfiltration Toolkit (DET).
- `DNSlivery <https://github.com/no0be/DNSlivery>`_ - Easy files and payloads delivery over DNS.
- `Dnscat2 <https://github.com/iagox86/dnscat2>`_ - Creates an encrypted command and control channel over the DNS protocol.
- `Dnsteal <https://github.com/m57/dnsteal>`_ - DNS Exfiltration tool for stealthily sending files over DNS requests.
- `Exe2hex <https://github.com/g0tmi1k/exe2hex>`_ - Inline file transfer using in-built Windows tools (DEBUG.exe or PowerShell).
- `Frp <https://github.com/fatedier/frp>`_ - Fast reverse proxy to expose a local server behind a NAT or firewall to the Internet.
- `Iodine <http://code.kryo.se/iodine>`_ - Lets you tunnel IPv4 data through a DNS server.
- `Jir-thief <https://github.com/antman1p/Jir-Thief>`_ - A Red Team tool for exfiltrating sensitive data from Jira tickets.
- `Ligolo-ng <https://github.com/nicocha30/ligolo-ng>`_ - Advanced yet simple tunneling and pivoting tool that uses a TUN interface.
- `Mallory <https://github.com/justmao945/mallory>`_ - HTTP/HTTPS proxy over SSH.
- `MeterSSH <https://github.com/trustedsec/meterssh>`_ - A way to take shellcode, inject it into memory then tunnel whatever port you want to over SSH to mask any type of communications as a normal SSH connection. The way it works is by injecting shellcode into memory, then wrapping a port spawned (meterpeter in this case) by the shellcode over SSH back to the attackers machine. Then connecting with meterpreter's listener to localhost will communicate through the SSH proxy, to the victim through the SSH tunnel. All communications are relayed through the SSH tunnel and not through the network.
- `Neo-reGeorg <https://github.com/L-codes/Neo-reGeorg>`_ - Tunnels traffic through a web shell, a refactored reGeorg.
- `PacketWhisper <https://github.com/TryCatchHCF/PacketWhisper>`_ - Stealthily Transfer Data & Defeat Attribution Using DNS Queries & Text-Based Steganography, without the need for attacker-controlled Name Servers or domains; Evade DLP/MLS Devices; Defeat Data- & DNS Name Server Whitelisting Controls. Convert any file type (e.g. executables, Office, Zip, images) into a list of Fully Qualified Domain Names (FQDNs), use DNS queries to transfer data. Simple yet extremely effective.
- `Pivoter <https://github.com/trustedsec/pivoter>`_ - A proxy tool for pentesters to have easier lateral movement.
- `Pwnat <https://sa.my/pwnat/>`_ - Punches holes in firewalls and NATs allowing any numbers of clients behind NATs to directly connect to a server behind a different NAT.
- `Rpc2socks <https://github.com/lexfo/rpc2socks>`_ - Post-exploit tool that enables a SOCKS tunnel via a Windows host using an extensible custom RPC proto over SMB through a named pipe.
- `SocksOverRDP <https://github.com/nccgroup/SocksOverRDP>`_ - Socks5/4/4a Proxy support for Remote Desktop Protocol / Terminal Services.
- `Tgcd <http://tgcd.sourceforge.net>`_ - A simple Unix network utility to extend the accessibility of TCP/IP based network services beyond firewalls.

Vulnerability Scanning
----------------------

- `Flan <https://github.com/cloudflare/flan>`_ - A pretty sweet vulnerability scanner.
- `Garak <https://github.com/NVIDIA/garak>`_ - LLM vulnerability scanner that probes models for jailbreaks, prompt injection, leakage and more.
- `Jira-Scan <https://github.com/random-robbie/Jira-Scan>`_ - Jira scanner for CVE-2017-9506.
- `Log4jscanlinux <https://github.com/Qualys/log4jscanlinux>`_ - This shell script intends to collect necessary details and help detect CVE-2021-44228 and CVE-2021-45046 vulnerabilities reported in Log4j.
- `Log4jscanwin <https://github.com/Qualys/log4jscanwin>`_ - The Log4jScanner.exe utility helps to detect CVE-2021-44228 and CVE-2021-45046 vulnerabilities. The utility will scan the entire hard drive(s) including archives (and nested JARs) for the Java class that indicates the Java application contains a vulnerable log4j library. The utility will output its results to a console.
- `Nessus <http://www.tenable.com/products/nessus-vulnerability-scanner>`_ - Vulnerability, configuration, and compliance assessment.
- `Nexpose <https://www.rapid7.com/products/nexpose/>`_ - Vulnerability Management & Risk Management Software.
- `Nuclei <https://github.com/projectdiscovery/nuclei>`_ - Fast template-based vulnerability scanner with thousands of community templates for CVEs, misconfigurations and exposures.
- `OpenVAS <http://www.openvas.org>`_ - Open Source vulnerability scanner and manager.
- `Promptfoo <https://github.com/promptfoo/promptfoo>`_ - Tests and red teams LLM applications: prompts, agents and RAG pipelines.
- `PyRIT <https://github.com/microsoft/PyRIT>`_ - Python Risk Identification Tool to red team generative AI systems.
- `Spoodle <https://github.com/vjex/spoodle>`_ - A mass subdomain + poodle vulnerability scanner.
- `Tsunami <https://github.com/google/tsunami-security-scanner>`_ - General purpose network security scanner with an extensible plugin system for detecting high severity vulnerabilities with high confidence.
- `Vuls <https://github.com/future-architect/vuls>`_ - Vulnerability scanner for Linux/FreeBSD, agentless, written in Go.
- `Watchdog <https://github.com/flipkart-incubator/watchdog>`_ - A Comprehensive Security Scanning and a Vulnerability Management Tool.

Web
---

- `Arachni <https://ecsypno.com/pages/arachni-web-application-security-scanner-framework>`_ - Web Application Security Scanner Framework.
- `Argumentinjectionhammer <https://github.com/nccgroup/argumentinjectionhammer>`_ - A Burp Extension designed to identify argument injection vulnerabilities.
- `Arjun <https://github.com/s0md3v/Arjun>`_ - HTTP parameter discovery suite to find hidden query and body parameters.
- `BeEF <http://beefproject.com>`_ - The Browser Exploitation Framework Project.
- `BlackBox Protobuf Burp Extension <https://github.com/nccgroup/blackboxprotobuf>`_ - A Burp Suite extension for decoding and modifying arbitrary protobuf messages without the protobuf type definition.
- `BlindElephant <http://blindelephant.sourceforge.net>`_ - Web Application Fingerprinter.
- `Brosec <https://github.com/gabemarshall/Brosec>`_ - An interactive reference tool to help security professionals utilize useful payloads and commands.
- `BruteCookie <https://github.com/captain-woof/bruteCookie>`_ - A simple, fast http/s cookie bruteforcing tool, with support for a few common encoding methods.
- `Burp Suite <http://portswigger.net/burp/>`_ - An integrated platform for performing security testing of web applications.
- `Caido <https://caido.io>`_ - Lightweight web security auditing toolkit and intercepting proxy.
- `Cms-explorer <https://code.google.com/archive/p/cms-explorer/>`_ - CMS Explorer is designed to reveal the the specific modules, plugins, components and themes that various CMS driven web sites are running.
- `Commix <http://www.commixproject.com>`_ - Automated All-in-One OS Command Injection and Exploitation Tool.
- `Crlfuzz <https://github.com/dwisiswant0/crlfuzz>`_ - A fast tool to scan CRLF vulnerability written in Go.
- `Dalfox <https://github.com/hahwul/dalfox>`_ - Fast parameter analysis and XSS scanner with DOM and blind XSS verification.
- `Dirble <https://github.com/nccgroup/dirble>`_ - Fast directory scanning and scraping tool.
- `Dirsearch <https://github.com/maurosoria/dirsearch>`_ - Web path brute-forcer to discover hidden directories and files.
- `Drupwn <https://github.com/immunIT/drupwn>`_ - Drupal enumeration & exploitation tool.
- `Dvcs-ripper <https://github.com/kost/dvcs-ripper>`_ - Rip web accessible (distributed) version control systems.
- `Feroxbuster <https://github.com/epi052/feroxbuster>`_ - Fast recursive content discovery tool written in Rust.
- `Ffuf <https://github.com/ffuf/ffuf>`_ - Fuzz Faster U Fool - Fast web fuzzer written in Go.
- `Fimap <https://tha-imax.de/git/root/fimap>`_ - Find, prepare, audit, exploit and even google automatically for LFI/RFI bugs.
- `Ghauri <https://github.com/r0oth3x49/ghauri>`_ - Advanced cross-platform tool that automates detecting and exploiting SQL injection.
- `Gobuster <https://github.com/OJ/gobuster>`_ - Directory/file & DNS busting tool written in Go.
- `Graphw00f <https://github.com/dolevf/graphw00f>`_ - GraphQL server engine fingerprinting tool.
- `InQL <https://github.com/doyensec/inql>`_ - Burp Suite extension for GraphQL security testing: introspection, query generation and attacks.
- `Interactsh <https://github.com/projectdiscovery/interactsh>`_ - Out-of-band interaction server and client to detect blind vulnerabilities through DNS, HTTP and SMTP callbacks.
- `Jok3r <https://github.com/koutto/jok3r>`_ - Network and Web Pentest Framework.
- `Joomscan <https://github.com/OWASP/joomscan>`_ - Joomla CMS scanner.
- `Jwt_tool <https://github.com/ticarpi/jwt_tool>`_ - A toolkit for testing, tweaking and cracking JSON Web Tokens.
- `Kadabra <https://github.com/D35m0nd142/Kadabra>`_ - Automatic LFI Exploiter and Scanner, written in C++ and a couple extern module in Python.
- `Kadimus <https://github.com/P0cL4bs/Kadimus>`_ - LFI scan and exploit tool.
- `Katana <https://github.com/projectdiscovery/katana>`_ - Next-generation crawling and spidering framework with headless browsing and JavaScript parsing.
- `Liffy <https://github.com/hvqzao/liffy>`_ - LFI exploitation tool.
- `LinkFinder <https://github.com/GerbenJavado/LinkFinder>`_ - A python script that finds endpoints in JavaScript files.
- `Mitmproxy2swagger <https://github.com/alufers/mitmproxy2swagger>`_ - Automagically reverse-engineer REST APIs via capturing traffic. A tool for automatically converting mitmproxy captures to OpenAPI 3.0 specifications. This means that you can automatically reverse-engineer REST APIs by just running the apps and capturing the traffic.
- `Netsparker <https://www.invicti.com/>`_ - Web Application Security Scanner.
- `Nikto2 <https://github.com/sullo/nikto>`_ - Web application vulnerability scanner.
- `NoSQLMap <http://www.nosqlmap.net>`_ - Automated Mongo database and NoSQL web application exploitation tool.
- `OWASP Xenotix <https://github.com/ajinabraham/OWASP-Xenotix-XSS-Exploit-Framework>`_ - XSS Exploit Framework is an advanced Cross Site Scripting (XSS) vulnerability detection and exploitation framework.
- `OWASP ZAP <https://hub.docker.com/r/zaproxy/zap-stable>`_ - Current stable owasp zed attack proxy release in embedded docker container.
- `Paros <https://sourceforge.net/projects/paros/>`_ - A Java based HTTP/HTTPS proxy for assessing web application vulnerability.
- `PayloadsAllTheThings <https://github.com/swisskyrepo/PayloadsAllTheThings>`_ - A list of useful payloads and bypass for Web Application Security and Pentest/CTF.
- `Php-jpeg-injector <https://github.com/dlegs/php-jpeg-injector>`_ - Injects php payloads into jpeg images.
- `Proxyman <https://github.com/ProxymanApp/Proxyman>`_ - Modern. Native. Delightful Web Debugging Proxy for macOS, iOS, and Android.
- `Pyfiscan <https://github.com/fgeek/pyfiscan>`_ - Free web-application vulnerability and version scanner.
- `Ratproxy <https://code.google.com/archive/p/ratproxy/>`_ - A semi-automated, largely passive web application security audit tool, optimized for an accurate and sensitive detection, and automatic annotation, of potential problems.
- `RecurseBuster <https://github.com/C-Sto/recursebuster>`_ - Rapid content discovery tool for recursively querying webservers, handy in pentesting and web application assessments.
- `Relative-url-extractor <https://github.com/jobertabma/relative-url-extractor>`_ - A small tool that extracts relative URLs from a file.
- `SPartan <https://github.com/sensepost/SPartan>`_ - Frontpage and Sharepoint fingerprinting and attack tool.
- `SQLMap <http://sqlmap.org>`_ - Automatic SQL injection and database takeover tool.
- `SQLNinja <http://sqlninja.sourceforge.net/>`_ - SQL Server injection & takeover tool.
- `SSRFmap <https://github.com/swisskyrepo/SSRFmap>`_ - Automatic SSRF fuzzer and exploitation tool.
- `SSTImap <https://github.com/vladko312/SSTImap>`_ - Automatic detection and exploitation of server-side template injection, with an interactive interface.
- `Skipfish <https://code.google.com/archive/p/skipfish/>`_ - An active web application security reconnaissance tool. It prepares an interactive sitemap for the targeted site by carrying out a recursive crawl and dictionary-based probes.
- `Smuggler <https://github.com/defparam/smuggler>`_ - HTTP request smuggling and desync testing tool.
- `Sparty <https://github.com/0xdevalias/sparty>`_ - MS Sharepoint and Frontpage Auditing Tool.
- `Strix <https://github.com/usestrix/strix>`_ - Autonomous AI agents that find and validate vulnerabilities in applications.
- `TPLMap <https://github.com/epinna/tplmap>`_ - Automatic Server-Side Template Injection Detection and Exploitation Tool.
- `Tracy <https://github.com/nccgroup/tracy>`_ - A tool designed to assist with finding all sinks and sources of a web application and display these results in a digestible manner.
- `W3af <http://w3af.org>`_ - Web application attack and audit framework.
- `WPScan <https://wpscan.com/wordpress-cli-scanner/>`_ - WPScan is a black box WordPress vulnerability scanner.
- `WPSploit <https://github.com/espreto/wpsploit>`_ - Exploiting Wordpress With Metasploit.
- `WS-Attacker <https://github.com/RUB-NDS/WS-Attacker>`_ - A modular framework for web services penetration testing.
- `WStalker <https://github.com/nccgroup/wstalker>`_ - An easy proxy.
- `Wafw00f <https://github.com/EnableSecurity/wafw00f>`_ - Identifies and fingerprints web application firewalls in front of a website.
- `Wapiti <https://wapiti.sourceforge.io/>`_ - Web application vulnerability scanner.
- `Weevely3 <https://github.com/epinna/weevely3>`_ - Weaponized web shell.
- `Wfuzz <https://github.com/xmendez/wfuzz>`_ - Web application fuzzer.
- `WhatWeb <https://www.morningstarsecurity.com/research/whatweb>`_ - Website Fingerprinter.
- `Wordpress Exploit Framework <https://github.com/rastating/wordpress-exploit-framework>`_ - A Ruby framework for developing and using modules which aid in the penetration testing of WordPress powered websites and systems.
- `Wuzz <https://github.com/asciimoo/wuzz>`_ - Interactive cli tool for HTTP inspection
- `XSS-keylogger <https://github.com/hadynz/xss-keylogger>`_ - A keystroke logger to exploit XSS vulnerabilities in a site.
- `XSStrike <https://github.com/s0md3v/XSStrike>`_ - Advanced XSS detection suite with a context-aware payload generator and fuzzing engine.
- `XSpear <https://github.com/hahwul/XSpear>`_ - Powerfull XSS Scanning and Parameter analysis tool&gem.
- `Yasuo <https://github.com/0xsauby/yasuo>`_ - A ruby script that scans for vulnerable & exploitable 3rd-party web applications on a network.
- `Zed Attack Proxy (ZAP) <https://www.zaproxy.org/>`_ - The OWASP ZAP core project.
- `x8-Burp <https://github.com/Impact-I/x8-Burp>`_ - Hidden parameters discovery suite wrapper.

Wireless
--------

- `Aircrack-ng <http://www.aircrack-ng.org>`_ - An 802.11 WEP and WPA-PSK keys cracking program.
- `Airgeddon <https://github.com/v1s1t0r1sh3r3/airgeddon/>`_ - This is a multi-use bash script for Linux systems to audit wireless networks.
- `EAPHammer <https://github.com/s0lst1c3/eaphammer>`_ - Targeted evil twin attacks against WPA2-Enterprise networks.
- `ESP32 Marauder <https://github.com/justcallmekoko/ESP32Marauder>`_ - Suite of WiFi and Bluetooth offensive and defensive tools for the ESP32.
- `Hcxdumptool <https://github.com/ZerBea/hcxdumptool>`_ - Captures packets from WLAN devices to attack WPA/WPA2 handshakes and PMKIDs.
- `Hcxtools <https://github.com/ZerBea/hcxtools>`_ - Converts captured WLAN packets into hash formats for Hashcat and John the Ripper.
- `Kismet <https://kismetwireless.net/>`_ - Wireless network detector, sniffer, and IDS.
- `Krackattacks-scripts <https://github.com/vanhoefm/krackattacks-scripts>`_ - Scripts to test if clients or access points (APs) are affected by the KRACK attack against WPA2.
- `LANs.py <https://github.com/DanMcInerney/LANs.py>`_ - Inject code, jam wifi, and spy on wifi users.
- `LoRaWAN Auditing Framework <https://github.com/IOActive/laf>`_ - IoT deployments just keep growing and one part of that significant grow is composed of millions of LPWAN (low-power wide-area network) sensors deployed at hundreds of cities (Smart Cities) around the world, also at industries and homes. One of the most used LPWAN technologies is LoRa for which LoRaWAN is the network standard (MAC layer). LoRaWAN is a secure protocol with built in encryption but implementation issues and weaknesses affect the security of most current deployments.
- `Mass-deauth <https://github.com/Andy-Maclachlan/mass-deauth>`_ - A script for 802.11 mass-deauthentication.
- `Reaver <https://code.google.com/archive/p/reaver-wps>`_ - Brute force attack against Wifi Protected Setup.
- `Sniffle <https://github.com/nccgroup/Sniffle>`_ - A sniffer for Bluetooth 5 and 4.x (LE) using TI CC1352/CC26x2 hardware.
- `WiFiDuck <https://github.com/spacehuhn/WiFiDuck>`_ - Wireless keystroke injection attack platform.
- `Wifijammer <https://github.com/DanMcInerney/wifijammer>`_ - Continuously jam all wifi clients/routers.
- `Wifikill <https://github.com/roglew/wifikill>`_ - A python program to kick people off of wifi.
- `Wifiphisher <https://github.com/wifiphisher/wifiphisher>`_ - Automated phishing attacks against Wi-Fi networks.
- `Wifipumpkin3 <https://github.com/P0cL4bs/wifipumpkin3>`_ - Framework for rogue access point attacks.
- `Wifite <https://github.com/derv82/wifite>`_ - Automated wireless attack tool.

Privacy and Anonymity
=====================

- `AirGuard <https://github.com/seemoo-lab/AirGuard>`_ - Protect yourself from being tracked by AirTags and Find My accessories
- `Git-crypt <https://github.com/AGWA/git-crypt>`_ - Transparent file encryption in git.
- `GoSecure <https://github.com/nsacyber/goSecure>`_ - An easy to use and portable Virtual Private Network (VPN) system built with Linux and a Raspberry Pi.
- `I2P <https://i2p.net/>`_ - The Invisible Internet Project.
- `KeePassXC <https://keepassxc.org>`_ - Cross-platform community-driven port of the KeePass password manager.
- `Libsignal-service-java <https://github.com/whispersystems/libsignal-service-java/>`_ - A Java/Android library for communicating with the Signal messaging service.
- `Nipe <https://github.com/GouveaHeitor/nipe>`_ - A script to make Tor Network your default gateway.
- `Rayhunter <https://github.com/EFForg/rayhunter>`_ - Rust tool to detect cell site simulators on an orbic mobile hotspot
- `SecureDrop <https://freedom.press/securedrop>`_ - Open-source whistleblower submission system that media organizations can use to securely accept documents from and communicate with anonymous sources.
- `Sshuttle <https://github.com/sshuttle/sshuttle>`_ - Transparent proxy server that works as a poor man's VPN. Forwards over ssh. Doesn't require admin. Works with Linux and MacOS. Supports DNS tunneling.
- `Tomb <https://github.com/dyne/Tomb>`_ - A minimalistic commandline tool to manage encrypted volumes aka The Crypto Undertaker.
- `Tor <https://www.torproject.org>`_ - The free software for enabling onion routing online anonymity.
- `Toriptables2 <https://github.com/ruped24/toriptables2>`_ - A python script alternative to Nipe. Makes Tor Network your default gateway.
- `VeraCrypt <https://www.veracrypt.fr>`_ - Disk encryption software based on TrueCrypt.

Reverse Engineering
===================

Binary Analysis
---------------

- `Angr <https://github.com/angr/angr>`_ - A platform-agnostic binary analysis framework developed by the Computer Security Lab at UC Santa Barbara and their associated CTF team, Shellphish.
- `Avscript <https://github.com/taviso/avscript>`_ - Avast JavaScript Interactive Shell.
- `B2R2 <https://github.com/B2R2-org/B2R2>`_ - A collection of useful algorithms, functions, and tools for binary analysis.
- `Barf <https://github.com/programa-stic/barf-project>`_ - Binary Analysis and Reverse engineering Framework.
- `BinDiff <https://github.com/google/bindiff>`_ - Binary diffing tool that finds differences and similarities in disassembled code.
- `BinText <http://www.mcafee.com/kr/downloads/free-tools/bintext.aspx>`_ - A small, very fast and powerful text extractor.
- `Checksec.rs <https://github.com/etke/checksec.rs>`_ - Fast multi-platform (ELF/PE/MachO) binary checksec written in Rust.
- `Ctf_import <https://github.com/docileninja/ctf_import>`_ - Run basic functions from stripped binaries cross platform.
- `Dr. Taint <https://github.com/toshipiazza/drtaint>`_ - A very WIP DynamoRIO module built on the Dr. Memory Framework to implement taint analysis on ARM.
- `DynStruct <https://github.com/ampotos/dynStruct>`_ - Reverse engineering tool for automatic structure recovering and memory use analysis based on DynamoRIO and Capstone.
- `Grap <https://github.com/QuoSecGmbH/grap>`_ - Define and match graph patterns within binaries.
- `Hackers-grep <https://github.com/codypierce/hackers-grep>`_ - A utility to search for strings in PE executables including imports, exports, and debug symbols.
- `Haybale <https://github.com/PLSysSec/haybale>`_ - Symbolic execution of LLVM IR with an engine written in Rust.
- `ImHex <https://github.com/WerWolv/ImHex>`_ - Hex editor for reverse engineers with a pattern language for parsing binary formats.
- `LIEF <https://github.com/lief-project/LIEF>`_ - The purpose of this project is to provide a cross platform library which can parse, modify and abstract ELF, PE and MachO formats.
- `Levitate <https://github.com/levitateplatform/levitate>`_ - Reverse Engineering and Static Malware Analysis Platform.
- `Manticore <https://github.com/trailofbits/manticore>`_ - Prototyping tool for dynamic binary analysis, with support for symbolic execution, taint analysis, and binary instrumentation.
- `Miasm <https://github.com/cea-sec/miasm>`_ - Reverse engineering framework in Python: assembly, intermediate language, emulation and symbolic execution.
- `Pigaios <https://github.com/joxeankoret/pigaios>`_ - A tool for matching and diffing source codes directly against binaries.
- `Protobuf-inspector <https://github.com/jmendeth/protobuf-inspector>`_ - Tool to reverse-engineer Protocol Buffers with unknown definition.
- `PyBFD <https://github.com/Groundworkstech/pybfd/>`_ - Python interface to the GNU Binary File Descriptor (BFD) library.
- `Python-idb <https://github.com/williballenthin/python-idb>`_ - Pure Python parser and analyzer for IDA Pro database files (.idb).
- `Rarvmtools <https://github.com/taviso/rarvmtools>`_ - This is a basic toolchain for the RarVM, a virtual machine included with the popular WinRAR compression suite. Rar includes a VM to support custom data transformations to improve data redundancy, and thus improve compression ratios. However, it also represents a widely deployed machine architecture about which very little is known...that is just too tempting a target for exploration to ignore.
- `Triton <https://github.com/JonathanSalwan/Triton>`_ - Triton is a Dynamic Binary Analysis (DBA) framework. It provides internal components like a Dynamic Symbolic Execution (DSE) engine, a dynamic taint engine, AST representations of the x86, x86-64, ARM32 and AArch64 Instructions Set Architecture (ISA), SMT simplification passes, an SMT solver interface and, the last but not least, Python bindings.
- `Unlinker <https://github.com/jonwil/unlinker>`_ - Unlinker is a tool that can rip functions out of Visual C++ compiled binaries and produce Visual C++ COFF object files.
- `Xyntia <https://github.com/binsec/xyntia>`_ - A standalone tool which takes I/O example as input and synthesize a corresponding expression. Still, in practice, you do not want to give these I/O examples by hand. Thus we give scripts to automatically sample them from a given binary.

Bytecode and Mobile
-------------------

- `APKiD <https://github.com/rednaga/APKiD>`_ - Android Application Identifier for Packers, Protectors, Obfuscators and Oddities - PEiD for Android.
- `APKinspector <https://github.com/honeynet/apkinspector/>`_ - A powerful GUI tool for analysts to analyze the Android applications.
- `AndBug <https://github.com/swdunlop/AndBug>`_ - A debugger targeting the Android platform's Dalvik virtual machine intended for reverse engineers and developers.
- `Androguard <https://github.com/androguard/androguard/>`_ - Reverse engineering, Malware and goodware analysis of Android applications.
- `Apk2Gold <https://github.com/lxdvs/apk2gold>`_ - Yet another Android decompiler.
- `ApkAnalyser <https://github.com/sonyxperiadev/ApkAnalyser>`_ - A static, virtual analysis tool for examining and validating the development work of your Android app.
- `ApkTool <https://ibotpeaches.github.io/Apktool/>`_ - A tool for reverse engineering Android apk files.
- `Apkstudio <https://github.com/vaibhavpandeyvpz/apkstudio>`_ - Open-source, cross platform Qt based IDE for reverse-engineering Android application packages.
- `Argus-SAF <http://pag.arguslab.org/argus-saf>`_ - Argus static analysis framework.
- `Bytecode-viewer <https://bytecodeviewer.com>`_ - A Java 8 Jar & Android APK Reverse Engineering Suite (Decompiler, Editor, Debugger & More).
- `Bytecode_graph <https://github.com/fireeye/flare-bytecode_graph>`_ - Module designed to modify Python bytecode. Allows instructions to be added or removed from a Python bytecode string.
- `ConDroid <https://github.com/JulianSchuette/ConDroid>`_ - Symbolic/concolic execution of Android apps.
- `Dex2jar <https://github.com/pxb1988/dex2jar>`_ - Tools to work with android .dex and java .class files.
- `DnSpyEx <https://github.com/dnSpyEx/dnSpy>`_ - Maintained fork of the dnSpy .NET debugger and assembly editor.
- `DotPeek <https://www.jetbrains.com/decompiler/>`_ - A free-of-charge .NET decompiler from JetBrains.
- `Dotnet-netrace <https://github.com/lowleveldesign/dotnet-netrace>`_ - Collects network traces of .NET applications.
- `Dwarf <https://github.com/iGio90/Dwarf>`_ - A gui for mobile reverse engineers, crackers and security analyst. Or damn, what a reversed fluffy or yet, duck warrios are rich as fuck. Whatever you like! Built on top of pyqt5, frida and some terrible code.
- `Enjarify <https://github.com/google/enjarify>`_ - A tool for translating Dalvik bytecode to equivalent Java bytecode. This allows Java analysis tools to analyze Android applications.
- `Fino <https://github.com/sysdream/fino>`_ - An Android Dynamic Analysis Tool.
- `ILSpy <https://github.com/icsharpcode/ILSpy>`_ - .NET decompiler and assembly browser.
- `Ipsw <https://github.com/blacktop/ipsw>`_ - iOS and macOS research Swiss Army knife: firmware download, parsing and analysis.
- `JAD <http://varaneckas.com/jad/>`_ - JAD Java Decompiler.
- `JD-GUI <http://java-decompiler.github.io/>`_ - Aims to develop tools in order to decompile and analyze Java 5 “byte code” and the later versions.
- `Jadx <https://github.com/skylot/jadx>`_ - Decompile Android files.
- `Krakatau <https://github.com/Storyyeller/Krakatau>`_ - Java decompiler, assembler, and disassembler.
- `MARA Framework <https://github.com/xtiankisutsa/MARA_Framework>`_ - A Mobile Application Reverse engineering and Analysis Framework.
- `MegaDumper <https://github.com/CodeCracker-Tools/MegaDumper>`_ - Dump native and .NET assemblies.
- `PScout <http://pscout.csl.toronto.edu>`_ - Analyzing the Android Permission Specification.
- `Procyon <https://bitbucket.org/mstrobel/procyon>`_ - A modern open-source Java decompiler.
- `RABCDAsm <https://github.com/CyberShadow/RABCDAsm>`_ - Robust ABC (ActionScript Bytecode) [Dis-]Assembler.
- `Redexer <https://github.com/plum-umd/redexer>`_ - A reengineering tool that manipulates Android app binaries.
- `Shed <https://github.com/enkomio/shed>`_ - .NET runtime inspector.
- `Smali <https://github.com/JesusFreke/smali>`_ - Smali/baksmali is an assembler/disassembler for the dex format used by dalvik, Android's Java VM implementation.
- `SmaliSCA <https://github.com/dorneanu/smalisca>`_ - Smali Static Code Analysis.
- `Swiffas <https://github.com/ahixon/swiffas>`_ - SWF parser and AVM2 (Actionscript 3) bytecode parser.
- `Uncompyle <https://github.com/gstarnberger/uncompyle>`_ - Decompile Python 2.7 binaries (.pyc).
- `Xxxswf <https://bitbucket.org/Alexander_Hanel/xxxswf>`_ - A Python script for analyzing Flash files.

Debuggers
---------

- `Coda <https://github.com/npamnani/coda>`_ - Coredump analyzer.
- `EDB <https://github.com/dylandreimerink/edb>`_ - A debugger(like gdb and dlv) for eBPF programs. Normally eBPF programs are loaded into the Linux kernel and then executed, this makes it difficult to understand what is happening or why things go wrong. For normal applications we can use gdb or dlv to inspect programs, but these don't work for the eBPF due to the way eBPF is loaded into the kernel.
- `Edb <https://github.com/eteran/edb-debugger>`_ - A cross platform x86/x86-64 debugger.
- `GEF <https://gef.readthedocs.io/en/latest/>`_ - Multi-Architecture GDB Enhanced Features for Exploiters & Reverse-Engineers.
- `Gdb-dashboard <https://github.com/cyrus-and/gdb-dashboard>`_ - Modular visual interface for GDB in Python.
- `Gdbstub <https://github.com/mborgerson/gdbstub>`_ - A simple, dependency-free GDB stub that can be easily dropped in to your project.
- `Immunity Debugger <http://debugger.immunityinc.com/>`_ - A powerful new way to write exploits and analyze malware.
- `OllyDbg <http://www.ollydbg.de>`_ - An x86 debugger that emphasizes binary code analysis.
- `PEDA <https://github.com/longld/peda>`_ - Python Exploit Development Assistance for GDB.
- `Paimei <https://github.com/OpenRCE/paimei>`_ - Reverse engineering framework, includes PyDBG, PIDA, pGRAPH.
- `Pwndbg <https://github.com/pwndbg/pwndbg>`_ - Exploit Development and Reverse Engineering with GDB Made Easy.
- `Python-ptrace <https://github.com/haypo/python-ptrace>`_ - Python binding of ptrace library.
- `Ufgraph <https://github.com/bfosterjr/ufgraph>`_ - A simple script which parses the output of the uf (un-assemble function) command in windbg and uses graphviz to generate a control flow graph as a PNG/SVG/PDF/GIF (see -of option) and displays it.
- `Voltron <https://github.com/snare/voltron>`_ - An extensible debugger UI toolkit written in Python. It aims to improve the user experience of various debuggers (LLDB, GDB, VDB and WinDbg) by enabling the attachment of utility views that can retrieve and display data from the debugger host.
- `WinDbg <https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk>`_ - Windows Driver Kit and WinDbg.
- `X64_dbg <http://x64dbg.com>`_ - An open-source x64/x32 debugger for windows.

Deobfuscation
-------------

- `Bone Density <https://github.com/nesrak1/bonedensity>`_ - Python deobfuscation tool.
- `ClassNameDeobfuscator <https://github.com/HamiltonianCycle/ClassNameDeobfuscator>`_ - Simple script to parse through the .smali files produced by apktool and extract the .source annotation lines.
- `IlluminateJs <https://github.com/geeksonsecurity/illuminatejs>`_ - A static javascript deobfuscator aimed to help analyst understand obfuscated and potentially malicious JavaScript Code. Consider it like JSDetox (the static part), but on steroids.
- `Simplify <https://github.com/CalebFenton/simplify>`_ - Generic Android Deobfuscator.
- `Synchrony <https://github.com/relative/synchrony>`_ - Javascript-obfuscator cleaner & deobfuscator.
- `UPX <https://upx.github.io>`_ - The Ultimate Packer for eXecutables.

Disassemblers and Decompilers
-----------------------------

- `Boomerang <https://github.com/BoomerangDecompiler/boomerang>`_ - Decompile x86/SPARC/PowerPC/ST-20 binaries to C.
- `Capstone <http://www.capstone-engine.org>`_ - Lightweight multi-platform, multi-architecture disassembly framework with Python bindings.
- `Cutter <https://cutter.re>`_ - Free and open source reverse engineering platform powered by Rizin.
- `Distorm <https://github.com/gdabah/distorm>`_ - Powerful Disassembler Library For x86/AMD64.
- `Ghidra <https://github.com/NationalSecurityAgency/ghidra>`_ - A software reverse engineering (SRE) framework.
- `Hopper <https://www.hopperapp.com>`_ - A OS X and Linux Disassembler/Decompiler for 32/64 bit Windows/Mac/Linux/iOS executables.
- `IDA Free <https://www.hex-rays.com/products/ida/support/download_freeware.shtml>`_ - The freeware version of IDA.
- `IDA Pro <https://www.hex-rays.com/products/ida/index.shtml>`_ - A Windows, Linux or Mac OS X hosted multi-processor disassembler and debugger.
- `Keystone Engine <https://github.com/keystone-engine/keystone>`_ - A lightweight multi-platform, multi-architecture assembler framework.
- `Medusa <https://github.com/wisk/medusa>`_ - A disassembler designed to be both modular and interactive.
- `Plasma <https://github.com/joelpx/plasma>`_ - Interactive disassembler for x86/ARM/MIPS. Generates indented pseudo-code with colored syntax code.
- `Pyew <https://github.com/joxeankoret/pyew>`_ - Command line hexadecimal editor and disassembler, mainly to analyze malware.
- `Radare2 <http://www.radare.org>`_ - Opensource, crossplatform reverse engineering framework.
- `Radare2-bindings <https://github.com/radare/radare2-bindings>`_ - Bindings of the r2 api for Valabind and friends.
- `RetDec <https://github.com/avast/retdec>`_ - Retargetable machine-code decompiler based on LLVM.
- `Rizin <https://github.com/rizinorg/rizin>`_ - A fork of the radare2 reverse engineering framework with a focus on usability, working features and code cleanliness.
- `ScratchABit <https://github.com/pfalcon/ScratchABit>`_ - Easily retargetable and hackable interactive disassembler with IDAPython-compatible plugin API.

Emulation and Instrumentation
-----------------------------

- `Binee <https://github.com/carbonblack/binee>`_ - A complete binary emulation environment that focuses on introspection of all IO operations.
- `DBI <https://github.com/s0i37/DBI>`_ - Dynamic Binary Instrumentation plugins.
- `DECAF <https://github.com/sycurelab/DECAF>`_ - Short for Dynamic Executable Code Analysis Framework, is a binary analysis platform based on QEMU.
- `Fibratus <https://github.com/rabbitstack/fibratus>`_ - Tool for exploration and tracing of the Windows kernel.
- `Flare-emu <https://github.com/fireeye/flare-emu>`_ - It marries a supported binary analysis framework, such as IDA Pro or Radare2, with Unicorn’s emulation framework to provide the user with an easy to use and flexible interface for scripting emulation tasks. It is designed to handle all the housekeeping of setting up a flexible and robust emulator for its supported architectures so that you can focus on solving your code analysis problems.re
- `Frida <https://www.frida.re>`_ - Inject JavaScript to explore native apps on Windows, macOS, Linux, iOS, Android, and QNX.
- `Frida-scripts <https://github.com/interference-security/frida-scripts>`_ - These scripts will help in security research and automation.
- `Granary <https://github.com/Granary/granary>`_ - A kernel space dynamic binary translation framework. The main goal of Granary is to enable flexible and efficient instrumentation of Linux kernel modules, while imposing no overhead to non-module kernel code.
- `HVMI <https://github.com/hvmi/hvmi>`_ - Hypervisor Memory Introspection Core Library.
- `IRPMon <https://github.com/MartinDrab/IRPMon>`_ - The goal of the tool is to monitor requests received by selected device objects or kernel drivers. The tool is quite similar to IrpTracker but has several enhancements. It supports 64-bit versions of Windows (no inline hooks are used, only modifications to driver object structures are performed) and monitors IRP, FastIo, AddDevice, DriverUnload and StartIo requests.
- `Linux_injector <https://github.com/namazso/linux_injector>`_ - A simple ptrace-less shared library injector for x64 Linux
- `Minhook <https://github.com/TsudaKageyu/minhook>`_ - The Minimalistic x86/x64 API Hooking Library for Windows.
- `Panda <https://github.com/panda-re/panda>`_ - Platform for Architecture-Neutral Dynamic Analysis.
- `ProbeDroid <https://github.com/ZSShen/ProbeDroid>`_ - A dynamic binary instrumentation kit targeting on Android(Lollipop) 5.0 and above.
- `PyEMU <https://code.google.com/archive/p/pyemu/>`_ - Fully scriptable IA-32 emulator, useful for malware analysis.
- `Pyrebox <https://github.com/Cisco-Talos/pyrebox>`_ - Python scriptable Reverse Engineering Sandbox, a Virtual Machine instrumentation and inspection framework based on QEMU.
- `QBDI <https://github.com/QBDI/QBDI>`_ - A Dynamic Binary Instrumentation framework based on LLVM.
- `Qiling <https://github.com/qilingframework/qiling>`_ - Advanced Binary Emulation framework.
- `Qira <http://qira.me>`_ - QEMU Interactive Runtime Analyser.
- `Sojobo <https://github.com/enkomio/Sojobo>`_ - An emulator for the B2R2 framework. It was created to easier the analysis of potentially malicious files. It is totally developed in .NET so you don't need to install or compile any other external libraries.
- `Speakeasy <https://github.com/fireeye/speakeasy>`_ - A portable, modular, binary emulator designed to emulate Windows kernel and user mode malware.
- `Swift-frida <https://github.com/maltek/swift-frida>`_ - Frida library for interacting with Swift programs.
- `Unicorn Engine <http://www.unicorn-engine.org>`_ - A lightweight, multi-platform, multi-architecture CPU emulator framework based on QEMU.
- `WinIPT <https://github.com/ionescu007/winipt>`_ - The Windows Library for Intel Process Trace (WinIPT) is a project that leverages the new Intel Processor Trace functionality exposed by Windows 10 Redstone 5 (1809), through a set of libraries and a command-line tool.

Firmware
--------

- `BinWalk <https://github.com/devttys0/binwalk>`_ - Analyze, reverse engineer, and extract firmware images.
- `Binaryanalysis-ng <https://github.com/armijnhemel/binaryanalysis-ng>`_ - Binary Analysis Next Generation is a framework for unpacking files (like firmware) recursively and running checks on the unpacked files. Its intended use is to be able to find out the provenance of the unpacked files and classify/label files, making them available for further analysis.
- `CHIPSEC <https://github.com/chipsec/chipsec>`_ - Platform Security Assessment Framework.
- `EFI DXE Emulator <https://github.com/gdbinit/efi_dxe_emulator>`_ - An EFI DXE phase binaries emulator based on Unicorn.
- `EMBA <https://github.com/e-m-b-a/emba>`_ - Firmware security analyzer for embedded devices.
- `FACT <https://github.com/fkie-cad/FACT_core>`_ - Firmware Analysis and Comparison Tool.
- `FirmAE <https://github.com/pr0v3rbs/FirmAE>`_ - Automated firmware emulation for dynamic analysis of IoT devices.
- `ICSREF <https://github.com/momalab/ICSREF>`_ - A tool for reverse engineering industrial control systems binaries.
- `Ilo4_toolbox <https://github.com/airbus-seclab/ilo4_toolbox>`_ - Toolbox for HPE iLO4 & iLO5 analysis.
- `Unblob <https://github.com/onekey-sec/unblob>`_ - Extracts files from arbitrary binary blobs such as firmware images.

Plugins
-------

- `AngryGhidra <https://github.com/Nalen98/AngryGhidra>`_ - Angr plugin for Ghidra.
- `Diaphora <https://github.com/joxeankoret/diaphora>`_ - Advanced program diffing tool for IDA, Ghidra and Binary Ninja.
- `Dragondance <https://github.com/0ffffffffh/dragondance>`_ - Binary code coverage visualizer plugin for Ghidra.
- `Flare-ida <https://github.com/fireeye/flare-ida>`_ - IDA Pro utilities from FLARE team.
- `GhidraChatGPT <https://github.com/likvidera/GhidraChatGPT>`_ - A plugin that brings the power of ChatGPT to Ghidra!
- `GhidraMCP <https://github.com/LaurieWired/GhidraMCP>`_ - MCP server that lets language models reverse engineer binaries autonomously in Ghidra.
- `Ghidra_kernelcache <https://github.com/0x36/ghidra_kernelcache>`_ - A Ghidra framework for iOS kernelcache reverse engineering.
- `Ghidra_scripts <https://github.com/ghidraninja/ghidra_scripts>`_ - Scripts for the Ghidra software reverse engineering suite.
- `Golang_loader_assist <https://github.com/strazzere/golang_loader_assist>`_ - Making GO reversing easier in IDA Pro.
- `Heap-viewer <https://github.com/danigargu/heap-viewer>`_ - An IDA Pro plugin to examine the glibc heap, focused on exploit development.
- `HexRaysCodeXplorer <https://github.com/REhints/HexRaysCodeXplorer>`_ - Hex-Rays Decompiler plugin for better code navigation
- `IDA Patcher <https://github.com/iphelix/ida-patcher>`_ - IDA Patcher is a plugin for Hex-Ray's IDA Pro disassembler designed to enhance IDA's ability to patch binary files and memory.
- `IDA Pomidor <https://github.com/iphelix/ida-pomidor>`_ - IDA Pomidor is a plugin for Hex-Ray's IDA Pro disassembler that will help you retain concentration and productivity during long reversing sessions.
- `IDA Sploiter <https://github.com/iphelix/ida-sploiter>`_ - IDA Sploiter is a plugin for Hex-Ray's IDA Pro disassembler designed to enhance IDA's capabilities as an exploit development and vulnerability research tool.
- `IDAPython <https://github.com/idapython/>`_ - An IDA plugin which makes it possible to write scripts for IDA in the Python programming language.
- `IDAwasm <https://github.com/fireeye/idawasm>`_ - IDA Pro loader and processor modules for WebAssembly.
- `Idaemu <https://github.com/36hours/idaemu>`_ - Is an IDA Pro Plugin, use for emulating code in IDA Pro.
- `Ponce <https://github.com/illera88/Ponce>`_ - An IDA Pro plugin that provides users the ability to perform taint analysis and symbolic execution over binaries in an easy and intuitive fashion. With Ponce you are one click away from getting all the power from cutting edge symbolic execution. Entirely written in C/C++.
- `R2MSDN <https://github.com/newlog/r2msdn>`_ - R2 plugin to add MSDN documentation URLs and parameter names to imported function calls.
- `SimplifyGraph <https://github.com/fireeye/SimplifyGraph>`_ - IDA Pro plugin to assist with complex graphs.
- `Toolbag <https://github.com/aaronportnoy/toolbag>`_ - The IDA Toolbag is a plugin providing supplemental functionality to Hex-Rays IDA Pro disassembler.
- `VMX_INTRINSICS <https://github.com/synacktiv/vmx_intrinsics>`_ - VMX intrinsics plugin for Hex-Rays decompiler.
- `VT-IDA Plugin <https://github.com/VirusTotal/vt-ida-plugin>`_ - Official VirusTotal plugin for IDA Pro.
- `YaCo <https://github.com/DGA-MI-SSI/YaCo>`_ - An Hex-Rays IDA plugin. When enabled, multiple users can work simultaneously on the same binary. Any modification done by any user is synchronized through git version control.
- `r2-dirtycow <https://github.com/nowsecure/dirtycow>`_ - Radare2 IO plugin for Linux and Android. Modifies files owned by other users via dirtycow Copy-On-Write cache vulnerability.
- `uEmu <https://github.com/alexhude/uEmu>`_ - Tiny cute emulator plugin for IDA based on unicorn.

Social Engineering
==================

- `BlackPhish <https://github.com/iinc0gnit0/BlackPhish>`_ - Super lightweight with many features and blazing fast speeds.
- `CredSniper <https://github.com/ustayready/CredSniper>`_ - A phishing framework written with the Python micro-framework Flask and Jinja2 templating which supports capturing 2FA tokens.
- `Evilginx <https://github.com/kgretzky/evilginx2>`_ - Man-in-the-middle phishing framework that captures credentials and session cookies, bypassing 2FA.
- `FiercePhish <https://github.com/Raikia/FiercePhish>`_ - A full-fledged phishing framework to manage all phishing engagements. It allows you to track separate phishing campaigns, schedule sending of emails, and much more.
- `GoPhish <https://github.com/gophish/gophish>`_ - Gophish is an open-source phishing toolkit designed for businesses and penetration testers. It provides the ability to quickly and easily setup and execute phishing engagements and security awareness training.
- `King Phisher <https://github.com/CrimsonForge-io/king-phisher>`_ - Phishing campaign toolkit.
- `Microsoft365_devicePhish <https://github.com/optiv/Microsoft365_devicePhish>`_ - A proof-of-concept script to conduct a phishing attack abusing Microsoft 365 OAuth Authorization Flow.
- `Modlishka <https://github.com/drk1wi/Modlishka>`_ - Reverse Proxy. Phishing NG.
- `Muraena <https://github.com/muraenateam/muraena>`_ - An almost-transparent reverse proxy aimed at automating phishing and post-phishing activities.
- `Phishery <https://github.com/ryhanson/phishery>`_ - A simple SSL Enabled HTTP server with the primary purpose of phishing credentials via Basic Authentication.
- `Phishing-frenzy <https://github.com/pentestgeek/phishing-frenzy>`_ - Ruby on Rails Phishing Framework.
- `Pompa <https://github.com/m1nl/pompa>`_ - Fully-featured spear-phishing toolkit - web front-end.
- `SET <https://github.com/trustedsec/social-engineer-toolkit>`_ - The Social-Engineer Toolkit from TrustedSec.
- `Voipwardialer <https://github.com/x25today/voipwardialer>`_ - A Voip Wardialer for the phreaking of 2020.

Threat Intelligence
===================

- `ATT&CK Navigator <https://github.com/mitre-attack/attack-navigator>`_ - Web app to annotate and explore ATT&CK matrices.
- `Attackintel <https://github.com/gr4ym4ntx/attackintel>`_ - A python script to query the MITRE ATT&CK API for tactics, techniques, mitigations, & detection methods for specific threat groups.
- `CTIDiagram <https://github.com/hugo-glez/ctidiagram>`_ - Making attack flow diagrams in an standar way.
- `DeepdarkCTI <https://github.com/fastfire/deepdarkCTI>`_ - The aim of this project is to collect the sources, present in the Deep and Dark web, which can be useful in Cyber Threat Intelligence contexts.
- `Dnstwist <https://github.com/elceef/dnstwist>`_ - Domain name permutation engine for detecting homograph phishing attacks, typo squatting, and brand impersonation.
- `IntelOwl <https://github.com/certego/IntelOwl>`_ - Analyze files, domains, IPs in multiple ways from a single API at scale.
- `MISP <https://www.misp-project.org>`_ - Open source threat intelligence and sharing platform.
- `MISP Modules <https://github.com/MISP/misp-modules>`_ - Modules for expansion services, import and export in MISP.
- `MISP-maltego <https://github.com/MISP/MISP-maltego>`_ - Set of Maltego transforms to inferface with a MISP Threat Sharing instance, and also to explore the whole MITRE ATT&CK dataset.
- `Misp-dashboard <https://github.com/MISP/misp-dashboard>`_ - A dashboard for a real-time overview of threat intelligence from MISP instances.
- `OpenCTI <https://github.com/OpenCTI-Platform/opencti>`_ - Open cyber threat intelligence platform to store, organize and visualize knowledge about threats.
- `Passivedns-client <https://github.com/chrislee35/passivedns-client>`_ - Provides a library and a query tool for querying several passive DNS providers.
- `VIA4CVE <https://github.com/cve-search/VIA4CVE>`_ - An aggregator of the known vendor vulnerabilities database to support the expansion of information with CVEs.
- `Yeti <https://github.com/yeti-platform/yeti>`_ - Your Everyday Threat Intelligence.
- `n6 <https://github.com/CERT-Polska/n6>`_ - Automated handling of data feeds for security teams.

Training and Labs
=================

CTF Platforms
-------------

- `CTFd <https://ctfd.io>`_ - CTF in a can. Easily modifiable and has everything you need to run a jeopardy style CTF.
- `CTForge <https://github.com/secgroup/ctforge>`_ - The framework developed by the hacking team from University of Venice to easily host jeopardy and attack-defense CTF security competitions. It provides the software components for running the game, namely the website and the checkbot (optional).
- `FBCTF <https://github.com/facebook/fbctf>`_ - Platform to host Capture the Flag competitions.
- `LibreCTF <https://github.com/easyctf/librectf>`_ - CTF in a box. Minimal setup required.
- `Mellivora <https://github.com/Nakiami/mellivora>`_ - A CTF engine written in PHP.
- `NightShade <https://github.com/UnrealAkama/NightShade>`_ - A simple security CTF framework.
- `Scorebot <https://github.com/legitbs/scorebot>`_ - Platform for CTFs by Legitbs (Defcon).

Lab Builders
------------

- `Atomic Red Team <https://github.com/redcanaryco/atomic-red-team>`_ - Small, portable detection tests mapped to MITRE ATT&CK.
- `Attack_range <https://github.com/splunk/attack_range>`_ - A tool that allows you to create vulnerable instrumented local or cloud environments to simulate attacks against and collect the data into Splunk
- `BadBlood <https://github.com/davidprowe/BadBlood>`_ - Fills a Microsoft Active Directory Domain with a structure and thousands of objects. The output of the tool is a domain similar to a domain in the real world. After BadBlood is ran on a domain, security analysts and engineers can practice using tools to gain an understanding and prescribe to securing Active Directory.
- `GOAD <https://github.com/Orange-Cyberdefense/GOAD>`_ - A pentest active directory LAB project. The purpose of this lab is to give pentesters a vulnerable Active directory environment ready to use to practice usual attack techniques.
- `JuliaRT <https://github.com/iknowjason/juliart>`_ - Automated AD Pentest Lab Deployment in the Cloud: IaC Terraform and Ansible Playbook templates for deploying an Active Directory Domain in Azure.
- `LudusHound <https://github.com/bagelByt3s/LudusHound>`_ - A tool for red and blue teams that transforms BloodHound data into a fully functional, Active Directory replica environment via Ludus for controlled testing.
- `Sadcloud <https://github.com/nccgroup/sadcloud>`_ - A tool for standing up (and tearing down!) purposefully insecure cloud infrastructure.
- `Vulnerable-AD <https://github.com/safebuffer/vulnerable-AD>`_ - Create a vulnerable active directory that's allowing you to test most of the active directory attacks in a local lab.

Vulnerable Applications
-----------------------

- `Android-InsecureBankv2 <https://github.com/dineshshetty/Android-InsecureBankv2>`_ - Vulnerable Android application for developers and security enthusiasts to learn about Android insecurities.
- `CloudGoat <https://github.com/RhinoSecurityLabs/cloudgoat>`_ - Vulnerable-by-design AWS deployment tool.
- `CrAPI <https://github.com/OWASP/crAPI>`_ - Completely Ridiculous API, vulnerable by design to learn the OWASP API Security Top 10.
- `DIVA Android <https://github.com/payatu/diva-android>`_ - Damn Insecure and vulnerable App for Android.
- `DVCP-TE <https://github.com/satejnik/DVCP-TE>`_ - Damn Vulnerable Chemical Process - Tennessee Eastman.
- `DVGA <https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application>`_ - Damn Vulnerable GraphQL Application, an intentionally vulnerable GraphQL implementation.
- `DVWA <http://dvwa.co.uk>`_ - Damn Vulnerable Web Application (DVWA) is a PHP/MySQL web application that is damn vulnerable.
- `DVWS <https://github.com/interference-security/DVWS>`_ - Damn Vulnerable Web Sockets (DVWS) is a vulnerable web application which works on web sockets for client-server communication.
- `Don't Panic <https://github.com/antire-book/dont_panic>`_ - Training linux bind shell with anti-reverse engineering techniques.
- `GRFICS <https://github.com/djformby/GRFICS>`_ - A graphical realism framework for industrial control simulations that uses Unity 3D game engine graphics to lower the barrier to entry for industrial control system security. GRFICS provides users with a full virtual industrial control system (ICS) network to practice common attacks including command injection, man-in-the-middle, and buffer overflows, and visually see the impact of their attacks in the 3D visualization. Users can also practice their defensive skills by properly segmenting the network with strong firewall rules, or writing intrusion detection rules.
- `Hackazon <https://github.com/rapid7/hackazon>`_ - A modern vulnerable web app.
- `Insecure-deserialization-net-poc <https://github.com/omerlh/insecure-deserialisation-net-poc>`_ - A small webserver vulnerable to insecure deserialization.
- `Kubernetes Goat <https://github.com/madhuakula/kubernetes-goat>`_ - Designed to be intentionally vulnerable cluster environment to learn and practice Kubernetes security.
- `Metasploitable3 <https://github.com/rapid7/metasploitable3>`_ - A VM that is built from the ground up with a large amount of security vulnerabilities. It is intended to be used as a target for testing exploits with metasploit.
- `OWASP Juice Shop <https://owasp.org/www-project-juice-shop/>`_ - An intentionally insecure webapp for security trainings written entirely in Javascript which encompasses the entire OWASP Top Ten and other severe security flaws.
- `OWASP Mutillidae II <https://hub.docker.com/r/citizenstig/nowasp/>`_ - OWASP Mutillidae II Web Pen-Test Practice Application.
- `OWASP NodeGoat <https://wiki.owasp.org/index.php/Projects/OWASP_Node_js_Goat_Project>`_ - An environment to learn how OWASP Top 10 security risks apply to web applications developed using Node.js and how to effectively address them.
- `OWASP Railsgoat <http://railsgoat.cktricky.com/>`_ - A vulnerable version of Rails that follows the OWASP Top 10.
- `OWASP Security Shepherd <https://owasp.org/www-project-security-shepherd/>`_ - A web and mobile application security training platform.
- `OWASP WebGoat <https://wiki.owasp.org/index.php/Category:OWASP_WebGoat_Project>`_ - A deliberately insecure Web Application.
- `OWASP WrongSecrets <https://github.com/commjoen/wrongsecrets>`_ - With this app, we have packed various ways of how to not store your secrets. These can help you to realize whether your secret management is ok. The challenge is to find all the different secrets by means of various tools and techniques.
- `OWASP-SKF <https://github.com/blabla1337/skf-flask>`_ - The OWASP Security Knowledge Framework is an open source web application that explains secure coding principles in multiple programming languages.
- `OopsSec Store <https://github.com/kOaDT/oss-oopssec-store>`_ - Deliberately vulnerable Next.js e-commerce for web security training and CTF use.
- `RopeyTasks <https://github.com/continuumsecurity/RopeyTasks>`_ - Deliberately vulnerable web application.
- `Security Ninjas <https://hub.docker.com/r/opendns/security-ninjas/>`_ - An Open Source Application Security Training Program.
- `Sqli-labs <https://github.com/Audi-1/sqli-labs>`_ - SQLI labs to test error based, Blind boolean based, Time based.
- `VAmPI <https://github.com/erev0s/VAmPI>`_ - Vulnerable REST API with the OWASP API Top 10 vulnerabilities.
- `Vulhub <https://github.com/vulhub/vulhub>`_ - Pre-built vulnerable environments based on Docker Compose for hundreds of CVEs.
- `Vulnerability as a service: Heartbleed <https://hub.docker.com/r/hmlio/vaas-cve-2014-0160/>`_ - Vulnerability as a Service: CVE 2014-0160.
- `Vulnerability as a service: Shellshock <https://hub.docker.com/r/hmlio/vaas-cve-2014-6271/>`_ - Vulnerability as a Service: CVE 2014-6271.
- `Vulnerable WordPress Installation <https://hub.docker.com/r/wpscanteam/vulnerablewordpress/>`_ - Vulnerable WordPress Installation.
- `Vulnerable-mcp-servers-lab <https://github.com/appsecco/vulnerable-mcp-servers-lab>`_ - A collection of servers which are deliberately vulnerable to learn Pentesting MCP Servers.
- `WackoPicko <https://github.com/adamdoupe/WackoPicko>`_ - A vulnerable web application used to test web application vulnerability scanners.
- `Xvwa <https://github.com/s4n7h0/xvwa>`_ - XVWA is a badly coded web application written in PHP/MySQL that helps security enthusiasts to learn application security.

