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
- `Git-secrets <https://github.com/awslabs/git-secrets>`_ - Prevents committing secrets and credentials into git repositories.
- `GitDorker <https://github.com/obheda12/GitDorker>`_ - Finds secrets on GitHub with a large set of dorks.
- `GitGot <https://github.com/BishopFox/GitGot>`_ - Searches public GitHub data for secrets, with feedback-driven filtering.
- `GitHound <https://github.com/tillson/git-hound>`_ - Finds leaked secrets across all of GitHub with dorks.
- `GitMiner <https://github.com/UnkL4b/GitMiner>`_ - Advanced content mining on GitHub.
- `Github-dorks <https://github.com/techgaun/github-dorks>`_ - CLI tool to scan github repos/organizations for potential sensitive information leak.
- `Gitleaks <https://github.com/zricethezav/gitleaks>`_ - A SAST tool for detecting and preventing hardcoded secrets like passwords, api keys, and tokens in git repos. Gitleaks is an easy-to-use, all-in-one solution for detecting secrets, past or present, in your code.
- `KeyFinder <https://github.com/momenbasel/keyFinder>`_ - Browser extension that passively discovers API keys and secrets in web pages.
- `Keyscope <https://github.com/SpectralOps/keyscope>`_ - Validates and invalidates leaked keys and secrets.
- `Mantra <https://github.com/brosck/mantra>`_ - Hunts API key leaks in JavaScript files and web pages.
- `SecretScanner <https://github.com/deepfence/SecretScanner>`_ - Finds secrets and passwords in container images and file systems.
- `Secretz <https://github.com/lc/secretz>`_ - A tool that minimizes the large attack surface of Travis CI. It automatically fetches repos, builds, and logs for any given organization.
- `Shhgit <https://github.com/eth0izzle/shhgit>`_ - Helps secure forward-thinking development, operations, and security teams by finding secrets across their code before it leads to a security breach.
- `Talisman <https://github.com/thoughtworks/talisman>`_ - Pre-commit hook that blocks suspicious changes such as tokens, passwords and private keys.
- `TravisLeaks <https://github.com/Shashank-In/TravisLeaks>`_ - A tool to find sensitive keys and passwords in Travis logs.
- `TruffleHog <https://github.com/dxa4481/truffleHog>`_ - Searches through git repositories for high entropy strings, digging deep into commit history.
- `leaktap <https://vssinghh.github.io/leaktap/>`_ - Finds and scrubs secrets leaked in the local transcripts of AI coding agents and blocks outgoing keys in live agent and MCP sessions.

Static Analysis
---------------

- `Agentic Radar <https://github.com/splx-ai/agentic-radar>`_ - Security scanner for LLM agentic workflows.
- `Application Inspector <https://github.com/microsoft/ApplicationInspector>`_ - Source code analyzer that surfaces features and characteristics of a codebase with a rule engine.
- `Bandit <https://github.com/PyCQA/bandit>`_ - Finds common security issues in Python code.
- `Bearer <https://github.com/Bearer/bearer>`_ - Code security scanner (SAST) that finds and prioritizes security and privacy risks.
- `Brakeman <http://brakemanscanner.org>`_ - A static analysis security vulnerability scanner for Ruby on Rails applications.
- `CodeQL <https://codeql.github.com>`_ - Semantic code analysis engine that queries code as data to find vulnerabilities.
- `CybeDefend <https://cybedefend.com>`_ - Self-hosted application security platform run from a coding agent, combining open source scanners with an AI scanner that proves each flaw with an exploit test.
- `Dawnscanner <https://github.com/thesp0nge/dawnscanner>`_ - Static analysis security scanner for Ruby web applications (Sinatra, Padrino, Rails).
- `Detekt <https://github.com/detekt/detekt>`_ - A static code analysis tool for the Kotlin programming language.
- `DevSkim <https://github.com/microsoft/DevSkim>`_ - IDE plugins and analyzers that provide security linting.
- `Find Security Bugs <https://github.com/find-sec-bugs/find-sec-bugs>`_ - SpotBugs plugin for security audits of Java, Kotlin, Groovy and Scala applications.
- `Flawfinder <https://dwheeler.com/flawfinder/>`_ - Scans C and C++ source code for potential security flaws.
- `GoKart <https://github.com/praetorian-inc/gokart>`_ - A static analysis tool for Go that finds vulnerabilities using the SSA (single static assignment) form of Go source code.
- `Gosec <https://github.com/securego/gosec>`_ - Inspects source code for security problems by scanning the Go AST.
- `Graudit <https://github.com/wireghoul/graudit>`_ - Grep-based rough source code auditing tool.
- `Horusec <https://github.com/ZupIT/horusec>`_ - Static analysis orchestrator that finds vulnerabilities with many engines.
- `Joern <https://github.com/joernio/joern>`_ - Open source code analysis platform based on code property graphs.
- `Mariana Trench <https://github.com/facebook/mariana-trench>`_ - Facebook's security focused static analysis tool for Android and Java applications.
- `Progpilot <https://github.com/designsecurity/progpilot>`_ - Static analysis tool for PHP security.
- `STACK <https://github.com/xiw/stack>`_ - A static checker for identifying unstable code.
- `Semgrep <https://github.com/semgrep/semgrep>`_ - Lightweight static analysis for many languages that finds bugs and enforces code standards.
- `ShellCheck <https://github.com/koalaman/shellcheck>`_ - A static analysis tool for shell scripts.
- `Slither <https://github.com/crytic/slither>`_ - Static analyzer for Solidity and Vyper smart contracts.
- `Sobelow <https://github.com/nccgroup/sobelow>`_ - Security-focused static analysis for the Phoenix framework.
- `SonarQube <https://www.sonarsource.com/products/sonarqube/>`_ - Continuous code quality and security analysis for many programming languages.
- `StaCoAn <https://github.com/vincentcox/StaCoAn>`_ - A crossplatform tool which aids developers, bugbounty hunters and ethical hackers performing static code analysis on mobile applications.

Supply Chain
------------

- `Agent-scan <https://github.com/snyk/agent-scan>`_ - Security scanner for AI agents and MCP servers: tool poisoning, prompt injection and rug pulls (formerly mcp-scan).
- `Allstar <https://github.com/ossf/allstar>`_ - GitHub App to set and enforce security policies on repositories.
- `Bundler-audit <https://github.com/rubysec/bundler-audit>`_ - Patch-level verification for Bundler.
- `Clair <https://github.com/quay/clair>`_ - Static analysis of vulnerabilities in container images.
- `Confused <https://github.com/visma-prodsec/confused>`_ - Checks for dependency confusion vulnerabilities in multiple package managers.
- `Dependency-Check <https://github.com/dependency-check/DependencyCheck>`_ - OWASP software composition analysis that detects publicly disclosed vulnerabilities in dependencies.
- `Grype <https://github.com/anchore/grype>`_ - Vulnerability scanner for container images and filesystems.
- `Harden-Runner <https://github.com/step-security/harden-runner>`_ - CI/CD security agent that monitors network, file and process activity of GitHub Actions runners.
- `Lockfile-lint <https://github.com/lirantal/lockfile-lint>`_ - Lints npm and yarn lockfiles for security issues.
- `OSV-Scanner <https://github.com/google/osv-scanner>`_ - Vulnerability scanner for dependencies that uses the OSV database.
- `OpenSSF Scorecard <https://github.com/ossf/scorecard>`_ - Security health metrics for open source projects.
- `Packj <https://github.com/ossillate-inc/packj>`_ - Flags malicious and vulnerable open source dependencies.
- `Pip-audit <https://github.com/pypa/pip-audit>`_ - Audits Python environments and dependency trees for known vulnerabilities.
- `Retire.js <https://github.com/RetireJS/retire.js>`_ - Scanner that detects JavaScript libraries with known vulnerabilities.
- `Ruby-advisory-db <https://github.com/rubysec/ruby-advisory-db>`_ - A database of vulnerable Ruby Gems.
- `RustSec Advisory DB <https://github.com/rustsec/advisory-db>`_ - Security advisory database for Rust crates.
- `Safety <https://github.com/pyupio/safety>`_ - Checks Python dependencies for known vulnerabilities.
- `Sbom-tools <https://github.com/sbom-tool/sbom-tools>`_ - Semantic SBOM diff and TUI analysis tool. Compares CycloneDX/SPDX files to component changes, dependency shifts, license conflicts, and vulnerabilities.
- `Snyk CLI <https://github.com/snyk/cli>`_ - Scans projects, containers and infrastructure as code for known vulnerabilities.
- `Syft <https://github.com/anchore/syft>`_ - Generates a software bill of materials from container images and filesystems.
- `Trivy <https://github.com/aquasecurity/trivy>`_ - A simple and comprehensive vulnerability scanner for containers and other artifacts. A software vulnerability is a glitch, flaw, or weakness present in the software or in an Operating System. Trivy detects vulnerabilities of OS packages (Alpine, RHEL, CentOS, etc.) and application dependencies (Bundler, Composer, npm, yarn, etc.). Trivy is easy to use.
- `Zizmor <https://github.com/zizmorcore/zizmor>`_ - Static analysis for GitHub Actions workflows.

Cryptography
============

- `Age <https://age-encryption.org>`_ - Simple, modern and secure file encryption tool and library.
- `Ciphey <https://github.com/bee-san/Ciphey>`_ - Automatically decrypts encryptions without knowing the key or cipher, decodes encodings and cracks hashes.
- `FeatherDuster <https://github.com/nccgroup/featherduster>`_ - An automated, modular cryptanalysis tool.
- `GnuPG <https://gnupg.org>`_ - Complete implementation of the OpenPGP standard to encrypt and sign data.
- `Hash Extender <https://github.com/iagox86/hash_extender>`_ - Hash length extension attack tool.
- `RSATool <https://github.com/ius/rsatool>`_ - Generate private key with knowledge of p and q.
- `RsaCtfTool <https://github.com/RsaCtfTool/RsaCtfTool>`_ - RSA attack tool that recovers private keys from weak public keys.
- `StegCloak <https://github.com/KuroLabs/stegcloak>`_ - Hides secrets in plain text with invisible characters, encrypted with a password.
- `Stego-toolkit <https://github.com/DominicBreuker/stego-toolkit>`_ - This project is a Docker image useful for solving Steganography challenges as those you can find at CTF platforms like hackthebox.eu. The image comes pre-installed with many popular tools (see list below) and several screening scripts you can use check simple things (for instance, run check_jpg.sh image.jpg to get a report for a JPG file).
- `Stegseek <https://github.com/RickdeJager/stegseek>`_ - Lightning fast steghide cracker that extracts hidden data from files.
- `Xortool <https://github.com/hellman/xortool>`_ - A tool to analyze multi-byte xor cipher.
- `Zsteg <https://github.com/zed-0xff/zsteg>`_ - Detects hidden data in PNG and BMP files.

Defensive Security
==================

- `Graylog <https://graylog.org>`_ - Log management and SIEM platform to collect, search and alert on log data.
- `LLM Guard <https://github.com/protectai/llm-guard>`_ - Security toolkit for LLM interactions: sanitizes prompts and outputs and detects prompt injection and data leaks.

Cloud Security
--------------

- `Aws-nuke <https://github.com/rebuy-de/aws-nuke>`_ - Nuke a whole AWS account and delete all its resources.
- `Azucar <https://github.com/nccgroup/azucar/>`_ - Security auditing tool for Azure environments.
- `Cartography <https://github.com/lyft/cartography>`_ - A Python tool that consolidates infrastructure assets and the relationships between them in an intuitive graph view powered by a Neo4j database.
- `Cfn_nag <https://github.com/stelligent/cfn_nag>`_ - Linting tool for CloudFormation templates.
- `Checkov <https://github.com/bridgecrewio/checkov>`_ - Static analysis of infrastructure as code to find cloud misconfigurations.
- `Cloud Custodian <https://github.com/cloud-custodian/cloud-custodian>`_ - Rules engine for cloud security, cost optimization and governance.
- `CloudMapper <https://github.com/duo-labs/cloudmapper>`_ - CloudMapper helps you analyze your Amazon Web Services (AWS) environments.
- `CloudSploit <https://github.com/aquasecurity/cloudsploit>`_ - Cloud security posture management for AWS, Azure, GCP and Oracle Cloud.
- `Cloudsplaining <https://github.com/salesforce/cloudsplaining>`_ - AWS IAM security assessment that identifies violations of least privilege.
- `Compass <https://github.com/beamreach-ai/compass>`_ - Maps an AWS account to the Terraform that manages it, plants honeytokens and responds to their use, and opens pull requests for unmanaged resources and CVE fixes.
- `Dockle <https://github.com/goodwithtech/dockle>`_ - Container image linter for security and Dockerfile best practices.
- `ElectricEye <https://github.com/jonrau1/ElectricEye>`_ - Multi-cloud and SaaS security posture management and attack surface monitoring.
- `Falco <https://falco.org>`_ - Cloud native runtime security that detects threats in hosts, containers and Kubernetes.
- `Hammer <https://github.com/dowjones/hammer>`_ - Dow Jones Hammer : Protect the cloud with the power of the cloud(AWS).
- `KICS <https://github.com/Checkmarx/kics>`_ - Finds security vulnerabilities and misconfigurations in infrastructure as code.
- `Krane <https://github.com/appvia/krane>`_ - Kubernetes RBAC static analysis and visualisation tool.
- `Kube-bench <https://github.com/aquasecurity/kube-bench>`_ - Checks whether Kubernetes is deployed according to the CIS Kubernetes Benchmark.
- `Kube-score <https://github.com/zegl/kube-score>`_ - Kubernetes object analysis with security and reliability recommendations.
- `KubeArmor <https://github.com/kubearmor/KubeArmor>`_ - Runtime security enforcement for containers and workloads based on LSMs.
- `KubeLinter <https://github.com/stackrox/kube-linter>`_ - Static analysis of Kubernetes YAML files and Helm charts against best practices.
- `Kubescape <https://github.com/kubescape/kubescape>`_ - Kubernetes security platform for risk analysis, compliance and misconfiguration scanning.
- `Monkey365 <https://github.com/silverhack/monkey365>`_ - Security assessment for Microsoft 365, Azure and Entra ID.
- `NeuVector <https://github.com/neuvector/neuvector>`_ - Full lifecycle container security platform.
- `Parliament <https://github.com/duo-labs/parliament>`_ - An AWS IAM linting library. It reviews policies looking for problems.
- `Patrolaroid <https://github.com/rpetrich/patrolaroid>`_ - An instant camera for capturing cloud workload risks. It’s a prod-friendly scanner that makes finding security issues in AWS instances and buckets less annoying and disruptive for software engineers and cloud admins.
- `Policy Sentry <https://github.com/salesforce/policy_sentry>`_ - Generates least privilege AWS IAM policies.
- `Prowler <https://github.com/prowler-cloud/prowler>`_ - Cloud security assessment, audit and compliance tool for AWS, Azure, GCP and Kubernetes.
- `Repokid <https://github.com/Netflix/repokid>`_ - Removes unused AWS IAM permissions to enforce least privilege.
- `ScubaGear <https://github.com/cisagov/ScubaGear>`_ - Assesses Microsoft 365 tenants against CISA's secure configuration baselines.
- `Security Monkey <https://github.com/Netflix/security_monkey>`_ - Security Monkey monitors AWS, GCP, OpenStack, and GitHub orgs for assets and their changes over time.
- `Steampipe <https://github.com/turbot/steampipe>`_ - Queries cloud APIs and services with SQL.
- `SyntheticSun <https://github.com/jonrau1/SyntheticSun>`_ - A defense-in-depth security automation and monitoring framework which utilizes threat intelligence, machine learning, managed AWS security services and, serverless technologies to continuously prevent, detect and respond to threats.
- `ThreatMapper <https://github.com/deepfence/ThreatMapper>`_ - Hunts for threats in your production platforms, and ranks these threats based on their risk-of-exploit. It uncovers vulnerable software components, exposed secrets and deviations from good security practice.
- `Trivy Operator <https://github.com/aquasecurity/trivy-operator>`_ - Kubernetes-native security toolkit based on Trivy.
- `Varna <https://github.com/endgameinc/varna>`_ - Quick and cheap AWS CloudTrail monitoring with Event Query Language (EQL).
- `s3cr3t <https://github.com/axl89/s3cr3t>`_ - Serve files securely from an S3 bucket with expiring links and other restrictions.

Endpoint Detection
------------------

- `AIDE <https://aide.github.io>`_ - Advanced Intrusion Detection Environment is a file and directory integrity checker.
- `Auditd <https://github.com/Neo23x0/auditd>`_ - Best practice auditd configuration.
- `BLUESPAWN <https://github.com/ION28/BLUESPAWN>`_ - Active defense and EDR software for blue teams.
- `CSCGuard <https://github.com/glinares/CSCGuard>`_ - Protects and logs suspicious and malicious usage of .NET CSC.exe and Runtime C# Compilation.
- `ClamAV <https://www.clamav.net>`_ - Open source antivirus engine for detecting trojans, viruses and malware.
- `CredDefense <https://github.com/CredDefense/CredDefense>`_ - Credential and red teaming defense for Windows environments.
- `Duckhunt <https://github.com/pmsosa/duckhunt>`_ - Prevent RubberDucky (or other keystroke injection) attacks.
- `Elastic Detection Rules <https://github.com/elastic/detection-rules>`_ - Detection rules for Elastic Security.
- `Fleet <https://github.com/fleetdm/fleet>`_ - Open device management built on osquery, for fleets of Linux, macOS and Windows hosts.
- `Go-audit <https://github.com/slackhq/go-audit>`_ - Alternative to the auditd daemon.
- `HELK <https://github.com/Cyb3rWard0g/HELK>`_ - Threat hunting platform based on the ELK stack.
- `Limacharlie <https://github.com/nextgens/limacharlie>`_ - An endpoint security platform. It is itself a collection of small projects all working together to become the LC platform.
- `OSSEC <https://github.com/ossec/ossec-hids>`_ - Host-based intrusion detection: log analysis, file integrity, rootkit detection and active response.
- `OpenEDR <https://github.com/ComodoSecurity/openedr>`_ - A full blown EDR capability. It is one of the most sophisticated, effective EDR code base in the world and with the community’s help it will become even better.
- `Osquery <https://osquery.io>`_ - SQL-powered operating system instrumentation, monitoring and analytics.
- `ProcMon-for-Linux <https://github.com/microsoft/ProcMon-for-Linux>`_ - A Linux reimagining of the classic Procmon tool from the Sysinternals suite of tools for Windows. Procmon provides a convenient and efficient way for Linux developers to trace the syscall activity on the system.
- `Splunk Security Content <https://github.com/splunk/security_content>`_ - Detections, analytic stories and playbooks for Splunk.
- `Sysmon for Linux <https://github.com/microsoft/Sysmon-Linux>`_ - Sysinternals Sysmon for Linux.
- `Sysmon-config <https://github.com/SwiftOnSecurity/sysmon-config>`_ - Sysmon configuration file template with default high-quality event tracing.
- `Sysmon-modular <https://github.com/olafhartong/sysmon-modular>`_ - Modular Sysmon configuration, mapped to MITRE ATT&CK.
- `Wazuh <https://wazuh.com>`_ - Open source XDR and SIEM platform for endpoint and cloud workloads.
- `Xnumon <https://github.com/droe/xnumon>`_ - Monitor macOS for malicious activity.

Hardening and Auditing
----------------------

- `AttackSurfaceAnalyzer <https://github.com/microsoft/AttackSurfaceAnalyzer>`_ - Attack Surface Analyzer can help you analyze your operating system's security configuration for changes during software installation.
- `Docker Bench for Security <https://hub.docker.com/r/diogomonica/docker-bench-security/>`_ - The Docker Bench for Security checks for all the automatable tests in the CIS Docker 1.6 Benchmark.
- `Firejail <https://github.com/netblue30/firejail>`_ - Linux namespaces and seccomp-bpf sandbox.
- `Get-bADpasswords <https://github.com/improsec/Get-bADpasswords>`_ - Get insights into the actual strength and quality of passwords in Active Directory.
- `Hardentools <https://github.com/securitywithoutborders/hardentools>`_ - A utility that disables a number of risky Windows features.
- `InSpec <https://github.com/inspec/inspec>`_ - Auditing and compliance testing framework.
- `Lithnet Password Protection for Active Directory <https://github.com/lithnet/ad-password-protection>`_ - LPP enhances the options available to an organization wanting to ensure that all their Active Directory accounts have strong passwords.
- `Lynis <https://github.com/CISOfy/lynis>`_ - Security auditing tool for Linux, macOS, and UNIX-based systems. Assists with compliance testing (HIPAA/ISO27001/PCI DSS) and system hardening. Agentless, and installation optional.
- `OpenSCAP <https://www.open-scap.org>`_ - SCAP scanner that checks system configuration and vulnerabilities against security policies.
- `Osx-config-check <https://github.com/kristovatlas/osx-config-check>`_ - Verify the configuration of your OS X machine.
- `PingCastle <https://www.pingcastle.com>`_ - Active Directory security assessment tool that produces a risk score and report.
- `Secureheaders <https://github.com/twitter/secureheaders>`_ - Security related headers all in one gem.
- `Ssh-audit <https://github.com/jtesta/ssh-audit>`_ - SSH server and client security auditing: key exchange, ciphers, MACs, compression and known issues.
- `Stronghold <https://github.com/alichtman/stronghold>`_ - Configures macOS security settings from the terminal.
- `macOS Security Compliance Project <https://github.com/usnistgov/macos_security>`_ - NIST baselines and scripts to audit and harden macOS.

Network Defense
---------------

- `AdGuardHome <https://github.com/AdguardTeam/AdGuardHome>`_ - Network-wide ads & trackers blocking DNS server.
- `BunkerWeb <https://github.com/bunkerity/bunkerweb>`_ - Open source, cloud-native web application firewall based on NGINX.
- `CrowdSec <https://www.crowdsec.net>`_ - Collaborative security engine that detects aggressive behaviors and shares blocklists.
- `Fail2ban <https://github.com/fail2ban/fail2ban>`_ - Bans hosts that cause multiple authentication errors.
- `FastNetMon <https://github.com/pavel-odintsov/fastnetmon>`_ - Very fast DDoS detection sensor with sFlow, NetFlow, IPFIX and SPAN support.
- `Flightsim <https://github.com/alphasoc/flightsim>`_ - Safely generates malicious network traffic patterns to evaluate security controls.
- `Grimd <https://github.com/looterz/grimd>`_ - Fast dns proxy that can run anywhere, built to black-hole internet advertisements and malware servers.
- `Mignis <https://github.com/secgroup/Mignis>`_ - A semantic based tool for firewall configuration. It is designed to help writing iptables rules using an more human-readable syntax, without restricting iptables functionalities.
- `OpenRASP <https://github.com/baidu/openrasp>`_ - Runtime application self-protection solution by Baidu.
- `Pi-hole <https://github.com/pi-hole/pi-hole>`_ - A DNS sinkhole that protects your devices from unwanted content, without installing any client-side software.
- `Proxea <https://proxea.dev>`_ - Self-hosted reverse proxy with a WAF, behavior scoring, honeypot paths and nftables bans, whose denials look like a stock nginx 404.
- `UUSEC WAF <https://github.com/Safe3/uusec-waf>`_ - Web application firewall and API security gateway.
- `XDefend <https://xtarwall.com/security/>`_ - In-app request guard for Node and Cloudflare Workers that blocks known attacks, SSRF and secret-file probes, and plants decoy routes and canary keys.

Phishing Detection
------------------

- `Cert Spotter <https://github.com/SSLMate/certspotter>`_ - Certificate Transparency log monitor.
- `EmailScanner <https://github.com/ag-michael/EmailScanner>`_ - An integration application in python that uses \`exchangelib\` to process mail items in Microsoft exchange.
- `Miteru <https://github.com/ninoseki/miteru>`_ - An experimental phishing kit detection tool.
- `PhishDetect <https://github.com/phishdetect/phishdetect>`_ - A library and a platform to detect potential phishing pages. It attempts doing so by identifying suspicious and malicious properties both in the domain names and URL provided, as well as in the HTML content of the page opened.
- `Phishing_catcher <https://github.com/x0rz/phishing_catcher>`_ - Detects phishing domains from Certificate Transparency logs with CertStream.
- `StreamingPhish <https://github.com/wesleyraptor/streamingphish>`_ - Python-based utility that uses supervised machine learning to detect phishing domains from the Certificate Transparency log network.
- `ThePhish <https://github.com/emalderson/ThePhish>`_ - Automated phishing email analysis.

Distributions
=============

- `Androl4b <https://github.com/sh4hin/Androl4b>`_ - A Virtual Machine For Assessing Android applications, Reverse Engineering and Malware Analysis.
- `ArchStrike <https://archstrike.org>`_ - An Arch Linux repository for security professionals and enthusiasts.
- `BOSSLive <https://bosslinux.in>`_ - An Indian GNU/Linux distribution developed by CDAC and is customized to suit Indian's digital environment. It supports most of the Indian languages.
- `BackBox <https://backbox.org>`_ - Ubuntu-based distribution for penetration tests and security assessments.
- `BlackArch <https://www.blackarch.org>`_ - Arch Linux-based distribution for penetration testers and security researchers.
- `CAINE <https://www.caine-live.net>`_ - Computer Aided INvestigative Environment, a digital forensics Linux distribution.
- `Commando-vm <https://github.com/fireeye/commando-vm>`_ - Complete Mandiant Offensive VM (Commando VM), the first full Windows-based penetration testing virtual machine distribution. The security community recognizes Kali Linux as the go-to penetration testing platform for those that prefer Linux. Commando VM is for penetration testers that prefer Windows.
- `FLARE <https://github.com/fireeye/flare-vm>`_ - A fully customizable, Windows-based security distribution for malware analysis, incident response, penetration testing, etc.
- `Fedora Security Lab <https://labs.fedoraproject.org/en/security/>`_ - A safe test environment to work on security auditing, forensics, system rescue and teaching security testing methodologies in universities and other organizations.
- `Kali <https://www.kali.org>`_ - A Linux distribution designed for digital forensics and penetration testing.
- `NST <http://networksecuritytoolkit.org>`_ - Network Security Toolkit distribution.
- `Ophcrack <https://ophcrack.sourceforge.io/>`_ - A free Windows password cracker based on rainbow tables. It is a very efficient implementation of rainbow tables done by the inventors of the method. It comes with a Graphical User Interface and runs on multiple platforms.
- `PTF <https://github.com/trustedsec/ptf>`_ - The Penetration Testers Framework: installs and updates pentest tools in a modular way.
- `Parrot <https://www.parrotsec.org>`_ - Security GNU/Linux distribution designed with cloud pentesting and IoT security in mind.
- `Pentoo <https://pentoo.org/>`_ - Security-focused livecd based on Gentoo.
- `Qubes OS <https://www.qubes-os.org>`_ - Security-oriented operating system based on isolation through virtual machines.
- `REMnux <https://remnux.org>`_ - Toolkit for assisting malware analysts with reverse-engineering malicious software.
- `RedHunt-OS <https://github.com/redhuntlabs/RedHunt-OS>`_ - Virtual machine for adversary emulation and threat hunting.
- `SIFT Workstation <https://www.sans.org/tools/sift-workstation/>`_ - SANS collection of free incident response and forensic tools.
- `Security Onion <https://securityonionsolutions.com>`_ - Platform for threat hunting, network security monitoring and log management.
- `Tails <https://tails.net>`_ - Portable operating system that protects against surveillance and censorship, routing traffic through Tor.
- `Vezir-Project <https://github.com/oguzhantopgul/Vezir-Project>`_ - Yet Another Linux Virtual Machine for Mobile Application Pentesting and Mobile Malware Analysis
- `Whonix <https://www.whonix.org>`_ - Desktop OS that routes every connection through Tor, split into an isolated gateway and workstation.

Forensics
=========

Disk and File
-------------

- `APFS-FUSE <https://github.com/sgan81/apfs-fuse>`_ - FUSE driver to read APFS (Apple File System) volumes.
- `Autopsy <http://www.sleuthkit.org/autopsy/>`_ - A digital forensics platform and graphical interface to The Sleuth Kit and other digital forensics tools.
- `Bad Peggy <https://github.com/llaith-oss/BadPeggy>`_ - Scans JPEG images for damage and other blemishes, and shows the results and image instantly. It allows you to find such broken files quickly, inspect and then either delete or move them to a different location.
- `Bulk_extractor <https://github.com/simsong/bulk_extractor>`_ - Extracts features such as emails, URLs and credit card numbers from disk images and files without parsing the file system.
- `Depix <https://github.com/beurtschipper/Depix>`_ - Recovers passwords from pixelized screenshots.
- `Dislocker <https://github.com/Aorimn/dislocker>`_ - FUSE driver to read and write BitLocker encrypted volumes on Linux and macOS.
- `Docker Explorer <https://github.com/google/docker-explorer>`_ - A tool to help forensicate offline docker acquisitions.
- `Eric Zimmerman's Tools <https://ericzimmerman.github.io/>`_ - Parsers for Windows forensic artifacts: MFT, registry, event logs, LNK files, prefetch, shellbags and more.
- `ExifTool <https://exiftool.org>`_ - Reads, writes and edits metadata in images, audio, video and documents.
- `FTK Imager <https://www.exterro.com/digital-forensics-software/ftk-imager>`_ - Free tool to create forensic images of disks and memory and to preview evidence.
- `Foremost <https://foremost.sourceforge.net/>`_ - Carves files from disk images based on headers, footers and internal data structures.
- `Guymager <https://guymager.sourceforge.io/>`_ - Forensic imager for Linux with a graphical interface, writing dd, EWF and AFF images.
- `Hadoop_framework <https://github.com/sleuthkit/hadoop_framework>`_ - A prototype system that uses Hadoop to process hard drive images.
- `Hashdeep <https://github.com/jessek/hashdeep>`_ - Computes and audits message digests for any number of files.
- `Hindsight <https://github.com/RyanDFIR/hindsight>`_ - Browser forensics for Chrome, Chromium-based browsers and Firefox.
- `HxD <https://mh-nexus.de/en/hxd/>`_ - A hex editor which, additionally to raw disk editing and modifying of main memory (RAM), handles files of any size.
- `IPED <https://github.com/sepinf-inc/IPED>`_ - Digital forensics tool to process and analyse large amounts of evidence.
- `Libfvde <https://github.com/libyal/libfvde>`_ - Library and tools to access FileVault Drive Encryption (FVDE) encrypted volumes.
- `Mac_apt <https://github.com/ydkhatri/mac_apt>`_ - A DFIR (Digital Forensics and Incident Response) tool to process Mac computer full disk images (or live machines) and extract data/metadata useful for forensic investigation. It is a python based framework, which has plugins to process individual artifacts (such as Safari internet history, Network interfaces, Recently accessed files & volumes, ..)
- `NTFSTool <https://github.com/thewhiteninja/ntfstool>`_ - Forensics tool for NTFS: MFT parsing, BitLocker and deleted files.
- `OSXCollector <https://github.com/YelpArchive/osxcollector>`_ - A forensic evidence collection & analysis toolkit for OS X.
- `RecuperaBit <https://github.com/Lazza/RecuperaBit>`_ - Forensic file system reconstruction.
- `RegRipper3.0 <https://github.com/keydet89/RegRipper3.0>`_ - Alternative to RegRipper
- `RegRippy <https://github.com/airbus-cert/regrippy>`_ - A framework for reading and extracting useful forensics data from Windows registry hives. It is an alternative to RegRipper developed in modern Python 3.
- `Scalpel <https://github.com/sleuthkit/scalpel>`_ - An open source data carving tool.
- `Shellbags <https://github.com/williballenthin/shellbags>`_ - Investigate NT_USER.dat files.
- `Sherloq <https://github.com/GuidoBartoli/sherloq>`_ - Digital image forensics toolset.
- `Sleuthkit <https://github.com/sleuthkit/sleuthkit>`_ - A library and collection of command line digital forensics tools.
- `TVS_extractor <https://github.com/ITLivLab/TVS_extractor>`_ - Extracts TeamViewer screen captures.
- `Telegram-extractor <https://github.com/tsusanka/telegram-extractor>`_ - Python3 scripts to analyse the data stored in Telegram.
- `TestDisk <https://www.cgsecurity.org/wiki/TestDisk>`_ - Recovers lost partitions and repairs boot sectors; includes PhotoRec, which carves files from damaged disks and memory cards.
- `Truehunter <https://github.com/adoreste/truehunter>`_ - The goal of Truehunter is to detect encrypted containers using a fast and memory efficient approach without any external dependencies for ease of portability.
- `WinHex <http://www.winhex.com/winhex/>`_ - A hexadecimal editor, helpful in the realm of computer forensics, data recovery, low-level data processing, and IT security.
- `starshield-forensics <https://github.com/Ziqi/starshield-forensics>`_ - Offline, read-only DFIR toolkit that carves Chromium and Electron LevelDB stores and inspects PDF, PNG and JPEG containers, with a CLI and an MCP server.

Incident Response
-----------------

- `Bitscout <https://github.com/vitaly-kamluk/bitscout>`_ - Remote forensics meta tool.
- `Cortex <https://github.com/TheHive-Project/Cortex>`_ - Observable analysis and active response engine for TheHive.
- `DFIR-IRIS <https://github.com/dfir-iris/iris-web>`_ - Collaborative incident response platform.
- `DFIR4vSphere <https://github.com/ANSSI-FR/DFIR4vSphere>`_ - Powershell module for VMWare vSphere forensics.
- `DFIRTrack <https://github.com/dfirtrack/dfirtrack>`_ - Incident response tracking application.
- `DFTimewolf <https://github.com/log2timeline/dftimewolf>`_ - Framework for orchestrating forensic collection, processing and data export.
- `Diffy <https://github.com/Netflix-Skunkworks/diffy>`_ - A digital forensics and incident response (DFIR) tool developed by Netflix's Security Intelligence and Response Team (SIRT). Allows a forensic investigator to quickly scope a compromise across cloud instances during an incident, and triage those instances for followup actions.
- `Dissect <https://github.com/fox-it/dissect>`_ - Digital forensics and incident response framework to collect and analyze artefacts from many formats.
- `FIR <https://github.com/certsocietegenerale/FIR>`_ - Fast incident response: cyber security incident management platform.
- `Forensic Artifacts <https://github.com/ForensicArtifacts/artifacts>`_ - Machine-readable knowledge base of forensic artifacts.
- `GRR <https://github.com/google/grr>`_ - GRR Rapid Response: remote live forensics for incident response.
- `Hunter <https://github.com/ThreatHuntingProject/hunter>`_ - A threat hunting / data analysis environment based on Python, Pandas, PySpark and Jupyter Notebook.
- `Jupyter-notebook-for-incident-response <https://github.com/aws-samples/jupyter-notebook-for-incident-response>`_ - A library of Incident Response notebooks using Jupyter. We will show how you can leverage pre-defined notebook files to guide your incident responders in identifying, containing, eradicating, and recovering from an incident.
- `KAPE <https://www.kroll.com/en/services/cyber-risk/investigate-and-respond/kroll-artifact-parser-extractor-kape>`_ - Triage tool that collects and processes forensic artifacts from Windows systems.
- `Kube-forensics <https://github.com/keikoproj/kube-forensics>`_ - Allows a cluster administrator to dump the current state of a running pod and all its containers so that security professionals can perform off-line forensic analysis.
- `Kuiper <https://github.com/DFIRKuiper/Kuiper>`_ - Digital forensics investigation platform.
- `Loki <https://github.com/Neo23x0/Loki>`_ - Simple IOC and Incident Response Scanner.
- `OS X Auditor <https://github.com/jipegit/osxauditor>`_ - OS X Auditor is a free Mac OS X computer forensics tool.
- `Panorama <https://github.com/AlmCo/Panorama>`_ - It was made to generate a wide report about Windows systems, support and tested on Windows XP SP2 and up.
- `PersistenceSniper <https://github.com/last-byte/PersistenceSniper>`_ - PowerShell module to hunt persistence in Windows machines.
- `Rt2jira <https://github.com/fireeye/rt2jira>`_ - Convert RT tickets to JIRA tickets.
- `Shuffle <https://github.com/Shuffle/Shuffle>`_ - Open source security automation platform (SOAR).
- `Snoopdigg <https://github.com/botherder/snoopdigg>`_ - Simple utility to ease the process of collecting evidence to find infections.
- `Sysdig <https://github.com/draios/sysdig>`_ - Linux system exploration and troubleshooting tool with first class support for containers.
- `TAPIR <https://github.com/tap-ir/tapir>`_ - Trustable Artifacts Parser for Incident Response is a multi-user, client/server, incident response framework based on the TAP project.
- `TheHive <https://strangebee.com/thehive/>`_ - Security incident response platform for SOCs and CERTs, integrated with MISP and Cortex.
- `UAC <https://github.com/tclahr/uac>`_ - A Live Response collection script for Incident Response that makes use of native binaries and tools to automate the collection of AIX, Android, ESXi, FreeBSD, Linux, macOS, NetBSD, NetScaler, OpenBSD and Solaris systems artifacts.
- `Untitled Goose Tool <https://github.com/cisagov/untitledgoosetool>`_ - A robust and flexible hunt and incident response tool that adds novel authentication and data gathering methods in order to run a full investigation against a customer’s Azure Active Directory (AzureAD), Azure, and M365 environments. Untitled Goose Tool gathers additional telemetry from Microsoft Defender for Endpoint (MDE) and Defender for Internet of Things (IoT) (D4IoT).
- `Velociraptor <https://github.com/Velocidex/velociraptor>`_ - A tool for collecting host based state information using The Velociraptor Query Language (VQL) queries.

Logs and Timeline
-----------------

- `APT-Hunter <https://github.com/ahmedkhlief/APT-Hunter>`_ - Threat hunting in Windows event logs.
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
- `Minidump <https://github.com/skelsec/minidump>`_ - Python library to parse Microsoft minidump files.
- `Mquire <https://github.com/trailofbits/mquire>`_ - Zero-dependency Linux memory forensics PoC — leverages kernel-embedded BTF and kallsyms for type-aware memory analysis without external debug info.
- `ProcDump-Linux <https://github.com/microsoft/ProcDump-Linux>`_ - Linux version of the Sysinternals ProcDump tool.
- `VolUtility <https://github.com/kevthehermit/VolUtility>`_ - Web interface for the Volatility framework.
- `Volatility <https://github.com/volatilityfoundation/volatility3>`_ - Volatility is the world's most widely used framework for extracting digital artifacts from volatile memory (RAM) samples. The extraction techniques are performed completely independent of the system being investigated but offer visibility into the runtime state of the system. The framework is intended to introduce people to the techniques and complexities associated with extracting digital artifacts from volatile memory samples and provide a platform for further work into this exciting area of research.
- `WinPmem <https://github.com/Velocidex/WinPmem>`_ - Memory acquisition driver and tool for Windows.

Mobile
------

- `ALEAPP <https://github.com/abrignoni/ALEAPP>`_ - Android Logs, Events and Protobuf Parser.
- `Andriller <https://github.com/den4uk/andriller>`_ - Android forensic toolkit that extracts and decodes data from devices and backups and cracks lockscreens.
- `Android Forensic Toolkit <https://code.google.com/archive/p/aft/>`_ - Allows you to extract SMS records, call history, photos, browsing history, and password from an Android phone.
- `Android backup extractor <https://github.com/nelenkov/android-backup-extractor>`_ - Utility to extract and repack Android backups created with adb backup (ICS+). Largely based on BackupManagerService.java from AOSP.
- `Androidqf <https://github.com/botherder/androidqf>`_ - Android Quick Forensics is a portable tool to simplify the acquisition of relevant forensic data from Android devices. It is the successor of Snoopdroid, re-written in Go and leveraging official adb binaries.
- `MVT <https://github.com/mvt-project/mvt>`_ - MVT is a forensic tool to look for signs of infection in smartphone devices.
- `Mem <https://github.com/MobileForensicsResearch/mem>`_ - Tool used for dumping memory from Android devices.
- `Snoopdroid <https://github.com/botherder/snoopdroid>`_ - Extract packages from an Android device.
- `WhatsApp Media Decrypt <https://github.com/ddz/whatsapp-media-decrypt>`_ - Decrypt WhatsApp encrypted media files.
- `WhatsApp Parser Toolset <https://github.com/B16f00t/whapa>`_ - WhatsApp forensics toolset.
- `iLEAPP <https://github.com/abrignoni/iLEAPP>`_ - iOS Logs, Events, And Plist Parser.
- `iOSbackup <https://github.com/avibrazil/iOSbackup>`_ - A Python 3 class that reads and extracts files from a password-encrypted iOS backup created by iTunes on Mac and Windows. Compatible with iOS 13.

Network Forensics
-----------------

- `CapTipper <https://github.com/omriher/CapTipper>`_ - A python tool to analyze, explore and revive HTTP malicious traffic.
- `Capsight <https://zerovectorlabs.github.io/capsight/>`_ - Browser-based PCAP analyzer with threat detection mapped to MITRE ATT&CK, attack-flow reconstruction, a network map and extraction of files and credentials.
- `Dnslog <https://github.com/stamparm/dnslog>`_ - Minimalistic DNS logging tool.
- `Dshell <https://github.com/USArmyResearchLab/Dshell>`_ - A network forensic analysis framework.
- `Fnet <https://fyfhcgch.github.io/Fnet/>`_ - CTF and network forensics toolkit that analyzes pcap captures and text logs to recover flags, credentials, files and decrypted traffic, with a local WebUI and a CLI.
- `Joy <https://github.com/cisco/joy>`_ - A package for capturing and analyzing network flow data and intraflow data, for network research, forensics, and security monitoring.
- `NFStream <https://github.com/nfstream/nfstream>`_ - Flexible network data analysis framework.
- `Netcap <https://github.com/dreadl0ck/netcap>`_ - Framework for secure and scalable network traffic analysis.
- `NetworkMiner <http://www.netresec.com/?page=NetworkMiner>`_ - A Network Forensic Analysis Tool (NFAT).
- `Nfdump <https://github.com/phaag/nfdump>`_ - NetFlow and IPFIX collection and processing tools.
- `PCredz <https://github.com/lgandx/PCredz>`_ - Extracts credentials, hashes and card numbers from a pcap file or a live interface.
- `Passivedns <https://github.com/gamelinux/passivedns>`_ - A network sniffer that logs all DNS server replies for use in a passive DNS setup.
- `Tcpflow <https://github.com/simsong/tcpflow>`_ - TCP/IP flow demultiplexer that reconstructs data streams.

Hardware Hacking
================

- `Amodem <https://github.com/romanz/amodem>`_ - Audio MODEM Communication Library in Python.
- `Bash Bunny Payloads <https://github.com/hak5/bashbunny-payloads>`_ - Official payload repository for the Hak5 Bash Bunny.
- `Bus Pirate <https://buspirate.com>`_ - Open hardware multi-tool that talks to chips over I2C, SPI, UART, 1-Wire and other buses.
- `Can-utils <https://github.com/linux-can/can-utils>`_ - Linux SocketCAN user space utilities for the CAN bus.
- `ChipWhisperer <https://github.com/newaetech/chipwhisperer>`_ - Toolchain for side-channel power analysis and glitching attacks.
- `Flipper Zero firmware <https://github.com/flipperdevices/flipperzero-firmware>`_ - Firmware of the Flipper Zero multi-tool for radio, RFID, NFC, infrared and hardware hacking.
- `GNU Radio <https://www.gnuradio.org>`_ - Software radio toolkit to build signal processing flowgraphs.
- `Glasgow <https://github.com/GlasgowEmbedded/glasgow>`_ - Multi-purpose hardware tool for exploring and debugging digital electronics.
- `HackRF <https://greatscottgadgets.com/hackrf/>`_ - Open source software defined radio peripheral, with host tools and firmware.
- `Inception <https://github.com/carmaa/inception>`_ - Physical memory manipulation and hacking through PCI-based DMA.
- `JTAGulator <https://grandideastudio.com/jtagulator/>`_ - Open hardware tool that identifies JTAG and UART pins on a target board.
- `Kbd-audio <https://github.com/ggerganov/kbd-audio>`_ - Tools for capturing and analysing keyboard input paired with microphone capture.
- `LimeSDR-Mini <https://github.com/myriadrf/LimeSDR-Mini>`_ - The LimeSDR-Mini board provides a hardware platform for developing and prototyping high-performance and logic-intensive digital and RF designs using Altera’s MAX10 FPGA and Lime Microsystems transceiver.
- `NSA-B-GONE <https://github.com/zakqwy/NSA-B-GONE>`_ - Thinkpad X220 board that disconnects the webcam and microphone data lines.
- `OpenOCD <https://openocd.org>`_ - On-chip debugger to program and debug embedded targets over JTAG and SWD.
- `P4wnP1 <https://github.com/RoganDawes/P4wnP1>`_ - Customizable USB attack platform based on the Raspberry Pi Zero.
- `PCILeech <https://github.com/ufrisk/pcileech>`_ - Direct Memory Access (DMA) attack software over PCIe hardware.
- `Proxmark3 <https://github.com/RfidResearchGroup/proxmark3>`_ - RFID and NFC research toolkit, Iceman fork.
- `RTL-SDR <https://osmocom.org/projects/rtl-sdr/wiki>`_ - Drivers and tools that turn cheap RTL2832U DVB-T dongles into SDR receivers.
- `Rtl_433 <https://github.com/merbanan/rtl_433>`_ - Decodes radio transmissions from devices on the ISM bands with an RTL-SDR.
- `SavvyCAN <https://github.com/collin80/SavvyCAN>`_ - Cross-platform CAN bus reverse engineering and capture tool.
- `USB Rubber Ducky Payloads <https://github.com/hak5/usbrubberducky-payloads>`_ - Official payload repository for the Hak5 USB Rubber Ducky.
- `Ubertooth <https://github.com/greatscottgadgets/ubertooth>`_ - Open source 2.4 GHz wireless development platform for Bluetooth experimentation.
- `Universal Radio Hacker <https://github.com/jopohl/urh>`_ - Investigates wireless protocols with SDRs: demodulation, decoding, simulation and fuzzing.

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
- `CUPSpot <https://github.com/referefref/cupspot-2024-47177>`_ - Honeypot that advertises a fake CUPS printer and logs exploitation attempts of CVE-2024-47177 (FoomaticRIPCommandLine command injection).
- `Cowrie <https://www.cowrie.org>`_ - SSH honeypot, based on Kippo.
- `DECEIVE <https://github.com/splunk/DECEIVE>`_ - DECeption with Evaluative Integrated Validation Engine (DECEIVE): Let an LLM do all the hard honeypot work!
- `Dionaea <https://github.com/DinoTools/dionaea>`_ - Honeypot designed to trap malware.
- `ESPot <https://github.com/mycert/ESPot>`_ - An Elasticsearch honeypot written in NodeJS, to capture every attempts to exploit CVE-2014-3120.
- `Elastichoney <https://github.com/jordan-wright/elastichoney>`_ - A Simple Elasticsearch Honeypot.
- `Endlessh <https://github.com/skeeto/endlessh>`_ - An SSH tarpit that very slowly sends an endless, random SSH banner. It keeps SSH clients locked up for hours or even days at a time. The purpose is to put your real SSH server on another port and then let the script kiddies get stuck in this tarpit instead of bothering a real server.
- `FaPro <https://github.com/fofapro/fapro>`_ - Fake protocol server, a multi-protocol honeypot.
- `Glutton <https://github.com/mushorg/glutton>`_ - All eating honeypot.
- `Heralding <https://github.com/johnnykv/heralding>`_ - Sometimes you just want a simple honeypot that collects credentials, nothing more. Heralding is that honeypot! Currently the following protocols are supported: ftp, telnet, ssh, rdp, http, https, pop3, pop3s, imap, imaps, smtp, vnc, postgresql and socks5.
- `HonTel <https://github.com/stamparm/hontel>`_ - A Honeypot for Telnet service. Basically, it is a Python v2.x application emulating the service inside the chroot environment. Originally it has been designed to be run inside the Ubuntu/Debian environment, though it could be easily adapted to run inside any Linux environment.
- `HoneyPy <https://github.com/foospidy/HoneyPy>`_ - A low to medium interaction honeypot.
- `HoneyTrap <https://github.com/honeytrap/honeytrap>`_ - Advanced Honeypot framework.
- `Honeyd <http://www.honeyd.org>`_ - Create a virtual honeynet.
- `Honeypot <https://github.com/Shmakov/Honeypot>`_ - Low interaction honeypot that displays real time attacks.
- `Kippo <https://github.com/desaster/kippo>`_ - A medium interaction SSH honeypot designed to log brute force attacks and, most importantly, the entire shell interaction performed by the attacker.
- `Kotivahdit toolkit <https://github.com/kotivahdit/toolkit>`_ - Dependency-free honeypot traps: telnet and silent tarpits, web and Docker API traps, a detection-resistant LLM honeypot shim and a phishing watch on Certificate Transparency.
- `MTPot <https://github.com/Cymmetria/MTPot>`_ - Open Source Telnet Honeypot.
- `Mailoney <https://github.com/awhitehatter/mailoney>`_ - A SMTP Honeypot I wrote just to have fun learning Python.
- `MongoDB-HoneyProxy <https://github.com/Plazmaz/MongoDB-HoneyProxy>`_ - A honeypot proxy for mongodb. When run, this will proxy and log all traffic to a dummy mongodb server.
- `MysqlPot <https://github.com/schmalle/MysqlPot>`_ - A mysql honeypot, still very very early stage.
- `NoSQLPot <https://github.com/torque59/nosqlpot>`_ - The NoSQL Honeypot Framework.
- `OpenCanary <http://opencanary.org/>`_ - A daemon that runs several canary versions of services that alerts when a service is (ab)used.
- `SSH Honeypot <https://github.com/droberson/ssh-honeypot>`_ - Fake sshd that logs IP addresses, usernames and passwords.
- `SSH-Honey-Gateway <https://github.com/referefref/ssh-honey-gateway>`_ - SSH proxy that forwards connections using lure credentials to a honeypot and all others to the real server, logging every lure use.
- `Shiva <https://github.com/shiva-spampot/shiva>`_ - Spam Honeypot with Intelligent Virtual Analyzer, is an open but controlled relay Spam Honeypot (SpamPot), built on top of Lamson Python framework, with capability of collecting and analyzing all spam thrown at it.
- `Sshesame <https://github.com/jaksi/sshesame>`_ - SSH honeypot that lets anyone in and logs their activity.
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
- `Honeytokens as Code <https://github.com/Dradradre/honeytokens-as-code>`_ - MCP server, agent skill and CLI that let AI coding agents plant AWS canary keys and webhook honeytokens in repositories and alert when they are used.
- `Kippo-graph <https://github.com/ikoniaris/kippo-graph>`_ - Visualize statistics from a Kippo SSH honeypot.
- `Koney <https://github.com/dynatrace-oss/koney>`_ - Koney is a Kubernetes operator that enables you to define so-called deception policies for your cluster. Koney automates the setup, rotation, and teardown of honeytokens and fake API endpoints, and uses eBPF to detect, log, and forward alerts when your traps have been accessed.
- `Lure <https://silentmesh.me/lure/>`_ - Plants fake credentials on a network and alerts when an attacker tries to use one, with a CLI, a local dashboard and an MCP server.
- `MHN <https://github.com/pwnlandia/mhn>`_ - Modern Honey Network: deploys and manages honeypots and collects their data.
- `Maildb <https://github.com/kevthehermit/Maildb>`_ - Python Web App to Parse and Track Email and http Pcap Files.
- `Mnemosyne <https://github.com/johnnykv/mnemosyne>`_ - A normalizer for honeypot data; supports Dionaea.
- `OWASP-Honeypot <https://github.com/zdresearch/OWASP-Honeypot>`_ - An open source software in Python language which designed for creating honeypot and honeynet in an easy and secure way.
- `Sinon <https://github.com/referefref/sinon>`_ - Automated burn-in of Windows deception hosts: simulates user activity, generates content with AI and plants lures such as credentials, SSH keys and API keys.
- `SpamScope <https://github.com/SpamScope/spamscope>`_ - Fast Advanced Spam Analysis Tool.
- `T-Pot <https://github.com/dtag-dev-sec/tpotce>`_ - The All In One Honeypot Platform.
- `Tango <https://github.com/aplura/Tango>`_ - Honeypot Intelligence with Splunk.
- `decoy-kit <https://falsetrailhq.github.io/decoy-kit/>`_ - Generates inert decoy files such as .env, kubeconfig, MCP config, git and npm credentials and SSH config that alert on a domain you control, with a self-hosted listener.

Web Applications
----------------

- `Basic-auth-pot <https://github.com/bjeborn/basic-auth-pot>`_ - HTTP Basic Authentication honeyPot.
- `CitrixHoneypot <https://github.com/MalwareTech/CitrixHoneypot>`_ - Detect and log CVE-2019-19781 scan and exploitation attempts.
- `Django-admin-honeypot <https://github.com/dmpayton/django-admin-honeypot>`_ - A fake Django admin login screen to log and notify admins of attempted unauthorized access.
- `Galah <https://github.com/0x4D31/galah>`_ - LLM-powered web honeypot that answers arbitrary HTTP requests.
- `Glastopf <https://github.com/mushorg/glastopf>`_ - Web Application Honeypot.
- `HellPot <https://github.com/yunginnanet/HellPot>`_ - HTTP tarpit that punishes unruly bots with endless content.
- `HonnyPotter <https://github.com/MartinIngesen/HonnyPotter>`_ - A WordPress login honeypot for collection and analysis of failed login attempts.
- `Krawl <https://github.com/BlessedRebuS/Krawl>`_ - Web deception server that creates fake vulnerable applications to trap crawlers and attackers.
- `Log4Pot <https://github.com/thomaspatzke/Log4Pot>`_ - A honeypot for the Log4Shell vulnerability (CVE-2021-44228).
- `NemesIIS Honeypot <https://github.com/gncnpk/nemesiis-honeypot>`_ - Low-interaction honeypot emulating Windows IIS 10.0 that logs NemesIIS (CVE-2026-142748), IIS2Bleed and related exploitation attempts.
- `Nodepot <https://github.com/schmalle/Nodepot>`_ - A nodejs web application honeypot.
- `OpenAIPot <https://github.com/referefref/OpenAIPot>`_ - OpenAI API compatible honeypot gateway that detects the use of lure API keys, logs attackers and answers them with deceptive content.
- `Phpmyadmin_honeypot <https://github.com/gfoss/phpmyadmin_honeypot>`_ - A simple and effective phpMyAdmin honeypot.
- `Servletpot <https://github.com/schmalle/servletpot>`_ - Web application Honeypot.
- `Shadow Daemon <https://shadowd.zecure.org>`_ - A modular Web Application Firewall / High-Interaction Honeypot for PHP, Perl & Python apps.
- `Smart-honeypot <https://github.com/freak3dot/smart-honeypot>`_ - PHP Script demonstrating a smart honey pot.
- `Snare <https://github.com/mushorg/snare>`_ - Super Next generation Advanced Reactive honEypot
- `StrutsHoneypot <https://github.com/Cymmetria/StrutsHoneypot>`_ - Struts Apache 2 based honeypot as well as a detection module for Apache 2 servers.
- `Tanner <https://github.com/mushorg/tanner>`_ - A remote data analysis and classification service to evaluate HTTP requests and composing the response then served by SNARE. TANNER uses multiple application vulnerability type emulation techniques when providing responses for SNARE. In addition, TANNER provides Dorks for SNARE powering its luring capabilities.
- `TuringPot <https://github.com/tracebit-com/turingpot>`_ - Web honeypot that spots autonomous AI offensive agents by timing how fast visitors solve its puzzles, logging source IPs and JA4 fingerprints.
- `Wordpot <https://github.com/gbrindisi/wordpot>`_ - A WordPress Honeypot.
- `Wp-smart-honeypot <https://github.com/freak3dot/wp-smart-honeypot>`_ - WordPress plugin to reduce comment spam with a smarter honeypot.
- `sanadamaru <https://github.com/mamorune-com/sanadamaru>`_ - Dependency-free honeypot middleware for Python ASGI and WSGI web apps that serves decoy paths with marked bait keys and logs whoever touches them.

Malware Analysis
================

Detection and YARA
------------------

- `Arya <https://github.com/claroty/arya>`_ - The Reverse YARA is a unique tool that produces pseudo-malicious files meant to trigger YARA rules. You can think of it like a reverse YARA because it does exactly the opposite - it creates files that matches your rules.
- `BASS <https://github.com/Cisco-Talos/BASS>`_ - BASS Automated Signature Synthesizer.
- `Cobaltstrike <https://github.com/Te-k/cobaltstrike>`_ - Code and yara rules to detect and analyze Cobalt Strike.
- `Hollows Hunter <https://github.com/hasherezade/hollows_hunter>`_ - Scans running processes for implants: replaced PEs, shellcode, hooks and in-memory patches.
- `Kraken <https://github.com/botherder/kraken>`_ - Cross-platform Yara scanner written in Go.
- `Magento-malware-scanner <https://github.com/gwillem/magento-malware-scanner>`_ - A collection of rules and samples to detect Magento malware.
- `Mquery <https://github.com/CERT-Polska/mquery>`_ - YARA malware query accelerator (web frontend).
- `Plyara <https://github.com/plyara/plyara>`_ - Parse YARA rules and operate over them more easily.
- `Signature-base <https://github.com/Neo23x0/signature-base>`_ - YARA signatures and IOCs by Florian Roth.
- `Tlsh <https://github.com/trendmicro/tlsh>`_ - Trend Micro Locality Sensitive Hash is a fuzzy matching library. Given a byte stream with a minimum length of 50 bytes TLSH generates a hash value which can be used for similarity comparisons. Similar objects will have similar hash values which allows for the detection of similar objects by comparing their hash values. Note that the byte stream should have a sufficient amount of complexity. For example, a byte stream of identical bytes will not generate a hash value.
- `YARA-X <https://github.com/VirusTotal/yara-x>`_ - Rewrite of YARA in Rust, faster and safer.
- `Yara <http://virustotal.github.io/yara/>`_ - Identify and classify malware samples.
- `Yara-Rules <https://github.com/Yara-Rules/rules>`_ - Community repository of YARA rules.
- `YaraHunter <https://github.com/deepfence/YaraHunter>`_ - Malware scanner for cloud-native environments, in CI/CD and at runtime.
- `Yobi <https://github.com/imp0rtp3/Yobi>`_ - Yara Based Detection Engine for web browsers.
- `yarGen <https://github.com/Neo23x0/yarGen>`_ - Generates YARA rules from malware samples.

Dynamic Analysis
----------------

- `API Monitor <https://www.rohitab.com/apimonitor>`_ - Monitors and displays the Win32 API calls made by applications and services.
- `Assemblyline <https://cybercentrecanada.github.io/assemblyline4_docs/>`_ - Scalable file triage and malware analysis framework that integrates dozens of analysis services, antivirus engines and sandboxes.
- `Box-js <https://github.com/CapacitorSet/box-js>`_ - Sandbox for studying JavaScript malware.
- `CAPEv2 <https://github.com/kevoreilly/CAPEv2>`_ - Malware Configuration And Payload Extraction.
- `Cuckoo Sandbox <http://www.cuckoosandbox.org>`_ - An automated dynamic malware analysis system.
- `CuckooDroid <https://github.com/idanr1986/cuckoo-droid>`_ - Automated Android Malware Analysis with Cuckoo Sandbox.
- `DRAKVUF <https://github.com/tklengyel/drakvuf>`_ - Virtualization-based agentless black-box binary analysis.
- `DRAKVUF Sandbox <https://github.com/CERT-Polska/drakvuf-sandbox>`_ - DRAKVUF Sandbox is an automated black-box malware analysis system with DRAKVUF engine under the hood, which does not require an agent on guest OS.
- `DroidBox <https://github.com/pjlantz/droidbox>`_ - Dynamic analysis of Android apps.
- `Hooker <https://github.com/AndroidHooker/hooker>`_ - An opensource project for dynamic analyses of Android applications.
- `Inspeckage <https://github.com/ac-pm/Inspeckage>`_ - Android Package Inspector - dynamic analysis with api hooks, start unexported activities and more.
- `Jsunpack-n <https://github.com/urule99/jsunpack-n>`_ - Emulates browser functionality when visiting a URL.
- `LiSa <https://github.com/danieluhricek/LiSa>`_ - Sandbox for automated Linux malware analysis.
- `Malzilla <http://malzilla.sourceforge.net>`_ - Web pages that contain exploits often use a series of redirects and obfuscated code to make it more difficult for somebody to follow. MalZilla is a useful program for use in exploring malicious pages. It allows you to choose your own user agent and referrer, and has the ability to use proxies. It shows you the full source of webpages and all the HTTP headers. It gives you various decoders to try and deobfuscate javascript aswell.
- `Noriben <https://github.com/Rurik/Noriben>`_ - Portable, simple malware analysis sandbox based on Procmon.
- `Pe-sieve <https://github.com/hasherezade/pe-sieve>`_ - Scans a running process to detect and dump injected or modified PE modules and shellcode.
- `PyWinSandbox <https://github.com/karkason/pywinsandbox>`_ - Python Windows Sandbox library. Create a new Windows Sandbox machine, control it with a simple RPyC interface.
- `System Informer <https://systeminformer.com>`_ - Process, service and system monitor for Windows, formerly Process Hacker, to inspect processes, handles, memory and network activity.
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
- `VMCloak <https://github.com/hatching/vmcloak>`_ - Automated virtual machine generation and cloaking for Cuckoo Sandbox.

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
- `theZoo <https://github.com/ytisf/theZoo>`_ - Repository of live malware samples for analysis and research.
- `vx-underground <https://vx-underground.org>`_ - Large collection of malware source code, samples and papers.

Static Analysis
---------------

- `Aa-tools <https://github.com/JPCERTCC/aa-tools>`_ - Artifact analysis tools by JPCERT/CC Analysis Center.
- `Androwarn <https://github.com/maaaaz/androwarn/>`_ - Detect and warn the user about potential malicious behaviours developed by an Android application.
- `CAPA <https://github.com/fireeye/capa>`_ - The FLARE team's open-source tool to identify capabilities in executable files.
- `CFGScanDroid <https://github.com/douggard/CFGScanDroid>`_ - Control Flow Graph Scanning for Android.
- `CobaltStrikeParser <https://github.com/Sentinel-One/CobaltStrikeParser>`_ - Python parser for CobaltStrike Beacon's configuration.
- `CyberChef <https://gchq.github.io/CyberChef/>`_ - The Cyber Swiss Army Knife: a web app for encoding, decoding, encryption, compression and data analysis.
- `Detect It Easy <https://github.com/horsicq/Detect-It-Easy>`_ - Program for determining types of files: compilers, packers and protectors.
- `Didier Stevens Suite <https://github.com/DidierStevens/DidierStevensSuite>`_ - Didier Stevens' tools for analysing malicious documents, PDFs and other files.
- `DroidDetective <https://github.com/user1342/DroidDetective>`_ - Classifies Android APKs as malicious or benign with a machine learning model trained on their permissions.
- `FSquaDRA <https://github.com/zyrikby/FSquaDRA>`_ - Fast detection of repackaged Android applications based on the comparison of resource files included into the package.
- `Floss <https://github.com/fireeye/flare-floss>`_ - FireEye Labs Obfuscated String Solver. Automatically extract obfuscated strings from malware.
- `Irma <https://github.com/quarkslab/irma>`_ - IRMA is an asynchronous & customizable analysis system for suspicious files.
- `Laika BOSS <https://github.com/lmco/laikaboss>`_ - Object scanning system that recursively extracts and analyses files.
- `Maldrolyzer <https://github.com/maldroid/maldrolyzer>`_ - Simple framework to extract "actionable" data from Android malware (C&Cs, phone numbers, etc).
- `Manalyze <https://github.com/JusticeRage/Manalyze>`_ - Static analyzer for PE executables.
- `Nauz File Detector <https://github.com/horsicq/Nauz-File-Detector>`_ - Detects linkers, compilers and tools used to build executables.
- `Oletools <https://github.com/decalage2/oletools>`_ - Python tools to analyze MS OLE2 and Office documents, including VBA macros.
- `PE-bear <https://github.com/hasherezade/pe-bear>`_ - Multiplatform reversing tool for PE files.
- `PEfile <https://github.com/erocarrera/pefile>`_ - Read and work with Portable Executable (aka PE) files.
- `PEview <http://wjradburn.com/software/>`_ - A quick and easy way to view the structure and content of 32-bit Portable Executable (PE) and Component Object File Format (COFF) files.
- `Pdfminer <https://euske.github.io/pdfminer/>`_ - A tool for extracting information from PDF documents.
- `Peepdf <http://eternal-todo.com/tools/peepdf-pdf-analysis-tool>`_ - A Python tool to explore PDF files in order to find out if the file can be harmful or not. The aim of this tool is to provide all the necessary components that a security researcher could need in a PDF analysis without using 3 or 4 tools to make all the tasks.
- `PortEx <https://github.com/struppigel/PortEx>`_ - Java library to analyse PE files, with focus on malware analysis and malformations.
- `PyPDF2 <https://pypdf.readthedocs.io/>`_ - A utility to read and write PDFs with Python.
- `Pybeacon <https://github.com/nccgroup/pybeacon>`_ - A collection of scripts for dealing with Cobalt Strike beacons in Python.
- `Qu1cksc0pe <https://github.com/CYB3RMX/Qu1cksc0pe>`_ - All-in-one malware analysis tool.
- `Quark-engine <https://github.com/quark-engine/quark-engine>`_ - A trust-worthy, practical tool that's ready to boost up your malware reverse engineering.
- `Stoq <https://stoq.punchcyber.com/>`_ - An open source framework for enterprise level automated analysis.
- `Strelka <https://github.com/target/strelka>`_ - Real-time, container-based file scanning at enterprise scale.
- `ViperMonkey <https://github.com/decalage2/ViperMonkey>`_ - VBA parser and emulation engine to analyse malicious macros.
- `XLMMacroDeobfuscator <https://github.com/DissectMalware/XLMMacroDeobfuscator>`_ - Extracts and deobfuscates Excel 4.0 (XLM) macros.

Network
=======

- `Mr.SIP <https://github.com/meliht/Mr.SIP>`_ - SIP security assessment framework for VoIP.

Capture
-------

- `Arkime <https://arkime.com>`_ - Arkime (formerly Moloch) is an open source, large scale, full packet capturing, indexing and database system.
- `Cloud-pcap <https://github.com/thepacketgeek/cloud-pcap>`_ - Web PCAP storage and analytics.
- `Dnscap <https://www.dns-oarc.net/tools/dnscap>`_ - Network capture utility designed specifically for DNS traffic.
- `Fatt <https://github.com/0x4D31/fatt>`_ - A pyshark based script for extracting network metadata and fingerprints from pcap files and live network traffic.
- `Justniffer <http://justniffer.sourceforge.net/>`_ - Just A Network TCP Packet Sniffer. Justniffer is a network protocol analyzer that captures network traffic and produces logs in a customized way, can emulate Apache web server log files, track response times and extract all "intercepted" files from the HTTP traffic.
- `Netsniff-ng <http://netsniff-ng.org>`_ - A Swiss army knife for your daily Linux network plumbing.
- `Ngrep <https://github.com/jpr5/ngrep>`_ - Grep applied to the network layer: matches regular or hex expressions against packet payloads.
- `OpenFPC <http://www.openfpc.org>`_ - OpenFPC is a set of scripts that combine to provide a lightweight full-packet network traffic recorder and buffering tool. Its design goal is to allow non-expert users to deploy a distributed network traffic recorder on COTS hardware while integrating into existing alert and log tools.
- `Openli <https://github.com/wanduow/openli>`_ - Open Source ETSI compliant Lawful Intercept software.
- `PCAPdroid <https://github.com/emanuele-f/PCAPdroid>`_ - No-root network monitor, firewall and PCAP dumper for Android.
- `PF_RING <http://www.ntop.org/products/packet-capture/pf_ring/>`_ - PF_RING™ is a Linux kernel module and user-space framework that allows you to process packets at high-rates while providing you a consistent API for packet processing applications.
- `Pcapy <https://www.coresecurity.com/corelabs-research/open-source-tools/pcapy>`_ - A Python extension module that interfaces with the libpcap packet capture library. Pcapy enables python scripts to capture packets on the network. Pcapy is highly effective when used in conjunction with a packet-handling package such as Impacket, which is a collection of Python classes for constructing and dissecting network packets.
- `Pynids <https://jon.oberheide.org/pynids/>`_ - A python wrapper for libnids, a Network Intrusion Detection System library offering sniffing, IP defragmentation, TCP stream reassembly and TCP port scan detection. Let your own python routines examine network conversations.
- `Pypcap <https://github.com/dugsong/pypcap>`_ - This is a simplified object-oriented Python wrapper for libpcap.
- `Sniffglue <https://github.com/kpcyrd/sniffglue>`_ - Secure multithreaded packet sniffer.
- `Tcpdump <https://www.tcpdump.org>`_ - Command-line packet analyzer.
- `Termshark <https://github.com/gcla/termshark>`_ - A terminal UI for tshark, inspired by Wireshark.
- `USBPcap <https://github.com/desowin/usbpcap>`_ - USB packet capture for Windows.
- `WebPcap <https://github.com/sparrowprince/WebPcap>`_ - A web-based packet analyzer (client/server architecture). Useful for analyzing distributed applications or embedded devices.
- `Winshark <https://github.com/airbus-cert/Winshark>`_ - A wireshark plugin to instrument ETW.
- `Wireshark <https://www.wireshark.org>`_ - A free and open-source packet analyzer.
- `Zui <https://github.com/superdb/zui>`_ - Desktop application to explore and search pcaps and structured logs.

IDS and Monitoring
------------------

- `EveBox <https://github.com/jasonish/evebox>`_ - A web based Suricata "eve" event viewer for Elastic Search.
- `Maltrail <https://github.com/stamparm/maltrail>`_ - Malicious traffic detection system based on public blacklists and heuristics.
- `Mercury <https://github.com/cisco/mercury>`_ - Network metadata capture and analysis, with TLS and protocol fingerprinting.
- `Nidan <https://github.com/michelep/Nidan>`_ - An active network monitor tool.
- `Ntopng <https://www.ntop.org>`_ - Web-based network traffic monitoring tool.
- `Pytbull <https://pytbull.sourceforge.io/>`_ - A python based flexible IDS/IPS testing framework.
- `RITA <https://github.com/activecm/rita>`_ - Real Intelligence Threat Analytics: detects beaconing and C2 in network traffic from Zeek logs.
- `Scirius <https://github.com/StamusNetworks/scirius/>`_ - A web application for Suricata ruleset management.
- `Sguil <http://bammv.github.io/sguil/index.html>`_ - Sguil (pronounced sgweel) is built by network security analysts for network security analysts. Sguil's main component is an intuitive GUI that provides access to realtime events, session data, and raw packet captures.
- `Sniffnet <https://github.com/GyulyVGC/sniffnet>`_ - Cross-platform application to monitor network traffic.
- `Snort <https://www.snort.org>`_ - Open source network intrusion prevention system.
- `Suricata <https://suricata.io>`_ - High performance network IDS, IPS and network security monitoring engine.
- `Zeek <https://zeek.org>`_ - A powerful network analysis framework that is much different from the typical IDS you may know (formerly Bro).

Packet Crafting
---------------

- `Construct <http://construct.readthedocs.org>`_ - Declarative data structures for python that allow symmetric parsing and building.
- `Dpkt <https://github.com/kbandla/dpkt>`_ - Fast, simple packet creation / parsing, with definitions for the basic TCP/IP protocols.
- `Hping3 <https://github.com/antirez/hping>`_ - Command-line oriented TCP/IP packet assembler and analyzer.
- `Libdnet <https://github.com/dugsong/libdnet>`_ - Provides a simplified, portable interface to several low-level networking routines, including network address manipulation, kernel arp cache and route table lookup and manipulation, network firewalling, network interface lookup and manipulation, IP tunnelling, and raw IP packet and Ethernet frame transmission.
- `Libtins <https://github.com/mfontanini/libtins>`_ - C++ library for sniffing and crafting network packets.
- `PcapPlusPlus <https://github.com/seladb/PcapPlusPlus>`_ - C++ library for capturing, parsing and crafting network packets.
- `Pig <https://github.com/rafael-santiago/pig>`_ - A Linux packet crafting tool.
- `Scapy <http://www.secdev.org/projects/scapy/>`_ - A python-based interactive packet manipulation program & library.
- `Socat <http://www.dest-unreach.org/socat/>`_ - Multipurpose relay for bidirectional data transfer between two independent channels.
- `Tcpreplay <https://github.com/appneta/tcpreplay>`_ - Edits and replays captured network traffic at arbitrary speeds.
- `WinDivert <https://github.com/basil00/WinDivert>`_ - Windows user-mode packet capture and diversion.

OSINT
=====

- `ASN <https://github.com/nitefood/asn>`_ - ASN, BGP, IP reputation and geolocation lookups and network reconnaissance from the command line.
- `Blackbird <https://github.com/antoniaci/blackbird>`_ - Searches accounts by username or email across hundreds of sites.
- `CertGraph <https://github.com/lanrat/certgraph>`_ - Crawls the graph of certificate alternate names.
- `Cr3dOv3r <https://github.com/D4Vinci/Cr3dOv3r>`_ - Checks credential reuse of leaked credentials across websites.
- `Creepy <http://www.geocreepy.com>`_ - A geolocation OSINT tool.
- `CrossLinked <https://github.com/m8sec/CrossLinked>`_ - Extracts employee names from LinkedIn through search engine scraping.
- `Darkdump <https://github.com/josh0xA/darkdump>`_ - Search and scrape the deep web for OSINT.
- `Datasploit <https://github.com/dvopsway/datasploit>`_ - A tool to perform various OSINT techniques, aggregate all the raw data, visualise it on a dashboard, and facilitate alerting and monitoring on the data.
- `Email2phonenumber <https://github.com/martinvigo/email2phonenumber>`_ - Obtains a target's phone number from an email address.
- `ExifLooter <https://github.com/aydinnyunus/exifLooter>`_ - Finds geolocation data in images.
- `FOCA <https://github.com/ElevenPaths/FOCA>`_ - Finds metadata and hidden information in documents published on websites.
- `GHunt <https://github.com/mxrch/GHunt>`_ - Offensive Google framework to investigate Google accounts.
- `GeoIntel <https://github.com/atiilla/GeoIntel>`_ - Locates where photos were taken using AI.
- `H8mail <https://github.com/khast3x/h8mail>`_ - Email OSINT and breach hunting tool that queries breach and reconnaissance services.
- `Holehe <https://github.com/megadose/holehe>`_ - Checks whether an email address is registered on many sites.
- `Instagram Monitor <https://github.com/misiektoja/instagram_monitor>`_ - Tracks Instagram users' activities, followers and profile changes.
- `Leaker <https://github.com/vflame6/leaker>`_ - Searches leak databases for credentials exposed by an email, username, domain, keyword or phone number.
- `Linkedin2username <https://github.com/initstring/linkedin2username>`_ - Generates username lists for companies from LinkedIn.
- `Maigret <https://github.com/soxoj/maigret>`_ - Collects a dossier on a person by username from thousands of sites.
- `MailAccess <https://github.com/KatrielMoses/MailAccess>`_ - Email OSINT tool that checks registration on thousands of platforms.
- `Maltego <https://www.maltego.com/>`_ - Proprietary software for open source intelligence and forensics, from Paterva.
- `Mass_archive <https://github.com/motherboardgithub/mass_archive>`_ - A basic tool for pushing a web page to multiple archiving services at once.
- `Masto <https://github.com/C3n7ral051nt4g3ncy/Masto>`_ - An OSINT tool written in python to gather intelligence on Mastodon users and instances.
- `Metabigor <https://github.com/j3ssie/metabigor>`_ - OSINT tool that works without API keys.
- `Metagoofil <https://github.com/laramies/metagoofil>`_ - Metadata harvester.
- `NOX Framework <https://github.com/nox-project/nox-framework>`_ - OSINT and CTI framework for identity pivoting and risk analysis across many sources.
- `Omnibus <https://github.com/InQuest/omnibus>`_ - OSINT framework for collecting and managing intelligence on artifacts.
- `OnionScan <https://github.com/s-rah/onionscan>`_ - Tool for investigating Tor hidden services.
- `Operative-framework <https://github.com/graniet/operative-framework>`_ - This is a framework based on fingerprint action, this tool is used for get information on a website or a enterprise target with multiple modules (Viadeo search,Linkedin search, Reverse email whois, Reverse ip whois, SQL file forensics ...).
- `Osintgram <https://github.com/Datalux/Osintgram>`_ - OSINT tool for Instagram with an interactive shell to analyse any account by its nickname.
- `PhoneInfoga <https://github.com/sundowndev/phoneinfoga>`_ - Information gathering framework for international phone numbers.
- `Photon <https://github.com/s0md3v/Photon>`_ - Fast crawler designed for OSINT.
- `ScrapedIn <https://github.com/dchrastil/ScrapedIn>`_ - Scrapes LinkedIn without API restrictions for reconnaissance.
- `Seekr <https://github.com/seekr-osint/seekr>`_ - Multi-purpose OSINT toolkit with a web interface.
- `Sherlock <https://github.com/sherlock-project/sherlock>`_ - Hunts down social media accounts by username across hundreds of sites.
- `Shodan CLI <https://help.shodan.io/command-line-interface/0-installation>`_ - Official Python library and command-line client for the Shodan search engine.
- `Shodan-seeker <https://github.com/laincode/shodan-seeker>`_ - Command-line tool using Shodan API. Generates and downloads CSV results, diffing of historic scanning results, alerts and monitoring of specific ports/IPs, etc.
- `Sn0int <https://github.com/kpcyrd/sn0int>`_ - Semi-automatic OSINT framework and package manager.
- `Snoop <https://github.com/snooppr/snoop>`_ - OSINT tool that searches usernames across thousands of websites.
- `Social Analyzer <https://github.com/qeeqbox/social-analyzer>`_ - Finds a person's profiles across more than 1000 social networks and websites.
- `Socialscan <https://github.com/iojw/socialscan>`_ - Checks username and email usage on online platforms.
- `SpiderFoot <https://github.com/smicallef/spiderfoot>`_ - Automates OSINT collection so that you can focus on analysis.
- `TTSL <https://github.com/dchrastil/TTSL>`_ - Tool to scrape LinkedIn.
- `Telegram-nearby-map <https://github.com/tejado/telegram-nearby-map>`_ - Discovers the location of nearby Telegram users.
- `Telerecon <https://github.com/sockysec/Telerecon>`_ - Reconnaissance framework to investigate Telegram.
- `TheHarvester <http://www.edge-security.com/theharvester.php>`_ - E-mail, subdomain and people names harvester.
- `TorScrapper <https://github.com/scorelab/TorScrapper>`_ - Copy of Fresh Onions is an open source TOR spider / hidden service onion crawler.
- `Toutatis <https://github.com/megadose/toutatis>`_ - Extracts information such as emails and phone numbers from Instagram accounts.
- `Trape <https://github.com/jofpin/trape>`_ - People tracker on the internet for OSINT research.
- `Twint <https://github.com/twintproject/twint>`_ - Twitter scraping tool that does not use the Twitter API.
- `Urlhunter <https://github.com/utkusen/urlhunter>`_ - Searches URLs exposed through shortener services.
- `Waybackpack <https://github.com/jsvine/waybackpack>`_ - Downloads the entire Wayback Machine archive for a given URL.
- `WhatBreach <https://github.com/Ekultek/WhatBreach>`_ - Finds breached emails, databases and pastes.
- `WhatsMyName <https://github.com/WebBreacher/WhatsMyName>`_ - Data set and tool to enumerate usernames across hundreds of websites.
- `pwnedOrNot <https://github.com/thewhiteh4t/pwnedOrNot>`_ - Finds passwords of compromised email addresses.

Penetration Testing
===================

Active Directory
----------------

- `AADInternals <https://github.com/Gerenios/AADInternals>`_ - AADInternals PowerShell module for administering Azure AD and Office 365.
- `AD Miner <https://github.com/AD-Security/AD_Miner>`_ - Active Directory audit tool that queries the BloodHound database to find weaknesses.
- `ADACLScanner <https://github.com/canix1/ADACLScanner>`_ - Scans Active Directory ACLs and creates reports.
- `ADCollector <https://github.com/dev-2null/ADCollector>`_ - Extracts information from Active Directory for attack and defense.
- `ADFSDump <https://github.com/mandiant/ADFSDump>`_ - A C# tool to dump all sorts of goodies from AD FS.
- `ADRecon <https://github.com/adrecon/ADRecon>`_ - Gathers information about Active Directory and generates a report on its security posture.
- `Adalanche <https://github.com/lkarlslund/Adalanche>`_ - Attack graph visualizer and explorer for Active Directory.
- `Adidnsdump <https://github.com/dirkjanm/adidnsdump>`_ - Dumps Active Directory integrated DNS records as any authenticated user.
- `BloodHound <https://github.com/SpecterOps/BloodHound>`_ - Uses graph theory to reveal hidden relationships and attack paths in Active Directory and Entra ID.
- `BloodHound.py <https://github.com/dirkjanm/BloodHound.py>`_ - Python ingestor for BloodHound.
- `Certify <https://github.com/GhostPack/Certify>`_ - C# tool to enumerate and abuse misconfigurations in Active Directory Certificate Services.
- `Certipy <https://github.com/ly4k/Certipy>`_ - Tool to enumerate and abuse Active Directory Certificate Services.
- `Coercer <https://github.com/p0dalirius/Coercer>`_ - Coerces a Windows server to authenticate to an arbitrary machine through many RPC methods.
- `DSInternals <https://github.com/MichaelGrafnetter/DSInternals>`_ - PowerShell module to manipulate Active Directory internals: password hashes, DPAPI and more.
- `DomainPasswordSpray <https://github.com/dafthack/DomainPasswordSpray>`_ - Password spraying against Active Directory domain users.
- `Enum4linux-ng <https://github.com/cddmp/enum4linux-ng>`_ - Next-generation enumeration of information from Windows and Samba systems.
- `ForgeCert <https://github.com/GhostPack/ForgeCert>`_ - Forges certificates for any user with a compromised CA certificate (golden certificates).
- `GetVulnerableGPO <https://github.com/gpoguy/GetVulnerableGPO.git>`_ - PowerShell script to find 'vulnerable' security-related GPOs that should be hardended.
- `Impacket <https://github.com/fortra/impacket>`_ - Python classes and example tools for working with network protocols such as SMB, MSRPC, Kerberos and LDAP.
- `Inveigh <https://github.com/Kevin-Robertson/Inveigh>`_ - .NET IPv4/IPv6 machine-in-the-middle tool for penetration testers.
- `Kerbrute <https://github.com/ropnop/kerbrute>`_ - Brute-forces and enumerates valid Active Directory accounts through Kerberos pre-authentication.
- `Krbrelayx <https://github.com/dirkjanm/krbrelayx>`_ - Kerberos relaying and unconstrained delegation abuse toolkit.
- `LDAPmonitor <https://github.com/p0dalirius/LDAPmonitor>`_ - Monitors creation, deletion and changes of LDAP objects in real time.
- `Ldapdomaindump <https://github.com/dirkjanm/ldapdomaindump>`_ - Active Directory information dumper via LDAP.
- `Ldeep <https://github.com/franc-pentest/ldeep>`_ - In-depth LDAP enumeration utility.
- `Mitm6 <https://github.com/dirkjanm/mitm6>`_ - Pwns IPv4 networks by spoofing DHCPv6 and DNS replies over IPv6.
- `NetExec <https://github.com/Pennyw0rth/NetExec>`_ - Network service exploitation tool to assess large Active Directory networks, the maintained successor of CrackMapExec.
- `Orpheus <https://github.com/trustedsec/orpheus>`_ - Bypasses Kerberoasting detections by modifying KDC options and encryption types.
- `PKINITtools <https://github.com/dirkjanm/PKINITtools>`_ - Tools for Kerberos PKINIT and relaying to AD CS.
- `PSPKIAudit <https://github.com/GhostPack/PSPKIAudit>`_ - PowerShell toolkit to audit AD CS.
- `PetitPotam <https://github.com/topotam/PetitPotam>`_ - PoC to coerce Windows hosts to authenticate to other machines through MS-EFSRPC.
- `PlumHound <https://github.com/PlumHound/PlumHound>`_ - BloodHound reporting for blue and purple teams.
- `Pre2k <https://github.com/garrettfoster13/pre2k>`_ - Finds pre-Windows 2000 computer accounts that still use their default password.
- `PyWhisker <https://github.com/ShutdownRepo/pywhisker>`_ - Python version of Whisker for Shadow Credentials attacks.
- `RID Enum <https://github.com/trustedsec/ridenum>`_ - Null session RID cycling attack to enumerate domain users.
- `Responder <https://github.com/SpiderLabs/Responder>`_ - A LLMNR, NBT-NS and MDNS poisoner, with built-in HTTP/SMB/MSSQL/FTP/LDAP rogue authentication server supporting NTLMv1/NTLMv2/LMv2, Extended Security NTLMSSP and Basic HTTP authentication.
- `Rubeus <https://github.com/GhostPack/Rubeus>`_ - A C# toolset for raw Kerberos interaction and abuses.
- `RustHound <https://github.com/NH-RED-TEAM/RustHound>`_ - Active Directory data ingestor for BloodHound written in Rust.
- `SCCMHunter <https://github.com/garrettfoster13/sccmhunter>`_ - Finds, profiles and attacks SCCM assets in an Active Directory domain.
- `Sam-the-admin <https://github.com/WazeHell/sam-the-admin>`_ - Exploiting CVE-2021-42278 and CVE-2021-42287 to impersonate DA from standard domain user.
- `Sharefinder <https://github.com/vflame6/sharefinder>`_ - Enumerates SMB shares, permissions and files across Active Directory domains and forests with null, guest or authenticated sessions.
- `SharpDomainSpray <https://github.com/HunnicCyber/SharpDomainSpray>`_ - Basic password spraying tool for internal tests and red teaming.
- `SharpHound <https://github.com/SpecterOps/SharpHound>`_ - C# Data Collector for BloodHound
- `SharpShares <https://github.com/mitchmoser/SharpShares>`_ - Enumerates accessible network shares in a domain.
- `SharpView <https://github.com/tevora-threat/SharpView>`_ - C# implementation of PowerView.
- `Smbclient-ng <https://github.com/p0dalirius/smbclient-ng>`_ - Fast and user friendly way to interact with SMB shares.
- `SpoolSample <https://github.com/leechristensen/SpoolSample>`_ - Coerces Windows hosts to authenticate to other machines via the MS-RPRN interface.
- `Whisker <https://github.com/eladshamir/Whisker>`_ - Takes over Active Directory accounts through Shadow Credentials (msDS-KeyCredentialLink).
- `WinPwn <https://github.com/S3cur3Th1sSh1t/WinPwn>`_ - Automation for internal Windows penetration tests and Active Directory security.
- `bloodyAD <https://github.com/CravateRouge/bloodyAD>`_ - Active Directory privilege escalation framework.
- `linWinPwn <https://github.com/lefayjey/linWinPwn>`_ - Bash script that streamlines Active Directory enumeration and exploitation tools.
- `pyGPOAbuse <https://github.com/Hackndo/pyGPOAbuse>`_ - Python implementation of SharpGPOAbuse.
- `targetedKerberoast <https://github.com/ShutdownRepo/targetedKerberoast>`_ - Kerberoasting with ACL abuse capabilities.

Cloud and Containers
--------------------

- `AWSBucketDump <https://github.com/jordanpotti/AWSBucketDump>`_ - Looks for interesting files in S3 buckets.
- `AzureHound <https://github.com/SpecterOps/AzureHound>`_ - BloodHound data collector for Microsoft Entra ID and Azure.
- `CCAT <https://github.com/RhinoSecurityLabs/ccat>`_ - Cloud Container Attack Tool (CCAT) is a tool for testing security of container environments.
- `CDK <https://github.com/cdk-team/CDK>`_ - Security testing toolkit for Kubernetes, Docker and containerd: escapes, persistence, enumeration.
- `CloudFox <https://github.com/BishopFox/cloudfox>`_ - Finds exploitable attack paths in cloud infrastructure.
- `CloudScraper <https://github.com/jordanpotti/CloudScraper>`_ - Tool to enumerate targets in search of cloud resources. S3 Buckets, Azure Blobs, Digital Ocean Storage Space.
- `Cloudlist <https://github.com/projectdiscovery/cloudlist>`_ - Lists assets from multiple cloud providers.
- `Cloudy-kraken <https://github.com/Netflix-Skunkworks/cloudy-kraken>`_ - AWS Red Team Orchestration Framework.
- `DEEPCE <https://github.com/stealthcopter/deepce>`_ - Docker enumeration, privilege escalation and container escapes.
- `Dockerscan <https://github.com/cr0hn/dockerscan>`_ - Docker security scanner and attack tool.
- `Dorothy <https://github.com/elastic/dorothy>`_ - A tool to help security teams test their monitoring and detection capabilities for their Okta environment. Dorothy has several modules to simulate actions that an attacker might take while operating in an Okta environment and actions that security teams should be able to audit. The modules are mapped to the relevant MITRE ATT&CK® tactics, such as persistence, defense evasion, and discovery.
- `Enumerate-iam <https://github.com/andresriancho/enumerate-iam>`_ - Enumerates the permissions associated with a set of AWS credentials.
- `Gcpwn <https://github.com/NetSPI/gcpwn>`_ - Enumeration/exploit/analysis/download/etc pentesting framework for GCP; modeled like Pacu for AWS.
- `Gorsair <https://github.com/Ullaakut/Gorsair>`_ - Gorsair hacks its way into remote docker containers that expose their APIs.
- `GraphRunner <https://github.com/dafthack/GraphRunner>`_ - Post-exploitation toolset for the Microsoft Graph API.
- `IAMFinder <https://github.com/prisma-cloud/IAMFinder>`_ - Enumerates and finds users and IAM roles in a target AWS account. With only the AWS account number of the targeted account, IAMFinder is able to identify users and roles in that environment. Upon successfully identifying an IAM role, IAMFinder can also check if this role can be assumed anonymously.
- `IAMhounddog <https://github.com/VirtueSecurity/IAMhounddog>`_ - A tool to help pentesters quickly identify privileged principals and second-order privilege escalation opportunities in unfamiliar AWS accounts.
- `Kdigger <https://github.com/quarkslab/kdigger>`_ - Kubernetes container assessment and context discovery for penetration testing.
- `Kube-hunter <https://github.com/aquasecurity/kube-hunter>`_ - Hunt for security weaknesses in Kubernetes clusters.
- `Kubeletctl <https://github.com/cyberark/kubeletctl>`_ - Client for the kubelet API.
- `Kubestriker <https://github.com/vchinnipilli/kubestriker>`_ - Security auditing tool for Kubernetes.
- `KubiScan <https://github.com/cyberark/KubiScan>`_ - Scans Kubernetes clusters for risky permissions.
- `MFASweep <https://github.com/dafthack/MFASweep>`_ - Checks whether MFA is enabled on multiple Microsoft services.
- `MSOLSpray <https://github.com/dafthack/MSOLSpray>`_ - Password spraying against Microsoft Online accounts, reporting MFA, locked and disabled accounts.
- `MicroBurst <https://github.com/NetSPI/MicroBurst>`_ - PowerShell functions for assessing the security of Azure environments.
- `O365enum <https://github.com/gremwell/o365enum>`_ - Enumerates valid Office 365 usernames.
- `O365spray <https://github.com/0xZDH/o365spray>`_ - Username enumeration and password spraying against Microsoft 365.
- `PMapper <https://github.com/nccgroup/PMapper>`_ - Evaluates AWS IAM permissions and privilege escalation paths.
- `Pacu <https://github.com/RhinoSecurityLabs/pacu>`_ - AWS exploitation framework.
- `Peirates <https://github.com/inguardians/peirates>`_ - A Kubernetes penetration tool, enables an attacker to escalate privilege and pivot through a Kubernetes cluster. It automates known techniques to steal and collect service accounts, obtain further code execution, and gain control of the cluster.
- `PowerZure <https://github.com/hausec/PowerZure>`_ - PowerShell framework to assess Azure security.
- `PurplePanda <https://github.com/carlospolop/PurplePanda>`_ - This tool fetches resources from different cloud/saas applications focusing on permissions in order to identify privilege escalation paths and dangerous permissions in the cloud/saas configurations. Note that PurplePanda searches both privileges escalation paths within a platform and across platforms.
- `ROADtools <https://github.com/dirkjanm/ROADtools>`_ - Framework to interact with Microsoft Entra ID, with an offline exploration interface.
- `S3Scanner <https://github.com/sa7mon/S3Scanner>`_ - Finds misconfigured S3 buckets across S3-compatible providers.
- `SWAT <https://github.com/elastic/SWAT>`_ - Simple Workspace Attack Tool (SWAT) is a tool for simulating malicious behavior against Google Workspace in reference to the MITRE ATT&CK framework.
- `ScoutSuite <https://github.com/nccgroup/ScoutSuite>`_ - Multi-cloud security auditing tool for AWS, Azure, GCP, Alibaba Cloud and Oracle Cloud (successor of Scout2).
- `SkyArk <https://github.com/cyberark/SkyArk>`_ - Discovers and assesses the most privileged entities in Azure and AWS.
- `Stormspotter <https://github.com/Azure/Stormspotter>`_ - Graphs Azure and Entra ID objects for red teams.
- `Stratus Red Team <https://github.com/DataDog/stratus-red-team>`_ - Granular, actionable adversary emulation for the cloud.
- `TeamFiltration <https://github.com/Flangvik/TeamFiltration>`_ - Enumerates, sprays, exfiltrates and backdoors Microsoft 365 and Entra ID accounts.
- `TokenTactics <https://github.com/rvrsh3ll/TokenTactics>`_ - Azure JWT token manipulation toolset.
- `weirdAAL <https://github.com/carnal0wnage/weirdAAL>`_ - AWS attack library.

Command and Control
-------------------

- `AdaptixC2 <https://github.com/Adaptix-Framework/AdaptixC2>`_ - Extensible post-exploitation and adversarial emulation framework for penetration testers.
- `Apollo <https://github.com/MythicAgents/Apollo>`_ - Mythic C2 agent for Windows written in C#.
- `Brute Ratel C4 <https://bruteratel.com>`_ - Commercial command and control framework for red teams and adversary simulation.
- `Covenant <https://github.com/cobbr/Covenant>`_ - Covenant is a .NET command and control framework that aims to highlight the attack surface of .NET, make the use of offensive .NET tradecraft easier, and serve as a collaborative command and control platform for red teamers.
- `DBC2 <https://github.com/Arno0x/DBC2>`_ - DropboxC2 is a modular post-exploitation tool, composed of an agent running on the victim's machine, a controler, running on any machine, powershell modules, and Dropbox servers as a means of communication.
- `DeimosC2 <https://github.com/DeimosC2/DeimosC2>`_ - Go command and control framework for post-exploitation.
- `Emp3r0r <https://github.com/jm33-m0/emp3r0r>`_ - Linux-first post-exploitation framework and C2 with in-memory execution.
- `Empire <http://www.powershellempire.com>`_ - Empire is a pure PowerShell post-exploitation agent.
- `EvilOSX <https://github.com/Marten4n6/EvilOSX>`_ - A pure python, post-exploitation, RAT (Remote Administration Tool) for macOS / OSX.
- `FruityC2 <https://github.com/xtr4nge/FruityC2>`_ - A post-exploitation (and open source) framework based on the deployment of agents on compromised machines. Agents are managed from a web interface under the control of an operator.
- `Havoc Framework <https://github.com/HavocFramework/Havoc>`_ - A modern and malleable post-exploitation command and control framework.
- `HoaxShell <https://github.com/t3l3machus/hoaxshell>`_ - Windows reverse shell payload generator and handler that abuses HTTP(S) for a beacon-like shell.
- `Merlin <https://github.com/Ne0nd0g/merlin>`_ - Cross-platform post-exploitation HTTP/2 command and control server and agent written in Go.
- `MicroBackdoor <https://github.com/Cr4sh/MicroBackdoor>`_ - C2 tool for Windows targets with easy customizable code base and small footprint. Micro Backdoor consists from server, client and dropper. It wasn't designed as replacement for your favorite post-exploitation tools but rather as really minimalistic thing with all of the basic features in less than 5000 lines of code.
- `Mythic <https://github.com/its-a-feature/Mythic>`_ - A collaborative, multi-platform, red teaming framework.
- `NimPlant <https://github.com/chvancooten/NimPlant>`_ - Lightweight first-stage C2 implant written in Nim and Rust.
- `Paragon <https://github.com/KCarretto/paragon>`_ - Red Team engagement platform with the goal of unifying offensive tools behind a simple UI.
- `PhpSploit <https://github.com/nil0x42/phpsploit>`_ - Stealth post-exploitation framework that persists on a web server through a one-line PHP backdoor.
- `Platypus <https://github.com/WangYihang/Platypus>`_ - Modern cross-platform reverse shell manager.
- `Poet <https://github.com/mossberg/poet>`_ - Post-exploitation tool.
- `PoshC2 <https://github.com/nettitude/PoshC2>`_ - A proxy aware C2 framework used to aid red teamers with post-exploitation and lateral movement.
- `Pupy <https://github.com/n1nj4sec/pupy>`_ - An opensource, cross-platform (Windows, Linux, OSX, Android) remote administration and post-exploitation tool mainly written in python.
- `RAI <https://github.com/obscuritylabs/RAI>`_ - Rapid attack infrastructure for red teams.
- `RedELK <https://github.com/outflanknl/RedELK>`_ - Red team SIEM to track blue team activity and operations.
- `RedGuard <https://github.com/wikiZ/RedGuard>`_ - C2 front flow control tool to hide C2 infrastructure.
- `Shad0w <https://github.com/bats3c/shad0w>`_ - A post exploitation framework designed to operate covertly on heavily monitored environments.
- `Sliver <https://github.com/BishopFox/sliver>`_ - Open source cross-platform adversary emulation and red team framework.
- `SourcePoint <https://github.com/Tylous/SourcePoint>`_ - C2 profile generator for Cobalt Strike, designed for evasion.
- `Villain <https://github.com/t3l3machus/Villain>`_ - Command and control framework that manages multiple reverse shells and shares them between sibling servers.
- `Weasel <https://github.com/facebookincubator/WEASEL>`_ - DNS covert channel implant for Red Teams.

Credential Access
-----------------

- `3snake <https://github.com/blendin/3snake>`_ - Tool for extracting information from newly spawned processes.
- `AndrewSpecial <https://github.com/hoangprod/AndrewSpecial>`_ - Dumping lsass' memory stealthily and bypassing "Cilence" since 2019.
- `Bad-Pdf <https://github.com/deepzec/Bad-Pdf>`_ - Steals Net-NTLM hashes with crafted PDF files.
- `BruteSpray <https://github.com/x90skysn3k/brutespray>`_ - Multi-protocol credential brute-forcer driven by Nmap, Nessus and Nexpose output.
- `BruteX <https://github.com/1N3/BruteX>`_ - Automatically brute forces all services running on a target.
- `Cameradar <https://github.com/Ullaakut/cameradar>`_ - Discovers and brute forces RTSP video surveillance cameras.
- `Changeme <https://github.com/ztgrace/changeme>`_ - Default credential scanner.
- `CredCrack <https://github.com/gojhonny/CredCrack>`_ - A fast and stealthy credential harvester.
- `CredMaster <https://github.com/knavesec/CredMaster>`_ - Password spraying through FireProx APIs, rotating IP addresses to beat throttling.
- `Creddump <https://github.com/moyix/creddump>`_ - Dump windows credentials.
- `DefaultCreds-cheat-sheet <https://github.com/ihebski/DefaultCreds-cheat-sheet>`_ - Default credentials for devices and services, to identify accounts left with default passwords.
- `DonPAPI <https://github.com/login-securite/DonPAPI>`_ - Dumps DPAPI-protected secrets remotely across a Windows domain.
- `Firefox Decrypt <https://github.com/unode/firefox_decrypt>`_ - Extracts passwords from Firefox, Thunderbird and other Mozilla profiles.
- `HackBrowserData <https://github.com/moonD4rk/HackBrowserData>`_ - Decrypts and exports passwords, cookies, history and more from over 20 browsers on Windows, macOS and Linux.
- `KeeFarce <https://github.com/denandz/KeeFarce>`_ - Extracts passwords from a KeePass 2.x database, directly from memory.
- `KeyHacks <https://github.com/streaak/keyhacks>`_ - Quick ways to check whether leaked API keys are valid.
- `LaZagne <https://github.com/AlessandroZ/LaZagne>`_ - Retrieves passwords stored on a local computer by browsers, mail clients, databases and more.
- `Lsassy <https://github.com/Hackndo/lsassy>`_ - Extract credentials from lsass remotely.
- `MimiPenguin <https://github.com/huntergregal/mimipenguin>`_ - Dumps the login password of the current Linux user from memory.
- `Mimikatz <http://blog.gentilkiwi.com/mimikatz>`_ - A little tool to play with Windows security.
- `Mimikittenz <https://github.com/putterpanda/mimikittenz>`_ - A post-exploitation powershell tool for extracting juicy info from memory.
- `Nanodump <https://github.com/fortra/nanodump>`_ - Flexible tool that creates a minidump of the LSASS process.
- `Net-creds <https://github.com/DanMcInerney/net-creds>`_ - Sniffs sensitive data from interface or pcap.
- `Ntlm_theft <https://github.com/Greenwolf/ntlm_theft>`_ - Generates files that steal NTLMv2 hashes when opened.
- `PassTheChallenge <https://github.com/ly4k/PassTheChallenge>`_ - Recovering NTLM hashes from Credential Guard.
- `Pypykatz <https://github.com/skelsec/pypykatz>`_ - Mimikatz implementation in pure Python.
- `RdpThief <https://github.com/0x09AL/RdpThief>`_ - Extracts clear text passwords from mstsc.exe using API hooking.
- `SafetyKatz <https://github.com/GhostPack/SafetyKatz>`_ - SafetyKatz is a combination of slightly modified version of @gentilkiwi's Mimikatz project and @subTee's .NET PE Load.
- `SharpDPAPI <https://github.com/GhostPack/SharpDPAPI>`_ - C# port of the Mimikatz DPAPI functionality.
- `Spray <https://github.com/Greenwolf/Spray>`_ - Password spraying against Active Directory credentials.
- `TREVORspray <https://github.com/blacklanternsecurity/TREVORspray>`_ - Modular password sprayer with threading, proxying and loot modules.
- `WCE <http://www.ampliasecurity.com/research/windows-credentials-editor/>`_ - Windows Credentials Editor (WCE) is a security tool to list logon sessions and add, change, list and delete associated credentials.

DoS
---

- `DHCPig <https://github.com/kamorin/DHCPig>`_ - DHCP exhaustion script written in python using scapy network library.
- `Impulse <https://github.com/LimerBoy/Impulse>`_ - Denial of service toolkit.
- `LOIC <https://github.com/NewEraCracker/LOIC/>`_ - Low Orbit Ion Cannon - An open source network stress tool, written in C#. Based on Praetox's LOIC project.
- `Memcrashed <https://github.com/649/Memcrashed-DDoS-Exploit>`_ - DDoS attack tool for sending forged UDP packets to vulnerable Memcached servers obtained using Shodan API.
- `Slowloris <https://github.com/gkbrk/slowloris>`_ - Low bandwidth HTTP denial of service tool.
- `Sockstress <https://github.com/defuse/sockstress>`_ - Sockstress (TCP DoS) implementation.
- `T50 <https://t50.sourceforge.net/>`_ - The more fast network stress tool.
- `Torshammer <https://github.com/dotfighter/torshammer>`_ - Tor's hammer. Slow post DDOS tool written in python.
- `UFONet <http://ufonet.03c8.net>`_ - Abuses OSI Layer 7-HTTP to create/manage 'zombies' and to conduct different attacks using; GET/POST, multithreading, proxies, origin spoofing methods, cache evasion techniques, etc.

Evasion
-------

- `AMSI.fail <https://github.com/Flangvik/AMSI.fail>`_ - Generates obfuscated PowerShell snippets that disable AMSI.
- `AMSITrigger <https://github.com/RythmStick/AMSITrigger>`_ - Finds the strings in a PowerShell script that trigger AMSI.
- `AVET <https://github.com/govolution/avet>`_ - Antivirus evasion tool.
- `AceLdr <https://github.com/kyleavery/AceLdr>`_ - Cobalt Strike user-defined reflective loader for memory scanner evasion.
- `Amber <https://github.com/EgeBalci/amber>`_ - Reflective PE packer for evasion.
- `Amsi-Bypass-Powershell <https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell>`_ - Collection of AMSI bypass methods for PowerShell.
- `Bashfuscator <https://github.com/Bashfuscator/Bashfuscator>`_ - A fully configurable and extendable Bash obfuscation framework. This tool is intended to help both red team and blue team.
- `DefenderCheck <https://github.com/matterpreter/DefenderCheck>`_ - Identifies the bytes that Microsoft Defender flags on.
- `EDRSandBlast <https://github.com/wavestone-cdt/EDRSandblast>`_ - Weaponizes a vulnerable signed driver to bypass EDR kernel callbacks.
- `EDRSilencer <https://github.com/netero1010/EDRSilencer>`_ - Blocks EDR agents from reporting events through the Windows Filtering Platform.
- `EfiGuard <https://github.com/Mattiwatti/EfiGuard>`_ - Disable PatchGuard and DSE at boot time.
- `Freeze <https://github.com/optiv/Freeze>`_ - Payload toolkit that bypasses EDRs using suspended processes and direct syscalls.
- `Garble <https://github.com/burrowers/garble>`_ - Obfuscate Go builds.
- `Ghost In The Logs <https://github.com/bats3c/ghost-in-the-logs/>`_ - Evade sysmon and windows event logging.
- `HoneypotBuster <https://github.com/JavelinNetworks/HoneypotBuster>`_ - Microsoft PowerShell module designed for red teams that can be used to find honeypots and honeytokens in the network or at the host.
- `Invoke-Obfuscation <https://github.com/danielbohannon/Invoke-Obfuscation>`_ - PowerShell command and script obfuscator.
- `LOLBAS <https://github.com/LOLBAS-Project/LOLBAS>`_ - Living Off The Land Binaries And Scripts - (LOLBins and LOLScripts).
- `OffensiveRust <https://github.com/trickster0/OffensiveRust>`_ - Examples and techniques to weaponize Rust for red team engagements.
- `PEzor <https://github.com/phra/PEzor>`_ - Open-Source PE Packer.
- `PowerLessShell <https://github.com/Mr-Un1k0d3r/PowerLessShell>`_ - Runs PowerShell commands without invoking powershell.exe.
- `Process Ghosting <https://github.com/hasherezade/process_ghosting>`_ - PE injection technique that uses a delete-pending file.
- `ProcessHider <https://github.com/M00nRise/ProcessHider>`_ - Post-exploitation tool for hiding processes from monitoring applications.
- `ProcessInjection <https://github.com/3xpl01tc0d3r/ProcessInjection>`_ - Demonstrates various Windows process injection techniques.
- `ProtectMyTooling <https://github.com/mgeeky/ProtectMyTooling>`_ - Daisy-chains packers and obfuscators to protect red team implants.
- `Pyprotect <https://github.com/ga0/pyprotect>`_ - A lightweight python code protector, makes your python project harder to reverse engineer.
- `RealBlindingEDR <https://github.com/myzxcg/RealBlindingEDR>`_ - Removes AV/EDR kernel callbacks and minifilters.
- `SGN <https://github.com/EgeBalci/sgn>`_ - Polymorphic binary encoder (Shikata ga nai).
- `ScareCrow <https://github.com/optiv/ScareCrow>`_ - Payload creation framework that side-loads shellcode while bypassing EDRs.
- `Shark <https://github.com/9176324/Shark>`_ - Turn off PatchGuard in real time for win7 (7600) ~ win10 (18950).
- `SharpBlock <https://github.com/CCob/SharpBlock>`_ - A method of bypassing EDR's active projection DLL's by preventing entry point execution.
- `SharpEDRChecker <https://github.com/PwnDexter/SharpEDRChecker>`_ - Checks for the presence of AV, EDR and logging products.
- `Shellter <https://www.shellterproject.com>`_ - Dynamic shellcode injection tool that infects native Windows PE files.
- `Shhhloader <https://github.com/icyguider/Shhhloader>`_ - Syscall shellcode loader generator for evasion.
- `SignatureGate <https://github.com/florylsk/SignatureGate>`_ - Weaponized version of HellsGate, bypassing AV/EDR/EPPs by abusing opt-in-fix CVE-2013-3900.
- `SilentMoonwalk <https://github.com/klezVirus/SilentMoonwalk>`_ - Fully dynamic call stack spoofer.
- `SysWhispers <https://github.com/jthuraisamy/SysWhispers#syswhispers>`_ - AV/EDR evasion via direct system calls.
- `SysWhispers3 <https://github.com/klezVirus/SysWhispers3>`_ - AV/EDR evasion via direct and indirect system calls.
- `Veil Framework <https://www.veil-framework.com>`_ - A tool designed to generate metasploit payloads that bypass common anti-virus solutions.
- `hARMless <https://github.com/litemars/hARMless>`_ - ELF packer and in-memory loader for ARM64 and x86-64 Linux binaries, with AES-256-GCM encryption and a polymorphic stub for EDR evasion research.

Exploit Development
-------------------

- `Angrop <https://github.com/angr/angrop>`_ - ROP gadget finder and chain builder based on angr.
- `Bowcaster Exploit Development Framework <https://github.com/zcutlip/bowcaster>`_ - This framework, implemented in Python, is intended to aid those developing exploits by providing useful set of tools and modules, such as payloads, encoders, connect-back servers, etc. Currently the framework is focused on the MIPS CPU architecture, but the design is intended to be modular enough to support arbitrary architectures.
- `Checksec <https://github.com/slimm609/checksec>`_ - Checks the security properties of executables: RELRO, stack canary, NX, PIE and more.
- `DeepZero <https://github.com/416rehman/DeepZero>`_ - Automated vulnerability research framework that analyses Windows kernel drivers for exploitable IOCTLs with AI agents.
- `Libc-database <https://github.com/niklasb/libc-database>`_ - Database of libc offsets to simplify exploitation.
- `Metasploit Framework <http://www.metasploit.com/>`_ - Exploitation framework.
- `Mona.py <https://www.corelan.be/index.php/2011/07/14/mona-py-the-manual/>`_ - PyCommand for Immunity Debugger that replaces and improves on pvefindaddr.
- `OneGadget <https://github.com/david942j/one_gadget>`_ - A tool for you easy to find the one gadget RCE in libc.so.6.
- `PSKernel-Primitives <https://github.com/FuzzySecurity/PSKernel-Primitives>`_ - Exploit primitives for PowerShell.
- `Preeny <https://github.com/zardus/preeny>`_ - Preload libraries that help with exploitation.
- `Pwntools <https://github.com/Gallopsled/pwntools>`_ - CTF framework and exploit development library.
- `ROP Gadget <http://shell-storm.org/project/ROPgadget/>`_ - Framework for ROP exploitation.
- `Ropper <https://github.com/sashs/Ropper>`_ - Display information about files in different file formats and find gadgets to build rop chains for different architectures (x86/x86_64, ARM/ARM64, MIPS, PowerPC, SPARC64). For disassembly ropper uses the awesome Capstone Framework.
- `Routersploit <https://github.com/reverse-shell/routersploit>`_ - Automated penetration testing software for router.
- `Rp++ <https://github.com/0vercl0k/rp>`_ - Fast ROP gadget finder for PE, ELF and Mach-O binaries.
- `Seccomp-tools <https://github.com/david942j/seccomp-tools>`_ - Seccomp analysis tools for exploitation.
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
- `Getsploit <https://github.com/vulnersCom/getsploit>`_ - Searches and downloads public exploits from the Vulners database, online or offline.
- `HexStrike AI <https://github.com/0x4m4/hexstrike-ai>`_ - MCP server that lets AI agents run more than 150 security tools.
- `HolicPOC <https://github.com/leeqwind/HolicPOC>`_ - CVE-2015-2546, CVE-2016-0165, CVE-2016-0167, CVE-2017-0101, CVE-2017-0263, CVE-2018-8120.
- `Kernel Exploits <https://github.com/bcoles/kernel-exploits>`_ - Various kernel exploits.
- `MS17-010 <https://github.com/worawit/MS17-010>`_ - Exploits for MS17-010.
- `Nccfsas <https://github.com/nccgroup/nccfsas>`_ - Holds information released publicly by NCC Group's Full Spectrum Attack Simulation (FSAS) team.
- `ODAT <https://github.com/quentinhardy/odat>`_ - Oracle Database Attacking Tool.
- `PRET <https://github.com/RUB-NDS/PRET>`_ - Printer Exploitation Toolkit. The tool that made dumpster diving obsolete.
- `PentAGI <https://github.com/vxcontrol/pentagi>`_ - Autonomous multi-agent system for penetration testing tasks.
- `PentestGPT <https://github.com/GreyDGL/PentestGPT>`_ - GPT-empowered penetration testing assistant.
- `PoC-in-GitHub <https://github.com/nomi-sec/PoC-in-GitHub>`_ - Automatically collected proof-of-concept exploits from GitHub, by CVE. Handle with care: may contain malware.
- `ProxyLogon <https://github.com/RickGeex/ProxyLogon>`_ - ProxyLogon is the formally generic name for CVE-2021-26855, a vulnerability on Microsoft Exchange Server that allows an attacker bypassing the authentication and impersonating as the admin. We have also chained this bug with another post-auth arbitrary-file-write vulnerability, CVE-2021-27065, to get code execution.
- `Proxyshell-Exchange <https://github.com/mr-r3bot/Proxyshell-Exchange>`_ - Poc script for ProxyShell exploit chain in Exchange Server.
- `Proxyshell-auto <https://github.com/Udyz/proxyshell-auto>`_ - Automatic ProxyShell Exploit.
- `Proxyshell-poc <https://github.com/dmaasland/proxyshell-poc>`_ - Proxyshell POC
- `Qemu-vm-escape <https://github.com/Kira-cxy/qemu-vm-escape>`_ - This is an exploit for CVE-2019-6778, a heap buffer overflow in slirp:tcp_emu().
- `The Exploit Database <https://github.com/offensive-security/exploit-database>`_ - The official Exploit Database repository.
- `Tpwn <https://github.com/kpwn/tpwn>`_ - Xnu local privilege escalation via cve-2015-???? & cve-2015-???? for 10.10.5, 0day at the time
- `Trickest CVE <https://github.com/trickest/cve>`_ - All CVEs with their public proof-of-concept exploits, updated automatically.
- `Vulnx <https://github.com/projectdiscovery/vulnx>`_ - CLI for searching and analysing vulnerability data.
- `Windows-kernel-exploits <https://github.com/SecWiki/windows-kernel-exploits>`_ - List of windows kernel exploits.
- `XiphosResearch Exploits <https://github.com/XiphosResearch/exploits>`_ - Miscellaneous proof of concept exploit code written at Xiphos Research for testing purposes.
- `cve-2020-1054 <https://github.com/0xeb-bp/cve-2020-1054>`_ - LPE for CVE-2020-1054 targeting Windows 7 x64
- `java4shell <https://github.com/ikow/java4shell-poc>`_ - PoC, scanner and detection rules for Java4Shell (CVE-2026-114938), a heap overflow in the OpenJDK AVX-512 Base64 intrinsic leading to pre-auth RCE.
- `tomcatWarDeployer <https://github.com/mgeeky/tomcatWarDeployer>`_ - Apache Tomcat auto WAR deployment and exploitation.

Fuzzing
-------

- `AFL++ <https://github.com/vanhauser-thc/AFLplusplus>`_ - AFL 2.56b with community patches, AFLfast power schedules, qemu 3.1 upgrade + laf-intel support, MOpt mutators, InsTrim instrumentation, unicorn_mode, Redqueen and a lot more.
- `AFLNet <https://github.com/aflnet/aflnet>`_ - Greybox fuzzer for network protocols.
- `AndroFuzz <https://github.com/jonmetz/AndroFuzz>`_ - A fuzzing utility for Android that focuses on reporting and delivery portions of the fuzzing process.
- `Assetnote Wordlists <https://github.com/assetnote/wordlists>`_ - Automatically and manually built wordlists for content discovery.
- `Atheris <https://github.com/google/atheris>`_ - Coverage-guided Python fuzzing engine.
- `Boofuzz <https://github.com/jtpereyda/boofuzz>`_ - A fork and successor of the Sulley Fuzzing Framework.
- `Bruteforce Lists <https://github.com/random-robbie/bruteforce-lists>`_ - Wordlists for brute forcing.
- `BugId <https://github.com/SkyLined/BugId>`_ - Detect, analyze and uniquely identify crashes in Windows applications.
- `CATS <https://github.com/Endava/cats>`_ - REST API fuzzer and negative testing tool for OpenAPI endpoints.
- `Deepstate <https://github.com/trailofbits/deepstate>`_ - A unit test-like interface for fuzzing and symbolic execution.
- `Domato <https://github.com/googleprojectzero/domato>`_ - DOM fuzzer.
- `Driller <https://github.com/shellphish/driller>`_ - Augmenting AFL with symbolic execution.
- `Eclipser <https://github.com/SoftSec-KAIST/Eclipser>`_ - Grey-box Concolic Testing on Binary Code.
- `Frankenstein <https://github.com/seemoo-lab/frankenstein>`_ - Broadcom and Cypress firmware emulation for fuzzing and further full-stack debugging.
- `Fusil <http://fusil.readthedocs.io/>`_ - A Python library used to write fuzzing programs. It helps to start process with a prepared environment (limit memory, environment variables, redirect stdout, etc.), start network client or server, and create mangled files.
- `Fuzz.txt <https://github.com/Bo0oM/fuzz.txt>`_ - Wordlist of potentially dangerous files for web fuzzing.
- `Fuzzbox <https://github.com/iSECPartners/fuzzbox>`_ - A multi-codec media fuzzing tool.
- `Fuzzilli <https://github.com/googleprojectzero/fuzzilli>`_ - Coverage-guided fuzzer for JavaScript engines.
- `Fuzzlyn <https://github.com/jakobbotsch/Fuzzlyn>`_ - Fuzzer for the .NET toolchains, utilizes Roslyn to generate random C# programs.
- `Fuzzotron <https://github.com/denandz/fuzzotron>`_ - A TCP/UDP based network daemon fuzzer.
- `Grammarinator <https://github.com/renatahodovan/grammarinator>`_ - Grammar-based test generator for fuzzing, based on ANTLR v4.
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
- `OSS-Fuzz <https://github.com/google/oss-fuzz>`_ - Continuous fuzzing for open source software.
- `OneFuzz <https://github.com/microsoft/onefuzz>`_ - Project OneFuzz enables continuous developer-driven fuzzing to proactively harden software prior to release. With a single command, which can be baked into CICD, developers can launch fuzz jobs from a few virtual machines to thousands of cores.
- `OneListForAll <https://github.com/six2dez/OneListForAll>`_ - Comprehensive wordlist for web fuzzing.
- `Python-AFL <http://jwilk.net/software/python-afl>`_ - American fuzzy lop fork server and instrumentation for pure-Python code.
- `RESTler <https://github.com/microsoft/restler-fuzzer>`_ - Stateful REST API fuzzing tool.
- `RPCForge <https://github.com/sogeti-esec-lab/RPCForge>`_ - Windows RPC Python fuzzer.
- `Radamsa <https://gitlab.com/akihe/radamsa>`_ - General-purpose, black-box test case generator for fuzzing.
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
- `cargo-fuzz <https://github.com/rust-fuzz/cargo-fuzz>`_ - Cargo subcommand to fuzz Rust code with libFuzzer.
- `libFuzzer <https://llvm.org/docs/LibFuzzer.html>`_ - In-process, coverage-guided fuzzing engine, part of LLVM.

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
- `Proxelar <https://github.com/emanuele-em/proxelar>`_ - Local proxy to inspect, intercept, replay and rewrite HTTP(S) and WebSocket traffic.
- `Proxify <https://github.com/projectdiscovery/proxify>`_ - Portable proxy to capture, manipulate and replay HTTP/HTTPS traffic.
- `PyRDP <https://github.com/GoSecure/pyrdp>`_ - RDP monster-in-the-middle and library, with live and offline session replay.
- `RDPY <https://github.com/citronneur/rdpy>`_ - RDPY is a pure Python implementation of the Microsoft RDP (Remote Desktop Protocol) protocol (client and server side).
- `Seth <https://github.com/SySS-Research/Seth>`_ - MitM attack on RDP connections to extract clear text credentials.
- `Ssh-mitm <https://github.com/jtesta/ssh-mitm>`_ - An SSH/SFTP man-in-the-middle tool that logs interactive sessions and passwords.
- `Sslstrip <https://github.com/moxie0/sslstrip>`_ - A demonstration of the HTTPS stripping attacks.
- `Sslstrip2 <https://github.com/LeonardoNve/sslstrip2>`_ - SSLStrip version to defeat HSTS.
- `Yersinia <http://www.yersinia.net>`_ - A network tool designed to take advantage of some weakeness in different network protocols. It pretends to be a solid framework for analyzing and testing the deployed networks and systems.
- `Zarp <https://github.com/hatRiot/zarp>`_ - Network Attack Tool.

Mobile
------

- `AFE <https://github.com/appknox/AFE>`_ - Android Framework for Exploitation, is a framework for exploiting android based devices.
- `APKLeaks <https://github.com/dwisiswant0/apkleaks>`_ - Scans APK files for URIs, endpoints and secrets.
- `APKd <https://github.com/ryptozee/apkd>`_ - Downloads free Google Play apps as original APKs or split bundles without a Google account, verifying each APK against the SHA-256 reported by Play.
- `AndroBugs <https://github.com/AndroBugs/AndroBugs_Framework>`_ - An efficient Android vulnerability scanner that helps developers or hackers find potential security vulnerabilities in Android applications.
- `Android-vts <https://github.com/AndroidVTS/android-vts>`_ - Android Vulnerability Test Suite - In the spirit of open data collection, and with the help of the community, let's take a pulse on the state of Android security.
- `Apk-mitm <https://github.com/shroudedcode/apk-mitm>`_ - A CLI application that automatically prepares Android APK files for HTTPS inspection. Inspecting a mobile app's HTTPS traffic using a proxy is probably the easiest way to figure out how it works. However, with the Network Security Configuration introduced in Android 7 and app developers trying to prevent MITM attacks using certificate pinning, getting an app to work with an HTTPS proxy has become quite tedious.
- `Apk.sh <https://github.com/ax/apk.sh>`_ - A Bash script that makes reverse engineering Android apps easier, automating some repetitive tasks like pulling, decoding, rebuilding and patching an APK.
- `AutoDroid <https://github.com/user1342/AutoDroid>`_ - A tool for automating interactions with Android devices - including ADB, AndroGuard, and Frida interactivity.
- `Binder Trace <https://github.com/foundryzero/binder-trace>`_ - A tool for intercepting and parsing Android Binder messages. Think of it as "Wireshark for Binder".
- `Brida <https://github.com/federicodotta/Brida>`_ - Bridge between Burp Suite and Frida.
- `CobraDroid <https://github.com/jakev/CobraDroidBeta>`_ - A custom build of the Android operating system geared specifically for application security analysts and for individuals dealing with mobile malware.
- `Drozer <https://github.com/ReversecLabs/drozer>`_ - The Leading Security Assessment Framework for Android.
- `FlowDroid <https://github.com/secure-software-engineering/FlowDroid>`_ - Static taint analysis for Android apps.
- `Frida-ios-dump <https://github.com/AloneMonkey/frida-ios-dump>`_ - Pulls a decrypted IPA from a jailbroken device.
- `Fridump <https://github.com/Nightbringer21/fridump>`_ - Universal memory dumper based on Frida.
- `Ghost Framework <https://github.com/EntySec/Ghost>`_ - Android post-exploitation framework that abuses ADB.
- `Grapefruit <https://github.com/ChiChou/grapefruit>`_ - Runtime application instrumentation for iOS based on Frida.
- `Idb <https://github.com/dmayer/idb>`_ - A tool to simplify some common tasks for iOS pentesting and research.
- `Introspy-iOS <http://isecpartners.github.io/Introspy-iOS/>`_ - Security profiling for blackbox iOS.
- `JAADAS <https://github.com/flankerhqd/JAADAS>`_ - Joint Advanced Defect assEsment for android applications.
- `Keychain-Dumper <https://github.com/ptoomey3/Keychain-Dumper/>`_ - A tool to check which keychain items are available to an attacker once an iOS device has been jailbroken.
- `Magisk <https://github.com/topjohnwu/Magisk>`_ - Systemless root and module framework for Android, widely used to test apps on rooted devices.
- `Medusa Android <https://github.com/Ch0pin/medusa>`_ - Extensible Frida-based binary instrumentation framework for Android apps.
- `Mobile Security Framework <https://mobsf.github.io/Mobile-Security-Framework-MobSF/>`_ - An intelligent, all-in-one open source mobile application (Android/iOS/Windows) automated pen-testing framework capable of performing static, dynamic analysis and web API testing.
- `NullKia <https://github.com/bad-antics/nullkia>`_ - Mobile Security Framework - Tools in Nim, Crystal, V, D, Red, Odin, Haxe, Zig, Kotlin, Lua, PHP, Python
- `Objection <https://github.com/sensepost/objection>`_ - A runtime mobile exploration toolkit, powered by Frida, built to help you assess the security posture of your mobile applications, without needing a jailbreak.
- `PhoneSploit-Pro <https://github.com/AzeemIdrisi/PhoneSploit-Pro>`_ - All-in-one tool to remotely control and exploit Android devices over ADB.
- `QARK <https://github.com/linkedin/qark/>`_ - QARK by LinkedIn is for app developers to scan app for security issues.
- `RMS <https://github.com/m0bilesecurity/RMS-Runtime-Mobile-Security>`_ - Runtime Mobile Security: web interface to manipulate Android and iOS apps at runtime with Frida.
- `RootAVD <https://github.com/0xFireball/root_avd>`_ - Rooting the Android Studio AVDs.
- `SUPER Android Analyzer <https://github.com/SUPERAndroidAnalyzer/super>`_ - A command-line application that can be used in Windows, MacOS X and Linux, that analyzes .apk files in search for vulnerabilities. It does this by decompressing APKs and applying a series of rules to detect those vulnerabilities.
- `SafetyNet Fix <https://github.com/kdrag0n/safetynet-fix>`_ - Google SafetyNet attestation workarounds for Magisk.
- `Uber Apk Signer <https://github.com/patrickfav/uber-apk-signer>`_ - A tool that helps signing, zip aligning and verifying multiple Android application packages (APKs) with either debug or provided release certificates (or multiple). It supports v1, v2 and v3 Android signing scheme. Easy and convenient debug signing with embedded debug keystore. Automatically verifies signature and zipalign after every signing.
- `Uncertify <https://github.com/felHR85/Uncertify>`_ - A tool written in Python that allows to bypass, in an automated way, the most common mechanisms used in Android apps to implement certificate pinning. In addition to that Uncertify can also bypass other OkHttp configuration settings.
- `friTap <https://github.com/fkie-cad/friTap>`_ - Decrypts TLS traffic of applications on Android, Linux and Windows using Frida.

Password Cracking
-----------------

- `Bkcrack <https://github.com/kimci86/bkcrack>`_ - Cracks legacy ZIP encryption with the Biham and Kocher known plaintext attack.
- `Bopscrk <https://github.com/r3nt0n/bopscrk>`_ - Generates targeted wordlists.
- `BozoCrack <https://github.com/juuso/BozoCrack>`_ - A silly & effective MD5 cracker in Ruby.
- `Bruteforce-wallet <https://github.com/glv2/bruteforce-wallet>`_ - Brute forces the password of encrypted cryptocurrency wallet files.
- `Bruter <https://github.com/vflame6/bruter>`_ - Network login brute-forcer for 56 protocols, driven by Nmap, Nessus and Nexpose output, with default-credential and misconfiguration checks.
- `CUPP <https://github.com/Mebus/cupp>`_ - Common User Passwords Profiler: builds wordlists from information about the target.
- `CeWL <https://github.com/digininja/CeWL>`_ - Custom word list generator that spiders a website.
- `Common-substr <https://github.com/SensePost/common-substr>`_ - Simple awk script to extract the most common substrings from an input text. Built for password cracking.
- `Crunch <https://sourceforge.net/projects/crunch-wordlist/>`_ - Wordlist generator based on a character set and a pattern.
- `Duplicut <https://github.com/nil0x42/duplicut>`_ - Removes duplicates from huge wordlists without sorting them.
- `Facebook-BruteForce <https://github.com/IAmBlackHacker/Facebook-BruteForce>`_ - Bruteforce attack on Facebook account using python script.
- `ForemanBrute <https://github.com/invicnaper/foremanBrute>`_ - ForemanBrute allows you To bruteForce the login page of Foreman.
- `Haklistgen <https://github.com/hakluke/haklistgen>`_ - Turns any junk text into a usable wordlist for brute-forcing.
- `Hash-Buster <https://github.com/s0md3v/Hash-Buster>`_ - Cracks hashes with online lookup services.
- `HashCat <https://hashcat.net/hashcat/>`_ - World's fastest and most advanced password recovery utility.
- `HashID <https://github.com/psypanda/hashID>`_ - Identifies the type of a hash among more than 200 formats.
- `Hashcat-utils <https://github.com/hashcat/hashcat-utils>`_ - Small utilities for advanced password cracking with hashcat.
- `Hashcrack <https://github.com/nccgroup/hashcrack>`_ - Guesses hash types, picks some sensible dictionaries and rules for hashcat.
- `Hate_crack <https://github.com/trustedsec/hate_crack>`_ - Automates cracking methodologies through Hashcat.
- `Hob0Rules <https://github.com/praetorian-inc/Hob0Rules>`_ - Password cracking rules for Hashcat based on statistics and industry patterns.
- `JWT Cracker <https://github.com/lmammino/jwt-cracker>`_ - Brute force cracker for HS256, HS384 and HS512 JWT tokens.
- `John the Ripper <http://www.openwall.com/john/>`_ - A fast password cracker.
- `Kwprocessor <https://github.com/hashcat/kwprocessor>`_ - Advanced keyboard-walk generator with configureable basechars, keymap and routes.
- `Medusa <https://github.com/jmk-foofus/medusa>`_ - Speedy, massively parallel and modular login brute-forcer.
- `Mentalist <https://github.com/sc0tfree/mentalist>`_ - A graphical tool for custom wordlist generation. It utilizes common human paradigms for constructing passwords and can output the full wordlist as well as rules compatible with Hashcat and John the Ripper.
- `NPK <https://github.com/Coalfire-Research/npk>`_ - A mostly-serverless distributed hash cracking platform.
- `Name-That-Hash <https://nth.skerritt.blog>`_ - Identifies hash types and gives the matching hashcat and John the Ripper modes.
- `Passphrase Wordlist <https://github.com/initstring/passphrase-wordlist>`_ - Passphrase wordlist and Hashcat rules for cracking long, complex passwords.
- `Patator <https://github.com/lanjelot/patator>`_ - Patator is a multi-purpose brute-forcer, with a modular design and a flexible usage.
- `Pydictor <https://github.com/LandGrey/pydictor>`_ - Dictionary builder for brute-force attacks.
- `RSMangler <https://github.com/digininja/RSMangler>`_ - It will take a wordlist and perform various manipulations on it similar to those done by John the Ripper with a few extras.
- `Statistically Likely Usernames <https://github.com/insidetrust/statistically-likely-usernames>`_ - Wordlists of statistically likely usernames for password attacks.
- `THC-Hydra <https://github.com/vanhauser-thc/thc-hydra>`_ - A very fast network logon cracker which support many different services.
- `Thor <https://github.com/vrikodar/Thor>`_ - BruteForce SSH Login Credentials much Faster.

Payloads
--------

- `Donut <https://github.com/TheWover/donut>`_ - Generates x86, x64, or AMD64+x86 position-independent shellcode that loads .NET Assemblies, PE files, and other Windows payloads from memory and runs them with parameters.
- `EXE to DLL <https://github.com/hasherezade/exe_to_dll>`_ - Converts an EXE into a DLL.
- `GadgetToJScript <https://github.com/med0x2e/GadgetToJScript>`_ - A tool for generating .NET serialized gadgets that can trigger .NET assembly load/execution when deserialized using BinaryFormatter from JS/VBS/VBA based scripts.
- `Macrome <https://github.com/michaelweber/Macrome>`_ - Excel Macro Document Reader/Writer for Red Teamers & Analysts
- `Malicious-pdf <https://github.com/jonaslejon/malicious-pdf>`_ - Generate ten different malicious pdf files with phone-home functionality. Can be used with Burp Collaborator.
- `Marshalsec <https://github.com/mbechler/marshalsec>`_ - Java unmarshaller security: payload generation for many Java marshalling libraries.
- `One-Lin3r <https://github.com/D4Vinci/One-Lin3r>`_ - One-liners for penetration testing operations and privilege escalation.
- `P0wny-shell <https://github.com/flozz/p0wny-shell>`_ - Single-file PHP shell.
- `PE to Shellcode <https://github.com/hasherezade/pe_to_shellcode>`_ - Converts PE files into shellcode.
- `PHPGGC <https://github.com/ambionics/phpggc>`_ - Library of PHP unserialize() payloads with a tool to generate them.
- `Reverse Shell Generator <https://github.com/0dayCTF/reverse-shell-generator>`_ - Web-based reverse shell generator with many payloads and options.
- `Reverse-shell <https://github.com/lukechilds/reverse-shell>`_ - Reverse shell as a service, from a single curl command.
- `Shellsploit <https://github.com/b3mb4m/shellsploit-framework>`_ - Let's you generate customized shellcodes, backdoors, injectors for various operating system. And let's you obfuscation every byte via encoders.
- `TheFatRat <https://github.com/Exploit-install/TheFatRat>`_ - An easy tool to generate backdoor with msfvenom (a part from metasploit framework). This tool compiles a malware with popular payload and then the compiled malware can be execute on windows, android, mac . The malware that created with this tool also have an ability to bypass most AV software protection.
- `Unicorn <https://github.com/trustedsec/unicorn>`_ - Unicorn is a simple tool for using a PowerShell downgrade attack and inject shellcode straight into memory. Based on Matthew Graeber's powershell attacks and the powershell bypass technique presented by David Kennedy (TrustedSec) and Josh Kelly at Defcon 18.
- `VBad <https://github.com/Pepitoh/Vbad>`_ - VBA Obfuscation Tools combined with an MS office document generator.
- `Webshell <https://github.com/tennc/webshell>`_ - Collection of webshells for many languages and platforms.
- `Xc <https://github.com/xct/xc>`_ - Small reverse shell for Linux and Windows.
- `Ysoserial <https://github.com/frohoff/ysoserial>`_ - Generates payloads that exploit unsafe Java object deserialization.
- `Ysoserial.net <https://github.com/pwntester/ysoserial.net>`_ - Deserialization payload generator for a variety of .NET formatters.

Post Exploitation
-----------------

- `Backdoorme <https://github.com/Kkevsterrr/backdoorme>`_ - Powerful auto-backdooring utility.
- `Boopkit <https://github.com/kris-nova/boopkit>`_ - Linux eBPF backdoor over TCP. Spawn reverse shells, RCE, on prior privileged access. Less Honkin, More Tonkin.
- `CALDERA <https://github.com/mitre/caldera>`_ - A cyber security framework designed to easily automate adversary emulation, assist manual red-teams, and automate incident response.
- `CS-Situational-Awareness-BOF <https://github.com/trustedsec/CS-Situational-Awareness-BOF>`_ - Situational awareness commands implemented as Beacon Object Files.
- `CatTails <https://github.com/oneNutW0nder/CatTails>`_ - Raw socket library/framework for red team events.
- `CursedChrome <https://github.com/mandatoryprogrammer/CursedChrome>`_ - Chrome extension implant that turns victim browsers into HTTP proxies.
- `DLLInjector <https://github.com/OpenSecurityResearch/dllinjector>`_ - Inject dlls in processes.
- `Enumdb <https://github.com/m8r0wn/enumdb>`_ - MySQL and MSSQL brute force and post exploitation tool to search through databases and extract sensitive information.
- `Evil-WinRM <https://github.com/Hackplayers/evil-winrm>`_ - The ultimate WinRM shell for hacking and pentesting.
- `Fathomless <https://github.com/xor-function/fathomless>`_ - A collection of different programs for network red teaming.
- `Fireaway <https://github.com/tcstool/Fireaway>`_ - Next Generation Firewall Audit and Bypass Tool.
- `Ghostpack-CompiledBinaries <https://github.com/r3motecontrol/Ghostpack-CompiledBinaries>`_ - Compiled binaries of the GhostPack tools.
- `HoneyBadger <https://github.com/trustedsec/HoneyBadger>`_ - A collection of Metasploit modules with a plugin to help automate Post-Exploitation actions on target systems using the Metasploit Framework.
- `Infection Monkey <https://github.com/guardicore/monkey>`_ - An open source security tool for testing a data center's resiliency to perimeter breaches and internal server infection. The Monkey uses various methods to self propagate across a data center and reports success to a centralized Monkey Island server.
- `MSDAT <https://github.com/quentinhardy/msdat>`_ - Microsoft SQL Database Attacking Tool is an open source penetration testing tool that tests the security of Microsoft SQL Databases remotely.
- `MailSniper <https://github.com/dafthack/MailSniper>`_ - Searches email in Microsoft Exchange environments for terms such as passwords and credentials.
- `Nemesis <https://github.com/SpecterOps/Nemesis>`_ - Offensive data enrichment pipeline.
- `Nishang <https://github.com/samratashok/nishang>`_ - Offensive PowerShell for red team, penetration testing and offensive security.
- `NoPowerShell <https://github.com/bitsadmin/nopowershell>`_ - PowerShell rebuilt in C# for Red Teaming purposes.
- `Orc <https://github.com/zMarch/Orc>`_ - A post-exploitation framework for Linux written in Bash.
- `P0wnedShell <https://github.com/Cn33liz/p0wnedShell>`_ - PowerShell Runspace Post Exploitation Toolkit.
- `PowerSharpPack <https://github.com/S3cur3Th1sSh1t/PowerSharpPack>`_ - Various .NET offensive tools wrapped in PowerShell.
- `PowerSploit <https://github.com/PowerShellMafia/PowerSploit/>`_ - A PowerShell Post-Exploitation Framework.
- `PowerUpSQL <https://github.com/NetSPI/PowerUpSQL>`_ - PowerShell toolkit for attacking SQL Server.
- `Pwncat <https://github.com/calebstewart/pwncat>`_ - Reverse and bind shell handler with automated enumeration, persistence and privilege escalation.
- `RedGhost <https://github.com/d4rk007/RedGhost>`_ - Linux post exploitation framework written in bash designed to assist red teams in persistence, reconnaissance, privilege escalation and leaving no trace.
- `RemCom <https://github.com/kavika13/RemCom>`_ - Remote Command Executor: A OSS replacement for PsExec and RunAs - or Telnet without having to install a server.
- `RemoteRecon <https://github.com/xorrior/RemoteRecon>`_ - Remote Recon and Collection.
- `Ruler <https://github.com/sensepost/ruler>`_ - Abuses Microsoft Exchange services: rules, forms and homepage for remote code execution.
- `RunasCs <https://github.com/antonioCoco/RunasCs>`_ - Open C# version of the Windows runas.exe, with extra features.
- `SauronEye <https://github.com/vivami/SauronEye>`_ - Finds files containing specific words, such as passwords.
- `Seatbelt <https://github.com/GhostPack/Seatbelt>`_ - C# project that performs host-survey safety checks relevant from offensive and defensive perspectives.
- `SharpCollection <https://github.com/Flangvik/SharpCollection>`_ - Nightly builds of common C# offensive tools.
- `SharpRDP <https://github.com/0xthirteen/SharpRDP>`_ - Authenticated command execution over RDP.
- `SharpRDPHijack <https://github.com/bohops/SharpRDPHijack>`_ - Remote Desktop session hijacking utility.
- `SlackPirate <https://github.com/emtunc/SlackPirate>`_ - Slack Enumeration and Extraction Tool - extract sensitive information from a Slack Workspace.
- `Snaffler <https://github.com/SnaffCon/Snaffler>`_ - Finds credentials and sensitive data in Windows file shares across a domain.
- `SprayWMI <https://github.com/trustedsec/spraywmi>`_ - An easy way to get mass shells on systems that support WMI. Much more effective than PSEXEC as it does not leave remnants on a system.
- `Static-binaries <https://github.com/andrew-d/static-binaries>`_ - Various \*nix tools built as statically-linked binaries.
- `Virtual SAP Death Star <https://github.com/randomstr1ng/virtual-sap-death-star>`_ - Research and PoCs to create a hidden Virtual SAP\* superuser by injecting into the SAP kernel process and to selectively suppress SAP Audit Log events.

Privilege Escalation
--------------------

- `BeRoot <https://github.com/AlessandroZ/BeRoot>`_ - Privilege escalation checks for Windows, Linux and macOS.
- `EfsPotato <https://github.com/zcgonvh/EfsPotato>`_ - Exploit for EfsPotato(MS-EFSR EfsRpcOpenFileRaw with SeImpersonatePrivilege local privalege escalation vulnerability).
- `GTFONow <https://github.com/Frissi0n/GTFONow>`_ - Automatic privilege escalation for misconfigured capabilities, sudo and suid binaries.
- `GodPotato <https://github.com/BeichenDream/GodPotato>`_ - Escalates from a Windows service account to SYSTEM by abusing DCOM, on Windows 8 to Server 2022.
- `KrbRelayUp <https://github.com/Dec0ne/KrbRelayUp>`_ - Local privilege escalation in Windows domains where LDAP signing is not enforced.
- `Linux Exploit Suggester (PenturaLabs) <https://github.com/PenturaLabs/Linux_Exploit_Suggester>`_ - Perl script that suggests Linux kernel exploits based on the operating system release number.
- `Linux Exploit Suggester (mzet-) <https://github.com/mzet-/linux-exploit-suggester>`_ - Linux privilege escalation auditing tool: assesses the kernel's exposure to publicly known exploits.
- `Linux Smart Enumeration <https://github.com/diego-treitos/linux-smart-enumeration>`_ - Linux enumeration tool for privilege escalation, with verbosity levels.
- `PEASS-ng <https://github.com/carlospolop/PEASS-ng>`_ - Privilege Escalation Awesome Scripts SUITE (with colors).
- `PrintSpoofer <https://github.com/itm4n/PrintSpoofer>`_ - Escalates from a service account with SeImpersonatePrivilege to SYSTEM by abusing the print spooler.
- `PrivescCheck <https://github.com/itm4n/PrivescCheck>`_ - Windows privilege escalation enumeration script.
- `Pspy <https://github.com/DominicBreuker/pspy>`_ - Monitors Linux processes without root permissions, revealing commands run by other users and cron jobs.
- `Robber <https://github.com/MojtabaTajik/Robber>`_ - Finds executables prone to DLL hijacking.
- `RottenPotatoNG <https://github.com/breenmachine/RottenPotatoNG>`_ - New version of RottenPotato as a C++ DLL and standalone C++ binary - no need for meterpreter or other tools.
- `SUDO_KILLER <https://github.com/TH3xACE/SUDO_KILLER>`_ - Identifies and exploits sudo misconfigurations and vulnerabilities for privilege escalation.
- `SUID3NUM <https://github.com/Anon-Exploiter/SUID3NUM>`_ - Enumerates SUID binaries and cross-matches them with GTFOBins for exploitation.
- `SharpUp <https://github.com/GhostPack/SharpUp>`_ - C# port of PowerUp privilege escalation checks.
- `SweetPotato <https://github.com/CCob/SweetPotato>`_ - Local Service to SYSTEM privilege escalation on Windows.
- `Traitor <https://github.com/liamg/traitor>`_ - Automatic Linux privilege escalation through low-hanging fruit such as GTFOBins and known CVEs.
- `UACME <https://github.com/hfiref0x/UACME>`_ - Defeating Windows User Account Control: dozens of UAC bypass methods.
- `WES-NG <https://github.com/bitsadmin/wesng>`_ - Windows Exploit Suggester - Next Generation.
- `Windows Exploit Suggester <https://github.com/GDSSecurity/Windows-Exploit-Suggester>`_ - Detects potential missing patches on the target.

Reconnaissance
--------------

- `ASNmap <https://github.com/projectdiscovery/asnmap>`_ - Maps organization network ranges using ASN information.
- `ATSCAN <https://github.com/AlisamTechnology/ATSCAN>`_ - Advanced dork Search & Mass Exploit Scanner.
- `Altdns <https://github.com/infosec-au/altdns>`_ - Generates permutations of subdomains and resolves them.
- `AlterX <https://github.com/projectdiscovery/alterx>`_ - Fast subdomain wordlist generator based on a DSL.
- `Amass <https://github.com/OWASP/Amass>`_ - The OWASP Amass Project performs network mapping of attack surfaces and external asset discovery using open source information gathering and active reconnaissance techniques.
- `Angry IP Scanner <http://angryip.org>`_ - Fast and friendly network scanner.
- `Anubis <https://github.com/jonluca/anubis>`_ - Subdomain enumeration tool.
- `Aquatone <https://github.com/michenriksen/aquatone>`_ - Visual inspection of websites across many hosts, with screenshots and an HTML report.
- `Arp-scan <https://github.com/royhills/arp-scan>`_ - Discovers and fingerprints hosts on the local network using ARP.
- `Assetfinder <https://github.com/tomnomnom/assetfinder>`_ - Finds domains and subdomains related to a given domain from public sources.
- `AttackSurfaceMapper <https://github.com/superhedgy/AttackSurfaceMapper>`_ - Automates the reconnaissance of an organisation's attack surface.
- `Axiom <https://github.com/pry0cc/axiom>`_ - Dynamic infrastructure framework that distributes scanning tools across cloud instances.
- `BBOT <https://github.com/blacklanternsecurity/bbot>`_ - Recursive internet scanner for reconnaissance, subdomain enumeration and attack surface mapping.
- `Bbscope <https://github.com/sw33tLie/bbscope>`_ - Scope aggregation tool for HackerOne, Bugcrowd, Intigriti, YesWeHack and Immunefi.
- `BigBountyRecon <https://github.com/Viralmaniar/BigBountyRecon>`_ - Utilises 58 different techniques using various Google dorks and open source tools to expedite the process of initial reconnaissance on the target organisation.
- `Bluto <https://github.com/darryllane/Bluto>`_ - DNS Recon \| Brute Forcer \| DNS Zone Transfer \| DNS Wild Card Checks \| DNS Wild Card Brute Forcer \| Email Enumeration \| Staff Enumeration \| Compromised Account Checking
- `CDNCheck <https://github.com/projectdiscovery/cdncheck>`_ - Detects CDN, cloud and WAF technologies for a given IP address.
- `CSPRecon <https://github.com/edoardottt/csprecon>`_ - Discovers new target domains from Content Security Policy headers.
- `Cero <https://github.com/glebarez/cero>`_ - Scrapes domain names from the TLS certificates of arbitrary hosts.
- `Chaos Client <https://github.com/projectdiscovery/chaos-client>`_ - Client for the ProjectDiscovery Chaos DNS dataset.
- `CloudFail <https://github.com/m0rtem/CloudFail>`_ - Utilize misconfigured DNS and old database records to find hidden IP's behind the CloudFlare network.
- `CloudFlair <https://github.com/christophetd/CloudFlair>`_ - Find origin servers of websites behind CloudFlare by using Internet-wide scan data from Censys.
- `Cloudflare_enum <https://github.com/mandatoryprogrammer/cloudflare_enum>`_ - Cloudflare DNS Enumeration Tool for Pentesters.
- `Cloudmare <https://github.com/MrH0wl/Cloudmare>`_ - A simple tool to find the origin servers of websites protected by Cloudflare, Sucuri, or Incapsula with a misconfiguration DNS.
- `DNSGen <https://github.com/AlephNullSK/dnsgen>`_ - Generates DNS name permutations for subdomain discovery.
- `Discover <https://github.com/leebaird/discover>`_ - Bash and Python scripts that automate recon, scanning, enumeration and payload creation.
- `Dismap <https://github.com/zhzyker/dismap>`_ - Asset discovery and web fingerprinting tool.
- `Dnscan <https://github.com/rbsec/dnscan>`_ - Wordlist-based DNS subdomain scanner.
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
- `Eyeballer <https://github.com/BishopFox/eyeballer>`_ - Convolutional neural network that classifies screenshots of web pages found during pentests.
- `Fav-up <https://github.com/pielco11/fav-up>`_ - IP lookup by favicon using Shodan.
- `Fierce <https://github.com/mschwager/fierce>`_ - DNS reconnaissance tool for locating non-contiguous IP space.
- `FinalRecon <https://github.com/thewhiteh4t/FinalRecon>`_ - All-in-one web reconnaissance tool.
- `Findomain <https://github.com/Findomain/Findomain>`_ - Fast domain and subdomain enumeration, with port scan, HTTP check and monitoring.
- `Fping <https://fping.org>`_ - Sends ICMP echo probes to many hosts in parallel to find the live ones.
- `Fscan <https://github.com/shadow1ng/fscan>`_ - Comprehensive internal network scanner for automated vulnerability scanning.
- `Gau <https://github.com/lc/gau>`_ - Fetches known URLs of a domain from the Wayback Machine, Common Crawl, OTX and URLScan.
- `Go-dork <https://github.com/dwisiswant0/go-dork>`_ - Fast dork scanner.
- `GooFuzz <https://github.com/m3n0sd0n4ld/GooFuzz>`_ - OSINT fuzzing through Google dorking: finds files, directories and parameters without touching the target.
- `Gowitness <https://github.com/sensepost/gowitness>`_ - Website screenshot utility using headless Chrome, with a report viewer.
- `HTTPScreenshot <https://github.com/breenmachine/httpscreenshot>`_ - Grabs screenshots and HTML of large numbers of websites.
- `Hakoriginfinder <https://github.com/hakluke/hakoriginfinder>`_ - Discovers the origin host behind a reverse proxy, useful to bypass cloud WAFs.
- `Hakrevdns <https://github.com/hakluke/hakrevdns>`_ - Fast reverse DNS lookups en masse.
- `Haktrails <https://github.com/hakluke/haktrails>`_ - Client for the SecurityTrails API.
- `HostHunter <https://github.com/SpiderLabs/HostHunter>`_ - A tool to efficiently discover and extract hostnames providing a large set of target IP addresses. HostHunter utilises simple OSINT techniques to map IP addresses with virtual hostnames. It generates a CSV or TXT file containing the results of the reconnaissance.
- `Httpx <https://github.com/projectdiscovery/httpx>`_ - Fast multi-purpose HTTP toolkit to probe hosts for live web servers, titles, technologies and status codes.
- `IVRE <https://ivre.rocks>`_ - An open-source framework for network recon. It relies on open-source well-known tools to gather data (network intelligence), stores it in a database, and provides tools to analyze it.
- `Interlace <https://github.com/codingo/Interlace>`_ - Turns single threaded command line tools into fast multi-threaded ones, with CIDR and glob support.
- `Knock <https://github.com/guelfoweb/knock>`_ - A python tool designed to enumerate subdomains on a target domain through a wordlist.
- `Legion <https://github.com/carlospolop/legion>`_ - Automatic enumeration tool based on open source tools.
- `MapCIDR <https://github.com/projectdiscovery/mapcidr>`_ - Performs operations on subnets and CIDR ranges.
- `Masscan <https://github.com/robertdavidgraham/masscan>`_ - TCP port scanner, spews SYN packets asynchronously, scanning entire Internet in under 5 minutes.
- `Massdns <https://github.com/blechschmidt/massdns>`_ - High-performance DNS stub resolver for bulk lookups and subdomain enumeration.
- `Naabu <https://github.com/projectdiscovery/naabu>`_ - Fast port scanner written in Go, designed for reliable enumeration of valid ports.
- `Netdiscover <https://github.com/netdiscover-scanner/netdiscover>`_ - Active and passive ARP reconnaissance tool.
- `Nextnet <https://github.com/hdm/nextnet>`_ - Pivot point discovery tool.
- `Nmap <https://nmap.org>`_ - Free Security Scanner For Network Exploration & Security Audits.
- `OneForAll <https://github.com/shmilylty/OneForAll>`_ - Powerful subdomain collection tool.
- `Osmedeus <https://github.com/j3ssie/osmedeus>`_ - Orchestration engine for offensive security workflows and reconnaissance.
- `Puredns <https://github.com/d3mondev/puredns>`_ - Fast domain resolver and subdomain brute-forcer that filters out wildcards and DNS poisoning.
- `RED_HAWK <https://github.com/Tuhinshubhra/RED_HAWK>`_ - All-in-one tool for information gathering, vulnerability scanning and crawling.
- `Raccoon <https://github.com/evyatarmeged/Raccoon>`_ - Offensive security tool for reconnaissance and vulnerability scanning.
- `Recon-ng <https://github.com/lanmaster53/recon-ng>`_ - A full-featured Web Reconnaissance framework written in Python.
- `ReconFTW <https://github.com/six2dez/reconftw>`_ - Automated reconnaissance on a target domain, chaining the best tools for scanning and vulnerability discovery.
- `RustScan <https://github.com/RustScan/RustScan>`_ - The Modern Port Scanner. Find ports quickly (3 seconds at its fastest). Run scripts through our scripting engine (Python, Lua, Shell supported).
- `SMBMap <https://github.com/ShawnDEvans/smbmap>`_ - A handy SMB enumeration tool.
- `SPARTA <https://github.com/SECFORCE/sparta>`_ - Network Infrastructure Penetration Testing Tool.
- `SQLRecon <https://github.com/skahwah/SQLRecon>`_ - A C# MS SQL toolkit designed for offensive reconnaissance and post-exploitation.
- `Sandmap <https://github.com/trimstray/sandmap>`_ - Nmap front end with modules and hundreds of scan profiles.
- `ScanCannon <https://github.com/johnnyxmas/ScanCannon>`_ - Reconnaissance of massive external networks with masscan and nmap.
- `Scilla <https://github.com/edoardottt/scilla>`_ - Information gathering tool: DNS, subdomains, ports and directories enumeration.
- `Shosubgo <https://github.com/incogbyte/shosubgo>`_ - Grabs subdomains using the Shodan API.
- `ShuffleDNS <https://github.com/projectdiscovery/shuffledns>`_ - MassDNS wrapper to brute force and resolve subdomains with wildcard filtering.
- `Silver <https://github.com/s0md3v/Silver>`_ - Mass scans IPs for vulnerable services.
- `Smap <https://github.com/s0md3v/Smap>`_ - Drop-in replacement for Nmap powered by Shodan.
- `SubFinder <https://github.com/subfinder/subfinder>`_ - A subdomain discovery tool that discovers valid subdomains for websites. Designed as a passive framework to be useful for bug bounties and safe for penetration testing.
- `SubQuest <https://github.com/skepticfx/subquest>`_ - Fast, Elegant subdomain scanner using nodejs.
- `Subbrute <https://github.com/TheRook/subbrute>`_ - A DNS meta-query spider that enumerates DNS records, and subdomains.
- `Subjack <https://github.com/haccer/subjack>`_ - Subdomain takeover tool.
- `Sublist3r <https://github.com/aboul3la/Sublist3r>`_ - Fast subdomain enumeration tool using search engines and public sources.
- `Subzy <https://github.com/PentestPad/subzy>`_ - Subdomain takeover vulnerability checker.
- `Sudomy <https://github.com/screetsec/Sudomy>`_ - Subdomain enumeration and automated reconnaissance.
- `URLextractor <https://github.com/eschultze/URLextractor>`_ - Information gathering & website reconnaissance.
- `Uncover <https://github.com/projectdiscovery/uncover>`_ - Discovers exposed hosts on the internet using multiple search engines.
- `VHostScan <https://github.com/codingo/VHostScan>`_ - A virtual host scanner that performs reverse lookups, can be used with pivot tools, detect catch-all scenarios, aliases and dynamic default pages.
- `Waybackurls <https://github.com/tomnomnom/waybackurls>`_ - Fetches all the URLs the Wayback Machine knows for a domain.
- `Waymore <https://github.com/xnl-h4ck3r/waymore>`_ - Finds URLs from the Wayback Machine, Common Crawl, AlienVault OTX, URLScan and more.
- `Webanalyze <https://github.com/rverton/webanalyze>`_ - Uncovers technologies used on websites at scale (Wappalyzer port).
- `Wmap <https://github.com/MaYaSeVeN/Wmap>`_ - Information gathering for web hacking.
- `XRay <https://github.com/evilsocket/xray>`_ - A tool for recon, mapping and OSINT gathering from public networks.
- `ZDNS <https://github.com/zmap/zdns>`_ - Fast DNS lookup library and CLI tool.
- `ZGrab <https://github.com/zmap/zgrab2>`_ - Go Application Layer Scanner.
- `Zmap <https://zmap.io>`_ - An open-source network scanner that enables researchers to easily perform Internet-wide network studies.
- `dnsReaper <https://github.com/punk-security/dnsReaper>`_ - Subdomain takeover tool for attackers, bug bounty hunters and blue teams.
- `reNgine <https://github.com/yogeshojha/rengine>`_ - Automated reconnaissance framework for web applications.
- `rua-tool <https://github.com/joegarbett/rua-tool>`_ - Finds domains whose DMARC rua and ruf report addresses point at expired, registrable domains, and spiders websites to discover more of them.

Reporting
---------

- `APTRS <https://github.com/Anof-cyber/APTRS>`_ - Automated Penetration Testing Reporting System is an automated reporting tool in Python and Django. The tool allows Penetration testers to create a report directly without using the Traditional Docx file. It also provides an approach to keeping track of the projects and vulnerabilities.
- `DefectDojo <https://github.com/DefectDojo/django-DefectDojo>`_ - An open-source application vulnerability correlation and security orchestration tool.
- `Dradis <https://dradis.com/ce/>`_ - Colllaboration and reporting for IT Security teams.
- `Faraday <http://www.faradaysec.com>`_ - Collaborative Penetration Test and Vulnerability Management Platform.
- `Ghostwriter <https://github.com/GhostManager/Ghostwriter>`_ - Project management and reporting engine for red teams.
- `PentestOrbit <https://pentestorbit.runlocaltools.com/>`_ - Browser-local pen-test report builder with CVSS 3.1/4.0 scoring, CWE/OWASP mapping, evidence screenshots and print-to-PDF/Markdown export. Free core, one-time $29 Pro license.
- `PwnDoc <https://github.com/pwndoc/pwndoc>`_ - A pentest reporting application making it simple and easy to write your findings and generate a customizable Docx report. The main goal is to have more time to Pwn and less time to Doc by mutualizing data like vulnerabilities between users.
- `SysReptor <https://github.com/Syslifters/sysreptor>`_ - Customizable pentest reporting platform.
- `VECTR <https://github.com/SecurityRiskAdvisors/VECTR>`_ - A tool that facilitates tracking of your red and blue team testing activities to measure detection and prevention capabilities across different attack scenarios.
- `WriteHat <https://github.com/blacklanternsecurity/writehat>`_ - A reporting tool which removes Microsoft Word (and many hours of suffering) from the reporting process. Markdown --> HTML --> PDF. Created by penetration testers, for penetration testers - but can be used to generate any kind of report.
- `scanfuse <https://github.com/gencay-e/scanfuse>`_ - Offline CLI that merges and deduplicates findings from Nmap, Nuclei, ZAP, Burp, Nessus, Trivy, Semgrep and other scanners into unified Markdown, HTML, JSON, CSV, SARIF or PDF reports.

TLS
---

- `BadSSL <https://github.com/chromium/badssl.com>`_ - Test site with many bad TLS configurations to test clients.
- `Cipherscan <https://github.com/mozilla/cipherscan>`_ - A very simple way to find out which SSL ciphersuites are supported by a target.
- `CryptoLyzer <https://gitlab.com/coroner/cryptolyzer>`_ - Fast, flexible and comprehensive server cryptographic protocol (TLS, SSL, SSH, DNSSEC) and related setting (HTTP headers, DNS records) analyzer and fingerprint (JA3, HASSH tag) generator with Python API and CLI.
- `JARM <https://github.com/salesforce/jarm>`_ - Active TLS server fingerprinting tool.
- `Rupture <https://github.com/dionyziz/rupture/>`_ - A framework for BREACH and other compression-based crypto attacks.
- `SSL Labs Scan <https://github.com/ssllabs/ssllabs-scan>`_ - Command-line client for the SSL Labs APIs, for automated and bulk TLS testing.
- `SSLMap <https://github.com/iphelix/sslmap>`_ - TLS/SSL cipher suite scanner.
- `SSLyze <https://github.com/nabla-c0d3/sslyze>`_ - SSL configuration scanner.
- `Sslscan <https://github.com/rbsec/sslscan>`_ - Tests SSL/TLS services for supported protocols and cipher suites.
- `TLSX <https://github.com/projectdiscovery/tlsx>`_ - Fast and configurable TLS grabber for TLS-based data collection.
- `Testssl.sh <https://github.com/testssl/testssl.sh>`_ - Testing TLS/SSL encryption anywhere on any port.
- `Tls-scan <https://github.com/prbinu/tls-scan>`_ - An Internet scale, blazing fast SSL/TLS scanner (non-blocking, event-driven .
- `Tls_prober <https://github.com/WestpointLtd/tls_prober.git>`_ - Fingerprint a server's SSL/TLS implementation.

Tunneling and Exfiltration
--------------------------

- `3proxy <https://github.com/3proxy/3proxy>`_ - Tiny free proxy server supporting HTTP, SOCKS and port mapping.
- `ABPTTS <https://github.com/nccgroup/ABPTTS>`_ - A Black Path Toward The Sun uses a Python client script and a web application server page/package to tunnel TCP traffic over an HTTP/HTTPS connection to a web application server. In other words, anywhere that one could deploy a web shell, one should now be able to establish a full TCP tunnel. This permits making RDP, interactive SSH, Meterpreter, and other connections through the web application server.
- `Chisel <https://github.com/jpillora/chisel>`_ - Fast TCP/UDP tunnel transported over HTTP and secured via SSH.
- `DET <https://github.com/sensepost/DET>`_ - (extensible) Data Exfiltration Toolkit (DET).
- `DNSExfiltrator <https://github.com/Arno0x/DNSExfiltrator>`_ - Data exfiltration over a DNS covert channel.
- `DNSlivery <https://github.com/no0be/DNSlivery>`_ - Easy files and payloads delivery over DNS.
- `Dnscat2 <https://github.com/iagox86/dnscat2>`_ - Creates an encrypted command and control channel over the DNS protocol.
- `Dnsteal <https://github.com/m57/dnsteal>`_ - DNS Exfiltration tool for stealthily sending files over DNS requests.
- `Exe2hex <https://github.com/g0tmi1k/exe2hex>`_ - Inline file transfer using in-built Windows tools (DEBUG.exe or PowerShell).
- `Frp <https://github.com/fatedier/frp>`_ - Fast reverse proxy to expose a local server behind a NAT or firewall to the Internet.
- `GOST <https://github.com/ginuerzh/gost>`_ - Simple tunnel written in Go, supporting many protocols.
- `Goshs <https://github.com/goshs-labs/goshs>`_ - Single-binary file server for red teamers with HTTP, WebDAV, SFTP, SMB, LDAP and NTLM hash capture.
- `Invoke-SocksProxy <https://github.com/p3nt4/Invoke-SocksProxy>`_ - SOCKS proxy and reverse SOCKS server in PowerShell.
- `Iodine <http://code.kryo.se/iodine>`_ - Lets you tunnel IPv4 data through a DNS server.
- `Jir-thief <https://github.com/antman1p/Jir-Thief>`_ - A Red Team tool for exfiltrating sensitive data from Jira tickets.
- `Ligolo-ng <https://github.com/nicocha30/ligolo-ng>`_ - Advanced yet simple tunneling and pivoting tool that uses a TUN interface.
- `Mallory <https://github.com/justmao945/mallory>`_ - HTTP/HTTPS proxy over SSH.
- `MeterSSH <https://github.com/trustedsec/meterssh>`_ - A way to take shellcode, inject it into memory then tunnel whatever port you want to over SSH to mask any type of communications as a normal SSH connection. The way it works is by injecting shellcode into memory, then wrapping a port spawned (meterpeter in this case) by the shellcode over SSH back to the attackers machine. Then connecting with meterpreter's listener to localhost will communicate through the SSH proxy, to the victim through the SSH tunnel. All communications are relayed through the SSH tunnel and not through the network.
- `Neo-reGeorg <https://github.com/L-codes/Neo-reGeorg>`_ - Tunnels traffic through a web shell, a refactored reGeorg.
- `PacketWhisper <https://github.com/TryCatchHCF/PacketWhisper>`_ - Stealthily Transfer Data & Defeat Attribution Using DNS Queries & Text-Based Steganography, without the need for attacker-controlled Name Servers or domains; Evade DLP/MLS Devices; Defeat Data- & DNS Name Server Whitelisting Controls. Convert any file type (e.g. executables, Office, Zip, images) into a list of Fully Qualified Domain Names (FQDNs), use DNS queries to transfer data. Simple yet extremely effective.
- `PingTunnel <https://github.com/esrrhs/pingtunnel>`_ - Tunnels TCP and UDP traffic over ICMP.
- `Pivoter <https://github.com/trustedsec/pivoter>`_ - A proxy tool for pentesters to have easier lateral movement.
- `ProxyChains-NG <https://github.com/rofl0r/proxychains-ng>`_ - Hooks network calls of dynamically linked programs and redirects them through SOCKS or HTTP proxies.
- `Pwnat <https://sa.my/pwnat/>`_ - Punches holes in firewalls and NATs allowing any numbers of clients behind NATs to directly connect to a server behind a different NAT.
- `PyExfil <https://github.com/ytisf/PyExfil>`_ - Toolkit for researching data exfiltration techniques over network, physical and steganographic channels.
- `Rpc2socks <https://github.com/lexfo/rpc2socks>`_ - Post-exploit tool that enables a SOCKS tunnel via a Windows host using an extensible custom RPC proto over SMB through a named pipe.
- `SocksOverRDP <https://github.com/nccgroup/SocksOverRDP>`_ - Socks5/4/4a Proxy support for Remote Desktop Protocol / Terminal Services.
- `Stowaway <https://github.com/ph4ntonn/Stowaway>`_ - Multi-hop proxy tool for pentesters.
- `Tgcd <http://tgcd.sourceforge.net>`_ - A simple Unix network utility to extend the accessibility of TCP/IP based network services beyond firewalls.

Vulnerability Scanning
----------------------

- `Adversarial Robustness Toolbox <https://adversarial-robustness-toolbox.readthedocs.io>`_ - Python library to evaluate and defend machine learning models against evasion, poisoning, extraction and inference attacks.
- `AgentDojo <https://github.com/ethz-spylab/agentdojo>`_ - Dynamic environment to evaluate attacks and defenses for LLM agents.
- `Akto <https://github.com/akto-api-security/akto>`_ - Security platform for APIs, AI agents, MCP servers and LLM applications.
- `Artemis <https://github.com/CERT-Polska/Artemis>`_ - Modular vulnerability scanner with automatic report generation.
- `CAI <https://github.com/aliasrobotics/cai>`_ - Framework to build AI agents that automate offensive and defensive security tasks.
- `Dark-Moon <https://github.com/ASCIT31/Dark-Moon>`_ - Autonomous AI penetration testing with specialist agents for web, API, cloud, Active Directory and Kubernetes.
- `DeepTeam <https://github.com/confident-ai/deepteam>`_ - Framework to red team LLMs and AI agents.
- `Dorkbot <https://github.com/utiso/dorkbot>`_ - Scans search engine results for vulnerabilities.
- `Flan <https://github.com/cloudflare/flan>`_ - A pretty sweet vulnerability scanner.
- `Foolbox <https://github.com/bethgelab/foolbox>`_ - Creates adversarial examples that fool neural networks in PyTorch, TensorFlow and JAX.
- `FuzzyAI <https://github.com/cyberark/FuzzyAI>`_ - Automated LLM fuzzing to find jailbreaks.
- `Garak <https://github.com/NVIDIA/garak>`_ - LLM vulnerability scanner that probes models for jailbreaks, prompt injection, leakage and more.
- `HarmBench <https://github.com/centerforaisafety/HarmBench>`_ - Standardized evaluation framework for automated red teaming of LLMs.
- `Is-website-vulnerable <https://github.com/lirantal/is-website-vulnerable>`_ - Finds publicly known vulnerabilities in a website's frontend JavaScript libraries.
- `Jira-Scan <https://github.com/random-robbie/Jira-Scan>`_ - Jira scanner for CVE-2017-9506.
- `LLM Attacks <https://github.com/llm-attacks/llm-attacks>`_ - Universal and transferable adversarial attacks on aligned language models.
- `Log4jscanlinux <https://github.com/Qualys/log4jscanlinux>`_ - This shell script intends to collect necessary details and help detect CVE-2021-44228 and CVE-2021-45046 vulnerabilities reported in Log4j.
- `Log4jscanwin <https://github.com/Qualys/log4jscanwin>`_ - The Log4jScanner.exe utility helps to detect CVE-2021-44228 and CVE-2021-45046 vulnerabilities. The utility will scan the entire hard drive(s) including archives (and nested JARs) for the Java class that indicates the Java application contains a vulnerable log4j library. The utility will output its results to a console.
- `Nessus <http://www.tenable.com/products/nessus-vulnerability-scanner>`_ - Vulnerability, configuration, and compliance assessment.
- `Nexpose <https://www.rapid7.com/products/nexpose/>`_ - Vulnerability Management & Risk Management Software.
- `Nmap-vulners <https://github.com/vulnersCom/nmap-vulners>`_ - Nmap NSE script that maps detected services to CVEs and known exploits.
- `Nuclei <https://github.com/projectdiscovery/nuclei>`_ - Fast template-based vulnerability scanner with thousands of community templates for CVEs, misconfigurations and exposures.
- `Nuclei Templates <https://github.com/projectdiscovery/nuclei-templates>`_ - Community-curated templates that drive the Nuclei vulnerability scanner.
- `OniOps <https://github.com/ares-369/oniops>`_ - Self-hosted AI red-team framework that orchestrates tools such as Nmap, Nuclei and ffuf within a locked scope, verifies findings against real responses and retests them without an LLM.
- `OpenVAS <http://www.openvas.org>`_ - Open Source vulnerability scanner and manager.
- `Pentest-Swarm-AI <https://github.com/Armur-Ai/Pentest-Swarm-AI>`_ - Autonomous AI pentester: a swarm of recon, exploit and report agents for web apps and APIs.
- `Promptfoo <https://github.com/promptfoo/promptfoo>`_ - Tests and red teams LLM applications: prompts, agents and RAG pipelines.
- `Purple Llama <https://github.com/meta-llama/PurpleLlama>`_ - Meta tools to assess and improve the security of LLMs, including CyberSecEval and Llama Guard.
- `PyRIT <https://github.com/microsoft/PyRIT>`_ - Python Risk Identification Tool to red team generative AI systems.
- `Raptor <https://github.com/gadievron/raptor>`_ - Turns Claude Code into an offensive and defensive security agent with rules, sub-agents and skills.
- `RedAmon <https://github.com/samugit83/redamon>`_ - Self-hosted AI penetration testing framework that maps the attack surface into a graph and exploits it with human approval gates.
- `Sn1per <https://github.com/1N3/Sn1per>`_ - Automated penetration testing and attack surface management platform.
- `Spoodle <https://github.com/vjex/spoodle>`_ - A mass subdomain + poodle vulnerability scanner.
- `TextAttack <https://github.com/QData/TextAttack>`_ - Framework for adversarial attacks, data augmentation and training in NLP.
- `Tsunami <https://github.com/google/tsunami-security-scanner>`_ - General purpose network security scanner with an extensible plugin system for detecting high severity vulnerabilities with high confidence.
- `Vigolium <https://github.com/vigolium/vigolium>`_ - Vulnerability scanner combining agentic AI with native scanning modules.
- `Vuls <https://github.com/future-architect/vuls>`_ - Vulnerability scanner for Linux/FreeBSD, agentless, written in Go.
- `Vulscan <https://github.com/scipag/vulscan>`_ - Vulnerability scanning with Nmap NSE against offline vulnerability databases.
- `Watchdog <https://github.com/flipkart-incubator/watchdog>`_ - A Comprehensive Security Scanning and a Vulnerability Management Tool.
- `cvENGINE <https://github.com/hevnsnt/CVEngine>`_ - Self-hosted external attack surface assessment that matches new CVEs to discovered hosts and validates them with read-only checks.
- `openness <https://getopenness.com>`_ - Agentless credentialed vulnerability scanner for Linux and Windows servers that matches installed packages against vendor security data, with evidence for every finding.

Web
---

- `APIKit <https://github.com/API-Security/APIKit>`_ - Burp Suite extension to discover, scan and audit APIs.
- `Arachni <https://ecsypno.com/pages/arachni-web-application-security-scanner-framework>`_ - Web Application Security Scanner Framework.
- `Argumentinjectionhammer <https://github.com/nccgroup/argumentinjectionhammer>`_ - A Burp Extension designed to identify argument injection vulnerabilities.
- `Arjun <https://github.com/s0md3v/Arjun>`_ - HTTP parameter discovery suite to find hidden query and body parameters.
- `Astra <https://github.com/flipkart-incubator/Astra>`_ - Automated security testing for REST APIs.
- `AuthMatrix <https://github.com/SecurityInnovation/AuthMatrix>`_ - Burp Suite extension to test authorization in web applications and web services.
- `Autorize <https://github.com/Quitten/Autorize>`_ - Burp Suite extension that detects authorization enforcement issues automatically.
- `BBScan <https://github.com/lijiejie/BBScan>`_ - Fast scanner to find potentially vulnerable targets among many web servers.
- `Backslash Powered Scanner <https://github.com/PortSwigger/backslash-powered-scanner>`_ - Burp Suite extension that finds unknown classes of injection vulnerabilities.
- `BeEF <http://beefproject.com>`_ - The Browser Exploitation Framework Project.
- `BlackBox Protobuf Burp Extension <https://github.com/nccgroup/blackboxprotobuf>`_ - A Burp Suite extension for decoding and modifying arbitrary protobuf messages without the protobuf type definition.
- `BlackWidow <https://github.com/1N3/BlackWidow>`_ - Web application scanner that gathers OSINT and fuzzes for OWASP vulnerabilities.
- `BlindElephant <http://blindelephant.sourceforge.net>`_ - Web Application Fingerprinter.
- `Breacher <https://github.com/s0md3v/Breacher>`_ - Admin panel finder.
- `Brosec <https://github.com/gabemarshall/Brosec>`_ - An interactive reference tool to help security professionals utilize useful payloads and commands.
- `BruteCookie <https://github.com/captain-woof/bruteCookie>`_ - A simple, fast http/s cookie bruteforcing tool, with support for a few common encoding methods.
- `Burp Suite <http://portswigger.net/burp/>`_ - An integrated platform for performing security testing of web applications.
- `CMSeeK <https://github.com/Tuhinshubhra/CMSeeK>`_ - CMS detection and exploitation suite for WordPress, Joomla, Drupal and over 180 other CMSs.
- `Caido <https://caido.io>`_ - Lightweight web security auditing toolkit and intercepting proxy.
- `Cherrybomb <https://github.com/blst-security/cherrybomb>`_ - Audits API specifications and runs API security tests.
- `Clairvoyance <https://github.com/nikitastupin/clairvoyance>`_ - Obtains a GraphQL API schema even when introspection is disabled.
- `Cms-explorer <https://code.google.com/archive/p/cms-explorer/>`_ - CMS Explorer is designed to reveal the the specific modules, plugins, components and themes that various CMS driven web sites are running.
- `Collaborator Everywhere <https://github.com/PortSwigger/collaborator-everywhere>`_ - Burp Suite extension that injects headers to reveal backend systems through Collaborator pingbacks.
- `Commix <http://www.commixproject.com>`_ - Automated All-in-One OS Command Injection and Exploitation Tool.
- `Corsy <https://github.com/s0md3v/Corsy>`_ - Scanner for CORS misconfigurations.
- `CrackQL <https://github.com/nicholasaleks/CrackQL>`_ - GraphQL password brute-force and fuzzing utility.
- `Crawlergo <https://github.com/Qianlitp/crawlergo>`_ - Browser-based crawler for web vulnerability scanners.
- `Crlfuzz <https://github.com/dwisiswant0/crlfuzz>`_ - A fast tool to scan CRLF vulnerability written in Go.
- `DSSS <https://github.com/stamparm/DSSS>`_ - Damn Small SQLi Scanner.
- `DTD Finder <https://github.com/GoSecure/dtd-finder>`_ - Lists local DTDs and generates XXE payloads that use them.
- `Dalfox <https://github.com/hahwul/dalfox>`_ - Fast parameter analysis and XSS scanner with DOM and blind XSS verification.
- `Dirble <https://github.com/nccgroup/dirble>`_ - Fast directory scanning and scraping tool.
- `Dirsearch <https://github.com/maurosoria/dirsearch>`_ - Web path brute-forcer to discover hidden directories and files.
- `Docem <https://github.com/whitel1st/docem>`_ - Embeds XXE and XSS payloads in docx, odt, pptx and xlsx files.
- `Domdig <https://github.com/fcavallarin/domdig>`_ - DOM XSS scanner for single page applications.
- `Droopescan <https://github.com/SamJoan/droopescan>`_ - Plugin-based scanner for CMSs, mainly Drupal and SilverStripe.
- `Drupwn <https://github.com/immunIT/drupwn>`_ - Drupal enumeration & exploitation tool.
- `Dvcs-ripper <https://github.com/kost/dvcs-ripper>`_ - Rip web accessible (distributed) version control systems.
- `Feroxbuster <https://github.com/epi052/feroxbuster>`_ - Fast recursive content discovery tool written in Rust.
- `Ffuf <https://github.com/ffuf/ffuf>`_ - Fuzz Faster U Fool - Fast web fuzzer written in Go.
- `Fimap <https://tha-imax.de/git/root/fimap>`_ - Find, prepare, audit, exploit and even google automatically for LFI/RFI bugs.
- `Fuxploider <https://github.com/almandin/fuxploider>`_ - File upload vulnerability scanner and exploitation tool.
- `GF Patterns <https://github.com/1ndianl33t/Gf-Patterns>`_ - Patterns for gf to grep parameters prone to SSRF, RCE, LFI, SQLi, SSTI and more.
- `Gf <https://github.com/tomnomnom/gf>`_ - Wrapper around grep with patterns to find interesting parameters and strings.
- `Ghauri <https://github.com/r0oth3x49/ghauri>`_ - Advanced cross-platform tool that automates detecting and exploiting SQL injection.
- `Git-dumper <https://github.com/arthaud/git-dumper>`_ - Dumps a git repository exposed on a website.
- `GitTools <https://github.com/internetwache/GitTools>`_ - Tools to find, download and extract websites' exposed .git repositories.
- `Gitjacker <https://github.com/liamg/gitjacker>`_ - Leaks git repositories from misconfigured websites.
- `GoSpider <https://github.com/jaeles-project/gospider>`_ - Fast web spider written in Go.
- `GoTestWAF <https://github.com/wallarm/gotestwaf>`_ - Evaluates WAF and API security tools for detection logic and bypasses.
- `Gobuster <https://github.com/OJ/gobuster>`_ - Directory/file & DNS busting tool written in Go.
- `GraphQL Cop <https://github.com/dolevf/graphql-cop>`_ - Security auditor for GraphQL APIs.
- `GraphQL Voyager <https://github.com/APIs-guru/graphql-voyager>`_ - Represents any GraphQL API as an interactive graph.
- `GraphQLmap <https://github.com/swisskyrepo/GraphQLmap>`_ - Scripting engine to interact with GraphQL endpoints for pentesting.
- `Graphw00f <https://github.com/dolevf/graphw00f>`_ - GraphQL server engine fingerprinting tool.
- `H2t <https://github.com/gildasio/h2t>`_ - Scans a website and suggests security headers to apply.
- `HTTP Request Smuggler <https://github.com/PortSwigger/http-request-smuggler>`_ - Burp Suite extension to find and exploit HTTP request smuggling.
- `HTTP Toolkit <https://github.com/httptoolkit/httptoolkit>`_ - Open source tool to intercept, debug and mock HTTP(S) traffic.
- `HackTools <https://github.com/LasCC/HackTools>`_ - All-in-one browser extension for offensive security professionals.
- `Hakrawler <https://github.com/hakluke/hakrawler>`_ - Fast web crawler to discover endpoints and assets in a web application.
- `Hetty <https://github.com/dstotijn/hetty>`_ - HTTP toolkit for security research: intercepting proxy, request history and manual testing.
- `Http2smugl <https://github.com/neex/http2smugl>`_ - Detects and exploits HTTP request smuggling via HTTP/2 to HTTP/1.1 conversion.
- `InQL <https://github.com/doyensec/inql>`_ - Burp Suite extension for GraphQL security testing: introspection, query generation and attacks.
- `Interactsh <https://github.com/projectdiscovery/interactsh>`_ - Out-of-band interaction server and client to detect blind vulnerabilities through DNS, HTTP and SMTP callbacks.
- `JSONBee <https://github.com/zigoo0/JSONBee>`_ - Ready to use JSONP endpoints to bypass content security policies.
- `JWT-Hack <https://github.com/hahwul/jwt-hack>`_ - JSON Web Token hacking toolkit.
- `Jaeles <https://github.com/jaeles-project/jaeles>`_ - Automated web application testing with signatures.
- `Jok3r <https://github.com/koutto/jok3r>`_ - Network and Web Pentest Framework.
- `Joomscan <https://github.com/OWASP/joomscan>`_ - Joomla CMS scanner.
- `Jsluice <https://github.com/BishopFox/jsluice>`_ - Extracts URLs, paths and secrets from JavaScript.
- `Jwt_tool <https://github.com/ticarpi/jwt_tool>`_ - A toolkit for testing, tweaking and cracking JSON Web Tokens.
- `Kadabra <https://github.com/D35m0nd142/Kadabra>`_ - Automatic LFI Exploiter and Scanner, written in C++ and a couple extern module in Python.
- `Kadimus <https://github.com/P0cL4bs/Kadimus>`_ - LFI scan and exploit tool.
- `Katana <https://github.com/projectdiscovery/katana>`_ - Next-generation crawling and spidering framework with headless browsing and JavaScript parsing.
- `Kiterunner <https://github.com/assetnote/kiterunner>`_ - Contextual content discovery tool for APIs.
- `LFiFreak <https://github.com/OsandaMalith/LFiFreak>`_ - Automated LFI exploiter with bind and reverse shells.
- `Liffy <https://github.com/hvqzao/liffy>`_ - LFI exploitation tool.
- `LinkFinder <https://github.com/GerbenJavado/LinkFinder>`_ - A python script that finds endpoints in JavaScript files.
- `Logger++ <https://github.com/nccgroup/LoggerPlusPlus>`_ - Burp Suite extension that logs requests and responses from every tool, with filters and highlighting.
- `Loxs <https://github.com/coffinxp/loxs>`_ - Scanner for SQLi, CRLF, XSS, LFI and open redirects.
- `Meg <https://github.com/tomnomnom/meg>`_ - Fetches many paths from many hosts without overloading them.
- `Mitmproxy2swagger <https://github.com/alufers/mitmproxy2swagger>`_ - Automagically reverse-engineer REST APIs via capturing traffic. A tool for automatically converting mitmproxy captures to OpenAPI 3.0 specifications. This means that you can automatically reverse-engineer REST APIs by just running the apps and capturing the traffic.
- `Monsoon <https://github.com/RedTeamPentesting/monsoon>`_ - Fast HTTP enumerator.
- `Netsparker <https://www.invicti.com/>`_ - Web Application Security Scanner.
- `Nikto2 <https://github.com/sullo/nikto>`_ - Web application vulnerability scanner.
- `NoSQLMap <http://www.nosqlmap.net>`_ - Automated Mongo database and NoSQL web application exploitation tool.
- `Nomore403 <https://github.com/devploit/nomore403>`_ - Finds HTTP 403/401 bypasses through path, method and header mutations.
- `Nowafpls <https://github.com/assetnote/nowafpls>`_ - Burp Suite extension that bypasses WAFs by inserting junk data.
- `OXML XXE <https://github.com/BuffaloWill/oxml_xxe>`_ - Embeds XXE payloads into Office and other XML-based file formats.
- `OpenRedireX <https://github.com/devanshbatham/OpenRedireX>`_ - Fuzzer for open redirect vulnerabilities.
- `Oralyzer <https://github.com/r0075h3ll/Oralyzer>`_ - Probes websites for open redirects, CRLF injection and DOM XSS.
- `PPFuzz <https://github.com/dwisiswant0/ppfuzz>`_ - Scans for client-side prototype pollution vulnerabilities.
- `Param Miner <https://github.com/PortSwigger/param-miner>`_ - Burp Suite extension that finds hidden, unlinked parameters, useful for web cache poisoning.
- `ParamSpider <https://github.com/devanshbatham/ParamSpider>`_ - Mines URLs with parameters from web archives for bug hunting and fuzzing.
- `PayloadsAllTheThings <https://github.com/swisskyrepo/PayloadsAllTheThings>`_ - A list of useful payloads and bypass for Web Application Security and Pentest/CTF.
- `Php-jpeg-injector <https://github.com/dlegs/php-jpeg-injector>`_ - Injects php payloads into jpeg images.
- `Proxyman <https://github.com/ProxymanApp/Proxyman>`_ - Modern. Native. Delightful Web Debugging Proxy for macOS, iOS, and Android.
- `PwnFox <https://github.com/yeswehack/PwnFox>`_ - Firefox and Burp extension with tools for security audits.
- `Pyfiscan <https://github.com/fgeek/pyfiscan>`_ - Free web-application vulnerability and version scanner.
- `REcollapse <https://github.com/0xacb/recollapse>`_ - Black-box regex fuzzing to bypass validations and discover normalizations in web applications.
- `Ratproxy <https://code.google.com/archive/p/ratproxy/>`_ - A semi-automated, largely passive web application security audit tool, optimized for an accurate and sensitive detection, and automatic annotation, of potential problems.
- `RecurseBuster <https://github.com/C-Sto/recursebuster>`_ - Rapid content discovery tool for recursively querying webservers, handy in pentesting and web application assessments.
- `Relative-url-extractor <https://github.com/jobertabma/relative-url-extractor>`_ - A small tool that extracts relative URLs from a file.
- `Rust Suite <https://github.com/BobongKu/rust-suite>`_ - Native intercepting proxy workbench for HTTP, WebSocket and non-HTTP TCP protocols, with gRPC/Protobuf and MQTT dissection.
- `SPartan <https://github.com/sensepost/SPartan>`_ - Frontpage and Sharepoint fingerprinting and attack tool.
- `SQLMap <http://sqlmap.org>`_ - Automatic SQL injection and database takeover tool.
- `SQLNinja <http://sqlninja.sourceforge.net/>`_ - SQL Server injection & takeover tool.
- `SSRF Sheriff <https://github.com/teknogeek/ssrf-sheriff>`_ - Simple SSRF testing server.
- `SSRFmap <https://github.com/swisskyrepo/SSRFmap>`_ - Automatic SSRF fuzzer and exploitation tool.
- `SSTImap <https://github.com/vladko312/SSTImap>`_ - Automatic detection and exploitation of server-side template injection, with an interactive interface.
- `Second Order <https://github.com/mhmdiaa/second-order>`_ - Second-order subdomain takeover scanner.
- `SecretFinder <https://github.com/m4ll0k/SecretFinder>`_ - Finds sensitive data such as API keys and tokens in JavaScript files.
- `SerializationDumper <https://github.com/NickstaDB/SerializationDumper>`_ - Dumps Java serialization streams in a human readable form.
- `Shannon <https://github.com/KeygraphHQ/shannon>`_ - AI pentester for web applications and APIs: analyses source code and runs real exploits to prove vulnerabilities.
- `Shortscan <https://github.com/bitquark/shortscan>`_ - IIS short filename enumeration tool.
- `Singularity <https://github.com/nccgroup/singularity>`_ - DNS rebinding attack framework.
- `Skipfish <https://code.google.com/archive/p/skipfish/>`_ - An active web application security reconnaissance tool. It prepares an interactive sitemap for the targeted site by carrying out a recursive crawl and dictionary-based probes.
- `Smuggler <https://github.com/defparam/smuggler>`_ - HTTP request smuggling and desync testing tool.
- `Snallygaster <https://github.com/hannob/snallygaster>`_ - Scans HTTP servers for secret and sensitive files.
- `Sourcemapper <https://github.com/denandz/sourcemapper>`_ - Extracts JavaScript source trees from sourcemap files.
- `Sparty <https://github.com/0xdevalias/sparty>`_ - MS Sharepoint and Frontpage Auditing Tool.
- `Strix <https://github.com/usestrix/strix>`_ - Autonomous AI agents that find and validate vulnerabilities in applications.
- `TIDoS-Framework <https://github.com/0xInfection/TIDoS-Framework>`_ - Manual web application penetration testing framework.
- `TPLMap <https://github.com/epinna/tplmap>`_ - Automatic Server-Side Template Injection Detection and Exploitation Tool.
- `Toxssin <https://github.com/t3l3machus/toxssin>`_ - XSS exploitation command-line interface and payload generator.
- `Tracy <https://github.com/nccgroup/tracy>`_ - A tool designed to assist with finding all sinks and sources of a web application and display these results in a digestible manner.
- `Turbo Intruder <https://github.com/PortSwigger/turbo-intruder>`_ - Burp Suite extension to send large numbers of HTTP requests and analyse the results.
- `Viewgen <https://github.com/0xacb/viewgen>`_ - ASP.NET ViewState tool that generates signed and encrypted payloads with leaked keys.
- `W3af <http://w3af.org>`_ - Web application attack and audit framework.
- `WPScan <https://wpscan.com/wordpress-cli-scanner/>`_ - WPScan is a black box WordPress vulnerability scanner.
- `WPSploit <https://github.com/espreto/wpsploit>`_ - Exploiting Wordpress With Metasploit.
- `WS-Attacker <https://github.com/RUB-NDS/WS-Attacker>`_ - A modular framework for web services penetration testing.
- `WStalker <https://github.com/nccgroup/wstalker>`_ - An easy proxy.
- `Wafw00f <https://github.com/EnableSecurity/wafw00f>`_ - Identifies and fingerprints web application firewalls in front of a website.
- `Wapiti <https://wapiti.sourceforge.io/>`_ - Web application vulnerability scanner.
- `Web Cache Vulnerability Scanner <https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner>`_ - Tests web applications for web cache poisoning.
- `Weevely3 <https://github.com/epinna/weevely3>`_ - Weaponized web shell.
- `Wfuzz <https://github.com/xmendez/wfuzz>`_ - Web application fuzzer.
- `WhatWaf <https://github.com/Ekultek/WhatWaf>`_ - Detects and bypasses web application firewalls.
- `WhatWeb <https://www.morningstarsecurity.com/research/whatweb>`_ - Website Fingerprinter.
- `Wordpress Exploit Framework <https://github.com/rastating/wordpress-exploit-framework>`_ - A Ruby framework for developing and using modules which aid in the penetration testing of WordPress powered websites and systems.
- `Wuzz <https://github.com/asciimoo/wuzz>`_ - Interactive cli tool for HTTP inspection
- `X8 <https://github.com/Sh1Yo/x8>`_ - Hidden parameters discovery suite.
- `XSRFProbe <https://github.com/0xInfection/XSRFProbe>`_ - Cross-site request forgery (CSRF) audit and exploitation toolkit.
- `XSS-keylogger <https://github.com/hadynz/xss-keylogger>`_ - A keystroke logger to exploit XSS vulnerabilities in a site.
- `XSSer <https://github.com/epsylon/xsser>`_ - Automatic framework to detect, exploit and report XSS vulnerabilities.
- `XSStrike <https://github.com/s0md3v/XSStrike>`_ - Advanced XSS detection suite with a context-aware payload generator and fuzzing engine.
- `XSpear <https://github.com/hahwul/XSpear>`_ - Powerfull XSS Scanning and Parameter analysis tool&gem.
- `XXEServ <https://github.com/staaldraad/xxeserv>`_ - Mini web server with FTP support for XXE payloads.
- `XXEinjector <https://github.com/enjoiz/XXEinjector>`_ - Automatic exploitation of XXE vulnerabilities, including out of band methods.
- `Xsscrapy <https://github.com/DanMcInerney/xsscrapy>`_ - XSS spider.
- `Yasuo <https://github.com/0xsauby/yasuo>`_ - A ruby script that scans for vulnerable & exploitable 3rd-party web applications on a network.
- `Zed Attack Proxy (ZAP) <https://www.zaproxy.org/>`_ - The OWASP ZAP core project.
- `ezXSS <https://github.com/ssl/ezXSS>`_ - Blind cross-site scripting testing platform.
- `getJS <https://github.com/003random/getJS>`_ - Fetches all JavaScript files of a website.
- `isitcooked <https://github.com/ukraine/isitcooked>`_ - Passive pre-launch security check of a website: HTTPS and security headers, SPF/DMARC records and exposed .env, .git and source map files.
- `jSQL Injection <https://github.com/ron190/jsql-injection>`_ - Java application for automatic SQL injection.
- `x8-Burp <https://github.com/Impact-I/x8-Burp>`_ - Hidden parameters discovery suite wrapper.
- `xnLinkFinder <https://github.com/xnl-h4ck3r/xnLinkFinder>`_ - Discovers endpoints, parameters and secrets, and builds a target-specific wordlist.

Wireless
--------

- `Aircrack-ng <http://www.aircrack-ng.org>`_ - An 802.11 WEP and WPA-PSK keys cracking program.
- `Airgeddon <https://github.com/v1s1t0r1sh3r3/airgeddon/>`_ - This is a multi-use bash script for Linux systems to audit wireless networks.
- `Btlejack <https://github.com/virtualabs/btlejack>`_ - Bluetooth Low Energy swiss-army knife: sniffing, jamming and hijacking.
- `CubicSDR <https://github.com/cjcliffe/CubicSDR>`_ - Cross-platform software defined radio application.
- `EAPHammer <https://github.com/s0lst1c3/eaphammer>`_ - Targeted evil twin attacks against WPA2-Enterprise networks.
- `ESP32 Marauder <https://github.com/justcallmekoko/ESP32Marauder>`_ - Suite of WiFi and Bluetooth offensive and defensive tools for the ESP32.
- `Fluxion <https://github.com/FluxionNetwork/fluxion>`_ - Social engineering Wi-Fi attack tool that captures WPA/WPA2 keys with a rogue access point.
- `GR-GSM <https://github.com/ptrkrysik/gr-gsm>`_ - GNU Radio blocks and tools to receive GSM transmissions.
- `Hcxdumptool <https://github.com/ZerBea/hcxdumptool>`_ - Captures packets from WLAN devices to attack WPA/WPA2 handshakes and PMKIDs.
- `Hcxtools <https://github.com/ZerBea/hcxtools>`_ - Converts captured WLAN packets into hash formats for Hashcat and John the Ripper.
- `Kismet <https://kismetwireless.net/>`_ - Wireless network detector, sniffer, and IDS.
- `Krackattacks-scripts <https://github.com/vanhoefm/krackattacks-scripts>`_ - Scripts to test if clients or access points (APs) are affected by the KRACK attack against WPA2.
- `LANs.py <https://github.com/DanMcInerney/LANs.py>`_ - Inject code, jam wifi, and spy on wifi users.
- `LoRaWAN Auditing Framework <https://github.com/IOActive/laf>`_ - IoT deployments just keep growing and one part of that significant grow is composed of millions of LPWAN (low-power wide-area network) sensors deployed at hundreds of cities (Smart Cities) around the world, also at industries and homes. One of the most used LPWAN technologies is LoRa for which LoRaWAN is the network standard (MAC layer). LoRaWAN is a secure protocol with built in encryption but implementation issues and weaknesses affect the security of most current deployments.
- `Mass-deauth <https://github.com/Andy-Maclachlan/mass-deauth>`_ - A script for 802.11 mass-deauthentication.
- `Pwnagotchi <https://pwnagotchi.ai>`_ - Device that learns from its Wi-Fi environment, with reinforcement learning, to capture WPA handshakes.
- `RTLAMR <https://github.com/bemasher/rtlamr>`_ - RTL-SDR receiver for Itron ERT compatible smart meters.
- `Reaver <https://code.google.com/archive/p/reaver-wps>`_ - Brute force attack against Wifi Protected Setup.
- `SDRTrunk <https://github.com/DSheirer/sdrtrunk>`_ - Decodes, monitors and records trunked mobile radio protocols with software defined radios.
- `SDRangel <https://github.com/f4exb/sdrangel>`_ - SDR receiver and transmitter software for many devices.
- `Sniffle <https://github.com/nccgroup/Sniffle>`_ - A sniffer for Bluetooth 5 and 4.x (LE) using TI CC1352/CC26x2 hardware.
- `Sparrow-wifi <https://github.com/ghostop14/sparrow-wifi>`_ - GUI-based Wi-Fi and Bluetooth analyzer for Linux.
- `Trackerjacker <https://github.com/calebmadrigal/trackerjacker>`_ - Maps Wi-Fi networks you are not connected to and tracks devices.
- `WiFiDuck <https://github.com/spacehuhn/WiFiDuck>`_ - Wireless keystroke injection attack platform.
- `Wifijammer <https://github.com/DanMcInerney/wifijammer>`_ - Continuously jam all wifi clients/routers.
- `Wifikill <https://github.com/roglew/wifikill>`_ - A python program to kick people off of wifi.
- `Wifiphisher <https://github.com/wifiphisher/wifiphisher>`_ - Automated phishing attacks against Wi-Fi networks.
- `Wifipumpkin3 <https://github.com/P0cL4bs/wifipumpkin3>`_ - Framework for rogue access point attacks.
- `Wifite <https://github.com/derv82/wifite>`_ - Automated wireless attack tool.
- `Wifite2 <https://github.com/derv82/wifite2>`_ - Automated wireless network auditor, rewrite of Wifite.

Privacy and Anonymity
=====================

- `AirGuard <https://github.com/seemoo-lab/AirGuard>`_ - Protect yourself from being tracked by AirTags and Find My accessories
- `Git-crypt <https://github.com/AGWA/git-crypt>`_ - Transparent file encryption in git.
- `GoSecure <https://github.com/nsacyber/goSecure>`_ - An easy to use and portable Virtual Private Network (VPN) system built with Linux and a Raspberry Pi.
- `I2P <https://i2p.net/>`_ - The Invisible Internet Project.
- `Kali AnonSurf <https://github.com/Und3rf10w/kali-anonsurf>`_ - Routes all traffic through Tor, port of Parrot's anonsurf to Kali.
- `Kalitorify <https://github.com/brainfucksec/kalitorify>`_ - Transparent proxy through Tor for Kali Linux.
- `KeePassXC <https://keepassxc.org>`_ - Cross-platform community-driven port of the KeePass password manager.
- `Libsignal-service-java <https://github.com/whispersystems/libsignal-service-java/>`_ - A Java/Android library for communicating with the Signal messaging service.
- `MAT2 <https://github.com/jvoisin/mat2>`_ - Metadata removal tool for many file formats.
- `Maily <https://stormsia.github.io/maily/>`_ - Aggregates several disposable email providers behind one REST API and Python client, with automatic extraction of verification codes.
- `Nipe <https://github.com/GouveaHeitor/nipe>`_ - A script to make Tor Network your default gateway.
- `OnionShare <https://onionshare.org>`_ - Shares files, hosts websites and chats anonymously over Tor.
- `OpenSnitch <https://github.com/evilsocket/opensnitch>`_ - Interactive application firewall for GNU/Linux, inspired by Little Snitch.
- `Rayhunter <https://github.com/EFForg/rayhunter>`_ - Rust tool to detect cell site simulators on an orbic mobile hotspot
- `SecureDrop <https://freedom.press/securedrop>`_ - Open-source whistleblower submission system that media organizations can use to securely accept documents from and communicate with anonymous sources.
- `Sshuttle <https://github.com/sshuttle/sshuttle>`_ - Transparent proxy server that works as a poor man's VPN. Forwards over ssh. Doesn't require admin. Works with Linux and MacOS. Supports DNS tunneling.
- `Tomb <https://github.com/dyne/Tomb>`_ - A minimalistic commandline tool to manage encrypted volumes aka The Crypto Undertaker.
- `Tor <https://www.torproject.org>`_ - The free software for enabling onion routing online anonymity.
- `Toriptables2 <https://github.com/ruped24/toriptables2>`_ - A python script alternative to Nipe. Makes Tor Network your default gateway.
- `USBKill <https://github.com/hephaest0s/usbkill>`_ - Anti-forensic kill-switch that shuts down the computer when a USB port changes.
- `VeraCrypt <https://veracrypt.io/>`_ - Disk encryption software based on TrueCrypt.
- `WindowsSpyBlocker <https://github.com/crazy-max/WindowsSpyBlocker>`_ - Blocks spying and tracking on Windows.
- `WireGuard <https://www.wireguard.com>`_ - Fast, modern VPN protocol and implementation.

Reverse Engineering
===================

- `Retoolkit <https://github.com/mentebinaria/retoolkit>`_ - Collection of reverse engineering tools for Windows, installed in one go.

Binary Analysis
---------------

- `010 Editor <https://www.sweetscape.com/010editor/>`_ - Commercial hex editor that parses binary files with templates.
- `Angr <https://github.com/angr/angr>`_ - A platform-agnostic binary analysis framework developed by the Computer Security Lab at UC Santa Barbara and their associated CTF team, Shellphish.
- `Avscript <https://github.com/taviso/avscript>`_ - Avast JavaScript Interactive Shell.
- `B2R2 <https://github.com/B2R2-org/B2R2>`_ - A collection of useful algorithms, functions, and tools for binary analysis.
- `BAP <https://github.com/BinaryAnalysisPlatform/bap>`_ - Binary Analysis Platform from Carnegie Mellon University.
- `Barf <https://github.com/programa-stic/barf-project>`_ - Binary Analysis and Reverse engineering Framework.
- `BinDiff <https://github.com/google/bindiff>`_ - Binary diffing tool that finds differences and similarities in disassembled code.
- `BinSkim <https://github.com/microsoft/binskim>`_ - Binary static analyzer that checks PE, ELF and Mach-O files for security and build configuration issues.
- `BinText <http://www.mcafee.com/kr/downloads/free-tools/bintext.aspx>`_ - A small, very fast and powerful text extractor.
- `CWE Checker <https://github.com/fkie-cad/cwe_checker>`_ - Finds vulnerable patterns in binary executables.
- `Checksec.rs <https://github.com/etke/checksec.rs>`_ - Fast multi-platform (ELF/PE/MachO) binary checksec written in Rust.
- `Ctf_import <https://github.com/docileninja/ctf_import>`_ - Run basic functions from stripped binaries cross platform.
- `Dr. Taint <https://github.com/toshipiazza/drtaint>`_ - A very WIP DynamoRIO module built on the Dr. Memory Framework to implement taint analysis on ARM.
- `DynStruct <https://github.com/ampotos/dynStruct>`_ - Reverse engineering tool for automatic structure recovering and memory use analysis based on DynamoRIO and Capstone.
- `Fnprint <https://1rhino2.github.io/fnprint/>`_ - Matches functions across binaries, compilers and architectures by fingerprinting their behavior through emulation.
- `Ghidriff <https://github.com/clearbluejar/ghidriff>`_ - Command-line binary diffing engine based on Ghidra.
- `Grap <https://github.com/QuoSecGmbH/grap>`_ - Define and match graph patterns within binaries.
- `Hackers-grep <https://github.com/codypierce/hackers-grep>`_ - A utility to search for strings in PE executables including imports, exports, and debug symbols.
- `Haybale <https://github.com/PLSysSec/haybale>`_ - Symbolic execution of LLVM IR with an engine written in Rust.
- `ImHex <https://github.com/WerWolv/ImHex>`_ - Hex editor for reverse engineers with a pattern language for parsing binary formats.
- `KLEE <https://github.com/klee/klee>`_ - Symbolic execution engine built on LLVM.
- `Kaitai Struct <https://github.com/kaitai-io/kaitai_struct>`_ - Declarative language to describe binary formats and generate parsers in many languages.
- `LIEF <https://github.com/lief-project/LIEF>`_ - The purpose of this project is to provide a cross platform library which can parse, modify and abstract ELF, PE and MachO formats.
- `Levitate <https://github.com/levitateplatform/levitate>`_ - Reverse Engineering and Static Malware Analysis Platform.
- `MachOView <https://github.com/gdbinit/MachOView>`_ - Mach-O file browser for macOS.
- `Manticore <https://github.com/trailofbits/manticore>`_ - Prototyping tool for dynamic binary analysis, with support for symbolic execution, taint analysis, and binary instrumentation.
- `Miasm <https://github.com/cea-sec/miasm>`_ - Reverse engineering framework in Python: assembly, intermediate language, emulation and symbolic execution.
- `PE Tools <https://github.com/petoolse/petools>`_ - Portable executable manipulation toolkit.
- `Pharos <https://github.com/cmu-sei/pharos>`_ - Automated static analysis tools for binary programs.
- `Pigaios <https://github.com/joxeankoret/pigaios>`_ - A tool for matching and diffing source codes directly against binaries.
- `Protobuf-inspector <https://github.com/jmendeth/protobuf-inspector>`_ - Tool to reverse-engineer Protocol Buffers with unknown definition.
- `PyBFD <https://github.com/Groundworkstech/pybfd/>`_ - Python interface to the GNU Binary File Descriptor (BFD) library.
- `Python-idb <https://github.com/williballenthin/python-idb>`_ - Pure Python parser and analyzer for IDA Pro database files (.idb).
- `REA <https://rea.tools>`_ - Reverse Engineer Anything: connects AI coding agents to tools that inspect native binaries, JavaScript and Electron apps, .NET assemblies and websites, also usable from the terminal.
- `Rarvmtools <https://github.com/taviso/rarvmtools>`_ - This is a basic toolchain for the RarVM, a virtual machine included with the popular WinRAR compression suite. Rar includes a VM to support custom data transformations to improve data redundancy, and thus improve compression ratios. However, it also represents a widely deployed machine architecture about which very little is known...that is just too tempting a target for exploration to ignore.
- `Redress <https://github.com/goretk/redress>`_ - Analyses stripped Go binaries.
- `Triton <https://github.com/JonathanSalwan/Triton>`_ - Triton is a Dynamic Binary Analysis (DBA) framework. It provides internal components like a Dynamic Symbolic Execution (DSE) engine, a dynamic taint engine, AST representations of the x86, x86-64, ARM32 and AArch64 Instructions Set Architecture (ISA), SMT simplification passes, an SMT solver interface and, the last but not least, Python bindings.
- `Unlinker <https://github.com/jonwil/unlinker>`_ - Unlinker is a tool that can rip functions out of Visual C++ compiled binaries and produce Visual C++ COFF object files.
- `Vivisect <https://github.com/vivisect/vivisect>`_ - Python static analysis and reverse engineering framework.
- `WinObjEx64 <https://github.com/hfiref0x/WinObjEx64>`_ - Windows Object Explorer for kernel objects.
- `XRef <https://xrefcode.com>`_ - Fast reverse engineering tool for ELF, Mach-O, PE and .NET binaries with cross-references, call graphs, pseudo-C decompilation and JSON/MCP output for agents.
- `Xyntia <https://github.com/binsec/xyntia>`_ - A standalone tool which takes I/O example as input and synthesize a corresponding expression. Still, in practice, you do not want to give these I/O examples by hand. Thus we give scripts to automatically sample them from a given binary.
- `angr Management <https://github.com/angr/angr-management>`_ - Official GUI for angr.

Bytecode and Mobile
-------------------

- `APKLab <https://github.com/APKLab/APKLab>`_ - Android reverse engineering workbench for VS Code.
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
- `Cpp2IL <https://github.com/SamboyCoding/Cpp2IL>`_ - Reverse engineering tool for Unity IL2CPP binaries.
- `Dex2jar <https://github.com/pxb1988/dex2jar>`_ - Tools to work with android .dex and java .class files.
- `DnSpyEx <https://github.com/dnSpyEx/dnSpy>`_ - Maintained fork of the dnSpy .NET debugger and assembly editor.
- `DotPeek <https://www.jetbrains.com/decompiler/>`_ - A free-of-charge .NET decompiler from JetBrains.
- `Dotnet-netrace <https://github.com/lowleveldesign/dotnet-netrace>`_ - Collects network traces of .NET applications.
- `Dwarf <https://github.com/iGio90/Dwarf>`_ - A gui for mobile reverse engineers, crackers and security analyst. Or damn, what a reversed fluffy or yet, duck warrios are rich as fuck. Whatever you like! Built on top of pyqt5, frida and some terrible code.
- `Enjarify <https://github.com/google/enjarify>`_ - A tool for translating Dalvik bytecode to equivalent Java bytecode. This allows Java analysis tools to analyze Android applications.
- `Fino <https://github.com/sysdream/fino>`_ - An Android Dynamic Analysis Tool.
- `GDA <https://github.com/charles2gan/GDA-android-reversing-Tool>`_ - Native Android decompiler for APK, DEX, ODEX, OAT and JAR files, with malicious behaviour detection.
- `ILSpy <https://github.com/icsharpcode/ILSpy>`_ - .NET decompiler and assembly browser.
- `Il2CppDumper <https://github.com/Perfare/Il2CppDumper>`_ - Reverse engineering tool for Unity IL2CPP binaries.
- `Ipsw <https://github.com/blacktop/ipsw>`_ - iOS and macOS research Swiss Army knife: firmware download, parsing and analysis.
- `JAD <http://varaneckas.com/jad/>`_ - JAD Java Decompiler.
- `JD-GUI <http://java-decompiler.github.io/>`_ - Aims to develop tools in order to decompile and analyze Java 5 “byte code” and the later versions.
- `Jadx <https://github.com/skylot/jadx>`_ - Decompile Android files.
- `Krakatau <https://github.com/Storyyeller/Krakatau>`_ - Java decompiler, assembler, and disassembler.
- `Luyten <https://github.com/deathmarine/Luyten>`_ - Java decompiler GUI based on Procyon.
- `MARA Framework <https://github.com/xtiankisutsa/MARA_Framework>`_ - A Mobile Application Reverse engineering and Analysis Framework.
- `MegaDumper <https://github.com/CodeCracker-Tools/MegaDumper>`_ - Dump native and .NET assemblies.
- `PScout <http://pscout.csl.toronto.edu>`_ - Analyzing the Android Permission Specification.
- `Procyon <https://github.com/mstrobel/procyon>`_ - A modern open-source Java decompiler.
- `PyInstxtractor <https://github.com/extremecoders-re/pyinstxtractor>`_ - Extracts the contents of PyInstaller generated executables.
- `RABCDAsm <https://github.com/CyberShadow/RABCDAsm>`_ - Robust ABC (ActionScript Bytecode) [Dis-]Assembler.
- `Recaf <https://github.com/Col-E/Recaf>`_ - Modern Java bytecode editor and decompiler front end.
- `Redexer <https://github.com/plum-umd/redexer>`_ - A reengineering tool that manipulates Android app binaries.
- `Shed <https://github.com/enkomio/shed>`_ - .NET runtime inspector.
- `Smali <https://github.com/JesusFreke/smali>`_ - Smali/baksmali is an assembler/disassembler for the dex format used by dalvik, Android's Java VM implementation.
- `SmaliEx <https://github.com/testwhat/SmaliEx>`_ - Deodexes odex, oat and vdex files into dex.
- `SmaliSCA <https://github.com/dorneanu/smalisca>`_ - Smali Static Code Analysis.
- `Swiffas <https://github.com/ahixon/swiffas>`_ - SWF parser and AVM2 (Actionscript 3) bytecode parser.
- `Uncompyle <https://github.com/gstarnberger/uncompyle>`_ - Decompile Python 2.7 binaries (.pyc).
- `Uncompyle6 <https://github.com/rocky/python-uncompyle6>`_ - Cross-version Python bytecode decompiler.
- `Xxxswf <https://github.com/alexander-hanel/xxxswf>`_ - A Python script for analyzing Flash files.

Debuggers
---------

- `Cheat Engine <https://github.com/cheat-engine/cheat-engine>`_ - Memory scanner, debugger and disassembler for inspecting and modifying running processes.
- `Coda <https://github.com/npamnani/coda>`_ - Coredump analyzer.
- `EDB <https://github.com/dylandreimerink/edb>`_ - A debugger(like gdb and dlv) for eBPF programs. Normally eBPF programs are loaded into the Linux kernel and then executed, this makes it difficult to understand what is happening or why things go wrong. For normal applications we can use gdb or dlv to inspect programs, but these don't work for the eBPF due to the way eBPF is loaded into the kernel.
- `Edb <https://github.com/eteran/edb-debugger>`_ - A cross platform x86/x86-64 debugger.
- `GDB <https://www.sourceware.org/gdb/>`_ - The GNU debugger, for C, C++, Rust and other languages on many architectures.
- `GEF <https://gef.readthedocs.io/en/latest/>`_ - Multi-Architecture GDB Enhanced Features for Exploiters & Reverse-Engineers.
- `Gdb-dashboard <https://github.com/cyrus-and/gdb-dashboard>`_ - Modular visual interface for GDB in Python.
- `Gdbgui <https://github.com/cs01/gdbgui>`_ - Browser-based frontend to GDB for C, C++, Go, Rust and Fortran.
- `Gdbstub <https://github.com/mborgerson/gdbstub>`_ - A simple, dependency-free GDB stub that can be easily dropped in to your project.
- `Lisa.py <https://github.com/ant4g0nist/lisa.py>`_ - LLDB helper commands for exploit development, with MCP integration.
- `OllyDbg <http://www.ollydbg.de>`_ - An x86 debugger that emphasizes binary code analysis.
- `PEDA <https://github.com/longld/peda>`_ - Python Exploit Development Assistance for GDB.
- `PINCE <https://github.com/korcankaraokcu/PINCE>`_ - Reverse engineering tool for Linux games and processes, a Cheat Engine alternative based on GDB.
- `Paimei <https://github.com/OpenRCE/paimei>`_ - Reverse engineering framework, includes PyDBG, PIDA, pGRAPH.
- `Pwndbg <https://github.com/pwndbg/pwndbg>`_ - Exploit Development and Reverse Engineering with GDB Made Easy.
- `Python-ptrace <https://github.com/haypo/python-ptrace>`_ - Python binding of ptrace library.
- `ScyllaHide <https://github.com/x64dbg/ScyllaHide>`_ - Advanced user-mode anti-anti-debugger.
- `Ufgraph <https://github.com/bfosterjr/ufgraph>`_ - A simple script which parses the output of the uf (un-assemble function) command in windbg and uses graphviz to generate a control flow graph as a PNG/SVG/PDF/GIF (see -of option) and displays it.
- `Voltron <https://github.com/snare/voltron>`_ - An extensible debugger UI toolkit written in Python. It aims to improve the user experience of various debuggers (LLDB, GDB, VDB and WinDbg) by enabling the attachment of utility views that can retrieve and display data from the debugger host.
- `WinDbg <https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk>`_ - Windows Driver Kit and WinDbg.
- `X64_dbg <http://x64dbg.com>`_ - An open-source x64/x32 debugger for windows.

Deobfuscation
-------------

- `Bone Density <https://github.com/nesrak1/bonedensity>`_ - Python deobfuscation tool.
- `ClassNameDeobfuscator <https://github.com/HamiltonianCycle/ClassNameDeobfuscator>`_ - Simple script to parse through the .smali files produced by apktool and extract the .source annotation lines.
- `Deoptfuscator <https://github.com/Gyoonus/deoptfuscator>`_ - Removes counter-based opaque predicates from Android apps with a proof for each removal, as a Redex pass, a CLI and an MCP server.
- `IlluminateJs <https://github.com/geeksonsecurity/illuminatejs>`_ - A static javascript deobfuscator aimed to help analyst understand obfuscated and potentially malicious JavaScript Code. Consider it like JSDetox (the static part), but on steroids.
- `Simplify <https://github.com/CalebFenton/simplify>`_ - Generic Android Deobfuscator.
- `Synchrony <https://github.com/relative/synchrony>`_ - Javascript-obfuscator cleaner & deobfuscator.
- `UPX <https://upx.github.io>`_ - The Ultimate Packer for eXecutables.
- `Wakaru <https://github.com/pionxzh/wakaru>`_ - JavaScript decompiler and unpacker for modern frontend bundles.
- `de4dot <https://github.com/de4dot/de4dot>`_ - .NET deobfuscator and unpacker.

Disassemblers and Decompilers
-----------------------------

- `Binary Ninja <https://binary.ninja>`_ - Commercial reverse engineering platform with disassembler, decompiler and a scriptable intermediate language.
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
- `Detours <https://github.com/microsoft/Detours>`_ - Microsoft library for monitoring and instrumenting API calls on Windows.
- `Dobby <https://github.com/jmpews/Dobby>`_ - Lightweight, multi-platform, multi-architecture hooking framework.
- `DynamoRIO <https://github.com/DynamoRIO/dynamorio>`_ - Dynamic binary instrumentation tool platform.
- `Fibratus <https://github.com/rabbitstack/fibratus>`_ - Tool for exploration and tracing of the Windows kernel.
- `Flare-emu <https://github.com/fireeye/flare-emu>`_ - It marries a supported binary analysis framework, such as IDA Pro or Radare2, with Unicorn’s emulation framework to provide the user with an easy to use and flexible interface for scripting emulation tasks. It is designed to handle all the housekeeping of setting up a flexible and robust emulator for its supported architectures so that you can focus on solving your code analysis problems.re
- `Frida <https://www.frida.re>`_ - Inject JavaScript to explore native apps on Windows, macOS, Linux, iOS, Android, and QNX.
- `Frida-scripts <https://github.com/interference-security/frida-scripts>`_ - These scripts will help in security research and automation.
- `Granary <https://github.com/Granary/granary>`_ - A kernel space dynamic binary translation framework. The main goal of Granary is to enable flexible and efficient instrumentation of Linux kernel modules, while imposing no overhead to non-module kernel code.
- `HVMI <https://github.com/hvmi/hvmi>`_ - Hypervisor Memory Introspection Core Library.
- `IRPMon <https://github.com/MartinDrab/IRPMon>`_ - The goal of the tool is to monitor requests received by selected device objects or kernel drivers. The tool is quite similar to IrpTracker but has several enhancements. It supports 64-bit versions of Windows (no inline hooks are used, only modifications to driver object structures are performed) and monitors IRP, FastIo, AddDevice, DriverUnload and StartIo requests.
- `Linux_injector <https://github.com/namazso/linux_injector>`_ - A simple ptrace-less shared library injector for x64 Linux
- `LoadLibrary <https://github.com/taviso/loadlibrary>`_ - Loads Windows DLLs on Linux, for fuzzing and analysis.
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
- `Tiny Tracer <https://github.com/hasherezade/tiny_tracer>`_ - Pin tool for tracing API calls.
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
- `FIRMADYNE <https://github.com/firmadyne/firmadyne>`_ - Platform for emulation and dynamic analysis of Linux-based firmware.
- `FirmAE <https://github.com/pr0v3rbs/FirmAE>`_ - Automated firmware emulation for dynamic analysis of IoT devices.
- `Firmware Analysis Toolkit <https://github.com/attify/firmware-analysis-toolkit>`_ - Emulates firmware images with Firmadyne for the dynamic analysis of IoT devices.
- `Firmware Mod Kit <https://github.com/rampageX/firmware-mod-kit>`_ - Extracts and rebuilds Linux-based firmware images.
- `ICSREF <https://github.com/momalab/ICSREF>`_ - A tool for reverse engineering industrial control systems binaries.
- `Ilo4_toolbox <https://github.com/airbus-seclab/ilo4_toolbox>`_ - Toolbox for HPE iLO4 & iLO5 analysis.
- `UEFITool <https://github.com/LongSoft/UEFITool>`_ - UEFI firmware image viewer and editor.
- `Unblob <https://github.com/onekey-sec/unblob>`_ - Extracts files from arbitrary binary blobs such as firmware images.

Plugins
-------

- `AngryGhidra <https://github.com/Nalen98/AngryGhidra>`_ - Angr plugin for Ghidra.
- `Auto RE <https://github.com/a1ext/auto_re>`_ - IDA Pro plugin that auto-renames functions and adds tags.
- `BinExport <https://github.com/google/binexport>`_ - Exports disassemblies from IDA Pro, Ghidra and Binary Ninja into Protocol Buffers.
- `Diaphora <https://github.com/joxeankoret/diaphora>`_ - Advanced program diffing tool for IDA, Ghidra and Binary Ninja.
- `Dragondance <https://github.com/0ffffffffh/dragondance>`_ - Binary code coverage visualizer plugin for Ghidra.
- `FindCrypt-YARA <https://github.com/polymorf/findcrypt-yara>`_ - IDA Pro plugin to find cryptographic constants with YARA.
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
- `Sark <https://github.com/tmr232/Sark>`_ - Library that makes IDAPython easier to use.
- `SimplifyGraph <https://github.com/fireeye/SimplifyGraph>`_ - IDA Pro plugin to assist with complex graphs.
- `Toolbag <https://github.com/aaronportnoy/toolbag>`_ - The IDA Toolbag is a plugin providing supplemental functionality to Hex-Rays IDA Pro disassembler.
- `VMX_INTRINSICS <https://github.com/synacktiv/vmx_intrinsics>`_ - VMX intrinsics plugin for Hex-Rays decompiler.
- `VT-IDA Plugin <https://github.com/VirusTotal/vt-ida-plugin>`_ - Official VirusTotal plugin for IDA Pro.
- `YaCo <https://github.com/DGA-MI-SSI/YaCo>`_ - An Hex-Rays IDA plugin. When enabled, multiple users can work simultaneously on the same binary. Any modification done by any user is synchronized through git version control.
- `r2-dirtycow <https://github.com/nowsecure/dirtycow>`_ - Radare2 IO plugin for Linux and Android. Modifies files owned by other users via dirtycow Copy-On-Write cache vulnerability.
- `r2frida <https://github.com/nowsecure/r2frida>`_ - Radare2 plugin that uses Frida to inspect and instrument running processes, locally or on remote devices.
- `uEmu <https://github.com/alexhude/uEmu>`_ - Tiny cute emulator plugin for IDA based on unicorn.

Social Engineering
==================

- `BlackPhish <https://github.com/iinc0gnit0/BlackPhish>`_ - Super lightweight with many features and blazing fast speeds.
- `CredSniper <https://github.com/ustayready/CredSniper>`_ - A phishing framework written with the Python micro-framework Flask and Jinja2 templating which supports capturing 2FA tokens.
- `DomainHunter <https://github.com/threatexpress/domainhunter>`_ - Finds expired domains with good reputation for phishing and C2.
- `EvilGoPhish <https://github.com/fin3ss3g0d/evilgophish>`_ - Combines evilginx3 and GoPhish for phishing campaigns with MFA bypass.
- `Evilginx <https://github.com/kgretzky/evilginx2>`_ - Man-in-the-middle phishing framework that captures credentials and session cookies, bypassing 2FA.
- `FiercePhish <https://github.com/Raikia/FiercePhish>`_ - A full-fledged phishing framework to manage all phishing engagements. It allows you to track separate phishing campaigns, schedule sending of emails, and much more.
- `GoPhish <https://github.com/gophish/gophish>`_ - Open-source phishing toolkit for penetration tests and security awareness campaigns.
- `Gophish-NG <https://raginx.github.io/gophish-ng/>`_ - Maintained and security-hardened fork of GoPhish with teams, auditor role and updated dependencies.
- `King Phisher <https://github.com/CrimsonForge-io/king-phisher>`_ - Phishing campaign toolkit.
- `Microsoft365_devicePhish <https://github.com/optiv/Microsoft365_devicePhish>`_ - A proof-of-concept script to conduct a phishing attack abusing Microsoft 365 OAuth Authorization Flow.
- `Modlishka <https://github.com/drk1wi/Modlishka>`_ - Reverse Proxy. Phishing NG.
- `Muraena <https://github.com/muraenateam/muraena>`_ - An almost-transparent reverse proxy aimed at automating phishing and post-phishing activities.
- `Phishery <https://github.com/ryhanson/phishery>`_ - A simple SSL Enabled HTTP server with the primary purpose of phishing credentials via Basic Authentication.
- `Phishing-frenzy <https://github.com/pentestgeek/phishing-frenzy>`_ - Ruby on Rails Phishing Framework.
- `Pompa <https://github.com/m1nl/pompa>`_ - Fully-featured spear-phishing toolkit - web front-end.
- `QRLJacking <https://github.com/OWASP/QRLJacking>`_ - Login with QR code session hijacking attack tool.
- `SET <https://github.com/trustedsec/social-engineer-toolkit>`_ - The Social-Engineer Toolkit from TrustedSec.
- `Seeker <https://github.com/thewhiteh4t/seeker>`_ - Locates smartphones through social engineering.
- `SocialFish <https://github.com/UndeadSec/SocialFish>`_ - Phishing tool and information collector.
- `TeamsPhisher <https://github.com/Octoberfest7/TeamsPhisher>`_ - Sends phishing messages and attachments to Microsoft Teams users.
- `Voipwardialer <https://github.com/x25today/voipwardialer>`_ - A Voip Wardialer for the phreaking of 2020.

Threat Intelligence
===================

- `ATT&CK Navigator <https://github.com/mitre-attack/attack-navigator>`_ - Web app to annotate and explore ATT&CK matrices.
- `Attackintel <https://github.com/gr4ym4ntx/attackintel>`_ - A python script to query the MITRE ATT&CK API for tactics, techniques, mitigations, & detection methods for specific threat groups.
- `Automater <https://github.com/1aN0rmus/TekDefense-Automater>`_ - IP, URL and hash OSINT analysis against multiple sources.
- `Bear Builds Honeynet <https://github.com/beartester34/bearbuilds-honeynet>`_ - One year of honeypot telemetry from a single VPS, with attack events, credential wordlists, IP blocklists and probes of exposed AI and developer tools.
- `CTIDiagram <https://github.com/hugo-glez/ctidiagram>`_ - Making attack flow diagrams in an standar way.
- `DeTTECT <https://github.com/rabobank-cdc/DeTTECT>`_ - Scores and maps detection and visibility coverage to MITRE ATT&CK.
- `DeepdarkCTI <https://github.com/fastfire/deepdarkCTI>`_ - The aim of this project is to collect the sources, present in the Deep and Dark web, which can be useful in Cyber Threat Intelligence contexts.
- `Dnstwist <https://github.com/elceef/dnstwist>`_ - Domain name permutation engine for detecting homograph phishing attacks, typo squatting, and brand impersonation.
- `ESET Malware IOC <https://github.com/eset/malware-ioc>`_ - Indicators of compromise from ESET investigations.
- `FireHOL Blocklist IPsets <https://github.com/firehol/blocklist-ipsets>`_ - IP blocklists aggregated from many feeds and updated continuously.
- `Harpoon <https://github.com/Te-k/harpoon>`_ - CLI tool for open source and threat intelligence.
- `IntelMQ <https://github.com/certtools/intelmq>`_ - Collects and processes security feeds with a message queue.
- `IntelOwl <https://github.com/certego/IntelOwl>`_ - Analyze files, domains, IPs in multiple ways from a single API at scale.
- `Iocextract <https://github.com/pedramamini/iocextract>`_ - Extracts defanged indicators of compromise from text.
- `MISP <https://www.misp-project.org>`_ - Open source threat intelligence and sharing platform.
- `MISP Modules <https://github.com/MISP/misp-modules>`_ - Modules for expansion services, import and export in MISP.
- `MISP-maltego <https://github.com/MISP/MISP-maltego>`_ - Set of Maltego transforms to inferface with a MISP Threat Sharing instance, and also to explore the whole MITRE ATT&CK dataset.
- `MITRE CTI <https://github.com/mitre/cti>`_ - ATT&CK and CAPEC datasets expressed in STIX 2.0.
- `MSTICPy <https://github.com/microsoft/msticpy>`_ - Microsoft library for threat intelligence, hunting and investigations in Jupyter notebooks.
- `Machinae <https://github.com/HurricaneLabs/machinae>`_ - Security intelligence collector for IPs, domains, URLs and hashes.
- `Misp-dashboard <https://github.com/MISP/misp-dashboard>`_ - A dashboard for a real-time overview of threat intelligence from MISP instances.
- `Munin <https://github.com/Neo23x0/munin>`_ - Online hash checker for VirusTotal and other services.
- `OpenCTI <https://github.com/OpenCTI-Platform/opencti>`_ - Open cyber threat intelligence platform to store, organize and visualize knowledge about threats.
- `Passivedns-client <https://github.com/chrislee35/passivedns-client>`_ - Provides a library and a query tool for querying several passive DNS providers.
- `PasteHunter <https://github.com/kevthehermit/PasteHunter>`_ - Scans paste sites with YARA rules.
- `SOC Multitool <https://github.com/zdhenard42/SOC-Multitool>`_ - Browser extension that speeds up SOC investigations.
- `Sooty <https://github.com/TheresAFewConors/Sooty>`_ - All-in-one CLI tool for SOC analysts.
- `Taranis AI <https://github.com/taranis-ai/taranis-ai>`_ - OSINT and situational analysis platform with AI.
- `ThreatIngestor <https://github.com/pedramamini/ThreatIngestor>`_ - Extracts and aggregates threat intelligence from several sources.
- `VIA4CVE <https://github.com/cve-search/VIA4CVE>`_ - An aggregator of the known vendor vulnerabilities database to support the expansion of information with CVEs.
- `VT CLI <https://github.com/VirusTotal/vt-cli>`_ - VirusTotal command line interface.
- `VoidAccess <https://github.com/KatrielMoses/voidaccess>`_ - Self-hosted dark web OSINT and threat intelligence platform.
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
- `OpenCyberRange <https://github.com/syntaxoverride/opencyberrange>`_ - Self-hosted cybersecurity training platform that runs hands-on exercises in isolated Docker containers reached over WireGuard, with tracks, courses and flag scoring.
- `Root the Box <https://github.com/moloch--/RootTheBox>`_ - CTF scoreboard and game manager.
- `Scorebot <https://github.com/legitbs/scorebot>`_ - Platform for CTFs by Legitbs (Defcon).

Lab Builders
------------

- `APTSimulator <https://github.com/Nextron-Labs/APTSimulator>`_ - Toolset to make a system look as if it was the victim of an APT attack, to test detections.
- `Adversary Emulation Library <https://github.com/center-for-threat-informed-defense/adversary_emulation_library>`_ - Adversary emulation plans based on real-world threat actors' TTPs.
- `Atomic Red Team <https://github.com/redcanaryco/atomic-red-team>`_ - Small, portable detection tests mapped to MITRE ATT&CK.
- `Attack_range <https://github.com/splunk/attack_range>`_ - A tool that allows you to create vulnerable instrumented local or cloud environments to simulate attacks against and collect the data into Splunk
- `BadBlood <https://github.com/davidprowe/BadBlood>`_ - Fills a Microsoft Active Directory Domain with a structure and thousands of objects. The output of the tool is a domain similar to a domain in the real world. After BadBlood is ran on a domain, security analysts and engineers can practice using tools to gain an understanding and prescribe to securing Active Directory.
- `CyRIS <https://github.com/cyb3rlab/cyris>`_ - Cyber Range Instantiation System: automates the creation and management of cybersecurity training environments from a YAML description.
- `DetectionLab <https://github.com/clong/DetectionLab>`_ - Builds a Windows domain lab with logging and security tooling preinstalled, for detection research.
- `GOAD <https://github.com/Orange-Cyberdefense/GOAD>`_ - A pentest active directory LAB project. The purpose of this lab is to give pentesters a vulnerable Active directory environment ready to use to practice usual attack techniques.
- `Invoke-AtomicRedTeam <https://github.com/redcanaryco/invoke-atomicredteam>`_ - PowerShell module to execute Atomic Red Team tests.
- `JuliaRT <https://github.com/iknowjason/juliart>`_ - Automated AD Pentest Lab Deployment in the Cloud: IaC Terraform and Ansible Playbook templates for deploying an Active Directory Domain in Azure.
- `LudusHound <https://github.com/bagelByt3s/LudusHound>`_ - A tool for red and blue teams that transforms BloodHound data into a fully functional, Active Directory replica environment via Ludus for controlled testing.
- `RANGE42 <https://www.range42.lu>`_ - Modular cyber range platform built on Proxmox and Ansible that deploys reproducible offensive, defensive and hybrid training environments as code.
- `Sadcloud <https://github.com/nccgroup/sadcloud>`_ - A tool for standing up (and tearing down!) purposefully insecure cloud infrastructure.
- `Vulnerable-AD <https://github.com/safebuffer/vulnerable-AD>`_ - Create a vulnerable active directory that's allowing you to test most of the active directory attacks in a local lab.

Vulnerable Applications
-----------------------

- `AWSGoat <https://github.com/ine-labs/AWSGoat>`_ - Damn vulnerable AWS infrastructure.
- `Android-InsecureBankv2 <https://github.com/dineshshetty/Android-InsecureBankv2>`_ - Vulnerable Android application for developers and security enthusiasts to learn about Android insecurities.
- `CICD-goat <https://github.com/cider-security-research/cicd-goat>`_ - Deliberately vulnerable CI/CD environment to learn CI/CD security.
- `CloudGoat <https://github.com/RhinoSecurityLabs/cloudgoat>`_ - Vulnerable-by-design AWS deployment tool.
- `CrAPI <https://github.com/OWASP/crAPI>`_ - Completely Ridiculous API, vulnerable by design to learn the OWASP API Security Top 10.
- `DIVA Android <https://github.com/payatu/diva-android>`_ - Damn Insecure and vulnerable App for Android.
- `DSVW <https://github.com/stamparm/DSVW>`_ - Damn Small Vulnerable Web: a deliberately vulnerable web application in a single Python file.
- `DVCP-TE <https://github.com/satejnik/DVCP-TE>`_ - Damn Vulnerable Chemical Process - Tennessee Eastman.
- `DVGA <https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application>`_ - Damn Vulnerable GraphQL Application, an intentionally vulnerable GraphQL implementation.
- `DVIA-v2 <https://github.com/prateek147/DVIA-v2>`_ - Damn Vulnerable iOS App: deliberately vulnerable iOS application to practise iOS penetration testing.
- `DVWA <http://dvwa.co.uk>`_ - Damn Vulnerable Web Application (DVWA) is a PHP/MySQL web application that is damn vulnerable.
- `DVWS <https://github.com/interference-security/DVWS>`_ - Damn Vulnerable Web Sockets (DVWS) is a vulnerable web application which works on web sockets for client-server communication.
- `Don't Panic <https://github.com/antire-book/dont_panic>`_ - Training linux bind shell with anti-reverse engineering techniques.
- `GRFICS <https://github.com/djformby/GRFICS>`_ - A graphical realism framework for industrial control simulations that uses Unity 3D game engine graphics to lower the barrier to entry for industrial control system security. GRFICS provides users with a full virtual industrial control system (ICS) network to practice common attacks including command injection, man-in-the-middle, and buffer overflows, and visually see the impact of their attacks in the 3D visualization. Users can also practice their defensive skills by properly segmenting the network with strong firewall rules, or writing intrusion detection rules.
- `HEVD <https://github.com/hacksysteam/HackSysExtremeVulnerableDriver>`_ - HackSys Extreme Vulnerable Driver: intentionally vulnerable Windows and Linux driver to learn kernel exploitation.
- `Hackazon <https://github.com/rapid7/hackazon>`_ - A modern vulnerable web app.
- `IAM Vulnerable <https://github.com/BishopFox/iam-vulnerable>`_ - Terraform playground of vulnerable-by-design AWS IAM privilege escalation paths.
- `Insecure-deserialization-net-poc <https://github.com/omerlh/insecure-deserialisation-net-poc>`_ - A small webserver vulnerable to insecure deserialization.
- `Kubernetes Goat <https://github.com/madhuakula/kubernetes-goat>`_ - Designed to be intentionally vulnerable cluster environment to learn and practice Kubernetes security.
- `Metasploitable3 <https://github.com/rapid7/metasploitable3>`_ - A VM that is built from the ground up with a large amount of security vulnerabilities. It is intended to be used as a target for testing exploits with metasploit.
- `OVAA <https://github.com/oversecured/ovaa>`_ - Oversecured Vulnerable Android App.
- `OWASP Juice Shop <https://owasp.org/www-project-juice-shop/>`_ - An intentionally insecure webapp for security trainings written entirely in Javascript which encompasses the entire OWASP Top Ten and other severe security flaws.
- `OWASP Mutillidae II <https://hub.docker.com/r/citizenstig/nowasp/>`_ - OWASP Mutillidae II Web Pen-Test Practice Application.
- `OWASP NodeGoat <https://wiki.owasp.org/index.php/Projects/OWASP_Node_js_Goat_Project>`_ - An environment to learn how OWASP Top 10 security risks apply to web applications developed using Node.js and how to effectively address them.
- `OWASP Railsgoat <http://railsgoat.cktricky.com/>`_ - A vulnerable version of Rails that follows the OWASP Top 10.
- `OWASP Security Shepherd <https://owasp.org/www-project-security-shepherd/>`_ - A web and mobile application security training platform.
- `OWASP WebGoat <https://wiki.owasp.org/index.php/Category:OWASP_WebGoat_Project>`_ - A deliberately insecure Web Application.
- `OWASP WrongSecrets <https://github.com/OWASP/wrongsecrets>`_ - With this app, we have packed various ways of how to not store your secrets. These can help you to realize whether your secret management is ok. The challenge is to find all the different secrets by means of various tools and techniques.
- `OWASP-SKF <https://github.com/blabla1337/skf-flask>`_ - The OWASP Security Knowledge Framework is an open source web application that explains secure coding principles in multiple programming languages.
- `OopsSec Store <https://github.com/kOaDT/oss-oopssec-store>`_ - Deliberately vulnerable Next.js e-commerce for web security training and CTF use.
- `Ratchet Station <https://ratchetstation.dev>`_ - Deliberately vulnerable web app with OWASP Top 10 flags that is patched and hardened after every captured flag, runnable locally with Docker.
- `RopeyTasks <https://github.com/continuumsecurity/RopeyTasks>`_ - Deliberately vulnerable web application.
- `Security Ninjas <https://hub.docker.com/r/opendns/security-ninjas/>`_ - An Open Source Application Security Training Program.
- `ServerlessGoat <https://github.com/OWASP/Serverless-Goat>`_ - Deliberately vulnerable serverless application by OWASP.
- `Sqli-labs <https://github.com/Audi-1/sqli-labs>`_ - SQLI labs to test error based, Blind boolean based, Time based.
- `VAmPI <https://github.com/erev0s/VAmPI>`_ - Vulnerable REST API with the OWASP API Top 10 vulnerabilities.
- `Vulhub <https://github.com/vulhub/vulhub>`_ - Pre-built vulnerable environments based on Docker Compose for hundreds of CVEs.
- `Vulnerability as a service: Heartbleed <https://hub.docker.com/r/hmlio/vaas-cve-2014-0160/>`_ - Vulnerability as a Service: CVE 2014-0160.
- `Vulnerability as a service: Shellshock <https://hub.docker.com/r/hmlio/vaas-cve-2014-6271/>`_ - Vulnerability as a Service: CVE 2014-6271.
- `Vulnerable WordPress Installation <https://github.com/wpscanteam/VulnerableWordpress>`_ - Vulnerable WordPress Installation.
- `Vulnerable-mcp-servers-lab <https://github.com/appsecco/vulnerable-mcp-servers-lab>`_ - A collection of servers which are deliberately vulnerable to learn Pentesting MCP Servers.
- `WackoPicko <https://github.com/adamdoupe/WackoPicko>`_ - A vulnerable web application used to test web application vulnerability scanners.
- `Xvwa <https://github.com/s4n7h0/xvwa>`_ - XVWA is a badly coded web application written in PHP/MySQL that helps security enthusiasts to learn application security.
- `vAPI <https://github.com/roottusk/vapi>`_ - Self-hostable vulnerable API that mimics the OWASP API Top 10.

