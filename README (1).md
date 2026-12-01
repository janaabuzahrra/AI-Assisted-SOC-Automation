# AI SOC Triage and SOAR

AI-assisted log triage with a local LLM (Ollama) feeding a Python SOAR engine that correlates incidents and runs NIST-aligned response playbooks.

## Table of contents

1. [Project overview](#1-project-overview)
2. [The problem this project addresses](#2-the-problem-this-project-addresses)
3. [Project objectives](#3-project-objectives)
4. [End-to-end workflow](#4-end-to-end-workflow)
5. [Architecture and components](#5-architecture-and-components)
6. [AI log analysis](#6-ai-log-analysis)
7. [IOC extraction and validation](#7-ioc-extraction-and-validation)
8. [SOAR engine](#8-soar-engine)
9. [Incident correlation and escalation](#9-incident-correlation-and-escalation)
10. [Incident-response playbooks](#10-incident-response-playbooks)
11. [Security controls and execution safety](#11-security-controls-and-execution-safety)
12. [Real-time and batch processing](#12-real-time-and-batch-processing)
13. [Input and output files](#13-input-and-output-files)
14. [Repository structure](#14-repository-structure)
15. [Technology stack](#15-technology-stack)
16. [Requirements](#16-requirements)
17. [Installation and setup](#17-installation-and-setup)
18. [How to run the project](#18-how-to-run-the-project)
19. [Example scenarios](#19-example-scenarios)
20. [Testing](#20-testing)
21. [Limitations and responsible use](#21-limitations-and-responsible-use)
22. [Possible future improvements](#22-possible-future-improvements)

---

## 1. Project overview

This project demonstrates how AI-assisted analysis and Security Orchestration, Automation, and Response (SOAR) can work together in a SOC workflow.

The system receives Linux system and authentication logs, filters routine noise, and sends candidate security events to a local Large Language Model (LLM) through Ollama. The AI returns a structured assessment containing a threat name, severity, MITRE ATT&CK-related attack phase, extracted IOCs, and a short explanation.

The triage result is then passed to a Python SOAR engine. The engine validates IOCs against the original log, identifies the relevant response playbook, groups related events into incidents, and records the response actions associated with the incident-response lifecycle.

The project supports two SOAR execution modes:

- **Dry-run / simulation (default):** response commands are prepared and recorded, but are not executed on the host.
- **Live mode (explicit opt-in):** selected response commands are executed on a Linux host, subject to the project's validation and policy guardrails.

The repository includes eight enterprise-style attack playbooks, a synthetic Linux log dataset, a set of end-to-end attack scenarios, and automated tests.

## 2. The problem this project addresses

SOC analysts may need to review large volumes of logs from authentication services, operating systems, network services, and security tools. Manually identifying suspicious activity can be time-consuming, especially when several events are related to the same attack.

This project explores an automated workflow for several parts of that process:

- Reducing routine log noise before analysis.
- Turning unstructured log lines into structured triage results.
- Highlighting suspicious events and useful IOCs.
- Connecting multiple events that belong to one attack.
- Selecting a response workflow based on the detected behavior.
- Keeping an auditable record of incident details and response actions.

## 3. Project objectives

1. Ingest Linux syslog/authentication-style log data from a file.
2. Support both one-time batch processing and continuous log following.
3. Filter common routine daemon messages to reduce unnecessary analysis.
4. Use a locally hosted LLM to classify candidate events and produce structured JSON.
5. Continue operating with deterministic heuristic triage if Ollama is unavailable (unless fallback is disabled).
6. Extract and validate relevant IOCs from raw logs and AI output.
7. Map detected behavior to MITRE ATT&CK tactics and response playbooks.
8. Correlate related events into incidents and escalate severity when later evidence warrants it.
9. Run response playbooks through NIST SP 800-61 Rev. 2 incident-response phases.
10. Apply safeguards against malformed IOCs, command injection, protected assets, and duplicate actions.
11. Save machine-readable incident reports and action audit logs.
12. Verify core behavior through automated tests.

## 4. End-to-end workflow

```text
Linux log file
     |
     v
Log ingestion (batch or continuous follow mode)
     |
     v
Routine-noise filtering
     |
     v
Candidate security event
     |
     v
Local Ollama LLM (Llama 3.1 8B)
     |
     | Ollama unavailable/error
     +-------------------------------> Heuristic triage fallback
     |                                  (if enabled)
     v
Structured triage result
     |
     v
IOC extraction and validation against raw log
     |
     v
MITRE tactic / keyword / severity playbook matching
     |
     v
Incident correlation and severity escalation
     |
     v
NIST-aligned SOAR playbook execution
     |
     +------> Dry-run simulation (default)
     |              or
     +------> Live Linux execution (explicit opt-in)
     |
     v
incidents.json + soar_actions.log + analysis_results.json
```

### Workflow explanation

1. **Ingestion:** `log_pipeline.py` reads a static log file or follows a growing log file.
2. **Filtering:** empty lines, comments, and selected routine daemon messages are skipped. Some suspicious indicators are explicitly exempted from routine filtering.
3. **Triage:** each candidate line is analyzed by the local Ollama model. If the model cannot be reached and fallback is enabled, the deterministic heuristic analyzer takes over.
4. **Structuring:** the analysis is stored with its original raw log line in a JSON record.
5. **IOC processing:** the SOAR engine extracts and validates IP addresses, usernames, paths, domains, URLs, hashes, and other context from the raw log and AI output.
6. **Playbook selection:** the engine evaluates severity, attack phase/tactic, and configured keyword matches to choose a response playbook.
7. **Correlation:** events matching the same playbook and primary entity can be grouped into one incident. Evidence can increase the incident's severity or make additional response actions applicable.
8. **Response:** the engine walks through the configured NIST phases and records each action as simulated, executed, skipped, blocked, or deduplicated.
9. **Persistence:** structured incident information and action records are written to output files.

## 5. Architecture and components

The implementation is divided into three main Python modules and two configuration/data files.

### `log_pipeline.py` — ingestion and orchestration

This module connects the log source, triage analyzer, and SOAR engine.

Main responsibilities:

- Reads static log files to completion in batch mode.
- Follows continuously appended files in streaming mode.
- Detects log truncation and file rotation while following a log.
- Holds incomplete trailing lines until a newline is written.
- Uses a background tailing thread and a bounded thread-safe queue to separate log reading from LLM processing.
- Filters routine messages before sending them for analysis.
- Calls the configured analyzer and switches to heuristic fallback after an Ollama connection error when fallback is enabled.
- Writes `analysis_results.json` atomically.
- Dispatches triage records to the SOAR engine immediately in streaming mode.

### `ai_analyzer.py` — local LLM integration

This module sends one raw log line to Ollama's local generate endpoint.

Current configuration in the source:

- Ollama endpoint: `http://localhost:11434/api/generate`
- Model: `llama3.1:8b`
- Streaming response: disabled (`stream: false`)
- Response format: JSON (`format: "json"`)
- HTTP timeout: 120 seconds

The prompt asks the model to return the following fields:

| Field | Meaning |
| --- | --- |
| `threat_detected` | Short threat name, or `Benign` for normal activity |
| `severity` | One of `Low`, `Medium`, `High`, or `Critical` |
| `attack_phase` | Relevant MITRE ATT&CK-style tactic/phase, or `None` |
| `extracted_iocs` | List of IPs, hashes, or suspicious file paths found in the event |
| `summary` | Brief explanation of why the event is suspicious |

The module returns a Python dictionary parsed from the model's JSON response. If Ollama cannot be reached, it returns an error object that allows the pipeline to activate its fallback behavior.

### `soar_engine.py` — detection, correlation, and response

This module contains the SOAR implementation. Its responsibilities include:

- Loading the declarative playbook catalog from YAML.
- Extracting and validating IOCs.
- Performing deterministic heuristic triage when required.
- Matching events to playbooks using severity, tactic, and keyword criteria.
- Correlating related events into incident records.
- Escalating incident severity as additional evidence arrives.
- Rendering playbook command templates using validated IOC values.
- Enforcing policy checks and action deduplication.
- Simulating actions by default or executing them in explicitly selected live mode.
- Writing incident dossiers and action audit records.

The engine also exposes an event-ingestion interface for the streaming pipeline, so it does not need to wait for the source log to reach EOF before responding to a detected event.

### `playbooks/playbooks.yaml` — response playbook catalog

This file defines the eight response playbooks. Each playbook includes metadata such as its ID, name, MITRE tactic, severity threshold, matching conditions, SLA target, description, and actions organized by NIST incident-response phase.

### `enterprise_attack_scenarios.json` — structured scenario dataset

This file contains 12 structured records: one benign administrative event and 11 malicious events. These records are designed to exercise all eight response playbooks, including event correlation such as phishing delivery followed by a credential-submission event and brute-force attempts followed by a successful login.

## 6. AI log analysis

The project uses a local LLM rather than sending log data to a hosted AI service. The current implementation expects Ollama to be installed and the `llama3.1:8b` model to be available locally.

### Why use a local model?

- Log data can remain on the machine running the model rather than being sent to a third-party AI API.
- The model can be used without a paid hosted inference API.
- The analysis stage can be tested in a local lab environment.

Local inference still requires suitable hardware and does not automatically guarantee privacy or security. The host, model files, logs, and local API must be secured.

### AI output is not trusted automatically

The model's result is treated as an input to triage, not as unquestionable truth. In particular, the SOAR engine performs its own IOC extraction from the raw log. IP addresses are grounded in the original log to reduce the risk of acting on an IP hallucinated by the LLM. IOC values are also validated before being inserted into command templates.

### Heuristic fallback

`HeuristicTriageAnalyzer` provides deterministic pattern-based detection for common behaviors, including:

- Phishing and credential harvesting.
- Defense evasion and log tampering.
- Reverse shells and suspicious execution.
- Data staging and outbound exfiltration.
- Persistence through cron, systemd, or rogue accounts.
- Lateral movement and unauthorized SSH key activity.
- SSH brute force and post-brute-force compromise.
- Suspicious sudo activity and privilege escalation.

The heuristic analyzer also tracks failed SSH attempts by source IP during its processing session. This allows it to recognize a later successful password login from an IP previously associated with repeated failures.

## 7. IOC extraction and validation

An Indicator of Compromise (IOC) is an observable value that may help identify malicious activity, such as an attacker IP, suspicious domain, malicious URL, file hash, or affected account.

The `IOCExtractor` builds a structured IOC dictionary from the original raw log and, where relevant, the AI-provided IOC list.

The current IOC context can include:

| IOC field | Example / purpose |
| --- | --- |
| `src_ip`, `dst_ip`, `all_ips` | Source, destination, and observed IP addresses |
| `username`, `compromised_user` | Account associated with the event or confirmed compromise |
| `pid`, `tty`, `port` | Process, terminal, and network-port context |
| `command` | Command recorded in the event |
| `filepath` | Suspicious or relevant file path |
| `service_name` | Service or systemd unit name |
| `ssh_fingerprint` | SSH public-key fingerprint context |
| `sender_email`, `recipient_email` | Email sender and recipient |
| `domain`, `url` | Domain and URL indicators |
| `file_hash` | MD5, SHA-1, or SHA-256-style hash value |
| `raw_ai_iocs` | Normalized IOC values received from the AI response |

The extractor also has default protected IPs and domains that should not be treated as attacker indicators. The SOAR engine maintains policy configuration for protected assets, protected accounts, and trusted management networks.

### Validation before command rendering

The `sanitize_ioc_value()` function applies field-specific validation. For example:

- IP values must parse as valid IP addresses.
- Usernames must match a restricted username pattern.
- Process IDs must be numeric and greater than 1.
- Hashes must have a supported hexadecimal length.
- Email addresses, domains, URLs, service names, and paths must match their expected formats.
- Path traversal patterns are rejected for file paths.
- Values that may contain shell-special characters are safely quoted where supported.

If a required IOC is missing or unsafe, the corresponding action is skipped or blocked rather than blindly running a command.

## 8. SOAR engine

SOAR stands for Security Orchestration, Automation, and Response. In this project, the SOAR engine receives triage records, determines which response workflow is relevant, and records the actions that belong to that workflow.

### Playbook matching

The engine compares each event's severity and attack phase with playbook requirements. Playbooks can also define keywords and tactic-matching conditions. The selected playbook is the best eligible match according to the configured scoring and severity rules.

The default minimum severity for the standalone SOAR engine is `Medium`. This can be changed with `--min-severity`.

### Action lifecycle

For each incident, the engine processes the actions configured under the NIST phases in order. An action record includes:

- Action ID and name.
- NIST phase and action type.
- Rendered command or command preview.
- Execution mode.
- Status and timestamp.
- Reason for the result.
- Return code and command output when available.

Possible statuses include `SIMULATED`, `EXECUTED_SUCCESS`, `EXECUTED_NONZERO_EXIT`, `EXECUTED_TIMEOUT`, `EXECUTED_ERROR`, and several skip/block statuses such as `SKIPPED_NOT_APPLICABLE`, `BLOCKED_UNSAFE_IOC`, `SKIPPED_PROTECTED_ASSET`, and `SKIPPED_DEDUPLICATED`.

## 9. Incident correlation and escalation

The engine does more than treat every log line as an isolated alert. It can correlate events that match the same playbook and primary entity into a single incident.

Examples implemented in the project:

- Multiple SSH authentication failures from the same source IP can be grouped into one credential-access incident.
- A later successful SSH password login can identify the account as compromised and raise the incident severity to Critical.
- A phishing email delivery and a later URL-click/credential-submission event can be correlated into one phishing incident.
- The phishing incident can initially have no confirmed compromised account. When the click/submission event arrives, the victim account is added to the incident and previously inapplicable response actions can become eligible.

The engine tracks event counts, triage sources, summaries, sample raw logs, IOCs, incident status, timestamps, and the actions performed in each NIST phase.

Action deduplication helps prevent repeated execution of the same idempotent response action during one run. For example, a repeated event should not repeatedly add an identical firewall-block or account-lock action when its configured deduplication key has already been applied.

## 10. Incident-response playbooks

The project contains eight playbooks. Each is mapped to a MITRE ATT&CK tactic and contains actions organized across the five NIST SP 800-61 Rev. 2 phases.

| Playbook ID | Scenario | MITRE ATT&CK tactic | Configured SLA |
| --- | --- | --- | --- |
| PB-CRED-001 | SSH/service brute force and post-brute-force account compromise | Credential Access (TA0006) | 15 min |
| PB-PRIV-002 | Privilege escalation, sudo abuse, SUID abuse, and credential dumping | Privilege Escalation (TA0004) | 10 min |
| PB-LATM-003 | Lateral movement and unauthorized SSH authorized-keys changes | Lateral Movement (TA0008) | 10 min |
| PB-EXEC-004 | Suspicious process execution and reverse shells | Execution (TA0002) | 5 min |
| PB-PHISH-005 | Spearphishing, malicious attachments, and credential harvesting | Initial Access (TA0001, technique family T1566) | 10 min |
| PB-EXFL-005 | Data staging and unusual outbound traffic / exfiltration | Exfiltration (TA0010) | 5 min |
| PB-PERS-006 | Persistence through cron, systemd services, and rogue accounts | Persistence (TA0003) | 15 min |
| PB-EVAS-007 | Log tampering, anti-forensics, and security-sensor sabotage | Defense Evasion (TA0005) | 5 min |

### NIST SP 800-61 Rev. 2 phases used

Every playbook is organized using these five configured phases:

1. **Preparation:** checks and readiness/policy validation before response.
2. **Detection and Analysis:** additional telemetry queries and investigation steps.
3. **Containment:** actions intended to limit or stop the attack, such as blocking an IP, isolating a process, or blocking a URL/domain.
4. **Eradication and Recovery:** remediation actions such as removing persistence, restoring security settings, or resetting credentials when justified.
5. **Post-Incident Activity:** audit logging, threat-intelligence export, escalation, and follow-up activities.

The exact commands and conditions for each action are defined in `playbooks/playbooks.yaml`; the table above summarizes the scenarios rather than listing every command.

## 11. Security controls and execution safety

Safety is a central part of the implementation because log data and AI output can contain attacker-controlled strings.

### Default dry-run mode

The default mode does not execute response commands on the host. It renders the commands, records them as `SIMULATED`, and produces the incident and action reports. This is the recommended mode for demonstrations, development, and testing.

### Explicit live mode

Live mode is opt-in. The engine checks that the current operating system is Linux before executing host-remediation commands. Commands are run through `/bin/sh -c` with captured output and a 15-second timeout. A command can still fail or have unintended effects; the guardrails do not make live execution risk-free.

### Implemented guardrails

- Field-specific IOC validation and shell-safe rendering.
- Rejection of malformed or command-injection-like IOC values.
- Protected IP and domain checks.
- Trusted management subnet checks for relevant brute-force containment actions.
- Protected account checks before account-lock or credential-hygiene actions.
- Required-IOC checks before actions that depend on an IOC.
- Deduplication keys for configured idempotent actions.
- Linux platform check before live host execution.
- Per-command execution timeout.
- Atomic JSON writes to reduce the chance of readers observing partially written files.

> **Warning:** Do not run `--live` on a personal, university, or production machine. Use a disposable Linux virtual machine or isolated lab that you own and are authorized to modify. Review every command in the playbook YAML before enabling live execution. Some response actions are disruptive by design (for example, blocking network traffic, terminating sessions, or locking accounts).

## 12. Real-time and batch processing

### Batch mode

Batch mode reads a static file from beginning to end, analyzes candidate lines, saves the triage results, and then hands the resulting records to the SOAR engine. This is useful for replaying a dataset or investigating a saved log file.

### Streaming mode

Streaming mode follows a file as new log entries are appended. It uses a lightweight polling interval (default 0.5 seconds), a background reader thread, and a queue to buffer incoming events while analysis is taking place.

The tailer includes handling for:

- New lines appended after the process starts.
- Partial lines that have not yet been terminated by a newline.
- Log truncation.
- File rotation/inode changes.
- Optional start-at-end behavior.
- Optional maximum idle time for bounded demonstrations or tests.

The pipeline sends each processed event (or small burst of events) to the SOAR engine without waiting for end-of-file. The streaming engine can persist updated incident and action data as events arrive.

## 13. Input and output files

### Inputs

| File / source | Description |
| --- | --- |
| `server01_soc_simulation.log` | Synthetic Linux server log containing routine activity and suspicious SSH/security events. |
| `enterprise_attack_scenarios.json` | Structured 12-record dataset used to exercise the eight playbooks end-to-end. |
| Any compatible Linux log file | A user-supplied syslog/authentication-style file can be passed as a command-line argument. |
| `playbooks/playbooks.yaml` | Declarative playbook definitions consumed by the SOAR engine. |

The supplied logs and scenarios are simulated training data. They are not evidence collected from a real server.

### Generated outputs

| Output | Description |
| --- | --- |
| `analysis_results.json` | List of records containing each candidate `raw_log` and its structured analysis. |
| `incidents.json` | Structured incident dossiers, including correlation data, IOCs, MITRE metadata, and NIST lifecycle action records. |
| `soar_actions.log` | JSON Lines (one JSON action record per line) audit log of SOAR actions. |

The output files are generated when the pipeline or SOAR engine is run; they are not required to be present in the repository beforehand.

## 14. Repository structure

```text
AI-SOC-Triage-and-SOAR/
│
├── ai_analyzer.py
│   └── Sends raw log events to the local Ollama model and parses JSON analysis.
│
├── log_pipeline.py
│   └── Batch and real-time log ingestion, filtering, AI triage, and SOAR handoff.
│
├── soar_engine.py
│   └── IOC extraction, heuristic fallback, incident correlation, playbook matching,
│       response execution controls, and output persistence.
│
├── playbooks/
│   └── playbooks.yaml
│       └── Eight NIST-aligned incident-response playbooks.
│
├── enterprise_attack_scenarios.json
│   └── Structured sample events covering all eight playbooks.
│
├── server01_soc_simulation.log
│   └── Synthetic Linux server log for batch/streaming demonstrations.
│
├── test_soar_engine.py
│   └── Automated unit and integration-style tests for the SOAR components.
│
├── requirements.txt
│   └── Python package dependencies.
│
├── .gitignore
│   └── Excludes generated outputs and local environment files.
│
└── README.md
    └── Project documentation.
```

## 15. Technology stack

| Technology | Role in the project |
| --- | --- |
| Python 3 | Main implementation language and orchestration |
| Ollama | Local LLM runtime and HTTP inference endpoint |
| Llama 3.1 8B | Model used for AI-assisted log triage |
| Requests | Python HTTP client used to communicate with Ollama |
| JSON | Structured triage, scenario, and incident data |
| YAML | Declarative SOAR playbook configuration |
| Linux logs / syslog-style events | Security-event input format |
| MITRE ATT&CK | Threat tactic and technique context |
| NIST SP 800-61 Rev. 2 | Incident-response lifecycle structure |
| Python `unittest` | Automated testing |

The SOAR playbook loader includes a built-in YAML parsing fallback. PyYAML is not required by the current implementation.

## 16. Requirements

- Python 3.9 or newer is recommended.
- Ollama installed locally for LLM-based triage.
- The Ollama model `llama3.1:8b` downloaded locally.
- Python package `requests`.
- A Windows, macOS, or Linux development machine for batch/dry-run use.
- Linux is required for the current live command-execution path.

The heuristic fallback and SOAR dry-run engine can operate without a running Ollama service. If Ollama is unavailable and fallback is enabled, the pipeline will switch to heuristic triage.

## 17. Installation and setup

### Step 1 — Clone the repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd <YOUR_REPOSITORY_FOLDER>
```

Replace the placeholders with the URL and folder name of your repository.

### Step 2 — Create and activate a virtual environment

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Step 3 — Install Python dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4 — Install and prepare Ollama

Install Ollama from its official website, then download the model:

```bash
ollama pull llama3.1:8b
```

Start the local Ollama service if it is not already running. Confirm the model is available:

```bash
ollama list
```

The model name in `ai_analyzer.py` must match the installed model name. The application currently calls the local endpoint at `http://localhost:11434/api/generate`.

## 18. How to run the project

Run commands from the project directory.

### A. Run the complete pipeline on the supplied synthetic log (batch mode)

```bash
python log_pipeline.py
```

This uses the default log file, performs triage, writes `analysis_results.json`, and runs SOAR in dry-run mode.

### B. Run the complete pipeline on a specific log file

```bash
python log_pipeline.py path/to/your.log
```

### C. Run triage only (do not start SOAR)

```bash
python log_pipeline.py --no-soar
```

### D. Run the SOAR engine directly on the enterprise scenario dataset

```bash
python soar_engine.py enterprise_attack_scenarios.json
```

This is a useful way to demonstrate all eight playbooks without first calling the LLM. The scenario file already contains structured triage records.

### E. Follow a log continuously

```bash
python log_pipeline.py path/to/your.log --follow
```

To begin at the current end of the file and process only new entries:

```bash
python log_pipeline.py path/to/your.log --follow --from-end
```

To stop the streaming process, press `Ctrl+C`.

For a bounded demonstration that exits after 30 seconds without new lines:

```bash
python log_pipeline.py path/to/your.log --follow --max-idle 30
```

### F. Change the polling interval or output path

```bash
python log_pipeline.py path/to/your.log --follow --poll-interval 1.0 --output results.json
```

### G. Disable offline heuristic fallback

```bash
python log_pipeline.py --no-offline-fallback
```

If Ollama is unavailable, candidate events will not be automatically re-triaged by the pipeline's heuristic fallback when this option is used.

### H. Run SOAR with custom output paths

```bash
python soar_engine.py enterprise_attack_scenarios.json \
  --dry-run \
  --actions-log output/soar_actions.log \
  --incidents-out output/incidents.json
```

### I. Change the minimum severity for playbook matching

```bash
python soar_engine.py enterprise_attack_scenarios.json --min-severity High
```

Accepted values are `Low`, `Medium`, `High`, and `Critical`.

### J. Live mode — Linux lab only

```bash
sudo python log_pipeline.py path/to/your.log --live
```

Or, when running the SOAR engine directly:

```bash
sudo python soar_engine.py enterprise_attack_scenarios.json --live
```

> **Warning:** Live mode can modify the host, block traffic, terminate sessions, or change accounts/services. Use only in an isolated Linux virtual machine that you own and have explicitly prepared for this purpose. The default dry-run mode is strongly recommended.

### Command-line options summary

**`log_pipeline.py`**

| Option | Purpose |
| --- | --- |
| `log_file` | Optional input log path; defaults to the bundled server simulation log when present. |
| `-f`, `--follow` | Continuously follow a growing log file. |
| `--from-end` | In follow mode, start at EOF and process only newly appended lines. |
| `--poll-interval` | Idle polling interval in seconds; default 0.5. |
| `--max-idle` | Stop following after this many seconds without new activity. |
| `-o`, `--output` | Set the triage JSON output path. |
| `--no-soar` | Perform ingestion and triage without invoking SOAR. |
| `--dry-run`, `--simulation` | Simulate response actions; this is the default. |
| `--live` | Enable live Linux response command execution. |
| `--no-offline-fallback` | Disable heuristic fallback when Ollama is unavailable. |

**`soar_engine.py`**

| Option | Purpose |
| --- | --- |
| `input_file` | Input triage JSON; defaults to `analysis_results.json`. |
| `--dry-run`, `--simulation` | Safely simulate response actions; default. |
| `--live` | Execute response commands on a Linux host. |
| `--playbooks` | Specify an alternate playbook YAML/JSON file. |
| `--min-severity` | Minimum severity required to trigger a playbook. |
| `--actions-log` | Set the JSONL audit log path. |
| `--incidents-out` | Set the incident JSON output path. |
| `--no-heuristic-fallback` | Disable heuristic re-triage when input analysis contains an error. |
| `--quiet` | Suppress console summary output. |

## 19. Example scenarios

The supplied `enterprise_attack_scenarios.json` dataset contains examples of the following activity:

1. A benign administrator checking the SSH service status.
2. A spoofed phishing email with a suspicious attachment and failed SPF/DKIM checks.
3. A user clicking a phishing link and submitting credentials.
4. Repeated failed SSH authentication attempts from an external source.
5. A successful SSH login from the same source after brute-force attempts.
6. A `sudo` command reading `/etc/shadow`.
7. An unauthorized SSH key added to `authorized_keys`.
8. A bash reverse shell connecting to an external host.
9. A suspicious systemd service enabled for persistence.
10. A staged database archive sent to an external destination.
11. Authentication log truncation intended to remove evidence.

The phishing delivery and click/submission records are correlated into a single phishing incident. Likewise, the brute-force records and subsequent successful login are correlated into a credential-access incident. The dataset has 12 records in total because the benign administrative event is included as a baseline record.

### Expected demonstration outputs

When the structured scenario dataset is processed successfully in dry-run mode, the engine is designed to trigger all eight playbooks, ignore the benign baseline event, and generate incident and action reports. Exact timestamps, incident IDs, and action statuses depend on the run and the configured guardrails.

## 20. Testing

The project uses Python's built-in `unittest` framework.

Run the tests from the project directory:

```bash
python -m unittest -v
```

The test suite covers:

- Loading all eight playbooks and checking that all five NIST phases are present.
- Running the enterprise attack scenario dataset end-to-end.
- Checking IOC extraction and incident output behavior.
- Rejecting command-injection-like IOC values.
- Protecting trusted assets and accounts.
- Distinguishing phishing delivery from a later click/credential-submission event.
- Checking real-time event ingestion, correlation, and dynamic action escalation.
- Checking continuous log following, partial-line handling, and log truncation behavior.

All seven tests were run successfully against the prepared repository. Test fixtures are created in temporary directories, so the suite does not depend on generated output files being present before the tests start. The scenario-based end-to-end test confirms that all eight playbooks can be triggered from `enterprise_attack_scenarios.json` in dry-run mode.

## 21. Limitations and responsible use

- The current AI analyzer processes individual log lines, not full multi-line event context.
- LLM classifications can be incorrect or incomplete. The heuristic fallback is also rule-based and cannot detect every attack.
- The supplied data is synthetic and does not prove performance against real enterprise telemetry.
- The project focuses on Linux-style logs and Linux response commands; it is not a cross-platform endpoint agent.
- The current project does not provide a full graphical SOC dashboard or a production SIEM data connector.
- Live actions can be disruptive and must be reviewed and tested in an isolated environment.
- Protected assets, trusted networks, and protected accounts are configured defaults and should be reviewed and adapted before any lab deployment.
- The configured SLA values are playbook metadata/targets; this repository does not provide a production SLA monitoring or escalation service.

## 22. Possible future improvements

- Add support for more log sources and structured formats (for example, Windows Event Logs, JSON SIEM exports, and firewall logs).
- Add richer event normalization and multi-line/session-level correlation.
- Add a dashboard for incidents, severity, IOCs, and response status.
- Add integrations with SIEM platforms and case-management tools.
- Add analyst approval gates for selected high-impact live actions.
- Add configurable allowlists and protected assets through a dedicated policy file.
- Add additional tests and make all tests self-contained by generating their fixtures in temporary directories.
- Add model evaluation datasets to measure false positives, false negatives, and output consistency.
- Add evidence preservation and rollback workflows for containment actions.
- Add role-based access control and stronger audit integrity for multi-user deployments.
