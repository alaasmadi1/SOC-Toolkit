# SOC Toolkit v2.0

A Python desktop toolkit for Security Operations Center (SOC) analysts, bringing together alert triage, investigation, detection engineering, threat intelligence and analyst reference utilities in one Tkinter interface.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue) ![GUI](https://img.shields.io/badge/GUI-Tkinter-green) ![Dependencies](https://img.shields.io/badge/runtime%20dependencies-standard%20library-lightgrey)

[العربية](README.ar.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Features

| Area | Tools |
| --- | --- |
| General | Dashboard |
| SOC L1 | Cases, Triage Scorer, IOC Toolkit, Log Analyzer, Email/Phishing, Decoder, Hash Tools, Timestamps, Regex Tester, IP/CIDR |
| SOC L2 | Event Timeline, Sigma Hunter, Beacon Detector, Login Anomalies, DNS/DGA, Response Actions |
| SOC L3 | Threat Hunting, PE Static Analysis, YARA Scanner (lite), Threat Intel (IOC database, STIX and sweep), Detection Lab |
| AI & Quality | AI Assistant, Accuracy Lab |
| Reference | Windows Event IDs, Logon Types, MITRE ATT&CK, Ports, Playbooks, Severity Guide |
| System | Settings |

The interface contains 31 pages. Case and intelligence data are stored locally using SQLite.

## Getting started

Requirements: Python 3.8+ (as specified by the original project), Tkinter and a graphical desktop session. No third-party Python packages are required for normal operation. The release preparation checks were run on Python 3.13.5.

Download or clone this repository, open a terminal in its root directory, then run:

**Windows**

```powershell
py run.py
```

Alternatively, double-click `run.bat`.

**Linux / macOS**

```bash
python3 run.py
```

On Debian/Ubuntu, install Tkinter if missing:

```bash
sudo apt install python3-tk
```

On Fedora, use `sudo dnf install python3-tkinter`. On Windows/macOS, use a Python installation with Tk support.

## Quick walkthrough

1. Launch the toolkit and explore the Dashboard.
2. Open Event Timeline and select **Load sample data**.
3. Explore event records and try the detection and hunting tools.
4. Open Accuracy Lab to inspect the included evaluation utilities.
5. Configure optional AI or threat intelligence integrations in Settings only if needed.

## Supported event formats

- Windows Event XML and Sysmon XML
- JSON Lines (including Winlogbeat/Elastic-style records)
- CSV containing an EventID field
- Text records such as `EventID: 4625 | key: value`

Binary `.evtx` files are not directly supported. Export Windows Security events to XML from an authorized Windows environment:

```powershell
wevtutil qe Security /f:xml > out.xml
```

The `sample_data/` directory contains example event, authentication, web access and email files.

## Optional AI integration

The AI Assistant supports Anthropic, OpenAI-compatible endpoints and local Ollama. Configure the provider, model and credentials in Settings. The assistant includes prompt preview and approval, configurable redaction, checks for IOCs not found in the evidence, and an offline summary option. AI output is advisory and may be incorrect. Redaction is not a guarantee of anonymity; inspect prompts before sending them.

## Project structure

```text
.
├── run.py                 # Application launcher
├── app.py                 # Main GUI and navigation
├── pages_l1.py            # L1 tools
├── pages_l2.py            # L2 tools
├── pages_l3.py            # L3 tools
├── pages_ai.py            # AI and quality tools
├── core.py                # Core logic and case storage
├── events.py              # Event parsing
├── analytics.py           # Detection analytics
├── sigma.py               # Sigma evaluation
├── malware.py             # Static analysis and YARA-lite
├── intel.py               # Threat intelligence storage
├── response.py            # Response command generation
├── ai.py                  # AI integration
├── rules_pack.py          # Bundled detection rules
├── sample_data/           # Example inputs
├── tests/                 # Unit tests
├── dev/                   # Development checks and GUI stubs
└── .github/workflows/     # Continuous integration
```

## Testing

Run from the repository root:

```bash
python -m unittest discover -s tests
python dev/lint_names.py
python dev/smoke_gui.py
```

Release preparation results: 78 unit tests passed, zero undefined names reported, and all 31 pages built in the headless GUI smoke test. The smoke test uses fake Tkinter, not a real graphical session. Some resource/deprecation warnings remain. External services and Windows executable packaging were not verified.

## Optional Windows executable

Install PyInstaller and run `build_exe.bat`. The script targets `dist/SOC_Toolkit.exe`. This packaging path is optional and was not tested during release preparation.

## Security and limitations

- Use only on systems and data you are authorized to investigate.
- Local data is stored under `~/.soc_l1_toolkit/`, including `cases.db`, `intel.db` and `settings.json`. API keys are stored in plaintext; protect these files and never commit them.
- Response Actions generates command text; it does not execute commands automatically. Review all generated commands before use.
- Malware analysis is static; use an isolated environment for suspicious files.
- Sigma and YARA-lite are limited implementations, not full replacements for their upstream ecosystems.
- Accuracy Lab uses small bundled datasets; its results do not establish production detection accuracy.
- This project is an analyst aid and learning toolkit, not a replacement for production SIEM, EDR or incident response platforms.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidance. No open-source license has been selected. Do not assume that public visibility grants permission to redistribute or modify the code.
