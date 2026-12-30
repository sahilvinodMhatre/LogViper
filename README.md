# LogViper — Advanced Android Logcat Security Analyzer

**LogViper** is an offline, passive Python 3.11+ security analyzer for Android `logcat` streams, saved log files, `adb bugreport` archives, native tombstones, and ANR traces. Built for authorized mobile application security assessments, it identifies sensitive data leakage, secrets, cryptographic weaknesses, IPC/WebView exposures, crash/exception disclosure, third-party SDK telemetry, and business-logic hints—then validates, correlates, scores, and renders pentest-ready reports.

> **Disclaimer:** LogViper is a passive log analysis tool intended strictly for authorized mobile security assessments. It performs no active exploitation and never transmits data off-machine.

---

## Key Capabilities

- **Interactive Live Android Workflow (`logviper` / `logviper live`)**:
  - **Fixed OS Storage Paths & First-Run Setup**: Stores reports, saved sessions, and raw captured logs in OS-specific directories (Windows: `%LOCALAPPDATA%\LogViper`, macOS: `~/Library/Application Support/LogViper`, Linux: `~/.local/share/logviper`), and prompts on first interactive run if you want to customize those paths.
  - **Session Persistence**: Prompts to start a new assessment session or resume a previously saved session, storing each session's reports in its own isolated subfolder (`<reports_dir>/<session_name>/`) so sessions never overwrite each other.
  - **Auto Device & Exact Launcher App Lookup**: Detects connected `adb` devices, resolves exact launcher menu app names from the device/APK, lists user-installed apps (`pm list packages -3`, with keyword filtering or `all` to include system apps), and lets you choose the target app interactively.
  - **App Running Check & Auto-Spawn**: Checks if the target package is active on the device and prompts to launch it automatically if not running.
  - **Real-Time Target Crash Auto-Save**: Monitors the live stream (ignoring older historical ring-buffer crashes) and automatically checkpoints updated session state + reports if the target app crashes (`FATAL EXCEPTION`, native signal, ANR), while continuing to listen.
- **Multi-Source Ingestion**: Live `adb logcat` (with dynamic `pidof` + `Start proc` tracking across app restarts), `.log`/`.txt`/`.gz` files, directories (batch mode with multiprocessing `--workers`), `stdin` pipes (`-`), native tombstones, ANR traces, and `adb bugreport` `.zip` archives.
- **147 Built-In YAML Rules across 11 Rule Packs**: Authentication & Session, PII & Financial, Cryptographic & Secrets, TruffleHog-Inspired SaaS/AI/Webhook/DB Secret Rules (`11_secrets_extended.yaml`), Network & API, Application Internals, IPC & WebView, Crashes & Exceptions, Third-Party SDKs, Business Logic Hints, and System/Device Events.
- **Target Scoping & False-Positive Reduction**:
  - When `--package` is set (or selected interactively), findings are scoped cleanly to the target package's PID(s) and entries referencing it—filtering out unrelated OS boot daemons (`auditd`, `wificond`, `BiometricService`, etc.) unless `--all-processes` is passed.
  - Deterministic Luhn, Verhoeff (Aadhaar), IBAN mod-97, US SSN, Indian PAN, JWT structural/claim decoding, Shannon entropy, UUID/version/placeholder/email/masked filtering, and `allowlist.yaml` suppressions.
- **Smart Deduplication & Sublisted Instances**: Collapses exact duplicate hits with total occurrence counts + chronological timestamps, groups distinct variants of the same rule into a sublisted **Instances** table under one main finding, and merges cumulatively across resumed sessions.
- **Recursive Decoding & Correlation**: Nested/escaped JSON key walking, URL query parameter inspection, recursive Base64/Hex decoding (depth ≤ 2), flow tagging (`login`, `otp`, `payment`, `kyc`, `profile`, `reset`, `register`, `logout`), event timeline, 7 correlation chains, and token/session lifetime reconstruction.
- **Reporting & Evidence Safety**: Rich console output, interactive self-contained dark/light HTML dashboard, pentest-ready Markdown (Steps to Reproduce + consolidated Remediation Pack), deterministic JSON, SARIF 2.1.0, CSV, `diff` retest comparison, and `redact` log sanitizer. Evidence values are **unmasked by default** (`--mask` masks outputs; `--evidence-store` writes a local `0600` raw JSONL store with optional Fernet passphrase encryption).

---

## Architecture

```mermaid
flowchart LR
    A["Input Sources<br/>(ADB Live, File, Dir, Stdin,<br/>Bugreport Zip, Tombstone/ANR)"] --> B["Streaming Logcat Parser<br/>(Auto-Detect Format,<br/>Multiline & Stack Traces)"]
    B --> C["Normalizer & Enricher<br/>(PID→Package Map, Target Scope,<br/>Flow Tagger, Base64/Hex Decode)"]
    C --> D["Detection Engine<br/>(Aho-Corasick / Trie Prefilter,<br/>147 YAML Rules, Detectors, Plugins)"]
    D --> E["Validators & Allowlist<br/>(Luhn, Verhoeff, IBAN,<br/>Entropy, JWT, Suppressions)"]
    E --> F["Correlator<br/>(Timeline, Sessions,<br/>7 Attack Chains, Sequence Rules)"]
    F --> G["Dedupe, Merge & Scorer<br/>(Rule Sublisting, Cross-Session,<br/>Severity, CVSS 3.1, CWE/MASVS)"]
    G --> H["Reporters & Crash Checkpoint<br/>(Console, HTML, Markdown,<br/>JSON, SARIF, CSV)"]
```

---

## Quick Start

### Prerequisites
- **Python 3.11+**
- **Git** (required for cloning or `pip install git+...`; on Windows, install via `winget`):
  ```powershell
  winget install --id Git.Git -e --source winget
  ```
- **Android Platform Tools (`adb`)** on `PATH` (or passed via `--adb-path`) with USB debugging enabled on your device/emulator.

### Installation

#### Quick Install from GitHub
```powershell
# Optional on Windows if Git is not installed yet:
winget install --id Git.Git -e --source winget

# Option 1: Clone from GitHub and install
git clone https://github.com/sahilvinodMhatre/LogViper.git
cd LogViper
pip install -e .
# Or with optional fast Aho-Corasick prefiltering, encryption, and pytest:
pip install -e ".[all]"

# Option 2: Direct pip install from GitHub
pip install "git+https://github.com/sahilvinodMhatre/LogViper.git"
# Or with optional extras:
pip install "logviper[all] @ git+https://github.com/sahilvinodMhatre/LogViper.git"
```

#### Install from an Existing Local Checkout
```powershell
pip install -e .
# Or with optional extras:
pip install -e ".[all]"
```

Verify installation:
```powershell
logviper --version
```

### Updating LogViper
Run the built-in self-update command (works for both `pip`-installed executables like Windows `logviper.exe` / Linux & macOS `logviper` and editable `git` checkouts):
```powershell
logviper update
# Check if an update is available without installing:
logviper update --check
```

### Run Live Analysis Against a Running (or Stopped) App (Recommended)
Simply run:
```powershell
logviper live
```
*(Or run `logviper` directly in an interactive terminal and press Enter at the prompt.)*

LogViper will guide you step-by-step:
1. **Session**: Choose to save into a new session (writes to `.\report\<session_name>\`), resume a previously stored session (appends new findings cleanly into that session's folder without duplicates), or press **`D`** to delete existing sessions.
2. **Device & Package**: Auto-selects your connected `adb` device (or lets you pick one), lists installed apps, and lets you select by `#` or filter keyword.
3. **App Status**: Checks if the app is running; if not, asks to launch it for you.
4. **Live Capture**: Streams findings in real time, auto-saves safety checkpoints if the app crashes, and finalizes `report.html` + `report.json` when you press **`Ctrl+C`**.

---

## CLI Reference

### 1. Live `adb logcat` Capture (`logviper live`)
```powershell
# Interactive session, device/package lookup, and spawn check
logviper live

# Non-interactive / scripted capture with explicit device, package, and session
logviper live -s emulator-5554 --package com.example.wallet --session wallet_run1 --spawn --duration 300

# Force a fresh session/report without merging prior findings, and mask secrets
logviper live --package com.example.wallet --session clean_run --fresh --mask

# Skip session persistence and spawn prompt, include kernel/radio buffers and all processes
logviper live -s emulator-5554 --package com.example.wallet --no-session --no-spawn --buffers all --all-processes --out .\full_dump
```

Important `live` flags:
- `--package <pkg>`: Target Android package name (if omitted, lists installed apps interactively).
- `-s, --serial <serial>`: Target `adb` device serial.
- `--buffers <list>`: Buffers to stream (default: `main,system,crash,events`; pass `all` to include `kernel` and `radio`).
- `--tail <N>`: Number of recent buffered lines to read before streaming live (default: `1` for instant startup; pass `0` to dump the full ring buffer).
- `--duration <seconds>`: Optional capture duration in seconds (default: unlimited — stop manually with `Ctrl+C`; `0` = unlimited).
- `--strict-package`: Only stream entries mapped to the target package.
- `--all-processes`: Include OS daemon and unrelated app findings when `--package` is set.
- `--session <name>` / `--no-session` / `--sessions-dir <dir>` / `--fresh`: Control persistent session saving and per-session folder isolation (default sessions store: `.logviper_sessions`).
- `--spawn` / `--no-spawn`: Auto-launch target app if not running or suppress spawn check.
- `--out <dir>`: Output directory (defaults to `./report/<session_id>` per session).
- `--formats <list>`: Comma-separated formats (`console,html,md,json,sarif,csv`; default `console,html,json`).
- `--mask` / `--unmask`: Mask sensitive matched values in outputs (unmasked by default).
- `--evidence-store` / `--evidence-passphrase <pass>`: Write restricted (`0600`) raw evidence JSONL alongside reports.

### 2. Analyze Saved Files, Directories, or Stdin (`logviper analyze`)
```powershell
# Analyze a single log file scoped to a package
logviper analyze app.log --package com.example.wallet --out ./report

# Export all 6 formats with masked outputs and encrypted raw evidence store
logviper analyze app.log --package com.example.wallet --mask --formats console,html,md,json,sarif,csv --evidence-store --evidence-passphrase "SecretPass" --out ./client_delivery

# Batch directory scan with 4 worker processes
logviper analyze ./captured_logs --workers 4 --out ./batch_report

# Pipe directly from adb logcat
adb logcat -d -v threadtime | logviper analyze - --package com.example.wallet --out ./pipe_report
```

### 3. `adb bugreport` Archive Analysis (`logviper bugreport`)
```powershell
adb bugreport .\bugreport.zip
logviper bugreport .\bugreport.zip --package com.example.wallet --out .\bugreport_out
```

### 4. Rule Management & Linting (`logviper rules`)
```powershell
logviper rules list
logviper rules list --only crypto
logviper rules lint
logviper rules test sample_vuln.log
logviper rules new LH-CUSTOM-001 --out my_rules/custom.yaml
```

### 5. Retest Diff & Log Redaction (`logviper diff`, `logviper redact`)
```powershell
# Compare baseline vs retest JSON reports (new, fixed, unchanged findings)
logviper diff ./baseline/report.json ./retest/report.json --out ./retest_diff.json

# Produce a sanitized copy of raw logcat safe to share with developers
logviper redact raw_app.log --out sanitized_app.log
```

### 6. Manage Saved Sessions (`logviper sessions`)
```powershell
# List all persisted sessions
logviper sessions list

# Delete a specific saved session (and optionally its dedicated report folder)
logviper sessions delete wallet_run1
logviper sessions delete wallet_run1 --with-reports

# Delete all saved sessions
logviper sessions delete --all --with-reports
```

### 7. Synthetic Sample Generator & Demo
```powershell
python generate_sample_logs.py --out sample_vuln.log --fp-out sample_fp.log
logviper analyze sample_vuln.log --package com.acme.fintech --out ./demo_report --formats console,html,md,json,sarif,csv
```

---

## Output Reports & Evidence Layout

- **Isolated Session Folders**: Each named/auto-generated session saves its state in `<sessions_dir>/<session_id>.json`, stores the real raw captured logs in `<sessions_dir>/<session_id>.log`, and exports its reports to `<reports_dir>/<session_id>/` by default (`report.html`, `report.json`, `report.md`, etc.).
  - **Windows**: `%LOCALAPPDATA%\LogViper\reports` and `%LOCALAPPDATA%\LogViper\sessions`
  - **macOS**: `~/Library/Application Support/LogViper/reports` and `~/Library/Application Support/LogViper/sessions`
  - **Linux**: `~/.local/share/logviper/reports` and `~/.local/share/logviper/sessions`
- **No Duplicate Rows**: Repeated hits of the same secret/value increment `occurrences` and append chronological `timestamps` instead of duplicating entries. Different values matched by the same rule (e.g., `LH-AUTH-001` hitting both `pass123` and `AdminSecret9`) are sublisted under `instances` inside the main finding across JSON, Markdown, and the HTML dashboard.

---

## Configuration (`logviper.yaml`)

LogViper checks `--config <path>`, `./logviper.yaml`, and the OS user config (`%APPDATA%\LogViper\logviper.yaml` on Windows, `~/Library/Application Support/LogViper/logviper.yaml` on macOS, `~/.config/logviper/logviper.yaml` on Linux):

```yaml
max_line_bytes: 65536
context_lines: 3
min_severity: low
only_categories: []
exclude_categories: []
country_packs: [global, in, us, eu]
attack_vector: physical        # physical | local-malware | bugreport | mdm
adb_path: null
unmask: true                   # unmasked by default; pass --mask to mask outputs
include_all_processes: false   # scope to --package when set
sessions_dir: .logviper_sessions
output_dir: ./report
output_formats: [console, html, json]
workers: 1

branding:
  client_name: "Client Assessment"
  engagement_name: "Android Mobile Security Assessment"
  tester_name: "Security Assessor"
```

---

## Rule-Writing Guide & Custom Suppressions

Drop any `.yaml` file into [`logviper/rules/`](logviper/rules/) or pass `--rules ./my_rules`. New rules are picked up immediately without Python code changes.

```yaml
- id: LH-CUSTOM-001
  title: Custom internal bearer secret leaked
  category: authentication
  severity: high             # critical | high | medium | low | info
  confidence: 85             # 0-100
  cwe: [CWE-532]
  masvs: [MASVS-STORAGE-2]
  mastg_ref: [MASTG-TEST-0006]
  match:
    type: regex              # regex | keyword | multi | json_path | detector | entropy | sequence
    pattern: '(?i)\binternal_token\s*[:=]\s*([A-Za-z0-9._-]{12,})'
    capture_group: 1
    keywords: [internal_token]
  where:
    levels: [V, D, I, W, E, F]
    tags_include: []
    tags_exclude: [ExampleTag]
    min_length: 12
  validators: [not_placeholder, not_masked, not_uuid]
  context_lines: 3
  mask: { keep_prefix: 3, keep_suffix: 2 }
  description: Internal authentication token logged in cleartext.
  impact: Enables impersonation of authenticated backend calls.
  remediation: Strip token fields from diagnostic logging in release builds.
  attack_scenario: Local app or ADB user extracts token from logcat.
  references:
    - https://mas.owasp.org/MASTG/
  tags: [token, custom]
```

Validate custom rules and check for ReDoS-prone patterns:
```powershell
logviper rules lint --rules ./my_rules
```

Suppress known benign entries globally via [`logviper/rules/allowlist.yaml`](logviper/rules/allowlist.yaml) or `--allowlist custom_allow.yaml`.

---

## Python Plugin API

Place `.py` plugins in `plugins/` or pass `--plugins ./my_plugins`:

```python
from logviper.models import Finding, LogEntry, Severity


def register(engine):
    def on_entry(entry: LogEntry) -> LogEntry | None:
        return entry

    def on_finding(finding: Finding) -> Finding | None:
        if "PaymentGateway" in finding.affected_tags and finding.severity == Severity.MEDIUM:
            finding.severity = Severity.HIGH
        return finding

    def post_analysis(findings: list[Finding]) -> list[Finding]:
        return findings

    engine.register_on_entry(on_entry)
    engine.register_on_finding(on_finding)
    engine.register_post_analysis(post_analysis)
```

---

## Running Tests & Verification

```powershell
# Lint all 147 built-in YAML rules
logviper rules lint --no-banner

# Run full automated test suite
python -m pytest -p no:cacheprovider
```
