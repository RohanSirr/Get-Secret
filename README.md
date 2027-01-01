# GetSecret

![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white) ![Category](https://img.shields.io/badge/Category-Web%20Security-222222) ![Interface](https://img.shields.io/badge/Interface-CLI-blue) ![Reports](https://img.shields.io/badge/Reports-TXT%20%7C%20CSV-green)

**A lightweight Python tool for identifying potential secret exposure in client-side JavaScript.**

GetSecret helps security analysts review JavaScript resources during authorized web application security assessments. It discovers JavaScript files, searches for configurable keywords, and generates structured reports for manual review.

## Features

- Automatic JavaScript discovery from HTML and referenced scripts.
- Case-insensitive, separator-tolerant keyword matching.
- Configurable keywords and contextual match previews.
- Concurrent processing of applications and JavaScript files.
- Optional JavaScript source map analysis.
- Duplicate match grouping and structured TXT/CSV reports.
- Configurable timeouts, crawl depth and proxy support.

## How it works

```mermaid
flowchart LR
    A[Input URLs] --> B[Fetch HTML]
    B --> C[Discover JavaScript]
    C --> D[Keyword Matching]
    D --> E[Generate Reports]
    E --> F[Manual Validation]
```

## Installation

Requires Python 3 and pip.

```bash
git clone https://github.com/RohanSirr/Get-Secret.git
cd GetSecret
python -m pip install requests urllib3
```

Alternatively, download the repository as a ZIP file from GitHub and extract it.

## Usage

Create an `apps.txt` file containing one authorized application URL per line. For example, use a local test application:

```text
http://127.0.0.1:8000
```

Run a basic assessment:

```bash
python getsecret.py -i apps.txt --verify
```

Specify an output filename:

```bash
python getsecret.py -i apps.txt -o results.txt --verify
```

Display available options:

```bash
python getsecret.py --help
```

## Command-line options

| Option | Description |
| --- | --- |
| `-i`, `--input` | Input file containing application URLs (required). |
| `-o`, `--output` | Base filename for generated reports. |
| `-k`, `--keyword` | Replace default keywords with a custom keyword; repeatable. |
| `-K`, `--keywords-file` | Load custom keywords from a file. |
| `-a`, `--add` | Add a keyword to the default list. |
| `--strict` | Disable separator-tolerant matching. |
| `--unique` | Group repeated identifiers within each file. |
| `-c`, `--context` | Context characters on each side of a match (default: 60). |
| `-t`, `--threads` | Concurrent application workers (default: 10). |
| `--js-threads` | JavaScript workers per application (default: 8). |
| `--timeout` | Request timeout in seconds (default: 15). |
| `--depth` | JavaScript reference traversal depth (default: 1). |
| `--max-js` | Maximum JavaScript files per application (default: 300). |
| `--sourcemaps` | Include source map analysis. |
| `--verify` | Enable TLS certificate verification (recommended). |
| `-v`, `--verbose` | Display additional diagnostic information. |
| `-q`, `--quiet` | Suppress match output in the terminal. |
| `--no-color` | Disable colored terminal output. |

## Output

With `-o results.txt`, GetSecret produces:

| File | Contents |
| --- | --- |
| `results.txt` | Human-readable findings grouped by application. |
| `results.csv` | Structured matches with source, line, column, keyword and context. |
| `results_summary.txt` | Frequency of matched identifiers. |

Illustrative output from a local test fixture (not a live scan):

```text
http://127.0.0.1:8000/demo.js:4:7: [api key] apiKey | const apiKey = "DEMO_PLACEHOLDER";
```

## Project structure

```text
GetSecret/
├── getsecret.py
└── README.md
```

## Technologies

Python · Regular Expressions · Requests · HTMLParser · ThreadPoolExecutor · CSV

## Limitations and responsible use

GetSecret is a keyword-based review tool, not a credential validator. Matches can include placeholders, public identifiers and false positives. Manual validation is required. It does not execute JavaScript and may miss dynamically loaded resources.

Use only on systems you own or have explicit authorization to assess. JavaScript references and redirects may lead outside the original host; confirm that referenced resources are within your authorized scope. Enable TLS verification with `--verify` when possible. Reports may contain sensitive information: store them securely and never commit real assessment results, credentials or client target lists to a public repository.

## Author

**Shubham Gupta** — [GitHub](https://github.com/RohanSirr) · [LinkedIn](https://www.linkedin.com/in/shubhamgupta69/)
