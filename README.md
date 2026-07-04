<p align="center">
  <img src="assets/banner.png" alt="Code-Specter Banner" width="100%">
</p>

<h1 align="center">👁️ Code-Specter</h1>

<p align="center">
  <strong>AI-Powered Static Code Security Analysis. 100% Local. Zero Data Leaks.</strong><br>
  <em>Find SQL Injections, Hardcoded Secrets, XSS & more — with a single command.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/AI-Local%20Ollama-green?style=for-the-badge&logo=ollama" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Offline-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/OWASP-Top%2010-red?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Python-3.9%2B-yellow?style=for-the-badge&logo=python" />
</p>

---

## 🚀 What is Code-Specter?

Most code security tools send your code to remote servers (GitHub Copilot, Snyk, SonarQube Cloud). **Code-Specter is different.**

It runs **completely offline**, using a local AI model (Llama-3 via Ollama) to analyze your codebase for security vulnerabilities — **your code never leaves your machine.**

```bash
# Install
pip install code-specter

# Scan your project
specter scan ./my-project --html

# Output: specter_report.md + specter_report.html
```

## 🛡️ What it detects (OWASP Top 10)

| Category | Severity | Examples |
|----------|----------|---------|
| 🔴 Hardcoded Secrets | CRITICAL | API keys, passwords in code |
| 🔴 SQL Injection | CRITICAL | Unsanitized query inputs |
| 🔴 Command Injection | CRITICAL | `shell=True`, `os.system()` |
| 🟠 Broken Authentication | HIGH | MD5 passwords, plain text creds |
| 🟠 XSS | HIGH | `innerHTML`, `eval()` |
| 🟡 Security Misconfiguration | MEDIUM | `DEBUG=True`, `ALLOWED_HOSTS=*` |
| 🟡 Sensitive Data in Logs | MEDIUM | Tokens/passwords in log calls |

## ⚡ Features

- **📊 Security Score** — Each file rated 0-100. Overall project score with a shareable badge.
- **📄 Dual Report Formats** — Beautiful Markdown AND Dark Mode HTML report.
- **🧠 Local AI Analysis** — Uses Llama-3 (or Mistral/Phi3) via Ollama.
- **👁️ Live Watch Mode** — `specter watch` scans files instantly on every save.
- **🔀 Security Diff** — `specter compare main feature-branch` shows new issues in PRs.
- **🔧 Interactive Fix Mode** — AI suggests and applies patches with `--fix`.
- **📦 CVE Scanner** — Checks `requirements.txt` / `package.json` against a local CVE database.
- **🏷️ Score Badge** — Generate a SVG badge for your README with `--badge`.
- **⚙️ GitHub Action** — Drop-in CI/CD integration that blocks merges on Critical issues.
- **⚡ Smart Scanning** — Pattern pre-scan before AI (fast + efficient).
- **🌐 Multi-Language** — Python, JS, TS, Go, Java, PHP, Bash and more.
- **🔒 100% Offline** — No API keys. No data leaks. No internet required.

## 📦 Installation

### Option 1: pip (Recommended)
```bash
pip install code-specter
```

### Option 2: From Source
```bash
git clone https://github.com/karidasd/Code-Specter
cd Code-Specter
pip install -e .
```

### Prerequisites
1. Install [Ollama](https://ollama.com)
2. Pull a model: `ollama pull llama3`

## 🔧 Usage

```bash
# Basic scan
specter scan .

# Scan with HTML report + CVE check + Badge
specter scan . --html --cve --badge

# Interactive Fix Mode (AI patches your code!)
specter scan . --fix

# Live watch mode (scan on every file save)
specter watch ./src

# Compare two branches for new security issues
specter compare . main feature-branch

# Scan only dependencies for CVEs
specter cve .

# Use a different model
specter scan . --model mistral
```

## 📊 Example Report Output

```
┌─────────────────────────────────────────────────────────┐
│  📊 Scan Results Summary                                 │
├──────────────────────────┬────────────┬────────┬─────────┤
│ File                     │ Score      │ Issues │Critical │
├──────────────────────────┼────────────┼────────┼─────────┤
│ backend/main.py          │ 🔴 45/100  │ 3      │ 2       │
│ frontend/app.js          │ 🟡 72/100  │ 1      │ 0       │
│ utils/database.py        │ 🟢 91/100  │ 0      │ 0       │
└──────────────────────────┴────────────┴────────┴─────────┘

Overall Security Score: 🟡 69/100
```

## ☁️ Free Cloud Demo (No Install Required)

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/karidasd/Code-Specter/blob/main/Colab_Demo.ipynb)

---

## 📄 License

MIT License — Free for personal and commercial use.

---

<p align="center">Built with 🖤 by <a href="https://github.com/karidasd">DarkAIs</a></p>
