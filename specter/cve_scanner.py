import json
import subprocess
from pathlib import Path
from typing import Dict, List, Optional
from packaging.version import Version
from rich.console import Console

console = Console()

# Minimal local CVE database for common Python packages
# Format: { "package": { "version_lt": "X.Y.Z", "cve": "CVE-XXXX-XXXXX", "severity": "HIGH", "description": "..." } }
LOCAL_CVE_DB = {
    "django": [
        {"version_lt": "4.2.14", "cve": "CVE-2024-38875", "severity": "HIGH", "description": "Potential denial-of-service via crafted URLs"},
        {"version_lt": "3.2.25", "cve": "CVE-2024-27351", "severity": "HIGH", "description": "Potential ReDoS via crafted URLs in django.utils.text.Truncator"},
    ],
    "flask": [
        {"version_lt": "3.0.3", "cve": "CVE-2024-34064", "severity": "MEDIUM", "description": "Possible XSS in Werkzeug debugger"},
    ],
    "requests": [
        {"version_lt": "2.32.0", "cve": "CVE-2024-35195", "severity": "MEDIUM", "description": "Proxy-Authorization header not stripped on redirect"},
    ],
    "cryptography": [
        {"version_lt": "42.0.4", "cve": "CVE-2024-26130", "severity": "HIGH", "description": "NULL pointer dereference via PKCS12 parsing"},
    ],
    "pillow": [
        {"version_lt": "10.3.0", "cve": "CVE-2024-28219", "severity": "HIGH", "description": "Buffer overflow via crafted image files"},
    ],
    "sqlalchemy": [
        {"version_lt": "1.4.49", "cve": "CVE-2023-30608", "severity": "MEDIUM", "description": "Potential SQL injection via dialects"},
    ],
    "pyyaml": [
        {"version_lt": "6.0.1", "cve": "CVE-2023-6395", "severity": "CRITICAL", "description": "Arbitrary code execution via yaml.load()"},
    ],
    "paramiko": [
        {"version_lt": "3.4.0", "cve": "CVE-2023-48795", "severity": "MEDIUM", "description": "Terrapin attack - SSH prefix truncation"},
    ],
    "urllib3": [
        {"version_lt": "2.2.2", "cve": "CVE-2024-37891", "severity": "MEDIUM", "description": "Proxy-Authorization headers not stripped"},
    ],
    "aiohttp": [
        {"version_lt": "3.9.4", "cve": "CVE-2024-30251", "severity": "HIGH", "description": "HTTP request smuggling"},
    ],
    "numpy": [
        {"version_lt": "1.24.0", "cve": "CVE-2023-22809", "severity": "MEDIUM", "description": "Buffer overflow in certain operations"},
    ],
    "jinja2": [
        {"version_lt": "3.1.4", "cve": "CVE-2024-34064", "severity": "MEDIUM", "description": "HTML attribute injection in async environment"},
    ],
    "werkzeug": [
        {"version_lt": "3.0.3", "cve": "CVE-2024-34069", "severity": "HIGH", "description": "Remote code execution via debugger PIN bypass"},
    ],
    "setuptools": [
        {"version_lt": "70.0.0", "cve": "CVE-2024-6345", "severity": "CRITICAL", "description": "Remote code execution via malicious package URL"},
    ],
}

NPM_CVE_DB = {
    "lodash": [
        {"version_lt": "4.17.21", "cve": "CVE-2021-23337", "severity": "HIGH", "description": "Prototype pollution via zipObjectDeep"},
    ],
    "axios": [
        {"version_lt": "1.6.0", "cve": "CVE-2023-45857", "severity": "MEDIUM", "description": "Credential exposure via forged requests"},
    ],
    "express": [
        {"version_lt": "4.19.2", "cve": "CVE-2024-29041", "severity": "MEDIUM", "description": "Open redirect vulnerability"},
    ],
    "jsonwebtoken": [
        {"version_lt": "9.0.0", "cve": "CVE-2022-23529", "severity": "HIGH", "description": "Remote code execution via malicious header"},
    ],
    "tough-cookie": [
        {"version_lt": "4.1.3", "cve": "CVE-2023-26136", "severity": "CRITICAL", "description": "Prototype pollution"},
    ],
}


def _parse_requirements_txt(filepath: str) -> Dict[str, str]:
    """Parse requirements.txt and return {package: version}."""
    deps = {}
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                for sep in ["==", ">=", "<=", "~=", ">"]:
                    if sep in line:
                        parts = line.split(sep)
                        pkg = parts[0].strip().lower()
                        ver = parts[1].strip().split(",")[0].strip()
                        deps[pkg] = ver
                        break
    except Exception:
        pass
    return deps


def _parse_package_json(filepath: str) -> Dict[str, str]:
    """Parse package.json and return {package: version}."""
    deps = {}
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        for section in ["dependencies", "devDependencies"]:
            for pkg, ver in data.get(section, {}).items():
                clean = ver.lstrip("^~>=<").split(" ")[0].strip()
                deps[pkg.lower()] = clean
    except Exception:
        pass
    return deps


def scan_dependencies(path: str) -> List[Dict]:
    """Scan dependency files for known CVEs."""
    issues = []
    root = Path(path)
    dep_files = []

    # Find all dependency files
    for dirpath, dirnames, filenames in __import__("os").walk(root):
        dirnames[:] = [d for d in dirnames if d not in ["node_modules", ".git", "venv", ".venv"]]
        for fname in filenames:
            if fname in ("requirements.txt", "package.json"):
                dep_files.append(Path(dirpath) / fname)

    for dep_file in dep_files:
        fname = dep_file.name
        if fname == "requirements.txt":
            deps = _parse_requirements_txt(str(dep_file))
            cve_db = LOCAL_CVE_DB
        else:
            deps = _parse_package_json(str(dep_file))
            cve_db = NPM_CVE_DB

        for pkg, installed_ver in deps.items():
            if pkg in cve_db:
                for cve_entry in cve_db[pkg]:
                    try:
                        if Version(installed_ver) < Version(cve_entry["version_lt"]):
                            issues.append({
                                "file": str(dep_file),
                                "package": pkg,
                                "installed": installed_ver,
                                "fix_version": cve_entry["version_lt"],
                                "cve": cve_entry["cve"],
                                "severity": cve_entry["severity"],
                                "description": cve_entry["description"],
                            })
                    except Exception:
                        pass

    return issues
