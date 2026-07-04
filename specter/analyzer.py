from typing import List, Dict
from langchain_community.llms import Ollama
from .rules import OWASP_CATEGORIES
from .scanner import quick_pattern_scan, read_file_chunks

ANALYSIS_PROMPT = """You are an expert cybersecurity code reviewer performing a static security analysis.

Analyze the following code chunk for security vulnerabilities. Focus on:
- Hardcoded secrets (passwords, API keys, tokens)
- SQL Injection risks
- Command injection risks
- Weak authentication patterns
- Sensitive data exposure in logs
- XSS vulnerabilities
- Security misconfigurations

Code to analyze (File: {filename}, Lines {start_line}-{end_line}):
```
{code}
```

Respond ONLY in this exact JSON format (no extra text):
{{
  "issues": [
    {{
      "line": <line_number_or_null>,
      "category": "<OWASP category name>",
      "severity": "<CRITICAL|HIGH|MEDIUM|LOW|INFO>",
      "description": "<one sentence describing the vulnerability>",
      "recommendation": "<one sentence fix recommendation>"
    }}
  ],
  "score": <integer 0-100, where 100 is perfectly secure>
}}

If no issues found, return: {{"issues": [], "score": 100}}
"""


def analyze_file(filepath: str, filename: str, model: str = "llama3", ollama_url: str = "http://localhost:11434") -> Dict:
    """Analyze a single file for security issues using AI + pattern matching."""
    llm = Ollama(model=model, base_url=ollama_url, temperature=0)

    chunks = read_file_chunks(filepath)
    if not chunks:
        return {"filepath": filepath, "filename": filename, "issues": [], "score": 100}

    all_issues = []
    scores = []

    # First pass: fast pattern scan to find suspicious chunks
    suspicious_lines = set()
    for cat_data in OWASP_CATEGORIES.values():
        hits = quick_pattern_scan(filepath, cat_data["patterns"])
        suspicious_lines.update(hits)

    # Only send suspicious chunks to AI (saves time)
    chunks_to_analyze = []
    if suspicious_lines:
        for chunk in chunks:
            chunk_lines = set(range(chunk["start_line"], chunk["end_line"] + 1))
            if chunk_lines.intersection(suspicious_lines):
                chunks_to_analyze.append(chunk)
    else:
        # No patterns found, only analyze first chunk as a sanity check
        chunks_to_analyze = chunks[:1]

    import json
    for chunk in chunks_to_analyze:
        prompt = ANALYSIS_PROMPT.format(
            filename=filename,
            start_line=chunk["start_line"],
            end_line=chunk["end_line"],
            code=chunk["content"][:3000]  # Limit context size
        )
        try:
            raw = llm.invoke(prompt).strip()
            # Try to extract JSON from response
            start = raw.find("{")
            end = raw.rfind("}") + 1
            if start >= 0 and end > start:
                result = json.loads(raw[start:end])
                all_issues.extend(result.get("issues", []))
                scores.append(result.get("score", 100))
        except Exception:
            pass

    avg_score = int(sum(scores) / len(scores)) if scores else 100
    # Penalize score based on severity of issues
    for issue in all_issues:
        if issue.get("severity") == "CRITICAL":
            avg_score = max(0, avg_score - 20)
        elif issue.get("severity") == "HIGH":
            avg_score = max(0, avg_score - 10)
        elif issue.get("severity") == "MEDIUM":
            avg_score = max(0, avg_score - 5)

    return {
        "filepath": filepath,
        "filename": filename,
        "issues": all_issues,
        "score": avg_score,
    }


def get_score_badge(score: int) -> str:
    if score >= 80:
        return "🟢"
    elif score >= 50:
        return "🟡"
    else:
        return "🔴"


def get_severity_emoji(severity: str) -> str:
    return {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🔵",
        "INFO": "⚪",
    }.get(severity.upper(), "⚪")
