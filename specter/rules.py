# OWASP Top 10 Vulnerability Rules for Code-Specter

OWASP_CATEGORIES = {
    "A01_HARDCODED_SECRETS": {
        "name": "Hardcoded Secrets",
        "severity": "CRITICAL",
        "description": "API keys, passwords, tokens hardcoded in source code",
        "patterns": ["password", "api_key", "secret", "token", "credentials", "private_key", "aws_access"],
    },
    "A02_SQL_INJECTION": {
        "name": "SQL Injection",
        "severity": "CRITICAL",
        "description": "Unsanitized user input used in SQL queries",
        "patterns": ["execute(", "cursor.execute", "raw_query", "format_map", "% ("],
    },
    "A03_XSS": {
        "name": "Cross-Site Scripting (XSS)",
        "severity": "HIGH",
        "description": "Unescaped user input rendered in HTML",
        "patterns": ["innerHTML", "document.write", "eval(", "dangerouslySetInnerHTML"],
    },
    "A06_OUTDATED_DEPS": {
        "name": "Security Misconfiguration",
        "severity": "MEDIUM",
        "description": "Debug mode enabled, weak configs, exposed stack traces",
        "patterns": ["DEBUG = True", "debug=True", "ALLOWED_HOSTS = ['*']", "verify=False"],
    },
    "A07_AUTH": {
        "name": "Broken Authentication",
        "severity": "HIGH",
        "description": "Weak authentication patterns, plain-text passwords",
        "patterns": ["md5(", "sha1(", "base64.decode", "plain_text", "no_auth"],
    },
    "A09_LOGGING": {
        "name": "Sensitive Data in Logs",
        "severity": "MEDIUM",
        "description": "Passwords, PII, or tokens being logged",
        "patterns": ["print(password", "log.info(token", "logger.debug(secret", "console.log(password"],
    },
    "INJ_COMMAND": {
        "name": "Command Injection",
        "severity": "CRITICAL",
        "description": "Shell commands constructed from unsanitized user input",
        "patterns": ["os.system(", "subprocess.call", "shell=True", "exec(", "eval("],
    },
}

SUPPORTED_EXTENSIONS = [
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".go", ".java", ".php", ".rb", ".sh",
    ".env", ".yaml", ".yml", ".json", ".xml"
]

SKIP_DIRS = [
    ".git", "node_modules", "__pycache__", ".venv",
    "venv", "dist", "build", ".next", "vendor"
]
