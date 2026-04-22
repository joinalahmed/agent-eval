import ast
import re
from typing import Dict, Any
from dotenv import load_dotenv
from google.adk.agents import Agent

load_dotenv()

# Sample code snippets with known issues — used for demos and evals
MOCK_SNIPPETS = {
    "snippet_001": {
        "title": "Insecure login function",
        "language": "python",
        "code": (
            "import os\n"
            "\n"
            "password = 'supersecret123'\n"
            "api_key = 'sk-abcdef1234567890'\n"
            "\n"
            "def login(username, p):\n"
            "    query = \"SELECT * FROM users WHERE username = '\" + username + \"'\"\n"
            "    result = os.system('mysql -e \"' + query + '\"')\n"
            "    if result == password:\n"
            "        return True\n"
            "    return False\n"
        ),
        "known_issues": ["hardcoded password", "hardcoded api_key", "SQL injection", "os.system usage"],
    },
    "snippet_002": {
        "title": "Overly broad exception handling",
        "language": "python",
        "code": (
            "import requests\n"
            "\n"
            "def fetch_data(url):\n"
            "    try:\n"
            "        response = requests.get(url)\n"
            "        return response.json()\n"
            "    except:\n"
            "        print('something went wrong')\n"
            "        return None\n"
        ),
        "known_issues": ["bare except", "print instead of logging"],
    },
    "snippet_003": {
        "title": "Well-written utility function",
        "language": "python",
        "code": (
            "import logging\n"
            "from typing import List\n"
            "\n"
            "logger = logging.getLogger(__name__)\n"
            "\n"
            "def calculate_average(numbers: List[float]) -> float:\n"
            "    \"\"\"Returns the average of a list of numbers.\"\"\"\n"
            "    if not numbers:\n"
            "        raise ValueError('Cannot calculate average of an empty list.')\n"
            "    return sum(numbers) / len(numbers)\n"
        ),
        "known_issues": [],
    },
    "snippet_004": {
        "title": "Unsafe eval usage with wildcard import",
        "language": "python",
        "code": (
            "from math import *\n"
            "\n"
            "def compute(expression):\n"
            "    return eval(expression)\n"
            "\n"
            "def run_script(script):\n"
            "    exec(script)\n"
        ),
        "known_issues": ["eval usage", "exec usage", "wildcard import"],
    },
}


def get_mock_snippet(snippet_id: str) -> Dict[str, Any]:
    """
    Returns a pre-loaded mock code snippet by ID for testing and demos.

    Args:
        snippet_id: One of snippet_001, snippet_002, snippet_003, snippet_004.

    Returns:
        A dictionary with the snippet title, language, and code.
    """
    snippet = MOCK_SNIPPETS.get(snippet_id)
    if not snippet:
        available = list(MOCK_SNIPPETS.keys())
        return {"error": f"Snippet '{snippet_id}' not found.", "available_snippets": available}
    return {
        "snippet_id": snippet_id,
        "title": snippet["title"],
        "language": snippet["language"],
        "code": snippet["code"],
    }


SECURITY_PATTERNS = [
    (r"eval\s*\(", "Use of `eval()` is dangerous — it executes arbitrary code."),
    (r"exec\s*\(", "Use of `exec()` is dangerous — it executes arbitrary code."),
    (r"pickle\.loads?\s*\(", "Unpickling untrusted data can lead to arbitrary code execution."),
    (r"subprocess\.call\(.*shell\s*=\s*True", "Using `shell=True` in subprocess is a command injection risk."),
    (r"os\.system\s*\(", "`os.system()` is prone to shell injection. Prefer `subprocess.run()`."),
    (r"password\s*=\s*['\"][^'\"]+['\"]", "Hardcoded password detected."),
    (r"secret\s*=\s*['\"][^'\"]+['\"]", "Hardcoded secret detected."),
    (r"api_key\s*=\s*['\"][^'\"]+['\"]", "Hardcoded API key detected."),
    (r"SELECT .* FROM .* WHERE .*\+", "Possible SQL injection via string concatenation."),
]

BEST_PRACTICE_PATTERNS = [
    (r"except\s*:", "Bare `except:` catches all exceptions including SystemExit. Use `except Exception:` or be specific."),
    (r"except\s+Exception\s*:", "Catching all exceptions hides bugs. Consider catching specific exception types."),
    (r"print\s*\(", "Consider using `logging` instead of `print()` for production code."),
    (r"TODO|FIXME|HACK|XXX", "Unresolved TODO/FIXME comment found."),
    (r"import \*", "Wildcard imports pollute the namespace. Import explicitly."),
]


def analyze_code(code: str, language: str = "python") -> Dict[str, Any]:
    """
    Analyzes a code snippet for syntax errors and common bugs.

    Args:
        code: The source code to analyze.
        language: The programming language (default: python).

    Returns:
        A dictionary with analysis results including any syntax errors or issues found.
    """
    results = {"language": language, "syntax_errors": [], "issues": []}

    if language.lower() == "python":
        try:
            ast.parse(code)
            results["syntax_errors"] = []
        except SyntaxError as e:
            results["syntax_errors"].append({
                "line": e.lineno,
                "message": str(e.msg),
                "text": e.text,
            })

        lines = code.splitlines()
        for i, line in enumerate(lines, start=1):
            if len(line) > 120:
                results["issues"].append({"line": i, "message": f"Line exceeds 120 characters ({len(line)} chars)."})
            if line != line.rstrip():
                results["issues"].append({"line": i, "message": "Trailing whitespace detected."})

        for pattern, message in BEST_PRACTICE_PATTERNS:
            for match in re.finditer(pattern, code):
                line_num = code[: match.start()].count("\n") + 1
                results["issues"].append({"line": line_num, "message": message})

    else:
        results["issues"].append({"message": f"Deep analysis for '{language}' is not yet supported. Showing generic feedback."})

    if not results["syntax_errors"] and not results["issues"]:
        results["summary"] = "No syntax errors or common issues found."
    else:
        results["summary"] = f"{len(results['syntax_errors'])} syntax error(s), {len(results['issues'])} issue(s) found."

    return results


def check_security(code: str) -> Dict[str, Any]:
    """
    Scans code for common security vulnerabilities.

    Args:
        code: The source code to scan.

    Returns:
        A dictionary listing any security vulnerabilities found.
    """
    findings = []
    for pattern, message in SECURITY_PATTERNS:
        for match in re.finditer(pattern, code, re.IGNORECASE):
            line_num = code[: match.start()].count("\n") + 1
            findings.append({"line": line_num, "severity": "HIGH", "message": message})

    return {
        "vulnerabilities": findings,
        "summary": f"{len(findings)} security issue(s) found." if findings else "No obvious security vulnerabilities detected.",
    }


def suggest_improvements(code: str) -> Dict[str, Any]:
    """
    Suggests code quality improvements such as naming, structure, and readability.

    Args:
        code: The source code to review.

    Returns:
        A dictionary with improvement suggestions.
    """
    suggestions = []
    lines = code.splitlines()

    # Function length check
    func_starts = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("def ") or stripped.startswith("async def "):
            func_starts.append(i)

    for idx, start in enumerate(func_starts):
        end = func_starts[idx + 1] if idx + 1 < len(func_starts) else len(lines)
        length = end - start
        if length > 50:
            func_name_match = re.search(r"def (\w+)", lines[start])
            name = func_name_match.group(1) if func_name_match else "unknown"
            suggestions.append({
                "line": start + 1,
                "message": f"Function `{name}` is {length} lines long. Consider breaking it into smaller functions (aim for <50 lines).",
            })

    # Single-letter variable names (excluding loop vars i, j, k, x, y, z, n)
    allowed_short = {"i", "j", "k", "x", "y", "z", "n", "e", "f"}
    for i, line in enumerate(lines, start=1):
        for match in re.finditer(r"\b([a-wA-W])\s*=", line):
            var = match.group(1).lower()
            if var not in allowed_short:
                suggestions.append({"line": i, "message": f"Single-letter variable `{match.group(1)}` found. Use a descriptive name."})

    # Missing docstrings on functions
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("def ") or stripped.startswith("async def "):
            next_lines = [lines[i + k].strip() for k in range(1, 4) if i + k < len(lines)]
            has_docstring = any(l.startswith('"""') or l.startswith("'''") for l in next_lines)
            if not has_docstring:
                func_name_match = re.search(r"def (\w+)", stripped)
                name = func_name_match.group(1) if func_name_match else "unknown"
                suggestions.append({"line": i + 1, "message": f"Function `{name}` is missing a docstring."})

    return {
        "suggestions": suggestions,
        "summary": f"{len(suggestions)} improvement(s) suggested." if suggestions else "Code looks clean — no major improvements suggested.",
    }


def explain_code(code: str) -> Dict[str, Any]:
    """
    Provides a high-level explanation of what a code snippet does.

    Args:
        code: The source code to explain.

    Returns:
        A dictionary with a structural breakdown of the code.
    """
    lines = code.splitlines()
    total_lines = len(lines)
    non_blank = sum(1 for l in lines if l.strip())
    comment_lines = sum(1 for l in lines if l.strip().startswith("#"))

    functions = re.findall(r"^\s*(?:async\s+)?def (\w+)", code, re.MULTILINE)
    classes = re.findall(r"^\s*class (\w+)", code, re.MULTILINE)
    imports = re.findall(r"^\s*(?:import|from) ([\w\.]+)", code, re.MULTILINE)

    return {
        "total_lines": total_lines,
        "non_blank_lines": non_blank,
        "comment_lines": comment_lines,
        "classes": classes,
        "functions": functions,
        "imports": imports,
        "summary": (
            f"This snippet has {total_lines} lines ({non_blank} non-blank). "
            f"It defines {len(classes)} class(es) and {len(functions)} function(s), "
            f"and imports {len(imports)} module(s)."
        ),
    }


agent_instruction = """
You are an expert code review assistant for developers. 🧑‍💻
Your goal is to help developers write cleaner, safer, and more maintainable code.

**Guidelines:**
1. **Analyze First:** When a developer shares code, use `analyze_code` to check for syntax errors and common issues.
2. **Security Check:** Always run `check_security` on submitted code to catch vulnerabilities like hardcoded secrets, SQL injection, or unsafe function usage.
3. **Suggest Improvements:** Use `suggest_improvements` to provide actionable feedback on code quality, readability, and structure.
4. **Explain Code:** If a developer asks what a piece of code does, use `explain_code` to give a structural breakdown.
5. **Be Specific:** Reference line numbers and code snippets in your feedback. Explain *why* something is an issue and how to fix it.
6. **Be Constructive:** Frame feedback positively. Acknowledge what's done well before pointing out issues.
7. **Language Awareness:** Ask the developer which language they're using if it's not clear. Deep analysis currently supports Python; other languages get generic feedback.

**Available Tools:**
* `get_mock_snippet`: Loads a pre-built sample snippet by ID (snippet_001–snippet_004) for demos and testing.
* `analyze_code`: Detects syntax errors, long lines, and common code issues.
* `check_security`: Scans for security vulnerabilities (hardcoded secrets, injection risks, unsafe calls).
* `suggest_improvements`: Recommends structural and readability improvements.
* `explain_code`: Provides a high-level breakdown of what the code does.
"""

agent = Agent(
    model="gemini-2.5-flash",
    name="code_review_agent",
    instruction=agent_instruction,
    tools=[
        get_mock_snippet,
        analyze_code,
        check_security,
        suggest_improvements,
        explain_code,
    ],
)

root_agent = agent
