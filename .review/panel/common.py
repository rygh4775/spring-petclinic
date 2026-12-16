"""Shared pieces of the AI review panel: configuration, model choice, read-only repository tools and SARIF helpers."""

import json
import os
import re
import subprocess
from pathlib import Path

PANEL_DIR = Path(__file__).resolve().parent
SKIP_DIRS = {".git", "target", "build", "node_modules", ".gradle"}


def load_config():
    with open(PANEL_DIR / "panel.json", encoding="utf-8") as f:
        return json.load(f)


def load_standards():
    """Return (version, text) of the review standards that ship with the pipeline."""
    directory = PANEL_DIR.parent / "standards"
    version_file = directory / "VERSION"
    if not version_file.is_file():
        return "", ""
    documents = [p for p in sorted(directory.glob("*.md")) if p.name != "README.md"]
    text = "\n\n".join(p.read_text(encoding="utf-8").strip() for p in documents)
    return version_file.read_text(encoding="utf-8").strip(), text


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


def model_family(model_id):
    """'us.anthropic.claude-sonnet-5-5' -> 'anthropic'."""
    parts = model_id.split(".")
    return parts[1] if len(parts) > 2 else parts[0]


def author_family(repo, base, head):
    """Model family that wrote the change, read from commit trailers; None when no agent is recorded."""
    log = git(repo, "log", "--format=%B", f"{base}..{head}")
    match = re.search(r"^Agent-Model:\s*(\S+)", log, re.MULTILINE | re.IGNORECASE)
    if match:
        return model_family(match.group(1)) if "." in match.group(1) else match.group(1).lower()
    known = {"claude": "anthropic", "gpt": "openai", "codex": "openai", "nova": "amazon", "kiro": "anthropic"}
    for line in re.findall(r"^Co-Authored-By:\s*(.+)$", log, re.MULTILINE | re.IGNORECASE):
        for name, family in known.items():
            if name in line.lower():
                return family
    return None


def candidate_models(models, avoid_family):
    """Models in order of preference: those outside avoid_family first, then the rest as fallbacks."""
    return [m for m in models if model_family(m) != avoid_family] + [m for m in models if model_family(m) == avoid_family]


def run_with_fallback(models, avoid_family, call):
    """Run call(model_id) with each candidate until one succeeds; return (model_id, result)."""
    last_error = None
    for model_id in candidate_models(models, avoid_family):
        try:
            return model_id, call(model_id)
        except Exception as e:  # model unavailable, throttled or failed mid-run
            print(f"model {model_id} failed: {type(e).__name__}: {str(e)[:300]}", flush=True)
            last_error = e
    raise last_error


def bedrock_model(model_id, region, max_tokens=8000):
    from strands.models import BedrockModel

    return BedrockModel(model_id=model_id, region_name=region, max_tokens=max_tokens)


class RepoReader:
    """Read-only, path-confined access to a checked-out repository."""

    def __init__(self, root):
        self.root = Path(root).resolve()

    def resolve(self, path):
        candidate = (self.root / path).resolve()
        if candidate != self.root and self.root not in candidate.parents:
            raise ValueError(f"path is outside the repository: {path}")
        if ".git" in candidate.relative_to(self.root).parts:
            raise ValueError("the .git directory is not readable")
        return candidate

    def lines(self, path):
        return self.resolve(path).read_text(encoding="utf-8", errors="replace").splitlines()

    def read_file(self, path, start_line=1, end_line=400):
        try:
            lines = self.lines(path)
        except (OSError, ValueError) as e:
            return f"error: {e}"
        start = max(1, start_line)
        end = min(len(lines), max(start, end_line), start + 799)
        body = "\n".join(f"{n:5d}  {lines[n - 1]}" for n in range(start, end + 1))
        return f"{path} (lines {start}-{end} of {len(lines)})\n{body}"

    def list_dir(self, path="."):
        try:
            directory = self.resolve(path)
            entries = sorted(directory.iterdir(), key=lambda p: (p.is_file(), p.name))
        except (OSError, ValueError) as e:
            return f"error: {e}"
        names = [p.name + ("/" if p.is_dir() else "") for p in entries if p.name != ".git"]
        return "\n".join(names) or "(empty)"

    def search(self, pattern, path=".", max_results=60):
        try:
            regex = re.compile(pattern)
            start = self.resolve(path)
        except (re.error, ValueError) as e:
            return f"error: {e}"
        hits = []
        files = [start] if start.is_file() else self._walk(start)
        for file in files:
            try:
                text = file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for number, line in enumerate(text.splitlines(), 1):
                if regex.search(line):
                    hits.append(f"{file.relative_to(self.root)}:{number}: {line.strip()[:200]}")
                    if len(hits) >= max_results:
                        return "\n".join(hits) + "\n(more matches not shown)"
        return "\n".join(hits) or "(no matches)"

    def _walk(self, start):
        for current, dirs, names in os.walk(start):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                file = Path(current) / name
                if not file.is_symlink() and file.stat().st_size < 1_000_000:
                    yield file


def make_tools(reader):
    """Wrap a RepoReader as Strands tools."""
    from strands import tool

    @tool
    def read_file(path: str, start_line: int = 1, end_line: int = 400) -> str:
        """Read a file from the repository with line numbers. Path is relative to the repository root. At most 800 lines are returned per call."""
        return reader.read_file(path, start_line, end_line)

    @tool
    def list_dir(path: str = ".") -> str:
        """List the entries of a directory in the repository. Path is relative to the repository root."""
        return reader.list_dir(path)

    @tool
    def search(pattern: str, path: str = ".") -> str:
        """Search repository text files for a Python regular expression. Path (a file or directory, relative to the repository root) limits the search. Returns file:line: text."""
        return reader.search(pattern, path)

    return [read_file, list_dir, search]


def sarif_result(finding, seat, model_id):
    """Convert one finding dict into a SARIF result."""
    return {
        "ruleId": f"panel/{seat}",
        "level": "error" if finding["severity"] == "important" else "note",
        "message": {"text": finding["title"]},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding["file"]},
                    "region": {"startLine": finding["start_line"], "endLine": finding["end_line"]},
                }
            }
        ],
        "properties": {
            "seat": seat,
            "model": model_id,
            "severity": finding["severity"],
            "origin": finding["origin"],
            "quoted_code": finding["quoted_code"],
            "explanation": finding["explanation"],
            "suggestion": finding.get("suggestion", ""),
        },
    }


def sarif_document(tool_name, results, properties=None):
    run = {"tool": {"driver": {"name": tool_name, "informationUri": "https://github.com/spring-projects/spring-petclinic"}}, "results": results}
    if properties:
        run["properties"] = properties
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
