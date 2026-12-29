"""Check pinned requirements for known vulnerabilities with pip-audit.

Only exact "name==version" lines are sent to pip-audit, with --disable-pip,
so nothing from the scanned repository is installed or executed.
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from ..core import Finding, iter_files, read_text

PIN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)$"
)


class AuditError(Exception):
    """pip-audit could not run, so the result is unknown."""


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def pinned(path):
    """Yield (line number, name, version) for every exact pin in the file."""
    for number, line in enumerate(read_text(path).splitlines(), 1):
        spec = line.split("#")[0].split(" --")[0].split(";")[0]
        match = PIN.match(spec.strip().rstrip("\\").strip())
        if match:
            yield number, normalize(match[1]), match[2]


def audit(pins):
    """Run pip-audit on unique package names and return its dependency list."""
    with tempfile.TemporaryDirectory() as folder:
        requirements = Path(folder) / "pins.txt"
        requirements.write_text(
            "".join(f"{name}=={version}\n" for name, version in pins.items()),
            encoding="utf-8",
        )
        command = [
            sys.executable, "-m", "pip_audit", "-r", str(requirements),
            "--no-deps", "--disable-pip", "-f", "json", "--progress-spinner", "off",
        ]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            raise AuditError("pip-audit timed out.") from None
    try:
        return json.loads(result.stdout)["dependencies"]
    except (ValueError, KeyError, TypeError):
        lines = result.stderr.strip().splitlines()
        raise AuditError(lines[-1] if lines else "pip-audit gave no result.") from None


def analyze(root, exclude=()):
    places = {}  # (name, version) -> [(file, line)]
    for path in iter_files(root, "requirements*.txt", exclude):
        for number, name, version in pinned(path):
            file = path.relative_to(root).as_posix()
            places.setdefault((name, version), []).append((file, number))

    # pip-audit rejects two versions of one package in the same file.
    batches = []
    for name, version in places:
        batch = next((b for b in batches if name not in b), None)
        if batch is None:
            batches.append(batch := {})
        batch[name] = version

    findings = []
    for batch in batches:
        for dependency in audit(batch):
            name = normalize(dependency["name"])
            version = batch[name]
            if "skip_reason" in dependency:
                severity = "low"
                messages = [f"{name}=={version} was not checked: {dependency['skip_reason']}"]
            else:
                severity = "high"
                messages = []
                for vuln in dependency["vulns"]:
                    fix = ", ".join(vuln.get("fix_versions") or [])
                    advice = f"Fixed in {fix}." if fix else "No fixed version listed."
                    messages.append(f"{name}=={version} has {vuln['id']}. {advice}")
            for file, line in places[(name, version)]:
                findings.extend(
                    Finding("vulnerabilities", severity, file, line, message)
                    for message in messages
                )
    return findings
