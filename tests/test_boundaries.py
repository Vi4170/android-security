"""Source-level guards: only sanctioned code may start processes or run adb."""

import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "android_security_lab"


def sources():
    return {p.relative_to(SRC).as_posix(): p.read_text(encoding="utf-8")
            for p in SRC.rglob("*.py")}


def test_only_adb_module_uses_subprocess():
    users = {f for f, text in sources().items() if re.search(r"\bsubprocess\b|\bos\.system\b"
                                                              r"|\bos\.popen\b", text)}
    assert users == {"device/adb.py"}


def test_run_adb_only_called_by_discovery_and_session():
    users = {f for f, text in sources().items() if "run_adb(" in text or "import run_adb" in text
             or "run_adb," in text}
    assert users == {"device/adb.py", "authorization/session.py"}


def test_no_shell_execution_or_network_or_cloud():
    for f, text in sources().items():
        assert "shell=True" not in text, f
        assert not re.search(r"^\s*(import|from)\s+(socket|urllib|http|requests|boto3?|botocore)\b",
                             text, re.M), f


def test_apk_contents_are_never_executed_loaded_or_extracted():
    for f, text in sources().items():
        assert not re.search(r"(?<![.\w])(exec|eval|compile|__import__)\(", text), f
        assert not re.search(r"^\s*(import|from)\s+(importlib|ctypes|pickle|marshal|runpy)\b",
                             text, re.M), f
        assert not re.search(r"\.(extract|extractall)\(", text), f


def test_reporting_and_integrity_read_saved_evidence_only():
    """Reports and integrity checks never reach a device: no adb, session, acquisition,
    device, process or network module."""
    forbidden = ("..device", "..acquisition", "..authorization.session",
                 "..authorization.gate", "subprocess", "socket")
    for f, text in sources().items():
        if f.startswith(("reporting/", "integrity/")):
            modules = [a or b for a, b in re.findall(
                r"^\s*(?:from\s+(\S+)\s+import|import\s+(\S+))", text, re.M)]
            assert not [m for m in modules if m.startswith(forbidden)], f
            assert "run_adb" not in text and "DeviceSession" not in text, f


def test_adb_pull_only_in_the_session():
    users = {f for f, text in sources().items() if re.search(r'"pull"', text)}
    assert users == {"authorization/session.py"}
