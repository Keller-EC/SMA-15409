#!/usr/bin/env python3
"""End-to-end tests for CVE-2026-15409 on the vulnerable and patched lab.

Starts both containers with ``docker compose up -d``, builds the Go PoC, then
asserts:

  vuln    (mock wsproxy + real Erlang/OTP 25 node) -> check VULNERABLE,
          exploit EXPLOITED, -cmd returns command output
  patched (wsproxy rejects the internal target)   -> NOT_VULNERABLE

Run:
  python -m unittest tests.test_versions -v
"""
from __future__ import annotations

import http.client
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
VULN_URL = os.environ.get("VULN_URL", "http://127.0.0.1:18080")
PATCHED_URL = os.environ.get("PATCHED_URL", "http://127.0.0.1:18081")
VULN_ADDR = VULN_URL.split("://", 1)[1]
PATCHED_ADDR = PATCHED_URL.split("://", 1)[1]


def run(cmd: list[str], *, cwd: Path = ROOT, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def wait_http(url: str, timeout: float = 180.0) -> None:
    parsed = urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port
    if port is None:
        raise RuntimeError(f"URL must include an explicit port: {url}")
    deadline = time.time() + timeout
    last_error: Exception | None = None
    while time.time() < deadline:
        conn = http.client.HTTPConnection(host, port, timeout=3)
        try:
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            response.read()
            if response.status == 200:
                return
            last_error = RuntimeError(f"/healthz returned HTTP {response.status}")
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            conn.close()
        time.sleep(1)
    raise RuntimeError(f"{url} did not become ready within {timeout}s: {last_error}")


def parse_report(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line or line.startswith(" "):
            continue
        k, v = line.split(":", 1)
        out[k.strip()] = v.strip()
    return out


class TestCVE202615409Versions(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("docker") is None:
            raise unittest.SkipTest("docker is not installed")
        if shutil.which("go") is None:
            raise unittest.SkipTest("go toolchain is not installed")

        started = run(["docker", "compose", "up", "-d", "--build"], timeout=600)
        if started.returncode != 0:
            raise RuntimeError(f"docker compose up failed:\n{started.stdout}\n{started.stderr}")

        wait_http(VULN_URL)
        wait_http(PATCHED_URL)

        cls.tmp = Path(tempfile.mkdtemp(prefix="sma15409-test-"))
        cls.bin = cls.tmp / ("sma15409.exe" if os.name == "nt" else "sma15409")
        built = run(["go", "build", "-o", str(cls.bin), "."], timeout=300)
        if built.returncode != 0:
            raise RuntimeError(f"go build failed:\n{built.stdout}\n{built.stderr}")

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(getattr(cls, "tmp", ""), ignore_errors=True)
        # containers stay running for manual inspection, as in the other labs

    def poc(self, *args: str) -> tuple[str, dict[str, str], str]:
        report = self.tmp / "result.txt"
        report.unlink(missing_ok=True)
        result = run([str(self.bin), *args, "-no-color", "-o", str(report)], timeout=90)
        text = report.read_text(encoding="utf-8", errors="replace") if report.exists() else result.stdout
        return text, parse_report(text), result.stdout + result.stderr

    # --- vulnerable lab ------------------------------------------------

    def test_01_vuln_check(self) -> None:
        _, rep, raw = self.poc("check", "-t", VULN_ADDR, "-s", "http", "-no-alt-ports")
        self.assertEqual(rep.get("status"), "VULNERABLE", raw)
        self.assertIn("wsproxy", rep.get("surface", ""))
        self.assertEqual(rep.get("node"), "lab@127.0.0.1")

    def test_02_vuln_exploit(self) -> None:
        _, rep, raw = self.poc("exploit", "-t", VULN_ADDR, "-s", "http", "-no-alt-ports")
        self.assertEqual(rep.get("status"), "EXPLOITED", raw)
        self.assertEqual(rep.get("node"), "lab@127.0.0.1")

    def test_03_vuln_exploit_cmd(self) -> None:
        text, rep, raw = self.poc(
            "exploit", "-t", VULN_ADDR, "-s", "http", "-no-alt-ports", "-cmd", "id; hostname"
        )
        self.assertEqual(rep.get("status"), "EXPLOITED", raw)
        self.assertEqual(rep.get("command"), "id; hostname")
        self.assertIn("uid=0(root)", text, raw)

    # --- patched lab ---------------------------------------------------

    def test_04_patched_check(self) -> None:
        _, rep, raw = self.poc("check", "-t", PATCHED_ADDR, "-s", "http", "-no-alt-ports")
        self.assertEqual(rep.get("status"), "NOT_VULNERABLE", raw)

    def test_05_patched_exploit(self) -> None:
        _, rep, raw = self.poc(
            "exploit", "-t", PATCHED_ADDR, "-s", "http", "-no-alt-ports", "-cmd", "id"
        )
        self.assertEqual(rep.get("status"), "NOT_VULNERABLE", raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
