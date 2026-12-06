"""Bounded WSL execution for explicitly authorized Active Mode engagements.

No shell command strings are accepted from the browser. Tool names and arguments are
built from fixed templates, every target passes ScopeGuard immediately before execution,
and every attempted command is persisted to the engagement audit trail.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from typing import Any, Callable, Iterator
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import xml.etree.ElementTree as ET

from app import db as store
from app.scope_guard import ScopeGuard, ScopeViolation, normalize_hostname


ACTIVE_ROOT = Path(__file__).resolve().parents[1] / "evidence" / "active"
WEB_TOOLS = ("whatweb", "wafw00f", "katana", "gospider", "ffuf", "arjun", "dalfox", "sqlmap", "nikto", "nuclei")
AD_TOOLS = ("enum4linux", "enum4linux-ng", "smbmap", "ldapdomaindump", "bloodhound", "certipy", "dnsrecon")
TOOL_ORDER = ("subfinder", "httpx", "nmap", *WEB_TOOLS, *AD_TOOLS)
TOOL_TIMEOUTS = {
    "subfinder": 180, "httpx": 180, "nmap": 600,
    "whatweb": 180, "wafw00f": 180, "katana": 420, "gospider": 420, "ffuf": 300,
    "arjun": 420, "dalfox": 900, "sqlmap": 900, "nikto": 420, "nuclei": 600,
    "enum4linux": 300, "enum4linux-ng": 300, "smbmap": 240, "ldapdomaindump": 420,
    "bloodhound": 900, "certipy": 420, "dnsrecon": 240,
}
CONSOLE_ARTIFACT_TOOLS = {"sqlmap", "enum4linux", "smbmap", "gospider"}
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
MAX_OUTPUT_EVENTS = 500
WORDLISTS = (
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
)
ARJUN_WORDLISTS = (
    "/usr/lib/python3/dist-packages/arjun/db/small.txt",
    "/usr/share/arjun/db/small.txt",
)


@dataclass(frozen=True)
class CommandSpec:
    tool: str
    args: tuple[str, ...]
    target: str
    timeout: int
    secrets: tuple[str, ...] = ()


@dataclass(frozen=True)
class CommandResult:
    status: str
    exit_code: int | None
    error: str | None = None


def windows_to_wsl(path: Path) -> str:
    resolved = path.resolve()
    if not resolved.drive:
        raise ValueError("Active output paths must be on a Windows drive")
    posix = str(resolved).replace("\\", "/")
    return f"/mnt/{resolved.drive[0].lower()}/{posix[3:]}"


def _executable(tool: str) -> str:
    # Kali ships the Python httpx CLI as `httpx` and ProjectDiscovery as `httpx-toolkit`.
    return {"httpx": "httpx-toolkit", "certipy": "certipy-ad", "bloodhound": "bloodhound-python"}.get(tool, tool)


def _redact(text: str, secrets: tuple[str, ...]) -> str:
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        text = text.replace(secret, "[REDACTED]")
    return text


def tool_display(tool: str, args: tuple[str, ...] | list[str]) -> str:
    return shlex.join(["wsl.exe", "--exec", "timeout", "-k", "5", str(TOOL_TIMEOUTS[tool]), _executable(tool), *args])


class WSLRunner:
    """Argument-vector WSL runner; GNU timeout bounds the Linux child itself."""

    def __init__(self):
        self._available: dict[str, tuple[bool, float]] = {}

    def argv(self, spec: CommandSpec) -> list[str]:
        if sys.platform != "win32":
            raise RuntimeError("Direct Active Mode execution currently requires WSL on Windows")
        return ["wsl.exe", "--exec", "timeout", "-k", "5", str(spec.timeout), _executable(spec.tool), *spec.args]

    def available(self, tool: str) -> bool:
        if tool not in TOOL_ORDER:
            return False
        executable = _executable(tool)
        cached = self._available.get(executable)
        if cached and time.monotonic() - cached[1] < 60:
            return cached[0]
        if sys.platform != "win32":
            return False
        try:
            result = subprocess.run(["wsl.exe", "--exec", "which", executable], capture_output=True,
                                    timeout=12, check=False)
            available = result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            available = False
        self._available[executable] = (available, time.monotonic())
        return available

    def first_existing(self, paths: tuple[str, ...]) -> str | None:
        if sys.platform != "win32":
            return None
        for path in paths:
            try:
                result = subprocess.run(["wsl.exe", "--exec", "test", "-f", path], capture_output=True,
                                        timeout=8, check=False)
                if result.returncode == 0:
                    return path
            except (OSError, subprocess.TimeoutExpired):
                return None
        return None

    def execute(self, spec: CommandSpec, log_path: Path) -> Iterator[dict[str, Any]]:
        """Yield live output lines and one terminal ``result`` event."""
        try:
            argv = self.argv(spec)
            process = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                shell=False,
            )
        except (OSError, RuntimeError) as exc:
            yield {"event": "result", "result": CommandResult("Unavailable", None, _redact(str(exc)[:500], spec.secrets))}
            return

        written = 0
        truncated = False
        emitted = 0
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with log_path.open("w", encoding="utf-8", errors="replace", newline="") as log:
                assert process.stdout is not None
                for raw_line in process.stdout:
                    raw_line = _redact(raw_line, spec.secrets)
                    line = raw_line.rstrip("\r\n")
                    encoded = (raw_line if not truncated else "").encode("utf-8", errors="replace")
                    if not truncated and written + len(encoded) <= MAX_LOG_BYTES:
                        log.write(raw_line)
                        written += len(encoded)
                    elif not truncated:
                        log.write("\n[AegisVAPT: output log reached the 2 MiB safety limit; remaining output suppressed]\n")
                        truncated = True
                    if emitted < MAX_OUTPUT_EVENTS:
                        emitted += 1
                        yield {"event": "output", "tool": spec.tool, "line": line[:4000]}
                    elif emitted == MAX_OUTPUT_EVENTS:
                        emitted += 1
                        yield {"event": "output", "tool": spec.tool,
                               "line": "[AegisVAPT: live display capped at 500 lines per tool; audit log retained]"}
                return_code = process.wait()
        except BaseException as exc:
            if process.poll() is None:
                process.kill()
                process.wait()
            if not isinstance(exc, Exception):
                raise
            yield {"event": "result", "result": CommandResult("Failed", None, type(exc).__name__)}
            return
        if return_code in (124, 137):
            result = CommandResult("Timeout", return_code, f"{spec.tool} exceeded its {spec.timeout}s budget")
        elif return_code == 0:
            result = CommandResult("Completed", return_code)
        else:
            result = CommandResult("Failed", return_code, f"{spec.tool} exited with status {return_code}")
        yield {"event": "result", "result": result}


class ActiveScanner:
    """Run selected tools in a fixed order and feed their files to the normal Stage 1 path."""

    def __init__(
        self,
        engagement_id: int,
        run_id: str,
        guard: ScopeGuard,
        target: str,
        web_url: str,
        tools: list[str] | tuple[str, ...],
        runner: WSLRunner,
        persist: Callable[..., dict[str, Any]],
        ad_auth: dict[str, str] | None = None,
    ):
        self.engagement_id = engagement_id
        self.run_id = run_id
        self.guard = guard
        self.target = guard.require(target)
        self.web_url = guard.require_url(web_url)
        self.tools = [tool for tool in TOOL_ORDER if tool in set(tools)]
        if not self.tools:
            raise ValueError("Select at least one active tool")
        self.runner = runner
        self.persist = persist
        auth = ad_auth or {}
        self.ad_domain = normalize_hostname(auth.get("domain", "")) if auth.get("domain") else ""
        self.ad_username = (auth.get("username") or "")[:256]
        self.ad_password = auth.get("password") or ""
        if any(ord(c) < 32 or ord(c) == 127 for c in self.ad_username):
            raise ValueError("AD username contains unsafe characters")
        if any(c in self.ad_password for c in ("\x00", "\r", "\n")):
            raise ValueError("AD password contains unsupported control characters")
        if len(self.ad_password) > 512:
            raise ValueError("AD password exceeds the 512-character limit")
        if bool(self.ad_username) != bool(self.ad_password):
            raise ValueError("AD username and password must be supplied together, or both left empty")
        self.injection_url = self.web_url
        self.run_dir = ACTIVE_ROOT / str(engagement_id) / run_id
        self.run_dir.mkdir(parents=True, exist_ok=False)
        self.outputs: dict[str, str] = {}
        self.web_targets = [self.web_url]
        self.counts = {"completed": 0, "failed": 0, "skipped": 0, "artifacts": 0, "findings": 0}

    def run(self) -> Iterator[dict[str, Any]]:
        yield {"event": "scan_start", "run_id": self.run_id, "target": self.target,
               "web_url": self.web_url, "tools": self.tools, "scope": self.guard.scope_text}
        try:
            for tool in self.tools:
                if tool == "subfinder":
                    yield from self._subfinder()
                elif tool == "httpx":
                    yield from self._httpx()
                elif tool == "nmap":
                    xml_path = self.run_dir / "nmap.xml"
                    yield from self._execute("nmap", ("-sV", "-sC", "-oX", windows_to_wsl(xml_path), self.target),
                                             self.target, xml_path, "nmap")
                elif tool == "enum4linux":
                    yield from self._enum4linux()
                elif tool == "whatweb":
                    output = self.run_dir / "whatweb.json"
                    yield from self._execute("whatweb", ("--no-errors", "--follow-redirect=never", "--max-threads=5",
                                                         f"--log-json={windows_to_wsl(output)}", self.web_url),
                                             self.web_url, output, "whatweb")
                elif tool == "wafw00f":
                    output = self.run_dir / "wafw00f.json"
                    yield from self._execute("wafw00f", (self.web_url, "-r", "-T", "15", "-f", "json",
                                                         "-o", windows_to_wsl(output), "--no-colors"),
                                             self.web_url, output, "wafw00f")
                elif tool == "katana":
                    yield from self._katana()
                elif tool == "gospider":
                    yield from self._gospider()
                elif tool == "ffuf":
                    yield from self._ffuf()
                elif tool == "arjun":
                    yield from self._arjun()
                elif tool == "dalfox":
                    yield from self._dalfox()
                elif tool == "sqlmap":
                    yield from self._sqlmap()
                elif tool == "nikto":
                    output = self.run_dir / "nikto.json"
                    yield from self._execute("nikto", ("-host", self.injection_url, "-Format", "json",
                                                       "-output", windows_to_wsl(output), "-maxtime", "300",
                                                       "-timeout", "15", "-nointeractive"),
                                             self.injection_url, output, "nikto")
                elif tool == "nuclei":
                    output = self.run_dir / "nuclei.jsonl"
                    yield from self._execute(
                        "nuclei", ("-u", self.injection_url, "-jsonl", "-o", windows_to_wsl(output), "-silent",
                                   "-duc", "-no-interactsh", "-timeout", "15", "-retries", "1", "-rl", "25"),
                        self.injection_url, output, "nuclei")
                elif tool == "enum4linux-ng":
                    yield from self._enum4linux_ng()
                elif tool == "smbmap":
                    yield from self._smbmap()
                elif tool == "ldapdomaindump":
                    yield from self._ldapdomaindump()
                elif tool == "bloodhound":
                    yield from self._bloodhound()
                elif tool == "certipy":
                    yield from self._certipy()
                elif tool == "dnsrecon":
                    yield from self._dnsrecon()
        except ScopeViolation as exc:
            self.counts["failed"] += 1
            yield {"event": "scan_error", "reason": str(exc), "guard": "Scope Guard"}
        except Exception as exc:
            self.counts["failed"] += 1
            yield {"event": "scan_error", "reason": str(exc)[:500]}
        yield {"event": "done", "run_id": self.run_id, **self.counts}

    def _execute(self, tool: str, args: tuple[str, ...], target: str, artifact_path: Path,
                 artifact_type: str, audit_target: str | None = None,
                 secrets: tuple[str, ...] = ()) -> Iterator[dict[str, Any]]:
        # Fail closed before both availability checks and process creation.
        display_target = audit_target or target
        if target.startswith(("http://", "https://")):
            self.guard.require_url(target)
        else:
            self.guard.require(target)
        spec = CommandSpec(tool, args, target, TOOL_TIMEOUTS[tool], secrets)
        public_args = tuple("[REDACTED]" if value and value in secrets else value for value in args)
        command_text = tool_display(tool, public_args)
        if not self.runner.available(tool):
            command_id = store.start_active_command(self.engagement_id, self.run_id, tool, display_target, command_text,
                                                    status="Unavailable", error=f"{tool} is not installed in WSL")
            store.finish_active_command(command_id, "Unavailable", error=f"{tool} is not installed in WSL")
            self.counts["skipped"] += 1
            yield {"event": "tool_error", "tool": tool, "command_id": command_id,
                   "reason": f"{tool} is not installed in WSL", "command": command_text}
            return

        command_id = store.start_active_command(self.engagement_id, self.run_id, tool, display_target, command_text)
        audit_finished = False
        log_path = self.run_dir / f"{tool}.log"
        result = CommandResult("Failed", None, "runner returned no result")
        try:
            yield {"event": "command", "tool": tool, "command_id": command_id, "command": command_text,
                   "target": display_target, "timeout": spec.timeout}
            execution = self.runner.execute(spec, log_path)
            try:
                for item in execution:
                    if item["event"] == "result":
                        result = item["result"]
                    else:
                        yield item
            finally:
                close = getattr(execution, "close", None)
                if close:
                    close()
            if tool == "dalfox" and result.exit_code == 1 and artifact_path.is_file() and artifact_path.stat().st_size > 0:
                # Dalfox v3 uses status 1 when a scan completes with findings.
                result = CommandResult("Completed", 1)
            store.finish_active_command(command_id, result.status, result.exit_code,
                                        self._relative(log_path), result.error)
            audit_finished = True
        finally:
            if not audit_finished:
                store.finish_active_command(command_id, "Cancelled", output_file=self._relative(log_path),
                                            error="Live stream closed before command completion; WSL timeout remained active")
        if result.status == "Completed":
            self.counts["completed"] += 1
        else:
            self.counts["failed"] += 1
        yield {"event": "command_done", "tool": tool, "command_id": command_id, "status": result.status,
               "exit_code": result.exit_code, "reason": result.error, "log": self._relative(log_path)}

        if artifact_path.is_dir():
            yield from self._persist_directory(tool, artifact_path, artifact_type)
            return
        # Console-oriented tools use their redacted captured output as evidence.
        source_path = log_path if tool in CONSOLE_ARTIFACT_TOOLS else artifact_path
        if not source_path.is_file() or source_path.stat().st_size == 0:
            self.counts["skipped"] += 1
            yield {"event": "artifact_skipped", "tool": tool, "reason": "No tool output was produced"}
            return
        if source_path.stat().st_size > MAX_ARTIFACT_BYTES:
            self.counts["skipped"] += 1
            yield {"event": "artifact_skipped", "tool": tool,
                   "reason": "Output exceeds the 2 MiB artifact limit; rerun with a narrower lab target"}
            return
        raw = source_path.read_text(encoding="utf-8", errors="replace")
        self.outputs[tool] = raw
        try:
            body = self.persist(source_path.name, raw, artifact_type)
        except Exception as exc:
            self.counts["failed"] += 1
            yield {"event": "artifact_error", "tool": tool, "reason": str(exc)[:500]}
            return
        self.counts["artifacts"] += 1
        self.counts["findings"] += len(body.get("findings", []))
        yield {"event": "stage1", "tool": tool, **body}

    def _persist_directory(self, tool: str, directory: Path, artifact_type: str) -> Iterator[dict[str, Any]]:
        files: dict[str, str] = {}
        total = 0
        for path in sorted(directory.glob("*.json"))[:50]:
            if not path.is_file() or path.stat().st_size == 0:
                continue
            size = path.stat().st_size
            if size > MAX_ARTIFACT_BYTES or total + size > MAX_ARTIFACT_BYTES * 4:
                yield {"event": "artifact_warning", "tool": tool,
                       "reason": f"Skipped {path.name}: bundle file/size limit exceeded"}
                continue
            files[path.name] = path.read_text(encoding="utf-8", errors="replace")
            total += size
        if not files:
            self.counts["skipped"] += 1
            yield {"event": "artifact_skipped", "tool": tool, "reason": "No JSON artifacts were produced"}
            return
        raw = json.dumps({"artifact_bundle": sorted(files)}, ensure_ascii=False)
        self.outputs[tool] = raw
        try:
            body = self.persist(f"{tool}-bundle.json", raw, artifact_type, files=files)
        except Exception as exc:
            self.counts["failed"] += 1
            yield {"event": "artifact_error", "tool": tool, "reason": str(exc)[:500]}
            return
        self.counts["artifacts"] += 1
        self.counts["findings"] += len(body.get("findings", []))
        yield {"event": "stage1", "tool": tool, **body}

    def _subfinder(self) -> Iterator[dict[str, Any]]:
        try:
            ipaddress.ip_address(self.target)
            is_ip = True
        except ValueError:
            try:
                ipaddress.ip_network(self.target, strict=False)
                is_ip = True
            except ValueError:
                is_ip = False
        if is_ip:
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "subfinder", "reason": "Subfinder requires a hostname, not an IP/CIDR"}
            return
        output = self.run_dir / "subfinder.jsonl"
        yield from self._execute("subfinder", ("-d", self.target, "-json", "-o", windows_to_wsl(output), "-silent"),
                                 self.target, output, "subfinder")
        discovered = _subfinder_hosts(self.outputs.get("subfinder", ""))
        # Discovery never expands authorization. Exact scope stays exact; an explicit
        # *.example.org scope entry is required before scanning discovered subdomains.
        allowed = self.guard.filter_hosts(discovered)
        blocked = len(set(discovered) - set(allowed))
        if blocked:
            yield {"event": "scope_filter", "tool": "subfinder", "blocked": blocked,
                   "reason": "Discovered hosts outside the explicit scope were not passed to httpx"}
        parsed = urlsplit(self.web_url)
        candidates = [self.web_url]
        for host in allowed:
            if host == self.target:
                continue
            authority = f"[{host}]" if ":" in host else host
            if parsed.port:
                authority += f":{parsed.port}"
            candidates.append(urlunsplit((parsed.scheme, authority, "/", "", "")))
        self.web_targets = list(dict.fromkeys(candidates))[:101]
        target_file = self.run_dir / "httpx-targets.txt"
        target_file.write_text("\n".join(self.web_targets) + "\n", encoding="utf-8")

    def _httpx(self) -> Iterator[dict[str, Any]]:
        target_file = self.run_dir / "httpx-targets.txt"
        if not target_file.exists():
            target_file.write_text("\n".join(self.web_targets) + "\n", encoding="utf-8")
        # Revalidate every list entry immediately before the command, including after subfinder.
        candidates = [line.strip() for line in target_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not candidates:
            raise ScopeViolation("httpx target list is empty")
        self.web_targets = [self.guard.require_url(url) for url in candidates]
        target_file.write_text("\n".join(self.web_targets) + "\n", encoding="utf-8")
        output = self.run_dir / "httpx.jsonl"
        yield from self._execute(
            "httpx", ("-l", windows_to_wsl(target_file), "-json", "-o", windows_to_wsl(output), "-silent",
                      "-no-color", "-status-code", "-title", "-timeout", "15", "-retries", "1", "-threads", "10"),
            self.web_url, output, "httpx", audit_target=", ".join(self.web_targets))

    def _enum4linux(self) -> Iterator[dict[str, Any]]:
        if "nmap" not in self.outputs:
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "enum4linux",
                   "reason": "Requires a completed Nmap XML artifact in the same run"}
            return
        if not _nmap_has_open_port(self.outputs["nmap"], 445):
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "enum4linux", "reason": "Nmap did not observe TCP/445 open"}
            return
        yield from self._execute("enum4linux", ("-a", self.target), self.target,
                                 self.run_dir / "enum4linux.txt", "enum")

    def _katana(self) -> Iterator[dict[str, Any]]:
        output = self.run_dir / "katana.jsonl"
        yield from self._execute(
            "katana", ("-u", self.web_url, "-fs", "fqdn", "-dr", "-d", "3", "-jc", "-fx", "-kf", "all",
                       "-mdp", "50", "-c", "5", "-p", "1", "-rl", "20", "-timeout", "15",
                       "-mrs", "2097152", "-iqp", "-duc", "-silent", "-nc", "-jsonl", "-o", windows_to_wsl(output)),
            self.web_url, output, "katana")

    def _gospider(self) -> Iterator[dict[str, Any]]:
        hostname = urlsplit(self.web_url).hostname or ""
        try:
            ipaddress.ip_address(hostname)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip or "." not in hostname:
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "gospider",
                   "reason": "Upstream Gospider cannot parse IP/localhost targets; use an in-scope FQDN such as app.lab.local"}
            return
        yield from self._execute(
            "gospider", ("-s", self.web_url, "-d", "2", "-c", "3", "-t", "2", "-m", "15",
                         "--no-redirect", "--json"),
            self.web_url, self.run_dir / "gospider.jsonl", "gospider")

    def _arjun(self) -> Iterator[dict[str, Any]]:
        wordlist = self.runner.first_existing(ARJUN_WORDLISTS)
        if not wordlist:
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "arjun", "reason": "No bounded Arjun small.txt wordlist found in WSL"}
            return
        output = self.run_dir / "arjun.json"
        yield from self._execute(
            "arjun", ("-u", self.web_url, "-oJ", windows_to_wsl(output), "-w", wordlist,
                      "--disable-redirects", "--stable", "--rate-limit", "10", "-T", "15", "-t", "2", "-q"),
            self.web_url, output, "arjun")
        if urlsplit(self.web_url).query:
            self.injection_url = self.web_url
            return
        discovered_url, params = _arjun_discovery(self.outputs.get("arjun", ""))
        if not params:
            self.injection_url = self.web_url
            return
        parsed = urlsplit(discovered_url or self.web_url)
        try:
            candidate = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", urlencode(
                [(name, "1") for name in params[:20]]), ""))
            self.injection_url = self.guard.require_url(candidate)
            yield {"event": "scope_filter", "tool": "arjun", "allowed": len(params[:20]),
                   "reason": "Only validated parameter names were forwarded to Dalfox/sqlmap/nuclei"}
        except ScopeViolation:
            self.injection_url = self.web_url
            yield {"event": "scope_filter", "tool": "arjun", "blocked": len(params),
                   "reason": "Discovered credential-like or unsafe parameters were not forwarded"}

    def _dalfox(self) -> Iterator[dict[str, Any]]:
        output = self.run_dir / "dalfox.jsonl"
        yield from self._execute(
            "dalfox", ("scan", self.injection_url, "--format", "jsonl", "--output", windows_to_wsl(output),
                       "--silence", "--no-color", "--workers", "5", "--max-concurrent-targets", "2",
                       "--max-targets-per-host", "10", "--max-payloads-per-param", "40", "--scan-timeout", "180",
                       "--timeout", "15", "--rate-limit", "10", "--retries", "1", "--skip-mining-dict",
                       "--skip-reflection-header", "--skip-reflection-cookie", "--stream-findings"),
            self.injection_url, output, "dalfox")

    def _ffuf(self) -> Iterator[dict[str, Any]]:
        wordlist = self.runner.first_existing(WORDLISTS)
        if not wordlist:
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "ffuf", "reason": "No supported common.txt wordlist found in WSL"}
            return
        parsed = urlsplit(self.web_url)
        fuzz_url = urlunsplit((parsed.scheme, parsed.netloc, "/FUZZ", "", ""))
        output = self.run_dir / "ffuf.json"
        yield from self._execute(
            "ffuf", ("-u", fuzz_url, "-w", wordlist, "-of", "json", "-o", windows_to_wsl(output),
                     "-mc", "all", "-timeout", "15", "-t", "20"),
            fuzz_url, output, "ffuf")

    def _sqlmap(self) -> Iterator[dict[str, Any]]:
        output_dir = self.run_dir / "sqlmap"
        output_dir.mkdir(exist_ok=True)
        yield from self._execute(
            "sqlmap", ("-u", self.injection_url, "--batch", "--level=1", "--risk=1", "--threads=1",
                       "--timeout=15", "--retries=1", "--disable-color", f"--output-dir={windows_to_wsl(output_dir)}"),
            self.injection_url, self.run_dir / "sqlmap.log", "sqlmap")

    def _ad_target(self) -> str:
        if "/" in self.target:
            raise ScopeViolation("Active Directory tools require one in-scope DC/host, not a CIDR")
        return self.guard.require(self.target)

    def _ad_domain(self) -> str:
        if self.ad_domain:
            return self.ad_domain
        try:
            ipaddress.ip_address(self.target)
        except ValueError:
            if "/" not in self.target:
                return normalize_hostname(self.target)
        return ""

    def _required_ad_auth(self) -> tuple[str, str, str] | None:
        domain = self._ad_domain()
        if domain and self.ad_username and self.ad_password:
            return domain, self.ad_username, self.ad_password
        return None

    def _optional_ad_args(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        if not self.ad_username:
            return (), ()
        args = ("-u", self.ad_username, "-p", self.ad_password)
        return args, (self.ad_password,)

    def _enum4linux_ng(self) -> Iterator[dict[str, Any]]:
        target = self._ad_target()
        prefix = self.run_dir / "enum4linux-ng"
        output = self.run_dir / "enum4linux-ng.json"
        auth, secrets = self._optional_ad_args()
        domain_args = ("-w", self._ad_domain()) if self._ad_domain() else ()
        args = ("-As", "-t", "15", "-oJ", windows_to_wsl(prefix), *auth, *domain_args, target)
        yield from self._execute("enum4linux-ng", args, target, output, "enum4linux-ng", secrets=secrets)

    def _smbmap(self) -> Iterator[dict[str, Any]]:
        target = self._ad_target()
        auth, secrets = self._optional_ad_args()
        domain_args = ("-d", self._ad_domain()) if self._ad_domain() else ()
        args = ("-H", target, *auth, *domain_args, "--no-banner", "--no-color", "--no-update",
                "--no-write-check", "--signing", "--timeout", "15")
        yield from self._execute("smbmap", args, target, self.run_dir / "smbmap.log", "smbmap", secrets=secrets)

    def _ldapdomaindump(self) -> Iterator[dict[str, Any]]:
        target = self._ad_target()
        output_dir = self.run_dir / "ldapdomaindump"
        output_dir.mkdir(exist_ok=True)
        args_list: list[str] = []
        if self.ad_username:
            username = self.ad_username
            domain = self._ad_domain()
            if domain and "\\" not in username and "@" not in username:
                username = f"{domain}\\{username}"
            args_list = ["-u", username, "-p", self.ad_password]
        args = (*args_list, "-n", target, "--no-html", "--no-grep", "-o", windows_to_wsl(output_dir), target)
        yield from self._execute("ldapdomaindump", args, target, output_dir, "ldap",
                                 secrets=(self.ad_password,) if self.ad_password else ())

    def _bloodhound(self) -> Iterator[dict[str, Any]]:
        target = self._ad_target()
        auth = self._required_ad_auth()
        if not auth:
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "bloodhound",
                   "reason": "Requires AD domain, username and password (per-run only)"}
            return
        domain, username, password = auth
        output_dir = self.run_dir / "bloodhound"
        output_dir.mkdir(exist_ok=True)
        # DCOnly + pinned DC/GC prevents collection from connecting to other domain computers.
        args = ("-c", "DCOnly", "-d", domain, "-u", username, "-p", password,
                "-dc", target, "-gc", target, "-ns", target, "--disable-autogc", "--dns-tcp",
                "--dns-timeout", "5", "-w", "2", "-op", windows_to_wsl(output_dir) + "/")
        yield from self._execute("bloodhound", args, target, output_dir, "bloodhound", secrets=(password,))

    def _certipy(self) -> Iterator[dict[str, Any]]:
        target = self._ad_target()
        auth = self._required_ad_auth()
        if not auth:
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "certipy",
                   "reason": "Requires AD domain, username and password (per-run only)"}
            return
        domain, username, password = auth
        username = username if "@" in username else f"{username}@{domain}"
        prefix = self.run_dir / "certipy"
        output = self.run_dir / "certipy.json"
        args = ("find", "-target", target, "-dc-ip", target, "-dc-host", target, "-ns", target,
                "-u", username, "-p", password, "-dc-only", "-vulnerable", "-json", "-output", windows_to_wsl(prefix),
                "-timeout", "15")
        yield from self._execute("certipy", args, target, output, "certipy", secrets=(password,))

    def _dnsrecon(self) -> Iterator[dict[str, Any]]:
        target = self._ad_target()
        domain = self._ad_domain()
        if not domain:
            self.counts["skipped"] += 1
            yield {"event": "tool_skipped", "tool": "dnsrecon", "reason": "Requires an AD DNS domain"}
            return
        output = self.run_dir / "dnsrecon.json"
        args = ("-d", domain, "-n", target, "-t", "std", "-j", windows_to_wsl(output),
                "--tcp", "--threads", "5", "--lifetime", "5")
        yield from self._execute("dnsrecon", args, target, output, "dnsrecon")

    def _relative(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(ACTIVE_ROOT.resolve()).as_posix()
        except ValueError:
            return path.name


def _subfinder_hosts(raw: str) -> list[str]:
    hosts = []
    for line in raw.splitlines():
        value = line.strip()
        if not value:
            continue
        if value.startswith("{"):
            try:
                item = json.loads(value)
            except json.JSONDecodeError:
                continue
            value = str(item.get("host") or "").strip()
        if value and re.fullmatch(r"(?i)[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", value):
            hosts.append(value.lower().rstrip("."))
    return list(dict.fromkeys(hosts))[:1000]


def _arjun_discovery(raw: str) -> tuple[str | None, list[str]]:
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return None, []
    objects = doc if isinstance(doc, list) else [doc]
    if isinstance(doc, dict) and not doc.get("url") and all(isinstance(value, dict) for value in doc.values()):
        objects = [{"url": url, **value} for url, value in doc.items()]
    sensitive = re.compile(r"(?i)(?:token|secret|passw|session|cookie|jwt|api[_-]?key|auth)")
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        params = obj.get("params") or obj.get("parameters") or []
        if isinstance(params, dict):
            params = list(params)
        if not isinstance(params, list):
            continue
        names: list[str] = []
        for value in params:
            name = str(value)
            if (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name) and not sensitive.search(name)
                    and name not in names):
                names.append(name)
        if names:
            return (str(obj.get("url") or obj.get("target") or "") or None), names[:50]
    return None, []


def _arjun_parameters(raw: str) -> list[str]:
    return _arjun_discovery(raw)[1]


def _nmap_has_open_port(raw: str, port: int) -> bool:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return False
    for element in root.iter("port"):
        if element.attrib.get("portid") != str(port):
            continue
        state = element.find("state")
        if state is not None and state.attrib.get("state") == "open":
            return True
    return False
