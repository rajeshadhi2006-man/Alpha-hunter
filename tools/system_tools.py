"""Additional Kali security tool adapters and built-in Python analyzers."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import httpx

from core.command_engine import CommandExecutionEngine, ExecutionResult
from tools.base import ToolAdapter


class _GenericLineToolAdapter(ToolAdapter):
    """Shared structured line-based adapter for standard CLI utilities."""

    def __init__(self, name: str, category: str, description: str, kali_package: str) -> None:
        self.name = name
        self.category = category
        self.description = description
        self.kali_package = kali_package

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        lines = [line.rstrip() for line in (stdout or "").splitlines() if line.strip()]
        return {
            "tool": self.name,
            "line_count": len(lines),
            "lines": lines[:250],
            "raw_stderr": stderr.strip(),
        }


def build_standard_system_adapters() -> list[ToolAdapter]:
    """Create modular adapters for all supported Kali system utilities."""
    specs = [
        ("nc", "network", "Netcat port reachability and service banner inspection", "netcat-traditional"),
        ("zaproxy", "web", "OWASP ZAP baseline web application inspection", "zaproxy"),
        ("binwalk", "forensics", "Firmware and embedded file signature extraction", "binwalk"),
        ("steghide", "forensics", "Inspect/extract embedded stego metadata in images/audio", "steghide"),
        ("zsteg", "forensics", "Detect LSB steganography in PNG and BMP images", "ruby-zsteg"),
        ("strings", "forensics", "Extract printable ASCII/Unicode strings from binaries or images", "binutils"),
        ("file", "forensics", "Identify file magic header and binary format", "file"),
        ("foremost", "forensics", "File carving and data recovery from disk/capture images", "foremost"),
        ("vol", "forensics", "Volatility 3 memory forensics framework", "volatility3"),
        ("openssl", "crypto", "TLS/X.509 certificate, cipher, and digest inspection", "openssl"),
        ("john", "crypto", "John the Ripper hash format and audit inspection", "john"),
        ("hashcat", "crypto", "Hashcat OpenCL/CUDA capability and audit inspection", "hashcat"),
        ("gdb", "reverse", "GNU Debugger static/controlled binary inspection", "gdb"),
        ("r2", "reverse", "Radare2 binary analysis and symbol inspection", "radare2"),
        ("readelf", "reverse", "ELF binary header, section, and security flag inspection", "binutils"),
        ("objdump", "reverse", "Disassembly and object section inspection", "binutils"),
        ("journalctl", "soc", "Systemd journal log querying and incident triage", "systemd"),
        ("grep", "soc", "Pattern matching across security and audit logs", "grep"),
        ("awk", "soc", "Structured field extraction across log streams", "gawk"),
        ("curl", "web", "HTTP header and endpoint response inspection", "curl"),
    ]
    return [_GenericLineToolAdapter(*spec) for spec in specs]


class InternalHTTPAdapter(ToolAdapter):
    """Built-in safe HTTP security header and TLS posture analyzer using httpx."""

    name = "internal_http"
    category = "web"
    description = "Analyze HTTP status, redirects, cookies, and security headers"
    kali_package = "builtin"
    is_builtin = True

    SECURITY_HEADERS = (
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    )

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        url = target or (arguments[0] if arguments else "")
        validation = engine.validator.validate(self.name, arguments, target=url, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=url,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        try:
            with httpx.Client(follow_redirects=True, timeout=float(timeout or 15)) as client:
                resp = client.get(url)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            missing = [h for h in self.SECURITY_HEADERS if h not in headers_lower]
            disclosed = {
                k: headers_lower[k]
                for k in ("server", "x-powered-by", "x-aspnet-version")
                if k in headers_lower
            }
            payload = {
                "url": str(resp.url),
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "missing_security_headers": missing,
                "information_disclosure_headers": disclosed,
                "uses_https": str(resp.url).startswith("https://"),
            }
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, url],
                target=url,
                executed=True,
                exit_code=0,
                stdout=json.dumps(payload, indent=2),
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=int(resp.elapsed.total_seconds() * 1000),
            )
        except Exception as exc:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, url],
                target=url,
                executed=True,
                exit_code=1,
                stdout="",
                stderr=str(exc),
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=str(exc),
            )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalCTFCryptoAdapter(ToolAdapter):
    """Built-in CTF encoding, cipher, JWT, and hash-type analyzer (no brute-force cracking)."""

    name = "internal_ctf_crypto"
    category = "crypto"
    description = "Decode Base64/Hex/Base32/Binary/ROT13/Caesar/XOR/JWT and identify hash types"
    kali_package = "builtin"
    is_builtin = True

    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)

    @staticmethod
    def _english_score(text: str) -> float:
        if not text:
            return 0.0
        printable = sum(1 for c in text if 32 <= ord(c) <= 126)
        if printable / len(text) < 0.85:
            return 0.0
        common = sum(1 for c in text.lower() if c in "etaoinshrdlu ")
        score = common / len(text)
        if InternalCTFCryptoAdapter._FLAG_RE.search(text):
            score += 5.0
        return score

    @staticmethod
    def _caesar_shift(text: str, shift: int) -> str:
        out: list[str] = []
        for ch in text:
            if "a" <= ch <= "z":
                out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
            elif "A" <= ch <= "Z":
                out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _identify_hash(sample: str) -> list[str]:
        s = sample.strip()
        if s.startswith(("$2a$", "$2b$", "$2y$")):
            return ["bcrypt"]
        if s.startswith("$6$"):
            return ["SHA-512 crypt"]
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            by_len = {32: ["MD5", "NTLM"], 40: ["SHA-1"], 64: ["SHA-256"], 128: ["SHA-512"]}
            return by_len.get(len(s), [f"Hex string ({len(s) * 4}-bit)"])
        return []

    def analyze_text(self, raw_input: str) -> dict[str, Any]:
        import base64
        from urllib.parse import unquote

        sample = (raw_input or "").strip()
        decodings: dict[str, str] = {}
        flags: list[str] = self._FLAG_RE.findall(sample)

        # URL decode
        url_dec = unquote(sample)
        if url_dec != sample:
            decodings["url_decoded"] = url_dec

        # Hex decode
        compact_hex = re.sub(r"\s+", "", sample)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            try:
                hx = bytes.fromhex(compact_hex).decode("utf-8", errors="ignore")
                if hx and sum(1 for c in hx if 32 <= ord(c) <= 126) / len(hx) >= 0.75:
                    decodings["hex_decoded"] = hx
            except ValueError:
                pass

        # Binary (8-bit space/unspaced)
        compact_bin = re.sub(r"\s+", "", sample)
        if len(compact_bin) >= 8 and len(compact_bin) % 8 == 0 and re.fullmatch(r"[01]+", compact_bin):
            chars = [chr(int(compact_bin[i : i + 8], 2)) for i in range(0, len(compact_bin), 8)]
            bin_txt = "".join(chars)
            if sum(1 for c in bin_txt if 32 <= ord(c) <= 126) / len(bin_txt) >= 0.75:
                decodings["binary_decoded"] = bin_txt

        # Base64 / Base32
        if len(sample) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", sample):
            padded = sample + "=" * ((4 - len(sample) % 4) % 4)
            for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
                try:
                    raw_b = fn(padded)
                    txt = raw_b.decode("utf-8", errors="strict")
                    if txt and sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(txt) >= 0.8:
                        decodings[label] = txt
                        break
                except Exception:
                    pass

        if len(sample) >= 8 and re.fullmatch(r"[A-Z2-7=]+", sample):
            try:
                b32 = base64.b32decode(sample).decode("utf-8", errors="strict")
                if b32 and sum(1 for c in b32 if 32 <= ord(c) <= 126) / len(b32) >= 0.8:
                    decodings["base32"] = b32
            except Exception:
                pass

        # JWT header/payload inspection
        if sample.count(".") == 2:
            parts = sample.split(".")
            try:
                hdr = base64.urlsafe_b64decode(parts[0] + "=" * ((4 - len(parts[0]) % 4) % 4)).decode("utf-8")
                pay = base64.urlsafe_b64decode(parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)).decode("utf-8")
                decodings["jwt_header"] = hdr
                decodings["jwt_payload"] = pay
            except Exception:
                pass

        # ROT13 & top Caesar shifts
        rot13 = self._caesar_shift(sample, 13)
        if rot13 != sample:
            decodings["rot13"] = rot13
        ranked_caesar = sorted(
            ((shift, self._caesar_shift(sample, shift)) for shift in range(1, 26)),
            key=lambda item: self._english_score(item[1]),
            reverse=True,
        )
        top_caesar = [
            {"shift": sh, "text": txt}
            for sh, txt in ranked_caesar[:3]
            if self._english_score(txt) > 0.35
        ]

        # Single-byte XOR sweep on hex input
        xor_candidates: list[dict[str, Any]] = []
        if len(compact_hex) >= 8 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            raw_bytes = bytes.fromhex(compact_hex)
            scored_xor = []
            for key in range(1, 256):
                xtxt = "".join(chr(b ^ key) for b in raw_bytes)
                sc = self._english_score(xtxt)
                if sc > 0.45:
                    scored_xor.append((sc, key, xtxt))
            scored_xor.sort(reverse=True)
            xor_candidates = [{"key_hex": hex(k), "text": t} for _, k, t in scored_xor[:3]]

        for val in [*decodings.values(), *(c["text"] for c in top_caesar), *(x["text"] for x in xor_candidates)]:
            for f in self._FLAG_RE.findall(str(val)):
                if f not in flags:
                    flags.append(f)

        return {
            "input_preview": sample[:200],
            "hash_types": self._identify_hash(sample),
            "decodings": decodings,
            "caesar_candidates": top_caesar,
            "xor_candidates": xor_candidates,
            "flags_detected": flags,
        }

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        validation = engine.validator.validate(self.name, arguments, target=target, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        raw_arg = " ".join(arguments).strip() or (target or "")
        candidate_file = Path(raw_arg)
        if candidate_file.exists() and candidate_file.is_file():
            raw_arg = candidate_file.read_text(encoding="utf-8", errors="replace")[:8192]

        payload = self.analyze_text(raw_arg)
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, *arguments],
            target=target or "ctf-crypto",
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=4,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalCTFStegoAdapter(ToolAdapter):
    """Built-in static CTF file/stego inspector for magic headers, appended data, and flags."""

    name = "internal_ctf_stego"
    category = "forensics"
    description = "Inspect magic headers, embedded signatures, PNG chunks, trailing bytes, and flag patterns"
    kali_package = "builtin"
    is_builtin = True

    _SIGNATURES: tuple[tuple[bytes, str], ...] = (
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF87a", "GIF87a image"),
        (b"GIF89a", "GIF89a image"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"%PDF-", "PDF document"),
        (b"\x7fELF", "ELF executable"),
        (b"\xd4\xc3\xb2\xa1", "PCAP capture"),
        (b"\n\r\r\n", "PCAPNG capture"),
    )
    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        file_arg = target or (arguments[0] if arguments else "")
        validation = engine.validator.validate(self.name, arguments, target=file_arg, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=file_arg,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        fpath = Path(file_arg)
        if not fpath.exists() or not fpath.is_file():
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, file_arg],
                target=file_arg,
                executed=False,
                exit_code=1,
                stdout="",
                stderr=f"File not found: {file_arg}",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=f"File does not exist: {file_arg}",
            )

        data = fpath.read_bytes()
        detected_type = "Unknown binary/data"
        for magic, label in self._SIGNATURES:
            if data.startswith(magic):
                detected_type = label
                break

        embedded_offsets: list[dict[str, Any]] = []
        for magic, label in self._SIGNATURES:
            pos = data.find(magic, 1)
            if pos != -1:
                embedded_offsets.append({"offset": pos, "signature": label})

        trailing_preview = ""
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            iend = data.find(b"IEND")
            if iend != -1 and iend + 8 < len(data):
                trailing_bytes = data[iend + 8 :]
                if trailing_bytes:
                    trailing_preview = trailing_bytes.decode("utf-8", errors="replace")[:500]
        elif data.startswith(b"\xff\xd8\xff"):
            eoi = data.rfind(b"\xff\xd9")
            if eoi != -1 and eoi + 2 < len(data):
                trailing_bytes = data[eoi + 2 :]
                if trailing_bytes:
                    trailing_preview = trailing_bytes.decode("utf-8", errors="replace")[:500]

        ascii_strings = [
            m.decode("ascii", errors="ignore")
            for m in re.findall(rb"[ -~]{6,}", data)
        ]
        flags = []
        for s in ascii_strings:
            for fl in self._FLAG_RE.findall(s):
                if fl not in flags:
                    flags.append(fl)

        payload = {
            "file": str(fpath),
            "size_bytes": len(data),
            "header_type": detected_type,
            "embedded_signatures": embedded_offsets,
            "trailing_data_after_eof": trailing_preview,
            "flags_detected": flags,
            "notable_strings": ascii_strings[-20:],
        }
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, str(fpath)],
            target=str(fpath),
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=6,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalNetInfoAdapter(ToolAdapter):
    """Built-in read-only local host network, interface, subnet, gateway, and socket inspector."""

    name = "internal_netinfo"
    category = "network"
    description = "Inspect local connected network interfaces, subnets, default gateway, and listening ports"
    kali_package = "builtin"
    is_builtin = True

    @staticmethod
    def _run_readonly(argv: list[str], timeout_s: int = 8) -> tuple[int, str]:
        exe = shutil.which(argv[0])
        if not exe:
            return -1, ""
        try:
            proc = subprocess.run(
                [exe, *argv[1:]],
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            return proc.returncode, proc.stdout or ""
        except Exception:
            return -1, ""

    def _collect_linux(self) -> dict[str, Any]:
        interfaces: list[dict[str, Any]] = []
        subnets: list[str] = []
        gateways: list[str] = []
        active_connections: list[str] = []
        wifi_connections: list[dict[str, str]] = []
        listening_ports: list[str] = []

        rc_addr, out_addr = self._run_readonly(["ip", "-j", "addr"])
        if rc_addr == 0 and out_addr.strip():
            try:
                for iface in json.loads(out_addr):
                    addrs = []
                    for a in iface.get("addr_info", []):
                        local_ip = a.get("local")
                        prefix = a.get("prefixlen")
                        if local_ip and prefix is not None:
                            cidr = f"{local_ip}/{prefix}"
                            addrs.append(cidr)
                            if a.get("family") == "inet" and not local_ip.startswith("127."):
                                try:
                                    net = str(ipaddress.ip_network(cidr, strict=False))
                                    if net not in subnets:
                                        subnets.append(net)
                                except ValueError:
                                    pass
                    if addrs or iface.get("operstate") == "UP":
                        interfaces.append(
                            {
                                "name": iface.get("ifname", ""),
                                "state": iface.get("operstate", ""),
                                "addresses": addrs,
                            }
                        )
            except json.JSONDecodeError:
                pass

        rc_rt, out_rt = self._run_readonly(["ip", "-j", "route"])
        if rc_rt == 0 and out_rt.strip():
            try:
                for rt in json.loads(out_rt):
                    if rt.get("dst") == "default" and rt.get("gateway"):
                        gw = f"{rt['gateway']} via {rt.get('dev', '')}".strip()
                        if gw not in gateways:
                            gateways.append(gw)
            except json.JSONDecodeError:
                pass

        rc_nm, out_nm = self._run_readonly(["nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"])
        if rc_nm == 0 and out_nm.strip():
            active_connections = [line.strip() for line in out_nm.splitlines() if line.strip()]

        # Active Wi-Fi inspection via nmcli, iwgetid, or iw
        rc_wifi, out_wifi = self._run_readonly(
            ["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SIGNAL,SECURITY,DEVICE", "dev", "wifi"]
        )
        if rc_wifi == 0 and out_wifi.strip():
            for line in out_wifi.splitlines():
                if line.startswith("yes:"):
                    parts = line.split(":")
                    wifi_connections.append(
                        {
                            "ssid": parts[1] if len(parts) > 1 else "",
                            "signal": parts[3] if len(parts) > 3 else "",
                            "security": parts[4] if len(parts) > 4 else "",
                            "device": parts[5] if len(parts) > 5 else "",
                        }
                    )
        if not wifi_connections:
            rc_iwg, out_iwg = self._run_readonly(["iwgetid", "-r"])
            if rc_iwg == 0 and out_iwg.strip():
                wifi_connections.append({"ssid": out_iwg.strip(), "source": "iwgetid"})

        has_wireless_iface = any(
            str(i.get("name", "")).startswith(("wl", "wlan", "ath", "ra")) for i in interfaces
        )
        if wifi_connections:
            wifi_status = f"Connected to Wi-Fi: {', '.join(w.get('ssid', 'unknown') for w in wifi_connections)}"
        elif has_wireless_iface:
            wifi_status = "Wireless interface detected, but no Wi-Fi SSID is currently associated."
        else:
            wifi_status = (
                "No wireless interface detected on this Linux host "
                "(inside a VM, Kali typically uses virtual Ethernet like eth0 bridged to host Wi-Fi)."
            )

        rc_ss, out_ss = self._run_readonly(["ss", "-tuln"])
        if rc_ss == 0 and out_ss.strip():
            listening_ports = [line.strip() for line in out_ss.splitlines()[1:30] if line.strip()]

        return {
            "platform": sys.platform,
            "hostname": socket.gethostname(),
            "interfaces": interfaces,
            "connected_subnets": subnets,
            "default_gateways": gateways,
            "active_connections": active_connections,
            "wifi_connections": wifi_connections,
            "wifi_status": wifi_status,
            "listening_ports": listening_ports,
        }

    def _collect_windows(self) -> dict[str, Any]:
        interfaces: list[dict[str, Any]] = []
        subnets: list[str] = []
        gateways: list[str] = []
        active_connections: list[str] = []
        wifi_connections: list[dict[str, str]] = []
        listening_ports: list[str] = []

        rc_ip, out_ip = self._run_readonly(["ipconfig"])
        if rc_ip == 0 and out_ip.strip():
            current_name = ""
            current_ips: list[str] = []
            current_mask = ""
            for raw in out_ip.splitlines():
                line = raw.rstrip()
                if line and not line.startswith(" ") and ":" in line:
                    if current_name and current_ips:
                        interfaces.append({"name": current_name, "state": "UP", "addresses": current_ips})
                    current_name = line.rstrip(":")
                    current_ips = []
                    current_mask = ""
                    continue
                if "IPv4 Address" in line and ":" in line:
                    ip_val = line.split(":", 1)[1].strip().replace("(Preferred)", "").strip()
                    current_ips.append(ip_val)
                elif "Subnet Mask" in line and ":" in line:
                    current_mask = line.split(":", 1)[1].strip()
                    if current_ips and current_mask:
                        try:
                            net = str(ipaddress.ip_network(f"{current_ips[-1]}/{current_mask}", strict=False))
                            if net not in subnets:
                                subnets.append(net)
                        except ValueError:
                            pass
                elif "Default Gateway" in line and ":" in line:
                    gw = line.split(":", 1)[1].strip()
                    if gw and gw not in gateways:
                        gateways.append(gw)
            if current_name and current_ips:
                interfaces.append({"name": current_name, "state": "UP", "addresses": current_ips})

        rc_wlan, out_wlan = self._run_readonly(["netsh", "wlan", "show", "interfaces"])
        if rc_wlan == 0 and out_wlan.strip():
            cur_wifi: dict[str, str] = {}
            for raw in out_wlan.splitlines():
                if ":" not in raw:
                    continue
                k, v = raw.split(":", 1)
                key = k.strip().lower()
                val = v.strip()
                if key == "name":
                    if cur_wifi.get("ssid"):
                        wifi_connections.append(cur_wifi)
                    cur_wifi = {"interface": val}
                elif key == "state":
                    cur_wifi["state"] = val
                elif key == "ssid":
                    cur_wifi["ssid"] = val
                elif key == "bssid":
                    cur_wifi["bssid"] = val
                elif key == "authentication":
                    cur_wifi["security"] = val
                elif key == "signal":
                    cur_wifi["signal"] = val
            if cur_wifi.get("ssid") and cur_wifi.get("state", "").lower() == "connected":
                wifi_connections.append(cur_wifi)
            for w in wifi_connections:
                active_connections.append(f"{w.get('ssid')} (wifi:{w.get('interface', 'wlan')})")

        wifi_status = (
            f"Connected to Wi-Fi: {', '.join(w.get('ssid', '') for w in wifi_connections)}"
            if wifi_connections
            else "No active Wi-Fi connection detected."
        )

        rc_ns, out_ns = self._run_readonly(["netstat", "-an"])
        if rc_ns == 0 and out_ns.strip():
            listening_ports = [
                line.strip()
                for line in out_ns.splitlines()
                if "LISTENING" in line.upper()
            ][:25]

        return {
            "platform": sys.platform,
            "hostname": socket.gethostname(),
            "interfaces": interfaces,
            "connected_subnets": subnets,
            "default_gateways": gateways,
            "active_connections": active_connections,
            "wifi_connections": wifi_connections,
            "wifi_status": wifi_status,
            "listening_ports": listening_ports,
        }

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        validation = engine.validator.validate(self.name, arguments, target=target, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        payload = self._collect_windows() if sys.platform == "win32" else self._collect_linux()
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, *(arguments or ["local"])],
            target=target or "local-system",
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=10,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalCTFCryptoAdapter(ToolAdapter):
    """Built-in CTF encoding, cipher, JWT, and hash-type analyzer (no brute-force cracking)."""

    name = "internal_ctf_crypto"
    category = "crypto"
    description = "Decode Base64/Hex/Base32/Binary/ROT13/Caesar/XOR/JWT and identify hash types"
    kali_package = "builtin"
    is_builtin = True

    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)

    @staticmethod
    def _english_score(text: str) -> float:
        if not text:
            return 0.0
        printable = sum(1 for c in text if 32 <= ord(c) <= 126)
        if printable / len(text) < 0.85:
            return 0.0
        common = sum(1 for c in text.lower() if c in "etaoinshrdlu ")
        score = common / len(text)
        if InternalCTFCryptoAdapter._FLAG_RE.search(text):
            score += 5.0
        return score

    @staticmethod
    def _caesar_shift(text: str, shift: int) -> str:
        out: list[str] = []
        for ch in text:
            if "a" <= ch <= "z":
                out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
            elif "A" <= ch <= "Z":
                out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _identify_hash(sample: str) -> list[str]:
        s = sample.strip()
        if s.startswith(("$2a$", "$2b$", "$2y$")):
            return ["bcrypt"]
        if s.startswith("$6$"):
            return ["SHA-512 crypt"]
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            by_len = {32: ["MD5", "NTLM"], 40: ["SHA-1"], 64: ["SHA-256"], 128: ["SHA-512"]}
            return by_len.get(len(s), [f"Hex string ({len(s) * 4}-bit)"])
        return []

    def analyze_text(self, raw_input: str) -> dict[str, Any]:
        import base64
        from urllib.parse import unquote

        sample = (raw_input or "").strip()
        decodings: dict[str, str] = {}
        flags: list[str] = self._FLAG_RE.findall(sample)

        # URL decode
        url_dec = unquote(sample)
        if url_dec != sample:
            decodings["url_decoded"] = url_dec

        # Hex decode
        compact_hex = re.sub(r"\s+", "", sample)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            try:
                hx = bytes.fromhex(compact_hex).decode("utf-8", errors="ignore")
                if hx and sum(1 for c in hx if 32 <= ord(c) <= 126) / len(hx) >= 0.75:
                    decodings["hex_decoded"] = hx
            except ValueError:
                pass

        # Binary (8-bit space/unspaced)
        compact_bin = re.sub(r"\s+", "", sample)
        if len(compact_bin) >= 8 and len(compact_bin) % 8 == 0 and re.fullmatch(r"[01]+", compact_bin):
            chars = [chr(int(compact_bin[i : i + 8], 2)) for i in range(0, len(compact_bin), 8)]
            bin_txt = "".join(chars)
            if sum(1 for c in bin_txt if 32 <= ord(c) <= 126) / len(bin_txt) >= 0.75:
                decodings["binary_decoded"] = bin_txt

        # Base64 / Base32
        if len(sample) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", sample):
            padded = sample + "=" * ((4 - len(sample) % 4) % 4)
            for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
                try:
                    raw_b = fn(padded)
                    txt = raw_b.decode("utf-8", errors="strict")
                    if txt and sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(txt) >= 0.8:
                        decodings[label] = txt
                        break
                except Exception:
                    pass

        if len(sample) >= 8 and re.fullmatch(r"[A-Z2-7=]+", sample):
            try:
                b32 = base64.b32decode(sample).decode("utf-8", errors="strict")
                if b32 and sum(1 for c in b32 if 32 <= ord(c) <= 126) / len(b32) >= 0.8:
                    decodings["base32"] = b32
            except Exception:
                pass

        # JWT header/payload inspection
        if sample.count(".") == 2:
            parts = sample.split(".")
            try:
                hdr = base64.urlsafe_b64decode(parts[0] + "=" * ((4 - len(parts[0]) % 4) % 4)).decode("utf-8")
                pay = base64.urlsafe_b64decode(parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)).decode("utf-8")
                decodings["jwt_header"] = hdr
                decodings["jwt_payload"] = pay
            except Exception:
                pass

        # ROT13 & top Caesar shifts
        rot13 = self._caesar_shift(sample, 13)
        if rot13 != sample:
            decodings["rot13"] = rot13
        ranked_caesar = sorted(
            ((shift, self._caesar_shift(sample, shift)) for shift in range(1, 26)),
            key=lambda item: self._english_score(item[1]),
            reverse=True,
        )
        top_caesar = [
            {"shift": sh, "text": txt}
            for sh, txt in ranked_caesar[:3]
            if self._english_score(txt) > 0.35
        ]

        # Single-byte XOR sweep on hex input
        xor_candidates: list[dict[str, Any]] = []
        if len(compact_hex) >= 8 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            raw_bytes = bytes.fromhex(compact_hex)
            scored_xor = []
            for key in range(1, 256):
                xtxt = "".join(chr(b ^ key) for b in raw_bytes)
                sc = self._english_score(xtxt)
                if sc > 0.45:
                    scored_xor.append((sc, key, xtxt))
            scored_xor.sort(reverse=True)
            xor_candidates = [{"key_hex": hex(k), "text": t} for _, k, t in scored_xor[:3]]

        for val in [*decodings.values(), *(c["text"] for c in top_caesar), *(x["text"] for x in xor_candidates)]:
            for f in self._FLAG_RE.findall(str(val)):
                if f not in flags:
                    flags.append(f)

        return {
            "input_preview": sample[:200],
            "hash_types": self._identify_hash(sample),
            "decodings": decodings,
            "caesar_candidates": top_caesar,
            "xor_candidates": xor_candidates,
            "flags_detected": flags,
        }

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        validation = engine.validator.validate(self.name, arguments, target=target, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        raw_arg = " ".join(arguments).strip() or (target or "")
        candidate_file = Path(raw_arg)
        if candidate_file.exists() and candidate_file.is_file():
            raw_arg = candidate_file.read_text(encoding="utf-8", errors="replace")[:8192]

        payload = self.analyze_text(raw_arg)
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, *arguments],
            target=target or "ctf-crypto",
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=4,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalCTFStegoAdapter(ToolAdapter):
    """Built-in static CTF file/stego inspector for magic headers, appended data, and flags."""

    name = "internal_ctf_stego"
    category = "forensics"
    description = "Inspect magic headers, embedded signatures, PNG chunks, trailing bytes, and flag patterns"
    kali_package = "builtin"
    is_builtin = True

    _SIGNATURES: tuple[tuple[bytes, str], ...] = (
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF87a", "GIF87a image"),
        (b"GIF89a", "GIF89a image"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"%PDF-", "PDF document"),
        (b"\x7fELF", "ELF executable"),
        (b"\xd4\xc3\xb2\xa1", "PCAP capture"),
        (b"\n\r\r\n", "PCAPNG capture"),
    )
    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        file_arg = target or (arguments[0] if arguments else "")
        validation = engine.validator.validate(self.name, arguments, target=file_arg, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=file_arg,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        fpath = Path(file_arg)
        if not fpath.exists() or not fpath.is_file():
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, file_arg],
                target=file_arg,
                executed=False,
                exit_code=1,
                stdout="",
                stderr=f"File not found: {file_arg}",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=f"File does not exist: {file_arg}",
            )

        data = fpath.read_bytes()
        detected_type = "Unknown binary/data"
        for magic, label in self._SIGNATURES:
            if data.startswith(magic):
                detected_type = label
                break

        embedded_offsets: list[dict[str, Any]] = []
        for magic, label in self._SIGNATURES:
            pos = data.find(magic, 1)
            if pos != -1:
                embedded_offsets.append({"offset": pos, "signature": label})

        trailing_preview = ""
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            iend = data.find(b"IEND")
            if iend != -1 and iend + 8 < len(data):
                trailing_bytes = data[iend + 8 :]
                if trailing_bytes:
                    trailing_preview = trailing_bytes.decode("utf-8", errors="replace")[:500]
        elif data.startswith(b"\xff\xd8\xff"):
            eoi = data.rfind(b"\xff\xd9")
            if eoi != -1 and eoi + 2 < len(data):
                trailing_bytes = data[eoi + 2 :]
                if trailing_bytes:
                    trailing_preview = trailing_bytes.decode("utf-8", errors="replace")[:500]

        ascii_strings = [
            m.decode("ascii", errors="ignore")
            for m in re.findall(rb"[ -~]{6,}", data)
        ]
        flags = []
        for s in ascii_strings:
            for fl in self._FLAG_RE.findall(s):
                if fl not in flags:
                    flags.append(fl)

        payload = {
            "file": str(fpath),
            "size_bytes": len(data),
            "header_type": detected_type,
            "embedded_signatures": embedded_offsets,
            "trailing_data_after_eof": trailing_preview,
            "flags_detected": flags,
            "notable_strings": ascii_strings[-20:],
        }
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, str(fpath)],
            target=str(fpath),
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=6,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalLogParserAdapter(ToolAdapter):
    """Built-in SOC authentication and system log analyzer."""

    name = "internal_log_parser"
    category = "soc"
    description = "Analyze authentication, syslog, and application logs for suspicious patterns"
    kali_package = "builtin"
    is_builtin = True

    _FAILED_RE = re.compile(
        r"(?:failed password|authentication failure|invalid user|failed login|unauthorized)",
        re.IGNORECASE,
    )
    _SUDO_RE = re.compile(r"\bsudo\b.*?(?:COMMAND=|incorrect password)", re.IGNORECASE)
    _IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        log_path_str = target or (arguments[0] if arguments else "")
        validation = engine.validator.validate(self.name, arguments, target=log_path_str, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=log_path_str,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        log_path = Path(log_path_str)
        if not log_path.exists() or not log_path.is_file():
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, log_path_str],
                target=log_path_str,
                executed=False,
                exit_code=1,
                stdout="",
                stderr=f"Log file not found: {log_path_str}",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=f"Log file does not exist: {log_path_str}",
            )

        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        failed_lines: list[str] = []
        sudo_lines: list[str] = []
        ip_counter: Counter[str] = Counter()

        for line in lines:
            if self._FAILED_RE.search(line):
                failed_lines.append(line)
                for ip in self._IP_RE.findall(line):
                    ip_counter[ip] += 1
            if self._SUDO_RE.search(line):
                sudo_lines.append(line)

        summary = {
            "file": str(log_path),
            "total_lines": len(lines),
            "failed_auth_count": len(failed_lines),
            "sudo_event_count": len(sudo_lines),
            "top_source_ips": ip_counter.most_common(10),
            "sample_failed_events": failed_lines[:15],
            "sample_sudo_events": sudo_lines[:10],
        }
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, str(log_path)],
            target=str(log_path),
            executed=True,
            exit_code=0,
            stdout=json.dumps(summary, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=5,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalCTFCryptoAdapter(ToolAdapter):
    """Built-in CTF encoding, cipher, JWT, and hash-type analyzer (no brute-force cracking)."""

    name = "internal_ctf_crypto"
    category = "crypto"
    description = "Decode Base64/Hex/Base32/Binary/ROT13/Caesar/XOR/JWT and identify hash types"
    kali_package = "builtin"
    is_builtin = True

    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)

    @staticmethod
    def _english_score(text: str) -> float:
        if not text:
            return 0.0
        printable = sum(1 for c in text if 32 <= ord(c) <= 126)
        if printable / len(text) < 0.85:
            return 0.0
        common = sum(1 for c in text.lower() if c in "etaoinshrdlu ")
        score = common / len(text)
        if InternalCTFCryptoAdapter._FLAG_RE.search(text):
            score += 5.0
        return score

    @staticmethod
    def _caesar_shift(text: str, shift: int) -> str:
        out: list[str] = []
        for ch in text:
            if "a" <= ch <= "z":
                out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
            elif "A" <= ch <= "Z":
                out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _identify_hash(sample: str) -> list[str]:
        s = sample.strip()
        if s.startswith(("$2a$", "$2b$", "$2y$")):
            return ["bcrypt"]
        if s.startswith("$6$"):
            return ["SHA-512 crypt"]
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            by_len = {32: ["MD5", "NTLM"], 40: ["SHA-1"], 64: ["SHA-256"], 128: ["SHA-512"]}
            return by_len.get(len(s), [f"Hex string ({len(s) * 4}-bit)"])
        return []

    def analyze_text(self, raw_input: str) -> dict[str, Any]:
        import base64
        from urllib.parse import unquote

        sample = (raw_input or "").strip()
        decodings: dict[str, str] = {}
        flags: list[str] = self._FLAG_RE.findall(sample)

        # URL decode
        url_dec = unquote(sample)
        if url_dec != sample:
            decodings["url_decoded"] = url_dec

        # Hex decode
        compact_hex = re.sub(r"\s+", "", sample)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            try:
                hx = bytes.fromhex(compact_hex).decode("utf-8", errors="ignore")
                if hx and sum(1 for c in hx if 32 <= ord(c) <= 126) / len(hx) >= 0.75:
                    decodings["hex_decoded"] = hx
            except ValueError:
                pass

        # Binary (8-bit space/unspaced)
        compact_bin = re.sub(r"\s+", "", sample)
        if len(compact_bin) >= 8 and len(compact_bin) % 8 == 0 and re.fullmatch(r"[01]+", compact_bin):
            chars = [chr(int(compact_bin[i : i + 8], 2)) for i in range(0, len(compact_bin), 8)]
            bin_txt = "".join(chars)
            if sum(1 for c in bin_txt if 32 <= ord(c) <= 126) / len(bin_txt) >= 0.75:
                decodings["binary_decoded"] = bin_txt

        # Base64 / Base32
        if len(sample) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", sample):
            padded = sample + "=" * ((4 - len(sample) % 4) % 4)
            for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
                try:
                    raw_b = fn(padded)
                    txt = raw_b.decode("utf-8", errors="strict")
                    if txt and sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(txt) >= 0.8:
                        decodings[label] = txt
                        break
                except Exception:
                    pass

        if len(sample) >= 8 and re.fullmatch(r"[A-Z2-7=]+", sample):
            try:
                b32 = base64.b32decode(sample).decode("utf-8", errors="strict")
                if b32 and sum(1 for c in b32 if 32 <= ord(c) <= 126) / len(b32) >= 0.8:
                    decodings["base32"] = b32
            except Exception:
                pass

        # JWT header/payload inspection
        if sample.count(".") == 2:
            parts = sample.split(".")
            try:
                hdr = base64.urlsafe_b64decode(parts[0] + "=" * ((4 - len(parts[0]) % 4) % 4)).decode("utf-8")
                pay = base64.urlsafe_b64decode(parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)).decode("utf-8")
                decodings["jwt_header"] = hdr
                decodings["jwt_payload"] = pay
            except Exception:
                pass

        # ROT13 & top Caesar shifts
        rot13 = self._caesar_shift(sample, 13)
        if rot13 != sample:
            decodings["rot13"] = rot13
        ranked_caesar = sorted(
            ((shift, self._caesar_shift(sample, shift)) for shift in range(1, 26)),
            key=lambda item: self._english_score(item[1]),
            reverse=True,
        )
        top_caesar = [
            {"shift": sh, "text": txt}
            for sh, txt in ranked_caesar[:3]
            if self._english_score(txt) > 0.35
        ]

        # Single-byte XOR sweep on hex input
        xor_candidates: list[dict[str, Any]] = []
        if len(compact_hex) >= 8 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            raw_bytes = bytes.fromhex(compact_hex)
            scored_xor = []
            for key in range(1, 256):
                xtxt = "".join(chr(b ^ key) for b in raw_bytes)
                sc = self._english_score(xtxt)
                if sc > 0.45:
                    scored_xor.append((sc, key, xtxt))
            scored_xor.sort(reverse=True)
            xor_candidates = [{"key_hex": hex(k), "text": t} for _, k, t in scored_xor[:3]]

        for val in [*decodings.values(), *(c["text"] for c in top_caesar), *(x["text"] for x in xor_candidates)]:
            for f in self._FLAG_RE.findall(str(val)):
                if f not in flags:
                    flags.append(f)

        return {
            "input_preview": sample[:200],
            "hash_types": self._identify_hash(sample),
            "decodings": decodings,
            "caesar_candidates": top_caesar,
            "xor_candidates": xor_candidates,
            "flags_detected": flags,
        }

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        validation = engine.validator.validate(self.name, arguments, target=target, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        raw_arg = " ".join(arguments).strip() or (target or "")
        candidate_file = Path(raw_arg)
        if candidate_file.exists() and candidate_file.is_file():
            raw_arg = candidate_file.read_text(encoding="utf-8", errors="replace")[:8192]

        payload = self.analyze_text(raw_arg)
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, *arguments],
            target=target or "ctf-crypto",
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=4,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalCTFStegoAdapter(ToolAdapter):
    """Built-in static CTF file/stego inspector for magic headers, appended data, and flags."""

    name = "internal_ctf_stego"
    category = "forensics"
    description = "Inspect magic headers, embedded signatures, PNG chunks, trailing bytes, and flag patterns"
    kali_package = "builtin"
    is_builtin = True

    _SIGNATURES: tuple[tuple[bytes, str], ...] = (
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF87a", "GIF87a image"),
        (b"GIF89a", "GIF89a image"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"%PDF-", "PDF document"),
        (b"\x7fELF", "ELF executable"),
        (b"\xd4\xc3\xb2\xa1", "PCAP capture"),
        (b"\n\r\r\n", "PCAPNG capture"),
    )
    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        file_arg = target or (arguments[0] if arguments else "")
        validation = engine.validator.validate(self.name, arguments, target=file_arg, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=file_arg,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        fpath = Path(file_arg)
        if not fpath.exists() or not fpath.is_file():
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, file_arg],
                target=file_arg,
                executed=False,
                exit_code=1,
                stdout="",
                stderr=f"File not found: {file_arg}",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=f"File does not exist: {file_arg}",
            )

        data = fpath.read_bytes()
        detected_type = "Unknown binary/data"
        for magic, label in self._SIGNATURES:
            if data.startswith(magic):
                detected_type = label
                break

        embedded_offsets: list[dict[str, Any]] = []
        for magic, label in self._SIGNATURES:
            pos = data.find(magic, 1)
            if pos != -1:
                embedded_offsets.append({"offset": pos, "signature": label})

        trailing_preview = ""
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            iend = data.find(b"IEND")
            if iend != -1 and iend + 8 < len(data):
                trailing_bytes = data[iend + 8 :]
                if trailing_bytes:
                    trailing_preview = trailing_bytes.decode("utf-8", errors="replace")[:500]
        elif data.startswith(b"\xff\xd8\xff"):
            eoi = data.rfind(b"\xff\xd9")
            if eoi != -1 and eoi + 2 < len(data):
                trailing_bytes = data[eoi + 2 :]
                if trailing_bytes:
                    trailing_preview = trailing_bytes.decode("utf-8", errors="replace")[:500]

        ascii_strings = [
            m.decode("ascii", errors="ignore")
            for m in re.findall(rb"[ -~]{6,}", data)
        ]
        flags = []
        for s in ascii_strings:
            for fl in self._FLAG_RE.findall(s):
                if fl not in flags:
                    flags.append(fl)

        payload = {
            "file": str(fpath),
            "size_bytes": len(data),
            "header_type": detected_type,
            "embedded_signatures": embedded_offsets,
            "trailing_data_after_eof": trailing_preview,
            "flags_detected": flags,
            "notable_strings": ascii_strings[-20:],
        }
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, str(fpath)],
            target=str(fpath),
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=6,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalNetInfoAdapter(ToolAdapter):
    """Built-in read-only local host network, interface, subnet, gateway, and socket inspector."""

    name = "internal_netinfo"
    category = "network"
    description = "Inspect local connected network interfaces, subnets, default gateway, and listening ports"
    kali_package = "builtin"
    is_builtin = True

    @staticmethod
    def _run_readonly(argv: list[str], timeout_s: int = 8) -> tuple[int, str]:
        exe = shutil.which(argv[0])
        if not exe:
            return -1, ""
        try:
            proc = subprocess.run(
                [exe, *argv[1:]],
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            return proc.returncode, proc.stdout or ""
        except Exception:
            return -1, ""

    def _collect_linux(self) -> dict[str, Any]:
        interfaces: list[dict[str, Any]] = []
        subnets: list[str] = []
        gateways: list[str] = []
        active_connections: list[str] = []
        wifi_connections: list[dict[str, str]] = []
        listening_ports: list[str] = []

        rc_addr, out_addr = self._run_readonly(["ip", "-j", "addr"])
        if rc_addr == 0 and out_addr.strip():
            try:
                for iface in json.loads(out_addr):
                    addrs = []
                    for a in iface.get("addr_info", []):
                        local_ip = a.get("local")
                        prefix = a.get("prefixlen")
                        if local_ip and prefix is not None:
                            cidr = f"{local_ip}/{prefix}"
                            addrs.append(cidr)
                            if a.get("family") == "inet" and not local_ip.startswith("127."):
                                try:
                                    net = str(ipaddress.ip_network(cidr, strict=False))
                                    if net not in subnets:
                                        subnets.append(net)
                                except ValueError:
                                    pass
                    if addrs or iface.get("operstate") == "UP":
                        interfaces.append(
                            {
                                "name": iface.get("ifname", ""),
                                "state": iface.get("operstate", ""),
                                "addresses": addrs,
                            }
                        )
            except json.JSONDecodeError:
                pass

        rc_rt, out_rt = self._run_readonly(["ip", "-j", "route"])
        if rc_rt == 0 and out_rt.strip():
            try:
                for rt in json.loads(out_rt):
                    if rt.get("dst") == "default" and rt.get("gateway"):
                        gw = f"{rt['gateway']} via {rt.get('dev', '')}".strip()
                        if gw not in gateways:
                            gateways.append(gw)
            except json.JSONDecodeError:
                pass

        rc_nm, out_nm = self._run_readonly(["nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"])
        if rc_nm == 0 and out_nm.strip():
            active_connections = [line.strip() for line in out_nm.splitlines() if line.strip()]

        # Active Wi-Fi inspection via nmcli, iwgetid, or iw
        rc_wifi, out_wifi = self._run_readonly(
            ["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SIGNAL,SECURITY,DEVICE", "dev", "wifi"]
        )
        if rc_wifi == 0 and out_wifi.strip():
            for line in out_wifi.splitlines():
                if line.startswith("yes:"):
                    parts = line.split(":")
                    wifi_connections.append(
                        {
                            "ssid": parts[1] if len(parts) > 1 else "",
                            "signal": parts[3] if len(parts) > 3 else "",
                            "security": parts[4] if len(parts) > 4 else "",
                            "device": parts[5] if len(parts) > 5 else "",
                        }
                    )
        if not wifi_connections:
            rc_iwg, out_iwg = self._run_readonly(["iwgetid", "-r"])
            if rc_iwg == 0 and out_iwg.strip():
                wifi_connections.append({"ssid": out_iwg.strip(), "source": "iwgetid"})

        has_wireless_iface = any(
            str(i.get("name", "")).startswith(("wl", "wlan", "ath", "ra")) for i in interfaces
        )
        if wifi_connections:
            wifi_status = f"Connected to Wi-Fi: {', '.join(w.get('ssid', 'unknown') for w in wifi_connections)}"
        elif has_wireless_iface:
            wifi_status = "Wireless interface detected, but no Wi-Fi SSID is currently associated."
        else:
            wifi_status = (
                "No wireless interface detected on this Linux host "
                "(inside a VM, Kali typically uses virtual Ethernet like eth0 bridged to host Wi-Fi)."
            )

        rc_ss, out_ss = self._run_readonly(["ss", "-tuln"])
        if rc_ss == 0 and out_ss.strip():
            listening_ports = [line.strip() for line in out_ss.splitlines()[1:30] if line.strip()]

        return {
            "platform": sys.platform,
            "hostname": socket.gethostname(),
            "interfaces": interfaces,
            "connected_subnets": subnets,
            "default_gateways": gateways,
            "active_connections": active_connections,
            "wifi_connections": wifi_connections,
            "wifi_status": wifi_status,
            "listening_ports": listening_ports,
        }

    def _collect_windows(self) -> dict[str, Any]:
        interfaces: list[dict[str, Any]] = []
        subnets: list[str] = []
        gateways: list[str] = []
        active_connections: list[str] = []
        wifi_connections: list[dict[str, str]] = []
        listening_ports: list[str] = []

        rc_ip, out_ip = self._run_readonly(["ipconfig"])
        if rc_ip == 0 and out_ip.strip():
            current_name = ""
            current_ips: list[str] = []
            current_mask = ""
            for raw in out_ip.splitlines():
                line = raw.rstrip()
                if line and not line.startswith(" ") and ":" in line:
                    if current_name and current_ips:
                        interfaces.append({"name": current_name, "state": "UP", "addresses": current_ips})
                    current_name = line.rstrip(":")
                    current_ips = []
                    current_mask = ""
                    continue
                if "IPv4 Address" in line and ":" in line:
                    ip_val = line.split(":", 1)[1].strip().replace("(Preferred)", "").strip()
                    current_ips.append(ip_val)
                elif "Subnet Mask" in line and ":" in line:
                    current_mask = line.split(":", 1)[1].strip()
                    if current_ips and current_mask:
                        try:
                            net = str(ipaddress.ip_network(f"{current_ips[-1]}/{current_mask}", strict=False))
                            if net not in subnets:
                                subnets.append(net)
                        except ValueError:
                            pass
                elif "Default Gateway" in line and ":" in line:
                    gw = line.split(":", 1)[1].strip()
                    if gw and gw not in gateways:
                        gateways.append(gw)
            if current_name and current_ips:
                interfaces.append({"name": current_name, "state": "UP", "addresses": current_ips})

        rc_wlan, out_wlan = self._run_readonly(["netsh", "wlan", "show", "interfaces"])
        if rc_wlan == 0 and out_wlan.strip():
            cur_wifi: dict[str, str] = {}
            for raw in out_wlan.splitlines():
                if ":" not in raw:
                    continue
                k, v = raw.split(":", 1)
                key = k.strip().lower()
                val = v.strip()
                if key == "name":
                    if cur_wifi.get("ssid"):
                        wifi_connections.append(cur_wifi)
                    cur_wifi = {"interface": val}
                elif key == "state":
                    cur_wifi["state"] = val
                elif key == "ssid":
                    cur_wifi["ssid"] = val
                elif key == "bssid":
                    cur_wifi["bssid"] = val
                elif key == "authentication":
                    cur_wifi["security"] = val
                elif key == "signal":
                    cur_wifi["signal"] = val
            if cur_wifi.get("ssid") and cur_wifi.get("state", "").lower() == "connected":
                wifi_connections.append(cur_wifi)
            for w in wifi_connections:
                active_connections.append(f"{w.get('ssid')} (wifi:{w.get('interface', 'wlan')})")

        wifi_status = (
            f"Connected to Wi-Fi: {', '.join(w.get('ssid', '') for w in wifi_connections)}"
            if wifi_connections
            else "No active Wi-Fi connection detected."
        )

        rc_ns, out_ns = self._run_readonly(["netstat", "-an"])
        if rc_ns == 0 and out_ns.strip():
            listening_ports = [
                line.strip()
                for line in out_ns.splitlines()
                if "LISTENING" in line.upper()
            ][:25]

        return {
            "platform": sys.platform,
            "hostname": socket.gethostname(),
            "interfaces": interfaces,
            "connected_subnets": subnets,
            "default_gateways": gateways,
            "active_connections": active_connections,
            "wifi_connections": wifi_connections,
            "wifi_status": wifi_status,
            "listening_ports": listening_ports,
        }

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        validation = engine.validator.validate(self.name, arguments, target=target, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        payload = self._collect_windows() if sys.platform == "win32" else self._collect_linux()
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, *(arguments or ["local"])],
            target=target or "local-system",
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=10,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalCTFCryptoAdapter(ToolAdapter):
    """Built-in CTF encoding, cipher, JWT, and hash-type analyzer (no brute-force cracking)."""

    name = "internal_ctf_crypto"
    category = "crypto"
    description = "Decode Base64/Hex/Base32/Binary/ROT13/Caesar/XOR/JWT and identify hash types"
    kali_package = "builtin"
    is_builtin = True

    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)

    @staticmethod
    def _english_score(text: str) -> float:
        if not text:
            return 0.0
        printable = sum(1 for c in text if 32 <= ord(c) <= 126)
        if printable / len(text) < 0.85:
            return 0.0
        common = sum(1 for c in text.lower() if c in "etaoinshrdlu ")
        score = common / len(text)
        if InternalCTFCryptoAdapter._FLAG_RE.search(text):
            score += 5.0
        return score

    @staticmethod
    def _caesar_shift(text: str, shift: int) -> str:
        out: list[str] = []
        for ch in text:
            if "a" <= ch <= "z":
                out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
            elif "A" <= ch <= "Z":
                out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _identify_hash(sample: str) -> list[str]:
        s = sample.strip()
        if s.startswith(("$2a$", "$2b$", "$2y$")):
            return ["bcrypt"]
        if s.startswith("$6$"):
            return ["SHA-512 crypt"]
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            by_len = {32: ["MD5", "NTLM"], 40: ["SHA-1"], 64: ["SHA-256"], 128: ["SHA-512"]}
            return by_len.get(len(s), [f"Hex string ({len(s) * 4}-bit)"])
        return []

    def analyze_text(self, raw_input: str) -> dict[str, Any]:
        import base64
        from urllib.parse import unquote

        sample = (raw_input or "").strip()
        decodings: dict[str, str] = {}
        flags: list[str] = self._FLAG_RE.findall(sample)

        # URL decode
        url_dec = unquote(sample)
        if url_dec != sample:
            decodings["url_decoded"] = url_dec

        # Hex decode
        compact_hex = re.sub(r"\s+", "", sample)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            try:
                hx = bytes.fromhex(compact_hex).decode("utf-8", errors="ignore")
                if hx and sum(1 for c in hx if 32 <= ord(c) <= 126) / len(hx) >= 0.75:
                    decodings["hex_decoded"] = hx
            except ValueError:
                pass

        # Binary (8-bit space/unspaced)
        compact_bin = re.sub(r"\s+", "", sample)
        if len(compact_bin) >= 8 and len(compact_bin) % 8 == 0 and re.fullmatch(r"[01]+", compact_bin):
            chars = [chr(int(compact_bin[i : i + 8], 2)) for i in range(0, len(compact_bin), 8)]
            bin_txt = "".join(chars)
            if sum(1 for c in bin_txt if 32 <= ord(c) <= 126) / len(bin_txt) >= 0.75:
                decodings["binary_decoded"] = bin_txt

        # Base64 / Base32
        if len(sample) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", sample):
            padded = sample + "=" * ((4 - len(sample) % 4) % 4)
            for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
                try:
                    raw_b = fn(padded)
                    txt = raw_b.decode("utf-8", errors="strict")
                    if txt and sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(txt) >= 0.8:
                        decodings[label] = txt
                        break
                except Exception:
                    pass

        if len(sample) >= 8 and re.fullmatch(r"[A-Z2-7=]+", sample):
            try:
                b32 = base64.b32decode(sample).decode("utf-8", errors="strict")
                if b32 and sum(1 for c in b32 if 32 <= ord(c) <= 126) / len(b32) >= 0.8:
                    decodings["base32"] = b32
            except Exception:
                pass

        # JWT header/payload inspection
        if sample.count(".") == 2:
            parts = sample.split(".")
            try:
                hdr = base64.urlsafe_b64decode(parts[0] + "=" * ((4 - len(parts[0]) % 4) % 4)).decode("utf-8")
                pay = base64.urlsafe_b64decode(parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)).decode("utf-8")
                decodings["jwt_header"] = hdr
                decodings["jwt_payload"] = pay
            except Exception:
                pass

        # ROT13 & top Caesar shifts
        rot13 = self._caesar_shift(sample, 13)
        if rot13 != sample:
            decodings["rot13"] = rot13
        ranked_caesar = sorted(
            ((shift, self._caesar_shift(sample, shift)) for shift in range(1, 26)),
            key=lambda item: self._english_score(item[1]),
            reverse=True,
        )
        top_caesar = [
            {"shift": sh, "text": txt}
            for sh, txt in ranked_caesar[:3]
            if self._english_score(txt) > 0.35
        ]

        # Single-byte XOR sweep on hex input
        xor_candidates: list[dict[str, Any]] = []
        if len(compact_hex) >= 8 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            raw_bytes = bytes.fromhex(compact_hex)
            scored_xor = []
            for key in range(1, 256):
                xtxt = "".join(chr(b ^ key) for b in raw_bytes)
                sc = self._english_score(xtxt)
                if sc > 0.45:
                    scored_xor.append((sc, key, xtxt))
            scored_xor.sort(reverse=True)
            xor_candidates = [{"key_hex": hex(k), "text": t} for _, k, t in scored_xor[:3]]

        for val in [*decodings.values(), *(c["text"] for c in top_caesar), *(x["text"] for x in xor_candidates)]:
            for f in self._FLAG_RE.findall(str(val)):
                if f not in flags:
                    flags.append(f)

        return {
            "input_preview": sample[:200],
            "hash_types": self._identify_hash(sample),
            "decodings": decodings,
            "caesar_candidates": top_caesar,
            "xor_candidates": xor_candidates,
            "flags_detected": flags,
        }

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        validation = engine.validator.validate(self.name, arguments, target=target, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        raw_arg = " ".join(arguments).strip() or (target or "")
        candidate_file = Path(raw_arg)
        if candidate_file.exists() and candidate_file.is_file():
            raw_arg = candidate_file.read_text(encoding="utf-8", errors="replace")[:8192]

        payload = self.analyze_text(raw_arg)
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, *arguments],
            target=target or "ctf-crypto",
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=4,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalCTFStegoAdapter(ToolAdapter):
    """Built-in static CTF file/stego inspector for magic headers, appended data, and flags."""

    name = "internal_ctf_stego"
    category = "forensics"
    description = "Inspect magic headers, embedded signatures, PNG chunks, trailing bytes, and flag patterns"
    kali_package = "builtin"
    is_builtin = True

    _SIGNATURES: tuple[tuple[bytes, str], ...] = (
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF87a", "GIF87a image"),
        (b"GIF89a", "GIF89a image"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"%PDF-", "PDF document"),
        (b"\x7fELF", "ELF executable"),
        (b"\xd4\xc3\xb2\xa1", "PCAP capture"),
        (b"\n\r\r\n", "PCAPNG capture"),
    )
    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        file_arg = target or (arguments[0] if arguments else "")
        validation = engine.validator.validate(self.name, arguments, target=file_arg, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=file_arg,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        fpath = Path(file_arg)
        if not fpath.exists() or not fpath.is_file():
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, file_arg],
                target=file_arg,
                executed=False,
                exit_code=1,
                stdout="",
                stderr=f"File not found: {file_arg}",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=f"File does not exist: {file_arg}",
            )

        data = fpath.read_bytes()
        detected_type = "Unknown binary/data"
        for magic, label in self._SIGNATURES:
            if data.startswith(magic):
                detected_type = label
                break

        embedded_offsets: list[dict[str, Any]] = []
        for magic, label in self._SIGNATURES:
            pos = data.find(magic, 1)
            if pos != -1:
                embedded_offsets.append({"offset": pos, "signature": label})

        trailing_preview = ""
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            iend = data.find(b"IEND")
            if iend != -1 and iend + 8 < len(data):
                trailing_bytes = data[iend + 8 :]
                if trailing_bytes:
                    trailing_preview = trailing_bytes.decode("utf-8", errors="replace")[:500]
        elif data.startswith(b"\xff\xd8\xff"):
            eoi = data.rfind(b"\xff\xd9")
            if eoi != -1 and eoi + 2 < len(data):
                trailing_bytes = data[eoi + 2 :]
                if trailing_bytes:
                    trailing_preview = trailing_bytes.decode("utf-8", errors="replace")[:500]

        ascii_strings = [
            m.decode("ascii", errors="ignore")
            for m in re.findall(rb"[ -~]{6,}", data)
        ]
        flags = []
        for s in ascii_strings:
            for fl in self._FLAG_RE.findall(s):
                if fl not in flags:
                    flags.append(fl)

        payload = {
            "file": str(fpath),
            "size_bytes": len(data),
            "header_type": detected_type,
            "embedded_signatures": embedded_offsets,
            "trailing_data_after_eof": trailing_preview,
            "flags_detected": flags,
            "notable_strings": ascii_strings[-20:],
        }
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, str(fpath)],
            target=str(fpath),
            executed=True,
            exit_code=0,
            stdout=json.dumps(payload, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=6,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}
