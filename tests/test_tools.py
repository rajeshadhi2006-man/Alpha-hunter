"""Tests for security tool adapters, execution engine, timeouts, and output parsing."""

from __future__ import annotations

import json
import sys
from unittest.mock import patch

from core.command_engine import CommandExecutionEngine
from core.command_validator import ALLOWED_TOOLS, CommandValidator
from core.scope_manager import ScopeManager
from tools.exiftool import ExifToolAdapter
from tools.gobuster import GobusterAdapter
from tools.nikto import NiktoAdapter
from tools.nmap import NmapAdapter
from tools.nuclei import NucleiAdapter
from tools.registry import ToolRegistry
from tools.system_tools import (
    InternalCTFCryptoAdapter,
    InternalCTFStegoAdapter,
    InternalHTTPAdapter,
    InternalLogParserAdapter,
    InternalNetInfoAdapter,
)
from tools.whatweb import WhatWebAdapter


def test_registry_initializes_all_adapters() -> None:
    registry = ToolRegistry()
    summary = registry.availability_summary()
    for required in ("nmap", "whatweb", "nuclei", "nikto", "gobuster", "tshark", "exiftool", "internal_http", "internal_log_parser"):
        assert required in summary
    assert summary["internal_http"]["installed"] is True
    assert summary["internal_log_parser"]["installed"] is True


def test_nmap_output_parsing() -> None:
    sample = """
Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for 192.168.1.10
Host is up (0.0020s latency).
PORT    STATE SERVICE VERSION
22/tcp  open  ssh     OpenSSH 8.9p1 Ubuntu
80/tcp  open  http    Apache httpd 2.4.52
443/tcp closed https
OS details: Linux 5.15
"""
    parsed = NmapAdapter().parse_output(sample)
    assert parsed["host_up"] is True
    assert len(parsed["open_ports"]) == 2
    assert parsed["open_ports"][0]["port"] == "22"
    assert parsed["open_ports"][1]["service"] == "http"
    assert "Linux 5.15" in parsed["os_guesses"]


def test_web_and_forensic_parsers() -> None:
    nuclei_out = json.dumps({
        "template-id": "http-missing-csp",
        "matched-at": "https://lab.local",
        "info": {"name": "Missing CSP", "severity": "info", "description": "No CSP header"},
    })
    assert NucleiAdapter().parse_output(nuclei_out)["matches"][0]["template_id"] == "http-missing-csp"

    nikto_out = "+ Target IP: 192.168.1.10\n+ The anti-clickjacking X-Frame-Options header is not present.\n"
    assert len(NiktoAdapter().parse_output(nikto_out)["findings"]) == 1

    gobuster_out = "/admin                (Status: 403) [Size: 277]\n/login                (Status: 200) [Size: 1024]\n"
    assert len(GobusterAdapter().parse_output(gobuster_out)["discovered_paths"]) == 2

    whatweb_out = "http://lab.local [200 OK] [Apache[2.4.52]] [HTML5]\n"
    assert "200 OK" in WhatWebAdapter().parse_output(whatweb_out)["technologies"]

    exif_out = "File Name : test.png\nComment : secret_clue\n"
    assert exif_out and ExifToolAdapter().parse_output(exif_out)["notable_tags"] == ["Comment: secret_clue"]


def test_execution_blocked_without_approval(tmp_path) -> None:
    log_file = tmp_path / "auth.log"
    log_file.write_text("Failed password for root from 192.168.1.99\n", encoding="utf-8")

    scope = ScopeManager(pre_authorized=[str(log_file)])
    validator = CommandValidator(scope)
    engine = CommandExecutionEngine(validator)

    res = InternalLogParserAdapter().execute(engine, [str(log_file)], target=str(log_file), approved=False)
    assert res.executed is False
    assert "approval" in res.error_message.lower()


def test_internal_log_parser_real_execution(tmp_path) -> None:
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            [
                "Dec 25 10:00:01 lab sshd[101]: Failed password for invalid user admin from 192.168.1.99 port 51234 ssh2",
                "Dec 25 10:00:02 lab sshd[102]: Failed password for root from 192.168.1.99 port 51235 ssh2",
                "Dec 25 10:00:05 lab sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow",
            ]
        ),
        encoding="utf-8",
    )
    scope = ScopeManager(pre_authorized=[str(log_file)])
    validator = CommandValidator(scope)
    engine = CommandExecutionEngine(validator)

    adapter = InternalLogParserAdapter()
    res = adapter.execute(engine, [str(log_file)], target=str(log_file), approved=True)
    assert res.executed is True
    assert res.exit_code == 0
    parsed = adapter.parse_output(res.stdout)
    assert parsed["failed_auth_count"] == 2
    assert parsed["sudo_event_count"] == 1
    assert parsed["top_source_ips"][0] == ["192.168.1.99", 2]


def test_execution_engine_timeout_and_output_cap() -> None:
    from unittest.mock import MagicMock
    from core.command_validator import ValidationResult

    scope = ScopeManager(pre_authorized=["192.168.1.10"])
    validator = CommandValidator(scope)
    validator.validate = MagicMock(
        return_value=ValidationResult(
            valid=True,
            reason="ok",
            tool_name="nmap",
            executable_path=sys.executable,
            normalized_argv=[sys.executable, "-c", "import time; time.sleep(3)"],
        )
    )
    engine = CommandExecutionEngine(validator, default_timeout=1, max_output_bytes=120)

    # Test real subprocess timeout
    timeout_res = engine.execute("nmap", ["-c", "import time; time.sleep(3)"], target="192.168.1.10", approved=True, timeout=1)
    assert timeout_res.timed_out is True

    # Test real subprocess output size cap
    validator.validate.return_value = ValidationResult(
        valid=True,
        reason="ok",
        tool_name="nmap",
        executable_path=sys.executable,
        normalized_argv=[sys.executable, "-c", "print('A' * 500)"],
    )
    cap_res = engine.execute("nmap", ["-c", "print('A' * 500)"], target="192.168.1.10", approved=True, timeout=5)
    assert cap_res.executed is True
    assert cap_res.truncated is True
    assert "TRUNCATED" in cap_res.stdout


def test_internal_http_adapter_mocked() -> None:
    scope = ScopeManager(pre_authorized=["https://lab.local"])
    validator = CommandValidator(scope)
    engine = CommandExecutionEngine(validator)

    class FakeResp:
        url = "https://lab.local"
        status_code = 200
        headers = {"Server": "nginx/1.24.0", "X-Content-Type-Options": "nosniff"}

        class elapsed:
            @staticmethod
            def total_seconds() -> float:
                return 0.05

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            return FakeResp()

    with patch("tools.system_tools.httpx.Client", FakeClient):
        adapter = InternalHTTPAdapter()
        res = adapter.execute(engine, ["https://lab.local"], target="https://lab.local", approved=True)
        assert res.executed is True
        parsed = adapter.parse_output(res.stdout)
        assert "content-security-policy" in parsed["missing_security_headers"]
        assert parsed["information_disclosure_headers"]["server"] == "nginx/1.24.0"


def test_internal_netinfo_adapter_approval_and_execution() -> None:
    scope = ScopeManager()
    validator = CommandValidator(scope)
    engine = CommandExecutionEngine(validator)
    adapter = InternalNetInfoAdapter()

    blocked = adapter.execute(engine, ["local"], approved=False)
    assert blocked.executed is False

    res = adapter.execute(engine, ["local"], approved=True)
    assert res.executed is True
    assert res.exit_code == 0
    parsed = adapter.parse_output(res.stdout)
    assert parsed["tool"] == "internal_netinfo"
    assert "hostname" in parsed
    assert isinstance(parsed["interfaces"], list)
    assert isinstance(parsed["wifi_connections"], list)
    assert "wifi_status" in parsed


def test_internal_ctf_crypto_and_stego_adapters(tmp_path) -> None:
    import base64

    scope = ScopeManager()
    validator = CommandValidator(scope)
    engine = CommandExecutionEngine(validator)

    # Crypto decoding: Base64 + flag detection
    b64_flag = base64.b64encode(b"CTF{decoded_base64_flag}").decode("ascii")
    crypto_adapter = InternalCTFCryptoAdapter()
    c_res = crypto_adapter.execute(engine, [b64_flag], approved=True)
    assert c_res.executed is True
    c_parsed = crypto_adapter.parse_output(c_res.stdout)
    assert c_parsed["decodings"]["base64"] == "CTF{decoded_base64_flag}"
    assert "CTF{decoded_base64_flag}" in c_parsed["flags_detected"]

    # Stego file inspection: PNG with trailing flag after IEND
    img_path = tmp_path / "challenge.png"
    img_path.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x00IEND\xaeB`\x82FLAG{trailing_png_clue}")
    scope.add_target(str(img_path))
    stego_adapter = InternalCTFStegoAdapter()
    s_res = stego_adapter.execute(engine, [str(img_path)], target=str(img_path), approved=True)
    assert s_res.executed is True
    s_parsed = stego_adapter.parse_output(s_res.stdout)
    assert s_parsed["header_type"] == "PNG image"
    assert "FLAG{trailing_png_clue}" in s_parsed["trailing_data_after_eof"]
    assert "FLAG{trailing_png_clue}" in s_parsed["flags_detected"]


def test_advanced_ctf_crypto_multilayer_xor_rsa_and_blocks() -> None:
    import base64

    adapter = InternalCTFCryptoAdapter()

    # 1. Multi-layer recursive decode: Base64(Hex("CTF{multi_layer}"))
    layer1 = b"CTF{multi_layer}".hex().encode("ascii")
    layer2 = base64.b64encode(layer1).decode("ascii")
    res_multi = adapter.analyze_text(layer2)
    assert "CTF{multi_layer}" in res_multi["flags_detected"]
    assert "base64 -> hex" in res_multi["decodings"]

    # 2. Repeating-key XOR recovery
    pt = b"The secret flag is CTF{repeating_xor_key_ok} inside challenge"
    key = b"KEY"
    ct_hex = bytes(b ^ key[i % len(key)] for i, b in enumerate(pt)).hex()
    res_xor = adapter.analyze_text(ct_hex)
    assert "CTF{repeating_xor_key_ok}" in res_xor["flags_detected"]
    assert any(c["key_ascii"] == "KEY" for c in res_xor["repeating_xor_candidates"])

    # 3. RSA small-e (e=3) unpadded integer root attack (m^3 < n)
    p, q, e = 10**80 + 13, 10**80 + 117, 3
    n = p * q
    m_int = int.from_bytes(b"CTF{rsa_e3_root}", "big")
    assert m_int**e < n
    c_int = pow(m_int, e, n)
    res_rsa = adapter.analyze_text(f"n={n} e={e} c={c_int}")
    assert res_rsa["rsa_analysis"]["recovered_plaintext"] == "CTF{rsa_e3_root}"
    assert "CTF{rsa_e3_root}" in res_rsa["flags_detected"]

    # 4. 64-bit hex block & entropy diagnostics
    blocks = "8f0d1c2a7b9e4d6f 3a1b0c8e5f2d7a91 c4e8b10f6d3a2c79 5e0d9b4f1a8c7d32"
    res_blk = adapter.analyze_text(blocks)
    assert res_blk["block_diagnostics"]["hex_block_count"] == 4
    assert res_blk["block_diagnostics"]["block_sizes_bits"] == [64]
    assert res_blk["block_diagnostics"]["total_bits"] == 256
