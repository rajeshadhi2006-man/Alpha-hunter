"""Additional Kali security tool adapters and built-in Python analyzers."""

from __future__ import annotations

import ipaddress
import json
import math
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
    """Competition-grade CTF cryptanalysis, multi-layer decoding, XOR, block, and RSA analyzer."""

    name = "internal_ctf_crypto"
    category = "crypto"
    description = (
        "Multi-layer decoding (Base64/32/58/85/Hex/Bin/Morse), classical ciphers, "
        "single & repeating-key XOR, RSA attacks (small-e/Fermat/Wiener), and block/entropy diagnostics"
    )
    kali_package = "builtin"
    is_builtin = True

    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)
    _MORSE_MAP = {
        ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
        "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
        "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
        "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
        "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
        "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
        "---..": "8", "----.": "9",
    }
    _B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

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
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        total = len(data)
        return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)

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
    def _atbash(text: str) -> str:
        out: list[str] = []
        for ch in text:
            if "a" <= ch <= "z":
                out.append(chr(122 - (ord(ch) - 97)))
            elif "A" <= ch <= "Z":
                out.append(chr(90 - (ord(ch) - 65)))
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _rail_fence_decode(cipher: str, rails: int) -> str:
        if rails < 2 or rails >= len(cipher):
            return cipher
        pattern: list[int] = []
        rail, step = 0, 1
        for _ in cipher:
            pattern.append(rail)
            if rail == 0:
                step = 1
            elif rail == rails - 1:
                step = -1
            rail += step
        indices = sorted(range(len(cipher)), key=lambda i: pattern[i])
        result = [""] * len(cipher)
        for idx, ch in zip(indices, cipher):
            result[idx] = ch
        return "".join(result)

    @staticmethod
    def _identify_hash(sample: str) -> list[str]:
        s = sample.strip()
        if s.startswith(("$2a$", "$2b$", "$2y$")):
            return ["bcrypt"]
        if s.startswith("$6$"):
            return ["SHA-512 crypt"]
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            by_len = {
                16: ["64-bit block / Half-MD5 / DES / TEA / XTEA / SipHash"],
                32: ["MD5", "NTLM", "128-bit AES/MD5 block"],
                40: ["SHA-1", "RIPEMD-160"],
                64: ["SHA-256", "256-bit ciphertext / 4x64-bit blocks"],
                128: ["SHA-512"],
            }
            return by_len.get(len(s), [f"Hex string ({len(s) * 4}-bit)"])
        return []

    @classmethod
    def _try_single_decode(cls, sample: str) -> list[tuple[str, str]]:
        import base64
        from urllib.parse import unquote

        results: list[tuple[str, str]] = []
        s = sample.strip()
        if not s:
            return results

        def _is_readable(txt: str, min_ratio: float = 0.8) -> bool:
            return bool(txt) and sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(txt) >= min_ratio

        url_dec = unquote(s)
        if url_dec != s and _is_readable(url_dec):
            results.append(("url", url_dec))

        compact_hex = re.sub(r"\s+", "", s)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            try:
                hx = bytes.fromhex(compact_hex).decode("utf-8", errors="strict")
                if _is_readable(hx):
                    results.append(("hex", hx))
            except Exception:
                pass

        compact_bin = re.sub(r"\s+", "", s)
        if len(compact_bin) >= 8 and len(compact_bin) % 8 == 0 and re.fullmatch(r"[01]+", compact_bin):
            bin_txt = "".join(chr(int(compact_bin[i : i + 8], 2)) for i in range(0, len(compact_bin), 8))
            if _is_readable(bin_txt):
                results.append(("binary", bin_txt))

        # Decimal ASCII (e.g. "67 84 70 123 ...")
        dec_tokens = s.split()
        if len(dec_tokens) >= 4 and all(t.isdigit() and 9 <= int(t) <= 126 for t in dec_tokens):
            dec_txt = "".join(chr(int(t)) for t in dec_tokens)
            if _is_readable(dec_txt):
                results.append(("decimal_ascii", dec_txt))

        # Morse code
        if all(c in ".-/ \t" for c in s) and "." in s and "-" in s:
            morse_words = []
            for word in re.split(r"\s*/\s*|\s{2,}", s):
                morse_words.append("".join(cls._MORSE_MAP.get(tok, "?") for tok in word.split()))
            morse_txt = " ".join(w for w in morse_words if w)
            if morse_txt and "?" not in morse_txt:
                results.append(("morse", morse_txt))

        if len(s) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
            padded = s + "=" * ((4 - len(s) % 4) % 4)
            for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
                try:
                    txt = fn(padded).decode("utf-8", errors="strict")
                    if _is_readable(txt):
                        results.append((label, txt))
                        break
                except Exception:
                    pass

        if len(s) >= 8 and re.fullmatch(r"[A-Z2-7=]+", s):
            try:
                b32 = base64.b32decode(s).decode("utf-8", errors="strict")
                if _is_readable(b32):
                    results.append(("base32", b32))
            except Exception:
                pass

        # Base85 / ASCII85
        if len(s) >= 5 and all(33 <= ord(c) <= 117 for c in s):
            for label, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
                try:
                    b85 = fn(s).decode("utf-8", errors="strict")
                    if _is_readable(b85):
                        results.append((label, b85))
                        break
                except Exception:
                    pass

        # Base58
        if len(s) >= 6 and all(c in cls._B58_ALPHABET for c in s):
            try:
                num = 0
                for ch in s:
                    num = num * 58 + cls._B58_ALPHABET.index(ch)
                b58_bytes = num.to_bytes((num.bit_length() + 7) // 8, "big")
                b58_txt = b58_bytes.decode("utf-8", errors="strict")
                if _is_readable(b58_txt, 0.9):
                    results.append(("base58", b58_txt))
            except Exception:
                pass

        return results

    @classmethod
    def _recursive_decode(cls, sample: str, max_depth: int = 4) -> list[dict[str, str]]:
        chains: list[dict[str, str]] = []
        queue: list[tuple[str, list[str]]] = [(sample, [])]
        visited: set[str] = {sample}
        while queue and len(chains) < 12:
            cur, path = queue.pop(0)
            if len(path) >= max_depth:
                continue
            for method, decoded in cls._try_single_decode(cur):
                if decoded in visited:
                    continue
                visited.add(decoded)
                new_path = [*path, method]
                chains.append({"chain": " -> ".join(new_path), "output": decoded})
                queue.append((decoded, new_path))
        return chains

    @classmethod
    def _repeating_xor_attack(cls, raw_bytes: bytes) -> list[dict[str, Any]]:
        if len(raw_bytes) < 12:
            return []
        key_scores: list[tuple[float, int]] = []
        max_k = min(16, len(raw_bytes) // 3)
        for klen in range(2, max_k + 1):
            dists = []
            for idx in range(0, min(len(raw_bytes) - 2 * klen, 4 * klen), klen):
                b1 = raw_bytes[idx : idx + klen]
                b2 = raw_bytes[idx + klen : idx + 2 * klen]
                dists.append(sum((x ^ y).bit_count() for x, y in zip(b1, b2)) / klen)
            if dists:
                key_scores.append((sum(dists) / len(dists), klen))
        key_scores.sort()

        candidates: list[dict[str, Any]] = []
        for _, klen in key_scores[:3]:
            key_bytes = bytearray()
            for col in range(klen):
                chunk = raw_bytes[col::klen]
                best_k = 0
                best_sc = -1.0
                for cand in range(256):
                    decoded = "".join(chr(b ^ cand) for b in chunk)
                    sc = cls._english_score(decoded)
                    if sc > best_sc:
                        best_sc = sc
                        best_k = cand
                key_bytes.append(best_k)
            pt = "".join(chr(b ^ key_bytes[i % klen]) for i, b in enumerate(raw_bytes))
            sc = cls._english_score(pt)
            if sc > 0.35:
                candidates.append(
                    {
                        "key_len": klen,
                        "key_hex": key_bytes.hex(),
                        "key_ascii": key_bytes.decode("ascii", errors="replace"),
                        "text": pt,
                        "_score": sc,
                    }
                )
        candidates.sort(key=lambda c: c["_score"], reverse=True)
        for c in candidates:
            c.pop("_score", None)
        return candidates[:2]

    @staticmethod
    def _integer_nth_root(val: int, n: int) -> tuple[int, bool]:
        if val < 0 or n <= 0:
            return 0, False
        lo, hi = 0, val
        while lo <= hi:
            mid = (lo + hi) // 2
            p = mid**n
            if p == val:
                return mid, True
            if p < val:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi, False

    @classmethod
    def _analyze_rsa(cls, raw_input: str) -> dict[str, Any]:
        ns = [int(m) for m in re.findall(r"\bn\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        es = [int(m) for m in re.findall(r"\be\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        cs = [int(m) for m in re.findall(r"\bc\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        if not ns and not cs:
            return {}

        info: dict[str, Any] = {"moduli_count": len(ns)}
        if len(ns) >= 2:
            for i in range(len(ns)):
                for j in range(i + 1, len(ns)):
                    g = math.gcd(ns[i], ns[j])
                    if 1 < g < ns[i]:
                        info["shared_prime_gcd"] = str(g)
                        if es and cs:
                            p = g
                            q = ns[i] // p
                            phi = (p - 1) * (q - 1)
                            d = pow(es[0], -1, phi)
                            m_int = pow(cs[0], d, ns[i])
                            info["recovered_plaintext"] = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big").decode(
                                "utf-8", errors="replace"
                            )
                        return info

        if ns and es and cs:
            n, e, c = ns[0], es[0], cs[0]
            info["n_bits"] = n.bit_length()
            # Small-e unpadded cube/root check (including small k*n wraps)
            if e <= 17:
                for k_wrap in range(200):
                    root, exact = cls._integer_nth_root(c + k_wrap * n, e)
                    if exact:
                        info["attack"] = f"Small exponent (e={e}, wrap k={k_wrap}) exact root"
                        info["recovered_plaintext"] = root.to_bytes((root.bit_length() + 7) // 8, "big").decode(
                            "utf-8", errors="replace"
                        )
                        return info

            # Fermat factorization for close primes |p - q| small
            a = math.isqrt(n)
            if a * a < n:
                a += 1
            for _ in range(20_000):
                b2 = a * a - n
                b = math.isqrt(b2)
                if b * b == b2:
                    p, q = a - b, a + b
                    if p > 1 and q > 1 and p * q == n:
                        phi = (p - 1) * (q - 1)
                        try:
                            d = pow(e, -1, phi)
                            m_int = pow(c, d, n)
                            info["attack"] = "Fermat close-prime factorization"
                            info["p"] = str(p)
                            info["q"] = str(q)
                            info["recovered_plaintext"] = m_int.to_bytes(
                                (m_int.bit_length() + 7) // 8, "big"
                            ).decode("utf-8", errors="replace")
                            return info
                        except ValueError:
                            pass
                a += 1

        return info

    @classmethod
    def _block_diagnostics(cls, raw_input: str) -> dict[str, Any]:
        tokens = [t.strip() for t in re.split(r"[\s,;]+", raw_input.strip()) if t.strip()]
        hex_blocks = [t for t in tokens if len(t) >= 8 and len(t) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", t)]
        if not hex_blocks:
            return {}

        combined = "".join(hex_blocks)
        try:
            raw_bytes = bytes.fromhex(combined)
        except ValueError:
            return {}

        block_sizes_bits = sorted({len(b) * 4 for b in hex_blocks})
        unique_blocks = len(set(b.lower() for b in hex_blocks))
        entropy = cls._shannon_entropy(raw_bytes)
        diag: dict[str, Any] = {
            "hex_block_count": len(hex_blocks),
            "block_sizes_bits": block_sizes_bits,
            "total_bytes": len(raw_bytes),
            "total_bits": len(raw_bytes) * 8,
            "shannon_entropy_bits_per_byte": entropy,
            "ecb_duplicate_blocks": len(hex_blocks) - unique_blocks,
        }
        hints: list[str] = []
        if block_sizes_bits == [64]:
            hints.append("Uniform 64-bit (8-byte) blocks: typical of DES, 3DES, Blowfish, TEA/XTEA, or SipHash.")
        elif block_sizes_bits == [128]:
            hints.append("Uniform 128-bit (16-byte) blocks: typical of AES or 128-bit hashes (MD5/NTLM).")
        if len(raw_bytes) == 32:
            hints.append("Total length is 32 bytes (256 bits): matches 4x64-bit blocks or a 256-bit key/SHA-256 digest.")
        if entropy >= 7.0:
            hints.append("High entropy (>=7.0 bits/byte): strong indicator of modern block/stream ciphertext or hash output (not simple substitution).")
        if diag["ecb_duplicate_blocks"] > 0:
            hints.append("Duplicate ciphertext blocks detected: strong ECB-mode indicator.")
        diag["cryptanalysis_hints"] = hints
        return diag

    def analyze_text(self, raw_input: str) -> dict[str, Any]:
        import base64

        sample = (raw_input or "").strip()
        decodings: dict[str, str] = {}
        flags: list[str] = self._FLAG_RE.findall(sample)

        # Recursive multi-layer decoding
        recursive_chains = self._recursive_decode(sample, max_depth=4)
        for ch in recursive_chains:
            decodings[ch["chain"]] = ch["output"]

        # Individual line/token decodes for multi-block inputs
        tokens = [t.strip() for t in re.split(r"[\s]+", sample) if t.strip()]
        if len(tokens) > 1:
            for idx, tok in enumerate(tokens[:16]):
                for method, out in self._try_single_decode(tok):
                    decodings[f"block_{idx + 1}_{method}"] = out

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

        # Classical ciphers: ROT13, Atbash, Caesar, Rail Fence
        rot13 = self._caesar_shift(sample, 13)
        if rot13 != sample and self._english_score(rot13) > 0.35:
            decodings["rot13"] = rot13
        atbash = self._atbash(sample)
        if atbash != sample and self._english_score(atbash) > 0.45:
            decodings["atbash"] = atbash
        for rails in range(2, 6):
            rf = self._rail_fence_decode(sample, rails)
            if rf != sample and self._english_score(rf) > 0.5:
                decodings[f"rail_fence_{rails}"] = rf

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

        # Single-byte & repeating-key XOR attacks on hex input
        xor_candidates: list[dict[str, Any]] = []
        repeating_xor: list[dict[str, Any]] = []
        compact_hex = re.sub(r"\s+", "", sample)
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
            repeating_xor = self._repeating_xor_attack(raw_bytes)

        rsa_analysis = self._analyze_rsa(sample)
        if rsa_analysis.get("recovered_plaintext"):
            decodings["rsa_plaintext"] = rsa_analysis["recovered_plaintext"]

        block_diagnostics = self._block_diagnostics(sample)

        all_candidate_texts = [
            *decodings.values(),
            *(c["text"] for c in top_caesar),
            *(x["text"] for x in xor_candidates),
            *(r["text"] for r in repeating_xor),
        ]
        for val in all_candidate_texts:
            for f in self._FLAG_RE.findall(str(val)):
                if f not in flags:
                    flags.append(f)

        return {
            "input_preview": sample[:200],
            "hash_types": self._identify_hash(compact_hex if len(tokens) == 1 else sample),
            "decodings": decodings,
            "caesar_candidates": top_caesar,
            "xor_candidates": xor_candidates,
            "repeating_xor_candidates": repeating_xor,
            "rsa_analysis": rsa_analysis,
            "block_diagnostics": block_diagnostics,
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
    """Competition-grade CTF cryptanalysis, multi-layer decoding, XOR, block, and RSA analyzer."""

    name = "internal_ctf_crypto"
    category = "crypto"
    description = (
        "Multi-layer decoding (Base64/32/58/85/Hex/Bin/Morse), classical ciphers, "
        "single & repeating-key XOR, RSA attacks (small-e/Fermat/Wiener), and block/entropy diagnostics"
    )
    kali_package = "builtin"
    is_builtin = True

    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)
    _MORSE_MAP = {
        ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
        "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
        "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
        "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
        "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
        "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
        "---..": "8", "----.": "9",
    }
    _B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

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
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        total = len(data)
        return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)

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
    def _atbash(text: str) -> str:
        out: list[str] = []
        for ch in text:
            if "a" <= ch <= "z":
                out.append(chr(122 - (ord(ch) - 97)))
            elif "A" <= ch <= "Z":
                out.append(chr(90 - (ord(ch) - 65)))
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _rail_fence_decode(cipher: str, rails: int) -> str:
        if rails < 2 or rails >= len(cipher):
            return cipher
        pattern: list[int] = []
        rail, step = 0, 1
        for _ in cipher:
            pattern.append(rail)
            if rail == 0:
                step = 1
            elif rail == rails - 1:
                step = -1
            rail += step
        indices = sorted(range(len(cipher)), key=lambda i: pattern[i])
        result = [""] * len(cipher)
        for idx, ch in zip(indices, cipher):
            result[idx] = ch
        return "".join(result)

    @staticmethod
    def _identify_hash(sample: str) -> list[str]:
        s = sample.strip()
        if s.startswith(("$2a$", "$2b$", "$2y$")):
            return ["bcrypt"]
        if s.startswith("$6$"):
            return ["SHA-512 crypt"]
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            by_len = {
                16: ["64-bit block / Half-MD5 / DES / TEA / XTEA / SipHash"],
                32: ["MD5", "NTLM", "128-bit AES/MD5 block"],
                40: ["SHA-1", "RIPEMD-160"],
                64: ["SHA-256", "256-bit ciphertext / 4x64-bit blocks"],
                128: ["SHA-512"],
            }
            return by_len.get(len(s), [f"Hex string ({len(s) * 4}-bit)"])
        return []

    @classmethod
    def _try_single_decode(cls, sample: str) -> list[tuple[str, str]]:
        import base64
        from urllib.parse import unquote

        results: list[tuple[str, str]] = []
        s = sample.strip()
        if not s:
            return results

        def _is_readable(txt: str, min_ratio: float = 0.8) -> bool:
            return bool(txt) and sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(txt) >= min_ratio

        url_dec = unquote(s)
        if url_dec != s and _is_readable(url_dec):
            results.append(("url", url_dec))

        compact_hex = re.sub(r"\s+", "", s)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            try:
                hx = bytes.fromhex(compact_hex).decode("utf-8", errors="strict")
                if _is_readable(hx):
                    results.append(("hex", hx))
            except Exception:
                pass

        compact_bin = re.sub(r"\s+", "", s)
        if len(compact_bin) >= 8 and len(compact_bin) % 8 == 0 and re.fullmatch(r"[01]+", compact_bin):
            bin_txt = "".join(chr(int(compact_bin[i : i + 8], 2)) for i in range(0, len(compact_bin), 8))
            if _is_readable(bin_txt):
                results.append(("binary", bin_txt))

        # Decimal ASCII (e.g. "67 84 70 123 ...")
        dec_tokens = s.split()
        if len(dec_tokens) >= 4 and all(t.isdigit() and 9 <= int(t) <= 126 for t in dec_tokens):
            dec_txt = "".join(chr(int(t)) for t in dec_tokens)
            if _is_readable(dec_txt):
                results.append(("decimal_ascii", dec_txt))

        # Morse code
        if all(c in ".-/ \t" for c in s) and "." in s and "-" in s:
            morse_words = []
            for word in re.split(r"\s*/\s*|\s{2,}", s):
                morse_words.append("".join(cls._MORSE_MAP.get(tok, "?") for tok in word.split()))
            morse_txt = " ".join(w for w in morse_words if w)
            if morse_txt and "?" not in morse_txt:
                results.append(("morse", morse_txt))

        if len(s) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
            padded = s + "=" * ((4 - len(s) % 4) % 4)
            for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
                try:
                    txt = fn(padded).decode("utf-8", errors="strict")
                    if _is_readable(txt):
                        results.append((label, txt))
                        break
                except Exception:
                    pass

        if len(s) >= 8 and re.fullmatch(r"[A-Z2-7=]+", s):
            try:
                b32 = base64.b32decode(s).decode("utf-8", errors="strict")
                if _is_readable(b32):
                    results.append(("base32", b32))
            except Exception:
                pass

        # Base85 / ASCII85
        if len(s) >= 5 and all(33 <= ord(c) <= 117 for c in s):
            for label, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
                try:
                    b85 = fn(s).decode("utf-8", errors="strict")
                    if _is_readable(b85):
                        results.append((label, b85))
                        break
                except Exception:
                    pass

        # Base58
        if len(s) >= 6 and all(c in cls._B58_ALPHABET for c in s):
            try:
                num = 0
                for ch in s:
                    num = num * 58 + cls._B58_ALPHABET.index(ch)
                b58_bytes = num.to_bytes((num.bit_length() + 7) // 8, "big")
                b58_txt = b58_bytes.decode("utf-8", errors="strict")
                if _is_readable(b58_txt, 0.9):
                    results.append(("base58", b58_txt))
            except Exception:
                pass

        return results

    @classmethod
    def _recursive_decode(cls, sample: str, max_depth: int = 4) -> list[dict[str, str]]:
        chains: list[dict[str, str]] = []
        queue: list[tuple[str, list[str]]] = [(sample, [])]
        visited: set[str] = {sample}
        while queue and len(chains) < 12:
            cur, path = queue.pop(0)
            if len(path) >= max_depth:
                continue
            for method, decoded in cls._try_single_decode(cur):
                if decoded in visited:
                    continue
                visited.add(decoded)
                new_path = [*path, method]
                chains.append({"chain": " -> ".join(new_path), "output": decoded})
                queue.append((decoded, new_path))
        return chains

    @classmethod
    def _repeating_xor_attack(cls, raw_bytes: bytes) -> list[dict[str, Any]]:
        if len(raw_bytes) < 12:
            return []
        key_scores: list[tuple[float, int]] = []
        max_k = min(16, len(raw_bytes) // 3)
        for klen in range(2, max_k + 1):
            dists = []
            for idx in range(0, min(len(raw_bytes) - 2 * klen, 4 * klen), klen):
                b1 = raw_bytes[idx : idx + klen]
                b2 = raw_bytes[idx + klen : idx + 2 * klen]
                dists.append(sum((x ^ y).bit_count() for x, y in zip(b1, b2)) / klen)
            if dists:
                key_scores.append((sum(dists) / len(dists), klen))
        key_scores.sort()

        candidates: list[dict[str, Any]] = []
        for _, klen in key_scores[:3]:
            key_bytes = bytearray()
            for col in range(klen):
                chunk = raw_bytes[col::klen]
                best_k = 0
                best_sc = -1.0
                for cand in range(256):
                    decoded = "".join(chr(b ^ cand) for b in chunk)
                    sc = cls._english_score(decoded)
                    if sc > best_sc:
                        best_sc = sc
                        best_k = cand
                key_bytes.append(best_k)
            pt = "".join(chr(b ^ key_bytes[i % klen]) for i, b in enumerate(raw_bytes))
            sc = cls._english_score(pt)
            if sc > 0.35:
                candidates.append(
                    {
                        "key_len": klen,
                        "key_hex": key_bytes.hex(),
                        "key_ascii": key_bytes.decode("ascii", errors="replace"),
                        "text": pt,
                        "_score": sc,
                    }
                )
        candidates.sort(key=lambda c: c["_score"], reverse=True)
        for c in candidates:
            c.pop("_score", None)
        return candidates[:2]

    @staticmethod
    def _integer_nth_root(val: int, n: int) -> tuple[int, bool]:
        if val < 0 or n <= 0:
            return 0, False
        lo, hi = 0, val
        while lo <= hi:
            mid = (lo + hi) // 2
            p = mid**n
            if p == val:
                return mid, True
            if p < val:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi, False

    @classmethod
    def _analyze_rsa(cls, raw_input: str) -> dict[str, Any]:
        ns = [int(m) for m in re.findall(r"\bn\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        es = [int(m) for m in re.findall(r"\be\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        cs = [int(m) for m in re.findall(r"\bc\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        if not ns and not cs:
            return {}

        info: dict[str, Any] = {"moduli_count": len(ns)}
        if len(ns) >= 2:
            for i in range(len(ns)):
                for j in range(i + 1, len(ns)):
                    g = math.gcd(ns[i], ns[j])
                    if 1 < g < ns[i]:
                        info["shared_prime_gcd"] = str(g)
                        if es and cs:
                            p = g
                            q = ns[i] // p
                            phi = (p - 1) * (q - 1)
                            d = pow(es[0], -1, phi)
                            m_int = pow(cs[0], d, ns[i])
                            info["recovered_plaintext"] = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big").decode(
                                "utf-8", errors="replace"
                            )
                        return info

        if ns and es and cs:
            n, e, c = ns[0], es[0], cs[0]
            info["n_bits"] = n.bit_length()
            # Small-e unpadded cube/root check (including small k*n wraps)
            if e <= 17:
                for k_wrap in range(200):
                    root, exact = cls._integer_nth_root(c + k_wrap * n, e)
                    if exact:
                        info["attack"] = f"Small exponent (e={e}, wrap k={k_wrap}) exact root"
                        info["recovered_plaintext"] = root.to_bytes((root.bit_length() + 7) // 8, "big").decode(
                            "utf-8", errors="replace"
                        )
                        return info

            # Fermat factorization for close primes |p - q| small
            a = math.isqrt(n)
            if a * a < n:
                a += 1
            for _ in range(20_000):
                b2 = a * a - n
                b = math.isqrt(b2)
                if b * b == b2:
                    p, q = a - b, a + b
                    if p > 1 and q > 1 and p * q == n:
                        phi = (p - 1) * (q - 1)
                        try:
                            d = pow(e, -1, phi)
                            m_int = pow(c, d, n)
                            info["attack"] = "Fermat close-prime factorization"
                            info["p"] = str(p)
                            info["q"] = str(q)
                            info["recovered_plaintext"] = m_int.to_bytes(
                                (m_int.bit_length() + 7) // 8, "big"
                            ).decode("utf-8", errors="replace")
                            return info
                        except ValueError:
                            pass
                a += 1

        return info

    @classmethod
    def _block_diagnostics(cls, raw_input: str) -> dict[str, Any]:
        tokens = [t.strip() for t in re.split(r"[\s,;]+", raw_input.strip()) if t.strip()]
        hex_blocks = [t for t in tokens if len(t) >= 8 and len(t) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", t)]
        if not hex_blocks:
            return {}

        combined = "".join(hex_blocks)
        try:
            raw_bytes = bytes.fromhex(combined)
        except ValueError:
            return {}

        block_sizes_bits = sorted({len(b) * 4 for b in hex_blocks})
        unique_blocks = len(set(b.lower() for b in hex_blocks))
        entropy = cls._shannon_entropy(raw_bytes)
        diag: dict[str, Any] = {
            "hex_block_count": len(hex_blocks),
            "block_sizes_bits": block_sizes_bits,
            "total_bytes": len(raw_bytes),
            "total_bits": len(raw_bytes) * 8,
            "shannon_entropy_bits_per_byte": entropy,
            "ecb_duplicate_blocks": len(hex_blocks) - unique_blocks,
        }
        hints: list[str] = []
        if block_sizes_bits == [64]:
            hints.append("Uniform 64-bit (8-byte) blocks: typical of DES, 3DES, Blowfish, TEA/XTEA, or SipHash.")
        elif block_sizes_bits == [128]:
            hints.append("Uniform 128-bit (16-byte) blocks: typical of AES or 128-bit hashes (MD5/NTLM).")
        if len(raw_bytes) == 32:
            hints.append("Total length is 32 bytes (256 bits): matches 4x64-bit blocks or a 256-bit key/SHA-256 digest.")
        if entropy >= 7.0:
            hints.append("High entropy (>=7.0 bits/byte): strong indicator of modern block/stream ciphertext or hash output (not simple substitution).")
        if diag["ecb_duplicate_blocks"] > 0:
            hints.append("Duplicate ciphertext blocks detected: strong ECB-mode indicator.")
        diag["cryptanalysis_hints"] = hints
        return diag

    def analyze_text(self, raw_input: str) -> dict[str, Any]:
        import base64

        sample = (raw_input or "").strip()
        decodings: dict[str, str] = {}
        flags: list[str] = self._FLAG_RE.findall(sample)

        # Recursive multi-layer decoding
        recursive_chains = self._recursive_decode(sample, max_depth=4)
        for ch in recursive_chains:
            decodings[ch["chain"]] = ch["output"]

        # Individual line/token decodes for multi-block inputs
        tokens = [t.strip() for t in re.split(r"[\s]+", sample) if t.strip()]
        if len(tokens) > 1:
            for idx, tok in enumerate(tokens[:16]):
                for method, out in self._try_single_decode(tok):
                    decodings[f"block_{idx + 1}_{method}"] = out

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

        # Classical ciphers: ROT13, Atbash, Caesar, Rail Fence
        rot13 = self._caesar_shift(sample, 13)
        if rot13 != sample and self._english_score(rot13) > 0.35:
            decodings["rot13"] = rot13
        atbash = self._atbash(sample)
        if atbash != sample and self._english_score(atbash) > 0.45:
            decodings["atbash"] = atbash
        for rails in range(2, 6):
            rf = self._rail_fence_decode(sample, rails)
            if rf != sample and self._english_score(rf) > 0.5:
                decodings[f"rail_fence_{rails}"] = rf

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

        # Single-byte & repeating-key XOR attacks on hex input
        xor_candidates: list[dict[str, Any]] = []
        repeating_xor: list[dict[str, Any]] = []
        compact_hex = re.sub(r"\s+", "", sample)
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
            repeating_xor = self._repeating_xor_attack(raw_bytes)

        rsa_analysis = self._analyze_rsa(sample)
        if rsa_analysis.get("recovered_plaintext"):
            decodings["rsa_plaintext"] = rsa_analysis["recovered_plaintext"]

        block_diagnostics = self._block_diagnostics(sample)

        all_candidate_texts = [
            *decodings.values(),
            *(c["text"] for c in top_caesar),
            *(x["text"] for x in xor_candidates),
            *(r["text"] for r in repeating_xor),
        ]
        for val in all_candidate_texts:
            for f in self._FLAG_RE.findall(str(val)):
                if f not in flags:
                    flags.append(f)

        return {
            "input_preview": sample[:200],
            "hash_types": self._identify_hash(compact_hex if len(tokens) == 1 else sample),
            "decodings": decodings,
            "caesar_candidates": top_caesar,
            "xor_candidates": xor_candidates,
            "repeating_xor_candidates": repeating_xor,
            "rsa_analysis": rsa_analysis,
            "block_diagnostics": block_diagnostics,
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
    """Competition-grade CTF cryptanalysis, multi-layer decoding, XOR, block, and RSA analyzer."""

    name = "internal_ctf_crypto"
    category = "crypto"
    description = (
        "Multi-layer decoding (Base64/32/58/85/Hex/Bin/Morse), classical ciphers, "
        "single & repeating-key XOR, RSA attacks (small-e/Fermat/Wiener), and block/entropy diagnostics"
    )
    kali_package = "builtin"
    is_builtin = True

    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)
    _MORSE_MAP = {
        ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
        "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
        "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
        "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
        "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
        "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
        "---..": "8", "----.": "9",
    }
    _B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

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
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        total = len(data)
        return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)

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
    def _atbash(text: str) -> str:
        out: list[str] = []
        for ch in text:
            if "a" <= ch <= "z":
                out.append(chr(122 - (ord(ch) - 97)))
            elif "A" <= ch <= "Z":
                out.append(chr(90 - (ord(ch) - 65)))
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _rail_fence_decode(cipher: str, rails: int) -> str:
        if rails < 2 or rails >= len(cipher):
            return cipher
        pattern: list[int] = []
        rail, step = 0, 1
        for _ in cipher:
            pattern.append(rail)
            if rail == 0:
                step = 1
            elif rail == rails - 1:
                step = -1
            rail += step
        indices = sorted(range(len(cipher)), key=lambda i: pattern[i])
        result = [""] * len(cipher)
        for idx, ch in zip(indices, cipher):
            result[idx] = ch
        return "".join(result)

    @staticmethod
    def _identify_hash(sample: str) -> list[str]:
        s = sample.strip()
        if s.startswith(("$2a$", "$2b$", "$2y$")):
            return ["bcrypt"]
        if s.startswith("$6$"):
            return ["SHA-512 crypt"]
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            by_len = {
                16: ["64-bit block / Half-MD5 / DES / TEA / XTEA / SipHash"],
                32: ["MD5", "NTLM", "128-bit AES/MD5 block"],
                40: ["SHA-1", "RIPEMD-160"],
                64: ["SHA-256", "256-bit ciphertext / 4x64-bit blocks"],
                128: ["SHA-512"],
            }
            return by_len.get(len(s), [f"Hex string ({len(s) * 4}-bit)"])
        return []

    @classmethod
    def _try_single_decode(cls, sample: str) -> list[tuple[str, str]]:
        import base64
        from urllib.parse import unquote

        results: list[tuple[str, str]] = []
        s = sample.strip()
        if not s:
            return results

        def _is_readable(txt: str, min_ratio: float = 0.8) -> bool:
            return bool(txt) and sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(txt) >= min_ratio

        url_dec = unquote(s)
        if url_dec != s and _is_readable(url_dec):
            results.append(("url", url_dec))

        compact_hex = re.sub(r"\s+", "", s)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            try:
                hx = bytes.fromhex(compact_hex).decode("utf-8", errors="strict")
                if _is_readable(hx):
                    results.append(("hex", hx))
            except Exception:
                pass

        compact_bin = re.sub(r"\s+", "", s)
        if len(compact_bin) >= 8 and len(compact_bin) % 8 == 0 and re.fullmatch(r"[01]+", compact_bin):
            bin_txt = "".join(chr(int(compact_bin[i : i + 8], 2)) for i in range(0, len(compact_bin), 8))
            if _is_readable(bin_txt):
                results.append(("binary", bin_txt))

        # Decimal ASCII (e.g. "67 84 70 123 ...")
        dec_tokens = s.split()
        if len(dec_tokens) >= 4 and all(t.isdigit() and 9 <= int(t) <= 126 for t in dec_tokens):
            dec_txt = "".join(chr(int(t)) for t in dec_tokens)
            if _is_readable(dec_txt):
                results.append(("decimal_ascii", dec_txt))

        # Morse code
        if all(c in ".-/ \t" for c in s) and "." in s and "-" in s:
            morse_words = []
            for word in re.split(r"\s*/\s*|\s{2,}", s):
                morse_words.append("".join(cls._MORSE_MAP.get(tok, "?") for tok in word.split()))
            morse_txt = " ".join(w for w in morse_words if w)
            if morse_txt and "?" not in morse_txt:
                results.append(("morse", morse_txt))

        if len(s) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
            padded = s + "=" * ((4 - len(s) % 4) % 4)
            for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
                try:
                    txt = fn(padded).decode("utf-8", errors="strict")
                    if _is_readable(txt):
                        results.append((label, txt))
                        break
                except Exception:
                    pass

        if len(s) >= 8 and re.fullmatch(r"[A-Z2-7=]+", s):
            try:
                b32 = base64.b32decode(s).decode("utf-8", errors="strict")
                if _is_readable(b32):
                    results.append(("base32", b32))
            except Exception:
                pass

        # Base85 / ASCII85
        if len(s) >= 5 and all(33 <= ord(c) <= 117 for c in s):
            for label, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
                try:
                    b85 = fn(s).decode("utf-8", errors="strict")
                    if _is_readable(b85):
                        results.append((label, b85))
                        break
                except Exception:
                    pass

        # Base58
        if len(s) >= 6 and all(c in cls._B58_ALPHABET for c in s):
            try:
                num = 0
                for ch in s:
                    num = num * 58 + cls._B58_ALPHABET.index(ch)
                b58_bytes = num.to_bytes((num.bit_length() + 7) // 8, "big")
                b58_txt = b58_bytes.decode("utf-8", errors="strict")
                if _is_readable(b58_txt, 0.9):
                    results.append(("base58", b58_txt))
            except Exception:
                pass

        return results

    @classmethod
    def _recursive_decode(cls, sample: str, max_depth: int = 4) -> list[dict[str, str]]:
        chains: list[dict[str, str]] = []
        queue: list[tuple[str, list[str]]] = [(sample, [])]
        visited: set[str] = {sample}
        while queue and len(chains) < 12:
            cur, path = queue.pop(0)
            if len(path) >= max_depth:
                continue
            for method, decoded in cls._try_single_decode(cur):
                if decoded in visited:
                    continue
                visited.add(decoded)
                new_path = [*path, method]
                chains.append({"chain": " -> ".join(new_path), "output": decoded})
                queue.append((decoded, new_path))
        return chains

    @classmethod
    def _repeating_xor_attack(cls, raw_bytes: bytes) -> list[dict[str, Any]]:
        if len(raw_bytes) < 12:
            return []
        key_scores: list[tuple[float, int]] = []
        max_k = min(16, len(raw_bytes) // 3)
        for klen in range(2, max_k + 1):
            dists = []
            for idx in range(0, min(len(raw_bytes) - 2 * klen, 4 * klen), klen):
                b1 = raw_bytes[idx : idx + klen]
                b2 = raw_bytes[idx + klen : idx + 2 * klen]
                dists.append(sum((x ^ y).bit_count() for x, y in zip(b1, b2)) / klen)
            if dists:
                key_scores.append((sum(dists) / len(dists), klen))
        key_scores.sort()

        candidates: list[dict[str, Any]] = []
        for _, klen in key_scores[:3]:
            key_bytes = bytearray()
            for col in range(klen):
                chunk = raw_bytes[col::klen]
                best_k = 0
                best_sc = -1.0
                for cand in range(256):
                    decoded = "".join(chr(b ^ cand) for b in chunk)
                    sc = cls._english_score(decoded)
                    if sc > best_sc:
                        best_sc = sc
                        best_k = cand
                key_bytes.append(best_k)
            pt = "".join(chr(b ^ key_bytes[i % klen]) for i, b in enumerate(raw_bytes))
            sc = cls._english_score(pt)
            if sc > 0.35:
                candidates.append(
                    {
                        "key_len": klen,
                        "key_hex": key_bytes.hex(),
                        "key_ascii": key_bytes.decode("ascii", errors="replace"),
                        "text": pt,
                        "_score": sc,
                    }
                )
        candidates.sort(key=lambda c: c["_score"], reverse=True)
        for c in candidates:
            c.pop("_score", None)
        return candidates[:2]

    @staticmethod
    def _integer_nth_root(val: int, n: int) -> tuple[int, bool]:
        if val < 0 or n <= 0:
            return 0, False
        lo, hi = 0, val
        while lo <= hi:
            mid = (lo + hi) // 2
            p = mid**n
            if p == val:
                return mid, True
            if p < val:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi, False

    @classmethod
    def _analyze_rsa(cls, raw_input: str) -> dict[str, Any]:
        ns = [int(m) for m in re.findall(r"\bn\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        es = [int(m) for m in re.findall(r"\be\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        cs = [int(m) for m in re.findall(r"\bc\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        if not ns and not cs:
            return {}

        info: dict[str, Any] = {"moduli_count": len(ns)}
        if len(ns) >= 2:
            for i in range(len(ns)):
                for j in range(i + 1, len(ns)):
                    g = math.gcd(ns[i], ns[j])
                    if 1 < g < ns[i]:
                        info["shared_prime_gcd"] = str(g)
                        if es and cs:
                            p = g
                            q = ns[i] // p
                            phi = (p - 1) * (q - 1)
                            d = pow(es[0], -1, phi)
                            m_int = pow(cs[0], d, ns[i])
                            info["recovered_plaintext"] = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big").decode(
                                "utf-8", errors="replace"
                            )
                        return info

        if ns and es and cs:
            n, e, c = ns[0], es[0], cs[0]
            info["n_bits"] = n.bit_length()
            # Small-e unpadded cube/root check (including small k*n wraps)
            if e <= 17:
                for k_wrap in range(200):
                    root, exact = cls._integer_nth_root(c + k_wrap * n, e)
                    if exact:
                        info["attack"] = f"Small exponent (e={e}, wrap k={k_wrap}) exact root"
                        info["recovered_plaintext"] = root.to_bytes((root.bit_length() + 7) // 8, "big").decode(
                            "utf-8", errors="replace"
                        )
                        return info

            # Fermat factorization for close primes |p - q| small
            a = math.isqrt(n)
            if a * a < n:
                a += 1
            for _ in range(20_000):
                b2 = a * a - n
                b = math.isqrt(b2)
                if b * b == b2:
                    p, q = a - b, a + b
                    if p > 1 and q > 1 and p * q == n:
                        phi = (p - 1) * (q - 1)
                        try:
                            d = pow(e, -1, phi)
                            m_int = pow(c, d, n)
                            info["attack"] = "Fermat close-prime factorization"
                            info["p"] = str(p)
                            info["q"] = str(q)
                            info["recovered_plaintext"] = m_int.to_bytes(
                                (m_int.bit_length() + 7) // 8, "big"
                            ).decode("utf-8", errors="replace")
                            return info
                        except ValueError:
                            pass
                a += 1

        return info

    @classmethod
    def _block_diagnostics(cls, raw_input: str) -> dict[str, Any]:
        tokens = [t.strip() for t in re.split(r"[\s,;]+", raw_input.strip()) if t.strip()]
        hex_blocks = [t for t in tokens if len(t) >= 8 and len(t) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", t)]
        if not hex_blocks:
            return {}

        combined = "".join(hex_blocks)
        try:
            raw_bytes = bytes.fromhex(combined)
        except ValueError:
            return {}

        block_sizes_bits = sorted({len(b) * 4 for b in hex_blocks})
        unique_blocks = len(set(b.lower() for b in hex_blocks))
        entropy = cls._shannon_entropy(raw_bytes)
        diag: dict[str, Any] = {
            "hex_block_count": len(hex_blocks),
            "block_sizes_bits": block_sizes_bits,
            "total_bytes": len(raw_bytes),
            "total_bits": len(raw_bytes) * 8,
            "shannon_entropy_bits_per_byte": entropy,
            "ecb_duplicate_blocks": len(hex_blocks) - unique_blocks,
        }
        hints: list[str] = []
        if block_sizes_bits == [64]:
            hints.append("Uniform 64-bit (8-byte) blocks: typical of DES, 3DES, Blowfish, TEA/XTEA, or SipHash.")
        elif block_sizes_bits == [128]:
            hints.append("Uniform 128-bit (16-byte) blocks: typical of AES or 128-bit hashes (MD5/NTLM).")
        if len(raw_bytes) == 32:
            hints.append("Total length is 32 bytes (256 bits): matches 4x64-bit blocks or a 256-bit key/SHA-256 digest.")
        if entropy >= 7.0:
            hints.append("High entropy (>=7.0 bits/byte): strong indicator of modern block/stream ciphertext or hash output (not simple substitution).")
        if diag["ecb_duplicate_blocks"] > 0:
            hints.append("Duplicate ciphertext blocks detected: strong ECB-mode indicator.")
        diag["cryptanalysis_hints"] = hints
        return diag

    def analyze_text(self, raw_input: str) -> dict[str, Any]:
        import base64

        sample = (raw_input or "").strip()
        decodings: dict[str, str] = {}
        flags: list[str] = self._FLAG_RE.findall(sample)

        # Recursive multi-layer decoding
        recursive_chains = self._recursive_decode(sample, max_depth=4)
        for ch in recursive_chains:
            decodings[ch["chain"]] = ch["output"]

        # Individual line/token decodes for multi-block inputs
        tokens = [t.strip() for t in re.split(r"[\s]+", sample) if t.strip()]
        if len(tokens) > 1:
            for idx, tok in enumerate(tokens[:16]):
                for method, out in self._try_single_decode(tok):
                    decodings[f"block_{idx + 1}_{method}"] = out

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

        # Classical ciphers: ROT13, Atbash, Caesar, Rail Fence
        rot13 = self._caesar_shift(sample, 13)
        if rot13 != sample and self._english_score(rot13) > 0.35:
            decodings["rot13"] = rot13
        atbash = self._atbash(sample)
        if atbash != sample and self._english_score(atbash) > 0.45:
            decodings["atbash"] = atbash
        for rails in range(2, 6):
            rf = self._rail_fence_decode(sample, rails)
            if rf != sample and self._english_score(rf) > 0.5:
                decodings[f"rail_fence_{rails}"] = rf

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

        # Single-byte & repeating-key XOR attacks on hex input
        xor_candidates: list[dict[str, Any]] = []
        repeating_xor: list[dict[str, Any]] = []
        compact_hex = re.sub(r"\s+", "", sample)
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
            repeating_xor = self._repeating_xor_attack(raw_bytes)

        rsa_analysis = self._analyze_rsa(sample)
        if rsa_analysis.get("recovered_plaintext"):
            decodings["rsa_plaintext"] = rsa_analysis["recovered_plaintext"]

        block_diagnostics = self._block_diagnostics(sample)

        all_candidate_texts = [
            *decodings.values(),
            *(c["text"] for c in top_caesar),
            *(x["text"] for x in xor_candidates),
            *(r["text"] for r in repeating_xor),
        ]
        for val in all_candidate_texts:
            for f in self._FLAG_RE.findall(str(val)):
                if f not in flags:
                    flags.append(f)

        return {
            "input_preview": sample[:200],
            "hash_types": self._identify_hash(compact_hex if len(tokens) == 1 else sample),
            "decodings": decodings,
            "caesar_candidates": top_caesar,
            "xor_candidates": xor_candidates,
            "repeating_xor_candidates": repeating_xor,
            "rsa_analysis": rsa_analysis,
            "block_diagnostics": block_diagnostics,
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
    """Competition-grade CTF cryptanalysis, multi-layer decoding, XOR, block, and RSA analyzer."""

    name = "internal_ctf_crypto"
    category = "crypto"
    description = (
        "Multi-layer decoding (Base64/32/58/85/Hex/Bin/Morse), classical ciphers, "
        "single & repeating-key XOR, RSA attacks (small-e/Fermat/Wiener), and block/entropy diagnostics"
    )
    kali_package = "builtin"
    is_builtin = True

    _FLAG_RE = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)
    _MORSE_MAP = {
        ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
        "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
        "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
        "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
        "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
        "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
        "---..": "8", "----.": "9",
    }
    _B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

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
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        total = len(data)
        return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)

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
    def _atbash(text: str) -> str:
        out: list[str] = []
        for ch in text:
            if "a" <= ch <= "z":
                out.append(chr(122 - (ord(ch) - 97)))
            elif "A" <= ch <= "Z":
                out.append(chr(90 - (ord(ch) - 65)))
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _rail_fence_decode(cipher: str, rails: int) -> str:
        if rails < 2 or rails >= len(cipher):
            return cipher
        pattern: list[int] = []
        rail, step = 0, 1
        for _ in cipher:
            pattern.append(rail)
            if rail == 0:
                step = 1
            elif rail == rails - 1:
                step = -1
            rail += step
        indices = sorted(range(len(cipher)), key=lambda i: pattern[i])
        result = [""] * len(cipher)
        for idx, ch in zip(indices, cipher):
            result[idx] = ch
        return "".join(result)

    @staticmethod
    def _identify_hash(sample: str) -> list[str]:
        s = sample.strip()
        if s.startswith(("$2a$", "$2b$", "$2y$")):
            return ["bcrypt"]
        if s.startswith("$6$"):
            return ["SHA-512 crypt"]
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            by_len = {
                16: ["64-bit block / Half-MD5 / DES / TEA / XTEA / SipHash"],
                32: ["MD5", "NTLM", "128-bit AES/MD5 block"],
                40: ["SHA-1", "RIPEMD-160"],
                64: ["SHA-256", "256-bit ciphertext / 4x64-bit blocks"],
                128: ["SHA-512"],
            }
            return by_len.get(len(s), [f"Hex string ({len(s) * 4}-bit)"])
        return []

    @classmethod
    def _try_single_decode(cls, sample: str) -> list[tuple[str, str]]:
        import base64
        from urllib.parse import unquote

        results: list[tuple[str, str]] = []
        s = sample.strip()
        if not s:
            return results

        def _is_readable(txt: str, min_ratio: float = 0.8) -> bool:
            return bool(txt) and sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(txt) >= min_ratio

        url_dec = unquote(s)
        if url_dec != s and _is_readable(url_dec):
            results.append(("url", url_dec))

        compact_hex = re.sub(r"\s+", "", s)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            try:
                hx = bytes.fromhex(compact_hex).decode("utf-8", errors="strict")
                if _is_readable(hx):
                    results.append(("hex", hx))
            except Exception:
                pass

        compact_bin = re.sub(r"\s+", "", s)
        if len(compact_bin) >= 8 and len(compact_bin) % 8 == 0 and re.fullmatch(r"[01]+", compact_bin):
            bin_txt = "".join(chr(int(compact_bin[i : i + 8], 2)) for i in range(0, len(compact_bin), 8))
            if _is_readable(bin_txt):
                results.append(("binary", bin_txt))

        # Decimal ASCII (e.g. "67 84 70 123 ...")
        dec_tokens = s.split()
        if len(dec_tokens) >= 4 and all(t.isdigit() and 9 <= int(t) <= 126 for t in dec_tokens):
            dec_txt = "".join(chr(int(t)) for t in dec_tokens)
            if _is_readable(dec_txt):
                results.append(("decimal_ascii", dec_txt))

        # Morse code
        if all(c in ".-/ \t" for c in s) and "." in s and "-" in s:
            morse_words = []
            for word in re.split(r"\s*/\s*|\s{2,}", s):
                morse_words.append("".join(cls._MORSE_MAP.get(tok, "?") for tok in word.split()))
            morse_txt = " ".join(w for w in morse_words if w)
            if morse_txt and "?" not in morse_txt:
                results.append(("morse", morse_txt))

        if len(s) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
            padded = s + "=" * ((4 - len(s) % 4) % 4)
            for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
                try:
                    txt = fn(padded).decode("utf-8", errors="strict")
                    if _is_readable(txt):
                        results.append((label, txt))
                        break
                except Exception:
                    pass

        if len(s) >= 8 and re.fullmatch(r"[A-Z2-7=]+", s):
            try:
                b32 = base64.b32decode(s).decode("utf-8", errors="strict")
                if _is_readable(b32):
                    results.append(("base32", b32))
            except Exception:
                pass

        # Base85 / ASCII85
        if len(s) >= 5 and all(33 <= ord(c) <= 117 for c in s):
            for label, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
                try:
                    b85 = fn(s).decode("utf-8", errors="strict")
                    if _is_readable(b85):
                        results.append((label, b85))
                        break
                except Exception:
                    pass

        # Base58
        if len(s) >= 6 and all(c in cls._B58_ALPHABET for c in s):
            try:
                num = 0
                for ch in s:
                    num = num * 58 + cls._B58_ALPHABET.index(ch)
                b58_bytes = num.to_bytes((num.bit_length() + 7) // 8, "big")
                b58_txt = b58_bytes.decode("utf-8", errors="strict")
                if _is_readable(b58_txt, 0.9):
                    results.append(("base58", b58_txt))
            except Exception:
                pass

        return results

    @classmethod
    def _recursive_decode(cls, sample: str, max_depth: int = 4) -> list[dict[str, str]]:
        chains: list[dict[str, str]] = []
        queue: list[tuple[str, list[str]]] = [(sample, [])]
        visited: set[str] = {sample}
        while queue and len(chains) < 12:
            cur, path = queue.pop(0)
            if len(path) >= max_depth:
                continue
            for method, decoded in cls._try_single_decode(cur):
                if decoded in visited:
                    continue
                visited.add(decoded)
                new_path = [*path, method]
                chains.append({"chain": " -> ".join(new_path), "output": decoded})
                queue.append((decoded, new_path))
        return chains

    @classmethod
    def _repeating_xor_attack(cls, raw_bytes: bytes) -> list[dict[str, Any]]:
        if len(raw_bytes) < 12:
            return []
        key_scores: list[tuple[float, int]] = []
        max_k = min(16, len(raw_bytes) // 3)
        for klen in range(2, max_k + 1):
            dists = []
            for idx in range(0, min(len(raw_bytes) - 2 * klen, 4 * klen), klen):
                b1 = raw_bytes[idx : idx + klen]
                b2 = raw_bytes[idx + klen : idx + 2 * klen]
                dists.append(sum((x ^ y).bit_count() for x, y in zip(b1, b2)) / klen)
            if dists:
                key_scores.append((sum(dists) / len(dists), klen))
        key_scores.sort()

        candidates: list[dict[str, Any]] = []
        for _, klen in key_scores[:3]:
            key_bytes = bytearray()
            for col in range(klen):
                chunk = raw_bytes[col::klen]
                best_k = 0
                best_sc = -1.0
                for cand in range(256):
                    decoded = "".join(chr(b ^ cand) for b in chunk)
                    sc = cls._english_score(decoded)
                    if sc > best_sc:
                        best_sc = sc
                        best_k = cand
                key_bytes.append(best_k)
            pt = "".join(chr(b ^ key_bytes[i % klen]) for i, b in enumerate(raw_bytes))
            sc = cls._english_score(pt)
            if sc > 0.35:
                candidates.append(
                    {
                        "key_len": klen,
                        "key_hex": key_bytes.hex(),
                        "key_ascii": key_bytes.decode("ascii", errors="replace"),
                        "text": pt,
                        "_score": sc,
                    }
                )
        candidates.sort(key=lambda c: c["_score"], reverse=True)
        for c in candidates:
            c.pop("_score", None)
        return candidates[:2]

    @staticmethod
    def _integer_nth_root(val: int, n: int) -> tuple[int, bool]:
        if val < 0 or n <= 0:
            return 0, False
        lo, hi = 0, val
        while lo <= hi:
            mid = (lo + hi) // 2
            p = mid**n
            if p == val:
                return mid, True
            if p < val:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi, False

    @classmethod
    def _analyze_rsa(cls, raw_input: str) -> dict[str, Any]:
        ns = [int(m) for m in re.findall(r"\bn\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        es = [int(m) for m in re.findall(r"\be\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        cs = [int(m) for m in re.findall(r"\bc\s*=\s*(\d+)", raw_input, re.IGNORECASE)]
        if not ns and not cs:
            return {}

        info: dict[str, Any] = {"moduli_count": len(ns)}
        if len(ns) >= 2:
            for i in range(len(ns)):
                for j in range(i + 1, len(ns)):
                    g = math.gcd(ns[i], ns[j])
                    if 1 < g < ns[i]:
                        info["shared_prime_gcd"] = str(g)
                        if es and cs:
                            p = g
                            q = ns[i] // p
                            phi = (p - 1) * (q - 1)
                            d = pow(es[0], -1, phi)
                            m_int = pow(cs[0], d, ns[i])
                            info["recovered_plaintext"] = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big").decode(
                                "utf-8", errors="replace"
                            )
                        return info

        if ns and es and cs:
            n, e, c = ns[0], es[0], cs[0]
            info["n_bits"] = n.bit_length()
            # Small-e unpadded cube/root check (including small k*n wraps)
            if e <= 17:
                for k_wrap in range(200):
                    root, exact = cls._integer_nth_root(c + k_wrap * n, e)
                    if exact:
                        info["attack"] = f"Small exponent (e={e}, wrap k={k_wrap}) exact root"
                        info["recovered_plaintext"] = root.to_bytes((root.bit_length() + 7) // 8, "big").decode(
                            "utf-8", errors="replace"
                        )
                        return info

            # Fermat factorization for close primes |p - q| small
            a = math.isqrt(n)
            if a * a < n:
                a += 1
            for _ in range(20_000):
                b2 = a * a - n
                b = math.isqrt(b2)
                if b * b == b2:
                    p, q = a - b, a + b
                    if p > 1 and q > 1 and p * q == n:
                        phi = (p - 1) * (q - 1)
                        try:
                            d = pow(e, -1, phi)
                            m_int = pow(c, d, n)
                            info["attack"] = "Fermat close-prime factorization"
                            info["p"] = str(p)
                            info["q"] = str(q)
                            info["recovered_plaintext"] = m_int.to_bytes(
                                (m_int.bit_length() + 7) // 8, "big"
                            ).decode("utf-8", errors="replace")
                            return info
                        except ValueError:
                            pass
                a += 1

        return info

    @classmethod
    def _block_diagnostics(cls, raw_input: str) -> dict[str, Any]:
        tokens = [t.strip() for t in re.split(r"[\s,;]+", raw_input.strip()) if t.strip()]
        hex_blocks = [t for t in tokens if len(t) >= 8 and len(t) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", t)]
        if not hex_blocks:
            return {}

        combined = "".join(hex_blocks)
        try:
            raw_bytes = bytes.fromhex(combined)
        except ValueError:
            return {}

        block_sizes_bits = sorted({len(b) * 4 for b in hex_blocks})
        unique_blocks = len(set(b.lower() for b in hex_blocks))
        entropy = cls._shannon_entropy(raw_bytes)
        diag: dict[str, Any] = {
            "hex_block_count": len(hex_blocks),
            "block_sizes_bits": block_sizes_bits,
            "total_bytes": len(raw_bytes),
            "total_bits": len(raw_bytes) * 8,
            "shannon_entropy_bits_per_byte": entropy,
            "ecb_duplicate_blocks": len(hex_blocks) - unique_blocks,
        }
        hints: list[str] = []
        if block_sizes_bits == [64]:
            hints.append("Uniform 64-bit (8-byte) blocks: typical of DES, 3DES, Blowfish, TEA/XTEA, or SipHash.")
        elif block_sizes_bits == [128]:
            hints.append("Uniform 128-bit (16-byte) blocks: typical of AES or 128-bit hashes (MD5/NTLM).")
        if len(raw_bytes) == 32:
            hints.append("Total length is 32 bytes (256 bits): matches 4x64-bit blocks or a 256-bit key/SHA-256 digest.")
        if entropy >= 7.0:
            hints.append("High entropy (>=7.0 bits/byte): strong indicator of modern block/stream ciphertext or hash output (not simple substitution).")
        if diag["ecb_duplicate_blocks"] > 0:
            hints.append("Duplicate ciphertext blocks detected: strong ECB-mode indicator.")
        diag["cryptanalysis_hints"] = hints
        return diag

    def analyze_text(self, raw_input: str) -> dict[str, Any]:
        import base64

        sample = (raw_input or "").strip()
        decodings: dict[str, str] = {}
        flags: list[str] = self._FLAG_RE.findall(sample)

        # Recursive multi-layer decoding
        recursive_chains = self._recursive_decode(sample, max_depth=4)
        for ch in recursive_chains:
            decodings[ch["chain"]] = ch["output"]

        # Individual line/token decodes for multi-block inputs
        tokens = [t.strip() for t in re.split(r"[\s]+", sample) if t.strip()]
        if len(tokens) > 1:
            for idx, tok in enumerate(tokens[:16]):
                for method, out in self._try_single_decode(tok):
                    decodings[f"block_{idx + 1}_{method}"] = out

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

        # Classical ciphers: ROT13, Atbash, Caesar, Rail Fence
        rot13 = self._caesar_shift(sample, 13)
        if rot13 != sample and self._english_score(rot13) > 0.35:
            decodings["rot13"] = rot13
        atbash = self._atbash(sample)
        if atbash != sample and self._english_score(atbash) > 0.45:
            decodings["atbash"] = atbash
        for rails in range(2, 6):
            rf = self._rail_fence_decode(sample, rails)
            if rf != sample and self._english_score(rf) > 0.5:
                decodings[f"rail_fence_{rails}"] = rf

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

        # Single-byte & repeating-key XOR attacks on hex input
        xor_candidates: list[dict[str, Any]] = []
        repeating_xor: list[dict[str, Any]] = []
        compact_hex = re.sub(r"\s+", "", sample)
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
            repeating_xor = self._repeating_xor_attack(raw_bytes)

        rsa_analysis = self._analyze_rsa(sample)
        if rsa_analysis.get("recovered_plaintext"):
            decodings["rsa_plaintext"] = rsa_analysis["recovered_plaintext"]

        block_diagnostics = self._block_diagnostics(sample)

        all_candidate_texts = [
            *decodings.values(),
            *(c["text"] for c in top_caesar),
            *(x["text"] for x in xor_candidates),
            *(r["text"] for r in repeating_xor),
        ]
        for val in all_candidate_texts:
            for f in self._FLAG_RE.findall(str(val)):
                if f not in flags:
                    flags.append(f)

        return {
            "input_preview": sample[:200],
            "hash_types": self._identify_hash(compact_hex if len(tokens) == 1 else sample),
            "decodings": decodings,
            "caesar_candidates": top_caesar,
            "xor_candidates": xor_candidates,
            "repeating_xor_candidates": repeating_xor,
            "rsa_analysis": rsa_analysis,
            "block_diagnostics": block_diagnostics,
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
