"""MalScope analyzers: static reversing, source/binary scanning, URL/TLS inspection, VTGraph.

Defensive tooling only: everything here inspects data statically, nothing executes it.
"""
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import os
import io
import ipaddress
import math
import re
import socket
import ssl
import struct
from urllib.parse import urljoin, urlparse
import zipfile

from bs4 import BeautifulSoup
import networkx as nx
import requests

MAX_FETCH = 2 * 1024 * 1024        # 2 MB per fetched page
MAX_ZIP_MEMBERS = 500
MAX_MEMBER_SIZE = 5 * 1024 * 1024
UA = "MalScope/1.1 (+local audit & reversing tool)"
URL_MODEL_PATH = os.environ.get(
    "MALSCOPE_URL_MODEL",
    os.path.join(os.path.dirname(__file__), "models", "url_threat.joblib"),
)
_URL_MODEL = None
_URL_MODEL_LOADED = False


def classify_url_ml(url: str):
    """Return the optional learned phishing prediction without changing rule scores."""
    global _URL_MODEL, _URL_MODEL_LOADED
    if not _URL_MODEL_LOADED:
        _URL_MODEL_LOADED = True
        if os.path.isfile(URL_MODEL_PATH):
            try:
                import joblib
                _URL_MODEL = joblib.load(URL_MODEL_PATH)
            except Exception:
                _URL_MODEL = None
    if _URL_MODEL is None:
        return None
    try:
        probabilities = _URL_MODEL.predict_proba([url])[0]
        classes = list(_URL_MODEL.classes_)
        class_probabilities = {
            ("benign" if label == "legitimate" else str(label)): float(probability)
            for label, probability in zip(classes, probabilities)
        }
        predicted_label = max(class_probabilities, key=class_probabilities.get)
        return {
            "label": predicted_label,
            "probability": round(class_probabilities[predicted_label], 4),
            "class_probabilities": {
                label: round(probability, 4)
                for label, probability in class_probabilities.items()
            },
            "phishing_probability": round(class_probabilities.get("phishing", 0.0), 4),
            "malware_probability": round(class_probabilities.get("malware", 0.0), 4),
        }
    except Exception:
        return None

# ---------------------------------------------------------------- rules
# (id, severity 1-10, description, regex, flags)
RULES = [
    ("PS_ENC", 7, "PowerShell encoded command", rb"powershell[^\n]{0,80}-(enc|encodedcommand)\b", re.I),
    ("PS_DL", 7, "PowerShell download cradle", rb"(DownloadString|DownloadFile|Invoke-WebRequest|IEX\s*\(|Invoke-Expression)", re.I),
    ("LOLBIN_EXEC", 7, "Living-off-the-Land binary execution", rb"\b(certutil\s+-urlcache|mshta\s+https?://|rundll32\.exe|regsvr32\s+/s|bitsadmin\s+/transfer)", re.I),
    ("JS_EVAL_B64", 6, "eval() combined with base64 decode", rb"eval\s*\(\s*(atob|unescape|String\.fromCharCode)", re.I),
    ("JS_OBFUSC", 4, "Heavy hex/char obfuscation", rb"(\\x[0-9a-f]{2}){12,}", re.I),
    ("HTML_SMUGGLING", 6, "HTML smuggling blob/atob download", rb"(URL\.createObjectURL|msSaveOrOpenBlob|new\s+Blob\s*\(\s*\[)", re.I),
    ("WSCRIPT_SHELL", 6, "WScript.Shell / ActiveX execution", rb"(WScript\.Shell|ActiveXObject|Scripting\.FileSystemObject)", re.I),
    ("VBA_AUTOEXEC", 6, "Office macro auto-execute", rb"(Auto_Open|AutoOpen|Document_Open|Workbook_Open)", re.I),
    ("OFFICE_DDE", 7, "Office DDE command execution", rb"(DDEAUTO|DDE\s+\"?cmd|\"?powershell)", re.I),
    ("PDF_JS_ACTION", 6, "Embedded JavaScript or OpenAction in PDF", rb"(/JavaScript|/JS\b|/OpenAction|/Launch\b)", 0),
    ("WINAPI_INJECT", 8, "Process injection API set", rb"(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC)", 0),
    ("WINAPI_ANTIDBG", 5, "Anti-debug API", rb"(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess)", 0),
    ("WINAPI_KEYLOG", 6, "Keylogging API", rb"(SetWindowsHookEx|GetAsyncKeyState|GetKeyboardState)", 0),
    ("C_PTRACE_ANTIDBG", 5, "Linux ptrace anti-debug check", rb"\bptrace\s*\(\s*PTRACE_TRACEME", 0),
    ("PERSIST_RUN", 5, "Registry Run-key persistence", rb"CurrentVersion\\Run", re.I),
    ("PERSIST_LINUX", 5, "Linux cron/systemd persistence", rb"(/etc/cron\.|/etc/systemd/system/|~/.bashrc|crontab\s+-)", re.I),
    ("SHELL_REV", 9, "Reverse shell pattern", rb"(/dev/tcp/|bash\s+-i\s+>&|nc\s+-e\s|socket\.connect.{0,60}(subprocess|pty\.spawn))", re.I),
    ("BASH_CURL_PIPE", 7, "Remote script piped directly to shell", rb"(curl|wget)[^\n]{1,120}\|\s*(ba)?sh\b", re.I),
    ("PHP_WEBSHELL", 9, "PHP web shell pattern", rb"(eval|assert|system|passthru|shell_exec|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", re.I),
    ("PY_EXEC_B64", 6, "Python exec of decoded payload", rb"exec\s*\(\s*(base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode)", re.I),
    ("PY_C2_SOCKET", 6, "Python raw socket + subprocess execution", rb"socket\.socket\(.{0,160}subprocess\.(Popen|run|call)", re.S),
    ("CRYPTO_RANSOM", 7, "Ransom note keywords", rb"(your files (have been|are) encrypted|bitcoin wallet|decrypt your files|monero)", re.I),
    ("MINER", 6, "Crypto-miner indicators", rb"(stratum\+tcp://|xmrig|cryptonight|coinhive)", re.I),
    ("CRED_HARVEST", 5, "Credential store access", rb"(Login Data|logins\.json|key4\.db|wallet\.dat|/etc/shadow)", re.I),
    ("EICAR", 10, "EICAR antivirus test string", rb"EICAR-STANDARD-ANTIVIRUS-TEST-FILE", 0),
]
COMPILED = [(i, s, d, re.compile(p, f)) for i, s, d, p, f in RULES]

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga",
    "work", "country", "kim", "loan", "icu", "cfd", "sbs", "rest", "surf",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rebrand.ly", "is.gd", "rb.gy", "ow.ly", "shorturl.at"}
PAYLOAD_EXT_RX = re.compile(r"\.(exe|dll|scr|ps1|bat|vbs|hta|msi|jar|apk|iso|img|zip|rar|7z)(\?|$)", re.I)

MAGIC = [
    (b"MZ", "PE executable (Windows)"), (b"\x7fELF", "ELF executable (Linux/Unix)"),
    (b"PK\x03\x04", "ZIP / Office OOXML / JAR"), (b"%PDF", "PDF document"),
    (b"\xd0\xcf\x11\xe0", "OLE2 (legacy Office)"), (b"#!", "Script with shebang"),
    (b"\xca\xfe\xba\xbe", "Mach-O / Java class"), (b"Rar!", "RAR archive"),
    (b"\x1f\x8b", "GZIP"), (b"7z\xbc\xaf", "7-Zip"),
]

IOC_PATTERNS = {
    "url": re.compile(rb"https?://[^\s\"'<>\\)]{4,200}", re.I),
    "onion": re.compile(rb"\b[a-z2-7]{16,56}\.onion\b", re.I),
    "ipv4": re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "email": re.compile(rb"\b[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "domain": re.compile(rb"\b(?:[a-z0-9-]{2,63}\.)+(?:com|net|org|io|ru|cn|top|xyz|info|biz|cc|tk|onion|pw|su)\b", re.I),
    "sha256": re.compile(rb"\b[a-f0-9]{64}\b", re.I),
    "md5": re.compile(rb"\b[a-f0-9]{32}\b", re.I),
}

SUSPICIOUS_IMPORT_CATEGORIES = {
    "Injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "OpenProcess"},
    "Anti-Debug": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "OutputDebugStringW"},
    "Keylogging": {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState"},
    "Network / C2": {"InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup", "connect", "send", "recv", "HttpSendRequestA", "WinHttpOpen"},
    "Persistence / Reg": {"RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW", "StartServiceA"},
    "Crypto / Ransom": {"CryptEncrypt", "CryptGenKey", "CryptAcquireContextA", "CryptAcquireContextW", "BCryptEncrypt"},
    "Execution": {"WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"},
}


# ---------------------------------------------------------------- helpers
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(data).values()), 3)


def hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def file_type(data: bytes) -> str:
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    head = data[:2000]
    try:
        head.decode("utf-8")
        return "Text / source code"
    except UnicodeDecodeError:
        return "Unknown binary"


def extract_strings(data: bytes, min_len=6, limit=300):
    out = [m.decode("ascii", "ignore") for m in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)]
    utf16 = [m.decode("utf-16le", "ignore") for m in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)]
    return list(dict.fromkeys(out + utf16))[:limit]


def categorize_strings(data: bytes) -> dict:
    """Group extracted strings into reversing-relevant buckets."""
    strs = extract_strings(data, min_len=5, limit=500)
    cats = {"commands": [], "registry": [], "paths": [], "apis": [], "sample": strs[:60]}
    cmd_rx = re.compile(r"(powershell|cmd\.exe|/bin/(ba)?sh|curl\s+|wget\s+|certutil|mshta|rundll32|chmod\s+\+x)", re.I)
    reg_rx = re.compile(r"(HKEY_|HKLM\\|HKCU\\|CurrentVersion\\|Software\\Microsoft)", re.I)
    path_rx = re.compile(r"([A-Za-z]:\\[^\s\"']{3,80}|/(?:etc|tmp|var|usr|bin|dev/shm)/[^\s\"']{2,60})")
    all_apis = {fn for s in SUSPICIOUS_IMPORT_CATEGORIES.values() for fn in s}
    for s in strs:
        if cmd_rx.search(s) and len(cats["commands"]) < 20:
            cats["commands"].append(s[:140])
        if reg_rx.search(s) and len(cats["registry"]) < 20:
            cats["registry"].append(s[:140])
        if path_rx.search(s) and len(cats["paths"]) < 20:
            cats["paths"].append(s[:140])
        for api in all_apis:
            if api in s and api not in cats["apis"] and len(cats["apis"]) < 30:
                cats["apis"].append(api)
    return cats


def decode_obfuscated(data: bytes) -> list:
    """Statically decode embedded Base64 and hex-escape blobs for reversing preview."""
    previews = []
    seen = set()
    for m in re.finditer(rb"[A-Za-z0-9+/]{24,}={0,2}", data):
        raw = m.group(0)
        if len(raw) % 4 != 0 or raw in seen:
            continue
        seen.add(raw)
        try:
            dec = base64.b64decode(raw, validate=True)
        except Exception:
            continue
        if not dec:
            continue
        # Handle UTF-16LE PowerShell payloads as well as UTF-8/ASCII
        text = ""
        if b"\x00" in dec[:40]:
            try:
                t16 = dec.decode("utf-16le")
                if sum(c.isprintable() or c in "\r\n\t" for c in t16) / len(t16) > 0.85:
                    text = t16
            except UnicodeDecodeError:
                pass
        if not text:
            printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in dec) / len(dec)
            if printable > 0.85:
                text = dec.decode("ascii", "ignore")
        if text:
            sub_hits = [h["id"] for h in run_rules(text.encode("utf-8", "ignore"))]
            previews.append({
                "encoding": "base64",
                "encoded": raw[:60].decode("ascii", "ignore"),
                "decoded": text[:200],
                "rule_hits": sub_hits,
            })
        if len(previews) >= 10:
            break

    for m in re.finditer(rb"(?:\\x[0-9a-fA-F]{2}){8,}", data):
        try:
            raw_hex = m.group(0).decode("ascii")
            dec = bytes.fromhex(raw_hex.replace("\\x", ""))
            text = dec.decode("ascii", "ignore")
            if sum(c.isprintable() for c in text) / max(1, len(text)) > 0.7:
                previews.append({
                    "encoding": "hex-escape",
                    "encoded": raw_hex[:60],
                    "decoded": text[:200],
                    "rule_hits": [h["id"] for h in run_rules(dec)],
                })
        except Exception:
            pass
        if len(previews) >= 15:
            break
    return previews


def extract_iocs(data: bytes) -> dict:
    res = {}
    for name, rx in IOC_PATTERNS.items():
        vals = sorted({m.decode("ascii", "ignore") for m in rx.findall(data)})
        if name == "ipv4":
            vals = [v for v in vals if not v.startswith(("0.", "127."))]
        res[name] = vals[:100]
    return res


def _rva_to_offset(rva: int, sections: list):
    for s in sections:
        va = s["virtual_address"]
        span = max(s["virtual_size"], s["raw_size"])
        if va <= rva < va + span:
            return s["raw_addr"] + (rva - va)
    return None


def _read_cstr(data: bytes, off: int, limit=128) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\0", off, min(len(data), off + limit))
    if end == -1:
        end = min(len(data), off + limit)
    return data[off:end].decode("ascii", "ignore")


def parse_pe(data: bytes):
    """PE32/PE32+ header, section, and import table parser (pure Python, no external deps)."""
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return None
        machine, nsec, ts = struct.unpack_from("<HHI", data, e_lfanew + 4)
        opt_size, chars = struct.unpack_from("<HH", data, e_lfanew + 20)
        opt_off = e_lfanew + 24
        if opt_off + opt_size > len(data) or opt_size < 24:
            return None
        magic = struct.unpack_from("<H", data, opt_off)[0]
        is_pe64 = magic == 0x20B
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        subsystem = struct.unpack_from("<H", data, opt_off + 68)[0] if opt_size >= 70 else 0

        sec_off = opt_off + opt_size
        sections = []
        for i in range(min(nsec, 96)):
            o = sec_off + i * 40
            if o + 40 > len(data):
                break
            name = data[o:o + 8].rstrip(b"\0").decode("ascii", "ignore")
            vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, o + 8)
            flags = struct.unpack_from("<I", data, o + 36)[0]
            sections.append({
                "name": name, "virtual_size": vsize, "virtual_address": vaddr,
                "raw_size": rsize, "raw_addr": raddr,
                "entropy": entropy(data[raddr:raddr + rsize]) if raddr < len(data) else 0.0,
                "executable": bool(flags & 0x20000000), "writable": bool(flags & 0x80000000),
            })

        # Parse Import Directory Table (DataDirectory[1])
        imports = {}
        dd_off = opt_off + (112 if is_pe64 else 96)
        if opt_off + opt_size >= dd_off + 16:
            imp_rva, imp_size = struct.unpack_from("<II", data, dd_off + 8)
            imp_off = _rva_to_offset(imp_rva, sections) if imp_rva else None
            if imp_off is not None:
                for idx in range(128):
                    desc_off = imp_off + idx * 20
                    if desc_off + 20 > len(data):
                        break
                    ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", data, desc_off)
                    if not (ilt_rva or name_rva or iat_rva):
                        break
                    dll = _read_cstr(data, _rva_to_offset(name_rva, sections))
                    if not dll:
                        continue
                    thunk_off = _rva_to_offset(ilt_rva or iat_rva, sections)
                    fns = []
                    step = 8 if is_pe64 else 4
                    ord_flag = 1 << (63 if is_pe64 else 31)
                    if thunk_off is not None:
                        for t in range(256):
                            toff = thunk_off + t * step
                            if toff + step > len(data):
                                break
                            val = struct.unpack_from("<Q" if is_pe64 else "<I", data, toff)[0]
                            if val == 0:
                                break
                            if val & ord_flag:
                                fns.append(f"Ordinal#{val & 0xFFFF}")
                            else:
                                hint_off = _rva_to_offset(val & 0x7FFFFFFF, sections)
                                fn = _read_cstr(data, hint_off + 2 if hint_off is not None else None)
                                if fn:
                                    fns.append(fn)
                    imports[dll] = fns[:80]

        suspicious_imports = {}
        all_imported = {fn for fns in imports.values() for fn in fns}
        for cat, api_set in SUSPICIOUS_IMPORT_CATEGORIES.items():
            matched = sorted(all_imported & api_set)
            if matched:
                suspicious_imports[cat] = matched

        subsys_map = {1: "Native/Driver", 2: "Windows GUI", 3: "Windows CUI (Console)"}
        try:
            compile_utc = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except Exception:
            compile_utc = f"invalid ({ts})"

        return {
            "machine": {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64"}.get(machine, hex(machine)),
            "timestamp": ts,
            "compile_time_utc": compile_utc,
            "is_dll": bool(chars & 0x2000),
            "entry_point": hex(entry_rva),
            "subsystem": subsys_map.get(subsystem, str(subsystem)),
            "sections": [{k: s[k] for k in ("name", "virtual_size", "raw_size", "entropy", "executable", "writable")} for s in sections],
            "imports": imports,
            "suspicious_imports": suspicious_imports,
        }
    except Exception:
        return None


def parse_elf(data: bytes):
    """Minimal ELF32/ELF64 parser for Linux/IoT binary reversing."""
    try:
        if len(data) < 52 or data[:4] != b"\x7fELF":
            return None
        ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
        ei_data = data[5]   # 1 = little endian, 2 = big endian
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            return None
        end = "<" if ei_data == 1 else ">"
        is64 = ei_class == 2
        e_type, e_machine = struct.unpack_from(end + "HH", data, 16)
        if is64:
            if len(data) < 64:
                return None
            e_entry, _e_phoff, e_shoff = struct.unpack_from(end + "QQQ", data, 24)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 58)
        else:
            e_entry, _e_phoff, e_shoff = struct.unpack_from(end + "III", data, 24)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 46)

        shstr = b""
        if e_shoff and e_shstrndx < e_shnum:
            str_hdr = e_shoff + e_shstrndx * e_shentsize
            if str_hdr + e_shentsize <= len(data):
                if is64:
                    sh_off, sh_sz = struct.unpack_from(end + "QQ", data, str_hdr + 24)
                else:
                    sh_off, sh_sz = struct.unpack_from(end + "II", data, str_hdr + 16)
                shstr = data[sh_off:sh_off + sh_sz]

        sections = []
        if e_shoff and e_shentsize >= (64 if is64 else 40):
            for i in range(min(e_shnum, 96)):
                o = e_shoff + i * e_shentsize
                if o + e_shentsize > len(data):
                    break
                if is64:
                    sh_name, _t, sh_flags, _addr, sh_offset, sh_size = struct.unpack_from(end + "IIQQQQ", data, o)
                else:
                    sh_name, _t, sh_flags, _addr, sh_offset, sh_size = struct.unpack_from(end + "IIIIII", data, o)
                name = _read_cstr(shstr, sh_name, 48) if shstr else f"sec_{i}"
                sec_bytes = data[sh_offset:sh_offset + sh_size] if sh_offset + sh_size <= len(data) else b""
                sections.append({
                    "name": name or f"sec_{i}",
                    "raw_size": sh_size,
                    "entropy": entropy(sec_bytes) if sh_size else 0.0,
                    "executable": bool(sh_flags & 0x4),
                    "writable": bool(sh_flags & 0x1),
                })

        mach_map = {3: "x86", 62: "x86_64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V"}
        type_map = {1: "ET_REL (Relocatable)", 2: "ET_EXEC (Executable)", 3: "ET_DYN (Shared/PIE)"}
        return {
            "class": "ELF64" if is64 else "ELF32",
            "endian": "little" if ei_data == 1 else "big",
            "type": type_map.get(e_type, hex(e_type)),
            "machine": mach_map.get(e_machine, hex(e_machine)),
            "entry_point": hex(e_entry),
            "sections": sections[:40],
            "stripped": not any(s["name"] == ".symtab" for s in sections),
        }
    except Exception:
        return None


def run_rules(data: bytes):
    hits = []
    for rid, sev, desc, rx in COMPILED:
        m = rx.search(data)
        if m:
            hits.append({"id": rid, "severity": sev, "description": desc,
                         "match": m.group(0)[:120].decode("ascii", "replace")})
    return hits


def verdict(score: int) -> str:
    return "malicious" if score >= 70 else "suspicious" if score >= 30 else "clean-ish"


# ---------------------------------------------------------------- file / source scan
def analyze_bytes(data: bytes, name="sample") -> dict:
    ent = entropy(data)
    ftype = file_type(data)
    hits = run_rules(data)
    pe = parse_pe(data)
    elf = parse_elf(data) if not pe else None
    decoded = decode_obfuscated(data)
    str_cats = categorize_strings(data)
    findings = list(hits)
    score = 0
    for h in hits:
        score += h["severity"] * 6
    if decoded:
        for d in decoded:
            if d["rule_hits"]:
                findings.append({
                    "id": f"DECODED_{d['encoding'].upper()}",
                    "severity": 7,
                    "description": f"Obfuscated {d['encoding']} payload triggers {', '.join(d['rule_hits'])}",
                    "match": d["decoded"][:100],
                })
                score += 30
    if pe:
        for s in pe["sections"]:
            if s["executable"] and s["writable"]:
                findings.append({"id": "PE_RWX", "severity": 6, "description": f"Section {s['name']} is RWX", "match": ""})
                score += 25
            if s["entropy"] > 7.2 and s["raw_size"] > 1024:
                findings.append({"id": "PE_PACKED", "severity": 5, "description": f"Section {s['name']} high entropy ({s['entropy']}), likely packed", "match": ""})
                score += 15
        for cat, apis in pe.get("suspicious_imports", {}).items():
            if cat in ("Injection", "Keylogging", "Crypto / Ransom"):
                findings.append({"id": f"IMP_{cat.upper()[:8]}", "severity": 6, "description": f"Suspicious PE imports ({cat})", "match": ", ".join(apis[:6])})
                score += 20
    elif elf:
        for s in elf["sections"]:
            if s["executable"] and s["writable"]:
                findings.append({"id": "ELF_RWX", "severity": 6, "description": f"ELF section {s['name']} is WX", "match": ""})
                score += 20
            if s["entropy"] > 7.2 and s["raw_size"] > 1024:
                findings.append({"id": "ELF_PACKED", "severity": 5, "description": f"ELF section {s['name']} high entropy ({s['entropy']})", "match": ""})
                score += 15
    elif ent > 7.5 and len(data) > 4096 and ftype not in ("ZIP / Office OOXML / JAR", "GZIP", "7-Zip", "RAR archive"):
        findings.append({"id": "HIGH_ENTROPY", "severity": 4, "description": f"Overall entropy {ent} suggests encryption/packing", "match": ""})
        score += 15
    if any(h["id"] == "EICAR" for h in hits):
        score = max(score, 90)
    score = min(100, score)
    return {
        "name": name, "size": len(data), "type": ftype, "entropy": ent,
        "hashes": hashes(data), "pe": pe, "elf": elf, "findings": findings,
        "decoded_blobs": decoded,
        "iocs": extract_iocs(data),
        "strings": str_cats,
        "strings_sample": str_cats["sample"],
        "score": score, "verdict": verdict(score),
    }


def deep_scan(data: bytes, name="sample") -> dict:
    """Scan a file; if it is a ZIP, scan every member in memory (no extraction to disk)."""
    result = analyze_bytes(data, name)
    members = []
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist()[:MAX_ZIP_MEMBERS]:
                    if info.is_dir() or info.file_size > MAX_MEMBER_SIZE:
                        continue
                    if ".." in info.filename or info.filename.startswith("/"):
                        members.append({"name": info.filename, "verdict": "suspicious", "score": 40,
                                        "findings": [{"id": "ZIP_TRAVERSAL", "severity": 7, "description": "Path traversal in archive", "match": ""}]})
                        continue
                    try:
                        sub = analyze_bytes(z.read(info), info.filename)
                    except Exception:
                        continue
                    members.append({k: sub[k] for k in ("name", "size", "type", "score", "verdict", "findings", "hashes")})
        except zipfile.BadZipFile:
            pass
    if members:
        result["members"] = members
        result["score"] = max([result["score"]] + [m["score"] for m in members])
        result["verdict"] = verdict(result["score"])
    return result


def fetch_bytes(url: str, allow_private=False):
    check_url_safe(url, allow_private)
    r = requests.get(url, headers={"User-Agent": UA}, timeout=10, stream=True, allow_redirects=True)
    buf = b""
    for chunk in r.iter_content(65536):
        buf += chunk
        if len(buf) > MAX_FETCH:
            break
    return buf, r


# ---------------------------------------------------------------- URL inspection
def check_url_safe(url: str, allow_private=False):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Only http/https URLs are accepted")
    if allow_private:
        return
    for _fam, *_rest, sockaddr in socket.getaddrinfo(p.hostname, None):
        ip = ipaddress.ip_address(sockaddr[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise ValueError(f"Blocked: {p.hostname} resolves to non-public address {ip}")


def url_heuristics(url: str):
    p = urlparse(url)
    host = (p.hostname or "").lower()
    flags, score = [], 0
    def add(msg, pts):
        nonlocal score
        flags.append(msg); score += pts
    try:
        ipaddress.ip_address(host); add("Host is a raw IP address", 20)
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        add("Punycode (possible homograph)", 20)
    if "@" in (p.netloc or ""):
        add("Credentials / '@' in authority", 25)
    if host.count(".") >= 4:
        add("Many subdomain levels", 10)
    if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        add("Suspicious TLD", 10)
    if host in SHORTENERS:
        add("URL shortener", 10)
    if PAYLOAD_EXT_RX.search(p.path or ""):
        add("Direct payload/archive extension", 15)
    if p.port and p.port not in (80, 443):
        add(f"Non-standard port ({p.port})", 10)
    if len(url) > 120:
        add("Very long URL", 5)
    if re.search(r"(login|verify|secure|account|update|wallet|signin|paypal|microsoft|office365|binance)", host, re.I):
        add("Credential/brand keywords in hostname", 15)
    if p.scheme == "http":
        add("No TLS", 5)
    return flags, score


def inspect_tls(host: str, port: int = 443) -> dict:
    """Fetch TLS certificate metadata (Subject, Issuer, SANs, validity)."""
    if not host:
        return {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        if not cert:
            return {}
        subj = dict(x[0] for x in cert.get("subject", ()))
        iss = dict(x[0] for x in cert.get("issuer", ()))
        sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:25]
        return {
            "cn": subj.get("commonName", ""),
            "issuer": iss.get("organizationName") or iss.get("commonName", ""),
            "not_before": cert.get("notBefore", ""),
            "not_after": cert.get("notAfter", ""),
            "sans": sans,
        }
    except Exception as e:
        return {"error": str(e)[:120]}


def inspect_url(url: str, allow_private=False) -> dict:
    url = url.strip()
    out = {"url": url, "flags": [], "score": 0, "dns": {}, "tls": {}, "http": {}, "page": {}, "findings": []}
    ml_result = classify_url_ml(url)
    if ml_result is not None:
        out["ml"] = ml_result
    try:
        flags, score = url_heuristics(url)
        out["flags"], out["score"] = flags, score
        p = urlparse(url)
        host = p.hostname
        out["dns"] = resolve_host(host)
        if p.scheme == "https" and host:
            check_url_safe(url, allow_private)
            out["tls"] = inspect_tls(host, p.port or 443)
        body, r = fetch_bytes(url, allow_private)
        out["http"] = {
            "status": r.status_code, "final_url": r.url,
            "redirects": [h.headers.get("Location", "") for h in r.history],
            "server": r.headers.get("Server", ""), "content_type": r.headers.get("Content-Type", ""),
            "missing_security_headers": [h for h in ("Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security") if h not in r.headers],
        }
        out["hashes"] = hashes(body)
        if len(r.history) >= 3:
            out["flags"].append("Long redirect chain"); out["score"] += 10
        out["findings"] = run_rules(body)
        out["score"] += sum(h["severity"] * 5 for h in out["findings"])
        if "html" in r.headers.get("Content-Type", "").lower():
            soup = BeautifulSoup(body, "html.parser")
            forms_pw = [f for f in soup.find_all("form") if f.find("input", {"type": "password"})]
            iframes = [i.get("src", "") for i in soup.find_all("iframe")]
            scripts = [urljoin(r.url, s["src"]) for s in soup.find_all("script", src=True)]
            ext_hosts = sorted({urlparse(s).hostname for s in scripts if urlparse(s).hostname and urlparse(s).hostname != host})
            meta_ref = soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)})
            out["page"] = {
                "title": (soup.title.string.strip() if soup.title and soup.title.string else ""),
                "password_forms": len(forms_pw), "iframes": iframes[:10],
                "external_script_hosts": ext_hosts[:20], "meta_refresh": bool(meta_ref),
                "links": len(soup.find_all("a")),
            }
            if forms_pw and out["dns"].get("ips"):
                out["flags"].append("Page has password form"); out["score"] += 10
            if iframes:
                out["flags"].append("Contains iframes"); out["score"] += 5
            if meta_ref:
                out["flags"].append("Meta refresh redirect"); out["score"] += 5
            out["page"]["iocs"] = extract_iocs(body)
    except Exception as e:
        out["error"] = str(e)
    out["score"] = min(100, out["score"])
    out["verdict"] = verdict(out["score"])
    return out


def inspect_urls(urls, allow_private=False, workers=8):
    """Batch inspection - never one URL at a time."""
    urls = [u for u in dict.fromkeys(u.strip() for u in urls) if u]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda u: inspect_url(u, allow_private), urls))
    return results


# ---------------------------------------------------------------- DNS / graph
def resolve_host(host: str) -> dict:
    info = {"host": host, "ips": [], "aliases": [], "ptr": {}}
    try:
        name, aliases, ips = socket.gethostbyname_ex(host)
        info["canonical"], info["aliases"], info["ips"] = name, aliases, ips
    except Exception as e:
        info["error"] = str(e)
    try:
        for fam, *_r, sa in socket.getaddrinfo(host, None, socket.AF_INET6):
            if sa[0] not in info["ips"]:
                info["ips"].append(sa[0])
    except Exception:
        pass
    for ip in info["ips"]:
        try:
            info["ptr"][ip] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
    return info


def build_graph(url_results) -> dict:
    """VT-Graph-style relationship graph: URL, domain, IP, /24 subnet, PTR, TLS cert, redirects, scripts, IOCs."""
    g = nx.Graph()
    def node(n, kind):
        if n and not g.has_node(n):
            g.add_node(n, kind=kind)

    for r in url_results:
        host = urlparse(r["url"]).hostname
        node(r["url"], "url"); node(host, "domain"); g.add_edge(r["url"], host, rel="hosted_on")
        for ip in r.get("dns", {}).get("ips", []):
            node(ip, "ip"); g.add_edge(host, ip, rel="resolves_to")
            ptr = r["dns"].get("ptr", {}).get(ip)
            if ptr:
                node(ptr, "domain"); g.add_edge(ip, ptr, rel="ptr")
            if "." in ip and ":" not in ip:
                subnet = ".".join(ip.split(".")[:3]) + ".0/24"
                node(subnet, "subnet"); g.add_edge(ip, subnet, rel="in_subnet")
        for a in r.get("dns", {}).get("aliases", []):
            node(a, "domain"); g.add_edge(host, a, rel="alias")
        tls = r.get("tls", {})
        if tls.get("cn"):
            cert_id = f"cert:{tls['cn']} ({tls.get('issuer', '?')})"
            node(cert_id, "cert"); g.add_edge(host, cert_id, rel="uses_cert")
            for san in tls.get("sans", [])[:8]:
                if san != host and not san.startswith("*."):
                    node(san, "domain"); g.add_edge(cert_id, san, rel="cert_san")
        for loc in r.get("http", {}).get("redirects", []):
            h = urlparse(loc).hostname
            if h:
                node(h, "domain"); g.add_edge(host, h, rel="redirects_to")
        for h in r.get("page", {}).get("external_script_hosts", []):
            node(h, "domain"); g.add_edge(host, h, rel="loads_script_from")
        for ip in r.get("page", {}).get("iocs", {}).get("ipv4", [])[:10]:
            node(ip, "ip"); g.add_edge(host, ip, rel="references")

    # Prune single-IP subnets so the graph stays focused on shared infrastructure
    for n, d in list(g.nodes(data=True)):
        if d["kind"] == "subnet" and g.degree(n) <= 1:
            g.remove_node(n)

    shared = [n for n, d in g.nodes(data=True) if d["kind"] in ("ip", "cert", "subnet") and g.degree(n) > 1]
    return {
        "nodes": [{"id": n, **d, "degree": g.degree(n)} for n, d in g.nodes(data=True)],
        "edges": [{"source": a, "target": b, **d} for a, b, d in g.edges(data=True)],
        "shared_infra": shared,
    }
