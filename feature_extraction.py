
import hashlib
import math
import os
import re
from collections import Counter

EXECUTABLE_EXTS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".scr", ".com"}
SUSPICIOUS_TERMS = [
    b"powershell", b"cmd.exe", b"rundll32", b"wscript", b"cscript",
    b"createprocess", b"virtualalloc", b"writeprocessmemory",
    b"frombase64string", b"eval(", b"exec("
]
KNOWN_HEADERS = {
    ".pdf": [b"%PDF-"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".gif": [b"GIF87a", b"GIF89a"],
    ".zip": [b"PK\x03\x04", b"PK\x05\x06"],
    ".exe": [b"MZ"],
    ".dll": [b"MZ"],
}

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

def extract_features_from_bytes(filename: str, data: bytes) -> dict:
    name = os.path.basename(filename)
    ext = os.path.splitext(name)[1].lower() or "[no extension]"
    size = len(data)
    sample = data[:1024 * 1024]  # limit analysis to first 1 MiB
    printable = sum(32 <= b <= 126 or b in (9, 10, 13) for b in sample)
    printable_ratio = printable / max(1, len(sample))
    entropy = shannon_entropy(sample)
    header_options = KNOWN_HEADERS.get(ext)
    magic_mismatch = int(bool(header_options) and not any(data.startswith(h) for h in header_options))
    lower = sample.lower()
    keyword_count = sum(lower.count(term) for term in SUSPICIOUS_TERMS)
    parts = name.lower().split(".")
    double_extension = int(len(parts) >= 3 and parts[-2] in {"pdf", "doc", "docx", "jpg", "png", "txt"})
    return {
        "extension": ext,
        "size_bytes": size,
        "entropy": round(entropy, 4),
        "printable_ratio": round(printable_ratio, 4),
        "magic_mismatch": magic_mismatch,
        "keyword_count": keyword_count,
        "double_extension": double_extension,
        "executable_extension": int(ext in EXECUTABLE_EXTS),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

def extract_features_from_path(path: str) -> dict:
    with open(path, "rb") as f:
        data = f.read(1024 * 1024)
    return extract_features_from_bytes(os.path.basename(path), data)
