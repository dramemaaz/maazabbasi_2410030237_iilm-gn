#!/usr/bin/env python3
"""
iotscan - IoT Firmware Static Vulnerability Scanner

Pipeline (matches the Phase-I report):
  1. Ingestion & extraction   -> unblob / binwalk / tar / zip / existing directory
  2. Secrets Hunter           -> regex + Shannon entropy, shadow/passwd checks, private keys
  3. Binary Mitigation Check  -> ELF NX / PIE / RELRO / stack canary (pure-Python parser)
  4. Configuration Auditor    -> insecure services and defaults (telnet, ftp, ssh, debug)
  5. SBOM & CVE Mapper        -> component version detection, CVE lookup (local DB, optional NVD)
  6. Scoring & Reporting      -> CWE tagged findings, JSON + HTML report, CycloneDX SBOM

Usage:
  python3 iotscan.py firmware.bin -o out/            # extract + scan
  python3 iotscan.py ./extracted_rootfs -o out/      # scan an already extracted tree
  python3 iotscan.py fw.bin -o out/ --nvd            # also query the NVD REST API
"""
import argparse, datetime, hashlib, html, json, math, os, re, shutil
import struct, subprocess, sys, tarfile, time, zipfile
from collections import Counter, defaultdict

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
MAX_READ = 32 * 1024 * 1024          # never read more than 32 MB of one file
HERE = os.path.dirname(os.path.abspath(__file__))


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
def finding(module, title, severity, cwe, path, evidence="", extra=None):
    d = {"module": module, "title": title, "severity": severity, "cwe": cwe,
         "path": path, "evidence": evidence}
    if extra:
        d.update(extra)
    return d


def walk_files(root):
    """Yield (abs_path, rel_path) for regular files. Symlinks are NOT followed
    (absolute symlinks in extracted firmware would otherwise point at the host)."""
    for dp, dn, fn in os.walk(root, followlinks=False):
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            yield p, "/" + os.path.relpath(p, root).replace(os.sep, "/")


def read_bytes(p, limit=MAX_READ):
    try:
        with open(p, "rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def shannon(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def redact(s, keep=4):
    s = s.strip()
    return s[:keep] + "*" * min(len(s) - keep, 8) if len(s) > keep else "****"


def is_elf(p):
    try:
        with open(p, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


# ----------------------------------------------------------------------------
# 1. extraction
# ----------------------------------------------------------------------------
def find_rootfs(base):
    """Pick the directory that looks most like a Linux root filesystem."""
    markers = {"bin", "etc", "lib", "usr", "sbin", "var", "www", "dev"}
    best, best_score = base, -1
    for dp, dn, _ in os.walk(base, followlinks=False):
        score = len(markers & set(dn))
        if score > best_score:
            best, best_score = dp, score
    return best


def safe_extract_tar(tf, dest):
    for m in tf.getmembers():
        target = os.path.realpath(os.path.join(dest, m.name))
        if not target.startswith(os.path.realpath(dest) + os.sep) and target != os.path.realpath(dest):
            raise RuntimeError(f"unsafe path in archive: {m.name}")
        if m.issym() or m.islnk():       # skip links entirely
            continue
        tf.extract(m, dest)


def extract(firmware, workdir):
    if os.path.isdir(firmware):
        return find_rootfs(firmware), "directory (no extraction)"
    out = os.path.join(workdir, "extracted")
    os.makedirs(out, exist_ok=True)

    if tarfile.is_tarfile(firmware):
        with tarfile.open(firmware) as tf:
            safe_extract_tar(tf, out)
        return find_rootfs(out), "tarfile"
    if zipfile.is_zipfile(firmware):
        with zipfile.ZipFile(firmware) as zf:
            for n in zf.namelist():
                t = os.path.realpath(os.path.join(out, n))
                if not t.startswith(os.path.realpath(out)):
                    raise RuntimeError(f"unsafe path in zip: {n}")
            zf.extractall(out)
        return find_rootfs(out), "zipfile"

    if shutil.which("unblob"):
        subprocess.run(["unblob", "-e", out, firmware], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return find_rootfs(out), "unblob"
    if shutil.which("binwalk"):
        subprocess.run(["binwalk", "-e", "-C", out, firmware], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return find_rootfs(out), "binwalk"
    sys.exit("error: no extractor found. Install unblob or binwalk, or pass an "
             "already-extracted directory.")


# ----------------------------------------------------------------------------
# 2. secrets hunter
# ----------------------------------------------------------------------------
SECRET_PATTERNS = [
    ("Private key material", "CRITICAL", "CWE-321",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("AWS access key ID", "HIGH", "CWE-798", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Hardcoded password in config/script", "HIGH", "CWE-798",
     re.compile(r"(?i)\b(?:pass(?:word|wd)?|pwd)\b\s*[=:]\s*['\"]?([^\s'\"#]{4,})")),
    ("Hardcoded API key / token", "HIGH", "CWE-798",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|auth[_-]?token|access[_-]?token)\b\s*[=:]\s*['\"]?([A-Za-z0-9_\-+/=]{12,})")),
    ("Credentials embedded in URL", "HIGH", "CWE-798",
     re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:([^\s/@]{3,})@[^\s/]+")),
]
PLACEHOLDER = re.compile(r"(?i)^(?:\*+|x+|null|none|changeme|example|<.*>|\$\{?\w+\}?|%s|\$\(.*\))$")
TOKEN = re.compile(r"[A-Za-z0-9+_=\-]{24,}")
KEYFILE_EXT = (".pem", ".key", ".p12", ".pfx", ".jks")
SKIP_EXT = (".png", ".jpg", ".gif", ".ico", ".gz", ".bz2", ".xz", ".ko", ".so", ".woff", ".mo")


def scan_shadow(root):
    out = []
    for rel in ("/etc/shadow", "/etc/passwd", "/etc/config/shadow"):
        p = root + rel
        if not os.path.isfile(p):
            continue
        for line in read_bytes(p, 1 << 20).decode("latin-1").splitlines():
            parts = line.split(":")
            if len(parts) < 2 or line.startswith("#"):
                continue
            user, pw = parts[0], parts[1]
            if pw == "":
                out.append(finding("secrets", f"Account '{user}' has an EMPTY password",
                                   "CRITICAL", "CWE-258", rel, f"{user}::"))
            elif pw not in ("x", "*", "!", "!!", "NP", "LK") and not pw.startswith("!"):
                weak = pw.startswith("$1$") or len(pw) == 13
                out.append(finding("secrets",
                           f"Password hash for '{user}' shipped in firmware" + (" (weak MD5/DES crypt)" if weak else ""),
                           "HIGH" if weak else "MEDIUM", "CWE-798", rel,
                           f"{user}:{pw[:6]}..."))
    return out


def scan_secrets(root):
    out, entropy_hits = scan_shadow(root), 0
    for p, rel in walk_files(root):
        low = rel.lower()
        if low.endswith(KEYFILE_EXT):
            data = read_bytes(p, 65536).decode("latin-1")
            if "PRIVATE KEY" in data:
                out.append(finding("secrets", "Private key file in firmware image", "CRITICAL",
                                   "CWE-321", rel, os.path.basename(rel)))
                continue
        if low.endswith(SKIP_EXT) or os.path.getsize(p) > 4 * 1024 * 1024:
            continue
        raw = read_bytes(p)
        if is_elf(p):
            # only look at printable runs in binaries for obvious key material
            if b"-----BEGIN" in raw and b"PRIVATE KEY-----" in raw:
                out.append(finding("secrets", "Embedded private key in binary", "CRITICAL", "CWE-321", rel, ""))
            continue
        text_like = b"\x00" not in raw[:4096]
        if not text_like:
            continue
        text = raw.decode("latin-1")
        for title, sev, cwe, rx in SECRET_PATTERNS:
            for m in rx.finditer(text):
                val = m.group(1) if m.groups() else m.group(0)
                if PLACEHOLDER.match(val):
                    continue
                out.append(finding("secrets", title, sev, cwe, rel, redact(val)))
                break                      # one hit per pattern per file is enough
        if entropy_hits < 40 and not low.endswith((".html", ".js", ".css", ".json")):
            for tok in TOKEN.findall(text):
                if (shannon(tok) >= 4.5 and re.search(r"\d", tok) and re.search(r"[a-z]", tok)
                        and re.search(r"[A-Z]", tok)):
                    out.append(finding("secrets", "High-entropy string (possible secret)", "LOW",
                                       "CWE-798", rel, redact(tok)))
                    entropy_hits += 1
                    break
    return out


# ----------------------------------------------------------------------------
# 3. ELF hardening checker (pure Python, no pyelftools needed)
# ----------------------------------------------------------------------------
PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 2, 3, 0x6474E551, 0x6474E552
DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 24, 30, 0x6FFFFFFB


def parse_elf(path):
    data = read_bytes(path)
    if data[:4] != b"\x7fELF" or len(data) < 64:
        return None
    is64 = data[4] == 2
    e = "<" if data[5] == 1 else ">"
    e_type = struct.unpack_from(e + "H", data, 16)[0]
    if is64:
        phoff = struct.unpack_from(e + "Q", data, 32)[0]
        phentsize, phnum = struct.unpack_from(e + "HH", data, 54)
    else:
        phoff = struct.unpack_from(e + "I", data, 28)[0]
        phentsize, phnum = struct.unpack_from(e + "HH", data, 42)
    segs = []
    for i in range(phnum):
        o = phoff + i * phentsize
        try:
            if is64:
                p_type, p_flags, p_off, _, _, p_filesz, _, _ = struct.unpack_from(e + "IIQQQQQQ", data, o)
            else:
                p_type, p_off, _, _, p_filesz, _, p_flags, _ = struct.unpack_from(e + "IIIIIIII", data, o)
        except struct.error:
            break
        segs.append((p_type, p_flags, p_off, p_filesz))

    types = {s[0] for s in segs}
    gnu_stack = next((s for s in segs if s[0] == PT_GNU_STACK), None)
    nx = gnu_stack is not None and not (gnu_stack[1] & 1)

    bind_now = False
    dyn = next((s for s in segs if s[0] == PT_DYNAMIC), None)
    if dyn:
        esz = 16 if is64 else 8
        fmt = e + ("qQ" if is64 else "iI")
        for o in range(dyn[2], min(dyn[2] + dyn[3], len(data) - esz + 1), esz):
            tag, val = struct.unpack_from(fmt, data, o)
            if tag == 0:
                break
            if tag == DT_BIND_NOW or (tag == DT_FLAGS and val & 0x8) or (tag == DT_FLAGS_1 and val & 0x1):
                bind_now = True

    relro = "none"
    if PT_GNU_RELRO in types:
        relro = "full" if bind_now else "partial"

    return {
        "type": {1: "REL", 2: "EXEC", 3: "DYN"}.get(e_type, str(e_type)),
        "nx": nx,
        "pie": e_type == 3 and PT_INTERP in types,
        "is_shared_lib": e_type == 3 and PT_INTERP not in types,
        "relro": relro,
        "canary": (b"__stack_chk_fail" in data) or (b"__stack_smash_handler" in data),
        "has_dynamic": dyn is not None,
    }


def scan_binaries(root):
    out, table = [], []
    for p, rel in walk_files(root):
        if not is_elf(p):
            continue
        info = parse_elf(p)
        if not info or info["type"] == "REL":      # skip .ko / object files
            continue
        table.append({"path": rel, **info})
        missing = []
        if not info["nx"]:
            missing.append("NX (executable stack)")
        if not info["canary"]:
            missing.append("stack canary")
        if info["type"] == "EXEC":
            missing.append("PIE")
        if info["relro"] == "none":
            missing.append("RELRO")
        elif info["relro"] == "partial":
            missing.append("full RELRO")
        if not missing:
            continue
        sev = "MEDIUM" if (not info["nx"] or not info["canary"]) else "LOW"
        if not info["nx"]:
            sev = "HIGH"
        out.append(finding("hardening", "Binary missing hardening: " + ", ".join(missing),
                           sev, "CWE-693", rel,
                           f"nx={info['nx']} pie={info['pie']} relro={info['relro']} canary={info['canary']}"))
    return out, table


# ----------------------------------------------------------------------------
# 4. configuration auditor
# ----------------------------------------------------------------------------
CONFIG_RULES = [
    (r"/etc/(init\.d/|rc|inittab|inetd|xinetd|config/)", r"\btelnetd\b|^\s*telnet\s+stream",
     "Telnet service enabled (cleartext remote shell)", "HIGH", "CWE-319"),
    (r"/etc/(init\.d/|rc|inittab|inetd|xinetd|config/)", r"\b(?:vsftpd|ftpd|tftpd|pure-ftpd)\b",
     "FTP/TFTP service enabled (cleartext, often unauthenticated)", "MEDIUM", "CWE-319"),
    (r"sshd_config$", r"^\s*PermitRootLogin\s+yes", "SSH permits root login", "MEDIUM", "CWE-250"),
    (r"sshd_config$", r"^\s*PermitEmptyPasswords\s+yes", "SSH permits empty passwords", "HIGH", "CWE-258"),
    (r"/etc/(init\.d/|rc|inittab|config/)", r"dropbear\b.*\s-B(\s|$)",
     "Dropbear started with -B (blank passwords allowed)", "HIGH", "CWE-258"),
    (r"/etc/", r"(?i)^\s*debug\s*[=:]\s*(?:1|true|on|yes)\b", "Debug mode enabled in configuration", "LOW", "CWE-489"),
    (r"/etc/(init\.d/|rc|inittab)", r"\bgdbserver\b|\bmini_httpd\b.*-D\b",
     "Debug server started at boot", "MEDIUM", "CWE-489"),
    (r"/etc/", r"(?i)\bsnmp\b.*\bcommunity\b\s+(?:public|private)\b", "SNMP default community string", "MEDIUM", "CWE-1188"),
]


def scan_config(root):
    out, seen = [], set()
    for p, rel in walk_files(root):
        if not rel.startswith(("/etc/", "/www/cgi-bin/", "/usr/lib/opkg/info/")) or is_elf(p):
            continue
        if os.path.getsize(p) > 512 * 1024:
            continue
        lines = read_bytes(p, 512 * 1024).decode("latin-1").splitlines()
        for pat_path, pat, title, sev, cwe in CONFIG_RULES:
            if not re.search(pat_path, rel):
                continue
            rx = re.compile(pat)
            for ln, line in enumerate(lines, 1):
                if line.lstrip().startswith("#"):
                    continue
                if rx.search(line) and (rel, title) not in seen:
                    seen.add((rel, title))
                    out.append(finding("config", title, sev, cwe, rel, f"line {ln}: {line.strip()[:90]}"))
    return out


# ----------------------------------------------------------------------------
# 5. SBOM + CVE mapper
# ----------------------------------------------------------------------------
COMPONENT_PATTERNS = {
    "busybox":  re.compile(rb"BusyBox v(\d+\.\d+(?:\.\d+)?)"),
    "openssl":  re.compile(rb"OpenSSL (\d\.\d\.\d[a-z]{0,2})\b"),
    "dropbear": re.compile(rb"Dropbear (?:sshd )?v?(20\d\d\.\d+)"),
    "uclibc":   re.compile(rb"uClibc(?:-ng)?[ -]?(\d+\.\d+\.\d+)"),
    "lighttpd": re.compile(rb"lighttpd/(\d+\.\d+\.\d+)"),
    "dnsmasq":  re.compile(rb"dnsmasq-(\d+\.\d+)"),
    "curl":     re.compile(rb"libcurl/(\d+\.\d+\.\d+)"),
    "linux":    re.compile(rb"Linux version (\d+\.\d+\.\d+)"),
}
CPE_MAP = {  # name -> (vendor, product) for NVD queries
    "busybox": ("busybox", "busybox"), "openssl": ("openssl", "openssl"),
    "dropbear": ("dropbear_ssh_project", "dropbear_ssh"), "lighttpd": ("lighttpd", "lighttpd"),
    "dnsmasq": ("thekelleys", "dnsmasq"), "curl": ("haxx", "curl"),
    "uclibc": ("uclibc", "uclibc"), "linux": ("linux", "linux_kernel"),
}


def vkey(v):
    """Sortable key so that 1.0.1 < 1.0.1f < 1.0.1g < 1.0.2."""
    return [(1, int(t), "") if t.isdigit() else (0, 0, t)
            for t in re.findall(r"\d+|[a-z]+", v.lower())]


def detect_components(root):
    comps = {}
    for p, rel in walk_files(root):
        if rel.endswith(("/opkg/status", "/dpkg/status")):
            name = None
            for line in read_bytes(p, 4 << 20).decode("latin-1").splitlines():
                if line.startswith("Package:"):
                    name = line.split(":", 1)[1].strip()
                elif line.startswith("Version:") and name:
                    ver = line.split(":", 1)[1].strip()
                    comps.setdefault((name.lower(), ver), {"source": "package-db", "paths": []})["paths"].append(rel)
            continue
        if not is_elf(p):
            continue
        data = read_bytes(p)
        for name, rx in COMPONENT_PATTERNS.items():
            m = rx.search(data)
            if m:
                ver = m.group(1).decode()
                comps.setdefault((name, ver), {"source": "binary-strings", "paths": []})["paths"].append(rel)
    return comps


def load_cve_db():
    p = os.path.join(HERE, "cve_db.json")
    if os.path.isfile(p):
        with open(p) as fh:
            return json.load(fh)
    return {}


def local_cves(db, name, ver):
    hits = []
    for e in db.get(name, []):
        for r in e["ranges"]:
            if vkey(r["introduced"]) <= vkey(ver) < vkey(r["fixed"]):
                hits.append(e)
                break
    return hits


def nvd_cves(name, ver, cache):
    """Optional live lookup using the NVD 2.0 REST API (needs internet).
    Results are cached in nvd_cache.json. NVD allows ~5 requests / 30 s without a key."""
    import urllib.request, urllib.parse
    if name not in CPE_MAP:
        return []
    key = f"{name}:{ver}"
    if key in cache:
        return cache[key]
    vendor, product = CPE_MAP[name]
    cpe = f"cpe:2.3:a:{vendor}:{product}:{ver}:*:*:*:*:*:*:*"
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode({"cpeName": cpe})
    headers = {"User-Agent": "iotscan/1.0"}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
            js = json.load(r)
    except Exception as ex:
        print(f"  [nvd] lookup failed for {key}: {ex}", file=sys.stderr)
        return []
    res = []
    for v in js.get("vulnerabilities", []):
        c = v["cve"]
        score, sev = None, "UNKNOWN"
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if c.get("metrics", {}).get(k):
                m = c["metrics"][k][0]
                score = m["cvssData"]["baseScore"]
                sev = m.get("baseSeverity") or m["cvssData"].get("baseSeverity", "UNKNOWN")
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
        res.append({"cve": c["id"], "cvss": score, "severity": sev, "summary": desc[:200]})
    cache[key] = res
    time.sleep(6.5 if not os.environ.get("NVD_API_KEY") else 0.7)
    return res


def cvss_to_sev(score, fallback="MEDIUM"):
    if score is None:
        return fallback
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"


def scan_components(root, use_nvd, outdir):
    comps = detect_components(root)
    db = load_cve_db()
    cache_path = os.path.join(outdir, "nvd_cache.json")
    cache = json.load(open(cache_path)) if (use_nvd and os.path.isfile(cache_path)) else {}
    findings, sbom_components = [], []
    for (name, ver), meta in sorted(comps.items()):
        cves = nvd_cves(name, ver, cache) if use_nvd else local_cves(db, name, ver)
        sbom_components.append({"name": name, "version": ver, "source": meta["source"],
                                "paths": sorted(set(meta["paths"])), "cves": [c["cve"] for c in cves]})
        for c in cves:
            findings.append(finding("sbom-cve", f"{name} {ver} is affected by {c['cve']}",
                                    cvss_to_sev(c.get("cvss")), "CWE-1104", meta["paths"][0],
                                    c["summary"][:160],
                                    {"cve": c["cve"], "cvss": c.get("cvss"), "component": f"{name} {ver}"}))
    if use_nvd:
        json.dump(cache, open(cache_path, "w"), indent=1)
    return findings, sbom_components


def cyclonedx(components, firmware_name):
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     "component": {"type": "firmware", "name": firmware_name},
                     "tools": [{"name": "iotscan"}]},
        "components": [{"type": "library", "name": c["name"], "version": c["version"],
                        "purl": f"pkg:generic/{c['name']}@{c['version']}",
                        "evidence": {"occurrences": [{"location": p} for p in c["paths"][:5]]}}
                       for c in components],
        "vulnerabilities": [{"id": cve, "affects": [{"ref": f"pkg:generic/{c['name']}@{c['version']}"}]}
                            for c in components for cve in c["cves"]],
    }


# ----------------------------------------------------------------------------
# 6. report
# ----------------------------------------------------------------------------
def render_html(rep):
    rows = []
    for f in rep["findings"]:
        rows.append(f"<tr class='{f['severity']}'><td>{f['severity']}</td><td>{html.escape(f['module'])}</td>"
                    f"<td>{html.escape(f['title'])}</td><td>{html.escape(f['cwe'])}</td>"
                    f"<td><code>{html.escape(f['path'])}</code></td><td><code>{html.escape(f['evidence'])}</code></td></tr>")
    comp_rows = "".join(f"<tr><td>{html.escape(c['name'])}</td><td>{html.escape(c['version'])}</td>"
                        f"<td>{html.escape(', '.join(c['cves']) or '-')}</td></tr>" for c in rep["sbom"]["components"])
    counts = "".join(f"<span class='pill {k}'>{k}: {v}</span>" for k, v in rep["summary"]["by_severity"].items())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>iotscan report</title>
<style>
:root{{--bg:#fff;--fg:#1a1a1a;--line:#ddd}}
@media (prefers-color-scheme:dark){{:root{{--bg:#16181d;--fg:#e8e8e8;--line:#333}}}}
body{{font-family:system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:2rem;}}
table{{border-collapse:collapse;width:100%;font-size:.85rem}} td,th{{border:1px solid var(--line);padding:.4rem;text-align:left;vertical-align:top}}
.pill{{padding:.2rem .6rem;border-radius:1rem;margin-right:.4rem;color:#fff;font-weight:600}}
.CRITICAL{{--c:#b00020}}.HIGH{{--c:#d9480f}}.MEDIUM{{--c:#b58900}}.LOW{{--c:#2b7a78}}.INFO{{--c:#555}}
.pill{{background:var(--c)}} tr td:first-child{{font-weight:700;color:var(--c)}}
</style></head><body>
<h1>IoT Firmware Static Scan Report</h1>
<p><b>Target:</b> {html.escape(rep['target'])}<br><b>SHA-256:</b> {rep['sha256']}<br>
<b>Extraction:</b> {html.escape(rep['extraction'])} &middot; <b>Files scanned:</b> {rep['summary']['files_scanned']}
&middot; <b>Date:</b> {rep['timestamp']}</p>
<p>{counts}</p>
<h2>Findings ({len(rep['findings'])})</h2>
<table><tr><th>Severity</th><th>Module</th><th>Title</th><th>CWE</th><th>Path</th><th>Evidence</th></tr>{''.join(rows)}</table>
<h2>Software Bill of Materials</h2>
<table><tr><th>Component</th><th>Version</th><th>CVEs</th></tr>{comp_rows}</table>
<p><small>Severity for CVE findings comes from the CVSS base score. Severity for secrets, hardening and
configuration findings is a heuristic rating, not a CVSS score. Static analysis cannot prove exploitability.</small></p>
</body></html>"""


def main():
    ap = argparse.ArgumentParser(description="IoT firmware static vulnerability scanner")
    ap.add_argument("firmware", help="firmware image, archive, or extracted directory")
    ap.add_argument("-o", "--out", default="iotscan_out")
    ap.add_argument("--nvd", action="store_true", help="query NVD REST API instead of local cve_db.json")
    ap.add_argument("--fail-on", default="HIGH", choices=list(SEV_ORDER),
                    help="exit code 1 if a finding at/above this severity exists (CI use)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    print(f"[1/5] extracting {a.firmware}")
    root, method = extract(a.firmware, a.out)
    print(f"      root filesystem: {root}  (via {method})")
    nfiles = sum(1 for _ in walk_files(root))

    print("[2/5] secrets hunter");      f_sec = scan_secrets(root)
    print("[3/5] binary hardening");    f_bin, bin_table = scan_binaries(root)
    print("[4/5] configuration audit"); f_cfg = scan_config(root)
    print("[5/5] SBOM + CVE mapping");  f_cve, comps = scan_components(root, a.nvd, a.out)

    findings = sorted(f_sec + f_bin + f_cfg + f_cve, key=lambda f: -SEV_ORDER[f["severity"]])
    for i, f in enumerate(findings, 1):
        f["id"] = f"IOTSCAN-{i:04d}"
    sha = hashlib.sha256(read_bytes(a.firmware, 1 << 30)).hexdigest() if os.path.isfile(a.firmware) else "n/a (directory)"
    by_sev = {k: sum(1 for f in findings if f["severity"] == k) for k in SEV_ORDER if any(f["severity"] == k for f in findings)}
    name = os.path.basename(os.path.normpath(a.firmware))
    rep = {"tool": "iotscan 1.0", "target": name, "sha256": sha, "extraction": method,
           "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
           "summary": {"files_scanned": nfiles, "total_findings": len(findings), "by_severity": by_sev,
                       "by_module": dict(Counter(f["module"] for f in findings))},
           "findings": findings, "binaries": bin_table,
           "sbom": cyclonedx(comps, name)}
    rep["sbom"]["components"]  # CycloneDX block
    rep["sbom"] = {**rep["sbom"], "components_detail": comps} if False else rep["sbom"]
    rep["sbom"]["components"] = [{**c1, "cves": c2["cves"]} for c1, c2 in zip(rep["sbom"]["components"], comps)]

    json.dump(rep, open(os.path.join(a.out, "report.json"), "w"), indent=2)
    json.dump(cyclonedx(comps, name), open(os.path.join(a.out, "sbom.cdx.json"), "w"), indent=2)
    # HTML wants the flat component list
    html_rep = dict(rep); html_rep["sbom"] = {"components": comps}
    open(os.path.join(a.out, "report.html"), "w").write(render_html(html_rep))

    print(f"\n{len(findings)} findings: " + ", ".join(f"{k}={v}" for k, v in by_sev.items()))
    print(f"reports written to {a.out}/ (report.json, report.html, sbom.cdx.json)")
    worst = max((SEV_ORDER[f["severity"]] for f in findings), default=-1)
    sys.exit(1 if worst >= SEV_ORDER[a.fail_on] else 0)


if __name__ == "__main__":
    main()