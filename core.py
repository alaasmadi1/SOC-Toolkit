"""Core (non-GUI) logic for the SOC L1 Toolkit. Standard library only."""
import base64
import binascii
import codecs
import collections
import csv
import datetime as dt
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser

APP_NAME = "SOC Toolkit"
APP_VERSION = "2.0"

# ----------------------------------------------------------------------------
# Paths and settings
# ----------------------------------------------------------------------------

def config_dir():
    d = os.path.join(os.path.expanduser("~"), ".soc_l1_toolkit")
    os.makedirs(d, exist_ok=True)
    return d


DEFAULT_SETTINGS = {
    "analyst": "Analyst",
    "vt_key": "",
    "abuseipdb_key": "",
    "bf_threshold": 5,
    "ai_provider": "anthropic",
    "ai_model": "",
    "ai_key": "",
    "ai_url": "",
    "ai_redact": True,
    "ai_redact_domains": False,
    "sla_minutes": {"Critical": 15, "High": 60, "Medium": 240, "Low": 1440, "Informational": 2880},
}


def load_settings(path=None):
    path = path or os.path.join(config_dir(), "settings.json")
    s = json.loads(json.dumps(DEFAULT_SETTINGS))
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for k, v in data.items():
            if k == "sla_minutes" and isinstance(v, dict):
                s["sla_minutes"].update({kk: int(vv) for kk, vv in v.items() if str(vv).isdigit() or isinstance(vv, int)})
            elif k in s:
                s[k] = v
    except (OSError, ValueError):
        pass
    return s


def save_settings(settings, path=None):
    path = path or os.path.join(config_dir(), "settings.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(settings, f, indent=2)


def now_str():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def parse_dt(s):
    try:
        return dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None

# ----------------------------------------------------------------------------
# IOC extraction / defang / classification
# ----------------------------------------------------------------------------

RE_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d|\.\d)")
RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\)\]]+", re.I)
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
RE_SHA256 = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])")
RE_SHA1 = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])")
RE_MD5 = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])")
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

NOT_TLDS = {
    "exe", "dll", "js", "py", "sh", "txt", "log", "php", "html", "htm", "css", "png", "jpg", "jpeg", "gif",
    "doc", "docx", "xls", "xlsx", "pdf", "zip", "ps1", "bat", "cmd", "vbs", "sys", "ini", "conf", "json",
    "xml", "yml", "yaml", "md", "cs", "ps", "rb", "pl", "tmp", "bak", "msi", "lnk", "dat", "csv", "evtx",
    "jar", "class", "java", "cpp", "h", "asp", "aspx", "jsp", "pcap", "eml", "msg", "iso", "img", "rar",
    "gz", "tar", "7z", "so", "bin", "cfg", "db", "sql", "ts", "tsx", "jsx", "go", "rs", "lua", "pyc",
}


def refang(text):
    t = text
    t = re.sub(r"\bhxxp(s?)", r"http\1", t, flags=re.I)
    t = re.sub(r"\bfxp", "ftp", t, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."),
                 ("[:]", ":"), ("[://]", "://"), ("[at]", "@"), ("(at)", "@"), ("[@]", "@")):
        t = t.replace(a, b)
        t = t.replace(a.upper(), b)
    return t


def _clean_url(u):
    return u.rstrip(".,;:!?'\"")


def extract_iocs(text, do_refang=True):
    """Return an ordered dict of IOC type -> sorted unique list."""
    t = refang(text) if do_refang else text
    res = collections.OrderedDict()
    urls = sorted({_clean_url(u) for u in RE_URL.findall(t)})
    emails = sorted({e.lower() for e in RE_EMAIL.findall(t)})
    ips = sorted({ip for ip in RE_IPV4.findall(t)}, key=lambda x: tuple(int(p) for p in x.split(".")))
    sha256 = sorted({h.lower() for h in RE_SHA256.findall(t)})
    sha1 = sorted({h.lower() for h in RE_SHA1.findall(t)})
    md5 = sorted({h.lower() for h in RE_MD5.findall(t)})
    cves = sorted({c.upper() for c in RE_CVE.findall(t)})
    ip_set = set(ips)
    domains = set()
    for d in RE_DOMAIN.findall(t):
        d = d.lower()
        tld = d.rsplit(".", 1)[-1]
        if tld in NOT_TLDS or d in ip_set:
            continue
        if re.fullmatch(r"[\d.]+", d):
            continue
        domains.add(d)
    res["IPv4"] = ips
    res["Domain"] = sorted(domains)
    res["URL"] = urls
    res["Email"] = emails
    res["SHA256"] = sha256
    res["SHA1"] = sha1
    res["MD5"] = md5
    res["CVE"] = cves
    return res


def defang_text(text):
    t = refang(text)
    iocs = extract_iocs(t, do_refang=False)
    items = []
    for k in ("URL", "Email", "Domain", "IPv4"):
        items.extend(iocs[k])
    for it in sorted(set(items), key=len, reverse=True):
        d = it.replace(".", "[.]")
        d = re.sub(r"^http", "hxxp", d, flags=re.I)
        d = d.replace("@", "[@]")
        t = t.replace(it, d)
    return t


def classify_ioc(value):
    v = refang(value.strip())
    if re.fullmatch(RE_SHA256.pattern, v):
        return "SHA256"
    if re.fullmatch(RE_SHA1.pattern, v):
        return "SHA1"
    if re.fullmatch(RE_MD5.pattern, v):
        return "MD5"
    if re.fullmatch(RE_CVE.pattern, v, re.I):
        return "CVE"
    if re.match(r"^(?:https?|ftp)://", v, re.I):
        return "URL"
    if re.fullmatch(RE_EMAIL.pattern, v):
        return "Email"
    try:
        ipaddress.ip_address(v)
        return "IPv4" if ":" not in v else "IPv6"
    except ValueError:
        pass
    if re.fullmatch(RE_DOMAIN.pattern, v, re.I):
        return "Domain"
    return "Unknown"


def ip_info(ip):
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        return {"error": "Not a valid IP address"}
    flags = []
    for name in ("is_private", "is_loopback", "is_link_local", "is_multicast", "is_reserved", "is_unspecified", "is_global"):
        if getattr(a, name, False):
            flags.append(name[3:])
    return {"ip": str(a), "version": a.version, "flags": flags, "public": a.is_global}


def ip_in_cidrs(ip, cidr_text):
    """Return list of CIDRs (from text, one per line/comma) that contain ip."""
    matches = []
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        raise ValueError("Invalid IP address")
    for token in re.split(r"[\s,;]+", cidr_text.strip()):
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if a.version == net.version and a in net:
            matches.append(str(net))
    return matches

# ----------------------------------------------------------------------------
# Hashing, encoding/decoding, timestamps
# ----------------------------------------------------------------------------

def hash_bytes(data):
    return {"MD5": hashlib.md5(data).hexdigest(), "SHA1": hashlib.sha1(data).hexdigest(),
            "SHA256": hashlib.sha256(data).hexdigest()}


def hash_text(text):
    return hash_bytes(text.encode("utf-8"))


def hash_file(path):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"MD5": md5.hexdigest(), "SHA1": sha1.hexdigest(), "SHA256": sha256.hexdigest(), "Size": size}


def identify_hash(h):
    h = h.strip()
    if not re.fullmatch(r"[a-fA-F0-9]+", h):
        return "Not a hex string"
    return {32: "MD5 (or NTLM)", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}.get(
        len(h), "Unknown length (%d)" % len(h))


def _b64_decode_bytes(text):
    s = re.sub(r"\s+", "", text.strip())
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Input is not valid Base64")


def _bytes_to_text(b):
    for enc in ("utf-8", "utf-16-le"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("latin-1")


def t_b64_decode(s):
    return _bytes_to_text(_b64_decode_bytes(s))


def t_b64_encode(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def t_ps_enc_decode(s):
    b = _b64_decode_bytes(s)
    try:
        return b.decode("utf-16-le")
    except UnicodeDecodeError:
        raise ValueError("Decoded bytes are not UTF-16LE (not a PowerShell -EncodedCommand?)")


def t_ps_enc_encode(s):
    return base64.b64encode(s.encode("utf-16-le")).decode("ascii")


def t_hex_decode(s):
    h = re.sub(r"(0x|\\x|[\s:,-])", "", s.strip(), flags=re.I)
    try:
        return _bytes_to_text(bytes.fromhex(h))
    except ValueError:
        raise ValueError("Input is not valid hex")


def t_hex_encode(s):
    return s.encode("utf-8").hex()


def t_url_decode(s):
    return urllib.parse.unquote_plus(s)


def t_url_encode(s):
    return urllib.parse.quote(s, safe="")


def t_rot13(s):
    return codecs.encode(s, "rot_13")


def t_html_unescape(s):
    return html.unescape(s)


def t_reverse(s):
    return s[::-1]


def t_binary_decode(s):
    bits = re.sub(r"[^01]", "", s)
    if not bits or len(bits) % 8:
        raise ValueError("Binary input must be a multiple of 8 bits")
    return _bytes_to_text(bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)))


TRANSFORMS = collections.OrderedDict([
    ("Base64 decode", t_b64_decode),
    ("Base64 encode", t_b64_encode),
    ("PowerShell -enc decode", t_ps_enc_decode),
    ("PowerShell -enc encode", t_ps_enc_encode),
    ("URL decode", t_url_decode),
    ("URL encode", t_url_encode),
    ("Hex decode", t_hex_decode),
    ("Hex encode", t_hex_encode),
    ("Binary decode", t_binary_decode),
    ("ROT13", t_rot13),
    ("HTML unescape", t_html_unescape),
    ("Reverse", t_reverse),
    ("Defang", defang_text),
    ("Refang", refang),
])


def _mostly_printable(s):
    if not s:
        return False
    ok = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
    return ok / len(s) >= 0.9


def auto_decode(text, max_depth=6):
    """Try to peel layers of URL/Base64/PowerShell encoding. Returns (final_text, [steps])."""
    steps = []
    cur = text.strip()
    for _ in range(max_depth):
        changed = False
        if re.search(r"%[0-9a-fA-F]{2}", cur):
            new = t_url_decode(cur)
            if new != cur:
                steps.append("URL decode")
                cur, changed = new, True
        compact = re.sub(r"\s+", "", cur)
        if not changed and len(compact) >= 12 and re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", compact):
            try:
                raw = _b64_decode_bytes(compact)
            except ValueError:
                raw = None
            if raw:
                cand = None
                label = None
                if len(raw) % 2 == 0 and raw[1::2].count(0) >= len(raw) // 2 - 1:
                    try:
                        cand = raw.decode("utf-16-le")
                        label = "Base64 decode (UTF-16LE / PowerShell)"
                    except UnicodeDecodeError:
                        cand = None
                if cand is None:
                    try:
                        cand = raw.decode("utf-8")
                        label = "Base64 decode"
                    except UnicodeDecodeError:
                        cand = None
                if cand is not None and _mostly_printable(cand):
                    steps.append(label)
                    cur, changed = cand, True
        if not changed:
            break
    return cur, steps


def convert_timestamp(value):
    """Return list of (label, value) for epoch / FILETIME / ISO inputs."""
    s = value.strip()
    out = []
    utc = dt.timezone.utc
    if re.fullmatch(r"\d{9,10}(\.\d+)?", s):
        d = dt.datetime.fromtimestamp(float(s), utc)
        out += [("Detected", "Unix epoch (seconds)"), ("UTC", d.strftime("%Y-%m-%d %H:%M:%S")), ("ISO 8601", d.isoformat())]
    elif re.fullmatch(r"\d{12,13}", s):
        d = dt.datetime.fromtimestamp(int(s) / 1000.0, utc)
        out += [("Detected", "Unix epoch (milliseconds)"), ("UTC", d.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]), ("ISO 8601", d.isoformat())]
    elif re.fullmatch(r"\d{17,18}", s):
        d = dt.datetime(1601, 1, 1, tzinfo=utc) + dt.timedelta(microseconds=int(s) // 10)
        out += [("Detected", "Windows FILETIME"), ("UTC", d.strftime("%Y-%m-%d %H:%M:%S")), ("ISO 8601", d.isoformat())]
    else:
        iso = s.replace("Z", "+00:00").replace("z", "+00:00")
        try:
            d = dt.datetime.fromisoformat(iso)
        except ValueError:
            d = None
            for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z", "%b %d %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
                try:
                    d = dt.datetime.strptime(s, fmt)
                    break
                except ValueError:
                    continue
        if d is None:
            raise ValueError("Unrecognized timestamp format")
        if d.tzinfo is None:
            d = d.replace(tzinfo=utc)
            out.append(("Note", "No timezone given - assumed UTC"))
        d_utc = d.astimezone(utc)
        epoch = int(d_utc.timestamp())
        filetime = int((d_utc - dt.datetime(1601, 1, 1, tzinfo=utc)).total_seconds() * 10_000_000)
        out += [("UTC", d_utc.strftime("%Y-%m-%d %H:%M:%S")), ("Unix epoch (s)", str(epoch)),
                ("Unix epoch (ms)", str(epoch * 1000)), ("Windows FILETIME", str(filetime))]
    return out

# ----------------------------------------------------------------------------
# Online reputation lookups (optional; need API keys / internet)
# ----------------------------------------------------------------------------

def _http_json(url, headers=None, timeout=15):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8", "replace"))
            msg = body.get("error", {}).get("message") or json.dumps(body)[:200]
        except Exception:
            msg = e.reason
        raise RuntimeError("HTTP %s: %s" % (e.code, msg))
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        raise RuntimeError("Network error: %s" % getattr(e, "reason", e))
    except ValueError:
        raise RuntimeError("Invalid response from server")


def vt_lookup(value, api_key):
    if not api_key:
        raise RuntimeError("VirusTotal API key is not set (Settings tab)")
    kind = classify_ioc(value)
    v = refang(value.strip())
    if kind in ("IPv4", "IPv6"):
        path, link = "ip_addresses/" + urllib.parse.quote(v), "https://www.virustotal.com/gui/ip-address/" + v
    elif kind == "Domain":
        path, link = "domains/" + urllib.parse.quote(v), "https://www.virustotal.com/gui/domain/" + v
    elif kind in ("MD5", "SHA1", "SHA256"):
        path, link = "files/" + v, "https://www.virustotal.com/gui/file/" + v
    elif kind == "URL":
        uid = base64.urlsafe_b64encode(v.encode()).decode().strip("=")
        path, link = "urls/" + uid, "https://www.virustotal.com/gui/url/" + uid
    else:
        raise RuntimeError("VirusTotal does not support this IOC type: %s" % kind)
    data = _http_json("https://www.virustotal.com/api/v3/" + path, {"x-apikey": api_key})
    a = data.get("data", {}).get("attributes", {})
    stats = a.get("last_analysis_stats", {})
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    verdict = "Malicious" if mal >= 3 else ("Suspicious" if (mal > 0 or sus > 0) else "No detections")
    res = collections.OrderedDict()
    res["Source"] = "VirusTotal"
    res["IOC"] = v
    res["Type"] = kind
    res["Verdict"] = verdict
    res["Detections"] = "%s malicious / %s suspicious / %s harmless / %s undetected" % (
        mal, sus, stats.get("harmless", 0), stats.get("undetected", 0))
    for key in ("reputation", "country", "as_owner", "network", "registrar", "type_description", "meaningful_name", "size"):
        if key in a:
            res[key.replace("_", " ").title()] = a[key]
    if a.get("tags"):
        res["Tags"] = ", ".join(a["tags"][:10])
    res["Link"] = link
    return res


def abuseipdb_lookup(ip, api_key):
    if not api_key:
        raise RuntimeError("AbuseIPDB API key is not set (Settings tab)")
    v = refang(ip.strip())
    if classify_ioc(v) != "IPv4" and classify_ioc(v) != "IPv6":
        raise RuntimeError("AbuseIPDB only supports IP addresses")
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": v, "maxAgeInDays": 90})
    d = _http_json(url, {"Key": api_key, "Accept": "application/json"}).get("data", {})
    score = d.get("abuseConfidenceScore", 0)
    verdict = "Malicious" if score >= 75 else ("Suspicious" if score >= 25 else "Low risk")
    res = collections.OrderedDict()
    res["Source"] = "AbuseIPDB"
    res["IOC"] = v
    res["Verdict"] = verdict
    res["Abuse confidence"] = "%s%%" % score
    res["Total reports"] = d.get("totalReports", 0)
    res["Country"] = d.get("countryCode")
    res["ISP"] = d.get("isp")
    res["Usage type"] = d.get("usageType")
    res["Domain"] = d.get("domain")
    res["Last reported"] = d.get("lastReportedAt")
    res["Link"] = "https://www.abuseipdb.com/check/" + v
    return res


def dns_lookup(value):
    v = refang(value.strip())
    res = collections.OrderedDict()
    kind = classify_ioc(v)
    try:
        if kind in ("IPv4", "IPv6"):
            host = socket.gethostbyaddr(v)
            res["Reverse DNS"] = host[0]
            if host[1]:
                res["Aliases"] = ", ".join(host[1])
        elif kind == "Domain":
            infos = socket.getaddrinfo(v, None)
            res["Resolves to"] = ", ".join(sorted({i[4][0] for i in infos}))
        else:
            raise RuntimeError("DNS lookup supports IPs and domains only")
    except socket.herror:
        res["Reverse DNS"] = "No PTR record"
    except socket.gaierror as e:
        res["Resolves to"] = "Does not resolve (%s)" % e
    except OSError as e:
        raise RuntimeError("DNS error: %s" % e)
    return res


def lookup_links(value):
    """Handy manual-investigation URLs for an IOC (no network needed)."""
    v = refang(value.strip())
    kind = classify_ioc(v)
    q = urllib.parse.quote(v, safe="")
    links = collections.OrderedDict()
    if kind in ("IPv4", "IPv6"):
        links["VirusTotal"] = "https://www.virustotal.com/gui/ip-address/" + v
        links["AbuseIPDB"] = "https://www.abuseipdb.com/check/" + v
        links["Shodan"] = "https://www.shodan.io/host/" + v
        links["GreyNoise"] = "https://viz.greynoise.io/ip/" + v
        links["AlienVault OTX"] = "https://otx.alienvault.com/indicator/ip/" + v
    elif kind == "Domain":
        links["VirusTotal"] = "https://www.virustotal.com/gui/domain/" + v
        links["URLScan"] = "https://urlscan.io/search/#domain:" + q
        links["AlienVault OTX"] = "https://otx.alienvault.com/indicator/domain/" + v
        links["Whois (ICANN)"] = "https://lookup.icann.org/en/lookup?name=" + q
    elif kind in ("MD5", "SHA1", "SHA256"):
        links["VirusTotal"] = "https://www.virustotal.com/gui/file/" + v
        links["MalwareBazaar"] = "https://bazaar.abuse.ch/browse.php?search=" + q
        links["Hybrid Analysis"] = "https://www.hybrid-analysis.com/search?query=" + q
    elif kind == "URL":
        links["URLScan"] = "https://urlscan.io/search/#" + q
        links["VirusTotal"] = "https://www.virustotal.com/gui/search/" + q
    elif kind == "CVE":
        links["NVD"] = "https://nvd.nist.gov/vuln/detail/" + v.upper()
        links["CISA KEV search"] = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + q
    return links

# ----------------------------------------------------------------------------
# Log analysis
# ----------------------------------------------------------------------------

RE_SSH_FAIL = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+)")
RE_SSH_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+)")
RE_SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)")
RE_ACCESS = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (.*?)(?: HTTP/[\d.]+)?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
RE_WIN_EID = re.compile(r'(?:Event\s*ID|EventID|EventCode)["\s:=,]+(\d{3,5})\b', re.I)
RE_WIN_USER = re.compile(r'(?:Account Name|TargetUserName|Target Account Name|User Name)["\s:=]+([^\s",]+)', re.I)
RE_WIN_IP = re.compile(r'(?:Source Network Address|IpAddress|Source IP|Client Address)["\s:=]+((?:\d{1,3}\.){3}\d{1,3})', re.I)

WEB_PATTERNS = [
    ("SQL injection", "High", "T1190", re.compile(
        r"(union\s+(all\s+)?select|['\"]\s*(or|and)\s+['\"\w]+\s*=|\b(or|and)\s+\d+\s*=\s*\d+|information_schema|\bsleep\s*\(\s*\d|"
        r"benchmark\s*\(\s*\d{4,}\s*,|['\"]\s*(--|#)|;\s*(drop|delete|insert|update|exec|waitfor|shutdown)\b|waitfor\s+delay|"
        r"xp_cmdshell|load_file\s*\(|extractvalue\s*\(|updatexml\s*\(|@@version|convert\s*\(\s*int)", re.I)),
    ("Cross-site scripting (XSS)", "Medium", "T1190", re.compile(
        r"(<\s*script|<\s*iframe|<\s*(img|body|svg|object|embed|video|audio|input)\b[^>]*\bon\w+\s*=|\bon(error|load|click|mouseover|focus)\s*=|"
        r"javascript\s*:|document\.cookie|\b(alert|prompt|confirm)\s*\()", re.I)),
    ("Path / directory traversal", "High", "T1190", re.compile(
        r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|c:\\windows)", re.I)),
    ("Command injection / RCE", "High", "T1190", re.compile(
        r"((;|\|)\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|cmd|powershell)(\s|$)|\$\(|\$\{jndi:|/bin/(ba)?sh|cmd\.exe|`[^`]+`|"
        r"\b(wget|curl)\s+(-\w+\s+)*(https?|ftp)://)", re.I)),
    ("Sensitive file probing", "Medium", "T1595", re.compile(
        r"(/\.env|/\.git/|/\.svn|/wp-config|/phpmyadmin|/server-status|/\.htaccess|/web\.config|/backup\.(zip|sql|tar)|/\.aws/|/id_rsa)", re.I)),
    ("Web shell / suspicious upload", "High", "T1505.003", re.compile(
        r"(c99\.php|r57\.php|shell\.php|cmd\.php|webshell|/uploads/[^ ]*\.(php|jsp|aspx)\b|eval\(base64_decode)", re.I)),
]
UA_PAYLOAD = re.compile(r"(\$\{jndi:|\(\)\s*\{\s*:;\s*\}\s*;)", re.I)


def normalize_request(path):
    """Decode up to 3 layers of URL-encoding, strip SQL comment obfuscation, '+' -> space."""
    cur = path
    for _ in range(3):
        new = urllib.parse.unquote_plus(cur)
        if new == cur:
            break
        cur = new
    cur = re.sub(r"/\*!?\d*|\*/", "", cur)
    cur = re.sub(r"/\*.*?\*/", "", cur)
    return cur


SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz|hydra|zgrab|acunetix|nessus|openvas|burp|havij|wpscan|feroxbuster|nuclei)", re.I)

WIN_EVENT_RULES = {
    "1102": ("Critical", "Security audit log cleared", "T1070.001"),
    "104": ("High", "System log cleared", "T1070.001"),
    "4720": ("Medium", "User account created", "T1136"),
    "4728": ("High", "Member added to a security-enabled global group", "T1098"),
    "4732": ("High", "Member added to a local security group", "T1098"),
    "4756": ("High", "Member added to a universal security group", "T1098"),
    "4698": ("Medium", "Scheduled task created", "T1053.005"),
    "4697": ("Medium", "Service installed", "T1543.003"),
    "7045": ("Medium", "New service installed", "T1543.003"),
    "4740": ("Medium", "Account lockout", "T1110"),
    "4719": ("High", "Audit policy changed", "T1562"),
    "4616": ("Medium", "System time changed", "T1070"),
    "4946": ("Medium", "Firewall rule added", "T1562"),
}


def _finding(sev, title, detail, ioc="", mitre="", evidence=None):
    return {"severity": sev, "title": title, "detail": detail, "ioc": ioc, "mitre": mitre,
            "evidence": [e[:300] for e in (evidence or [])[:5]]}


def analyze_log(text, threshold=5):
    lines = [l for l in text.splitlines() if l.strip()]
    fmt = collections.Counter()
    findings = []
    ip_counter = collections.Counter()
    user_counter = collections.Counter()
    status_counter = collections.Counter()

    ssh_fail = collections.defaultdict(list)       # ip -> [(lineno, user, line)]
    ssh_ok = collections.defaultdict(list)         # ip -> [(lineno, user, line)]
    web_hits = collections.defaultdict(lambda: collections.defaultdict(list))   # ip -> attack -> [(status, line)]
    web_4xx = collections.Counter()
    scanner_ips = collections.defaultdict(set)
    scanner_lines = collections.defaultdict(list)
    win_events = collections.defaultdict(list)     # eid -> [line]
    win_fail = collections.defaultdict(list)       # ip -> [(lineno, user, line)]
    win_ok = []                                    # [(lineno, user, ip, line)]

    for n, line in enumerate(lines):
        m = RE_ACCESS.match(line)
        if m:
            fmt["Web access log"] += 1
            ip, _ts, method, path, status, _size, _ref, ua = m.groups()
            ua = ua or ""
            ip_counter[ip] += 1
            status_counter[status] += 1
            if status.startswith("4"):
                web_4xx[ip] += 1
            target = normalize_request(path) + " " + path
            for name, sev, mitre, rx in WEB_PATTERNS:
                if rx.search(target):
                    web_hits[ip][name].append((status, line))
            if UA_PAYLOAD.search(ua):
                web_hits[ip]["Command injection / RCE"].append((status, line))
            if SCANNER_UA.search(ua):
                scanner_ips[ip].add(SCANNER_UA.search(ua).group(1).lower())
                scanner_lines[ip].append(line)
            continue
        m = RE_SSH_FAIL.search(line)
        if m:
            fmt["SSH auth log"] += 1
            user, ip = m.groups()
            ssh_fail[ip].append((n, user, line))
            ip_counter[ip] += 1
            user_counter[user] += 1
            continue
        m = RE_SSH_OK.search(line)
        if m:
            fmt["SSH auth log"] += 1
            user, ip = m.groups()
            ssh_ok[ip].append((n, user, line))
            ip_counter[ip] += 1
            user_counter[user] += 1
            continue
        m = RE_SSH_INVALID.search(line)
        if m:
            fmt["SSH auth log"] += 1
            user, ip = m.groups()
            ip_counter[ip] += 1
            user_counter[user] += 1
            continue
        m = RE_WIN_EID.search(line)
        if m:
            fmt["Windows event"] += 1
            eid = m.group(1)
            win_events[eid].append(line)
            u = RE_WIN_USER.search(line)
            ip_m = RE_WIN_IP.search(line)
            if u:
                user_counter[u.group(1)] += 1
            if ip_m:
                ip_counter[ip_m.group(1)] += 1
            if eid == "4625":
                win_fail[ip_m.group(1) if ip_m else "unknown"].append((n, u.group(1) if u else "?", line))
            elif eid == "4624":
                win_ok.append((n, u.group(1) if u else "?", ip_m.group(1) if ip_m else "", line))
            continue
        fmt["Other / unparsed"] += 1

    # --- SSH findings
    for ip, fails in ssh_fail.items():
        users = {u for _, u, _ in fails}
        succ = [s for s in ssh_ok.get(ip, []) if s[0] > fails[0][0]]
        if len(fails) >= threshold:
            if succ:
                findings.append(_finding(
                    "Critical", "SSH brute force followed by successful login",
                    "%d failed logins then a successful login as '%s' from %s - treat as account compromise." % (len(fails), succ[0][1], ip),
                    ip, "T1110", [f[2] for f in fails[-2:]] + [succ[0][2]]))
            else:
                findings.append(_finding(
                    "High", "SSH brute force",
                    "%d failed logins from %s against %d account(s)." % (len(fails), ip, len(users)),
                    ip, "T1110", [f[2] for f in fails[:3]]))
        if len(users) >= 5:
            findings.append(_finding(
                "Medium", "Possible user enumeration / password spraying",
                "%s tried %d different usernames (%s...)." % (ip, len(users), ", ".join(sorted(users)[:5])),
                ip, "T1110.003", [f[2] for f in fails[:3]]))
    for ip, oks in ssh_ok.items():
        for _, user, line in oks:
            if user == "root" and ip_info(ip).get("public"):
                findings.append(_finding("Medium", "Direct root SSH login from public IP",
                                         "root logged in from %s." % ip, ip, "T1078", [line]))
                break

    # --- Web findings
    sev_map = {name: (sev, mitre) for name, sev, mitre, _ in WEB_PATTERNS}
    for ip, attacks in web_hits.items():
        for name, hits in attacks.items():
            sev, mitre = sev_map[name]
            ok = [h for h in hits if h[0].startswith("2")]
            detail = "%d request(s) from %s matched %s patterns." % (len(hits), ip, name)
            if ok:
                detail += " %d returned HTTP 2xx - verify whether the attack succeeded." % len(ok)
                if sev == "High":
                    sev = "Critical" if name in ("Web shell / suspicious upload", "Command injection / RCE") else "High"
            findings.append(_finding(sev, "Web attack: " + name, detail, ip, mitre, [h[1] for h in hits[:3]]))
    for ip, tools in scanner_ips.items():
        findings.append(_finding("Medium", "Scanner / attack tool user-agent",
                                 "%s used tool signature(s): %s." % (ip, ", ".join(sorted(tools))),
                                 ip, "T1595", scanner_lines[ip][:3]))
    for ip, c in web_4xx.items():
        if c >= 20:
            findings.append(_finding("Medium", "High volume of 4xx responses (enumeration)",
                                     "%s generated %d client-error responses." % (ip, c), ip, "T1595"))

    # --- Windows findings
    for eid, evs in win_events.items():
        if eid in WIN_EVENT_RULES:
            sev, title, mitre = WIN_EVENT_RULES[eid]
            findings.append(_finding(sev, "Windows %s: %s" % (eid, title), "%d event(s) found." % len(evs), "", mitre, evs[:3]))
    for ip, items in win_fail.items():
        if len(items) >= threshold:
            users = {u for _, u, _ in items}
            first = items[0][0]
            succ = [o for o in win_ok if o[0] > first and ((ip != "unknown" and o[2] == ip) or (ip == "unknown" and o[1] in users))]
            if succ:
                findings.append(_finding(
                    "Critical", "Windows brute force followed by successful logon (4625 then 4624)",
                    "%d failed logons then a successful logon for '%s' from %s - treat as account compromise." % (
                        len(items), succ[0][1], succ[0][2] or ip),
                    ip if ip != "unknown" else "", "T1110", [l for _, _, l in items[-2:]] + [succ[0][3]]))
            else:
                findings.append(_finding(
                    "High", "Windows failed logons (4625) burst",
                    "%d failed logons from %s against %d account(s)." % (len(items), ip, len(users)),
                    ip if ip != "unknown" else "", "T1110", [l for _, _, l in items[:3]]))
            if len(users) >= 5:
                findings.append(_finding("Medium", "Windows password spraying pattern",
                                         "%s tried %d different accounts." % (ip, len(users)), ip if ip != "unknown" else "",
                                         "T1110.003", [l for _, _, l in items[:3]]))

    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["title"]))
    return {
        "lines": len(lines),
        "formats": dict(fmt),
        "findings": findings,
        "top_ips": ip_counter.most_common(15),
        "top_users": user_counter.most_common(10),
        "status_codes": dict(sorted(status_counter.items())),
        "windows_events": {k: len(v) for k, v in sorted(win_events.items())},
    }

# ----------------------------------------------------------------------------
# Email (.eml) analysis
# ----------------------------------------------------------------------------

DANGEROUS_EXT = {"exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1", "lnk", "com", "pif", "jar", "msi", "dll", "reg", "cpl"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam"}
ARCHIVE_EXT = {"zip", "rar", "7z", "iso", "img", "gz", "tar", "cab"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy"}
URGENCY = ["urgent", "immediately", "verify your account", "account suspended", "suspended", "password expires",
           "wire transfer", "gift card", "click here", "confirm your identity", "within 24 hours", "act now",
           "unusual activity", "security alert", "invoice attached", "payment overdue", "update your payment"]


class _AnchorParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def _domain_of(addr_or_url):
    s = addr_or_url.strip().strip("<>")
    if "@" in s and "://" not in s:
        return s.rsplit("@", 1)[-1].lower().strip(">")
    try:
        host = urllib.parse.urlparse(s if "://" in s else "//" + s).hostname
    except ValueError:
        host = None
    return (host or "").lower()


def _registrable(domain):
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


BRANDS = ["paypal", "microsoft", "apple", "google", "amazon", "netflix", "dhl", "fedex", "docusign", "dropbox",
          "linkedin", "facebook", "instagram", "whatsapp", "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc",
          "office365", "outlook", "adobe", "zoom", "github", "steam", "ebay", "twitter", "telegram"]
_LEET = {"0": ["o"], "1": ["l", "i"], "3": ["e"], "4": ["a"], "5": ["s"], "7": ["t"], "$": ["s"]}


def _leet_variants(label):
    outs = {label}
    for ch, reps in _LEET.items():
        if ch in label:
            outs |= {o.replace(ch, r) for o in list(outs) for r in reps}
    outs |= {o.replace("rn", "m").replace("vv", "w") for o in list(outs)}
    return outs


def brand_lookalike(domain):
    """Return the brand a domain imitates (not the genuine brand domain), else None."""
    reg = _registrable(domain.lower())
    sld = reg.split(".")[0] if reg else ""
    if not sld or sld in BRANDS:
        return None
    tokens = [t for t in re.split(r"[-_]", sld) if t]
    for brand in BRANDS:
        for cand in _leet_variants(sld) | {tv for t in tokens for tv in _leet_variants(t)}:
            if cand == brand or (len(brand) >= 6 and brand in cand and cand != brand):
                return brand
        if len(brand) <= 5 and brand in tokens:
            return brand
    return None


def analyze_eml_bytes(data):
    msg = BytesParser(policy=policy.default).parsebytes(data)
    score = 0
    findings = []

    def add(points, title, detail):
        nonlocal score
        score += points
        findings.append({"points": points, "title": title, "detail": detail})

    def hdr(name):
        v = msg.get(name)
        return str(v) if v is not None else ""

    headers = collections.OrderedDict()
    for k in ("From", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID", "X-Mailer",
              "X-Originating-IP", "User-Agent"):
        if hdr(k):
            headers[k] = hdr(k)
    received = [re.sub(r"\s+", " ", str(r)) for r in msg.get_all("Received", [])]

    auth_text = " ".join(str(x) for x in msg.get_all("Authentication-Results", [])) + " " + hdr("Received-SPF")
    auth = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(r"\b%s\s*=\s*(\w+)" % mech, auth_text, re.I)
        if not m and mech == "spf":
            m = re.match(r"\s*(pass|fail|softfail|neutral|none)\b", hdr("Received-SPF"), re.I)
        auth[mech.upper()] = m.group(1).lower() if m else "not found"
    for mech, res in auth.items():
        if res in ("fail", "softfail", "permerror", "temperror"):
            add(20 if mech == "DMARC" else 15, "%s %s" % (mech, res), "Authentication check did not pass.")
        elif res in ("none", "neutral"):
            add(8, "%s %s" % (mech, res), "No positive authentication result.")
        elif res == "not found":
            add(3, "%s result missing" % mech, "No %s result in headers (may be internal mail or stripped)." % mech)

    from_hdr = msg.get("From")
    from_addr, from_name = "", ""
    if from_hdr is not None and from_hdr.addresses:
        a = from_hdr.addresses[0]
        from_addr, from_name = a.addr_spec, a.display_name
    from_dom = _domain_of(from_addr) if from_addr else ""
    rp = re.sub(r"[<>\s]", "", hdr("Return-Path"))
    rp_dom = _domain_of(rp) if "@" in rp else ""
    reply_to = msg.get("Reply-To")
    rt_dom = ""
    if reply_to is not None and reply_to.addresses:
        rt_dom = _domain_of(reply_to.addresses[0].addr_spec)

    if from_dom and rp_dom and _registrable(from_dom) != _registrable(rp_dom):
        add(10, "From / Return-Path domain mismatch", "From: %s, Return-Path: %s" % (from_dom, rp_dom))
    if from_dom and rt_dom and _registrable(from_dom) != _registrable(rt_dom):
        add(15, "Reply-To differs from From", "Replies go to %s instead of %s" % (rt_dom, from_dom))
    if from_name and "@" in from_name and from_addr and from_name.lower().strip() != from_addr.lower():
        add(20, "Display name contains a different email address", "Display name: %s, actual: %s" % (from_name, from_addr))
    look = brand_lookalike(from_dom) if from_dom else None
    if look:
        add(25, "Sender domain imitates a brand", "%s resembles '%s'" % (from_dom, look))
    if from_dom.startswith("xn--") or ".xn--" in from_dom:
        add(15, "Punycode sender domain", "%s may be a homograph lookalike." % from_dom)

    # bodies
    text_parts, html_parts = [], []
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.is_multipart() or part.get_filename():
            continue
        try:
            content = part.get_content()
        except Exception:
            continue
        if not isinstance(content, str):
            continue
        if ctype == "text/plain":
            text_parts.append(content)
        elif ctype == "text/html":
            html_parts.append(content)
    body_text = "\n".join(text_parts)
    body_html = "\n".join(html_parts)

    urls = []
    seen = set()
    for href, label in _links_from_html(body_html):
        urls.append({"url": href, "text": label})
        seen.add(href)
    labels = {_clean_url(t) for _, t in _links_from_html(body_html) if t}
    for u in RE_URL.findall(body_text + "\n" + re.sub(r"<[^>]+>", " ", body_html)):
        u = _clean_url(u)
        if u not in seen and u not in labels:
            urls.append({"url": u, "text": ""})
            seen.add(u)
    mismatch_pts = 0
    for u in urls:
        host = _domain_of(u["url"]) if re.match(r"(?i)https?://", u["url"]) else ""
        u["host"] = host
        flags = []
        label = u["text"]
        if label and re.search(r"(?i)(https?://|www\.|\b[a-z0-9-]+\.[a-z]{2,}\b)", label):
            lab_host = _domain_of(re.search(r"(?i)(https?://\S+|www\.\S+|\b[a-z0-9-]+\.[a-z]{2,}\S*)", label).group(0))
            if lab_host and host and _registrable(lab_host) != _registrable(host):
                flags.append("link text shows %s but goes to %s" % (lab_host, host))
                mismatch_pts += 10 if (from_dom and _registrable(lab_host) == _registrable(from_dom)) else 20
        lk = brand_lookalike(host) if host else None
        if lk and _registrable(host) != _registrable(from_dom or "-"):
            flags.append("imitates %s" % lk)
            add(25, "URL domain imitates a brand", "%s resembles '%s'" % (host, lk))
        if host in SHORTENERS:
            flags.append("URL shortener")
            add(10, "URL shortener used", u["url"])
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host or ""):
            flags.append("IP-address URL")
            add(20, "URL points to a raw IP address", u["url"])
        if host.startswith("xn--") or ".xn--" in host:
            flags.append("punycode host")
            add(15, "Punycode domain in URL", u["url"])
        if "@" in urllib.parse.urlparse(u["url"]).netloc if "://" in u["url"] else False:
            flags.append("credentials in URL")
            add(15, "'@' inside URL authority", u["url"])
        u["flags"] = "; ".join(flags)
    if mismatch_pts:
        add(min(mismatch_pts, 40), "Link text / destination mismatch", "Displayed link does not match the real destination.")

    attachments = []
    for part in msg.iter_attachments():
        name = part.get_filename() or "(no name)"
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        ext = name.lower().rsplit(".", 1)[-1] if "." in name else ""
        flags = []
        parts_ext = name.lower().split(".")
        if ext in DANGEROUS_EXT:
            flags.append("dangerous extension")
            add(30, "Dangerous attachment type", name)
        elif ext in MACRO_EXT:
            flags.append("macro-enabled document")
            add(20, "Macro-enabled attachment", name)
        elif ext in ARCHIVE_EXT:
            flags.append("archive / disk image")
            add(10, "Archive attachment", name)
        if len(parts_ext) >= 3 and parts_ext[-1] in DANGEROUS_EXT | MACRO_EXT | ARCHIVE_EXT and parts_ext[-2] in (
                "pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"):
            flags.append("double extension")
            add(25, "Double extension attachment", name)
        h = hash_bytes(payload)
        attachments.append({"name": name, "type": part.get_content_type(), "size": len(payload),
                            "md5": h["MD5"], "sha256": h["SHA256"], "flags": "; ".join(flags)})

    low = (hdr("Subject") + " " + body_text + " " + re.sub(r"<[^>]+>", " ", body_html)).lower()
    hits = [k for k in URGENCY if k in low]
    if len(hits) >= 2:
        add(10, "Urgency / social-engineering language", ", ".join(hits[:6]))
    if re.search(r"password[- ]protected|password is|pass:", low) and attachments:
        add(10, "Attachment password mentioned in body", "Common technique to evade scanning.")

    score = min(score, 100)
    verdict = "Likely phishing" if score >= 60 else ("Suspicious" if score >= 30 else "Low risk")
    iocs = extract_iocs("\n".join([hdr("From"), hdr("Reply-To"), body_text, "\n".join(u["url"] for u in urls)]))
    for a in attachments:
        iocs["SHA256"] = sorted(set(iocs["SHA256"]) | {a["sha256"]})
    return {"sender": from_addr.lower(), "headers": headers, "received": received, "auth": auth, "urls": urls, "attachments": attachments,
            "findings": findings, "score": score, "verdict": verdict, "iocs": iocs,
            "body_preview": (body_text or re.sub(r"<[^>]+>", " ", body_html))[:1500].strip()}


def _links_from_html(body_html):
    if not body_html:
        return []
    p = _AnchorParser()
    try:
        p.feed(body_html)
    except Exception:
        pass
    return [(h, t) for h, t in p.links if h and not h.lower().startswith(("mailto:", "tel:", "#"))]


def analyze_eml_file(path):
    with open(path, "rb") as f:
        return analyze_eml_bytes(f.read())

# ----------------------------------------------------------------------------
# Case database
# ----------------------------------------------------------------------------

STATUSES = ["New", "In Progress", "Escalated", "Pending Info", "Closed"]
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
VERDICTS = ["Undetermined", "True Positive", "False Positive", "Benign True Positive"]
ALERT_TYPES = ["Phishing", "Brute force", "Malware", "Data exfiltration", "Suspicious PowerShell", "Web attack",
                "Ransomware", "Account compromise", "DDoS", "Policy violation", "Vulnerability", "Other"]
CASE_FIELDS = ["id", "title", "severity", "status", "verdict", "alert_type", "source", "assignee", "created", "updated",
               "sla_due", "closed_at", "mitre", "description", "iocs", "notes", "resolution"]


class CaseDB:
    def __init__(self, path=None, sla_minutes=None):
        self.path = path or os.path.join(config_dir(), "cases.db")
        self.sla = dict(DEFAULT_SETTINGS["sla_minutes"])
        if sla_minutes:
            self.sla.update(sla_minutes)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self._init()

    def _init(self):
        c = self.conn
        c.execute("""CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, severity TEXT, status TEXT, verdict TEXT,
            alert_type TEXT, source TEXT, assignee TEXT, created TEXT, updated TEXT, sla_due TEXT, closed_at TEXT,
            mitre TEXT, description TEXT, iocs TEXT, notes TEXT, resolution TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS timeline (
            id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL, ts TEXT, author TEXT, entry TEXT)""")
        c.commit()

    def close(self):
        self.conn.close()

    def sla_due_for(self, severity, created=None):
        base = parse_dt(created) if created else dt.datetime.now()
        base = base or dt.datetime.now()
        minutes = int(self.sla.get(severity, 240))
        return (base + dt.timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")

    def create_case(self, title, severity="Medium", alert_type="Other", source="", assignee="", description="",
                    iocs="", mitre="", author=""):
        title = (title or "").strip()
        if not title:
            raise ValueError("Title is required")
        if severity not in SEVERITIES:
            severity = "Medium"
        created = now_str()
        cur = self.conn.execute(
            "INSERT INTO cases (title,severity,status,verdict,alert_type,source,assignee,created,updated,sla_due,"
            "mitre,description,iocs,notes,resolution) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (title, severity, "New", "Undetermined", alert_type, source, assignee, created, created,
             self.sla_due_for(severity, created), mitre, description, iocs, "", ""))
        self.conn.commit()
        cid = cur.lastrowid
        self.add_timeline(cid, "Case created (%s / %s)" % (severity, alert_type), author)
        return cid

    def get_case(self, cid):
        r = self.conn.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
        return dict(r) if r else None

    def update_case(self, cid, author="", **fields):
        old = self.get_case(cid)
        if not old:
            raise ValueError("Case %s not found" % cid)
        allowed = [k for k in CASE_FIELDS if k not in ("id", "created", "updated", "closed_at", "sla_due")]
        sets, vals, changes = [], [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k == "title" and not str(v).strip():
                raise ValueError("Title is required")
            if str(old.get(k) or "") != str(v or ""):
                sets.append("%s=?" % k)
                vals.append(v)
                if k in ("severity", "status", "verdict", "assignee"):
                    changes.append("%s: %s -> %s" % (k, old.get(k) or "-", v or "-"))
        if "severity" in fields and fields["severity"] != old["severity"] and old["status"] != "Closed":
            sets.append("sla_due=?")
            vals.append(self.sla_due_for(fields["severity"], old["created"]))
        new_status = fields.get("status")
        if new_status == "Closed" and old["status"] != "Closed":
            sets.append("closed_at=?")
            vals.append(now_str())
        elif new_status and new_status != "Closed" and old["status"] == "Closed":
            sets.append("closed_at=?")
            vals.append(None)
        if not sets:
            return False
        sets.append("updated=?")
        vals.append(now_str())
        vals.append(cid)
        self.conn.execute("UPDATE cases SET %s WHERE id=?" % ",".join(sets), vals)
        self.conn.commit()
        if changes:
            self.add_timeline(cid, "Updated - " + "; ".join(changes), author)
        return True

    def delete_case(self, cid):
        self.conn.execute("DELETE FROM timeline WHERE case_id=?", (cid,))
        self.conn.execute("DELETE FROM cases WHERE id=?", (cid,))
        self.conn.commit()

    def add_timeline(self, cid, entry, author=""):
        entry = (entry or "").strip()
        if not entry:
            raise ValueError("Timeline entry is empty")
        self.conn.execute("INSERT INTO timeline (case_id,ts,author,entry) VALUES (?,?,?,?)", (cid, now_str(), author, entry))
        self.conn.execute("UPDATE cases SET updated=? WHERE id=?", (now_str(), cid))
        self.conn.commit()

    def get_timeline(self, cid):
        return [dict(r) for r in self.conn.execute("SELECT * FROM timeline WHERE case_id=? ORDER BY id", (cid,))]

    def list_cases(self, status=None, severity=None, search=None, only_open=False):
        q, args = "SELECT * FROM cases WHERE 1=1", []
        if status and status != "All":
            q += " AND status=?"
            args.append(status)
        if only_open:
            q += " AND status!='Closed'"
        if severity and severity != "All":
            q += " AND severity=?"
            args.append(severity)
        if search:
            like = "%" + search + "%"
            q += " AND (title LIKE ? OR description LIKE ? OR iocs LIKE ? OR notes LIKE ? OR CAST(id AS TEXT)=?)"
            args += [like, like, like, like, search.strip()]
        q += " ORDER BY id DESC"
        return [dict(r) for r in self.conn.execute(q, args)]

    def stats(self):
        cases = self.list_cases()
        now = dt.datetime.now()
        out = {"total": len(cases), "open": 0, "overdue": 0,
               "by_status": collections.Counter(), "by_severity": collections.Counter(),
               "by_verdict": collections.Counter(), "by_type": collections.Counter(), "mttr_minutes": None, "fp_rate": None}
        durations = []
        fp = closed_with_verdict = 0
        for c in cases:
            out["by_status"][c["status"]] += 1
            out["by_severity"][c["severity"]] += 1
            out["by_verdict"][c["verdict"]] += 1
            out["by_type"][c["alert_type"]] += 1
            if c["status"] != "Closed":
                out["open"] += 1
                due = parse_dt(c["sla_due"])
                if due and due < now:
                    out["overdue"] += 1
            else:
                a, b = parse_dt(c["created"]), parse_dt(c["closed_at"])
                if a and b:
                    durations.append((b - a).total_seconds() / 60.0)
                if c["verdict"] != "Undetermined":
                    closed_with_verdict += 1
                    if c["verdict"] == "False Positive":
                        fp += 1
        if durations:
            out["mttr_minutes"] = sum(durations) / len(durations)
        if closed_with_verdict:
            out["fp_rate"] = 100.0 * fp / closed_with_verdict
        return out

    def export_csv(self, path):
        cases = self.list_cases()
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=CASE_FIELDS)
            w.writeheader()
            for c in cases:
                w.writerow(c)
        return len(cases)


def sla_state(case, now=None):
    now = now or dt.datetime.now()
    if case["status"] == "Closed":
        return "Closed"
    due = parse_dt(case["sla_due"])
    if not due:
        return "-"
    delta = due - now
    if delta.total_seconds() < 0:
        mins = int(-delta.total_seconds() // 60)
        return "OVERDUE %s" % fmt_minutes(mins)
    return "Due in %s" % fmt_minutes(int(delta.total_seconds() // 60))


def fmt_minutes(m):
    if m is None:
        return "-"
    m = int(m)
    if m < 60:
        return "%dm" % m
    h, mm = divmod(m, 60)
    if h < 24:
        return "%dh %dm" % (h, mm)
    d, hh = divmod(h, 24)
    return "%dd %dh" % (d, hh)

# ----------------------------------------------------------------------------
# Reports / handover
# ----------------------------------------------------------------------------

def case_report_markdown(case, timeline):
    L = []
    L.append("# Incident Report - Case #%s: %s" % (case["id"], case["title"]))
    L.append("")
    L.append("| Field | Value |\n|---|---|")
    for label, key in (("Severity", "severity"), ("Status", "status"), ("Verdict", "verdict"), ("Alert type", "alert_type"),
                       ("Source", "source"), ("Analyst", "assignee"), ("Created", "created"), ("Last updated", "updated"),
                       ("Closed", "closed_at"), ("MITRE ATT&CK", "mitre")):
        L.append("| %s | %s |" % (label, (case.get(key) or "-")))
    for title, key in (("Summary / Description", "description"), ("Indicators of Compromise", "iocs"),
                       ("Investigation Notes", "notes"), ("Resolution / Recommendations", "resolution")):
        L += ["", "## " + title, "", (case.get(key) or "-")]
    L += ["", "## Timeline", ""]
    if timeline:
        for t in timeline:
            L.append("- **%s** %s%s" % (t["ts"], ("[%s] " % t["author"]) if t.get("author") else "", t["entry"]))
    else:
        L.append("- No timeline entries.")
    L += ["", "_Generated by %s %s on %s_" % (APP_NAME, APP_VERSION, now_str())]
    return "\n".join(L)


def case_report_html(case, timeline):
    e = lambda x: html.escape(str(x if x not in (None, "") else "-"))
    rows = "".join("<tr><th>%s</th><td>%s</td></tr>" % (l, e(case.get(k))) for l, k in (
        ("Severity", "severity"), ("Status", "status"), ("Verdict", "verdict"), ("Alert type", "alert_type"),
        ("Source", "source"), ("Analyst", "assignee"), ("Created", "created"), ("Last updated", "updated"),
        ("Closed", "closed_at"), ("MITRE ATT&CK", "mitre")))
    sections = "".join("<h2>%s</h2><pre>%s</pre>" % (t, e(case.get(k))) for t, k in (
        ("Summary / Description", "description"), ("Indicators of Compromise", "iocs"),
        ("Investigation Notes", "notes"), ("Resolution / Recommendations", "resolution")))
    tl = "".join("<li><b>%s</b> %s%s</li>" % (e(t["ts"]), ("[%s] " % e(t["author"])) if t.get("author") else "", e(t["entry"]))
                 for t in timeline) or "<li>No timeline entries.</li>"
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Case %s</title><style>"
            "body{font-family:Calibri,Arial,sans-serif;max-width:900px;margin:30px auto;color:#1b2a41}"
            "table{border-collapse:collapse;width:100%%}th,td{border:1px solid #ccd;padding:6px 10px;text-align:left}"
            "th{background:#eaf1f7;width:170px}pre{white-space:pre-wrap;background:#f7f9fb;padding:10px;border-radius:4px}"
            "h1{color:#0b7285}</style></head><body><h1>Incident Report - Case #%s: %s</h1><table>%s</table>%s"
            "<h2>Timeline</h2><ul>%s</ul><p><i>Generated by %s %s on %s</i></p></body></html>") % (
        case["id"], case["id"], e(case["title"]), rows, sections, tl, APP_NAME, APP_VERSION, now_str())


def handover_text(cases, analyst=""):
    open_cases = [c for c in cases if c["status"] != "Closed"]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    open_cases.sort(key=lambda c: (order.get(c["severity"], 9), c["id"]))
    L = ["SHIFT HANDOVER - %s" % now_str(), "Prepared by: %s" % (analyst or "-"), "Open cases: %d" % len(open_cases), ""]
    if not open_cases:
        L.append("No open cases.")
    for c in open_cases:
        L.append("#%s [%s] %s - %s | %s | assignee: %s | %s" % (
            c["id"], c["severity"], c["title"], c["status"], c["alert_type"], c["assignee"] or "-", sla_state(c)))
        if c.get("notes"):
            L.append("    Notes: " + c["notes"].strip().splitlines()[-1][:200])
    return "\n".join(L)


def findings_to_text(findings):
    L = []
    for f in findings:
        L.append("[%s] %s%s" % (f["severity"], f["title"], (" (%s)" % f["mitre"]) if f.get("mitre") else ""))
        L.append("    " + f["detail"])
        for ev in f.get("evidence", []):
            L.append("    > " + ev)
    return "\n".join(L)
