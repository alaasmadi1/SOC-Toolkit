"""Statistical analytics: beaconing, login anomalies, DGA/DNS-tunnelling heuristics, alert triage scoring.
These are transparent heuristics (no black-box ML) so that every result can be explained to an analyst."""
import collections
import datetime as dt
import math
import re
import statistics

import core
import events as ev_mod

# ----------------------------------------------------------------------------
# Beaconing
# ----------------------------------------------------------------------------
RE_TS = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\b1\d{9}(?:\.\d+)?\b")
IGNORE_PORTS = {"123"}


def parse_conn_log(text):
    """Return [(ts, src, dst, port)] from Zeek conn.log, CSV (time,src,dst[,port]) or generic log lines."""
    out = []
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return out
    fields = None
    for l in lines:
        if l.startswith("#fields"):
            fields = l.split("\t")[1:]
            continue
        if l.startswith("#"):
            continue
        if fields:
            parts = l.split("\t")
            d = dict(zip(fields, parts))
            ts = ev_mod.parse_time(d.get("ts"))
            if ts is not None and d.get("id.orig_h") and d.get("id.resp_h"):
                out.append((ts, d["id.orig_h"], d["id.resp_h"], d.get("id.resp_p", "")))
    if out:
        return out
    header = [h.strip().lower() for h in lines[0].split(",")]
    if len(header) >= 3 and any(h in header for h in ("time", "timestamp", "ts")) and any(h in header for h in ("src", "src_ip", "source")):
        tcol = next(i for i, h in enumerate(header) if h in ("time", "timestamp", "ts"))
        scol = next(i for i, h in enumerate(header) if h in ("src", "src_ip", "source"))
        dcol = next((i for i, h in enumerate(header) if h in ("dst", "dst_ip", "dest", "destination", "domain")), None)
        pcol = next((i for i, h in enumerate(header) if h in ("dport", "dst_port", "port")), None)
        if dcol is not None:
            for l in lines[1:]:
                p = [x.strip() for x in l.split(",")]
                if len(p) <= max(tcol, scol, dcol):
                    continue
                ts = ev_mod.parse_time(p[tcol])
                if ts is not None:
                    out.append((ts, p[scol], p[dcol], p[pcol] if pcol is not None and len(p) > pcol else ""))
            return out
    for l in lines:
        m = RE_TS.search(l)
        if not m:
            continue
        ts = ev_mod.parse_time(m.group(0))
        rest = l[:m.start()] + " " + l[m.end():]
        ips = core.RE_IPV4.findall(rest)
        if len(ips) >= 2:
            src, dst = ips[0], ips[1]
            pm = re.search(re.escape(dst) + r":(\d{1,5})\b", rest)
            out.append((ts, src, dst, pm.group(1) if pm else ""))
        elif len(ips) == 1:
            doms = [d for d in core.extract_iocs(rest, do_refang=False)["Domain"]]
            if doms:
                out.append((ts, ips[0], doms[0], ""))
    return [o for o in out if o[0] is not None]


def beacon_analysis(conns, min_events=8, min_consistency=0.7):
    groups = collections.defaultdict(list)
    for ts, src, dst, port in conns:
        if port in IGNORE_PORTS:
            continue
        groups[(src, dst, port)].append(ts)
    res = []
    for (src, dst, port), tss in groups.items():
        tss.sort()
        if len(tss) < min_events:
            continue
        iv = [b - a for a, b in zip(tss, tss[1:]) if b - a > 0]
        if len(iv) < min_events - 1:
            continue
        med = statistics.median(iv)
        if med < 1:
            continue
        near = sum(1 for x in iv if abs(x - med) <= 0.15 * med) / len(iv)
        mad = statistics.median(abs(x - med) for x in iv)
        score = 100 * (0.55 * near + 0.30 * min(len(tss) / 30.0, 1.0) + 0.15 * min(med / 5.0, 1.0))
        res.append({"src": src, "dst": dst, "port": port, "count": len(tss), "median_s": round(med, 1),
                    "jitter_pct": round(100 * mad / med, 1), "consistency": round(near, 2), "score": round(score, 1),
                    "first": ev_mod.fmt_time(tss[0]), "last": ev_mod.fmt_time(tss[-1]),
                    "flag": near >= min_consistency})
    res.sort(key=lambda r: (-int(r["flag"]), -r["score"]))
    return res

# ----------------------------------------------------------------------------
# Login anomalies
# ----------------------------------------------------------------------------
RE_SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})")
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def extract_auth_events(text, year=None):
    """Return sorted [{'ts','user','ip','ok'}] from SSH syslog, Windows 4624/4625 (XML/JSON/text) or CSV time,user,ip,result."""
    year = year or dt.datetime.now().year
    out = []
    for e in ev_mod.parse_events(text):
        if e["eid"] in ("4624", "4625"):
            f = e["f"]
            user = f.get("targetusername") or f.get("accountname") or f.get("user") or ""
            ip = f.get("ipaddress") or f.get("sourcenetworkaddress") or f.get("source.ip") or ""
            if e["ts"] is not None and user:
                out.append({"ts": e["ts"], "user": user, "ip": ip if ip not in ("-", "::1") else "", "ok": e["eid"] == "4624"})
    if out:
        return sorted(out, key=lambda x: x["ts"])
    lines = text.splitlines()
    if lines and "," in lines[0] and re.search(r"user", lines[0], re.I):
        hdr = [h.strip().lower() for h in lines[0].split(",")]
        try:
            ti = next(i for i, h in enumerate(hdr) if h in ("time", "timestamp", "ts"))
            ui = next(i for i, h in enumerate(hdr) if h in ("user", "username", "account"))
            ii = next(i for i, h in enumerate(hdr) if h in ("ip", "src_ip", "source_ip", "src"))
            ri = next(i for i, h in enumerate(hdr) if h in ("result", "status", "outcome"))
            for l in lines[1:]:
                p = [x.strip() for x in l.split(",")]
                if len(p) > max(ti, ui, ii, ri):
                    ts = ev_mod.parse_time(p[ti])
                    if ts is not None:
                        out.append({"ts": ts, "user": p[ui], "ip": p[ii], "ok": p[ri].lower() in ("success", "ok", "succeeded", "1", "true")})
            return sorted(out, key=lambda x: x["ts"])
        except StopIteration:
            pass
    for l in lines:
        ts = None
        m = RE_SYSLOG_TS.match(l)
        if m:
            h, mi, s = (int(x) for x in m.group(3).split(":"))
            try:
                ts = dt.datetime(year, MONTHS[m.group(1)], int(m.group(2)), h, mi, s, tzinfo=dt.timezone.utc).timestamp()
            except ValueError:
                ts = None
        else:
            mt = RE_TS.search(l)
            ts = ev_mod.parse_time(mt.group(0)) if mt else None
        if ts is None:
            continue
        f = core.RE_SSH_FAIL.search(l)
        if f:
            out.append({"ts": ts, "user": f.group(1), "ip": f.group(2), "ok": False})
            continue
        o = core.RE_SSH_OK.search(l)
        if o:
            out.append({"ts": ts, "user": o.group(1), "ip": o.group(2), "ok": True})
    return sorted(out, key=lambda x: x["ts"])


def _fnd(sev, title, detail, ioc="", mitre="", evidence=None):
    return {"severity": sev, "title": title, "detail": detail, "ioc": ioc, "mitre": mitre, "evidence": evidence or []}


def analyze_logins(auth, business_hours=(7, 19), fail_threshold=5, min_baseline=6):
    findings = []
    by_user = collections.defaultdict(list)
    for a in auth:
        by_user[a["user"]].append(a)
    priv = re.compile(r"^(root|admin|administrator|svc[_-].*|.*admin.*)$", re.I)
    for user, evs in by_user.items():
        succ = [e for e in evs if e["ok"]]
        # off-hours
        off = [e for e in succ if not (business_hours[0] <= dt.datetime.fromtimestamp(e["ts"], dt.timezone.utc).hour < business_hours[1])]
        if off:
            sev = "Medium" if (len(off) >= 3 or priv.match(user)) else "Low"
            findings.append(_fnd(sev, "Off-hours successful login", "%s logged in %d time(s) outside %02d:00-%02d:00 UTC (first: %s from %s)." % (
                user, len(off), business_hours[0], business_hours[1], ev_mod.fmt_time(off[0]["ts"]), off[0]["ip"] or "-"), off[0]["ip"], "T1078"))
        # new source IP after baseline
        if len(succ) >= min_baseline:
            cut = max(int(len(succ) * 0.6), min_baseline - 1)
            base_ips = {e["ip"] for e in succ[:cut] if e["ip"]}
            new = [e for e in succ[cut:] if e["ip"] and e["ip"] not in base_ips]
            if base_ips and new:
                findings.append(_fnd("Medium", "Login from a new source IP", "%s used %s which is not in their baseline (%d known IPs)." % (
                    user, new[0]["ip"], len(base_ips)), new[0]["ip"], "T1078"))
        # many IPs within an hour
        ok_ip = [e for e in succ if e["ip"]]
        for i, e in enumerate(ok_ip):
            window = [x for x in ok_ip[i:] if x["ts"] - e["ts"] <= 3600]
            ips = {x["ip"] for x in window}
            if len(ips) >= 3:
                findings.append(_fnd("High", "Successful logins from 3+ IPs within one hour",
                                     "%s authenticated from %s within 1h (possible credential sharing/compromise)." % (user, ", ".join(sorted(ips))),
                                     sorted(ips)[0], "T1078"))
                break
        # failures then success
        fails = [e for e in evs if not e["ok"]]
        if len(fails) >= fail_threshold:
            first = fails[0]["ts"]
            later = [e for e in succ if e["ts"] >= first and e["ts"] - fails[-1]["ts"] <= 1800]
            if later:
                findings.append(_fnd("Critical", "Success after repeated failures", "%s: %d failures then a successful login at %s from %s." % (
                    user, len(fails), ev_mod.fmt_time(later[0]["ts"]), later[0]["ip"] or "-"), later[0]["ip"], "T1110"))
        # robust failure spike per hour bucket
        if len(fails) >= 10:
            buckets = collections.Counter(int(e["ts"] // 3600) for e in fails)
            if len(buckets) >= 6:
                vals = list(buckets.values())
                med = statistics.median(vals)
                mad = statistics.median(abs(v - med) for v in vals) or 1
                peak_b, peak = max(buckets.items(), key=lambda kv: kv[1])
                if 0.6745 * (peak - med) / mad >= 6:
                    findings.append(_fnd("Medium", "Failure spike (robust z-score)", "%s had %d failures in one hour vs typical %.0f." % (user, peak, med), "", "T1110"))
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["title"]))
    return findings

# ----------------------------------------------------------------------------
# DGA / DNS tunnelling heuristics
# ----------------------------------------------------------------------------
COMMON_BIGRAMS = set("""th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne
ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ol rt ai ow
ad ee ad ba bo pl sh sa gr ap am ex up go fi ke ob ow ow ig ew mo pa mi ni ul ud sp ue ag ab em im ia ir ff ld cl fe ck ay oo""".split())
VOWELS = set("aeiou")


def _entropy(s):
    if not s:
        return 0.0
    c = collections.Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def dga_score(domain):
    reg = core._registrable(domain.lower().strip("."))
    label = reg.split(".")[0]
    core_lbl = re.sub(r"[^a-z0-9]", "", label)
    n = len(core_lbl)
    reasons, pts = [], 0
    if n < 6:
        return {"domain": domain, "score": 0, "entropy": round(_entropy(core_lbl), 2), "length": n, "reasons": ["short label"]}
    ent = _entropy(core_lbl)
    letters = [c for c in core_lbl if c.isalpha()]
    bigrams = [core_lbl[i:i + 2] for i in range(len(core_lbl) - 1) if core_lbl[i:i + 2].isalpha()]
    bg = sum(1 for b in bigrams if b in COMMON_BIGRAMS) / len(bigrams) if bigrams else 0
    digit_ratio = sum(c.isdigit() for c in core_lbl) / n
    vowel_ratio = sum(c in VOWELS for c in letters) / len(letters) if letters else 0
    run = best = 0
    for c in letters:
        run = run + 1 if c not in VOWELS else 0
        best = max(best, run)
    if ent >= 3.5 and n >= 8:
        pts += 25
        reasons.append("high entropy %.2f" % ent)
    elif ent >= 3.2 and n >= 8:
        pts += 12
        reasons.append("elevated entropy %.2f" % ent)
    if bg < 0.35:
        pts += 25
        reasons.append("few common English bigrams (%.0f%%)" % (bg * 100))
    elif bg < 0.5:
        pts += 10
        reasons.append("low bigram plausibility (%.0f%%)" % (bg * 100))
    if best >= 5:
        pts += 15
        reasons.append("long consonant run (%d)" % best)
    if digit_ratio >= 0.2:
        pts += 15
        reasons.append("many digits (%.0f%%)" % (digit_ratio * 100))
    flips = sum(1 for a, b in zip(core_lbl, core_lbl[1:]) if a.isdigit() != b.isdigit())
    if flips >= 3:
        pts += 15
        reasons.append("digits mixed with letters (%d switches)" % flips)
    if n >= 15:
        pts += 10
        reasons.append("long label (%d)" % n)
    elif n >= 12:
        pts += 5
    if letters and (vowel_ratio < 0.2 or vowel_ratio > 0.7):
        pts += 10
        reasons.append("unusual vowel ratio")
    return {"domain": domain, "score": min(pts, 100), "entropy": round(ent, 2), "length": n, "reasons": reasons}


def analyze_dns(domains, dga_threshold=50, tunnel_unique=20):
    findings = []
    seen = {}
    for d in dict.fromkeys(x.lower() for x in domains):
        r = dga_score(d)
        seen[d] = r
        if r["score"] >= dga_threshold:
            findings.append(_fnd("Medium" if r["score"] < 75 else "High", "Possible DGA domain", "%s (score %d: %s)" % (d, r["score"], "; ".join(r["reasons"])), d, "T1568.002"))
    by_reg = collections.defaultdict(set)
    for d in seen:
        reg = core._registrable(d)
        if d != reg:
            by_reg[reg].add(d)
    for reg, subs in by_reg.items():
        long_hi = [s for s in subs if len(s) - len(reg) >= 40 and _entropy(s[:-len(reg)].replace(".", "")) >= 3.3]
        if len(subs) >= tunnel_unique or len(long_hi) >= 3:
            findings.append(_fnd("High", "Possible DNS tunnelling", "%s has %d unique subdomains (%d long/high-entropy)." % (reg, len(subs), len(long_hi)), reg, "T1071.004",
                                 sorted(subs)[:3]))
    order = {"High": 0, "Medium": 1}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["detail"]))
    return findings, seen

# ----------------------------------------------------------------------------
# Triage priority scoring
# ----------------------------------------------------------------------------
TRIAGE_OPTIONS = {
    "severity": {"Critical": 40, "High": 30, "Medium": 20, "Low": 10, "Informational": 4},
    "asset": {"1 - Low": 0, "2": 4, "3 - Medium": 8, "4": 12, "5 - Crown jewel": 16},
    "confidence": {"Low": -5, "Medium": 0, "High": 8},
    "privilege": {"Standard user": 0, "Service account": 5, "Executive / VIP": 5, "Administrator": 8},
    "exposure": {"Internal only": 0, "Internet-facing": 6},
    "reputation": {"Clean": -10, "Unknown": 0, "Suspicious": 6, "Known malicious": 14},
    "activity": {"Blocked": -12, "Attempted": 0, "Allowed / succeeded": 10, "Executed / impact seen": 16},
    "data": {"None": 0, "Internal": 3, "Confidential": 8, "Regulated (PII/PCI/PHI)": 12},
}


def triage_score(**kw):
    total, reasons = 0, []
    for key, table in TRIAGE_OPTIONS.items():
        val = kw.get(key)
        if val not in table:
            raise ValueError("Invalid value for %s: %r" % (key, val))
        pts = table[val]
        total += pts
        if pts:
            reasons.append("%s = %s (%+d)" % (key, val, pts))
    score = max(0, min(100, total))
    prio, sev = ("P1", "Critical") if score >= 70 else ("P2", "High") if score >= 50 else ("P3", "Medium") if score >= 30 else ("P4", "Low")
    return {"score": score, "priority": prio, "severity": sev, "reasons": reasons}
