"""Threat-intelligence store: IOC database (SQLite) with TLP/expiry, text/CSV/STIX2 import and log sweeping."""
import csv
import io
import json
import os
import re
import sqlite3

import core

TYPES = ["IPv4", "IPv6", "Domain", "URL", "Email", "MD5", "SHA1", "SHA256"]
TLPS = ["WHITE", "GREEN", "AMBER", "RED"]
_STIX_TYPE = {"ipv4-addr": "IPv4", "ipv6-addr": "IPv6", "domain-name": "Domain", "url": "URL", "email-addr": "Email"}
_HASH_TYPE = {"md5": "MD5", "sha-1": "SHA1", "sha1": "SHA1", "sha-256": "SHA256", "sha256": "SHA256"}
RE_STIX_CMP = re.compile(r"([a-z0-9-]+):([\w.'\"\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'", re.I)


def _norm(typ, value):
    v = core.refang(value.strip())
    if typ in ("Domain", "Email", "MD5", "SHA1", "SHA256", "IPv6"):
        v = v.lower()
    if typ == "URL":
        v = v.rstrip("/") if v.count("/") > 2 else v
    return v


class IntelDB:
    def __init__(self, path=None):
        self.path = path or os.path.join(core.config_dir(), "intel.db")
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("""CREATE TABLE IF NOT EXISTS indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, value TEXT NOT NULL, source TEXT, tlp TEXT,
            tags TEXT, confidence INTEGER, first_seen TEXT, expires TEXT, note TEXT, UNIQUE(type, value))""")
        self.conn.commit()

    def close(self):
        self.conn.close()

    def add(self, value, typ=None, source="", tlp="AMBER", tags="", confidence=50, expires=None, note=""):
        value = (value or "").strip()
        if not value:
            raise ValueError("Empty indicator")
        detected = core.classify_ioc(value)
        typ = typ or detected
        if typ == "SHA256" or typ == "MD5" or typ == "SHA1":
            pass
        if typ not in TYPES:
            raise ValueError("Unsupported indicator type: %s" % typ)
        if typ != detected and not (typ in ("IPv4", "IPv6") and detected in ("IPv4", "IPv6")):
            raise ValueError("Value %r does not look like a %s" % (value, typ))
        if tlp not in TLPS:
            raise ValueError("Invalid TLP: %s" % tlp)
        try:
            confidence = int(confidence)
        except (TypeError, ValueError):
            raise ValueError("Confidence must be a number 0-100")
        if not 0 <= confidence <= 100:
            raise ValueError("Confidence must be 0-100")
        v = _norm(typ, value)
        try:
            self.conn.execute("INSERT INTO indicators (type,value,source,tlp,tags,confidence,first_seen,expires,note) VALUES (?,?,?,?,?,?,?,?,?)",
                              (typ, v, source, tlp, tags, confidence, core.now_str(), expires, note))
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def import_text(self, text, source="import", tlp="AMBER", tags=""):
        added = skipped = invalid = 0
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip() if not line.strip().startswith(("http", "hxxp")) else line.strip()
            if not line:
                continue
            for token in re.split(r"[\s,;]+", line):
                if not token:
                    continue
                try:
                    if self.add(token, source=source, tlp=tlp, tags=tags):
                        added += 1
                    else:
                        skipped += 1
                except ValueError:
                    invalid += 1
        return {"added": added, "duplicates": skipped, "invalid": invalid}

    def import_csv(self, text, source="csv"):
        rd = csv.DictReader(io.StringIO(text))
        if not rd.fieldnames or "value" not in [f.lower() for f in rd.fieldnames]:
            raise ValueError("CSV needs a header with at least a 'value' column")
        added = skipped = invalid = 0
        for row in rd:
            r = {(k or "").lower(): (v or "").strip() for k, v in row.items()}
            try:
                if self.add(r["value"], typ=r.get("type") or None, source=r.get("source") or source, tlp=(r.get("tlp") or "AMBER").upper(),
                            tags=r.get("tags", ""), confidence=r.get("confidence") or 50, expires=r.get("expires") or None, note=r.get("note", "")):
                    added += 1
                else:
                    skipped += 1
            except ValueError:
                invalid += 1
        return {"added": added, "duplicates": skipped, "invalid": invalid}

    def import_stix(self, text, source="stix"):
        try:
            obj = json.loads(text)
        except ValueError:
            raise ValueError("Not valid JSON")
        items = obj.get("objects", []) if isinstance(obj, dict) and "objects" in obj else obj if isinstance(obj, list) else [obj]
        added = skipped = invalid = 0
        for o in items:
            if not isinstance(o, dict) or o.get("type") != "indicator":
                continue
            pattern = o.get("pattern", "")
            conf = o.get("confidence", 50)
            tags = ",".join(o.get("labels", []) or [])
            exp = (o.get("valid_until") or "")[:19].replace("T", " ") or None
            found = False
            for obj_type, prop, val in RE_STIX_CMP.findall(pattern):
                typ = _STIX_TYPE.get(obj_type.lower())
                if obj_type.lower() == "file" and "hashes" in prop.lower():
                    typ = _HASH_TYPE.get(re.sub(r"[^a-z0-9-]", "", prop.lower().split("hashes", 1)[1]))
                if not typ:
                    continue
                found = True
                try:
                    if self.add(val.replace("\\'", "'"), typ=typ, source=source, tags=tags, confidence=conf, expires=exp, note=o.get("name", "")):
                        added += 1
                    else:
                        skipped += 1
                except ValueError:
                    invalid += 1
            if not found:
                invalid += 1
        return {"added": added, "duplicates": skipped, "invalid": invalid}

    def delete(self, iid):
        self.conn.execute("DELETE FROM indicators WHERE id=?", (iid,))
        self.conn.commit()

    def purge_expired(self):
        cur = self.conn.execute("DELETE FROM indicators WHERE expires IS NOT NULL AND expires != '' AND expires < ?", (core.now_str(),))
        self.conn.commit()
        return cur.rowcount

    def list(self, search="", typ="All", include_expired=False):
        q, args = "SELECT * FROM indicators WHERE 1=1", []
        if typ and typ != "All":
            q += " AND type=?"
            args.append(typ)
        if search:
            q += " AND (value LIKE ? OR tags LIKE ? OR source LIKE ? OR note LIKE ?)"
            args += ["%" + search + "%"] * 4
        if not include_expired:
            q += " AND (expires IS NULL OR expires='' OR expires >= ?)"
            args.append(core.now_str())
        return [dict(r) for r in self.conn.execute(q + " ORDER BY id DESC", args)]

    def count(self):
        return self.conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]

    def export_csv(self, path):
        rows = self.list(include_expired=True)
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=["type", "value", "source", "tlp", "tags", "confidence", "first_seen", "expires", "note"])
            w.writeheader()
            for r in rows:
                w.writerow({k: r[k] for k in w.fieldnames})
        return len(rows)

    def sweep(self, text, indicators=None):
        """Match every IOC found in free text/log lines against active indicators. Returns hit dicts.
        Pass `indicators=db.list()` (fetched on the main thread) to run the matching in a worker thread safely."""
        ind = indicators if indicators is not None else self.list()
        by_type = {}
        for r in ind:
            by_type.setdefault(r["type"], {})[r["value"]] = r
        domains = by_type.get("Domain", {})
        hits, seen = [], set()
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            found = core.extract_iocs(line)
            cands = []
            for k in ("IPv4", "URL", "Email", "SHA256", "SHA1", "MD5"):
                cands += [(k, v.lower() if k != "URL" else v) for v in found[k]]
            for d in found["Domain"]:
                cands.append(("Domain", d))
            for u in found["URL"]:
                m = re.match(r"(?:https?|ftp)://([^/:?#]+)", u, re.I)
                if m:
                    cands.append(("Domain", m.group(1).lower()))
            for typ, val in cands:
                rec = by_type.get(typ, {}).get(_norm(typ, val)) if typ != "URL" else by_type.get("URL", {}).get(_norm("URL", val))
                if rec is None and typ == "Domain":
                    parts = val.split(".")
                    for i in range(1, len(parts) - 1):
                        rec = domains.get(".".join(parts[i:]))
                        if rec:
                            break
                if rec and (n, rec["id"]) not in seen:
                    seen.add((n, rec["id"]))
                    hits.append({"line": n, "matched": val, "indicator": rec["value"], "type": rec["type"], "tlp": rec["tlp"],
                                 "confidence": rec["confidence"], "source": rec["source"], "tags": rec["tags"], "context": line.strip()[:240]})
        return hits
