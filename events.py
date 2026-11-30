"""Event parsing/normalisation: Windows Event XML, Sysmon, JSON lines (Winlogbeat/Elastic), CSV, 'k: v | k: v' text."""
import csv
import datetime as dt
import io
import json
import re
import xml.etree.ElementTree as ET

SYSMON_EIDS = {"1": "Process creation", "3": "Network connection", "7": "Image loaded", "8": "CreateRemoteThread",
               "10": "Process access", "11": "File created", "12": "Registry add/delete", "13": "Registry value set",
               "22": "DNS query"}

ALIASES_4688 = {"newprocessname": "Image", "parentprocessname": "ParentImage", "subjectusername": "User"}


def parse_time(s):
    """Return epoch seconds (UTC) or None."""
    if s is None or s == "":
        return None
    if isinstance(s, (int, float)):
        v = float(s)
        return v / 1000.0 if v > 1e11 else v
    s = str(s).strip()
    if re.fullmatch(r"\d{9,10}(\.\d+)?", s):
        return float(s)
    if re.fullmatch(r"\d{12,13}", s):
        return int(s) / 1000.0
    t = s.replace("Z", "+00:00").replace("z", "+00:00")
    t = re.sub(r"(\.\d{6})\d+", r"\1", t)
    t = re.sub(r"\.(\d{1,5})(?=[+-]|$)", lambda m: "." + m.group(1).ljust(6, "0"), t)
    for fn in (lambda x: dt.datetime.fromisoformat(x),
               lambda x: dt.datetime.strptime(x, "%Y-%m-%d %H:%M:%S"),
               lambda x: dt.datetime.strptime(x, "%m/%d/%Y %H:%M:%S"),
               lambda x: dt.datetime.strptime(x, "%d/%b/%Y:%H:%M:%S %z")):
        try:
            d = fn(t)
            if d.tzinfo is None:
                d = d.replace(tzinfo=dt.timezone.utc)
            return d.timestamp()
        except (ValueError, TypeError):
            continue
    return None


def fmt_time(ts):
    if ts is None:
        return ""
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def make_event(fields, raw="", source="", time=None, eid=None, provider="", channel="", host=""):
    f = {}
    for k, v in fields.items():
        if v is None:
            continue
        f[str(k).lower()] = str(v)
    orig = {str(k): str(v) for k, v in fields.items() if v is not None}
    eid = str(eid if eid is not None else f.get("eventid", f.get("event_id", f.get("eventcode", ""))))
    ts = parse_time(time if time is not None else f.get("systemtime", f.get("@timestamp", f.get("timecreated", f.get("time", "")))))
    host = host or f.get("computer", f.get("computername", f.get("host", f.get("hostname", f.get("host.name", "")))))
    f["eventid"] = eid
    if eid == "4688":
        for src, dst in ALIASES_4688.items():
            if src in f and dst.lower() not in f:
                f[dst.lower()] = f[src]
    if provider:
        f.setdefault("provider_name", provider)
    if channel:
        f.setdefault("channel", channel)
    return {"time": fmt_time(ts), "ts": ts, "eid": eid, "provider": provider, "channel": channel, "host": host,
            "f": f, "orig": orig, "raw": raw[:2000], "src": source}


def _strip_ns(tag):
    return tag.split("}", 1)[-1]


def _parse_xml_event(xml_text, source):
    if re.search(r"<!(DOCTYPE|ENTITY)", xml_text, re.I):
        return None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    fields, eid, time, prov, chan, comp = {}, "", "", "", "", ""
    for el in root.iter():
        t = _strip_ns(el.tag)
        if t == "EventID":
            eid = (el.text or "").strip()
        elif t == "TimeCreated":
            time = el.attrib.get("SystemTime", "")
        elif t == "Computer":
            comp = (el.text or "").strip()
        elif t == "Channel":
            chan = (el.text or "").strip()
        elif t == "Provider":
            prov = el.attrib.get("Name", "")
        elif t == "Data" and el.attrib.get("Name"):
            fields[el.attrib["Name"]] = (el.text or "").strip()
        elif t == "Data" and (el.text or "").strip():
            fields.setdefault("Data", (el.text or "").strip())
    for el in root.iter():
        if _strip_ns(el.tag) == "UserData":
            for sub in el.iter():
                if sub is not el and (sub.text or "").strip() and len(list(sub)) == 0:
                    fields[_strip_ns(sub.tag)] = sub.text.strip()
    if not eid:
        return None
    fields["EventID"] = eid
    fields["Computer"] = comp
    return make_event(fields, raw=xml_text.strip(), source=source, time=time, eid=eid, provider=prov, channel=chan, host=comp)


def _flatten(obj, prefix="", out=None):
    out = {} if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, (prefix + "." if prefix else "") + str(k), out)
    elif isinstance(obj, list):
        out[prefix] = ", ".join(str(x) for x in obj)
    else:
        out[prefix] = obj
    return out


def _parse_json_obj(o, raw, source):
    flat = _flatten(o)
    fields = dict(flat)
    for k, v in flat.items():
        leaf = k.rsplit(".", 1)[-1]
        fields.setdefault(leaf, v)
    eid = ""
    for k in ("winlog.event_id", "event.code", "EventID", "event_id", "EventCode", "eventid"):
        if k in flat and flat[k] not in ("", None):
            eid = flat[k]
            break
    host = flat.get("host.name") or flat.get("Computer") or flat.get("computer") or flat.get("host", "")
    time = flat.get("@timestamp") or flat.get("TimeCreated") or flat.get("time") or flat.get("timestamp") or ""
    return make_event(fields, raw=raw, source=source, time=time, eid=eid, host=str(host or ""),
                      provider=str(flat.get("winlog.provider_name", "")), channel=str(flat.get("winlog.channel", "")))


def _parse_kv_line(line, source):
    if " | " not in line and not re.search(r"\b(EventID|Event ID)\s*[:=]", line, re.I):
        return None
    fields = {}
    for part in re.split(r"\s+\|\s+", line):
        m = re.match(r"^\s*([A-Za-z][\w .@-]*?)\s*[:=]\s*(.*?)\s*$", part)
        if m:
            fields[m.group(1).strip().replace(" ", "")] = m.group(2)
    if not fields:
        return None
    if "AccountName" in fields:
        fields.setdefault("TargetUserName", fields["AccountName"])
    if "SourceNetworkAddress" in fields:
        fields.setdefault("IpAddress", fields["SourceNetworkAddress"])
    if "Event ID" in fields:
        fields["EventID"] = fields.pop("Event ID")
    eid = fields.get("EventID") or fields.get("EventId", "")
    if not eid:
        return None
    return make_event(fields, raw=line, source=source, time=fields.get("Time", ""), eid=eid)


def parse_events(text, source=""):
    """Auto-detect format and return a list of normalised events."""
    text = text.lstrip("\ufeff")
    events = []
    if "<Event" in text and "</Event>" in text:
        for m in re.finditer(r"<Event\b.*?</Event>", text, re.S):
            e = _parse_xml_event(m.group(0), source)
            if e:
                events.append(e)
        return events
    st = text.strip()
    if st.startswith("["):
        try:
            for o in json.loads(st):
                if isinstance(o, dict):
                    events.append(_parse_json_obj(o, json.dumps(o)[:2000], source))
            return events
        except ValueError:
            pass
    lines = [l for l in text.splitlines() if l.strip()]
    if lines and lines[0].lstrip().startswith("{"):
        for l in lines:
            try:
                o = json.loads(l)
            except ValueError:
                continue
            if isinstance(o, dict):
                events.append(_parse_json_obj(o, l, source))
        return events
    if lines and "," in lines[0] and re.search(r"event.?id|^id,|,id,", lines[0], re.I):
        try:
            for row in csv.DictReader(io.StringIO(text)):
                row = {k: v for k, v in row.items() if k}
                if "Id" in row and "EventID" not in row:
                    row["EventID"] = row["Id"]
                eid = row.get("EventID") or row.get("Event ID") or ""
                if eid:
                    events.append(make_event(row, raw=json.dumps(row)[:2000], source=source, time=row.get("TimeCreated") or row.get("Time") or row.get("TimeGenerated"), eid=eid))
            return events
        except csv.Error:
            pass
    for l in lines:
        e = _parse_kv_line(l, source)
        if e:
            events.append(e)
    return events


def summarize_event(ev):
    f, eid = ev["f"], ev["eid"]
    g = lambda *keys: next((f[k.lower()] for k in keys if f.get(k.lower())), "")
    if eid in ("1", "4688"):
        return "PROC %s <- %s | %s" % (g("Image") or "?", g("ParentImage") or "?", g("CommandLine")[:160])
    if eid == "3":
        return "NET %s -> %s:%s" % (g("Image") or "?", g("DestinationIp", "DestinationHostname") or "?", g("DestinationPort") or "?")
    if eid == "22":
        return "DNS %s queried %s" % (g("Image") or "?", g("QueryName") or "?")
    if eid in ("11", "23", "26"):
        return "FILE %s -> %s" % (g("Image") or "?", g("TargetFilename") or "?")
    if eid in ("12", "13", "14"):
        return "REG %s %s" % (g("TargetObject") or "?", g("Details")[:80])
    if eid == "10":
        return "PROCACCESS %s -> %s (%s)" % (g("SourceImage") or "?", g("TargetImage") or "?", g("GrantedAccess"))
    if eid in ("4624", "4625", "4648", "4776"):
        return "%s user=%s ip=%s type=%s" % ("LOGON-OK" if eid == "4624" else "LOGON-FAIL" if eid == "4625" else "AUTH",
                                            g("TargetUserName", "AccountName", "SubjectUserName") or "?", g("IpAddress", "SourceNetworkAddress") or "-", g("LogonType") or "-")
    if eid in ("4720", "4722", "4725", "4726", "4728", "4732", "4756", "4738", "4740"):
        return "ACCOUNT/GROUP user=%s group=%s by=%s" % (g("TargetUserName", "MemberName") or "?", g("TargetSid", "GroupName") or "-", g("SubjectUserName") or "-")
    if eid in ("4698", "4699", "4702"):
        return "TASK %s by %s" % (g("TaskName") or "?", g("SubjectUserName") or "?")
    if eid in ("7045", "4697"):
        return "SERVICE %s -> %s" % (g("ServiceName") or "?", g("ImagePath", "ServiceFileName") or "?")
    if eid in ("1102", "104"):
        return "LOG CLEARED by %s" % (g("SubjectUserName", "AccountName") or "?")
    if eid == "4104":
        return "PS-SCRIPT %s" % g("ScriptBlockText")[:160]
    return "%s %s" % (ev.get("provider") or "Event", " ".join("%s=%s" % kv for kv in list(ev["orig"].items())[:4]))[:200]


class EventStore:
    """Shared in-memory store used by the Timeline / Sigma / Hunting / Login pages."""

    def __init__(self):
        self.events = []
        self.sources = {}

    def add(self, events, name):
        self.sources[name] = self.sources.get(name, 0) + len(events)
        self.events.extend(events)
        self.events.sort(key=lambda e: (e["ts"] is None, e["ts"] or 0))
        return len(events)

    def clear(self):
        self.events = []
        self.sources = {}

    def __len__(self):
        return len(self.events)

    def filter(self, host="", text="", eid="", start=None, end=None):
        out = []
        host, text, eid = host.lower().strip(), text.lower().strip(), eid.strip()
        for e in self.events:
            if host and host not in (e["host"] or "").lower():
                continue
            if eid and e["eid"] != eid:
                continue
            if start is not None and e["ts"] is not None and e["ts"] < start:
                continue
            if end is not None and e["ts"] is not None and e["ts"] > end:
                continue
            if text and text not in e["raw"].lower() and text not in summarize_event(e).lower():
                continue
            out.append(e)
        return out


def timeline_rows(events):
    return [(e["time"] or "-", e["host"] or "-", e["eid"] or "-", summarize_event(e)) for e in events]


def stack_count(events, field):
    """Least-frequency analysis: returns [(value, count)] ascending by count."""
    from collections import Counter
    c = Counter(e["f"].get(field.lower(), "") for e in events if e["f"].get(field.lower()))
    return sorted(c.items(), key=lambda kv: (kv[1], kv[0]))
