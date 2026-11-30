"""Sigma-subset engine: field modifiers (contains/startswith/endswith/all/re/cidr), wildcards, keyword lists,
selections as maps / lists of maps, conditions with and/or/not/parentheses and '1 of x*' / 'all of them'."""
import ipaddress
import re

import boolexpr
import events as ev_mod
import miniyaml

LEVELS = ["critical", "high", "medium", "low", "informational"]
CATEGORY_EIDS = {
    "process_creation": {"1", "4688"}, "network_connection": {"3"}, "image_load": {"7"}, "create_remote_thread": {"8"},
    "process_access": {"10"}, "file_event": {"11"}, "registry_set": {"13", "12", "14"}, "dns_query": {"22"},
    "ps_script": {"4104"},
}
TACTIC_TAGS = {"initial_access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
               "privilege_escalation": "Privilege Escalation", "defense_evasion": "Defense Evasion",
               "credential_access": "Credential Access", "discovery": "Discovery", "lateral_movement": "Lateral Movement",
               "collection": "Collection", "command_and_control": "Command and Control", "exfiltration": "Exfiltration",
               "impact": "Impact"}


class SigmaError(ValueError):
    pass


def _glob_to_regex(pat):
    out, i = [], 0
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat) and pat[i + 1] in "*?":
            out.append(re.escape(pat[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.I | re.S)


def _value_matcher(val, mods):
    """Return predicate(event_value:str)->bool for one rule value."""
    if val is None:
        return lambda v: v == ""
    s = str(val)
    if "re" in mods:
        try:
            rx = re.compile(s)
        except re.error as e:
            raise SigmaError("Bad regex %r: %s" % (s, e))
        return lambda v: bool(rx.search(v))
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            raise SigmaError("Bad CIDR %r" % s)

        def f(v):
            try:
                return ipaddress.ip_address(v.strip()) in net
            except ValueError:
                return False
        return f
    low = s.lower()
    if "contains" in mods:
        return lambda v: low in v.lower()
    if "startswith" in mods:
        return lambda v: v.lower().startswith(low)
    if "endswith" in mods:
        return lambda v: v.lower().endswith(low)
    if "*" in s or "?" in s:
        rx = _glob_to_regex(s)
        return lambda v: bool(rx.match(v))
    return lambda v: v.lower() == low


def _field_matcher(key, value):
    parts = key.split("|")
    field, mods = parts[0].lower(), {m.lower() for m in parts[1:]}
    unsupported = mods - {"contains", "startswith", "endswith", "all", "re", "cidr"}
    if unsupported:
        raise SigmaError("Unsupported modifier(s): %s" % ", ".join(sorted(unsupported)))
    values = value if isinstance(value, list) else [value]
    preds = [_value_matcher(v, mods) for v in values]
    is_all = "all" in mods
    null_ok = any(v is None for v in values)

    def match(ev):
        raw = ev["f"].get(field)
        if raw is None:
            return null_ok
        if is_all:
            return all(p(raw) for p in preds)
        return any(p(raw) for p in preds)
    return match


def _keyword_matcher(values):
    preds = [_value_matcher("*%s*" % v if "*" not in str(v) else v, set()) for v in values]
    return lambda ev: any(p(ev["raw"]) for p in preds)


def _compile_selection(sel):
    if isinstance(sel, dict):
        ms = [_field_matcher(k, v) for k, v in sel.items()]
        return lambda ev: all(m(ev) for m in ms)
    if isinstance(sel, list):
        if sel and all(isinstance(x, dict) for x in sel):
            alts = [_compile_selection(x) for x in sel]
            return lambda ev: any(a(ev) for a in alts)
        return _keyword_matcher(sel)
    if sel is None:
        raise SigmaError("Empty selection")
    return _keyword_matcher([sel])


class _Env:
    def __init__(self, selections, ev):
        self.sel, self.ev, self.cache = selections, ev, {}

    def lookup(self, name):
        if name not in self.sel:
            raise SigmaError("Condition references unknown selection '%s'" % name)
        if name not in self.cache:
            self.cache[name] = self.sel[name](self.ev)
        return self.cache[name]

    def names(self):
        return list(self.sel)


class Rule:
    def __init__(self, data):
        if not isinstance(data, dict):
            raise SigmaError("Rule must be a mapping")
        for k in ("title", "detection"):
            if k not in data:
                raise SigmaError("Rule is missing '%s'" % k)
        self.data = data
        self.title = str(data["title"])
        self.id = str(data.get("id", ""))
        self.description = str(data.get("description") or "")
        self.level = str(data.get("level", "medium")).lower()
        if self.level not in LEVELS:
            raise SigmaError("Unknown level '%s'" % self.level)
        self.logsource = data.get("logsource") or {}
        self.tags = [str(t) for t in (data.get("tags") or [])]
        self.falsepositives = data.get("falsepositives") or []
        det = data["detection"]
        if not isinstance(det, dict) or "condition" not in det:
            raise SigmaError("detection.condition is missing")
        cond = det["condition"]
        if isinstance(cond, list):
            cond = " or ".join("(%s)" % c for c in cond)
        cond = str(cond)
        if "|" in cond:
            raise SigmaError("Aggregation conditions (count/near/...) are not supported")
        self.selections = {k: _compile_selection(v) for k, v in det.items() if k not in ("condition", "timeframe")}
        if not self.selections:
            raise SigmaError("No selections defined")
        self.condition_text = cond
        self._cond = boolexpr.compile_condition(cond)
        self._cond(_Env({n: (lambda e: False) for n in self.selections}, {"f": {}, "raw": ""}))  # validate names early
        self.eids = CATEGORY_EIDS.get(str(self.logsource.get("category", "")).lower())

    @property
    def mitre(self):
        out = []
        for t in self.tags:
            m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t.lower())
            if m:
                out.append(m.group(1).upper())
        return out

    @property
    def tactics(self):
        out = []
        for t in self.tags:
            if t.lower().startswith("attack."):
                k = t.lower()[7:]
                if k in TACTIC_TAGS:
                    out.append(TACTIC_TAGS[k])
        return out

    def matches(self, ev):
        if self.eids is not None and ev["eid"] not in self.eids:
            return False
        return bool(self._cond(_Env(self.selections, ev)))


def load_rule(yaml_text):
    try:
        return Rule(miniyaml.parse_yaml(yaml_text))
    except miniyaml.YamlError as e:
        raise SigmaError("YAML error: %s" % e)
    except boolexpr.BoolError as e:
        raise SigmaError("Condition error: %s" % e)


def run_rules(rules, events):
    hits = []
    for ev in events:
        for r in rules:
            try:
                if r.matches(ev):
                    hits.append({"rule": r, "level": r.level, "title": r.title, "mitre": r.mitre, "tactics": r.tactics, "ev": ev})
            except SigmaError:
                continue
    order = {l: i for i, l in enumerate(LEVELS)}
    hits.sort(key=lambda h: (order[h["level"]], h["ev"]["ts"] or 0))
    return hits


def hits_to_findings(hits, max_evidence=3):
    """Group hits by rule -> findings compatible with core.findings_to_text()."""
    groups = {}
    for h in hits:
        groups.setdefault(h["title"], []).append(h)
    out = []
    for title, hs in groups.items():
        r = hs[0]["rule"]
        hosts = sorted({h["ev"]["host"] for h in hs if h["ev"]["host"]})
        out.append({"severity": r.level.capitalize(), "title": title, "mitre": ",".join(r.mitre),
                    "ioc": hosts[0] if hosts else "",
                    "detail": "%d event(s)%s. %s" % (len(hs), (" on " + ", ".join(hosts[:3])) if hosts else "", r.description),
                    "evidence": [("%s %s" % (h["ev"]["time"], ev_mod.summarize_event(h["ev"])))[:300] for h in hs[:max_evidence]]})
    order = {l.capitalize(): i for i, l in enumerate(LEVELS)}
    out.sort(key=lambda f: (order.get(f["severity"], 9), f["title"]))
    return out
