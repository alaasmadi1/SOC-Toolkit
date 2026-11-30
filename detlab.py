"""Detection engineering helpers: rule-pack self-tests, MITRE coverage, custom-rule testing and hunt execution."""
import collections

import events as ev_mod
import reference_data as ref
import rules_pack
import sigma


def load_pack():
    out = []
    for spec in rules_pack.RULES:
        out.append((sigma.load_rule(spec["y"]), spec))
    return out


def run_pack_tests():
    """Return [{'id','title','level','tp','fn','fp','tn','ok'}] using each rule's own positive/negative events."""
    rows = []
    for rule, spec in load_pack():
        tp = sum(rule.matches(ev_mod.make_event(f)) for f in spec["match"])
        fn = len(spec["match"]) - tp
        fp = sum(rule.matches(ev_mod.make_event(f)) for f in spec["nomatch"])
        tn = len(spec["nomatch"]) - fp
        rows.append({"id": rule.id, "title": rule.title, "level": rule.level, "tp": tp, "fn": fn, "fp": fp, "tn": tn, "ok": fn == 0 and fp == 0,
                     "mitre": ",".join(rule.mitre)})
    return rows


def coverage(rules):
    """MITRE coverage: tactic -> sorted techniques covered by rules; plus the % of reference techniques covered."""
    by_tactic = collections.defaultdict(set)
    covered = set()
    for r in rules:
        for t in r.mitre:
            covered.add(t.split(".")[0])
            covered.add(t)
        for tac in r.tactics:
            by_tactic[tac].update(r.mitre)
    ref_ids = [t[0] for t in ref.MITRE]
    ref_cov = [t for t in ref_ids if t in covered or t.split(".")[0] in covered]
    return {"by_tactic": {k: sorted(v) for k, v in sorted(by_tactic.items())}, "reference_total": len(ref_ids),
            "reference_covered": len(ref_cov), "percent": round(100 * len(ref_cov) / len(ref_ids), 1),
            "uncovered": [t for t in ref.MITRE if t[0] not in ref_cov]}


def test_custom_rule(yaml_text, events):
    """Compile a user rule and run it on loaded events. Returns (rule, hits)."""
    rule = sigma.load_rule(yaml_text)
    return rule, [e for e in events if rule.matches(e)]


def run_hunt(hunt, events):
    """Execute a hunt hypothesis. Returns {'findings': [...], 'stack': [(value,count)...], 'rules': n}."""
    rules = []
    wanted = set(hunt.get("rules", []))
    for rule, _ in load_pack():
        if rule.id in wanted:
            rules.append(rule)
    hits = sigma.run_rules(rules, events)
    out = {"findings": sigma.hits_to_findings(hits), "stack": [], "rules": len(rules), "hits": hits}
    if hunt.get("stack"):
        out["stack"] = ev_mod.stack_count(events, hunt["stack"])
    return out
