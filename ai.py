"""AI assistant layer. Design rules: (1) redact before anything leaves the machine, (2) the analyst previews and approves
every request, (3) answers are checked for IOCs that are NOT in the supplied evidence, (4) output is advisory only.
Providers: Anthropic Messages API, Ollama (local) or any OpenAI-compatible endpoint. Standard library only."""
import json
import re
import socket
import urllib.error
import urllib.request

import core
import reference_data as ref

DEFAULT_MODELS = {"anthropic": "claude-sonnet-5-5", "ollama": "llama3.1", "openai": "gpt-4o-mini"}
PROVIDERS = ["anthropic", "ollama", "openai"]


class AIError(RuntimeError):
    pass

# ----------------------------------------------------------------------------
# Redaction
# ----------------------------------------------------------------------------
RE_SECRET_KV = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)")
RE_SECRET_TOK = re.compile(r"\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\s+[A-Za-z0-9._~+/=-]{20,})")
RE_INTERNAL_HOST = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+(?:local|corp|internal|lan|intra|home)\b", re.I)
RE_WIN_USER_PATH = re.compile(r"(?i)(C:\\Users\\)([^\\\s]+)")
RE_DOMAIN_USER = re.compile(r"\b([A-Za-z][A-Za-z0-9-]{1,14})\\([A-Za-z0-9._$-]{2,32})\b")


class Redactor:
    def __init__(self, redact_ips=True, redact_domains=False):
        self.redact_ips, self.redact_domains = redact_ips, redact_domains
        self.map, self._rev, self._n = {}, {}, {}

    def _ph(self, kind, value):
        key = (kind, value)
        if key in self._rev:
            return self._rev[key]
        self._n[kind] = self._n.get(kind, 0) + 1
        ph = "[%s_%d]" % (kind, self._n[kind])
        self.map[ph] = value
        self._rev[key] = ph
        return ph

    def redact(self, text):
        t = RE_SECRET_TOK.sub("[SECRET]", text)
        t = RE_SECRET_KV.sub(lambda m: m.group(1) + m.group(2) + "[SECRET]", t)
        t = core.RE_EMAIL.sub(lambda m: self._ph("EMAIL", m.group(0)), t)
        t = RE_WIN_USER_PATH.sub(lambda m: m.group(1) + self._ph("USER", m.group(2)), t)
        t = RE_DOMAIN_USER.sub(lambda m: self._ph("USER", m.group(0)) if m.group(1).lower() not in ("c", "d", "e", "hklm", "hkcu", "hkey") and len(m.group(1)) > 1 else m.group(0), t)
        t = RE_INTERNAL_HOST.sub(lambda m: self._ph("HOST", m.group(0)), t)
        if self.redact_ips:
            t = core.RE_IPV4.sub(lambda m: self._ph("IP", m.group(0)), t)
        if self.redact_domains:
            for d in sorted(set(core.extract_iocs(t, do_refang=False)["Domain"]), key=len, reverse=True):
                t = re.sub(re.escape(d), lambda m, d=d: self._ph("DOMAIN", d), t, flags=re.I)
        return t

    def restore(self, text):
        for ph in sorted(self.map, key=len, reverse=True):
            text = text.replace(ph, self.map[ph])
        return text

# ----------------------------------------------------------------------------
# Prompts
# ----------------------------------------------------------------------------
SYSTEM_BASE = (
    "You are an assistant for a SOC analyst. Rules: use ONLY the evidence provided between <evidence> tags; "
    "if something is not in the evidence write 'not in evidence' instead of guessing; never invent IP addresses, domains, hashes, "
    "usernames, CVE numbers or MITRE IDs that are not supported by the evidence; placeholders such as [IP_1] are redacted values - keep them as-is; "
    "do not claim any containment action has been taken; suggest actions for the analyst to approve; be concise; state a confidence "
    "level (Low/Medium/High) with the reason when you give a verdict."
)

TASKS = {
    "Summarize alert / case": "Summarize this alert/case.\nSections: Summary (max 3 sentences) | Key indicators | Likely verdict (True Positive / False Positive / Undetermined) with confidence and reasons | Open questions.",
    "Suggest next triage steps": "Suggest the next triage steps for a Level 1 analyst.\nGive a numbered list; for each step say what to check and what result would change the verdict. End with clear escalation criteria to L2.",
    "Explain script / command": "Explain what this command or script does step by step. Identify its intent, any IOCs, the likely MITRE ATT&CK techniques (only if clearly supported) and how to handle it safely. Do not execute anything.",
    "Draft incident report": "Draft an incident report with sections: Executive summary | Timeline | Impact | Indicators of compromise | Root cause (or 'unknown') | Recommendations. Use only facts from the evidence.",
    "Draft stakeholder update": "Write a short, non-technical update for a manager: what happened, current status, business impact, what is needed from them.",
    "Draft detection idea (Sigma)": "Propose ONE Sigma-style detection (YAML) for the behaviour in the evidence using only fields that appear in the evidence, then list likely false positives. State clearly that the rule must be tested before use.",
    "Explain in Arabic": "اشرح هذا الحدث الأمني بالعربية الفصحى المبسطة مع إبقاء المصطلحات التقنية بالإنجليزية: ماذا حدث، لماذا هو مهم، وما الخطوات التالية المقترحة.",
}


def build_messages(task, context, extra=""):
    if task not in TASKS:
        raise ValueError("Unknown task: %s" % task)
    user = "%s\n\n<evidence>\n%s\n</evidence>" % (TASKS[task], context.strip())
    if extra.strip():
        user += "\n\nAdditional instruction from the analyst: %s" % extra.strip()
    return SYSTEM_BASE, user

# ----------------------------------------------------------------------------
# Providers
# ----------------------------------------------------------------------------

def _post_json(url, headers, payload, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=dict({"Content-Type": "application/json"}, **headers), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8", "replace"))
            err = body.get("error", body)
            msg = err.get("message") if isinstance(err, dict) else str(err)
        except Exception:
            msg = str(e.reason)
        raise AIError("HTTP %s: %s" % (e.code, msg))
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        raise AIError("Connection failed: %s" % getattr(e, "reason", e))
    except ValueError:
        raise AIError("The server returned an invalid response")


def ask(settings, system, user, timeout=60, max_tokens=1500):
    prov = settings.get("ai_provider", "anthropic")
    if prov not in PROVIDERS:
        raise AIError("Unknown provider: %s" % prov)
    model = settings.get("ai_model") or DEFAULT_MODELS[prov]
    key = settings.get("ai_key", "")
    base = (settings.get("ai_url") or "").rstrip("/")
    if prov == "anthropic":
        if not key:
            raise AIError("Set your Anthropic API key in Settings first")
        data = _post_json(base or "https://api.anthropic.com/v1/messages",
                          {"x-api-key": key, "anthropic-version": "2023-06-01"},
                          {"model": model, "max_tokens": max_tokens, "system": system, "messages": [{"role": "user", "content": user}]}, timeout)
        parts = [b.get("text", "") for b in data.get("content", []) if isinstance(b, dict) and b.get("type") == "text"]
        if not parts:
            raise AIError("The model returned no text")
        return "".join(parts)
    if prov == "ollama":
        data = _post_json((base or "http://localhost:11434") + "/api/chat", {},
                          {"model": model, "stream": False, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}, timeout)
        txt = (data.get("message") or {}).get("content", "")
        if not txt:
            raise AIError("The model returned no text")
        return txt
    if not key:
        raise AIError("Set the API key in Settings first")
    data = _post_json((base or "https://api.openai.com/v1") + "/chat/completions", {"Authorization": "Bearer " + key},
                      {"model": model, "max_tokens": max_tokens, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}, timeout)
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise AIError("The model returned no text")

# ----------------------------------------------------------------------------
# Grounding check
# ----------------------------------------------------------------------------
ALLOWED_DOMAINS = {"attack.mitre.org", "nvd.nist.gov", "mitre.org", "microsoft.com", "example.com", "example.org"}


def ungrounded_iocs(output, source):
    """IOCs mentioned in the AI output that do not appear anywhere in the evidence (possible hallucinations)."""
    src = core.refang(source).lower()
    found = core.extract_iocs(output)
    bad = []
    for kind in ("IPv4", "URL", "Email", "SHA256", "SHA1", "MD5", "CVE", "Domain"):
        for v in found[kind]:
            lv = v.lower()
            if kind == "Domain" and (lv in ALLOWED_DOMAINS or any(lv.endswith("." + a) for a in ALLOWED_DOMAINS)):
                continue
            if kind == "Domain" and re.fullmatch(r"\[[a-z_0-9]+\]", lv):
                continue
            if lv not in src:
                bad.append((kind, v))
    return bad


def run_ai(settings, task, context, extra="", sender=None, confirm=None):
    """Full pipeline: redact -> build prompt -> (analyst confirm) -> send -> restore -> grounding check."""
    if not context.strip():
        raise ValueError("Nothing to analyse - provide a case or paste evidence")
    red = Redactor(settings.get("ai_redact", True) and True, settings.get("ai_redact_domains", False)) if settings.get("ai_redact", True) else None
    safe_ctx = red.redact(context) if red else context
    system, user = build_messages(task, safe_ctx, extra)
    if confirm is not None and not confirm(user):
        return {"cancelled": True, "text": "", "warnings": [], "redactions": 0, "prompt": user}
    reply = (sender or ask)(settings, system, user)
    text = red.restore(reply) if red else reply
    warnings = []
    ung = ungrounded_iocs(text, context)
    if ung:
        warnings.append("These indicators appear in the AI answer but NOT in your evidence - verify or discard: " + ", ".join("%s %s" % kv for kv in ung[:10]))
    return {"cancelled": False, "text": text, "warnings": warnings, "redactions": len(red.map) if red else 0, "prompt": user}

# ----------------------------------------------------------------------------
# Offline summary (no AI needed)
# ----------------------------------------------------------------------------
_PB_KEYS = [("phish", "Phishing email"), ("brute", "Brute force / password spray"), ("malware", "Malware / suspicious process"),
            ("exfil", "Data exfiltration"), ("powershell", "Suspicious PowerShell"), ("web", "Web attack (SQLi / XSS / traversal)"),
            ("ransom", "Ransomware"), ("compromise", "Impossible travel / account takeover"), ("ddos", "DDoS / traffic spike"),
            ("policy", "Insider threat / policy violation")]


def local_summary(case, timeline):
    blob = "\n".join(str(case.get(k) or "") for k in ("description", "iocs", "notes", "resolution"))
    iocs = core.extract_iocs(blob)
    lines = ["CASE #%s - %s" % (case.get("id"), case.get("title")),
             "Severity: %s | Status: %s | Verdict: %s | Type: %s" % (case.get("severity"), case.get("status"), case.get("verdict"), case.get("alert_type")),
             "Opened: %s | Last update: %s" % (case.get("created"), case.get("updated"))]
    ioc_line = []
    for k, v in iocs.items():
        if v:
            ioc_line.append("%s: %s" % (k, ", ".join(v[:6]) + (" (+%d more)" % (len(v) - 6) if len(v) > 6 else "")))
    lines += ["", "Indicators found in the case text:"] + (["  " + x for x in ioc_line] or ["  none"])
    if timeline:
        lines += ["", "Timeline: %d entries; first: %s; latest: %s" % (len(timeline), timeline[0]["entry"][:100], timeline[-1]["entry"][:100])]
    key = (case.get("alert_type") or "").lower()
    pb = next((name for k, name in _PB_KEYS if k in key), None)
    if pb:
        desc, steps, esc = ref.PLAYBOOKS[pb]
        lines += ["", "Suggested playbook: " + pb] + ["  %d. %s" % (i + 1, s) for i, s in enumerate(steps[:5])] + ["  Escalate when: " + esc]
    if case.get("verdict") == "Undetermined":
        lines += ["", "Verdict is still undetermined - record your reasoning before closing."]
    return "\n".join(lines)
