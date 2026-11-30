"""AI + system pages: AI Assistant, Accuracy Lab, Settings."""
import io
import os
import tkinter as tk
import unittest
from tkinter import messagebox, ttk

import ai
import benchmarks
import core
from ui_common import Page, TextWindow, fill_tree, get_text, labeled, make_text, make_tree, set_text


class AIPage(Page):
    KEY, TITLE = "ai", "AI Assistant"
    DESC = "Advisory help: summaries, next steps, script explanation, reports. Evidence is redacted before sending, you approve every request, and IOCs in the answer that are not in your evidence are flagged. Works with Anthropic, a local Ollama model, or any OpenAI-compatible endpoint."

    def build(self, body):
        self._context_cid = None
        self._redactor = None
        top = ttk.Frame(body)
        top.pack(fill="x")
        top.columnconfigure(1, weight=1)
        self.v_task = tk.StringVar(value=list(ai.TASKS)[0])
        ttk.Label(top, text="Task").grid(row=0, column=0, sticky="w")
        ttk.Combobox(top, textvariable=self.v_task, values=list(ai.TASKS), state="readonly", width=34).grid(row=0, column=1, sticky="w", padx=6)
        self.v_info = tk.StringVar()
        ttk.Label(top, textvariable=self.v_info, foreground="#555").grid(row=0, column=2, sticky="e", padx=10)
        top.columnconfigure(2, weight=1)
        ttk.Label(body, text="Evidence (paste text, or load a case). Only this text is sent, after redaction:").pack(anchor="w", pady=(8, 0))
        self.t_ctx = make_text(body, height=9)
        self.t_ctx.pack(fill="both", expand=True)
        row = ttk.Frame(body)
        row.pack(fill="x", pady=4)
        ttk.Label(row, text="Extra instruction (optional):").pack(side="left")
        self.v_extra = tk.StringVar()
        ttk.Entry(row, textvariable=self.v_extra).pack(side="left", fill="x", expand=True, padx=6)
        bar = ttk.Frame(body)
        bar.pack(fill="x", pady=4)
        for txt, cmd in (("Load case...", self.load_case), ("Offline summary (no AI)", self.offline), ("Preview redacted prompt", self.preview), ("Ask AI", self.ask)):
            ttk.Button(bar, text=txt, command=cmd).pack(side="left", padx=2)
        self.v_warn = tk.StringVar()
        ttk.Label(body, textvariable=self.v_warn, foreground="#b00020", wraplength=1000, justify="left").pack(anchor="w")
        ttk.Label(body, text="Answer (AI-generated - verify before acting):").pack(anchor="w")
        self.t_out = make_text(body, height=12)
        self.t_out.pack(fill="both", expand=True)
        bb = ttk.Frame(body)
        bb.pack(fill="x", pady=4)
        ttk.Button(bb, text="Copy", command=lambda: self.app.copy(get_text(self.t_out))).pack(side="left", padx=2)
        ttk.Button(bb, text="Append to case notes...", command=self.to_case).pack(side="left", padx=2)
        self._update_info()

    def on_show(self):
        self._update_info()

    def _update_info(self):
        s = self.app.settings
        prov = s.get("ai_provider", "anthropic")
        self.v_info.set("Provider: %s | model: %s | redaction: %s | key: %s" % (
            prov, s.get("ai_model") or ai.DEFAULT_MODELS.get(prov, "?"), "ON" if s.get("ai_redact", True) else "OFF",
            "set" if s.get("ai_key") else ("not needed" if prov == "ollama" else "NOT SET (Settings)")))

    def set_context(self, text, cid=None):
        set_text(self.t_ctx, text)
        self._context_cid = cid

    def load_case(self):
        cid = self.app.choose_case(include_closed=True)
        if cid is not None:
            self.load_case_id(cid)

    def load_case_id(self, cid):
        c = self.app.db.get_case(cid)
        if not c:
            return
        tl = self.app.db.get_timeline(cid)
        lines = ["Case #%s: %s" % (c["id"], c["title"]), "Severity: %s | Status: %s | Verdict: %s | Type: %s | Source: %s" % (c["severity"], c["status"], c["verdict"], c["alert_type"], c["source"] or "-"),
                 "Created: %s | MITRE: %s" % (c["created"], c["mitre"] or "-"), "", "Description:", c["description"] or "-", "", "IOCs:", c["iocs"] or "-", "", "Notes:", c["notes"] or "-", "",
                 "Timeline:"] + ["%s %s" % (t["ts"], t["entry"]) for t in tl]
        self.set_context("\n".join(lines), cid)

    def offline(self):
        cid = self._context_cid
        if cid is None:
            messagebox.showinfo("AI Assistant", "Load a case first (the offline summary is built from case data).")
            return
        c = self.app.db.get_case(cid)
        set_text(self.t_out, ai.local_summary(c, self.app.db.get_timeline(cid)))
        self.v_warn.set("")

    def _prepare(self):
        ctx = get_text(self.t_ctx)
        if not ctx.strip():
            messagebox.showinfo("AI Assistant", "Provide evidence first (paste text or load a case).")
            return None
        s = self.app.settings
        red = ai.Redactor(True, s.get("ai_redact_domains", False)) if s.get("ai_redact", True) else None
        safe = red.redact(ctx) if red else ctx
        system, user = ai.build_messages(self.v_task.get(), safe, self.v_extra.get())
        return ctx, red, system, user

    def preview(self):
        p = self._prepare()
        if p:
            _, red, system, user = p
            TextWindow(self.app, "Prompt that WOULD be sent (redactions: %d)" % (len(red.map) if red else 0), "SYSTEM:\n%s\n\nUSER:\n%s" % (system, user))

    def ask(self):
        p = self._prepare()
        if not p:
            return
        ctx, red, system, user = p
        n = len(red.map) if red else 0
        if not messagebox.askyesno("Send to AI?", "Provider: %s\nRedacted items: %d%s\n\nFirst part of what will be sent:\n\n%s\n\nSend this request?" % (
                self.app.settings.get("ai_provider"), n, "" if red else "  (REDACTION IS OFF)", user[:900] + (" ..." if len(user) > 900 else ""))):
            return
        self.v_warn.set("")
        set_text(self.t_out, "Waiting for the model ...")
        settings = dict(self.app.settings)

        def done(reply):
            text = red.restore(reply) if red else reply
            set_text(self.t_out, text)
            bad = ai.ungrounded_iocs(text, ctx)
            self.v_warn.set(("Not in your evidence - verify or discard: " + ", ".join("%s %s" % kv for kv in bad[:10])) if bad else "")
            self.app.set_status("AI answer received (%d redacted item(s) restored)" % n)

        self.app.run_bg(lambda: ai.ask(settings, system, user), done, lambda e: set_text(self.t_out, "Error: %s" % e))

    def to_case(self):
        text = get_text(self.t_out).strip()
        if not text or text.startswith(("Waiting", "Error")):
            messagebox.showinfo("AI Assistant", "There is no answer to save.")
            return
        self.app.append_to_case("notes", "--- AI-generated draft (verify before use) ---\n" + text, "AI draft added to notes")


class AccuracyPage(Page):
    KEY, TITLE = "accuracy", "Accuracy Lab"
    DESC = "Re-runs every labelled benchmark and the unit-test suite. Datasets are small and self-authored: use the numbers to detect regressions, and validate on public datasets before trusting detections in production."

    def build(self, body):
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Run all benchmarks", command=self.run).pack(side="left", padx=2)
        ttk.Button(bar, text="Run unit tests", command=self.tests).pack(side="left", padx=2)
        self.v_info = tk.StringVar()
        ttk.Label(bar, textvariable=self.v_info, foreground="#555").pack(side="left", padx=10)
        tf, self.tree = make_tree(body, ["Test set", "Positives", "Negatives", "Precision %", "Recall %", "False-positive %", "Note"], [260, 70, 70, 90, 80, 110, 380], height=10)
        tf.pack(fill="x", pady=6)
        self.t_out = make_text(body, height=14)
        self.t_out.pack(fill="both", expand=True)
        set_text(self.t_out, "How to read this:\n- Precision: of everything flagged, how much was really malicious.\n- Recall: of all malicious samples, how many were caught.\n"
                             "- Rows marked optimistic were tuned on the same data, so real-world numbers will be lower.\n- 'KNOWN WEAKNESS' rows show where the heuristic is expected to fail.\n"
                             "\nSuggested public datasets for real validation: HTTP CSIC 2010 (web attacks), EVTX-ATTACK-SAMPLES and OTRF Security-Datasets (Windows events), Splunk attack_data, phishing corpora (e.g. Nazario), CIC-IDS2017 (network).")

    def run(self):
        self.v_info.set("Running ...")
        self.app.run_bg(benchmarks.run_all, self._show, lambda e: self.v_info.set("Error: %s" % e))

    def _show(self, rows):
        fill_tree(self.tree, [(r["name"], r["positives"], r["negatives"], r["precision"], r["recall"], r["fpr"], r["note"]) for r in rows])
        self.v_info.set("%d benchmark sets finished" % len(rows))

    def tests(self):
        tests_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests")
        if not os.path.isdir(tests_dir):
            messagebox.showinfo("Accuracy Lab", "The tests folder was not found next to the application.")
            return
        self.v_info.set("Running unit tests ...")
        self.app.run_bg(lambda: self._run_tests(tests_dir), self._tests_done, lambda e: self.v_info.set("Error: %s" % e))

    @staticmethod
    def _run_tests(tests_dir):
        stream = io.StringIO()
        suite = unittest.TestLoader().discover(tests_dir, pattern="test_*.py")
        res = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
        return res.testsRun, len(res.failures), len(res.errors), stream.getvalue()

    def _tests_done(self, r):
        run, fail, err, out = r
        self.v_info.set("Unit tests: %d run, %d failed, %d errors" % (run, fail, err))
        set_text(self.t_out, out[-6000:])


class SettingsPage(Page):
    KEY, TITLE = "settings", "Settings"
    DESC = "Analyst name, API keys, AI provider and SLA targets. Everything is stored locally in your user folder."

    def build(self, body):
        s = self.app.settings
        self.v_analyst, self.v_vt, self.v_abuse = tk.StringVar(value=s["analyst"]), tk.StringVar(value=s["vt_key"]), tk.StringVar(value=s["abuseipdb_key"])
        self.v_thr = tk.StringVar(value=str(s["bf_threshold"]))
        self.v_prov, self.v_model, self.v_url, self.v_key = (tk.StringVar(value=s["ai_provider"]), tk.StringVar(value=s["ai_model"]), tk.StringVar(value=s["ai_url"]),
                                                             tk.StringVar(value=s["ai_key"]))
        self.v_red, self.v_redd = tk.BooleanVar(value=bool(s["ai_redact"])), tk.BooleanVar(value=bool(s["ai_redact_domains"]))
        self.v_sla = {k: tk.StringVar(value=str(s["sla_minutes"].get(k, 240))) for k in core.SEVERITIES}
        f = ttk.LabelFrame(body, text="General and threat-intel APIs", padding=10)
        f.pack(fill="x")
        f.columnconfigure(1, weight=1)
        labeled(f, "Analyst name", lambda m: ttk.Entry(m, textvariable=self.v_analyst, width=30), 0, sticky="w")
        self.e_vt = labeled(f, "VirusTotal API key", lambda m: ttk.Entry(m, textvariable=self.v_vt, show="*", width=70), 1)
        self.e_ab = labeled(f, "AbuseIPDB API key", lambda m: ttk.Entry(m, textvariable=self.v_abuse, show="*", width=70), 2)
        labeled(f, "Failed-login threshold", lambda m: ttk.Spinbox(m, from_=2, to=1000, textvariable=self.v_thr, width=6), 3, sticky="w")
        g = ttk.LabelFrame(body, text="AI assistant", padding=10)
        g.pack(fill="x", pady=8)
        g.columnconfigure(1, weight=1)
        labeled(g, "Provider", lambda m: ttk.Combobox(m, textvariable=self.v_prov, values=ai.PROVIDERS, state="readonly", width=14), 0, sticky="w")
        labeled(g, "Model (blank = default)", lambda m: ttk.Entry(m, textvariable=self.v_model, width=40), 1, sticky="w")
        labeled(g, "Endpoint URL (blank = default)", lambda m: ttk.Entry(m, textvariable=self.v_url, width=60), 2)
        self.e_key = labeled(g, "API key", lambda m: ttk.Entry(m, textvariable=self.v_key, show="*", width=70), 3)
        ttk.Checkbutton(g, text="Redact IPs, emails, internal hostnames, usernames and secrets before sending (recommended)", variable=self.v_red).grid(row=4, column=1, sticky="w")
        ttk.Checkbutton(g, text="Also redact external domains", variable=self.v_redd).grid(row=5, column=1, sticky="w")
        self.v_show = tk.BooleanVar(value=False)
        ttk.Checkbutton(g, text="Show keys", variable=self.v_show, command=self.toggle).grid(row=6, column=1, sticky="w")
        sl = ttk.LabelFrame(body, text="SLA targets (minutes) per severity", padding=10)
        sl.pack(fill="x")
        for i, sev in enumerate(core.SEVERITIES):
            ttk.Label(sl, text=sev).grid(row=0, column=i, padx=8)
            ttk.Spinbox(sl, from_=1, to=100000, textvariable=self.v_sla[sev], width=8).grid(row=1, column=i, padx=8, pady=4)
        ttk.Button(body, text="Save settings", command=self.save).pack(anchor="w", pady=10)
        ttk.Label(body, text="Data folder: %s\nAPI keys are stored in plain text in settings.json there - use personal/limited keys and protect your user profile." % core.config_dir(),
                  foreground="#555", justify="left").pack(anchor="w")

    def toggle(self):
        ch = "" if self.v_show.get() else "*"
        for e in (self.e_vt, self.e_ab, self.e_key):
            e.configure(show=ch)

    def save(self):
        try:
            thr = int(self.v_thr.get())
            sla = {k: int(v.get()) for k, v in self.v_sla.items()}
            if thr < 1 or any(x < 1 for x in sla.values()):
                raise ValueError
        except ValueError:
            messagebox.showwarning("Settings", "Threshold and SLA values must be positive whole numbers.")
            return
        url = self.v_url.get().strip()
        if url and not url.lower().startswith(("http://", "https://")):
            messagebox.showwarning("Settings", "Endpoint URL must start with http:// or https://")
            return
        s = self.app.settings
        s.update(analyst=self.v_analyst.get().strip() or "Analyst", vt_key=self.v_vt.get().strip(), abuseipdb_key=self.v_abuse.get().strip(), bf_threshold=thr, sla_minutes=sla,
                 ai_provider=self.v_prov.get(), ai_model=self.v_model.get().strip(), ai_url=url, ai_key=self.v_key.get().strip(),
                 ai_redact=bool(self.v_red.get()), ai_redact_domains=bool(self.v_redd.get()))
        try:
            core.save_settings(s)
        except OSError as e:
            messagebox.showerror("Settings", "Could not save settings: %s" % e)
            return
        self.app.db.sla.update(sla)
        self.app.apply_settings()
        self.app.set_status("Settings saved")
