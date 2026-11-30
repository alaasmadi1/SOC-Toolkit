"""Level 3 pages: Threat Hunting, Malware Static Analysis, YARA Scanner, Threat Intel, Detection Lab."""
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import core
import detlab
import events as ev_mod
import malware
import rules_pack
import sigma
from ui_common import (Page, case_from_finding, fill_tree, finding_detail, get_text, make_text, make_tree, read_bytes_file, read_text_file, set_text)

MAX_SCAN = 50 * 1024 * 1024


class HuntPage(Page):
    KEY, TITLE = "hunt", "Threat Hunting"
    DESC = "Hypothesis-driven hunting over the loaded events: each hypothesis explains why it matters, runs the matching detections and shows how to validate. Includes long-tail (least-frequency) analysis."

    def build(self, body):
        self._findings = []
        pw = ttk.PanedWindow(body, orient="horizontal")
        pw.pack(fill="both", expand=True)
        left, right = ttk.Frame(pw), ttk.Frame(pw)
        pw.add(left, weight=2)
        pw.add(right, weight=3)
        ttk.Label(left, text="Hypotheses").pack(anchor="w")
        hf, self.htree = make_tree(left, ["ID", "Hypothesis", "Tactic"], [40, 260, 130], height=10)
        hf.pack(fill="both", expand=True)
        fill_tree(self.htree, [(h["id"], h["title"], h["tactic"]) for h in rules_pack.HUNTS])
        self.htree.bind("<<TreeviewSelect>>", self.on_hunt)
        bar = ttk.Frame(left)
        bar.pack(fill="x", pady=4)
        ttk.Button(bar, text="Run selected hunt", command=self.run).pack(side="left", padx=2)
        ttk.Button(bar, text="Run all hunts", command=self.run_all).pack(side="left", padx=2)
        ttk.Button(bar, text="Load events >", command=lambda: self.app.show("timeline")).pack(side="left", padx=2)
        self.t_why = make_text(left, height=9)
        self.t_why.pack(fill="both", expand=True)
        self.v_info = tk.StringVar()
        ttk.Label(right, textvariable=self.v_info, foreground="#555").pack(anchor="w")
        ttk.Label(right, text="Findings").pack(anchor="w")
        ff, self.tree = make_tree(right, ["Severity", "Finding", "Host", "MITRE"], [80, 300, 110, 100], height=7)
        ff.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_find)
        self.t_detail = make_text(right, height=6)
        self.t_detail.pack(fill="x", pady=4)
        ttk.Label(right, text="Long-tail stack (rarest first)").pack(anchor="w")
        sf, self.stack = make_tree(right, ["Count", "Value"], [60, 520], height=7)
        sf.pack(fill="both", expand=True)
        bb = ttk.Frame(right)
        bb.pack(fill="x", pady=4)
        ttk.Button(bb, text="Create case from finding", command=self.make_case).pack(side="left", padx=2)
        ttk.Label(bb, text="Stack any field:").pack(side="left", padx=(12, 2))
        self.v_field = tk.StringVar(value="Image")
        ttk.Combobox(bb, textvariable=self.v_field, values=["Image", "CommandLine", "ParentImage", "User", "DestinationIp", "QueryName", "TargetFilename", "ServiceName"], width=16).pack(side="left")
        ttk.Button(bb, text="Stack", command=self.do_stack).pack(side="left", padx=4)
        self.htree.selection_set("0")
        self.on_hunt()

    def _hunt(self):
        sel = self.htree.selection()
        return rules_pack.HUNTS[int(sel[0])] if sel else None

    def on_hunt(self, _e=None):
        h = self._hunt()
        if h:
            set_text(self.t_why, "%s\n%s\n\nWHY: %s\n\nVALIDATE: %s\n\nLIKELY FALSE POSITIVES: %s\n\nTechnique: %s | Detections used: %s" % (
                h["title"], "=" * len(h["title"]), h["why"], h["validate"], h["fp"], h["technique"], ", ".join(h["rules"]) or ("stacking on " + h.get("stack", ""))))

    def _need_events(self):
        if not len(self.app.events):
            if messagebox.askyesno("Threat Hunting", "No events are loaded. Open the Event Timeline page to load some?"):
                self.app.show("timeline")
            return False
        return True

    def run(self):
        h = self._hunt()
        if not h or not self._need_events():
            return
        r = detlab.run_hunt(h, self.app.events.events)
        self._findings = r["findings"]
        fill_tree(self.tree, [(f["severity"], f["title"], f["ioc"] or "-", f["mitre"]) for f in self._findings], sev_col=0)
        fill_tree(self.stack, [(c, v) for v, c in r["stack"][:300]])
        self.v_info.set("%s: %d rule(s) run, %d finding(s)%s" % (h["id"], r["rules"], len(self._findings), (", %d distinct %s values" % (len(r["stack"]), h["stack"])) if h.get("stack") else ""))
        set_text(self.t_detail, "No detections for this hypothesis in the loaded data." if not self._findings and not r["stack"] else "Select a finding.")

    def run_all(self):
        if not self._need_events():
            return
        allf = []
        for h in rules_pack.HUNTS:
            if h["rules"]:
                allf += detlab.run_hunt(h, self.app.events.events)["findings"]
        uniq = {f["title"]: f for f in allf}
        self._findings = sorted(uniq.values(), key=lambda f: (["Critical", "High", "Medium", "Low", "Informational"].index(f["severity"]), f["title"]))
        fill_tree(self.tree, [(f["severity"], f["title"], f["ioc"] or "-", f["mitre"]) for f in self._findings], sev_col=0)
        self.v_info.set("All detection-based hunts: %d distinct finding(s)" % len(self._findings))

    def on_find(self, _e=None):
        sel = self.tree.selection()
        if sel:
            set_text(self.t_detail, finding_detail(self._findings[int(sel[0])]))

    def do_stack(self):
        if not self._need_events():
            return
        rows = ev_mod.stack_count(self.app.events.events, self.v_field.get())
        fill_tree(self.stack, [(c, v) for v, c in rows[:300]])
        self.v_info.set("Stacked %s: %d distinct value(s)" % (self.v_field.get(), len(rows)))

    def make_case(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Threat Hunting", "Select a finding first.")
            return
        case_from_finding(self.app, self._findings[int(sel[0])], "Threat Hunting")


class MalwarePage(Page):
    KEY, TITLE = "malware", "Malware Static Analysis"
    DESC = "Analyse a file WITHOUT running it: type, hashes, entropy, PE headers/sections/imports, suspicious API groups, strings and an indicator score. Do this in an isolated VM."

    def build(self, body):
        self._data = None
        self._hashes = {}
        self._res = None
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Open file...", command=self.open_file).pack(side="left", padx=2)
        ttk.Button(bar, text="Analyze harmless test PE", command=self.test_pe).pack(side="left", padx=2)
        self.v_verdict = tk.StringVar(value="Open a file to analyse it.")
        self.lbl = ttk.Label(bar, textvariable=self.v_verdict, font=("Segoe UI", 11, "bold"))
        self.lbl.pack(side="left", padx=12)
        self.nb = ttk.Notebook(body)
        self.nb.pack(fill="both", expand=True, pady=6)
        self.t_sum = make_text(self.nb, height=12)
        self.nb.add(self.t_sum, text="Summary")
        ff, self.t_flags = make_tree(self.nb, ["Severity", "Indicator"], [80, 800], height=10)
        self.nb.add(ff, text="Indicators")
        sf, self.t_sec = make_tree(self.nb, ["Section", "Virtual size", "Raw size", "Entropy", "Flags"], [100, 100, 100, 80, 200], height=10)
        self.nb.add(sf, text="PE sections")
        self.t_imp = make_text(self.nb, height=10)
        self.nb.add(self.t_imp, text="Imports")
        self.t_str = make_text(self.nb, height=10)
        self.nb.add(self.t_str, text="Interesting strings")
        self.t_all = make_text(self.nb, height=10, wrap="none")
        self.nb.add(self.t_all, text="All strings")
        bb = ttk.Frame(body)
        bb.pack(fill="x")
        ttk.Button(bb, text="Send SHA256 to IOC Toolkit", command=self.send).pack(side="left", padx=2)
        ttk.Button(bb, text="Create case", command=self.make_case).pack(side="left", padx=2)

    def open_file(self):
        p = filedialog.askopenfilename()
        if not p:
            return
        try:
            data = read_bytes_file(p, MAX_SCAN)
        except (OSError, ValueError) as e:
            messagebox.showerror("Malware Static Analysis", str(e))
            return
        self.analyze(data, os.path.basename(p))

    def test_pe(self):
        self.analyze(malware.build_test_pe(), "harmless_test_stub.exe")

    def analyze(self, data, name):
        self.v_verdict.set("Analyzing %s ..." % name)
        self.app.run_bg(lambda: self._work(data, name), self._show, lambda e: self.v_verdict.set("Error: %s" % e))

    @staticmethod
    def _work(data, name):
        res = {"name": name, "size": len(data), "type": malware.detect_type(data, name), "hashes": core.hash_bytes(data), "entropy": malware.entropy(data), "pe": None, "pe_error": ""}
        try:
            if data[:2] == b"MZ":
                res["pe"] = malware.analyze_pe(data)
        except ValueError as e:
            res["pe_error"] = str(e)
        strings = malware.extract_strings(data)
        res["interesting"] = malware.interesting_strings(strings)
        res["strings"] = strings[:3000]
        return res

    def _show(self, r):
        self._res = r
        pe = r["pe"]
        score = pe["score"] if pe else 0
        notes = r["type"]["notes"]
        if not pe and notes:
            score = 30
        verdict = pe["verdict"] if pe else ("Review notes" if notes else "No PE indicators")
        self.v_verdict.set("%s - %s (score %d/100)" % (r["name"], verdict, score))
        self.lbl.configure(foreground="#b00020" if score >= 60 else "#b08900" if score >= 30 else "#2b8a3e")
        lines = ["File: %s" % r["name"], "Size: %d bytes" % r["size"], "Type: %s" % r["type"]["type"], "Overall entropy: %.2f / 8.00  (>7.2 suggests packing/encryption)" % r["entropy"]]
        lines += ["%-7s %s" % (k + ":", v) for k, v in r["hashes"].items()]
        lines += ["Notes: " + n for n in notes]
        if pe:
            lines += ["", "PE: %s %d-bit%s | subsystem %s | compiled %s | entry %s | image base %s | overlay %d bytes" % (
                pe["machine"], pe["bits"], " DLL" if pe["is_dll"] else "", pe["subsystem"], pe["timestamp"], pe["entry_point"], pe["image_base"], pe["overlay"])]
        elif r["pe_error"]:
            lines += ["", "PE parsing: " + r["pe_error"]]
        set_text(self.t_sum, "\n".join(lines))
        flags = pe["flags"] if pe else []
        fill_tree(self.t_flags, flags or [("Info", "No PE indicators")], sev_col=0)
        fill_tree(self.t_sec, [(s["name"], s["vsize"], s["rsize"], s["entropy"], ("EXEC " if s["exec"] else "") + ("WRITE" if s["write"] else "")) for s in (pe["sections"] if pe else [])])
        imp = []
        if pe:
            for dll, fs in pe["imports"].items():
                imp.append("%s (%d)" % (dll, len(fs)))
                imp += ["    " + f for f in fs]
            if pe["api_groups"]:
                imp += ["", "Suspicious API groups:"] + ["  %s: %s" % (g, ", ".join(a)) for g, a in pe["api_groups"].items()]
        set_text(self.t_imp, "\n".join(imp) or "No imports parsed.")
        set_text(self.t_str, "\n".join("[%s]\n  %s" % (k, "\n  ".join(v)) for k, v in r["interesting"].items()) or "No interesting strings found.")
        set_text(self.t_all, "\n".join("%s %08x %s" % (k, o, s[:200]) for k, o, s in r["strings"]))
        self.app.set_status("Analysis complete: %s" % r["name"])

    def send(self):
        if self._res:
            self.app.send_to_ioc(self._res["hashes"]["SHA256"])
        else:
            messagebox.showinfo("Malware Static Analysis", "Analyze a file first.")

    def make_case(self):
        r = self._res
        if not r:
            messagebox.showinfo("Malware Static Analysis", "Analyze a file first.")
            return
        pe = r["pe"]
        f = {"severity": "High" if pe and pe["score"] >= 60 else "Medium", "title": "Suspicious file %s" % r["name"], "ioc": r["hashes"]["SHA256"], "mitre": "T1204",
             "detail": "%s | SHA256 %s | %s" % (r["type"]["type"], r["hashes"]["SHA256"], ("PE score %d (%s)" % (pe["score"], pe["verdict"])) if pe else "non-PE"),
             "evidence": [x[1] for x in (pe["flags"] if pe else [])][:5]}
        case_from_finding(self.app, f, "Malware Static Analysis", "Malware")


class YaraPage(Page):
    KEY, TITLE = "yara", "YARA Scanner (lite)"
    DESC = "Write or load YARA-style rules (text/hex/regex strings, any/all/N of them, filesize, uint16(0)) and scan files. This is a subset engine: rules using jumps, #counts or modules show a clear error."

    def build(self, body):
        pw = ttk.PanedWindow(body, orient="vertical")
        pw.pack(fill="both", expand=True)
        top = ttk.Frame(pw)
        pw.add(top, weight=2)
        bar = ttk.Frame(top)
        bar.pack(fill="x")
        for txt, cmd in (("Load rules...", self.load_rules), ("Check rules", self.check), ("Scan file(s)...", self.scan)):
            ttk.Button(bar, text=txt, command=cmd).pack(side="left", padx=2)
        self.v_info = tk.StringVar()
        ttk.Label(bar, textvariable=self.v_info, foreground="#555").pack(side="left", padx=10)
        self.t_rules = make_text(top, height=14, wrap="none")
        self.t_rules.pack(fill="both", expand=True, pady=4)
        set_text(self.t_rules, malware.SAMPLE_YARA)
        bot = ttk.Frame(pw)
        pw.add(bot, weight=2)
        tf, self.tree = make_tree(bot, ["File", "Rule", "Matched", "Strings", "Description"], [180, 200, 70, 200, 300], height=8)
        tf.pack(fill="both", expand=True)
        self.t_log = make_text(bot, height=5)
        self.t_log.pack(fill="x", pady=4)

    def load_rules(self):
        p = filedialog.askopenfilename(filetypes=[("YARA", "*.yar *.yara *.txt"), ("All files", "*.*")])
        if p:
            try:
                set_text(self.t_rules, read_text_file(p))
            except (OSError, ValueError) as e:
                messagebox.showerror("YARA", str(e))

    def _compile(self):
        try:
            return malware.parse_yara(get_text(self.t_rules))
        except malware.YaraError as e:
            self.v_info.set("Rule error")
            set_text(self.t_log, "Rule error: %s" % e)
            return None

    def check(self):
        rules = self._compile()
        if rules:
            self.v_info.set("%d rule(s) compiled OK" % len(rules))
            set_text(self.t_log, "Rules: " + ", ".join(r.name for r in rules))

    def scan(self):
        rules = self._compile()
        if not rules:
            return
        paths = filedialog.askopenfilenames()
        if not paths:
            return
        self.v_info.set("Scanning %d file(s) ..." % len(paths))
        self.app.run_bg(lambda: self._scan(rules, paths), self._show, lambda e: self.v_info.set("Error: %s" % e))

    @staticmethod
    def _scan(rules, paths):
        rows, log = [], []
        for p in paths:
            try:
                data = read_bytes_file(p, MAX_SCAN)
            except (OSError, ValueError) as e:
                log.append("%s: %s" % (os.path.basename(p), e))
                continue
            try:
                for r in malware.scan_data(rules, data):
                    rows.append((os.path.basename(p), r["rule"], "YES" if r["matched"] else "-", ", ".join("%s x%d" % kv for kv in r["strings"].items()), r["description"]))
            except malware.YaraError as e:
                log.append("%s: %s" % (os.path.basename(p), e))
        return rows, log

    def _show(self, res):
        rows, log = res
        rows.sort(key=lambda r: (r[2] != "YES", r[0]))
        fill_tree(self.tree, rows)
        set_text(self.t_log, "\n".join(log) or "Scan finished without errors.")
        self.v_info.set("%d match(es) in %d result row(s)" % (sum(r[2] == "YES" for r in rows), len(rows)))


class IntelPage(Page):
    KEY, TITLE = "intel", "Threat Intel"
    DESC = "Your own IOC database with TLP, confidence and expiry. Import text lists, CSV or STIX 2 bundles, then sweep logs/emails for matches."

    def build(self, body):
        self._rows, self._hits = [], []
        nb = ttk.Notebook(body)
        nb.pack(fill="both", expand=True)
        db = ttk.Frame(nb, padding=8)
        nb.add(db, text="Indicator database")
        sw = ttk.Frame(nb, padding=8)
        nb.add(sw, text="Sweep logs")
        # --- DB tab
        f = ttk.Frame(db)
        f.pack(fill="x")
        self.v_val, self.v_tlp, self.v_conf, self.v_tags, self.v_exp, self.v_src = (tk.StringVar(), tk.StringVar(value="AMBER"), tk.StringVar(value="50"),
                                                                                      tk.StringVar(), tk.StringVar(), tk.StringVar())
        for i, (lbl, var, w) in enumerate((("IOC", self.v_val, 30), ("Source", self.v_src, 12), ("Tags", self.v_tags, 12), ("Expires (YYYY-MM-DD)", self.v_exp, 12))):
            ttk.Label(f, text=lbl).grid(row=0, column=i * 2, sticky="w", padx=(6, 2))
            ttk.Entry(f, textvariable=var, width=w).grid(row=0, column=i * 2 + 1, sticky="w")
        ttk.Label(f, text="TLP").grid(row=1, column=0, sticky="w", padx=(6, 2), pady=4)
        ttk.Combobox(f, textvariable=self.v_tlp, values=intel_tlps(), state="readonly", width=9).grid(row=1, column=1, sticky="w")
        ttk.Label(f, text="Confidence").grid(row=1, column=2, sticky="w", padx=(6, 2))
        ttk.Spinbox(f, from_=0, to=100, textvariable=self.v_conf, width=5).grid(row=1, column=3, sticky="w")
        ttk.Button(f, text="Add", command=self.add).grid(row=1, column=4, padx=6)
        bar = ttk.Frame(db)
        bar.pack(fill="x", pady=6)
        for txt, cmd in (("Import text list...", lambda: self.import_file("text")), ("Import CSV...", lambda: self.import_file("csv")), ("Import STIX 2 JSON...", lambda: self.import_file("stix")),
                         ("Delete selected", self.delete), ("Purge expired", self.purge), ("Export CSV...", self.export)):
            ttk.Button(bar, text=txt, command=cmd).pack(side="left", padx=2)
        fb = ttk.Frame(db)
        fb.pack(fill="x")
        self.v_search, self.v_type = tk.StringVar(), tk.StringVar(value="All")
        ttk.Label(fb, text="Search:").pack(side="left")
        e = ttk.Entry(fb, textvariable=self.v_search, width=24)
        e.pack(side="left", padx=4)
        e.bind("<Return>", lambda ev: self.refresh())
        ttk.Combobox(fb, textvariable=self.v_type, values=["All"] + intel_types(), state="readonly", width=10).pack(side="left")
        self.v_type.trace_add("write", lambda *a: self.refresh())
        self.v_count = tk.StringVar()
        ttk.Label(fb, textvariable=self.v_count, foreground="#555").pack(side="left", padx=10)
        tf, self.tree = make_tree(db, ["Type", "Value", "TLP", "Conf.", "Source", "Tags", "Expires"], [70, 330, 60, 50, 110, 120, 120], height=14)
        tf.pack(fill="both", expand=True, pady=4)
        # --- Sweep tab
        bar2 = ttk.Frame(sw)
        bar2.pack(fill="x")
        ttk.Button(bar2, text="Open log/text file...", command=self.open_sweep_file).pack(side="left", padx=2)
        ttk.Button(bar2, text="Sweep", command=self.sweep).pack(side="left", padx=6)
        ttk.Button(bar2, text="Sweep loaded timeline events", command=self.sweep_events).pack(side="left", padx=2)
        self.v_sinfo = tk.StringVar(value="Paste log/email/proxy text and press Sweep.")
        ttk.Label(bar2, textvariable=self.v_sinfo, foreground="#555").pack(side="left", padx=10)
        self.t_sweep = make_text(sw, height=8, wrap="none")
        self.t_sweep.pack(fill="x", pady=6)
        hf, self.htree = make_tree(sw, ["Line", "Matched", "Indicator", "TLP", "Conf.", "Source", "Context"], [50, 200, 200, 60, 50, 90, 400], height=10)
        hf.pack(fill="both", expand=True)
        bb = ttk.Frame(sw)
        bb.pack(fill="x", pady=4)
        ttk.Button(bb, text="Create case from hits", command=self.make_case).pack(side="left", padx=2)
        self.refresh()

    def on_show(self):
        self.refresh()

    def refresh(self):
        self._rows = self.app.intel.list(self.v_search.get().strip(), self.v_type.get())
        fill_tree(self.tree, [(r["type"], r["value"], r["tlp"], r["confidence"], r["source"] or "", r["tags"] or "", r["expires"] or "") for r in self._rows])
        self.v_count.set("%d shown / %d stored" % (len(self._rows), self.app.intel.count()))

    def add(self):
        try:
            ok = self.app.intel.add(self.v_val.get(), source=self.v_src.get(), tlp=self.v_tlp.get(), tags=self.v_tags.get(), confidence=self.v_conf.get(),
                                    expires=(self.v_exp.get().strip() + " 23:59:59") if self.v_exp.get().strip() else None)
        except ValueError as e:
            messagebox.showwarning("Threat Intel", str(e))
            return
        self.app.set_status("Indicator added" if ok else "Already in the database")
        self.v_val.set("")
        self.refresh()

    def import_file(self, kind):
        p = filedialog.askopenfilename(filetypes=[("Files", "*.txt *.csv *.json *.stix *.ioc"), ("All files", "*.*")])
        if not p:
            return
        try:
            text = read_text_file(p)
            src = os.path.basename(p)
            r = {"text": self.app.intel.import_text, "csv": self.app.intel.import_csv, "stix": self.app.intel.import_stix}[kind](text, source=src)
        except (OSError, ValueError) as e:
            messagebox.showerror("Threat Intel", str(e))
            return
        messagebox.showinfo("Import finished", "Added: %(added)d\nDuplicates: %(duplicates)d\nInvalid / unsupported: %(invalid)d" % r)
        self.refresh()

    def delete(self):
        sel = self.tree.selection()
        if sel and messagebox.askyesno("Threat Intel", "Delete the selected indicator?"):
            self.app.intel.delete(self._rows[int(sel[0])]["id"])
            self.refresh()

    def purge(self):
        n = self.app.intel.purge_expired()
        self.app.set_status("%d expired indicator(s) removed" % n)
        self.refresh()

    def export(self):
        p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if p:
            n = self.app.intel.export_csv(p)
            self.app.set_status("Exported %d indicator(s)" % n)

    def open_sweep_file(self):
        p = filedialog.askopenfilename()
        if p:
            try:
                set_text(self.t_sweep, read_text_file(p))
            except (OSError, ValueError) as e:
                messagebox.showerror("Threat Intel", str(e))

    def _show_hits(self, hits):
        self._hits = hits
        fill_tree(self.htree, [(h["line"], h["matched"], h["indicator"], h["tlp"], h["confidence"], h["source"] or "", h["context"]) for h in hits])
        self.v_sinfo.set("%d match(es) against %d active indicators" % (len(hits), len(self.app.intel.list())))

    def sweep(self):
        text = get_text(self.t_sweep)
        if not text.strip():
            messagebox.showinfo("Threat Intel", "Paste text or open a file first.")
            return
        self.v_sinfo.set("Sweeping ...")
        snapshot = self.app.intel.list()   # SQLite objects must stay on the main thread; the worker only gets plain data
        self.app.run_bg(lambda: self.app.intel.sweep(text, snapshot), self._show_hits, lambda e: self.v_sinfo.set("Error: %s" % e))

    def sweep_events(self):
        if not len(self.app.events):
            messagebox.showinfo("Threat Intel", "No events are loaded (Event Timeline page).")
            return
        set_text(self.t_sweep, "\n".join(e["raw"].replace("\n", " ") for e in self.app.events.events[:20000]))
        self.sweep()

    def make_case(self):
        if not self._hits:
            messagebox.showinfo("Threat Intel", "No hits to report.")
            return
        top = max(self._hits, key=lambda h: h["confidence"])
        f = {"severity": "High" if top["confidence"] >= 70 else "Medium", "title": "Threat-intel match: %s" % top["indicator"], "ioc": top["indicator"], "mitre": "",
             "detail": "%d match(es). Top: %s (TLP:%s, confidence %s, source %s)" % (len(self._hits), top["indicator"], top["tlp"], top["confidence"], top["source"] or "-"),
             "evidence": ["line %d: %s" % (h["line"], h["context"]) for h in self._hits[:5]]}
        case_from_finding(self.app, f, "Threat Intel sweep")


def intel_tlps():
    import intel
    return intel.TLPS


def intel_types():
    import intel
    return intel.TYPES


class DetLabPage(Page):
    KEY, TITLE = "detlab", "Detection Lab"
    DESC = "Detection engineering: verify every built-in rule against its own test events, see MITRE coverage gaps, and test your own Sigma rule before using it."

    def build(self, body):
        nb = ttk.Notebook(body)
        nb.pack(fill="both", expand=True)
        a = ttk.Frame(nb, padding=8)
        nb.add(a, text="Rule pack tests")
        bar = ttk.Frame(a)
        bar.pack(fill="x")
        ttk.Button(bar, text="Run rule tests", command=self.run_tests).pack(side="left")
        self.v_a = tk.StringVar()
        ttk.Label(bar, textvariable=self.v_a, foreground="#555").pack(side="left", padx=10)
        tf, self.tree = make_tree(a, ["Result", "Rule ID", "Rule", "Level", "TP", "FN", "FP", "TN", "MITRE"], [70, 80, 330, 70, 40, 40, 40, 40, 150], height=18)
        tf.pack(fill="both", expand=True, pady=6)
        b = ttk.Frame(nb, padding=8)
        nb.add(b, text="MITRE coverage")
        ttk.Button(b, text="Compute coverage", command=self.coverage).pack(anchor="w")
        self.t_cov = make_text(b, height=20)
        self.t_cov.pack(fill="both", expand=True, pady=6)
        c = ttk.Frame(nb, padding=8)
        nb.add(c, text="Custom rule tester")
        bar2 = ttk.Frame(c)
        bar2.pack(fill="x")
        ttk.Button(bar2, text="Validate", command=lambda: self.test_custom(False)).pack(side="left", padx=2)
        ttk.Button(bar2, text="Test on loaded events", command=lambda: self.test_custom(True)).pack(side="left", padx=2)
        ttk.Button(bar2, text="Open .yml...", command=self.open_rule).pack(side="left", padx=2)
        ttk.Button(bar2, text="Save .yml...", command=self.save_rule).pack(side="left", padx=2)
        ttk.Button(bar2, text="Add to Sigma Hunter", command=self.add_to_sigma).pack(side="left", padx=2)
        pw = ttk.PanedWindow(c, orient="vertical")
        pw.pack(fill="both", expand=True, pady=6)
        self.t_rule = make_text(pw, height=14, wrap="none")
        pw.add(self.t_rule, weight=2)
        self.t_res = make_text(pw, height=8)
        pw.add(self.t_res, weight=1)
        set_text(self.t_rule, rules_pack.RULES[6]["y"].strip())

    def run_tests(self):
        rows = detlab.run_pack_tests()
        fill_tree(self.tree, [("PASS" if r["ok"] else "FAIL", r["id"], r["title"], r["level"].capitalize(), r["tp"], r["fn"], r["fp"], r["tn"], r["mitre"]) for r in rows])
        self.v_a.set("%d/%d rules pass their own positive/negative tests" % (sum(r["ok"] for r in rows), len(rows)))

    def coverage(self):
        rules = [r for r, _ in detlab.load_pack()]
        cov = detlab.coverage(rules)
        lines = ["MITRE coverage of the reference list: %d/%d techniques (%.1f%%)" % (cov["reference_covered"], cov["reference_total"], cov["percent"]), "", "Covered by tactic:"]
        lines += ["  %-22s %s" % (k, ", ".join(v)) for k, v in cov["by_tactic"].items()]
        lines += ["", "NOT covered (candidates for new rules):"] + ["  %-11s %-38s [%s]" % (t[0], t[1], t[2]) for t in cov["uncovered"]]
        set_text(self.t_cov, "\n".join(lines))

    def open_rule(self):
        p = filedialog.askopenfilename(filetypes=[("Sigma", "*.yml *.yaml"), ("All files", "*.*")])
        if p:
            try:
                set_text(self.t_rule, read_text_file(p))
            except (OSError, ValueError) as e:
                messagebox.showerror("Detection Lab", str(e))

    def save_rule(self):
        p = filedialog.asksaveasfilename(defaultextension=".yml", filetypes=[("Sigma", "*.yml")])
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(get_text(self.t_rule))

    def test_custom(self, run):
        try:
            rule = sigma.load_rule(get_text(self.t_rule))
        except sigma.SigmaError as e:
            set_text(self.t_res, "INVALID RULE\n%s" % e)
            return
        lines = ["VALID: %s  [level %s | MITRE %s | tactics %s]" % (rule.title, rule.level, ",".join(rule.mitre) or "-", ",".join(rule.tactics) or "-"),
                 "Condition: %s" % rule.condition_text]
        if not rule.mitre:
            lines.append("Tip: add attack.tXXXX tags so coverage reports can include this rule.")
        if run:
            if not len(self.app.events):
                lines.append("No events are loaded (Event Timeline page).")
            else:
                hits = [e for e in self.app.events.events if rule.matches(e)]
                rate = 100.0 * len(hits) / len(self.app.events)
                lines.append("Matched %d of %d loaded events (%.1f%%)%s" % (len(hits), len(self.app.events), rate, "  <- very noisy, tighten the rule" if rate > 20 else ""))
                lines += ["  " + ev_mod.summarize_event(e)[:200] for e in hits[:10]]
        set_text(self.t_res, "\n".join(lines))

    def add_to_sigma(self):
        try:
            rule = sigma.load_rule(get_text(self.t_rule))
        except sigma.SigmaError as e:
            messagebox.showwarning("Detection Lab", "Rule is invalid:\n%s" % e)
            return
        page = self.app.page("sigma")
        page.rules.append(rule)
        page._refresh_rules()
        self.app.set_status("Rule added to Sigma Hunter: %s" % rule.title)
