"""Level 2 pages: Timeline, Sigma Hunter, Beacon Detector, Login Anomalies, DNS/DGA, Response Actions."""
import csv
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import analytics
import core
import events as ev_mod
import rules_pack
import response
import sigma
from ui_common import (Page, case_from_finding, clear_tree, fill_tree, finding_detail, findings_rows, get_text, make_text, make_tree,
                       read_text_file, set_text)

MAX_ROWS = 5000


class TimelinePage(Page):
    KEY, TITLE = "timeline", "Event Timeline"
    DESC = "Load Windows Event XML (wevtutil / Event Viewer export), Sysmon, JSON lines (Winlogbeat/Elastic), CSV or text. Events from all files are merged into one timeline shared with Sigma Hunter, Login Anomalies and Threat Hunting."

    def build(self, body):
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        for txt, cmd in (("Load file(s)...", self.load), ("Load sample data", self.load_sample), ("Clear all", self.clear), ("Export CSV...", self.export)):
            ttk.Button(bar, text=txt, command=cmd).pack(side="left", padx=2)
        self.v_info = tk.StringVar(value="No events loaded.")
        ttk.Label(bar, textvariable=self.v_info, foreground="#555").pack(side="left", padx=10)
        fb = ttk.Frame(body)
        fb.pack(fill="x", pady=6)
        self.f_host, self.f_text, self.f_eid = tk.StringVar(), tk.StringVar(), tk.StringVar()
        for lbl, var, w in (("Host", self.f_host, 14), ("Event ID", self.f_eid, 8), ("Text", self.f_text, 30)):
            ttk.Label(fb, text=lbl + ":").pack(side="left", padx=(8, 2))
            e = ttk.Entry(fb, textvariable=var, width=w)
            e.pack(side="left")
            e.bind("<Return>", lambda ev: self.refresh())
        ttk.Button(fb, text="Apply filter", command=self.refresh).pack(side="left", padx=8)
        tf, self.tree = make_tree(body, ["Time (UTC)", "Host", "Event ID", "Summary"], [150, 130, 70, 700], height=20)
        tf.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.t_raw = make_text(body, height=6)
        self.t_raw.pack(fill="x", pady=(6, 0))
        self._shown = []
        self.refresh()

    def on_show(self):
        self.refresh()

    def _ingest(self, text, name):
        evs = ev_mod.parse_events(text, name)
        if not evs:
            raise ValueError("No events recognised in %s. Supported: Windows Event XML, JSON lines/array, CSV with EventID, 'EventID: 4625 | key: value' text." % name)
        return self.app.events.add(evs, name)

    def load(self):
        paths = filedialog.askopenfilenames(filetypes=[("Event exports", "*.xml *.json *.jsonl *.csv *.txt *.log"), ("All files", "*.*")])
        if not paths:
            return
        total, errors = 0, []
        for p in paths:
            try:
                total += self._ingest(read_text_file(p), os.path.basename(p))
            except (OSError, ValueError) as e:
                errors.append(str(e))
        if errors:
            messagebox.showwarning("Timeline", "\n".join(errors))
        self.app.set_status("%d events loaded" % total)
        self.refresh()

    def load_sample(self):
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_data")
        n = 0
        for fn in ("sample_events.xml", "win_events.txt"):
            p = os.path.join(here, fn)
            if os.path.exists(p):
                try:
                    n += self._ingest(read_text_file(p), fn)
                except (OSError, ValueError) as e:
                    messagebox.showwarning("Timeline", str(e))
        self.app.set_status("%d sample events loaded" % n)
        self.refresh()

    def clear(self):
        self.app.events.clear()
        self.refresh()

    def refresh(self):
        evs = self.app.events.filter(host=self.f_host.get(), text=self.f_text.get(), eid=self.f_eid.get())
        self._shown = evs[:MAX_ROWS]
        fill_tree(self.tree, ev_mod.timeline_rows(self._shown))
        src = ", ".join("%s (%d)" % kv for kv in self.app.events.sources.items()) or "none"
        self.v_info.set("%d events total, %d shown%s | sources: %s" % (len(self.app.events), len(self._shown), " (display capped)" if len(evs) > MAX_ROWS else "", src))

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if sel:
            e = self._shown[int(sel[0])]
            set_text(self.t_raw, "\n".join("%s = %s" % kv for kv in e["orig"].items()) or e["raw"])

    def export(self):
        if not self._shown:
            messagebox.showinfo("Timeline", "Nothing to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if path:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["time_utc", "host", "event_id", "summary", "source"])
                for e in self._shown:
                    w.writerow([e["time"], e["host"], e["eid"], ev_mod.summarize_event(e), e["src"]])
            self.app.set_status("Timeline exported: %s" % path)


class SigmaPage(Page):
    KEY, TITLE = "sigma", "Sigma Hunter"
    DESC = "Run the built-in detection rules (and your own Sigma .yml files) against the loaded events. Results are grouped per rule with MITRE mapping."

    def build(self, body):
        self.rules = []
        self._findings = []
        self.custom_errors = []
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Run on loaded events", command=self.run).pack(side="left", padx=2)
        ttk.Button(bar, text="Add Sigma rule file(s)...", command=self.add_rules).pack(side="left", padx=2)
        ttk.Button(bar, text="Reset rules", command=self.load_builtin).pack(side="left", padx=2)
        self.v_info = tk.StringVar()
        ttk.Label(bar, textvariable=self.v_info, foreground="#555").pack(side="left", padx=10)
        pw = ttk.PanedWindow(body, orient="horizontal")
        pw.pack(fill="both", expand=True, pady=6)
        left = ttk.Frame(pw)
        pw.add(left, weight=2)
        ttk.Label(left, text="Active rules").pack(anchor="w")
        rf, self.rtree = make_tree(left, ["Level", "Rule", "MITRE"], [70, 260, 120], height=18)
        rf.pack(fill="both", expand=True)
        self.rtree.bind("<<TreeviewSelect>>", self.on_rule)
        right = ttk.Frame(pw)
        pw.add(right, weight=3)
        ttk.Label(right, text="Findings").pack(anchor="w")
        ff, self.tree = make_tree(right, ["Severity", "Finding", "Host", "MITRE"], [80, 320, 110, 110], height=9)
        ff.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_find)
        self.t_detail = make_text(right, height=10)
        self.t_detail.pack(fill="both", expand=True, pady=(4, 0))
        bb = ttk.Frame(body)
        bb.pack(fill="x")
        ttk.Button(bb, text="Create case from finding", command=self.make_case).pack(side="left", padx=2)
        ttk.Button(bb, text="Copy findings", command=lambda: self.app.copy(core.findings_to_text(self._findings))).pack(side="left", padx=2)
        self.load_builtin()

    def load_builtin(self):
        self.rules, self.custom_errors = [sigma.load_rule(r["y"]) for r in rules_pack.RULES], []
        self._refresh_rules()

    def _refresh_rules(self):
        fill_tree(self.rtree, [(r.level.capitalize(), r.title, ",".join(r.mitre)) for r in self.rules], sev_col=0)
        self.v_info.set("%d rules active%s" % (len(self.rules), (" | %d file(s) skipped" % len(self.custom_errors)) if self.custom_errors else ""))

    def add_rules(self):
        paths = filedialog.askopenfilenames(filetypes=[("Sigma rules", "*.yml *.yaml"), ("All files", "*.*")])
        added, errs = 0, []
        for p in paths:
            try:
                self.rules.append(sigma.load_rule(read_text_file(p)))
                added += 1
            except (sigma.SigmaError, OSError, ValueError) as e:
                errs.append("%s: %s" % (os.path.basename(p), e))
        self.custom_errors += errs
        self._refresh_rules()
        if errs:
            messagebox.showwarning("Sigma", "Some rules could not be loaded (unsupported syntax or errors):\n\n" + "\n".join(errs[:10]))
        if added:
            self.app.set_status("%d rule(s) added" % added)

    def on_rule(self, _e=None):
        sel = self.rtree.selection()
        if sel:
            r = self.rules[int(sel[0])]
            set_text(self.t_detail, "%s\nID: %s | level: %s | tags: %s\n\n%s\n\nCondition: %s\nFalse positives: %s" % (
                r.title, r.id or "-", r.level, ", ".join(r.tags) or "-", r.description, r.condition_text, ", ".join(map(str, r.falsepositives)) or "-"))

    def run(self):
        if not len(self.app.events):
            if messagebox.askyesno("Sigma Hunter", "No events are loaded yet. Open the Event Timeline page to load some?"):
                self.app.show("timeline")
            return
        hits = sigma.run_rules(self.rules, self.app.events.events)
        self._findings = sigma.hits_to_findings(hits)
        fill_tree(self.tree, findings_rows(self._findings), sev_col=0)
        set_text(self.t_detail, "No rule matched." if not self._findings else "Select a finding to see details.")
        self.app.set_status("Sigma: %d hit(s) in %d finding(s) over %d events" % (len(hits), len(self._findings), len(self.app.events)))

    def on_find(self, _e=None):
        sel = self.tree.selection()
        if sel:
            set_text(self.t_detail, finding_detail(self._findings[int(sel[0])]))

    def make_case(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Sigma Hunter", "Select a finding first.")
            return
        case_from_finding(self.app, self._findings[int(sel[0])], "Sigma Hunter")


class BeaconPage(Page):
    KEY, TITLE = "beacon", "Beacon Detector"
    DESC = "Finds C2-like periodic connections (low jitter, regular intervals) in Zeek conn.log, CSV (time,src,dst,dport) or proxy/firewall text lines. Statistical heuristic: always verify the destination."

    def build(self, body):
        self._rows = []
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Open log...", command=self.open_file).pack(side="left", padx=2)
        ttk.Button(bar, text="Analyze", command=self.analyze).pack(side="left", padx=6)
        ttk.Label(bar, text="Min events:").pack(side="left", padx=(12, 2))
        self.v_min = tk.StringVar(value="8")
        ttk.Spinbox(bar, from_=4, to=500, textvariable=self.v_min, width=5).pack(side="left")
        self.v_info = tk.StringVar(value="Paste log lines (timestamp + source + destination) or open a file.")
        ttk.Label(bar, textvariable=self.v_info, foreground="#555").pack(side="left", padx=10)
        self.t_in = make_text(body, height=7, wrap="none")
        self.t_in.pack(fill="x", pady=6)
        tf, self.tree = make_tree(body, ["Flag", "Source", "Destination", "Port", "Events", "Median interval (s)", "Jitter %", "Consistency", "Score"],
                                  [50, 120, 160, 60, 70, 120, 80, 90, 70], height=12)
        tf.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.t_detail = make_text(body, height=6)
        self.t_detail.pack(fill="x", pady=4)
        bb = ttk.Frame(body)
        bb.pack(fill="x")
        ttk.Button(bb, text="Send destination to IOC Toolkit", command=self.send).pack(side="left", padx=2)
        ttk.Button(bb, text="Create case", command=self.make_case).pack(side="left", padx=2)

    def open_file(self):
        p = filedialog.askopenfilename(filetypes=[("Logs", "*.log *.txt *.csv"), ("All files", "*.*")])
        if p:
            try:
                set_text(self.t_in, read_text_file(p))
            except (OSError, ValueError) as e:
                messagebox.showerror("Beacon Detector", str(e))

    def analyze(self):
        text = get_text(self.t_in)
        try:
            n = max(4, int(self.v_min.get()))
        except ValueError:
            messagebox.showwarning("Beacon Detector", "Min events must be a number.")
            return
        conns = analytics.parse_conn_log(text)
        if not conns:
            self.v_info.set("No connections recognised (need a timestamp and two endpoints per line).")
            return
        self._rows = analytics.beacon_analysis(conns, min_events=n)
        fill_tree(self.tree, [("YES" if r["flag"] else "-", r["src"], r["dst"], r["port"], r["count"], r["median_s"], r["jitter_pct"], r["consistency"], r["score"]) for r in self._rows])
        self.v_info.set("%d connections | %d pairs analysed | %d flagged" % (len(conns), len(self._rows), sum(r["flag"] for r in self._rows)))

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if sel:
            r = self._rows[int(sel[0])]
            set_text(self.t_detail, "%s -> %s:%s\n%d connections between %s and %s\nMedian interval %.1fs, jitter %.1f%%, %.0f%% of intervals within +/-15%% of the median.\n"
                     "Interpretation: %s" % (r["src"], r["dst"], r["port"], r["count"], r["first"], r["last"], r["median_s"], r["jitter_pct"], r["consistency"] * 100,
                                             "very regular timing is typical of malware check-ins, but also of software updaters, monitoring agents and NTP-like services. Check the destination and the process." if r["flag"] else "timing looks irregular (human-like)."))

    def _sel(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Beacon Detector", "Select a row first.")
            return None
        return self._rows[int(sel[0])]

    def send(self):
        r = self._sel()
        if r:
            self.app.send_to_ioc(r["dst"])

    def make_case(self):
        r = self._sel()
        if r:
            f = {"severity": "Medium" if r["flag"] else "Low", "title": "Possible beaconing %s -> %s" % (r["src"], r["dst"]), "ioc": r["dst"], "mitre": "T1071",
                 "detail": "%d connections, median interval %.1fs, jitter %.1f%%, consistency %.2f, score %.1f" % (r["count"], r["median_s"], r["jitter_pct"], r["consistency"], r["score"]), "evidence": []}
            case_from_finding(self.app, f, "Beacon Detector", "Malware")


class LoginsPage(Page):
    KEY, TITLE = "logins", "Login Anomalies"
    DESC = "Finds off-hours logins, new source IPs, logins from many IPs within an hour, success after repeated failures and failure spikes. Input: SSH logs, Windows 4624/4625 events or CSV (time,user,ip,result)."

    def build(self, body):
        self._findings = []
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Open log...", command=self.open_file).pack(side="left", padx=2)
        ttk.Button(bar, text="Use loaded timeline events", command=self.use_events).pack(side="left", padx=2)
        ttk.Button(bar, text="Analyze", command=self.analyze).pack(side="left", padx=8)
        self.v_start, self.v_end, self.v_fail = tk.StringVar(value="7"), tk.StringVar(value="19"), tk.StringVar(value="5")
        for lbl, var in (("Work hours from", self.v_start), ("to", self.v_end), ("Failure threshold", self.v_fail)):
            ttk.Label(bar, text=lbl).pack(side="left", padx=(10, 2))
            ttk.Spinbox(bar, from_=0, to=1000, textvariable=var, width=4).pack(side="left")
        self.v_info = tk.StringVar()
        ttk.Label(body, textvariable=self.v_info, foreground="#555").pack(anchor="w", pady=2)
        self.t_in = make_text(body, height=7, wrap="none")
        self.t_in.pack(fill="x", pady=4)
        tf, self.tree = make_tree(body, ["Severity", "Finding", "IP", "MITRE"], [80, 380, 130, 80], height=10)
        tf.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.t_detail = make_text(body, height=7)
        self.t_detail.pack(fill="x", pady=4)
        bb = ttk.Frame(body)
        bb.pack(fill="x")
        ttk.Button(bb, text="Create case from finding", command=self.make_case).pack(side="left", padx=2)
        ttk.Button(bb, text="Send IP to IOC Toolkit", command=self.send).pack(side="left", padx=2)
        self._auth = None

    def open_file(self):
        p = filedialog.askopenfilename(filetypes=[("Logs", "*.log *.txt *.csv *.xml *.json"), ("All files", "*.*")])
        if p:
            try:
                set_text(self.t_in, read_text_file(p))
                self._auth = None
            except (OSError, ValueError) as e:
                messagebox.showerror("Login Anomalies", str(e))

    def use_events(self):
        auth = []
        for e in self.app.events.events:
            if e["eid"] in ("4624", "4625") and e["ts"] is not None:
                f = e["f"]
                user = f.get("targetusername") or f.get("accountname") or ""
                if user:
                    auth.append({"ts": e["ts"], "user": user, "ip": f.get("ipaddress") or f.get("sourcenetworkaddress") or "", "ok": e["eid"] == "4624"})
        if not auth:
            messagebox.showinfo("Login Anomalies", "No 4624/4625 events with a timestamp in the loaded timeline.")
            return
        self._auth = sorted(auth, key=lambda a: a["ts"])
        set_text(self.t_in, "(using %d authentication events from the Event Timeline)" % len(auth))
        self.analyze()

    def analyze(self):
        auth = self._auth if self._auth is not None and get_text(self.t_in).startswith("(using") else analytics.extract_auth_events(get_text(self.t_in))
        if not auth:
            self.v_info.set("No authentication events recognised.")
            return
        try:
            hours = (int(self.v_start.get()), int(self.v_end.get()))
            thr = max(1, int(self.v_fail.get()))
        except ValueError:
            messagebox.showwarning("Login Anomalies", "Hours and threshold must be numbers.")
            return
        self._findings = analytics.analyze_logins(auth, hours, thr)
        fill_tree(self.tree, findings_rows(self._findings), sev_col=0)
        self.v_info.set("%d authentication events, %d users, %d finding(s). Times are UTC." % (len(auth), len({a["user"] for a in auth}), len(self._findings)))
        set_text(self.t_detail, "No anomalies found." if not self._findings else "Select a finding.")

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if sel:
            set_text(self.t_detail, finding_detail(self._findings[int(sel[0])]))

    def _sel(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Login Anomalies", "Select a finding first.")
            return None
        return self._findings[int(sel[0])]

    def make_case(self):
        f = self._sel()
        if f:
            case_from_finding(self.app, f, "Login Anomalies", "Account compromise")

    def send(self):
        f = self._sel()
        if f and f.get("ioc"):
            self.app.send_to_ioc(f["ioc"])


class DgaPage(Page):
    KEY, TITLE = "dga", "DNS / DGA Analyzer"
    DESC = "Scores domains for algorithmic generation (entropy, bigrams, digits, consonant runs) and detects DNS-tunnelling patterns. Dictionary-word DGAs evade this heuristic."

    def build(self, body):
        self._rows = []
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Open DNS log...", command=self.open_file).pack(side="left", padx=2)
        ttk.Button(bar, text="Analyze", command=self.analyze).pack(side="left", padx=6)
        ttk.Label(bar, text="Flag score >=").pack(side="left", padx=(12, 2))
        self.v_thr = tk.StringVar(value="50")
        ttk.Spinbox(bar, from_=10, to=100, textvariable=self.v_thr, width=5).pack(side="left")
        self.v_info = tk.StringVar(value="Paste domains or DNS log lines.")
        ttk.Label(bar, textvariable=self.v_info, foreground="#555").pack(side="left", padx=10)
        self.t_in = make_text(body, height=7)
        self.t_in.pack(fill="x", pady=6)
        pw = ttk.PanedWindow(body, orient="horizontal")
        pw.pack(fill="both", expand=True)
        left = ttk.Frame(pw)
        pw.add(left, weight=3)
        tf, self.tree = make_tree(left, ["Score", "Domain", "Entropy", "Length", "Why"], [60, 230, 70, 60, 360], height=12)
        tf.pack(fill="both", expand=True)
        right = ttk.Frame(pw)
        pw.add(right, weight=2)
        ttk.Label(right, text="Findings").pack(anchor="w")
        self.t_find = make_text(right, height=12)
        self.t_find.pack(fill="both", expand=True)
        bb = ttk.Frame(body)
        bb.pack(fill="x", pady=4)
        ttk.Button(bb, text="Send selected domain to IOC Toolkit", command=self.send).pack(side="left", padx=2)
        ttk.Button(bb, text="Copy flagged domains", command=self.copy_flagged).pack(side="left", padx=2)

    def open_file(self):
        p = filedialog.askopenfilename(filetypes=[("Logs", "*.log *.txt *.csv"), ("All files", "*.*")])
        if p:
            try:
                set_text(self.t_in, read_text_file(p))
            except (OSError, ValueError) as e:
                messagebox.showerror("DNS / DGA", str(e))

    def analyze(self):
        doms = core.extract_iocs(get_text(self.t_in))["Domain"]
        if not doms:
            self.v_info.set("No domains found.")
            return
        try:
            thr = int(self.v_thr.get())
        except ValueError:
            messagebox.showwarning("DNS / DGA", "Threshold must be a number.")
            return
        findings, seen = analytics.analyze_dns(doms, dga_threshold=thr)
        self._rows = sorted(seen.values(), key=lambda r: -r["score"])
        fill_tree(self.tree, [(r["score"], r["domain"], r["entropy"], r["length"], "; ".join(r["reasons"])) for r in self._rows])
        set_text(self.t_find, core.findings_to_text(findings) or "No DGA or tunnelling findings.")
        self.v_info.set("%d domains, %d flagged" % (len(seen), sum(r["score"] >= thr for r in self._rows)))

    def send(self):
        sel = self.tree.selection()
        if sel:
            self.app.send_to_ioc(self._rows[int(sel[0])]["domain"])
        else:
            messagebox.showinfo("DNS / DGA", "Select a domain first.")

    def copy_flagged(self):
        try:
            thr = int(self.v_thr.get())
        except ValueError:
            return
        self.app.copy("\n".join(core.defang_text(r["domain"]) for r in self._rows if r["score"] >= thr))


class ResponsePage(Page):
    KEY, TITLE = "response", "Response Actions"
    DESC = "Generates ready-to-review containment / investigation commands. Text only - nothing is executed. High-risk actions need approval per your procedure."

    def build(self, body):
        self._acts = []
        f = ttk.Frame(body)
        f.pack(fill="x")
        f.columnconfigure(3, weight=1)
        self.v_kind, self.v_val, self.v_subj = tk.StringVar(value="ip"), tk.StringVar(), tk.StringVar()
        ttk.Label(f, text="Target type").grid(row=0, column=0, sticky="w")
        ttk.Combobox(f, textvariable=self.v_kind, values=response.KINDS, state="readonly", width=10).grid(row=0, column=1, padx=6)
        ttk.Label(f, text="Value").grid(row=0, column=2, sticky="w")
        e = ttk.Entry(f, textvariable=self.v_val)
        e.grid(row=0, column=3, sticky="ew", padx=6)
        e.bind("<Return>", lambda ev: self.generate())
        ttk.Button(f, text="Generate", command=self.generate).grid(row=0, column=4)
        ttk.Label(f, text="Email subject (email type only)").grid(row=1, column=0, columnspan=3, sticky="w", pady=4)
        ttk.Entry(f, textvariable=self.v_subj).grid(row=1, column=3, sticky="ew", padx=6)
        ttk.Label(body, text="Examples: ip=203.0.113.9 | user=corp\\bob | host=WS01 | hash=sha256 | domain=evil.example | process=PID | email=sender@evil.com", foreground="#555").pack(anchor="w", pady=4)
        tf, self.tree = make_tree(body, ["Risk", "Action", "Platform"], [70, 420, 220], height=8)
        tf.pack(fill="x")
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.t_cmd = make_text(body, height=10)
        self.t_cmd.pack(fill="both", expand=True, pady=6)
        bb = ttk.Frame(body)
        bb.pack(fill="x")
        ttk.Button(bb, text="Copy command", command=lambda: self.app.copy(get_text(self.t_cmd))).pack(side="left", padx=2)
        ttk.Button(bb, text="Add to case notes...", command=self.to_case).pack(side="left", padx=2)

    def set_target(self, kind, value, subject=""):
        self.v_kind.set(kind)
        self.v_val.set(value)
        self.v_subj.set(subject)
        self.generate()

    def generate(self):
        try:
            self._acts = response.build_actions(self.v_kind.get(), self.v_val.get(), self.v_subj.get())
        except ValueError as e:
            self._acts = []
            clear_tree(self.tree)
            set_text(self.t_cmd, "Rejected: %s" % e)
            return
        fill_tree(self.tree, [(a["risk"].upper(), a["title"], a["platform"]) for a in self._acts])
        set_text(self.t_cmd, "Select an action to see the command.")

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if sel:
            a = self._acts[int(sel[0])]
            set_text(self.t_cmd, "# %s [%s]  risk: %s\n# %s\n\n%s" % (a["title"], a["platform"], a["risk"].upper(), a["note"] or "Review before running.", a["command"]))

    def to_case(self):
        text = get_text(self.t_cmd)
        if self._acts and text.startswith("#"):
            self.app.append_to_case("notes", "Planned response action:\n" + text, "Response action drafted")
        else:
            messagebox.showinfo("Response Actions", "Select an action first.")
