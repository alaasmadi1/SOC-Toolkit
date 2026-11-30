"""General + Level 1 pages: Dashboard, Cases, Triage, IOC, Logs, Email, Decoder, Hashes, Timestamps, Regex, CIDR, References."""
import datetime as _dt
import os
import re
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

import analytics
import core
import reference_data as ref
from ui_common import (CaseDialog, Page, SearchTablePage, SEV_COLORS, TextWindow, case_from_finding, clear_tree, fill_tree, finding_detail,
                       findings_rows, get_text, labeled, make_text, make_tree, read_text_file, set_text)


# ----------------------------------------------------------------------------
class DashboardPage(Page):
    KEY, TITLE = "dashboard", "Dashboard"
    DESC = "Overview of your cases and SLA status. Pick any tool from the sidebar; every tool has its own page."

    def build(self, body):
        top = ttk.Frame(body)
        top.pack(fill="x")
        self.cards = {}
        for i, (key, label) in enumerate((("total", "Total cases"), ("open", "Open"), ("overdue", "SLA overdue"), ("mttr", "Avg. time to close"),
                                          ("fp", "False-positive rate"), ("events", "Loaded events"), ("intel", "Threat-intel IOCs"))):
            box = ttk.LabelFrame(top, text=label, padding=8)
            box.grid(row=0, column=i, padx=4, sticky="nsew")
            top.columnconfigure(i, weight=1)
            v = tk.StringVar(value="-")
            ttk.Label(box, textvariable=v, font=("Segoe UI", 18, "bold")).pack()
            self.cards[key] = v
        mid = ttk.Frame(body)
        mid.pack(fill="both", expand=True, pady=10)
        mid.columnconfigure(0, weight=1)
        mid.columnconfigure(1, weight=1)
        mid.rowconfigure(0, weight=1)
        self.c_sev = self._chart(mid, "Cases by severity", 0)
        self.c_status = self._chart(mid, "Cases by status", 1)
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Refresh", command=self.refresh).pack(side="left", padx=4)
        ttk.Button(bar, text="New case", command=lambda: CaseDialog(self.app)).pack(side="left", padx=4)
        ttk.Button(bar, text="Shift handover note", command=self.handover).pack(side="left", padx=4)
        ttk.Button(bar, text="Export all cases (CSV)", command=self.app.export_csv).pack(side="left", padx=4)

    def _chart(self, parent, title, col):
        box = ttk.LabelFrame(parent, text=title, padding=6)
        box.grid(row=0, column=col, sticky="nsew", padx=6)
        c = tk.Canvas(box, height=230, highlightthickness=0, bg="white")
        c.pack(fill="both", expand=True)
        c.bind("<Configure>", lambda e: self.refresh())
        return c

    @staticmethod
    def _draw(canvas, items):
        canvas.delete("all")
        w, h = max(canvas.winfo_width(), 200), max(canvas.winfo_height(), 120)
        mx = max([v for _, v, _ in items] + [1])
        slot = (w - 20) / max(len(items), 1)
        for i, (label, val, color) in enumerate(items):
            x0, x1 = 10 + i * slot + slot * 0.15, 10 + (i + 1) * slot - slot * 0.15
            bh = (h - 55) * (val / mx)
            y1 = h - 30
            canvas.create_rectangle(x0, y1 - bh, x1, y1, fill=color, outline="")
            canvas.create_text((x0 + x1) / 2, y1 - bh - 10, text=str(val), font=("Segoe UI", 10, "bold"))
            canvas.create_text((x0 + x1) / 2, h - 14, text=label, font=("Segoe UI", 8))

    def on_show(self):
        self.refresh()

    def refresh(self):
        s = self.app.db.stats()
        self.cards["total"].set(str(s["total"]))
        self.cards["open"].set(str(s["open"]))
        self.cards["overdue"].set(str(s["overdue"]))
        self.cards["mttr"].set(core.fmt_minutes(s["mttr_minutes"]) if s["mttr_minutes"] is not None else "-")
        self.cards["fp"].set("%.0f%%" % s["fp_rate"] if s["fp_rate"] is not None else "-")
        self.cards["events"].set(str(len(self.app.events)))
        try:
            self.cards["intel"].set(str(self.app.intel.count()))
        except Exception:
            self.cards["intel"].set("-")
        self._draw(self.c_sev, [(x, s["by_severity"].get(x, 0), SEV_COLORS[x]) for x in core.SEVERITIES])
        palette = ["#0b7285", "#5f3dc4", "#d9480f", "#b08900", "#2b8a3e"]
        self._draw(self.c_status, [(x, s["by_status"].get(x, 0), palette[i % 5]) for i, x in enumerate(core.STATUSES)])

    def handover(self):
        TextWindow(self.app, "Shift handover", core.handover_text(self.app.db.list_cases(), self.app.settings.get("analyst", "")))


# ----------------------------------------------------------------------------
class CasesPage(Page):
    KEY, TITLE = "cases", "Cases"
    DESC = "Create and track alerts/incidents: severity, SLA, verdict, notes, timeline, playbook checklists and reports."

    def build(self, body):
        self.current_id = None
        pw = ttk.PanedWindow(body, orient="horizontal")
        pw.pack(fill="both", expand=True)
        left, right = ttk.Frame(pw), ttk.Frame(pw)
        pw.add(left, weight=2)
        pw.add(right, weight=3)
        fb = ttk.Frame(left)
        fb.pack(fill="x", pady=(0, 4))
        self.f_status, self.f_sev, self.f_search = tk.StringVar(value="All"), tk.StringVar(value="All"), tk.StringVar()
        ttk.Combobox(fb, textvariable=self.f_status, values=["All"] + core.STATUSES, state="readonly", width=12).pack(side="left", padx=2)
        ttk.Combobox(fb, textvariable=self.f_sev, values=["All"] + core.SEVERITIES, state="readonly", width=12).pack(side="left", padx=2)
        e = ttk.Entry(fb, textvariable=self.f_search, width=16)
        e.pack(side="left", padx=2, fill="x", expand=True)
        e.bind("<Return>", lambda ev: self.refresh())
        ttk.Button(fb, text="Search", command=self.refresh).pack(side="left", padx=2)
        ttk.Button(fb, text="+ New", command=lambda: CaseDialog(self.app)).pack(side="left", padx=2)
        tf, self.tree = make_tree(left, ["ID", "Severity", "Status", "Title", "Type", "SLA"], [45, 75, 90, 220, 100, 110], height=18)
        tf.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        nb = ttk.Notebook(right)
        nb.pack(fill="both", expand=True)
        d = ttk.Frame(nb, padding=8)
        nb.add(d, text="Details")
        d.columnconfigure(1, weight=1)
        self.v = {k: tk.StringVar() for k in ("title", "severity", "status", "verdict", "alert_type", "source", "assignee", "mitre")}
        labeled(d, "Title", lambda m: ttk.Entry(m, textvariable=self.v["title"]), 0)
        labeled(d, "Severity", lambda m: ttk.Combobox(m, textvariable=self.v["severity"], values=core.SEVERITIES, state="readonly"), 1)
        labeled(d, "Status", lambda m: ttk.Combobox(m, textvariable=self.v["status"], values=core.STATUSES, state="readonly"), 2)
        labeled(d, "Verdict", lambda m: ttk.Combobox(m, textvariable=self.v["verdict"], values=core.VERDICTS, state="readonly"), 3)
        labeled(d, "Alert type", lambda m: ttk.Combobox(m, textvariable=self.v["alert_type"], values=core.ALERT_TYPES, state="readonly"), 4)
        labeled(d, "Source", lambda m: ttk.Entry(m, textvariable=self.v["source"]), 5)
        labeled(d, "Assignee", lambda m: ttk.Entry(m, textvariable=self.v["assignee"]), 6)
        labeled(d, "MITRE ATT&CK", lambda m: ttk.Entry(m, textvariable=self.v["mitre"]), 7)
        self.v_info = tk.StringVar()
        ttk.Label(d, textvariable=self.v_info, foreground="#555").grid(row=8, column=0, columnspan=2, sticky="w", pady=3)
        ttk.Label(d, text="Description").grid(row=9, column=0, sticky="nw")
        self.t_desc = make_text(d, height=6)
        self.t_desc.grid(row=9, column=1, sticky="nsew", pady=3)
        ttk.Label(d, text="IOCs").grid(row=10, column=0, sticky="nw")
        self.t_iocs = make_text(d, height=5)
        self.t_iocs.grid(row=10, column=1, sticky="nsew", pady=3)
        d.rowconfigure(9, weight=1)
        d.rowconfigure(10, weight=1)

        n = ttk.Frame(nb, padding=8)
        nb.add(n, text="Notes & Resolution")
        n.columnconfigure(0, weight=1)
        n.rowconfigure(1, weight=2)
        n.rowconfigure(4, weight=1)
        pb = ttk.Frame(n)
        pb.grid(row=0, column=0, sticky="ew")
        self.v_playbook = tk.StringVar(value=list(ref.PLAYBOOKS)[0])
        ttk.Label(pb, text="Playbook:").pack(side="left")
        ttk.Combobox(pb, textvariable=self.v_playbook, values=list(ref.PLAYBOOKS), state="readonly", width=34).pack(side="left", padx=4)
        ttk.Button(pb, text="Insert checklist into notes", command=self.insert_playbook).pack(side="left")
        self.t_notes = make_text(n, height=10)
        self.t_notes.grid(row=1, column=0, sticky="nsew", pady=4)
        ttk.Label(n, text="Resolution / recommendations").grid(row=3, column=0, sticky="w")
        self.t_res = make_text(n, height=5)
        self.t_res.grid(row=4, column=0, sticky="nsew", pady=4)

        t = ttk.Frame(nb, padding=8)
        nb.add(t, text="Timeline")
        t.rowconfigure(0, weight=1)
        t.columnconfigure(0, weight=1)
        self.t_timeline = make_text(t, height=12)
        self.t_timeline.grid(row=0, column=0, columnspan=2, sticky="nsew")
        self.v_entry = tk.StringVar()
        en = ttk.Entry(t, textvariable=self.v_entry)
        en.grid(row=1, column=0, sticky="ew", pady=6)
        en.bind("<Return>", lambda ev: self.add_entry())
        ttk.Button(t, text="Add entry", command=self.add_entry).grid(row=1, column=1, padx=4)

        bb = ttk.Frame(right)
        bb.pack(fill="x", pady=(6, 0))
        ttk.Button(bb, text="Save", command=self.save).pack(side="left", padx=3)
        ttk.Button(bb, text="Close case", command=self.close_case).pack(side="left", padx=3)
        ttk.Button(bb, text="Report...", command=self.report).pack(side="left", padx=3)
        ttk.Button(bb, text="Offline summary", command=self.local_summary).pack(side="left", padx=3)
        ttk.Button(bb, text="AI assistant >", command=self.to_ai).pack(side="left", padx=3)
        ttk.Button(bb, text="Delete", command=self.delete).pack(side="right", padx=3)
        self.f_status.trace_add("write", lambda *a: self.refresh())
        self.f_sev.trace_add("write", lambda *a: self.refresh())
        self.refresh()

    def on_show(self):
        self.refresh()

    def refresh(self, select_id=None):
        keep = select_id or self.current_id
        cases = self.app.db.list_cases(self.f_status.get(), self.f_sev.get(), self.f_search.get().strip() or None)
        clear_tree(self.tree)
        for c in cases:
            self.tree.insert("", "end", iid=str(c["id"]), tags=(c["severity"],),
                             values=(c["id"], c["severity"], c["status"], c["title"], c["alert_type"], core.sla_state(c)))
        if keep is not None and self.tree.exists(str(keep)):
            self.tree.selection_set(str(keep))
            self.tree.see(str(keep))
        elif keep is not None:
            self.current_id = None

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if sel:
            self.load_case(int(sel[0]))

    def load_case(self, cid):
        c = self.app.db.get_case(cid)
        if not c:
            return
        self.current_id = cid
        for k, var in self.v.items():
            var.set(c.get(k) or "")
        set_text(self.t_desc, c.get("description") or "")
        set_text(self.t_iocs, c.get("iocs") or "")
        set_text(self.t_notes, c.get("notes") or "")
        set_text(self.t_res, c.get("resolution") or "")
        self.v_info.set("Case #%s | created %s | updated %s | SLA: %s%s" % (
            c["id"], c["created"], c["updated"], core.sla_state(c), (" | closed " + c["closed_at"]) if c.get("closed_at") else ""))
        self.load_timeline()

    def load_timeline(self):
        if self.current_id is None:
            set_text(self.t_timeline, "")
            return
        lines = ["%s  %s%s" % (t["ts"], ("[%s] " % t["author"]) if t["author"] else "", t["entry"]) for t in self.app.db.get_timeline(self.current_id)]
        set_text(self.t_timeline, "\n".join(lines))
        self.t_timeline.see("end")

    def _need_case(self):
        if self.current_id is None:
            messagebox.showinfo("Cases", "Select a case first.")
            return False
        return True

    def save(self, quiet=False):
        if not self._need_case():
            return False
        fields = {k: v.get() for k, v in self.v.items()}
        fields.update(description=get_text(self.t_desc), iocs=get_text(self.t_iocs), notes=get_text(self.t_notes), resolution=get_text(self.t_res))
        try:
            changed = self.app.db.update_case(self.current_id, self.app.settings.get("analyst", ""), **fields)
        except ValueError as e:
            messagebox.showwarning("Cases", str(e))
            return False
        cid = self.current_id
        self.refresh(select_id=cid)
        self.load_case(cid)
        if not quiet:
            self.app.set_status("Case #%d saved" % cid if changed else "No changes to save")
        return True

    def close_case(self):
        if not self._need_case():
            return
        if self.v["verdict"].get() == "Undetermined" and not messagebox.askyesno("Close case", "Verdict is still 'Undetermined'.\nClose the case anyway?"):
            return
        if not get_text(self.t_res).strip() and not messagebox.askyesno("Close case", "No resolution written.\nClose the case anyway?"):
            return
        self.v["status"].set("Closed")
        self.save()

    def delete(self):
        if not self._need_case():
            return
        if messagebox.askyesno("Delete case", "Permanently delete case #%d and its timeline?" % self.current_id):
            self.app.db.delete_case(self.current_id)
            self.current_id = None
            self.refresh()
            for var in self.v.values():
                var.set("")
            for w in (self.t_desc, self.t_iocs, self.t_notes, self.t_res, self.t_timeline):
                set_text(w, "")
            self.v_info.set("")
            self.app.set_status("Case deleted")

    def add_entry(self):
        if not self._need_case():
            return
        txt = self.v_entry.get().strip()
        if txt:
            self.app.db.add_timeline(self.current_id, txt, self.app.settings.get("analyst", ""))
            self.v_entry.set("")
            self.load_timeline()

    def insert_playbook(self):
        desc, steps, esc = ref.PLAYBOOKS[self.v_playbook.get()]
        block = ["", "=== Playbook: %s ===" % self.v_playbook.get(), desc] + ["[ ] %s" % s for s in steps] + ["Escalation: " + esc, ""]
        self.t_notes.insert("end", "\n".join(block))
        self.t_notes.see("end")

    def local_summary(self):
        if not self._need_case() or not self.save(quiet=True):
            return
        import ai
        c = self.app.db.get_case(self.current_id)
        TextWindow(self.app, "Offline summary - case #%d" % c["id"], ai.local_summary(c, self.app.db.get_timeline(c["id"])))

    def to_ai(self):
        if not self._need_case() or not self.save(quiet=True):
            return
        self.app.open_ai_with_case(self.current_id)

    def report(self):
        if not self._need_case() or not self.save(quiet=True):
            return
        c = self.app.db.get_case(self.current_id)
        path = filedialog.asksaveasfilename(defaultextension=".html", initialfile="case_%s_report" % c["id"],
                                            filetypes=[("HTML report", "*.html"), ("Markdown report", "*.md"), ("Text", "*.txt")])
        if not path:
            return
        tl = self.app.db.get_timeline(c["id"])
        content = core.case_report_html(c, tl) if path.lower().endswith((".html", ".htm")) else core.case_report_markdown(c, tl)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        self.app.set_status("Report saved: %s" % path)


# ----------------------------------------------------------------------------
class TriagePage(Page):
    KEY, TITLE = "triage", "Triage Scorer"
    DESC = "Turn the facts of an alert into a transparent priority (P1-P4). Every point added or removed is listed, so you can justify it."

    def build(self, body):
        f = ttk.LabelFrame(body, text="Alert facts", padding=10)
        f.pack(fill="x")
        f.columnconfigure(1, weight=1)
        f.columnconfigure(3, weight=1)
        self.vars = {}
        labels = {"severity": "Alert severity (from the tool)", "asset": "Asset criticality", "confidence": "Detection confidence", "privilege": "Account privilege",
                  "exposure": "Exposure", "reputation": "IOC reputation", "activity": "What happened", "data": "Data sensitivity"}
        defaults = {"severity": "Medium", "asset": "3 - Medium", "confidence": "Medium", "privilege": "Standard user", "exposure": "Internal only",
                    "reputation": "Unknown", "activity": "Attempted", "data": "Internal"}
        for i, key in enumerate(analytics.TRIAGE_OPTIONS):
            self.vars[key] = tk.StringVar(value=defaults[key])
            r, c = divmod(i, 2)
            ttk.Label(f, text=labels[key]).grid(row=r, column=c * 2, sticky="w", padx=(0, 6), pady=4)
            cb = ttk.Combobox(f, textvariable=self.vars[key], values=list(analytics.TRIAGE_OPTIONS[key]), state="readonly", width=26)
            cb.grid(row=r, column=c * 2 + 1, sticky="w", pady=4, padx=(0, 20))
            self.vars[key].trace_add("write", lambda *a: self.calc())
        self.v_big = tk.StringVar()
        ttk.Label(body, textvariable=self.v_big, font=("Segoe UI", 22, "bold")).pack(anchor="w", pady=(12, 2))
        self.t_why = make_text(body, height=10)
        self.t_why.pack(fill="both", expand=True)
        bar = ttk.Frame(body)
        bar.pack(fill="x", pady=6)
        ttk.Button(bar, text="Create case with this severity", command=self.make_case).pack(side="left")
        self.last = None
        self.calc()

    def calc(self):
        try:
            self.last = analytics.triage_score(**{k: v.get() for k, v in self.vars.items()})
        except ValueError as e:
            self.v_big.set("Invalid input")
            set_text(self.t_why, str(e))
            return
        r = self.last
        self.v_big.set("%s  -  %s  (score %d/100)" % (r["priority"], r["severity"], r["score"]))
        set_text(self.t_why, "Why this priority:\n" + "\n".join("  " + x for x in r["reasons"]) +
                 "\n\nGuide: P1 >= 70 (act now), P2 >= 50, P3 >= 30, P4 below.\nThis is decision support: adjust it with your own judgement and document the reason.")

    def make_case(self):
        if not self.last:
            return
        CaseDialog(self.app, {"title": "Triaged alert (%s)" % self.last["priority"], "severity": self.last["severity"],
                              "description": "Triage score %d/100 (%s)\n%s" % (self.last["score"], self.last["priority"], "\n".join(self.last["reasons"])), "source": "Triage Scorer"})


# ----------------------------------------------------------------------------
class IOCPage(Page):
    KEY, TITLE = "ioc", "IOC Toolkit"
    DESC = "Extract indicators from any text, defang/refang them, investigate (DNS, VirusTotal, AbuseIPDB, manual links) and attach them to a case."

    def build(self, body):
        self._items = []
        pw = ttk.PanedWindow(body, orient="horizontal")
        pw.pack(fill="both", expand=True)
        left, right = ttk.Frame(pw), ttk.Frame(pw)
        pw.add(left, weight=1)
        pw.add(right, weight=1)
        ttk.Label(left, text="Paste alert / email / log text:").pack(anchor="w")
        self.t_in = make_text(left, height=10)
        self.t_in.pack(fill="both", expand=True)
        bar = ttk.Frame(left)
        bar.pack(fill="x", pady=4)
        for txt, cmd in (("Extract IOCs", self.extract), ("Defang", lambda: self.transform(core.defang_text)), ("Refang", lambda: self.transform(core.refang)),
                         ("Open file...", self.open_file), ("Clear", lambda: set_text(self.t_in, ""))):
            ttk.Button(bar, text=txt, command=cmd).pack(side="left", padx=2)
        tf, self.tree = make_tree(left, ["Type", "Value"], [80, 380], height=10)
        tf.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        bar2 = ttk.Frame(left)
        bar2.pack(fill="x", pady=4)
        for txt, cmd in (("Copy all", self.copy_all), ("Copy defanged", lambda: self.copy_all(True)), ("Add all to case...", self.add_all_to_case),
                         ("Check vs Threat Intel", self.check_intel)):
            ttk.Button(bar2, text=txt, command=cmd).pack(side="left", padx=2)
        qf = ttk.LabelFrame(right, text="Investigate an IOC", padding=8)
        qf.pack(fill="x")
        for i in range(4):
            qf.columnconfigure(i, weight=1)
        self.v_ioc = tk.StringVar()
        e = ttk.Entry(qf, textvariable=self.v_ioc)
        e.grid(row=0, column=0, columnspan=4, sticky="ew", pady=(0, 6))
        e.bind("<Return>", lambda ev: self.local_info())
        for i, (txt, cmd) in enumerate((("Local info", self.local_info), ("DNS lookup", self.dns), ("VirusTotal (API)", self.vt), ("AbuseIPDB (API)", self.abuse))):
            ttk.Button(qf, text=txt, command=cmd).grid(row=1, column=i, sticky="ew", padx=2, pady=2)
        self.btn_links = ttk.Button(qf, text="Open in browser v", command=self.links_menu)
        self.btn_links.grid(row=2, column=0, columnspan=2, sticky="ew", padx=2, pady=2)
        ttk.Button(qf, text="Copy IOC", command=lambda: self.app.copy(self.v_ioc.get())).grid(row=2, column=2, sticky="ew", padx=2, pady=2)
        ttk.Button(qf, text="Add to case...", command=self.add_one_to_case).grid(row=2, column=3, sticky="ew", padx=2, pady=2)
        ttk.Label(right, text="Result:").pack(anchor="w", pady=(8, 0))
        self.t_out = make_text(right, height=14)
        self.t_out.pack(fill="both", expand=True)
        ttk.Label(right, text="API keys: Settings page. Free VirusTotal keys are limited to 4 requests/minute.", foreground="#555").pack(anchor="w", pady=4)

    def open_file(self):
        path = filedialog.askopenfilename(filetypes=[("Text / log files", "*.txt *.log *.csv *.eml *.json"), ("All files", "*.*")])
        if path:
            try:
                set_text(self.t_in, read_text_file(path))
            except (OSError, ValueError) as e:
                messagebox.showerror("Open file", str(e))

    def extract(self):
        text = get_text(self.t_in)
        if not text.strip():
            self.app.set_status("Nothing to extract - paste some text first")
            return
        res = core.extract_iocs(text)
        self._items = [(t, v) for t, vs in res.items() for v in vs]
        fill_tree(self.tree, self._items)
        self.app.set_status("%d IOC(s) extracted" % len(self._items))

    def transform(self, fn):
        set_text(self.t_in, fn(get_text(self.t_in)))

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if sel:
            self.v_ioc.set(self._items[int(sel[0])][1])

    def set_ioc(self, value):
        self.v_ioc.set(value)
        self.local_info()

    def _ioc(self):
        v = self.v_ioc.get().strip()
        if not v:
            messagebox.showinfo("IOC", "Enter or select an IOC first.")
            return None
        return core.refang(v)

    def show(self, data):
        if isinstance(data, dict):
            data = "\n".join("%-18s %s" % (k + ":", v) for k, v in data.items())
        set_text(self.t_out, data)

    def local_info(self):
        v = self._ioc()
        if not v:
            return
        kind = core.classify_ioc(v)
        lines = ["IOC:   " + v, "Type:  " + kind, "Defanged: " + core.defang_text(v)]
        if kind in ("IPv4", "IPv6"):
            info = core.ip_info(v)
            lines += ["Flags: " + (", ".join(info.get("flags", [])) or "-"), "Public: %s" % info.get("public")]
        if kind in ("MD5", "SHA1", "SHA256"):
            lines.append("Hash type: " + core.identify_hash(v))
        try:
            hits = self.app.intel.sweep(v)
            lines.append("Threat Intel: " + ("MATCH - %s" % "; ".join("%s (TLP:%s, confidence %s, source %s)" % (h["indicator"], h["tlp"], h["confidence"], h["source"] or "-") for h in hits) if hits else "no match in your IOC database"))
        except Exception:
            pass
        links = core.lookup_links(v)
        if links:
            lines += ["", "Manual investigation links:"] + ["  %-16s %s" % (k, u) for k, u in links.items()]
        self.show("\n".join(lines))

    def _bg(self, label, fn):
        self.show(label + " ...")
        self.app.run_bg(fn, self.show, lambda err: self.show("Error: %s" % err))

    def dns(self):
        v = self._ioc()
        if v:
            self._bg("DNS lookup", lambda: core.dns_lookup(v))

    def vt(self):
        v = self._ioc()
        if v:
            key = self.app.settings.get("vt_key", "")
            self._bg("Querying VirusTotal", lambda: core.vt_lookup(v, key))

    def abuse(self):
        v = self._ioc()
        if v:
            key = self.app.settings.get("abuseipdb_key", "")
            self._bg("Querying AbuseIPDB", lambda: core.abuseipdb_lookup(v, key))

    def links_menu(self):
        v = self._ioc()
        if not v:
            return
        links = core.lookup_links(v)
        if not links:
            messagebox.showinfo("Links", "No links available for this IOC type.")
            return
        m = tk.Menu(self, tearoff=0)
        for name, url in links.items():
            m.add_command(label=name, command=lambda u=url: webbrowser.open(u))
        m.tk_popup(self.btn_links.winfo_rootx(), self.btn_links.winfo_rooty() + self.btn_links.winfo_height())

    def copy_all(self, defang=False):
        if self._items:
            vals = [v for _, v in self._items]
            self.app.copy("\n".join(core.defang_text(v) for v in vals) if defang else "\n".join(vals))

    def check_intel(self):
        text = get_text(self.t_in)
        if not text.strip():
            messagebox.showinfo("Threat Intel", "Paste some text first.")
            return
        hits = self.app.intel.sweep(text)
        if not hits:
            self.show("No matches in your threat-intel database (%d indicators)." % self.app.intel.count())
            return
        self.show("MATCHES (%d):\n" % len(hits) + "\n".join("  line %d: %s -> %s [%s, TLP:%s, conf %s]" % (h["line"], h["matched"], h["indicator"], h["type"], h["tlp"], h["confidence"]) for h in hits))

    def add_all_to_case(self):
        if not self._items:
            messagebox.showinfo("IOC", "Extract IOCs first.")
            return
        self.app.append_to_case("iocs", "\n".join("%s: %s" % (t, v) for t, v in self._items), "IOCs added from IOC Toolkit")

    def add_one_to_case(self):
        v = self._ioc()
        if v:
            self.app.append_to_case("iocs", "%s: %s" % (core.classify_ioc(v), v), "IOC added: " + v)


# ----------------------------------------------------------------------------
class LogPage(Page):
    KEY, TITLE = "logs", "Log Analyzer"
    DESC = "SSH auth.log, Apache/Nginx access logs and Windows event text. Detects brute force, success-after-failure, web attacks, scanners and critical Event IDs."
    PREVIEW_LINES = 400

    def build(self, body):
        self._loaded = self._preview = None
        self._findings = []
        self._top_ips = []
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Open log file...", command=self.open_file).pack(side="left", padx=2)
        ttk.Button(bar, text="Clear", command=self.clear).pack(side="left", padx=2)
        ttk.Label(bar, text="Failed-login threshold:").pack(side="left", padx=(12, 2))
        self.v_thr = tk.StringVar(value=str(self.app.settings.get("bf_threshold", 5)))
        ttk.Spinbox(bar, from_=2, to=1000, textvariable=self.v_thr, width=5).pack(side="left")
        ttk.Button(bar, text="Analyze", command=self.analyze).pack(side="left", padx=8)
        self.v_sum = tk.StringVar(value="Open a log file or paste log lines, then press Analyze.")
        ttk.Label(bar, textvariable=self.v_sum, foreground="#555").pack(side="left", padx=8)
        pw = ttk.PanedWindow(body, orient="vertical")
        pw.pack(fill="both", expand=True, pady=6)
        self.t_in = make_text(pw, height=8, wrap="none")
        pw.add(self.t_in, weight=1)
        lower = ttk.PanedWindow(pw, orient="horizontal")
        pw.add(lower, weight=2)
        lf = ttk.Frame(lower)
        lower.add(lf, weight=3)
        ff, self.tree = make_tree(lf, ["Severity", "Finding", "IOC", "MITRE"], [80, 330, 120, 70], height=8)
        ff.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.t_detail = make_text(lf, height=7)
        self.t_detail.pack(fill="both", expand=True, pady=(4, 0))
        rf = ttk.Frame(lower)
        lower.add(rf, weight=1)
        ttk.Label(rf, text="Top source IPs").pack(anchor="w")
        tf, self.ips = make_tree(rf, ["IP", "Count", "Scope"], [110, 55, 90], height=8)
        tf.pack(fill="both", expand=True)
        self.t_extra = make_text(rf, height=6)
        self.t_extra.pack(fill="both", expand=True, pady=(4, 0))
        bb = ttk.Frame(body)
        bb.pack(fill="x")
        for txt, cmd in (("Create case from finding", self.make_case), ("Send IP to IOC Toolkit", self.send_ip), ("Export findings...", self.export),
                         ("Copy findings", lambda: self.app.copy(core.findings_to_text(self._findings)))):
            ttk.Button(bb, text=txt, command=cmd).pack(side="left", padx=2)

    def clear(self):
        self._loaded = self._preview = None
        set_text(self.t_in, "")
        clear_tree(self.tree)
        clear_tree(self.ips)
        set_text(self.t_detail, "")
        set_text(self.t_extra, "")
        self._findings = []

    def load_text(self, text, label):
        self._loaded = text
        lines = text.splitlines()
        self._preview = text if len(lines) <= self.PREVIEW_LINES else "\n".join(lines[:self.PREVIEW_LINES]) + "\n\n# ... preview only (%d of %d lines shown) - the full file is analyzed ..." % (self.PREVIEW_LINES, len(lines))
        set_text(self.t_in, self._preview)
        self.v_sum.set("Loaded %s (%d lines)" % (label, len(lines)))

    def open_file(self):
        path = filedialog.askopenfilename(filetypes=[("Logs", "*.log *.txt *.csv *.json"), ("All files", "*.*")])
        if not path:
            return
        try:
            self.load_text(read_text_file(path), os.path.basename(path))
        except (OSError, ValueError) as e:
            messagebox.showerror("Open log", str(e))

    def _source_text(self):
        cur = get_text(self.t_in)
        return self._loaded if (self._loaded is not None and cur == self._preview) else cur

    def analyze(self):
        text = self._source_text()
        if not text.strip():
            messagebox.showinfo("Log analysis", "Open a log file or paste log lines first.")
            return
        try:
            thr = max(1, int(self.v_thr.get()))
        except ValueError:
            messagebox.showwarning("Log analysis", "Threshold must be a number.")
            return
        self.v_sum.set("Analyzing ...")
        self.app.run_bg(lambda: core.analyze_log(text, thr), self.show_result, lambda e: self.v_sum.set("Error: %s" % e))

    def show_result(self, r):
        self._findings = r["findings"]
        fill_tree(self.tree, findings_rows(self._findings), sev_col=0)
        rows = []
        for ip, cnt in r["top_ips"]:
            info = core.ip_info(ip)
            rows.append((ip, cnt, "invalid" if "error" in info else ("public" if info["public"] else "non-public")))
        fill_tree(self.ips, rows)
        self._top_ips = [ip for ip, _ in r["top_ips"]]
        fmts = ", ".join("%s: %d" % kv for kv in r["formats"].items()) or "none"
        self.v_sum.set("%d lines | %d finding(s) | formats - %s" % (r["lines"], len(self._findings), fmts))
        extra = []
        if r["status_codes"]:
            extra += ["HTTP status codes:"] + ["  %s: %d" % kv for kv in r["status_codes"].items()]
        if r["top_users"]:
            extra += ["Top accounts:"] + ["  %s: %d" % kv for kv in r["top_users"][:8]]
        if r["windows_events"]:
            extra += ["Windows Event IDs:"] + ["  %s: %d" % kv for kv in r["windows_events"].items()]
        set_text(self.t_extra, "\n".join(extra))
        set_text(self.t_detail, "No suspicious patterns found." if not self._findings else "Select a finding to see details.")
        self.app.set_status("Log analysis complete: %d finding(s)" % len(self._findings))

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if sel:
            set_text(self.t_detail, finding_detail(self._findings[int(sel[0])]))

    def make_case(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Log analysis", "Select a finding first.")
            return
        f = self._findings[int(sel[0])]
        t = f["title"].lower()
        case_from_finding(self.app, f, "Log Analyzer", "Brute force" if ("brute" in t or "4625" in t) else "Web attack" if t.startswith("web") else "Other")

    def send_ip(self):
        sel = self.ips.selection()
        ip = self._top_ips[int(sel[0])] if sel else None
        if not ip:
            f = self.tree.selection()
            if f and self._findings[int(f[0])]["ioc"]:
                ip = self._findings[int(f[0])]["ioc"]
        if not ip:
            messagebox.showinfo("Log analysis", "Select an IP (right) or a finding with an IOC.")
            return
        self.app.send_to_ioc(ip)

    def export(self):
        if not self._findings:
            messagebox.showinfo("Export", "Nothing to export - run an analysis first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(core.findings_to_text(self._findings))
            self.app.set_status("Findings exported: %s" % path)


# ----------------------------------------------------------------------------
class EmailPage(Page):
    KEY, TITLE = "email", "Email / Phishing Analyzer"
    DESC = "Open a .eml file: SPF/DKIM/DMARC, header mismatches, lookalike domains, deceptive links, dangerous attachments and a risk score."

    def build(self, body):
        self.result = None
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Button(bar, text="Open .eml file...", command=self.open_file).pack(side="left", padx=2)
        self.v_verdict = tk.StringVar(value="Open an .eml file (Outlook: save the email as .eml).")
        self.lbl = ttk.Label(bar, textvariable=self.v_verdict, font=("Segoe UI", 11, "bold"))
        self.lbl.pack(side="left", padx=12)
        self.nb = ttk.Notebook(body)
        self.nb.pack(fill="both", expand=True, pady=6)
        self.t_head = make_text(self.nb, height=12)
        self.nb.add(self.t_head, text="Headers & authentication")
        ff, self.t_find = make_tree(self.nb, ["Points", "Finding", "Detail"], [60, 260, 420], height=10)
        self.nb.add(ff, text="Findings")
        uf, self.t_urls = make_tree(self.nb, ["Host", "URL", "Link text", "Flags"], [130, 330, 160, 200], height=10)
        self.nb.add(uf, text="URLs")
        af, self.t_att = make_tree(self.nb, ["File name", "Type", "Size", "SHA256", "Flags"], [180, 120, 70, 300, 160], height=10)
        self.nb.add(af, text="Attachments")
        self.t_iocs = make_text(self.nb, height=10)
        self.nb.add(self.t_iocs, text="IOCs")
        self.t_body = make_text(self.nb, height=10)
        self.nb.add(self.t_body, text="Body preview")
        bb = ttk.Frame(body)
        bb.pack(fill="x")
        for txt, cmd in (("Create case", self.make_case), ("Send selected URL / hash to IOC Toolkit", self.send_selected),
                         ("Copy IOCs", lambda: self.app.copy(get_text(self.t_iocs))), ("Response actions >", self.to_response)):
            ttk.Button(bb, text=txt, command=cmd).pack(side="left", padx=2)
        ttk.Label(bb, text="Never click links or open attachments from a suspicious email on your normal machine.", foreground="#a00").pack(side="right")

    def open_file(self):
        path = filedialog.askopenfilename(filetypes=[("Email", "*.eml"), ("All files", "*.*")])
        if not path:
            return
        try:
            r = core.analyze_eml_file(path)
        except (OSError, ValueError) as e:
            messagebox.showerror("Email", str(e))
            return
        self.load_result(r, os.path.basename(path))

    def load_result(self, r, label):
        self.result = r
        self.v_verdict.set("%s  (risk score %d/100)" % (r["verdict"], r["score"]))
        self.lbl.configure(foreground="#b00020" if r["score"] >= 60 else ("#b08900" if r["score"] >= 30 else "#2b8a3e"))
        lines = ["%-14s %s" % (k + ":", v) for k, v in r["headers"].items()]
        lines += ["", "Authentication results:"] + ["  %-6s %s" % (k, v) for k, v in r["auth"].items()]
        lines += ["", "Received chain (newest first):"] + (["  %d. %s" % (i + 1, h[:250]) for i, h in enumerate(r["received"])] or ["  (none)"])
        set_text(self.t_head, "\n".join(lines))
        fill_tree(self.t_find, [(f["points"], f["title"], f["detail"]) for f in r["findings"]])
        fill_tree(self.t_urls, [(u.get("host", ""), u["url"], u["text"], u.get("flags", "")) for u in r["urls"]])
        fill_tree(self.t_att, [(a["name"], a["type"], a["size"], a["sha256"], a["flags"]) for a in r["attachments"]])
        set_text(self.t_iocs, "\n".join("%s: %s" % (t, v) for t, vs in r["iocs"].items() for v in vs))
        set_text(self.t_body, r["body_preview"])
        self.app.set_status("Email analyzed: %s" % label)

    def send_selected(self):
        if not self.result:
            return
        if self.nb.index(self.nb.select()) == 3:
            sa = self.t_att.selection()
            if sa:
                self.app.send_to_ioc(self.result["attachments"][int(sa[0])]["sha256"])
                return
        su = self.t_urls.selection()
        if su:
            self.app.send_to_ioc(self.result["urls"][int(su[0])]["url"])
            return
        messagebox.showinfo("Email", "Select a URL (URLs tab) or an attachment (Attachments tab) first.")

    def to_response(self):
        if not self.result:
            messagebox.showinfo("Email", "Open an email first.")
            return
        self.app.open_response("email", self.result.get("sender", ""), self.result["headers"].get("Subject", ""))

    def make_case(self):
        r = self.result
        if not r:
            messagebox.showinfo("Email", "Open an email first.")
            return
        sev = "High" if r["score"] >= 60 else ("Medium" if r["score"] >= 30 else "Low")
        desc = ["Verdict: %s (score %d/100)" % (r["verdict"], r["score"]), ""]
        desc += ["%s: %s" % (k, v) for k, v in r["headers"].items() if k in ("From", "To", "Reply-To", "Return-Path", "Subject", "Date")]
        desc += ["", "Authentication: " + ", ".join("%s=%s" % kv for kv in r["auth"].items()), "", "Findings:"]
        desc += ["- (%d) %s: %s" % (f["points"], f["title"], f["detail"]) for f in r["findings"]]
        CaseDialog(self.app, {"title": "Phishing email: " + r["headers"].get("Subject", "(no subject)")[:80], "severity": sev, "alert_type": "Phishing",
                              "source": "Email Analyzer", "description": "\n".join(desc), "iocs": get_text(self.t_iocs), "mitre": "T1566"})


# ----------------------------------------------------------------------------
class DecoderPage(Page):
    KEY, TITLE = "decoder", "Decoder"
    DESC = "Base64, PowerShell -EncodedCommand, URL, Hex, Binary, ROT13, HTML. 'Auto-decode' peels nested layers automatically."

    def build(self, body):
        body.rowconfigure(1, weight=1)
        body.rowconfigure(4, weight=1)
        body.columnconfigure(0, weight=1)
        ttk.Label(body, text="Input").grid(row=0, column=0, sticky="w")
        self.d_in = make_text(body, height=8)
        self.d_in.grid(row=1, column=0, sticky="nsew")
        bar = ttk.Frame(body)
        bar.grid(row=2, column=0, sticky="ew", pady=6)
        self.v_tf = tk.StringVar(value=list(core.TRANSFORMS)[0])
        ttk.Combobox(bar, textvariable=self.v_tf, values=list(core.TRANSFORMS), state="readonly", width=24).pack(side="left")
        for txt, cmd in (("Apply", self.apply), ("Auto-decode (nested)", self.auto), ("Output -> Input", self.swap),
                         ("Copy output", lambda: self.app.copy(get_text(self.d_out)))):
            ttk.Button(bar, text=txt, command=cmd).pack(side="left", padx=4)
        ttk.Label(body, text="Output").grid(row=3, column=0, sticky="w")
        self.d_out = make_text(body, height=8)
        self.d_out.grid(row=4, column=0, sticky="nsew")

    def apply(self):
        try:
            set_text(self.d_out, core.TRANSFORMS[self.v_tf.get()](get_text(self.d_in)))
        except ValueError as e:
            set_text(self.d_out, "Error: %s" % e)

    def auto(self):
        out, steps = core.auto_decode(get_text(self.d_in))
        set_text(self.d_out, out)
        self.app.set_status("Auto-decode steps: %s" % (" > ".join(steps) if steps else "nothing to decode"))

    def swap(self):
        set_text(self.d_in, get_text(self.d_out))
        set_text(self.d_out, "")


class HashPage(Page):
    KEY, TITLE = "hashes", "Hash Tools"
    DESC = "MD5 / SHA1 / SHA256 of text or any file, and hash-type identification."

    def build(self, body):
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        body.rowconfigure(4, weight=1)
        ttk.Label(body, text="Text to hash (or a hash to identify)").grid(row=0, column=0, sticky="w")
        self.h_in = make_text(body, height=5)
        self.h_in.grid(row=1, column=0, sticky="nsew")
        bar = ttk.Frame(body)
        bar.grid(row=2, column=0, sticky="ew", pady=6)
        for txt, cmd in (("Hash text", self.hash_text), ("Hash a file...", self.hash_file), ("Identify hash type", self.ident)):
            ttk.Button(bar, text=txt, command=cmd).pack(side="left", padx=2)
        ttk.Label(body, text="Output").grid(row=3, column=0, sticky="w")
        self.h_out = make_text(body, height=8)
        self.h_out.grid(row=4, column=0, sticky="nsew")

    def hash_text(self):
        h = core.hash_text(get_text(self.h_in))
        set_text(self.h_out, "\n".join("%-7s %s" % (k + ":", v) for k, v in h.items()))

    def hash_file(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        set_text(self.h_out, "Hashing ...")
        self.app.run_bg(lambda: core.hash_file(path),
                        lambda h: set_text(self.h_out, "File: %s\nSize: %d bytes\n%s" % (path, h["Size"], "\n".join("%-7s %s" % (k + ":", h[k]) for k in ("MD5", "SHA1", "SHA256")))),
                        lambda e: set_text(self.h_out, "Error: %s" % e))

    def ident(self):
        set_text(self.h_out, core.identify_hash(get_text(self.h_in)))


class TimePage(Page):
    KEY, TITLE = "time", "Timestamp Converter"
    DESC = "Unix epoch (s/ms), Windows FILETIME and ISO dates, all converted to UTC."

    def build(self, body):
        body.columnconfigure(1, weight=1)
        body.rowconfigure(2, weight=1)
        ttk.Label(body, text="Value:").grid(row=0, column=0, sticky="w")
        self.v_ts = tk.StringVar()
        e = ttk.Entry(body, textvariable=self.v_ts)
        e.grid(row=0, column=1, sticky="ew", padx=6)
        e.bind("<Return>", lambda ev: self.convert())
        ttk.Button(body, text="Convert", command=self.convert).grid(row=0, column=2)
        ttk.Button(body, text="Now (UTC)", command=self.now).grid(row=0, column=3, padx=4)
        self.out = make_text(body, height=10)
        self.out.grid(row=2, column=0, columnspan=4, sticky="nsew", pady=8)

    def convert(self):
        try:
            set_text(self.out, "\n".join("%-18s %s" % (k + ":", v) for k, v in core.convert_timestamp(self.v_ts.get())))
        except (ValueError, OverflowError, OSError) as e:
            set_text(self.out, "Error: %s" % e)

    def now(self):
        self.v_ts.set(_dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.convert()


class RegexPage(Page):
    KEY, TITLE = "regex", "Regex Tester"
    DESC = "Test a pattern against sample log text and see every match with positions and groups."

    def build(self, body):
        body.columnconfigure(1, weight=1)
        body.rowconfigure(2, weight=1)
        body.rowconfigure(4, weight=1)
        ttk.Label(body, text="Pattern").grid(row=0, column=0, sticky="w")
        self.v_re = tk.StringVar(value=r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
        e = ttk.Entry(body, textvariable=self.v_re)
        e.grid(row=0, column=1, sticky="ew", padx=6)
        e.bind("<Return>", lambda ev: self.run())
        self.v_icase = tk.BooleanVar(value=True)
        ttk.Checkbutton(body, text="Ignore case", variable=self.v_icase).grid(row=0, column=2)
        ttk.Button(body, text="Find all", command=self.run).grid(row=0, column=3, padx=4)
        ttk.Label(body, text="Text").grid(row=1, column=0, sticky="w")
        self.t_in = make_text(body, height=8)
        self.t_in.grid(row=2, column=0, columnspan=4, sticky="nsew")
        ttk.Label(body, text="Matches").grid(row=3, column=0, sticky="w")
        self.t_out = make_text(body, height=8)
        self.t_out.grid(row=4, column=0, columnspan=4, sticky="nsew")

    def run(self):
        try:
            rx = re.compile(self.v_re.get(), re.I if self.v_icase.get() else 0)
        except re.error as e:
            set_text(self.t_out, "Invalid pattern: %s" % e)
            return
        out = []
        for i, m in enumerate(rx.finditer(get_text(self.t_in))):
            if i >= 2000:
                out.append("... stopped after 2000 matches")
                break
            out.append("%d: [%d-%d] %s%s" % (i + 1, m.start(), m.end(), m.group(0), (" groups=%s" % (m.groups(),)) if m.groups() else ""))
        set_text(self.t_out, "\n".join(out) if out else "No matches")


class CidrPage(Page):
    KEY, TITLE = "cidr", "IP / CIDR Check"
    DESC = "Is this IP private, public or inside one of your ranges?"

    def build(self, body):
        body.columnconfigure(1, weight=1)
        body.rowconfigure(2, weight=1)
        ttk.Label(body, text="IP address").grid(row=0, column=0, sticky="w")
        self.v_ip = tk.StringVar()
        e = ttk.Entry(body, textvariable=self.v_ip)
        e.grid(row=0, column=1, sticky="ew", padx=6)
        e.bind("<Return>", lambda ev: self.check())
        ttk.Button(body, text="Check", command=self.check).grid(row=0, column=2)
        ttk.Label(body, text="CIDR ranges (one per line, e.g. your internal ranges)").grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self.t_cidr = make_text(body, height=6)
        self.t_cidr.grid(row=2, column=0, columnspan=3, sticky="nsew")
        set_text(self.t_cidr, "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16")
        self.out = make_text(body, height=6)
        self.out.grid(row=3, column=0, columnspan=3, sticky="nsew", pady=(8, 0))

    def check(self):
        ip = core.refang(self.v_ip.get())
        info = core.ip_info(ip)
        if "error" in info:
            set_text(self.out, "Error: %s" % info["error"])
            return
        m = core.ip_in_cidrs(ip, get_text(self.t_cidr))
        set_text(self.out, "\n".join(["IP: %s (IPv%d)" % (info["ip"], info["version"]), "Flags: %s" % (", ".join(info["flags"]) or "-"),
                                      "Matches listed ranges: %s" % (", ".join(m) if m else "none")]))


# ----------------------------------------------------------------------------
class EventIdsPage(SearchTablePage):
    KEY, TITLE = "ref_events", "Windows Event IDs"
    DESC = "Searchable reference of security-relevant Windows and Sysmon events and what to check."
    COLUMNS, WIDTHS, ROWS = ["Event ID", "Name", "Category", "What to check"], [80, 260, 140, 560], ref.EVENT_IDS


class LogonTypesPage(SearchTablePage):
    KEY, TITLE = "ref_logon", "Logon Types"
    DESC = "Meaning of the LogonType field in events 4624/4625."
    COLUMNS, WIDTHS, ROWS = ["Type", "Meaning"], [80, 400], sorted(ref.LOGON_TYPES.items(), key=lambda kv: int(kv[0]))


class MitrePage(SearchTablePage):
    KEY, TITLE = "ref_mitre", "MITRE ATT&CK Reference"
    DESC = "Common techniques with a typical detection idea."
    COLUMNS, WIDTHS, ROWS = ["Technique", "Name", "Tactic", "Detection idea"], [90, 240, 170, 520], ref.MITRE


class PortsPage(SearchTablePage):
    KEY, TITLE = "ref_ports", "Common Ports"
    DESC = "Well-known ports and services (and a few attacker favourites)."
    COLUMNS, WIDTHS, ROWS = ["Port", "Service"], [80, 340], sorted(ref.PORTS.items())


class SeverityPage(SearchTablePage):
    KEY, TITLE = "severity", "Severity Guide"
    DESC = "How to choose a severity for a case."
    COLUMNS, WIDTHS, ROWS = ["Severity", "When to use"], [110, 760], ref.SEVERITY_GUIDE


class PlaybooksPage(Page):
    KEY, TITLE = "playbooks", "Playbooks"
    DESC = "Step-by-step response checklists with clear escalation criteria."

    def build(self, body):
        pw = ttk.PanedWindow(body, orient="horizontal")
        pw.pack(fill="both", expand=True)
        self.lb = tk.Listbox(pw, exportselection=False, width=36)
        pw.add(self.lb, weight=1)
        right = ttk.Frame(pw)
        pw.add(right, weight=3)
        self.text = make_text(right, height=20)
        self.text.pack(fill="both", expand=True)
        ttk.Button(right, text="Copy as checklist", command=lambda: self.app.copy(get_text(self.text))).pack(anchor="w", pady=4)
        self.names = list(ref.PLAYBOOKS)
        for n in self.names:
            self.lb.insert("end", n)
        self.lb.bind("<<ListboxSelect>>", self.show)
        self.lb.selection_set(0)
        self.show()

    def show(self, _e=None):
        sel = self.lb.curselection()
        if not sel:
            return
        name = self.names[sel[0]]
        desc, steps, esc = ref.PLAYBOOKS[name]
        set_text(self.text, "\n".join([name, "=" * len(name), desc, ""] + ["[ ] %d. %s" % (i + 1, s) for i, s in enumerate(steps)] + ["", "ESCALATE WHEN: " + esc]))
