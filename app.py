"""SOC Toolkit - main window: icon sidebar (one page per tool) + shared services."""
import queue
import threading
import tkinter as tk
import traceback
from tkinter import filedialog, messagebox, ttk

import core
import events as ev_mod
import intel
from icons import ICONS
from pages_ai import AccuracyPage, AIPage, SettingsPage
from pages_l1 import (CasesPage, CidrPage, DashboardPage, DecoderPage, EmailPage, EventIdsPage, HashPage, IOCPage, LogonTypesPage, LogPage,
                      MitrePage, PlaybooksPage, PortsPage, RegexPage, SeverityPage, TimePage, TriagePage)
from pages_l2 import BeaconPage, DgaPage, LoginsPage, ResponsePage, SigmaPage, TimelinePage
from pages_l3 import DetLabPage, HuntPage, IntelPage, MalwarePage, YaraPage
from ui_common import TextWindow, safe_grab

BG, ACTIVE_BG, HOVER_BG = "#f1f3f5", "#d0ebff", "#e7f5ff"

SECTIONS = [
    ("General", [("dashboard", "Dashboard", DashboardPage)]),
    ("Level 1 - Analyst", [("cases", "Cases", CasesPage), ("triage", "Triage Scorer", TriagePage), ("ioc", "IOC Toolkit", IOCPage),
                           ("logs", "Log Analyzer", LogPage), ("email", "Email / Phishing", EmailPage), ("decoder", "Decoder", DecoderPage),
                           ("hashes", "Hash Tools", HashPage), ("time", "Timestamps", TimePage), ("regex", "Regex Tester", RegexPage),
                           ("cidr", "IP / CIDR Check", CidrPage)]),
    ("Level 2 - Investigation", [("timeline", "Event Timeline", TimelinePage), ("sigma", "Sigma Hunter", SigmaPage), ("beacon", "Beacon Detector", BeaconPage),
                                 ("logins", "Login Anomalies", LoginsPage), ("dga", "DNS / DGA", DgaPage), ("response", "Response Actions", ResponsePage)]),
    ("Level 3 - Hunting & Forensics", [("hunt", "Threat Hunting", HuntPage), ("malware", "Malware Static", MalwarePage), ("yara", "YARA Scanner", YaraPage),
                                       ("intel", "Threat Intel", IntelPage), ("detlab", "Detection Lab", DetLabPage)]),
    ("AI & Quality", [("ai", "AI Assistant", AIPage), ("accuracy", "Accuracy Lab", AccuracyPage)]),
    ("Reference", [("ref_events", "Windows Event IDs", EventIdsPage), ("ref_logon", "Logon Types", LogonTypesPage), ("ref_mitre", "MITRE ATT&CK", MitrePage),
                   ("ref_ports", "Ports", PortsPage), ("playbooks", "Playbooks", PlaybooksPage), ("severity", "Severity Guide", SeverityPage)]),
    ("System", [("settings", "Settings", SettingsPage)]),
]
PAGE_CLASSES = {key: cls for _, items in SECTIONS for key, _, cls in items}
PAGE_TITLES = {key: title for _, items in SECTIONS for key, title, _ in items}


class Sidebar(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app
        self.canvas = tk.Canvas(self, width=212, highlightthickness=0, bg=BG)
        vs = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=vs.set)
        vs.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(self.canvas, bg=BG)
        self.canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.buttons, self.images, self.active = {}, {}, None
        for title, items in SECTIONS:
            tk.Label(inner, text=title.upper(), font=("Segoe UI", 8, "bold"), fg="#868e96", bg=BG, anchor="w").pack(fill="x", padx=12, pady=(12, 3))
            for key, label, _cls in items:
                img = tk.PhotoImage(data=ICONS[key])
                self.images[key] = img
                b = tk.Button(inner, text="  " + label, image=img, compound="left", anchor="w", relief="flat", bd=0, bg=BG, activebackground=ACTIVE_BG,
                              padx=10, pady=4, font=("Segoe UI", 10), cursor="hand2", command=lambda k=key: app.show(k))
                b.pack(fill="x", padx=4, pady=1)
                b.bind("<Enter>", lambda e, k=key: self._hover(k, True))
                b.bind("<Leave>", lambda e, k=key: self._hover(k, False))
                self.buttons[key] = b
        self.bind("<Enter>", lambda e: self._bind_wheel())
        self.bind("<Leave>", lambda e: self._unbind_wheel())

    def _hover(self, key, on):
        if key != self.active:
            self.buttons[key].configure(bg=HOVER_BG if on else BG)

    def _wheel(self, e):
        step = -1 if (getattr(e, "delta", 0) > 0 or getattr(e, "num", 0) == 4) else 1
        self.canvas.yview_scroll(step * 2, "units")

    def _bind_wheel(self):
        for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.canvas.bind_all(ev, self._wheel)

    def _unbind_wheel(self):
        for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.canvas.unbind_all(ev)

    def set_active(self, key):
        self.active = key
        for k, b in self.buttons.items():
            b.configure(bg=ACTIVE_BG if k == key else BG, font=("Segoe UI", 10, "bold" if k == key else "normal"))


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("%s v%s" % (core.APP_NAME, core.APP_VERSION))
        self.geometry("1400x840")
        self.minsize(1100, 680)
        try:
            ttk.Style().theme_use("clam")
        except tk.TclError:
            pass
        self.settings = core.load_settings()
        self.db = core.CaseDB(sla_minutes=self.settings["sla_minutes"])
        self.intel = intel.IntelDB()
        self.events = ev_mod.EventStore()
        self._q = queue.Queue()
        self.status = tk.StringVar(value="Ready")
        self.pages = {}
        self.current = None
        self._menu()
        ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w", padding=(6, 2)).pack(fill="x", side="bottom")
        self.sidebar = Sidebar(self, self)
        self.sidebar.pack(side="left", fill="y")
        self.container = ttk.Frame(self)
        self.container.pack(side="left", fill="both", expand=True)
        self.container.rowconfigure(0, weight=1)
        self.container.columnconfigure(0, weight=1)
        self.bind("<Control-n>", lambda e: self._new_case())
        self.bind("<F5>", lambda e: self._refresh_current())
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.show("dashboard")
        self.after(100, self._poll)

    # ---- navigation
    def page(self, key):
        if key not in PAGE_CLASSES:
            raise KeyError("Unknown page: %s" % key)
        if key not in self.pages:
            inst = PAGE_CLASSES[key](self.container, self)
            inst.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = inst
        return self.pages[key]

    def show(self, key):
        try:
            inst = self.page(key)
        except Exception as e:  # a faulty page must never take the whole application down
            traceback.print_exc()
            messagebox.showerror("Page error", "Could not open '%s':\n%s: %s" % (PAGE_TITLES.get(key, key), type(e).__name__, e))
            return None
        inst.tkraise()
        self.sidebar.set_active(key)
        self.current = key
        self.title("%s - %s" % (core.APP_NAME, PAGE_TITLES.get(key, key)))
        inst.on_show()
        return inst

    def _refresh_current(self):
        if self.current in self.pages:
            self.pages[self.current].on_show()

    def _new_case(self):
        from ui_common import CaseDialog
        CaseDialog(self)

    # ---- menu
    def _menu(self):
        m = tk.Menu(self)
        fm = tk.Menu(m, tearoff=0)
        fm.add_command(label="New case\tCtrl+N", command=self._new_case)
        fm.add_command(label="Export all cases (CSV)...", command=self.export_csv)
        fm.add_separator()
        fm.add_command(label="Exit", command=self.on_close)
        m.add_cascade(label="File", menu=fm)
        hm = tk.Menu(m, tearoff=0)
        hm.add_command(label="Quick guide", command=self.guide)
        hm.add_command(label="About", command=lambda: messagebox.showinfo(
            "About", "%s v%s\nWorkbench for SOC analysts (Level 1, 2 and 3).\nStandard-library Python only." % (core.APP_NAME, core.APP_VERSION)))
        m.add_cascade(label="Help", menu=hm)
        self.config(menu=m)

    def guide(self):
        TextWindow(self, "Quick guide", (
            "WORKFLOW\n"
            "L1: alert arrives -> Cases (New) -> Triage Scorer -> IOC Toolkit / Log Analyzer / Email -> playbook checklist -> verdict -> close or escalate.\n"
            "L2: Event Timeline (load Windows/Sysmon/JSON events) -> Sigma Hunter -> Login Anomalies / Beacon Detector / DNS-DGA -> Response Actions.\n"
            "L3: Threat Hunting (hypotheses) -> Malware Static / YARA -> Threat Intel sweep -> Detection Lab to improve rules.\n"
            "AI Assistant: summaries and drafts. Evidence is redacted, you approve each request, ungrounded IOCs are flagged. Offline summary needs no AI.\n"
            "Accuracy Lab: re-run benchmarks and unit tests.\n\n"
            "TIPS\n- Click table headers to sort.  F5 refreshes the current page, Ctrl+N creates a case.\n"
            "- Tools hand data to each other: 'Send to IOC Toolkit', 'Create case', 'Response actions'.\n"
            "- Data folder: %s\n" % core.config_dir()))

    # ---- shared services
    def set_status(self, msg):
        self.status.set(msg)

    def copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.set_status("Copied to clipboard")

    def export_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="soc_cases", filetypes=[("CSV", "*.csv")])
        if path:
            try:
                n = self.db.export_csv(path)
            except OSError as e:
                messagebox.showerror("Export", str(e))
                return
            self.set_status("Exported %d case(s) to %s" % (n, path))

    def run_bg(self, fn, on_done, on_error=None):
        def worker():
            try:
                self._q.put((on_done, fn()))
            except Exception as e:  # noqa - report any worker error to the user
                self._q.put((on_error or (lambda err: messagebox.showerror("Error", str(err))), e))
        threading.Thread(target=worker, daemon=True).start()

    def _poll(self):
        try:
            while True:
                cb, arg = self._q.get_nowait()
                try:
                    cb(arg)
                except Exception as e:  # noqa
                    traceback.print_exc()
                    messagebox.showerror("Error", "%s: %s" % (type(e).__name__, e))
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def choose_case(self, include_closed=False):
        cases = self.db.list_cases(only_open=not include_closed)
        if not cases:
            messagebox.showinfo("Case", "There are no %scases. Create one first (Ctrl+N)." % ("" if include_closed else "open "))
            return None
        win = tk.Toplevel(self)
        win.title("Choose case")
        win.transient(self)
        var = tk.StringVar()
        cb = ttk.Combobox(win, textvariable=var, values=["#%s [%s] %s" % (c["id"], c["severity"], c["title"][:70]) for c in cases], state="readonly", width=70)
        cb.current(0)
        cb.pack(padx=12, pady=12)
        result = {}

        def ok():
            result["id"] = cases[cb.current()]["id"]
            win.destroy()

        bar = ttk.Frame(win)
        bar.pack(pady=(0, 12))
        ttk.Button(bar, text="OK", command=ok).pack(side="left", padx=4)
        ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="left", padx=4)
        safe_grab(win)
        self.wait_window(win)
        return result.get("id")

    def append_to_case(self, field, text, timeline_note):
        cid = self.choose_case()
        if cid is None:
            return
        c = self.db.get_case(cid)
        old = (c.get(field) or "").rstrip()
        self.db.update_case(cid, self.settings.get("analyst", ""), **{field: (old + "\n" if old else "") + text})
        self.db.add_timeline(cid, timeline_note, self.settings.get("analyst", ""))
        self.after_case_change(cid)
        self.set_status("Added to case #%d" % cid)

    def after_case_change(self, cid=None):
        if "cases" in self.pages:
            self.pages["cases"].refresh(select_id=cid)
            if cid is not None:
                self.pages["cases"].load_case(cid)
        if "dashboard" in self.pages:
            self.pages["dashboard"].refresh()

    def send_to_ioc(self, value):
        page = self.show("ioc")
        if page:
            page.set_ioc(value)

    def open_ai_with_case(self, cid):
        page = self.show("ai")
        if page:
            page.load_case_id(cid)

    def open_response(self, kind, value, subject=""):
        page = self.show("response")
        if page:
            page.set_target(kind, value, subject)

    def apply_settings(self):
        if "ai" in self.pages:
            self.pages["ai"]._update_info()
        if "logs" in self.pages:
            self.pages["logs"].v_thr.set(str(self.settings.get("bf_threshold", 5)))

    def report_callback_exception(self, exc, val, tb):
        traceback.print_exception(exc, val, tb)
        messagebox.showerror("Unexpected error", "%s: %s\n\nThe application keeps running. If this repeats, send the text from the console window." % (exc.__name__, val))

    def on_close(self):
        try:
            self.db.close()
            self.intel.close()
        finally:
            self.destroy()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
