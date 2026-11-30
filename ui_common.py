"""Shared Tkinter helpers, the Page base class and common dialogs."""
import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import core

SEV_COLORS = {"Critical": "#b00020", "High": "#d9480f", "Medium": "#b08900", "Low": "#2b8a3e", "Informational": "#495057"}
MONO = ("Consolas", 10)
MAX_FILE_BYTES = 100 * 1024 * 1024


def make_text(parent, height=8, wrap="word", font=MONO):
    return ScrolledText(parent, height=height, wrap=wrap, font=font, undo=True)


def set_text(widget, text):
    widget.delete("1.0", "end")
    widget.insert("1.0", text)


def get_text(widget):
    return widget.get("1.0", "end-1c")


def make_tree(parent, columns, widths=None, height=10):
    """Returns (frame, tree). Column ids are c0, c1, ...; headings are the given names."""
    frame = ttk.Frame(parent)
    ids = ["c%d" % i for i in range(len(columns))]
    tree = ttk.Treeview(frame, columns=ids, show="headings", height=height, selectmode="browse")
    for i, (cid, name) in enumerate(zip(ids, columns)):
        tree.heading(cid, text=name, command=lambda c=cid: sort_tree(tree, c, False))
        tree.column(cid, width=(widths[i] if widths else 100), anchor="w", stretch=True)
    vs = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    hs = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
    tree.grid(row=0, column=0, sticky="nsew")
    vs.grid(row=0, column=1, sticky="ns")
    hs.grid(row=1, column=0, sticky="ew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    for sev, col in SEV_COLORS.items():
        tree.tag_configure(sev, foreground=col)
    return frame, tree


def sort_tree(tree, col, reverse):
    rows = [(tree.set(k, col), k) for k in tree.get_children("")]

    def key(item):
        v = str(item[0])
        m = re.match(r"^-?\d+(\.\d+)?", v)
        return (0, float(m.group(0)), v.lower()) if m else (1, 0, v.lower())

    rows.sort(key=key, reverse=reverse)
    for i, (_, k) in enumerate(rows):
        tree.move(k, "", i)
    tree.heading(col, command=lambda: sort_tree(tree, col, not reverse))


def clear_tree(tree):
    tree.delete(*tree.get_children())


def fill_tree(tree, rows, sev_col=None):
    """rows: list of tuples. iid = row index (string). Severity column (if given) colours the row."""
    clear_tree(tree)
    for i, r in enumerate(rows):
        tags = (str(r[sev_col]),) if sev_col is not None and str(r[sev_col]) in SEV_COLORS else ()
        tree.insert("", "end", iid=str(i), values=tuple(r), tags=tags)


def labeled(parent, text, factory, row, col=0, colspan=1, sticky="ew"):
    ttk.Label(parent, text=text).grid(row=row, column=col, sticky="w", padx=(0, 6), pady=3)
    w = factory(parent)
    w.grid(row=row, column=col + 1, columnspan=colspan, sticky=sticky, pady=3)
    return w


def read_text_file(path):
    if os.path.getsize(path) > MAX_FILE_BYTES:
        raise ValueError("File is larger than %d MB" % (MAX_FILE_BYTES // 1024 // 1024))
    with open(path, "rb") as f:
        data = f.read()
    for enc in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, UnicodeError):
            continue
    return data.decode("utf-8", "replace")


def read_bytes_file(path, limit=MAX_FILE_BYTES):
    if os.path.getsize(path) > limit:
        raise ValueError("File is larger than %d MB" % (limit // 1024 // 1024))
    with open(path, "rb") as f:
        return f.read()


def safe_grab(win):
    """Make a dialog modal; ignore platforms where grabbing before it is visible fails."""
    try:
        win.wait_visibility()
        win.grab_set()
    except tk.TclError:
        pass


class Page(ttk.Frame):
    """Base class for every tool page. Subclasses set TITLE/DESC and build their widgets in build()."""
    KEY = ""
    TITLE = ""
    DESC = ""

    def __init__(self, parent, app):
        super().__init__(parent, padding=(14, 10))
        self.app = app
        head = ttk.Frame(self)
        head.pack(fill="x", pady=(0, 8))
        ttk.Label(head, text=self.TITLE, font=("Segoe UI", 16, "bold")).pack(anchor="w")
        if self.DESC:
            ttk.Label(head, text=self.DESC, foreground="#555", wraplength=980, justify="left").pack(anchor="w")
        ttk.Separator(self, orient="horizontal").pack(fill="x", pady=(0, 8))
        self.body = ttk.Frame(self)
        self.body.pack(fill="both", expand=True)
        self.build(self.body)

    def build(self, body):
        raise NotImplementedError

    def on_show(self):
        pass


class SearchTablePage(Page):
    """Generic searchable reference table (Event IDs, MITRE, ports, ...)."""
    COLUMNS = []
    WIDTHS = []
    ROWS = []

    def build(self, body):
        bar = ttk.Frame(body)
        bar.pack(fill="x")
        ttk.Label(bar, text="Filter:").pack(side="left")
        self.v = tk.StringVar()
        ttk.Entry(bar, textvariable=self.v, width=40).pack(side="left", padx=6)
        self.lbl = tk.StringVar()
        ttk.Label(bar, textvariable=self.lbl, foreground="#555").pack(side="left", padx=10)
        tf, self.tree = make_tree(body, self.COLUMNS, self.WIDTHS, height=20)
        tf.pack(fill="both", expand=True, pady=6)
        self.rows = [tuple(str(x) for x in r) for r in self.ROWS]
        self.v.trace_add("write", lambda *a: self.fill())
        self.fill()

    def fill(self):
        q = self.v.get().strip().lower()
        shown = [r for r in self.rows if not q or any(q in c.lower() for c in r)]
        fill_tree(self.tree, shown)
        self.lbl.set("%d of %d" % (len(shown), len(self.rows)))


class CaseDialog(tk.Toplevel):
    def __init__(self, app, prefill=None):
        super().__init__(app)
        self.app = app
        self.title("New case")
        self.transient(app)
        p = prefill or {}
        f = ttk.Frame(self, padding=12)
        f.pack(fill="both", expand=True)
        f.columnconfigure(1, weight=1)
        self.v_title = tk.StringVar(value=p.get("title", ""))
        self.v_sev = tk.StringVar(value=p.get("severity", "Medium"))
        self.v_type = tk.StringVar(value=p.get("alert_type", "Other"))
        self.v_source = tk.StringVar(value=p.get("source", ""))
        self.v_assignee = tk.StringVar(value=p.get("assignee", app.settings.get("analyst", "")))
        self.v_mitre = tk.StringVar(value=p.get("mitre", ""))
        labeled(f, "Title *", lambda m: ttk.Entry(m, textvariable=self.v_title, width=70), 0)
        labeled(f, "Severity", lambda m: ttk.Combobox(m, textvariable=self.v_sev, values=core.SEVERITIES, state="readonly"), 1)
        labeled(f, "Alert type", lambda m: ttk.Combobox(m, textvariable=self.v_type, values=core.ALERT_TYPES, state="readonly"), 2)
        labeled(f, "Source", lambda m: ttk.Entry(m, textvariable=self.v_source), 3)
        labeled(f, "Assignee", lambda m: ttk.Entry(m, textvariable=self.v_assignee), 4)
        labeled(f, "MITRE ATT&CK", lambda m: ttk.Entry(m, textvariable=self.v_mitre), 5)
        ttk.Label(f, text="Description").grid(row=6, column=0, sticky="nw")
        self.t_desc = make_text(f, height=7)
        self.t_desc.grid(row=6, column=1, sticky="nsew", pady=3)
        set_text(self.t_desc, p.get("description", ""))
        ttk.Label(f, text="IOCs").grid(row=7, column=0, sticky="nw")
        self.t_iocs = make_text(f, height=4)
        self.t_iocs.grid(row=7, column=1, sticky="nsew", pady=3)
        set_text(self.t_iocs, p.get("iocs", ""))
        f.rowconfigure(6, weight=1)
        btns = ttk.Frame(f)
        btns.grid(row=8, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(btns, text="Create case", command=self.create).pack(side="left", padx=4)
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="left")
        self.bind("<Escape>", lambda e: self.destroy())
        safe_grab(self)

    def create(self):
        try:
            cid = self.app.db.create_case(
                self.v_title.get(), self.v_sev.get(), self.v_type.get(), self.v_source.get(), self.v_assignee.get(),
                get_text(self.t_desc), get_text(self.t_iocs), self.v_mitre.get(), self.app.settings.get("analyst", ""))
        except ValueError as e:
            messagebox.showwarning("New case", str(e), parent=self)
            return
        self.destroy()
        self.app.after_case_change(cid)
        self.app.set_status("Case #%d created" % cid)


class TextWindow(tk.Toplevel):
    def __init__(self, app, title, text):
        super().__init__(app)
        self.title(title)
        self.geometry("780x540")
        bar = ttk.Frame(self, padding=6)
        bar.pack(fill="x")
        self.t = make_text(self, height=20)
        self.t.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        set_text(self.t, text)
        ttk.Button(bar, text="Copy", command=lambda: app.copy(get_text(self.t))).pack(side="left", padx=3)
        ttk.Button(bar, text="Save as...", command=self.save).pack(side="left", padx=3)
        ttk.Button(bar, text="Close", command=self.destroy).pack(side="right")

    def save(self):
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".txt", filetypes=[("Text", "*.txt"), ("All files", "*.*")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(get_text(self.t))


def findings_rows(findings):
    return [(f["severity"], f["title"], f.get("ioc") or "-", f.get("mitre") or "-") for f in findings]


def finding_detail(f):
    return "[%s] %s\nMITRE: %s\nIOC/Host: %s\n\n%s\n\nEvidence:\n%s" % (
        f["severity"], f["title"], f.get("mitre") or "-", f.get("ioc") or "-", f["detail"], "\n".join(f.get("evidence", [])) or "-")


def case_from_finding(app, f, source, alert_type="Other"):
    from ui_common import CaseDialog as _CD
    desc = "%s\n\n%s\n\nEvidence:\n%s" % (f["title"], f["detail"], "\n".join(f.get("evidence", [])))
    _CD(app, {"title": f["title"] + (" - " + f["ioc"] if f.get("ioc") else ""), "severity": f["severity"], "alert_type": alert_type,
              "source": source, "description": desc, "iocs": f.get("ioc", ""), "mitre": f.get("mitre", "")})
