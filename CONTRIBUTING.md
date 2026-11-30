# Contributing

Before submitting changes, obtain the repository owner's permission where required. No open-source license has been selected.

Use Python with Tkinter, keep runtime dependencies minimal, and add regression tests for changes to parsing, detection or storage. Use synthetic or sanitized fixtures only.

Run `python -m unittest discover -s tests`, `python dev/lint_names.py` and `python dev/smoke_gui.py` from the repository root. For GUI changes, also test with real Tkinter on a graphical desktop.

Describe the change, test results and known limitations in your pull request. Report sensitive vulnerabilities privately as described in SECURITY.md.
