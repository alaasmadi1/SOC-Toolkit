"""Accuracy lab: runs every labelled benchmark and returns rows for the UI.
All datasets are small and SELF-AUTHORED, so treat the numbers as regression indicators, not as real-world accuracy."""
import random

import analytics
import bench_email
import bench_web
import detlab

DICT_DGA = ["greenapplehouse.com", "bluemountainriver.net", "happytreefriend.org", "quietwindowstone.com", "redbirdsunday.net",
            "oldbridgemarket.com", "softcloudgarden.org", "brightlakeshore.net", "silentforestpath.com", "goldenfieldwater.org"]
LEGIT = ("google.com facebook.com wikipedia.org amazon.com microsoft.com github.com stackoverflow.com netflix.com linkedin.com "
         "twitter.com instagram.com youtube.com cloudflare.com mozilla.org apple.com adobe.com dropbox.com spotify.com reddit.com "
         "bbc.co.uk nytimes.com cnn.com paypal.com ebay.com walmart.com salesforce.com oracle.com ibm.com intel.com samsung.com "
         "zoom.us slack.com atlassian.com python.org docker.com kubernetes.io openai.com anthropic.com wordpress.org medium.com").split()


def _row(name, n_pos, n_neg, tp, fp, fn, tn, note=""):
    prec = 100.0 * tp / (tp + fp) if tp + fp else 0.0
    rec = 100.0 * tp / (tp + fn) if tp + fn else 0.0
    fpr = 100.0 * fp / (fp + tn) if fp + tn else 0.0
    return {"name": name, "positives": n_pos, "negatives": n_neg, "precision": round(prec, 1), "recall": round(rec, 1), "fpr": round(fpr, 1), "note": note}


def run_all():
    rows = []
    o, _, _ = bench_web.run()
    rows.append(_row("Web attacks - DEV set", o["n_attack"], o["n_benign"], o["tp"], o["fp"], o["fn"], o["tn"], "rules were tuned on this set (optimistic)"))
    o, _, _ = bench_web.run(bench_web.HOLD_ATTACK, bench_web.HOLD_BENIGN)
    rows.append(_row("Web attacks - HOLDOUT set", o["n_attack"], o["n_benign"], o["tp"], o["fp"], o["fn"], o["tn"], "not used for tuning (more honest)"))
    o, _ = bench_email.run()
    rows.append(_row("Phishing emails", 10, 10, o["tp"], o["fp"], o["fn"], o["tn"], "tuned on same 20 emails (optimistic)"))
    rnd = random.Random(11)
    dga = ["".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rnd.randint(10, 18))) + ".com" for _ in range(40)]
    tp = sum(analytics.dga_score(d)["score"] >= 50 for d in dga)
    fp = sum(analytics.dga_score(d)["score"] >= 50 for d in LEGIT)
    rows.append(_row("DGA - random strings", len(dga), len(LEGIT), tp, fp, len(dga) - tp, len(LEGIT) - fp, "synthetic random DGAs (easy class)"))
    tp = sum(analytics.dga_score(d)["score"] >= 50 for d in DICT_DGA)
    rows.append(_row("DGA - dictionary-word", len(DICT_DGA), len(LEGIT), tp, fp, len(DICT_DGA) - tp, len(LEGIT) - fp, "KNOWN WEAKNESS of entropy heuristics"))
    pack = detlab.run_pack_tests()
    tp = sum(r["tp"] for r in pack); fn = sum(r["fn"] for r in pack); fp = sum(r["fp"] for r in pack); tn = sum(r["tn"] for r in pack)
    rows.append(_row("Sigma rule pack self-tests (%d rules)" % len(pack), tp + fn, tn + fp, tp, fp, fn, tn, "one positive + one negative event per rule"))
    # beaconing synthetic
    r2 = random.Random(2)
    conns, truth = [], set()
    for i in range(10):
        t = 1700000000.0
        for _ in range(40):
            t += 60 * (1 + i % 3) + r2.uniform(-3, 3)
            conns.append((t, "10.0.0.%d" % (i + 1), "203.0.113.%d" % (i + 1), "443"))
        truth.add("10.0.0.%d" % (i + 1))
    for i in range(30):
        t = 1700000000.0
        for _ in range(r2.randint(20, 60)):
            t += r2.expovariate(1 / 40.0)
            conns.append((t, "10.1.0.%d" % (i + 1), "198.51.100.%d" % (i + 1), "443"))
    flagged = {r["src"] for r in analytics.beacon_analysis(conns) if r["flag"]}
    tp = len(flagged & truth); fp = len(flagged - truth)
    rows.append(_row("Beaconing (synthetic jittered)", 10, 30, tp, fp, 10 - tp, 30 - fp, "synthetic traffic; real C2 with large jitter is harder"))
    return rows
