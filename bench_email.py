"""Labeled mini-benchmark for the phishing scorer (self-authored). Run: python dev/bench_email.py"""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import core

def mk(frm, to="me@corp.com", subj="Hello", body="hi", html=None, auth="spf=pass; dkim=pass; dmarc=pass", rp=None, rt=None, att=None):
    h = ["From: %s" % frm, "To: %s" % to, "Subject: %s" % subj, "Authentication-Results: mx.corp.com; %s" % auth]
    if rp: h.append("Return-Path: <%s>" % rp)
    if rt: h.append("Reply-To: %s" % rt)
    h += ["MIME-Version: 1.0", 'Content-Type: multipart/mixed; boundary="B"', "", "--B"]
    if html:
        h += ['Content-Type: text/html; charset="utf-8"', "", html]
    else:
        h += ['Content-Type: text/plain; charset="utf-8"', "", body]
    if att:
        h += ["--B", 'Content-Type: application/octet-stream; name="%s"' % att, 'Content-Disposition: attachment; filename="%s"' % att,
              "Content-Transfer-Encoding: base64", "", "QUJD"]
    h.append("--B--")
    return "\r\n".join(h).encode()

LEGIT = [
 mk("Alice <alice@corp.com>", subj="Lunch?", body="Lunch at noon?"),
 mk("Bob <bob@corp.com>", subj="Q3 report", body="Report attached", att="Q3_report.xlsx"),
 mk("GitHub <noreply@github.com>", subj="[repo] PR merged", html='<p>See <a href="https://github.com/org/repo/pull/12">https://github.com/org/repo/pull/12</a></p>'),
 mk("Brand News <news@brand.com>", subj="Weekly deals", html='<p><a href="https://click.esp-mail.com/t/abc">Read more</a></p>', rp="bounce@mail.esp-mail.com"),
 mk("Brand News <news@brand.com>", subj="Big sale", html='<p>Shop now: <a href="https://click.esp-mail.com/t/xyz">www.brand.com/sale</a></p>', rp="bounce@mail.esp-mail.com"),
 mk("HR <hr@corp.com>", subj="Policy update - action required", body="Please review the new policy. This is urgent and must be done within 24 hours.", auth="spf=pass; dkim=pass; dmarc=pass"),
 mk("Dropbox <no-reply@dropbox.com>", subj="File shared", html='<a href="https://www.dropbox.com/s/abc/file.pdf">Open file</a>'),
 mk("Carol <carol@partner.org>", subj="Invoice 1042", body="Invoice attached", att="invoice_1042.pdf", auth="spf=pass; dkim=pass; dmarc=pass"),
 mk("IT Helpdesk <helpdesk@corp.com>", subj="Maintenance window", body="Maintenance tonight. See https://intranet.corp.com/maint"),
 mk("Newsletter <hello@substack.com>", subj="New post", html='<a href="https://substack.com/redirect/xyz">Read online</a>', rt="author@substack.com", auth="spf=pass; dkim=pass; dmarc=pass"),
]
PHISH = [
 mk('"PayPal" <service@paypa1-secure.com>', subj="Your account is limited - verify your account", html='<a href="http://paypa1-secure.com/login">https://www.paypal.com/signin</a>', auth="spf=fail; dkim=none; dmarc=fail"),
 mk("Microsoft 365 <no-reply@m1crosoft-support.net>", subj="Password expires in 24 hours", html='<a href="https://bit.ly/3abcdef">Keep my password</a>', auth="spf=softfail; dkim=none; dmarc=fail"),
 mk("CEO <ceo.office@gmail-mail.com>", subj="Quick favor", body="Are you available? I need you to buy gift cards urgently.", rt="ceo.private@outlook.com", auth="spf=pass; dkim=none; dmarc=none"),
 mk("DHL <info@dhl-delivery.top>", subj="Package on hold", html='<a href="http://185.220.101.5/track.php">Track package</a>', auth="spf=fail; dkim=none; dmarc=fail"),
 mk("Accounts <accounts@vendor-pay.co>", subj="Invoice overdue", body="See attached invoice immediately.", att="Invoice_8841.pdf.exe", auth="spf=pass; dkim=pass; dmarc=pass"),
 mk("Docs <share@docs-shared.xyz>", subj="Document shared with you", body="Open the macro document, enable content", att="Contract.docm", auth="spf=pass; dkim=none; dmarc=none"),
 mk("Bank Alert <alert@secure-bank-login.com>", subj="Unusual activity - confirm your identity", html='<a href="https://secure-bank-login.com/verify">Confirm identity</a>', auth="spf=pass; dkim=pass; dmarc=pass"),
 mk("IT Support <it-support@corp-helpdesk.co>", subj="Mailbox full", body="Click here to increase quota: http://corp-helpdesk.co/quota", auth="spf=pass; dkim=pass; dmarc=pass"),
 mk("HR <hr@corp.com>", subj="Salary revision", body="Please review attached sheet.", att="salary.zip", rp="x@evil.top", auth="spf=fail; dkim=none; dmarc=fail"),
 mk("Support <support@netflix.com>", subj="Payment failed - update your payment", html='<a href="http://netfl1x-billing.com/pay">www.netflix.com/billing</a>', auth="spf=pass; dkim=none; dmarc=none"),
]
def run():
    tp=fp=fn=tn=0; rows=[]
    for label, items in ((0,LEGIT),(1,PHISH)):
        for e in items:
            r = core.analyze_eml_bytes(e)
            flagged = r["verdict"] != "Low risk"
            subj = [l for l in e.decode().splitlines() if l.startswith("Subject:")][0][9:]
            rows.append((label, subj, r["score"], r["verdict"]))
            if label and flagged: tp+=1
            elif label: fn+=1
            elif flagged: fp+=1
            else: tn+=1
    prec = tp/(tp+fp) if tp+fp else 0; rec = tp/(tp+fn)
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=round(100*prec,1),recall=round(100*rec,1)), rows
if __name__ == "__main__":
    o, rows = run(); print(json.dumps(o))
    for r in rows: print(("PHISH " if r[0] else "legit "), r[2], r[3], "|", r[1])
