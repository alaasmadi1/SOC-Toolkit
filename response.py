"""Response-action command generator. Generates TEXT only (never executes). All inputs are strictly validated
so generated commands cannot be hijacked by crafted values."""
import ipaddress
import re


def _need(rx, value, label):
    value = (value or "").strip()
    if not re.fullmatch(rx, value):
        raise ValueError("Invalid %s: %r" % (label, value))
    return value


def _ip(v):
    try:
        return str(ipaddress.ip_address((v or "").strip()))
    except ValueError:
        raise ValueError("Invalid IP address: %r" % v)


def _a(title, platform, command, risk="low", note=""):
    return {"title": title, "platform": platform, "command": command, "risk": risk, "note": note}


def build_actions(kind, value, subject=""):
    k = kind.lower()
    if k == "ip":
        ip = _ip(value)
        return [
            _a("Block inbound/outbound (Windows Firewall)", "Windows (admin)",
               'netsh advfirewall firewall add rule name="SOC Block %s" dir=in action=block remoteip=%s\nnetsh advfirewall firewall add rule name="SOC Block %s OUT" dir=out action=block remoteip=%s' % (ip, ip, ip, ip),
               "low", "Prefer blocking at the perimeter firewall/proxy; document the ticket ID in the rule name."),
            _a("Block with iptables", "Linux (root)", "iptables -I INPUT -s %s -j DROP\niptables -I OUTPUT -d %s -j DROP" % (ip, ip), "low"),
            _a("Block with ufw", "Linux (root)", "ufw deny from %s to any" % ip, "low"),
            _a("Find connections to this IP", "Windows", "netstat -ano | findstr %s" % ip, "low"),
        ]
    if k == "user":
        u = _need(r"[A-Za-z0-9._@\\-]{1,64}", value, "username")
        return [
            _a("Disable AD account", "PowerShell (AD module)", 'Disable-ADAccount -Identity "%s"' % u, "high", "Needs approval for privileged or service accounts."),
            _a("Revoke Entra ID / M365 sessions", "PowerShell (Microsoft Graph)", 'Revoke-MgUserSignInSession -UserId "%s"' % u, "high", "Forces re-authentication everywhere."),
            _a("Reset password (interactive)", "PowerShell (AD module)", 'Set-ADAccountPassword -Identity "%s" -Reset -NewPassword (Read-Host -AsSecureString "New password")' % u, "high"),
            _a("Lock Linux account and kill sessions", "Linux (root)", "usermod -L %s\npkill -KILL -u %s" % (u, u), "high"),
            _a("Recent logons for the account", "PowerShell", 'Get-WinEvent -FilterHashtable @{LogName="Security";Id=4624,4625} -MaxEvents 500 | Where-Object { $_.Message -match "%s" } | Select TimeCreated,Id' % re.escape(u).replace("\\", "\\\\"), "low"),
        ]
    if k == "host":
        h = _need(r"[A-Za-z0-9.-]{1,63}", value, "hostname")
        return [
            _a("Collect volatile triage data", "PowerShell (on %s)" % h,
               "Get-Process | Sort CPU -desc | Select -First 30 | Format-Table -Auto\nnetstat -ano\nschtasks /query /fo LIST /v\nreg query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\nGet-WinEvent -LogName Security -MaxEvents 200", "low",
               "Collect BEFORE isolating or rebooting; save output with timestamps."),
            _a("Isolate host (Microsoft Defender for Endpoint)", "MDE portal / API", "Device page for %s > ... > Isolate device (Full)" % h, "high", "Requires approval; confirm the host is not a critical server."),
            _a("Local network cut-off (last resort)", "Windows (admin, on host)", "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound", "high",
               "WARNING: also cuts your remote session. Use EDR isolation when available."),
        ]
    if k == "hash":
        h = _need(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", value, "hash").lower()
        alg = {32: "MD5", 40: "SHA1", 64: "SHA256"}[len(h)]
        return [
            _a("Hunt this file hash on a Windows host", "PowerShell", "Get-ChildItem C:\\ -Recurse -File -ErrorAction SilentlyContinue | Get-FileHash -Algorithm %s | Where-Object Hash -eq '%s'" % (alg, h.upper()), "low", "Slow; scope to user profile and temp folders first."),
            _a("Hunt this file hash on Linux", "Linux", "find / -xdev -type f -exec %ssum {} + 2>/dev/null | grep -i %s" % (alg.lower().replace("sha256", "sha256"), h), "low"),
            _a("Block hash (EDR indicator)", "MDE / EDR console", "Add file hash indicator %s (%s) with action Block & remediate" % (h, alg), "high", "Done in the EDR console; needs approval."),
        ]
    if k == "domain":
        d = _need(r"(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}", value, "domain").lower()
        return [
            _a("DNS sinkhole zone (Windows DNS)", "PowerShell (DNS server)", 'Add-DnsServerPrimaryZone -Name "%s" -ZoneFile "%s.dns"' % (d, d), "high", "Resolves the domain to nothing internally; confirm no business use."),
            _a("Hosts file block (single machine)", "Windows (admin)", 'Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts "0.0.0.0 %s"' % d, "low"),
            _a("Search proxy/DNS logs", "Generic", "Search last 30 days of DNS/proxy logs for %s and *.%s; list the internal clients." % (d, d), "low"),
        ]
    if k == "process":
        pid = _need(r"\d{1,7}", value, "PID")
        return [_a("Terminate process", "Windows (admin)", "taskkill /PID %s /F" % pid, "high", "Dump memory first if forensics is needed."),
                _a("Terminate process", "PowerShell", "Stop-Process -Id %s -Force" % pid, "high")]
    if k == "email":
        sender = _need(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value, "sender address").lower()
        subj = re.sub(r"[^\w .,:/-]", "", subject or "")[:100]
        q = "from:%s" % sender + (' AND subject:\\"%s\\"' % subj if subj else "")
        return [
            _a("Search mailboxes (Exchange Online / Purview)", "PowerShell (Compliance)", 'New-ComplianceSearch -Name "SOC-Phish-Search" -ExchangeLocation All -ContentMatchQuery "%s"\nStart-ComplianceSearch -Identity "SOC-Phish-Search"' % q, "low"),
            _a("Purge matching mail (after reviewing hit count)", "PowerShell (Compliance)", 'New-ComplianceSearchAction -SearchName "SOC-Phish-Search" -Purge -PurgeType SoftDelete', "high", "Review the search results first; needs approval."),
            _a("Block sender at the mail gateway", "Mail gateway", "Add %s to the tenant block list" % sender, "low"),
        ]
    raise ValueError("Unknown action kind: %s" % kind)


KINDS = ["ip", "user", "host", "hash", "domain", "process", "email"]
