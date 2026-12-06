#!/usr/bin/env python3
"""Parse feeds + KEV, filter strict 24h UTC for news, pull KEV additions in 72h."""
import json
import re
import os
from datetime import datetime, timedelta, timezone
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

NOW = datetime.now(timezone.utc)
CUTOFF_24H = NOW - timedelta(hours=24)
CUTOFF_48H = NOW - timedelta(hours=48)
CUTOFF_72H = NOW - timedelta(hours=72)

FEED_DIR = os.environ.get("FEED_DIR", "./feeds")

IAM_KEYWORDS = [
    "entra", "azure ad", "azuread", "okta", "auth0", "ping identity", "pingone",
    "pingid", "pingidm", "pingfederate", "pingaccess", "duo security", "duo mfa",
    "onelogin", "keycloak", "jumpcloud",
    "active directory", "kerberos", "ntlm", "adfs", "intune",
    "defender for identity", "conditional access", "microsoft 365", "m365",
    "sharepoint", "exchange online", "exchange server", "microsoft teams",
    "graph api", "copilot", "microsoft copilot", "windows server",
    "domain controller", "sccm", "wsus", "mscep", "azure api management", "apim",
    "saviynt", "sailpoint", "cyberark", "beyondtrust", "delinea", "thycotic",
    "identity governance", "iga", "pam", "privileged access",
    "oauth", "saml", "oidc", "openid connect", "scim", "mfa", "multi-factor",
    "multifactor", "two-factor", "2fa", "fido2", "passkey", "passkeys",
    "webauthn", "device code", "device-code", "aitm", "adversary-in-the-middle",
    "adversary in the middle", "evilginx", "phishlet", "phishlets",
    "session hijack", "cookie theft", "cookie hijack", "token theft",
    "token hijack", "refresh token", "token replay", "pass-the-cookie",
    "pass the cookie", "pass-the-hash", "pass the hash", "golden ticket",
    "silver ticket", "kerberoast", "dcsync", "diamond ticket",
    "aws iam", "aws sts", "gcp iam", "azure rbac", "service principal",
    "workload identity", "managed identity", "assume role", "assume-role",
    "iam role", "iam policy", "iam user", "access key", "cloud iam",
    "agent identity", "agentic", "ai agent", "mcp server",
    "model context protocol", "prompt injection",
    "oauth app", "consent phishing", "illicit consent", "app consent",
    "credential", "credentials", "login", "sign-in", "sign in", "logon",
    "identity", "authentication", "authorization", "auth bypass",
    "account takeover", "ato", "privilege escalation", "sso", "single sign",
    "lateral movement",
]
WEAK_ONLY = {"credential", "credentials", "login", "sign-in", "sign in", "logon",
             "identity", "authentication", "authorization", "mfa", "sso",
             "privilege escalation", "lateral movement", "account takeover", "ato"}
STRONG = {
    "entra", "azure ad", "azuread", "okta", "auth0", "ping identity", "pingone",
    "pingid", "pingidm", "pingfederate", "pingaccess", "duo security", "duo mfa",
    "onelogin", "keycloak", "jumpcloud",
    "active directory", "kerberos", "ntlm", "adfs", "defender for identity",
    "conditional access", "saviynt", "sailpoint", "cyberark", "beyondtrust",
    "delinea", "thycotic", "iga", "pam", "oauth", "saml", "oidc", "scim",
    "fido2", "passkey", "passkeys", "webauthn", "aitm", "evilginx", "phishlet",
    "cookie theft", "token theft", "token hijack", "refresh token",
    "token replay", "pass-the-cookie", "pass-the-hash", "golden ticket",
    "silver ticket", "kerberoast", "dcsync", "aws iam", "aws sts", "gcp iam",
    "azure rbac", "service principal", "workload identity", "managed identity",
    "agent identity", "mcp server", "model context protocol", "prompt injection",
    "consent phishing", "illicit consent", "app consent", "oauth app",
    "device code", "domain controller", "intune", "sharepoint",
    "exchange online", "exchange server", "adversary-in-the-middle",
    "adversary in the middle", "multi-factor", "multifactor", "two-factor",
    "2fa", "passwordless", "identity governance", "privileged access",
    "microsoft 365", "m365", "graph api", "azure api management", "apim",
}
MS_STACK = {"entra", "azure ad", "azuread", "active directory", "adfs",
            "conditional access", "defender for identity", "microsoft 365",
            "m365", "sharepoint", "exchange online", "exchange server",
            "intune", "copilot", "teams", "graph api", "windows server",
            "domain controller", "azure api management", "apim"}
IGA_STACK = {"saviynt", "sailpoint", "cyberark", "beyondtrust", "delinea",
             "thycotic", "iga", "pam", "identity governance"}
CLOUD_IAM = {"aws iam", "aws sts", "gcp iam", "azure rbac", "service principal",
             "workload identity", "managed identity", "assume role"}
AGENTIC = {"agent identity", "mcp server", "model context protocol",
           "prompt injection", "ai agent", "agentic", "copilot"}
EXPLOIT_WORDS = ["actively exploited", "active exploitation", "exploited in the wild",
                 "in-the-wild exploitation", "zero-day", "zero day", "0-day",
                 "being exploited", "under active attack", "mass exploitation",
                 "in the wild"]
CRITICAL_WORDS = ["critical", "cvss 9", "cvss 10", "cvss:9", "cvss:10",
                  "cvss score 9", "cvss score 10", "9.8", "9.9", "10.0"]


def strip_html(s):
    if not s:
        return ""
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"&nbsp;", " ", s)
    s = re.sub(r"&amp;", "&", s)
    s = re.sub(r"&lt;", "<", s)
    s = re.sub(r"&gt;", ">", s)
    s = re.sub(r"&quot;", '"', s)
    s = re.sub(r"&#39;", "'", s)
    s = re.sub(r"\s+", " ", s)
    return s.strip()


def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        d = parsedate_to_datetime(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc)
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ",
                "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S.%fZ",
                "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
        try:
            d = datetime.strptime(s, fmt)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.astimezone(timezone.utc)
        except ValueError:
            continue
    try:
        s2 = s.replace("Z", "+00:00")
        d = datetime.fromisoformat(s2)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc)
    except Exception:
        return None


def parse_rss_atom(path, source_name):
    items = []
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return items
    root = tree.getroot()

    def nstag(el):
        return el.tag.split("}", 1)[-1] if "}" in el.tag else el.tag

    rss_items = [el for el in root.iter() if nstag(el) == "item"]
    atom_entries = [el for el in root.iter() if nstag(el) == "entry"]

    if rss_items:
        for it in rss_items:
            title = link = pub = summary = ""
            for c in it:
                t = nstag(c)
                if t == "title":
                    title = (c.text or "").strip()
                elif t == "link":
                    link = (c.text or "").strip()
                elif t in ("pubDate", "date", "published", "updated"):
                    if not pub:
                        pub = (c.text or "").strip()
                elif t in ("description", "summary", "encoded"):
                    if not summary:
                        summary = (c.text or "").strip()
            items.append({
                "title": strip_html(title),
                "link": link,
                "published": parse_date(pub),
                "summary": strip_html(summary)[:800],
                "source": source_name,
            })
    elif atom_entries:
        for it in atom_entries:
            title = link = pub = summary = ""
            for c in it:
                t = nstag(c)
                if t == "title":
                    title = (c.text or "").strip()
                elif t == "link":
                    href = c.attrib.get("href", "")
                    if href:
                        link = href
                    elif c.text:
                        link = c.text.strip()
                elif t in ("published", "updated"):
                    if not pub:
                        pub = (c.text or "").strip()
                elif t in ("summary", "content"):
                    if not summary:
                        summary = (c.text or "").strip()
            items.append({
                "title": strip_html(title),
                "link": link,
                "published": parse_date(pub),
                "summary": strip_html(summary)[:800],
                "source": source_name,
            })
    return items


def iam_score(text):
    t = text.lower()
    hits = set()
    for k in IAM_KEYWORDS:
        if k in t:
            hits.add(k)
    strong = hits & STRONG
    cats = set()
    if hits & MS_STACK:
        cats.add("MS Stack")
    if "entra" in t or "azure ad" in t or "active directory" in t:
        cats.add("Entra/AD")
    if hits & IGA_STACK:
        cats.add("IGA/PAM")
    if hits & CLOUD_IAM:
        cats.add("Cloud IAM")
    if hits & AGENTIC:
        cats.add("Agentic/AI")
    if any(k in t for k in ["oauth", "saml", "oidc", "mfa", "fido2", "passkey",
                            "token", "cookie", "aitm"]):
        cats.add("Protocols")
    return hits, strong, cats


FEED_FILES = [
    ("msrc-alt.xml", "MSRC Update Guide"),
    ("ms-security-blog.xml", "Microsoft Security Blog"),
    ("aws-sec.xml", "AWS Security"),
    ("bleepingcomputer.xml", "BleepingComputer"),
    ("thn.xml", "The Hacker News"),
    ("securityweek.xml", "SecurityWeek"),
    ("therecord.xml", "The Record"),
    ("darkreading.xml", "Dark Reading"),
    ("cyberscoop.xml", "CyberScoop"),
    ("unit42.xml", "Palo Alto Unit 42"),
    ("talos.xml", "Cisco Talos"),
    ("wiz.xml", "Wiz"),
    ("rapid7.xml", "Rapid7"),
    ("krebs.xml", "Krebs on Security"),
]


def main():
    all_items = []
    feed_stats = []
    for fname, src in FEED_FILES:
        path = os.path.join(FEED_DIR, fname)
        if not os.path.exists(path):
            feed_stats.append((src, 0, "missing"))
            continue
        sz = os.path.getsize(path)
        if sz < 1024:
            feed_stats.append((src, 0, f"small ({sz}B)"))
            continue
        items = parse_rss_atom(path, src)
        feed_stats.append((src, len(items), "ok"))
        all_items.extend(items)

    print(f"=== Feed stats ===", flush=True)
    for src, n, status in feed_stats:
        print(f"  {src}: {n} items ({status})", flush=True)

    recent_24h = [it for it in all_items if it["published"] and it["published"] >= CUTOFF_24H]
    recent_48h = [it for it in all_items if it["published"] and it["published"] >= CUTOFF_48H]
    recent_72h = [it for it in all_items if it["published"] and it["published"] >= CUTOFF_72H]
    print(f"\n24h: {len(recent_24h)}  48h: {len(recent_48h)}  72h: {len(recent_72h)}", flush=True)

    def process(items):
        scored = []
        for it in items:
            text = it["title"] + " " + it["summary"]
            hits, strong, cats = iam_score(text)
            if not hits:
                continue
            non_weak = hits - WEAK_ONLY
            if not non_weak and not strong:
                continue
            score = len(strong) * 5 + len(hits) * 2
            tl = text.lower()
            if any(w in tl for w in EXPLOIT_WORDS):
                score += 30
            if "cisa" in tl and ("kev" in tl or "known exploited" in tl):
                score += 25
            if any(w in tl for w in CRITICAL_WORDS):
                score += 15
            if hits & MS_STACK:
                score += 10
            if hits & IGA_STACK:
                score += 12
            if "saviynt" in tl:
                score += 20
            if hits & CLOUD_IAM:
                score += 6
            if hits & AGENTIC:
                score += 4
            if any(w in tl for w in ["patch", "advisory", "security update", "cve-"]):
                score += 3
            age_h = (NOW - it["published"]).total_seconds() / 3600.0
            score += max(0, 24 - age_h) * 0.1
            it["hits"] = sorted(hits)
            it["strong"] = sorted(strong)
            it["cats"] = sorted(cats)
            it["score"] = round(score, 2)
            scored.append(it)
        scored.sort(key=lambda x: (-x["score"], x["published"]))
        seen = set()
        unique = []
        for it in scored:
            key = re.sub(r"[^a-z0-9]", "", it["title"].lower())[:60]
            if key in seen:
                continue
            seen.add(key)
            unique.append(it)
        return unique

    u24 = process(recent_24h)
    u48 = process(recent_48h)
    u72 = process(recent_72h)
    print(f"\nIAM-relevant unique: 24h={len(u24)}  48h={len(u48)}  72h={len(u72)}", flush=True)

    # Load KEV, extract last 7d additions, flag IAM-relevance
    with open(os.path.join(FEED_DIR, "cisa-kev.json")) as f:
        kev = json.load(f)
    kev_recent = []
    for v in kev.get("vulnerabilities", []):
        try:
            d = datetime.strptime(v.get("dateAdded", ""), "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except Exception:
            continue
        if d >= CUTOFF_72H:
            text = (v.get("vendorProject", "") + " " + v.get("product", "") + " " +
                    v.get("vulnerabilityName", "") + " " + v.get("shortDescription", ""))
            hits, strong, cats = iam_score(text)
            v["_iam_hits"] = sorted(hits)
            v["_iam_strong"] = sorted(strong)
            v["_cats"] = sorted(cats)
            v["_dateAdded"] = d
            kev_recent.append(v)
    kev_recent.sort(key=lambda v: v["_dateAdded"], reverse=True)
    print(f"\n=== KEV additions in last 72h ({len(kev_recent)}) ===", flush=True)
    for v in kev_recent:
        print(f"{v['_dateAdded'].strftime('%Y-%m-%d')} | {v['cveID']} | {v['vendorProject']}/{v['product']} | IAM-hits: {v['_iam_hits']}", flush=True)

    print("\n=== Top 20 news in 24h ===", flush=True)
    for i, it in enumerate(u24[:20], 1):
        print(f"\n{i}. [{it['score']}] {it['title']}", flush=True)
        print(f"   {it['source']} | {it['published'].strftime('%Y-%m-%d %H:%M UTC')}", flush=True)
        print(f"   {it['link']}", flush=True)
        print(f"   Strong: {it['strong']} | Cats: {it['cats']}", flush=True)
        print(f"   Summary: {it['summary'][:250]}", flush=True)

    if len(u24) < 10:
        print("\n=== Top 15 news in 48h (for context) ===", flush=True)
        for i, it in enumerate(u48[:15], 1):
            print(f"\n{i}. [{it['score']}] {it['title']}", flush=True)
            print(f"   {it['source']} | {it['published'].strftime('%Y-%m-%d %H:%M UTC')}", flush=True)
            print(f"   {it['link']}", flush=True)
            print(f"   Strong: {it['strong']} | Cats: {it['cats']}", flush=True)
            print(f"   Summary: {it['summary'][:250]}", flush=True)

    # Save everything
    def ser(it):
        return {
            "title": it["title"], "link": it["link"],
            "published": it["published"].isoformat() if it["published"] else None,
            "summary": it["summary"], "source": it["source"],
            "hits": it.get("hits", []), "strong": it.get("strong", []),
            "cats": it.get("cats", []), "score": it.get("score", 0),
        }
    with open(os.path.join(FEED_DIR, "candidates.json"), "w") as f:
        json.dump({
            "now_utc": NOW.isoformat(),
            "feed_stats": [{"source": s, "items": n, "status": st} for s, n, st in feed_stats],
            "news_24h": [ser(it) for it in u24[:30]],
            "news_48h": [ser(it) for it in u48[:30]],
            "news_72h": [ser(it) for it in u72[:30]],
            "kev_72h": [{"cveID": v["cveID"], "dateAdded": v["_dateAdded"].isoformat(),
                         "vendorProject": v["vendorProject"], "product": v["product"],
                         "name": v.get("vulnerabilityName", ""),
                         "shortDescription": v.get("shortDescription", ""),
                         "requiredAction": v.get("requiredAction", ""),
                         "dueDate": v.get("dueDate", ""),
                         "notes": v.get("notes", ""),
                         "iam_hits": v["_iam_hits"], "iam_cats": v["_cats"]}
                        for v in kev_recent],
        }, f, indent=2)


if __name__ == "__main__":
    main()
