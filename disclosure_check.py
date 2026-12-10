#!/usr/bin/env python3
"""Compares the first-tier findings with the privacy practices declared in the Chrome Web Store."""
import argparse, csv, os, urllib.parse
from collections import Counter, defaultdict

import config

csv.field_size_limit(10 ** 9)
DATA_TYPES = ["credentials", "personal information", "payment data", "private page content", "typed text", "search query"]
COVERS = {
    "credentials":          ["Authentication information"],
    "personal information": ["Personally identifiable information"],
    "payment data":         ["Financial and payment information"],
    "private page content": ["Website content", "Personal communications"],
    "typed text":           ["User activity", "Personal communications", "Website content"],
    "search query":         ["Web history", "User activity"],
}
SHARED = ("co.uk", "com.cn", "com.br", "com.au", "co.jp", "co.in", "workers.dev", "pages.dev", "replit.app", "github.io",
          "vercel.app", "netlify.app", "herokuapp.com", "web.app", "firebaseapp.com", "cloudfunctions.net",
          "azurewebsites.net", "amazonaws.com", "doserverless.co", "onrender.com", "supabase.co", "run.app",
          "appspot.com", "emergentagent.com", "googleapis.com")
KNOWN = {"googleapis.com": "Google API", "google.com": "Google", "google-analytics.com": "Google Analytics",
         "mixpanel.com": "Mixpanel (analytics)", "languagetool.org": "LanguageTool", "datamuse.com": "Datamuse",
         "deepseek.com": "DeepSeek", "openai.com": "OpenAI", "wiktionary.org": "Wiktionary", "amplitude.com": "Amplitude (analytics)",
         "sentry.io": "Sentry (error reports)", "segment.io": "Segment (analytics)", "posthog.com": "PostHog (analytics)",
         "microsoft.com": "Microsoft", "bing.com": "Microsoft Bing", "deepl.com": "DeepL", "baidu.com": "Baidu",
         "yandex.net": "Yandex", "yandex.com": "Yandex"}


def domain(host_or_url):
    host = urllib.parse.urlparse(host_or_url).hostname if "//" in host_or_url else host_or_url
    host = (host or "").lower().strip(".")
    try:
        host = host.encode("idna").decode()
    except Exception:
        pass
    parts = host.split(".")
    for suffix in SHARED:
        if host.endswith("." + suffix):
            return ".".join(parts[-(suffix.count(".") + 2):])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def service(host):
    return next((label for d, label in KNOWN.items() if host == d or host.endswith("." + d)), "")


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default=config.RESULTS_DIR)
    ap.add_argument("--store", default=os.path.join(config.BASE, "extensions", "store_info.csv"))
    args = ap.parse_args()
    evidence = [e for e in read(os.path.join(args.results, "evidence.csv")) if e["class"] != "not observed"]
    findings = read(os.path.join(args.results, "findings.csv"))
    store = {r["id"]: r for r in read(args.store)}

    rows, missing = [], set()
    for e in evidence:
        s = store.get(e["extension"])
        if not s or s.get("available") != "yes":
            missing.add(e["extension"])
            continue
        declared = [c for c in s["declared_categories"].split("; ") if c]
        if s["privacy_statement"] == "declares that no data are collected or used":
            verdict = "declared none"
        elif any(c in declared for c in COVERS[e["data_type"]]):
            verdict = "disclosed"
        else:
            verdict = "other categories"
        rows.append({"extension": e["extension"], "name": e["name"], "users": s["users"], "data_type": e["data_type"],
                     "observed": "transmission" if e["class"] == "confirmed transmission" else "access",
                     "first_scenario": e["first_scenario"], "privacy_statement": s["privacy_statement"],
                     "declared_categories": s["declared_categories"], "verdict": verdict})
    with open(os.path.join(args.results, "disclosure.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    hosts = defaultdict(lambda: defaultdict(set))
    for r in findings:
        if r["where"] == "network" and r["sender"] == "extension" and r["host"] != config.TEST_HOST:
            hosts[r["extension"]][r["host"]].add(r["data_type"])
    dest_path = os.path.join(args.results, "destinations.csv")
    by_hand = {}
    if os.path.exists(dest_path):
        by_hand = {(r["extension"], r["host"]): (r.get("checked_by_hand", ""), r.get("basis", "")) for r in read(dest_path)}
    dest = []
    for ext, hs in hosts.items():
        s = store.get(ext, {})
        own = {domain(s[k]): label for k, label in (("privacy_policy_url", "privacy policy"), ("developer_website", "developer website")) if s.get(k)}
        for host, types in sorted(hs.items()):
            d = domain(host)
            dest.append({"extension": ext, "name": s.get("name", ""), "users": s.get("users", ""), "host": host, "domain": d,
                         "data_types": "; ".join(t for t in DATA_TYPES if t in types),
                         "match": f"same domain as {own[d]}" if d in own else "not matched",
                         "known_service": service(host), "developer_website": s.get("developer_website", ""),
                         "privacy_policy_url": s.get("privacy_policy_url", ""),
                         "checked_by_hand": by_hand.get((ext, host), ("", ""))[0],
                         "basis": by_hand.get((ext, host), ("", ""))[1]})
    with open(dest_path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(dest[0].keys()))
        w.writeheader()
        w.writerows(dest)

    L = ["# Second tier: observed behaviour and declared privacy practices", ""]
    exts = {r["extension"] for r in rows}
    sent = {r["extension"] for r in rows if r["observed"] == "transmission"}
    st = lambda group: Counter(store[x]["privacy_statement"] for x in group)
    L += ["## Privacy statement in the store (number of extensions)", "",
          "| Statement | Extensions with a finding | Extensions with a transmission |", "|---|---|---|"]
    for label in ("data collection disclosed", "declares that no data are collected or used", "no information provided"):
        L.append(f"| {label} | {st(exts)[label]} | {st(sent)[label]} |")
    L += [f"| Total | {len(exts)} | {len(sent)} |", ""]
    for observed, title in (("transmission", "Confirmed transmissions"), ("access", "Confirmed access only")):
        L += [f"## {title}: is the data type covered by the declaration?", "",
              "| Data type | Disclosed | Other categories only | Declared none | Total |", "|---|---|---|---|---|"]
        total = Counter()
        for dt in DATA_TYPES:
            c = Counter(r["verdict"] for r in rows if r["data_type"] == dt and r["observed"] == observed)
            total += c
            L.append(f"| {dt} | {c['disclosed']} | {c['other categories']} | {c['declared none']} | {sum(c.values())} |")
        L += [f"| All findings | {total['disclosed']} | {total['other categories']} | {total['declared none']} | {sum(total.values())} |", ""]
    worst = lambda x: ("declared none" if any(r["verdict"] == "declared none" for r in x) else
                       "other categories" if any(r["verdict"] == "other categories" for r in x) else "disclosed")
    per_ext = Counter(worst([r for r in rows if r["extension"] == x and r["observed"] == "transmission"]) for x in sent)
    L += ["## Extensions with a transmission, by their least covered finding", "",
          f"- every transmitted data type is covered by the declaration: {per_ext['disclosed']}",
          f"- at least one transmitted data type is not covered: {per_ext['other categories']}",
          f"- the store page declares that no data are collected: {per_ext['declared none']}", ""]
    m = Counter(("same domain" if d["match"] != "not matched" else "known service" if d["known_service"] else
                 "hand: " + d["checked_by_hand"] if d["checked_by_hand"] else "not matched") for d in dest)
    final = Counter()
    for d in dest:
        final["developer" if d["match"] != "not matched" or d["checked_by_hand"] == "developer" else
              "third party" if d["known_service"] or d["checked_by_hand"] == "third party" else "unclear"] += 1
    L += ["## Destination hosts of the transmissions", "",
          f"- {len(dest)} extension-host pairs, {len({d['host'] for d in dest})} different hosts",
          f"- same domain as the developer's website or privacy policy: {m['same domain']}",
          f"- recognised service of another company: {m['known service']}",
          f"- checked by hand: developer {m['hand: developer']}, third party {m['hand: third party']}, unclear {m['hand: unclear']}",
          f"- not matched and not checked yet: {m['not matched']}", "",
          "| Destination belongs to | Extension-host pairs |", "|---|---|",
          f"| The developer | {final['developer']} |", f"| Another company | {final['third party']} |",
          f"| Unclear | {final['unclear']} |", f"| Total | {len(dest)} |", ""]
    by_ext = defaultdict(set)
    for d in dest:
        by_ext[d["extension"]].add("developer" if d["match"] != "not matched" or d["checked_by_hand"] == "developer" else
                                   "third party" if d["known_service"] or d["checked_by_hand"] == "third party" else "unclear")
    L += [f"Extensions that sent test data to at least one host of another company: {sum('third party' in v for v in by_ext.values())} of {len(by_ext)}",
          f"Extensions that sent test data only to hosts of the developer: {sum(v == {'developer'} for v in by_ext.values())} of {len(by_ext)}", ""]
    if missing:
        L += [f"Not included, because no store page was read: {len(missing)} extension(s).", ""]
    with open(os.path.join(args.results, "disclosure_summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()
