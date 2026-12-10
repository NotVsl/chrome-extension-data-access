#!/usr/bin/env python3
"""Searches the code of selected extensions for sources, sinks and destination hosts."""
import argparse, csv, os, re
from collections import Counter, defaultdict

import config

csv.field_size_limit(10 ** 9)
SOURCES = {
    "reads elements of the page":   r"\bquerySelector(All)?\s*\(|\bgetElementBy(Id|ClassName|TagName|Name)\s*\(|getElementsBy\w+\s*\(",
    "reads text of the page":       r"\.innerText\b|\.textContent\b|\.innerHTML\b|\.outerHTML\b",
    "reads values of form fields":  r"\.value\b",
    "listens to typing":            r"addEventListener\s*\(\s*[\"'`](keydown|keyup|keypress|input|change|beforeinput)[\"'`]",
    "reads the selected text":      r"\bgetSelection\s*\(",
    "reads cookies of the page":    r"\bdocument\.cookie\b",
    "reads the page address":       r"\blocation\.href\b|\bdocument\.URL\b|\btab\.url\b|\btabs\.query\s*\(",
    "refers to password fields":    r"type\s*=\s*[\"']?password|\[type=[\"']?password",
}
SINKS = {
    "sends a request":              r"\bfetch\s*\(|\bXMLHttpRequest\b|\bsendBeacon\s*\(|\baxios\b|\$\.ajax\s*\(",
    "opens a WebSocket":            r"\bnew\s+WebSocket\s*\(",
    "loads an address as image or script": r"\.src\s*=",
    "stores in extension storage":  r"\bchrome\.storage\.(local|sync|session)\b|\bbrowser\.storage\.(local|sync|session)\b",
    "stores in the page or IndexedDB": r"\blocalStorage\.setItem\s*\(|\bsessionStorage\.setItem\s*\(|\bindexedDB\.open\s*\(",
    "passes data inside the extension": r"\bruntime\.sendMessage\s*\(|\btabs\.sendMessage\s*\(|\bruntime\.connect\s*\(",
}
OTHER = {
    "builds code at run time":      r"\beval\s*\(|\bnew\s+Function\s*\(",
    "decodes Base64":               r"\batob\s*\(",
    "injects a script":             r"\bscripting\.executeScript\s*\(|createElement\s*\(\s*[\"'`]script[\"'`]",
}
GROUPS = (("source", SOURCES), ("sink", SINKS), ("other", OTHER))
CODE_FILES = (".js", ".mjs", ".cjs", ".html", ".htm")
FORM_TYPES = ("credentials", "personal information", "payment data")


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def selected(evidence, all_transmitting):
    ids = []
    for e in evidence:
        if e["class"] != "confirmed transmission":
            continue
        by_rule = e["data_type"] in FORM_TYPES or (e["data_type"] == "private page content"
                                                   and e.get("first_scenario_transmission") == "S0")
        if (all_transmitting or by_rule) and e["extension"] not in ids:
            ids.append(e["extension"])
    return ids


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default=config.RESULTS_DIR)
    ap.add_argument("--unpacked", default=config.UNPACKED_DIR)
    ap.add_argument("--ids", nargs="*")
    ap.add_argument("--all-transmitting", action="store_true", help="every extension with a confirmed transmission")
    ap.add_argument("--list", action="store_true", help="only print the selected extensions")
    args = ap.parse_args()
    evidence = read(os.path.join(args.results, "evidence.csv"))
    names = {e["extension"]: e["name"] for e in evidence}
    ids = args.ids or selected(evidence, args.all_transmitting)
    if args.list:
        for i in ids:
            types = [e["data_type"] for e in evidence if e["extension"] == i and e["class"] == "confirmed transmission"]
            print(f"{i}  {names.get(i, '')[:50]:50}  sent: {', '.join(types)}")
        print(f"{len(ids)} extensions")
        return
    hosts = defaultdict(set)
    for r in read(os.path.join(args.results, "findings.csv")):
        if r["where"] == "network" and r["sender"] == "extension" and r["host"] != config.TEST_HOST:
            hosts[r["extension"]].add(r["host"])

    rows, host_rows, summary = [], [], ["# Code search (second tier)", ""]
    for ext in ids:
        base = os.path.join(args.unpacked, ext)
        if not os.path.isdir(base):
            summary += [f"## {names.get(ext, ext)} ({ext})", "", "unpacked code not found", ""]
            continue
        totals, files, size, found_hosts = Counter(), 0, 0, Counter()
        for folder, _, filenames in os.walk(base):
            for fn in filenames:
                if not fn.lower().endswith(CODE_FILES):
                    continue
                path = os.path.join(folder, fn)
                rel = os.path.relpath(path, base)
                try:
                    text = open(path, encoding="utf-8", errors="replace").read()
                except OSError:
                    continue
                files += 1
                size += len(text)
                for kind, patterns in GROUPS:
                    for label, pat in patterns.items():
                        n = len(re.findall(pat, text))
                        if n:
                            rows.append({"extension": ext, "name": names.get(ext, ""), "file": rel, "kind": kind,
                                         "what": label, "places": n})
                            totals[(kind, label)] += n
                for host in hosts.get(ext, ()):
                    needles = [host, ".".join(host.split(".")[-2:])]
                    for needle in needles:
                        for m in re.finditer(re.escape(needle), text):
                            line = text.count("\n", 0, m.start()) + 1
                            context = re.sub(r"\s+", " ", text[max(0, m.start() - 150):m.end() + 150])
                            host_rows.append({"extension": ext, "name": names.get(ext, ""), "host": host, "found": needle,
                                              "file": rel, "line": line, "position": m.start(), "context": context})
                            found_hosts[host] += 1
                        if found_hosts[host]:
                            break
        summary += [f"## {names.get(ext, ext)} ({ext})", "",
                    f"{files} code files, {size // 1024} KiB.", "", "| Kind | What | Places |", "|---|---|---|"]
        for kind, patterns in GROUPS:
            for label in patterns:
                if totals[(kind, label)]:
                    summary.append(f"| {kind} | {label} | {totals[(kind, label)]} |")
        summary.append("")
        for host in sorted(hosts.get(ext, ())):
            summary.append(f"- destination `{host}`: " + (f"appears {found_hosts[host]} time(s) in the code"
                           if found_hosts[host] else "does not appear as text in the code (it may be built at run time or come from a server)"))
        summary.append("")
        print(f"{ext}  {names.get(ext, '')[:45]:45}  {files} files, hosts found in code: {sum(1 for h in hosts.get(ext, ()) if found_hosts[h])}/{len(hosts.get(ext, ()))}")
    for name, data in (("code_search.csv", rows), ("code_hosts.csv", host_rows)):
        if data:
            with open(os.path.join(args.results, name), "w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(data[0].keys()))
                w.writeheader()
                w.writerows(data)
    with open(os.path.join(args.results, "code_summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(summary))
    print(f"-> {os.path.join(args.results, 'code_summary.md')}")


if __name__ == "__main__":
    main()
