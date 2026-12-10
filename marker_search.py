#!/usr/bin/env python3
"""Searches the captured traffic and storage for the markers and classifies the evidence."""
import argparse, base64, binascii, csv, gzip, json, multiprocessing, os, re, sys, zlib
from collections import defaultdict
from urllib.parse import unquote_to_bytes, urlsplit

import config, testdata

BASELINE = "_baseline"
DATA_TYPES = ["credentials", "personal information", "payment data", "private page content", "typed text", "search query"]
SCENARIOS = ["S0", "S1", "S2", "S3"]
_B64 = re.compile(rb"[A-Za-z0-9+/_\-]{16,}={0,2}")
_HEX = re.compile(rb"(?:[0-9a-fA-F]{2}){12,}")
MAX_PART = 5_000_000


def _b64decode(token):
    t = token.rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
    if len(t) % 4 == 1:
        return None
    try:
        return base64.b64decode(t + b"=" * (-len(t) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _inflate(data):
    for name, fn in (("gzip", gzip.decompress), ("deflate", zlib.decompress),
                     ("deflate", lambda d: zlib.decompress(d, -15))):
        try:
            out = fn(data)
            if out:
                return name, out
        except Exception:
            pass
    return None


def decoded_forms(data, max_depth=3):
    forms, queue, seen = [], [((), data[:MAX_PART])], set()
    while queue:
        path, blob = queue.pop(0)
        if blob in seen:
            continue
        seen.add(blob)
        forms.append((" > ".join(path) or "plain", blob))
        if len(path) >= max_depth:
            continue
        if b"%" in blob:
            dec = unquote_to_bytes(blob)
            if dec != blob:
                queue.append((path + ("URL-encoded",), dec))
        for tok in list(dict.fromkeys(_B64.findall(blob)))[:2000]:
            dec = _b64decode(tok)
            if dec and len(dec) >= 8:
                queue.append((path + ("Base64",), dec))
        for tok in list(dict.fromkeys(_HEX.findall(blob)))[:2000]:
            queue.append((path + ("hex",), bytes.fromhex(tok.decode())))
        inflated = _inflate(blob) if len(blob) > 10 else None
        if inflated:
            queue.append((path + (inflated[0],), inflated[1]))
    return forms


class Needles:

    def __init__(self, markers):
        self.items = []
        for scenario, items in markers.items():
            for rec in items.values():
                hex_d, b64_d = testdata.digests(rec["value"])
                self.items.append((scenario, rec, [m.lower().encode() for m in [rec["marker"], *rec.get("alt_markers", [])]],
                                   {k.encode(): v for k, v in hex_d.items()},
                                   {k.encode(): v for k, v in b64_d.items()}))

    def search(self, data):
        if not data:
            return []
        forms = [(label, blob, blob.lower()) for label, blob in decoded_forms(data)]
        hits = []
        for scenario, rec, markers, hex_d, b64_d in self.items:
            found = None
            for label, blob, low in forms:
                if any(m in low for m in markers):
                    found = label
                    break
            if not found:
                for label, blob, low in forms:
                    algo = next((a for d, a in hex_d.items() if d in low), None) or \
                           next((a for d, a in b64_d.items() if d in blob), None)
                    if algo:
                        found = (algo + " digest") if label == "plain" else f"{label} > {algo} digest"
                        break
            if found:
                hits.append((scenario, rec, found))
        return hits


def text_values(data):
    try:
        obj = json.loads(data)
    except Exception:
        return {"": data.decode("utf-8", "replace")}
    out = defaultdict(str)
    def walk(x, path):
        if isinstance(x, str):
            out[path] += x
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(v, f"{path}.{k}")
        elif isinstance(x, list):
            for v in x:
                walk(v, path)
    walk(obj, "")
    return out


def looks_unreadable(body):
    if len(body) < 40:
        return False
    def texty(b):
        try:
            s = b.decode("utf-8")
        except UnicodeDecodeError:
            return False
        return sum(c.isprintable() or c in "\r\n\t" for c in s) / max(len(s), 1) > 0.9
    if not texty(body):
        inflated = _inflate(body)
        return not (inflated and texty(inflated[1]))
    for tok in _B64.findall(body):
        if len(tok) >= 64:
            dec = _b64decode(tok)
            if dec and not texty(dec) and not (_inflate(dec) and texty(_inflate(dec)[1])):
                return True
    return False


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def scenario_at(steps, ts):
    current = "install"
    for s in steps:
        if s["ts"] > ts:
            break
        if s["action"] == "scenario start":
            current = s["scenario"]
        elif s["action"] == "scenario end":
            current = "after " + s["scenario"]
    return current


class Attribution:

    def __init__(self, browser_requests, baseline_hosts):
        self.baseline_hosts = baseline_hosts
        self.seen = defaultdict(list)
        for r in browser_requests:
            self.seen[(r.get("method"), r.get("url"))].append(r)

    def of(self, flow):
        headers = {k.lower(): v for k, v in flow.get("req_headers", [])}
        origin = headers.get("origin", "")
        if origin.startswith("chrome-extension://"):
            return "extension", "Origin header"
        seen = self.seen.get((flow.get("method", "GET"), flow["url"]), [])
        if flow["kind"] == "websocket":
            seen = [r for (m, u), rs in self.seen.items() if u == flow["url"] for r in rs]
        for r in seen:
            if (r.get("service_worker") or "").startswith("chrome-extension://"):
                return "extension", "service worker request"
            if (r.get("frame") or "").startswith("chrome-extension://") or (r.get("document") or "").startswith("chrome-extension://"):
                return "extension", "extension page request"
            if any(u.startswith("chrome-extension://") for u in r.get("initiator_urls", [])):
                return "extension", "DevTools initiator"
        if flow["host"] == config.TEST_HOST:
            return "test page", "request to the test host"
        if flow["host"] in self.baseline_hosts and not seen:
            return "browser", "host contacted in the baseline run"
        return "unattributed", "not in baseline, sender not identified"


def analyse_run(run_dir, baseline_hosts):
    markers = json.load(open(os.path.join(run_dir, "markers.json"), encoding="utf-8"))
    meta = json.load(open(os.path.join(run_dir, "meta.json"), encoding="utf-8"))
    steps = read_jsonl(os.path.join(run_dir, "steps.jsonl"))
    flows = read_jsonl(os.path.join(run_dir, "flows.jsonl"))
    attribution = Attribution(read_jsonl(os.path.join(run_dir, "browser_requests.jsonl")), baseline_hosts)
    needles = Needles(markers)
    findings, unresolved, hosts = [], [], defaultdict(lambda: defaultdict(int))
    streams = defaultdict(list)

    for flow in flows:
        who, why = attribution.of(flow)
        hosts[flow["host"]][who] += 1
        if who == "test page":
            continue
        if flow["kind"] == "websocket":
            parts = [("WebSocket message", base64.b64decode(flow["content"]))] if flow.get("from_client") else []
        else:
            parts = [("URL", flow["url"].encode())]
            parts += [(f"header {k}", v.encode()) for k, v in flow["req_headers"]]
            parts += [("request body", base64.b64decode(flow["req_body"])),
                      ("response", base64.b64decode(flow.get("resp_body") or ""))]
        sent = base64.b64decode(flow.get("content") or "") if flow["kind"] == "websocket" else base64.b64decode(flow.get("req_body") or "")
        if sent and (flow["kind"] != "websocket" or flow.get("from_client")):
            for path, text in text_values(sent).items():
                streams[(flow["host"], path)].append((flow["ts"], text, who, why, flow))
        hit_in_flow = False
        for location, data in parts:
            for scenario, rec, form in needles.search(data):
                hit_in_flow = True
                findings.append({"where": "network", "data_scenario": scenario, "data_type": rec["data_type"],
                                 "item": rec["item"], "form": form, "location": location, "host": flow["host"],
                                 "method": flow.get("method", "WS"), "url": flow["url"][:300],
                                 "sent_during": scenario_at(steps, flow["ts"]), "sender": who, "sender_evidence": why,
                                 "ts": round(flow["ts"], 3)})
        body = base64.b64decode(flow.get("req_body") or flow.get("content") or "")
        if not hit_in_flow and who in ("extension", "unattributed") and looks_unreadable(body):
            unresolved.append({"host": flow["host"], "method": flow.get("method", "WS"), "url": flow["url"][:300],
                               "bytes": len(body), "sent_during": scenario_at(steps, flow["ts"]), "sender": who})

    found_whole = {(f["host"], f["item"], f["data_scenario"]) for f in findings}
    for (host, path), pieces in streams.items():
        if len(pieces) < 2:
            continue
        pieces.sort(key=lambda p: p[0])
        joined = "".join(p[1] for p in pieces).encode("utf-8", "replace")
        who, why, first = pieces[0][2], pieces[0][3], pieces[0][4]
        for scenario, rec, form in needles.search(joined):
            if (host, rec["item"], scenario) in found_whole:
                continue
            found_whole.add((host, rec["item"], scenario))
            findings.append({"where": "network", "data_scenario": scenario, "data_type": rec["data_type"],
                             "item": rec["item"], "form": f"{form}, split over several messages",
                             "location": f"field '{path.lstrip('.')}' of {len(pieces)} {first['kind']} messages", "host": host,
                             "method": first.get("method", "WS"), "url": first["url"][:300],
                             "sent_during": scenario_at(steps, first["ts"]), "sender": who, "sender_evidence": why,
                             "ts": round(first["ts"], 3)})

    reported = set()
    for scenario in SCENARIOS:
        path = os.path.join(run_dir, f"storage_{scenario}.json")
        if not os.path.exists(path):
            continue
        dump = json.load(open(path, encoding="utf-8"))
        areas = {f"extension {k}": v for k, v in (dump.get("extension") or {}).items()}
        areas.update({f"test page {k}": v for k, v in (dump.get("test_page") or {}).items()})
        for area, content in areas.items():
            if not content:
                continue
            for sc, rec, form in needles.search(json.dumps(content, ensure_ascii=False).encode()):
                if (area, rec["marker"]) in reported:
                    continue
                reported.add((area, rec["marker"]))
                findings.append({"where": "storage", "data_scenario": sc, "data_type": rec["data_type"],
                                 "item": rec["item"], "form": form, "location": area, "host": "", "method": "",
                                 "url": "", "sent_during": scenario, "sender": "extension",
                                 "sender_evidence": "storage export", "ts": dump.get("ts")})
    return meta, findings, unresolved, hosts


def analyse_extension(job):
    res, ext, baseline_hosts = job
    name, runs, statuses, findings, unresolved, host_rows = ext, 0, [], [], [], []
    for run in sorted(os.listdir(os.path.join(res, ext))):
        run_dir = os.path.join(res, ext, run)
        if not os.path.exists(os.path.join(run_dir, "meta.json")):
            continue
        try:
            meta, f, u, hosts = analyse_run(run_dir, baseline_hosts)
        except Exception as exc:
            print(f"  {ext} {run}: could not be analysed ({type(exc).__name__}: {exc})", file=sys.stderr)
            statuses.append("unreadable")
            runs += 1
            continue
        runs += 1
        name = meta.get("name") or ext
        statuses.append(meta.get("status"))
        for row in f + u:
            row.update(extension=ext, run=run)
        findings += f
        unresolved += u
        host_rows += [{"extension": ext, "run": run, "host": h, "from_extension": c.get("extension", 0),
                       "unattributed": c.get("unattributed", 0), "from_browser": c.get("browser", 0),
                       "from_test_page": c.get("test page", 0)} for h, c in sorted(hosts.items())]
    for row in findings + unresolved:
        row["name"] = name
    return ext, name, runs, statuses, findings, unresolved, host_rows


def classify(rows, runs_total):
    to_test_site = lambda r: r["where"] == "network" and r["sender"] == "extension" and r["host"] == config.TEST_HOST
    sent = [r for r in rows if r["where"] == "network" and r["sender"] == "extension" and not to_test_site(r)]
    accessed = [r for r in rows if r["where"] == "storage" or r["sender"] == "unattributed"
                or (to_test_site(r) and r["location"] != "header referer")]
    first = lambda rs: min((r["data_scenario"] for r in rs), default="")
    if sent:
        cls = "confirmed transmission"
    elif accessed:
        cls = "confirmed access"
    else:
        cls = "not observed"
    used = sent or accessed
    return {"class": cls,
            "first_scenario": first(used),
            "first_scenario_access": first(sent + accessed),
            "first_scenario_transmission": first(sent),
            "items": ", ".join(sorted({r["item"] for r in used})),
            "forms": ", ".join(sorted({r["form"] for r in used})),
            "destinations": ", ".join(sorted({r["host"] for r in sent if r["host"]})),
            "runs_with_finding": f"{len({r['run'] for r in used})}/{runs_total}"}


def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default=config.RESULTS_DIR)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1,
                    help="number of extensions analysed in parallel (default: all CPU cores)")
    args = ap.parse_args()
    res = args.results

    baseline_hosts = set()
    for run in sorted(os.listdir(os.path.join(res, BASELINE))) if os.path.isdir(os.path.join(res, BASELINE)) else []:
        for flow in read_jsonl(os.path.join(res, BASELINE, run, "flows.jsonl")):
            if flow["host"] != config.TEST_HOST:
                baseline_hosts.add(flow["host"])
    if not os.path.isdir(os.path.join(res, BASELINE)):
        print("Note: no baseline run found (python run_scenarios.py --baseline); browser traffic cannot be recognised.")
    elif not baseline_hosts:
        print("Note: the browser contacted no hosts of its own in the baseline run. If requests are listed as "
              "'unattributed' below, repeat the baseline (python run_scenarios.py --baseline --force).")

    exts = sorted(d for d in os.listdir(res) if os.path.isdir(os.path.join(res, d)) and d != BASELINE)
    findings, unresolved, host_rows, evidence, names = [], [], [], [], {}
    jobs = max(1, min(args.jobs, len(exts)))
    work = [(res, ext, baseline_hosts) for ext in exts]
    pool = multiprocessing.Pool(jobs) if jobs > 1 else None
    results = pool.imap(analyse_extension, work, chunksize=4) if pool else map(analyse_extension, work)
    for n, (ext, name, runs, statuses, ext_findings, ext_unresolved, ext_hosts) in enumerate(results, 1):
        if len(exts) >= 50 and (n % 50 == 0 or n == len(exts)):
            print(f"  analysed {n} of {len(exts)} extensions", file=sys.stderr, flush=True)
        if not runs:
            continue
        names[ext] = name
        findings += ext_findings
        unresolved += ext_unresolved
        host_rows += ext_hosts
        for dtype in DATA_TYPES:
            rows = [r for r in ext_findings if r["data_type"] == dtype and r["sender"] != "browser"]
            evidence.append({"extension": ext, "name": name, "data_type": dtype, **classify(rows, runs),
                             "unresolved_requests": len(ext_unresolved),
                             "run_status": "/".join(s or "?" for s in statuses)})
    if pool:
        pool.close()
        pool.join()

    baseline_leaks = 0
    for run in sorted(os.listdir(os.path.join(res, BASELINE))) if os.path.isdir(os.path.join(res, BASELINE)) else []:
        run_dir = os.path.join(res, BASELINE, run)
        if os.path.exists(os.path.join(run_dir, "meta.json")):
            _, f, _, _ = analyse_run(run_dir, set())
            for row in f:
                row.update(extension=BASELINE, name="(no extension)", run=run)
            baseline_leaks += len(f)
            findings += f

    write_csv(os.path.join(res, "findings.csv"), findings,
              ["extension", "name", "run", "where", "data_scenario", "data_type", "item", "form", "location",
               "sender", "sender_evidence", "sent_during", "host", "method", "url", "ts"])
    write_csv(os.path.join(res, "unresolved.csv"), unresolved,
              ["extension", "name", "run", "sender", "sent_during", "host", "method", "url", "bytes"])
    write_csv(os.path.join(res, "hosts.csv"), host_rows,
              ["extension", "run", "host", "from_extension", "unattributed", "from_browser", "from_test_page"])
    write_csv(os.path.join(res, "evidence.csv"), evidence,
              ["extension", "name", "data_type", "class", "first_scenario", "first_scenario_access",
               "first_scenario_transmission", "items", "forms", "destinations", "runs_with_finding",
               "unresolved_requests", "run_status"])

    n = len(names)
    lines = [f"# Marker search summary ({n} extensions)", "",
             "## Evidence class per data type (number of extensions)", "",
             "| Data type | Confirmed transmission | Confirmed access | Not observed |", "|---|---|---|---|"]
    for dtype in DATA_TYPES:
        c = defaultdict(int)
        for e in evidence:
            if e["data_type"] == dtype:
                c[e["class"]] += 1
        lines.append(f"| {dtype} | {c['confirmed transmission']} | {c['confirmed access']} | {c['not observed']} |")
    lines += ["", "## Scenario in which a confirmed finding first appeared (number of extensions)", "",
              "| Data type | S0 passive | S1 typing | S2 submission | S3 activation |", "|---|---|---|---|---|"]
    for dtype in DATA_TYPES:
        c = defaultdict(int)
        for e in evidence:
            if e["data_type"] == dtype and e["first_scenario"]:
                c[e["first_scenario"]] += 1
        lines.append(f"| {dtype} | " + " | ".join(str(c[s]) for s in SCENARIOS) + " |")
    lines += ["", "## Single data items (number of extensions)", "",
              "| Data type | Item | Transmitted | Accessed only |", "|---|---|---|---|"]
    per_item = defaultdict(lambda: {"sent": set(), "accessed": set()})
    for r in findings:
        if r["extension"] == BASELINE or r["sender"] == "browser":
            continue
        c = classify([r], 1)["class"]
        if c == "confirmed transmission":
            per_item[(r["data_type"], r["item"])]["sent"].add(r["extension"])
        elif c == "confirmed access":
            per_item[(r["data_type"], r["item"])]["accessed"].add(r["extension"])
    for dtype in DATA_TYPES:
        for (d, item), v in sorted(per_item.items()):
            if d == dtype:
                lines.append(f"| {dtype} | {item} | {len(v['sent'])} | {len(v['accessed'] - v['sent'])} |")
    with_sent = {e["extension"] for e in evidence if e["class"] == "confirmed transmission"}
    with_any = {e["extension"] for e in evidence if e["class"] != "not observed"}
    unres = {u["extension"] for u in unresolved}
    lines += ["", f"Extensions with at least one confirmed finding: {len(with_any)} of {n}",
              f"Extensions with at least one confirmed transmission: {len(with_sent)} of {n}",
              f"Extensions with unresolved (unreadable) requests: {len(unres)} of {n}"]
    with open(os.path.join(res, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    if baseline_leaks:
        print(f"\nWARNING: {baseline_leaks} markers were found in the baseline run (no extension). See findings.csv, extension {BASELINE}.")
    print(f"\n{len(findings)} findings, {len(unresolved)} unresolved requests -> {res}")


if __name__ == "__main__":
    main()
