#!/usr/bin/env python3
"""Reads the Chrome Web Store pages of the extensions with findings."""
import argparse, csv, datetime, json, os, re, time

import config

PAGES = os.path.join(config.BASE, "extensions", "store_pages")
OUT = os.path.join(config.BASE, "extensions", "store_info.csv")
EVIDENCE = os.path.join(config.RESULTS_DIR, "evidence.csv")

CATEGORIES = ["Personally identifiable information", "Health information", "Financial and payment information",
              "Authentication information", "Personal communications", "Location", "Web history",
              "User activity", "Website content"]
FIELDS = ["id", "name", "fetched", "available", "users", "store_category", "store_version", "updated", "offered_by", "developer_website", "privacy_policy_url",
          "privacy_statement", "declared_categories", "declares_not_sold", "declares_only_core_use",
          "description_chars", "description_start", "notes"]
USERS = re.compile(r"(\d[\d,.]*)\+?[ \t]+users", re.I)


def parse(ext_id, text, links, final_url=""):
    row = {k: "" for k in FIELDS}
    row["id"] = ext_id
    notes = []
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    low = text.lower()
    gone = "/detail/" not in final_url if final_url else False
    if gone or "this item is not available" in low or "item not found" in low or len(lines) < 15:
        row["available"] = "no"
        row["notes"] = "store page not available (removed, or the page did not load)"
        return row
    row["available"] = "yes"
    m = USERS.search(text)
    row["users"] = re.sub(r"[^\d]", "", m.group(1)) if m else ""
    after = lambda label: next((lines[i + 1] for i, l in enumerate(lines[:-1]) if l == label), "")
    row["store_category"], row["store_version"], row["updated"] = after("Extension"), after("Version"), after("Updated")
    for i, l in enumerate(lines):
        if l.lower().startswith("offered by"):
            rest = l[len("offered by"):].strip(" :")
            row["offered_by"] = rest or (lines[i + 1] if i + 1 < len(lines) else "")
            break
    for l in links:
        label, href = (l.get("text") or "").strip().lower(), l.get("href") or ""
        if label == "website" and not row["developer_website"]:
            row["developer_website"] = href
        if "privacy policy" in label and "google" not in href and not row["privacy_policy_url"]:
            row["privacy_policy_url"] = href
    if "has not provided any information about the collection or usage of your data" in low:
        row["privacy_statement"] = "no information provided"
    elif "will not collect or use your data" in low:
        row["privacy_statement"] = "declares that no data are collected or used"
    elif "has disclosed the following information" in low or "handles the following" in low:
        row["privacy_statement"] = "data collection disclosed"
    else:
        notes.append("privacy section not recognised")
    start = low.find("handles the following")
    if start >= 0:
        end = low.find("this developer declares", start)
        part = low[start:end if end > start else start + 1500]
        row["declared_categories"] = "; ".join(c for c in CATEGORIES if c.lower() in part)
        if not row["declared_categories"]:
            notes.append("data categories not recognised")
    row["declares_not_sold"] = "yes" if "not being sold to third parties" in low else ""
    row["declares_only_core_use"] = "yes" if "unrelated to the item's core functionality" in low else ""
    try:
        a = next(i for i, l in enumerate(lines) if l.lower() == "overview")
        stops = ("details", "privacy", "support", "related", "you might also like", "ratings", "reviews")
        b = next((i for i in range(a + 1, len(lines)) if lines[i].lower() in stops or re.fullmatch(r"\d(\.\d)? out of 5", lines[i].lower())), len(lines))
        desc = " ".join(lines[a + 1:b])
        row["description_chars"] = len(desc)
        row["description_start"] = desc[:300]
    except StopIteration:
        notes.append("description not recognised")
    if not row["users"]:
        notes.append("users not recognised")
    row["notes"] = "; ".join(notes)
    return row


CONSENT = "Before you continue to Google"


def pass_consent(page):
    for _ in range(3):
        if "consent.google" not in page.url and CONSENT not in page.inner_text("body")[:2000]:
            return
        for label in ("Reject all", "Reject All"):
            try:
                page.get_by_role("button", name=label).first.click(timeout=3000)
                break
            except Exception:
                continue
        try:
            page.wait_for_url("**chromewebstore.google.com/**", timeout=20000)
        except Exception:
            pass
        page.wait_for_timeout(2000)


def fetch(page, ext_id):
    page.goto(f"https://chromewebstore.google.com/detail/{ext_id}?hl=en", timeout=60000, wait_until="domcontentloaded")
    page.wait_for_timeout(2500)
    pass_consent(page)
    try:
        page.get_by_role("button", name="No thanks").click(timeout=1000)
    except Exception:
        pass
    for _ in range(8):
        page.mouse.wheel(0, 2500)
        page.wait_for_timeout(350)
    text = page.inner_text("body")
    if CONSENT in text[:2000]:
        raise RuntimeError("Google's cookie question could not be answered; the store page was not reached")
    links = page.eval_on_selector_all("a[href]", "els => els.map(a => ({text: a.innerText, href: a.href}))")
    return text, page.content(), links, page.url


def ids_with_findings(path, only_sent):
    ids = []
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            wanted = r["class"] == "confirmed transmission" if only_sent else r["class"] != "not observed"
            if wanted and r["extension"] not in ids:
                ids.append(r["extension"])
    return ids


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ids", nargs="*", help="extension ids (default: all with a finding in the evidence file)")
    ap.add_argument("--evidence", default=EVIDENCE, help="evidence.csv of the first tier")
    ap.add_argument("--only-transmitting", action="store_true", help="only extensions with a confirmed transmission")
    ap.add_argument("--parse-only", action="store_true", help="fill the table from the saved pages only")
    ap.add_argument("--force", action="store_true", help="open the store again for pages that are already saved")
    ap.add_argument("--headless", action="store_true")
    args = ap.parse_args()
    ids = args.ids or ids_with_findings(args.evidence, args.only_transmitting)
    os.makedirs(PAGES, exist_ok=True)
    def saved(i):
        path = os.path.join(PAGES, i + ".txt")
        return os.path.exists(path) and CONSENT not in open(path, encoding="utf-8").read(2000)
    todo = [] if args.parse_only else [i for i in ids if args.force or not saved(i)]
    print(f"{len(ids)} extensions; {len(todo)} store pages to open")
    if todo:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=args.headless)
            page = browser.new_page(locale="en-US", viewport={"width": 1280, "height": 1600})
            try:
                for n, ext_id in enumerate(todo, 1):
                    try:
                        text, html, links, url = fetch(page, ext_id)
                    except Exception as exc:
                        print(f"  [{n}/{len(todo)}] {ext_id}  FAILED: {type(exc).__name__}: {str(exc)[:100]}")
                        continue
                    for ext, content in ((".txt", text), (".html", html)):
                        with open(os.path.join(PAGES, ext_id + ext), "w", encoding="utf-8") as f:
                            f.write(content)
                    with open(os.path.join(PAGES, ext_id + ".json"), "w", encoding="utf-8") as f:
                        json.dump({"id": ext_id, "url": url, "fetched": datetime.date.today().isoformat(),
                                   "links": links}, f, ensure_ascii=False)
                    print(f"  [{n}/{len(todo)}] {ext_id}  saved ({len(text)} characters)")
                    time.sleep(1.5)
            except KeyboardInterrupt:
                print("\nStopped. Run the same command again to continue.")
            finally:
                browser.close()
    names = {}
    if os.path.exists(args.evidence):
        with open(args.evidence, encoding="utf-8", newline="") as f:
            names = {r["extension"]: r["name"] for r in csv.DictReader(f)}
    rows = []
    for ext_id in ids:
        if not saved(ext_id):
            rows.append({**{k: "" for k in FIELDS}, "id": ext_id, "name": names.get(ext_id, ""), "notes": "store page not saved yet"})
            continue
        text = open(os.path.join(PAGES, ext_id + ".txt"), encoding="utf-8").read()
        info = json.load(open(os.path.join(PAGES, ext_id + ".json"), encoding="utf-8"))
        row = parse(ext_id, text, info.get("links", []), info.get("url", ""))
        row["name"], row["fetched"] = names.get(ext_id, ""), info.get("fetched", "")
        rows.append(row)
    with open(OUT, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    done = [r for r in rows if r["available"]]
    print(f"\n{len(done)} of {len(rows)} pages read -> {os.path.relpath(OUT, config.BASE)}")
    print("  not available in the store:", sum(r["available"] == "no" for r in done))
    for label in ("data collection disclosed", "declares that no data are collected or used", "no information provided"):
        print(f"  {label}:", sum(r["privacy_statement"] == label for r in done))
    gaps = sum(1 for r in done if r["available"] == "yes" and r["notes"])
    if gaps:
        print(f"  {gaps} page(s) with parts that were not recognised: see the 'notes' column")


if __name__ == "__main__":
    main()
