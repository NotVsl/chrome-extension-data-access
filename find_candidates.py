#!/usr/bin/env python3
"""Collects candidate extensions from the Chrome Web Store."""
import argparse, csv, datetime, os, re

from playwright.sync_api import sync_playwright

import config

GROUPS = {
    "AI assistants":      ["AI assistant", "ChatGPT", "AI chat", "AI sidebar", "GPT", "AI summarizer", "AI copilot",
                           "chatbot", "Gemini", "Claude", "DeepSeek", "AI search", "AI agent", "summarize"],
    "writing assistants": ["grammar checker", "writing assistant", "paraphrase", "spell checker", "AI writer",
                           "rewrite", "proofread", "email writer", "text expander", "autocomplete", "essay"],
    "translators":        ["translator", "translate page", "translate", "dictionary", "language learning",
                           "subtitles translate", "translate selected text", "bilingual", "DeepL"],
    "shopping assistants": ["coupons", "price tracker", "cashback", "shopping assistant", "promo codes",
                            "price comparison", "deals", "price history", "Amazon", "AliExpress", "discount"],
    "reading and notes":  ["reader mode", "highlighter", "web clipper", "notes", "text to speech", "read aloud",
                           "annotate", "bookmark notes", "save article", "read later", "sticky notes", "pdf reader"],
}
ID = re.compile(r"/detail/(?:[^/]+/)?([a-p]{32})")
USERS = re.compile(r"([\d][\d,.\s]*)(\+)?\s+users", re.I)


MAX_RESULTS = 300
MAX_ROUNDS = 3000


def search(page, term):
    page.goto("https://chromewebstore.google.com/search/" + term.replace(" ", "%20") + "?hl=en", timeout=60000)
    page.wait_for_timeout(3000)
    count = lambda: page.locator("a[href*='/detail/']").count()
    try:
        page.get_by_role("button", name="No thanks").click(timeout=1500)
    except Exception:
        pass
    stalled = 0
    for _ in range(MAX_ROUNDS):
        before = count()
        page.mouse.wheel(0, 20000)
        page.wait_for_timeout(700)
        try:
            page.get_by_text("Load more", exact=True).first.click(timeout=2500)
        except Exception:
            pass
        page.wait_for_timeout(1500)
        now = count()
        print(f"\r    loading results for '{term}': {now}", end="", flush=True)
        stalled = stalled + 1 if now == before else 0
        if stalled >= 4 or (MAX_RESULTS and now >= MAX_RESULTS):
            break
    print()
    hrefs = page.eval_on_selector_all("a[href*='/detail/']", "els => els.map(e => e.getAttribute('href'))")
    return list(dict.fromkeys(m.group(1) for h in hrefs for m in [ID.search(h or "")] if m))


def details(page, ext_id):
    page.goto(f"https://chromewebstore.google.com/detail/{ext_id}?hl=en", timeout=60000)
    page.wait_for_timeout(1500)
    name = (page.locator("h1").first.inner_text(timeout=5000) or "").strip()
    m = USERS.search(page.inner_text("body"))
    users = int(re.sub(r"\D", "", m.group(1))) if m else 0
    return name, users


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--top", type=int, default=40, help="candidates kept per group (0 = all)")
    ap.add_argument("--min-users", type=int, default=0, help="ignore extensions with fewer users")
    ap.add_argument("--per-term", type=int, default=300, help="results loaded per search term (0 = all that the store shows)")
    ap.add_argument("--no-search", action="store_true", help="do not search again; only write ids.txt from candidates.csv")
    ap.add_argument("--headless", action="store_true")
    args = ap.parse_args()
    global MAX_RESULTS
    MAX_RESULTS = args.per_term

    rows, seen = [], {}
    out = os.path.join(os.path.dirname(config.SAMPLE_CSV), "candidates.csv")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    if os.path.exists(out):
        with open(out, encoding="utf-8", newline="") as f:
            rows = [dict(r, users=int(r["users"] or 0)) for r in csv.DictReader(f)]
        seen = {r["id"]: True for r in rows}
        print(f"continuing: {len(rows)} extensions already collected")
    fields = ["group", "id", "name", "users", "search_term", "date"]

    def save():
        with open(out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=args.headless) if not args.no_search else None
        page = browser.new_page(locale="en-US") if browser else None
        for group, terms in (GROUPS.items() if browser else []):
            for term in terms:
                try:
                    ids = search(page, term)
                except Exception as exc:
                    print(f"  search '{term}' failed: {exc}")
                    continue
                print(f"{group}: '{term}' -> {len(ids)} results")
                new = [i for i in ids if i not in seen]
                for n, ext_id in enumerate(ids):
                    if ext_id not in seen:
                        print(f"\r    reading store pages: {new.index(ext_id) + 1}/{len(new)}", end="", flush=True)
                    if ext_id in seen:
                        continue
                    try:
                        name, users = details(page, ext_id)
                    except Exception:
                        name, users = "", 0
                    seen[ext_id] = True
                    rows.append({"group": group, "id": ext_id, "name": name, "users": users, "search_term": term,
                                 "date": datetime.date.today().isoformat()})
                print()
                save()
        if browser:
            browser.close()

    rows.sort(key=lambda r: (list(GROUPS).index(r["group"]), -r["users"]))
    save()
    with open(os.path.join(config.BASE, "ids.txt"), "w", encoding="utf-8") as f:
        for group in GROUPS:
            best = [r for r in rows if r["group"] == group and r["users"] >= args.min_users]
            best = best[:args.top] if args.top else best
            f.write(f"# {group}\n")
            for r in best:
                f.write(f"{r['id']}, {group}    # {r['users']} users, {r['name']}\n")
            print(f"{group}: {len(best)} candidates, from {best[0]['users'] if best else 0} to {best[-1]['users'] if best else 0} users")
    kept = f"top {args.top}" if args.top else "all"
    print(f"\n{len(rows)} extensions in {out}; {kept} per group written to ids.txt")
    print("Check candidates.csv: remove extensions that do not belong to their group, then run fetch_extensions.py ids.txt")


if __name__ == "__main__":
    main()
