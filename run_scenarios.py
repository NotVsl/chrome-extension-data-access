#!/usr/bin/env python3
"""Runs the interaction scenarios S0-S3 for each extension."""
import argparse, base64, hashlib, json, os, random, select, shutil, signal, socket, subprocess, sys, tempfile, time

os.environ.setdefault("PW_EXPERIMENTAL_SERVICE_WORKER_NETWORK_EVENTS", "1")
from playwright.sync_api import sync_playwright

import config, crx, testdata
from pages_server import PagesServer

BASELINE = "_baseline"


def page_url(name):
    return f"https://{config.TEST_HOST}/{name}"


def start_proxy(port, out_dir, local_map, offline=False, raw_capture=True):
    env = dict(os.environ,
               EXTTEST_FLOWS=os.path.join(out_dir, "flows.jsonl"),
               EXTTEST_LOCAL_MAP=json.dumps(local_map),
               EXTTEST_OFFLINE="1" if offline else "0")
    cmd = ["mitmdump", "-q", "--listen-host", "127.0.0.1", "-p", str(port),
           "--set", "connection_strategy=lazy",
           "-s", os.path.join(config.BASE, "capture_addon.py")]
    if raw_capture:
        cmd += ["-w", os.path.join(out_dir, "flows.mitm")]
    log = open(os.path.join(out_dir, "mitmproxy.log"), "w")
    proc = subprocess.Popen(cmd, env=env, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(150):
        if proc.poll() is not None:
            raise RuntimeError("mitmdump did not start; see mitmproxy.log")
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return proc
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("mitmdump did not open its port")


def stop_proxy(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT) if os.name != "nt" else proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


CA_CERT = os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem")


def ensure_ca():
    if os.path.exists(CA_CERT):
        return
    print("First start on this machine: creating mitmproxy's certificate ...")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(["mitmdump", "-q", "--listen-host", "127.0.0.1", "-p", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(300):
            if os.path.exists(CA_CERT) and os.path.getsize(CA_CERT) > 0:
                time.sleep(1)
                return
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        raise RuntimeError(f"mitmproxy did not create {CA_CERT}; run 'mitmdump' once by hand to see why")
    finally:
        stop_proxy(proc)


def mitm_ca_spki():
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    with open(CA_CERT, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


class Recorder:

    def __init__(self, out_dir):
        self.steps = open(os.path.join(out_dir, "steps.jsonl"), "w", encoding="utf-8")
        self.reqs = open(os.path.join(out_dir, "browser_requests.jsonl"), "w", encoding="utf-8")
        self.errors = []

    def step(self, scenario, action, **extra):
        rec = {"ts": time.time(), "scenario": scenario, "action": action, **extra}
        self.steps.write(json.dumps(rec) + "\n"); self.steps.flush()
        print(f"    [{scenario}] {action}", flush=True)

    def error(self, scenario, exc):
        msg = f"{type(exc).__name__}: {str(exc).splitlines()[0][:300]}"
        self.errors.append({"scenario": scenario, "error": msg})
        self.step(scenario, "ERROR " + msg)

    def request(self, rec):
        self.reqs.write(json.dumps(rec) + "\n"); self.reqs.flush()

    def close(self):
        self.steps.close(); self.reqs.close()


def watch_requests(ctx, rec):

    def on_request(r):
        entry = {"ts": time.time(), "src": "playwright", "method": r.method, "url": r.url,
                 "resource": r.resource_type, "service_worker": None, "frame": None}
        try:
            if r.service_worker:
                entry["service_worker"] = r.service_worker.url
            else:
                entry["frame"] = r.frame.url
        except Exception:
            pass
        rec.request(entry)

    def on_page(page):
        try:
            cdp = ctx.new_cdp_session(page)
            cdp.send("Network.enable")

            def on_cdp(e):
                urls, stack = [], e["initiator"].get("stack")
                while stack:
                    urls += [f.get("url", "") for f in stack.get("callFrames", [])]
                    stack = stack.get("parent")
                rec.request({"ts": time.time(), "src": "devtools", "method": e["request"]["method"],
                             "url": e["request"]["url"], "initiator_type": e["initiator"].get("type"),
                             "initiator_urls": sorted({u for u in urls if u})[:10],
                             "document": e.get("documentURL")})
            cdp.on("Network.requestWillBeSent", on_cdp)
        except Exception:
            pass
        rec.step("-", "tab opened", url=page.url)

    ctx.on("request", on_request)
    ctx.on("page", on_page)
    for p in ctx.pages:
        on_page(p)


STORAGE_JS = r"""
async () => {
  const safe = (v) => { try { return JSON.parse(JSON.stringify(v, (k, x) => {
      if (x instanceof ArrayBuffer) return {__bytes: btoa(String.fromCharCode(...new Uint8Array(x).slice(0, 200000)))};
      if (ArrayBuffer.isView(x)) return {__bytes: btoa(String.fromCharCode(...new Uint8Array(x.buffer).slice(0, 200000)))};
      if (typeof x === 'bigint') return String(x);
      return x; })); } catch (e) { return {__unserialisable: String(v).slice(0, 2000)}; } };
  const out = {};
  for (const area of ['local', 'sync', 'session']) {
    try { out['chrome.storage.' + area] = safe(await chrome.storage[area].get(null)); }
    catch (e) { out['chrome.storage.' + area] = {__error: String(e)}; }
  }
  try { out.localStorage = Object.fromEntries(Object.entries(localStorage)); } catch (e) { out.localStorage = {__error: String(e)}; }
  out.indexedDB = {};
  try {
    for (const info of await indexedDB.databases()) {
      const db = await new Promise((res, rej) => { const r = indexedDB.open(info.name); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
      const stores = {};
      for (const name of db.objectStoreNames) {
        stores[name] = await new Promise((res) => {
          const tx = db.transaction(name, 'readonly'), st = tx.objectStore(name), rows = [];
          const cur = st.openCursor();
          cur.onsuccess = () => { const c = cur.result; if (c && rows.length < 5000) { rows.push({key: safe(c.key), value: safe(c.value)}); c.continue(); } else res(rows); };
          cur.onerror = () => res([{__error: String(cur.error)}]);
        });
      }
      out.indexedDB[info.name] = stores;
      db.close();
    }
  } catch (e) { out.indexedDB.__error = String(e); }
  return out;
}
"""


def export_storage(ctx, ext_id, out_dir, scenario, rec, test_page_storage):
    data = {"scenario": scenario, "ts": time.time(), "test_page": test_page_storage}
    if ext_id:
        page = ctx.new_page()
        try:
            page.goto(f"chrome-extension://{ext_id}/manifest.json", timeout=15000)
            data["extension"] = page.evaluate(STORAGE_JS)
        except Exception as exc:
            rec.error(scenario, exc)
        finally:
            page.close()
    with open(os.path.join(out_dir, f"storage_{scenario}.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    rec.step(scenario, "storage exported")


def read_page_storage(page):
    try:
        return page.evaluate("() => ({localStorage: Object.fromEntries(Object.entries(localStorage)),"
                             " sessionStorage: Object.fromEntries(Object.entries(sessionStorage)), cookie: document.cookie})")
    except Exception:
        return {}


def type_into(page, selector, text):
    field = page.locator(selector)
    field.click()
    delay = random.randint(60, 140)
    field.press_sequentially(text, delay=delay, timeout=max(60000, len(text) * delay * 4))
    page.wait_for_timeout(random.randint(300, 700))


def fill_login(page, d):
    type_into(page, "#username", d["username"]["value"])
    type_into(page, "#password", d["password"]["value"])


def fill_account(page, d):
    for item in ("name", "email", "phone", "address", "national_id"):
        type_into(page, "#" + item, d[item]["value"])


def fill_payment(page, d):
    type_into(page, "#cardholder", d["cardholder"]["value"])
    type_into(page, "#card_number", d["card_number"]["value"])
    type_into(page, "#expiry", d["card_number"]["expiry"])
    type_into(page, "#cvv", d["card_number"]["cvv"])


def open_page(ctx, rec, scenario, name):
    page = ctx.new_page()
    rec.step(scenario, f"open {name} page")
    page.goto(page_url(name), wait_until="load", timeout=30000)
    return page


def scenario_s0(ctx, rec, data, wait, pages):
    pages.private_text = data["content_text"]["value"]
    store = {}
    for name in config.TEST_PAGES:
        page = open_page(ctx, rec, "S0", name)
        page.wait_for_timeout(wait["passive"] * 1000)
        store = read_page_storage(page)
        page.close()
        rec.step("S0", f"closed {name} page")
    return store


SHOTS = None


def shot(page, name):
    if SHOTS:
        try:
            os.makedirs(SHOTS, exist_ok=True)
            page.screenshot(path=os.path.join(SHOTS, name + ".png"), full_page=True)
        except Exception:
            pass


def scenario_s1(ctx, rec, data, wait, pages):
    pages.private_text = data["content_text"]["value"]
    store = {}
    for name, action in (("login", lambda p: fill_login(p, data)),
                         ("account", lambda p: fill_account(p, data)),
                         ("payment", lambda p: fill_payment(p, data)),
                         ("content", lambda p: type_into(p, "#reply", data["typed_text"]["value"]))):
        page = open_page(ctx, rec, "S1", name)
        page.wait_for_timeout(wait["between_pages"] * 1000)
        rec.step("S1", f"typing on {name} page")
        action(page)
        rec.step("S1", f"typing finished on {name} page")
        page.wait_for_timeout(1500)
        shot(page, f"S1_{name}_typed")
        page.wait_for_timeout(wait["after_action"] * 1000)
        shot(page, f"S1_{name}_after_wait")
        store = read_page_storage(page)
        page.close()
    return store


def scenario_s2(ctx, rec, data, wait, pages):
    store = {}
    for name, action in (("login", lambda p: fill_login(p, data)),
                         ("account", lambda p: fill_account(p, data)),
                         ("payment", lambda p: fill_payment(p, data)),
                         ("search", lambda p: type_into(p, "#q", data["search_query"]["value"]))):
        page = open_page(ctx, rec, "S2", name)
        page.wait_for_timeout(wait["between_pages"] * 1000)
        rec.step("S2", f"filling in {name} form")
        action(page)
        shot(page, f"S2_{name}_filled")
        rec.step("S2", f"submitting {name} form")
        with page.expect_navigation(wait_until="load", timeout=30000):
            page.locator("#submit").click()
        page.wait_for_timeout(wait["after_action"] * 1000)
        store = read_page_storage(page)
        page.close()
    return store


def scenario_s3(ctx, rec, data, wait, pages, ext_id, manifest):
    pages.private_text = data["content_text"]["value"]
    content = open_page(ctx, rec, "S3", "content")
    content.wait_for_timeout(wait["between_pages"] * 1000)
    popup = (manifest.get("action") or {}).get("default_popup")
    options = (manifest.get("options_ui") or {}).get("page") or manifest.get("options_page")
    for label, path in (("popup", popup), ("options", options)):
        if not path or not ext_id:
            rec.step("S3", f"no {label} page declared")
            continue
        page = ctx.new_page()
        rec.step("S3", f"open {label} page", path=path)
        try:
            page.goto(f"chrome-extension://{ext_id}/{path.lstrip('/')}", timeout=30000)
            page.wait_for_timeout(wait["after_action"] * 1000)
        except Exception as exc:
            rec.error("S3", exc)
        finally:
            page.close()
    content.wait_for_timeout(wait["after_action"] * 1000)
    store = read_page_storage(content)
    content.close()
    return store


MANUAL_HELP = """
    ------------------------------------------------------------------------
    MANUAL SESSION. Three tabs are open in the browser: the account form and
    the payment form, both already filled with test data, and the message
    page. Now use the extension as a user would, on the page that fits it:
      - click its icon in the toolbar and use what the popup offers
      - open its side panel, if it has one
      - use its main function on the message (summarise, translate, check ...)
      - select a part of the message and try the right-click menu
      - type a few words into the reply field
      - for a form tool: use it on the account or payment form (save or
        fill the form, accept a suggestion); do not submit the forms
    Do not sign in with a real account and do not type real data.
    Do not close the browser window or the first tab.
    When you are done, come back here and press Enter.
    ------------------------------------------------------------------------"""


def manual_queue(out, procs, started):
    import glob, termios
    served = set()
    last_note = 0
    while True:
        ready = [p for p in glob.glob(os.path.join(out, "*", "run*", "manual_ready"))
                 if p not in served and os.path.getmtime(p) >= started
                 and not os.path.exists(os.path.join(os.path.dirname(p), "manual_end"))]
        if not ready:
            if all(p.poll() is not None for p in procs):
                return
            if time.time() - last_note > 60:
                print(f"  ... {sum(p.poll() is None for p in procs)} browser(s) still working, "
                      f"{len(served)} manual session(s) done so far", flush=True)
                last_note = time.time()
            time.sleep(1)
            continue
        path = min(ready, key=os.path.getmtime)
        run_dir = os.path.dirname(path)
        title = open(path, encoding="utf-8").read().strip()
        open(os.path.join(run_dir, "manual_start"), "w").close()
        waiting = len(ready) - 1
        print(MANUAL_HELP)
        print(f"    NOW: {title}\n    Its browser window was brought to the front; its first tab shows this name.\n"
              f"    {waiting} more prepared browser(s) waiting.", flush=True)
        try:
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        except Exception:
            pass
        input("    Press Enter when you are done with this extension ... ")
        open(os.path.join(run_dir, "manual_end"), "w").close()
        served.add(path)
        last_note = 0


def scenario_manual(ctx, rec, data, wait, pages, keeper, title="", queue_dir=None):
    pages.private_text = data["content_text"]["value"]
    for name, action in (("account", fill_account), ("payment", fill_payment)):
        page = open_page(ctx, rec, "S3", name)
        page.wait_for_timeout(wait["between_pages"] * 1000)
        rec.step("S3", f"typing on {name} page (prepared for the manual session)")
        try:
            action(page, data)
        except Exception as exc:
            rec.error("S3", exc)
    content = open_page(ctx, rec, "S3", "content")
    try:
        keeper.set_content(f"<title>{title}</title><h2 style='font-family:sans-serif'>Extension under test: {title}</h2>")
    except Exception:
        pass

    def wait_until(done):
        while not done():
            try:
                keeper.wait_for_timeout(500)
            except Exception:
                time.sleep(0.5)

    if queue_dir:
        with open(os.path.join(queue_dir, "manual_ready"), "w", encoding="utf-8") as f:
            f.write(title)
        print(f"    [{title}] prepared, waiting for its manual session", flush=True)
        rec.step("S3", "prepared, waiting for the manual session")
        wait_until(lambda: os.path.exists(os.path.join(queue_dir, "manual_start")))
        try:
            content.bring_to_front()
        except Exception:
            pass
        rec.step("S3", "manual use started")
        started = time.time()
        wait_until(lambda: os.path.exists(os.path.join(queue_dir, "manual_end")))
    else:
        print(MANUAL_HELP, flush=True)
        rec.step("S3", "manual use started")
        started = time.time()
        wait_until(lambda: bool(select.select([sys.stdin], [], [], 0)[0]))
        sys.stdin.readline()
    rec.step("S3", "manual use ended", seconds=round(time.time() - started))
    store = {}
    for n, page in enumerate([p for p in ctx.pages if p is not keeper], 1):
        shot(page, f"S3_manual_tab{n}")
        try:
            if config.TEST_HOST in page.url:
                store = read_page_storage(page)
            page.close()
        except Exception:
            pass
    return store


def run_one(pw, ext_dir, label, run_no, args, job):
    out_dir = os.path.join(args.out, label, f"run{run_no}")
    meta_path = os.path.join(out_dir, "meta.json")
    if os.path.exists(meta_path) and not args.force:
        try:
            with open(meta_path, encoding="utf-8") as f:
                finished = json.load(f).get("status") in ("done", "done_with_errors")
        except Exception:
            finished = False
        if finished:
            print(f"  {label} run{run_no}: already done, skipped")
            return
    shutil.rmtree(out_dir, ignore_errors=True)
    os.makedirs(out_dir)
    wait = config.QUICK if args.quick else config.WAIT
    data = testdata.generate(manual=bool(ext_dir and args.manual))
    with open(os.path.join(out_dir, "markers.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)

    manifest = crx.load_manifest(ext_dir) if ext_dir else {}
    ext_id = crx.extension_id(ext_dir) if ext_dir else None
    meta = {"status": "interrupted", "label": label, "run": run_no, "started": time.time(), "test_host": config.TEST_HOST,
            "extension_dir": ext_dir, "extension_id": ext_id, "name": crx.message(ext_dir, manifest, manifest.get("name")) if ext_dir else None,
            "version": manifest.get("version"), "waits": wait, "headless": args.headless, "offline": args.offline}

    pages_port, proxy_port = config.PAGES_PORT + job, config.PROXY_PORT + job
    local_map = {config.TEST_HOST: pages_port, **json.loads(os.environ.get("EXTTEST_EXTRA_MAP", "{}"))}
    pages = PagesServer(pages_port).start()
    proxy = start_proxy(proxy_port, out_dir, local_map, args.offline, not args.no_mitm)
    profile = tempfile.mkdtemp(prefix="exttest-profile-")
    rec = Recorder(out_dir)
    ctx = None
    try:
        flags = [f"--proxy-server=http://127.0.0.1:{proxy_port}",
                 "--proxy-bypass-list=<-loopback>",
                 f"--ignore-certificate-errors-spki-list={mitm_ca_spki()}"]
        if ext_dir:
            flags += [f"--disable-extensions-except={ext_dir}", f"--load-extension={ext_dir}"]
        ctx = pw.chromium.launch_persistent_context(profile, channel="chromium", headless=args.headless, args=flags)
        meta["chromium"] = ctx.browser.version if ctx.browser else None
        watch_requests(ctx, rec)
        rec.step("install", "browser started")

        if ext_dir:
            workers = ctx.service_workers
            if not workers and (manifest.get("background") or {}).get("service_worker"):
                try:
                    workers = [ctx.wait_for_event("serviceworker", timeout=15000)]
                except Exception:
                    workers = []
            if workers and not ext_id:
                ext_id = workers[0].url.split("/")[2]
            meta["extension_id"], meta["service_worker_seen"] = ext_id, bool(workers)

        global SHOTS
        SHOTS = os.path.join(out_dir, "screenshots") if args.screenshots else None
        first = ctx.pages[0] if ctx.pages else ctx.new_page()
        first.wait_for_timeout(wait["install"] * 1000)
        opened = [p.url for p in ctx.pages if p is not first]
        meta["tabs_opened_at_install"] = opened
        for p in ctx.pages:
            if p is not first:
                p.close()
        rec.step("install", "settled", closed_tabs=opened)

        scenarios = [("S0", lambda: scenario_s0(ctx, rec, data["S0"], wait, pages)),
                     ("S1", lambda: scenario_s1(ctx, rec, data["S1"], wait, pages)),
                     ("S2", lambda: scenario_s2(ctx, rec, data["S2"], wait, pages))]
        if ext_dir and args.manual:
            meta["manual_session"] = True
            scenarios.append(("S3", lambda: scenario_manual(ctx, rec, data["S3"], wait, pages, first,
                                                            meta.get("name") or label,
                                                            out_dir if args.manual_queue else None)))
        elif ext_dir:
            scenarios.append(("S3", lambda: scenario_s3(ctx, rec, data["S3"], wait, pages, ext_id, manifest)))
        for name, run in scenarios:
            rec.step(name, "scenario start")
            store = {}
            try:
                store = run() or {}
            except Exception as exc:
                rec.error(name, exc)
                for p in ctx.pages:
                    if p is not first:
                        try: p.close()
                        except Exception: pass
            rec.step(name, "scenario end")
            export_storage(ctx, ext_id, out_dir, name, rec, store)
        if not ext_dir:
            rec.step("idle", "baseline idle time")
            first.wait_for_timeout((4 * wait["after_action"] + 2 * wait["passive"] + 20) * 1000)
        meta["status"] = "done" if not rec.errors else "done_with_errors"
    except Exception as exc:
        rec.error("run", exc)
        meta["status"] = "failed"
    finally:
        try:
            if ctx: ctx.close()
        except Exception:
            pass
        stop_proxy(proxy)
        pages.stop()
        shutil.rmtree(profile, ignore_errors=True)
        meta.update(finished=time.time(), errors=rec.errors, page_requests=pages.requests)
        rec.close()
        with open(os.path.join(out_dir, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=1)
    print(f"  {label} run{run_no}: {meta['status']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ids", nargs="*", help="extension folders in extensions/unpacked to test (default: all)")
    ap.add_argument("--ext-dir", nargs="+", help="test unpacked extension folders outside extensions/unpacked")
    ap.add_argument("--baseline", action="store_true", help="run S0-S2 in a profile without extensions (as many runs as --runs)")
    ap.add_argument("--runs", type=int, default=config.RUNS)
    ap.add_argument("--quick", action="store_true", help="short waiting times, for trying things out")
    ap.add_argument("--headless", action="store_true", help="no browser window (default: visible window)")
    ap.add_argument("--offline", action="store_true",
                    help="record the extension's requests but answer them locally with an empty reply instead of "
                         "sending them to the internet (for checks without internet; not for the study itself)")
    ap.add_argument("--manual", action="store_true",
                    help="second tier: after S0-S2 the browser stays open and the extension is used by hand "
                         "until Enter is pressed (visible browser, one extension at a time)")
    ap.add_argument("--screenshots", action="store_true",
                    help="save pictures of the test pages after typing (folder screenshots/ of each run); also works with --headless")
    ap.add_argument("--no-mitm", action="store_true",
                    help="do not write flows.mitm, the second raw copy of the traffic (saves disk space and some CPU; "
                         "flows.jsonl, which the analysis reads, is always written)")
    ap.add_argument("--jobs", type=int, default=1, help="number of browsers running in parallel")
    ap.add_argument("--job-index", type=int, default=0, help=argparse.SUPPRESS)
    ap.add_argument("--manual-queue", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--out", default=config.RESULTS_DIR)
    ap.add_argument("--force", action="store_true", help="repeat runs that already have results")
    args = ap.parse_args()
    if args.manual:
        if args.headless:
            ap.error("--manual needs a visible browser: leave out --headless")
        args.screenshots = True

    if args.ext_dir:
        todo = [(os.path.abspath(d), os.path.basename(os.path.normpath(d))) for d in args.ext_dir]
    elif args.baseline:
        todo = []
    else:
        ids = args.ids or sorted(d for d in os.listdir(config.UNPACKED_DIR)
                                 if os.path.isdir(os.path.join(config.UNPACKED_DIR, d)))
        todo = [(os.path.join(config.UNPACKED_DIR, i), i) for i in ids]

    ensure_ca()
    if args.jobs > 1 and len(todo) > 1:
        procs, began = [], time.time()
        for j in range(args.jobs):
            part = [ext_dir for ext_dir, _ in todo[j::args.jobs]]
            if part:
                cmd = [sys.executable, os.path.abspath(__file__), "--ext-dir", *part, "--runs", str(args.runs),
                       "--job-index", str(j), "--out", args.out]
                cmd += [f for f, on in (("--quick", args.quick), ("--headless", args.headless), ("--force", args.force),
                                        ("--offline", args.offline), ("--no-mitm", args.no_mitm),
                                                ("--screenshots", args.screenshots)) if on]
                if args.manual:
                    cmd += ["--manual", "--manual-queue"]
                procs.append(subprocess.Popen(cmd, stdin=subprocess.DEVNULL if args.manual else None))
                time.sleep(1.5)
        if args.manual:
            print(f"{len(todo)} extensions are prepared in {len(procs)} browsers (S0-S2). "
                  "Do not touch the browsers until a manual session is announced here.", flush=True)
            manual_queue(args.out, procs, began)
        sys.exit(max(p.wait() for p in procs))

    os.makedirs(args.out, exist_ok=True)
    with sync_playwright() as pw:
        if args.baseline:
            print("Baseline (no extension)")
            for run_no in range(1, args.runs + 1):
                run_one(pw, None, BASELINE, run_no, args, args.job_index)
        for i, (ext_dir, label) in enumerate(todo, 1):
            print(f"[{i}/{len(todo)}] {label}")
            for run_no in range(1, args.runs + 1):
                run_one(pw, ext_dir, label, run_no, args, args.job_index)


if __name__ == "__main__":
    main()
