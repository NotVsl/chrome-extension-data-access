#!/usr/bin/env python3
"""Downloads, archives and unpacks extension packages and checks the selection criteria."""
import argparse, csv, datetime, errno, glob, hashlib, os, re, shutil, sys, urllib.error, urllib.request

import config, crx

REJECTED_DIR = os.path.join(config.BASE, "extensions", "rejected")
FAILED_CSV = os.path.join(config.BASE, "extensions", "fetch_failed.csv")
FIELDS = ["id", "group", "name", "version", "manifest_version", "mv3", "all_sites", "all_sites_via", "meets_package_criteria",
          "service_worker", "popup", "options_page", "crx_sha256", "downloaded",
          "users", "store_category", "free", "english_ui", "needs_account", "disclosed_data", "privacy_policy_url", "notes"]
URL = ("https://clients2.google.com/service/update2/crx?response=redirect&os=linux&arch=x64&os_arch=x86_64"
       "&prod=chromiumcrx&prodversion={ver}&lang=en-US&acceptformat=crx2,crx3&x=id%3D{id}%26installsource%3Dondemand%26uc")


def chromium_version():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch()
        v = b.version
        b.close()
    return v


def download(ext_id, version):
    os.makedirs(config.ARCHIVE_DIR, exist_ok=True)
    tmp = os.path.join(config.ARCHIVE_DIR, ext_id + ".download")
    req = urllib.request.Request(URL.format(ver=version, id=ext_id), headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f)
    if os.path.getsize(tmp) < 100:
        os.remove(tmp)
        raise RuntimeError("the store returned no package (removed, or not available for this browser version)")
    return tmp


def inspect(crx_path, group="", keep_rejected=False):
    tmp_dir = os.path.join(config.BASE, "extensions", "_tmp")
    ext_id = crx.unpack_crx(crx_path, tmp_dir)
    m = crx.load_manifest(tmp_dir)
    host_all = crx.matches_all_sites(m.get("host_permissions"))
    cs_all = any(crx.matches_all_sites(cs.get("matches")) for cs in m.get("content_scripts", []))
    mv3 = m.get("manifest_version") == 3
    ok = mv3 and (host_all or cs_all)
    with open(crx_path, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    version = m.get("version", "")
    archived = os.path.join(config.ARCHIVE_DIR, f"{ext_id}_{version}.crx")
    os.makedirs(config.ARCHIVE_DIR, exist_ok=True)
    if os.path.abspath(crx_path) != archived:
        (shutil.move if crx_path.endswith(".download") else shutil.copyfile)(crx_path, archived)
    name = crx.message(tmp_dir, m, m.get("name"))
    for d in (os.path.join(config.UNPACKED_DIR, ext_id), os.path.join(REJECTED_DIR, ext_id)):
        shutil.rmtree(d, ignore_errors=True)
    if ok or keep_rejected:
        dest = os.path.join(config.UNPACKED_DIR if ok else REJECTED_DIR, ext_id)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.move(tmp_dir, dest)
    else:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return {"id": ext_id, "group": group, "name": name, "version": version,
            "manifest_version": m.get("manifest_version"), "mv3": "yes" if mv3 else "no",
            "all_sites": "yes" if host_all or cs_all else "no",
            "all_sites_via": " + ".join(x for x, on in (("host_permissions", host_all), ("content_scripts", cs_all)) if on),
            "meets_package_criteria": "yes" if ok else "no",
            "service_worker": "yes" if (m.get("background") or {}).get("service_worker") else "no",
            "popup": (m.get("action") or {}).get("default_popup", ""),
            "options_page": (m.get("options_ui") or {}).get("page") or m.get("options_page", ""),
            "crx_sha256": sha, "downloaded": datetime.date.today().isoformat()}


def save(rows):
    os.makedirs(os.path.dirname(config.SAMPLE_CSV), exist_ok=True)
    tmp = config.SAMPLE_CSV + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows.values())
    os.replace(tmp, config.SAMPLE_CSV)


def unpacked(ext_id):
    return os.path.isfile(os.path.join(config.UNPACKED_DIR, ext_id, "manifest.json"))


def archived(ext_id):
    files = glob.glob(os.path.join(config.ARCHIVE_DIR, ext_id + "_*.crx"))
    return max(files, key=os.path.getmtime) if files else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ids_file", nargs="?", help="text file with extension ids or store URLs")
    ap.add_argument("--crx", nargs="*", default=[], help="already downloaded .crx files")
    ap.add_argument("--force", action="store_true", help="download everything again, also what is already there")
    ap.add_argument("--keep-rejected", action="store_true",
                    help="also keep an unpacked copy of the extensions that do not meet the criteria (needs more disk space)")
    ap.add_argument("--retry-failed", action="store_true", help="try again the extensions the store did not deliver before")
    args = ap.parse_args()

    rows = {}
    if os.path.exists(config.SAMPLE_CSV):
        with open(config.SAMPLE_CSV, encoding="utf-8", newline="") as f:
            rows = {r["id"]: r for r in csv.DictReader(f)}
    failed = {}
    if os.path.exists(FAILED_CSV) and not args.force:
        with open(FAILED_CSV, encoding="utf-8", newline="") as f:
            failed = {r["id"]: r["reason"] for r in csv.DictReader(f)}

    todo, seen = [(None, "", path) for path in args.crx], set()
    if args.ids_file:
        for line in open(args.ids_file, encoding="utf-8"):
            line = line.split("#")[0].strip()
            m = re.search(r"\b([a-p]{32})\b", line)
            if m and m.group(1) not in seen:
                seen.add(m.group(1))
                group = line.split(",", 1)[1].strip() if "," in line else ""
                todo.append((m.group(1), group, None))
    if not todo:
        ap.error("nothing to do: give an ids file or --crx files")

    skipped = skipped_failed = 0
    work = []
    for ext_id, group, path in todo:
        if ext_id and not args.force:
            if ext_id in rows and (rows[ext_id].get("meets_package_criteria") == "no" or unpacked(ext_id)):
                if group and not rows[ext_id].get("group"):
                    rows[ext_id]["group"] = group
                skipped += 1
                continue
            if ext_id in failed and not args.retry_failed:
                skipped_failed += 1
                continue
            if archived(ext_id):
                path = archived(ext_id)
        work.append((ext_id, group, path))
    if skipped or skipped_failed:
        print(f"{skipped} already fetched and {skipped_failed} not delivered by the store before: skipped. {len(work)} to do.")
    version = None
    if any(path is None for _, _, path in work):
        version = chromium_version()
        print("Chromium", version)

    done = 0
    try:
        for n, (ext_id, group, path) in enumerate(work, 1):
            try:
                if path is None:
                    path = download(ext_id, version)
                row = inspect(path, group, args.keep_rejected)
                if ext_id and row["id"] != ext_id:
                    row["notes"] = f"package id differs from requested id {ext_id}"
                old = rows.get(row["id"], {})
                rows[row["id"]] = {**{k: old.get(k, "") for k in FIELDS}, **{k: v for k, v in row.items() if v != "" or k not in old}}
                failed.pop(row["id"], None)
                print(f"  [{n}/{len(work)}] {row['id']}  {row['meets_package_criteria']:3}  MV{row['manifest_version']}  all sites: {row['all_sites']:3}  {row['name']} {row['version']}")
            except Exception as exc:
                if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
                    print(f"\nThe disk is full after {n - 1} of {len(work)} extensions. Free some space and run the same command again.")
                    break
                print(f"  [{n}/{len(work)}] {ext_id or path}  FAILED: {exc}")
                if ext_id and not isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionError)) or \
                        isinstance(exc, urllib.error.HTTPError) and exc.code in (204, 404):
                    failed[ext_id] = str(exc)[:200]
            done += 1
            if done % 25 == 0:
                save(rows)
    except KeyboardInterrupt:
        print("\nStopped. Run the same command again to continue.")
    finally:
        shutil.rmtree(os.path.join(config.BASE, "extensions", "_tmp"), ignore_errors=True)
        for leftover in glob.glob(os.path.join(config.ARCHIVE_DIR, "*.download")):
            os.remove(leftover)
        try:
            save(rows)
            with open(FAILED_CSV, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["id", "reason"])
                w.writerows(failed.items())
        except OSError as exc:
            print(f"Could not save the list ({exc}). Nothing is lost: free some space and run the same command again.")
    ok = sum(1 for r in rows.values() if r.get("meets_package_criteria") == "yes")
    print(f"{len(rows)} extensions in {os.path.relpath(config.SAMPLE_CSV, config.BASE)}; {ok} meet criteria 1 and 4; "
          f"{len(failed)} not delivered by the store (extensions/fetch_failed.csv)")


if __name__ == "__main__":
    main()
