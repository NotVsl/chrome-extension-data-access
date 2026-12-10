#!/usr/bin/env python3
"""Static analysis of the manifests of all selected extensions."""
import csv, os
from collections import Counter

import config, crx

PAGE_CONTENT = ["activeTab", "scripting"]
BROWSER_DATA = ["history", "cookies", "tabs", "bookmarks"]
STORAGE_NETWORK = ["storage", "webRequest", "declarativeNetRequest"]


def analyse(ext_dir):
    m = crx.load_manifest(ext_dir)
    perms = [p for p in m.get("permissions", []) if isinstance(p, str)]
    optional = [p for p in m.get("optional_permissions", []) if isinstance(p, str)]
    hosts = m.get("host_permissions", [])
    scripts = m.get("content_scripts", [])
    all_site_scripts = [cs for cs in scripts if crx.matches_all_sites(cs.get("matches"))]
    war = sorted({r for entry in m.get("web_accessible_resources", []) if isinstance(entry, dict) for r in entry.get("resources", [])})
    csp = m.get("content_security_policy")
    row = {
        "id": os.path.basename(ext_dir),
        "name": crx.message(ext_dir, m, m.get("name")),
        "version": m.get("version"),
        "manifest_version": m.get("manifest_version"),
        "permissions": " ".join(sorted(perms)),
        "optional_permissions": " ".join(sorted(optional)),
        "host_permissions": " ".join(hosts),
        "optional_host_permissions": " ".join(m.get("optional_host_permissions", [])),
        "host_all_sites": "yes" if crx.matches_all_sites(hosts) else "no",
        "content_scripts": len(scripts),
        "content_scripts_all_sites": "yes" if all_site_scripts else "no",
        "content_scripts_run_at": " ".join(sorted({cs.get("run_at", "document_idle") for cs in all_site_scripts})),
        "content_scripts_all_frames": "yes" if any(cs.get("all_frames") for cs in all_site_scripts) else "no",
        "service_worker": (m.get("background") or {}).get("service_worker", ""),
        "popup": (m.get("action") or {}).get("default_popup", ""),
        "side_panel": (m.get("side_panel") or {}).get("default_path", ""),
        "options_page": (m.get("options_ui") or {}).get("page") or m.get("options_page", ""),
        "web_accessible_resources": len(war),
        "externally_connectable": " ".join((m.get("externally_connectable") or {}).get("matches", [])),
        "content_security_policy": (csp.get("extension_pages", "") if isinstance(csp, dict) else csp) or "",
    }
    for p in PAGE_CONTENT + BROWSER_DATA + STORAGE_NETWORK:
        row["p_" + p] = "yes" if p in perms else ("optional" if p in optional else "no")
    return row


def main():
    rows = [analyse(os.path.join(config.UNPACKED_DIR, d)) for d in sorted(os.listdir(config.UNPACKED_DIR))
            if os.path.exists(os.path.join(config.UNPACKED_DIR, d, "manifest.json"))]
    if not rows:
        raise SystemExit("no extensions in extensions/unpacked")
    os.makedirs(config.RESULTS_DIR, exist_ok=True)
    with open(os.path.join(config.RESULTS_DIR, "manifest_analysis.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    n = len(rows)
    count = lambda key, value="yes": sum(1 for r in rows if r[key] == value)
    lines = [f"# Manifest analysis ({n} extensions)", "", "| Capability | Extensions | Share |", "|---|---|---|"]
    def add(label, k):
        lines.append(f"| {label} | {k} | {100 * k / n:.0f}% |")
    add("Host permissions for all websites", count("host_all_sites"))
    add("Content scripts declared for all websites (active in passive browsing)", count("content_scripts_all_sites"))
    add("... of these, injected at document_start", sum(1 for r in rows if "document_start" in r["content_scripts_run_at"]))
    add("... of these, in all frames", count("content_scripts_all_frames"))
    for group, perms in (("Page content", PAGE_CONTENT), ("Browser data", BROWSER_DATA), ("Storage and network", STORAGE_NETWORK)):
        for p in perms:
            add(f"{group}: `{p}` permission", count("p_" + p))
    add("Has a service worker", sum(1 for r in rows if r["service_worker"]))
    add("Has a popup", sum(1 for r in rows if r["popup"]))
    add("Has a side panel", sum(1 for r in rows if r["side_panel"]))
    add("Declares web-accessible resources", sum(1 for r in rows if r["web_accessible_resources"]))
    add("Declares externally_connectable", sum(1 for r in rows if r["externally_connectable"]))
    add("Declares optional permissions", sum(1 for r in rows if r["optional_permissions"] or r["optional_host_permissions"]))
    top = Counter(p for r in rows for p in r["permissions"].split())
    lines += ["", "## Most requested permissions", "", "| Permission | Extensions |", "|---|---|"]
    lines += [f"| `{p}` | {c} |" for p, c in top.most_common(15)]
    with open(os.path.join(config.RESULTS_DIR, "manifest_summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
