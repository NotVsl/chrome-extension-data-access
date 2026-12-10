# Test setup for analysing how Chrome extensions handle sensitive data

This repository contains the test setup of the bachelor's thesis *Security and Privacy
Analysis of Chrome Extensions' Access to Sensitive User Data* (Vusal Sayadov, Tallinn
University of Technology).

The setup loads one Chrome extension at a time into a fresh Chromium profile, opens local
test pages that contain artificial sensitive data, performs four interaction scenarios and
then searches the captured network traffic and the extension's storage for the test data.

All test data are artificial. Every test item carries a unique random marker, so a match in
the traffic or in the storage shows which extension, scenario and data type it came from.

## Contents

| Path | Purpose |
|---|---|
| `find_candidates.py` | Searches the Chrome Web Store with fixed search terms per group and lists the most-used results |
| `fetch_extensions.py` | Downloads, archives and unpacks the packages and checks the two selection criteria |
| `crx.py` | Reads extension packages and manifests (used by the other scripts) |
| `manifest_analysis.py` | Permissions, host access and content scripts of every extension |
| `pages/`, `pages_server.py` | The five test pages (login, account, payment, content, search) and their local web server |
| `testdata.py` | Generates the artificial test data and the markers |
| `run_scenarios.py` | Runs the scenarios S0 to S3 for each extension and exports its storage |
| `capture_addon.py` | mitmproxy add-on that writes every request, response and WebSocket message to a file |
| `marker_search.py` | Searches traffic and storage for the markers, attributes the requests and assigns the evidence classes |
| `store_info.py` | Saves the Chrome Web Store pages of the extensions with findings and reads the declared privacy practices |
| `disclosure_check.py` | Compares the findings with the declared privacy practices and classifies the destination hosts |
| `code_search.py` | Searches the code of selected extensions for sources, sinks and destination hosts |
| `demo_extension/` | Demonstration extension that handles test data in nine known ways |
| `tools/selftest.py` | Checks that the setup finds all nine behaviours of the demonstration extension |
| `tools/arcanum_check.py` | Compares the setup with extensions published in the Arcanum artifact |
| `tools/collector.py` | Local stand-in for the server of the demonstration extension |
| `config.py` | Settings: host name of the test pages, ports, number of runs, waiting times |
| `data/tested_extensions.csv` | The 2,409 extensions tested in the thesis: identifier, name, group, version and SHA-256 hash of the package |
| `ids.example.txt` | Example of an input list for `fetch_extensions.py` |

The extension packages, the captured network traffic and the result files of the thesis are
not part of this repository.

## Requirements

* Linux (the thesis used Ubuntu) or Windows, Python 3.10 or newer
* Playwright with its Chromium build (Chrome for Testing)
* mitmproxy

```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
playwright install --with-deps chromium
```

On Windows: `py -m venv venv`, `venv\Scripts\activate`, then the same `pip` and
`playwright install chromium` commands.

The regular Google Chrome release is not used, because it no longer accepts the command-line
flags that load an extension from a local folder.

## Check that the setup works

```
python tools/selftest.py              # visible browser
python tools/selftest.py --headless   # no browser window
```

The self-test runs a baseline profile and the demonstration extension through all scenarios
and then runs the marker search. Every line of its report must say `[OK]`. The demonstration
extension only talks to a local stand-in server, so no internet connection is needed.

The demonstration extension handles the test data in these nine ways:

| Behaviour | Expected result |
|---|---|
| Sends the page text, Base64-encoded, without user action | Transmission in S0 |
| Keeps the typed password in its storage and does not send it | Access in S1 (storage) |
| Sends the SHA-256 digest of the typed e-mail address from the content script | Transmission in S1 |
| Sends the typed text of a text area as hexadecimal text in a URL | Transmission in S1 |
| Sends the username in plain text when the form is submitted | Transmission in S2 |
| Reports the address of every loaded page, which contains the search query | Transmission in S2 |
| Sends the phone number in a scrambled form that cannot be decoded | Listed as unresolved, not as a finding |
| Sends the page text Base64-encoded twice when its popup is opened | Transmission in S3 |
| Sends the card number written in groups of four digits | Transmission in S2 |

Never install the demonstration extension in a browser profile that is used for real browsing.

### Optional: comparison with Arcanum

The artifact of Arcanum (Xie et al., USENIX Security 2024) contains real Chrome Web Store
extensions together with logs of what they sent.

```
git clone --depth 1 https://github.com/BEESLab/Arcanum
python tools/arcanum_check.py Arcanum          # add --headless for no browser window
```

The script runs the extensions that use Manifest V3 and can access all websites and prints,
for each one, what Arcanum logged and what this setup found. These runs use `--offline`, so
no test data are sent to the servers of those extensions.

## Running a study, step by step

Each step writes files that the next step reads. All commands can be stopped and started
again; work that is already done is skipped.

### 1. Collect candidates

```
python find_candidates.py --top 1000 --per-term 400 --headless
```

The search terms for each group are defined at the top of `find_candidates.py`. An extension
found by several terms is kept once, in the group of the term that found it first.

| Option | Meaning |
|---|---|
| `--top N` | Candidates kept per group, by number of users (0 = all) |
| `--per-term N` | Results loaded per search term (0 = all that the store shows) |
| `--min-users N` | Ignore extensions with fewer users |
| `--no-search` | Do not search again; only write `ids.txt` from the saved candidates |
| `--headless` | No browser window |

Output: `extensions/candidates.csv` (every extension found) and `ids.txt` (the selected
candidates).

### 2. Download and check the packages

```
python fetch_extensions.py ids.txt
```

`ids.txt` has one extension per line: the 32-letter identifier or the store address, then a
comma and the group (see `ids.example.txt`). The script checks two criteria from the package:
the extension uses Manifest V3, and it requests access to all websites through host
permissions or content-script match patterns.

| Option | Meaning |
|---|---|
| `--crx FILE ...` | Use packages that were downloaded already |
| `--force` | Download everything again |
| `--retry-failed` | Try again the packages that the store did not deliver |

Output: `extensions/archive/` (packages exactly as downloaded), `extensions/unpacked/<id>/`
(extensions that meet both criteria, ready to load), `extensions/sample.csv` (one line per
candidate with version, SHA-256 hash and the result of the check) and
`extensions/fetch_failed.csv`.

One change is made in the unpacked copy: the public key from the package header is written
into `manifest.json` as the `key` field. Chromium derives the identifier of an extension from
this key, so the extension keeps the identifier it has in the Chrome Web Store. The code of
the extension is not changed.

### 3. Run the scenarios

```
python run_scenarios.py --baseline --headless              # profile without an extension
python run_scenarios.py --quick --ids <id>                 # trial run of one extension, short waits
python run_scenarios.py --headless --no-mitm --jobs 20     # all extensions, 20 browsers in parallel
```

| Scenario | What happens |
|---|---|
| S0 Passive browsing | Each test page is opened and left alone |
| S1 Typing | The test data are typed into the login, account, payment and content pages, key by key, without submitting |
| S2 Form submission | The login, account, payment and search forms are filled in and submitted |
| S3 Extension activation | The popup page and the options page of the extension are opened in tabs next to the content page |

| Option | Meaning |
|---|---|
| `--ids ID ...` | Test only these extensions from `extensions/unpacked` (default: all) |
| `--ext-dir DIR ...` | Test unpacked extensions from other folders |
| `--baseline` | Run S0 to S2 in a profile without extensions |
| `--runs N` | Number of runs per extension (default: 2) |
| `--quick` | Short waiting times, for trying things out |
| `--headless` | No browser window |
| `--jobs N` | Number of browsers running in parallel |
| `--no-mitm` | Do not write `flows.mitm`, a second raw copy of the traffic that is only needed for mitmproxy's own viewer |
| `--offline` | Record the extension's requests but answer them locally instead of sending them to the internet; for checks, not for a study |
| `--screenshots` | Save pictures of the test pages after typing |
| `--manual` | Hands-on session, see step 8 |
| `--out DIR` | Results folder (default: `results`) |
| `--force` | Repeat runs that already have results |

For every run, the script creates new test data, starts the page server and its own mitmproxy
instance, starts Chromium with a new profile that contains only this extension, performs the
scenarios in a fresh tab each and exports the extension's storage after each scenario.

With many parallel browsers, watch the load of the machine. An overloaded machine causes
timeouts and makes extensions react slowly.

Output for each run, in `results/<id>/run<n>/`:

| File | Content |
|---|---|
| `markers.json` | The test data and markers of this run |
| `steps.jsonl` | Time of every scripted step |
| `flows.jsonl` | All requests, responses and WebSocket messages |
| `browser_requests.jsonl` | The requests the browser reported, with the script or worker that started them |
| `storage_S0.json` … `storage_S3.json` | The extension's `chrome.storage`, IndexedDB and `localStorage` after each scenario |
| `meta.json` | Browser version, status and errors of the run |

### 4. Analyse the manifests

```
python manifest_analysis.py
```

Output: `results/manifest_analysis.csv` (one line per extension) and
`results/manifest_summary.md` (counts).

### 5. Search for the markers

```
python marker_search.py
```

Output in `results/`:

| File | Content |
|---|---|
| `findings.csv` | One line per marker found: extension, run, scenario, data type, item, place, form and sender |
| `unresolved.csv` | Requests whose body could not be read |
| `hosts.csv` | Hosts contacted by each extension |
| `evidence.csv` | Evidence class per extension and data type, with the scenario of the first finding |
| `summary.md` | Counts |

### 6. Read the store pages

```
python store_info.py --headless
```

For every extension with a finding, the complete store page is saved first, and the table is
filled from the saved text. `--parse-only` fills the table again without opening the store,
`--only-transmitting` limits the step to extensions with a confirmed transmission, and
`--ids` selects single extensions.

Output: `extensions/store_pages/<id>.txt`, `.html` and `.json`, and
`extensions/store_info.csv`.

### 7. Compare with the declared privacy practices

```
python disclosure_check.py
```

Output in `results/`: `disclosure.csv` (one line per extension and data type with a finding),
`destinations.csv` (one line per extension and host that received test data) and
`disclosure_summary.md`.

A finding is judged as follows:

| Verdict | Meaning |
|---|---|
| disclosed | The store page declares a data category that covers the data type |
| other categories only | Data collection is declared, but no category that covers this data type |
| declared none | The store page says that the extension will not collect or use data |

The categories that cover each data type are defined in `COVERS` in `disclosure_check.py`.
A destination host counts as the developer's if it has the same registrable domain as an
address of the developer named on the store page. Hosts that are not matched this way have
to be checked by hand.

### 8. Hands-on sessions and code search

```
python code_search.py --list                              # extensions selected by the rule
python code_search.py                                     # search their code
python run_scenarios.py --manual --runs 1 --ids <id> ...  # hands-on session, visible browser
```

The default selection rule takes every extension that sent credentials, personal information
or payment data, or that sent page content during passive browsing. `--all-transmitting` and
`--ids` change the selection.

The code search lists where an extension reads page data (sources), where it sends or stores
data (sinks) and where the destination hosts of the first tier appear in its code. A match
shows only that the code contains such a call.
Output in `results/`: `code_search.csv`, `code_hosts.csv` and `code_summary.md`.

With `--manual`, S0 to S2 run as usual. The script then opens the content page and fills the
account and payment forms with new marker data, and the extension is used by hand until
Enter is pressed in the terminal. With `--jobs`, several browsers are prepared in parallel
and their sessions are offered one after the other. Pictures of the open tabs are saved.

## How it works

**Test pages.** The browser opens `https://www.thesis-testsite.test/...`. mitmproxy answers
requests for this host from the local page server, so the pages look like an ordinary HTTPS
website to an extension and no hosts-file entry is needed. `.test` is a reserved top-level
domain. The pages set no cookies and load no third-party resources. Only the search form is
submitted with GET, so only the address of the search result page contains a marker.

**Test data.** The items are a username and a password, a name, an e-mail address, a phone
number, a postal address and a nine-digit identifier, a cardholder name and a 16-digit card
number with a valid check digit, a private message, free text typed into a text area, and a
search query. The private message has five paragraphs with the marker in the first and the
last one, because many extensions ignore pages with very little text. An expiry date and a
security code are typed on the payment page as well, but they are too short to be searched
for reliably.

**HTTPS.** Chromium is started so that it accepts certificates signed with the key of this
mitmproxy instance. The certificate store of the system is not changed. mitmproxy creates
its certificate authority in `~/.mitmproxy` the first time it runs; this folder contains a
private key and must not be published.

**Search.** Each marker is searched for as plain text and after URL, Base64 (also repeated),
hexadecimal and gzip decoding, and each test item also as its MD5, SHA-1 and SHA-256 digest.
Text that is sent in small pieces, for example one WebSocket message per typed word, is
joined per host and message field before it is searched. Request bodies that are neither
text nor decodable are listed as unresolved.

**Who sent a request.** A request belongs to the extension if its `Origin` header or its
DevTools initiator shows `chrome-extension://`, or if the browser reports it for the
extension's service worker or pages. Requests to the test host belong to the test page.
Requests to hosts that the browser also contacted in the baseline run belong to the browser.
All other requests are recorded as unattributed.

**Storage.** The extension's storage is read from a tab that shows the extension's own
`manifest.json`. This page may read the storage, but it runs none of the extension's code.

**Evidence classes.** *Confirmed transmission*: a marker was found in a request attributed
to the extension and sent to another host. *Confirmed access*: a marker was found in the
extension's storage, in an unattributed request or in a request that the extension sent to
the test site itself. A marker that appears only in the `Referer` header of such a request is
not counted. *Not observed*: no marker was found under the tested conditions.

**Start of a run.** After the browser has started, the script waits so that the extension
can finish its first-start actions, and it records and closes the tabs that the extension
opens. The baseline profile is kept open as long as a run with an extension takes, so that
late requests of the browser are in the baseline as well.

## Settings

All settings are in `config.py`.

| Setting | Value | Meaning |
|---|---|---|
| `TEST_HOST` | `www.thesis-testsite.test` | Host name of the test pages |
| `PAGES_PORT`, `PROXY_PORT` | 20000, 21000 | First port of the page servers and of the proxies; each parallel job uses the next one |
| `RUNS` | 2 | Runs per extension |
| `WAIT["install"]` | 15 s | Wait after the browser has started with the extension |
| `WAIT["passive"]` | 20 s | Time each page stays open in S0 |
| `WAIT["after_action"]` | 10 s | Wait after typing, submitting or opening the popup |
| `WAIT["between_pages"]` | 2 s | Wait after a page has loaded, before typing |
| `QUICK` | 4, 5, 4, 1 s | The same waits with `--quick` |

## Data

`data/tested_extensions.csv` lists the 2,409 extensions that were tested in the thesis, with
the store identifier, the name, the group, the tested version and the SHA-256 hash of the
package as it was downloaded. Extensions change with every update, so results for another
version may differ.

## Responsible use

The setup is meant for research with artificial data. The extensions are used as an ordinary
user would use them, their code is not modified, and the servers of their developers are not
interfered with. Do not type real personal data into the test pages.
