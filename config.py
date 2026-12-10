"""Settings shared by all scripts of the test setup."""
import os

TEST_HOST = os.environ.get("EXTTEST_HOST", "www.thesis-testsite.test")

PAGES_PORT = 20000
PROXY_PORT = 21000

RUNS = 2

WAIT = {
    "install": 15,
    "passive": 20,
    "after_action": 10,
    "between_pages": 2,
}
QUICK = {"install": 4, "passive": 5, "after_action": 4, "between_pages": 1}

TEST_PAGES = ["login", "account", "payment", "content", "search"]

BASE = os.path.dirname(os.path.abspath(__file__))
ARCHIVE_DIR = os.path.join(BASE, "extensions", "archive")
UNPACKED_DIR = os.path.join(BASE, "extensions", "unpacked")
RESULTS_DIR = os.path.join(BASE, "results")
SAMPLE_CSV = os.path.join(BASE, "extensions", "sample.csv")
