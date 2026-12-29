"""Flag changes in provider tables for manual review. Never update reader data."""
import hashlib
from html.parser import HTMLParser
from pathlib import Path
from urllib.request import urlopen

TABLE = Path(__file__).resolve().parents[1] / "knowledge" / "cloud-tls.txt"


class Tables(HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.words = []

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.depth += 1
        if self.depth and tag in ("tr", "td", "th", "li"):
            self.words.append(tag)

    def handle_endtag(self, tag):
        if tag == "table":
            self.depth -= 1

    def handle_data(self, data):
        if self.depth:
            self.words.extend(data.split())


def fingerprint(page):
    parser = Tables()
    parser.feed(page.decode())
    parser.close()
    if not parser.words or parser.depth:
        raise ValueError("missing or incomplete policy tables")
    return hashlib.sha256(" ".join(parser.words).encode()).hexdigest()


def check():
    for row in TABLE.read_text().splitlines():
        if not row.startswith("# "):
            continue
        _, day, url, previous = row.split()
        try:
            with urlopen(url, timeout=15) as response:
                page = response.read(4_000_001)
            if len(page) > 4_000_000:
                raise ValueError("page too large")
            if fingerprint(page) != previous:
                print(f"::warning::Review TLS policy tables changed since {day} at {url}")
        except (OSError, ValueError) as error:
            print(f"::warning::Could not verify TLS policies at {url} ({type(error).__name__})")


if __name__ == "__main__":
    check()
