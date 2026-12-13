"""Labelling agent + Deep/Dark OSINT push-scraping collectors (no third-party APIs).

Pipeline:  collectors -> queue -> labeller (heuristics, offline) -> SQLite (WAL)
Target:    1,000,000+ labelled items.

Collectors only read public pages, honour robots.txt by default and rate-limit per host.
.onion sources are fetched when MALSCOPE_TOR_PROXY is set (e.g. socks5h://127.0.0.1:9050).
"""
from collections import Counter
import math
import os
import queue
import re
import socket
import sqlite3
import threading
import time
import urllib.robotparser
from urllib.parse import quote_plus, urljoin, urlparse

from bs4 import BeautifulSoup
import requests

import analyzers

DB_PATH = os.environ.get("MALSCOPE_DB", os.path.join(os.path.dirname(__file__), "data", "labels.db"))
TARGET = 1_000_000
TOR_PROXY = os.environ.get("MALSCOPE_TOR_PROXY", "")
RATE_DELAY = 2.0  # seconds between requests to the same host

_lock = threading.Lock()


def db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("""CREATE TABLE IF NOT EXISTS items(
        id INTEGER PRIMARY KEY, kind TEXT, value TEXT UNIQUE, label TEXT,
        score INTEGER, tags TEXT, source TEXT, ts REAL, truth TEXT)""")
    cols = {r[1] for r in c.execute("PRAGMA table_info(items)").fetchall()}
    if "truth" not in cols:
        c.execute("ALTER TABLE items ADD COLUMN truth TEXT")
    c.execute("CREATE INDEX IF NOT EXISTS ix_label ON items(label)")
    c.execute("CREATE INDEX IF NOT EXISTS ix_truth ON items(truth) WHERE truth IS NOT NULL")
    return c


# ------------------------------------------------------------------ labelling
TAG_RULES = [
    (re.compile(r"(login|signin|verify|secure|account|update|wallet|bank|paypal|microsoft|office365|binance|metamask)", re.I), "phishing-keyword"),
    (re.compile(r"\.(exe|scr|js|vbs|ps1|bat|jar|msi|dll|apk)(\?|$)", re.I), "executable-payload"),
    (re.compile(r"\.(zip|rar|7z|iso|img)(\?|$)", re.I), "archive-delivery"),
    (re.compile(r"(gate|panel|admin|bot|shell|cmd)\.(php|asp|aspx|jsp)", re.I), "c2-panel-path"),
    (re.compile(r"\.onion\b", re.I), "onion"),
    (re.compile(r"(000webhostapp\.com|duckdns\.org|ngrok\.|trycloudflare\.com|workers\.dev|pages\.dev|blogspot\.com|firebaseapp\.com)", re.I), "abused-free-host"),
]


def _label_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def classify(kind: str, value: str):
    """Return (label, score, tags) - fast, offline, no network."""
    score, tags = 0, []
    if kind == "url":
        flags, score = analyzers.url_heuristics(value)
        tags += [f.lower().replace(" ", "-") for f in flags]
        host = urlparse(value).hostname or ""
    elif kind == "domain":
        flags, score = analyzers.url_heuristics("http://" + value)
        tags += [f.lower().replace(" ", "-") for f in flags]
        host = value.lower()
    elif kind == "ip":
        score = 15
        host = ""
    elif kind == "hash":
        score = 5
        tags.append("ioc-hash")
        host = ""
    else:
        host = ""

    if host:
        main_label = host.split(".")[0]
        if len(main_label) >= 12 and _label_entropy(main_label) >= 3.4:
            tags.append("dga-high-entropy"); score += 20
        if main_label.count("-") >= 2 and any(k in host for k in ("login", "verify", "secure", "update", "bank", "pay", "account", "support")):
            tags.append("phish-hyphen-pattern"); score += 15
        if re.search(r"[a-z]{3,}\d{4,}", main_label):
            tags.append("numeric-dga-pattern"); score += 10

    for rx, tag in TAG_RULES:
        if rx.search(value):
            tags.append(tag); score += 12
    score = min(100, score)
    label = "malicious" if score >= 60 else "suspicious" if score >= 30 else "unknown"
    return label, score, sorted(set(tags))


def detect_kind(v: str):
    v = v.strip()
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", v):
        return "hash"
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", v):
        return "ip"
    if re.match(r"https?://", v, re.I):
        return "url"
    if re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}", v, re.I):
        return "domain"
    return None


class Agent:
    """Background worker pool that drains a queue and writes labels in batches."""

    def __init__(self, workers=4, batch=500):
        self.q = queue.Queue(maxsize=200_000)
        self.workers, self.batch = workers, batch
        self.stop_evt = threading.Event()
        self.threads = []
        self.processed = 0
        self.started = None

    def start(self):
        if self.threads:
            return
        self.stop_evt.clear()
        self.started = time.time()
        for _ in range(self.workers):
            t = threading.Thread(target=self._run, daemon=True)
            t.start(); self.threads.append(t)

    def stop(self):
        self.stop_evt.set()
        self.threads = []

    def submit(self, value, source="manual", truth=None, block=False):
        """truth = optional ground-truth label ('malicious'/'benign') for accuracy metrics."""
        kind = detect_kind(value)
        if not kind:
            return False
        try:
            item = (kind, value.strip(), source, truth)
            if block:
                self.q.put(item, timeout=60)
            else:
                self.q.put_nowait(item)
            return True
        except queue.Full:
            return False

    def _run(self):
        con = db()
        buf = []
        while not self.stop_evt.is_set():
            try:
                kind, value, source, truth = self.q.get(timeout=1)
            except queue.Empty:
                if buf:
                    self._flush(con, buf); buf = []
                continue
            label, score, tags = classify(kind, value)
            buf.append((kind, value, label, score, ",".join(tags), source, time.time(), truth))
            if len(buf) >= self.batch:
                self._flush(con, buf); buf = []
        if buf:
            self._flush(con, buf)

    def _flush(self, con, rows):
        with _lock:
            con.executemany(
                "INSERT OR IGNORE INTO items(kind,value,label,score,tags,source,ts,truth) VALUES (?,?,?,?,?,?,?,?)",
                rows,
            )
            con.commit()
            self.processed += len(rows)

    def stats(self):
        con = db()
        total = con.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        by_label = dict(con.execute("SELECT label, COUNT(*) FROM items GROUP BY label").fetchall())
        by_kind = dict(con.execute("SELECT kind, COUNT(*) FROM items GROUP BY kind").fetchall())
        acc = {}
        for truth, flagged, n in con.execute(
            "SELECT truth, label IN ('suspicious','malicious'), COUNT(*) FROM items WHERE truth IS NOT NULL GROUP BY 1,2"
        ):
            acc[f"{truth}/{'flagged' if flagged else 'not_flagged'}"] = n
        rate = self.processed / max(1, time.time() - self.started) if self.started else 0
        return {
            "total": total, "target": TARGET, "progress_pct": round(total / TARGET * 100, 4),
            "by_label": by_label, "by_kind": by_kind, "truth_matrix": acc,
            "queue": self.q.qsize(), "running": bool(self.threads), "rate_per_sec": round(rate, 1),
        }


AGENT = Agent()


# ------------------------------------------------------------------ collectors
_last_hit = {}
_robots = {}


def _allowed(url):
    p = urlparse(url)
    base = f"{p.scheme}://{p.netloc}"
    if base not in _robots:
        rp = urllib.robotparser.RobotFileParser()
        try:
            rp.set_url(base + "/robots.txt"); rp.read()
        except Exception:
            rp = None
        _robots[base] = rp
    rp = _robots[base]
    return True if rp is None else rp.can_fetch(analyzers.UA, url)


def tor_status() -> dict:
    """Check if MALSCOPE_TOR_PROXY is configured and its SOCKS port is reachable."""
    if not TOR_PROXY:
        return {"configured": False, "reachable": False, "proxy": ""}
    p = urlparse(TOR_PROXY)
    host, port = p.hostname or "127.0.0.1", p.port or 9050
    ok = False
    try:
        with socket.create_connection((host, port), timeout=1.5):
            ok = True
    except Exception:
        ok = False
    return {"configured": True, "reachable": ok, "proxy": TOR_PROXY}


def _fetch_one(url, respect_robots=True):
    p = urlparse(url)
    if respect_robots and not _allowed(url):
        return None, {"url": url, "skipped": "robots.txt disallows"}
    wait = RATE_DELAY - (time.time() - _last_hit.get(p.netloc, 0))
    if wait > 0:
        time.sleep(wait)
    _last_hit[p.netloc] = time.time()
    proxies = None
    if p.hostname and p.hostname.endswith(".onion"):
        if not TOR_PROXY:
            return None, {"url": url, "skipped": "onion source needs MALSCOPE_TOR_PROXY"}
        proxies = {"http": TOR_PROXY, "https": TOR_PROXY}
    try:
        r = requests.get(url, headers={"User-Agent": analyzers.UA}, timeout=20, proxies=proxies)
        return r, None
    except Exception as e:
        return None, {"url": url, "error": str(e)}


def scrape_source(url, agent=AGENT, depth=0, max_pages=5, respect_robots=True):
    """Push-scraper: fetches a public or .onion page, extracts IOCs & hashes,
    optionally follows discovered links up to `depth` (max 2) and `max_pages`."""
    depth = max(0, min(int(depth), 2))
    max_pages = max(1, min(int(max_pages), 15))
    agent.start()

    visited = set()
    frontier = [(url.strip(), 0)]
    total_queued = 0
    pages_fetched = 0
    onions_found = set()
    hashes_found = 0
    errors = []

    while frontier and pages_fetched < max_pages:
        cur_url, cur_depth = frontier.pop(0)
        if not cur_url or cur_url in visited:
            continue
        visited.add(cur_url)
        r, err = _fetch_one(cur_url, respect_robots=respect_robots)
        if err:
            errors.append(err)
            continue
        pages_fetched += 1
        body = r.content[: analyzers.MAX_FETCH]
        p = urlparse(cur_url)
        iocs = analyzers.extract_iocs(body)
        for o in iocs.get("onion", []):
            onions_found.add(o)
        for kind in ("url", "ipv4", "domain", "sha256", "md5"):
            for v in iocs.get(kind, []):
                if agent.submit(v, source=f"osint:{p.netloc}"):
                    total_queued += 1
                    if kind in ("sha256", "md5"):
                        hashes_found += 1
        # Plain-text feeds: one indicator per line
        for line in body.decode("utf-8", "ignore").splitlines()[:50_000]:
            line = line.strip()
            if line and not line.startswith("#") and agent.submit(line, source=f"osint:{p.netloc}"):
                total_queued += 1

        if cur_depth < depth and "html" in r.headers.get("Content-Type", "").lower():
            soup = BeautifulSoup(body, "html.parser")
            for a in soup.find_all("a", href=True):
                nxt = urljoin(r.url, a["href"]).split("#")[0]
                np = urlparse(nxt)
                if np.scheme in ("http", "https") and np.netloc == p.netloc and nxt not in visited:
                    frontier.append((nxt, cur_depth + 1))

    res = {
        "url": url,
        "pages_fetched": pages_fetched,
        "queued": total_queued,
        "hashes_found": hashes_found,
        "onions_found": sorted(onions_found)[:25],
    }
    if errors and pages_fetched == 0:
        res.update(errors[0])
    elif errors:
        res["warnings"] = errors[:5]
    return res


def load_list(path, agent=AGENT, truth=None):
    """Ingest a local file with one indicator per line (auto-starts agent, blocks so nothing drops)."""
    agent.start()
    n = 0
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if agent.submit(line, source=os.path.basename(path), truth=truth, block=True):
                n += 1
    return n


def sample_items(label="", kind="", q="", limit=50):
    con = db()
    clauses, params = [], []
    if label:
        clauses.append("label = ?"); params.append(label)
    if kind:
        clauses.append("kind = ?"); params.append(kind)
    if q:
        clauses.append("value LIKE ?"); params.append(f"%{q}%")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = f"SELECT id, kind, value, label, score, tags, source, truth FROM items {where} ORDER BY id DESC LIMIT ?"
    rows = con.execute(sql, params + [max(1, min(int(limit), 200))]).fetchall()
    return [
        {"id": r[0], "kind": r[1], "value": r[2], "label": r[3], "score": r[4], "tags": r[5], "source": r[6], "truth": r[7]}
        for r in rows
    ]


def build_dorks(topic="malware", filetypes=("exe", "js", "ps1", "vbs", "zip")):
    """Categorized Deep & Dark OSINT dorks (no APIs) with search-engine links."""
    t = topic.strip() or "malware"
    raw = {
        "Threat Intel & IOC Dumps": [
            f'intitle:"{t} analysis" "IOC" "sha256"',
            f'intitle:"indicators of compromise" {t} filetype:txt',
            f'inurl:blocklist intext:"{t}" filetype:txt',
            f'inurl:feed intext:"malicious urls" filetype:txt',
            f'"{t}" "yara rule" site:github.com',
        ],
        "Payloads & Open Directories": [
            f'intitle:"index of" "{t}" ({ " OR ".join(filetypes) })',
            *[f'{t} filetype:{ft} site:github.com' for ft in filetypes],
        ],
        "Pastes & Credential/Config Leaks": [
            f'site:pastebin.com "{t}" "C2" "sha256"',
            f'site:gist.github.com "{t}" ("http://" OR "powershell" OR "eval(")',
            f'intext:"BEGIN RSA PRIVATE KEY" OR intext:"shell_exec($_" "{t}"',
        ],
        "Dark / Onion OSINT Mirrors": [
            f'"{t}" ".onion" ("leak" OR "ransomware" OR "forum" OR "dump")',
            f'site:onion.ly "{t}"',
            f'"{t}" intext:".onion" filetype:txt',
        ],
    }
    flat = []
    categories = []
    for cat, queries in raw.items():
        items = []
        for q in queries:
            flat.append(q)
            items.append({
                "query": q,
                "ddg_url": f"https://duckduckgo.com/?q={quote_plus(q)}",
                "google_url": f"https://www.google.com/search?q={quote_plus(q)}",
                "ahmia_url": f"https://ahmia.fi/search/?q={quote_plus(t)}",
            })
        categories.append({"category": cat, "items": items})
    return {"flat": flat, "categories": categories}
