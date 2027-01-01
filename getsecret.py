#!/usr/bin/env python3
"""GetSecret - JavaScript keyword scanner for authorized security assessments.

Usage:
    python3 getsecret.py -i apps.txt
    python3 getsecret.py -i apps.txt -o results.txt
    python3 getsecret.py -i apps.txt -k "client secret"
    python3 getsecret.py -i apps.txt -K my_keywords.txt
    python3 getsecret.py -i apps.txt --unique

Only scan targets you are authorized to test.
"""

import argparse
import csv
import re
import sys
import threading
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

try:
    import requests
    import urllib3
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    sys.exit("[!] Missing dependency: pip install requests")


DEFAULT_KEYWORDS = [
    "secret", "client secret", "client id", "encryption key", "encrypt key",
    "razorpay", "app code", "security code", "api key", "api secret", "app secret",
    "app key", "access key", "access token", "auth token", "refresh token",
    "private key", "secret key", "signing key", "master key", "aes key",
    "salt", "merchant key", "merchant salt", "password", "passwd", "credential",
    "bearer", "authorization", "token", "aws", "firebase", "AIza", "rzp_live", "rzp_test",
    "sk_live", "pk_live", "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY",
]

SKIP_JS_HOSTS = [
    "googletagmanager.com", "google-analytics.com", "googleadservices.com", "doubleclick.net",
    "googlesyndication.com", "gstatic.com", "facebook.net", "hotjar.com", "clarity.ms",
    "cdn.segment.com", "intercom.io", "intercomcdn.com", "newrelic.com", "nr-data.net",
    "sentry-cdn.com", "cloudflareinsights.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com",
    "code.jquery.com", "unpkg.com", "ajax.googleapis.com", "bat.bing.com", "snap.licdn.com",
]

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")
MAX_BYTES = 20 * 1024 * 1024
JS_IN_JS = re.compile(r"[\"'`]((?:https?:)?/{0,2}[A-Za-z0-9_\-./~%]+\.js)(?:\?[^\"'`]*)?[\"'`]")
SOURCEMAP_RE = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]+)")


class C:
    R = "\033[91m"; G = "\033[92m"; B = "\033[94m"; D = "\033[90m"; X = "\033[0m"

    @staticmethod
    def off():
        C.R = C.G = C.B = C.D = C.X = ""


def keyword_regex(kw, strict):
    if strict:
        return re.escape(kw)
    parts = [p for p in re.split(r"[\s_\-.]+", kw.strip()) if p]
    return r"[_\-.\s]?".join(re.escape(p) for p in parts)


class ScriptParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.srcs = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script" and a.get("src"):
            self.srcs.append(a["src"])
        elif tag == "link" and a.get("href") and (
                "modulepreload" in (a.get("rel") or "") or a.get("as") == "script"):
            self.srcs.append(a["href"])


class GetSecret:
    def __init__(self, args, keywords):
        self.args = args
        self.keywords = keywords

        ordered = sorted(keywords, key=len, reverse=True)
        self.kw_by_group = {}
        alts = []
        for i, kw in enumerate(ordered):
            g = f"k{i}"
            self.kw_by_group[g] = kw
            alts.append(f"(?P<{g}>{keyword_regex(kw, args.strict)})")
        self.rx = re.compile("|".join(alts), re.I)

        self.lock = threading.Lock()
        self.seen = set()
        self.hits = []
        self.status = {}
        self.stats = Counter()
        self.skip_hosts = [] if args.no_skip else SKIP_JS_HOSTS

        s = requests.Session()
        ad = HTTPAdapter(max_retries=Retry(total=2, backoff_factor=0.5,
                                           status_forcelist=[429, 500, 502, 503, 504]),
                         pool_connections=100, pool_maxsize=100)
        s.mount("http://", ad); s.mount("https://", ad)
        s.headers.update({"User-Agent": UA, "Accept": "*/*"})
        for h in args.header or []:
            if ":" in h:
                k, v = h.split(":", 1)
                s.headers[k.strip()] = v.strip()
        if args.proxy:
            s.proxies = {"http": args.proxy, "https": args.proxy}
        s.verify = args.verify
        if not args.verify:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.s = s

    def log(self, msg):
        if not self.args.quiet:
            with self.lock:
                print(msg, flush=True)

    def fetch(self, url):
        try:
            r = self.s.get(url, timeout=self.args.timeout, allow_redirects=True, stream=True)
            body = r.raw.read(MAX_BYTES + 1, decode_content=True)
            if len(body) > MAX_BYTES:
                return None, "too large"
            r._content = body
            if r.status_code >= 400:
                return None, f"HTTP {r.status_code}"
            return r, None
        except requests.RequestException as e:
            return None, f"{type(e).__name__}: {str(e)[:100]}"


    def grep(self, text, source, app):
        file_hits = []
        for m in self.rx.finditer(text):
            kw = self.kw_by_group[m.lastgroup]
            start, end = m.start(), m.end()

            a, b = start, end
            while a > 0 and (text[a - 1].isalnum() or text[a - 1] in "_$"):
                a -= 1
            while b < len(text) and (text[b].isalnum() or text[b] in "_$"):
                b += 1
            ident = text[a:b]
            line = text.count("\n", 0, start) + 1
            col = start - (text.rfind("\n", 0, start) + 1) + 1
            c0, c1 = max(0, start - self.args.context), min(len(text), end + self.args.context)
            ctx = re.sub(r"\s+", " ", text[c0:c1])
            file_hits.append(dict(app=app, file=source, line=line, col=col, keyword=kw,
                                  match=ident, context=ctx))

        if self.args.unique:
            grouped = {}
            for h in file_hits:
                k = h["match"].lower()
                if k in grouped:
                    grouped[k]["count"] += 1
                else:
                    h["count"] = 1
                    grouped[k] = h
            file_hits = list(grouped.values())

        with self.lock:
            self.hits.extend(file_hits)
            self.stats["hits"] += len(file_hits)
        for h in file_hits:
            cnt = f" (x{h['count']})" if self.args.unique and h["count"] > 1 else ""
            hl = re.sub(re.escape(h["match"]), lambda x: f"{C.R}{x.group(0)}{C.X}", h["context"], count=1)
            self.log(f"{C.G}{h['file']}{C.X}:{C.B}{h['line']}:{h['col']}{C.X}{cnt}: {hl}")


    def do_js(self, url, app, depth):
        with self.lock:
            if url in self.seen:
                return []
            self.seen.add(url)
        h = (urlparse(url).hostname or "").lower()
        if any(h == s or h.endswith("." + s) for s in self.skip_hosts):
            return []
        r, err = self.fetch(url)
        if r is None:
            if self.args.verbose:
                self.log(f"{C.D}[-] {url} -> {err}{C.X}")
            return []
        text = r.text
        if "text/html" in r.headers.get("Content-Type", "") and \
                text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
            return []
        with self.lock:
            self.stats["js"] += 1
        self.grep(text, url, app)

        if self.args.sourcemaps:
            m = SOURCEMAP_RE.search(text[-2000:])
            map_url = urljoin(url, m.group(1)) if m and not m.group(1).startswith("data:") \
                else url.split("?")[0] + ".map"
            self.do_map(map_url, app)

        new = []
        if depth > 0:
            for ref in set(JS_IN_JS.findall(text)):
                if ref.startswith("//"):
                    ref = urlparse(url).scheme + ":" + ref
                u = urljoin(url, ref)
                if urlparse(u).scheme in ("http", "https"):
                    new.append((u, depth - 1))
        return new

    def do_map(self, url, app):
        with self.lock:
            if url in self.seen:
                return
            self.seen.add(url)
        r, err = self.fetch(url)
        if r is None:
            return
        try:
            data = r.json()
        except ValueError:
            return
        for i, content in enumerate(data.get("sourcesContent") or []):
            name = (data.get("sources") or [])[i] if i < len(data.get("sources") or []) else f"src{i}"
            if content and "node_modules" not in name:
                self.grep(content, f"{url} :: {name}", app)

    def do_app(self, app):
        r, err = self.fetch(app)
        if r is None:
            self.status[app] = f"FAILED ({err})"
            self.log(f"{C.R}[!] {app} -> {err}{C.X}")
            return
        final = r.url
        self.status[app] = "OK" + (f" -> {final}" if final != app else "")
        html = r.text
        self.grep(html, f"[HTML] {final}", app)

        p = ScriptParser()
        try:
            p.feed(html)
        except Exception:
            pass
        srcs = p.srcs + re.findall(r"""<script[^>]+src\s*=\s*["']?([^"' >]+)""", html, re.I)
        queue, seen_local = [], set()
        for s in srcs:
            if s.startswith(("data:", "javascript:")):
                continue
            u = urljoin(final, s.strip())
            if u not in seen_local:
                seen_local.add(u)
                queue.append((u, self.args.depth))

        done = 0
        with ThreadPoolExecutor(max_workers=self.args.js_threads) as ex:
            while queue and done < self.args.max_js:
                batch, queue = queue[: self.args.max_js - done], []
                done += len(batch)
                for f in as_completed([ex.submit(self.do_js, u, app, d) for u, d in batch]):
                    try:
                        queue += f.result()
                    except Exception as e:
                        if self.args.verbose:
                            self.log(f"[!] {e}")

    def run(self, apps):
        with ThreadPoolExecutor(max_workers=self.args.threads) as ex:
            futs = {ex.submit(self.do_app, a): a for a in apps}
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception as e:
                    self.status[futs[f]] = f"ERROR ({e})"


def write_output(g, apps, out):
    import os
    if os.path.dirname(out):
        os.makedirs(os.path.dirname(out), exist_ok=True)
    base = out[:-4] if out.lower().endswith((".txt", ".csv")) else out
    hits = sorted(g.hits, key=lambda h: (h["app"], h["file"], h["line"], h["col"]))


    with open(base + ".txt", "w", encoding="utf-8") as f:
        f.write(f"# getsecret  {datetime.now():%Y-%m-%d %H:%M:%S}\n")
        f.write(f"# apps: {len(apps)}  js files: {g.stats['js']}  hits: {len(hits)}\n")
        f.write(f"# keywords: {', '.join(g.keywords)}\n\n")
        by_app = defaultdict(list)
        for h in hits:
            by_app[h["app"]].append(h)
        for app in apps:
            f.write(f"===== {app}  [{g.status.get(app, 'not scanned')}]  hits: {len(by_app[app])}\n")
            for h in by_app[app]:
                cnt = f" (x{h['count']})" if "count" in h and h["count"] > 1 else ""
                f.write(f"{h['file']}:{h['line']}:{h['col']}: [{h['keyword']}] "
                        f"{h['match']}{cnt} | {h['context']}\n")
            f.write("\n")


    with open(base + ".csv", "w", newline="", encoding="utf-8") as f:
        cols = ["app", "file", "line", "col", "keyword", "match", "count", "context"]
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for h in hits:
            w.writerow({**h, "count": h.get("count", 1)})


    summary = Counter(h["match"] for h in hits for _ in range(h.get("count", 1)))
    with open(base + "_summary.txt", "w", encoding="utf-8") as f:
        f.write("count\tmatched identifier\n")
        for ident, n in summary.most_common():
            f.write(f"{n}\t{ident}\n")
    return base + ".txt", base + ".csv", base + "_summary.txt"


def main():
    ap = argparse.ArgumentParser(description="grep -i for keywords across all JS of a list of web apps")
    ap.add_argument("-i", "--input", required=True, help="file with one web app URL/host per line")
    ap.add_argument("-o", "--output", help="output name (writes .txt, .csv, _summary.txt). "
                                           "Default: getsecret_<timestamp>")
    ap.add_argument("-k", "--keyword", action="append",
                    help="keyword to search (repeatable). If given, replaces the default list")
    ap.add_argument("-K", "--keywords-file", help="file with one keyword per line (replaces defaults)")
    ap.add_argument("-a", "--add", action="append", help="add a keyword on top of the defaults (repeatable)")
    ap.add_argument("--strict", action="store_true",
                    help="match keyword text exactly (still case-insensitive), no separator tolerance")
    ap.add_argument("--unique", action="store_true",
                    help="one line per distinct matched identifier per file, with a count")
    ap.add_argument("-c", "--context", type=int, default=60, help="chars of context each side (default 60)")
    ap.add_argument("-t", "--threads", type=int, default=10, help="apps in parallel (default 10)")
    ap.add_argument("--js-threads", type=int, default=8, help="JS downloads in parallel per app (default 8)")
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--depth", type=int, default=1, help="follow .js paths found inside JS (default 1, 0=off)")
    ap.add_argument("--max-js", type=int, default=300, help="max JS files per app (default 300)")
    ap.add_argument("--sourcemaps", action="store_true", help="also grep exposed .js.map source maps")
    ap.add_argument("--no-skip", action="store_true", help="also grep analytics/CDN 3rd-party JS")
    ap.add_argument("-H", "--header", action="append", help="extra header e.g. -H 'Cookie: a=b'")
    ap.add_argument("--proxy", help="e.g. http://127.0.0.1:8080")
    ap.add_argument("--verify", action="store_true", help="verify TLS certs (off by default)")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true", help="don't print hits, only write files")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    if args.no_color or not sys.stdout.isatty():
        C.off()

    if args.keyword or args.keywords_file:
        keywords = list(args.keyword or [])
        if args.keywords_file:
            with open(args.keywords_file, encoding="utf-8") as f:
                keywords += [l.strip() for l in f if l.strip() and not l.startswith("#")]
    else:
        keywords = list(DEFAULT_KEYWORDS)
    keywords += args.add or []
    keywords = list(dict.fromkeys(k for k in keywords if k.strip()))

    apps = []
    with open(args.input, encoding="utf-8") as f:
        for line in f:
            u = line.strip()
            if not u or u.startswith("#"):
                continue
            if not re.match(r"^https?://", u, re.I):
                u = "https://" + u
            if u not in apps:
                apps.append(u)
    if not apps:
        sys.exit("[!] no URLs in input file")

    out = args.output or f"getsecret_{datetime.now():%Y%m%d_%H%M%S}"
    print(f"[+] {len(apps)} apps | {len(keywords)} keywords | case-insensitive"
          f"{'' if args.strict else ' + separator-tolerant'}", file=sys.stderr)

    g = GetSecret(args, keywords)
    try:
        g.run(apps)
    except KeyboardInterrupt:
        print("\n[!] interrupted - saving what we have", file=sys.stderr)

    files = write_output(g, apps, out)
    print(f"\n[+] JS files: {g.stats['js']} | hits: {len(g.hits)}", file=sys.stderr)
    for p in files:
        print(f"[+] saved {p}", file=sys.stderr)


if __name__ == "__main__":
    main()
