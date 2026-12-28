#!/usr/bin/env python3
import argparse, shutil
import csv, re, html, datetime
from urllib.parse import urlsplit, parse_qsl, urldefrag
from playwright.sync_api import sync_playwright

MAX_PAGES = 200
MAX_CLICKS = 25  # buttons per page
PAY = re.compile(r"pay(?!load)|checkout|billing|invoice|order|card|upi|wallet|razorpay|stripe|paypal|paytm|cashfree|ccavenue|billdesk", re.I)
BUTTONS = "button:visible, input[type=submit]:visible, input[type=button]:visible, [role=button]:visible"
SKIP = re.compile(r"log.?out|sign.?out|delete|remove|deactivate|disable|cancel|approve|reset", re.I)

ap = argparse.ArgumentParser(description="Crawl a web app and list its API calls. Authorised testing only.")
ap.add_argument("-u", "--url", required=True, help="application URL (https://...)")
ap.add_argument("-d", "--domain", required=True, help="main domain to include, e.g. company.com")
ap.add_argument("--max-pages", type=int, default=MAX_PAGES)
ap.add_argument("--max-clicks", type=int, default=MAX_CLICKS, help="buttons per page")
args = ap.parse_args()
start, domain = args.url, args.domain.lower()
MAX_PAGES, MAX_CLICKS = args.max_pages, args.max_clicks
found = {}
page_now = ""

def in_scope(url):
    host = urlsplit(url).hostname or ""
    return host == domain or host.endswith("." + domain)

def add(method, url, source, status="", auth=""):
    p = urlsplit(url)
    path = re.sub(r"/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27})(?=/|$)", "/{id}", p.path)
    key = (method, f"{p.scheme}://{p.netloc}{path}")
    row = found.setdefault(key, {"params": set(), "source": source, "status": "", "auth": "", "page": page_now})
    row["params"].update(k for k, _ in parse_qsl(p.query))
    if source != "JavaScript only":
        row["source"] = source
        row["status"] = status or row["status"]
        row["auth"] = auth or row["auth"]

def is_api(req):
    return req.resource_type in ("xhr", "fetch") or req.method != "GET"

def on_request(req):
    try:
        if (in_scope(req.url) or PAY.search(req.url)) and is_api(req):
            h = req.all_headers()
            auth = "token/header" if "authorization" in h else "cookie" if "cookie" in h else "none seen"
            add(req.method, req.url, "traffic", auth=auth)
    except Exception:
        pass

def on_response(res):
    try:
        req = res.request
        if is_api(req) and (in_scope(req.url) or PAY.search(req.url)):
            status = "blocked (not sent)" if req in blocked else res.status
            add(req.method, req.url, "traffic", status=status)
        elif not in_scope(req.url):
            return
        elif req.resource_type == "script":
            p = urlsplit(req.url)
            for path in re.findall(r"""["'`](/(?:api|rest|v\d|graphql)[\w\-./]*)""", res.text()):
                add("UNKNOWN", f"{p.scheme}://{p.netloc}{path}", "JavaScript only")
    except Exception:
        pass

blocked = set()

def guard(route):
    # Blocks anything that could change data; the call is still recorded
    if route.request.method in ("GET", "HEAD", "OPTIONS"):
        route.continue_()
    else:
        blocked.add(route.request)
        route.fulfill(status=402, content_type="application/json",
                      headers={"access-control-allow-origin": "*"},
                      body='{"status":"failed","message":"Simulated payment failure"}')

DUMMY = {"email": "test@example.com", "tel": "9999999999", "number": "1", "password": "Dummy@123",
         "text": "test", "search": "test"}

def fill_forms(page):
    for frame in page.frames:  # includes payment iframes
        for box in frame.locator("input:visible, textarea:visible").all()[:30]:
            try:
                kind = box.get_attribute("type") or "text"
                hint = " ".join(box.get_attribute(a) or "" for a in ("name", "id", "placeholder", "autocomplete"))
                if re.search(r"card.?num|cc-number", hint, re.I):
                    value = "4000000000000002"  # a test card that declines
                elif re.search(r"expir|cc-exp", hint, re.I):
                    value = "12/30"
                elif re.search(r"cvv|cvc|cc-csc", hint, re.I):
                    value = "123"
                else:
                    value = DUMMY.get(kind)
                if value:
                    box.fill(value, timeout=1000)
            except Exception:
                pass

def click_buttons(page, url):
    count = min(page.locator(BUTTONS).count(), MAX_CLICKS)
    for i in range(count):
        try:
            page.goto(url, timeout=30000)
            page.wait_for_timeout(1500)
            button = page.locator(BUTTONS).nth(i)
            label = button.inner_text(timeout=2000) or button.get_attribute("value") or ""
            if SKIP.search(label):
                continue
            fill_forms(page)
            button.click(timeout=3000)
            page.wait_for_timeout(2000)
            fill_forms(page)  # forms in pop-ups opened by the click
            last = page.locator(BUTTONS).filter(has_text=re.compile(r"pay|submit|continue|confirm|proceed", re.I))
            if last.count() and not SKIP.search(last.last.inner_text()):
                last.last.click(timeout=2000)
                page.wait_for_timeout(2000)
        except Exception:
            pass
        for extra in page.context.pages:
            if extra != page:
                extra.close()

# (path pattern, likely purpose, level, possible risk, what to check)
RULES = [
 (r"/function/|__next", "Page or front-end data", "Low", "May expose data meant for logged-in users", "Request it logged out"),
 (r"auth|login|token(?!s/)|session|password", "Login, session or tokens", "High", "Password guessing, weak sessions, account takeover", "Rate limits, lockout, token expiry"),
 (r"backup|export|download", "Export or download data", "High", "Bulk data theft, access to other users' files", "Role checks, file ownership, path validation"),
 (r"upload|import", "Upload or import files", "High", "Malicious file upload", "File type, size, storage location, permissions"),
 (r"intercept|traffic", "Captured or intercepted traffic", "High", "Exposure of secrets held in traffic", "Admin-only access, masking of secrets"),
 (r"pay|checkout|billing|invoice|order", "Orders or payment", "High", "Price tampering, replay, viewing others' orders", "Server-side amount check, ownership, signature checks"),
 (r"settings|config|profiles|mcp|tools|skills|agents|system|update", "Configuration or administration", "High", "Unauthorised changes or leaked keys and internal details", "Admin role checks, secrets hidden in responses"),
 (r"user|compan|account|asset|finding|task|conversation|report|workspace|chat", "Business records", "Medium", "One user reading or changing another's data", "Ownership and tenant checks on every record"),
 (r"stats|metrics|version|status|usage|count|activity", "Status and statistics", "Low", "Information useful for reconnaissance", "Require login, return only what is needed"),
]

def assess(method, url, auth, source):
    path = urlsplit(url).path.lower()
    purpose, level, risk, check = "Unknown - ask developers", "Review", "Not classified", "Authentication and authorisation"
    for pattern, p, l, r, c in RULES:
        if re.search(pattern, path):
            purpose, level, risk, check = p, l, r, c
            break
    action = {"GET": "Read: ", "POST": "Create or submit: ", "PUT": "Replace: ", "PATCH": "Update: ", "DELETE": "Delete: "}.get(method, "")
    if auth == "none seen" and source == "traffic":
        check = "No login token or cookie seen, confirm this is intended. " + check
    return [action + purpose, level, risk, check]

with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=False, executable_path=shutil.which("chromium"))
    ctx = browser.new_context(service_workers="block")
    ctx.on("request", on_request)
    ctx.on("response", on_response)
    page = ctx.new_page()
    page.goto(start)
    input("Log in in the browser. When the home page has loaded, press Enter here...")
    ctx.route("**/*", guard)
    queue, seen = [page.url, start], set()
    while queue and len(seen) < MAX_PAGES:
        url = queue.pop(0)
        if url in seen or not in_scope(url) or SKIP.search(url):
            continue
        seen.add(url)
        page_now = url
        print(f"[{len(seen)}] {url}")
        try:
            page.goto(url, timeout=30000)
            try:
                page.wait_for_load_state("networkidle", timeout=8000)
            except Exception:
                pass
            page.wait_for_timeout(1000)
            for link, text in page.eval_on_selector_all("a[href]", "els => els.map(e => [e.href, e.innerText])"):
                if not SKIP.search(text):
                    if "#/" not in link:
                        link = urldefrag(link)[0]
                    queue.append(link)
            click_buttons(page, url)
        except Exception as e:
            print("   skipped:", str(e).splitlines()[0])
    browser.close()

head = ["Payment related", "Method", "Endpoint", "Parameters", "Source", "Status", "Authentication", "First seen on page", "Likely purpose", "Risk level", "Possible security risk", "What to check"]
rows = [["YES" if PAY.search(u + " " + r["page"]) else "", m, u, " ".join(sorted(r["params"])), r["source"], r["status"], r["auth"], r["page"]]
        for (m, u), r in sorted(found.items(), key=lambda x: x[0][1])]
rows = [r + assess(r[1], r[2], r[6], r[4]) for r in rows]
rows.sort(key=lambda r: r[0] != "YES")
stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M")
with open(f"api_report_{stamp}.csv", "w", newline="", encoding="utf-8") as f:
    csv.writer(f).writerows([head] + rows)
cells = lambda tag, r: "<tr>" + "".join(f"<{tag}>{html.escape(str(c))}</{tag}>" for c in r) + "</tr>"
with open(f"api_report_{stamp}.html", "w", encoding="utf-8") as f:
    f.write("<meta charset='utf-8'><style>body{font-family:sans-serif}table{border-collapse:collapse}"
            "td,th{border:1px solid #999;padding:4px;word-break:break-all}</style>"
            f"<h1>API Inventory Report</h1><p>{html.escape(start)} | {stamp} | pages visited: {len(seen)} | entries: {len(rows)}</p>"
            "<table>" + cells("th", head) + "".join(cells("td", r) for r in rows) + "</table>")
print(f"Done: api_report_{stamp}.html and .csv")
