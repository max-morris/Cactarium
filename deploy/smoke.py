#!/usr/bin/env python3
"""End-to-end smoke test of a local dev Cactarium (after `just dev && just dev-seed`).

Signs in through the dev login, visits every page as each kind of visitor, and exercises the main
actions: review, tokens, API publishing, yanking, stack releases, the security checks. Standard
library only. Exits non-zero on the first failure.

    deploy/smoke.py [http://localhost:8000]
"""

import html
import http.cookiejar
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000").rstrip("/")
ENV = dict(l.strip().split("=", 1) for l in open(__file__.rsplit("/", 1)[0] + "/.env") if "=" in l and not l.startswith("#"))
REPOS = "file://" + ENV["DEMO_REPOS"]
ENV_DIR = __file__.rsplit("/", 1)[0] or "."
FAILED = []


class Visitor:
    def __init__(self, name=None):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())
        self.csrf = ""
        self.name = name
        if name:
            self.login(name)

    def req(self, method, path, data=None, headers=None, raw=None):
        h = {"Origin": BASE, "Sec-Fetch-Site": "same-origin"} if method == "POST" else {}
        h.update(headers or {})
        body = raw
        if data is not None:
            body = urllib.parse.urlencode(data).encode()
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
        r = urllib.request.Request(BASE + path, data=body, method=method, headers=h)
        try:
            with self.opener.open(r) as resp:
                text = resp.read().decode("utf-8", "replace")
                status, hdrs = resp.status, dict(resp.headers)
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            status, hdrs = e.code, dict(e.headers)
        m = re.search(r'name="_csrf" value="([^"]+)"', text)
        if m:
            self.csrf = m.group(1)
        return status, text, hdrs

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def post(self, path, data=None, **kw):
        data = dict(data or {})
        data.setdefault("_csrf", self.csrf)
        return self.req("POST", path, data=data, **kw)

    def login(self, name):
        self.get("/auth/login")
        status, _, hdrs = self.post("/auth/dev", {"username": name, "next": "/dashboard"})
        check(f"dev login as {name}", status == 303, status)
        self.get("/dashboard")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def confirm_body(v, data, text, uncheck=()):
    """The confirm a preview page posts: every new entry checked (except the manifest files in
    `uncheck`), each row as shown."""
    m = re.search(r'name="fingerprint" value="([^"]*)"', text)
    files = re.findall(r'name="only" value="([^"]*)"', text)
    rows = [html.unescape(r) for r in re.findall(r'name="row" value="([^"]*)"', text)]
    return urllib.parse.urlencode(
        [("_csrf", v.csrf), ("url", data["url"]), ("tag", data.get("tag", "")), ("owner", data.get("owner", "")),
         ("fingerprint", m.group(1) if m else ""), ("confirm", "1")]
        + [("only", f) for f in files if f not in uncheck] + [("row", r) for r in rows]).encode()

def confirm_post(v, body):
    return v.req("POST", "/new/repo", raw=body, headers={"Content-Type": "application/x-www-form-urlencoded"})

def web_register(v, data, uncheck=()):
    """/new/repo in its two steps: the preview, then confirming it with every new entry checked
    (except the manifest files in `uncheck`). Returns the confirm's answer, or the preview's when
    there is nothing to confirm."""
    v.get("/new/repo")
    s, text, h = v.post("/new/repo", data)
    if s != 200 or 'name="fingerprint"' not in text:
        return s, text, h
    return confirm_post(v, confirm_body(v, data, text, uncheck))

def check(what, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + what + ("" if ok else f"  ({detail})"))
    if not ok:
        FAILED.append(what)


def page(v, path, expect=200, contains=None):
    status, text, _ = v.get(path)
    ok = status == expect and "Something went wrong" not in text
    if contains and contains not in text:
        ok = False
    check(f"{v.name or 'anonymous'} GET {path} -> {expect}", ok, f"{status} {text[:200]!r}")
    return text


def compose(*args):
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    return subprocess.run(["docker", "compose", "--project-directory", here, "-f", here + "/compose.yaml", "-f", here + "/compose.dev.yaml", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


def psql(sql):
    return compose("exec", "-T", "db", "psql", "-U", "cactarium", "-d", "cactarium", "-tAc", sql)


anon = Visitor()
for p in ["/", "/search", "/search?kind=package", "/search?kind=stack", "/search?kind=sim", "/search?kind=thorn",
          "/search?q=carpetx", "/search?q=driver", "/docs", "/thorns/CarpetX/Loop", "/thorns/Loop",
          "/implementations/driver", "/sources?url=" + REPOS + "/cactus.git", "/max", "/et",
          "/max/carpetx", "/max/carpetx?tab=thorns", "/max/carpetx?tab=versions", "/max/carpetx?tab=usedby",
          "/max/carpetx?track=default", "/max/carpetx/mixed-precision:1.0.0", "/max/carpetx/1.0.0",
          "/et/et-stack", "/et/et-stack/2026.5.0", "/max/carpetx-mp", "/max/qc0-demo", "/max/qc0-demo/1.0.0?tab=pins",
          "/max/qc0-demo/1.0.0?tab=thornlist", "/max/qc0-demo/1.0.0?tab=inputs", "/max/qc0-demo/1.0.0?tab=run",
          "/max/carpetx-mp/1.0.0/download.th", "/max/qc0-demo/1.0.0/download.sim", "/auth/login"]:
    page(anon, p)
page(anon, "/max/carpetx", contains="mixed-precision")
# Forks and the compare page.
page(anon, "/et/carpetx", contains="max/carpetx")
page(anon, "/compare?a=et/carpetx&b=max/carpetx", contains="CarpetX/TestReal4")
# Stacks found by the thorn they build.
page(anon, "/search?q=TestReal4&kind=stack", contains="max/carpetx-mp")
page(anon, "/thorns/CarpetX/TestReal4", contains="max/carpetx-mp")
# Contacts: declared, or the repo.
page(anon, "/et/et-stack", contains="bitbucket.org/einsteintoolkit/tickets/issues")
s, body, _ = anon.get("/api/v1/entries/max/carpetx")
check("the API gives a contact (the repo, when none is declared)", s == 200 and json.loads(body)["contact"].endswith("/carpetx"), body[:200])
page(anon, "/max/carpetx/1.0.0", contains="tag moved upstream")
page(anon, "/alice/spacetimex", expect=404)
page(anon, "/nobody", expect=404)
page(anon, "/dashboard", expect=401)
page(anon, "/admin", expect=401)

# Cross-site and token-less writes are refused.
s, _, _ = anon.req("POST", "/auth/logout", data={"_csrf": "x"}, headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"})
check("cross-site POST is forbidden", s == 403, s)
s, _, _ = anon.req("POST", "/api/v1/sims/max/x", raw=b"x")
check("API write without a token is 401", s == 401, s)

alice = Visitor("alice")
page(alice, "/alice/spacetimex", contains="pending review")
page(alice, "/admin", expect=403)
s, t, _ = alice.post("/max/carpetx/refresh", {})
check("alice cannot manage max's package", s == 403, s)
s, t, _ = alice.post("/new/repo", {"_csrf": "wrong", "url": "file:///repos/x.git"})
check("a wrong CSRF token is refused", s == 400, s)

# Only admins publish under a namespace that is not theirs.
alice.get("/new/repo")
s, t, _ = alice.post("/new/repo", {"url": REPOS + "/spacetimex.git", "owner": "et"})
check("a non-member cannot publish under et", s == 200 and "organization that you belong to" in t, s)

maxv = Visitor("max")
for p in ["/dashboard", "/settings", "/new/repo", "/new/sim", "/new/stack", "/new/stack?name=max/carpetx-mp",
          "/admin", "/admin/entries", "/admin/curated", "/admin/tags", "/admin/users", "/admin/audit"]:
    page(maxv, p)
page(maxv, "/admin/tags", contains="v1.0.0")
page(maxv, "/dashboard", contains="Publish a new version instead of moving tags")

def seen_of(sid):
    """The newest version the review page for `sid` shows, as its form submits it."""
    _, text, _ = maxv.get(f"/admin?s={sid}")
    m = re.search(r'name="seen" value="(\d+)"', text)
    return m.group(1) if m else "0"


# Review: request changes, alice resubmits, then approve.
text = page(maxv, "/admin", contains="alice/spacetimex")
sub = re.search(r'action="/admin/review/(\d+)"', text)
check("the queue shows a review form", sub is not None)
if sub:
    sid = sub.group(1)
    s, _, _ = maxv.post(f"/admin/review/{sid}", {"decision": "changes", "note": "Add a license."})
    check("request changes", s == 303, s)
    page(alice, "/alice/spacetimex", contains="Add a license.")
    alice.get("/alice/spacetimex")
    s, _, _ = alice.post("/alice/spacetimex/resubmit", {})
    check("alice resubmits", s == 303, s)
    s, _, _ = maxv.post(f"/admin/review/{sid}", {"decision": "approve", "check_license": "on", "seen": seen_of(sid)})
    check("approve", s == 303, s)
    page(anon, "/alice/spacetimex", contains="spacetimex")

# Security regressions (from the review).
# A stack can't extend someone else's pending stack, and can't tell that it exists.
alice.get("/new/stack")
pend = 'format = 1\n\n[stack]\nname = "alice-private"\nextends = ["et/et-stack@2026.5.0"]\n'
s, _, _ = alice.post("/new/stack", {"definition": pend, "thornlist": "", "version": "1.0.0"})
check("alice cuts a (pending) stack release", s == 303, s)
page(anon, "/alice/alice-private", expect=404)
maxv.get("/new/stack")
peek = 'format = 1\n\n[stack]\nname = "peek"\nextends = ["alice/alice-private@1.0.0"]\n'
s, text, _ = maxv.post("/new/stack", {"definition": peek, "thornlist": "", "version": "0.1.0"})
check("a pending stack is not available as a base", s == 200 and "is not available" in text, s)
# The post-login destination stays on the site.
v = Visitor()
v.get("/auth/login")
s, _, hdrs = v.post("/auth/dev", {"username": "alice", "next": "/\t/evil.example"})
check("a tab-smuggled next stays on the site", s == 303 and hdrs.get("location") == "/dashboard", hdrs.get("location"))
# A name that owns entries cannot be claimed by signing up with it.
maxv.get("/admin/curated")
overlay = 'format = 1\n\n[package]\nname = "cb"\nowners = ["orgx"]\narrangement = "CactusBase"\n'
s, _, _ = maxv.post("/admin/curated", {"owner": "orgx", "url": REPOS + "/cactusbase.git", "manifest": overlay})
check("an admin creates a curated package under a new owner", s == 303, s)
v = Visitor()
v.get("/auth/login")
s, _, hdrs = v.post("/auth/dev", {"username": "orgx", "next": "/dashboard"})
check("signing in as that owner must choose another name", hdrs.get("location") == "/auth/choose-name", hdrs.get("location"))
# Untrusted stacks' branch tips: refused by default, served marked untrusted when the site allows.
s, body, _ = anon.get("/api/v1/stacks/et/et-stack/releases/head")
check("an untrusted stack's @head is refused by default", s == 403 and "isn't trusted" in body, f"{s} {body[:200]}")
s, _, _ = anon.get("/api/v1/stacks/et/et-stack/releases/master")
check("and so is its @master", s == 403, s)
page(anon, "/et/et-stack", contains="doesn't serve its")
maxv.get("/admin/site")
s, _, _ = maxv.post("/admin/site", {"untrusted_tips": "allow"})
check("the superadmin allows untrusted tips", s == 303, s)
s, _, hdrs = anon.get("/api/v1/stacks/et/et-stack/releases/head")
check("then it is served, marked untrusted", s == 200 and hdrs.get("x-cactarium-untrusted") == "true", f"{s} {hdrs}")
page(anon, "/et/et-stack", contains="cactup warns and asks")
maxv.get("/admin/site")
maxv.post("/admin/site", {"untrusted_tips": "refuse"})
s, _, hdrs = anon.get("/api/v1/stacks/max/carpetx-mp/releases/head")
check("a trusted owner's @head is served, not marked", s == 200 and hdrs.get("x-cactarium-untrusted") == "false", f"{s} {hdrs}")
# The unpinned forms are rate-limited.
codes = [anon.get("/api/v1/stacks/max/carpetx-mp/releases/head")[0] for _ in range(14)]
check("@head requests are rate-limited", codes[0] == 200 and codes[-1] == 429, codes)

# Hearts: save, count, un-save.
maxv.get("/max/qc0-demo")
s, _, _ = maxv.post("/max/qc0-demo/heart", {})
check("save an entry", s == 303, s)
page(maxv, "/max/qc0-demo", contains="Saved")
page(maxv, "/dashboard", contains="max/qc0-demo")
s, body, _ = anon.get("/api/v1/entries/max/qc0-demo")
check("the public count goes up", json.loads(body)["hearts"] == 1, body[:200])
maxv.get("/max/qc0-demo")
maxv.post("/max/qc0-demo/heart", {})
s, body, _ = anon.get("/api/v1/entries/max/qc0-demo")
check("saving again un-saves", json.loads(body)["hearts"] == 0, body[:200])
s, _, _ = anon.req("POST", "/max/qc0-demo/heart", data={"_csrf": "x"})
check("saving needs an account", s == 401, s)

# Users: trust alice.
text = page(maxv, "/admin/users")
uid = re.search(r'<a class="mono strong" href="/alice">alice</a>.*?action="/admin/users/(\d+)"', text, re.S)
if uid:
    s, _, _ = maxv.post(f"/admin/users/{uid.group(1)}", {"action": "trust"})
    check("trust alice", s == 303, s)

# Tokens and publishing through the API.
s, text, _ = maxv.post("/settings/tokens", {"name": "smoke", "days": "30"})
tok = re.search(r"(cactarium_[A-Za-z0-9_-]+)", text)
check("create an API token", s == 200 and tok is not None, s)
if tok:
    _, sim, _ = anon.get("/api/v1/sims/max/qc0-demo/1.0.0/download")
    s, body, hdrs = anon.req("POST", "/api/v1/sims/max/qc0-demo", raw=sim.encode(), headers={"Authorization": f"Bearer {tok.group(1)}"})
    check("publish a sim version through the API: the next major by default", s == 200 and '"max/qc0-demo@2.0.0"' in body, f"{s} {body[:200]}")
    s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo?version=2.0.1", raw=sim.encode(), headers={"Authorization": f"Bearer {tok.group(1)}"})
    check("or the version the uploader names", s == 200 and '"max/qc0-demo@2.0.1"' in body, f"{s} {body[:200]}")
    s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo?version=2.0.1", raw=sim.encode(), headers={"Authorization": f"Bearer {tok.group(1)}"})
    check("a sim version never changes", s == 409, f"{s} {body[:200]}")
    s, body, _ = anon.get("/api/v1/resolve?req=max/qc0-demo@2")
    check("@2 means the newest 2.x.x", s == 200 and json.loads(body)["slug"] == "max/qc0-demo@2.0.1", body[:200])
    s, body, _ = anon.get("/api/v1/resolve?req=max/qc0-demo@1")
    check("and @1 the newest 1.x.x", s == 200 and json.loads(body)["slug"] == "max/qc0-demo@1.0.0", body[:200])
    check("API responses carry api-generation", hdrs.get("api-generation") == "1", hdrs.get("api-generation"))
    s, body, _ = anon.req("POST", "/api/v1/sims/alice/qc0-demo", raw=sim.encode(), headers={"Authorization": f"Bearer {tok.group(1)}"})
    check("a token cannot publish under another owner", s == 403, s)
    # Every pin must be a registered package's repo, at a commit it has: not fully specified otherwise.
    import re as _re
    last_commit = _re.findall(r'commit = "([0-9a-f]{40})"', sim)[-1]
    fake = sim.replace(f'commit = "{last_commit}"', 'commit = "' + "0" * 40 + '"')
    s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo", raw=fake.encode(), headers={"Authorization": f"Bearer {tok.group(1)}"})
    check("a sim pinning a commit its package's repo doesn't have is refused", s == 400 and "ot fully specified" in body and "isn't in" in body, f"{s} {body[:240]}")
    bad = sim.replace('commit = "', 'commit = "zz', 1)
    s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo", raw=bad.encode(), headers={"Authorization": f"Bearer {tok.group(1)}"})
    check("an invalid .sim is refused with a message", s == 400 and '"code":"bad-request"' in body, f"{s} {body[:200]}")
    # An input that downloads an archive, unpacks it and fixes a path inside (sim format 2).
    import hashlib, io, tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"eosfile = /path/to/gam2.polytrope\n"
        info = tarfile.TarInfo("id/run.info")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    digest = hashlib.sha256(buf.getvalue()).hexdigest()
    archive_input = ('\n[[input]]\nknob = "archive-data"\ndescription = "archive data"\n'
                     'url = "https://example.org/id.tar.gz"\nsha256 = "' + digest + '"\nunpack = true\n'
                     'path = "id/run.info"\n\n[[input.fixup]]\nfile = "id/run.info"\n'
                     'replace = "/path/to/gam2.polytrope"\nwith = "{dir}/id/gam2.polytrope"\n')
    v2 = sim.replace("format = 1", "format = 2", 1) + archive_input
    auth = {"Authorization": f"Bearer {tok.group(1)}"}
    s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo", raw=v2.encode(), headers=auth)
    check("a sim whose input's download isn't reviewed is refused, naming the command",
          s == 400 and "cactup download submit https://example.org/id.tar.gz" in body, f"{s} {body[:300]}")
    # (Reviewed as an admin would, without fetching example.org.)
    psql("INSERT INTO downloads (url, sha256, fetch_state, size, fetched_at, review, decided_at) "
         f"VALUES ('https://example.org/id.tar.gz', '{digest}', 'ok', {len(buf.getvalue())}, now(), 'approved', now())")
    s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo", raw=v2.encode(), headers=auth)
    check("a sim with an unpacking input publishes once its download is approved", s == 200, f"{s} {body[:300]}")
    n = json.loads(body)["slug"].rsplit("@", 1)[1] if s == 200 else "0"
    text = page(anon, f"/max/qc0-demo/{n}?tab=inputs", contains="Downloads and unpacks")
    check("the sim page shows what an import fetches and edits", "id/run.info" in text and digest in text and "/path/to/gam2.polytrope" in text)
    for what, bad in [("unpack without a sha256", v2.replace('sha256 = "' + digest + '"\n', "")),
                      ("a member path with ..", v2.replace('path = "id/run.info"', 'path = "../run.info"')),
                      ("an unpacking input in a format-1 file", sim + archive_input)]:
        s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo", raw=bad.encode(), headers=auth)
        check(f"refused: {what}", s == 400, f"{s} {body[:200]}")

# Bare versions read npm-style: a full version is exact, 1.2 is ~1.2, 1 is ^1.
for req, want in [("1.0.0", "1.0.0"), ("=1.0.0", "1.0.0"), ("1.0", "1.0.0"), ("1", "1.1.0"), ("^1.0.0", "1.1.0"), ("~1.0.0", "1.0.0")]:
    s, body, _ = anon.get("/api/v1/resolve?req=" + urllib.parse.quote(f"max/carpetx@{req}"))
    check(f"max/carpetx@{req} resolves to {want}", s == 200 and json.loads(body)["slug"] == f"max/carpetx@{want}", body[:200])
s, body, _ = anon.get("/api/v1/resolve?req=max/carpetx@1.0.9")
check("an exact version that doesn't exist matches nothing", s == 400, f"{s} {body[:200]}")

# Yank and unyank.
text = page(maxv, "/max/carpetx?tab=versions")
vid = re.search(r'name="version_id" value="(\d+)"', text)
if vid:
    s, _, _ = maxv.post("/max/carpetx/yank", {"version_id": vid.group(1), "yank": "1", "reason": "smoke"})
    check("yank", s == 303, s)
    s, body, _ = anon.get("/api/v1/resolve?req=max/carpetx@^1")
    check("resolve skips the yanked version", s == 200 and json.loads(body)["slug"] != "max/carpetx@1.1.0", body[:200])
    s, body, _ = anon.get("/api/v1/resolve?req=max/carpetx@1.1.0")
    check("an exact request still reaches it, marked yanked",
          s == 200 and json.loads(body)["slug"] == "max/carpetx@1.1.0" and '"yanked":true' in body, body[:300])
    maxv.get("/max/carpetx?tab=versions")
    s, _, _ = maxv.post("/max/carpetx/yank", {"version_id": vid.group(1), "yank": "0"})
    check("unyank", s == 303, s)
    # The same from the command line, by someone who manages the entry.
    run = subprocess.run(["just", "cli", "yank", "max", "max/carpetx", "1.1.0", "--reason", "from the cli"], capture_output=True, text=True)
    check("just cli yank", run.returncode == 0 and "Yanked max/carpetx@1.1.0" in run.stdout, run.stdout + run.stderr[-300:])
    s, body, _ = anon.get("/api/v1/resolve?req=max/carpetx@%3D1.1.0")
    check("the cli yank shows, with its reason", '"yanked":true' in body and "from the cli" in body, body[:300])
    run = subprocess.run(["just", "cli", "yank", "alice", "max/carpetx", "1.1.0"], capture_output=True, text=True)
    check("only someone who manages the entry can yank it", run.returncode != 0 and "doesn't manage" in run.stdout + run.stderr, run.stdout + run.stderr[-300:])
    run = subprocess.run(["just", "cli", "unyank", "max", "max/carpetx", "1.1.0"], capture_output=True, text=True)
    check("just cli unyank", run.returncode == 0 and "Unyanked max/carpetx@1.1.0" in run.stdout, run.stdout + run.stderr[-300:])

# A snapshot release of a stack defined on the site. What it builds must build together: leaving
# out a thorn another one it builds requires is refused.
maxv.get("/new/stack")
broken = 'format = 1\n\n[stack]\nname = "smoke-broken"\nextends = ["et/et-stack@2026.5.0"]\ndisable = ["CarpetX/Loop"]\n'
s, text, _ = maxv.post("/new/stack", {"definition": broken, "thornlist": "", "version": "0.1.0"})
check("a release leaving out a required thorn is refused",
      s == 200 and "CarpetX/CarpetX requires the thorn Loop, which the release doesn&#39;t build" in text, f"{s} {text[text.find('alert'):][:300]}")
page(anon, "/max/smoke-broken", expect=404)
maxv.get("/new/stack")
definition = 'format = 1\n\n[stack]\nname = "smoke-stack"\nextends = ["et/et-stack@2026.5.0"]\ndisable = ["CactusBase/IOUtil"]\n'
s, text, hdrs = maxv.post("/new/stack", {"definition": definition, "thornlist": "", "version": "0.1.0"})
check("cut a snapshot release", s == 303, f"{s} {text[:300]}")
s, body, _ = anon.get("/api/v1/stacks/max/smoke-stack/releases/0.1.0")
check("the release disables CactusBase/IOUtil", s == 200 and "#DISABLED CactusBase/IOUtil" in json.loads(body)["thornlist"]["text"], body[:200])
s, text, _ = maxv.post("/new/stack", {"definition": definition, "thornlist": "", "version": "0.1.0"})
check("a release never changes", s == 200 and "already exists" in text, s)

# Collisions are refused.
maxv.get("/new/stack")
clash = ("!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n!TARGET = $ROOT/arrangements\n!TYPE = git\n"
         "!URL = " + REPOS + "/cactusbase.git\n"
         "!REPO_PATH = $2\n!CHECKOUT =\nOther/Boundary\n")
s, text, _ = maxv.post("/new/stack", {"definition": definition.replace("smoke-stack", "clash"), "thornlist": clash, "version": "0.1.0"})
check("thorn-name collisions are refused", s == 200 and "collide" in text, text[text.find("alert"):][:300])
page(anon, "/max/clash", expect=404)  # a failed release leaves no entry behind
maxv.get("/new/stack")
s, text, _ = maxv.post("/new/stack", {"definition": definition.replace("smoke-stack", "squeezed"), "thornlist": clash.replace("!CHECKOUT =\nOther/Boundary", "!CHECKOUT = Other/Boundary"), "version": "0.1.0"})
check("a checkout-only thorn (on the !CHECKOUT line) is accepted, not treated as a collision", s == 303, f"{s} {text[text.find('alert'):][:200]}")
s, body, _ = anon.get("/api/v1/stacks/max/squeezed/releases/0.1.0")
check("the release keeps it checkout-only", s == 200 and "= Other/Boundary" in json.loads(body)["thornlist"]["text"], body[:300])
text = page(anon, "/max/carpetx")
check("the newest manifest's default track is shown first", 'pill mono selected" href="/max/carpetx?track=mixed-precision"' in text)

# Organizations.
text = page(anon, "/et", contains="Organization")
check("the et page lists its members", 'href="/max">max</a> <span class="muted">(owner)' in text)
alice = Visitor("alice")
bob = Visitor("bob")
page(alice, "/orgs/et", expect=403)
alice.get("/orgs/new")
s, text, _ = alice.post("/orgs/new", {"name": "et", "display_name": ""})
check("an organization cannot take a taken name", s == 200 and "taken" in text, s)
s, text, _ = alice.post("/orgs/new", {"name": "max", "display_name": ""})
check("an organization cannot take a user's name", s == 200 and "taken" in text, s)
s, _, hdrs = alice.post("/orgs/new", {"name": "alice-lab", "display_name": "Alice's Lab"})
check("anyone can create an organization", s == 303 and hdrs.get("location") == "/orgs/alice-lab", f"{s} {hdrs.get('location')}")
page(alice, "/orgs/alice-lab", contains="Add member")
page(anon, "/alice", contains="alice-lab")
alice.get("/new/stack")
s, text, _ = alice.post("/new/stack", {"owner": "et", "definition": definition.replace("smoke-stack", "alice-et"), "thornlist": "", "version": "0.1.0"})
check("a non-member cannot publish under an organization", s == 200 and "organization that you belong to" in text, text[text.find("alert"):][:200])
maxv.get("/orgs/et")
s, _, _ = maxv.post("/orgs/et/members", {"username": "alice", "role": "member"})
check("an owner adds a member", s == 303, s)
alice = Visitor("alice")  # memberships load with the session's user
alice.get("/new/stack")
s, text, _ = alice.post("/new/stack", {"owner": "et", "definition": definition.replace("smoke-stack", "alice-et"), "thornlist": "", "version": "0.1.0"})
check("a member publishes under the organization", s == 303, f"{s} {text[text.find('alert'):][:200]}")
page(alice, "/et/carpetx", contains="Check for new tags now")

_, text, _ = bob.get("/et/carpetx")
check("a non-member cannot manage the organization's entries", "Check for new tags now" not in text)
s, _, _ = alice.post("/orgs/et/members", {"username": "bob", "role": "member"})
check("a plain member cannot add members", s == 403, s)
text = page(maxv, "/orgs/et")
mid = re.search(r'action="/orgs/et/members/(\d+)"', text)  # max, the only owner, is listed first
s, _, _ = maxv.post(f"/orgs/et/members/{mid.group(1)}", {"action": "member"})
check("the last owner cannot step down", s == 400, s)
text = page(alice, "/dashboard", contains="/orgs/et")
check("the dashboard shows the organization's entries", "et/alice-et" in text)

# Release review: a new release of a public entry is reviewed unless the entry, its owner (user or
# organization) or the publisher is trusted.
def queue_id(needle):
    """The review queue's submission for `needle` (owner/name or owner/name@version)."""
    _, text, _ = maxv.get("/admin")
    for sid, body in re.findall(r'href="/admin\?s=(\d+)">(.*?)</a>', text, re.S):
        if f">{needle}<" in body:
            return sid
    return None


def decide(needle, decision, note=""):
    sid = queue_id(needle)
    check(f"the queue lists {needle}", sid is not None)
    if sid is None:
        return 0
    s, _, _ = maxv.post(f"/admin/review/{sid}", {"decision": decision, "note": note, "seen": seen_of(sid)})
    return s


def cut(v, name, version, owner=""):
    v.get("/new/stack")
    d = f'format = 1\n\n[stack]\nname = "{name}"\nextends = ["et/et-stack@2026.5.0"]\n'
    s, text, _ = v.post("/new/stack", {"owner": owner, "definition": d, "thornlist": "", "version": version})
    check(f"{v.name} cuts {owner or v.name}/{name}@{version}", s == 303, f"{s} {text[text.find('alert'):][:200]}")


# alice was made trusted above; untrust her for this part, and wait out the per-minute limit on
# stack releases that the checks above used up.
text = page(maxv, "/admin/users")
alice_id = re.search(r'href="/alice">alice</a>.*?action="/admin/users/(\d+)"', text, re.S).group(1)
s, _, _ = maxv.post(f"/admin/users/{alice_id}", {"action": "untrust"})
check("untrust alice", s == 303, s)
time.sleep(61)

# Pins by tag: pin-tag pins every repo that has the tag, a repo's own [[stack.pin]] wins over it,
# and a repo without the tag follows its branch.
def git(repo, *args):
    return subprocess.run(["git", "-C", ENV["DEMO_REPOS"] + f"/{repo}.git", *args], check=True,
                          capture_output=True, text=True).stdout.strip()


git("cactusbase", "tag", "v1.1.0", "master")
moved = git("cactusbase", "commit-tree", "master^{tree}", "-p", "master", "-m", "After the tag")
git("cactusbase", "update-ref", "refs/heads/master", moved)  # the branch head is no longer the tag
want = {"carpetx": git("carpetx", "rev-parse", "v1.0.0^{commit}"),
        "cactusbase": git("cactusbase", "rev-parse", "v1.1.0^{commit}"),
        "spacetimex": git("spacetimex", "rev-parse", "master")}
tagged_th = "!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n" + "".join(
    f"\n!TARGET = $ROOT/arrangements\n!TYPE = git\n!URL = {REPOS}/{r}.git\n!REPO_PATH = $2\n!CHECKOUT =\n{t}\n"
    for r, t in [("carpetx", "CarpetX/Arith"), ("cactusbase", "CactusBase/IOUtil"), ("spacetimex", "SpacetimeX/NewRadX")])
tagged = ('format = 1\n\n[stack]\nname = "tagged"\nthornlist = "tagged.th"\npin-tag = "v1.1.0"\n\n'
          '[[stack.pin]]\nname = "carpetx"\ntag = "v1.0.0"\n')
maxv.get("/new/stack")
s, text, _ = maxv.post("/new/stack", {"definition": tagged, "thornlist": tagged_th, "version": "0.1.0"})
check("publish a release pinned by tags", s == 303, f"{s} {text[text.find('alert'):][:300]}")
s, body, _ = anon.get("/api/v1/stacks/max/tagged/releases/0.1.0")
got = {p["name"]: p.get("commit") for p in json.loads(body)["repo"]} if s == 200 else {}
check("a repo's own tag pin wins over pin-tag", got.get("carpetx") == want["carpetx"], got)
check("pin-tag pins a repo that has the tag", got.get("cactusbase") == want["cactusbase"], got)
check("a repo without the tag follows its branch", got.get("spacetimex") == want["spacetimex"], got)
maxv.get("/new/stack")
s, text, _ = maxv.post("/new/stack", {"definition": tagged.replace('tag = "v1.0.0"', 'tag = "v9.9.9"').replace('"tagged"', '"tagged2"'), "thornlist": tagged_th, "version": "0.1.0"})
check("a tag a [[stack.pin]] names must exist", s == 200 and "has no tag &#39;v9.9.9&#39;" in text, text[text.find("alert"):][:300])
cut(alice, "alice-rel", "1.0.0")
check("approve alice's new stack", decide("alice/alice-rel", "approve") == 303)
page(anon, "/alice/alice-rel/1.0.0")
cut(alice, "alice-rel", "1.1.0")
page(anon, "/alice/alice-rel/1.1.0", expect=404)
s, _, _ = anon.get("/api/v1/stacks/alice/alice-rel/releases/1.1.0")
check("an unreviewed release is not served by the API", s == 404, s)
s, body, _ = anon.get("/api/v1/stacks/alice/alice-rel/releases")
check("nor listed by it", s == 200 and "1.1.0" not in body and "1.0.0" in body, body[:200])
page(alice, "/alice/alice-rel?tab=versions", contains="awaiting review")
page(alice, "/dashboard", contains="alice/alice-rel@1.1.0")
check("a release cannot get 'changes requested'", decide("alice/alice-rel@1.1.0", "changes", "x") == 400)
check("approve the release", decide("alice/alice-rel@1.1.0", "approve") == 303)
page(anon, "/alice/alice-rel/1.1.0")
cut(alice, "alice-rel", "1.2.0")
check("reject a release", decide("alice/alice-rel@1.2.0", "reject", "Pin CarpetX.") == 303)
page(anon, "/alice/alice-rel/1.2.0", expect=404)
page(alice, "/dashboard", contains="Pin CarpetX.")

# A pushed tag is reviewed too.
subprocess.run(["git", "-C", ENV["DEMO_REPOS"] + "/spacetimex.git", "tag", "v0.2.0", "HEAD"], check=True)
s, body, _ = anon.req("POST", "/api/v1/packages/alice/spacetimex/refresh", headers={"Authorization": f"Bearer {tok.group(1)}"})
r = json.loads(body) if s == 200 else {}
check("an API refresh counts the tag as new and awaiting review",
      r.get("new-versions") == 1 and r.get("awaiting-review") == 1, f"{s} {body[:200]}")
page(anon, "/alice/spacetimex/0.2.0", expect=404)
# An admin reviewing can fetch what awaits review (Cactup's --risky-allow-untrusted-artifacts sends
# the header); nobody else can, header or not.
REV = {"x-cactarium-include-unreviewed": "true"}
pending_req = "/api/v1/resolve?req=alice/spacetimex@0.2.0"
s, _, _ = anon.get(pending_req)
check("a release awaiting review isn't served", s in (400, 404), s)
s, _, _ = anon.get(pending_req, headers=REV)
check("asking for unreviewed versions without a token changes nothing", s in (400, 404), s)
alice.get("/settings")
_, atext, _ = alice.post("/settings/tokens", {"name": "smoke-alice", "days": "30"})
atok = re.search(r"(cactarium_[A-Za-z0-9_-]+)", atext)
if atok:
    s, _, _ = anon.get(pending_req, headers={**REV, "Authorization": f"Bearer {atok.group(1)}"})
    check("nor with a token that isn't an admin's", s in (400, 404), s)
if tok:
    s, body, hdrs = anon.get(pending_req, headers={**REV, "Authorization": f"Bearer {tok.group(1)}"})
    check("an admin who asks gets it, marked unreviewed",
          s == 200 and json.loads(body)["slug"] == "alice/spacetimex@0.2.0" and hdrs.get("x-cactarium-unreviewed") == "true",
          f"{s} {body[:160]} {hdrs.get('x-cactarium-unreviewed')}")
    s, body, hdrs = anon.get("/api/v1/packages/alice/spacetimex/versions", headers={**REV, "Authorization": f"Bearer {tok.group(1)}"})
    check("and in the version list", s == 200 and '"version":"0.2.0"' in body and hdrs.get("x-cactarium-unreviewed") == "true", f"{s} {body[:160]}")
page(maxv, f"/admin?s={queue_id('alice/spacetimex@0.2.0')}", contains="cactup add alice/spacetimex@0.2.0 --risky-allow-untrusted-artifacts")
# When the site serves unreviewed code, anyone who asks gets a release awaiting review, marked.
maxv.get("/admin/site")
maxv.post("/admin/site", {"untrusted_tips": "allow"})
s, body, hdrs = anon.get(pending_req, headers=REV)
check("with untrusted-tips allowed, anyone who asks gets a release awaiting review, marked",
      s == 200 and hdrs.get("x-cactarium-unreviewed") == "true", f"{s} {body[:160]}")
s, _, _ = anon.get(pending_req)
check("but still not without asking", s in (400, 404), s)
maxv.get("/admin/site")
maxv.post("/admin/site", {"untrusted_tips": "refuse"})
page(maxv, "/admin", contains="alice (pushed a tag)")
check("approve the pushed tag", decide("alice/spacetimex@0.2.0", "approve") == 303)
page(anon, "/alice/spacetimex/0.2.0")

# A trusted entry's releases publish at once.
text = page(maxv, "/admin/entries?q=alice-rel")
eid = re.search(r'action="/admin/entries/(\d+)"', text).group(1)
s, _, _ = maxv.post(f"/admin/entries/{eid}", {"action": "trust"})
check("the superadmin trusts an entry", s == 303, s)
page(maxv, "/admin/entries?q=alice-rel", contains="trusted")
cut(alice, "alice-rel", "1.3.0")
page(anon, "/alice/alice-rel/1.3.0")

# So do a trusted organization's, and new entries under it.
page(anon, "/et/alice-et")  # created above while alice was trusted, so already public
cut(alice, "alice-et", "0.2.0", owner="et")
page(anon, "/et/alice-et/0.2.0", expect=404)
bob.get("/dashboard")
s, _, _ = bob.post("/orgs/et/trust", {"trusted": "true"})
check("only the superadmin trusts organizations by default", s == 403, s)
maxv.get("/orgs/et")
s, _, _ = maxv.post("/orgs/et/trust", {"trusted": "true"})
check("the superadmin trusts et", s == 303, s)
page(maxv, "/orgs/et", contains="Untrust organization")
page(maxv, "/admin/site", contains="trusted")
cut(alice, "alice-et", "0.3.0", owner="et")
page(anon, "/et/alice-et/0.3.0")
cut(alice, "alice-et2", "0.1.0", owner="et")
page(anon, "/et/alice-et2/0.1.0")
page(anon, "/et/alice-et/0.2.0", expect=404)  # trusting the owner later doesn't approve what waits
maxv.get("/orgs/et")
maxv.post("/orgs/et/trust", {"trusted": "false"})
maxv.get("/admin/users")
maxv.post(f"/admin/users/{alice_id}", {"action": "trust"})

# Trust: only the superadmin by default; the Site panel lets admins do it too.
text = page(maxv, "/admin/users")
bid = re.search(r'href="/bob">bob</a>.*?action="/admin/users/(\d+)"', text, re.S).group(1)
aid = re.search(r'href="/alice">alice</a>.*?action="/admin/users/(\d+)"', text, re.S).group(1)
s, _, _ = maxv.post(f"/admin/users/{aid}", {"action": "grant-admin"})
check("make alice an admin", s == 303, s)
alice = Visitor("alice")
text = page(alice, "/admin/users")
check("an admin sees no trust buttons by default", 'value="trust"' not in text)
s, _, _ = alice.post(f"/admin/users/{bid}", {"action": "trust"})
check("an admin cannot trust users by default", s == 400, s)
page(alice, "/admin/site", expect=403)
page(maxv, "/admin/site", contains="Who can mark users, organizations and entries trusted")
s, _, _ = maxv.post("/admin/site", {"trust_granted_by": "admins"})
check("the superadmin lets admins grant trust", s == 303, s)
alice.get("/admin/users")
s, _, _ = alice.post(f"/admin/users/{bid}", {"action": "trust"})
check("then an admin can trust users", s == 303, s)
maxv.get("/admin/site")
maxv.post("/admin/site", {"trust_granted_by": "superadmin"})
maxv.get("/admin/users")
maxv.post(f"/admin/users/{aid}", {"action": "revoke-admin"})

# Curated packages in bulk: a repo that is one thorn, versions from a tag pattern, a version by
# commit, then a hand-over once the repo carries its own cactarium.toml.
import os, tempfile
work = tempfile.mkdtemp()
lib = os.path.join(work, "fakelib")
os.makedirs(lib)
def sh(*args, cwd=lib):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()
sh("git", "init", "-q", "-b", "master")
for f, t in [("interface.ccl", "IMPLEMENTS: FakeLib\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n"), ("configuration.ccl", "PROVIDES FakeLib\n{\n}\n")]:
    open(os.path.join(lib, f), "w").write(t)
ident = ["-c", "user.name=smoke", "-c", "user.email=smoke@example.invalid"]
sh("git", "add", "-A"); sh("git", *ident, "commit", "-q", "-m", "FakeLib"); sh("git", "tag", "XT_2025_11_v0")
open(os.path.join(lib, "README.md"), "w").write("FakeLib\n")
sh("git", "add", "-A"); sh("git", *ident, "commit", "-q", "-m", "2026.05"); sh("git", "tag", "XT_2026_05_v0"); sh("git", "tag", "v9.9.9")
bare = ENV["DEMO_REPOS"] + "/fakelib.git"
subprocess.run(["rm", "-rf", bare], check=True)
sh("git", "clone", "-q", "--bare", lib, bare, cwd=work)
cdir = os.path.join(work, "curated")
os.makedirs(os.path.join(cdir, "manifests"))
open(os.path.join(cdir, "manifests", "fakelib.toml"), "w").write(
    'format = 1\n\n[package]\nname = "fakelib"\nowners = ["et"]\ndescription = "A one-thorn library repo"\n'
    'arrangement = "ExternalLibraries"\nthorns = ["FakeLib"]\ntag-pattern = "XT_{major}_{minor}_v{patch}"\nsince = "2026.5.0"\n')
open(os.path.join(cdir, "manifests", "cbase.toml"), "w").write(
    'format = 1\n\n[package]\nname = "cbase"\nowners = ["et"]\ndescription = "CactusBase, by commit"\narrangement = "CactusBase"\n')
cb_head = git("cactusbase", "rev-parse", "master")
open(os.path.join(cdir, "curate.toml"), "w").write(
    f'[[package]]\nowner = "et"\nurl = "{REPOS}/fakelib.git"\nmanifest = "manifests/fakelib.toml"\n\n'
    f'[[package]]\nowner = "et"\nurl = "{REPOS}/cactusbase.git"\nmanifest = "manifests/cbase.toml"\n\n'
    f'[[package.version]]\nversion = "1.0.0"\ncommit = "{cb_head}"\n')
run = subprocess.run(["just", "curate", "max", os.path.join(cdir, "curate.toml")], capture_output=True, text=True)
check("just curate creates the packages", run.returncode == 0 and "et/fakelib: created; versions: 2026.5.0" in run.stdout
      and "et/cbase: created, 1 added by commit" in run.stdout, run.stdout[-600:] + run.stderr[-300:])
# (et/cbase also takes cactusbase's v1.1.0 tag from the tag-pin checks above: no pattern means vX.Y.Z tags.)
run = subprocess.run(["just", "curate", "max", os.path.join(cdir, "curate.toml")], capture_output=True, text=True)
check("running it again only updates", run.returncode == 0 and "et/fakelib: updated; versions: 2026.5.0" in run.stdout
      and "added by commit" not in run.stdout, run.stdout[-600:])
s, body, _ = anon.get("/api/v1/packages/et/fakelib/versions")
d = json.loads(body) if s == 200 else {"versions": []}
check("only tags matching the pattern, from since on, become versions",
      [v["version"] for v in d["versions"]] == ["2026.5.0"], body[:300])
check("a one-thorn repo publishes its thorn, reached as the ET does (../$1-$2)", '"thorn":"FakeLib"' in body and '"arrangement":"ExternalLibraries"' in body and '"repo-path":"../$1-$2"' in body, body[:400])
s, body, _ = anon.get("/api/v1/packages/max/carpetx/versions")
check("a thorn at the repo root is reached as $2", '"thorn":"Arith","repo-path":"$2"' in body.replace('"arrangement":"CarpetX",', ''), body[:400])
page(maxv, "/admin/curated", contains="versions from tags matching XT_{major}_{minor}_v{patch}, from 2026.5.0 on")
text = page(maxv, "/admin/curated")
fid = re.search(r'href="/et/fakelib">et/fakelib</a>.*?action="/admin/curated/(\d+)/hand-over"', text, re.S).group(1)
s, text, _ = maxv.post(f"/admin/curated/{fid}/hand-over", {})
check("no hand-over before the repo has a cactarium.toml", s == 200 and "has no cactarium.toml yet" in text, text[text.find("alert"):][:300])
open(os.path.join(lib, "cactarium.toml"), "w").write(
    'format = 1\n\n[package]\nname = "fakelib"\nowners = ["et"]\ndescription = "FakeLib, from its own manifest"\n'
    'arrangement = "ExternalLibraries"\nthorns = ["FakeLib"]\ntag-pattern = "XT_{major}_{minor}_v{patch}"\n')
sh("git", "add", "-A"); sh("git", *ident, "commit", "-q", "-m", "cactarium.toml"); sh("git", "tag", "XT_2026_11_v0")
sh("git", "push", "-q", bare, "master", "--tags")
maxv.get("/admin/curated")
s, _, _ = maxv.post(f"/admin/curated/{fid}/hand-over", {})
check("hand over to the repo's manifest", s == 303, s)
text = page(maxv, "/admin/curated")
check("it is no longer curated", 'href="/et/fakelib"' not in text)
s, body, _ = anon.get("/api/v1/packages/et/fakelib/versions")
check("its versions stay", s == 200 and '"version":"2026.5.0"' in body, body[:300])
text = page(maxv, "/et/fakelib?tab=versions")
check("its next tag follows the repo manifest's own tag-pattern (et isn't trusted, so it waits for review)",
      "2026.11.0" in text and "awaiting review" in text, text[text.find("<table"):][:500])

# A repo whose cactarium.toml gives a tag-pattern registers like any other, though it has no vX.Y.Z tag.
plib = os.path.join(work, "patlib")
os.makedirs(os.path.join(plib, "PatThorn"))
for f, t in [("interface.ccl", "IMPLEMENTS: PatThorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    open(os.path.join(plib, "PatThorn", f), "w").write(t)
open(os.path.join(plib, "cactarium.toml"), "w").write(
    'format = 1\n\n[package]\nname = "patlib"\nowners = ["et"]\ndescription = "Released with ET-style tags"\n'
    'arrangement = "PatArr"\ntag-pattern = "XT_{major}_{minor}_v{patch}"\n')
sh("git", "init", "-q", "-b", "master", cwd=plib)
sh("git", "add", "-A", cwd=plib); sh("git", *ident, "commit", "-q", "-m", "patlib", cwd=plib); sh("git", "tag", "XT_2026_05_v1", cwd=plib)
pbare = ENV["DEMO_REPOS"] + "/patlib.git"
subprocess.run(["rm", "-rf", pbare], check=True)
sh("git", "clone", "-q", "--bare", plib, pbare, cwd=work)
maxv.get("/new/repo")
s, text, _ = web_register(maxv, {"url": REPOS + "/patlib.git", "owner": "et"})
check("a repo with only pattern tags registers", s == 303, f"{s} {text[text.find('alert'):][:300]}")
s, body, _ = anon.get("/api/v1/packages/et/patlib/versions")
check("its pattern tag is its version", s == 200 and '"version":"2026.5.1"' in body and '"tag":"XT_2026_05_v1"' in body, body[:300])

# A library package (FUKA's shape): no thorns; the package that builds against it says where it goes.
dlib = os.path.join(work, "demolib")
os.makedirs(os.path.join(dlib, "src"))
open(os.path.join(dlib, "CMakeLists.txt"), "w").write("project(demolib)\n")
open(os.path.join(dlib, "src", "lib.cc"), "w").write("int demolib() { return 0; }\n")
open(os.path.join(dlib, "cactarium.toml"), "w").write(
    'format = 1\n\n[package]\nname = "demolib"\nowners = ["et"]\ndescription = "A library thorns build against"\nlibrary = true\n')
sh("git", "init", "-q", "-b", "master", cwd=dlib)
sh("git", "add", "-A", cwd=dlib); sh("git", *ident, "commit", "-q", "-m", "demolib", cwd=dlib); sh("git", "tag", "v1.0.0", cwd=dlib)
dbare = ENV["DEMO_REPOS"] + "/demolib.git"
subprocess.run(["rm", "-rf", dbare], check=True)
sh("git", "clone", "-q", "--bare", dlib, dbare, cwd=work)
maxv.get("/new/repo")
s, text, _ = web_register(maxv, {"url": REPOS + "/demolib.git", "owner": "et"})
check("a library package registers, though it has no thorns", s == 303, f"{s} {text[text.find('alert'):][:300]}")
s, body, _ = anon.get("/api/v1/packages/et/demolib/versions")
check("it is served as a library with no thorns", s == 200 and '"library":true' in body and '"thorns":[]' in body, body[:300])
kdem = os.path.join(work, "kadathdemo")
os.makedirs(os.path.join(kdem, "KadathDemo", "src"))
for f, t in [("interface.ccl", "IMPLEMENTS: KadathDemo\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    open(os.path.join(kdem, "KadathDemo", f), "w").write(t)
open(os.path.join(kdem, "KadathDemo", "src", "make.code.defn"), "w").write("SRCS =\n")
def kmanifest(dep):
    open(os.path.join(kdem, "cactarium.toml"), "w").write(
        'format = 1\n\n[package]\nname = "kadathdemo"\nowners = ["max"]\ndescription = "Builds demolib from src/demolib"\n'
        'arrangement = "Fuka"\n\n[[dependency]]\ntarget = "et/demolib"\nneeded-by = ["KadathDemo"]\n' + dep)
def ktag(msg, tag):
    sh("git", "add", "-A", cwd=kdem); sh("git", *ident, "commit", "-q", "-m", msg, cwd=kdem); sh("git", "tag", tag, cwd=kdem)
sh("git", "init", "-q", "-b", "master", cwd=kdem)
kmanifest('into = "KadathDemo/src/demolib"\n'); ktag("kadathdemo", "v1.0.0")
kbare = ENV["DEMO_REPOS"] + "/kadathdemo.git"
subprocess.run(["rm", "-rf", kbare], check=True)
sh("git", "clone", "-q", "--bare", kdem, kbare, cwd=work)
maxv.get("/new/repo")
s, text, _ = web_register(maxv, {"url": REPOS + "/kadathdemo.git", "owner": "max"})
check("a package depending on a library registers", s == 303, f"{s} {text[text.find('alert'):][:300]}")
# Later tags with mistakes (registration reads the newest tag first and would refuse them).
kmanifest(''); ktag("forget into", "v1.1.0")
kmanifest('into = "KadathDemo/src"\n'); ktag("into a folder in use", "v1.2.0")
sh("git", "push", "-q", kbare, "master", "--tags", cwd=kdem)
subprocess.run(["just", "cli", "sync", "max/kadathdemo"], capture_output=True, text=True)
s, body, _ = anon.get("/api/v1/packages/max/kadathdemo/versions")
check("its dependency carries into, and no needs", s == 200 and '"into":"KadathDemo/src/demolib"' in body
      and '"target":"et/demolib"' in body and '"needs"' not in body, body[:500])
page(anon, "/max/kadathdemo", contains="checked out into")
text = page(maxv, "/max/kadathdemo?tab=versions")
check("a dependency on a library without into is refused, saying how to fix it",
      "1.1.0" in text and "is a library: say where its checkout goes with into" in text, text[text.find("<table"):][:900])
check("into a folder the repo already has is refused",
      "1.2.0" in text and "which this commit already has" in text, text[text.find("<table"):][:900])

# Moving a registered repo to a new URL: only one that holds the same tags at the same commits.
moved = ENV["DEMO_REPOS"] + "/fakelib-moved.git"
subprocess.run(["rm", "-rf", moved], check=True)
sh("git", "clone", "-q", "--bare", bare, moved, cwd=work)
text = page(maxv, "/admin/entries?q=fakelib")
feid = re.search(r'action="/admin/entries/(\d+)"', text).group(1)
s, text, _ = maxv.post(f"/admin/entries/{feid}", {"action": "move-repo", "new_url": REPOS + "/patlib.git"})
check("a repo with other history is refused", s == 200 and "doesn&#39;t hold" in text, text[text.find("alert"):][:300])
maxv.get("/admin/entries?q=fakelib")
s, _, _ = maxv.post(f"/admin/entries/{feid}", {"action": "move-repo", "new_url": REPOS + "/fakelib-moved.git"})
check("the same repo at a new URL is accepted", s == 303, s)
s, body, _ = anon.get("/api/v1/packages/et/fakelib/versions")
check("versions now name the new URL", s == 200 and "fakelib-moved.git" in body, body[:300])

# A sim published from its repo: cactarium-sim.toml names the .sim; each version tag is a version.
_, qc0, _ = anon.get("/api/v1/sims/max/qc0-demo/1.0.0/download")
srepo = os.path.join(work, "simrepo")
os.makedirs(os.path.join(srepo, "runs"))
# Its .sim reads one input from the repo itself (repo-file, sim format 3).
repo_input = '\n[[input]]\nknob = "repo-data"\ndescription = "a file kept beside the sim"\nrepo-file = "data/blob.txt"\n'
open(os.path.join(srepo, "runs", "qc0.sim"), "w").write(qc0.replace("format = 1", "format = 3", 1) + repo_input)
os.makedirs(os.path.join(srepo, "data"))
open(os.path.join(srepo, "data", "blob.txt"), "w").write("data\n")
open(os.path.join(srepo, "cactarium-sim.toml"), "w").write(
    'format = 1\n\n[sim]\nname = "repo-sim"\nowners = ["max"]\nfile = "runs/qc0.sim"\n'
    'description = "A sim kept in its repo"\ncontact = "https://example.org/sim-help"\n')
sh("git", "init", "-q", "-b", "master", cwd=srepo)
sh("git", "add", "-A", cwd=srepo); sh("git", *ident, "commit", "-q", "-m", "sim", cwd=srepo); sh("git", "tag", "v1.0.0", cwd=srepo)
stag = sh("git", "rev-parse", "HEAD", cwd=srepo)
sbare = ENV["DEMO_REPOS"] + "/simrepo.git"
subprocess.run(["rm", "-rf", sbare], check=True)
sh("git", "clone", "-q", "--bare", srepo, sbare, cwd=work)
maxv.get("/new/repo")
s, text, _ = web_register(maxv, {"url": REPOS + "/simrepo.git", "owner": "max"})
check("register a repo that carries cactarium-sim.toml", s == 303, f"{s} {text[text.find('alert'):][:300]}")
s, body, _ = anon.get("/api/v1/resolve?req=max/repo-sim@1")
check("its tag is a sim version, with the repo and commit to fetch from",
      s == 200 and '"slug":"max/repo-sim@1.0.0"' in body and "simrepo.git" in body and stag in body, body[:300])
s, body, _ = anon.get("/api/v1/sims/max/repo-sim/1.0.0/download")
check("the stored file is stamped with its version", s == 200 and 'cactarium = "max/repo-sim@1.0.0"' in body, body[:200])
page(anon, "/max/repo-sim", contains="A sim kept in its repo")
s, body, _ = anon.get("/api/v1/resolve?req=max/repo-sim@1")
check("cactarium-sim.toml's contact wins over the file's", '"contact":"https://example.org/sim-help"' in body, body[:300])
text = page(maxv, "/max/repo-sim")
check("its managers get the repo controls, with each forge's webhook URL",
      "Check for new tags now" in text and "/hooks/gitlab/" in text and "/hooks/bitbucket/" in text and "Upload a new version" not in text)
for d in ["/docs/publishing", "/docs/packages", "/docs/stacks", "/docs/sims", "/docs/versions", "/docs/review",
          "/docs/organizations", "/docs/curated", "/docs/finding", "/docs/api"]:
    page(anon, d)
page(anon, "/docs/nonsense", expect=404)
s, body, _ = anon.req("POST", "/api/v1/sims/max/repo-sim", raw=qc0.encode(), headers={"Authorization": f"Bearer {tok.group(1)}"})
check("a sim released from its repo takes no uploads", s == 400 and "released from its repo" in body, f"{s} {body[:200]}")
page(anon, "/max/repo-sim/1.0.0?tab=inputs", contains="from the sim's repo")
s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo", raw=(qc0.replace("format = 1", "format = 3", 1) + repo_input).encode(),
                      headers={"Authorization": f"Bearer {tok.group(1)}"})
check("an uploaded sim can't read files from a repo", s == 400 and "repo-file" in body, f"{s} {body[:200]}")
# A tag whose repo-file is missing becomes an invalid version, with the reason.
os.remove(os.path.join(srepo, "data", "blob.txt"))
sh("git", "add", "-A", cwd=srepo); sh("git", *ident, "commit", "-q", "-m", "drop the data", cwd=srepo); sh("git", "tag", "v1.1.0", cwd=srepo)
sh("git", "push", "-q", sbare, "master", "--tags", cwd=srepo)
maxv.get("/max/repo-sim")
maxv.post("/max/repo-sim/refresh", {})
text = page(maxv, "/max/repo-sim?tab=versions")
check("a tag whose repo-file is missing is invalid, with the reason", "1.1.0" in text and "not a file in the repo" in text, text[text.find("<table"):][:600])

# Only facts about the commit make a version invalid. A file from a newer format than this server
# reads, a pinned package that isn't public yet, or a repo history that can't be read right now
# leaves the tag unread: it is read again at the next sync, never frozen.
def cli_sync(slug):
    """`just cli sync`: (ok, output). Not rate-limited, unlike the refresh button and API."""
    run = subprocess.run(["just", "cli", "sync", slug], capture_output=True, text=True)
    return run.returncode == 0, run.stdout + run.stderr
def has_version(v, slug, label):
    """Whether the entry's version list links `label` (a multi-sim entry's links carry ?sim=)."""
    return re.search(rf'href="/{re.escape(slug)}/{re.escape(label)}["?]', v.get(f"/{slug}?tab=versions")[1]) is not None
def retag(cwd, bare, tag):
    """Commit what changed and (re)point `tag` at it, upstream too."""
    sh("git", "add", "-A", cwd=cwd); sh("git", *ident, "commit", "-q", "--allow-empty", "-m", tag, cwd=cwd)
    sh("git", "tag", "-f", tag, cwd=cwd)
    sh("git", "push", "-q", "--force", bare, "master", f"refs/tags/{tag}", cwd=cwd)
open(os.path.join(srepo, "data", "blob.txt"), "w").write("data\n")
good_sim = open(os.path.join(srepo, "runs", "qc0.sim")).read()
open(os.path.join(srepo, "runs", "qc0.sim"), "w").write(good_sim.replace("format = 3", "format = 99", 1))
retag(srepo, sbare, "v1.2.0")
ok, out = cli_sync("max/repo-sim")
check("a .sim from a newer format leaves its tag unread, to be read again",
      not ok and "format 99" in out and "tried again" in out, out[-400:])
check("and stores no version for it", not has_version(maxv, "max/repo-sim", "1.2.0"))
open(os.path.join(srepo, "runs", "qc0.sim"), "w").write(good_sim)
retag(srepo, sbare, "v1.2.0")
ok, out = cli_sync("max/repo-sim")
check("once the tag holds a file this server reads, it becomes a version", ok and "1 new versions" in out, out[-400:])
manifest_text = open(os.path.join(srepo, "cactarium-sim.toml")).read()
open(os.path.join(srepo, "cactarium-sim.toml"), "w").write(manifest_text.replace("format = 1", "format = 99", 1))
retag(srepo, sbare, "v1.3.0")
ok, out = cli_sync("max/repo-sim")
check("a manifest from a newer format leaves its tag unread too", not ok and "format 99" in out, out[-400:])
open(os.path.join(srepo, "cactarium-sim.toml"), "w").write(manifest_text)
retag(srepo, sbare, "v1.3.0")
ok, out = cli_sync("max/repo-sim")
check("and is read once fixed", ok and "1 new versions" in out, out[-400:])
def tiny_package(name, owner, arr):
    """A one-thorn package repo with tag v1.0.0 and one untagged commit after it: (dir, bare, tagged, untagged)."""
    d = os.path.join(work, name)
    os.makedirs(os.path.join(d, arr + "Thorn"))
    for f, t in [("interface.ccl", f"IMPLEMENTS: {arr}Thorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
        open(os.path.join(d, arr + "Thorn", f), "w").write(t)
    open(os.path.join(d, "cactarium.toml"), "w").write(
        f'format = 1\n\n[package]\nname = "{name}"\nowners = ["{owner}"]\ndescription = "A package sims pin"\narrangement = "{arr}"\n')
    sh("git", "init", "-q", "-b", "master", cwd=d)
    sh("git", "add", "-A", cwd=d); sh("git", *ident, "commit", "-q", "-m", name, cwd=d); sh("git", "tag", "v1.0.0", cwd=d)
    tagged = sh("git", "rev-parse", "HEAD", cwd=d)
    open(os.path.join(d, "README.md"), "w").write("later\n")
    sh("git", "add", "-A", cwd=d); sh("git", *ident, "commit", "-q", "-m", "after the tag", cwd=d)
    untagged = sh("git", "rev-parse", "HEAD", cwd=d)
    b = ENV["DEMO_REPOS"] + f"/{name}.git"
    subprocess.run(["rm", "-rf", b], check=True)
    sh("git", "clone", "-q", "--bare", d, b, cwd=work)
    return d, b, tagged, untagged

def pin_sim(name, pins):
    """A fully specified .sim checking out one thorn from each (repo, arrangement, url, commit)."""
    th = "!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n" + "".join(
        f"\n!TARGET = $ROOT/arrangements\n!TYPE = git\n!URL = {url}\n!REPO_PATH = $2\n!CHECKOUT =\n{arr}/{arr}Thorn\n"
        for _, arr, url, _ in pins)
    repos = "".join(f'\n[[repo]]\nname = "{r}"\nurl = "{url}"\ncommit = "{c}"\n' for r, _, url, c in pins)
    q = "'" * 3
    return (f'format = 1\n\n[sim]\nname = "{name}"\nsummary = "The {name} run"\nlicense = "CC0-1.0"\nroot = "Cactus"\n\n'
            f'[thornlist]\nfilename = "{name}.th"\ntext = {q}\n{th}{q}\n\n'
            f'[parfile]\nfilename = "{name}.par"\nkind = "par"\ntext = {q}\nActiveThorns = "{name}"\n{q}\n{repos}')

pdir, pbare_pkg, ptagged, puntagged = tiny_package("pinpkg", "max", "PinArr")
maxv.get("/new/repo")
s, text, _ = web_register(maxv, {"url": REPOS + "/pinpkg.git", "owner": "max"})
check("register a package that sims pin", s == 303, f"{s} {text[text.find('alert'):][:300]}")
psim = os.path.join(work, "pinsim")
os.makedirs(psim)
psbare = ENV["DEMO_REPOS"] + "/pinsim.git"
open(os.path.join(psim, "cactarium-sim.toml"), "w").write('format = 1\n\n[sim]\nname = "pinsim"\nowners = ["max"]\nfile = "pin.sim"\n')
open(os.path.join(psim, "pin.sim"), "w").write(pin_sim("pinsim", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged)]))
sh("git", "init", "-q", "-b", "master", cwd=psim)
sh("git", "add", "-A", cwd=psim); sh("git", *ident, "commit", "-q", "-m", "pinsim", cwd=psim); sh("git", "tag", "v1.0.0", cwd=psim)
subprocess.run(["rm", "-rf", psbare], check=True)
sh("git", "clone", "-q", "--bare", psim, psbare, cwd=work)
maxv.get("/new/repo")
s, text, _ = web_register(maxv, {"url": REPOS + "/pinsim.git", "owner": "max"})
check("register a sim repo pinning a version's commit", s == 303, f"{s} {text[text.find('alert'):][:300]}")
page(anon, "/max/pinsim/1.0.0")
# The pinned package's repo goes away for a while, as a host that doesn't answer would, just after a
# commit the sim pins was pushed to it (so no copy of its history has it yet).
open(os.path.join(pdir, "README.md"), "w").write("later still\n")
sh("git", "add", "-A", cwd=pdir); sh("git", *ident, "commit", "-q", "-m", "after the tag, again", cwd=pdir)
puntagged = sh("git", "rev-parse", "HEAD", cwd=pdir)
sh("git", "push", "-q", pbare_pkg, "master", cwd=pdir)
open(os.path.join(psim, "pin.sim"), "w").write(pin_sim("pinsim", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", puntagged)]))
os.rename(pbare_pkg, pbare_pkg + ".away")
retag(psim, psbare, "v1.1.0")
ok, out = cli_sync("max/pinsim")
check("a pin whose repo history can't be read right now leaves the tag unread",
      not ok and "be checked yet" in out and "max/pinpkg" in out and "tried again" in out, out[-400:])
check("with no version stored for it", not has_version(maxv, "max/pinsim", "1.1.0"))
os.rename(pbare_pkg + ".away", pbare_pkg)
back = time.time()  # a failed history read is remembered for a minute
# A pinned package that is registered but not public yet: the tag waits for it.
text = page(maxv, "/admin/users")
bid = re.search(r'href="/bob">bob</a>.*?action="/admin/users/(\d+)"', text, re.S).group(1)
maxv.post(f"/admin/users/{bid}", {"action": "untrust"})
_, qbare, qtagged, _ = tiny_package("pendpkg", "bob", "PendArr")
bob = Visitor("bob")
bob.get("/new/repo")
s, text, _ = web_register(bob, {"url": REPOS + "/pendpkg.git", "owner": ""})
check("bob registers a package that waits for review", s == 303, f"{s} {text[text.find('alert'):][:300]}")
open(os.path.join(psim, "pin.sim"), "w").write(pin_sim("pinsim", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged),
                                                                   ("pendpkg", "PendArr", REPOS + "/pendpkg.git", qtagged)]))
retag(psim, psbare, "v1.2.0")
ok, out = cli_sync("max/pinsim")
check("a pin to a package awaiting review leaves the tag unread", not ok and "public yet" in out, out[-400:])
check("approve bob's package", decide("bob/pendpkg", "approve") == 303)
time.sleep(max(0, 62 - (time.time() - back)))
ok, out = cli_sync("max/pinsim")
# (The dev site's poller may have read one of them first.)
check("once the repo answers and the package is public, both tags are read",
      ok and has_version(anon, "max/pinsim", "1.1.0") and has_version(anon, "max/pinsim", "1.2.0"), out[-400:])
page(anon, "/max/pinsim/1.1.0?tab=pins", contains="max/pinpkg")
page(anon, "/max/pinsim/1.2.0?tab=pins", contains="bob/pendpkg@1.0.0")
# A pin to a repo no package is registered for yet waits too: registering it makes the commit valid.
_, _, ntagged, _ = tiny_package("nobody", "max", "NoArr")
open(os.path.join(psim, "pin.sim"), "w").write(pin_sim("pinsim", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged),
                                                                   ("nobody", "NoArr", REPOS + "/nobody.git", ntagged)]))
retag(psim, psbare, "v1.3.0")
ok, out = cli_sync("max/pinsim")
text = page(maxv, "/max/pinsim?tab=versions")
check("a pin to a repo no package is registered for yet leaves the tag unread",
      not ok and "the repo of any package" in out and 'href="/max/pinsim/1.3.0"' not in text, out[-300:] + text[text.find('<table'):][:600])

# On a repo carrying several entries, a tag without one entry's manifest is most likely another
# entry's release: left unread for that entry, never frozen as an invalid version of it.
sib = os.path.join(work, "sibrepo")
os.makedirs(os.path.join(sib, "SibArrThorn"))
for f, t in [("interface.ccl", "IMPLEMENTS: SibArrThorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    open(os.path.join(sib, "SibArrThorn", f), "w").write(t)
open(os.path.join(sib, "cactarium.toml"), "w").write(
    'format = 1\n\n[package]\nname = "sibrepo"\nowners = ["max"]\ndescription = "A package with a sim beside it"\narrangement = "SibArr"\n')
sh("git", "init", "-q", "-b", "master", cwd=sib)
sh("git", "add", "-A", cwd=sib); sh("git", *ident, "commit", "-q", "-m", "package", cwd=sib)
sib_c = sh("git", "rev-parse", "HEAD", cwd=sib)
open(os.path.join(sib, "run.sim"), "w").write(pin_sim("sibrun", [("sibrepo", "SibArr", REPOS + "/sibrepo.git", sib_c)]))
open(os.path.join(sib, "cactarium-sim.toml"), "w").write('format = 1\n\n[sim]\nname = "sibrepo-sim"\nowners = ["max"]\nfile = "run.sim"\n')
sh("git", "add", "-A", cwd=sib); sh("git", *ident, "commit", "-q", "-m", "and a sim", cwd=sib); sh("git", "tag", "v1.0.0", cwd=sib)
sibbare = ENV["DEMO_REPOS"] + "/sibrepo.git"
subprocess.run(["rm", "-rf", sibbare], check=True)
sh("git", "clone", "-q", "--bare", sib, sibbare, cwd=work)
run = subprocess.run(["just", "cli", "register", "max", REPOS + "/sibrepo.git"], capture_output=True, text=True)
check("a repo with a package and a sim registers both", run.returncode == 0 and run.stdout.count("Registered") == 2, run.stdout + run.stderr[-300:])
os.remove(os.path.join(sib, "run.sim")); os.remove(os.path.join(sib, "cactarium-sim.toml"))
retag(sib, sibbare, "v1.1.0")
ok, out = cli_sync("max/sibrepo-sim")
check("a tag without the sim's manifest, on a repo with other entries, is recorded as not the sim's, never frozen",
      ok and not has_version(maxv, "max/sibrepo-sim", "1.1.0") and '<span class="mono">v1.1.0</span>: no cactarium-sim.toml' in maxv.get("/max/sibrepo-sim")[1], out[-400:])
ok, out = cli_sync("max/sibrepo")
check("and is the package's release", ok and has_version(maxv, "max/sibrepo", "1.1.0"), out[-400:])
# ---------------------------------------------------------------------------------------------
# Several entries on one repo, multi-sim entries, and how tags become versions per entry. All on
# scratch repos built here.
def cli(*args):
    """`just cli ...`: (ok, output)."""
    run = subprocess.run(["just", "cli", *args], capture_output=True, text=True)
    return run.returncode == 0, run.stdout + run.stderr

def resolve(req):
    s, body, hdrs = anon.get("/api/v1/resolve?req=" + urllib.parse.quote(req))
    try:
        return s, json.loads(body), hdrs
    except ValueError:
        return s, {"raw": body}, hdrs

def new_tree(name):
    d = os.path.join(work, name)
    subprocess.run(["rm", "-rf", d], check=True)
    os.makedirs(d)
    sh("git", "init", "-q", "-b", "master", cwd=d)
    return d

def write(d, rel, text):
    path = os.path.join(d, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write(text)

def thorn_at(d, arr):
    for f, t in [("interface.ccl", f"IMPLEMENTS: {arr}Thorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
        write(d, f"{arr}Thorn/{f}", t)

def commit_tag(d, msg, *tags):
    sh("git", "add", "-A", cwd=d); sh("git", *ident, "commit", "-q", "--allow-empty", "-m", msg, cwd=d)
    for t in tags:
        sh("git", "tag", "-f", t, cwd=d)
    return sh("git", "rev-parse", "HEAD", cwd=d)

def publish_tree(d, name):
    b = ENV["DEMO_REPOS"] + f"/{name}.git"
    subprocess.run(["rm", "-rf", b], check=True)
    sh("git", "clone", "-q", "--bare", d, b, cwd=work)
    return b

def push_all(d, bare):
    sh("git", "push", "-q", "--force", bare, "--all", cwd=d)
    sh("git", "push", "-q", "--force", bare, "--tags", cwd=d)

def package_toml(name, arr, extra=""):
    return f'format = 1\n\n[package]\nname = "{name}"\nowners = ["max"]\ndescription = "{name}, a scratch package"\narrangement = "{arr}"\n{extra}'

def sims_toml(name, files, pattern="sim-v{major}.{minor}.{patch}"):
    pat = f'tag-pattern = "{pattern}"\n' if pattern else ""
    listed = "".join(f'{k} = "{v}"\n' for k, v in files.items())
    return (f'format = 2\n\n[sim]\nname = "{name}"\nowners = ["max"]\ndescription = "Example sims of {name}"\n{pat}'
            f'\n[sim.files]\n{listed}')

def versions_of(slug):
    return page(maxv, f"/{slug}?tab=versions")

# --- A package and a two-sim entry on one repo, the sims released with their own sim-vX.Y.Z tags,
# from a branch (the default branch has no sims manifest, as Cottonmouth's main has none).
M = new_tree("msrepo")
MURL = REPOS + "/msrepo.git"
write(M, "README.md", "before the manifest\n")
commit_tag(M, "before the manifest", "v0.9.0")
thorn_at(M, "MsArr")
write(M, "cactarium.toml", package_toml("msrepo", "MsArr"))
pkg_c = commit_tag(M, "msrepo 1.0.0", "v1.0.0")
mbare = publish_tree(M, "msrepo")
ok, out = cli("register", "max", MURL)
check("register the package (the default branch has only cactarium.toml)", ok and "Registered max/msrepo (package" in out, out[-400:])
text = versions_of("max/msrepo")
check("on a single-entry repo, a tag without the manifest is listed as not a version, never frozen",
      'href="/max/msrepo/0.9.0"' not in text and '<span class="mono">v0.9.0</span>: no cactarium.toml' in text, text[text.find("Manage"):][:800])
sh("git", "checkout", "-q", "-b", "sims", cwd=M)
def ms_sim(name):
    return pin_sim(name, [("msrepo", "MsArr", MURL, pkg_c)])
write(M, "examples/sims/alpha.sim", ms_sim("alpha"))
write(M, "examples/sims/beta.sim", ms_sim("beta"))
write(M, "cactarium-sim.toml", sims_toml("msrepo-sims", {"alpha": "examples/sims/alpha.sim", "beta": "examples/sims/beta.sim"}))
# sim/v1.0.0 is the form never to use: the default rule reads it as track "sim".
commit_tag(M, "example sims", "sim-v1.0.0", "sim/v1.0.0")
push_all(M, mbare)
ok, out = cli("check", MURL)
check("without a tag, the dry run finds the sims at their newest release though the default branch lacks their manifest, and marks that",
      ok and "new sim max/msrepo-sims from cactarium-sim.toml at sim-v1.0.0: version 1.0.0" in out
      and "isn't on the default branch" in out and "existing package max/msrepo" in out, out[-800:])
ok, out = cli("check", MURL, "--tag", "sim-v1.0.0")
check("cactarium check: the dry run reads the new entry at the tag, and what the package makes of it",
      ok and "new sim max/msrepo-sims" in out and "max/msrepo-sims@1.0.0: reads cleanly (sims: alpha, beta)" in out
      and "max/msrepo: sim-v1.0.0 wouldn't be read as a version" in out, out[-800:])
page(anon, "/max/msrepo-sims", expect=404)  # the dry run wrote nothing
ok, out = cli("register", "max", MURL, "--tag", "sim-v1.0.0")
check("register --tag adds only the missing entry", ok and "Registered max/msrepo-sims (sim" in out and "max/msrepo (" not in out, out[-400:])
ok, out = cli("sync", "max/msrepo")
check("no cross-ingest: sim-v1.0.0 is not a package version", '"tag":"sim-v1.0.0"' not in anon.get("/api/v1/packages/max/msrepo/versions")[1])
check("but sim/v1.0.0 is, on a track named sim: why sims never use sim/v...", has_version(maxv, "max/msrepo", "sim:1.0.0"))
check("and the sims take only their own tag", has_version(maxv, "max/msrepo-sims", "1.0.0") and not has_version(maxv, "max/msrepo-sims", "sim:1.0.0"))
# Three-part resolution and per-sim downloads, each with its own sha256.
shas = {}
for sim in ["alpha", "beta"]:
    s, r, _ = resolve(f"max/msrepo-sims/{sim}@1")
    check(f"max/msrepo-sims/{sim}@1 resolves to that sim of 1.0.0",
          s == 200 and r.get("slug") == f"max/msrepo-sims/{sim}@1.0.0" and r.get("sim") == sim and r.get("tag") == "sim-v1.0.0"
          and "newer-without-sim" not in r, r)
    s, body, hdrs = anon.get(f"/api/v1/sims/max/msrepo-sims/1.0.0/download?sim={sim}")
    import hashlib as _h
    sha = _h.sha256(body.encode()).hexdigest()
    shas[sim] = sha
    check(f"download ?sim={sim}: the stamped file, with its own sha256",
          s == 200 and hdrs.get("x-sha256") == sha and f'cactarium = "max/msrepo-sims/{sim}@1.0.0"' in body
          and body.startswith("format = 4"), f"{s} {hdrs.get('x-sha256')} {sha} {body[:200]}")
check("each sim has its own file and sha", shas.get("alpha") != shas.get("beta"))
s, r, _ = resolve("max/msrepo-sims@1")
check("owner/name of a multi-sim entry is refused, listing its sims",
      s == 400 and "max/msrepo-sims/alpha" in str(r) and "max/msrepo-sims/beta" in str(r), r)
s, body, _ = anon.get("/api/v1/sims/max/msrepo-sims/1.0.0/download")
check("its download without ?sim= is refused, naming the sims", s == 400 and "alpha" in body and "beta" in body, f"{s} {body[:200]}")
s, r, _ = resolve("max/repo-sim/alpha@1")
check("a one-sim entry has no sims to name", s == 400 and "is one sim" in str(r), r)
s, body, _ = anon.get("/api/v1/sims/max/repo-sim/1.0.0/download?sim=alpha")
check("nor does its download take ?sim=", s == 400, f"{s} {body[:200]}")
s, body, _ = anon.get("/api/v1/entries/max/msrepo-sims")
check("the entry lists its sims", s == 200 and json.loads(body).get("sims") == ["alpha", "beta"], body[:300])
page(anon, "/max/msrepo-sims", contains="Sims in this version")
text = page(anon, "/max/msrepo-sims/1.0.0?sim=beta&tab=pins", contains="max/msrepo@1.0.0")
check("the sim page names the sim in its import and bundle commands and links", "cactup import max/msrepo-sims/beta@1.0.0" in text
      and "cactup bundle import max/msrepo-sims/beta@1.0.0" in text
      and "download.sim?sim=beta" in text and re.search(r"sim=beta&(amp|#38);tab=thornlist", text) is not None, text[:0])
s, body, _ = anon.get("/max/msrepo-sims/1.0.0/download.sim?sim=alpha")
check("the web download takes ?sim= too", s == 200 and "max/msrepo-sims/alpha@1.0.0" in body, f"{s} {body[:200]}")
# A vX.Y.Z tag that also carries cactarium-sim.toml is the package's, never the sims'.
commit_tag(M, "package 2.0.0 on the sims branch", "v2.0.0")
push_all(M, mbare)
cli("sync", "max/msrepo"); cli("sync", "max/msrepo-sims")
check("a v tag carrying cactarium-sim.toml is the package's", has_version(maxv, "max/msrepo", "2.0.0"))
check("and not the sims'", not has_version(maxv, "max/msrepo-sims", "2.0.0"))
# One bad sim refuses the whole version, with the reason.
write(M, "examples/sims/beta.sim", ms_sim("beta").replace(f'commit = "{pkg_c}"', 'dirty = true'))
commit_tag(M, "a broken beta", "sim-v1.1.0")
push_all(M, mbare)
ok, out = cli("sync", "max/msrepo-sims")
text = versions_of("max/msrepo-sims")
check("one bad sim makes the version invalid, naming the sim", 'href="/max/msrepo-sims/1.1.0' in text and "sim beta" in text, text[text.find("<table"):][:700])
ok, out = cli("reread", "max", "max/msrepo-sims", "1.1.0")
check("re-reading an invalid version that still fails leaves it, with the reason", not ok and "sim beta" in out, out[-300:])
# A dropped sim resolves to its last version, flagged. Checked first with a dry run of the branch.
write(M, "cactarium-sim.toml", sims_toml("msrepo-sims", {"alpha": "examples/sims/alpha.sim"}))
sh("git", "add", "-A", cwd=M); sh("git", *ident, "commit", "-q", "-m", "drop beta", cwd=M)
push_all(M, mbare)
ok, out = cli("check", MURL, "--tag", "sim-v1.2.0", "--commit", "sims")
check("cactarium check reads a tag that doesn't exist yet, at a branch", ok and "max/msrepo-sims@1.2.0: reads cleanly (sims: alpha)" in out, out[-500:])
commit_tag(M, "sims 1.2.0", "sim-v1.2.0")
push_all(M, mbare)
cli("sync", "max/msrepo-sims")
s, r, _ = resolve("max/msrepo-sims/alpha@1")
check("alpha@1 is the newest 1.x holding it", s == 200 and r.get("slug") == "max/msrepo-sims/alpha@1.2.0" and "newer-without-sim" not in r, r)
s, r, _ = resolve("max/msrepo-sims/beta@1")
check("a dropped sim resolves to its last version, flagged",
      s == 200 and r.get("slug") == "max/msrepo-sims/beta@1.0.0" and r.get("newer-without-sim") == "1.2.0", r)
s, r, _ = resolve("max/msrepo-sims/gamma@1")
check("a sim no version holds is refused, naming the newest's sims", s == 400 and "gamma" in str(r) and "max/msrepo-sims/alpha" in str(r), r)
page(anon, "/max/msrepo-sims/1.2.0?sim=beta", contains="has no sim")
# A later sims manifest that drops its pattern affects only the tags of the commits carrying it.
write(M, "cactarium-sim.toml", sims_toml("msrepo-sims", {"alpha": "examples/sims/alpha.sim"}, pattern=None))
commit_tag(M, "manifest without a pattern", "sim-v1.3.0", "v1.3.0")
push_all(M, mbare)
cli("sync", "max/msrepo-sims"); cli("sync", "max/msrepo")
text = page(maxv, "/max/msrepo-sims")
check("at a commit whose manifest dropped the pattern, a sim-v tag is not a sims version (listed, not frozen)",
      '<span class="mono">sim-v1.3.0</span>: its cactarium-sim.toml follows version tags' in text, text[text.find("Manage"):][:900])
check("and a v tag there is: v1.3.0 is a sims version (and the package's)",
      has_version(maxv, "max/msrepo-sims", "1.3.0") and has_version(maxv, "max/msrepo", "1.3.0"))
check("the older sim-v versions stay as they are", has_version(anon, "max/msrepo-sims", "1.0.0") and has_version(anon, "max/msrepo-sims", "1.2.0"))
check("and older v tags, whose commits' manifests follow sim-v, stay not its own",
      not has_version(maxv, "max/msrepo-sims", "2.0.0") and '<span class="mono">v2.0.0</span>: its cactarium-sim.toml follows tags matching sim-v' in text)
check("the manage panel lists the other entry on the repo", "Also on this repo" in text and 'href="/max/msrepo">max/msrepo</a>' in text)
# A verified webhook on one entry syncs every entry on the repo.
commit_tag(M, "package 1.4.0", "v1.4.0")
push_all(M, mbare)
hook_id = re.search(r"/hooks/github/(\d+)", text).group(1)
secret = re.search(r'Secret: <code class="mono">([^<]+)</code>', text).group(1)
import hmac as _hmac
payload = b'{"ref":"refs/tags/v1.4.0"}'
sig = "sha256=" + _hmac.new(secret.encode(), payload, "sha256").hexdigest()
s, _, _ = anon.req("POST", f"/hooks/github/{hook_id}", raw=payload, headers={"X-Hub-Signature-256": sig, "X-GitHub-Event": "push", "Content-Type": "application/json"})
check("the sims entry's webhook is accepted", s == 202, s)
for _ in range(30):
    if has_version(anon, "max/msrepo", "1.4.0"):
        break
    time.sleep(1)
check("and it synced the package, its sibling", has_version(anon, "max/msrepo", "1.4.0"))
check("v1.4.0 at a commit whose sims manifest has no pattern is a sims version too", has_version(anon, "max/msrepo-sims", "1.4.0"))
check("and there is no re-read-tag-rule command any more", not cli("reread-rule", "max", "max/msrepo-sims")[0])
# A new version sorting below one taken from another tag form gets a reviewer's warning.
commit_tag(M, "a low number", "v1.1.5")
push_all(M, mbare)
cli("sync", "max/msrepo-sims")
page(maxv, "/max/msrepo-sims/1.1.5?sim=alpha", contains="sorts below 1.2.0")
# Moving the repo moves every entry on it, together.
mmoved = ENV["DEMO_REPOS"] + "/msrepo-moved.git"
subprocess.run(["rm", "-rf", mmoved], check=True)
sh("git", "clone", "-q", "--bare", mbare, mmoved, cwd=work)
text = page(maxv, "/admin/entries?q=msrepo")
mid = re.search(r'href="/max/msrepo">max/msrepo</a>.*?action="/admin/entries/(\d+)"', text, re.S).group(1)
s, text, _ = maxv.post(f"/admin/entries/{mid}", {"action": "move-repo", "new_url": REPOS + "/msrepo-moved.git"})
check("move-repo with siblings is accepted", s == 303, text[text.find("alert"):][:300])
for slug in ["max/msrepo", "max/msrepo-sims"]:
    s, body, _ = anon.get(f"/api/v1/entries/{slug}")
    check(f"{slug} now reads the new URL", s == 200 and json.loads(body)["repo"].endswith("msrepo-moved.git"), body[:300])

# --- A register that fails partway writes nothing.
F = new_tree("fpkg")
thorn_at(F, "FArr")
write(F, "cactarium.toml", package_toml("fpkg", "FArr"))
f_c = commit_tag(F, "fpkg")
write(F, "run.sim", pin_sim("frun", [("fpkg", "FArr", REPOS + "/fpkg.git", f_c)]).replace(f'commit = "{f_c}"', ""))
write(F, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "fpkg-sims"\nowners = ["max"]\nfile = "run.sim"\n')
commit_tag(F, "a broken sim", "v1.0.0")
publish_tree(F, "fpkg")
ok, out = cli("register", "max", REPOS + "/fpkg.git")
check("a register whose sims fail at their newest tag is refused, naming them", not ok and "max/fpkg-sims@1.0.0" in out, out[-400:])
page(anon, "/max/fpkg", expect=404)  # the package, though fine, wasn't registered either
G = new_tree("gclash")
thorn_at(G, "GArr")
write(G, "cactarium.toml", package_toml("gclash", "GArr"))
g_c = commit_tag(G, "gclash")
write(G, "run.sim", pin_sim("grun", [("gclash", "GArr", REPOS + "/gclash.git", g_c)]))
write(G, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "gclash"\nowners = ["max"]\nfile = "run.sim"\n')
commit_tag(G, "a sim named like the package", "v1.0.0")
publish_tree(G, "gclash")
ok, out = cli("register", "max", REPOS + "/gclash.git")
check("two manifests naming one entry are refused, saying so", not ok and "both name 'gclash'" in out, out[-300:])
s, _, _ = anon.get("/api/v1/entries/max/gclash")
check("and writes nothing: the first entry is gone too", s == 404, s)

# --- No tag-pattern anywhere: package, stack and sims share one vX.Y.Z tag.
S = new_tree("sharedrel")
SURL = REPOS + "/sharedrel.git"
thorn_at(S, "ShArr")
write(S, "cactarium.toml", package_toml("sharedrel", "ShArr"))
s_c = commit_tag(S, "the package")
write(S, "s.th", f"!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n!TARGET = $ROOT/arrangements\n!TYPE = git\n!URL = {SURL}\n!REPO_PATH = $2\n!CHECKOUT =\nShArr/ShArrThorn\n")
write(S, "cactarium-stack.toml", 'format = 1\n\n[stack]\nname = "sharedrel-stack"\nowners = ["max"]\ndescription = "A stack beside its package"\nthornlist = "s.th"\n')
write(S, "run.sim", pin_sim("sharedrel-sim", [("sharedrel", "ShArr", SURL, s_c)]))
write(S, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "sharedrel-sim"\nowners = ["max"]\nfile = "run.sim"\n')
commit_tag(S, "one release of all three", "v1.0.0")
publish_tree(S, "sharedrel")
ok, out = cli("register", "max", SURL)
check("a repo with a package, a stack and a sim registers all three", ok and out.count("Registered") == 3, out[-500:])
for slug in ["max/sharedrel", "max/sharedrel-stack", "max/sharedrel-sim"]:
    s, r, _ = resolve(f"{slug}@1.0.0")
    check(f"without patterns, one v tag released {slug} too", s == 200 and r.get("tag") == "v1.0.0", r)

# --- One kind on vX.Y.Z; two kinds with the same tag-pattern, which share their tags.
T = new_tree("patrel")
TURL = REPOS + "/patrel.git"
thorn_at(T, "PtArr")
write(T, "cactarium.toml", package_toml("patrel", "PtArr"))
t_c = commit_tag(T, "the package")
write(T, "s.th", f"!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n!TARGET = $ROOT/arrangements\n!TYPE = git\n!URL = {TURL}\n!REPO_PATH = $2\n!CHECKOUT =\nPtArr/PtArrThorn\n")
write(T, "cactarium-stack.toml", 'format = 1\n\n[stack]\nname = "patrel-stack"\nowners = ["max"]\nthornlist = "s.th"\ntag-pattern = "rel-{major}.{minor}.{patch}"\n')
write(T, "run.sim", pin_sim("patrel-sim", [("patrel", "PtArr", TURL, t_c)]))
write(T, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "patrel-sim"\nowners = ["max"]\nfile = "run.sim"\ntag-pattern = "rel-{major}.{minor}.{patch}"\n')
commit_tag(T, "first releases", "v1.0.0", "rel-1.0.0")
tbare = publish_tree(T, "patrel")
ok, out = cli("register", "max", TURL)
check("a repo whose stack and sims share a tag-pattern registers", ok and out.count("Registered") == 3, out[-500:])
s, r, _ = resolve("max/patrel@1.0.0")
check("the package follows v tags", s == 200 and r.get("tag") == "v1.0.0", r)
for slug in ["max/patrel-stack", "max/patrel-sim"]:
    s, r, _ = resolve(f"{slug}@1.0.0")
    check(f"{slug} follows only its pattern", s == 200 and r.get("tag") == "rel-1.0.0", r)
commit_tag(T, "package only", "v1.1.0")
commit_tag(T, "stack and sims only", "rel-2.0.0")
push_all(T, tbare)
for slug in ["max/patrel", "max/patrel-stack", "max/patrel-sim"]:
    cli("sync", slug)
check("a v tag releases only the package", has_version(anon, "max/patrel", "1.1.0")
      and not has_version(anon, "max/patrel-stack", "1.1.0") and not has_version(anon, "max/patrel-sim", "1.1.0"))
check("kinds with the same pattern share its tags", has_version(anon, "max/patrel-stack", "2.0.0")
      and has_version(anon, "max/patrel-sim", "2.0.0") and not has_version(anon, "max/patrel", "2.0.0"))

# --- A tag waiting for a pinned repo to be registered is read once it is.
ok, out = cli("register", "max", REPOS + "/nobody.git")
check("register the repo the waiting pin names", ok, out[-300:])
ok, out = cli("sync", "max/pinsim")
check("the waiting tag is read, valid", ok and has_version(anon, "max/pinsim", "1.3.0"), out[-300:])
page(anon, "/max/pinsim/1.3.0?tab=pins", contains="max/nobody")
# --- A dependency on a package not registered yet waits; a dependency whose version lacks a thorn
# its needs names is a fact (invalid), which an admin can re-read once a version has it.
L = new_tree("needer")
thorn_at(L, "NdArr")
write(L, "cactarium.toml", package_toml("needer", "NdArr"))
commit_tag(L, "needer 1.0", "v1.0.0")
lbare = publish_tree(L, "needer")
ok, out = cli("register", "max", REPOS + "/needer.git")
check("register a package with no dependency yet", ok, out[-300:])
write(L, "cactarium.toml", package_toml("needer", "NdArr", '\n[[dependency]]\ntarget = "max/latepkg"\nneeds = ["LtArrThorn"]\n'))
commit_tag(L, "depends on a package not registered yet", "v1.1.0")
push_all(L, lbare)
ok, out = cli("sync", "max/needer")
check("a dependency on a package nobody registered yet waits", not ok and "max/latepkg" in out and not has_version(maxv, "max/needer", "1.1.0"), out[-300:])
LT = new_tree("latepkg")
thorn_at(LT, "LtArr")
write(LT, "cactarium.toml", package_toml("latepkg", "LtArr"))
commit_tag(LT, "latepkg", "v1.0.0")
ltbare = publish_tree(LT, "latepkg")
ok, out = cli("register", "max", REPOS + "/latepkg.git")
check("register the package it depends on", ok, out[-300:])
ok, out = cli("sync", "max/needer")
check("then the waiting tag is read, valid", ok and has_version(anon, "max/needer", "1.1.0"), out[-300:])
write(L, "cactarium.toml", package_toml("needer", "NdArr", '\n[[dependency]]\ntarget = "max/latepkg"\nneeds = ["LtArrThorn", "LtExtra"]\n'))
commit_tag(L, "needs a thorn latepkg doesn't have", "v1.2.0")
push_all(L, lbare)
cli("sync", "max/needer")
check("a dependency whose version lacks a needed thorn makes the version invalid",
      "doesn&#39;t have" in versions_of("max/needer") and 'href="/max/needer/1.2.0' in versions_of("max/needer"))
for f, t in [("interface.ccl", "IMPLEMENTS: LtExtra\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    write(LT, f"LtExtra/{f}", t)
commit_tag(LT, "latepkg 1.1 with LtExtra", "v1.1.0")
push_all(LT, ltbare)
cli("sync", "max/latepkg")
ok, out = cli("reread", "max", "max/needer", "1.2.0")
check("re-read invalid version: it reads cleanly now", ok and "reads cleanly now" in out, out[-300:])
s, r, _ = resolve("max/needer@1.2.0")
check("and is served", s == 200 and r.get("slug") == "max/needer@1.2.0", r)

# --- A tag whose manifest file can't be read (not UTF-8) doesn't stop the entry's sync.
U8 = new_tree("badutf")
thorn_at(U8, "BuArr")
write(U8, "cactarium.toml", package_toml("badutf", "BuArr"))
commit_tag(U8, "1.0", "v1.0.0")
u8bare = publish_tree(U8, "badutf")
cli("register", "max", REPOS + "/badutf.git")
good_u8 = open(os.path.join(U8, "cactarium.toml")).read()
open(os.path.join(U8, "cactarium.toml"), "wb").write(b"format = 1\n# \xff\xfe broken\n")
commit_tag(U8, "1.1 unreadable", "v1.1.0")
write(U8, "cactarium.toml", good_u8)
commit_tag(U8, "1.2", "v1.2.0")
push_all(U8, u8bare)
ok, out = cli("sync", "max/badutf")
text = versions_of("max/badutf")
check("an unreadable manifest is an invalid version, and the sync goes on to the next tag",
      ok and 'href="/max/badutf/1.1.0' in text and "UTF-8" in text and has_version(anon, "max/badutf", "1.2.0"), out[-300:] + text[text.find("<table"):][:500])

# --- The sims' form is the entry's, fixed when it is registered: an older tag in the other form is
# not its release (not an invalid version), and `check` agrees with the sync.
D = new_tree("formsims")
DURL = REPOS + "/formsims.git"
write(D, "a.sim", pin_sim("alpha", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged)]))
write(D, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "formsims"\nowners = ["max"]\nfile = "a.sim"\n')
commit_tag(D, "one sim", "v1.0.0")
write(D, "b.sim", pin_sim("beta", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged)]))
write(D, "cactarium-sim.toml", 'format = 2\n\n[sim]\nname = "formsims"\nowners = ["max"]\n\n[sim.files]\nalpha = "a.sim"\nbeta = "b.sim"\n')
commit_tag(D, "two sims", "v2.0.0")
publish_tree(D, "formsims")
ok, out = cli("check", DURL, "--tag", "v2.0.0", "--owner", "max")
check("check reads the newest tag cleanly", ok and "max/formsims@2.0.0: reads cleanly (sims: alpha, beta)" in out, out[-400:])
ok, out = cli("register", "max", DURL)
text = versions_of("max/formsims")
check("registered from [sim.files], the entry keeps that form: 2.0.0 is a valid version",
      ok and has_version(anon, "max/formsims", "2.0.0") and "invalid" not in text, out[-300:] + text[text.find("<table"):][:500])
check("and the older one-file tag is recorded as not its release, not frozen invalid",
      not has_version(maxv, "max/formsims", "1.0.0") and "one sim (file)" in page(maxv, "/max/formsims"))

# --- A kind with a tag-pattern the standard form also reads (bare X.Y.Z): its tags are its own; the
# kind without a pattern doesn't take them.
E = new_tree("bareform")
EURL = REPOS + "/bareform.git"
thorn_at(E, "BfArr")
write(E, "cactarium.toml", package_toml("bareform", "BfArr", 'tag-pattern = "{major}.{minor}.{patch}"\n'))
write(E, "a.sim", pin_sim("alpha", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged)]))
write(E, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "bareform-sims"\nowners = ["max"]\nfile = "a.sim"\n')
commit_tag(E, "sims 1.0", "v1.0.0")
commit_tag(E, "package 2.0", "2.0.0")
commit_tag(E, "package 3.0", "3.0.0")
ebare = publish_tree(E, "bareform")
ok, out = cli("register", "max", EURL)
check("a package on bare X.Y.Z tags and sims on the standard form register", ok and out.count("Registered") == 2, out[-400:])
check("the package takes its bare tags", has_version(anon, "max/bareform", "2.0.0") and has_version(anon, "max/bareform", "3.0.0"))
check("the sims take only v1.0.0, never the package's bare tags",
      has_version(anon, "max/bareform-sims", "1.0.0") and not has_version(maxv, "max/bareform-sims", "2.0.0")
      and not has_version(maxv, "max/bareform-sims", "3.0.0"))
check("which they list as another entry's", "its tag-pattern {major}.{minor}.{patch} reads 3.0.0" in page(maxv, "/max/bareform-sims"))

# --- register --tag registers only the manifests that read that tag; the others are added by
# registering again without it.
TP = new_tree("tagpart")
TPURL = REPOS + "/tagpart.git"
thorn_at(TP, "TpArr")
write(TP, "cactarium.toml", package_toml("tagpart", "TpArr"))
tp_c = commit_tag(TP, "package", "v1.0.0")
write(TP, "a.sim", pin_sim("alpha", [("tagpart", "TpArr", TPURL, tp_c)]))
write(TP, "cactarium-sim.toml", sims_toml("tagpart-sims", {"alpha": "a.sim"}))
commit_tag(TP, "sims", "sim-v1.0.0")
publish_tree(TP, "tagpart")
ok, out = cli("check", TPURL, "--tag", "sim-v1.0.0", "--owner", "max")
check("check says which manifests read the tag, and that the others need a register without --tag",
      ok and "cactarium.toml at sim-v1.0.0 follows version tags" in out and "register again without --tag" in out
      and "new sim max/tagpart-sims from cactarium-sim.toml at sim-v1.0.0" in out and "new package" not in out, out[-600:])
ok, out = cli("register", "max", TPURL, "--tag", "sim-v1.0.0")
check("register --tag registers only what reads the tag", ok and "Registered max/tagpart-sims" in out and "Registered max/tagpart " not in out
      and "register again without --tag" in out, out[-500:])
check("its tag waits for the package it pins", not has_version(maxv, "max/tagpart-sims", "1.0.0"))
ok, out = cli("register", "max", TPURL)
check("registering again without --tag adds the package", ok and "Registered max/tagpart (package" in out, out[-400:])
cli("sync", "max/tagpart-sims")
check("and the sims' tag is read", has_version(anon, "max/tagpart", "1.0.0") and has_version(anon, "max/tagpart-sims", "1.0.0"))

# --- A sibling declaring the standard form explicitly (v{major}.{minor}.{patch}) shares the v tags
# with a package that declares no pattern; it never claims them.
V = new_tree("stdform")
VURL = REPOS + "/stdform.git"
thorn_at(V, "SfArr")
write(V, "cactarium.toml", package_toml("stdform", "SfArr"))
commit_tag(V, "package 1.0", "v1.0.0")
vbare = publish_tree(V, "stdform")
cli("register", "max", VURL)
write(V, "a.sim", pin_sim("alpha", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged)]))
write(V, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "stdform-sims"\nowners = ["max"]\nfile = "a.sim"\ntag-pattern = "v{major}.{minor}.{patch}"\n')
commit_tag(V, "sims, released with the package", "v1.1.0")
push_all(V, vbare)
ok, out = cli("register", "max", VURL)
check("register sims declaring the standard form beside a package", ok and "Registered max/stdform-sims" in out, out[-300:])
commit_tag(V, "package and sims 1.2", "v1.2.0")
push_all(V, vbare)
cli("sync", "max/stdform"); cli("sync", "max/stdform-sims")
check("an explicit v{major}.{minor}.{patch} shares the v tags: both take v1.1.0 and v1.2.0",
      has_version(anon, "max/stdform", "1.1.0") and has_version(anon, "max/stdform", "1.2.0")
      and has_version(anon, "max/stdform-sims", "1.1.0") and has_version(anon, "max/stdform-sims", "1.2.0"))

# --- A sibling's pattern claims tags at the commits whose manifest declares it.
W2 = new_tree("claimgone")
W2URL = REPOS + "/claimgone.git"
thorn_at(W2, "CgArr")
write(W2, "cactarium.toml", package_toml("claimgone", "CgArr"))
write(W2, "a.sim", pin_sim("alpha", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged)]))
write(W2, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "claimgone-sims"\nowners = ["max"]\nfile = "a.sim"\ntag-pattern = "{major}.{minor}.{patch}"\n')
commit_tag(W2, "both", "v1.0.0", "1.0.0")
w2bare = publish_tree(W2, "claimgone")
ok, out = cli("register", "max", W2URL)
check("register a package and sims claiming bare tags", ok and out.count("Registered") == 2, out[-400:])
commit_tag(W2, "a bare tag", "2.0.0")
push_all(W2, w2bare)
cli("sync", "max/claimgone"); cli("sync", "max/claimgone-sims")
check("the bare tag is the sims', not the package's", has_version(anon, "max/claimgone-sims", "2.0.0") and not has_version(maxv, "max/claimgone", "2.0.0"))
write(W2, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "claimgone-sims"\nowners = ["max"]\nfile = "a.sim"\n')
commit_tag(W2, "sims drop the pattern", "3.0.0")
push_all(W2, w2bare)
cli("sync", "max/claimgone"); cli("sync", "max/claimgone-sims")
check("once the sims manifest drops it, a bare tag is the package's and the sims' alike (both standard)",
      has_version(anon, "max/claimgone", "3.0.0") and has_version(anon, "max/claimgone-sims", "3.0.0"))

# --- A sim entry without a stored form (registered by an older release after a rollback) publishes
# one file: a tag whose manifest lists [sim.files] isn't its release.
subprocess.run(["docker", "compose", "--project-directory", ENV_DIR, "-f", ENV_DIR + "/compose.yaml", "-f", ENV_DIR + "/compose.dev.yaml",
                "exec", "-T", "db", "psql", "-U", "cactarium", "-d", "cactarium", "-c",
                "UPDATE entry_repos SET sim_form = NULL WHERE entry_id = (SELECT id FROM entries WHERE owner = 'max' AND name = 'repo-sim')"],
               check=True, capture_output=True)
write(srepo, "cactarium-sim.toml", 'format = 2\n\n[sim]\nname = "repo-sim"\nowners = ["max"]\n\n[sim.files]\nqc0 = "runs/qc0.sim"\n')
commit_tag(srepo, "now several sims", "v1.4.0")
push_all(srepo, sbare)
cli("sync", "max/repo-sim")
check("a sim entry with no stored form is a one-file entry: a [sim.files] tag isn't its release",
      not has_version(maxv, "max/repo-sim", "1.4.0") and "one sim (file)" in page(maxv, "/max/repo-sim"))

# --- An invalid version frozen from one tag is re-read from another tag naming exactly that version.
RB = new_tree("rebare")
thorn_at(RB, "RbArr")
write(RB, "cactarium.toml", package_toml("rebare", "RbArr"))
commit_tag(RB, "0.5", "v0.5.0")
rbbare = publish_tree(RB, "rebare")
cli("register", "max", REPOS + "/rebare.git")
write(RB, "cactarium.toml", "format = 1\n[package\n")
commit_tag(RB, "a release with a broken manifest", "1.0.0")
push_all(RB, rbbare)
cli("sync", "max/rebare")
check("a bare 1.0.0 whose manifest can't be read is an invalid 1.0.0", 'href="/max/rebare/1.0.0' in versions_of("max/rebare") and "is not valid" in versions_of("max/rebare"))
write(RB, "cactarium.toml", package_toml("rebare", "RbArr"))
commit_tag(RB, "the real release", "v1.0.0")
push_all(RB, rbbare)
cli("sync", "max/rebare")
ok, out = cli("reread", "max", "max/rebare", "1.0.0")
check("re-read invalid version reads it from the other tag naming 1.0.0", ok and "from v1.0.0" in out, out[-300:])
s, r, _ = resolve("max/rebare@1.0.0")
check("and 1.0.0 is now the real release", s == 200 and r.get("tag") == "v1.0.0", r)

# --- A tag without the manifest is no version, even in the spelling the pattern writes: the release
# in another spelling of that version is the version.
RP = new_tree("relpat")
write(RP, "README", "old\n")
commit_tag(RP, "old", "rel-1.0")
thorn_at(RP, "RpArr")
write(RP, "cactarium.toml", package_toml("relpat", "RpArr", 'tag-pattern = "rel-{major}.{minor}"\n'))
commit_tag(RP, "release", "rel-1.00", "rel-1.1")
publish_tree(RP, "relpat")
cli("register", "max", REPOS + "/relpat.git")
s, r, _ = resolve("max/relpat@1.0.0")
check("rel-1.0 has no manifest, so rel-1.00, the release, is 1.0.0", s == 200 and r.get("tag") == "rel-1.00", r)

# --- Cottonmouth's case: sims share v tags with the package, then switch to their own sim-v tags by
# a manifest change alone; nobody switches anything on Cactarium.
CM = new_tree("cmlike")
CMURL = REPOS + "/cmlike.git"
thorn_at(CM, "CmArr")
write(CM, "cactarium.toml", package_toml("cmlike", "CmArr"))
cm_c = commit_tag(CM, "the package")
write(CM, "examples/qc0.sim", pin_sim("qc0", [("cmlike", "CmArr", CMURL, cm_c)]))
write(CM, "cactarium-sim.toml", sims_toml("cmlike-sims", {"qc0": "examples/qc0.sim"}, pattern=None))
commit_tag(CM, "sims beside it, no pattern", "v2026.5.0", "v2026.5.1")
cmbare = publish_tree(CM, "cmlike")
ok, out = cli("register", "max", CMURL)
check("register a package and sims sharing v tags", ok and out.count("Registered") == 2, out[-400:])
cli("sync", "max/cmlike-sims")
check("one v tag released both", has_version(anon, "max/cmlike", "2026.5.1") and has_version(anon, "max/cmlike-sims", "2026.5.1"))
write(CM, "cactarium-sim.toml", sims_toml("cmlike-sims", {"qc0": "examples/qc0.sim"}))
commit_tag(CM, "a sims-only fix, with the pattern", "sim-v2026.5.2")
commit_tag(CM, "a later package release", "v2026.6.0")
push_all(CM, cmbare)
cli("sync", "max/cmlike"); cli("sync", "max/cmlike-sims")
check("sim-v2026.5.2 is a sims version, by the manifest in its commit alone",
      has_version(anon, "max/cmlike-sims", "2026.5.2") and not has_version(maxv, "max/cmlike", "2026.5.2"))
check("the package's later v tag is the package's only", has_version(anon, "max/cmlike", "2026.6.0") and not has_version(maxv, "max/cmlike-sims", "2026.6.0"))
check("and the sims' older versions stay ok", has_version(anon, "max/cmlike-sims", "2026.5.0") and "invalid" not in versions_of("max/cmlike-sims"))
check("its page says what it follows now", "Follows tags matching sim-v{major}.{minor}.{patch}" in page(maxv, "/max/cmlike-sims"))

# --- Paging: a repo with more tags than one check examines (25 on the dev site) is examined over
# several checks; versions are frozen once all are read, and a dependency on it waits meanwhile.
PG = new_tree("pager")
thorn_at(PG, "PgArr")
write(PG, "cactarium.toml", package_toml("pager", "PgArr"))
for i in range(30):
    commit_tag(PG, f"1.{i}", f"v1.{i}.0")
commit_tag(PG, "2.0", "v2.0.0")
publish_tree(PG, "pager")
PU = new_tree("pageuser")
thorn_at(PU, "PuArr")
write(PU, "cactarium.toml", package_toml("pageuser", "PuArr"))
commit_tag(PU, "1.0", "v1.0.0")
pubare = publish_tree(PU, "pageuser")
cli("register", "max", REPOS + "/pageuser.git")
ok, out = cli("register", "max", REPOS + "/pager.git")
check("registering a repo with many tags examines only some at first",
      ok and "not examined yet" in out and not has_version(maxv, "max/pager", "2.0.0"), out[-400:])
write(PU, "cactarium.toml", package_toml("pageuser", "PuArr", '\n[[dependency]]\ntarget = "max/pager@^2"\nneeds = ["PgArrThorn"]\n'))
commit_tag(PU, "depends on pager 2", "v1.1.0")
push_all(PU, pubare)
ok, out = cli("sync", "max/pageuser")
check("a dependency on it waits meanwhile", not ok and "max/pager" in out and not has_version(maxv, "max/pageuser", "1.1.0"), out[-300:])
ok, out = cli("sync", "max/pager")
check("the next check examines the rest and freezes every version",
      ok and has_version(anon, "max/pager", "2.0.0") and has_version(anon, "max/pager", "1.0.0") and has_version(anon, "max/pager", "1.29.0"), out[-300:])
ok, out = cli("sync", "max/pageuser")
check("then the dependency is read, valid", ok and has_version(anon, "max/pageuser", "1.1.0"), out[-300:])

# --- A broken manifest never takes a sibling's tag: the sims (pattern sim-v) have a broken manifest
# at the package's v release.
BR = new_tree("brokensib")
BRURL = REPOS + "/brokensib.git"
thorn_at(BR, "BrArr")
write(BR, "cactarium.toml", package_toml("brokensib", "BrArr"))
br_c = commit_tag(BR, "the package")
write(BR, "a.sim", pin_sim("alpha", [("brokensib", "BrArr", BRURL, br_c)]))
write(BR, "cactarium-sim.toml", sims_toml("brokensib-sims", {"alpha": "a.sim"}).replace("format = 2", "format = 2", 1))
commit_tag(BR, "sims", "v2026.5.0", "sim-v2026.5.0")
brbare = publish_tree(BR, "brokensib")
ok, out = cli("register", "max", BRURL)
check("register a package and sims with their own pattern", ok and out.count("Registered") == 2, out[-400:])
cli("sync", "max/brokensib-sims")
write(BR, "cactarium-sim.toml", "format = 2\n[sim\n")
commit_tag(BR, "a broken sims manifest, a package release", "v2026.6.0")
push_all(BR, brbare)
cli("sync", "max/brokensib"); cli("sync", "max/brokensib-sims")
check("the package's v tag is its version", has_version(anon, "max/brokensib", "2026.6.0"))
check("and the sims' broken manifest there doesn't make it an invalid sims version",
      not has_version(maxv, "max/brokensib-sims", "2026.6.0") and '<span class="mono">v2026.6.0</span>' in page(maxv, "/max/brokensib-sims"))
# A sibling manifest of a newer format doesn't hold up a tag the entry settles alone: the package's
# rule doesn't read sim-v2026.7.0, so it isn't the package's, whatever the sims' manifest says.
write(BR, "cactarium-sim.toml", "format = 99\n")
commit_tag(BR, "sims manifest of a newer format", "sim-v2026.7.0")
push_all(BR, brbare)
ok, out = cli("sync", "max/brokensib")
check("a sibling's newer-format manifest doesn't hold a tag the package's own rule doesn't read",
      ok and "can't be told yet" not in out and '<span class="mono">sim-v2026.7.0</span>' in page(maxv, "/max/brokensib"), out[-300:])
ok, out = cli("sync", "max/brokensib-sims")
check("while the sims, whose own manifest it is, wait", not ok and "format 99" in out and not has_version(maxv, "max/brokensib-sims", "2026.7.0"), out[-300:])

# --- A broken sibling manifest claims only as a readable one would: package and sims share v tags
# (no pattern), and the sims' manifest has a typo at the next v release.
BS = new_tree("brokenshare")
BSURL = REPOS + "/brokenshare.git"
thorn_at(BS, "BsArr")
write(BS, "cactarium.toml", package_toml("brokenshare", "BsArr"))
bs_c = commit_tag(BS, "the package")
write(BS, "a.sim", pin_sim("alpha", [("brokenshare", "BsArr", BSURL, bs_c)]))
write(BS, "cactarium-sim.toml", sims_toml("brokenshare-sims", {"alpha": "a.sim"}, pattern=None))
commit_tag(BS, "sims beside it", "v2026.5.0")
bsbare = publish_tree(BS, "brokenshare")
ok, out = cli("register", "max", BSURL)
check("register a package and sims sharing v tags", ok and out.count("Registered") == 2, out[-400:])
write(BS, "cactarium-sim.toml", "format = 2\n[sim\n")
commit_tag(BS, "a broken sims manifest", "v2026.6.0")
push_all(BS, bsbare)
cli("sync", "max/brokenshare"); cli("sync", "max/brokenshare-sims")
check("the package keeps its v release beside a broken sims manifest sharing its tags",
      has_version(anon, "max/brokenshare", "2026.6.0") and "invalid" not in versions_of("max/brokenshare"))
bss_page = page(maxv, "/max/brokenshare-sims")
check("and the sims don't get it, with the reason",
      not has_version(maxv, "max/brokenshare-sims", "2026.6.0") and '<span class="mono">v2026.6.0</span>' in bss_page
      and "max/brokenshare reads v2026.6.0 as its own" in bss_page)
ok, out = cli("reread", "max", "max/brokenshare-sims", "--tag", "v2026.6.0")
check("an admin can examine a tag recorded as not a version again (still not, here)", ok and "still not a version (claim)" in out, out[-300:])
ok, out = cli("reread", "max", "max/brokenshare-sims", "--tag", "no-such-tag")
check("a tag not recorded so is refused", not ok and "isn't recorded as not a version" in out, out[-300:])
# Both manifests broken at one v tag: each is taken as the other's, so neither has it ... until the
# sims switch to sim-v tags: their rule no longer reads it, and the package examines it again.
write(BS, "cactarium.toml", "format = 1\n[package\n")
commit_tag(BS, "both broken", "v2026.7.0")
push_all(BS, bsbare)
cli("sync", "max/brokenshare"); cli("sync", "max/brokenshare-sims")
check("both manifests broken at a shared tag: a version of neither, for now",
      not has_version(maxv, "max/brokenshare", "2026.7.0") and not has_version(maxv, "max/brokenshare-sims", "2026.7.0"))
write(BS, "cactarium.toml", package_toml("brokenshare", "BsArr"))
write(BS, "cactarium-sim.toml", sims_toml("brokenshare-sims", {"alpha": "a.sim"}))
commit_tag(BS, "sims with their own pattern", "sim-v2026.7.1")
push_all(BS, bsbare)
cli("sync", "max/brokenshare-sims"); cli("sync", "max/brokenshare")
check("once the sims follow sim-v, the package's v2026.7.0 is examined again: its own (invalid) version",
      has_version(anon, "max/brokenshare-sims", "2026.7.1") and has_version(maxv, "max/brokenshare", "2026.7.0") and "is not valid" in versions_of("max/brokenshare"))

# --- Sims following sim-v with no version yet (their first tag waits for a package not registered
# yet): their broken manifest at the package's v release takes nothing from it.
_, _, be_dep, _ = tiny_package("beunreg", "max", "BuArr")
BE = new_tree("brokenearly")
BEURL = REPOS + "/brokenearly.git"
thorn_at(BE, "BeArr")
write(BE, "cactarium.toml", package_toml("brokenearly", "BeArr"))
commit_tag(BE, "the package", "v2026.5.0")
bebare = publish_tree(BE, "brokenearly")
cli("register", "max", BEURL)
write(BE, "a.sim", pin_sim("alpha", [("beunreg", "BuArr", REPOS + "/beunreg.git", be_dep)]))
write(BE, "cactarium-sim.toml", sims_toml("brokenearly-sims", {"alpha": "a.sim"}))
commit_tag(BE, "sims", "sim-v1.0.0")
write(BE, "cactarium-sim.toml", "format = 2\n[sim\n")
commit_tag(BE, "broken sims, a package release", "v2026.6.0")
push_all(BE, bebare)
ok, out = cli("register", "max", BEURL, "--tag", "sim-v1.0.0")
check("register sims whose first tag waits", ok and "Registered max/brokenearly-sims" in out and not has_version(maxv, "max/brokenearly-sims", "1.0.0"), out[-400:])
cli("sync", "max/brokenearly"); cli("sync", "max/brokenearly-sims")
check("their broken manifest at the package's v release doesn't take it (they follow sim-v)",
      has_version(anon, "max/brokenearly", "2026.6.0") and not has_version(maxv, "max/brokenearly-sims", "2026.6.0"))

# --- A version with another pattern: tags whose broken manifest no rule read before are examined
# again under it. rel-2.1 is examined while the newest version is v1.0.0.
SW = new_tree("switchpat")
thorn_at(SW, "SwArr")
write(SW, "cactarium.toml", package_toml("switchpat", "SwArr"))
commit_tag(SW, "1.0", "v1.0.0")
swbare = publish_tree(SW, "switchpat")
cli("register", "max", REPOS + "/switchpat.git")
write(SW, "cactarium.toml", package_toml("switchpat", "SwArr", 'tag-pattern = "rel-{major}.{minor}"\n'))
commit_tag(SW, "2.0, with a pattern", "rel-2.0")
write(SW, "cactarium.toml", "format = 1\n[package\n")
commit_tag(SW, "broken", "rel-2.1")
push_all(SW, swbare)
cli("sync", "max/switchpat")
check("once rel-2.0 froze, the broken rel-2.1 is read under its pattern: an invalid 2.1.0",
      has_version(anon, "max/switchpat", "2.0.0") and has_version(maxv, "max/switchpat", "2.1.0") and "is not valid" in versions_of("max/switchpat"))

# --- New sims with their own pattern, whose second tag's manifest is broken: before their first
# version froze, the pattern they were registered with reads sim-v1.1.0.
LS = new_tree("latesims")
LSURL = REPOS + "/latesims.git"
thorn_at(LS, "LsArr")
write(LS, "cactarium.toml", package_toml("latesims", "LsArr"))
ls_c = commit_tag(LS, "the package", "v1.0.0")
lsbare = publish_tree(LS, "latesims")
cli("register", "max", LSURL)
write(LS, "a.sim", pin_sim("alpha", [("latesims", "LsArr", LSURL, ls_c)]))
write(LS, "cactarium-sim.toml", sims_toml("latesims-sims", {"alpha": "a.sim"}))
commit_tag(LS, "sims", "sim-v1.0.0")
write(LS, "cactarium-sim.toml", "format = 2\n[sim\n")
commit_tag(LS, "broken sims", "sim-v1.1.0")
push_all(LS, lsbare)
ok, out = cli("register", "max", LSURL, "--tag", "sim-v1.0.0")
check("register sims with their own pattern beside the package", ok and "Registered max/latesims-sims" in out, out[-400:])
check("their broken sim-v1.1.0 is read under their registered pattern: an invalid version",
      has_version(anon, "max/latesims-sims", "1.0.0") and has_version(maxv, "max/latesims-sims", "1.1.0") and "is not valid" in versions_of("max/latesims-sims"))

# --- A new entry's own pattern holds its versions while tags under it are unexamined: rel-01.0 is
# examined in the first check, rel-1.0 (the pattern's own spelling) only in the next.
HP = new_tree("heldpat")
thorn_at(HP, "HpArr")
write(HP, "cactarium.toml", package_toml("heldpat", "HpArr", 'tag-pattern = "rel-{major}.{minor}"\n'))
commit_tag(HP, "release", "rel-01.0", "rel-1.0", *[f"rel-0pad-{i:02}" for i in range(26)])
publish_tree(HP, "heldpat")
ok, out = cli("register", "max", REPOS + "/heldpat.git", "--tag", "rel-1.0")
check("a version is held while a tag its registered pattern reads is unexamined",
      ok and "held until" in out and not has_version(maxv, "max/heldpat", "1.0.0"), out[-400:])
cli("sync", "max/heldpat")
s, r, _ = resolve("max/heldpat@1.0.0")
check("then the pattern's own spelling is the version", s == 200 and r.get("tag") == "rel-1.0", r)

# --- A manifest that is a symbolic link inside the repo is read through it, as before.
SL = new_tree("symlinked")
thorn_at(SL, "SlArr")
write(SL, "meta/manifest.toml", package_toml("symlinked", "SlArr"))
os.symlink("meta/manifest.toml", os.path.join(SL, "cactarium.toml"))
commit_tag(SL, "linked manifest", "v1.0.0")
slbare = publish_tree(SL, "symlinked")
ok, out = cli("register", "max", REPOS + "/symlinked.git")
check("a symlinked manifest registers", ok, out[-300:])
commit_tag(SL, "1.1", "v1.1.0")
push_all(SL, slbare)
cli("sync", "max/symlinked")
check("and its tags are versions, read through the link", has_version(anon, "max/symlinked", "1.1.0") and "invalid" not in versions_of("max/symlinked"))
# A tag that names a tree, not a commit, is listed; it doesn't hold the other tags up.
tree_id = sh("git", "rev-parse", "HEAD^{tree}", cwd=SL)
sh("git", "tag", "treetag", tree_id, cwd=SL)
commit_tag(SL, "1.2", "v1.2.0")
push_all(SL, slbare)
ok, out = cli("sync", "max/symlinked")
check("a tag naming a tree is listed as not a version, and the next tag is read",
      ok and has_version(anon, "max/symlinked", "1.2.0") and "treetag</span>: treetag names a tree" in page(maxv, "/max/symlinked"), out[-300:])
# Each tag's outcome is stored as it is examined: a check reads at most so many manifests from a
# checkout (1 on the dev site), freezes what it could, and the next check goes on from there.
commit_tag(SL, "1.3", "v1.3.0")
commit_tag(SL, "1.4", "v1.4.0")
push_all(SL, slbare)
ok, out = cli("sync", "max/symlinked")
check("a check reads at most its share of manifests from a checkout, and keeps what it read",
      not ok and "need a checkout" in out and has_version(anon, "max/symlinked", "1.3.0") and not has_version(maxv, "max/symlinked", "1.4.0"), out[-300:])
ok, out = cli("sync", "max/symlinked")
check("the next check goes on from there", ok and has_version(anon, "max/symlinked", "1.4.0"), out[-300:])

# --- An invalid version whose tag is deleted upstream goes, and the version's other tag is read.
DL = new_tree("delinvalid")
thorn_at(DL, "DlArr")
write(DL, "cactarium.toml", package_toml("delinvalid", "DlArr"))
commit_tag(DL, "0.5", "v0.5.0")
dlbare = publish_tree(DL, "delinvalid")
cli("register", "max", REPOS + "/delinvalid.git")
write(DL, "cactarium.toml", "format = 1\n[package\n")
commit_tag(DL, "broken", "1.0.0")
push_all(DL, dlbare)
cli("sync", "max/delinvalid")
write(DL, "cactarium.toml", package_toml("delinvalid", "DlArr"))
commit_tag(DL, "the release", "v1.0.0")
push_all(DL, dlbare)
cli("sync", "max/delinvalid")
check("a bare 1.0.0 with a broken manifest froze 1.0.0 invalid; v1.0.0 waits as its duplicate",
      "is not valid" in versions_of("max/delinvalid") and "version 1.0.0 is already another tag" in page(maxv, "/max/delinvalid"))
sh("git", "push", "-q", dlbare, ":refs/tags/1.0.0", cwd=DL)
cli("sync", "max/delinvalid"); cli("sync", "max/delinvalid")
s, r, _ = resolve("max/delinvalid@1.0.0")
check("once the bare tag is deleted, the invalid version goes and v1.0.0 is read", s == 200 and r.get("tag") == "v1.0.0", r)

# --- Registration finds each manifest's newest release among all tags, whatever the default branch
# carries: here it carries no manifest at all (they were removed after the releases).
NH = new_tree("nohead")
NHURL = REPOS + "/nohead.git"
thorn_at(NH, "NhArr")
write(NH, "cactarium.toml", package_toml("nohead", "NhArr"))
commit_tag(NH, "1.0", "v1.0.0")
nh_c = commit_tag(NH, "1.1", "v1.1.0")
write(NH, "a.sim", pin_sim("alpha", [("nohead", "NhArr", NHURL, nh_c)]))
write(NH, "cactarium-sim.toml", sims_toml("nohead-sims", {"alpha": "a.sim"}))
commit_tag(NH, "sims", "sim-v1.0.0")
os.remove(os.path.join(NH, "cactarium.toml")); os.remove(os.path.join(NH, "cactarium-sim.toml"))
commit_tag(NH, "manifests gone from the default branch")
publish_tree(NH, "nohead")
ok, out = cli("register", "max", NHURL)
check("with no manifest on the default branch, registering without a tag finds the package and the sim-v sims at their newest releases",
      ok and "Registered max/nohead (package" in out and "from cactarium.toml at v1.1.0: version 1.1.0" in out
      and "Registered max/nohead-sims (sim" in out and "from cactarium-sim.toml at sim-v1.0.0: version 1.0.0" in out, out[-600:])

# --- A manifest with no release tag yet is skipped with a note; the rest register.
NT = new_tree("notagyet")
thorn_at(NT, "NtArr")
write(NT, "cactarium.toml", package_toml("notagyet", "NtArr"))
nt_c = commit_tag(NT, "1.0", "v1.0.0")
write(NT, "a.sim", pin_sim("alpha", [("notagyet", "NtArr", REPOS + "/notagyet.git", nt_c)]))
write(NT, "cactarium-sim.toml", sims_toml("notagyet-sims", {"alpha": "a.sim"}))
commit_tag(NT, "sims, not released yet")
publish_tree(NT, "notagyet")
ok, out = cli("register", "max", REPOS + "/notagyet.git")
check("a manifest without a release tag is skipped with a note while the rest register",
      ok and "Registered max/notagyet (package" in out and "the repo has none of its tags yet: it isn't registered now; register again once it has one" in out
      and "notagyet-sims (" not in out, out[-500:])
page(anon, "/max/notagyet-sims", expect=404)

# --- --only registers a subset; registering again adds the rest.
OR = new_tree("onlyrepo")
ORURL = REPOS + "/onlyrepo.git"
thorn_at(OR, "OrArr")
write(OR, "cactarium.toml", package_toml("onlyrepo", "OrArr"))
or_c = commit_tag(OR, "package")
write(OR, "a.sim", pin_sim("alpha", [("onlyrepo", "OrArr", ORURL, or_c)]))
write(OR, "cactarium-sim.toml", sims_toml("onlyrepo-sims", {"alpha": "a.sim"}, pattern=None))
commit_tag(OR, "both", "v1.0.0")
publish_tree(OR, "onlyrepo")
ok, out = cli("register", "max", ORURL, "--only", "nope")
check("--only naming no entry is refused, listing those there are",
      not ok and "no entry named 'nope'" in out and "onlyrepo" in out and "onlyrepo-sims" in out, out[-300:])
ok, out = cli("register", "max", ORURL, "--only", "onlyrepo")
check("--only registers just that entry, and says the other wasn't chosen",
      ok and "Registered max/onlyrepo (package" in out and "Registered max/onlyrepo-sims" not in out and "not chosen" in out, out[-400:])
ok, out = cli("register", "max", ORURL)
check("registering again adds the rest", ok and "Registered max/onlyrepo-sims (sim" in out and "Registered max/onlyrepo (" not in out, out[-400:])

# --- The website's two steps: a preview, then confirming the entries checked.
WT = new_tree("webtwo")
WTURL = REPOS + "/webtwo.git"
thorn_at(WT, "WtArr")
write(WT, "cactarium.toml", package_toml("webtwo", "WtArr"))
wt_c = commit_tag(WT, "package")
write(WT, "a.sim", pin_sim("alpha", [("webtwo", "WtArr", WTURL, wt_c)]))
write(WT, "cactarium-sim.toml", sims_toml("webtwo-sims", {"alpha": "a.sim"}, pattern=None))
commit_tag(WT, "both", "v1.0.0")
wtbare = publish_tree(WT, "webtwo")
maxv.get("/new/repo")
s, text, _ = maxv.post("/new/repo", {"url": WTURL, "owner": "max"})
check("step one previews each new entry, checked, writing nothing",
      s == 200 and 'name="only" value="cactarium.toml" ' in text and 'name="only" value="cactarium-sim.toml" ' in text
      and "auto-approved" in text and "v1.0.0" in text, text[text.find("<table"):][:900])
page(anon, "/max/webtwo", expect=404)
# The repo changes before the confirm: refused, with the new preview.
old_body = confirm_body(maxv, {"url": WTURL, "owner": "max"}, text, uncheck=("cactarium-sim.toml",))
commit_tag(WT, "1.1", "v1.1.0")
push_all(WT, wtbare)
s, text, _ = confirm_post(maxv, old_body)
check("a preview that changed before the confirm is refused, showing the new one",
      s == 200 and "the repo changed since the preview" in text and "v1.1.0" in text, text[text.find("alert"):][:400])
page(anon, "/max/webtwo", expect=404)
s, text, _ = web_register(maxv, {"url": WTURL, "owner": "max"}, uncheck=("cactarium-sim.toml",))
check("confirming with an entry unchecked registers only the checked one", s == 303 and has_version(anon, "max/webtwo", "1.1.0"), f"{s} {text[text.find('alert'):][:300]}")
page(anon, "/max/webtwo-sims", expect=404)
s, text, _ = web_register(maxv, {"url": WTURL, "owner": "max"})
check("and the unchecked one can be registered later", s == 303 and has_version(anon, "max/webtwo-sims", "1.1.0"), f"{s} {text[text.find('alert'):][:300]}")
stack_page = page(maxv, "/new/stack")
check("/new/stack links to /new/repo for stacks from a repo, with no form of its own for it",
      'href="/new/repo"' in stack_page and 'action="/new/repo"' not in stack_page)

# --- A repo with more tags than a preview reads (40 on the dev site): discovery never picks from a
# partial read; the entry needs a tag named, and registering with it works.
MT = new_tree("manytags")
MTURL = REPOS + "/manytags.git"
thorn_at(MT, "MtArr")
write(MT, "cactarium.toml", package_toml("manytags", "MtArr"))
for i in range(45):
    commit_tag(MT, f"1.{i}", f"v1.{i}.0")
publish_tree(MT, "manytags")
ok, out = cli("check", MTURL)
check("a preview of a repo with more tags than it reads asks for a tag instead of guessing",
      "needs a tag package cactarium.toml" in out and "not all could be read" in out and "new package" not in out, out[-500:])
ok, out = cli("register", "max", MTURL)
check("and registering without one registers nothing", not ok and "name the tag to start from" in out, out[-400:])
page(anon, "/max/manytags", expect=404)
maxv.get("/new/repo")
s, text, _ = maxv.post("/new/repo", {"url": MTURL, "owner": "max"})
check("the web preview shows the row as needing a tag", s == 200 and "needs a tag: name it in the Tag field above" in text, text[text.find("<table"):][:600])
ok, out = cli("register", "max", MTURL, "--tag", "v1.44.0")
check("registering with the tag works", ok and "Registered max/manytags (package" in out and "at v1.44.0" in out, out[-400:])

# --- A preview of a repo nobody registered yet leaves no mirror behind, temporary or kept.
TM = new_tree("tempmirror")
TMURL = REPOS + "/tempmirror.git"
thorn_at(TM, "TmArr")
write(TM, "cactarium.toml", package_toml("tempmirror", "TmArr"))
commit_tag(TM, "1.0", "v1.0.0")
publish_tree(TM, "tempmirror")
maxv.get("/new/repo")
s, text, _ = maxv.post("/new/repo", {"url": TMURL, "owner": "max"})
def in_app(script):
    return subprocess.run(["docker", "compose", "--project-directory", "deploy", "-f", "deploy/compose.yaml", "-f", "deploy/compose.dev.yaml",
                           "exec", "-T", "app", "sh", "-c", script], capture_output=True, text=True).stdout.strip()
kept = hashlib.sha256(TMURL.encode()).hexdigest()
check("a preview of an unregistered repo leaves no temporary mirror, and keeps none",
      s == 200 and "v1.0.0" in text and in_app("ls -d /tmp/cactarium-preview-* 2>/dev/null | wc -l") == "0"
      and in_app(f"ls -d \"${{CACTARIUM_MIRRORS:-/tmp/cactarium-mirrors}}/{kept}\" 2>/dev/null | wc -l") == "0")
ok, out = cli("register", "max", TMURL)
check("once registered, the repo's mirror is kept (where the check above looked)",
      ok and in_app(f"ls -d \"${{CACTARIUM_MIRRORS:-/tmp/cactarium-mirrors}}/{kept}\" 2>/dev/null | wc -l") == "1", out[-300:])

# --- Leaving out a sibling whose own pattern claims a tag changes where the other starts: the confirm
# is refused with the preview for that choice, on the website and with --only.
R3 = new_tree("r3repo")
R3URL = REPOS + "/r3repo.git"
thorn_at(R3, "R3Arr")
write(R3, "cactarium.toml", package_toml("r3repo", "R3Arr"))
r3_c = commit_tag(R3, "2.5", "v2.5.0")
write(R3, "a.sim", pin_sim("alpha", [("r3repo", "R3Arr", R3URL, r3_c)]))
write(R3, "cactarium-sim.toml", sims_toml("r3repo-sims", {"alpha": "a.sim"}, pattern="{major}.{minor}.{patch}"))
commit_tag(R3, "sims on bare tags", "3.0.0")
publish_tree(R3, "r3repo")
s, text, _ = web_register(maxv, {"url": R3URL, "owner": "max"}, uncheck=("cactarium-sim.toml",))
check("unchecking a sibling whose pattern claims a tag is refused, with the preview for that choice",
      s == 200 and "leaving out cactarium-sim.toml changes them" in text and "now starts at 3.0.0" in text
      and 'name="only" value="cactarium.toml"' in text, text[text.find("alert"):][:500])
page(anon, "/max/r3repo", expect=404)
ok, out = cli("register", "max", R3URL, "--only", "r3repo")
check("--only is refused the same way", not ok and "leaving out cactarium-sim.toml" in out, out[-400:])
ok, out = cli("register", "max", R3URL)
check("registering both starts the package at v2.5.0 and the sims at 3.0.0",
      ok and "from cactarium.toml at v2.5.0" in out and "from cactarium-sim.toml at 3.0.0" in out, out[-400:])

# --- Previews and confirms are limited per user over an hour (20; 30 on the dev site), beside the
# per-address limits.
carol = Visitor("carol")
carol.get("/new/repo")
codes = [carol.post("/new/repo", {"url": REPOS + "/nowhere.git"})[0] for _ in range(31)]
check("the 31st preview within the hour is refused for the user (30 on the dev site)", codes[:30] == [200] * 30 and codes[30] == 429, codes)
s, _, _ = carol.post("/new/repo", {"url": REPOS + "/nowhere.git", "confirm": "1", "only": "cactarium.toml"})
check("and so is a confirm: it counts against the same budget", s == 429, s)

# --- The seeded multi-sim entry, found at its tag and registered beside its package.
page(anon, "/max/bbh-demo-sims", contains="Sims in this version")
page(anon, "/max/bbh-demo-sims/1.0.0?sim=tov&tab=thornlist", contains="BBHDemoArr/BBHDemo")
s, r, _ = resolve("max/bbh-demo-sims/qc0")
check("the seeded sims resolve by name", s == 200 and r.get("slug") == "max/bbh-demo-sims/qc0@1.0.0", r)

# --- An old Cactup against this server: it knows neither sims nor the new fields.
s, r, _ = resolve("max/repo-sim@1")
check("old Cactup: a one-sim entry resolves exactly as before (no new fields)",
      s == 200 and r.get("slug", "").startswith("max/repo-sim@1.") and "sim" not in r and "newer-without-sim" not in r, r)
s, body, hdrs = anon.get("/api/v1/sims/max/repo-sim/1.0.0/download")
check("old Cactup: its download is unchanged (no ?sim=, a two-part stamp, its old format)",
      s == 200 and 'cactarium = "max/repo-sim@1.0.0"' in body and body.startswith("format = 3") and hdrs.get("x-sha256"), body[:120])
s, r, _ = resolve("max/msrepo-sims@1")
check("old Cactup: owner/name on a multi-sim entry is an error it shows, never a wrong file", s == 400 and r.get("error", {}).get("code") == "bad-request", r)
s, _, _ = anon.get("/api/v1/sims/max/msrepo-sims/1.2.0/download")
check("old Cactup: a download without ?sim= is refused, so it can't fetch a sim that it didn't name", s == 400, s)
s, r, _ = resolve("max/msrepo-sims@1")
check("a bare multi-sim entry: the answer says first that it is a sim entry, not a package or stack",
      s == 400 and r.get("error", {}).get("message", "").startswith("max/msrepo-sims is a sim entry, not a package or a stack"), r)
s, body, _ = anon.get("/api/v1/resolve?req=" + urllib.parse.quote("max/msrepo-sims/alpha@1") + "&kind=package")
check("with kind=package, a sim entry is refused as a sim before its third segment is read",
      s == 400 and "max/msrepo-sims is a sim, not a package" in body, body[:300])
s, body, _ = anon.get("/api/v1/resolve?req=" + urllib.parse.quote("max/msrepo-sims/alpha@1") + "&kind=sim")
check("and with kind=sim it resolves", s == 200 and '"sim":"alpha"' in body.replace(" ", ""), body[:300])
s, r, _ = resolve("max/msrepo/qc0-z4c@1")
msg = r.get("error", {}).get("message", "")
check("a package's third segment that can't be a thorn: worded apart from older servers' 'is not a thorn name'",
      s == 400 and "is a package, not a sim entry" in msg and "is not a thorn name" not in msg, r)

def versions_page(v, slug):
    return v.get(f"/{slug}?tab=versions")[1]
def resolve_q(req):
    s, body, hdrs = anon.get("/api/v1/resolve?req=" + urllib.parse.quote(req))
    try:
        return s, json.loads(body), hdrs
    except ValueError:
        return s, {"raw": body}, hdrs
# A stack tag read while one of its source repos can't be reached waits; it isn't frozen invalid.
dep = os.path.join(work, "depsrc")
os.makedirs(os.path.join(dep, "DepArr", "DepThorn"))
for f, t in [("interface.ccl", "IMPLEMENTS: DepThorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    open(os.path.join(dep, "DepArr", "DepThorn", f), "w").write(t)
sh("git", "init", "-q", "-b", "master", cwd=dep)
sh("git", "add", "-A", cwd=dep); sh("git", *ident, "commit", "-q", "-m", "dep", cwd=dep)
depbare = ENV["DEMO_REPOS"] + "/depsrc.git"
subprocess.run(["rm", "-rf", depbare], check=True)
sh("git", "clone", "-q", "--bare", dep, depbare, cwd=work)
stk = os.path.join(work, "flakystack")
os.makedirs(stk)
open(os.path.join(stk, "s.th"), "w").write(
    f"!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n!TARGET = $ROOT/arrangements\n!TYPE = git\n!URL = {REPOS}/depsrc.git\n!REPO_PATH = $1/$2\n!CHECKOUT =\nDepArr/DepThorn\n")
open(os.path.join(stk, "cactarium-stack.toml"), "w").write('format = 1\n\n[stack]\nname = "flakystack"\nowners = ["max"]\nthornlist = "s.th"\n')
sh("git", "init", "-q", "-b", "master", cwd=stk)
sh("git", "add", "-A", cwd=stk); sh("git", *ident, "commit", "-q", "-m", "1.0", cwd=stk); sh("git", "tag", "v1.0.0", cwd=stk)
stkbare = ENV["DEMO_REPOS"] + "/flakystack.git"
subprocess.run(["rm", "-rf", stkbare], check=True)
sh("git", "clone", "-q", "--bare", stk, stkbare, cwd=work)
run = subprocess.run(["just", "cli", "register", "max", REPOS + "/flakystack.git"], capture_output=True, text=True)
check("register a stack built from another repo", run.returncode == 0 and has_version(anon, "max/flakystack", "1.0.0"), run.stdout + run.stderr[-300:])
os.rename(depbare, depbare + ".away")
retag(stk, stkbare, "v1.1.0")
ok, out = cli_sync("max/flakystack")
check("a stack tag whose source repo can't be reached is left unread, not frozen invalid",
      not ok and "tried again" in out and not has_version(maxv, "max/flakystack", "1.1.0"), out[-400:])
os.rename(depbare + ".away", depbare)
ok, out = cli_sync("max/flakystack")
check("once the source answers, the stack tag becomes a valid release",
      ok and has_version(anon, "max/flakystack", "1.1.0") and "invalid" not in versions_page(maxv, "max/flakystack"), out[-400:])

# Waiting tags back off and are tried a few at a time: a dozen tags waiting on the same source.
os.rename(depbare, depbare + ".away")
for i in range(1, 13):
    retag(stk, stkbare, f"v1.2.{i}")
ok, out = cli_sync("max/flakystack")
check("new tags that can't be read wait, each with its next automatic try, at most ten per sync",
      not ok and "next automatic try after" in out and "2 more new tag(s) not tried this time" in out
      and not has_version(maxv, "max/flakystack", "1.2.1"), out[-300:])
cli_sync("max/flakystack")  # the ten waiting are tried again, the two new ones now too
ok, out = cli_sync("max/flakystack")
check("waiting tags are tried again at most ten per sync", not ok and "2 more waiting tag(s) not tried this time" in out, out[-300:])
os.rename(depbare + ".away", depbare)
cli_sync("max/flakystack")
cli_sync("max/flakystack")
check("once the source answers they are all read, ten at a time",
      has_version(anon, "max/flakystack", "1.2.1") and has_version(anon, "max/flakystack", "1.2.12"))

# A stack pinning a tag of a source repo that is pushed a moment after the stack's own tag waits.
sh("git", "tag", "d-1", cwd=dep); sh("git", "push", "-q", depbare, "--tags", cwd=dep)
pst = os.path.join(work, "pinstack")
os.makedirs(pst)
open(os.path.join(pst, "s.th"), "w").write(open(os.path.join(stk, "s.th")).read())
pst_toml = lambda t: f'format = 1\n\n[stack]\nname = "pinstack"\nowners = ["max"]\nthornlist = "s.th"\n\n[[stack.pin]]\nname = "depsrc"\ntag = "{t}"\n'
open(os.path.join(pst, "cactarium-stack.toml"), "w").write(pst_toml("d-1"))
sh("git", "init", "-q", "-b", "master", cwd=pst)
sh("git", "add", "-A", cwd=pst); sh("git", *ident, "commit", "-q", "-m", "1.0", cwd=pst); sh("git", "tag", "v1.0.0", cwd=pst)
pstbare = ENV["DEMO_REPOS"] + "/pinstack.git"
subprocess.run(["rm", "-rf", pstbare], check=True)
sh("git", "clone", "-q", "--bare", pst, pstbare, cwd=work)
subprocess.run(["just", "cli", "register", "max", REPOS + "/pinstack.git"], capture_output=True, text=True)
open(os.path.join(pst, "cactarium-stack.toml"), "w").write(pst_toml("d-2"))
retag(pst, pstbare, "v1.1.0")
ok, out = cli_sync("max/pinstack")
check("a stack pinning a source tag that isn't pushed yet waits", not ok and "d-2" in out and not has_version(maxv, "max/pinstack", "1.1.0"), out[-300:])
open(os.path.join(dep, "README"), "w").write("2\n")
sh("git", "add", "-A", cwd=dep); sh("git", *ident, "commit", "-q", "-m", "d-2", cwd=dep); sh("git", "tag", "d-2", cwd=dep)
sh("git", "push", "-q", depbare, "master", "--tags", cwd=dep)
ok, out = cli_sync("max/pinstack")
check("and is read once the tag is there", ok and has_version(anon, "max/pinstack", "1.1.0"), out[-300:])
# A tag that has waited a very long time (its backoff long capped) doesn't break the sync: other
# waiting tags are still tried and read.
open(os.path.join(pst, "cactarium-stack.toml"), "w").write(pst_toml("never"))
retag(pst, pstbare, "v1.2.0")
open(os.path.join(pst, "cactarium-stack.toml"), "w").write(pst_toml("d-3"))
retag(pst, pstbare, "v1.3.0")
ok, out = cli_sync("max/pinstack")
check("two stack tags wait for source tags", not ok and not has_version(maxv, "max/pinstack", "1.3.0"), out[-300:])
psql("UPDATE waiting_tags SET tries = 34, next_try_at = now() - interval '1 minute' WHERE tag = 'v1.2.0' AND entry_id = (SELECT id FROM entries WHERE name = 'pinstack')")
open(os.path.join(dep, "README"), "w").write("3\n")
sh("git", "add", "-A", cwd=dep); sh("git", *ident, "commit", "-q", "-m", "d-3", cwd=dep); sh("git", "tag", "d-3", cwd=dep)
sh("git", "push", "-q", depbare, "master", "--tags", cwd=dep)
ok, out = cli_sync("max/pinstack")
check("a tag that waited about a week doesn't break the sync: a later waiting tag is read",
      "out of range" not in out and has_version(anon, "max/pinstack", "1.3.0"), out[-300:])
open(os.path.join(pst, "cactarium-stack.toml"), "w").write(pst_toml("d-4"))
retag(pst, pstbare, "v1.4.0")
cli_sync("max/pinstack")
sh("git", "tag", "d-4", cwd=dep); sh("git", "push", "-q", depbare, "--tags", cwd=dep)
psql("UPDATE waiting_tags SET next_try_at = now() - interval '1 minute'")
ok, out = cli_sync("max/pinstack")
check("and the syncs after it keep working", "out of range" not in out and has_version(anon, "max/pinstack", "1.4.0")
      and int(psql("SELECT tries FROM waiting_tags WHERE tag = 'v1.2.0' AND entry_id = (SELECT id FROM entries WHERE name = 'pinstack')") or 0) >= 35, out[-300:])

# An old bare tag (no manifest) naming the same version as the real v release doesn't take it.
yb = os.path.join(work, "baretag")
os.makedirs(yb)
open(os.path.join(yb, "README"), "w").write("old\n")
sh("git", "init", "-q", "-b", "master", cwd=yb)
sh("git", "add", "-A", cwd=yb); sh("git", *ident, "commit", "-q", "-m", "old upstream release", cwd=yb); sh("git", "tag", "1.0.0", cwd=yb)
os.makedirs(os.path.join(yb, "YbArr", "YbThorn"))
for f, t in [("interface.ccl", "IMPLEMENTS: YbThorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    open(os.path.join(yb, "YbArr", "YbThorn", f), "w").write(t)
open(os.path.join(yb, "cactarium.toml"), "w").write('format = 1\n\n[package]\nname = "baretag"\nowners = ["max"]\ndescription = "x"\n')
sh("git", "add", "-A", cwd=yb); sh("git", *ident, "commit", "-q", "-m", "release", cwd=yb); sh("git", "tag", "v1.0.0", cwd=yb); sh("git", "tag", "v1.1.0", cwd=yb)
ybbare = ENV["DEMO_REPOS"] + "/baretag.git"
subprocess.run(["rm", "-rf", ybbare], check=True)
sh("git", "clone", "-q", "--bare", yb, ybbare, cwd=work)
subprocess.run(["just", "cli", "register", "max", REPOS + "/baretag.git"], capture_output=True, text=True)
s, r, _ = resolve_q("max/baretag@1.0.0")
check("v1.0.0, not an old bare 1.0.0, is version 1.0.0", s == 200 and r.get("tag") == "v1.0.0", r)

# A dependency released together with this package: its needed thorn comes in a version tagged but
# not read yet, so this version waits instead of freezing.
def tiny(name, thorns, deps=""):
    d = os.path.join(work, name)
    for t in thorns:
        os.makedirs(os.path.join(d, "CoArr", t), exist_ok=True)
        for f, txt in [("interface.ccl", f"IMPLEMENTS: {t}\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
            open(os.path.join(d, "CoArr", t, f), "w").write(txt)
    open(os.path.join(d, "cactarium.toml"), "w").write(f'format = 1\n\n[package]\nname = "{name}"\nowners = ["max"]\ndescription = "x"\n{deps}')
    return d
cob = tiny("cob", ["CbThorn"])
sh("git", "init", "-q", "-b", "master", cwd=cob)
sh("git", "add", "-A", cwd=cob); sh("git", *ident, "commit", "-q", "-m", "cob 2.0", cwd=cob); sh("git", "tag", "v2.0.0", cwd=cob)
cobbare = ENV["DEMO_REPOS"] + "/cob.git"
subprocess.run(["rm", "-rf", cobbare], check=True)
sh("git", "clone", "-q", "--bare", cob, cobbare, cwd=work)
subprocess.run(["just", "cli", "register", "max", REPOS + "/cob.git"], capture_output=True, text=True)
coa = tiny("coa", ["CaThorn"])
sh("git", "init", "-q", "-b", "master", cwd=coa)
sh("git", "add", "-A", cwd=coa); sh("git", *ident, "commit", "-q", "-m", "coa 1.0", cwd=coa); sh("git", "tag", "v1.0.0", cwd=coa)
coabare = ENV["DEMO_REPOS"] + "/coa.git"
subprocess.run(["rm", "-rf", coabare], check=True)
sh("git", "clone", "-q", "--bare", coa, coabare, cwd=work)
subprocess.run(["just", "cli", "register", "max", REPOS + "/coa.git"], capture_output=True, text=True)
tiny("coa", ["CaThorn"], '\n[[dependency]]\ntarget = "max/cob@^2"\nneeds = ["CbThorn", "CbExtra"]\n')
retag(coa, coabare, "v2.0.0")       # coa 2.0 needs CbExtra, which cob gets in 2.1
tiny("cob", ["CbThorn", "CbExtra"])
retag(cob, cobbare, "v2.1.0")       # tagged, not read yet
ok, out = cli_sync("max/coa")
check("a dependency whose needed thorn comes in a version not read yet makes the version wait",
      not ok and "isn't read yet" in out and not has_version(maxv, "max/coa", "2.0.0"), out[-300:])
cli_sync("max/cob")
ok, out = cli_sync("max/coa")
check("once that version is read, it is valid", ok and has_version(anon, "max/coa", "2.0.0") and "invalid" not in versions_page(maxv, "max/coa"), out[-300:])

# When the dependency's repo can't be listed, the wait says so.
tiny("coa", ["CaThorn"], '\n[[dependency]]\ntarget = "max/cob@^2"\nneeds = ["CbThorn", "CbMore"]\n')
retag(coa, coabare, "v3.0.0")
os.rename(cobbare, cobbare + ".away")
ok, out = cli_sync("max/coa")
os.rename(cobbare + ".away", cobbare)
check("a dependency whose repo can't be listed waits, saying so",
      not ok and "can't be listed right now" in out and not has_version(maxv, "max/coa", "3.0.0"), out[-300:])
ok, out = cli_sync("max/coa")
check("once it can be, a needed thorn no version in range has is a fact", "doesn&#39;t have" in versions_page(maxv, "max/coa")
      and 'href="/max/coa/3.0.0' in versions_page(maxv, "max/coa"), out[-300:])

# With a declared pattern, the spelling the pattern writes wins over another spelling of one version.
rs = os.path.join(work, "relspell")
os.makedirs(rs)
open(os.path.join(rs, "README"), "w").write("old\n")
sh("git", "init", "-q", "-b", "master", cwd=rs)
sh("git", "add", "-A", cwd=rs); sh("git", *ident, "commit", "-q", "-m", "old", cwd=rs); sh("git", "tag", "rel-01.0", cwd=rs)
os.makedirs(os.path.join(rs, "RsArr", "RsThorn"))
for f, t in [("interface.ccl", "IMPLEMENTS: RsThorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    open(os.path.join(rs, "RsArr", "RsThorn", f), "w").write(t)
open(os.path.join(rs, "cactarium.toml"), "w").write('format = 1\n\n[package]\nname = "relspell"\nowners = ["max"]\ndescription = "x"\ntag-pattern = "rel-{major}.{minor}"\n')
sh("git", "add", "-A", cwd=rs); sh("git", *ident, "commit", "-q", "-m", "release", cwd=rs); sh("git", "tag", "rel-1.0", cwd=rs); sh("git", "tag", "rel-1.1", cwd=rs)
rsbare = ENV["DEMO_REPOS"] + "/relspell.git"
subprocess.run(["rm", "-rf", rsbare], check=True)
sh("git", "clone", "-q", "--bare", rs, rsbare, cwd=work)
subprocess.run(["just", "cli", "register", "max", REPOS + "/relspell.git"], capture_output=True, text=True)
s, r, _ = resolve_q("max/relspell@1.0.0")
check("rel-1.0, the spelling its pattern writes, is 1.0.0, not an old rel-01.0", s == 200 and r.get("tag") == "rel-1.0", r)



# A stack override naming a package registered a moment after the stack's tag waits.
ovp = os.path.join(work, "ovpkg")
os.makedirs(os.path.join(ovp, "OvArr", "OvThorn"))
for f, t in [("interface.ccl", "IMPLEMENTS: OvThorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    open(os.path.join(ovp, "OvArr", "OvThorn", f), "w").write(t)
open(os.path.join(ovp, "cactarium.toml"), "w").write('format = 1\n\n[package]\nname = "ovpkg"\nowners = ["max"]\ndescription = "x"\n')
sh("git", "init", "-q", "-b", "master", cwd=ovp)
sh("git", "add", "-A", cwd=ovp); sh("git", *ident, "commit", "-q", "-m", "ovpkg", cwd=ovp); sh("git", "tag", "v1.0.0", cwd=ovp)
ovbare = ENV["DEMO_REPOS"] + "/ovpkg.git"
subprocess.run(["rm", "-rf", ovbare], check=True)
sh("git", "clone", "-q", "--bare", ovp, ovbare, cwd=work)
ovs = os.path.join(work, "ovstack")
os.makedirs(ovs)
open(os.path.join(ovs, "s.th"), "w").write(
    f"!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n!TARGET = $ROOT/arrangements\n!TYPE = git\n!URL = {REPOS}/ovpkg.git\n!REPO_PATH = $1/$2\n!CHECKOUT =\nOvArr/OvThorn\n")
ovs_toml = 'format = 1\n\n[stack]\nname = "ovstack"\nowners = ["max"]\nthornlist = "s.th"\n'
open(os.path.join(ovs, "cactarium-stack.toml"), "w").write(ovs_toml)
sh("git", "init", "-q", "-b", "master", cwd=ovs)
sh("git", "add", "-A", cwd=ovs); sh("git", *ident, "commit", "-q", "-m", "1.0", cwd=ovs); sh("git", "tag", "v1.0.0", cwd=ovs)
ovsbare = ENV["DEMO_REPOS"] + "/ovstack.git"
subprocess.run(["rm", "-rf", ovsbare], check=True)
sh("git", "clone", "-q", "--bare", ovs, ovsbare, cwd=work)
subprocess.run(["just", "cli", "register", "max", REPOS + "/ovstack.git"], capture_output=True, text=True)
ovt = os.path.join(work, "ovtop")
os.makedirs(ovt)
ovt_toml = 'format = 1\n\n[stack]\nname = "ovtop"\nowners = ["max"]\nextends = ["max/ovstack@1.0.0"]\n'
open(os.path.join(ovt, "cactarium-stack.toml"), "w").write(ovt_toml)
sh("git", "init", "-q", "-b", "master", cwd=ovt)
sh("git", "add", "-A", cwd=ovt); sh("git", *ident, "commit", "-q", "-m", "1.0", cwd=ovt); sh("git", "tag", "v1.0.0", cwd=ovt)
ovtbare = ENV["DEMO_REPOS"] + "/ovtop.git"
subprocess.run(["rm", "-rf", ovtbare], check=True)
sh("git", "clone", "-q", "--bare", ovt, ovtbare, cwd=work)
run = subprocess.run(["just", "cli", "register", "max", REPOS + "/ovtop.git"], capture_output=True, text=True)
check("register a stack extending another", run.returncode == 0 and has_version(anon, "max/ovtop", "1.0.0"), run.stdout + run.stderr[-300:])
open(os.path.join(ovt, "cactarium-stack.toml"), "w").write(ovt_toml + '\n[[stack.override]]\nrepo = "ovpkg"\npackage = "max/ovpkg@1"\n')
retag(ovt, ovtbare, "v1.1.0")
ok, out = cli_sync("max/ovtop")
check("a stack override naming a package not registered yet waits", not ok and "max/ovpkg" in out and not has_version(maxv, "max/ovtop", "1.1.0"), out[-300:])
subprocess.run(["just", "cli", "register", "max", REPOS + "/ovpkg.git"], capture_output=True, text=True)
ok, out = cli_sync("max/ovtop")
check("and is read once the package is", ok and has_version(anon, "max/ovtop", "1.1.0") and "invalid" not in versions_page(maxv, "max/ovtop"), out[-300:])

# A tag whose manifest names another entry is not a version; an unreadable manifest on a v tag is an
# invalid version; when its tag moves to a fixed commit, it is read again there.
ib = os.path.join(work, "invmove")
os.makedirs(os.path.join(ib, "InvArr", "InvThorn"))
for f, t in [("interface.ccl", "IMPLEMENTS: InvThorn\n"), ("param.ccl", "\n"), ("schedule.ccl", "\n")]:
    open(os.path.join(ib, "InvArr", "InvThorn", f), "w").write(t)
inv_toml = lambda name: f'format = 1\n\n[package]\nname = "{name}"\nowners = ["max"]\ndescription = "x"\n'
open(os.path.join(ib, "cactarium.toml"), "w").write(inv_toml("invmove"))
sh("git", "init", "-q", "-b", "master", cwd=ib)
sh("git", "add", "-A", cwd=ib); sh("git", *ident, "commit", "-q", "-m", "1.0", cwd=ib); sh("git", "tag", "v1.0.0", cwd=ib)
ibare = ENV["DEMO_REPOS"] + "/invmove.git"
subprocess.run(["rm", "-rf", ibare], check=True)
sh("git", "clone", "-q", "--bare", ib, ibare, cwd=work)
subprocess.run(["just", "cli", "register", "max", REPOS + "/invmove.git"], capture_output=True, text=True)
open(os.path.join(ib, "cactarium.toml"), "w").write(inv_toml("wrongname"))
retag(ib, ibare, "v1.0.5")
cli_sync("max/invmove")
text = versions_page(maxv, "max/invmove")
check("a tag whose manifest names another entry is listed as not a version",
      not has_version(maxv, "max/invmove", "1.0.5") and "its cactarium.toml names &#39;wrongname&#39;" in text, text[text.find("Manage"):][:600])
open(os.path.join(ib, "cactarium.toml"), "w").write("format = 1\n[package\n")
retag(ib, ibare, "v1.1.0")
cli_sync("max/invmove")
text = versions_page(maxv, "max/invmove")
check("an unreadable manifest on a v tag is an invalid version, with the error", 'href="/max/invmove/1.1.0' in text and "is not valid" in text, text[text.find("<table"):][:600])
s, r, _ = resolve_q("max/invmove@1.1.0")
check("which is never served", s == 400, r)
open(os.path.join(ib, "cactarium.toml"), "w").write(inv_toml("invmove"))
retag(ib, ibare, "v1.1.0")  # the tag moves onto a fixed commit
cli_sync("max/invmove")
s, r, _ = resolve_q("max/invmove@^1")
check("an invalid version whose tag moved to a fixed commit is read again there, valid", s == 200 and r.get("slug") == "max/invmove@1.1.0", r)
# A second tag naming a version the entry already has (bare 1.0.0 beside v1.0.0) is skipped; it
# doesn't stop the sync with a collision.
open(os.path.join(ib, "README"), "w").write("dup\n")
retag(ib, ibare, "1.0.0")
retag(ib, ibare, "v1.2.0")
ok, out = cli_sync("max/invmove")
check("a tag naming a version the entry has is skipped, and later tags are still read",
      ok and has_version(anon, "max/invmove", "1.2.0"), out[-300:])


# A package's @head and @master: its default branch's tip, read now; unpinned, and refused for an
# untrusted package unless the site allows untrusted tips.
head = git("carpetx", "rev-parse", "master")
s, body, hdrs = anon.get("/api/v1/packages/max/carpetx/versions/head")
check("a package's @head is its default branch's tip, with its thorns",
      s == 200 and f'"commit":"{head}"' in body and '"version":"head"' in body and '"thorn":"Arith"' in body
      and hdrs.get("x-cactarium-unpinned") == "true" and hdrs.get("x-cactarium-untrusted") == "false", f"{s} {body[:300]} {hdrs}")
s, body, _ = anon.get("/api/v1/resolve?req=max/carpetx@master")
check("resolve takes a package's @master", s == 200 and '"slug":"max/carpetx@master"' in body and head in body, body[:300])
s, body, _ = anon.get("/api/v1/packages/et/fakelib/versions/head")
check("an untrusted package's @head is refused by default", s == 403 and "isn't trusted" in body, f"{s} {body[:200]}")
s, _, _ = anon.get("/api/v1/packages/max/carpetx/versions/tip")
check("only head and master are tips", s == 404, s)

# A package at one full commit id: a commit a version froze is that version; any other commit is
# the package as it is there, which an untrusted package serves only if the site allows it.
v110 = git("carpetx", "rev-parse", "v1.1.0^{commit}")
s, body, _ = anon.get(f"/api/v1/resolve?req=max/carpetx@{v110}")
check("a commit a version froze resolves as that version", s == 200 and json.loads(body)["slug"] == "max/carpetx@1.1.0", body[:200])
# A commit no version froze, on a branch of its own.
unrel = git("carpetx", "commit-tree", "master^{tree}", "-p", "master", "-m", "Unreleased")
git("carpetx", "update-ref", "refs/heads/unreleased", unrel)
s, body, hdrs = anon.get(f"/api/v1/resolve?req=max/carpetx@{unrel}")
check("another commit of a trusted package is the package at that commit (named with #)",
      s == 200 and json.loads(body)["slug"] == f"max/carpetx#{unrel}" and f'"commit":"{unrel}"' in body
      and hdrs.get("x-cactarium-untrusted") == "false" and "x-cactarium-unpinned" not in hdrs, f"{s} {body[:200]} {hdrs}")
s, body, _ = anon.get(f"/api/v1/packages/max/carpetx/versions/{unrel}")
check("versions/<commit> gives its thorns", s == 200 and '"thorn":"Arith"' in body and f'"version":"{unrel}"' in body, f"{s} {body[:200]}")
s, body, _ = anon.get("/api/v1/packages/max/carpetx/versions/" + "ab" * 20)
check("versions/<a commit the repo doesn't have> is 404, asking whether it is pushed",
      s == 404 and '"code":"not-found"' in body and "is it pushed?" in body, f"{s} {body[:200]}")
fv = git("fakelib-moved", "rev-parse", "XT_2026_05_v0^{commit}")
fold = git("fakelib-moved", "rev-parse", "XT_2025_11_v0^{commit}")
s, body, _ = anon.get(f"/api/v1/resolve?req=et/fakelib@{fv}")
check("an untrusted package's version commit is still served, as the version", s == 200 and json.loads(body)["slug"] == "et/fakelib@2026.5.0", body[:200])
s, body, _ = anon.get(f"/api/v1/packages/et/fakelib/versions/{fv}")
check("versions/<that commit> is the version", s == 200 and '"version":"2026.5.0"' in body, f"{s} {body[:200]}")
s, body, _ = anon.get(f"/api/v1/resolve?req=et/fakelib@{fold}")
check("an untrusted package at a commit no version froze is refused by default", s == 403 and "no published version is at that commit" in body, f"{s} {body[:200]}")
# Abbreviated ids (7+ hex digits), resolved against the repo's history; '#' names only commits,
# '@' tries a commit only after every other reading.
s, body, _ = anon.get(f"/api/v1/resolve?req=" + urllib.parse.quote(f"max/carpetx#{unrel[:7]}"))
check("#<abbreviated> resolves to the full commit", s == 200 and json.loads(body)["slug"] == f"max/carpetx#{unrel}", body[:200])
s, body, _ = anon.get(f"/api/v1/resolve?req=max/carpetx@{unrel[:9]}")
check("@<abbreviated> falls back to the commit when it names no version", s == 200 and json.loads(body)["slug"] == f"max/carpetx#{unrel}", body[:200])
s, body, _ = anon.get(f"/api/v1/packages/max/carpetx/versions/{unrel[:8]}")
check("versions/<abbreviated> reads the package there", s == 200 and f'"version":"{unrel}"' in body, f"{s} {body[:200]}")
s, body, _ = anon.get(f"/api/v1/packages/max/carpetx/versions/{v110[:7]}")
check("an abbreviated version commit is the version", s == 200 and '"version":"1.1.0"' in body, f"{s} {body[:200]}")
s, body, _ = anon.get("/api/v1/resolve?req=" + urllib.parse.quote("max/carpetx#0000000"))
check("a prefix no commit has is 404, asking whether it is pushed",
      s == 404 and '"code":"not-found"' in body and "no commit 0000000" in body.lower() and "is it pushed?" in body, f"{s} {body[:200]}")
s, body, _ = anon.get("/api/v1/resolve?req=" + urllib.parse.quote("max/carpetx#beef12"))
check("'#' needs at least 7 hex digits", s == 400, f"{s} {body[:200]}")
s, body, _ = anon.get("/api/v1/packages/max/carpetx/versions/beef12")
check("versions/<6 hex digits> is 400, saying 7 are needed",
      s == 400 and "need at least 7 hex digits" in body, f"{s} {body[:200]}")
s, body, _ = anon.get("/api/v1/resolve?req=max/carpetx@1.0.0")
check("@ prefers a version over everything else", s == 200 and json.loads(body)["slug"] == "max/carpetx@1.0.0", body[:200])


# ---------------------------------------------------------------------------------------------
# The dependency plan's routes: whoami, the pin lookup, providers, reviewed downloads, registering
# through the API, pins labeled with their versions, dependencies on what awaits review, stack
# releases' dependencies, the shared URL keys.
MAXAUTH = {"Authorization": f"Bearer {tok.group(1)}"}
def api(method, path, body=None, headers=None):
    raw = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"} if raw is not None else {}
    h.update(headers or {})
    s, text, hdrs = anon.req(method, "/api/v1" + path, raw=raw, headers=h)
    try:
        return s, json.loads(text), hdrs
    except ValueError:
        return s, {"raw": text}, hdrs

s, w, _ = api("GET", "/whoami", headers=MAXAUTH)
check("whoami names the token's user, their organizations and whether they are an admin",
      s == 200 and w.get("user") == "max" and "et" in (w.get("orgs") or []) and w.get("admin") is True, w)
s, _, _ = api("GET", "/whoami")
check("whoami needs a token", s == 401, s)

# The repo keys are the crate's, recomputed once by the migration.
check("the shared-url-keys data migration ran", psql("SELECT done_at IS NOT NULL FROM data_migrations WHERE name = 'shared-url-keys'") == "t")
check("local repos' stored keys are the crate's (file://...)",
      psql("SELECT count(*) FROM source_pins WHERE url LIKE 'file://%' AND url_norm NOT LIKE 'file://%'") == "0")

# The pin lookup: in request order, by the shared key (a respelled URL is the same repo).
carpetx_url = REPOS + "/carpetx.git"
respelled = REPOS.replace("file://", "file://localhost", 1) + "/carpetx/"
s, r, _ = api("POST", "/lookup", {"pins": [
    {"url": carpetx_url, "commit": v110},
    {"url": respelled, "commit": unrel},
    {"url": carpetx_url, "commit": "0" * 40},
    {"url": REPOS + "/nobody-here.git", "commit": v110}],
    "downloads": [{"url": "https://example.org/never.tar.gz", "sha256": "0" * 64}]})
pins = r.get("pins") or [{}] * 4
check("the lookup answers every pin, in request order", s == 200 and [p.get("commit") for p in pins] == [v110, unrel, "0" * 40, v110], r)
check("a commit a version froze is that version", pins[0].get("package") == "max/carpetx" and pins[0].get("version") == "1.1.0"
      and pins[0].get("commit-known") is True and "review" not in pins[0], pins[0])
check("a respelled URL is the same repo; a commit no version froze has no version but is known",
      pins[1].get("package") == "max/carpetx" and pins[1].get("version") is None and pins[1].get("commit-known") is True, pins[1])
# Within a minute of the mirror's last update (the refresh window) a miss can't tell, since the
# commit may have been pushed since: null. After the window, the lookup updates and a miss is a no.
if pins[2].get("commit-known") is None:
    check("a commit the mirror lacks, within the refresh window, can't tell yet", pins[2].get("package") == "max/carpetx", pins[2])
    time.sleep(61)
    _, again, _ = api("POST", "/lookup", {"pins": [{"url": carpetx_url, "commit": "0" * 40}]})
    pins[2] = (again.get("pins") or [{}])[0]
check("a commit the repo doesn't have is not known", pins[2].get("package") == "max/carpetx" and pins[2].get("commit-known") is False, pins[2])
check("a repo no package has: no package, nothing known", pins[3].get("package") is None and pins[3].get("commit-known") is None, pins[3])
check("a download never submitted has no review and no verification", (r.get("downloads") or [{}])[0].get("review", "x") is None
      and "verification" not in (r.get("downloads") or [{}])[0], r.get("downloads"))
s, r, _ = api("POST", "/lookup", {"pins": [{"url": carpetx_url, "commit": v110[:12]}]})
check("the lookup takes full commit ids only", s == 400 and r["error"]["code"] == "bad-request", r)

# Providers: the thorns that meet one CCL requirement, in each package's newest version.
s, r, _ = api("GET", "/providers?thorn=arith")
check("providers finds a thorn by name, case-insensitively",
      s == 200 and any(p["package"] == "max/carpetx" and p["thorn"] == "Arith" for p in r.get("providers", [])), r)
for q in ["", "?thorn=Arith&implements=Driver", "?capability=a%26b"]:
    s, _, _ = api("GET", "/providers" + q)
    check(f"providers{q or ' with nothing'} is a 400", s == 400, s)

# Reviewed downloads: fetched once, checked, reviewed by an admin; a sim pinning one waits for it.
css = urllib.request.urlopen(BASE + "/static/app.css").read()
css_sha = hashlib.sha256(css).hexdigest()
css_url = "http://127.0.0.1:8000/static/app.css"  # as the server reaches itself
dl_section = f"\n!TARGET = $ROOT/dl\n!TYPE = http\n!URL = {css_url}\n!CHECKSUM_SHA256 = {css_sha}\n!CHECKOUT = app.css\n"
q3 = "'" * 3
dlsim = pin_sim("dlsim", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged)])
dlsim = dlsim.replace(q3 + "\n\n[parfile]", dl_section + q3 + "\n\n[parfile]", 1) + f'\n[[repo]]\nname = "app.css"\nurl = "{css_url}"\nsha256 = "{css_sha}"\n'
s, body, _ = anon.req("POST", "/api/v1/sims/max/dlsim", raw=dlsim.encode(), headers=MAXAUTH)
check("a sim pinning a download nobody submitted is refused, naming the command",
      s == 400 and f"cactup download submit {css_url}" in body and "hasn't been reviewed" in body, f"{s} {body[:400]}")
bob.get("/settings")
_, btext, _ = bob.post("/settings/tokens", {"name": "smoke-bob", "days": "30"})
BOB = {"Authorization": "Bearer " + re.search(r"(cactarium_[A-Za-z0-9_-]+)", btext).group(1)}
def download_state(did):
    """fetch|review|fetch_error of a submitted download."""
    return psql(f"SELECT fetch_state || '|' || review || '|' || COALESCE(fetch_error, '') FROM downloads WHERE id = {int(did or 0)}")
def until_fetched(did):
    st = ""
    for _ in range(120):
        st = download_state(did)
        if not st.startswith("fetching|"):
            break
        time.sleep(0.5)
    return st
s, r, _ = api("POST", "/downloads", {"url": css_url, "sha256": "0" * 64}, BOB)
bad_id = r.get("id")
check("a submission is answered at once, pending", s == 200 and r.get("review") == "pending" and bad_id, r)
st = until_fetched(bad_id)
check("its fetch in the background finds another sha256, and fails saying so",
      st.startswith("failed|pending|") and f"the file's sha256 is {css_sha}, not {'0' * 64}" in st, st)
text = page(maxv, "/admin/downloads", contains="fetch failed")
check("the admin page shows the failed fetch and why, with no decision to make",
      css_sha in text and f'action="/admin/downloads/{bad_id}"' not in text)
s, _, _ = maxv.post(f"/admin/downloads/{bad_id}", {"decision": "approve"})
check("a download not verified can't be decided", s == 409, s)
s, r, _ = api("POST", "/downloads", {"url": css_url, "sha256": "0" * 64}, BOB)
check("submitting a failed one again tries it again, the 409 saying why the last try failed",
      s == 409 and r.get("id") == bad_id and r.get("review") == "pending" and "the file's sha256 is" in r["error"]["message"]
      and "being verified again now" in r["error"]["message"], r)
check("and it fails again", until_fetched(bad_id).startswith("failed|"))
s, r, _ = api("POST", "/downloads", {"url": css_url, "sha256": "0" * 64}, MAXAUTH)
check("an admin retries bob's failed download", s == 409 and r.get("id") == bad_id, r)
check("the row keeps its submitter and note, and the retry is recorded as the admin's",
      psql(f"SELECT s.username FROM downloads d JOIN users s ON s.id = d.submitter WHERE d.id = {bad_id}") == "bob"
      and psql(f"SELECT count(*) FROM audit_log a JOIN users u ON u.id = a.actor WHERE a.action = 'download.retry' AND u.username = 'max' AND a.details->>'id' = '{bad_id}'") == "1")
check("which fails once more", until_fetched(bad_id).startswith("failed|pending|"))
s, r, _ = api("POST", "/lookup", {"downloads": [{"url": css_url, "sha256": "0" * 64}]})
d0 = (r.get("downloads") or [{}])[0]
check("the lookup says a failed download's verification failed, and why",
      s == 200 and d0.get("review") == "pending" and d0.get("verification") == "failed" and "the file's sha256 is" in (d0.get("reason") or ""), d0)
s, r, _ = api("POST", "/downloads", {"url": "file:///etc/hostname", "sha256": css_sha}, BOB)
check("a URL no fetch could read is refused at once", s == 400 and "https://" in r["error"]["message"], r)
s, r, _ = api("POST", "/downloads", {"url": css_url, "sha256": css_sha, "note": "the site's stylesheet"}, BOB)
did = r.get("id")
check("bob submits a download: pending", s == 200 and r.get("review") == "pending" and did, r)
s, r, _ = api("POST", "/downloads", {"url": css_url, "sha256": css_sha}, BOB)
check("submitting it again is a 409 that carries its review and where verification stands",
      s == 409 and r.get("id") == did and r.get("review") == "pending" and r["error"]["code"] == "conflict" and "verified" in r["error"]["message"], r)
check("its fetch verifies it, still pending review", until_fetched(did) == "ok|pending|", download_state(did))
s, r, _ = api("POST", "/lookup", {"pins": [], "downloads": [{"url": css_url, "sha256": css_sha}]})
check("the lookup says it is pending, verified, with no reason", s == 200 and r["downloads"][0]["review"] == "pending"
      and r["downloads"][0].get("verification") == "ok" and "reason" not in r["downloads"][0] and r["pins"] == [], r)
s, body, _ = anon.req("POST", "/api/v1/sims/max/dlsim", raw=dlsim.encode(), headers=MAXAUTH)
check("a sim pinning a download that isn't approved is refused, naming the command",
      s == 400 and f"cactup download submit {css_url}" in body and "awaits review" in body, f"{s} {body[:400]}")
s, body, _ = anon.req("POST", "/api/v1/sims/max/dlsim", raw=dlsim.replace(css_sha, "0" * 64).encode(), headers=MAXAUTH)
check("a sim pinning a download the server couldn't verify says why",
      s == 400 and f"the server couldn't verify {css_url}" in body and "the file's sha256 is" in body, f"{s} {body[:400]}")
page(bob, "/admin/downloads", expect=403)
text = page(maxv, "/admin/downloads", contains=css_url)
s, _, _ = maxv.post(f"/admin/downloads/{did}", {"decision": "approve", "note": "ours"})
check("an admin approves the download", s == 303, s)
s, _, _ = maxv.post(f"/admin/downloads/{did}", {"decision": "reject"})
check("a decided download stays decided", s == 409, s)
s, r, _ = api("POST", "/lookup", {"downloads": [{"url": css_url, "sha256": css_sha}]})
check("the lookup says it is approved", r.get("downloads", [{}])[0].get("review") == "approved", r)
s, body, _ = anon.req("POST", "/api/v1/sims/max/dlsim", raw=dlsim.encode(), headers=MAXAUTH)
check("then the sim is published", s == 200 and '"max/dlsim@1.0.0"' in body, f"{s} {body[:400]}")
# Its pins are labeled with the versions that froze their commits; the download carries none.
s, stored, _ = anon.get("/api/v1/sims/max/dlsim/1.0.0/download")
check("a sim stored now labels each pin with its package version", 'cactarium = "max/pinpkg@1.0.0"' in stored
      and stored.count("cactarium = ") == 2 and stored.startswith("format = 1"), stored[-600:])
s, _, hdrs = anon.get("/api/v1/sims/max/dlsim/1.0.0/download")
check("served with the stored file's own sha256", hdrs.get("x-sha256") == hashlib.sha256(stored.encode()).hexdigest(), hdrs.get("x-sha256"))

# Stack releases' pins are labeled when served; the stored release doesn't change.
lab_th = (f"!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n\n!TARGET = $ROOT/arrangements\n!TYPE = git\n!URL = {REPOS}/pinpkg.git\n"
          f"!REPO_PATH = $2\n!REPO_COMMIT = {ptagged}\n!CHECKOUT =\nPinArr/PinArrThorn\n")
maxv.get("/new/stack")
s, text, _ = maxv.post("/new/stack", {"definition": 'format = 1\n\n[stack]\nname = "labeled"\nthornlist = "labeled.th"\n', "thornlist": lab_th, "version": "0.1.0"})
check("publish a stack pinning a package version's commit", s == 303, text[text.find("alert"):][:300])
s, body, _ = anon.get("/api/v1/stacks/max/labeled/releases/0.1.0")
rp = json.loads(body)["repo"] if s == 200 else [{}]
check("a stack release's pin is labeled when served", rp[0].get("cactarium") == "max/pinpkg@1.0.0", body[:400])
check("and the stored release isn't rewritten",
      psql("SELECT count(*) FROM stack_releases s JOIN versions v ON v.id = s.version_id JOIN entries e ON e.id = v.entry_id WHERE e.name = 'labeled' AND s.frozen LIKE '%max/pinpkg@%'") == "0")

# A stack's [[dependency]] is checked like a package's: it names a package with a version in range.
def dep_stack(target):
    maxv.get("/new/stack")
    d = f'format = 1\n\n[stack]\nname = "depstack"\nextends = ["et/et-stack@2026.5.0"]\n\n[[dependency]]\ntarget = "{target}"\n'
    return maxv.post("/new/stack", {"definition": d, "thornlist": "", "version": "0.1.0"})
s, text, _ = dep_stack("max/nosuchpkg")
check("a stack release whose dependency has no package version is refused", s == 200 and "no public version of that package" in text, text[text.find("alert"):][:300])
s, text, _ = dep_stack("et/et-stack")
check("and one whose dependency is a stack", s == 200 and "that is a stack" in text, text[text.find("alert"):][:300])
s, text, _ = dep_stack("max/pinpkg@^1")
check("one whose dependency has a version in range is released", s == 303, text[text.find("alert"):][:300])

# A stack whose thornlist has thorns in a !TYPE = ignore section is refused, as a sim is; the
# Einstein Toolkit's empty "Private thorns" placeholder is no such section.
def ign_stack(name, thornlist):
    maxv.get("/new/stack")
    d = f'format = 1\n\n[stack]\nname = "{name}"\nextends = ["et/et-stack@2026.5.0"]\n'
    return maxv.post("/new/stack", {"definition": d, "thornlist": thornlist, "version": "0.1.0"})
s, text, _ = ign_stack("ignstack", "!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n!DEFINE ARR = $ROOT/arrangements\n\n!TARGET = $ARR\n!TYPE = ignore\n!NAME = mine\n!CHECKOUT = Private/Secret\n")
check("a stack with thorns in a !TYPE = ignore section is refused, naming them",
      s == 200 and "!TYPE = ignore" in text and "Private/Secret (mine)" in text, text[text.find("alert"):][:300])
s, text, _ = ign_stack("placeholderstack", "!CRL_VERSION = 1.0\n!DEFINE ROOT = Cactus\n!DEFINE ARR = $ROOT/arrangements\n\n# Private thorns\n!TARGET = $ARR\n!TYPE = ignore\n!CHECKOUT =\n")
check("and one with only the empty placeholder is released", s == 303, text[text.find("alert"):][:300])

# Registering through the API: preview, a stale fingerprint, confirm, nothing to add.
_, arbare, _, _ = tiny_package("apireg", "bob", "ApiArr")
APIREG = REPOS + "/apireg.git"
s, r, _ = api("POST", "/repos", {"url": APIREG, "dry-run": True}, BOB)
e = (r.get("entries") or [{}])[0]
check("a dry run previews the registration, with a fingerprint",
      s == 200 and e.get("status") == "new" and e.get("slug") == "bob/apireg" and e.get("review") == "pending" and r.get("expect"), r)
check("and registers nothing", page(anon, "/bob/apireg", expect=404) is not None)
git("apireg", "tag", "v1.1.0", "master")  # a newer release since the preview
s, r, _ = api("POST", "/repos", {"url": APIREG, "expect": r.get("expect", "")}, BOB)
check("a fingerprint the repo moved past is a 409", s == 409 and r["error"]["code"] == "conflict", r)
s, r, _ = api("POST", "/repos", {"url": APIREG, "expect": "garbage"}, BOB)
check("an expect no dry run gave is a 400", s == 400, r)
s, r, _ = api("POST", "/repos", {"url": APIREG, "dry-run": True}, BOB)
s, r, _ = api("POST", "/repos", {"url": APIREG, "expect": r.get("expect", "")}, BOB)
e = (r.get("entries") or [{}])[0]
check("registering with a fresh fingerprint registers it, with its page and its first versions",
      s == 200 and e.get("status") == "new" and e.get("slug") == "bob/apireg" and e.get("url", "").endswith("/bob/apireg")
      and e.get("version") == "1.1.0" and e.get("new-versions") == 2, r)
s, r, _ = api("POST", "/repos", {"url": APIREG}, BOB)
check("a repo with nothing to add answers 200, every entry existing",
      s == 200 and r.get("entries") and all(x["status"] == "existing" for x in r["entries"]) and not r.get("expect"), r)
for dry in (True, False):
    s, r, _ = api("POST", "/repos", {"url": APIREG, "only": ["apireg"], "dry-run": dry}, BOB)
    check(f"only naming a registered entry answers 200, existing ({'dry run' if dry else 'register'})",
          s == 200 and [(x["slug"], x["status"]) for x in r.get("entries", [])] == [("bob/apireg", "existing")] and not r.get("expect"), r)
s, r, _ = api("POST", "/repos", {"url": APIREG, "only": ["nope"], "dry-run": True}, BOB)
check("only naming no entry is a 400 that lists those there are", s == 400 and "apireg" in r["error"]["message"], r)

# A dependency on a package awaiting review waits; once approved, the version is read.
M = new_tree("m17")
thorn_at(M, "MsArr")
write(M, "cactarium.toml", package_toml("m17", "MsArr", '\n[[dependency]]\ntarget = "bob/apireg"\nneeds = ["ApiArrThorn"]\n'))
commit_tag(M, "m17 1.0", "v1.0.0")
mbare = publish_tree(M, "m17")
s, r, _ = api("POST", "/repos", {"url": REPOS + "/m17.git"}, MAXAUTH)
e = (r.get("entries") or [{}])[0]
check("a package depending on one awaiting review registers, and its first version waits",
      s == 200 and e.get("status") == "new" and e.get("new-versions") == 0 and any("no public version of that package" in w for w in e.get("warnings", [])), r)
check("its version isn't frozen", not has_version(maxv, "max/m17", "1.0.0"))
check("approve bob's package", decide("bob/apireg", "approve") == 303)
ok, out = cli_sync("max/m17")
check("once it is approved, the waiting version is read", ok and has_version(anon, "max/m17", "1.0.0"), out[-300:])
# A dependency whose version in range awaits review waits for that review.
git("apireg", "tag", "v1.2.0", "master")
cli_sync("bob/apireg")
write(M, "cactarium.toml", package_toml("m17", "MsArr", '\n[[dependency]]\ntarget = "bob/apireg@^1.2"\nneeds = ["ApiArrThorn"]\n'))
commit_tag(M, "m17 1.1", "v1.1.0")
push_all(M, mbare)
ok, out = cli_sync("max/m17")
check("a dependency whose version in range awaits review makes the version wait",
      not ok and "newest version of bob/apireg in its range awaits review" in out and not has_version(maxv, "max/m17", "1.1.0"), out[-300:])
# Every read honors the header: the entry, and the lookup, which names the newest version that froze a commit.
s, r, hdrs = api("GET", "/entries/bob/apireg")
check("an entry's versions leave out what awaits review", s == 200 and "1.2.0" not in r.get("versions", []) and "x-cactarium-unreviewed" not in hdrs, r)
s, r, hdrs = api("GET", "/entries/bob/apireg", headers={**REV, **MAXAUTH})
check("an admin who asks sees it, marked", s == 200 and "1.2.0" in r.get("versions", []) and hdrs.get("x-cactarium-unreviewed") == "true", r)
c12 = git("apireg", "rev-parse", "v1.2.0^{commit}")
s, r, hdrs = api("POST", "/lookup", {"pins": [{"url": APIREG, "commit": c12}]})
check("the lookup names an approved version for everyone", r["pins"][0].get("version") == "1.1.0" and "review" not in r["pins"][0], r)
s, r, hdrs = api("POST", "/lookup", {"pins": [{"url": APIREG, "commit": c12}]}, {**REV, **MAXAUTH})
check("and the version awaiting review for an admin who asks, marked",
      r["pins"][0].get("version") == "1.2.0" and r["pins"][0].get("review") == "pending" and hdrs.get("x-cactarium-unreviewed") == "true", r)
s, r, _ = api("GET", "/providers?thorn=ApiArrThorn", headers={**REV, **MAXAUTH})
check("providers serve the newest version awaiting review to an admin who asks",
      any(p["package"] == "bob/apireg" and p["version"] == "1.2.0" and p.get("review") == "pending" for p in r.get("providers", [])), r)
check("approve the release", decide("bob/apireg@1.2.0", "approve") == 303)
ok, out = cli_sync("max/m17")
check("once reviewed, the waiting version is read", ok and has_version(anon, "max/m17", "1.1.0"), out[-300:])

# A tip read now counts only what its requester could be served: a dependency on a package awaiting
# its first review is no version to an anonymous reader, and the answer doesn't name it.
_, _, _, _ = tiny_package("hidtgt", "bob", "HidArr")
ok, out = cli("register", "bob", REPOS + "/hidtgt.git")
check("bob registers a package awaiting review", ok and "pending" in out, out[-300:])
T = new_tree("tipuser")
thorn_at(T, "TuArr")
write(T, "cactarium.toml", package_toml("tipuser", "TuArr"))
commit_tag(T, "tipuser 1.0", "v1.0.0")
tbare = publish_tree(T, "tipuser")
ok, out = cli("register", "max", REPOS + "/tipuser.git")
check("max registers a package", ok, out[-300:])
write(T, "cactarium.toml", package_toml("tipuser", "TuArr", '\n[[dependency]]\ntarget = "bob/hidtgt"\nneeds = ["HidArrThorn"]\n'))
commit_tag(T, "depends on a package awaiting review")
push_all(T, tbare)
s, r, _ = api("GET", "/packages/max/tipuser/versions/head")
msg = r.get("error", {}).get("message", "")
check("an anonymous tip read doesn't count a package awaiting review, nor name its versions",
      s == 400 and "no public version of that package" in msg and "1.0.0" not in msg and "HidArrThorn, which" not in msg, r)
s, r, _ = api("GET", "/packages/max/tipuser/versions/head", headers={**REV, **MAXAUTH})
check("an admin who asks reads the tip against it", s == 200 and r.get("version") == "head", r)

# A sim repo's tags: an input whose download nobody submitted waits; one pinning a rejected download
# freezes invalid, and once an admin reopens and approves it, reread reads the tag again.
svg = urllib.request.urlopen(BASE + "/static/cactus.svg").read()
svg_sha, svg_url = hashlib.sha256(svg).hexdigest(), "http://127.0.0.1:8000/static/cactus.svg"
js = urllib.request.urlopen(BASE + "/static/app.js").read()
js_sha, js_url = hashlib.sha256(js).hexdigest(), "http://127.0.0.1:8000/static/app.js"
def input_sim(url, sha):
    plain = pin_sim("dlrepo", [("pinpkg", "PinArr", REPOS + "/pinpkg.git", ptagged)])
    return plain if url is None else plain + f'\n[[input]]\nknob = "data"\ndescription = "data"\nurl = "{url}"\nsha256 = "{sha}"\n'
D = new_tree("dlrepo")
write(D, "cactarium-sim.toml", 'format = 1\n\n[sim]\nname = "dlrepo"\nowners = ["max"]\nfile = "run.sim"\n')
write(D, "run.sim", input_sim(None, None))
commit_tag(D, "dlrepo 1.0", "v1.0.0")
dbare = publish_tree(D, "dlrepo")
ok, out = cli("register", "max", REPOS + "/dlrepo.git")
check("register a sim repo", ok and has_version(anon, "max/dlrepo", "1.0.0"), out[-300:])
s, r, _ = api("POST", "/downloads", {"url": svg_url, "sha256": svg_sha}, BOB)
sid = r.get("id")
check("bob submits another download, verified", s == 200 and until_fetched(sid) == "ok|pending|", download_state(sid))
s, _, _ = maxv.post(f"/admin/downloads/{sid}", {"decision": "reject", "note": "not data"})
check("an admin rejects it", s == 303 and download_state(sid).startswith("ok|rejected"), download_state(sid))
write(D, "run.sim", input_sim(svg_url, svg_sha))
commit_tag(D, "an input whose download was rejected", "v1.1.0")
push_all(D, dbare)
ok, out = cli_sync("max/dlrepo")
check("a tag whose input's download was rejected freezes invalid",
      psql("SELECT state FROM versions v JOIN entries e ON e.id = v.entry_id WHERE e.name = 'dlrepo' AND v.version = '1.1.0'") == "invalid", out[-300:])
write(D, "run.sim", input_sim(js_url, js_sha))
commit_tag(D, "an input whose download nobody submitted", "v1.2.0")
push_all(D, dbare)
ok, out = cli_sync("max/dlrepo")
check("a tag whose input's download nobody submitted waits, naming the command",
      not ok and f"cactup download submit {js_url}" in out and not has_version(maxv, "max/dlrepo", "1.2.0"), out[-300:])
s, _, _ = maxv.post(f"/admin/downloads/{sid}", {"decision": "reopen"})
check("an admin reopens the rejected download", s == 303 and download_state(sid).startswith("ok|pending"), download_state(sid))
check("the reopen is in the audit log", psql(f"SELECT count(*) FROM audit_log WHERE action = 'download.reopen' AND details->>'id' = '{sid}'") == "1")
s, _, _ = maxv.post(f"/admin/downloads/{sid}", {"decision": "approve"})
check("and approves it", s == 303 and download_state(sid).startswith("ok|approved"), download_state(sid))
ok, out = cli("reread", "max", "max/dlrepo", "1.1.0")
check("reread reads the invalid tag again: valid now", ok and "reads cleanly now" in out and has_version(anon, "max/dlrepo", "1.1.0")
      and psql("SELECT state FROM versions v JOIN entries e ON e.id = v.entry_id WHERE e.name = 'dlrepo' AND v.version = '1.1.0'") == "ok", out[-300:])

# An admin approves a download without the server fetching it: on the admin page, and from the CLI.
huge, huge_sha = "https://example.invalid/huge.tar.gz", "ab" * 32
maxv.get("/admin/downloads")
s, _, _ = maxv.post("/admin/downloads/vouch", {"url": huge, "sha256": huge_sha, "note": "40 GB, from the paper's site"})
check("an admin approves a download without fetching it", s == 303
      and psql(f"SELECT fetch_state || '|' || review || '|' || COALESCE(size::text, 'unknown') FROM downloads WHERE url = '{huge}'") == "vouched|approved|unknown")
check("the audit log says it wasn't verified",
      psql(f"SELECT details->>'verified' FROM audit_log WHERE action = 'download.vouch' AND target = '{huge}'") == "false")
page(maxv, "/admin/downloads", contains="approved without fetching")
s, r, _ = api("POST", "/lookup", {"downloads": [{"url": huge, "sha256": huge_sha}]})
check("the lookup says it is approved", r.get("downloads", [{}])[0].get("review") == "approved", r)
s, _, _ = maxv.post("/admin/downloads/vouch", {"url": huge, "sha256": huge_sha})
check("one approved already can't be vouched again", s == 409, s)
ok, out = cli("download", "approve", "max", css_url, "0" * 64, "--note", "vouched from the CLI")
check("the CLI approves a download whose fetch failed, without fetching it", ok and download_state(bad_id).startswith("vouched|approved"), out[-300:])
ok, out = cli("download", "approve", "bob", "https://example.invalid/x.tar.gz", huge_sha)
check("only an admin vouches", not ok and "not an admin" in out, out[-300:])

# A restart: a repo key a previous server left stale is recomputed, and a download left being
# fetched is fetched again.
psql("UPDATE source_pins SET url_norm = 'stale' WHERE ctid = (SELECT ctid FROM source_pins WHERE url LIKE 'file://%' LIMIT 1)")
jid = psql(f"INSERT INTO downloads (url, sha256, submitter) VALUES ('{js_url}', '{js_sha}', (SELECT id FROM users WHERE username = 'bob')) RETURNING id").split()[0]
compose("restart", "app")
for _ in range(120):
    try:
        if urllib.request.urlopen(BASE + "/").status == 200:
            break
    except Exception:
        pass
    time.sleep(0.5)
check("a stale repo key is recomputed at startup", psql("SELECT count(*) FROM source_pins WHERE url_norm = 'stale'") == "0")
check("a download left being fetched is fetched again at startup", until_fetched(jid) == "ok|pending|", download_state(jid))
s, _, _ = maxv.post(f"/admin/downloads/{jid}", {"decision": "approve"})
ok, out = cli_sync("max/dlrepo")
check("once its download is approved, the waiting tag is read", ok and has_version(anon, "max/dlrepo", "1.2.0"), out[-300:])

# Readings at a full commit already cached don't count against the per-minute limit on reads made
# now (the restart above emptied the limiter); tips still do, and a 429 says when to retry.
codes = [anon.get(f"/api/v1/packages/max/carpetx/versions/{unrel}")[0] for _ in range(16)]
check("a cached reading at a full commit is answered past the per-minute limit", codes == [200] * 16, codes)
answers = [anon.get("/api/v1/packages/max/carpetx/versions/head") for _ in range(14)]
codes = [a[0] for a in answers]
retry = answers[-1][2].get("Retry-After") or answers[-1][2].get("retry-after")
check("tips still count, and a 429 says when to try again", codes[0] == 200 and codes[-1] == 429 and retry and 1 <= int(retry) <= 60, f"{codes} {retry}")


# ---------------------------------------------------------------------------------------------
# POST /packages/read: many packages, each at a full commit, each answered as
# versions/{commit} answers it, read from the repos' kept mirrors.
import os

def relaunch(**knobs):
    """The app container made anew (an empty limiter and reading cache; the mirrors are a volume
    and stay), with the dev-only knobs given (CACTARIUM_TIP_LIMIT, CACTARIUM_READ_NETWORK_SLOTS)
    and the others unset."""
    here = os.path.dirname(os.path.abspath(__file__))
    env = {k: v for k, v in os.environ.items() if k not in ("CACTARIUM_TIP_LIMIT", "CACTARIUM_READ_NETWORK_SLOTS")}
    env.update({k: str(v) for k, v in knobs.items()})
    subprocess.run(["docker", "compose", "--project-directory", here, "-f", here + "/compose.yaml", "-f", here + "/compose.dev.yaml",
                    "up", "-d", "--no-deps", "--force-recreate", "app"], env=env, check=True, capture_output=True)
    for _ in range(240):
        try:
            if urllib.request.urlopen(BASE + "/").status == 200:
                return
        except Exception:
            pass
        time.sleep(0.5)
    sys.exit("the app didn't come back")

def batch(pairs, headers=None):
    return api("POST", "/packages/read", {"items": [{"package": p, "commit": c} for p, c in pairs]}, headers=headers)

def single(slug, commit, headers=None):
    s, body, hdrs = anon.get(f"/api/v1/packages/{slug}/versions/{commit}", headers=headers)
    return s, json.loads(body), hdrs

def unstamped(v):
    """A reading's PackageVersion without its `published` time (a reading made now is stamped when
    answered)."""
    v = json.loads(json.dumps(v))
    if v and v.get("version") == v.get("commit"):
        v.pop("published", None)
    return v

def answers_alike(one, item):
    """Whether a batch item says exactly what the single read said: the same PackageVersion (and
    headers), or the same error code and message."""
    s, body, hdrs = one
    if s == 200:
        return (item.get("status") == "ok" and unstamped(item.get("version")) == unstamped(body)
                and item.get("untrusted") == (hdrs.get("x-cactarium-untrusted") == "true")
                and item.get("unreviewed") == (hdrs.get("x-cactarium-unreviewed") == "true"))
    err = body.get("error", {})
    return (item.get("status") == err.get("code") and item.get("error") == err.get("message")
            and "version" not in item and not item.get("untrusted") and not item.get("unreviewed"))

relaunch()
# The whole request is refused when it asks wrongly; such a refusal doesn't count.
s, r, _ = batch([("max/carpetx", f"{i:040x}") for i in range(201)])
check("a batch read of 201 items is 400", s == 400 and r.get("error", {}).get("code") == "bad-request" and "at most 200" in r["error"]["message"], r)
s, r, _ = batch([("max/carpetx", unrel), ("max/carpetx", unrel)])
check("a batch read asking a pair twice is 400", s == 400 and "asked twice" in r.get("error", {}).get("message", ""), r)
s, r, _ = batch([("max/carpetx", unrel[:12])])
check("a batch read with an abbreviated commit is 400", s == 400 and "full lowercase commit id" in r.get("error", {}).get("message", ""), r)
s, r, _ = batch([("max/carpetx/CarpetX", unrel)])
check("a batch read names packages by owner/name only", s == 400, r)
# A request that reads something now counts once against the per-minute limit on reads made now,
# however many items it has (a commit the repo lacks is read, and fails, every time): 12 pass, the
# 13th is refused whole (with Retry-After), and so is a single read made now.
codes = [batch([("max/carpetx", v110), ("max/carpetx", unrel), ("max/carpetx", "ab" * 20)]) for _ in range(13)]
retry = codes[-1][2].get("Retry-After") or codes[-1][2].get("retry-after")
check("each batch read counts once against the limit on reads made now, and a 429 says when to retry",
      [c[0] for c in codes] == [200] * 12 + [429] and codes[-1][1].get("error", {}).get("code") == "rate-limited"
      and retry and 1 <= int(retry) <= 60, [(c[0], c[1].get("error")) for c in codes])
s, _, _ = anon.get("/api/v1/packages/max/carpetx/versions/head")
check("the same limit as single reads made now", s == 429, s)

relaunch()
# One that reads nothing now (versions, cached readings, an empty one) doesn't count, as a single
# read of a cached full commit doesn't.
s, r, _ = batch([("max/carpetx", unrel)])
codes = [batch(c)[0] for c in [[("max/carpetx", unrel), ("max/carpetx", v110), ("nobody/nothing", unrel)]] * 14 + [[]] * 2]
s2, body, _ = anon.get("/api/v1/packages/max/carpetx/versions/head")
check("batches that read nothing now don't count against the limit",
      s == 200 and r["items"][0]["status"] == "ok" and codes == [200] * 16 and s2 == 200, f"{s} {codes} {s2}")
s, r, _ = api("POST", "/packages/read", {})
check("an empty batch answers no items", s == 200 and r == {"items": []}, f"{s} {r}")
relaunch()
pairs = [("max/carpetx", unrel), ("max/carpetx", v110), ("et/fakelib", fold), ("et/fakelib", fv),
         ("max/carpetx", "ab" * 20), ("nobody/nothing", unrel), ("max/carpetx-mp", unrel)]
s, r, _ = batch(pairs)
items = r.get("items", [])
check("a batch read answers every pair, in request order",
      s == 200 and [(i["package"], i["commit"]) for i in items] == pairs, f"{s} {str(r)[:300]}")
by = dict(zip(pairs, items)) if s == 200 else {}
one = single("max/carpetx", unrel)
check("an unfrozen commit is ok, read now: exactly the single read's answer (from the shared cache)",
      by[("max/carpetx", unrel)]["status"] == "ok" and by[("max/carpetx", unrel)]["version"]["version"] == unrel
      and by[("max/carpetx", unrel)]["untrusted"] is False and answers_alike(one, by[("max/carpetx", unrel)]), f"{by.get(('max/carpetx', unrel))} {one[:2]}")
one = single("max/carpetx", v110)
check("a version's commit answers as that version, as the single read does",
      by[("max/carpetx", v110)]["version"]["version"] == "1.1.0" and answers_alike(one, by[("max/carpetx", v110)]), by.get(("max/carpetx", v110)))
one = single("et/fakelib", fold)
check("an untrusted package's unfrozen commit is forbidden, saying what the single read says",
      by[("et/fakelib", fold)]["status"] == "forbidden" and one[0] == 403 and answers_alike(one, by[("et/fakelib", fold)]), by.get(("et/fakelib", fold)))
check("an untrusted package's version commit is still that version", by[("et/fakelib", fv)]["version"]["version"] == "2026.5.0",
      by.get(("et/fakelib", fv)))
one = single("max/carpetx", "ab" * 20)
check("a commit the repo doesn't have is not-found, asking whether it is pushed",
      by[("max/carpetx", "ab" * 20)]["status"] == "not-found" and "is it pushed?" in by[("max/carpetx", "ab" * 20)]["error"]
      and answers_alike(one, by[("max/carpetx", "ab" * 20)]), f"{by.get(('max/carpetx', 'ab' * 20))} {one[:2]}")
one = single("nobody/nothing", unrel)
check("an unknown package is not-found", by[("nobody/nothing", unrel)]["status"] == "not-found" and answers_alike(one, by[("nobody/nothing", unrel)]),
      by.get(("nobody/nothing", unrel)))
one = single("max/carpetx-mp", unrel)
check("a stack is no package: not-found, as for the single read", by[("max/carpetx-mp", unrel)]["status"] == "not-found"
      and answers_alike(one, by[("max/carpetx-mp", unrel)]), by.get(("max/carpetx-mp", unrel)))

in_progress_wrong = []  # not-read items whose in-progress disagrees with their message

def batch_until_read(pairs, tries=40, headers=None):
    """A batch read asked again (as a client does) while items are still being read: the final
    answer for each pair, in order."""
    final, pending = {}, list(pairs)
    for _ in range(tries):
        if not pending:
            break
        s, r, _ = batch(pending, headers=headers)
        if s != 200:
            return s, r
        later = []
        for p, item in zip(pending, r["items"]):
            busy = item["status"] == "not-read" and any(w in item.get("error", "") for w in ("Still being read", "ran out of time", "too many packages"))
            if item["status"] == "not-read" and item["in-progress"] != ("Still being read" in item.get("error", "")):
                in_progress_wrong.append(item)
            if busy:
                later.append(p)
            else:
                final[p] = item
        pending = later
        if pending:
            time.sleep(1)
    return 200, {"items": [final.get(p, {"status": "never answered"}) for p in pairs]}

# Batch reads use the network only with a slot (16 across all requests): with none, a commit only
# a checkout can read is not read this time, saying so; with slots, it is read. Fresh commits of
# ten trusted packages' repos, under refs/pull/ (which mirrors never fetch, as for a forge's pull
# requests), so only a checkout reads them.
trusted = psql("""SELECT e.owner || '/' || e.name || ' ' || r.url FROM entries e JOIN entry_repos r ON r.entry_id = e.id
                  WHERE e.kind = 'package' AND e.visibility = 'public' AND r.url LIKE 'file://%'
                    AND (e.trusted OR EXISTS (SELECT 1 FROM users u WHERE u.username = e.owner AND NOT u.banned AND (u.trusted OR u.role <> 'user'))
                         OR EXISTS (SELECT 1 FROM orgs o WHERE o.name = e.owner AND o.trusted))
                  ORDER BY 1""").splitlines()
fresh, seen_repos = [], {}
for row in trusted:
    slug, url = row.split(" ", 1)
    path = url[len("file://"):]
    if path in seen_repos or not os.path.isdir(path):
        continue
    made = subprocess.run(["git", "-C", path, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit-tree", "HEAD^{tree}", "-p", "HEAD",
                           "-m", "a pull request"], capture_output=True, text=True)
    if made.returncode != 0:
        continue
    c = made.stdout.strip()
    subprocess.run(["git", "-C", path, "update-ref", "refs/pull/1/head", c], check=True)
    seen_repos[path] = c
    fresh.append((slug, c))
    if len(fresh) == 10:
        break
relaunch(CACTARIUM_READ_NETWORK_SLOTS=0)
s, r, _ = batch(fresh)
check("with no network slot free, what needs the network is not read this time, saying so",
      len(fresh) == 10 and s == 200 and all(i["status"] == "not-read" and "no slot was free" in i["error"] and "ask again" in i["error"] and i["in-progress"] is False for i in r["items"]),
      f"{len(fresh)} {str(r)[:400]}")
relaunch()
s, r = batch_until_read(fresh)
one = single(*fresh[0])
check("with slots, they are read (checked out: no branch of the mirrors has them), as the single read reads them",
      s == 200 and all(i["status"] not in ("not-read", "never answered") for i in r["items"]) and answers_alike(one, r["items"][0]), str(r)[:400])
for path in seen_repos:
    subprocess.run(["git", "-C", path, "update-ref", "-d", "refs/pull/1/head"], check=True)

# Every commit of every registered demo package repo: the batch read says exactly what the single
# read says (a fresh checkout), from a cold mirror, from a warm one (no network at all), and from
# the shared cache. The limits are raised for it (dev-only knobs), and the app made anew between
# the steps, which empties the cache.
pairs, paths = [], set()
for row in psql("SELECT e.owner || '/' || e.name || ' ' || r.url FROM entries e JOIN entry_repos r ON r.entry_id = e.id WHERE e.kind = 'package' ORDER BY 1").splitlines():
    slug, url = row.split(" ", 1)
    path = url[len("file://"):] if url.startswith("file://") else ""
    if not os.path.isdir(path):
        continue
    commits = subprocess.run(["git", "-C", path, "rev-list", "--all"], capture_output=True, text=True).stdout.split()
    pairs += [(slug, c) for c in commits]
    paths.add(path)
relaunch(CACTARIUM_TIP_LIMIT=100000, CACTARIUM_READ_NETWORK_SLOTS=16)
singles = {p: single(*p) for p in pairs}
def kind_of(p, one):
    """What a single read answered: a version (False), a reading made now (True), or an error code."""
    return (one[0], one[1]["version"] == p[1] if one[0] == 200 else one[1]["error"]["code"])
kinds = sorted({kind_of(p, o) for p, o in singles.items()}, key=str)
print(f"     {len(pairs)} (package, commit) pairs; single reads answered {kinds}")

def compare(what, knobs):
    relaunch(**knobs) if knobs is not None else None
    differ = []
    for start in range(0, len(pairs), 200):
        chunk = pairs[start:start + 200]
        s, r = batch_until_read(chunk)
        if s != 200:
            differ.append((chunk[0], s, str(r)[:200]))
            continue
        for p, item in zip(chunk, r["items"]):
            if answers_alike(singles[p], item):
                continue
            # The background sync may have frozen a version at the commit since the single read
            # (or the other way round): then the single read says something else now too.
            now = single(*p)
            if kind_of(p, now) != kind_of(p, singles[p]) and answers_alike(now, item):
                print(f"     {p[0]} at {p[1][:12]} changed since: {kind_of(p, singles[p])} -> {kind_of(p, now)}")
                singles[p] = now
                continue
            differ.append((p, singles[p][0], str(singles[p][1])[:300], str(item)[:300]))
    check(f"for all {len(pairs)} commits of the demo packages, the batch read is the single read's ({what})", pairs and not differ, differ[:3])

# Cold for real: the demo repos let clients filter (as forges do; without it a clone gets every
# file), and the mirrors (a cache) are deleted, so the batch reads clone them blobless and fetch
# the files each commit needs.
for path in paths:
    subprocess.run(["git", "-C", path, "config", "uploadpack.allowFilter", "true"], check=True)
compose("stop", "app")
compose("run", "--rm", "--no-deps", "--entrypoint", "sh", "app", "-c", "find /var/lib/cactarium/mirrors -mindepth 1 -delete")
compare("a cold mirror", dict(CACTARIUM_TIP_LIMIT=100000, CACTARIUM_READ_NETWORK_SLOTS=16))
log = compose("logs", "app")
fetched = len(re.findall(r"reading: fetching \d+ of \d+ files of [0-9a-f]+ that the mirror", log))
fallbacks = len(re.findall(r"not from the mirror", log))
print(f"     cold: {fetched} commits fetched missing files into their mirrors, {fallbacks} were checked out instead")
check("cold, the batch reads fetched the files their mirrors lacked", fetched > 0, log[-500:])
compare("a warm mirror, with no item allowed the network", dict(CACTARIUM_TIP_LIMIT=100000, CACTARIUM_READ_NETWORK_SLOTS=0))
compare("the shared cache", None)
relaunch()
check("in-progress is true exactly on not-read items still being read", not in_progress_wrong, in_progress_wrong[:3])

# ---------------------------------------------------------------------------------------------
# Shareable remotes: nothing published carries credentials or points where others can't fetch
# (the shared rule `cactup sim export` applies too). Messages say why, and never show the token.
for url, says in [("https://s3cret@github.com/x/y", "remove it"),
                  ("https://github.com/x/y?private_token=s3cret", "remove it"),
                  ("git@localhost:x/y.git", "its host couldn't be reached"),
                  ("s3://bucket/x", "not a URL others can fetch")]:
    s, r, _ = api("POST", "/repos", {"url": url, "dry-run": True}, BOB)
    msg = json.dumps(r)
    check(f"registering {url.replace('s3cret', '…')} is refused, saying why", s == 400 and says in msg and "s3cret" not in msg, f"{s} {msg[:300]}")
_, sim_text, _ = anon.get("/api/v1/sims/max/qc0-demo/1.0.0/download")
leaky = re.sub(r'(\[\[repo\]\][^\[]*?url = )"[^"]*"', r'\1"https://s3cret@github.com/max/qc0.git"', sim_text, count=1)
s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo?version=9.9.9", raw=leaky.encode(), headers=MAXAUTH)
check("a sim pinning a repo by a URL with a token is refused, the token not shown",
      leaky != sim_text and s == 400 and "remove it" in body and "s3cret" not in body, f"{s} {body[:300]}")
s, r, _ = api("POST", "/repos", {"url": "https://localhost/me/private.git", "dry-run": True}, BOB)
check("registering an https remote that can't be reached is refused, saying so",
      s == 400 and "can't be checked: its host couldn't be reached" in json.dumps(r), r)
silent = re.sub(r'(\[\[repo\]\][^\[]*?url = )"[^"]*"', r'\1"https://localhost/me/private.git"', sim_text, count=1)
s, body, _ = anon.req("POST", "/api/v1/sims/max/qc0-demo?version=9.9.8", raw=silent.encode(), headers=MAXAUTH)
check("a sim pinning a remote that can't be reached is refused, saying so",
      silent != sim_text and s == 400 and "its host couldn't be reached" in body, f"{s} {body[:300]}")
s, r, _ = api("POST", "/downloads", {"url": "https://u:s3cret@example.org/x.tgz", "sha256": "0" * 64}, BOB)
check("a download with a password in its URL is refused", s == 400 and "s3cret" not in json.dumps(r), r)
s, r, _ = api("POST", "/downloads", {"url": "https://gitlab.com/api/v4/x/archive?private_token=s3cret", "sha256": "0" * 64}, BOB)
check("a download with a token in its query is refused", s == 400 and "private_token` in its query" in json.dumps(r) and "s3cret" not in json.dumps(r), r)
ok, out = cli("check-urls")
check("check-urls finds every stored URL publishable", ok and "every stored URL is publishable" in out, out[-500:])
psql("INSERT INTO downloads (url, sha256) VALUES ('https://u:s3cret@example.org/leak.tgz', '" + "1" * 64 + "')")
ok, out = cli("check-urls")
check("check-urls lists a stored URL it would refuse, without its password",
      not ok and "download (pending)" in out and "s3cret" not in out, out[-500:])
psql("DELETE FROM downloads WHERE url = 'https://u:s3cret@example.org/leak.tgz'")

print()
if FAILED:
    print(f"{len(FAILED)} failed")
    sys.exit(1)
print("all passed")
