"""Run with python scripts/check_repo_toasts.py (Go and Playwright Chromium)."""
import json
import os
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import parse_qs

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
URL = "http://127.0.0.1:38971/?view=repo"
POLL = 'form[action="/api/poll/repo"] button'


def dashboard():
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        overlay = folder / "overlay.json"
        result = folder / "dashboard.html"
        overlay.write_text(json.dumps({"Replace": {
            str(ROOT / "internal/web/toast_fixture_test.go"):
                str(ROOT / "internal/web/testdata/toast_fixture.go")
        }}), encoding="utf-8")
        subprocess.run(["go", "test", "-overlay", str(overlay), "./internal/web",
                        "-run", "^TestToastFixture$", "-args", "-toast-output", str(result)],
                       cwd=ROOT, check=True)
        return result.read_text(encoding="utf-8")


CENTERS = """els => els.flatMap(el => {
  const r = el.getBoundingClientRect();
  const x = r.x + r.width/2, y = r.y + r.height/2;
  if (!r.height || r.top < 0 || r.bottom > innerHeight) return [];
  return [[x, y, el.contains(document.elementFromPoint(x,y))]];
})"""


def check(page, width, height, mode, posts):
    page.set_viewport_size({"width": width, "height": height})
    page.goto(URL, wait_until="domcontentloaded")
    posts.clear()
    search = page.locator("#alert-search")
    if mode != "reload":
        search.fill("draft")
    buttons = page.locator(POLL)
    expect(buttons).to_have_count(18)
    buttons.last.evaluate("b => b.scrollIntoView({block:'end'})")
    page.evaluate("() => { window.scrollTo(0,document.body.scrollHeight); document.body.scrollTop=document.body.scrollHeight }")
    button = buttons.last
    if mode == "middle":
        button = next(b for b in buttons.all() if b.evaluate(
            "b => {let r=b.getBoundingClientRect();return r.top>=0 && r.bottom<innerHeight/2}"))
    if mode == "key":
        button.focus()
        page.keyboard.press("Shift+Tab")
        page.keyboard.press("Tab")
        expect(button).to_be_focused()
    form = button.locator("..")
    expected = {k: [form.locator(f'[name={k}]').input_value()] for k in ("owner", "repo")}
    controls = page.locator("summary button, .repo-poll-warning")
    csv = button.locator("../..").locator("button[type=button]")
    cx, cy, csv_hit = csv.evaluate("b => (" + CENTERS + ")([b])[0]")
    assert csv_hit
    before = controls.evaluate_all(CENTERS)
    x, y, hit = button.evaluate("b => (" + CENTERS + ")([b])[0]")
    assert hit and all(c[2] for c in before)
    page.evaluate("""n => {
      stream.ready();
      for (let i=0; i<n; i++) stream.onmessage({data:JSON.stringify({
        message:'Synthetic log '.repeat(n===1 ? 1 : 110)
      })});
    }""", 1 if mode == "middle" else 2)
    page.locator(".toast").last.wait_for()
    page.evaluate("Promise.all(document.querySelector('#toast-container').getAnimations({subtree:true}).map(a => a.finished))")
    after = controls.evaluate_all(CENTERS)
    print(width, height, mode, round(x), round(y), flush=True)
    assert before == after, (before, after)
    if mode == "csv":
        csv.evaluate("b => b.addEventListener('click', () => window.csvClicked=true)")
        page.mouse.click(cx, cy)
        assert page.evaluate("window.csvClicked") and not posts
        return
    if mode in ("guard", "reload"):
        update = page.locator(".toast-btn").last
        if mode == "guard":
            update.click()
            expect(search).to_be_focused()
            expect(search).to_have_value("draft")
        else:
            position = page.evaluate("document.body.scrollTop + window.scrollY")
            with page.expect_navigation():
                update.click()
            page.wait_for_function("y => document.body.scrollTop + window.scrollY === y", arg=position)
        assert not posts
        return
    expect(button).to_have_accessible_description(page.locator("#" + button.get_attribute("aria-describedby")).inner_text())
    with page.expect_response(lambda r: r.request.method == "POST", timeout=3000):
        if mode == "key":
            expect(button).to_be_focused()
            page.keyboard.press("Enter")
        else:
            page.mouse.click(x, y)
    assert posts == [expected], posts


def check_history(page):
    page.set_viewport_size({"width": 360, "height": 740})
    page.goto(URL)
    row = page.locator(".cve-group").nth(8)
    row.locator("summary").click()
    link = row.locator("a.repo-link").first
    expect(link).to_be_visible()
    position = "window.scrollY + document.body.scrollTop"
    link.evaluate("a => a.scrollIntoView({block:'center', behavior:'instant'})")
    before = page.evaluate(position)
    assert before > 0
    link.click()
    page.wait_for_url("**/alerts/*")
    detail_url = page.url
    page.go_back()
    page.wait_for_function("window.persisted === false")
    expect(link).to_be_visible()
    back = page.evaluate(position)

    row.evaluate("r => r.scrollIntoView({block:'center', behavior:'instant'})")
    moved = page.evaluate(position)
    assert moved > 0 and moved != before
    page.reload()
    page.wait_for_function("window.persisted === false")
    reloaded = page.evaluate(position)
    print("history", before, back, "reload", moved, reloaded, flush=True)
    assert back == before and reloaded == moved
    assert page.evaluate("window.scrollY") == moved
    page.mouse.wheel(0, -250)
    page.wait_for_function("y => scrollY < y", arg=moved)
    manual = page.evaluate("scrollY")
    page.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    assert page.evaluate("scrollY") == manual

    # A fresh entry at the same URL must not inherit the earlier offset.
    page.goto(detail_url)
    page.goto(URL)
    assert page.evaluate(position) == 0
    page.locator(".finding-skip").focus()
    page.keyboard.press("Enter")
    page.wait_for_url(URL + "#main-content")
    expect(page.locator("#main-content")).to_be_in_viewport()
    assert page.evaluate("Math.abs(document.querySelector('#main-content').getBoundingClientRect().top) < 1")
    page.evaluate("sessionStorage.clear()")


def check_draft_history(page):
    # Rebuilding all row warnings can anchor the viewport to the next summary.
    page.set_viewport_size({"width": 320, "height": 200})
    page.goto(URL)
    search = page.locator("#alert-search")
    search.fill("draft")
    row = page.locator(".cve-group").nth(8)
    row.locator("summary").click()
    link = row.locator("a.repo-link").first
    link.evaluate("a => a.scrollIntoView({block:'center', behavior:'instant'})")
    notify = """() => {
      stream.ready();
      stream.onmessage({data:JSON.stringify({message:'Synthetic log '.repeat(110)})});
    }"""
    page.evaluate(notify)
    x, y, hit = link.evaluate("a => (" + CENTERS + ")([a])[0]")
    assert hit
    before = page.evaluate("scrollY")
    page.mouse.click(x, y)
    page.wait_for_url("**/alerts/*")
    detail = page.url
    page.go_back()
    page.wait_for_function("window.persisted === false")
    page.evaluate(notify)
    expect(search).to_have_value("draft")
    expect(page.locator(".toast-btn")).to_be_visible()
    page.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    back = page.evaluate("scrollY")
    page.mouse.click(x, y)
    assert before == back, (before, back)
    page.wait_for_url(detail)
    page.evaluate("sessionStorage.clear()")


def main():
    html = dashboard()
    posts = []

    def route(r):
        req = r.request
        if req.url == URL and req.method == "GET":
            r.fulfill(content_type="text/html;charset=utf-8", body=html)
        elif req.url.startswith(URL.split("?")[0] + "alerts/") and req.method == "GET":
            r.fulfill(content_type="text/html", body="<main>synthetic detail</main>")
        elif req.url == URL.split("?")[0] + "api/poll/repo" and req.method == "POST":
            posts.append(parse_qs(req.post_data))
            r.fulfill(status=204)
        else:
            r.abort()

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=os.getenv("TOAST_CHROMIUM"),
            args=["--disable-background-networking", "--disable-quic", "--no-proxy-server",
                  "--host-resolver-rules=MAP * ~NOTFOUND", "--disable-back-forward-cache"],
        )
        page = browser.new_page(service_workers="block", reduced_motion="reduce")
        page.set_default_timeout(4000)
        page.route("**/*", route)
        page.add_init_script("""
        window.addEventListener('pageshow', e => window.persisted = e.persisted);
        Object.defineProperty(navigator, 'clipboard', {value:{writeText:async () => {}}});
        window.EventSource = class {
          constructor() {window.stream=this}
          addEventListener(name, fn) {this[name]=fn}
          close() {}
        }""")
        check_history(page)
        check_draft_history(page)
        for w, h in [(360, 740), (1366, 768), (320, 320), (320, 240), (320, 200)]:
            if w > 320:
                check(page, w, h, "middle", posts)
            for mode in ("mouse", "csv", "key", "guard", "reload"):
                check(page, w, h, mode, posts)
        browser.close()


if __name__ == "__main__":
    main()
