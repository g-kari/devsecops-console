"""Run with python scripts/check_repo_toasts.py (Go and Playwright Chromium)."""
import json
import os
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import parse_qs

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:38971"
URL = ORIGIN + "/?view=repo"
POLL = 'form[action="/api/poll/repo"] button'


def dashboard():
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        overlay = folder / "overlay.json"
        result = folder / "pages.json"
        overlay.write_text(json.dumps({"Replace": {
            str(ROOT / "internal/web/toast_fixture_test.go"):
                str(ROOT / "internal/web/testdata/toast_fixture.go")
        }}), encoding="utf-8")
        subprocess.run(["go", "test", "-overlay", str(overlay), "./internal/web",
                        "-run", "^TestToastFixture$", "-args", "-toast-output", str(result)],
                       cwd=ROOT, check=True)
        return {ORIGIN + path: html for path, html in json.loads(result.read_text(encoding="utf-8")).items()}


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


def check_paging(page, view, width, notify, posts):
    posts.clear()
    page.set_viewport_size({"width": width, "height": 740})
    urls = [f"{ORIGIN}/?view={view}&page={n}&q=paged" for n in (1, 2)]
    page.goto(urls[0])
    page.evaluate("sessionStorage.clear()")
    page.reload()
    search = page.locator("#alert-search")
    warning = page.locator("#dashboard-page-warning")
    nav = page.locator("nav.pagination")
    link = nav.get_by_role("link")
    row = page.locator(".cve-group").first
    for i, draft in enumerate(("private-draft", "")):
        print(view, width, notify, i, flush=True)
        detail = row.locator("a.repo-link").first
        expect(detail).to_have_attribute("href", ("/alerts/19", "/alerts/44")[i])
        assert ("testorg/paged-01", "testorg/paged-26")[i] in detail.get_attribute("aria-label")
        assert not row.evaluate("d => d.open"), "row already open before summary click"
        row.locator("summary").click(position={"x": 8, "y": 12})
        expect(row).to_have_attribute("open", "")
        expect(nav).to_have_accessible_name(("CVE別" if view == "cve" else "リポジトリ別") + "のページ移動")
        expect(link).to_have_accessible_name(("次へ、2ページ目", "前へ、1ページ目")[i])
        search.fill(draft)
        search.fill("paged")
        expect(warning).to_be_hidden()
        expect(link).to_have_accessible_description("")
        search.fill(draft)
        page.evaluate("scrollTo(0,document.body.scrollHeight)")
        before = link.evaluate("b => (" + CENTERS + ")([b])[0]")
        if notify:
            page.evaluate("stream.ready(); stream.onmessage({data:JSON.stringify({message:'Synthetic log'})})")
            page.locator(".toast-btn").wait_for()
            page.evaluate("Promise.all(document.querySelector('#toast-container').getAnimations({subtree:true}).map(a => a.finished))")
        expect(warning).to_be_in_viewport(ratio=1)
        expect(warning).to_contain_text("ページを移動すると検索語の変更は失われます")
        expect(link).to_have_accessible_description(warning.inner_text())
        box = warning.bounding_box()
        assert box["y"] + box["height"] <= link.bounding_box()["y"]
        x, y, hit = link.evaluate("b => (" + CENTERS + ")([b])[0]")
        assert hit and before == [x, y, hit]
        if i == 0 and notify or i == 1 and not notify:
            page.mouse.click(x, y)
        else:
            link.focus()
            page.keyboard.press("Shift+Tab")
            page.keyboard.press("Tab")
            expect(link).to_be_focused()
            page.keyboard.press("Enter")
        page.wait_for_url(urls[1-i] + "#dashboard-results")
        page.keyboard.press("Tab")
        summary = row.locator("summary")
        expect(summary).to_be_focused()
        expect(summary).to_be_in_viewport(ratio=1)
        assert summary.evaluate("s => s.matches(':focus-visible') && getComputedStyle(s).outlineStyle !== 'none'")
        # Page 2 starts closed. Page 1 must retain its expanded first row.
        assert row.evaluate("d => d.open") == bool(i)
        page.keyboard.press("Enter")
        assert row.evaluate("d => d.open") != bool(i)
        expect(detail).to_have_attribute("href", ("/alerts/44", "/alerts/19")[i])
        page.keyboard.press("Enter")
        assert row.evaluate("d => d.open") == bool(i), "second Enter must restore the starting state"
        assert not posts and not page.evaluate("copies")
        expect(search).to_have_value("paged")
        expect(warning).to_be_hidden()
        assert "private-draft" not in page.evaluate("JSON.stringify([sessionStorage,localStorage,history.state])")
        page.go_back()
        expect(search).to_have_value(draft)
        expect(warning).to_be_visible()
        expect(link).to_have_accessible_description(warning.inner_text())
        expect(row).to_have_attribute("open", "")
        if notify:
            page.evaluate("stream.ready(); stream.onmessage({data:JSON.stringify({message:'Synthetic log'})})")
            page.locator(".toast-btn").click()
        else:
            page.locator("#dashboard-refresh").click()
        expect(search).to_be_focused()
        expect(search).to_have_value(draft)
        page.go_forward()
    expect(page.locator(".cve-group[open] a.repo-link")).to_have_attribute("href", "/alerts/19")


def check_switch_results(page, view, number):
    first = number == 1
    unit = "リポジトリ" if view == "repo" else "グループ"
    expect(page.locator("div.pagination-info")).to_have_text(f"全 26 {unit} / 2 ページ")
    groups = page.locator(".cve-group")
    expect(groups).to_have_count(25 if first else 1)
    detail = groups.first.locator("a.repo-link")
    expect(detail).to_have_attribute("href", "/alerts/19" if first else "/alerts/44")
    repo = "paged-01" if first else "paged-26"
    assert f"testorg/{repo}" in detail.get_attribute("aria-label")
    nav = page.locator("nav.pagination")
    expect(nav.locator(".pagination-info")).to_have_text(f"{number} / 2 ページ")
    link = nav.get_by_role("link")
    expect(link).to_have_accessible_name("次へ、2ページ目" if first else "前へ、1ページ目")
    destination = 2 if first else 1
    expect(link).to_have_attribute("href", f"/?view={view}&page={destination}&q=paged-#dashboard-results")
    return link


def check_search_focus(page, view, width):
    page.set_viewport_size({"width": width, "height": 740})
    search = page.locator("#alert-search")
    for query in ("paged-", "absent"):
        page.goto(f"{ORIGIN}/?view={view}&page=2&q=paged")
        search.fill(query)
        # Repeating the search must fetch a document even with the same fragment.
        for key in ("Enter", "click", "Enter"):
            with page.expect_navigation() as navigation:
                if key == "Enter":
                    search.press("Enter")
                else:
                    page.locator(".search-form button").click()
            assert navigation.value and navigation.value.request.method == "GET"
            expect(page.locator(".search-form")).to_have_attribute("data-page", "1")
            expect(search).to_have_value(query)
            expect(page.locator(".view-tab[aria-current]")).to_have_text("CVE別" if view == "cve" else "リポジトリ別")
            page.keyboard.press("Tab")
            target = search if query == "absent" else page.locator(".cve-group summary").first
            expect(target).to_be_focused()
            expect(target).to_be_in_viewport(ratio=1)


def check_clear_focus(page, view, width):
    page.set_viewport_size({"width": width, "height": 740})
    search = page.locator("#alert-search")
    url = f"{ORIGIN}/?view={view}"
    for query in ("sample-01", "absent"):
        for key in ("Enter", "click"):
            page.goto(f"{url}&q={query}")
            search.fill("private-draft")
            clear = page.get_by_role("link", name="クリア", exact=True)
            with page.expect_navigation() as navigation:
                if key == "Enter":
                    clear.press("Enter")
                else:
                    clear.click()
            assert navigation.value and navigation.value.request.url == url
            expect(search).to_have_value("")
            expect(page.locator(".search-form")).to_have_attribute("data-page", "1")
            page.keyboard.press("Tab")
            first = page.locator(".cve-group summary").first
            expect(first).to_be_focused()
            expect(first).to_be_in_viewport(ratio=1)


def check_switch_focus(page, view, width, posts):
    posts.clear()
    page.set_viewport_size({"width": width, "height": 740})
    link = page.locator(".view-tab:not([aria-current])")
    search = page.locator("#alert-search")
    for query in ("paged-", "absent"):
        page.evaluate("sessionStorage.clear()")
        page.goto(f"{ORIGIN}/?view={view}&q={query}")
        with page.expect_navigation():
            link.press("Enter")
        page.keyboard.press("Tab")
        expect(search).to_have_value(query)
        expect(link).to_be_in_viewport(ratio=1)
        if query == "absent":
            expect(page.locator(".empty-msg")).to_be_in_viewport(ratio=1)
            expect(search).to_be_focused()
        else:
            row = page.locator(".cve-group").first
            summary = row.locator("summary")
            expect(summary).to_be_focused()
            expect(summary).to_be_in_viewport(ratio=1)
            assert summary.evaluate("s => s.matches(':focus-visible') && getComputedStyle(s).outlineStyle !== 'none'")
            page.keyboard.press("Enter")
            detail = row.locator("a.repo-link")
            expect(detail).to_be_visible()
            expect(detail).to_have_attribute("href", "/alerts/19")
            assert not posts and not page.evaluate("copies")
        # Back through the search controls (and possibly the current view) to switch again.
        for _ in range((4 if query == "paged-" else 1) + int(view == "cve")):
            page.keyboard.press("Shift+Tab")
        expect(link).to_be_focused()
        with page.expect_navigation():
            page.keyboard.press("Enter")
        expect(page.locator(".view-tab[aria-current]")).to_have_text("CVE別" if view == "cve" else "リポジトリ別")
        expect(search).to_have_value(query)


def check_switch(page, view, width):
    page.set_viewport_size({"width": width, "height": 740})
    other = "repo" if view == "cve" else "cve"
    search = page.locator("#alert-search")
    warning = page.locator("#dashboard-view-warning")
    link = page.locator(".view-tab:not([aria-current])")
    for applied, draft in (("", "private-draft"), ("paged-", "private-draft"), ("paged-", "")):
        suffix = f"&q={applied}" if applied else ""
        start = f"{ORIGIN}/?view={view}" + ("&page=2" if applied else "") + suffix
        target = f"{ORIGIN}/?view={other}{suffix}#dashboard-view"
        page.goto(start)
        expect(search).to_have_value(applied)
        expect(warning).to_be_hidden()
        expect(link).to_have_accessible_description("")
        search.fill(draft)
        expect(warning).to_be_visible()
        expect(warning).to_contain_text("表示を切り替えると未送信の検索語の変更は失われます")
        expect(link).to_have_accessible_description(warning.inner_text())
        search.fill(applied)
        expect(warning).to_be_hidden()
        expect(link).to_have_accessible_description("")
        search.fill(draft)
        expect(link).to_have_attribute("href", target.removeprefix(ORIGIN))
        if draft and applied:
            link.click()
        else:
            link.focus()
            expect(link).to_be_focused()
            link.press("Enter")
        page.wait_for_url(target)
        page.keyboard.press("Tab")
        expect(page.locator(".cve-group summary").first).to_be_focused()
        expect(search).to_have_value(applied)
        expect(warning).to_be_hidden()
        if applied:
            check_switch_results(page, other, 1)
        assert "private-draft" not in page.evaluate("JSON.stringify([sessionStorage,localStorage,history.state])")
        page.go_back()
        expect(page).to_have_url(start)
        expect(search).to_have_value(draft)
        expect(warning).to_be_visible()
        expect(link).to_have_accessible_description(warning.inner_text())
        page.go_forward()
        expect(search).to_have_value(applied)
        expect(warning).to_be_hidden()
        # Exercise the full round trip once per view and viewport after history restoration.
        if applied and draft:
            for current, number in ((1, 2), (2, 1)):
                check_switch_results(page, other, current).click()
                expect(page).to_have_url(f"{ORIGIN}/?view={other}&page={number}{suffix}#dashboard-results")
                expect(search).to_have_value(applied)
            check_switch_results(page, other, 1)


def check_cve_end(page, width, height, count, notify, keyboard):
    page.set_viewport_size({"width": width, "height": height})
    query = {1: "q=paged-01", 25: "q=paged", 26: "page=2&q=paged"}[count]
    url = ORIGIN + "/?view=cve&" + query
    print("CVE", width, height, count, notify, keyboard, flush=True)
    page.evaluate("sessionStorage.clear()")
    page.goto(url)
    groups = page.locator(".cve-group")
    expect(groups).to_have_count(1 if count == 26 else count)
    expect(page.locator("nav.pagination")).to_have_count(int(count == 26))
    row = groups.last
    csv = row.locator("summary button")
    detail = row.locator("a.repo-link")
    repo = f"paged-{count:02d}"
    expected = f"{repo},,https://github.com/testorg/{repo},,,,"

    def activate(target):
        target.scroll_into_view_if_needed()
        page.evaluate("scrollTo(0,document.body.scrollHeight)")
        if keyboard:
            target.focus()
            page.keyboard.press("Shift+Tab")
            page.keyboard.press("Tab")
            expect(target).to_be_focused()
        # The detail link can wrap. Aim at the first line of text.
        point = """el => {
          const r = el.getClientRects()[0];
          const x = r.x + r.width/2, y = r.y + r.height/2;
          return [x, y, el.contains(document.elementFromPoint(x,y))];
        }"""
        x, y, hit = target.evaluate(point)
        assert hit, (x, y)
        if notify:
            page.evaluate("""stream.ready();
              for (let i=0; i<2; i++) stream.onmessage({data:JSON.stringify({
                message:'Synthetic log '.repeat(110)
              })})""")
            expect(page.locator(".toast")).to_have_count(2)
            page.evaluate("Promise.all(document.querySelector('#toast-container').getAnimations({subtree:true}).map(a => a.finished))")
        after = target.evaluate(point)
        if keyboard:
            expect(target).to_be_focused()
            page.keyboard.press("Enter")
        else:
            page.mouse.click(x, y)
        assert after == [x, y, True], (x, y, after)

    activate(csv)
    assert [s.splitlines()[1:] for s in page.evaluate("window.copies")] == [[expected]]
    expect(row).not_to_have_attribute("open", "")
    if notify and keyboard:
        search = page.locator("#alert-search")
        original = search.input_value()
        search.fill("private-draft")
        update = page.locator(".toast-btn").last
        update.click()
        expect(search).to_be_focused()
        expect(search).to_have_value("private-draft")
        search.fill(original)
        with page.expect_navigation():
            update.click()
        expect(page).to_have_url(url)
        expect(search).to_have_value(original)
    row.locator("summary").press("Enter")
    expect(detail).to_be_visible()
    activate(detail)
    page.wait_for_url(ORIGIN + f"/alerts/{18 + count}")


def check_search_toasts(page, view, width, height):
    page.set_viewport_size({"width": width, "height": height})
    url = f"{ORIGIN}/?view={view}"
    search = page.locator("#alert-search")
    for query in ("absent", "", "sample-01"):
        for clear in ([False, True] if query else [False]):
            for keyboard in (False, True):
                page.goto(f"{url}&q={query}")
                expect(page.locator(".cve-group")).to_have_count(int(query == "sample-01"))
                draft = "private-draft" if clear else "absent"
                search.fill(draft)
                target = page.locator(".search-form a" if clear else ".search-form button")
                if keyboard:
                    search.evaluate("el => el.scrollIntoView({block:'center'})")
                    page.keyboard.press("Tab")
                    if clear:
                        page.keyboard.press("Tab")
                    expect(target).to_be_focused()
                else:
                    target.evaluate("el => { el.scrollIntoView({block:'end'}); scrollBy(0, 8) }")
                before = target.evaluate_all(CENTERS)
                assert before and before[0][2], (view, width, height, query, clear, keyboard, before)
                page.evaluate("""stream.ready();
                  for (let i=0; i<2; i++) stream.onmessage({data:JSON.stringify({
                    message:'Synthetic log '.repeat(110)
                  })})""")
                expect(page.locator(".toast")).to_have_count(2)
                page.evaluate("Promise.all(document.querySelector('#toast-container').getAnimations({subtree:true}).map(a => a.finished))")
                expect(search).to_have_value(draft)
                after = target.evaluate_all(CENTERS)
                with page.expect_navigation() as navigation:
                    if keyboard:
                        expect(target).to_be_focused()
                        page.keyboard.press("Enter")
                    else:
                        page.mouse.click(*before[0][:2])
                assert after == before, (view, width, height, query, clear, keyboard, before, after)
                expected = url if clear else f"{ORIGIN}/?q=absent&view={view}"
                assert navigation.value.request.method == "GET" and navigation.value.request.url == expected
                expect(search).to_have_value("" if clear else draft)


def main():
    pages = dashboard()
    posts = []
    drafts = []

    def route(r):
        req = r.request
        if "private-draft" in req.url or "private-draft" in (req.post_data or ""):
            drafts.append(req.url)
        if req.url in pages and req.method == "GET":
            r.fulfill(content_type="text/html;charset=utf-8", body=pages[req.url])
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
        window.copies = [];
        Object.defineProperty(navigator, 'clipboard', {value:{writeText:async text => {window.copies.push(text)}}});
        window.EventSource = class {
          constructor() {window.stream=this}
          addEventListener(name, fn) {this[name]=fn}
          close() {}
        }""")
        for view in ("repo", "cve"):
            for width, height in [(320, 200), (360, 740), (1366, 768)]:
                check_search_toasts(page, view, width, height)
        check_history(page)
        check_draft_history(page)
        for w, h in [(320, 200), (360, 740), (1366, 768)]:
            for count in (1, 25, 26):
                for notify in (False, True):
                    for keyboard in (False, True):
                        check_cve_end(page, w, h, count, notify, keyboard)
        for w, h in [(360, 740), (1366, 768), (320, 320), (320, 240), (320, 200)]:
            if w > 320:
                check(page, w, h, "middle", posts)
            for mode in ("mouse", "csv", "key", "guard", "reload"):
                check(page, w, h, mode, posts)
        for view in ("repo", "cve"):
            for width in (320, 1366):
                check_search_focus(page, view, width)
                check_clear_focus(page, view, width)
                check_switch_focus(page, view, width, posts)
                check_switch(page, view, width)
                for notify in (False, True):
                    check_paging(page, view, width, notify, posts)
        assert not drafts
        browser.close()


if __name__ == "__main__":
    main()
