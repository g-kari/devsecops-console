"""Run with python scripts/check_cve_actions.py (Go and Playwright Chromium)."""
import os

from playwright.sync_api import expect, sync_playwright

from check_repo_toasts import ORIGIN, dashboard


def check(page, view, width, theme, height=844):
    page.set_viewport_size({"width": width, "height": height})
    query = "&q=mobile-dashboard" if view == "cve" else ""
    page.goto(f"{ORIGIN}/?view={view}{query}", wait_until="domcontentloaded")
    page.evaluate("theme => document.documentElement.dataset.theme = theme", theme)
    group = page.locator(".cve-group").first
    summary = group.locator("summary")
    summary.focus()
    page.keyboard.press("Enter")
    row = group.locator("tbody tr").first
    if view == "cve":
        expect(group.get_by_role("table")).to_have_count(1)
        expect(group.get_by_role("columnheader")).to_have_count(7)
        expect(row.get_by_role("cell")).to_have_count(7)
        expect(row.locator(".repo-link")).to_have_text("testorg/mobile-dashboard")
        expect(row.locator(".alert-number")).to_have_text("#42")
        expect(row.locator("td:nth-child(6)")).to_have_text("pending")
    link = row.locator(".repo-link")
    if height == 200:
        page.evaluate("scrollTo(0, document.body.scrollHeight)")
    link.focus()
    href = link.get_attribute("href")
    measurements = []
    for action in ("approve", "reject"):
        page.keyboard.press("Tab")
        button = row.locator(f'form[method=POST][action="{href}/{action}"] button')
        expect(button).to_be_focused()
        page.keyboard.press("Enter")
        assert page.evaluate("window.submitted") == f"{href}/{action}"
        if view == "repo" or width > 760:
            assert row.evaluate("r => getComputedStyle(r).display === 'table-row'")
            continue
        measurements.append(button.evaluate("""b => {
          const row = b.closest('tr'), wrap = row.closest('.cve-repos-wrap');
          const clip = wrap.getBoundingClientRect(), style = getComputedStyle(b);
          const logTop = document.querySelector('#toast-container').getBoundingClientRect().top;
          const ring = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
          const visible = (el, pad = 0) => {
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0 &&
              r.left - pad >= Math.max(0, clip.left) && r.right + pad <= Math.min(innerWidth, clip.right) &&
              r.top - pad >= Math.max(0, clip.top) && r.bottom + pad <= Math.min(innerHeight, clip.bottom, logTop);
          };
          return {scroll: wrap.scrollLeft, target: visible(row.querySelector('.repo-link')),
            number: visible(row.querySelector('.alert-number')), state: visible(row.cells[5].querySelector('.badge')),
            focus: b.matches(':focus-visible') && ring >= 5 && visible(b, ring)};
        }"""))
    page.keyboard.press("Shift+Tab")
    expect(row.locator(".btn-approve")).to_be_focused()
    page.keyboard.press("Shift+Tab")
    expect(link).to_be_focused()
    print(view, width, height, theme, measurements, flush=True)
    return all(m == dict(scroll=0, target=True, number=True, state=True, focus=True) for m in measurements)


def main():
    pages = dashboard()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=os.getenv("TOAST_CHROMIUM"),
            args=["--disable-background-networking", "--host-resolver-rules=MAP * ~NOTFOUND"],
        )
        page = browser.new_page(service_workers="block", reduced_motion="reduce")
        page.set_default_timeout(4000)
        page.route("**/*", lambda r: r.fulfill(content_type="text/html;charset=utf-8", body=pages[r.request.url])
                   if r.request.method == "GET" and r.request.url in pages else r.abort())
        page.add_init_script("""
          sessionStorage.clear();
          window.EventSource = class { addEventListener() {} close() {} };
          window.addEventListener('submit', e => {
            e.preventDefault();
            window.submitted = e.target.getAttribute('action');
          }, true);
        """)
        results = [check(page, view, width, theme) for view in ("cve", "repo")
                   for width in (390, 320, 761, 768, 1440) for theme in ("light", "dark")]
        results.extend(check(page, "cve", width, theme, height=200)
                       for width in (320, 390) for theme in ("light", "dark"))
        browser.close()
        assert all(results)


if __name__ == "__main__":
    main()
