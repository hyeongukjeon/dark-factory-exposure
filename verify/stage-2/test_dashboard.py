"""Spec "Dashboard", in a real browser (playwright, chromium)."""
import re
import time
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import expect, sync_playwright

from model2 import FEED, OPS, SCANNER, URL, S2, fleet2, ok

ECOS = ("plain", "wren", "heron", "crane")
BIG = 30        # deployments


def build(s):
    """A fleet with >50 exposures, all four ecosystems, and all three row states."""
    reset = fleet2(ids=[f"d{i:02}" for i in range(BIG)] + ["x.y:z_-1"],
                   windows=[list(range(7))])
    s.reset(reset)
    for eco in ECOS:
        for v in ("1.0", "2.0") if eco in ("heron", "crane") else ("1.0.0", "2.0.0"):
            ok(s.rel(eco, "libz", v), 201)
    one = {e: ("1.0" if e in ("heron", "crane") else "1.0.0") for e in ECOS}
    two = {e: ("2.0" if e in ("heron", "crane") else "2.0.0") for e in ECOS}
    for e in ECOS:
        sev = {"plain": 95, "wren": 50, "heron": 99, "crane": 10}[e]
        ok(s.adv(f"A-{e}", e, "libz", [(None, two[e])], severity=sev), 201)
    for d in [x["deployment_id"] for x in reset["deployments"]]:
        ok(s.scan2(d, [(e, "libz", one[e]) for e in ECOS]), 200)
    # day 20: plain and heron (fix_by 7) are overdue, heron also exploited
    ok(s.flag("A-heron", 20), 200)


def rows(s, eco=""):
    got = ok(s.get("/exposures", limit=50, **({"ecosystem": eco} if eco else {})), 200)
    return got["exposures"]


def state(e):
    return "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture(scope="module")
def s():
    svc = S2()
    build(svc)
    return svc


class Page:
    def __init__(self, browser, width=1280, height=900):
        self.ctx = browser.new_context(viewport={"width": width, "height": height})
        self.p = self.ctx.new_page()
        self.hosts, self.errors = set(), []
        self.p.on("request", lambda r: self.hosts.add(urlsplit(r.url).netloc or r.url[:5]))
        self.p.on("pageerror", lambda e: self.errors.append(str(e)))
        r = self.p.goto(URL + "/dashboard", wait_until="load")
        assert r.status == 200

    def t(self, i):
        return self.p.get_by_test_id(i)

    def open(self, token):
        self.t("dashboard-token").fill(token)
        self.t("dashboard-open").click()

    def visible_fleet(self):
        return self.p.evaluate("""() => [...document.querySelectorAll('[data-testid]')]
            .filter(e => /^(summary-|exposure-)/.test(e.dataset.testid) && e.checkVisibility(
              {checkOpacity: true, checkVisibilityCSS: true}) && e.getClientRects().length)
            .map(e => e.dataset.testid)""")

    def row_ids(self):
        return self.t("exposures").evaluate("c => [...c.children].map(e => e.dataset.testid)")

    def shows(self, s, eco=""):
        want = rows(s, eco)
        expect(self.t("exposures").locator(":scope > *")).to_have_count(len(want))
        ids = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in want]
        end = time.time() + 5
        while self.row_ids() != ids and time.time() < end:
            time.sleep(.05)
        assert self.row_ids() == ids
        for i, e in zip(ids, want):
            expect(self.t(i)).to_be_visible()
            for suffix, text in (("package", f"{e['ecosystem']} {e['package']}"),
                                 ("version", e["version"]), ("due", str(e["fix_by"])),
                                 ("state", state(e))):
                cell = self.t(f"{i}-{suffix}")
                expect(cell).to_be_visible()
                assert cell.inner_text().strip() == text, (i, suffix, cell.inner_text())

    def summary(self, s):
        want = ok(s.get("/summary"), 200)
        for tid, field in (("summary-day", "day"), ("summary-open-exposures", "open_exposures"),
                           ("summary-overdue", "overdue"),
                           ("summary-exploited-open", "exploited_open"), ("summary-risk", "risk")):
            expect(self.t(tid)).to_be_visible()
            expect(self.t(tid)).to_have_text(str(want[field]))

    def refused(self):
        expect(self.t("dashboard-error")).to_be_visible()
        assert self.t("dashboard-error").inner_text().strip(), "an error needs a message"
        time.sleep(.3)
        assert self.visible_fleet() == []
        assert self.t("exposures").locator(":scope > [data-testid^='exposure-']:visible").count() == 0

    def close(self):
        assert not self.errors, self.errors
        assert self.hosts == {urlsplit(URL).netloc}, self.hosts
        self.ctx.close()


@pytest.mark.parametrize("width,height", [(1280, 900), (375, 740), (320, 640)])
def test_open_filter_refresh(browser, s, width, height):
    pg = Page(browser, width, height)
    assert pg.visible_fleet() == []
    expect(pg.t("dashboard-error")).to_be_hidden()
    pg.open(OPS)
    pg.summary(s)
    pg.shows(s)
    assert len(pg.row_ids()) == 50
    expect(pg.t("dashboard-error")).to_be_hidden()
    options = pg.t("exposures-ecosystem").evaluate("s => [...s.options].map(o => o.value)")
    assert sorted(options) == sorted(["", *ECOS])
    assert pg.t("exposures-ecosystem").evaluate("s => s.tagName") == "SELECT"
    for eco in (*ECOS, ""):
        pg.t("exposures-ecosystem").select_option(eco)
        pg.shows(s, eco)
    pg.t("exposures-ecosystem").select_option("heron")
    pg.t("dashboard-refresh").click()
    pg.shows(s, "heron")
    assert pg.t("exposures-ecosystem").input_value() == "heron"
    assert pg.t("dashboard-token").input_value() == OPS
    overflow = pg.p.evaluate("document.documentElement.scrollWidth - window.innerWidth")
    assert overflow <= 0, f"page scrolls sideways by {overflow}px at {width}px"
    for tid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"):
        box = pg.t(tid).bounding_box()
        assert box and box["x"] >= 0 and box["x"] + box["width"] <= width + .5, (tid, box)
    pg.close()


@pytest.mark.parametrize("token", ["", "nope", "team-1", FEED, SCANNER, "ops-tok\u00e9",
                                   "\U0001F600", "ops tok"])
def test_not_the_ops_token(browser, s, token):
    pg = Page(browser)
    pg.open(token)
    pg.refused()
    pg.open(OPS)
    pg.summary(s)
    expect(pg.t("dashboard-error")).to_be_hidden()
    pg.open(token)                       # nothing of the fleet stays on screen
    pg.refused()
    pg.t("dashboard-refresh").click()
    pg.refused()
    pg.t("exposures-ecosystem").select_option("wren") if pg.t("exposures-ecosystem").is_visible() else None
    pg.refused()
    pg.close()


def test_refresh_reads_again_and_token_rotation(browser, s):
    build(s)
    pg = Page(browser)
    pg.open(OPS)
    pg.summary(s)
    pg.t("exposures-ecosystem").select_option("wren")
    pg.shows(s, "wren")
    ok(s.scan2("d00", [], 21), 200)
    ok(s.scan2("d01", [("wren", "libz", "2.0.0")], 22), 200)
    pg.t("dashboard-refresh").click()
    pg.shows(s, "wren")
    pg.summary(s)
    ok(s.rotate("ops-2", 22, role="feed"), 200)
    pg.t("dashboard-refresh").click()
    pg.summary(s)                       # the ops token is unchanged
    ok(s.req("POST", "/_test/reset", body={**fleet2(), "ops_token": "another"}), 204)
    pg.t("dashboard-refresh").click()
    pg.refused()
    pg.close()
    build(s)


def test_empty_fleet(browser, s):
    s.reset(fleet2())
    pg = Page(browser)
    pg.open(OPS)
    pg.summary(s)
    expect(pg.t("exposures").locator(":scope > *")).to_have_count(0)
    pg.close()
    build(s)


@pytest.mark.parametrize("slow", ["ecosystem=wren", "summary"])
def test_late_answer_does_not_overwrite_the_newer_choice(browser, s, slow):
    """Choosing one filter shows it, even when an earlier read answers last."""
    pg = Page(browser)
    pg.open(OPS)
    pg.shows(s)
    held = []
    pg.p.route(re.compile(".*" + re.escape(slow) + ".*"), lambda route: held.append(route))
    pg.t("exposures-ecosystem").select_option("wren")
    pg.p.wait_for_timeout(200)
    pg.t("exposures-ecosystem").select_option("crane")
    pg.p.wait_for_timeout(500)
    for route in reversed(held):
        route.continue_()
        pg.p.wait_for_timeout(200)
    pg.p.wait_for_timeout(500)
    pg.shows(s, "crane")
    pg.close()


def test_wrong_token_after_slow_open_stays_hidden(browser, s):
    """An ops read still in flight must not reveal the fleet after a wrong token is refused."""
    pg = Page(browser)
    held = []
    pg.p.route(re.compile(r".*(/exposures|/summary).*"),
               lambda route: held.append(route) if route.request.headers.get(
                   "authorization") == f"Bearer {OPS}" else route.continue_())
    pg.open(OPS)
    pg.p.wait_for_timeout(300)
    pg.open("nope")
    pg.p.wait_for_timeout(500)
    for route in held:
        try:
            route.continue_()
        except Exception:
            pass                         # the page may have aborted it
    pg.p.wait_for_timeout(800)
    if pg.t("dashboard-error").is_visible():
        assert pg.visible_fleet() == [], "fleet shown together with the error"
    pg.close()
