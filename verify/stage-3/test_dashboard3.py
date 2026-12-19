"""The dashboard at stage 3, in a browser: `via`, reading a past day, refused days, phone width.
(The stage-2 behaviour is checked by ../stage-2/test_dashboard.py, see as_stage2.py.)"""
import pytest
from playwright.sync_api import expect, sync_playwright

from model3 import OPS, URL, S3, fleet2, ok


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture(scope="module")
def s():
    s = S3()
    s.reset(fleet2(ids=["d1", "d2"], windows=[list(range(7))]))
    long = "a" * 64
    for v in ("1.0.0", "2.0.0"):
        ok(s.rel("wren", "libz", v), 201)
        ok(s.rel("wren", long, v, requires=[("libz", None, None)]), 201)
        ok(s.rel("wren", "worker", v, requires=[("libz", None, None)]), 201)
    ok(s.rel("wren", "loop", "1.0.0", requires=[("pool", None, None)]), 201)
    ok(s.rel("wren", "pool", "1.0.0", requires=[("loop", None, None)]), 201)
    ok(s.adv("A1", "wren", "libz", [(None, "2.0.0")], 1, severity=95), 201)
    ok(s.adv("A2", "wren", "loop", [(None, None)], 1), 201)
    ok(s.scan2("d1", [("wren", "libz", "1.0.0"), ("wren", long, "1.0.0"),
                      ("wren", "worker", "1.0.0")], 2), 200)
    ok(s.scan2("d2", [("wren", "loop", "1.0.0"), ("wren", "pool", "1.0.0")], 5), 200)
    ok(s.scan2("d1", [("wren", "libz", "2.0.0")], 30), 200)
    return s


def opened(browser, width=1280):
    page = browser.new_context(viewport={"width": width, "height": 800}).new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(URL + "/dashboard")
    t = page.get_by_test_id
    t("dashboard-token").fill(OPS)
    t("dashboard-open").click()
    expect(t("summary-day")).to_have_text("30")
    return page, t, errors


def summary(t):
    return [t(f"summary-{n}").inner_text() for n in
            ("day", "open-exposures", "overdue", "exploited-open", "risk")]


def api_summary(s, **q):
    got = ok(s.get("/summary", **q), 200)
    return [str(got[k]) for k in ("day", "open_exposures", "overdue", "exploited_open", "risk")]


def ask(t, day):
    t("dashboard-as-of").fill(str(day))
    t("dashboard-as-of-show").click()


@pytest.mark.parametrize("width", [1280, 390, 320])
def test_past_and_via(browser, s, width):
    page, t, errors = opened(browser, width)

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), width

    assert summary(t) == api_summary(s)
    ask(t, 10)
    expect(t("summary-day")).to_have_text("10")
    assert summary(t) == api_summary(s, as_of=10)
    expect(t("dashboard-past")).to_be_visible()
    for row in ok(s.get("/exposures", as_of=10), 200)["exposures"]:
        rid = f"exposure-{row['deployment_id']}/{row['advisory_id']}"
        for name in row["via"]:
            expect(t(rid)).to_contain_text(name)
        expect(t(rid + "-version")).to_have_text(row["version"])
        expect(t(rid + "-due")).to_have_text(str(row["fix_by"]))
    fits()
    t("dashboard-refresh").click()                              # keeps token and day
    expect(t("summary-day")).to_have_text("10")
    t("exposures-ecosystem").select_option("crane")
    expect(t("exposures").locator(":scope > *")).to_have_count(0)
    expect(t("summary-day")).to_have_text("10")
    t("exposures-ecosystem").select_option("wren")
    expect(t("exposures").locator(":scope > *")).to_have_count(
        len(ok(s.get("/exposures", as_of=10), 200)["exposures"]))
    ask(t, 0)
    expect(t("summary-day")).to_have_text("0")
    expect(t("exposures").locator(":scope > *")).to_have_count(0)
    for bad in ("31", "-1", "x", "1.5"):                        # stays on a day it can show
        ask(t, bad)
        page.wait_for_timeout(400)
        assert t("summary-day").inner_text() == "0", bad
        expect(t("dashboard-error")).to_be_hidden()
        fits()
    t("dashboard-now").click()
    expect(t("summary-day")).to_have_text("30")
    expect(t("dashboard-past")).to_be_hidden()
    assert summary(t) == api_summary(s)
    assert not errors


def test_a_wrong_token_clears_the_past_view(browser, s):
    page, t, errors = opened(browser)
    ask(t, 10)
    expect(t("summary-day")).to_have_text("10")
    t("dashboard-token").fill("team-1")
    t("dashboard-open").click()
    expect(t("dashboard-error")).to_be_visible()
    expect(t("summary-day")).to_be_hidden()
    assert t("exposures").locator(":scope > *").count() == 0
    t("dashboard-token").fill(OPS)
    t("dashboard-open").click()
    expect(t("summary-day")).to_have_text("30")
    expect(t("dashboard-past")).to_be_hidden()
    assert not errors


def test_test_ids_stay_unique_when_an_advisory_is_named_like_a_suffix(browser):
    s = S3()
    s.reset(fleet2(ids=["d1"], windows=[list(range(7))]))
    ok(s.rel("plain", "lib", "1.0.0"), 201)
    ids = ["X", "X-via", "X-package", "via-d1/X".replace("/", "-")]
    for a in ids:
        ok(s.adv(a, None, "lib", [(None, "2.0.0")]), 201)
    ok(s.scan2("d1", [(None, "lib", "1.0.0")]), 200)
    page = browser.new_context().new_page()
    page.goto(URL + "/dashboard")
    t = page.get_by_test_id
    t("dashboard-token").fill(OPS)
    t("dashboard-open").click()
    expect(t("exposures").locator(":scope > *")).to_have_count(len(ids))
    found = page.eval_on_selector_all("[data-testid]", "els => els.map(e => e.dataset.testid)")
    # "X-package" is named by the spec's own suffix scheme and cannot be told apart
    twice = {i for i in found if found.count(i) > 1} - {"exposure-d1/X-package"}
    assert not twice, twice
