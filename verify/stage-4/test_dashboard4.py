"""The dashboard at stage 4, in a browser: accepted risk, late scans, withdrawals and late flags
show as the API reports them, at desktop and phone widths. (Stage 2 and 3 behaviour is checked by
their own suites run against this service, see README.md.)"""
import os

import pytest
from playwright.sync_api import expect, sync_playwright

from model4 import OPS, URL, S4, fleet2, ok

SHOTS = os.environ.get("SHOTS")


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture(scope="module")
def s():
    s = S4()
    s.reset(fleet2(ids=["d1", "d2", "d3"], windows=[list(range(7))]))
    long = "a" * 64
    for v in ("1.0.0", "2.0.0"):
        ok(s.rel("wren", "libz", v), 201)
        ok(s.rel("wren", long, v), 201)
    ok(s.adv("A1", "wren", "libz", [(None, "2.0.0")], 1, severity=95), 201)
    ok(s.adv("A" * 64, "wren", long, [(None, "2.0.0")], 1, severity=95), 201)
    ok(s.adv("GONE", "wren", "libz", [(None, None)], 1, severity=95), 201)
    for d in ("d1", "d2", "d3"):
        ok(s.scan2(d, [("wren", "libz", "1.0.0"), ("wren", long, "1.0.0")], 2), 200)
    ok(s.withdraw("GONE", 3), 200)
    ok(s.accept("d1", "A1", 10 ** 18, 20), 201)          # accepted, was overdue
    ok(s.accept("d2", "A" * 64, 45, 20), 201)
    ok(s.exploit("A1", 30, since=25), 200)
    ok(s.scan2("d3", [("wren", "libz", "2.0.0")], 18), 200)       # a late scan closes d3
    return s


def opened(browser, width):
    page = browser.new_context(viewport={"width": width, "height": 800}).new_page()
    errors, hosts = [], set()
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: m.type == "error" and errors.append(m.text))
    page.on("request", lambda q: hosts.add(q.url.split("/")[2]))
    page.goto(URL + "/dashboard")
    t = page.get_by_test_id
    expect(t("summary-day")).to_be_hidden()
    t("dashboard-token").fill(OPS)
    t("dashboard-open").click()
    expect(t("summary-day")).to_have_text("30")
    return page, t, errors, hosts


def check_rows(t, s, **q):
    rows = ok(s.get("/exposures", **q), 200)["exposures"]
    expect(t("exposures").locator(":scope > *")).to_have_count(len(rows))
    summary = ok(s.get("/summary", **{k: v for k, v in q.items() if k == "as_of"}), 200)
    for name, field in (("day", "day"), ("open-exposures", "open_exposures"), ("overdue", "overdue"),
                        ("exploited-open", "exploited_open"), ("risk", "risk")):
        expect(t(f"summary-{name}")).to_have_text(str(summary[field]))
    for row in rows:
        rid = f"exposure-{row['deployment_id']}/{row['advisory_id']}"
        expect(t(rid)).to_be_visible()
        expect(t(rid + "-package")).to_have_text(f"{row['ecosystem']} {row['package']}")
        expect(t(rid + "-version")).to_have_text(row["version"])
        expect(t(rid + "-due")).to_have_text(str(row["fix_by"]))
        expect(t(rid + "-state")).to_have_text(
            "exploited" if row["exploited"] else "overdue" if row["overdue"] else "open")
        text = t(rid).inner_text().lower()
        if row["accepted_until"] is None:
            assert "accepted" not in text, (rid, text)
        else:
            assert "accepted" in text and str(row["accepted_until"]) in text, (rid, text)


@pytest.mark.parametrize("width", [1440, 1280, 768, 390, 320])
def test_dashboard(browser, s, width):
    page, t, errors, hosts = opened(browser, width)

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), width

    check_rows(t, s)
    fits()
    if SHOTS:
        page.screenshot(path=f"{SHOTS}/dashboard-{width}.png", full_page=True)
    t("dashboard-refresh").click()
    check_rows(t, s)
    if t("dashboard-as-of").count():
        for day in (10, 19, 25):
            t("dashboard-as-of").fill(str(day))
            t("dashboard-as-of-show").click()
            expect(t("summary-day")).to_have_text(str(day))
            check_rows(t, s, as_of=day)
            fits()
        if SHOTS:
            page.screenshot(path=f"{SHOTS}/dashboard-past-{width}.png", full_page=True)
        t("dashboard-now").click()
    check_rows(t, s)
    t("dashboard-token").fill("team-1")
    t("dashboard-open").click()
    expect(t("dashboard-error")).to_be_visible()
    expect(t("summary-day")).to_be_hidden()
    assert t("exposures").locator(":scope > *").count() == 0
    errors = [e for e in errors if "403" not in e]
    assert not errors, errors
    assert hosts == {URL.split("/")[2]}, hosts
