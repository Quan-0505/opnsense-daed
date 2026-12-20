"""Browser checks for manual latency jobs in the packaged UI. No live traffic."""
import argparse
from pathlib import Path
import runpy
from urllib.parse import urlsplit

from console_browser import HOST, ROOT, fixture, fixture_page


def check_latency(browser, web, dark=False, output=None):
    from playwright.sync_api import expect

    page, errors, _ = fixture_page(browser, web, dark)
    state = dict(mode="run", job=None, posts=0, cancels=0, latency=133)
    origin = HOST + "/daed-ui/api/"
    stamp = "2026-01-03T11:32:04Z"

    def latency(route):
        req = route.request
        key = urlsplit(req.url).path.split("/api/")[-1]
        if key == "subscriptions":
            if state["mode"] in ("custom-only", "empty"):
                return route.fulfill(json={"items": []})
            return route.fulfill(json=dict(items=[dict(id=8, tag="Example", nodeCount=0, status="ok",
                                                        cronEnable=False, updatedAt=stamp, nodes={"items": []})]))
        if state["mode"] == "empty":
            if key == "nodes":
                return route.fulfill(json={"items": [], "totalCount": 0})
            if key == "general/state":
                data = fixture(key)
                data["counts"]["nodes"] = 0
                return route.fulfill(json=data)
        if key not in ("nodes/latencies", "nodes/latencies/job"):
            return route.fallback()
        if req.method == "POST":
            state["posts"] += 1
            assert key == "nodes/latencies" and req.post_data_json == {}
            if state["mode"] == "offline":
                return route.fulfill(status=503, json={"message": "private.example.invalid", "error": "busy"})
            state["job"] = dict(id=state["posts"], status="running", total=12, completed=3,
                                succeeded=2, failed=1, startedAt=stamp, queuedAt=stamp)
            if state["mode"] == "fast":
                finish()
            if state["mode"] == "failed":
                state["job"].update(status="failed", finishedAt=stamp,
                                    message="group hidden-name has no matched nodes")
            return route.fulfill(json={"items": [], "job": state["job"], "admission": "started"})
        if req.method == "DELETE":
            state["cancels"] += 1
            assert key.endswith("/job") and int(req.post_data_json["id"]) == state["job"]["id"]
            state["job"].update(status="cancelled", finishedAt=stamp)
            return route.fulfill(json={"job": state["job"]})
        items = [] if state["mode"] == "empty" else [dict(id=1, latencyMs=state["latency"], alive=True,
                                                          testedAt=stamp)]
        return route.fulfill(json={"items": items, "job": state["job"]})

    def finish():
        state["latency"] = 42
        state["job"].update(status="finished", completed=12, succeeded=9, failed=3, finishedAt=stamp)

    def snapshot(tag):
        assert status.evaluate("e=>e.scrollWidth<=e.clientWidth+1 && e.offsetHeight>0")
        assert main.evaluate("e=>e.scrollWidth<=e.clientWidth+2")
        if output:
            output.mkdir(exist_ok=True, parents=True)
            area = main.locator(".summary-panel").last if main.locator(".summary-panel").count() else status
            area.screenshot(path=str(output / (("dark-" if dark else "light-") + tag + ".png")))

    page.route(origin + "**", latency)
    page.goto(HOST + "/ui/daed")
    frame = page.frame_locator("#daed-console-frame")
    main = frame.locator("#workspace-main")
    button = main.get_by_role("button", name="延迟测试", exact=True)
    status = main.locator("[data-daed-probe]")
    panel = main.locator(".summary-panel").last
    expect(panel).to_contain_text("133 ms")
    expect(status).to_have_count(0)
    button.click()
    expect(status).to_contain_text("正在测速 · 3/12")
    expect(status.locator("progress")).to_have_attribute("value", "3")
    snapshot("running")
    # The same job must stay visible while switching between the two entry points.
    page.locator("#daed-tab-subscription").click()
    expect(status).to_contain_text("正在测速 · 3/12")
    main.get_by_role("button", name="取消", exact=True).click()
    expect(status).to_contain_text("测速已取消")
    assert state["posts"] == state["cancels"] == 1
    button.click()
    expect(status).to_contain_text("正在测速")
    finish()
    expect(status).to_contain_text("测速完成 · 9 可用 · 3 未连通")
    snapshot("subscription")
    page.locator("#daed-tab-overview").click()
    expect(panel).to_contain_text("42 ms")
    expect(status.locator("time")).to_have_attribute("datetime", stamp)
    for width in (1512, 774, 390, 320):
        page.set_viewport_size({"width": width, "height": 820})
        snapshot("finished-" + str(width))
    state["mode"] = "failed"
    button.click()
    expect(status).to_contain_text("测速失败，请检查群组是否匹配节点")
    expect(status).not_to_contain_text("hidden-name")
    snapshot("failed")
    state["mode"] = "offline"
    button.click()
    expect(status).to_contain_text("测速请求未确认")
    expect(main).not_to_contain_text("private.example.invalid")
    state["mode"] = "fast"
    button.click()
    expect(status).to_contain_text("测速完成 · 9 可用 · 3 未连通")
    expect(status.locator("progress")).to_have_count(0)
    expect(button).to_be_enabled()
    # A fast repeat and a delayed response must both leave a persistent result.
    page.reload()
    expect(status).to_contain_text("测速完成")
    assert state["posts"] == 5 and state["cancels"] == 1
    # A manual node can be tested without any subscription. An active job must
    # still be cancellable after switching tabs, including at mobile width.
    state.update(mode="custom-only", job=None)
    page.reload()
    button.click()
    expect(status).to_contain_text("正在测速")
    page.locator("#daed-tab-subscription").click()
    expect(main.locator(".summary-panel")).to_have_count(0)
    expect(status).to_contain_text("正在测速")
    cancel = main.get_by_role("button", name="取消", exact=True)
    expect(cancel).to_be_visible()
    cancel.click()
    expect(status).to_contain_text("测速已取消")
    expect(button).to_be_visible()
    assert state["posts"] == 6 and state["cancels"] == 2
    state.update(mode="empty", job=None)
    page.reload()
    button.click()
    expect(status).to_contain_text("暂无可测节点")
    assert state["posts"] == 6
    page.locator("#daed-tab-subscription").click()
    expect(main.locator(".summary-panel")).to_have_count(0)
    expect(button).to_have_count(0)
    assert not errors, errors
    print("PASS latency", "dark" if dark else "light",
          "6 requests, 2 cancels, custom-only, cross-tab progress, ranking, fast finish, errors, empty, 4 widths")
    page.close()


if __name__ == "__main__":
    from playwright.sync_api import sync_playwright
    cli = argparse.ArgumentParser()
    cli.add_argument("--channel")
    cli.add_argument("--output", type=Path)
    args = cli.parse_args()
    bundle = runpy.run_path(str(ROOT / "scripts/build-opnsense-pkg.py"))["package_web"]
    tree = bundle(ROOT / "daed-web.tar.gz")
    with sync_playwright() as driver:
        browser = driver.chromium.launch(channel=args.channel, headless=True, args=["--disable-background-networking"])
        try:
            for dark in (False, True):
                check_latency(browser, tree, dark, args.output)
        finally:
            browser.close()
