"""Offline regression for the packaged DAED file import dialogs. No live gateway."""
import argparse
import json
from pathlib import Path
import runpy
from urllib.parse import urlsplit

from console_browser import HOST, ROOT, fixture


def resource(number, port):
    row = fixture("configs/1")
    row.update(id=number, name="sample-" + str(number))
    row["parsedGlobal"]["tproxyPort"] = port
    row["global"] = f"global {{\n  tproxy_port: {port}\n}}"
    return row


def bundle(rows):
    selection = {"configId": rows[0]["id"]}
    return dict(configs=rows, defaults=selection, selected=selection,
                dnss=[], routings=[], groups=[], nodes=[], subscriptions=[])


def check_imports(browser, web):
    from playwright.sync_api import expect

    page = browser.new_page(locale="zh-CN", service_workers="block")
    page.set_default_timeout(6000)
    page.add_init_script("""if (location.protocol === 'http:') {
        localStorage.setItem('token','offline-fixture');
        localStorage.setItem('endpointURL',location.origin + '/daed-ui/api');
    }""")
    errors, failed, lookups, pending = [], [], [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("response", lambda r: failed.append((r.status, urlsplit(r.url).path)) if r.status >= 400 else None)
    saved = [resource(1, 12345)]
    imported = [resource(8, 23456), dict(saved[0], selected=False)]
    rows = saved
    phase = "initial"

    def handle(route, key):
        nonlocal rows
        req = route.request
        if key.startswith("events/"):
            return route.fulfill(content_type="text/event-stream", body=": test\n\n")
        if key == "user/me/default-resources":
            return route.fulfill(json={"changed": False})
        if key == "user/me/storage" and req.method == "PUT":
            return route.fulfill(json={"updated": len(req.post_data_json["paths"])})
        if key == "user/me/dae-config-file/preview":
            return route.fulfill(json={"bundle": bundle(imported), "warnings": []})
        if key == "user/me/dae-bundle" and req.method == "GET":
            return route.fulfill(json=bundle(rows))
        if key in ("user/me/dae-config-file", "user/me/dae-bundle") and req.method == "PUT":
            rows = imported if key.endswith("-file") else req.post_data_json["configs"]
            lookups.clear()
            return route.fulfill(json={"imported": True, "warnings": []})
        if key == "configs":
            lookups.append("list")
            if phase == "hold":
                pending.append(route)
                return
            if phase == "failed-list":
                return route.fulfill(status=503, json={"error": "list unavailable"})
            return route.fulfill(json={"items": rows})
        if key.startswith("configs/") and req.method == "GET":
            item_id = int(key.split("/")[1])
            lookups.append(item_id)
            row = next((r for r in rows if r["id"] == item_id), None)
            if not row or phase == "missing":
                return route.fulfill(status=404, json={"error": "resource not found"})
            return route.fulfill(json=row)
        return route.fulfill(json=fixture(key))

    def serve(route):
        url = route.request.url
        if not url.startswith(HOST + "/daed-ui/"):
            return route.abort()
        path = urlsplit(url).path[len("/daed-ui/"):]
        if path.startswith("api/"):
            return handle(route, path[4:])
        name = path or "index.html"
        if name not in web:
            errors.append("unknown asset " + name)
            return route.abort()
        kind = {".html": "text/html; charset=utf-8", ".js": "text/javascript",
                ".css": "text/css", ".ttf": "font/ttf", ".webp": "image/webp"}
        return route.fulfill(body=web[name], content_type=kind[Path(name).suffix])

    def submit(data=None):
        is_dae = data is None
        # Start the next import while the preceding success toast is still visible.
        page.locator("button:has(.lucide-arrow-left-right)").first.press("Enter")
        with page.expect_file_chooser() as picker:
            label = "导入 dae 配置文件" if is_dae else "导入备份文件"
            page.get_by_role("menuitem", name=label, exact=True).press("Enter")
        picker.value.set_files({
            "name": "sample.dae" if is_dae else "sample.json",
            "mimeType": "text/plain" if is_dae else "application/json",
            "buffer": imported[0]["global"].encode() if is_dae else json.dumps(bundle(data)).encode()
        })
        label = "确认导入 dae 配置文件" if is_dae else "确认替换为备份文件"
        button = page.get_by_role("button", name=label, exact=True)
        if phase == "hold":
            with page.expect_request(lambda r: urlsplit(r.url).path == "/daed-ui/api/configs"), \
                    page.expect_request_finished(lambda r: r.method == "PUT" and r.url.endswith("dae-bundle")):
                button.click()
            # Keep the list unresolved and verify that the mutation is still
            # pending. The old implementation requested the obsolete ID immediately.
            for _ in range(50):
                if pending:
                    break
                page.wait_for_timeout(10)
            assert len(pending) == 1 and lookups == ["list"], lookups
            expect(button).to_be_visible()
            pending.pop().fulfill(json={"items": rows})
        else:
            button.click()
        expect(button).to_have_count(0)

    page.route("**/*", serve)
    try:
        page.goto(HOST + "/daed-ui/#/")
        main = page.locator("#workspace-main")
        expect(main).to_contain_text("12345")
        submit()
        expect(main).to_contain_text("23456")
        phase = "hold"
        submit(saved)
        expect(main).to_contain_text("12345")
        assert 8 not in lookups and lookups[0] == "list" and 1 in lookups, lookups
        phase = "same-id"
        submit([resource(1, 34567)])
        expect(main).to_contain_text("34567")
        assert lookups == ["list", 1], lookups
        assert not errors and not failed, (errors, failed)
        print("DAE, delayed JSON replacement and same-ID refresh OK")
        # Repeated .dae imports can reuse the selected ID or replace it.
        phase = "series"
        for number, port in [(8, 23456), (8, 23457), (9, 23458)]:
            imported = [resource(number, port), dict(saved[0], selected=False)]
            submit()
            expect(main).to_contain_text(str(port))
            # The previous selection may still be observed if it remains in the list.
            valid = {item["id"] for item in imported}
            assert lookups[0] == "list" and number in lookups and set(lookups[1:]) <= valid, lookups
        phase = "hold"
        submit(saved)
        expect(main).to_contain_text("12345")
        assert 1 in lookups and set(lookups) == {"list", 1}, lookups
        assert not errors and not failed, (errors, failed)
        print("Consecutive DAE imports and JSON restore OK")
        phase = "failed-list"
        submit([resource(2, 45678)])
        assert failed and all(code == 503 for code, _ in failed), failed
        assert set(lookups) == {"list"}, lookups
        failed.clear()
        phase = "missing"
        submit([resource(3, 56789)])
        expect(page.locator('[data-sonner-toast]').filter(has_text="resource not found").first).to_be_visible()
        assert failed and all(r == (404, "/daed-ui/api/configs/3") for r in failed), failed
        assert 1 not in lookups and 2 not in lookups, lookups
        assert not errors, errors
        print("Failed summary did not reuse old IDs, genuine missing item still reported")
    finally:
        # A failing assertion may leave an intentionally stalled request behind.
        for route in pending:
            route.abort()
        page.goto("about:blank")
        page.unroute_all(behavior="wait")
        page.close()


if __name__ == "__main__":
    from playwright.sync_api import sync_playwright

    cli = argparse.ArgumentParser()
    cli.add_argument("--channel", help="e.g. msedge, otherwise Playwright Chromium")
    args = cli.parse_args()
    build = runpy.run_path(str(ROOT / "scripts/build-opnsense-pkg.py"))
    files = build["package_web"](ROOT / "daed-web.tar.gz")
    with sync_playwright() as driver:
        browser = driver.chromium.launch(channel=args.channel, headless=True, args=["--disable-background-networking"])
        try:
            check_imports(browser, files)
        finally:
            browser.close()
