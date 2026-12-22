"""Playwright regression for bilingual i18n, Linux config migration, and safe upgrade/rollback UI."""
import argparse
from pathlib import Path
from console_browser import HOST, SHELL, VIEW

FEATURE_SHELL = """
window.migrateState = {
    status: 'ok',
    changed: true,
    applied: false,
    lan_devices: ['vtnet1'],
    wan_devices: ['pppoe0'],
    items: [
        {id: 1, name: 'global', changes: [{field: 'lan_interface', from: ['eth0'], to: ['vtnet1']}, {field: 'wan_interface', from: ['pppoe-wan'], to: ['auto']}]}
    ]
};
window.upgradeState = {
    status: 'idle',
    installed_version: '3.10.0',
    pending: null,
    rollback_available: true,
    recommended_rollback: {filename: 'os-daed-3.10.0-prev.pkg', version: '3.10.0', bytes: 14500000},
    backups: [{filename: 'os-daed-3.10.0-prev.pkg', version: '3.10.0', bytes: 14500000, mtime: Math.floor(Date.now()/1000) - 600}]
};
const baseAjax = $.ajax;
$.ajax = function(req) {
    const op = req.url.split('/').pop();
    const res = baseAjax(req);
    const data = res.reply;
    if (op === 'status') {
        Object.assign(data, {
            status: 'running',
            scope: 'lan',
            version: 'daed rust-native product ' + window.upgradeState.installed_version + ' dae-core=hash',
            proc: {rss_mb: 146.4},
            pf: {routes: 4, direct_table: 'daed_route4', direct_table_entries: 8466}
        });
    } else if (op === 'diagnose') {
        data.checks = [
            {name: 'DAED 服务进程', status: 'pass', detail: 'PID 77014'},
            {name: '控制通道', status: 'pass', detail: 'ready'},
            {name: '本机 Unbound 协同', status: 'pass', detail: 'no DNS loop detected'},
            {name: '数据库热备', status: 'pass', detail: '3 snapshots'}
        ];
    } else if (op === 'migratePreview') {
        Object.assign(data, JSON.parse(JSON.stringify(window.migrateState)));
    } else if (op === 'migrateApply') {
        window.migrateState.changed = false;
        window.migrateState.items = [];
        Object.assign(data, {status: 'migrated', applied: true, changed: true, items: [{id: 1, name: 'global', changes: []}]});
    } else if (op === 'upgradeStatus') {
        Object.assign(data, JSON.parse(JSON.stringify(window.upgradeState)));
    } else if (op === 'upgradeTrial') {
        const body = JSON.parse(req.data || '{}');
        window.lastTrialPayload = body;
        const pend = {
            id: '0123456789abcdef0123456789abcdef',
            from_version: '3.10.0',
            to_version: '3.11.0',
            remaining: 178,
            rollback_pkg: 'os-daed-3.10.0.pkg'
        };
        window.upgradeState = {
            status: 'pending',
            installed_version: '3.11.0',
            pending: pend,
            rollback_available: true,
            recommended_rollback: window.upgradeState.backups[0],
            backups: window.upgradeState.backups
        };
        Object.assign(data, Object.assign({status: 'pending'}, pend));
    } else if (op === 'upgradeConfirm') {
        window.upgradeState = {
            status: 'idle',
            installed_version: '3.11.0',
            pending: null,
            rollback_available: true,
            recommended_rollback: {filename: 'os-daed-3.10.0.pkg', version: '3.10.0', bytes: 14500000},
            backups: [{filename: 'os-daed-3.10.0.pkg', version: '3.10.0', bytes: 14500000, mtime: Math.floor(Date.now()/1000)}]
        };
        Object.assign(data, {status: 'confirmed', version: '3.11.0'});
    } else if (op === 'upgradeRevert') {
        window.upgradeState = {
            status: 'idle',
            installed_version: '3.10.0',
            pending: null,
            rollback_available: true,
            recommended_rollback: window.upgradeState.backups[0],
            backups: window.upgradeState.backups
        };
        Object.assign(data, {status: 'rolled_back', restored_version: '3.10.0', package: 'os-daed-3.10.0.pkg'});
    }
    return res;
};
"""


def check_features(browser, width, dark):
    from playwright.sync_api import expect

    page = browser.new_page(
        locale="en-US",
        viewport={"width": width, "height": 900},
        color_scheme="dark" if dark else "light",
        service_workers="block",
    )
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("dialog", lambda dlg: dlg.accept())
    theme = "body{color:#e5eef7;background:#1b2026}" if dark else "body{color:#243241;background:#f7f9fc}"
    common = (
        "*{box-sizing:border-box}body{margin:0;font:14px/1.5 sans-serif;padding:12px}"
        "button,a,input,select{font:inherit}#maintabs{display:flex;list-style:none;padding:0;gap:4px}"
        "table{width:100%}.table-responsive{overflow:auto}#maintabs a{display:block}button{cursor:pointer}"
    )
    html = (
        '<!doctype html><html lang="en-US"><meta charset="utf-8"><style>'
        + common
        + theme
        + '</style><header class="page-content-head"><h1>Services: Rust DAED'
        + '<i class="menu-favorite-star"></i></h1></header><script>'
        + SHELL
        + FEATURE_SHELL
        + "</script><style>"
        + VIEW.read_text(encoding="utf-8").split("<style>", 1)[1]
        + "</html>"
    )

    def serve(route):
        if route.request.url == HOST + "/ui/daed":
            return route.fulfill(content_type="text/html; charset=utf-8", body=html)
        if route.request.url.startswith(HOST + "/daed-ui/"):
            return route.fulfill(content_type="text/html", body="<div></div>")
        route.abort()

    def fits(selector):
        assert page.locator(selector).evaluate(
            """e => e.scrollWidth <= e.clientWidth + 2 &&
            e.getBoundingClientRect().right <= innerWidth + 2 &&
            Array.from(e.querySelectorAll('button,a,select,input')).filter(n => n.offsetWidth).every(n => {
                const b = n.getBoundingClientRect();
                return b.left >= -1 && b.right <= innerWidth + 2 && n.scrollWidth <= n.clientWidth + 3;
            })"""
        ), (width, dark, selector)

    page.route("**/*", serve)
    try:
        page.goto(HOST + "/ui/daed")
        # 1. Verify English auto-detection on OPNsense English host
        expect(page.locator("#maintabs [role=tab]")).to_have_text(
            ["Overview", "Logs", "Configs", "DNS", "Routing", "Groups", "Nodes", "Subscriptions", "General", "Diagnostics"]
        )
        expect(page.locator("#srv-label")).to_have_text("Running")

        # 2. Verify Linux config migration detection & one-click apply in General tab
        page.locator("#daed-tab-general").click()
        expect(page.locator("#ds-title")).to_have_text("Interception Scope")
        dm = page.locator("#dm-panel")
        expect(dm).to_be_visible()
        expect(page.locator("#dm-title")).to_have_text("Linux Config Migration")
        expect(page.locator("#dm-summary")).to_contain_text("eth0, pppoe-wan")
        fits("#pane-general")
        fits("#dm-panel")
        page.locator("#dm-apply").click()
        expect(page.locator("#dm-badge")).to_have_text("Migrated")
        expect(page.locator("#dm-apply")).to_be_hidden()
        page.locator("#btn-check-migrate").click()
        expect(page.locator("#dm-badge")).to_have_text("FreeBSD Ready")
        fits("#dm-panel")

        # 3. Verify Safe Upgrade & Rollback + Local Unbound check in Diagnostics tab
        page.locator("#daed-tab-diagnose").click()
        expect(page.locator("#du-title")).to_have_text("Safe Upgrade & Rollback")
        expect(page.locator("#diag-tbody")).to_contain_text("Local Unbound Coordination")
        expect(page.locator("#du-badge")).to_contain_text("Rollback Ready")
        expect(page.locator("#du-revert")).to_be_enabled()
        fits("#pane-diagnose")
        fits("#du-panel")

        page.locator("#du-pkg-path").fill("/tmp/os-daed-3.11.0.pkg")
        page.locator("#du-start").click()
        expect(page.locator("#du-badge")).to_contain_text("Trial")
        expect(page.locator("#du-start")).to_have_text("Confirm Upgrade")
        expect(page.locator("#du-revert")).to_have_text("Revert Trial Now")
        fits("#du-panel")

        # Switch dynamically to Simplified Chinese during active trial and verify layout
        page.evaluate("window.setDaedHostLang('zh-CN')")
        expect(page.locator("#daed-tab-diagnose")).to_have_text("体检与网卡")
        expect(page.locator("#du-title")).to_have_text("受保护升级与版本回退")
        expect(page.locator("#du-start")).to_have_text("确认留用新版本")
        fits("#du-panel")

        # Confirm upgrade, then test one-click rollback
        page.locator("#du-start").click()
        expect(page.locator(".page-content-head h1 > #daed-product-version")).to_have_text("v3.11.0")
        expect(page.locator("#du-revert")).to_be_enabled()
        page.locator("#du-revert").click()
        expect(page.locator("#du-msg")).to_contain_text("3.10.0")
        fits("#du-panel")

        assert not errors, errors
        print(f"features UI ({width}px, {'dark' if dark else 'light'}) OK")
    finally:
        page.close()


if __name__ == "__main__":
    from playwright.sync_api import sync_playwright

    parser = argparse.ArgumentParser()
    parser.add_argument("--channel")
    opts = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=opts.channel, headless=True, args=["--disable-background-networking"])
        try:
            for dark in (False, True):
                for width in (1440, 768, 390, 312):
                    check_features(browser, width, dark)
        finally:
            browser.close()
