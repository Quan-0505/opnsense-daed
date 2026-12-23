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
    installed_version: '3.11.0',
    pending: null,
    rollback_available: true,
    recommended_rollback: {filename: 'os-daed-3.11.0-prev.pkg', version: '3.11.0', bytes: 14500000},
    backups: [
        {filename: 'os-daed-3.11.0-prev.pkg', version: '3.11.0', bytes: 14500000, mtime: Math.floor(Date.now()/1000) - 600},
        {filename: 'os-daed-3.10.0.pkg', version: '3.10.0', bytes: 14200000, mtime: Math.floor(Date.now()/1000) - 7200}
    ]
};
window.lanHostsPayload = {
    status: 'ok',
    current_client_ip: '192.0.2.10',
    count: 3,
    hosts: [
        {ip: '192.0.2.10', cidr: '192.0.2.10/32', hostname: 'Admin-Workstation', mac: 'aa:bb:cc:dd:ee:10', iface: 'vtnet1', online: true, source: 'dhcp', is_current_client: true},
        {ip: '192.0.2.20', cidr: '192.0.2.20/32', hostname: 'NAS-Main', mac: 'aa:bb:cc:dd:ee:20', iface: 'vtnet1', online: true, source: 'static', is_current_client: false},
        {ip: '192.0.2.35', cidr: '192.0.2.35/32', hostname: 'AppleTV', mac: 'aa:bb:cc:dd:ee:35', iface: 'vtnet1', online: true, source: 'arp', is_current_client: false}
    ]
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
        const body = JSON.parse(req.data || '{}');
        window.lastRevertTarget = body.target || '';
        const targetVer = (window.lastRevertTarget.indexOf('3.10.0') >= 0) ? '3.10.0' : '3.11.0';
        window.upgradeState = {
            status: 'idle',
            installed_version: targetVer,
            pending: null,
            rollback_available: true,
            recommended_rollback: window.upgradeState.backups[0],
            backups: window.upgradeState.backups
        };
        Object.assign(data, {status: 'rolled_back', restored_version: targetVer, package: window.lastRevertTarget || 'os-daed-3.11.0-prev.pkg'});
    } else if (op === 'upgradeUpload') {
        Object.assign(data, {status: 'ok', pkg_path: '/tmp/os-daed-upload-abc123.pkg', version: '3.12.0', files: 160, sha256: 'a'.repeat(64)});
    } else if (op === 'upgradeCheck') {
        Object.assign(data, {
            status: 'ok',
            source_type: 'github_release',
            installed_version: '3.11.0',
            latest_version: '3.12.0',
            update_available: true,
            filename: 'os-daed-3.12.0.pkg',
            download_url: 'https://github.com/Quan-0505/opnsense-daed/releases/download/v3.12.0/os-daed-3.12.0.pkg',
            expected_sha256: 'f'.repeat(64)
        });
    } else if (op === 'upgradeFetch') {
        Object.assign(data, {status: 'ok', pkg_path: '/tmp/os-daed-remote-fed456.pkg', version: '3.12.0', files: 160, sha256: 'f'.repeat(64)});
    } else if (op === 'lanHosts') {
        Object.assign(data, JSON.parse(JSON.stringify(window.lanHostsPayload)));
    } else if (op === 'traceRoute') {
        const body = typeof req.data === 'object' ? req.data : {};
        window.lastTracePayload = body;
        Object.assign(data, {
            status: 'ok',
            target: body.target || 'openai.com',
            kind: 'domain',
            proto: body.proto || 'tcp',
            port: Number(body.port || 443),
            verdict: 'daed_rule',
            verdict_target: 'ai',
            scope: {client_ip: body.client_ip || '', mode: 'lan', intercepted: true, reason: 'managed_lan'},
            dns: {kind: 'domain', query: body.target || 'openai.com', resolved_ips: ['104.18.32.47'], dns_hijack: true, upstream: 'googledns', upstream_kind: 'overseas', host_dns_mismatch: false, rule_line: 12, rule_summary: 'fallback'},
            pf: {table: 'daed_route4', any_bypassed: false, all_bypassed: false, host_dns_bypassed: false, ips: [{ip: '104.18.32.47', pf_bypass: false}]},
            route: {proto: 'tcp', port: 443, matched: true, outbound: 'ai', rule_line: 18, rule_summary: 'domain(suffix:openai.com)'}
        });
    } else if (op === 'ruleLint') {
        Object.assign(data, {
            status: 'ok',
            ok: false,
            rules: {
                status: 'ok',
                ok: true,
                findings: [],
                stats: {dns_rules: 8, route_rules: 24, warnings: 0, infos: 0, china_bypass_active: true}
            },
            doh_dot: {
                status: 'ok',
                count: 1,
                window_sec: 3600,
                clients: [{ip: '192.0.2.35', hits: 4, endpoints: ['dns.google:853 (×2)', 'dns.google:443 (×2)'], last_seen: '07:47:17'}]
            }
        });
    } else if (op === 'sweepStates') {
        window.sweepCalled = (window.sweepCalled || 0) + 1;
        Object.assign(data, {status: 'ok', dry_run: false, wan_iface: 'pppoe0', wan_ip: '100.64.10.20', un_natted_found: 1, un_natted_killed: 1, old_wan_ip: '', old_wan_killed: false});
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

        # 2. Verify 3-step onboarding card, LAN host picker with self-lockout warning, and Linux config migration
        page.locator("#daed-tab-general").click()
        expect(page.locator("#ds-title")).to_have_text("Interception Scope")
        onboard = page.locator("#daed-onboard")
        expect(onboard).to_be_visible()
        expect(page.locator("#ob-title")).to_have_text("3-Step Safe First-Time Setup")
        fits("#daed-onboard")
        page.locator("#ob-dismiss").click()
        expect(onboard).to_be_hidden()

        # LAN host picker: current admin device is first and triggers lockout warning on All LAN
        expect(page.locator("#ds-hosts-list .dh-chip").first).to_contain_text("Admin-Workstation")
        expect(page.locator("#ds-hosts-list .dh-chip").first).to_contain_text("This Device")
        page.locator('#ds-panel [data-scope="lan"]').click()
        expect(page.locator("#ds-self-warn")).to_be_visible()
        page.locator("#ds-exclude-self").click()
        expect(page.locator("#ds-self-warn")).to_be_hidden()
        expect(page.locator("#f-exclude-sources")).to_have_value("192.0.2.10/32")
        page.locator("#ds-host-filter").fill("NAS")
        expect(page.locator("#ds-hosts-list .dh-chip")).to_have_count(1)
        page.locator("#ds-host-filter").fill("")
        fits("#ds-panel")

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

        # 3. Verify Upload .pkg, Remote Update Check & Fetch, Safe Upgrade & Dropdown Rollback
        page.locator("#daed-tab-diagnose").click()
        expect(page.locator("#du-title")).to_have_text("Safe Upgrade & Rollback")
        expect(page.locator("#diag-tbody")).to_contain_text("Local Unbound Coordination")
        expect(page.locator("#du-badge")).to_contain_text("Rollback Ready")
        expect(page.locator("#du-revert")).to_be_enabled()
        expect(page.locator("#du-backup-select option")).to_have_count(2)
        fits("#pane-diagnose")
        fits("#du-panel")

        # Browser direct upload (.pkg)
        page.locator("#du-file-input").set_input_files({
            "name": "os-daed-3.12.0.pkg",
            "mimeType": "application/octet-stream",
            "buffer": b"fake-pkg-bytes" * 64,
        })
        expect(page.locator("#du-pkg-path")).to_have_value("/tmp/os-daed-upload-abc123.pkg")

        # Remote HTTPS check & download
        page.locator("#du-check-btn").click()
        expect(page.locator("#du-remote-box")).to_be_visible()
        expect(page.locator("#du-remote-text")).to_contain_text("3.12.0")
        page.locator("#du-fetch-btn").click()
        expect(page.locator("#du-pkg-path")).to_have_value("/tmp/os-daed-remote-fed456.pkg")
        fits("#du-panel")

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

        # Confirm upgrade, then select specific archived 3.10.0 package from dropdown and rollback
        page.locator("#du-start").click()
        expect(page.locator(".page-content-head h1 > #daed-product-version")).to_have_text("v3.11.0")
        expect(page.locator("#du-revert")).to_be_enabled()
        page.locator("#du-backup-select").select_option("os-daed-3.10.0.pkg")
        page.locator("#du-revert").click()
        assert page.evaluate("window.lastRevertTarget") == "os-daed-3.10.0.pkg"
        expect(page.locator("#du-msg")).to_contain_text("3.10.0")
        fits("#du-panel")

        # 4. Verify 3.13.0 select arrow fix, End-to-End Route Trace & WAN State Sweep
        for sel_id in ("#du-backup-select", "#dt-proto-port"):
            bg_img = page.locator(sel_id).evaluate("el => getComputedStyle(el).backgroundImage")
            assert bg_img == "none", f"{sel_id} backgroundImage must be none, got {bg_img}"
        page.locator("#dt-target").fill("openai.com")
        page.locator("#dt-run").click()
        expect(page.locator("#dt-verdict")).to_be_visible()
        expect(page.locator("#dt-verdict")).to_contain_text("ai")
        expect(page.locator("#dt-grid .dt-step")).to_have_count(4)
        fits("#dt-panel")
        page.locator("#btn-sweep-states").click()
        assert page.evaluate("window.sweepCalled") >= 1
        # 5. Verify 3.14.0 Rule Conflict Audit & DoH/DoT Bypass Detector panel
        expect(page.locator("#dl-panel")).to_be_visible()
        expect(page.locator("#dl-badge")).to_contain_text("1")
        expect(page.locator("#dl-list")).to_contain_text("192.0.2.35")
        page.locator("#dl-run").click()
        fits("#dl-panel")
        fits("#pane-diagnose")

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
