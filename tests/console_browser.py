"""Optional layout regression with Playwright. Every request is handled in memory."""
import argparse
import json
from pathlib import Path
import runpy
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
HOST = "http://daed-test.invalid"
VIEW = ROOT / "os-daed/usr/local/opnsense/mvc/app/views/OPNsense/Daed/index.volt"
PAGES = ["总览", "日志", "配置", "DNS", "路由", "群组", "节点", "订阅"]
SIZES = [(1512, 960), (774, 828), (768, 700), (430, 842), (375, 802), (320, 724)]

# No production data or real tokens. The stub only supplies the host's read-only UI.
SHELL = """
window.daedRequests = [];
const perf = {
    state:"active", reactor:"kqueue", instance:1, interval_ms:1000, age_ms:150,
    rx_ip_bytes_window:15000, tx_ip_bytes_window:24000, turns_window:60, cpu_permille:30,
    work_p95_bound_us:100, work_max_us:620, tcp_active:2, tcp_capacity:2048, tcp_peak:4,
    schedule:{shards:64,peak:2,checked:25,skipped:45},
    carrier:{attached:4,choices:41,changed:8,unavailable:2,observed_retransmissions:3},
    h2_tail:{state:'armed',sent:6,acked:5,early_retransmissions:3,limited:1,frame_bytes:3072,matched:4},
    batch:{p99_us:750,max_us:35000,over_5ms:28,over_25ms:1,turns:12000,wait_excess_us:1720},
    ingress:{samples:430,peak:980,at_128:22,at_512:5,at_960:1,full_batches:19,
             bulk_turns:52,upload_peak:3,limited_turns:27,yields:7,download_peak:5,mixed_turns:22},
    writer:{starts:1,fallback:0,full:17,pending:6,peak:146,capacity:208,
            cpu_us:3140598,frames:905,groups:92,queue_max_us:3500,write_max_us:7900,slow_groups:2},
    tcp_accepted:45, tcp_rejected:0, half_open_expired:0, idle_expired:1, closing_expired:0,
    tun_backpressure:1, tun_retries_ok:2, tun_failed:0, tun_read_errors:0, tun_write_errors:0,
    tun_pending:0, tun_pending_peak:2, tun_pending_capacity:256, tun_queue_full:0,
    udp_dropped:0, udp_in_depth:0, udp_out_depth:0, udp_in_peak:5, udp_out_peak:7,
    udp_in_capacity:2048, udp_out_capacity:4096, udp_in_full:0, udp_out_full:0,
    udp_in_closed:0, udp_out_closed:0, udp_out_invalid:0, signal_errors:0, poll_errors:0,
    bridge_errors:10, bridge_details:{reset:3,pipe:1,refused:2,other:4},
    parse_rejects:7, reject_details:{ip:0,other:1,fragment:0,udp:0,tcp:2,syn:4}
};
window.$ = {
    ajax: function(req) {
        const op = req.url.split('/').pop();
        window.daedRequests.push(op);
        const reply = {get:{daed:{general:{enabled:'1',scope_mode:'observe',lan_interfaces:{lan:{selected:1}}}}},
            interfaces:{interfaces:[{key:'lan',device:'vtnet1',descr:'LAN',cidr:'192.0.2.1/24'},
                                    {key:'opt1',device:'vlan42',descr:'VLAN',cidr:'198.51.100.1/24'}]},
            status:{version:window.coreVersion,performance:perf,tun:window.testTun,status:'observe',proc:{rss_mb:200.3},pf:{routes:4},nics:window.reportedNics},
            diagnose:{checks:[{name:'控制通道',status:'pass',detail:'healthy'.repeat(20)}],
                      nics:[{device:'vtnet0',descr:'LAN',model:'Test Adapter',media:'1 Gbps',mtu:1500,
                             vlan_hwcsum:true,rxcsum:true,advice:'ok'}]},
            stop:{status:'ok'}}[op] || {};
        if (op==='status' && window.geoMode) Object.assign(reply,{
            status:'running', pf:{routes:4,direct_table_entries:8445,direct_table:'daed_route4'},
            chinaroute:{enabled:true,mode:'alias_cn',entries:8445,ipv4:44682,ipv6:51209,prefixes:8442,
                        auto:true,checked:Math.floor(Date.now()/1000)-12,revision:'123456780123',
                        coreRevision:window.geoMode==='ok'?'123456780123':'',rollback:false}
        });
        return {reply, done(cb){cb(reply);return this}, always(cb){cb();return this}, fail(){return this}};
    },
    when: (...args)=>({done(cb){cb(...args.map(v=>[v.reply]));return this},fail(){return this}})
};
"""

def fixture(path):
    if path == "geodata/settings":
        return {kind: dict(kind=kind, url=f"https://example.invalid/{kind}.dat",
                           defaultUrl=f"https://example.invalid/{kind}.dat", usingDefault=True,
                           sourceType="custom", useProxy=False) for kind in ("geoip", "geosite")}
    if path == "geodata":
        return {kind: dict(available=True, version="202612190101", categoryCount=100, ruleCount=100000,
                           cidrCount=320000, fileSize=665536, updatedAt="2026-12-19T01:01:00Z")
                for kind in ("geoip", "geosite")}
    if path in ("configs", "dns", "routings"):
        return {"items": [{"id": 1, "name": "demo", "selected": True, "version": 1,
                           "parseStatus": "ok", "parseError": None}]}
    if path == "configs/1":
        return dict(id=1, version=1, name="demo", selected=True, parseStatus="ok",
                    parsedGlobal=dict(logLevel="info", tproxyPort=12345, lanInterface=["linux-demo0"],
                                      wanInterface=["wan0"], dialMode="domain++", fallbackResolver="local"))
    if path == "general/interfaces":
        return dict(items=[dict(name="wan0", up=True, addresses=[
            "fe80::ab:1234:5678:9abc/64", "198.51.100.8/24", "2001:db8:1234:5678:ab0c:def0:1234:5678/64"])])
    if path == "groups":
        return {"items": [dict(id=i, name=name, nodes=[], subscriptions=[], policy="random",
                               version=1, policyParams=[]) for i, name in enumerate(("demo", "tg"), 1)]}
    if path == "general/state":
        return dict(counts=dict(configs=1, dns=1, routings=1, groups=2, nodes=1, subscriptions=0, logs=0),
                    modified=False, running=False, runtime={}, version="fixture")
    return {"user/me": {"username": "demo"}, "auth/status": {"numberUsers": 1},
            "user/me/storage": {"values": {}},
            "nodes/latencies/job": {"job": None},
            "nodes": {"items": [dict(id=1, address="demo.invalid", link="http://demo.invalid:3128#Demo",
                                    name="Demo", tag="Demo", protocol="http", subscriptionId=None)],
                      "totalCount": 1},
            "logs/settings": dict(maxBytes=10485760, maxEntries=1000, maxMaxBytes=209715200,
                                  maxMaxEntries=50000, minMaxBytes=5242880, minMaxEntries=500),
            "subscriptions": {"items": []},
            "logs": {"items": []}, "nodes/latencies": {"items": []}}.get(path, {})


def check_editors(frame, main, dialog, section):
    """Open drafts in the bundled UI. Never submit or require a running backend."""
    from playwright.sync_api import expect

    def reachable(button):
        button.scroll_into_view_if_needed()
        # Fixed dialogs can lie outside the scrolled body's box. Check the actual
        # hit target in the frame. Disabled draft buttons only need to be on screen.
        assert button.evaluate("""e=>{
            const r=e.getBoundingClientRect(), x=r.left+r.width/2, y=r.top+r.height/2;
            return r.width>0 && r.height>0 && x>=0 && y>=0 && x<innerWidth && y<innerHeight &&
                (e.disabled || e.contains(document.elementFromPoint(x,y)));
        }"""), (section, button.inner_text(), button.bounding_box())

    def controls(name="提交"):
        assert dialog.evaluate("d=>d.scrollWidth<=d.clientWidth+2 && d.clientWidth<=innerWidth")
        reachable(dialog.locator("button[data-slot=dialog-close]"))
        reachable(dialog.get_by_role("button", name=name, exact=True).last)

    def close():
        dialog.locator("button[data-slot=dialog-close]").click()
        expect(dialog).to_have_count(0)

    if section == "总览":
        # The subscription picker is already open. Exercise the node picker too.
        controls("保存订阅组选择")
        close()
        main.get_by_role("button", name="编辑分组资源").nth(1).click()
        dialog.locator("button:has(svg.lucide-list-plus)").click()
        dialog.locator("input").first.wait_for()
        controls("保存节点选择")
    elif section == "日志":
        main.locator("button:has(svg.lucide-settings2)").click()
        dialog.wait_for()
        controls("是，我确定")
    elif section in ("配置", "DNS", "路由"):
        tabs = dialog.get_by_role("tab")
        for index in (1, 0):
            tabs.nth(index).click()
            expect(tabs.nth(index)).to_have_attribute("aria-selected", "true")
            if section == "DNS" and index == 0:
                for name in ("添加上游", "添加默认规则", "添加规则"):
                    for action in reversed(dialog.get_by_role("button", name=name, exact=True).all()):
                        action.click()
            controls("确定" if section == "DNS" else "提交")
    elif section == "群组":
        close()
        main.locator("button:has(svg.lucide-settings2)").first.click()
        dialog.wait_for()
        for i in range(5):
            dialog.locator("[data-slot=select-trigger]").first.click()
            options = frame.get_by_role("option")
            expect(options).to_have_count(5)
            options.nth(i).click()
            expect(options).to_have_count(0)
            controls()
    elif section in ("节点", "订阅"):
        for _ in range(3):
            dialog.locator("button:has(svg.lucide-plus)").last.click()
        controls()
        if section == "节点":
            close()
            main.locator("button:has(svg.lucide-eye)").first.click()
            qr = dialog.locator("canvas")
            qr.wait_for()
            assert qr.evaluate("""c=>{
                const r=c.getBoundingClientRect(), d=c.closest('[role="dialog"]').getBoundingClientRect();
                return r.left>=d.left && r.right<=d.right && Math.abs(r.width-r.height)<=1;
            }""")
            close()
            main.locator("button:has(svg.lucide-pencil)").first.click()
            protocols = dialog.get_by_role("tab")
            expect(protocols).to_have_text(["V2RAY", "SS", "SSR", "Trojan", "Juicity", "Hysteria2",
                                            "AnyTLS", "Tuic", "HTTP", "SOCKS5", "CONNECT-UDP"])
            for tab in protocols.all():
                tab.click()
                expect(tab).to_have_attribute("aria-selected", "true")
                controls()
    close()


def check_sources(page, main, dialog, output=None, dark=False):
    from playwright.sync_api import expect
    grid = main.locator(".summary-panel .grid.content-start").first
    link = grid.locator(".daed-geo-route")
    def set_mode(mode):
        page.evaluate("""m=>{
            window.geoMode=m;document.dispatchEvent(new Event('visibilitychange'));
        }""", mode)
    def snap(el, name):
        if output:
            output.mkdir(exist_ok=True, parents=True)
            el.screenshot(path=str(output / f"{width}-{'dark' if dark else 'light'}-{name}.png"))
    set_mode("ok")
    for width, height in [(1440, 1060), (390, 820), (320, 740), (720, 370)]:
        page.set_viewport_size({"width": width, "height": height})
        expect(link).to_contain_text("自动同步")
        expect(page.locator("#srv-rules")).to_contain_text("IPv4 旁路 8,445 条")
        expect(grid.locator(".daed-geo-role")).to_have_text(["域名分流与 DNS", "私网、Telegram 等"])
        assert grid.evaluate("el=>el.scrollWidth<=el.clientWidth+2")
        snap(grid, "sources")
        for name, text in [("Geosite", "按域名选择 DNS"), ("Geoip", "国内 IPv4")]:
            grid.get_by_role("button", name="设置 "+name+" 来源").click()
            note = dialog.locator(".daed-geo-help")
            expect(note).to_contain_text(text)
            expect(note).to_contain_text("ChinaRoute")
            expect(dialog.locator("input").first).to_have_value("https://example.invalid/"+name.lower()+".dat")
            expect(dialog.get_by_role("switch")).to_have_count(1)
            assert dialog.evaluate("d=>d.scrollWidth<=d.clientWidth+2")
            snap(dialog, name)
            dialog.get_by_role("button", name="取消").click()
            expect(dialog).to_have_count(0)
        link.click()
        expect(page.locator("#dr-time")).to_contain_text("核心已确认")
        expect(page.locator("#dr-label")).to_have_text("自动同步")
        expect(page.locator("#dr-rollback")).to_be_disabled()
        page.locator("#daed-tab-overview").click()
    set_mode("stale")
    expect(link).to_contain_text("待核对")
    link.click()
    expect(page.locator("#dr-error")).to_contain_text("核心尚未确认")
    page.locator("#daed-tab-overview").click()
    set_mode(None)
    expect(link).to_have_count(0)
    expect(grid.locator(".daed-geo-role").last).to_have_text("地区与专用 IP 段")


def check_tiles(page, main):
    """Check the saved and live OPNsense interfaces across repeated status updates."""
    from playwright.sync_api import expect

    lan = main.locator(".daed-lan")
    grid = main.locator(".summary-panel .grid.content-start").first
    expect(grid).to_contain_text("wan0")
    def status(*devices):
        page.evaluate("""devices => {
            window.reportedNics = devices.map(device => ({device}));
            document.dispatchEvent(new Event('visibilitychange'));
        }""", devices)
        expect(lan).to_have_count(1)

    def verify(names, networks):
        expect(lan.locator("strong")).to_have_text(names)
        expect(lan.locator("span")).to_have_text(networks)
        assert "linux-demo0" not in grid.inner_text()
        assert grid.locator("strong", has_text="linux-demo0").count() == 1
        check_tile_alignment(grid)

    verify("vtnet1", "192.0.2.1/24")
    status("vtnet1", "vlan42", "vtnet1", "")
    verify("vtnet1, vlan42", "192.0.2.1/24 198.51.100.1/24")
    status("vlan42")
    verify("vlan42", "198.51.100.1/24")
    status()
    verify("vtnet1", "192.0.2.1/24")


def check_tile_alignment(grid):
    assert grid.evaluate("""g=>{
        const tiles=Array.from(g.children).slice(0,6);
        const r=n=>n.getBoundingClientRect(), value=t=>[...t.querySelectorAll("strong")].find(x=>x.clientWidth);
        return tiles.length===6 && tiles.every((t,i)=>{
            const u=tiles[i^1], a=value(t), b=value(u);
            return a && b && Math.abs(r(t).height-r(u).height)<=1 &&
                Math.abs(r(a).top-r(b).top)<=1 && t.scrollWidth<=t.clientWidth+1 &&
                t.scrollHeight<=t.clientHeight+1;
        });
    }"""), grid.inner_text()


def check_all_panels(page, frame, main, dialog, width):
    """No desktop maximum width, duplicate headings, or scrollboxes in sortable lists."""
    from playwright.sync_api import expect

    def opened(key):
        page.locator("#daed-tab-" + key).click()
        expect(page.locator("#daed-tab-" + key)).to_have_attribute("aria-selected", "true")

    for index, key in enumerate(("log", "config", "dns", "routing", "group", "node", "subscription"), 1):
        opened(key)
        expect(main.locator("h1")).to_have_text(PAGES[index])
        expect(main.locator("h1")).to_be_hidden()
        panel = main.locator("#log" if key == "log" else ".resource-section").first
        panel.wait_for()
        page.wait_for_function("""key=>{
            const frame=document.querySelector('#daed-console-frame'), d=frame.contentDocument;
            const panel=d.querySelector(key==="log" ? "#log" : ".resource-section");
            if (!panel || !panel.clientWidth) return false;
            const r=panel.getBoundingClientRect();
            const goal=innerHeight-55-16-(frame.getBoundingClientRect().top+scrollY);
            return r.left<1 && Math.abs(r.width-frame.clientWidth)<1 &&
                r.bottom>=goal-2 && d.documentElement.scrollWidth<=frame.clientWidth+1 &&
                Math.abs(d.documentElement.scrollHeight-frame.clientHeight)<=1;
        }""", arg=key)
        assert panel.locator(":scope > div + div > .overflow-y-auto").evaluate_all(
            "items=>items.every(n=>n.scrollHeight<=n.clientHeight+2)"), (width, key)
        if key not in ("config", "dns", "routing", "node"):
            continue
        if key == "node":
            panel.locator("button:has(svg.lucide-pencil)").first.click()
        else:
            main.get_by_role("button", name="添加", exact=True).first.click()
        dialog.locator('[data-slot="tabs"]').first.wait_for()
        page.wait_for_function("""()=>{
            const f=document.querySelector('iframe'), r=f.getBoundingClientRect();
            const el=f.contentDocument.querySelector('[data-slot="dialog-content"][data-state=open]');
            const b=el.getBoundingClientRect();
            const top=Math.max(r.top,61), bot=Math.min(innerHeight-55,r.bottom);
            return Math.abs(b.left)<1 && Math.abs(b.width-r.width)<1 &&
                Math.abs(r.top+b.top-top)<2 && Math.abs(r.top+b.bottom-bot)<2 &&
                el.scrollWidth<=el.clientWidth+2;
        }""")
        if key == "node":
            assert dialog.get_by_role("tab").evaluate_all("""tabs=>tabs.length===11 &&
                tabs.every(t=>t.getBoundingClientRect().left>=0 && t.getBoundingClientRect().right<=innerWidth+1)""")
        if key == "dns":
            dialog.get_by_role("tab").nth(1).click()
            dialog.locator(".monaco-editor").first.wait_for()
            page.wait_for_function("""()=>{
                const e=document.querySelector('iframe').contentDocument.querySelector('.monaco-editor');
                return e && e.clientHeight>=120 &&
                    Math.abs(e.clientHeight-e.parentElement.parentElement.parentElement.clientHeight)<3;
            }""")
        dialog.locator('[data-slot="dialog-close"]').click()
        expect(dialog).to_have_count(0)
    for key in ("general", "diagnose"):
        opened(key)
        pane = page.locator("#pane-" + key)
        expect(pane).to_be_visible()
        assert pane.evaluate("""e=>e.clientWidth===e.parentElement.clientWidth &&
            e.scrollWidth<=e.clientWidth+1 && e.clientHeight>=innerHeight-55-17-e.getBoundingClientRect().top-scrollY &&
            [...e.children].filter(n=>n.clientWidth).every(n=>Math.abs(n.offsetWidth-e.clientWidth)<2)"""), (key, width)
    opened("overview")
    check_tiles(page, main)


def check_workspace(page, frame, main, dialog):
    """The outer page owns scrolling. A draft must fit in its visible area."""
    from playwright.sync_api import expect

    for width, height in ((2440, 1200), (1416, 865), (804, 805), (390, 820), (320, 728)):
        page.set_viewport_size({"width": width, "height": height})
        page.locator("#daed-tab-overview").click()
        expect(main.locator('h1')).to_have_text("总览")
        expect(main.locator('h1')).to_be_hidden()
        main.get_by_role('button', name="编辑分组资源").nth(1).wait_for()
        page.wait_for_function("""() => {
            const f=document.querySelector('#daed-console-frame'), d=f.contentDocument;
            return d.querySelector('.traffic-panel') && f.clientHeight >= d.body.offsetHeight - 1 &&
                Math.abs(d.documentElement.scrollHeight - f.clientHeight) <= 1 &&
                f.clientHeight <= Math.max(d.body.offsetHeight + 2, innerHeight);
        }""")
        for selector in ("#maintabs", "#pane-console", "#daed-console-frame"):
            rect = page.locator(selector).bounding_box()
            assert abs(rect["x"] - 20) < 1 and abs(rect["width"] - (width - 40)) < 1, (width, selector, rect)
        assert frame.locator(".traffic-panel").evaluate("""n=>{
            const card=n.getBoundingClientRect();
            const go=document.querySelector('.console-shortcut').getBoundingClientRect();
            const bar=document.querySelector('.console-header').getBoundingClientRect();
            const sameRow=go.right <= bar.left && Math.abs(go.top-bar.top) <= 6;
            return card.left<1 && Math.abs(card.right-innerWidth)<1 && card.top<=106 &&
                (sameRow || (innerWidth < 320 && go.top>=bar.bottom)) &&
                Math.max(bar.bottom,go.bottom)<card.top && document.documentElement.scrollWidth<=innerWidth;
        }"""), width
        assert main.locator('.summary-panel .overflow-y-auto').evaluate_all("""rows=>rows.length>=3 &&
            rows.every(n=>n.scrollHeight<=n.clientHeight+2)""")
        main.get_by_role("button", name="编辑分组资源").nth(1).click()
        expect(dialog).to_contain_text("tg")
        page.wait_for_function("""() => {
            const f=document.querySelector('iframe'), d=f.contentDocument;
            const b=d.querySelector('[data-slot="dialog-content"]').getBoundingClientRect();
            const t=f.getBoundingClientRect().top;
            const start=Math.max(t,61), end=Math.min(innerHeight-55,t+f.clientHeight);
            return b.top+t>=start && b.bottom+t<=end &&
                Math.abs(b.top+b.bottom+2*t-start-end)<4;
        }""")
        dialog.locator('[data-slot="dialog-close"]').click()
        expect(dialog).to_have_count(0)
        page.locator("#daed-tab-log").click()
        expect(main.locator('h1')).to_have_text("日志")
        page.wait_for_function("""()=>{
            const f=document.querySelector('iframe');
            return f.clientHeight<=window.innerHeight &&
                Math.abs(f.clientHeight-f.contentDocument.documentElement.scrollHeight)<=1;
        }""")
        check_all_panels(page, frame, main, dialog, width)
    # A short landscape window can leave only a dialog heading above the footer.
    page.set_viewport_size({"width": 844, "height": 390})
    page.locator("#daed-tab-subscription").click()
    main.get_by_role("button", name="添加", exact=True).first.click()
    dialog.wait_for()
    page.wait_for_function("""()=>{
        const frame=document.querySelector('iframe'), y=frame.getBoundingClientRect().y, d=frame.contentDocument;
        const body=d.querySelector('[data-slot="dialog-body"]');
        if (!body || body.clientHeight<100) return false;
        return [...body.querySelectorAll("input")].filter(n=>n.clientWidth).every(n=>{
            const r=n.getBoundingClientRect();
            return r.top+y>=61 && r.bottom+y<=innerHeight-55;
        });
    }""")
    dialog.locator('[data-slot="dialog-close"]').click()
    expect(dialog).to_have_count(0)
    # Radix normally sees a taller viewport than the part between host bars.
    # A fifth option used to be positioned underneath the 55 px footer.
    page.set_viewport_size({"width": 768, "height": 650})
    page.locator("#daed-tab-overview").click()
    frame.locator('.console-header button:has(svg.lucide-palette)').click()
    palette = frame.locator('[data-slot="popover-content"][data-state="open"]')
    expect(palette).to_be_visible()
    page.wait_for_function("""() => {
        const f=document.querySelector('iframe'), t=f.getBoundingClientRect().top;
        const p=f.contentDocument.querySelector('[data-slot="popover-content"]');
        const box=p.getBoundingClientRect();
        return t+box.top>=Math.max(61,t)-1 && t+box.bottom<=innerHeight-54 &&
            (p.scrollHeight<=p.clientHeight || getComputedStyle(p).overflowY==='auto');
    }""")
    page.keyboard.press('Escape')
    expect(palette).to_have_count(0)
    page.locator("#daed-tab-group").click()
    main.locator("button:has(svg.lucide-settings2)").first.click()
    dialog.wait_for()
    for i in range(5):
        dialog.locator("[data-slot=select-trigger]").first.click()
        options = frame.get_by_role("option")
        expect(options).to_have_count(5)
        options.nth(i).click()
        expect(options).to_have_count(0)
    dialog.locator('[data-slot="dialog-close"]').click()
    expect(dialog).to_have_count(0)
    print("10 full-width panels at 5 sizes, equal interface tiles, landscape, palette and 5 strategies OK")


def fixture_page(browser, web, dark=False):
    errors = []
    page = browser.new_page(locale="zh-CN", viewport={"width": 1512, "height": 960},
                            color_scheme="dark" if dark else "light", service_workers="block")
    page.set_default_timeout(4500)
    page.on("pageerror", lambda e: errors.append(e.stack[:350]))
    if dark:
        # Exercise the older-browser fallback for shortcuts that use pushState.
        page.add_init_script("Object.defineProperty(window,'navigation',{value:undefined,configurable:true})")
    page.add_init_script("if(location.protocol==='http:') localStorage.setItem('token','offline-ui-fixture');")
    source = VIEW.read_text(encoding="utf-8")
    host = ('<!doctype html><meta charset="utf-8"><style>body{margin:0;min-width:320px;font:14px/1.45 sans-serif}'
            '*{box-sizing:border-box}#maintabs{display:flex;gap:4px;margin:0;padding:0;list-style:none}'
            '#maintabs a{display:block}.table-responsive{overflow:auto}.table{width:100%}'
            '@media(max-width:767px){.table-responsive td{white-space:nowrap}}'
            + ('body{color:#eee;background:#222}' if dark else 'body{color:#222;background:#fff}')
            + '</style><script>' + SHELL + '</script><style>' + source.split("<style>", 1)[1])

    parsed = {}

    def serve(route):
        req = route.request
        path = urlsplit(req.url).path
        if not req.url.startswith(HOST + "/"):
            return route.abort()
        if path == "/ui/daed":
            return route.fulfill(content_type="text/html; charset=utf-8", body=host)
        if path.startswith("/daed-ui/api/"):
            key = path[len("/daed-ui/api/"):]
            if key == "configs/parsed":
                # The editor asks its API to render a draft and parse it again. Echo
                # the untouched fields. The real parser is tested in the Rust suite.
                data = req.post_data_json
                if "parsedGlobal" in data:
                    parsed.update(data["parsedGlobal"])
                reply = {"parseStatus": "ok", "global": "global {\n log_level: info\n}",
                         "parsedGlobal": parsed, "parseError": None}
                return route.fulfill(content_type="application/json", body=json.dumps(reply))
            if key.startswith("events/"):
                return route.fulfill(content_type="text/event-stream", body=": offline\n\n")
            return route.fulfill(content_type="application/json", body=json.dumps(fixture(key)))
        name = path[len("/daed-ui/"):] or "index.html"
        if path.startswith("/daed-ui/") and name in web:
            mime = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css",
                    ".ttf": "font/ttf", ".webp": "image/webp"}[Path(name).suffix]
            return route.fulfill(content_type=mime, body=web[name])
        errors.append("unexpected local path " + path)
        return route.abort()

    page.route("**/*", serve)
    return page, errors, host


def check_product_version(page):
    from playwright.sync_api import expect

    badge = page.locator(".page-content-head h1 > #daed-product-version")
    star = page.locator(".menu-favorite-star")
    expect(badge).to_have_count(0)
    page.evaluate("window.favorite = document.querySelector('.menu-favorite-star')")

    def refresh(value):
        page.evaluate("""value => {
            window.coreVersion = value;
            document.dispatchEvent(new Event('visibilitychange'));
        }""", value)

    installed = json.loads((ROOT / "os-daed/usr/local/opnsense/version/daed").read_text())["product_version"]
    for val in (installed, installed, "3.8.0", "3.10.1-rc.2"):
        refresh(f"daed rust-native product {val} dae-core=hash profile=release")
        expect(badge).to_have_text("v" + val)
        expect(badge).to_be_visible()
        assert badge.evaluate("n => n.nextElementSibling === window.favorite && n.tabIndex === -1")
    for val in (None, "", 39, "dae-core=3.9.0", "daed rust-native product 3.9.0<img>"):
        refresh(val)
        expect(badge).to_have_count(0)
    refresh(f"daed rust-native product {installed} dae-core=hash")
    for width in (320, 375, 768, 1512, 2194):
        page.set_viewport_size({"width": width, "height": 840})
        assert badge.evaluate("""n => {
            const rect=n.getBoundingClientRect(), heading=n.parentElement.getBoundingClientRect();
            return rect.right <= innerWidth && rect.left > heading.left && rect.height < heading.height
                && heading.height <= 26 && n.nextElementSibling.getBoundingClientRect().left >= rect.right - 1;
        }"""), width
    page.locator("#daed-tab-diagnose").click()
    expect(badge).to_have_text("v" + installed)
    page.locator("#daed-tab-overview").click()
    assert star.evaluate("n=>n===window.favorite")
    # Some OPNsense layouts omit the favorite control entirely.
    refresh(None)
    star.evaluate("n=>n.remove()")
    refresh(f"daed rust-native product {installed} dae-core=hash")
    expect(badge).to_have_count(1)
    expect(badge).to_have_text("v" + installed)
    print("product version, invalid fields, rollback, favorite and 5 sizes OK")


def browser_check(browser, web, dark=False):
    from playwright.sync_api import expect

    page, errors, host = fixture_page(browser, web, dark)
    # First visit from a saved pop-out link. Even injected URL data must not change
    # the navigation destination. No localStorage API base has been primed yet.
    entry = "/ui/daed?daed_standalone=1"
    page.goto(HOST + entry + "&panel=https://other.invalid&next=https://other.invalid")
    expect(page.locator("#workspace-main h1")).to_contain_text("总览")
    assert urlsplit(page.url).path == "/daed-ui/"
    assert page.evaluate("localStorage.getItem('endpointURL')") == HOST + "/daed-ui/api"
    assert not errors, errors
    expect(page.locator('[data-slot="sidebar"]')).to_be_visible()
    expect(page.locator("#workspace-main h1")).to_be_visible()
    assert page.locator("#workspace-main > .mx-auto").evaluate("n=>getComputedStyle(n).maxWidth=='1600px'")
    page.goto(HOST + entry + "&panel=group")
    expect(page.locator("#workspace-main h1")).to_contain_text("群组")
    page.evaluate("localStorage.removeItem('endpointURL')")
    page.goto(HOST + "/ui/daed")
    expect(page.locator("#btn-popout")).to_have_attribute("href", entry)
    frame = page.frame_locator("#daed-console-frame")
    main = frame.locator("#workspace-main")
    dialog = frame.locator('[data-slot=dialog-content][data-state=open]').last
    def fits(locator):
        assert locator.evaluate("el=>el.scrollWidth<=el.clientWidth+2"), (
            width, title, locator.evaluate("n=>[n.id,n.className,n.clientWidth,n.scrollWidth]"))
    # Simulate a theme with a 320px minimum and a narrow desktop scrollbar.
    # Only the DAED host should be allowed to shrink below the theme minimum.
    stop = page.locator('#daed-stop-dialog')
    for width in (312, 367, 415, 560, 680, 1160):
        title = 'OPNsense'
        page.set_viewport_size({"width": width, "height": 820})
        page.evaluate("() => { window.testTun = {counters_valid:true, odrop:13, idrop:0} }")
        page.locator('#srv-status-tag').click()
        expect(page.locator('#daed-tab-diagnose')).to_be_focused()
        expect(page.locator('#nic-tbody td[data-label]')).to_have_count(4)
        page.locator('#dp-details summary').click()
        expect(page.locator('#dp-list .dp-pair')).to_have_count(54)
        pairs = page.locator('#dp-list .dp-pair')
        for label, values in [("连接重置", "3 / 1"), ("拒绝连接", "2 / 4"), ("未处理的输入包", "7"),
                              ("单组连接峰值", "64 / 2"), ("窗口内桥接检查", "25 / 45"),
                              ("内核至 DAED 累计丢包", "13"), ("DAED 至内核累计丢包", "0"),
                              ("优选其他连接", "8 / 41"), ("无法采样", "2"), ("已监测", "4"),
                              ("观察到的重传", "3"), ("符合辅助条件", "4"),
                              ("单轮处理 P99", "≤ 750 µs"), ("启动后最长", "35.00 ms"),
                              ("超过 5 / 25", "28 / 1"),
                              ("待读包数采样峰值", "980"), ("达到 128 包", "22 / 430"),
                              ("达到 512 / 960", "5 / 1"), ("扩大收包批次的轮数", "52"),
                              ("读满批次", "19 / 7"), ("近期活跃上传", "3"), ("窗口限额", "27"),
                              ("近期活跃下载", "5"), ("上下行同时活跃", "22"),
                              ("回包线程已发送", "905 / 92"), ("未回报包数", "6 / 146"),
                              ("回包队列容量", "208 包"), ("回包队列满时等待", "17"),
                              ("回包线程累计 CPU", "3.14 s"),
                              ("事件等待最长超时", "1.72 ms"), ("回包最长排队", "3.50 ms"),
                              ("单批回写最长", "7.90 ms"), ("排队或回写超过", "2"),
                              ("HTTP/2 尾包辅助", "已启用"), ("辅助帧已确认", "5 / 6"),
                              ("超时前观察到重传", "3"), ("因限频跳过", "1")]:
            expect(pairs.filter(has_text=label).locator('b')).to_have_text(values)
        fits(page.locator('#dp-panel'))
        fits(page.locator('#dp-list'))
        if width == 312:
            page.evaluate('''() => {
                window.modernPerf = {h2_tail: perf.h2_tail, carrier: perf.carrier, ingress: perf.ingress, batch:perf.batch, writer:perf.writer};
                delete perf.ingress; delete perf.batch; delete perf.writer;
                perf.parallel_upload = {probes:31,hits:16};
            }''')
            expect(pairs).to_have_count(33, timeout=12000)
            expect(pairs.filter(has_text="多路上传读到数据").locator("b")).to_have_text("16 / 31")
            page.evaluate('''() => {
                delete perf.h2_tail; delete perf.carrier; delete perf.parallel_upload;
                delete window.testTun.odrop;
            }''')
            expect(pairs).to_have_count(23, timeout=12000)
            expect(pairs.filter(has_text="内核至 DAED 累计丢包")).to_contain_text("未知")
            expect(pairs.filter(has_text="优选其他连接")).to_have_count(0)
            expect(pairs.filter(has_text="多路上传读到数据")).to_have_count(0)
            # The 3.10.0 build includes the queue counters without the
            # experimental carrier/HTTP2 counters from the earlier trial.
            page.evaluate("""() => {
                Object.assign(perf, window.modernPerf);
                delete perf.h2_tail; delete perf.carrier;
            }""")
            expect(pairs).to_have_count(45, timeout=12000)
            expect(pairs.filter(has_text="回包最长排队").locator("b")).to_have_text("3.50 ms")
            expect(pairs.filter(has_text="HTTP/2 尾包辅助")).to_have_count(0)
            fits(page.locator('#dp-list'))
            page.evaluate("() => Object.assign(perf, window.modernPerf)")
            expect(pairs).to_have_count(54, timeout=12000)
            page.evaluate("() => { perf.h2_tail.state = 'stopped' }")
            expect(pairs.filter(has_text="HTTP/2 尾包辅助")).to_contain_text("异常自动停用", timeout=12000)
            page.evaluate("() => { perf.h2_tail.state = 'armed' }")
        page.locator('#dp-details summary').click()
        for node in ('html', '#daed-root', '#srv-summary', '#pane-diagnose'):
            fits(page.locator(node))
        for node in page.locator('#pane-diagnose .table-responsive').all():
            fits(node)
        page.locator('#btn-stop').click()
        expect(stop).to_be_visible()
        expect(page.locator('#daed-stop-cancel')).to_be_focused()
        fits(stop)
        if width % 2:
            page.keyboard.press("Escape")
        else:
            page.locator('#daed-stop-cancel').click()
        expect(stop).to_be_hidden()
        expect(page.locator('#btn-stop')).to_be_focused()
        assert 'stop' not in page.evaluate("window.daedRequests")
    # Opening the last tab on desktop and then rotating to a phone must keep it
    # visible without another click or a document scroll.
    for key in ("general", "diagnose", "subscription"):
        page.set_viewport_size({"width": 1280, "height": 820})
        page.locator("#daed-tab-" + key).click()
        for width in (320, 768, 430):
            page.set_viewport_size({"width": width, "height": 820})
            page.wait_for_function("""id=>{
                const item=document.getElementById(id), parent=item.closest('ul');
                const r=item.getBoundingClientRect(), p=parent.getBoundingClientRect();
                return item.getAttribute('aria-selected')==='true' && r.left>=p.left-1 && r.right<=p.right+1;
            }""", arg="daed-tab-" + key, timeout=1800)
    # Exercise submit against the local stub only.
    page.locator('#btn-stop').click()
    page.locator('#daed-stop-confirm').click()
    expect(stop).to_be_hidden()
    assert page.evaluate("window.daedRequests").count('stop') == 1
    page.locator("#daed-tab-overview").click()
    check_sources(page, main, dialog)
    for width, height in SIZES:
        page.set_viewport_size({"width": width, "height": height})
        nav = page.locator('#maintabs a[aria-controls="pane-console"]')
        expect(nav).to_have_count(8)
        expect(page.locator("#maintabs [role=tab]")).to_have_text(PAGES + ["通用设置", "体检与网卡"])
        expect(frame.locator('.shell-mobile-nav')).to_be_hidden()
        expect(frame.locator('[data-slot="sidebar"]')).to_be_hidden()
        expect(frame.locator('.console-header')).to_be_visible()
        for i, title in enumerate(PAGES):
            nav.nth(i).click()
            expect(page.locator('#maintabs [aria-selected="true"]')).to_have_text(title)
            key = nav.nth(i).get_attribute("data-daed-tab")
            expect(page.locator("#btn-popout")).to_have_attribute("href", entry + ("&panel=" + key if i else ""))
            expect(page.locator('#pane-console')).to_have_attribute("aria-labelledby", nav.nth(i).get_attribute("id"))
            assert nav.nth(i).evaluate("""n=>{
                const p=n.closest('ul').getBoundingClientRect(), t=n.getBoundingClientRect();
                return p.left<=t.left+1 && p.right>=t.right-1;
            }"""), (width, title)
            expect(main.locator("h1")).to_contain_text(title)
            if i == 1:
                main.locator('button:has(svg.lucide-settings),button:has(svg.lucide-settings2),[role=combobox]').first.wait_for()
            elif i == 0:
                main.get_by_role("button", name="编辑分组资源").nth(1).click()
            else:
                main.get_by_role("button", name="添加", exact=True).first.click()
            assert not errors, (title, errors[:3])
            fits(frame.locator("body"))
            fits(main)
            if i == 1:
                if width in (1512, 320):
                    check_editors(frame, main, dialog, title)
                continue
            dialog.wait_for()
            fits(dialog)
            assert dialog.evaluate("d=>d.clientWidth") <= width
            if i == 0:
                expect(dialog).to_contain_text("tg")
                assert dialog.evaluate("d=>d.clientHeight") < 330
                for symbol in ("list-plus", "network"):
                    btn = dialog.locator("button:has(svg.lucide-" + symbol + ")")
                    assert 44 <= btn.evaluate("n=>n.clientHeight") <= 104
                # Switching to another resource may not discard a modal draft.
                page.locator("#daed-tab-dns").click()
                expect(dialog).to_be_visible()
                expect(page.locator('#maintabs [aria-selected="true"]')).to_have_text("总览")
                page.locator("#daed-tab-diagnose").click()
                expect(page.locator("#dp-panel")).to_be_visible()
                page.locator("#daed-tab-overview").click()
                expect(dialog).to_be_visible()
                dialog.locator("button:has(svg.lucide-network)").click()
                dialog.locator("input").first.wait_for()
                fits(dialog)
            if width in (1512, 320):
                check_editors(frame, main, dialog, title)
            else:
                dialog.locator("button[data-slot=dialog-close]").click()
                expect(dialog).to_have_count(0)
        assert not errors, errors[:3]
        print("dark" if dark else "light", width, "8 views OK")
    # Native shortcuts and both directions of browser history must also update the host.
    page.set_viewport_size({"width": 1200, "height": 880})
    page.locator("#daed-tab-overview").click()
    expect(main.locator("h1")).to_have_text("总览")
    main.locator(".console-shortcut").click()
    expect(main.locator("h1")).to_have_text("路由")
    selected = page.locator('#maintabs [aria-selected=true]')
    expect(selected).to_have_text("路由")
    # A hash transition inside the frame never reloads the top-level document.
    page.evaluate("history.back()")
    expect(selected).to_have_text("总览")
    page.evaluate("history.forward()")
    expect(selected).to_have_text("路由")
    page.locator('#daed-tab-routing').press('ArrowRight')
    expect(selected).to_have_text("群组")
    expect(main.locator("h1")).to_have_text("群组")
    page.locator('#daed-tab-group').press('End')
    expect(selected).to_have_text("体检与网卡")
    page.locator('#daed-tab-diagnose').press('Home')
    expect(selected).to_have_text("总览")
    expect(main.locator("h1")).to_have_text("总览")
    # Exercise the actual embedding boundaries, including an OPNsense footer
    # parsed *after* the plugin script. No scrolling of the router itself.
    host = host.replace("</script><style>", (
        '</script><header class="page-head" style="position:fixed;top:0;height:61px;width:100%;z-index:2">'
        '</header><header class="page-content-head" style="padding:78px 12px 0">'
        '<h1 style="font:600 25px/1 sans-serif;margin:0">服务: Rust DAED'
        '<i class="menu-favorite-star" style="display:inline-block;width:21px"></i></h1>'
        '</header><section style="padding:19px 20px 74px"><style>'
    ), 1) + ('</section><footer class="page-foot" '
             'style="position:fixed;bottom:0;height:55px;width:100%;z-index:2"></footer>')
    page.route(HOST + "/ui/daed", lambda route: route.fulfill(content_type="text/html; charset=utf-8", body=host))
    page.reload()
    check_product_version(page)
    check_workspace(page, frame, main, dialog)
    # A blocked storage write must not hand requests off to OPNsense's own /api.
    page.goto("about:blank")
    page.add_init_script("""if(location.protocol==='http:') localStorage.removeItem('endpointURL');
        const put = Storage.prototype.setItem;
        Storage.prototype.setItem=function(k,v){
            if(k==='endpointURL') throw new DOMException('disabled','SecurityError');
            return put.call(this,k,v);
        }""")
    page.goto(HOST + entry)
    expect(page.locator("#daed-endpoint-error")).to_be_visible()
    assert page.locator("#btn-popout").get_attribute("href") is None
    expect(page.locator("#daed-console-frame")).to_have_attribute("src", "about:blank")
    assert not errors, errors
    page.close()


if __name__ == "__main__":
    from playwright.sync_api import sync_playwright
    cli = argparse.ArgumentParser()
    cli.add_argument("--channel", help="e.g. msedge, otherwise Playwright Chromium")
    args = cli.parse_args()
    bundle = runpy.run_path(str(ROOT / "scripts/build-opnsense-pkg.py"))["package_web"]
    tree = bundle(ROOT / "daed-web.tar.gz")
    with sync_playwright() as driver:
        browser = driver.chromium.launch(channel=args.channel, headless=True, args=["--disable-background-networking"])
        try:
            for dark in (False, True):
                browser_check(browser, tree, dark)
        finally:
            browser.close()
