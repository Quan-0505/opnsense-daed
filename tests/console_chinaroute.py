"""Click the ChinaRoute controls on an isolated host page. No live requests."""
import argparse
from pathlib import Path
from console_browser import HOST, SHELL, VIEW

ROUTE_SHELL = """
window.routeData={enabled:true, source:'ChinaRoute',mode:'hybrid_cn', auto:true, hold:false,
    entries:8445,ipv4:44682,ipv6:51209,prefixes:8442,rollback:true,previous:true,
    updated:Math.floor(Date.now()/1000)-3600,checked:Math.floor(Date.now()/1000)-12};
window.routeFail=false;
window.auditScenario='ok';
window.crossScenario='mixed';
window.egressMode='off';
function egressReply() {
    const mode=window.egressMode;
    const now=Math.floor(Date.now()/1000);
    if(mode==='many')return {status:'active',dynamic:true,detected:284,seeds:6,observed:3298,
        dropped:3,busy:1,limited:2,protected:11,unbound:2,pending:4,rounds:5,expires:now+3000,
        rows:Array.from({length:256},(_,i)=>({
            name:'#a012b34'+i.toString(16).padStart(3,'0'),mode:i===0?'proxy':'direct',group:'proxy',origin:'dns',fallback:i%2===0,
            measured:now-250,since:now-1200,expires:now+3100,addresses:7,selected:2,captured:i===0?3:0,reason:'stable',
            metrics:{direct:{median:110,ok:5,rounds:5,score:110},proxy:{median:99,ok:5,rounds:5,score:99}}
        }))};
    if(!['direct','ai','mismatch'].includes(mode))return {status:mode,rows:[]};
    const direct=mode==='direct';
    return {status:'active',expires:now+3600,rounds:5,rows:[{
        name:'minimax.io',mode:direct?'direct':'ai',measured:now,since:now-1200,
        addresses:18,selected:2,captured:direct?0:2,reason:direct?'initial':'faster',
        metrics:{direct:{median:920,ok:direct?15:4,rounds:direct?15:5,score:direct?920:1920},
                 ai:{median:1010,ok:direct?15:5,rounds:direct?15:5,score:1010}}
    }]};
}
function crossReply(){
    const status=window.crossScenario;
    if(status==='unavailable')return {status:'unavailable',reason:'unverified'};
    if(status==='changedDuring')return {status:'unavailable',reason:'changed'};
    const detail=Array.from({length:14},()=>({requests:4,answers:4,unique:1,uniquePF:0,uniqueCN:0,tcp_proxy:4,udp_proxy:4}));
    if(status==='mixed')Object.assign(detail[9],{answers:72,unique:18,uniquePF:2,uniqueCN:2,tcpBypass:8,udpBypass:8,
        tcp_pf:8,tcp_ai:64,tcp_proxy:0,udp_pf:8,udp_ai:64,udp_proxy:0});
    const sample=['changed','expired'].includes(status)?{status}:
        status==='missing'||status==='partial'||status==='loop'?null:
        {status:'sample',detail,paths:detail.flatMap((d,id)=>d.tcpBypass?
        [[id,0,150,3,0,64],[id,0,150,3,1,8],[id,1,150,3,0,64],[id,1,150,3,1,8]]:
        [[id,0,200,2,0,4],[id,1,200,2,0,4]]),totals:{requests:56},checked:Math.floor(Date.now()/1000)-60};
    const examples=Array.from({length:14},(_,id)=>({id,cn:id===9,sites:2,dns:52,server:1,
        conditional:id===9,tcp:{line:150,action:'ai'},udp:{line:36,action:'block'}}));
    if(['direct','ai','mismatch'].includes(window.egressMode)) {
        const direct=window.egressMode==='direct';
        examples[9].selection=direct?'direct':'ai';
        examples[9].udp={line:150,action:'ai'};
        if(window.egressMode!=='mismatch'){
            detail[9]={requests:4,answers:8,unique:2,uniquePF:direct?2:0,uniqueCN:direct?2:0,
                       [direct?'tcp_pf':'tcp_ai']:8,[direct?'udp_pf':'udp_ai']:8};
            sample.paths=sample.paths.filter(p=>p[0]!==9).concat([0,1].map(p=>[9,p,150,direct?0:3,direct?1:0,8]));
        }
    }
    return {status:status==='partial'?'partial':'ok',dnsManaged:status!=='partial',sample,
        geoSites:3,geoIPs:2,classes:8,segments:7000,examples,hints:{conditional:15,loop:status==='loop'?1:0},
        request:3,response:0,patterns:700,regex:12,nameCount:34,literalOverlap:22,telegram:true,
        telegramOverlap:0,operators:[{id:1,line:3,type:'udp',area:'cn'}],
        overrides:[{count:1,dns:52,route:150,action:'ai'}]};
}
function auditReply(){
    const base={equal:true,space:4294967296,spans:51406,expected:950361735,observed:950361735,missing:0,extra:0};
    const live={...base,observed:950361738,expected:950361738};
    const proofs={source:base,live,current:base,candidate:base,anchor:true};
    const counts={conflict:0,duplicate:0,impossible:0,priority:1,skipped:0,bypass:0,process:1};
    const rules={status:'ok',rules:28,checked:28,counts,fallback:233,symbolic:13,pfChecked:1,
       issues:[{kind:'priority',line:114,end:119,before:[36],axis:'domain'},{kind:'process',line:1,end:1}]};
    if(auditScenario==='conflict'){
        proofs.live={...base,equal:false,missing:1,extra:1};
        counts.conflict=1;counts.bypass=1;counts.impossible=1;counts.duplicate=1;
        rules.issues.unshift({kind:'conflict',line:25,end:27,before:[3,5],covering:2},
          {kind:'bypass',line:28,end:28,addresses:5},{kind:'duplicate',line:29,end:29,before:[12]},
          {kind:'impossible',line:30,end:30});
    }
    if(auditScenario==='incomplete'){
        proofs.current={...base,equal:false,missing:4,extra:0};
        rules.status='partial';counts.skipped=2;rules.checked=26;rules.truncated=1;
        rules.issues.unshift({kind:'skipped',line:201,end:202});
    }
    return {rules,proofs};
}
const ordinaryAjax=$.ajax;
$.ajax=function(req){
    const op=req.url.split('/').pop(), result=ordinaryAjax(req), data=result.reply;
    if(op==='status'){
        Object.assign(data,{scope:'lan',status:'running',chinaroute:{...routeData},
           pf:{routes:4,direct_table_entries:routeData.entries,direct_table:'daed_route4'}});
    }else if(op==='diagnose'){
        const status=window.dnsStatus||'idle';
        data.checks.push({name:'DAED DNS 出口',status,detail:status==='idle'?
            '当前没有可核对的 IPv4 UDP 53 连接':status==='warn'?
            '4/4 条连接的源地址与当前路由不同。发起新查询后再核对':'4 条 IPv4 UDP 53 连接的源地址与当前路由一致'});
    }else if(op==='get'){
        Object.assign(data.daed.general,{scope_mode:'lan',route_auto:'1',route_keep:'192.0.2.4',
            bypass_mode:{hybrid_cn:{selected:1}}});
    }else if(op==='routePreview'){
        const {proofs,rules}=auditReply();
        if(routeFail)Object.assign(data,{status:'failed',reason:'ChinaRoute 为空或过大',rules});
        else Object.assign(data,{status:'ok',rules,cross:crossReply(),preview:{...routeData,egress:egressReply(),proofs,incoming:456,outgoing:22,protected:3}});
    }else if(op==='routeSync'||op==='routeRestore'){
        const restore=op==='routeRestore';
        Object.assign(routeData,{hold:restore,rollback:!restore,entries:restore?8444:8445});
        Object.assign(data,{status:'ok',changed:true,chinaroute:routeData});
    }else if(op==='set'){
        window.sentGeneral=JSON.parse(req.data).daed.general;
        data.result='saved';
    }else if(op==='reconfigure'){data.status='ok';}
    return result;
};
"""


def check(browser, width, dark, output=None, sheet=""):
    from playwright.sync_api import expect

    page = browser.new_page(locale="zh-CN", viewport={"width": width, "height": 920},
                            color_scheme="dark" if dark else "light", service_workers="block")
    errors = []
    page.set_default_timeout(5500)
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    theme = "body{color:#ddd;background:#1b2026}" if dark else "body{color:#333;background:#f7f7f7}"
    common = ("*{box-sizing:border-box}body{margin:0;font:14px/1.5 sans-serif;padding:10px}"
              "button,a{font:inherit}#maintabs{display:flex;list-style:none;padding:0;flex-wrap:wrap;gap:5px}"
              "table{width:100%}.table-responsive{overflow:auto}#maintabs a{display:block}button{cursor:pointer}")
    html = ('<!doctype html><meta charset="utf-8"><style>' + common + sheet + theme +
            '</style><script>' + SHELL + ROUTE_SHELL + '</script><style>' +
            VIEW.read_text(encoding="utf-8").split("<style>", 1)[1])

    def serve(route):
        if route.request.url == HOST + "/ui/daed":
            return route.fulfill(content_type="text/html; charset=utf-8", body=html)
        if route.request.url.startswith(HOST + "/daed-ui/"):
            return route.fulfill(content_type="text/html", body="<div></div>")
        route.abort()

    def fits(selector):
        assert page.locator(selector).evaluate("""e=>e.scrollWidth<=e.clientWidth+1&&
            e.getBoundingClientRect().right<=innerWidth+1&&
            Array.from(e.querySelectorAll('button,a,select,input')).filter(n=>n.offsetWidth).every(n=>{
              const b=n.getBoundingClientRect();
              return b.left>=0&&b.right<=innerWidth+1&&n.scrollWidth<=n.clientWidth+3;
            })"""), (width, selector)

    def capture(selector, tag):
        if output:
            out = Path(output)
            out.mkdir(exist_ok=True, parents=True)
            page.locator(selector).screenshot(path=str(out / ("%d-%s-%s.png" % (
                width, "dark" if dark else "light", tag))))

    page.route("**/*", serve)
    try:
        page.goto(HOST + "/ui/daed")
        page.locator("#daed-tab-diagnose").click()
        expect(page.locator("#dr-label")).to_have_text("自动同步")
        dns = page.locator("#diag-tbody tr").filter(has_text="DAED DNS 出口")
        for status, label in (("idle", "空闲"), ("warn", "注意"), ("pass", "正常")):
            page.evaluate("s=>window.dnsStatus=s", status)
            page.locator("#btn-run-diag").click()
            expect(dns.locator(".daed-badge")).to_have_text(label)
            fits("#diag-tbody")
        expect(page.locator("#dr-active")).to_have_text("8,445")
        expect(page.locator("#dr-all")).to_have_text("95,891")
        expect(page.locator("#dr-panel a")).to_have_attribute("href", "/ui/firewall/alias")
        page.locator("#dr-compare").click()
        expect(page.locator("#dr-diff")).to_contain_text("新增 456")
        fits("#dr-panel")
        capture("#dr-panel", "summary")
        page.evaluate("window.routeFail=true")
        page.locator("#dr-compare").click()
        expect(page.locator("#dr-diff")).to_contain_text("过大")
        audit = page.locator("#da-button")
        audit.click()
        expect(page.locator("#da-ips")).to_contain_text("未完成")
        expect(page.locator("#da-policy")).to_contain_text("已检查 28 / 28")
        page.evaluate("window.routeFail=false")
        audit.click()
        expect(page.locator("#da-ips")).to_contain_text("覆盖一致")
        expect(page.locator("#da-ips")).to_contain_text("4,294,967,296")
        expect(page.locator("#da-policy")).to_contain_text("未见确定冲突")
        expect(page.locator("#da-policy li").first).not_to_be_visible()
        page.locator("#da-policy summary").click()
        expect(page.locator("#da-policy li").first).to_contain_text("114–119")
        expect(page.locator("#da-policy li").first).to_contain_text("第 36 行")
        fits("#dr-panel")
        capture("#dr-audit", "audit")
        cross = page.locator("#da-cross")
        expect(cross).to_contain_text("发现路径差异")
        expect(cross.locator(".cx-row:not(.cx-head)")).to_have_count(6)
        expect(cross.locator(".cx-hit")).to_contain_text("MiniMax")
        cross.locator(".cx-filter").click()
        expect(cross.locator(".cx-row:not(.cx-head)")).to_have_count(1)
        expect(cross.locator(".cx-hit")).to_contain_text("PF 旁路 / AI 组")
        expect(cross.locator(".cx-more")).to_be_hidden()
        toggle = cross.get_by_role("button", name="MiniMax 分流明细")
        toggle.click()
        expect(cross.locator("#cx-detail-9")).to_contain_text("64 条 · 第 150 行")
        expect(cross.locator("#cx-detail-9")).to_contain_text("8 条 · PF 旁路")
        expect(cross.locator("#cx-detail-9")).to_contain_text("2 个命中 ChinaRoute")
        expect(toggle).to_have_attribute("aria-expanded", "true")
        fits("#da-cross")
        toggle.press("Enter")
        expect(cross.locator("#cx-detail-9")).to_be_hidden()
        cross.locator(".cx-filter").click()
        cross.locator(".cx-more").click()
        expect(cross.locator(".cx-row:not(.cx-head)")).to_have_count(14)
        cross.locator(".cx-segment button").last.click()
        expect(cross.locator(".cx-filter")).to_be_hidden()
        expect(cross.locator(".cx-row:not(.cx-head)")).to_have_count(6)
        expect(cross).to_contain_text("第 150 行")
        cross.locator(".cx-toggle").first.click()
        expect(cross.locator("#cx-detail-0")).to_contain_text("判断范围")
        cross.locator("summary").click()
        expect(cross.locator(".cx-notes")).to_contain_text("上游 1")
        fits("#da-cross")
        cross.locator(".cx-segment button").first.click()
        expect(cross.locator(".cx-hit")).to_contain_text("2 / 18")
        for condition, label in (("clean", "样本一致"), ("expired", "超过 24 小时"),
                                 ("changed", "样本已停用"), ("partial", "部分完成"),
                                 ("loop", "循环"), ("unavailable", "未完成"),
                                 ("changedDuring", "检查期间配置"), ("missing", "仅规则推演")):
            page.evaluate("s => window.crossScenario=s", condition)
            audit.click()
            expect(cross).to_contain_text(label)
            expect(cross.locator(".cx-hit")).to_have_count(0)
            expect(cross.locator(".cx-filter")).to_be_hidden()
            if condition != "clean":
                expect(cross.get_by_role("button", name="终端样本")).to_have_count(0)
            expect(page.locator("#da-ips")).to_contain_text("覆盖一致")
            fits("#da-cross")
        speed = page.locator("#da-egress")
        expect(speed).to_be_hidden()
        for mode in ("direct", "ai", "mismatch"):
            page.evaluate("m=>{window.egressMode=m;window.crossScenario='clean';}", mode)
            audit.click()
            expect(speed.locator(".eg-chosen")).to_contain_text("直连" if mode=="direct" else "AI 组")
            expect(speed).to_contain_text("15 / 15" if mode=="direct" else "4 / 5")
            speed.locator("summary").click()
            expect(speed).to_contain_text("含失败成本")
            fits("#da-egress")
            fits("#da-cross")
            if mode=="mismatch":
                expect(cross).to_contain_text("未命中选定出口")
                expect(cross.locator(".cx-hit")).to_have_count(1)
            else:
                expect(cross).to_contain_text("样本一致")
                expect(cross.locator(".cx-hit")).to_have_count(0)
                cross.locator(".cx-more").click()
                cross.get_by_role("button", name="MiniMax 分流明细").click()
                expect(cross.locator("#cx-detail-9")).to_contain_text("同一出口")
                fits("#da-cross")
            capture("#da-egress", "speed-"+mode)
        for mode, text in (("unavailable", "未能核实"), ("expired", "已过期"), ("changed", "配置已变更"),
                           ("unmeasured", "等待首次测量"), ("idle", "未发现混用"), ("failed", "测速未完成")):
            page.evaluate("m=>window.egressMode=m", mode)
            audit.click()
            expect(speed).to_contain_text(text)
            expect(speed.locator(".eg-row")).to_have_count(0)
            fits("#dr-panel")
        page.evaluate("window.egressMode='many'")
        audit.click()
        expect(speed).to_contain_text("256 个域名已选路")
        expect(speed).to_contain_text("保留原规则")
        expect(speed).to_contain_text("无法确认唯一")
        expect(speed.locator(".eg-row:visible")).to_have_count(5)
        expect(speed.locator(".eg-chosen").first).to_contain_text("代理组")
        expect(speed.locator(".eg-name").first).to_contain_text("动态域名")
        fits("#da-egress")
        capture("#da-egress","discovery")
        speed.locator(".eg-overflow summary").click()
        expect(speed.locator(".eg-row:visible")).to_have_count(256)
        expect(speed.locator(".eg-name").last).to_contain_text("#a012b340ff")
        speed.locator(".eg-name").last.scroll_into_view_if_needed()
        expect(speed.locator(".eg-name").last).to_be_in_viewport()
        speed.get_by_text("如何选择出口",exact=True).click()
        expect(speed).to_contain_text("代理组 99 ms")
        fits("#da-egress")
        speed.locator(".eg-overflow summary").click()
        expect(speed.locator(".eg-row:visible")).to_have_count(5)
        page.evaluate("window.egressMode='off'")
        audit.click()
        expect(speed).to_be_hidden()
        page.locator("#da-dns").click()
        expect(page.locator("#daed-tab-dns")).to_have_attribute("aria-selected", "true")
        page.locator("#daed-tab-diagnose").click()
        page.evaluate("window.crossScenario='mixed'")
        page.evaluate("window.auditScenario='conflict'")
        audit.click()
        expect(page.locator("#da-ips")).to_contain_text("缺少 1 · 多出 1")
        expect(page.locator("#da-policy li").first).to_be_visible()
        expect(page.locator("#da-policy")).to_contain_text("发现冲突")
        expect(page.locator("#da-policy")).to_contain_text("第 3、5 行")
        expect(page.locator("#da-policy")).to_contain_text("5 个 IPv4")
        fits("#dr-panel")
        capture("#dr-audit", "warning")
        page.evaluate("window.auditScenario='incomplete'")
        audit.click()
        expect(page.locator("#da-ips")).to_contain_text("来源有变化")
        expect(page.locator("#da-policy")).to_contain_text("部分完成")
        expect(page.locator("#da-policy")).to_contain_text("另有 1 项")
        fits("#dr-panel")
        assert not page.evaluate("window.daedRequests.some(v=>['routeSync','routeRestore','reconfigure','set'].includes(v))")
        page.locator("#da-routing").click()
        expect(page.locator("#daed-tab-routing")).to_have_attribute("aria-selected", "true")
        page.locator("#daed-tab-diagnose").click()
        page.locator("#dr-rollback").click()
        expect(page.locator("#dr-confirm")).to_be_visible()
        fits("#dr-panel")
        page.locator("#dr-no").click()
        assert not page.evaluate("window.daedRequests.includes('routeRestore')")
        page.locator("#dr-rollback").click()
        page.locator("#dr-yes").click()
        expect(page.locator("#dr-label")).to_contain_text("暂停")
        expect(page.locator("#da-results")).not_to_be_visible()
        expect(page.locator("#dr-rollback")).to_be_disabled()
        page.locator("#dr-sync").click()
        expect(page.locator("#dr-label")).to_have_text("自动同步")
        page.locator("#dr-settings").click()
        pick = page.locator("#f-bypass-mode")
        expect(pick).to_have_value("hybrid_cn")
        expect(page.locator("#f-route-auto")).to_be_checked()
        expect(page.locator("#f-route-keep")).to_have_value("192.0.2.4")
        for mode in ("geoip_cn", "private_only", "alias_cn", "hybrid_cn"):
            pick.select_option(mode)
            assert page.locator("#dr-options").is_visible() == (mode in ("alias_cn", "hybrid_cn"))
        page.locator("#dr-options-check").click()
        expect(page.locator("#dr-options-preview")).to_contain_text("8,442")
        fits("#dr-options")
        capture("#dr-options", "settings")
        page.locator("#f-route-auto").uncheck()
        page.locator("#f-route-keep").fill("192.0.2.4, 198.51.100.0/24")
        page.locator("#btn-save-apply").click()
        sent = page.evaluate("window.sentGeneral")
        assert sent["route_auto"] == "0" and sent["bypass_mode"] == "hybrid_cn"
        assert sent["route_keep"] == "192.0.2.4,198.51.100.0/24"
        assert not errors, errors
        print(width, "dark" if dark else "light", "route UI OK")
    finally:
        page.close()


if __name__ == "__main__":
    from playwright.sync_api import sync_playwright

    parser = argparse.ArgumentParser()
    parser.add_argument("--channel")
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=options.channel, headless=True, args=["--disable-background-networking"])
        try:
            for dark in (False, True):
                for width in [1440, 950, 768, 656, 390, 320]:
                    check(browser, width, dark, options.output)
        finally:
            browser.close()
