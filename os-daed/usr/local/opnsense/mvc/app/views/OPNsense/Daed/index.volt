{# Rust DAED 透明代理 —— 原生 OPNsense 界面风格（对齐「应用识别」）+ 图二 DaedNext 全功能同源无缝融合 #}
<style>
    #daed-root {
        --daed-border: color-mix(in srgb, currentColor 18%, transparent);
        --daed-surface: color-mix(in srgb, currentColor 4%, transparent);
        --daed-muted: color-mix(in srgb, currentColor 58%, transparent);
    }
    .daed-tabbar-wrap {
        display: flex;
        align-items: flex-end;
        justify-content: space-between;
        gap: 8px;
        flex-wrap: wrap;
        border-bottom: 1px solid var(--daed-border);
    }
    .daed-tabbar-wrap #maintabs {
        border-bottom: none;
        margin-bottom: -1px;
    }
    .daed-tabbar-wrap #maintabs > li > a {
        padding: 7px 11px;
    }
    .daed-service-bar {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 0 2px 5px;
        font-size: 12px;
        flex-wrap: wrap;
    }
    .daed-status-tag {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 3px 9px;
        border-radius: 3px;
        border: 1px solid var(--daed-border);
        background: var(--daed-surface);
        font-variant-numeric: tabular-nums;
    }
    .daed-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #9ca3af;
        display: inline-block;
    }
    .daed-dot.is-up { background: #16a34a; }
    .daed-dot.is-starting { background: #d97706; }

    #daed-console-pane {
        padding: 0;
        overflow: hidden;
    }
    #daed-console-frame {
        display: block;
        width: 100%;
        height: calc(100vh - 235px);
        min-height: 520px;
        border: 0;
        background: transparent;
    }

    .daed-table-form td:first-child {
        width: 240px;
        vertical-align: middle !important;
        font-weight: 500;
    }
    #pane-general select.form-control {
        background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%23666' stroke-width='2.5' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolyline points='6 9 12 15 18 9'%3E%3C/polyline%3E%3C/svg%3E") !important;
        background-repeat: no-repeat !important;
        background-position: right 10px center !important;
        background-size: 12px 12px !important;
        -webkit-appearance: none !important;
        appearance: none !important;
        padding-right: 30px !important;
    }
    .daed-help-text {
        display: block;
        margin-top: 4px;
        font-size: 12px;
        color: var(--daed-muted);
    }
    .daed-iface-checks {
        display: flex;
        flex-wrap: wrap;
        gap: 10px 18px;
        padding: 4px 0;
    }
    .daed-iface-checks label {
        font-weight: normal;
        margin: 0;
        display: inline-flex;
        align-items: center;
        gap: 6px;
        cursor: pointer;
    }
    .daed-mono {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12px;
    }
    .daed-badge {
        display: inline-block;
        padding: 2px 6px;
        font-size: 11px;
        font-weight: 600;
        border-radius: 3px;
        border: 1px solid var(--daed-border);
        background: var(--daed-surface);
        margin-right: 4px;
    }
    .daed-badge-ok { color: #15803d; border-color: rgba(21, 128, 61, 0.35); background: rgba(21, 128, 61, 0.08); }
    .daed-badge-warn { color: #b45309; border-color: rgba(180, 83, 9, 0.35); background: rgba(180, 83, 9, 0.08); }
    .daed-badge-err { color: #b91c1c; border-color: rgba(185, 28, 28, 0.35); background: rgba(185, 28, 28, 0.08); }

    .daed-alert-toast {
        position: fixed;
        right: 20px;
        bottom: 20px;
        z-index: 9999;
        padding: 10px 16px;
        border-radius: 4px;
        font-size: 13px;
        box-shadow: 0 6px 20px rgba(0, 0, 0, 0.22);
        display: none;
    }
    /* 平板及主流移动端全面自适应（iPhone / Android 竖屏 360-430px、横屏、折叠屏、iPad） */
    @media (max-width: 991px) {
        .daed-tabbar-wrap {
            flex-direction: column;
            align-items: stretch;
            gap: 6px;
            border-bottom: none;
        }
        .daed-tabbar-wrap #maintabs {
            display: flex;
            flex-wrap: nowrap;
            overflow-x: auto;
            overflow-y: hidden;
            -webkit-overflow-scrolling: touch;
            scrollbar-width: none;
            border-bottom: 1px solid var(--daed-border);
            margin-bottom: 0;
            white-space: nowrap;
        }
        .daed-tabbar-wrap #maintabs::-webkit-scrollbar { display: none; }
        .daed-tabbar-wrap #maintabs > li {
            flex: 0 0 auto;
            float: none;
        }
        .daed-tabbar-wrap #maintabs > li > a {
            padding: 9px 12px;
            font-size: 13px;
            white-space: nowrap;
        }
        .daed-service-bar {
            width: 100%;
            justify-content: space-between;
            padding: 2px 0 4px;
            gap: 8px;
        }
        .daed-status-tag {
            flex: 1 1 auto;
            min-width: 0;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            padding: 5px 10px;
        }
        .daed-service-bar .btn-group .btn {
            min-width: 34px;
            min-height: 30px;
            padding: 4px 9px;
            display: inline-flex;
            align-items: center;
            justify-content: center;
        }
        #daed-console-frame {
            height: calc(100vh - 220px);
            height: calc(100dvh - 220px);
            min-height: 460px;
        }
    }
    @media (max-width: 767px) {
        #daed-root .tab-content { margin-top: 0.45em !important; }
        /* 通用设置表格在手机竖屏自动切换为垂直卡片堆叠，杜绝挤压与横向溢出 */
        .daed-table-form,
        .daed-table-form tbody,
        .daed-table-form tr,
        .daed-table-form td {
            display: block !important;
            width: 100% !important;
            box-sizing: border-box;
        }
        .daed-table-form tr {
            padding: 8px 12px;
            border-bottom: 1px solid var(--daed-border);
        }
        .daed-table-form td {
            border-top: none !important;
            padding: 4px 0 !important;
        }
        .daed-table-form td:first-child {
            width: 100% !important;
            font-weight: 600;
            font-size: 13px;
            padding-bottom: 2px !important;
        }
        .daed-table-form .form-control,
        .daed-table-form input[type="text"],
        .daed-table-form select {
            max-width: 100% !important;
            width: 100% !important;
            font-size: 14px;
        }
        .daed-table-form .btn {
            min-height: 36px;
            padding: 6px 14px;
        }
        .daed-iface-checks {
            flex-direction: column;
            gap: 8px;
        }
        /* 体检与网卡表在手机端顺滑横向滚动且徽章自动换行不叠字 */
        #pane-diagnose .table-responsive {
            border: none;
            -webkit-overflow-scrolling: touch;
        }
        #pane-diagnose table {
            min-width: 560px;
            font-size: 12px;
        }
        .daed-badge {
            margin-bottom: 4px;
        }
        .daed-alert-toast {
            left: 12px;
            right: 12px;
            bottom: 14px;
            text-align: center;
        }
        #daed-console-frame {
            height: calc(100vh - 205px);
            height: calc(100dvh - 205px);
            min-height: 440px;
        }
    }
    @media (max-width: 480px) {
        .daed-tabbar-wrap #maintabs > li > a {
            padding: 8px 10px;
            font-size: 12.5px;
        }
        #daed-console-frame {
            height: calc(100vh - 195px);
            height: calc(100dvh - 195px);
            min-height: 420px;
        }
    }
</style>

<div id="daed-root">
    <!-- 顶部原生 OPNsense nav-tabs + 右侧精简服务状态条（完全对齐「应用识别」） -->
    <div class="daed-tabbar-wrap">
        <ul class="nav nav-tabs" id="maintabs" role="tablist">
            <li class="active"><a href="javascript:void(0)" data-daed-tab="overview">总览</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="log">日志</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="config">配置</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="dns">DNS</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="routing">路由</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="group">群组</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="node">节点</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="subscription">订阅</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="general">通用设置</a></li>
            <li><a href="javascript:void(0)" data-daed-tab="diagnose">体检与网卡</a></li>
        </ul>

        <div class="daed-service-bar">
            <span class="daed-status-tag" id="srv-status-tag" title="点击「体检与网卡」查看完整运行指标">
                <span class="daed-dot" id="srv-dot"></span>
                <span id="srv-summary">检测中...</span>
            </span>
            <div class="btn-group btn-group-xs" role="group">
                <button type="button" class="btn btn-default" id="btn-start" title="启动服务"><i class="fa fa-play"></i></button>
                <button type="button" class="btn btn-default" id="btn-stop" title="停止并恢复原生直连"><i class="fa fa-stop"></i></button>
                <button type="button" class="btn btn-default" id="btn-reload" title="零断流热重载"><i class="fa fa-refresh"></i></button>
                <a href="/daed-ui/" target="_blank" rel="noopener" class="btn btn-default" id="btn-popout" title="独立标签页打开"><i class="fa fa-external-link"></i></a>
            </div>
        </div>
    </div>

    <div class="tab-content" style="margin-top: 0.65em;">
        <!-- 面板 A：图二 DaedNext 全功能同源无缝融合（总览/日志/配置/DNS/路由/群组/节点/订阅） -->
        <div id="pane-console" class="content-box" style="padding: 0;">
            <iframe id="daed-console-frame" src="about:blank" title="DaedNext 控制台"></iframe>
        </div>

        <!-- 面板 B：OPNsense 原生「通用设置」（对齐「应用识别 → 通用设置」风格） -->
        <div id="pane-general" class="content-box" style="display: none; padding: 0;">
            <table class="table table-striped opnsense_standard_table_form daed-table-form" style="margin-bottom: 0;">
                <tbody>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> 启用服务</td>
                        <td>
                            <label style="font-weight:normal;margin:0;display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
                                <input type="checkbox" id="f-enabled"> 启用 Rust DAED 服务与开机自启
                            </label>
                            <span class="daed-help-text">关闭时自动清空 PF 顶部锚点 <code>anchor "daed"</code>，1 秒无缝回落原生直连不断网。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> 托管 LAN / VLAN 接口</td>
                        <td>
                            <div class="daed-iface-checks" id="iface-selector">正在读取接口列表...</div>
                            <span class="daed-help-text">仅对已勾选接口入站流量经 PF 牵引至 <code>daed0</code>，永久放行发往 OPNsense 路由器本机管理流量。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> 万兆内核直连旁路</td>
                        <td>
                            <select class="form-control" id="f-bypass-mode" style="max-width: 420px;">
                                <option value="geoip_cn">万兆内核直连旁路（推荐：私网 + 全量 geoip:cn 走 PF 线速直连）</option>
                                <option value="private_only">全量精细域名分流（仅绕过私网，全部外网进 daed0 嗅探）</option>
                            </select>
                            <span class="daed-help-text">推荐模式自动从 <code>geoip.dat</code> 导出全量大陆 CIDR 写入 PF Radix 表 <code>&lt;daed_direct&gt;</code>，国内流量零字节进用户态。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> 透明 DNS 劫持</td>
                        <td>
                            <label style="font-weight:normal;margin:0;display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
                                <input type="checkbox" id="f-dns-hijack"> 牵引勾选接口的 TCP / UDP 53 端口进 DAED
                            </label>
                            <span class="daed-help-text">防止局域网设备自设上游 DNS 导致污染，统一由 DAED DNS 规则分流。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> IPv6 透明代理牵引</td>
                        <td>
                            <label style="font-weight:normal;margin:0;display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
                                <input type="checkbox" id="f-ipv6-proxy"> 开启 IPv6 流量牵引至 <code>daed0</code>
                            </label>
                            <span class="daed-help-text">若希望国内 IPv6 走原生双栈直连、海外代理仅走 IPv4，请保持关闭。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> <code>daed0</code> 虚拟网卡 MTU</td>
                        <td>
                            <select class="form-control" id="f-tun-mtu" style="max-width: 260px;">
                                <option value="1500">1500（标准以太网 / 推荐）</option>
                                <option value="4096">4096（中巨帧加速）</option>
                                <option value="9000">9000（万兆 Jumbo Frame）</option>
                            </select>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> ConnectX / 万兆网卡 LRO 护航</td>
                        <td>
                            <label style="font-weight:normal;margin:0;display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
                                <input type="checkbox" id="f-disable-lro"> 仅关闭勾选 LAN 接口的 LRO，保留 RXCSUM / TXCSUM / TSO / MEXTPG
                            </label>
                            <span class="daed-help-text">自动穿透 VLAN / LAGG 底层物理口，全面适配 Intel X520/X540/X550/X710/E810/I225/I226、NVIDIA ConnectX-3/4/5/6/7 (PF/VF)、Broadcom、Chelsio、Marvell 与 VMXNET3/VirtIO。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> WebUI 监听地址与端口</td>
                        <td>
                            <div style="display:flex;gap:8px;flex-wrap:wrap;max-width:420px;">
                                <select class="form-control" id="f-listen-addr" style="flex:1;min-width:180px;">
                                    <option value="0.0.0.0">全部地址 (0.0.0.0)</option>
                                    <option value="127.0.0.1">仅本机回环 (127.0.0.1)</option>
                                </select>
                                <input type="number" class="form-control" id="f-listen-port" min="1024" max="65535" value="2023" style="width:110px;">
                            </div>
                            <span class="daed-help-text">已通过 OPNsense <code>lighttpd</code> 同源反代 <code>/daed-ui/</code> 接入，即便锁定 <code>127.0.0.1</code> 也能正常使用。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> 灰度测试白名单源 IP</td>
                        <td>
                            <input type="text" class="form-control daed-mono" id="f-include-sources" style="max-width:520px;" placeholder="留空=代理全LAN；填单IP如 192.168.1.100/32 仅灰度该设备；填 none 仅运行不牵引">
                            <span class="daed-help-text">生产现网灰度神器：填入指定测试机 IP 后，仅该设备走本机 <code>daed0</code> 与内核旁路，全屋其余设备 100% 沿用现有架构零影响。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> 免代理源 IP / 网段</td>
                        <td>
                            <input type="text" class="form-control daed-mono" id="f-exclude-sources" style="max-width:520px;" placeholder="例如：192.168.1.10, 192.168.1.20/32">
                            <span class="daed-help-text">逗号分隔。填入的设备（如 NAS、下载机）在 PF 层直接放行，完全不经 <code>daed0</code>。</span>
                        </td>
                    </tr>
                    <tr>
                        <td><i class="fa fa-info-circle text-muted"></i> 额外内核直连目的 CIDR</td>
                        <td>
                            <input type="text" class="form-control daed-mono" id="f-extra-direct" style="max-width:520px;" placeholder="例如：203.0.113.10/32, 198.51.100.20/32">
                            <span class="daed-help-text">逗号分隔。自动并入 PF <code>&lt;daed_direct&gt;</code> 表，加速直连节点或自建 VPS 握手。</span>
                        </td>
                    </tr>
                    <tr>
                        <td></td>
                        <td style="padding-top:12px;padding-bottom:14px;">
                            <button type="button" class="btn btn-primary" id="btn-save-apply"><i class="fa fa-save"></i> 保存并应用</button>
                            <button type="button" class="btn btn-default" id="btn-reload-cfg" style="margin-left:6px;"><i class="fa fa-undo"></i> 重置</button>
                            <span id="save-status-msg" style="margin-left:10px;font-size:12px;"></span>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>

        <!-- 面板 C：OPNsense 原生「体检与网卡」 -->
        <div id="pane-diagnose" style="display: none;">
            <div class="content-box" style="padding: 1em; margin-bottom: 1em;">
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:.75em;flex-wrap:wrap;gap:8px;">
                    <b>全链路 7 项运行体检</b>
                    <button type="button" class="btn btn-primary btn-xs" id="btn-run-diag"><i class="fa fa-refresh"></i> 重新体检</button>
                </div>
                <div class="table-responsive">
                    <table class="table table-striped table-condensed" style="margin-bottom:0;">
                        <thead>
                            <tr><th style="width:240px;">检查项</th><th style="width:90px;">状态</th><th>详细信息</th></tr>
                        </thead>
                        <tbody id="diag-tbody">
                            <tr><td colspan="3" class="text-muted">正在加载体检结果...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="content-box" style="padding: 1em;">
                <b>主流高速网卡硬件特性与卸载剖析（Intel X540/X550/E810 · ConnectX-4/5/6/7 · VLAN/LAGG 穿透）</b>
                <div class="table-responsive" style="margin-top:.75em;">
                    <table class="table table-striped table-condensed" style="margin-bottom:0;">
                        <thead>
                            <tr><th>接口</th><th>驱动与型号识别</th><th>链路速率 / MTU</th><th>硬件加速特性</th><th>调优建议</th></tr>
                        </thead>
                        <tbody id="nic-tbody">
                            <tr><td colspan="5" class="text-muted">正在读取网卡硬件信息...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<div class="alert alert-info daed-alert-toast" id="daed-toast"></div>

<script>
(function() {
    var DAED_PANELS = ['overview', 'log', 'config', 'dns', 'routing', 'group', 'node', 'subscription'];
    var activeTab = 'overview';
    var iframeReady = false;
    var availableIfaces = [];
    var selectedIfaces = new Set(['lan']);

    function esc(s) {
        var decoded = String(s || '')
            .replace(/&lt;/g, '<')
            .replace(/&gt;/g, '>')
            .replace(/&quot;/g, '"')
            .replace(/&#0?39;/g, "'")
            .replace(/&amp;/g, '&');
        return decoded.replace(/[&<>"']/g, function(c) {
            return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
        });
    }

    function showToast(msg, isErr) {
        var el = document.getElementById('daed-toast');
        el.className = 'alert daed-alert-toast ' + (isErr ? 'alert-danger' : 'alert-success');
        el.textContent = msg;
        el.style.display = 'block';
        clearTimeout(el._t);
        el._t = setTimeout(function() { el.style.display = 'none'; }, 3000);
    }

    function apiGet(url) { return $.ajax({ url: url, type: 'GET', dataType: 'json' }); }
    function apiPost(url, data) {
        return $.ajax({
            url: url, type: 'POST', contentType: 'application/json; charset=utf-8',
            dataType: 'json', data: data ? JSON.stringify(data) : '{}'
        });
    }

    function isOpnsenseDark() {
        try {
            var bg = window.getComputedStyle(document.body).backgroundColor || '';
            var m = bg.match(/\d+/g);
            if (m && m.length >= 3) {
                return (0.299 * Number(m[0]) + 0.587 * Number(m[1]) + 0.114 * Number(m[2])) < 128;
            }
        } catch (e) {}
        return false;
    }

    function ensureSameOriginEndpoint() {
        try {
            var desired = window.location.origin + '/daed-ui/api';
            var cur = window.localStorage.getItem('endpointURL') || '';
            if (!cur || cur.indexOf('/daed-ui/api') === -1) {
                window.localStorage.setItem('endpointURL', desired);
            }
        } catch (e) {}
    }

    function buildOpnsenseSkinCss(dark) {
        var pageBg = dark ? '#1f2329' : '#ffffff';
        var surface = dark ? '#262b33' : '#ffffff';
        var soft = dark ? '#2c323b' : '#f8f9fa';
        var tint = dark ? '#323944' : '#f3f4f6';
        var line = dark ? '#3b424d' : '#e2e5e9';
        var text = dark ? '#e5e7eb' : '#2c2c2c';
        var muted = dark ? '#9ca3af' : '#6c757d';
        var primary = dark ? '#e05a2b' : '#c03e14';
        var primarySoft = dark ? 'rgba(224,90,43,0.16)' : 'rgba(192,62,20,0.09)';
        var primaryStrong = dark ? '#ff8559' : '#b2360e';

        return [
            '/* OPNsense native theme bridge injected by os-daed */',
            ':root, .dark {',
            '  --radius: 0.25rem !important;',
            '  --background: ' + pageBg + ' !important;',
            '  --foreground: ' + text + ' !important;',
            '  --card: ' + surface + ' !important;',
            '  --card-foreground: ' + text + ' !important;',
            '  --popover: ' + surface + ' !important;',
            '  --popover-foreground: ' + text + ' !important;',
            '  --primary: ' + primary + ' !important;',
            '  --primary-foreground: #ffffff !important;',
            '  --secondary: ' + soft + ' !important;',
            '  --secondary-foreground: ' + text + ' !important;',
            '  --muted: ' + soft + ' !important;',
            '  --muted-foreground: ' + muted + ' !important;',
            '  --accent: ' + tint + ' !important;',
            '  --accent-foreground: ' + text + ' !important;',
            '  --border: ' + line + ' !important;',
            '  --input: ' + line + ' !important;',
            '  --ring: ' + primary + ' !important;',
            '  --chart-1: ' + primary + ' !important;',
            '  --chart-2: #15803d !important;',
            '  --shell-page: ' + pageBg + ' !important;',
            '  --shell-surface: ' + surface + ' !important;',
            '  --shell-surface-soft: ' + soft + ' !important;',
            '  --shell-surface-tint: ' + tint + ' !important;',
            '  --shell-line: ' + line + ' !important;',
            '  --shell-text: ' + text + ' !important;',
            '  --shell-muted: ' + muted + ' !important;',
            '  --shell-muted-strong: ' + text + ' !important;',
            '  --shell-control: ' + soft + ' !important;',
            '  --shell-control-hover: ' + tint + ' !important;',
            '  --shell-dialog: ' + surface + ' !important;',
            '  --shell-dialog-body: ' + pageBg + ' !important;',
            '  --shell-dialog-header: ' + soft + ' !important;',
            '  --shell-blue-soft: ' + primarySoft + ' !important;',
            '  --shell-blue-strong: ' + primaryStrong + ' !important;',
            '  --shell-mobile-nav-gap: 0px !important;',
            '  --shell-mobile-nav-visible-gap: 0px !important;',
            '}',
            'html, body { background: ' + pageBg + ' !important; color: ' + text + ' !important; }',
            /* 彻底隐藏 DaedNext 左侧墨绿边栏与移动端底部栏，导航统一由 OPNsense 顶部 nav-tabs 承载 */
            '[data-slot="sidebar"], [data-slot="sidebar-gap"], [data-slot="sidebar-container"], .shell-mobile-nav, button[data-sidebar="trigger"] {',
            '  display: none !important;',
            '}',
            '[data-slot="sidebar-inset"] {',
            '  margin: 0 !important;',
            '  border-radius: 0 !important;',
            '  box-shadow: none !important;',
            '  width: 100% !important;',
            '  max-width: 100% !important;',
            '  background: ' + pageBg + ' !important;',
            '}',
            'header.sticky {',
            '  background: ' + soft + ' !important;',
            '  border-bottom: 1px solid ' + line + ' !important;',
            '  backdrop-filter: none !important;',
            '  min-height: 44px !important;',
            '  padding-top: 6px !important;',
            '  padding-bottom: 6px !important;',
            '}',
            /* 将 DaedNext 全屏资源弹窗（配置/DNS/路由/群组/节点/订阅）完全铺平居中融入当前页：
               使用语义 role/data-slot 配合宽容匹配，避免强绑定单一 Tailwind 像素类名；同时清掉 Tailwind v4 的独立 translate 属性 */
            '[data-slot="dialog-overlay"] {',
            '  background: ' + pageBg + ' !important;',
            '  backdrop-filter: none !important;',
            '}',
            '[data-slot="dialog-content"].daed-opnsense-flat-panel, [data-slot="dialog-content"][class*="max-w-[1500px]"] {',
            '  position: fixed !important;',
            '  top: 0 !important;',
            '  left: 0 !important;',
            '  right: 0 !important;',
            '  bottom: 0 !important;',
            '  inset: 0 !important;',
            '  margin: 0 !important;',
            '  translate: none !important;',
            '  transform: none !important;',
            '  width: 100% !important;',
            '  height: 100% !important;',
            '  max-width: 100% !important;',
            '  max-height: 100% !important;',
            '  border-radius: 0 !important;',
            '  border: none !important;',
            '  box-shadow: none !important;',
            '  background: ' + pageBg + ' !important;',
            '}',
            '[data-slot="dialog-content"].daed-opnsense-flat-panel > button[data-slot="dialog-close"], [data-slot="dialog-content"][class*="max-w-[1500px]"] > button[data-slot="dialog-close"] {',
            '  display: none !important;',
            '}',
            /* 收紧总览顶部工具条与页面内边距，让首屏 8 项指标与三栏卡片更舒展 */
            'main[data-slot="sidebar-inset"] > div {',
            '  max-width: 100% !important;',
            '}',
            /* 移动端 iframe 内部深度适配（360px-640px 防横向溢出、弹窗留边、工具条紧凑换行） */
            '@media (max-width: 640px) {',
            '  html, body { overflow-x: hidden !important; }',
            '  header.sticky > div { padding-left: 10px !important; padding-right: 10px !important; gap: 6px !important; flex-wrap: wrap !important; min-height: 44px !important; }',
            '  main[data-slot="sidebar-inset"] > div { padding-left: 10px !important; padding-right: 10px !important; }',
            '  [data-slot="dialog-content"]:not(.daed-opnsense-flat-panel) { max-width: calc(100vw - 20px) !important; width: calc(100vw - 20px) !important; max-height: 90dvh !important; }',
            '}'
        ].join('\n');
    }

    function injectOpnsenseSkin(doc) {
        if (!doc || !doc.head) return;
        var dark = isOpnsenseDark();
        try {
            doc.documentElement.classList.toggle('dark', dark);
            if (!dark) doc.documentElement.classList.remove('dark');
        } catch (e) {}
        var styleEl = doc.getElementById('opnsense-daed-skin');
        if (!styleEl) {
            styleEl = doc.createElement('style');
            styleEl.id = 'opnsense-daed-skin';
            doc.head.appendChild(styleEl);
        }
        styleEl.textContent = buildOpnsenseSkinCss(dark);
    }

    function syncTabHighlight(tabKey) {
        activeTab = tabKey;
        $('#maintabs > li').removeClass('active');
        var link = $('#maintabs a[data-daed-tab="' + tabKey + '"]');
        link.parent('li').addClass('active');
        try {
            if (window.innerWidth <= 991 && link[0] && link[0].scrollIntoView) {
                link[0].scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' });
            }
        } catch (e) {}
    }

    function readHashPanel(win) {
        var h = (win && win.location && win.location.hash) || '';
        if (h.indexOf('/setup') !== -1) return { isSetup: true, panel: 'overview' };
        var qIdx = h.indexOf('?');
        var qs = qIdx !== -1 ? h.slice(qIdx + 1) : ((win.location.search || '').replace(/^\?/, ''));
        var params = new URLSearchParams(qs);
        return { isSetup: false, panel: params.get('panel') || 'overview' };
    }

    function switchDaedPanelInFrame(panelKey) {
        var frame = document.getElementById('daed-console-frame');
        try {
            var win = frame.contentWindow;
            var doc = frame.contentDocument || (win && win.document);
            if (!win || !doc) return false;
            injectOpnsenseSkin(doc);

            var st = readHashPanel(win);
            if (st.isSetup) return true;

            /* 优先通过隐藏侧边栏对应索引按钮驱动 React 内部状态（零刷新、无视语言） */
            var idx = DAED_PANELS.indexOf(panelKey);
            var navBtns = doc.querySelectorAll('[data-slot="sidebar-menu-button"]');
            if (idx >= 0 && navBtns && navBtns.length >= DAED_PANELS.length) {
                navBtns[idx].click();
                return true;
            }
            /* 兜底通过 HashRouter 参数切换 */
            var targetHash = panelKey === 'overview' ? '#/' : ('#/?panel=' + encodeURIComponent(panelKey));
            if (win.location.hash !== targetHash) {
                win.location.hash = targetHash;
            }
            return true;
        } catch (e) {
            return false;
        }
    }

    function activateTab(tabKey) {
        syncTabHighlight(tabKey);
        var isConsole = DAED_PANELS.indexOf(tabKey) !== -1;
        document.getElementById('pane-console').style.display = isConsole ? 'block' : 'none';
        document.getElementById('pane-general').style.display = tabKey === 'general' ? 'block' : 'none';
        document.getElementById('pane-diagnose').style.display = tabKey === 'diagnose' ? 'block' : 'none';

        if (isConsole) {
            ensureSameOriginEndpoint();
            var frame = document.getElementById('daed-console-frame');
            if (!iframeReady) {
                iframeReady = true;
                frame.src = window.location.origin + '/daed-ui/' + (tabKey === 'overview' ? '#/' : ('#/?panel=' + encodeURIComponent(tabKey)));
            } else {
                switchDaedPanelInFrame(tabKey);
            }
        } else if (tabKey === 'diagnose') {
            runDiagnostics();
        }
    }

    function markFlatResourceDialogs(doc) {
        if (!doc) return;
        try {
            var dialogs = doc.querySelectorAll('[data-slot="dialog-content"]');
            dialogs.forEach(function(el) {
                var rect = el.getBoundingClientRect();
                var cls = String(el.className || '');
                /* 仅铺平全屏资源工作区面板，保留小型确认/编辑/新增弹窗的自然居中体验 */
                if (cls.indexOf('max-w-[1500px]') !== -1 || cls.indexOf('h-[') !== -1 || rect.width > 920) {
                    el.classList.add('daed-opnsense-flat-panel');
                }
            });
        } catch (e) {}
    }

    function bindIframeBridge(frame) {
        try {
            var win = frame.contentWindow;
            var doc = frame.contentDocument || (win && win.document);
            if (!win || !doc || win.location.pathname.indexOf('/daed-ui') === -1) return;
            injectOpnsenseSkin(doc);
            markFlatResourceDialogs(doc);

            if (!doc.__daedBridgeBound) {
                doc.__daedBridgeBound = true;
                /* 1. 事件驱动同步 Hash 导航，取代高频轮询 */
                win.addEventListener('hashchange', function() {
                    var st = readHashPanel(win);
                    if (!st.isSetup && DAED_PANELS.indexOf(st.panel) !== -1 && st.panel !== activeTab) {
                        syncTabHighlight(st.panel);
                    }
                    markFlatResourceDialogs(doc);
                });
                /* 2. MutationObserver 实时感知动态挂载的资源弹窗并铺平 */
                var mo = new MutationObserver(function() {
                    if (!doc.getElementById('opnsense-daed-skin')) injectOpnsenseSkin(doc);
                    markFlatResourceDialogs(doc);
                });
                if (doc.body) mo.observe(doc.body, { childList: true, subtree: true });
                /* 3. 感知 DaedNext 内部开关点击，600ms/1800ms 内实时同步 OPNsense 顶栏胶囊状态 */
                doc.addEventListener('click', function(ev) {
                    var t = ev.target;
                    if (t && t.closest && t.closest('button[role="switch"], [data-slot="switch"]')) {
                        setTimeout(refreshTelemetry, 600);
                        setTimeout(refreshTelemetry, 1800);
                    }
                }, true);
            }
            /* 预留 postMessage 嵌入式契约，供后续上游 ?embed=opnsense 零 Hack 对接 */
            win.postMessage({ type: 'opnsense-daed-host', theme: isOpnsenseDark() ? 'dark' : 'light', activeTab: activeTab }, window.location.origin);
        } catch (e) {}
    }

    var userScrolledOuter = false;
    var pageBootAt = Date.now();
    window.addEventListener('wheel', function() { userScrolledOuter = true; }, { passive: true });
    window.addEventListener('touchmove', function() { userScrolledOuter = true; }, { passive: true });
    function pinOuterTopDuringBoot() {
        if (!userScrolledOuter && (Date.now() - pageBootAt) < 3500) {
            try {
                window.scrollTo(0, 0);
                var mainWrap = document.querySelector('.page-content-main, main, #main');
                if (mainWrap && mainWrap.scrollTop) mainWrap.scrollTop = 0;
            } catch (e) {}
        }
    }

    /* 监听 iframe 内部加载与面板变化，保持皮肤持续注入与顶栏 Tab 双向同步 */
    document.getElementById('daed-console-frame').addEventListener('load', function() {
        var frame = this;
        bindIframeBridge(frame);
        pinOuterTopDuringBoot();
        setTimeout(function() { bindIframeBridge(frame); pinOuterTopDuringBoot(); }, 250);
        setTimeout(function() { bindIframeBridge(frame); pinOuterTopDuringBoot(); }, 800);
        setTimeout(function() { bindIframeBridge(frame); pinOuterTopDuringBoot(); }, 1500);
    });

    /* 仅保留 2500ms 低频兜底，处理 React Router replaceState 不触发 hashchange 的边界 */
    setInterval(function() {
        if (DAED_PANELS.indexOf(activeTab) === -1) return;
        var frame = document.getElementById('daed-console-frame');
        try {
            var win = frame.contentWindow;
            var doc = frame.contentDocument || (win && win.document);
            if (!win || !doc || win.location.pathname.indexOf('/daed-ui') === -1) return;
            if (!doc.__daedBridgeBound) bindIframeBridge(frame);
            var st = readHashPanel(win);
            if (st.isSetup) return;
            if (DAED_PANELS.indexOf(st.panel) !== -1 && st.panel !== activeTab) {
                syncTabHighlight(st.panel);
            }
        } catch (e) {}
    }, 2500);

    function asPlainText(v) {
        if (v === null || v === undefined) return '';
        if (typeof v === 'string' || typeof v === 'number') return String(v);
        if (Array.isArray(v)) return v.filter(Boolean).join(', ');
        if (typeof v === 'object') {
            var picked = [];
            for (var k in v) {
                if (v[k] && typeof v[k] === 'object' && Number(v[k].selected) === 1) {
                    picked.push(v[k].value || k);
                }
            }
            return picked.join(', ');
        }
        return '';
    }

    function pickSelectedOption(obj, fallback) {
        if (typeof obj === 'string') return obj;
        if (obj && typeof obj === 'object') {
            for (var k in obj) {
                if (obj[k] && Number(obj[k].selected) === 1) return k;
            }
        }
        return fallback;
    }

    function renderIfaceSelector() {
        var box = document.getElementById('iface-selector');
        if (!availableIfaces.length) {
            box.innerHTML = '<span class="text-muted">未检测到可用 LAN 接口</span>';
            return;
        }
        box.innerHTML = availableIfaces.map(function(it) {
            var checked = selectedIfaces.has(it.key) ? 'checked' : '';
            return '<label><input type="checkbox" class="daed-iface-cb" value="' + esc(it.key) + '" ' + checked + '> ' +
                '<b>' + esc(it.descr) + '</b> <span class="daed-mono text-muted">(' + esc(it.device) + (it.cidr ? ' · ' + esc(it.cidr) : '') + ')</span></label>';
        }).join('');
        box.querySelectorAll('.daed-iface-cb').forEach(function(cb) {
            cb.addEventListener('change', function() {
                if (cb.checked) selectedIfaces.add(cb.value);
                else if (selectedIfaces.size > 1) selectedIfaces.delete(cb.value);
                else cb.checked = true;
            });
        });
    }

    function loadSettings() {
        $.when(apiGet('/api/daed/settings/interfaces'), apiGet('/api/daed/settings/get')).done(function(rIf, rCfg) {
            availableIfaces = (rIf[0] && rIf[0].interfaces) || [];
            var g = (rCfg[0] && rCfg[0].daed && rCfg[0].daed.general) || {};
            document.getElementById('f-enabled').checked = String(g.enabled) === '1';
            document.getElementById('f-dns-hijack').checked = String(g.dns_hijack) !== '0';
            document.getElementById('f-ipv6-proxy').checked = String(g.ipv6_proxy) === '1';
            document.getElementById('f-disable-lro').checked = String(g.disable_lan_lro) === '1';
            document.getElementById('f-listen-addr').value = pickSelectedOption(g.listen_addr, '0.0.0.0');
            document.getElementById('f-listen-port').value = asPlainText(g.listen_port) || '2023';
            document.getElementById('f-bypass-mode').value = pickSelectedOption(g.bypass_mode, 'geoip_cn');
            document.getElementById('f-tun-mtu').value = pickSelectedOption(g.tun_mtu, '1500');
            document.getElementById('f-include-sources').value = asPlainText(g.include_sources);
            document.getElementById('f-exclude-sources').value = asPlainText(g.exclude_sources);
            document.getElementById('f-extra-direct').value = asPlainText(g.extra_direct_cidrs);

            selectedIfaces = new Set();
            if (g.lan_interfaces && typeof g.lan_interfaces === 'object') {
                for (var ik in g.lan_interfaces) {
                    if (g.lan_interfaces[ik] && Number(g.lan_interfaces[ik].selected) === 1) selectedIfaces.add(ik);
                }
            }
            if (!selectedIfaces.size && availableIfaces.length) selectedIfaces.add(availableIfaces[0].key);
            renderIfaceSelector();
        });
    }

    function renderNicsTable(nics) {
        var tbody = document.getElementById('nic-tbody');
        if (!nics || !nics.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="text-muted">暂无已选 LAN 网卡信息</td></tr>';
            return;
        }
        tbody.innerHTML = nics.map(function(n) {
            var b = [];
            if (n.sriov_vf) b.push('<span class="daed-badge">SR-IOV VF</span>');
            if (n.rxcsum) b.push('<span class="daed-badge daed-badge-ok">RXCSUM</span>');
            if (n.txcsum) b.push('<span class="daed-badge daed-badge-ok">TXCSUM</span>');
            if (n.mextpg) b.push('<span class="daed-badge daed-badge-ok">MEXTPG</span>');
            if (n.vlan_hwcsum) b.push('<span class="daed-badge daed-badge-ok">VLAN_CSUM</span>');
            if (n.tso) b.push('<span class="daed-badge">TSO</span>');
            if (n.toe) b.push('<span class="daed-badge daed-badge-warn">TOE ON</span>');
            b.push(n.lro ? '<span class="daed-badge daed-badge-warn">LRO ON</span>' : '<span class="daed-badge">LRO OFF</span>');
            var physHint = '';
            if (Array.isArray(n.physical_devs) && n.physical_devs.length && (n.physical_devs.length > 1 || n.physical_devs[0] !== n.device)) {
                physHint = ' <span class="daed-mono text-muted">&rarr; ' + esc(n.physical_devs.join(', ')) + '</span>';
            }
            return '<tr>' +
                '<td><b>' + esc(n.descr) + '</b> <span class="daed-mono">(' + esc(n.device) + ')</span>' + physHint + '</td>' +
                '<td>' + esc(n.model) + '</td>' +
                '<td class="daed-mono">' + esc(n.media) + ' · MTU ' + esc(n.mtu) + '</td>' +
                '<td>' + b.join('') + '</td>' +
                '<td class="' + (n.advice_level === 'warn' ? 'text-warning' : 'text-success') + '">' + esc(n.advice) + '</td>' +
                '</tr>';
        }).join('');
    }

    function refreshTelemetry() {
        apiGet('/api/daed/service/status').done(function(d) {
            var dot = document.getElementById('srv-dot');
            var sum = document.getElementById('srv-summary');
            var proc = d.proc || {};
            var pf = d.pf || {};
            if (d.status === 'running') {
                dot.className = 'daed-dot is-up';
                sum.textContent = '运行中 · ' + proc.rss_mb + ' MiB · PF旁路 ' + Number(pf.direct_table_entries || 0).toLocaleString() + ' 条';
            } else if (d.status === 'standby') {
                dot.className = 'daed-dot is-starting';
                sum.textContent = '已暂停（原生直连） · ' + proc.rss_mb + ' MiB';
            } else if (d.status === 'starting') {
                dot.className = 'daed-dot is-starting';
                sum.textContent = '启动中...';
            } else {
                dot.className = 'daed-dot';
                sum.textContent = '已停止（原生直连）';
            }
            if (d.nics) renderNicsTable(d.nics);
        });
    }

    function runDiagnostics() {
        var tbody = document.getElementById('diag-tbody');
        tbody.innerHTML = '<tr><td colspan="3" class="text-muted"><i class="fa fa-spinner fa-spin"></i> 正在执行全链路 7 项体检...</td></tr>';
        apiGet('/api/daed/service/diagnose').done(function(res) {
            var checks = (res && res.checks) || [];
            tbody.innerHTML = checks.map(function(c) {
                var badge = c.status === 'pass'
                    ? '<span class="daed-badge daed-badge-ok">正常</span>'
                    : (c.status === 'warn' ? '<span class="daed-badge daed-badge-warn">注意</span>' : '<span class="daed-badge daed-badge-err">异常</span>');
                return '<tr><td><b>' + esc(c.name) + '</b></td><td>' + badge + '</td><td>' + esc(c.detail) + '</td></tr>';
            }).join('');
            if (res && res.nics) renderNicsTable(res.nics);
        });
    }

    $('#maintabs a[data-daed-tab]').on('click', function(e) {
        e.preventDefault();
        activateTab($(this).attr('data-daed-tab'));
    });

    document.getElementById('btn-save-apply').addEventListener('click', function() {
        var btn = this;
        var msg = document.getElementById('save-status-msg');
        btn.disabled = true;
        msg.textContent = '正在保存并同步 PF 锚点...';
        var payload = {
            daed: {
                general: {
                    enabled: document.getElementById('f-enabled').checked ? '1' : '0',
                    listen_addr: document.getElementById('f-listen-addr').value,
                    listen_port: document.getElementById('f-listen-port').value,
                    lan_interfaces: Array.from(selectedIfaces).join(','),
                    bypass_mode: document.getElementById('f-bypass-mode').value,
                    dns_hijack: document.getElementById('f-dns-hijack').checked ? '1' : '0',
                    ipv6_proxy: document.getElementById('f-ipv6-proxy').checked ? '1' : '0',
                    tun_mtu: document.getElementById('f-tun-mtu').value,
                    disable_lan_lro: document.getElementById('f-disable-lro').checked ? '1' : '0',
                    include_sources: document.getElementById('f-include-sources').value,
                    exclude_sources: document.getElementById('f-exclude-sources').value,
                    extra_direct_cidrs: document.getElementById('f-extra-direct').value
                }
            }
        };
        apiPost('/api/daed/settings/set', payload).done(function(res) {
            if (res && res.result === 'saved') {
                apiPost('/api/daed/service/reconfigure').done(function() {
                    msg.textContent = '已保存并生效';
                    showToast('配置已保存并应用到 PF 锚点');
                    refreshTelemetry();
                }).fail(function() {
                    msg.textContent = '应用失败';
                    showToast('应用服务失败，请检查日志', true);
                }).always(function() { btn.disabled = false; });
            } else {
                msg.textContent = '校验失败';
                showToast('保存校验失败：' + JSON.stringify(res && res.validations || res), true);
                btn.disabled = false;
            }
        }).fail(function() {
            msg.textContent = '请求失败';
            showToast('保存请求失败', true);
            btn.disabled = false;
        });
    });

    function runServiceAction(btn, url, pendingText, okText, reloadFrame) {
        btn.disabled = true;
        showToast(pendingText);
        apiPost(url).done(function() {
            showToast(okText);
            refreshTelemetry();
            if (reloadFrame) {
                setTimeout(function() {
                    var frame = document.getElementById('daed-console-frame');
                    if (frame && frame.src) frame.src = frame.src;
                    refreshTelemetry();
                }, 800);
            }
        }).fail(function() {
            showToast('操作请求失败，请检查服务日志', true);
            refreshTelemetry();
        }).always(function() {
            btn.disabled = false;
        });
    }

    document.getElementById('btn-reload-cfg').addEventListener('click', loadSettings);
    document.getElementById('btn-start').addEventListener('click', function() {
        runServiceAction(this, '/api/daed/service/start', '正在启动 Rust DAED...', '已启动', true);
    });
    document.getElementById('btn-stop').addEventListener('click', function() {
        runServiceAction(this, '/api/daed/service/stop', '正在停止并恢复原生直连...', '已停止', false);
    });
    document.getElementById('btn-reload').addEventListener('click', function() {
        runServiceAction(this, '/api/daed/service/reload', '正在零断流热重载...', '热重载完成', false);
    });
    document.getElementById('btn-run-diag').addEventListener('click', runDiagnostics);

    loadSettings();
    refreshTelemetry();
    activateTab('overview');
    setInterval(refreshTelemetry, 5000);
})();
</script>
