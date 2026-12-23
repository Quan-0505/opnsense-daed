{# OPNsense 的横向标签连接 DAED 原生路由。内容、编辑器、主题和弹窗由原应用管理。 #}
<style>
    .page-content-head h1 > #daed-product-version {
        display: inline-block;
        margin-inline: .7em .25em;
        padding: .15em .5em;
        vertical-align: .35em;
        background: color-mix(in srgb, currentColor 7%, transparent);
        color: inherit;
        opacity: .78;
        font-size: clamp(12px, .52em, 14px);
        font-weight: 500;
        line-height: 1.25;
        font-variant-numeric: tabular-nums;
        white-space: nowrap;
        border-radius: .4em;
    }
    #daed-root {
        --daed-border: color-mix(in srgb, currentColor 18%, transparent);
        --daed-surface: color-mix(in srgb, currentColor 4%, transparent);
        --daed-muted: color-mix(in srgb, currentColor 58%, transparent);
    }
    #daed-root .daed-tabbar-wrap {
        display: block;
        min-width: 0;
        border-bottom: 1px solid var(--daed-border);
    }
    #daed-root #maintabs {
        display: flex;
        flex-wrap: nowrap;
        width: 100%;
        margin: 0;
        overflow-x: auto;
        overflow-y: hidden;
        scrollbar-width: thin;
        overscroll-behavior-inline: contain;
        border-bottom: 1px solid var(--daed-border);
    }
    #daed-root #maintabs::before, #daed-root #maintabs::after { display:none; }
    #daed-root #maintabs > li { flex:0 0 auto; float:none; margin-bottom:0; }
    #daed-root #maintabs > li > a {
        display:block; padding:10px 15px; white-space:nowrap;
    }
    #daed-root #maintabs a[role=tab]:focus:not(:focus-visible) { outline: none; }
    #daed-root #maintabs a[role=tab]:focus-visible, .daed-service-bar .btn:focus-visible {
        outline: 2px solid #c64815;
        outline-offset: -2px;
    }
    #daed-root .daed-service-bar .btn-group {
        display: inline-flex;
        flex-shrink: 0;
    }
    #daed-root .daed-service-bar .btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-width: 21px;
        min-height: 22px;
        padding: 1px 3px;
    }
    .daed-service-bar {
        container: services / inline-size;
        display: flex;
        align-items: center;
        gap: 7px;
        padding: 10px 2px 6px;
        font-size: 12px;
    }
    .daed-status-tag {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 2px 9px;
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

    #pane-console { min-width: 0; }
    #srv-status-tag {
        color:inherit; text-align:left; cursor:pointer; min-height:22px; min-width:0;
        white-space:nowrap; font:inherit; font-variant-numeric:tabular-nums;
    }
    #srv-status-tag:hover { border-color:currentColor; }
    #srv-status-tag:focus-visible, #daed-stop-dialog button:focus-visible {
        outline:2px solid currentColor; outline-offset:2px;
    }
    #srv-status-tag .daed-dot { flex-shrink:0; }
    #srv-summary { overflow: hidden; text-overflow: ellipsis; }
    #daed-stop-dialog {
        padding:22px; background:#fff; color:#243241; width:min(410px,calc(100% - 32px));
        border:1px solid var(--daed-border); border-radius:15px;
        box-shadow:0 14px 48px rgba(0,0,0,.18); font-size:14px;
    }
    #daed-stop-dialog:not([open]) { display:none; }
    #daed-stop-dialog.ds-dark { background:#242b34; color:#edf4fa; }
    #daed-stop-dialog::backdrop { background:rgba(12,19,28,.43); }
    #daed-stop-dialog h3 { color:inherit; font-size:19px; font-weight:600; margin:0; }
    #daed-stop-dialog p { margin:12px 0 20px; line-height:1.6; }
    #daed-stop-dialog .daed-choices { display:flex; gap:10px; justify-content:flex-end; flex-wrap:wrap; }
    #daed-stop-dialog button { min-height:40px; padding:6px 15px; border-radius:8px; }
    #daed-stop-dialog #daed-stop-confirm { color:#fff; background:#b32e23; border-color:#b32e23; }
    #daed-stop-dialog #daed-stop-confirm:hover { background:#96261d; }
    #daed-stop-dialog #daed-stop-confirm:focus-visible { outline-color:#cb543f; }
    #daed-console-frame {
        display: block;
        width: 100%;
        height: calc(100vh - 235px);
        height: max(var(--daed-content, 0px), 100dvh - var(--daed-offset, 235px));
        min-height: min(440px, 82vh);
        border: 0;
        background: transparent;
    }

    /* The settings and diagnostics belong to the same work area as the app. */
    #pane-general, #pane-diagnose {
        display: flex;
        flex-direction: column;
        gap: 16px;
        width: 100%;
        min-width: 0;
        min-height: var(--daed-page, 0px);
        container: native-pane / inline-size;
    }
    #pane-general > section, #pane-diagnose > section { margin: 0; }
    #pane-general .daed-settings, #pane-diagnose > section:last-child {
        flex: 1 0 auto;
        min-width: 0;
    }
    #pane-general .daed-settings {
        border: 1px solid var(--daed-border);
        border-radius: 13px;
        background: var(--daed-paper);
        overflow: clip;
    }
    #pane-general { --daed-paper: #fff; }
    #pane-general:has(.ds-dark) { --daed-paper: #242b34; }
    #pane-general .daed-table-form { margin: 0; width: 100%; table-layout: fixed; }
    #pane-general .daed-table-form tr:first-child td { border-top: 0; }
    #pane-general .daed-table-form td { padding: 12px 16px; overflow-wrap: anywhere; }
    #pane-general .daed-table-form label { max-width: 100%; }
    #pane-general .daed-iface-checks label { flex-wrap: wrap; }
    #pane-general .form-control { max-width: none; width: 100%; min-width: 0; }
    #pane-general .daed-listen { display: flex; flex-wrap: wrap; gap: 8px; }
    #pane-general #f-listen-addr { flex: 3 1 190px; }
    #pane-general #f-listen-port { flex: 1 1 110px; }
    #pane-general .daed-save { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    #pane-general .daed-save .btn { min-height: 36px; }
    #daed-root :is(button, a, input, select, summary) {
        scroll-margin-block: var(--daed-top, 64px) var(--daed-bottom, 60px);
    }
    .daed-table-form td:first-child {
        width: clamp(170px, 22%, 260px);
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
        max-width:calc(100vw - 40px);
        overflow-wrap:anywhere;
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
    @media (max-width: 560px), (pointer:coarse) {
        #daed-root #maintabs > li > a { padding:10px 12px; font-size:13px; }
        #daed-root .daed-service-bar .btn { min-width:36px; min-height:36px; }
        #daed-root #srv-status-tag { min-height:36px; padding:5px 8px; }
    }
    @media (max-width: 767px) {
        #daed-root .tab-content { margin-top: 0.45em !important; }
    }
    @container native-pane (max-width: 720px) {
        #pane-general .daed-table-form td:empty { display: none !important; }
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
    }
    @media (max-width: 767px) {
        .daed-badge {
            margin-bottom: 4px;
        }
        .daed-alert-toast {
            left: 12px;
            right: 12px;
            bottom: 14px;
            text-align: center;
        }
    }
    /* Match the available panel width even when the OPNsense sidebar is open. */
    #pane-diagnose .daed-report { padding:clamp(14px,2.1vw,24px); }
    #pane-diagnose .daed-report h3 { margin:0; font-size:17px; font-weight:600; color:inherit; }
    #pane-diagnose .table-responsive { container-type:inline-size; border:0; margin-bottom:0; }
    #pane-diagnose .table { margin-bottom:0; color:var(--ds-ink); }
    #pane-diagnose .table th { font-size:13px; color:var(--ds-muted); font-weight:500; }
    #pane-diagnose .table tbody tr > td, #pane-diagnose .table th {
        overflow-wrap:anywhere; border-color:var(--ds-rule); background:none;
        padding:10px 5px; vertical-align:middle;
    }
    #pane-diagnose .table tbody tr > td.text-success { color:var(--ds-good); }
    #pane-diagnose .table tbody tr > td.text-warning { color:var(--ds-active); }
    #pane-diagnose .daed-badge-ok { color:var(--ds-good); border-color:transparent; background:var(--ds-light); }
    #pane-diagnose .daed-badge-warn { color:var(--ds-active); border-color:transparent; background:var(--ds-info); }
    #pane-diagnose .daed-badge-err { color:var(--ds-error); }
    #pane-diagnose #btn-run-diag { min-height:32px; padding:5px 10px; border-radius:7px; font-size:13px; }
    @container (max-width: 660px) {
        #pane-diagnose .table { display:block; width:100%; margin:0; }
        #pane-diagnose .table thead {
            position:absolute; width:1px; height:1px; padding:0; overflow:hidden;
            clip-path:inset(50%); white-space:nowrap;
        }
        #pane-diagnose .table tbody { display:block; width:100%; }
        #pane-diagnose .table tbody > tr {
            display:grid; grid-template-columns:minmax(0,1fr) auto; align-items:center;
            gap:5px 10px; padding:12px 0; background:none;
        }
        #pane-diagnose .table tbody > tr + tr { border-top:1px solid var(--daed-border); }
        #pane-diagnose .table tbody > tr > td {
            padding:0; margin:0; border:0; white-space:normal; min-width:0; font-size:13px;
        }
        #pane-diagnose #diag-tbody td:first-child { font-size:14px; }
        #diag-tbody td:last-child, #nic-tbody td { grid-column:1 / -1; }
        #diag-tbody td:nth-child(2) .daed-badge { margin:0; }
        #pane-diagnose #nic-tbody td[data-label] { margin-top:3px; }
        #nic-tbody td[data-label]::before {
            content:attr(data-label); display:block; color:var(--ds-muted);
            font:12px/1.6 system-ui,sans-serif; margin-bottom:2px;
        }
    }
    /* Only this view may shrink below the theme's 320px body plus a scrollbar. */
    @media (max-width: 350px) {
        body:has(#daed-root) { min-width:0; }
        #daed-root #diag-heading span { display:none; }
    }
    @container services (max-width: 410px) {
        #daed-root #srv-rules { display:none; }
    }
    @container services (max-width: 310px) {
        #daed-root #srv-ram { display:none; }
    }
    @media (max-width: 540px) {
        .daed-status-tag { flex: 1 1 58px; font-size: 12px; padding: 5px 7px; }
        #daed-root .daed-service-bar { gap:5px; padding:6px 0; }
    }
    @media (max-width: 480px) {
        #daed-root #maintabs > li > a {
            padding: 10px 11px;
            font-size: 13px;
        }
    }
    #ds-panel, #daed-onboard, #dm-panel, #dp-panel, #pane-diagnose .daed-report {
        --ds-ink: #203143; --ds-muted: #5a6979; --ds-paper: #fff; --ds-back: #f1f4f8;
        --ds-rule: #dfe5ec; --ds-active: #ae420e; --ds-good: #11745b; --ds-error: #ac3426;
        --ds-light: #ecf8f2; --ds-info: #fff3e6; --ds-shadow: rgba(22,39,60,.08);
        padding: 18px 22px; margin: 0 0 18px; border-radius: 13px; background: var(--ds-paper);
        color: var(--ds-ink); border: 1px solid var(--ds-rule); font-size: 14px; line-height: 1.5;
    }
    #ds-panel.ds-dark, #daed-onboard.ds-dark, #dm-panel.ds-dark, #dp-panel.ds-dark, #pane-diagnose.ds-dark .daed-report {
        --ds-ink: #edf4fa; --ds-muted: #b3bfce; --ds-paper: #242b34; --ds-back: #171d25;
        --ds-rule: #414c59; --ds-active: #ffad79; --ds-good: #77dfba; --ds-error: #ff9c8f;
        --ds-light: #15392f; --ds-info: #44301e; --ds-shadow: rgba(0,0,0,.25);
    }
    #ds-panel [hidden] { display:none!important; }
    #ds-panel .ds-row, #ds-panel .ds-actions, #ds-panel .ds-hgroup {
        display:flex; gap:12px; align-items:center; flex-wrap:wrap; justify-content:space-between;
    }
    #ds-panel h3 { margin:1px 0 0; font-size:19px; font-weight:600; color:inherit; }
    #ds-panel .ds-note { font-size:12px; color:var(--ds-muted); font-weight:400; }
    #ds-panel .ds-logo { width:38px; height:38px; display:grid; place-items:center; background:#bb470e; border-radius:11px; color:#fff; font-size:19px; }
    #ds-panel .ds-live { color:var(--ds-good); background:var(--ds-light); padding:5px 10px; font-size:13px; border-radius:8px; }
    #ds-panel .ds-live.ds-uncertain { color:var(--ds-active); background:var(--ds-info); }
    #ds-panel .ds-controls { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:4px; background:var(--ds-back); padding:4px; border-radius:10px; margin:18px 0; }
    #ds-panel .ds-controls button { color:var(--ds-muted); font:inherit; background:none; border:0; padding:9px 1px; border-radius:7px; min-height:40px; }
    #ds-panel .ds-controls button[aria-pressed="true"] { background:var(--ds-paper); color:var(--ds-active); font-weight:600; box-shadow:0 1px 5px var(--ds-shadow); }
    #ds-panel .ds-fields { display:flex; flex-wrap:wrap; gap:12px; }
    #ds-panel .ds-fields label { flex:1 1 260px; display:block; min-width:0; margin:0; font-weight:500; font-size:13px; }
    #ds-panel .ds-fields input { margin-top:5px; color:var(--ds-ink); border:1px solid var(--ds-rule); background:var(--ds-paper); border-radius:7px; min-height:38px; }
    #ds-panel .ds-metrics { padding:16px 0 12px; }
    #ds-panel .ds-side { text-align:right; }
    #ds-panel #ds-count { font-size:24px; font-variant-numeric:tabular-nums; letter-spacing:-.4px; }
    #ds-panel #ds-message { padding:12px 14px; color:var(--ds-ink); background:var(--ds-back); border-radius:8px; }
    #ds-panel #ds-message.ds-warn { background:var(--ds-info); color:var(--ds-active); }
    #ds-panel #ds-message.ds-bad { color:var(--ds-error); }
    #ds-panel #ds-message.ds-done { background:var(--ds-light); color:var(--ds-good); }
    #ds-panel .ds-foot { padding-top:15px; }
    #ds-panel .btn { border-radius:7px; min-height:38px; padding-inline:14px; }
    #ds-panel .btn-primary { background:#b5420b; border-color:#b5420b; color:#fff; }
    @media (max-width: 680px) {
        #ds-panel { padding:14px 12px; }
        #ds-panel .ds-actions { width:100%; }
        #ds-panel .btn, #ds-panel .ds-controls button { min-height:44px; }
        #ds-panel .ds-actions .btn { flex:1; }
        #ds-panel .ds-side { text-align:left; }
        #ds-panel .ds-fields input { font-size:16px; }
    }
    #dp-panel {
        --dp-in:#087463; --dp-out:#2b63c0; --dp-warn:#a83c12;
        container-type:inline-size; font-variant-numeric:tabular-nums; padding:clamp(14px,2.1vw,24px);
    }
    #dp-panel.ds-dark { --dp-in:#69e4be; --dp-out:#91baff; --dp-warn:#ffb283; }
    #dp-panel [hidden] { display:none!important; }
    #dp-panel .dp-head, #dp-panel .dp-pair, #dp-panel .dp-axis, #dp-panel .dp-title, #dp-state {
        display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap;
    }
    #dp-panel .dp-title { color:var(--dp-in); gap:10px; }
    #dp-panel h3 { margin:0; font-size:19px; font-weight:600; color:var(--ds-ink); }
    #dp-state { font-size:12px; color:var(--ds-muted); padding:5px 10px; background:var(--ds-back); border-radius:9px; }
    #dp-state.dp-ok { color:var(--dp-in); background:var(--ds-light); }
    #dp-state.dp-ok:before { width:7px; height:7px; border-radius:50%; content:""; background:currentColor; }
    #dp-panel .dp-warn { color:var(--dp-warn); }
    #dp-empty, #dp-panel small, #dp-panel .dp-axis, #dp-panel #dp-details p { font-size:12px; color:var(--ds-muted); line-height:1.6; }
    #dp-empty { margin-top:14px; }
    #dp-panel .dp-main { display:grid; grid-template-columns:minmax(0,1.5fr) minmax(0,1fr); gap:26px; margin:22px 0; }
    #dp-panel .dp-load { border-left:1px solid var(--ds-rule); padding-left:26px; }
    #dp-panel .dp-flow, #dp-list { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:18px; }
    #dp-panel .dp-key, #dp-panel .dp-grid span, #dp-panel .dp-pair { font-size:13px; color:var(--ds-muted); }
    #dp-panel .dp-key { display:flex; align-items:center; gap:7px; }
    #dp-panel .dp-key i { width:14px; height:3px; border-radius:3px; background:var(--dp-in); }
    #dp-panel .dp-out i { background:var(--dp-out); }
    #dp-panel strong { display:block; font-size:23px; font-weight:600; letter-spacing:-.035em; margin:3px 0; line-height:1.35; overflow-wrap:anywhere; }
    #dp-panel strong span { font-weight:400; font-size:13px; color:var(--ds-muted); letter-spacing:0; }
    #dp-panel .dp-pair b { color:var(--ds-ink); font-size:16px; font-weight:600; }
    #dp-panel .dp-load .dp-pair { min-height:27px; margin-bottom:6px; }
    #dp-panel .dp-track { background:var(--ds-back); height:7px; border-radius:8px; margin:4px 0 15px; overflow:hidden; }
    #dp-bar { height:100%; width:0; background:var(--dp-in); border-radius:8px; }
    #dp-spark { width:100%; display:block; height:74px; color:var(--ds-rule); margin:6px 0 3px; }
    #dp-panel .dp-grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); border-block:1px solid var(--ds-rule); gap:16px; padding:18px 0; }
    #dp-panel .dp-grid > div { min-width:0; }
    #dp-details summary { cursor:pointer; font-size:13px; font-weight:500; padding:15px 0 0; color:var(--ds-muted); }
    #dp-details summary:focus-visible { outline:2px solid var(--dp-out); outline-offset:3px; }
    #dp-list { margin:12px 0; gap:5px 24px; }
    #dp-list .dp-pair { padding:6px 0; border-bottom:1px solid var(--ds-rule); }
    #dp-list .dp-pair b { font-size:13px; font-weight:500; overflow-wrap:anywhere; }
    #dp-panel #dp-details p { margin-bottom:0; }
    @container (max-width:760px) {
        #dp-panel .dp-grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
        #dp-panel .dp-main { grid-template-columns:minmax(0,1fr); gap:12px; margin:18px 0; }
        #dp-panel .dp-load { border-left:0; border-top:1px solid var(--ds-rule); padding:15px 0 0; }
        #dp-list { grid-template-columns:minmax(0,1fr); gap:0; }
    }
    @container (max-width:405px) {
        #dp-panel strong { font-size:20px; }
        #dp-panel .dp-head { gap:10px; }
        #dp-panel .dp-grid, #dp-panel .dp-flow { column-gap:8px; }
        #dp-panel .dp-title { gap:5px; }
        #dp-panel h3 { font-size:17px; }
        #dp-state { font-size:11px; padding:4px 7px; }
    }
    #dr-panel { container-type:inline-size; }
    #dr-panel [hidden], #pane-general #dr-options[hidden] { display:none!important; }
    #dr-panel .dr-head, #dr-panel .dr-actions, #dr-options .dr-line, #dr-panel .dr-line {
        display:flex; align-items:center; flex-wrap:wrap; gap:9px;
    }
    #dr-panel .dr-head { justify-content:space-between; gap:12px; }
    #dr-panel #dr-label { padding:4px 10px; border-radius:7px; font-size:13px;
        background:var(--ds-back); color:var(--ds-muted); }
    #dr-panel #dr-label.dr-good { background:var(--ds-light); color:var(--ds-good); }
    #dr-panel #dr-label.dr-warn { background:var(--ds-info); color:var(--ds-active); }
    #dr-panel .dr-stats { display:grid; grid-template-columns:repeat(4,minmax(0,1fr));
        padding:16px 0; gap:10px; }
    #dr-panel .dr-stats div { padding:13px 15px; border-radius:10px; background:var(--ds-back); }
    #dr-panel .dr-stats span, #dr-panel .dr-note, #dr-panel .dr-stats small {
        font-size:12px; font-weight:400; line-height:1.55; color:var(--ds-muted); overflow-wrap:anywhere;
    }
    #dr-panel .dr-stats b { display:block; font-size:23px; font-weight:600; font-variant-numeric:tabular-nums;
        margin:3px 0; line-height:1.25; color:var(--ds-ink); }
    #dr-panel .dr-actions { margin-top:14px; }
    #dr-panel #dr-time { display:flex; flex-wrap:wrap; gap:3px 16px; }
    #dr-panel #dr-time span { white-space:nowrap; }
    #dr-panel .btn, #dr-options .btn { border-radius:7px; min-height:36px; }
    #dr-panel .btn:focus:not(:focus-visible), #dr-options .btn:focus:not(:focus-visible) { outline:0; }
    #dr-panel .btn:focus-visible, #dr-options .btn:focus-visible { outline:2px solid currentColor; outline-offset:3px; }
    #dr-panel .btn-primary { background:#b5420b; border-color:#b5420b; }
    #dr-panel a, #dr-options a { color:var(--ds-active,#bc450f); }
    #dr-panel .dr-summary, #dr-panel .dr-confirm { margin-top:12px; padding:12px 14px;
        border-radius:8px; background:var(--ds-back); line-height:1.65; overflow-wrap:anywhere; }
    #dr-panel .dr-confirm { background:var(--ds-info); }
    #dr-panel .dr-confirm .dr-actions { margin-top:8px; }
    #dr-panel .dr-notice { color:var(--ds-error); margin:10px 0 0; }
    #dr-audit { margin-top:16px; padding-top:15px; border-top:1px solid var(--ds-rule); }
    #dr-audit .da-title { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; }
    #dr-audit .da-title strong { font-size:15px; font-weight:600; }
    #dr-audit .da-title .dr-note { display:block; margin-top:3px; }
    #dr-audit #da-button { color:var(--ds-active); background:var(--ds-paper); border:1px solid var(--ds-rule);
        font-weight:500; padding:6px 13px; white-space:normal; }
    #dr-audit #da-button:hover { background:var(--ds-info); }
    #dr-audit .da-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; margin-top:13px; align-items:start; }
    #dr-audit .da-card { border-radius:10px; border:1px solid var(--ds-rule); min-width:0; padding:15px;
        background:var(--ds-paper); overflow-wrap:anywhere; font-variant-numeric:tabular-nums; }
    #dr-audit .da-cap { display:flex; align-items:center; justify-content:space-between; gap:6px; flex-wrap:wrap;
        font-size:15px; font-weight:600; }
    #dr-audit .da-badge { font-size:12px; font-weight:500; border-radius:6px; padding:3px 8px;
        background:var(--ds-info); color:var(--ds-active); }
    #dr-audit .da-badge.da-ok { color:var(--ds-good); background:var(--ds-light); }
    #dr-audit .da-badge.da-bad, #dr-audit .da-severe { color:var(--ds-error); }
    #dr-audit .da-pair { display:flex; align-items:baseline; flex-wrap:wrap; justify-content:space-between;
        gap:4px 10px; padding:8px 0; border-top:1px solid var(--ds-rule); }
    #dr-audit .da-counts { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); column-gap:22px; }
    #dr-audit .da-pair span { color:var(--ds-muted); font-size:13px; }
    #dr-audit .da-pair b { font-weight:500; }
    #dr-audit .da-lead { font-size:14px; margin:8px 0 12px; }
    #dr-audit details { margin-top:8px; }
    #dr-audit summary { display:list-item; color:var(--ds-active); cursor:pointer; font-size:13px; padding:6px 0; }
    #dr-audit .da-list { list-style:none; padding:0; margin:0; }
    #dr-audit .da-list li { font-size:13px; line-height:1.6; padding:8px 0; border-top:1px solid var(--ds-rule); }
    #dr-audit .da-list b { display:block; font-weight:600; }
    #dr-audit .da-foot { display:flex; align-items:center; flex-wrap:wrap; justify-content:space-between; gap:9px; margin-top:12px; }
    #dr-audit .da-foot .dr-note { flex:1 1 180px; }
    #dr-audit summary:focus-visible { outline:2px solid var(--ds-active); outline-offset:2px; }
    @container (max-width:405px) {
        #dr-audit .da-counts { grid-template-columns:minmax(0,1fr); }
    }
    @container (max-width:805px) {
        #dr-audit .da-grid { grid-template-columns:minmax(0,1fr); }
        #dr-audit .da-card { padding:12px; }
    }
    @container (max-width:540px) {
        #dr-audit #da-button, #dr-audit .da-foot .btn { width:100%; min-height:42px; }
    }
    #da-egress { margin-top:12px; container:egress / inline-size; }
    #da-egress[hidden] { display:none; }
    #da-egress .eg-counts + .dr-note { margin:4px 0 12px; }
    #da-egress .eg-overflow { margin-bottom:8px; }
    #da-egress .eg-row { display:grid; grid-template-columns:minmax(0,1.3fr) repeat(2,minmax(0,1fr)) minmax(0,1.35fr);
        align-items:stretch; gap:12px; padding:12px 0; border-top:1px solid var(--ds-rule); }
    #da-egress .eg-name, #da-egress .eg-note { align-self:center; }
    #da-egress .eg-row>div { min-width:0; overflow-wrap:anywhere; }
    #da-egress .eg-side { padding:10px 12px; background:var(--ds-back); border:1px solid var(--ds-rule); border-radius:9px;
        font-variant-numeric:tabular-nums; }
    #da-egress .eg-label { display:flex; justify-content:space-between; align-items:center; gap:4px; flex-wrap:wrap; font-size:13px; }
    #da-egress .eg-side b { display:block; font-size:19px; font-weight:600; line-height:1.55; }
    #da-egress .eg-row .dr-note { display:block; margin:2px 0 0; }
    #da-egress .eg-chosen { background:var(--ds-light); border-color:var(--ds-good); }
    #da-egress .eg-chosen .eg-label strong { color:var(--ds-good); font-size:12px; }
    #da-egress .eg-note b, #da-egress .eg-name strong { font-weight:600; }
    @container egress (max-width:780px) {
        #da-egress .eg-row { grid-template-columns:repeat(2,minmax(0,1fr)); gap:8px; align-items:stretch; }
        #da-egress .eg-name, #da-egress .eg-note { grid-column:1/-1; display:flex; flex-wrap:wrap; align-items:baseline; gap:4px 10px; }
        #da-egress .eg-side { padding:9px; }
    }
    @container egress (max-width:285px) {
        #da-egress .eg-row { grid-template-columns:minmax(0,1fr); }
    }
    #da-cross { margin-top:12px; container:da-cross / inline-size; }
    #da-cross .cx-tools, #da-cross .cx-controls { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
    #da-cross .cx-tools { justify-content:space-between; margin:12px 0; }
    #da-cross .cx-segment { display:inline-flex; border-radius:9px; background:var(--ds-back); padding:3px; }
    #da-cross button { min-height:32px; color:var(--ds-muted); border:1px solid transparent; border-radius:7px;
        background:transparent; padding:5px 11px; font-size:13px; line-height:1.4; font-weight:500; }
    #da-cross button:hover { color:var(--ds-active); }
    #da-cross button:focus-visible { outline:2px solid var(--ds-active); outline-offset:1px; }
    #da-cross button[aria-pressed=true] { color:var(--ds-ink); background:var(--ds-paper);
        box-shadow:0 1px 3px var(--ds-shadow); border-color:var(--ds-rule); }
    #da-cross .cx-more, #da-cross .cx-filter[aria-pressed=true] { color:var(--ds-active); }
    #da-cross .cx-filter { border-color:var(--ds-rule); }
    #da-cross .cx-alert { padding:10px 12px; color:var(--ds-active); background:var(--ds-info);
        border-radius:8px; font-size:13px; line-height:1.6; margin-bottom:9px; }
    #da-cross .cx-table { border:1px solid var(--ds-rule); border-radius:9px; overflow:hidden; margin-bottom:8px; }
    #da-cross .cx-row { display:grid; grid-template-columns:minmax(0,1.3fr) minmax(0,1fr) minmax(0,1.12fr)
        minmax(0,.95fr) repeat(2,minmax(0,1.1fr)); align-items:center; border-top:1px solid var(--ds-rule);
        padding:9px 12px; gap:5px 12px; font-size:13px; line-height:1.52; }
    #da-cross .cx-head { border:0; color:var(--ds-muted); background:var(--ds-back); font-size:12px; }
    #da-cross .cx-name { font-weight:600; font-size:14px; }
    #da-cross .cx-toggle { color:inherit; font:inherit; min-height:30px; padding:2px 5px;
        margin:-3px -5px; text-align:left; display:inline-flex; gap:9px; align-items:center; }
    #da-cross .cx-toggle:after { content:""; width:6px; height:6px; border:solid currentColor;
        border-width:0 1.5px 1.5px 0; transform:rotate(45deg); opacity:.65; margin-top:-3px; flex:none; }
    #da-cross .cx-toggle[aria-expanded=true]:after { transform:rotate(-135deg); margin-top:3px; }
    #da-cross .cx-toggle:hover, #da-cross .cx-toggle[aria-expanded=true] { color:var(--ds-active); }
    #da-cross .cx-content { padding:12px; background:var(--ds-back); border-top:1px solid var(--ds-rule);
        display:grid; gap:7px; font-size:13px; line-height:1.55; overflow-wrap:anywhere; }
    #da-cross .cx-step { display:grid; grid-template-columns:5.8em minmax(0,1fr); gap:10px; }
    #da-cross .cx-step strong { color:var(--ds-muted); font-weight:500; }
    #da-cross .cx-hit .cx-name, #da-cross .cx-hit .cx-count { color:var(--ds-active); }
    #da-cross .cx-hit { box-shadow:inset 3px 0 0 var(--ds-active); }
    #da-cross .cx-num { color:var(--ds-muted); font-size:12px; margin-left:4px; }
    #da-cross .cx-notes { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); column-gap:22px; }
    #da-cross .dr-note { margin:6px 0; }
    #da-cross .cx-inline { display:none; }
    #da-cross .cx-controls .cx-more { padding-inline:4px; }
    @container da-cross (max-width:745px) {
        #da-cross .cx-head { display:none; }
        #da-cross .cx-row:nth-child(2) { border:0; }
        #da-cross .cx-row { grid-template-columns:repeat(2,minmax(0,1fr)); gap:7px 15px; padding:12px; }
        #da-cross .cx-name, #da-cross .cx-count { grid-column:1 / -1; }
        #da-cross .cx-count { grid-row:2; }
        #da-cross .cx-inline { display:block; color:var(--ds-muted); font-size:12px; }
        #da-cross .cx-count .cx-inline { display:inline-block; padding-right:8px; }
        #da-cross .cx-notes { grid-template-columns:minmax(0,1fr); }
        #da-cross button { min-height:38px; }
    }
    @container da-cross (max-width:400px) {
        #da-cross .cx-tools { align-items:stretch; flex-direction:column; }
        #da-cross .cx-segment button { flex:1; padding:6px 3px; }
        #da-cross .cx-num { display:block; margin:0; }
    }
    #dr-options { padding:12px 0 0; }
    #dr-options label { margin:0; font-weight:500; }
    #dr-options .dr-line { margin-bottom:9px; gap:8px 20px; }
    #dr-options .dr-line label { display:inline-flex; align-items:center; gap:7px; }
    #dr-options input[type=checkbox] { margin:0; }
    #dr-options #f-route-keep { margin:6px 0; }
    #dr-options #dr-options-preview { font-weight:500; margin-top:8px; }
    @container (max-width:740px) {
        #dr-panel .dr-stats { grid-template-columns:repeat(2,minmax(0,1fr)); }
        #dr-panel .dr-actions .btn { flex:auto; min-height:42px; }
    }
    @container (max-width:540px) {
        #dr-panel .dr-actions { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); }
        #dr-panel .dr-actions .btn { white-space:normal; padding:6px; }
        #dr-panel #dr-time { display:grid; }
    }
    @container (max-width:390px) {
        #dr-panel .dr-stats { gap:7px; }
        #dr-panel .dr-stats div { padding:10px; }
        #dr-panel .dr-stats b { font-size:19px; }
    }
    #dm-panel[hidden], #du-panel [hidden] { display:none!important; }
    #dm-panel .dm-head, #du-panel .du-head, #du-panel .du-actions, #dm-panel .dm-actions {
        display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px;
    }
    #dm-panel h3, #du-panel h3 { margin:0; font-size:17px; font-weight:600; color:inherit; }
    #dm-panel .dm-note, #du-panel .du-note { font-size:12px; color:var(--ds-muted); line-height:1.55; overflow-wrap:anywhere; }
    #dm-panel .dm-body, #du-panel .du-status {
        margin-top:10px; padding:11px 13px; border-radius:8px; background:var(--ds-back);
        font-size:13px; line-height:1.6; overflow-wrap:anywhere;
    }
    #dm-panel .dm-body.dm-warn, #du-panel .du-status.du-warn { background:var(--ds-info); color:var(--ds-active); }
    #dm-panel .dm-body.dm-ok, #du-panel .du-status.du-ok { background:var(--ds-light); color:var(--ds-good); }
    #du-panel .du-status.du-err { color:var(--ds-error); }
    #du-panel { container-type:inline-size; }
    #du-panel .du-badge, #dm-panel .dm-badge {
        padding:3px 9px; border-radius:7px; font-size:12px; font-weight:500;
        background:var(--ds-back); color:var(--ds-muted);
    }
    #du-panel .du-badge.du-good, #dm-panel .dm-badge.dm-good { background:var(--ds-light); color:var(--ds-good); }
    #du-panel .du-badge.du-warn, #dm-panel .dm-badge.dm-warn { background:var(--ds-info); color:var(--ds-active); }
    #du-panel .du-form {
        display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-top:12px;
    }
    #du-panel #du-pkg-path, #du-panel #du-source-url, #du-panel #du-backup-select {
        flex:1 1 220px; min-width:0; max-width:100%; height:36px; padding:6px 10px;
        border:1px solid var(--ds-rule); border-radius:7px; background-color:var(--ds-paper); color:var(--ds-ink);
    }
    #du-panel #du-backup-select {
        background-image:none !important; background-repeat:no-repeat !important;
        -webkit-appearance:menulist; appearance:auto; padding-right:26px;
    }
    #du-panel .du-subrow {
        display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-top:10px;
        padding-top:10px; border-top:1px solid var(--ds-rule);
    }
    #du-panel .du-remote {
        margin-top:10px; padding:10px 12px; border-radius:8px; background:var(--ds-info); color:var(--ds-ink);
        display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; font-size:13px;
    }
    #du-panel .du-remote.du-remote-ok { background:var(--ds-light); color:var(--ds-good); }
    #du-panel .btn, #dm-panel .btn, #daed-onboard .btn { border-radius:7px; min-height:36px; }
    #du-panel .btn-primary, #dm-panel .btn-primary, #daed-onboard .btn-primary { background:#b5420b; border-color:#b5420b; color:#fff; }
    #daed-onboard[hidden], #ds-hosts-wrap [hidden] { display:none!important; }
    #daed-onboard .ob-head { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; }
    #daed-onboard h3 { margin:0; font-size:17px; font-weight:600; color:inherit; }
    #daed-onboard .ob-steps {
        display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:10px; margin-top:12px;
    }
    #daed-onboard .ob-step {
        padding:12px; border-radius:9px; background:var(--ds-back); border:1px solid var(--ds-rule);
        display:flex; flex-direction:column; gap:6px; min-width:0; overflow-wrap:anywhere;
    }
    #daed-onboard .ob-step strong { font-size:13px; color:var(--ds-ink); }
    #daed-onboard .ob-step span { font-size:12px; color:var(--ds-muted); line-height:1.5; }
    #daed-onboard .ob-step .btn { align-self:flex-start; margin-top:auto; min-height:30px; padding:4px 10px; font-size:12px; }
    #ds-hosts-wrap {
        margin-top:12px; padding-top:12px; border-top:1px solid var(--ds-rule);
    }
    #ds-hosts-wrap .dh-bar {
        display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; margin-bottom:8px;
    }
    #ds-hosts-wrap .dh-tools { display:flex; flex-wrap:wrap; gap:6px; align-items:center; flex:1 1 200px; justify-content:flex-end; }
    #ds-hosts-wrap #ds-host-filter {
        flex:1 1 140px; max-width:220px; min-width:0; height:32px; padding:4px 9px; font-size:12px;
        border:1px solid var(--ds-rule); border-radius:7px; background:var(--ds-paper); color:var(--ds-ink);
    }
    #ds-hosts-wrap .dh-self-warn {
        margin-bottom:8px; padding:9px 12px; border-radius:8px; background:var(--ds-info); color:var(--ds-active);
        display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; font-size:12px;
    }
    #ds-hosts-list {
        display:flex; flex-wrap:wrap; gap:7px; max-height:152px; overflow-y:auto; padding:2px 0;
    }
    #ds-hosts-list .dh-chip {
        display:inline-flex; align-items:center; gap:6px; padding:4px 9px; border-radius:8px;
        border:1px solid var(--ds-rule); background:var(--ds-back); color:var(--ds-ink);
        font-size:12px; line-height:1.35; max-width:100%; cursor:pointer; min-height:30px;
    }
    #ds-hosts-list .dh-chip:hover { border-color:var(--ds-active); }
    #ds-hosts-list .dh-chip.dh-inc { background:var(--ds-light); border-color:var(--ds-good); color:var(--ds-good); }
    #ds-hosts-list .dh-chip.dh-exc { background:var(--ds-info); border-color:var(--ds-active); color:var(--ds-active); }
    #ds-hosts-list .dh-chip.dh-self { box-shadow:inset 3px 0 0 var(--ds-active); }
    #ds-hosts-list .dh-chip small { color:var(--ds-muted); font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
    #ds-hosts-list .dh-tag {
        padding:1px 5px; border-radius:4px; font-size:11px; font-weight:600;
        background:var(--ds-paper); color:var(--ds-active); border:1px solid var(--ds-rule);
    }
    #dt-panel .dt-form {
        display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-top:10px;
    }
    #dt-panel #dt-target {
        flex:2 1 200px; min-width:0; max-width:100%; height:36px; padding:6px 10px;
        border:1px solid var(--ds-rule); border-radius:7px; background-color:var(--ds-paper); color:var(--ds-ink);
    }
    #dt-panel #dt-client {
        flex:1 1 140px; min-width:0; max-width:100%; height:36px; padding:6px 10px;
        border:1px solid var(--ds-rule); border-radius:7px; background-color:var(--ds-paper); color:var(--ds-ink);
    }
    #dt-panel #dt-proto-port {
        flex:0 1 124px; min-width:110px; max-width:100%; height:36px; padding:6px 26px 6px 10px;
        border:1px solid var(--ds-rule); border-radius:7px; background-color:var(--ds-paper); color:var(--ds-ink);
        background-image:none !important; background-repeat:no-repeat !important;
        -webkit-appearance:menulist; appearance:auto;
    }
    #dt-panel .dt-verdict {
        margin-top:10px; padding:9px 12px; border-radius:8px; font-size:13px; line-height:1.5;
        background:var(--ds-back); color:var(--ds-ink); border:1px solid var(--ds-rule); word-break:break-word;
    }
    #dt-panel .dt-verdict.dt-ok { background:var(--ds-light); color:var(--ds-good); border-color:transparent; }
    #dt-panel .dt-verdict.dt-warn { background:var(--ds-info); color:var(--ds-active); border-color:transparent; }
    #dt-panel .dt-verdict.dt-err { background:rgba(192,57,43,.1); color:#c0392b; border-color:transparent; }
    #dt-panel .dt-grid {
        display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:10px; margin-top:10px;
    }
    #dt-panel .dt-step {
        padding:10px 12px; border:1px solid var(--ds-rule); border-radius:8px; background:var(--ds-back);
        display:flex; flex-direction:column; gap:4px; min-width:0;
    }
    #dt-panel .dt-step strong { font-size:12px; color:var(--ds-ink); }
    #dt-panel .dt-step .dt-val { font-size:13px; font-weight:600; color:var(--ds-active); word-break:break-word; }
    #dt-panel .dt-step .dt-sub { font-size:12px; color:var(--ds-muted); word-break:break-word; }
    #dl-panel .dl-list {
        display:flex; flex-direction:column; gap:8px; margin-top:10px;
    }
    #dl-panel .dl-item {
        padding:9px 12px; border-radius:8px; border:1px solid var(--ds-rule); background:var(--ds-back);
        font-size:12.5px; line-height:1.5; word-break:break-word;
    }
    #dl-panel .dl-item.dl-warn { border-left:3px solid #d97706; background:var(--ds-info); }
    #dl-panel .dl-item.dl-info { border-left:3px solid var(--ds-active); }
    #dl-panel .dl-item.dl-ok { border-left:3px solid var(--ds-good); background:var(--ds-light); color:var(--ds-good); }
    #dl-panel .dl-item strong { display:block; color:var(--ds-ink); margin-bottom:2px; }
    #dl-panel .dl-item.dl-ok strong { color:var(--ds-good); }
    #dl-panel .dl-item span { color:var(--ds-muted); }
    #dl-panel .dl-item.dl-ok span { color:var(--ds-good); opacity:.9; }
    @container native-pane (max-width:900px) {
        #dt-panel .dt-grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
    }
    @container native-pane (max-width:700px) {
        #daed-onboard .ob-steps { grid-template-columns:minmax(0,1fr); }
    }
    @container (max-width:540px) {
        #du-panel .du-form, #du-panel .du-subrow, #dt-panel .dt-form { flex-direction:column; align-items:stretch; }
        #du-panel #du-pkg-path, #du-panel #du-source-url, #du-panel #du-backup-select,
        #dt-panel #dt-target, #dt-panel #dt-client, #dt-panel #dt-proto-port { flex:none; width:100%; }
        #du-panel .du-actions { width:100%; display:grid; grid-template-columns:minmax(0,1fr); gap:8px; }
        #du-panel .du-actions .btn, #dm-panel .dm-actions .btn, #du-panel .du-subrow .btn, #dt-panel .dt-form .btn { width:100%; min-height:40px; white-space:normal; }
        #dt-panel .dt-grid { grid-template-columns:minmax(0,1fr); }
    }
</style>

<div id="daed-root">
    <!-- OPNsense 横向导航和独立的一行服务操作。 -->
    <div class="daed-tabbar-wrap">
        <ul class="nav nav-tabs" id="maintabs" role="tablist" aria-label="Rust DAED">
            <li role="presentation" class="active"><a id="daed-tab-overview" role="tab" aria-selected="true" tabindex="0" aria-controls="pane-console" href="#pane-console" data-daed-tab="overview">总览</a></li>
            <li role="presentation"><a id="daed-tab-log" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-console" href="#pane-console" data-daed-tab="log">日志</a></li>
            <li role="presentation"><a id="daed-tab-config" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-console" href="#pane-console" data-daed-tab="config">配置</a></li>
            <li role="presentation"><a id="daed-tab-dns" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-console" href="#pane-console" data-daed-tab="dns">DNS</a></li>
            <li role="presentation"><a id="daed-tab-routing" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-console" href="#pane-console" data-daed-tab="routing">路由</a></li>
            <li role="presentation"><a id="daed-tab-group" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-console" href="#pane-console" data-daed-tab="group">群组</a></li>
            <li role="presentation"><a id="daed-tab-node" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-console" href="#pane-console" data-daed-tab="node">节点</a></li>
            <li role="presentation"><a id="daed-tab-subscription" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-console" href="#pane-console" data-daed-tab="subscription">订阅</a></li>
            <li role="presentation"><a id="daed-tab-general" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-general" href="#pane-general" data-daed-tab="general">通用设置</a></li>
            <li role="presentation"><a id="daed-tab-diagnose" role="tab" aria-selected="false" tabindex="-1" aria-controls="pane-diagnose" href="#pane-diagnose" data-daed-tab="diagnose">体检与网卡</a></li>
        </ul>

        <div class="daed-service-bar">
            <button type="button" class="daed-status-tag" id="srv-status-tag" title="查看体检与网卡" aria-controls="pane-diagnose">
                <span class="daed-dot" id="srv-dot" aria-hidden="true"></span>
                <span id="srv-summary"><span id="srv-label">检测中…</span><span id="srv-ram"></span><span id="srv-rules"></span></span>
            </button>
            <div class="btn-group btn-group-xs" role="group" aria-label="DAED 服务管理">
                <button type="button" class="btn btn-default" id="btn-start" aria-label="启动服务" title="启动服务"><i class="fa fa-play"></i></button>
                <button type="button" class="btn btn-default" id="btn-stop" aria-haspopup="dialog" aria-controls="daed-stop-dialog" aria-label="停止并交回原有网关" title="停止并交回原有网关"><i class="fa fa-stop"></i></button>
                <button type="button" class="btn btn-default" id="btn-reload" aria-label="重载配置" title="重载配置"><i class="fa fa-refresh"></i></button>
                <a href="/ui/daed?daed_standalone=1" target="_blank" rel="noopener" class="btn btn-default" id="btn-popout" aria-label="独立标签页打开" title="独立标签页打开"><i class="fa fa-external-link" aria-hidden="true"></i></a>
            </div>
        </div>
    </div>

    <dialog id="daed-stop-dialog" aria-labelledby="daed-stop-heading" aria-describedby="daed-stop-note">
        <h3 id="daed-stop-heading">停止内置 DAED？</h3>
        <p id="daed-stop-note">当前代理连接可能中断。受管设备的新连接将沿用原有防火墙和网关策略。</p>
        <div class="daed-choices">
            <button type="button" class="btn btn-default" id="daed-stop-cancel" autofocus>取消</button>
            <button type="button" class="btn btn-danger" id="daed-stop-confirm">停止服务</button>
        </div>
    </dialog>

    <div class="tab-content" style="margin-top: 0.65em;">
        <!-- 保持同一个页面实例。切换到体检或通用设置不会丢失编辑草稿。 -->
        <div id="pane-console" role="tabpanel" aria-labelledby="daed-tab-overview">
            <iframe id="daed-console-frame" src="about:blank" title="DAED 控制台"></iframe>
            <div id="daed-endpoint-error" class="alert alert-warning" role="alert" hidden>浏览器暂时无法保存此站点的接口地址。请允许站点存储后重新加载。</div>
        </div>

        <!-- 面板 B：OPNsense 原生「通用设置」（对齐「应用识别 → 通用设置」风格） -->
        <div id="pane-general" role="tabpanel" aria-labelledby="daed-tab-general" style="display: none;">
            <section class="ds-panel" id="daed-onboard" aria-labelledby="ob-title" hidden>
                <div class="ob-head">
                    <div>
                        <div class="ds-note" id="ob-sub">Rust DAED · 快速上手</div>
                        <h3 id="ob-title">首次部署 3 步安全启用</h3>
                    </div>
                    <button type="button" class="btn btn-default btn-xs" id="ob-dismiss">不再提示</button>
                </div>
                <div class="ob-steps">
                    <div class="ob-step">
                        <strong id="ob-s1-t">1. 导入节点、订阅或 Linux 备份</strong>
                        <span id="ob-s1-d">在控制台创建账号并导入订阅或 .dae / .json 配置，当前默认处于「仅观察」模式不会影响现有网络。</span>
                        <button type="button" class="btn btn-default btn-xs" id="ob-go-console">前往总览控制台</button>
                    </div>
                    <div class="ob-step">
                        <strong id="ob-s2-t">2. 核对接口、迁移与 Unbound</strong>
                        <span id="ob-s2-d">确认下方受管 LAN 接口；从 Linux 迁入可一键适配接口，并查看体检页中的「本机 Unbound 协同」。</span>
                        <button type="button" class="btn btn-default btn-xs" id="ob-go-diag">查看 10 项体检</button>
                    </div>
                    <div class="ob-step">
                        <strong id="ob-s3-t">3. 排除管理端并 60s 试运行</strong>
                        <span id="ob-s3-d">先在下方一键排除当前浏览器管理端，再点击「预检并试运行」，60 秒内未确认将自动回退。</span>
                        <button type="button" class="btn btn-primary btn-xs" id="ob-go-scope">定位到接管范围</button>
                    </div>
                </div>
            </section>
            <section class="ds-panel" id="ds-panel" aria-labelledby="ds-title">
                <header class="ds-row">
                    <div class="ds-hgroup">
                        <span class="ds-logo" aria-hidden="true"><svg width="23" height="23" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><rect x="9" y="3" width="6" height="5" rx="1.5"/><path d="M12 8v4M5 16v-4h14v4"/><rect x="2" y="16" width="6" height="5" rx="1.5"/><rect x="16" y="16" width="6" height="5" rx="1.5"/></svg></span>
                        <div><div class="ds-note">Rust DAED · LAN</div><h3 id="ds-title">接管范围</h3></div>
                    </div>
                    <span class="ds-live" id="ds-live">正在核对</span>
                </header>
                <div class="ds-controls" role="group" aria-label="选择接管范围">
                    <button type="button" data-scope="observe" aria-pressed="false">仅观察</button>
                    <button type="button" data-scope="selected" aria-pressed="false">指定设备</button>
                    <button type="button" data-scope="lan" aria-pressed="false">全部 LAN</button>
                </div>
                <div class="ds-fields">
                    <label id="ds-include">指定设备
                        <input type="text" class="form-control daed-mono" id="f-include-sources" autocomplete="off" placeholder="IP 或网段，用逗号隔开">
                    </label>
                    <label>排除设备 · 沿用原有网关
                        <input type="text" class="form-control daed-mono" id="f-exclude-sources" autocomplete="off" placeholder="IP 或网段，用逗号隔开">
                    </label>
                </div>
                <div id="ds-hosts-wrap">
                    <div class="dh-bar">
                        <span class="ds-note" id="ds-hosts-title">局域网设备快捷点选（ARP / DHCP）</span>
                        <div class="dh-tools">
                            <input type="text" id="ds-host-filter" autocomplete="off" aria-label="筛选局域网设备" placeholder="搜索主机名或 IP">
                            <button type="button" class="btn btn-default btn-xs" id="ds-host-refresh">刷新设备</button>
                        </div>
                    </div>
                    <div class="dh-self-warn" id="ds-self-warn" hidden>
                        <span id="ds-self-text"></span>
                        <button type="button" class="btn btn-primary btn-xs" id="ds-exclude-self">一键排除本机</button>
                    </div>
                    <div id="ds-hosts-list"><span class="ds-note">正在读取局域网活跃设备…</span></div>
                </div>
                <div class="ds-row ds-metrics">
                    <div><div class="ds-note">近期发现的 IPv4 设备</div><b id="ds-count">—</b></div>
                    <div class="ds-side"><strong id="ds-delta">正在读取接管范围</strong><div id="ds-summary" class="ds-note"></div></div>
                </div>
                <div id="ds-message" role="status" aria-live="polite"></div>
                <div class="ds-row ds-foot">
                    <span class="ds-note" id="ds-hint">范围单独生效，无需重启服务</span>
                    <div class="ds-actions">
                        <button type="button" class="btn btn-default" id="ds-cancel" hidden>立即恢复</button>
                        <button type="button" class="btn btn-primary" id="ds-run" disabled>预检并试运行</button>
                    </div>
                </div>
            </section>
            <section class="ds-panel" id="dm-panel" aria-labelledby="dm-title" hidden>
                <div class="dm-head">
                    <div>
                        <div class="dm-note" id="dm-sub">Linux daed → OPNsense FreeBSD TUN</div>
                        <h3 id="dm-title">配置接口平滑迁移</h3>
                    </div>
                    <span class="dm-badge" id="dm-badge">待检测</span>
                </div>
                <div class="dm-body" id="dm-summary" role="status" aria-live="polite">正在检查当前配置中的 Linux 网卡残留…</div>
                <div class="dm-actions" style="margin-top:12px;">
                    <span class="dm-note" id="dm-hint">仅替换 global 接口字段，节点、订阅、DNS 与路由规则完全不变，变更前自动备份数据库。</span>
                    <div style="display:flex;flex-wrap:wrap;gap:8px;">
                        <button type="button" class="btn btn-primary" id="dm-apply" hidden>一键适配 OPNsense 接口</button>
                        <button type="button" class="btn btn-default" id="dm-dismiss">收起</button>
                    </div>
                </div>
            </section>
            <div class="daed-settings">
                <table class="table table-striped opnsense_standard_table_form daed-table-form">
                    <tbody>
                        <tr>
                            <td><i class="fa fa-info-circle text-muted"></i> 启用服务</td>
                            <td>
                                <label style="font-weight:normal;margin:0;display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
                                    <input type="checkbox" id="f-enabled"> 启用 Rust DAED 服务与开机自启
                                </label>
                                <span class="daed-help-text">关闭后移除插件接管规则，新连接沿用原有防火墙与网关策略。</span>
                            </td>
                        </tr>
                        <tr>
                            <td><i class="fa fa-info-circle text-muted"></i> 托管 LAN / VLAN 接口</td>
                            <td>
                                <div class="daed-iface-checks" id="iface-selector">正在读取接口列表...</div>
                                <span class="daed-help-text">只处理已选接口。更换接口会改变覆盖范围，保存前请核对。</span>
                            </td>
                        </tr>
                        <tr>
                            <td><i class="fa fa-info-circle text-muted"></i> 内核旁路</td>
                            <td>
                                <select aria-label="内核旁路" class="form-control" id="f-bypass-mode">
                                    <option value="geoip_cn">内置 GeoIP · 私网与大陆 IP</option>
                                    <option value="alias_cn">ChinaRoute · 统一国内 IPv4</option>
                                    <option value="hybrid_cn">混合模式 · ChinaRoute 与内置 GeoIP</option>
                                    <option value="private_only">仅私网与自定义直连</option>
                                </select>
                                <span class="daed-help-text" id="dr-help">命中的目的地址沿用防火墙后续策略。普通 DNS 接管优先。</span>
                                <div id="dr-options" hidden>
                                    <div class="dr-line">
                                        <label><input type="checkbox" id="f-route-auto">自动同步 ChinaRoute</label>
                                        <button type="button" id="dr-options-check" class="btn btn-default btn-sm">预览地址库</button>
                                        <a href="/ui/firewall/alias" target="_blank" rel="noopener">防火墙别名 <i class="fa fa-external-link"></i></a>
                                    </div>
                                    <label for="f-route-keep">联动例外 · 保留 DAED 判断</label>
                                    <input type="text" id="f-route-keep" class="form-control daed-mono" autocomplete="off"
                                           maxlength="3000" placeholder="可选，填写 IPv4 或网段，用逗号分隔">
                                    <span class="daed-help-text">仅从别名新增的旁路范围中排除，原有直连保持优先。自动同步每分钟检查更改，至少每 10 分钟核对一次完整表。异常时保留上一版。</span>
                                    <div id="dr-options-preview" role="status"></div>
                                </div>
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
                                <span class="daed-help-text">关闭时 IPv6 沿用原有网关策略。开启前请为每个接口配置可识别的 IPv6 前缀。</span>
                            </td>
                        </tr>
                        <tr>
                            <td><i class="fa fa-info-circle text-muted"></i> <code>daed0</code> 虚拟网卡 MTU</td>
                            <td>
                                <select aria-label="虚拟网卡 MTU" class="form-control" id="f-tun-mtu">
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
                                    <input type="checkbox" id="f-disable-lro"> 在对应物理接口关闭已启用的 LRO 和 TOE
                                </label>
                                <span class="daed-help-text">共享物理口的 VLAN 与聚合接口也会受到影响。取消勾选后请核对网卡当前设置。</span>
                            </td>
                        </tr>
                        <tr>
                            <td><i class="fa fa-info-circle text-muted"></i> WebUI 监听地址与端口</td>
                            <td>
                                <div class="daed-listen">
                                    <select aria-label="WebUI 监听地址" class="form-control" id="f-listen-addr">
                                        <option value="0.0.0.0">全部地址 (0.0.0.0)</option>
                                        <option value="127.0.0.1">仅本机回环 (127.0.0.1)</option>
                                    </select>
                                    <input aria-label="WebUI 监听端口" type="number" class="form-control" id="f-listen-port" min="1024" max="65535" value="2023">
                                </div>
                                <span class="daed-help-text">已通过 OPNsense <code>lighttpd</code> 同源反代 <code>/daed-ui/</code> 接入，即便锁定 <code>127.0.0.1</code> 也能正常使用。</span>
                            </td>
                        </tr>
                        <tr>
                            <td><i class="fa fa-info-circle text-muted"></i> 额外内核直连目的 CIDR</td>
                            <td>
                                <input aria-label="额外内核直连目的 CIDR" type="text" class="form-control daed-mono" id="f-extra-direct" placeholder="例如：203.0.113.10/32, 198.51.100.20/32">
                                <span class="daed-help-text">逗号分隔。自动并入 PF <code>&lt;daed_direct&gt;</code> 表，加速直连节点或自建 VPS 握手。</span>
                            </td>
                        </tr>
                        <tr>
                            <td></td>
                            <td><div class="daed-save">
                                <button type="button" class="btn btn-primary" id="btn-save-apply"><i class="fa fa-save"></i> <span id="lbl-save-apply">保存通用设置</span></button>
                                <button type="button" class="btn btn-default" id="btn-reload-cfg"><i class="fa fa-undo"></i> <span id="lbl-reload-cfg">重置</span></button>
                                <button type="button" class="btn btn-default" id="btn-check-migrate"><i class="fa fa-exchange"></i> <span id="lbl-check-migrate">检测 Linux 配置迁移</span></button>
                                <span id="save-status-msg" style="font-size:12px;"></span>
                            </div>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- 面板 C：OPNsense 原生「体检与网卡」 -->
        <div id="pane-diagnose" role="tabpanel" aria-labelledby="daed-tab-diagnose" style="display: none;">
            <section id="dp-panel" aria-labelledby="dp-title">
                <div class="dp-head">
                    <div class="dp-title">
                        <svg width="25" height="25" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 13h5l3-9 4 16 3-9 1 2h4"/></svg>
                        <h3 id="dp-title">转发性能</h3>
                    </div>
                    <span id="dp-state" role="status">正在读取采样</span>
                </div>
                <div id="dp-empty">等待读取 FreeBSD TUN 工作线程。</div>
                <div id="dp-values" hidden>
                    <div class="dp-main">
                        <div class="dp-rate">
                            <div class="dp-flow">
                                <div><span class="dp-key"><i></i>从 TUN 读取</span><strong id="dp-rx">—</strong></div>
                                <div><span class="dp-key dp-out"><i></i>向 TUN 写入</span><strong id="dp-tx">—</strong></div>
                            </div>
                            <svg id="dp-spark" aria-hidden="true" viewBox="0 0 480 74" preserveAspectRatio="none">
                                <path d="M0 9h480M0 37h480M0 65h480" fill="none" stroke="currentColor" stroke-dasharray="3 4"/>
                                <path id="dp-rx-line" fill="none" stroke="var(--dp-in)" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
                                <path id="dp-tx-line" fill="none" stroke="var(--dp-out)" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
                            </svg>
                            <div class="dp-axis"><span id="dp-scale">最近 60 秒</span><span id="dp-at"></span></div>
                        </div>
                        <div class="dp-load">
                            <div class="dp-pair"><span>主循环 CPU</span><b id="dp-cpu">—</b></div>
                            <div class="dp-track"><div id="dp-bar"></div></div>
                            <div class="dp-pair"><span>处理耗时 P95</span><b id="dp-p95">—</b></div>
                            <div class="dp-pair"><span>单轮最长</span><b id="dp-max">—</b></div>
                            <small>主循环按单核计算，耗时不含等待事件的时间。</small>
                        </div>
                    </div>
                    <div class="dp-grid">
                        <div><span>活跃 TCP</span><strong id="dp-tcp">—</strong><small id="dp-peak"></small></div>
                        <div><span>UDP 排队</span><strong id="dp-udp">—</strong><small id="dp-queues"></small></div>
                        <div><span>TUN 待写</span><strong id="dp-pending">—</strong><small id="dp-retry"></small></div>
                        <div><span>累计写入失败</span><strong id="dp-failed">—</strong><small id="dp-drops"></small></div>
                    </div>
                    <details id="dp-details">
                        <summary>队列与异常明细</summary>
                        <div id="dp-list"></div>
                        <p>速率为两次核心采样间的 IP 数据量，图中每 5 秒记录一次页面读数。P95 显示本次采样的分桶上界。计数随工作线程重启清零，成功重试不计入失败。</p>
                    </details>
                </div>
            </section>
            <section class="daed-report" id="dr-panel" aria-labelledby="dr-title">
                <div class="dr-head">
                    <div class="dr-line">
                        <h3 id="dr-title" tabindex="-1">ChinaRoute 联动</h3>
                        <span id="dr-label">读取中</span>
                    </div>
                    <a href="/ui/firewall/alias" target="_blank" rel="noopener">ChinaRoute <i class="fa fa-external-link"></i></a>
                </div>
                <div id="dr-stats" class="dr-stats" hidden>
                    <div><span>防火墙原始条目</span><b id="dr-all">—</b><small>IPv4 和 IPv6</small></div>
                    <div><span>IPv4 网段</span><b id="dr-ipv4">—</b><small>参与联动</small></div>
                    <div><span>归并后前缀</span><b id="dr-compact">—</b><small>等价合并 IPv4</small></div>
                    <div><span>内核 IPv4 旁路</span><b id="dr-active">—</b><small id="dr-verified">等待核验</small></div>
                </div>
                <div id="dr-time" class="dr-note"></div>
                <div id="dr-error" class="dr-notice" role="status" hidden></div>
                <div class="dr-actions">
                    <button type="button" id="dr-sync" class="btn btn-primary">立即同步</button>
                    <button type="button" id="dr-compare" class="btn btn-default" aria-controls="dr-diff">查看差异</button>
                    <button type="button" id="dr-rollback" class="btn btn-default">恢复上一版</button>
                    <button type="button" id="dr-settings" class="btn btn-default">联动设置</button>
                </div>
                <div id="dr-diff" class="dr-summary" role="status" hidden></div>
                <div id="dr-confirm" class="dr-confirm" hidden>
                    <div id="dr-question"></div>
                    <div class="dr-actions">
                        <button type="button" class="btn btn-primary" id="dr-yes">确认恢复</button>
                        <button type="button" class="btn btn-default" id="dr-no">取消</button>
                    </div>
                </div>
                <div id="dr-audit">
                    <div class="da-title">
                        <div>
                            <strong>地址与路由核验</strong>
                            <span class="dr-note" id="da-status" role="status">只读核对 IPv4、GeoSite、GeoIP、DNS 与 PF，保留当前设置。</span>
                        </div>
                        <button type="button" id="da-button" class="btn btn-default" aria-controls="da-results">核验地址与规则</button>
                    </div>
                    <div id="da-results" hidden>
                        <div class="da-grid">
                            <div class="da-card" id="da-ips"></div>
                            <div class="da-card" id="da-policy"></div>
                        </div>
                        <section class="da-card" id="da-egress" aria-label="按访问速度选路" hidden></section>
                        <section class="da-card" id="da-cross" aria-label="跨层核验"></section>
                        <div class="da-foot">
                            <span class="dr-note">普通连接命中 PF 旁路时，交回防火墙处理。单独接管的 DNS 和已排除设备按各自规则处理。</span>
                            <button type="button" id="da-dns" class="btn btn-default">查看 DNS <i class="fa fa-arrow-right" aria-hidden="true"></i></button>
                            <button type="button" id="da-routing" class="btn btn-default">查看路由 <i class="fa fa-arrow-right" aria-hidden="true"></i></button>
                        </div>
                    </div>
                </div>
            </section>
            <section class="daed-report" id="du-panel" aria-labelledby="du-title">
                <div class="du-head">
                    <div>
                        <h3 id="du-title">受保护升级与版本回退</h3>
                        <span class="du-note" id="du-lead">试装前自动归档原包与数据库，超时未确认或核心就绪失败自动秒级回滚。</span>
                    </div>
                    <span class="du-badge" id="du-badge">就绪</span>
                </div>
                <div class="du-status" id="du-msg" role="status" aria-live="polite">支持浏览器直传、HTTPS 在线检查或本机路径预检试装（180 秒确认窗口），回退时完整保留当前 daed.db 配置。</div>
                <div class="du-form">
                    <input type="text" id="du-pkg-path" class="daed-mono" autocomplete="off"
                           aria-label="离线安装包路径" placeholder="/tmp/os-daed-3.12.0.pkg">
                    <input type="file" id="du-file-input" accept=".pkg" hidden>
                    <div class="du-actions">
                        <button type="button" class="btn btn-default" id="du-upload-btn"><i class="fa fa-upload"></i> <span id="lbl-du-upload">上传本地 .pkg</span></button>
                        <button type="button" class="btn btn-primary" id="du-start">预检并试装 (180s)</button>
                        <button type="button" class="btn btn-default" id="du-refresh">刷新</button>
                    </div>
                </div>
                <div class="du-subrow">
                    <input type="url" id="du-source-url" class="daed-mono" autocomplete="off"
                           aria-label="在线更新源 HTTPS 地址" placeholder="留空默认检查 GitHub Releases，或填自建静态 pkg 源 HTTPS URL">
                    <button type="button" class="btn btn-default" id="du-check-btn"><i class="fa fa-cloud-download"></i> <span id="lbl-du-check">在线检查更新</span></button>
                </div>
                <div class="du-remote" id="du-remote-box" hidden>
                    <span id="du-remote-text"></span>
                    <button type="button" class="btn btn-primary btn-xs" id="du-fetch-btn" hidden>下载并验签</button>
                </div>
                <div class="du-subrow">
                    <select id="du-backup-select" class="daed-mono" aria-label="已归档历史回退版本" disabled>
                        <option value="">暂无已归档历史版本</option>
                    </select>
                    <button type="button" class="btn btn-default" id="du-revert" disabled>回退上一版本</button>
                </div>
            </section>
            <section class="daed-report" id="dt-panel" aria-labelledby="dt-title">
                <div class="du-head">
                    <div>
                        <h3 id="dt-title">全链路路由追踪 · 排障诊断</h3>
                        <p id="dt-note">只读输入任意域名或 IPv4，1 秒定位「客户端接管 → DNS 上游与解析 → PF 内核旁路 → DAED 路由规则」完整路径。</p>
                    </div>
                </div>
                <div class="dt-form">
                    <input type="text" id="dt-target" class="daed-mono" autocomplete="off"
                           aria-label="追踪目标域名或 IPv4" placeholder="域名或 IPv4，例如 openai.com / www.baidu.com / 1.1.1.1">
                    <input type="text" id="dt-client" class="daed-mono" autocomplete="off"
                           aria-label="可选局域网客户端 IPv4" placeholder="客户端 IP（留空模拟受管设备）">
                    <select id="dt-proto-port" class="daed-mono" aria-label="协议与端口">
                        <option value="tcp:443">TCP 443</option>
                        <option value="udp:443">UDP 443</option>
                        <option value="tcp:80">TCP 80</option>
                        <option value="udp:53">UDP 53</option>
                    </select>
                    <button type="button" class="btn btn-primary" id="dt-run"><i class="fa fa-search"></i> <span id="lbl-dt-run">开始追踪</span></button>
                </div>
                <div class="dt-verdict" id="dt-verdict" hidden></div>
                <div class="dt-grid" id="dt-grid" hidden></div>
            </section>
            <section class="daed-report" id="dl-panel" aria-labelledby="dl-title">
                <div class="du-head">
                    <div>
                        <h3 id="dl-title">规则隐蔽冲突与 DoH/DoT 干扰自检</h3>
                        <p id="dl-note">只读扫描 DNS/路由不对称（防 &lt;daed_route4&gt; 截胡）、被前置 geosite:cn 遮蔽的死规则、外区 App Store 跨区撕裂，以及局域网私连 DoH/DoT 终端。</p>
                    </div>
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                        <span class="du-badge" id="dl-badge">待检测</span>
                        <button type="button" class="btn btn-default btn-xs" id="dl-run"><i class="fa fa-search-plus"></i> <span id="lbl-dl-run">重新扫描</span></button>
                    </div>
                </div>
                <div class="dl-list" id="dl-list">
                    <div class="dl-item"><span id="dl-placeholder">正在加载规则一致性与加密 DNS 巡检…</span></div>
                </div>
            </section>
            <section class="daed-report" aria-labelledby="diag-heading">
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:.75em;flex-wrap:wrap;gap:8px;">
                    <h3 id="diag-heading">服务与网络<span> · 13 项体检</span></h3>
                    <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
                        <button type="button" class="btn btn-default btn-xs" id="btn-sweep-states"><i class="fa fa-broom fa-eraser"></i> <span id="lbl-sweep-states">清扫 WAN 旧状态</span></button>
                        <button type="button" class="btn btn-primary btn-xs" id="btn-run-diag"><i class="fa fa-refresh"></i> 重新体检</button>
                    </div>
                </div>
                <div class="table-responsive">
                    <table class="table table-condensed">
                        <thead>
                            <tr><th style="width:240px;">检查项</th><th style="width:90px;">状态</th><th>详细信息</th></tr>
                        </thead>
                        <tbody id="diag-tbody">
                            <tr><td colspan="3" class="text-muted">正在加载体检结果...</td></tr>
                        </tbody>
                    </table>
                </div>
            </section>

            <section class="daed-report" aria-labelledby="nic-heading">
                <h3 id="nic-heading">网卡与硬件卸载</h3>
                <div class="table-responsive" style="margin-top:.75em;">
                    <table class="table table-condensed">
                        <thead>
                            <tr><th>接口</th><th>驱动与型号识别</th><th>链路速率 / MTU</th><th>硬件加速特性</th><th>调优建议</th></tr>
                        </thead>
                        <tbody id="nic-tbody">
                            <tr><td colspan="5" class="text-muted">正在读取网卡硬件信息...</td></tr>
                        </tbody>
                    </table>
                </div>
            </section>
        </div>
    </div>
</div>

<div class="alert alert-info daed-alert-toast" id="daed-toast"></div>

<script>
(function() {
    var hostTabs = Array.from(document.querySelectorAll("#daed-root [data-daed-tab]"));
    var availableIfaces = [];
    var selectedIfaces = new Set(['lan']);

    function detectHostEnglish() {
        if (typeof window.daedHostLang === 'string' && window.daedHostLang.trim()) {
            return !/^zh/i.test(window.daedHostLang.trim());
        }
        var htmlLang = (document.documentElement.getAttribute('lang') || '').trim();
        if (htmlLang) return !/^zh/i.test(htmlLang);
        var h1 = document.querySelector('.page-content-head h1');
        if (h1 && h1.textContent && !/[\u4e00-\u9fff]/.test(h1.textContent) && /[A-Za-z]/.test(h1.textContent)) {
            var menu = document.getElementById('mainmenu');
            if (menu && /\b(Lobby|Services|Firewall)\b/.test(menu.textContent) && !/[\u4e00-\u9fff]/.test(menu.textContent)) return true;
            if (/^Services\s*:/i.test(h1.textContent.trim())) return true;
        }
        return false;
    }
    var hostEn = detectHostEnglish();
    function T(zh, en) { return hostEn ? en : zh; }
    function localeTag() { return hostEn ? 'en-US' : 'zh-CN'; }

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

    var consoleFrame = document.getElementById('daed-console-frame');

    function mountConsole() {
        // Only set the same-origin base. DAED manages its own account and session.
        var desired = window.location.origin + '/daed-ui/api';
        try {
            if (window.localStorage.getItem('endpointURL') !== desired) {
                window.localStorage.setItem('endpointURL', desired);
            }
        } catch (err) {
            consoleFrame.hidden = true;
            consoleFrame.style.display = 'none';
            document.getElementById('daed-endpoint-error').hidden = false;
            document.getElementById('btn-popout').removeAttribute('href');
            return;
        }
        // A saved pop-out link must work before this browser has visited the console.
        // Never accept a host, API path or redirect destination from the query string.
        var params = new URLSearchParams(window.location.search);
        var isStandalone = params.get('daed_standalone') === '1';
        var finishMount = function () {
            if (isStandalone) {
                var key = params.get('panel');
                var section = appKeys.includes(key) && key !== 'overview' ? '#/?panel=' + key : '';
                window.location.replace('/daed-ui/' + section);
                return;
            }
            consoleFrame.src = '/daed-ui/#/';
        };
        if (typeof window.fetch === 'function') {
            window.fetch('/api/daed/service/sessionToken', { credentials: 'same-origin' })
                .then(function (r) { return r && r.ok ? r.json() : null; })
                .then(function (d) {
                    if (d && d.status === 'ok' && d.token) {
                        try { window.localStorage.setItem('token', d.token); } catch (e) {}
                    }
                })
                .catch(function () {})
                .finally(finishMount);
        } else {
            finishMount();
        }
        if (isStandalone) return true;
    }

    // Use the workspace width supplied by OPNsense. Measure natural content,
    // never document.scrollHeight (which includes the previous frame height).
    var contentObserver, portalObserver, viewportFrame;
    var pageHead = document.querySelector('.page-head'), pageFoot;

    function fixedEdge(element, edge, fallback) {
        return element && element.offsetHeight && getComputedStyle(element).position === 'fixed'
            ? element.getBoundingClientRect()[edge] : fallback;
    }

    function sizeConsole() {
        var content = document.querySelector('#daed-root > .tab-content');
        if (!content.offsetWidth) return;
        var top = content.getBoundingClientRect().top + window.scrollY;
        // The footer can be parsed after this plugin script.
        if (!pageFoot) pageFoot = document.querySelector('.page-foot');
        var foot = window.innerHeight - fixedEdge(pageFoot, 'top', window.innerHeight);
        var outerStyle = document.getElementById('daed-root').style;
        outerStyle.setProperty('--daed-top', Math.ceil(fixedEdge(pageHead, 'bottom', 0) + 6) + 'px');
        outerStyle.setProperty('--daed-bottom', Math.ceil(foot + 6) + 'px');
        var offset = Math.ceil(top + foot + 16);
        var available = Math.max(0, window.innerHeight - offset) + 'px';
        content.style.setProperty('--daed-page', available);
        consoleFrame.style.setProperty('--daed-offset', offset + 'px');
        var win = appWindow();
        if (win) {
            win.document.documentElement.style.setProperty('--daed-page', available);
        }
        queueViewport();
    }

    // A dialog centered in the entire document can be offscreen on long pages.
    // Bound its native max-height and center to the unobscured part of the frame.
    function queueViewport() {
        if (viewportFrame) return;
        viewportFrame = requestAnimationFrame(function() {
            viewportFrame = null;
            var win = appWindow();
            if (!win || !consoleFrame.offsetWidth) return;
            var rect = consoleFrame.getBoundingClientRect();
            var view = window.visualViewport;
            var start = view ? view.offsetTop : 0;
            var end = view ? start + view.height : window.innerHeight;
            var top = Math.max(0, Math.max(start, fixedEdge(pageHead, 'bottom', 0)) - rect.top);
            var bottom = Math.min(rect.height, Math.min(end, fixedEdge(pageFoot, 'top', end)) - rect.top);
            if (bottom <= top) return;
            win.document.documentElement.toggleAttribute('data-daed-tight', bottom - top < 360);
            var style = win.document.documentElement.style;
            if (!lanValue || !lanValue.isConnected) renderLanSummary();
            // The description may sit beside the toolbar or wrap below it. Use
            // the actual start of the panel, independent of dialog/iframe height.
            var pane = win.document.querySelector('#workspace-main .workspace-heading + *');
            if (pane) {
                var lead = Math.ceil(pane.getBoundingClientRect().top + win.scrollY) + 'px';
                if (style.getPropertyValue('--daed-lead') !== lead) style.setProperty('--daed-lead', lead);
            }
            style.setProperty('--daed-center', Math.round((top + bottom) / 2) + 'px');
            style.setProperty('--daed-view', Math.floor(bottom - top) + 'px');
            style.setProperty('--daed-above', Math.ceil(top) + 'px');
            style.setProperty('--daed-below', Math.ceil(rect.height - bottom) + 'px');
        });
    }

    // The eight native tabs and DAED's shortcuts share the same HashRouter.
    // Never rebuild the frame to change a page, guess button indexes, or rewrite history.
    var appTabs = hostTabs.filter(function(t) { return t.getAttribute('aria-controls') === 'pane-console'; });
    var appKeys = appTabs.map(function(t) { return t.dataset.daedTab; });
    var selectedTab = 'overview', pendingPanel = null, connected = false;

    function showTab(tabKey) {
        var tab = hostTabs.find(function(t) { return t.dataset.daedTab === tabKey; });
        if (!tab) return;
        if(selectedTab==='diagnose' && tabKey!=='diagnose')hideAudit();
        selectedTab = tabKey;
        var panel = tab.getAttribute('aria-controls');
        hostTabs.forEach(function(t) {
            var active = t === tab;
            t.setAttribute('aria-selected', String(active));
            t.tabIndex = active ? 0 : -1;
            t.parentElement.classList.toggle('active', active);
        });
        ['pane-console', 'pane-general', 'pane-diagnose'].forEach(function(id) {
            document.getElementById(id).style.display = id === panel ? '' : 'none';
        });
        document.getElementById(panel).setAttribute('aria-labelledby', tab.id);
        var popout = document.getElementById('btn-popout');
        if (popout.hasAttribute('href') && panel === 'pane-console') {
            popout.setAttribute('href', '/ui/daed?daed_standalone=1' + (tabKey === 'overview' ? '' : '&panel=' + tabKey));
        }
        revealActiveTab();
        sizeConsole();
    }

    // A narrower window or a newly expanded OPNsense sidebar can conceal a
    // previously selected tab. Only move the local strip, never the document.
    function revealActiveTab() {
        var strip = document.getElementById('maintabs');
        if (!strip.clientWidth || strip.scrollWidth <= strip.clientWidth) return;
        var tab = strip.querySelector('[aria-selected="true"]');
        if (!tab) return;
        var area = strip.getBoundingClientRect(), item = tab.getBoundingClientRect();
        if (item.left < area.left - 1 || item.right > area.right + 1) {
            strip.scrollLeft += item.left - area.left - (strip.clientWidth - item.width) / 2;
        }
    }

    // DAED's portable global.lanInterface can name a Linux NIC. In this host,
    // interception follows the saved OPNsense LAN selection, not that template.
    // Keep the editor, imported file and original React value intact.
    var savedLan = [], reportLan = [], lanValue;
    function renderLanSummary() {
        var win = appWindow();
        if (!win || selectedTab !== 'overview') return;
        if (!lanValue || lanValue.ownerDocument !== win.document || !lanValue.isConnected) {
            var grid = win.document.querySelector('#workspace-main .summary-panel .grid.grid-cols-2.content-start');
            if (!grid) return;
            var tile = Array.from(grid.children).find(function(item) {
                return item.firstElementChild && /\bLAN\b/i.test(item.firstElementChild.textContent)
                    && item.querySelector(':scope > div > strong');
            });
            if (!tile) return;
            lanValue = win.document.createElement('div');
            lanValue.className = 'daed-lan';
            var name = win.document.createElement('strong'), detail = win.document.createElement('span');
            name.className = 'block text-base font-bold leading-none text-foreground sm:text-lg';
            detail.className = 'mt-1 block text-xs text-muted-foreground leading-snug';
            lanValue.append(name, detail);
            tile.appendChild(lanValue);
        }
        var ports = reportLan.length ? reportLan : savedLan;
        var names = [], networks = [];
        ports.forEach(function(port) {
            if (!port.device || names.includes(port.device)) return;
            names.push(port.device);
            var item = availableIfaces.find(function(n) { return n.device === port.device; });
            if (item && item.cidr && !networks.includes(item.cidr)) networks.push(item.cidr);
        });
        var value = names.join(', ') || '—';
        var info = networks.join('\n') || 'OPNsense';
        if (lanValue.firstChild.textContent !== value) lanValue.firstChild.textContent = value;
        if (lanValue.lastChild.textContent !== info) lanValue.lastChild.textContent = info;
        renderGeoSources(win,lanValue.parentElement.parentElement);
    }

    function renderGeoSources(win, grid) {
        var r=(lastTelemetry||{}).chinaroute||{};
        var isUnified=r.enabled && r.mode==='alias_cn';
        var english=/^en/i.test(win.document.documentElement.lang) &&
            !/[\u4e00-\u9fff]/.test(grid.firstElementChild.textContent);
        function tr(zh,en){return english?en:zh;}
        grid.querySelectorAll(':scope > .relative:has(> .absolute)').forEach(function(tile){
            var heading=tile.querySelector('.absolute + div');
            if (!heading || !/^geo(site|ip)$/i.test(heading.textContent.trim())) return;
            var site=/site/i.test(heading.textContent);
            var note=tile.querySelector('.daed-geo-role');
            if(!note){
                note=win.document.createElement('small');
                note.className='daed-geo-role text-muted-foreground';
                tile.appendChild(note);
            }
            var role=site?tr('域名分流与 DNS','Domains and DNS'):
                isUnified?tr('私网、Telegram 等','Private IPs, Telegram and more'):tr('地区与专用 IP 段','Regions and special IP ranges');
            if(note.textContent!==role)note.textContent=role;
        });
        var link=grid.querySelector('.daed-geo-route');
        if(!r.enabled){
            if(link)link.remove();
            return;
        }
        if(!link){
            link=win.document.createElement('button');
            link.type='button';
            link.className='daed-geo-route border border-border bg-muted/30 rounded-lg text-foreground';
            var title=win.document.createElement('span'), detail=win.document.createElement('span');
            detail.className='text-primary';
            link.append(title,detail);
            link.addEventListener('click',function(){
                activateTab('diagnose');
                ds('dr-title').focus({preventScroll:true});
                ds('dr-panel').scrollIntoView({block:'center'});
            });
            grid.appendChild(link);
        }
        var titleText=isUnified?tr('国内 IPv4 · ChinaRoute','CN IPv4 · ChinaRoute'):tr('混合旁路 · ChinaRoute','Hybrid · ChinaRoute');
        var live=lastTelemetry.status==='running' && (lastTelemetry.pf||{}).direct_table==='daed_route4';
        var bad=r.error || !live || (isUnified && (!r.revision || r.coreRevision!==r.revision))
            || lastTelemetry.pf.direct_table_entries!==r.entries
            || (r.auto && !r.hold && r.checked && Date.now()/1000-r.checked>840);
        var detailText=(bad?tr('待核对','Review'):r.hold?tr('已暂停','Paused'):
           r.auto?tr('自动同步','Auto sync'):tr('手动同步','Manual sync'))+'  ›';
        if(link.firstChild.textContent!==titleText)link.firstChild.textContent=titleText;
        if(link.lastChild.textContent!==detailText)link.lastChild.textContent=detailText;
    }

    function explainGeoSource(dialog) {
        var title=dialog.querySelector('[data-slot="dialog-title"]');
        var input=dialog.querySelector('input:not([type]), input[type="text"], input[type="url"]');
        if(!title || !/^geo(site|ip)\b/i.test(title.textContent.trim()) ||
           !input || dialog.querySelector('.daed-geo-help')) return;
        var site=/site/i.test(title.textContent);
        var r=(lastTelemetry||{}).chinaroute||{};
        var cn=r.enabled && r.mode==='alias_cn';
        var zh=/[\u4e00-\u9fff]/.test(title.textContent);
        var note=dialog.ownerDocument.createElement('p');
        note.id='daed-geo-purpose';
        note.className='daed-geo-help text-muted-foreground';
        note.textContent=zh?(site?'按域名选择 DNS 和分流策略。这里更新域名列表，不会更改 ChinaRoute。':
            cn?'用于私网、Telegram 和其他地区的 IP 规则。国内 IPv4 由防火墙的 ChinaRoute 统一提供。':
            '提供各地区、私网和 Telegram 的 IP 网段。ChinaRoute 在防火墙别名中单独维护。'):
            (site?'Domain lists for DNS and routing. Updates leave ChinaRoute unchanged.':
             cn?'Private IPs, Telegram and other regions. ChinaRoute supplies CN IPv4 for both PF and DAED.':
             'Regions, private IPs and Telegram. ChinaRoute is maintained in the firewall aliases.');
        title.parentElement.appendChild(note);
        input.setAttribute('aria-describedby',((input.getAttribute('aria-describedby')||'')+' '+note.id).trim());
    }

    function appWindow() {
        try {
            var win = consoleFrame.contentWindow;
            // A navigation can already expose /daed-ui/ before the new HTML root exists.
            if (win && win.location.origin === window.location.origin &&
                win.location.pathname === '/daed-ui/' && win.document.documentElement) return win;
        } catch (e) { /* An HTTP error page might not share our origin. */ }
        return null;
    }

    function currentRoute(win) {
        var hash = win.location.hash || '#/';
        var split = hash.indexOf('?');
        if ((split < 0 ? hash : hash.slice(0, split)) !== '#/') return null;
        var params = new URLSearchParams(split < 0 ? '' : hash.slice(split + 1));
        var key = params.get('panel');
        return {params:params, key:appKeys.includes(key) ? key : 'overview'};
    }

    function syncPanel() {
        var win = appWindow();
        if (!win || !appKeys.includes(selectedTab)) return;
        var route = currentRoute(win);
        if (route && route.key !== selectedTab) showTab(route.key);
    }

    function activateTab(tabKey) {
        if (!appKeys.includes(tabKey)) {
            showTab(tabKey);
            if (tabKey === 'diagnose') runDiagnostics();
            if (tabKey === 'general') { loadMigratePreview(false); loadLanHosts(); updateOnboarding(); }
            return;
        }
        var win = connected && appWindow();
        if (!win) {
            pendingPanel = tabKey;
            showTab(tabKey);
            return;
        }
        var route = currentRoute(win);
        // Let the native account setup and sign-in flows finish first.
        if (!route) {
            showTab('overview');
            return;
        }
        if (tabKey === route.key) {
            showTab(tabKey);
            return;
        }
        // Those overlays also block navigation in the standalone DAED application.
        var modal = win.document.querySelector('[role="dialog"][data-state="open"],[role="alertdialog"][data-state="open"]');
        if (modal) {
            showTab(route.key);
            showToast(T('请先完成或关闭当前窗口，再切换页面。', 'Finish or close the open dialog before switching tabs.'));
            consoleFrame.focus({preventScroll:true});
            return;
        }
        if (tabKey === 'overview') route.params.delete('panel');
        else route.params.set('panel', tabKey);
        var query = route.params.toString();
        showTab(tabKey);
        win.location.hash = '#/' + (query ? '?' + query : '');
        if (win.document.scrollingElement) win.document.scrollingElement.scrollTop = 0;
    }

    consoleFrame.addEventListener('load', function() {
        var win = appWindow();
        connected = !!win;
        if (contentObserver) contentObserver.disconnect();
        if (portalObserver) portalObserver.disconnect();
        consoleFrame.style.removeProperty('--daed-content');
        if (!win) return;
        // The standalone UI remains untouched. Let the app's original shortcut
        // flow beside its toolbar and wrap naturally if the controls need room.
        var style = win.document.createElement('style');
        style.id = 'daed-host-navigation';
        style.textContent = `
            .daed-shell > [data-slot="sidebar-wrapper"] > [data-slot="sidebar"],
            .daed-shell [data-slot="sidebar-inset"] > .shell-mobile-nav,
            .daed-shell .console-header [data-slot="sidebar-trigger"],
            .daed-shell .console-header > div > div:has(> [data-slot="sidebar-trigger"]),
            #workspace-main > .mx-auto > .workspace-heading > div > h1,
            #workspace-main > .mx-auto > .workspace-heading > div:has(> h1:only-child) {
                display: none !important;
            }
            #root > .h-dvh:has(.daed-shell), body:has(.daed-shell) { height: auto; }
            .daed-shell, .daed-shell > [data-slot="sidebar-wrapper"] { min-height: 0; }
            .daed-shell [data-slot="sidebar-inset"] { display: flow-root; min-width: 0; min-height: 0; }
            .daed-shell .console-header {
                position: static;
                float: right;
                max-width: 100%;
                margin-bottom: 12px;
                border: 0;
                background: transparent;
            }
            .daed-shell .console-header > .mx-auto, #workspace-main > .mx-auto {
                max-width: none;
                padding: 0;
            }
            .daed-shell .console-header > .mx-auto { min-height: 40px; }
            #workspace-main > .mx-auto > .workspace-heading {
                width: max-content;
                max-width: 100%;
                min-height: 40px;
                align-items: center;
                margin: 0 0 12px;
                padding-right: 8px;
                justify-content: flex-start;
            }
            #workspace-main .workspace-heading > div > p { margin: 0; }
            #workspace-main .workspace-heading > .console-shortcut { min-height: 36px; padding-block: 6px; }
            #workspace-main .workspace-heading + * { clear: both; }
            /* Fill the native work area without imposing its height on a row.
               Unlike the live log, the sortable lists do not need a viewport. */
            #workspace-main {
                --daed-panel-height: max(0px, var(--daed-page, 0px) - var(--daed-lead, 52px));
            }
            #workspace-main #log {
                height: var(--daed-panel-height);
                min-height: 23rem;
            }
            #workspace-main .workspace-panel > .resource-section {
                width: 100%;
                min-width: 0;
                min-height: var(--daed-panel-height);
                padding: clamp(10px, 1.3vw, 16px);
                gap: 14px;
            }
            #workspace-main .resource-section > div:first-child {
                align-items: center;
                padding-bottom: 14px;
            }
            #workspace-main .resource-section > div + div > .overflow-y-auto {
                max-height: none;
                overflow: visible;
                padding-right: 0;
            }
            #workspace-main .resource-section :is(h4, h5) {
                white-space: normal;
                overflow-wrap: anywhere;
            }
            /* Keep the draggable list vertical. Inside a group its two resource
               pickers can share a row. Leave long names room above the actions. */
            @media (min-width: 840px) {
                #workspace-main .resource-section [data-slot="card"] > div:has(h5) + div > .flex {
                    display: grid;
                    grid-template-columns: repeat(2, minmax(0, 1fr));
                }
            }
            @media (max-width: 520px) {
                #workspace-main .resource-section [data-slot="card"] .flex:has(> div > h5) {
                    flex-wrap: wrap;
                }
                #workspace-main .resource-section [data-slot="card"] div:has(> h5) {
                    flex-basis: 100%;
                }
                #workspace-main .resource-section .rounded-full.overflow-x-auto {
                    max-width: 100%;
                    flex-wrap: wrap;
                    overflow: visible;
                    align-self: flex-end;
                    margin-inline-start: auto;
                }
                #workspace-main .resource-section .group.relative > .pl-12 {
                    padding-inline: 10px;
                }
                #workspace-main .resource-section .group.relative > .pl-12 > div:first-child > div:first-child {
                    padding-inline-start: 34px;
                }
                #workspace-main #log { min-height: 27rem; }
                #workspace-main #log .grid:has(> .space-y-2 + .grid) {
                    grid-template-columns: repeat(2, minmax(0, 1fr)) 36px;
                    align-items: end;
                }
                #workspace-main #log .grid:has(> .min-w-0 input) { display: contents; }
                #workspace-main #log .grid:has(> .min-w-0 input) > :first-child { grid-column: 2 / -1; }
                #workspace-main #log .grid:has(> .min-w-0 input) > .min-w-0 { grid-column: 1 / 3; }
                #workspace-main #log .grid:has(> .min-w-0 input) + .flex { grid-column: 1 / -1; }
                #workspace-main .resource-section .rounded-full.overflow-x-auto :is(button, .cursor-grab) {
                    min-width: 34px;
                    min-height: 34px;
                }
                #workspace-main .resource-section .rounded-full.overflow-x-auto svg {
                    width: 15px;
                    height: 15px;
                }
            }
            /* Hover is not available on a large touch screen. */
            @media (hover: none), (pointer: coarse) {
                #workspace-main .resource-section .group .transition-opacity:has(.lucide-pencil) {
                    opacity: 1;
                }
            }

            /* A notification must not intercept the profile, power and import
               controls or the actions in the first row on a phone. */
            body [data-sonner-toaster][data-y-position="top"] {
                top: max(54px, var(--daed-above, 0px) + 12px);
                left: 50%;
                right: auto;
                transform: translateX(-50%);
                max-width: calc(100% - 24px);
                z-index: 45;
            }
            body [data-sonner-toaster] [data-sonner-toast] { max-width: 100%; }
            @media (max-width: 760px) {
                body [data-sonner-toaster][data-y-position="top"] {
                    top: max(var(--daed-above, 0px) + 8px, 100% - var(--daed-below, 0px) - var(--front-toast-height, 72px) - 16px);
                }
            }
            #workspace-main .summary-panel { height: auto; min-height: 0; max-height: none; }
            #workspace-main .summary-panel .overflow-y-auto {
                max-height: none;
                overflow-y: visible;
                overscroll-behavior-y: auto;
            }
            /* Dashboard rows share a height. Keep the interface names on the
               same baseline regardless of address count or a long IPv6 prefix. */
            #workspace-main .summary-panel .grid.content-start.grid-cols-2 {
                align-items: stretch;
                container: summary-tiles / inline-size;
            }
            #workspace-main .summary-panel .grid.content-start > div:has(> div > strong) {
                display: grid;
                grid-row: span 2;
                grid-template-rows: subgrid;
                grid-template-columns: minmax(0, 1fr);
                gap: 6px;
            }
            #workspace-main .summary-panel .grid.content-start > div > .flex:has(> .truncate) {
                align-items: center;
            }
            #workspace-main .summary-panel .grid.content-start > div > div:has(+ .daed-lan) {
                display: none;
            }
            #workspace-main .summary-panel .grid.content-start :is(strong, strong + span, div:has(> span.text-xs)) {
                white-space: pre-line;
                overflow-wrap: anywhere;
                word-break: normal;
                line-height: 1.3;
            }
            #workspace-main .summary-panel .grid.content-start strong + span { padding: 0; }
            /* Reserve icon space only for the Geo resource heading, leaving
               the entire width of its tile for dates and large rule counts. */
            #workspace-main .summary-panel .grid.content-start > .relative:has(> .absolute) {
                padding-inline-end: 12px;
            }
            #workspace-main .summary-panel .grid.content-start .absolute + div {
                padding-inline-end: 46px;
            }
            .daed-geo-role {
                font-size:12px; line-height:1.45; margin-top:auto;
                padding-top:6px; border-top:1px solid var(--border); overflow-wrap:anywhere;
            }
            .daed-geo-help { margin:0; font-size:13px; line-height:1.55; text-align:start; }
            #workspace-main .daed-geo-route {
                grid-column:1/-1; display:flex; align-items:center; justify-content:space-between;
                gap:5px 10px; flex-wrap:wrap; text-align:start; padding:11px 13px;
                font-size:13px; line-height:1.45; font-weight:500; cursor:pointer; min-height:44px;
            }
            #workspace-main .daed-geo-route:hover { border-color:var(--primary); }
            #workspace-main .daed-geo-route:focus-visible { outline:2px solid currentColor; outline-offset:1px; }
            #workspace-main .daed-geo-route > :last-child { white-space:nowrap; }
            @container summary-tiles (max-width: 310px) {
                #workspace-main .summary-panel .grid.content-start .relative > div.text-xs > .grid {
                    grid-template-columns: minmax(0, 1fr);
                    gap: 1px;
                }
                #workspace-main .summary-panel .grid.content-start .relative strong { text-align: start; }

                #workspace-main .summary-panel .grid.content-start div:has(> [data-slot="badge"]) {
                    flex-wrap: wrap;
                    row-gap: 4px;
                }
            }

            /* Radix measures space to the frame edge. Preserve its transform,
               shifting only menus that would cross a fixed host bar. */
            body > [data-radix-popper-content-wrapper]:has(> [data-side="bottom"]) {
                translate: 0 min(0px, var(--radix-popper-available-height) - var(--daed-below, 0px) - 100%);
            }
            body > [data-radix-popper-content-wrapper]:has(> [data-side="top"]) {
                translate: 0 max(0px, 100% + var(--daed-above, 0px) - var(--radix-popper-available-height));
            }
            body > [data-radix-popper-content-wrapper] > :is([role="listbox"], [role="menu"]) {
                max-height: min(var(--radix-popper-available-height), var(--daed-view, 100dvh) - 1rem);
            }
            body > [data-radix-popper-content-wrapper] > [data-slot="popover-content"] {
                max-height: min(var(--radix-popper-available-height), var(--daed-view, 100dvh) - 1rem);
                overflow-y: auto;
            }
            [data-sonner-toaster][data-y-position="top"] { translate: 0 var(--daed-above, 0px); }
            body > [data-slot="dialog-content"], body > [data-slot="alert-dialog-content"] {
                top: var(--daed-center, 50%);
                max-height: calc(var(--daed-view, 100dvh) - 1rem);
            }
            @media (min-width: 640px) {
                body > [data-slot="dialog-content"], body > [data-slot="alert-dialog-content"] {
                    max-height: calc(var(--daed-view, 100dvh) - 2rem);
                }
            }
            /* The four tabbed editors take the visible panel. Small prompts,
               QR codes and resource choices retain their own dimensions. */
            body > [data-slot="dialog-content"]:has([data-slot="tabs"]) {
                width: 100%;
                max-width: none;
                height: var(--daed-view, 100dvh);
                max-height: var(--daed-view, 100dvh);
                border-radius: 12px;
                overflow: hidden;
            }
            body > [data-slot="dialog-content"]:has([data-slot="tabs"]) :is(
                [data-slot="dialog-header"], [data-slot="dialog-footer"], [data-slot="dialog-body"]
            ) {
                padding: 12px clamp(12px, 1.55vw, 24px);
            }
            body > [data-slot="dialog-content"] [data-slot="dialog-title"] {
                line-height: 1.35;
                padding-inline-end: 24px;
                overflow-wrap: anywhere;
            }
            body > [data-slot="dialog-content"] [data-slot="dialog-body"] {
                min-width: 0;
                overscroll-behavior: contain;
            }
            body > [data-slot="dialog-content"]:has([data-slot="tabs"]) [data-slot="dialog-footer"] {
                flex-direction: row;
                align-items: center;
                justify-content: flex-end;
                flex-wrap: wrap;
            }
            /* A canvas has a fixed intrinsic size. Let the QR grid shrink and
               keep its copy action inside the dialog for long links. */
            body > [data-slot="dialog-content"].grid {
                grid-template-columns: minmax(0, 1fr);
                overflow-y: auto;
                overscroll-behavior: contain;
            }
            body > [data-slot="dialog-content"].grid:has(canvas) {
                padding: clamp(14px, 3vw, 24px);
                overflow-wrap: anywhere;
            }
            body > [data-slot="dialog-content"].grid > div:has(> canvas) {
                padding-block: 0;
                min-width: 0;
            }
            body > [data-slot="dialog-content"].grid canvas {
                max-width: 100%;
                height: auto !important;
                aspect-ratio: 1;
                background: white;
                padding: 12px;
                border-radius: 8px;
                image-rendering: pixelated;
            }
            /* The route form places its own actions under its mode tabs.
               Only the selected tab should scroll, leaving those actions reachable. */
            body > [data-slot="dialog-content"] [data-slot="dialog-body"]:has(> [data-slot="tabs"] + form) {
                gap: 12px;
            }
            [data-slot="dialog-body"] > [data-slot="tabs"]:has(+ form) { min-height: 144px; }
            [data-slot="dialog-body"] > [data-slot="tabs"]:has(+ form) > [data-slot="tabs-list"] {
                flex-shrink: 0;
            }
            [data-slot="dialog-body"] > [data-slot="tabs"]:has(+ form) .relative[class*="min-h-"][class*="200px"] {
                min-height: 100px;
            }
            /* Let both source editors consume the remaining space. The config
               textarea otherwise grows with its text, even under a sticky footer. */
            [data-slot="dialog-body"] > .space-y-4:has(> [data-slot="tabs"] textarea.font-mono) {
                min-height: 100%;
                display: flex;
                flex-direction: column;
            }
            [data-slot="dialog-body"] > .space-y-4 > [data-slot="tabs"]:has(textarea.font-mono),
            [data-slot="tabs-content"][data-state="active"]:has(textarea.font-mono),
            [data-slot="tabs-content"] > .space-y-2:has(> textarea.font-mono) {
                flex: 1 0 auto;
                display: flex;
                flex-direction: column;
            }
            [data-slot="tabs-content"] > .space-y-2 > textarea.font-mono {
                field-sizing: fixed;
                flex: 1 0 144px;
                min-height: 144px;
            }
            [data-slot="dialog-body"] > .space-y-6:has([data-slot="tabs"]) {
                min-height: 100%;
                display: flex;
                flex-direction: column;
                gap: 12px;
            }
            [data-slot="dialog-body"] > .space-y-6:has([data-slot="tabs"]) > * { margin-block: 0; }
            [data-slot="dialog-body"] > .space-y-6 > [data-slot="tabs"] { flex: 1 0 auto; }
            [data-slot="tabs-content"] > .relative[class*="400px"] {
                height: auto;
                min-height: 164px;
                flex: 1 0 164px;
            }
            [data-slot="tabs-content"] > .relative[class*="400px"] > section {
                block-size: 100% !important; /* Override the embedded editor's inline 400px. */
            }
            /* Never turn a sortable list into a grid. Only independent fields
               inside the editors share columns, in the original keyboard order. */
            @media (min-width: 880px) {
                [data-slot="tabs-content"] [data-slot="accordion-content"] > div > .space-y-4,
                [data-slot="tabs"]:has(> .overflow-x-auto) > [data-slot="tabs-content"][data-state="active"] {
                    display: grid;
                    grid-template-columns: repeat(2, minmax(0, 1fr));
                    align-items: start;
                    gap: 16px 24px;
                }
                [data-slot="tabs-content"] [data-slot="accordion-content"] > div > .space-y-4 > *,
                [data-slot="tabs"]:has(> .overflow-x-auto) > [data-slot="tabs-content"] > * {
                    margin-block: 0;
                    min-width: 0;
                    overflow-wrap: anywhere;
                }
                [data-slot="tabs-content"] [data-slot="accordion-content"] > div > .space-y-4 > div:has([role="radiogroup"]) {
                    grid-column: 1 / -1;
                }
            }
            @media (min-width: 1500px) {
                [data-slot="tabs"]:has(> .overflow-x-auto) > [data-slot="tabs-content"][data-state="active"] {
                    grid-template-columns: repeat(3, minmax(0, 1fr));
                }
            }
            /* Expose every protocol, including the active one on first open. */
            [data-slot="tabs"] > .overflow-x-auto:has(> [data-slot="tabs-list"]) {
                margin-inline: 0;
                padding-inline: 0;
                overflow: visible;
            }
            [data-slot="tabs"] > .overflow-x-auto > [data-slot="tabs-list"] {
                display: flex;
                width: 100%;
                height: auto;
                flex-wrap: wrap;
                gap: 3px;
            }
            [data-slot="tabs"] > .overflow-x-auto [data-slot="tabs-trigger"] {
                width: auto;
                height: auto;
                min-height: 30px;
                flex: 1 0 auto;
            }
            /* Bulk link imports are wide, but their height follows the rows. */
            body > [data-slot="dialog-content"]:has(form .lucide-minus):not(:has([data-slot="tabs"])) {
                width: 100%;
                max-width: none;
            }
            [data-slot="dialog-body"] form .flex:has(> .w-24) > .w-24 {
                width: clamp(7rem, 24%, 28rem);
            }
            [data-slot="dialog-body"] form .justify-between:has(.lucide-plus),
            [data-slot="tabs-content"] .justify-between:has(.lucide-plus) {
                flex-wrap: wrap;
                gap: 8px;
            }
            [data-slot="tabs-content"] .justify-between > .flex:has(.lucide-plus) { flex-wrap: wrap; }
            @media (max-width: 560px) {
                /* DNS has two inputs, a decorative arrow and one delete action.
                   A full row per input keeps targets legible while typing. */
                [data-slot="tabs-content"] .flex:has(> [class~="w-1/3"]) {
                    display: grid;
                    grid-template-columns: minmax(0, 1fr) auto;
                    gap: 6px;
                }
                [data-slot="tabs-content"] .flex:has(> [class~="w-1/3"]) > div {
                    grid-column: 1;
                    width: auto;
                    min-width: 0;
                }
                [data-slot="tabs-content"] .flex:has(> [class~="w-1/3"]) > .w-8 { display: none; }
                [data-slot="tabs-content"] .flex:has(> [class~="w-1/3"]) > button:has(svg) {
                    grid-column: 2;
                    grid-row: 1 / span 2;
                    align-self: center;
                }
                [data-slot="dialog-body"] form .flex:has(> .w-24) {
                    display: grid;
                    grid-template-columns: minmax(0, 1fr) auto;
                    align-items: end;
                }
                [data-slot="dialog-body"] form .flex:has(> .w-24) > :first-child { grid-column: 1 / -1; }
                [data-slot="dialog-body"] form .flex:has(> .w-24) > .w-24 { width: auto; }
                [data-slot="dialog-body"] form .justify-between:has(.lucide-plus) > :last-child {
                    margin-inline-start: auto;
                }
                [data-slot="dialog-body"] [data-slot="tabs-trigger"] {
                    height: auto;
                    padding-inline: 5px;
                    font-size: 13px;
                    white-space: normal;
                }
                [data-slot="dialog-body"] [data-slot="tabs-list"] { height: auto; min-height: 36px; }
            }

            /* Leave a useful scrolling body between the title and actions on
               short landscape screens. Keep all controls at their native size. */
            html[data-daed-tight] body > [data-slot="dialog-content"]:has([data-slot="dialog-body"]) {
                max-height: var(--daed-view);
            }
            html[data-daed-tight] [data-slot="dialog-content"] > :is(
                [data-slot="dialog-header"], [data-slot="dialog-footer"], [data-slot="dialog-body"]
            ) {
                padding-block: 8px;
            }
            html[data-daed-tight] [data-slot="dialog-content"] > [data-slot="dialog-header"] {
                min-height: 42px;
            }
            html[data-daed-tight] [data-slot="dialog-body"] > [data-slot="tabs"]:has(+ form) {
                flex: 1 0 174px;
            }
        `;
        if (!isOpnsenseDark()) {
            style.textContent += `
                html:not(.dark) body:has(.daed-shell),
                html:not(.dark) .daed-shell { background: transparent; }
            `;
        }
        win.document.head.appendChild(style);
        // In landscape only the title may fit below the native tabs. Reclaim
        // space on opening a portal, never during boot or while entering text.
        portalObserver = new win.MutationObserver(function(records) {
            if (!consoleFrame.offsetWidth || !records.some(function(r) {
                return Array.from(r.addedNodes).some(function(node) {
                    return node.nodeType === 1 && node.matches(
                        '[role="dialog"], [role="alertdialog"], [data-radix-popper-content-wrapper]');
                });
            })) return;
            win.document.querySelectorAll('body > [role="dialog"][data-state="open"]').forEach(explainGeoSource);
            var rect = consoleFrame.getBoundingClientRect();
            var head = fixedEdge(pageHead, 'bottom', 0);
            var end = fixedEdge(pageFoot, 'top', window.innerHeight);
            if (rect.top > head && end - rect.top < 360) {
                window.scrollBy({top: rect.top - head, behavior: 'instant'});
            }
            queueViewport();
        });
        portalObserver.observe(win.document.body, {childList:true});
        if (win.ResizeObserver) {
            contentObserver = new win.ResizeObserver(function(entries) {
                if (!consoleFrame.offsetWidth) return;

                var height = Math.ceil(entries[0].contentRect.height);
                consoleFrame.style.setProperty('--daed-content', height + 'px');
                queueViewport();
            });
            contentObserver.observe(win.document.body);
        }
        sizeConsole();
        win.addEventListener('hashchange', syncPanel);
        win.addEventListener('popstate', syncPanel);
        // React Router uses pushState for its own shortcuts. Older browsers do
        // not fire hashchange for pushState; observe only navigation attributes.
        if (win.navigation && win.navigation.addEventListener) {
            win.navigation.addEventListener('currententrychange', syncPanel);
        } else {
            new win.MutationObserver(syncPanel).observe(win.document.body, {
                attributes:true, subtree:true, attributeFilter:['aria-current']
            });
        }
        var wanted = pendingPanel;
        pendingPanel = null;
        if (wanted && appKeys.includes(selectedTab)) activateTab(wanted);
        else syncPanel();
    });

    function layoutConsole() {
        revealActiveTab();
        sizeConsole();
    }
    if (window.ResizeObserver) {
        new ResizeObserver(layoutConsole).observe(document.querySelector('#daed-root .daed-tabbar-wrap'));
    }
    if (document.fonts) document.fonts.ready.then(revealActiveTab);
    window.addEventListener('resize', layoutConsole);
    window.addEventListener('scroll', queueViewport, {passive:true});
    if (window.visualViewport) {
        window.visualViewport.addEventListener('resize', queueViewport);
        window.visualViewport.addEventListener('scroll', queueViewport);
    }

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
            box.innerHTML = '<span class="text-muted">' + esc(T('未检测到可用 LAN 接口', 'No eligible LAN interfaces detected')) + '</span>';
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

    var ds = function(id) { return document.getElementById(id); };
    var scopeLabels = {observe:'仅观察', selected:'指定设备', lan:'全部 LAN'};
    function scopeText(mode) {
        return hostEn ? ({observe:'Observe Only', selected:'Selected Hosts', lan:'All LAN'}[mode] || '') : (scopeLabels[mode] || '');
    }
    var scopeMode = 'observe', scopeBaseline = null, scopeTicket = '', scopeBusy = false;
    var scopeTimer = null, scopeTick = null, scopeEpoch = 0, planValid = false, settingsReady = false;
    var lastTelemetry = null, generalDirty = false, serviceBusy = false;
    var upgradeBusy = false, upgradeTicket = '', upgradeTick = null, lastUpgrade = null, migrateBusy = false;
    var remoteUpdateInfo = null, lanHostsCache = [], currentClientIp = '', hostsLoaded = false;
    var scopeButtons = Array.from(document.querySelectorAll('#ds-panel [data-scope]'));

    function normalizedList(v) {
        return String(v || '').trim().split(/[,;\s]+/).filter(Boolean).join(',');
    }
    function currentScope() {
        return {scope_mode:scopeMode,include_sources:scopeMode === 'selected' ? normalizedList(ds('f-include-sources').value) : 'none',
            exclude_sources:normalizedList(ds('f-exclude-sources').value)};
    }
    function scopeDirty() {
        return scopeBaseline && JSON.stringify(currentScope()) !== scopeBaseline;
    }
    function scopeMessage(text,style) {
        ds('ds-message').textContent=text;
        ds('ds-message').className=style || '';
    }
    var routeBusy = false;
    function routeNumber(value) {
        return Number.isSafeInteger(value) && value>=0 ? value.toLocaleString(localeTag()) : '—';
    }
    function routeTime(value) {
        return value>0 ? new Date(value*1000).toLocaleString(localeTag(),{hour12:false}) : '—';
    }
    function routeOptions() {
        var mode=ds('f-bypass-mode').value;
        ds('dr-options').hidden=!['alias_cn','hybrid_cn'].includes(mode);
        ds('dr-help').textContent=({
            geoip_cn:T('使用内置 GeoIP，私网和大陆地址沿用系统策略。','Built-in GeoIP: private and CN destinations follow existing firewall rules.'),
            alias_cn:T('防火墙和 DAED 统一用 ChinaRoute 判断国内 IPv4。GeoSite 负责域名，GeoIP 保留私网、Telegram 和 IPv6 等规则。','PF and DAED share ChinaRoute for CN IPv4. GeoSite handles domains; GeoIP keeps private, Telegram and other ranges.'),
            hybrid_cn:T('合并内置直连表与 ChinaRoute 的 IPv4 地址。新增旁路由防火墙后续规则处理。','Merge built-in direct ranges with ChinaRoute IPv4 entries.'),
            private_only:T('保留私网、本机和自定义直连，其他受管连接交给 DAED。','Bypass only private, local and custom direct CIDRs; route all other managed traffic to DAED.')
        })[mode] || '';
        ds('dr-options-preview').textContent='';
    }
    function routeControls(locked) {
        var r=(lastTelemetry||{}).chinaroute||{};
        var writable=!locked && !generalDirty && !scopeDirty() && r.enabled &&
            lastTelemetry.status==='running' && (lastTelemetry.pf||{}).direct_table==='daed_route4';
        ds('dr-sync').disabled=!writable;
        ds('dr-rollback').disabled=!writable || !r.rollback;
        ds('dr-compare').disabled=locked;
        ds('da-button').disabled=locked;
        ds('dr-options-check').disabled=locked;
        ds('dr-yes').disabled=!writable || !r.rollback;
        if (!r.rollback || !r.enabled) ds('dr-confirm').hidden=true;
    }
    function renderRoute(d) {
        var r=d.chinaroute||{}, pf=d.pf||{};
        var shown=ds('da-results').dataset.revision;
        if(shown && r.revision!==shown)hideAudit();
        var on=!!r.enabled, running=d.status==='running', active=running && pf.direct_table==='daed_route4';
        var unified=r.mode==='alias_cn', matched=!!r.revision && r.revision===r.coreRevision;
        var good=active && pf.direct_table_entries===r.entries && r.entries>0 && (!unified || matched);
        var tag=ds('dr-label'), problem=r.error||'';
        if(unified && active && !matched && !problem) problem='DAED 核心尚未确认当前快照，请运行体检。';
        var stale=r.auto && !r.hold && r.checked && Date.now()/1000-r.checked>840;
        if (stale && !problem) problem='核对时间已超过 14 分钟，请检查自动同步。';
        tag.textContent=!d.chinaroute?'状态未知':!on?'未启用':!active?'待接管':r.hold?'已回退 · 自动同步暂停':
            problem?'更新待核对':!good?'条目待核对':r.auto?'自动同步':'手动同步';
        tag.className=on && good && !problem && !r.hold?'dr-good':on?'dr-warn':'';
        ds('dr-stats').hidden=!on;
        ds('dr-all').textContent=routeNumber(r.ipv4+r.ipv6);
        ds('dr-ipv4').textContent=routeNumber(r.ipv4);
        ds('dr-compact').textContent=routeNumber(r.prefixes);
        ds('dr-active').textContent=active?routeNumber(pf.direct_table_entries):'—';
        ds('dr-verified').textContent=good?'含本机及自定义直连':active?'条数待核对':'尚未接管';
        var times=ds('dr-time');
        times.textContent='';
        if(on){
            [unified?'国内 IPv4 统一来源':'混合模式',unified && matched && active?'核心已确认 '+r.revision:'',
                '上次核对 '+routeTime(r.checked),
                '快照更新 '+routeTime(r.updated)].filter(Boolean).forEach(function(line) {
                var part=document.createElement('span');part.textContent=line;times.appendChild(part);
            });
        }else times.textContent='可只读预览 ChinaRoute。选择联动模式并保存后，插件仅更新自己的 IPv4 表。';
        ds('dr-error').textContent=problem;
        ds('dr-error').hidden=!problem;
        ds('dr-sync').textContent=r.hold && r.auto?'恢复自动同步':'立即同步';
        ds('dr-rollback').textContent=unified || r.previous?'恢复上一版':'恢复基础表';
    }
    function auditNode(parent, element, cls, label) {
        var item=document.createElement(element);
        if(cls)item.className=cls;
        if(label!==undefined)item.textContent=label;
        parent.appendChild(item);
        return item;
    }
    function auditCard(id,title,badge,kind,lead) {
        var box=ds(id);
        box.textContent='';
        var cap=auditNode(box,'div','da-cap');
        auditNode(cap,'span','',title);
        auditNode(cap,'span','da-badge '+kind,badge);
        auditNode(box,'div','da-lead',''+lead);
        return box;
    }
    function auditPair(box,name,value,alert) {
        var row=auditNode(box,'div','da-pair');
        auditNode(row,'span','',name);
        auditNode(row,'b',alert?'da-severe':'',value);
    }
    function auditEvidence(e) {
        if(!e || typeof e.equal!=='boolean' || e.space!==4294967296)return '未核对';
        return e.equal?'缺少 0 · 多出 0':'缺少 '+routeNumber(e.missing)+' · 多出 '+routeNumber(e.extra);
    }
    function renderAddressAudit(reply) {
        var p=reply.preview||{}, proof=p.proofs||{}, src=proof.source, now=proof.current, live=proof.live;
        var mode=((lastTelemetry||{}).chinaroute||{}).mode, unified=mode==='alias_cn';
        if(reply.status!=='ok' || !src || src.space!==4294967296) {
            auditCard('da-ips','IPv4 全地址','未完成','da-bad',reply.reason||'未能取得全量核验结果，请稍后重试。');
            return;
        }
        var failed=!!(p.error || !src.equal || proof.invalidTable || proof.anchor===false ||
            proof.core===false || (live && !live.equal) || (proof.candidate && !proof.candidate.equal));
        var current=now && now.equal;
        var full=current && proof.candidate && proof.candidate.equal && live && live.equal &&
            proof.anchor===true && (unified?proof.core===true:mode==='hybrid_cn');
        var box=auditCard('da-ips','IPv4 全地址',failed?'需要核对':now && !current?'来源有变化':full?'覆盖一致':'仅预览',
            failed?'da-bad':full?'da-ok':'','按 '+routeNumber(src.spans)+' 段比对全部 '+routeNumber(src.space)+' 个地址');
        auditPair(box,'ChinaRoute 覆盖',routeNumber(src.expected)+' 个地址');
        auditPair(box,'原表与归并表',auditEvidence(src),!src.equal);
        auditPair(box,'已用快照相对原表',auditEvidence(now),!!now && !current);
        if(unified || proof.core!==undefined) {
            auditPair(box,'DAED 核心版本',proof.core===true?'已确认 '+proof.activeRevision:
                proof.core===false?'未确认当前快照':'未核对',proof.core===false);
        }
        auditPair(box,'PF 候选表',auditEvidence(proof.candidate),proof.candidate && !proof.candidate.equal);
        auditPair(box,'PF 运行表',proof.invalidTable?'格式异常':auditEvidence(live),proof.invalidTable || (live && !live.equal));
        if(proof.anchor===false)auditPair(box,'接管规则','运行状态待核对',true);
        var desc=live?'PF 实际覆盖 '+routeNumber(live.observed)+' 个地址，按基础直连和保留例外单独核对。':
            '未取得在用旁路表，仅显示已完成的检查。';
        auditNode(box,'div','dr-note',desc+(p.error||''));
    }
    function renderPolicyAudit(report) {
        var r=report||{}, c=r.counts;
        if(!c || !Array.isArray(r.issues)) {
            auditCard('da-policy','路由规则','未完成','da-bad','无法读取唯一选中的路由，请确认已选配置。');
            return;
        }
        var critical=c.conflict+c.impossible, incomplete=r.status!=='ok';
        var warn=critical || c.duplicate || c.bypass;
        var badge=incomplete?'部分完成':critical?'发现冲突':warn?'需复核':'未见确定冲突';
        var box=auditCard('da-policy','路由规则',badge,critical?'da-bad':incomplete||warn?'':'da-ok',
            '已检查 '+r.checked+' / '+r.rules+' 条'+(r.fallback?'，兜底在第 '+r.fallback+' 行':'，未确认兜底规则'));
        var counts=auditNode(box,'div','da-counts');
        auditPair(counts,'被前序规则覆盖',c.conflict,c.conflict);
        auditPair(counts,'条件互斥',c.impossible,c.impossible);
        auditPair(counts,'同一动作重复',c.duplicate,c.duplicate);
        auditPair(counts,'与旁路重叠',c.bypass,c.bypass);
        auditPair(counts,'优先级提示',c.priority);
        auditPair(counts,'进程条件',c.process);
        if(c.base)auditPair(box,'仅涉及基础直连',c.base+' 条规则');
        if(incomplete)auditPair(box,'未完整核对',r.limited?'达到检查上限':c.skipped?c.skipped+' 项跳过':'请核对兜底',true);
        var desc='按已选路由的行号和顺序检查 TCP、UDP。';
        if(r.symbolic)desc+=r.symbolic+' 条含地址库、域名库或正则条件，仅按相同条件推断，不展开全部内容。';
        desc+=r.pfChecked?'已对照 '+r.pfChecked+' 条显式目标 IP 规则与 PF 旁路。':'未对照具体目标 IP 规则。';
        auditNode(box,'div','dr-note',desc);
        if(!r.issues.length)return;
        var details=auditNode(box,'details');
        details.open=!!(warn || incomplete);
        auditNode(details,'summary','','查看行号与原因（'+r.issues.length+'）');
        var list=auditNode(details,'ul','da-list');
        var labels={domain:'域名',dip:'目标 IP',sip:'来源 IP',dport:'目标端口',sport:'来源端口',
            l4proto:'传输协议',pname:'进程',mac:'硬件地址',dscp:'DSCP'};
        var grouped=[], priorities={};
        r.issues.forEach(function(item){
            if(item.kind!=='priority'){grouped.push(item);return;}
            var key=[item.before,item.axis,item.udp443].join('|');
            if(!priorities[key]){
                priorities[key]=Object.assign({},item,{lines:[]});
                grouped.push(priorities[key]);
            }
            priorities[key].lines.push(item.line+(item.line!==item.end?'–'+item.end:''));
        });
        grouped.forEach(function(issue){
            var prev=issue.before||[], ref='第 '+prev.join('、')+(issue.covering>prev.length?' 等 '+issue.covering:'')+' 行';
            var explain={
                conflict:['被前序规则覆盖',ref+'已覆盖全部条件，后面的不同动作无法生效。'],
                impossible:['条件互斥','同一条规则的条件无法同时满足。'],
                duplicate:['同一动作重复',ref+'已覆盖全部条件，且动作相同。'],
                bypass:['与旁路重叠','目标范围中有 '+routeNumber(issue.addresses)+' 个 IPv4 地址命中旁路。'+
                    (issue.added===0?'它们已在基础直连表中。':'请核对接管例外。')],
                base:['基础直连提示','取反后的范围与 '+routeNumber(issue.addresses)+' 个基础直连地址重叠，ChinaRoute 未新增重叠。'],
                priority:['优先级提示',issue.udp443?
                    '若同时命中，'+ref+'会先拦截符合条件的 UDP 443 流量。其他流量仍可继续匹配。':
                    '与'+ref+'有相同或包含的'+(labels[issue.axis]||'匹配')+'条件。若同时命中，先执行'+ref+'。'],
                process:['进程条件','透明网关通常无法获得其他设备的进程名，请核对适用范围。'],
                skipped:['需人工复核','未能可靠判断此写法，已跳过。']
            }[issue.kind];
            if(!explain)return;
            var li=auditNode(list,'li');
            auditNode(li,'b',issue.kind==='conflict'||issue.kind==='impossible'?'da-severe':'',
                '第 '+(issue.lines?issue.lines.join('、'):issue.line+(issue.line!==issue.end?'–'+issue.end:''))+' 行 · '+explain[0]);
            auditNode(li,'span','',explain[1]);
        });
        if(r.truncated)auditNode(details,'div','dr-note','另有 '+r.truncated+' 项未展开。');
    }
    function renderEgress(data) {
        var box=ds('da-egress');
        box.textContent='';
        box.hidden=!data || data.status==='off';
        if(box.hidden)return;
        var rows=Array.isArray(data.rows)?data.rows:[];
        var on=data.status==='active' && rows.length;
        var status={unavailable:'未能核实',expired:'已过期',changed:'配置已变更',unmeasured:'等待首次测量',
            idle:'未发现混用',failed:'测速未完成'}[data.status]||'待核实';
        var label={direct:'直连',ai:'AI 组',proxy:'代理组',group:'其他代理组'};
        var description=data.dynamic?'自动识别受管 DNS 返回的双出口域名。只在两条路径都符合规则时比较速度。':
            on?'按当前 GeoSite 和 ChinaRoute 规则选择新连接出口。':
            data.status==='idle'?'本次检查未发现同时使用两条路径的站点。':
            '当前没有可确认的测速结果。请检查 DNS 接管、ChinaRoute 同步和分组绑定。';
        auditCard('da-egress','按访问速度选路',on?rows.length+' 个域名已选路':status,
            on?'da-ok':data.status==='failed'?'da-bad':'',description);
        if(data.dynamic) {
            var totals=auditNode(box,'div','da-counts eg-counts');
            auditPair(totals,'GeoSite 候选',routeNumber(data.seeds)+' 个');
            auditPair(totals,'近 30 分钟跨区域应答',routeNumber(data.detected)+' 个域名');
            auditPair(totals,'保留原规则',routeNumber((data.protected||0)+(data.unbound||0))+' 个');
            auditPair(totals,'等待测速',routeNumber(data.pending)+' 个');
            auditNode(box,'div','dr-note','累计检查 '+routeNumber(data.observed)+' 次 A 应答。动态域名以编号显示，同一地址上的不同站点分别判断。');
        }
        var reasons={initial:'首次测量',stable:'保持当前出口',pending:'等待下一轮确认',faster:'连续两轮更快',
            failover:'原出口不可用或不稳定',holding:'本轮未完成，沿用上次结果'};
        var list=box;
        if(on)rows.forEach(function(r,i) {
            if(i===5) {
                list=auditNode(box,'details','eg-overflow');
                auditNode(list,'summary','','其余 '+(rows.length-i)+' 个域名');
            }
            var item=auditNode(list,'div','eg-row');
            var name=auditNode(item,'div','eg-name');
            auditNode(name,'strong','',r.origin==='dns'?'动态域名 '+r.name:r.name);
            if(data.dynamic)auditNode(name,'span','dr-note',r.fallback?'默认路由与直连':r.origin==='dns'?'DNS 发现 · 分组规则':'GeoSite 交集');
            auditNode(name,'span','dr-note',r.addresses+' 个地址中优选 '+r.selected+' 个');
            ['direct',r.group||'ai'].forEach(function(m){
                var sample=(r.metrics||{})[m]||{};
                var stat=auditNode(item,'div','eg-side'+(r.mode===m?' eg-chosen':''));
                var header=auditNode(stat,'div','eg-label');
                auditNode(header,'span','',label[m]);
                if(r.mode===m)auditNode(header,'strong','','当前出口');
                var hasCost=typeof sample.score==='number' && sample.score!==sample.median;
                auditNode(stat,'b','',typeof sample.score==='number'?sample.score+' ms':'未达标');
                if(hasCost || (sample.score==null && typeof sample.median==='number'))
                    auditNode(stat,'span','dr-note','首字节 '+sample.median+' ms'+(hasCost?'，已计入失败成本':''));
                else if(sample.score!=null)auditNode(stat,'span','dr-note','首字节中位数');
                auditNode(stat,'span','dr-note',(sample.ok||0)+' / '+(sample.rounds||data.rounds)+' 次成功');
            });
            var note=auditNode(item,'div','eg-note');
            auditNode(note,'b','',reasons[r.reason]||'已核实');
            auditNode(note,'span','dr-note',routeTime(r.measured));
            if(r.expires)auditNode(note,'span','dr-note','有效至 '+routeTime(r.expires));
            if(r.captured)auditNode(note,'span','dr-note',r.captured+' 个旧地址由核心识别域名');
        });
        if(data.protected)auditNode(box,'div','dr-note',data.protected+' 个域名按原策略处理，包括手动规则、受保护地址或未确认的路径。');
        if(data.unbound)auditNode(box,'div','dr-note',data.unbound+' 个域名无法确认唯一的代理节点，沿用原分组。');
        if(data.dropped || data.busy || data.limited)auditNode(box,'div','dr-note',
            '队列已淘汰 '+(data.dropped||0)+' 个候选，忙时跳过 '+(data.busy||0)+' 次记录，'+(data.limited||0)+' 个暂未纳入。');
        if(data.failures)auditNode(box,'div','dr-note','有 '+data.failures+' 个候选站点未取得完整结果。');
        if(on) {
            var more=auditNode(box,'details');
            auditNode(more,'summary','','如何选择出口');
            auditNode(more,'div','dr-note','以 HTTPS 首个响应的中位耗时为准。每条路径至少八成请求成功，'+
                '且有重复测通的地址才参与比较。每失败一次，按 5 秒重试成本分摊到本轮。');
            rows.slice(0,5).forEach(function(r){
                var scores=['direct',r.group||'ai'].map(function(m) {
                    var metric=(r.metrics||{})[m]||{};
                    return label[m]+' '+(typeof metric.score==='number'?metric.score+' ms':'未达标');
                });
                auditPair(more,r.name+' · 含失败成本',scores.join('　'));
            });
            auditNode(more,'div','dr-note','新冲突分批测速，持续使用的域名约每 10 分钟复测。当前出口可用时，另一条需连续两轮快至少 8% 且相差至少 50 ms，'+
                '并保持当前出口满 20 分钟才切换。健康检查未达标时，优先切到测通的路径。');
            auditNode(more,'div','dr-note','仅限受管 IPv4 的 443 端口。已建立的连接保持原状。单个域名到期后独立恢复原规则。');
        }
    }
    function renderCrossAudit(x) {
        var names=['百度','腾讯','Google','YouTube','ChatGPT','GitHub','Telegram','Telegram API',
                   'Kimi','MiniMax','Moonshot','Qoder','Qwen','QwenLM'];
        var roles={pf:'PF 旁路',direct:'直连',proxy:'代理组',ai:'AI 组',tg:'Telegram 组',block:'拦截',group:'其他组'};
        var title='跨层核验';
        if(!x || !Array.isArray(x.examples) || !x.hints || !Array.isArray(x.operators)) {
            var errors={unverified:'当前没有同时核实 IPv4 接管范围、PF 运行表和核心版本。',
                missing:'在当前数据文件中找不到引用的分类。',empty:'有分类或属性没有可用条目。',
                ambiguous:'发现同名分类，无法确认实际匹配结果。',group:'路由引用了找不到的出口组。',
                dnsServers:'请核对 DNS 上游的定义、引用和传输方式。',dnsSyntax:'有 DNS 写法超出本次核验范围。',
                changed:'检查期间配置或数据发生变化，请重新核验。',expression:'有正则表达式无法安全推演。',
                external:'本次检查不读取外部扩展库。',source:'路由依赖来源设备的额外信息，暂无法完整推演。',
                selection:'请确认 DNS、路由和全局配置各选中一份。',routing:'请先复核已选路由中的未检查项。',
                limit:'规则或数据量超过本次核验上限。',inverse:'暂不支持反向 GeoIP 分类。'};
            auditCard('da-cross',title,'未完成','da-bad',
                (x && errors[x.reason]) || '未能读取完整的跨层数据。可先查看上方两项独立核验。');
            return;
        }
        var sample=x.sample||{}, h=x.hints, rows=x.examples, t=sample.totals||{};
        var measured=x.status==='ok' && sample.status==='sample' && Array.isArray(sample.detail) &&
            sample.detail.length===rows.length && Array.isArray(sample.paths);
        if(measured)rows.forEach(function(r) {
            if(!r.selection)return;
            var d=sample.detail[r.id];
            d.exitMismatch=['tcp','udp'].some(function(p) {
                var n=r.selection==='direct'?(d[p+'_direct']||0)+(d[p+'_pf']||0):(d[p+'_'+r.selection]||0);
                return n+(p==='udp'?(d.udp_block||0):0)!==d.answers;
            });
        });
        function flagged(d) {return d && (d.exitMismatch || d.tcpBypass || d.udpBypass || d.nonPublic || d.rejected || d.redirect);}
        var warnings=measured?rows.filter(function(row){return flagged(sample.detail[row.id]);}):[];
        var hard=h.loop || x.telegramOverlap, partial=x.status!=='ok';
        var badge=hard?'需复核':partial?'部分完成':warnings.length?'发现路径差异':measured?'样本一致':'仅规则推演';
        var text=routeNumber(x.geoSites)+' 个 GeoSite 分类 · '+routeNumber(x.geoIPs)+' 个 GeoIP 分类 · '+
            x.operators.length+' 个 DNS 上游 · '+routeNumber(x.classes)+' 类 IPv4 目标';
        var box=auditCard('da-cross',title,badge,hard?'da-bad':!partial && !warnings.length && measured?'da-ok':'',text);
        function alertText(msg){auditNode(box,'div','cx-alert','').textContent=msg;}
        if(!x.dnsManaged)alertText('未启用受管来源的 DNS 接管，DNS 一栏只展示已保存的解析规则。');
        if(x.truncated)alertText('域名样例达到上限，下方仅展示已核对部分。');
        if(h.loop)alertText('有 '+h.loop+' 个样例命中循环的 DNS 转发规则。请核对响应规则及兜底目标。');
        if(x.telegramOverlap)alertText('Telegram 地址范围内有 '+routeNumber(x.telegramOverlap)+' 个地址已在 PF 旁路中。');
        if(warnings.length) {
            var first=warnings[0], issue=sample.detail[first.id], affected=names[first.id]||'站点';
            var msg=issue.exitMismatch?'有地址未命中选定出口，请复核域名和防火墙规则。':issue.nonPublic?'返回了非公网地址。请复核解析结果。':issue.rejected?'有应答与拒绝规则不一致。':
                issue.redirect?'响应规则会转交其他上游，需核对实际选择。':
                issue.unique+' 个不同地址中，'+issue.uniquePF+' 个命中 PF 旁路。命中时，后续代理或拦截规则不会执行。';
            alertText(affected+' · '+msg+(warnings.length>1?' 共 '+warnings.length+' 个站点需复核。':''));
        }
        if(!measured) {
            auditNode(box,'div','dr-note',sample.status==='changed'?'配置、数据或运行范围已经变化，上次终端样本已停用。':
                sample.status==='expired'?'上次终端样本已超过 24 小时，当前展示规则推演。':'还没有当前版本的终端样本。');
        }
        var bar=auditNode(box,'div','cx-tools');
        var segment=auditNode(bar,'div','cx-segment');
        segment.setAttribute('role','group');segment.setAttribute('aria-label','查看核验结果');
        var sampled=measured, expanded=false, only=false;
        function button(parent,cls,label,click) {
            var el=auditNode(parent,'button',cls,label);
            el.type='button'; el.addEventListener('click',click);
            return el;
        }
        function view(use) {sampled=use;only=false;expanded=false;draw();}
        var actual=measured?button(segment,'','终端样本',function(){view(true);}):null;
        var model=button(segment,'','规则推演',function(){view(false);});
        var filter=button(bar,'cx-filter','只看差异 · '+warnings.length,function(){only=!only;draw();});
        var intro=auditNode(box,'div','dr-note');intro.setAttribute('aria-live','polite');
        var table=auditNode(box,'div','cx-table');table.setAttribute('role','table');
        var controls=auditNode(box,'div','cx-controls');
        var more=button(controls,'cx-more','',function(){expanded=!expanded;draw();});
        var note=auditNode(controls,'span','dr-note','仅核对受管 IPv4 客户端。核验不会发起新查询。');
        var labels=['站点','GeoSite','DNS 请求','旁路 / 地址','TCP 443','UDP 443'];
        function cell(tr,index,cls,value,line) {
            var td=auditNode(tr,'div',cls);td.setAttribute('role','cell');
            if(index)auditNode(td,'span','cx-inline',labels[index]);
            auditNode(td,'span','',value);
            if(line)auditNode(td,'span','cx-num','第 '+line+' 行');
        }
        function describe(proto,record) {
            return Object.keys(roles).filter(function(k){return record[proto+'_'+k]>0;})
                .map(function(k){return roles[k];}).join(' / ')||'未确认';
        }
        function siteDetails(parent,tr,row,d) {
            var label=names[row.id]||'站点';
            var inner=auditNode(parent,'div','cx-detail');
            inner.setAttribute('role','row');
            var content=auditNode(inner,'div','cx-content');
            content.setAttribute('role','cell');
            content.setAttribute('aria-colspan','6');
            var list=Array.isArray(sample.paths)?sample.paths.filter(function(p){return p[0]===row.id;}):[];
            var targets=['direct','block','proxy','ai','tg','group'];
            function line(label,text) {
                var pair=auditNode(content,'div','cx-step');
                auditNode(pair,'strong','',label);
                auditNode(pair,'span','',text);
            }
            var decision=row.server<0?'拒绝':row.server?'上游 '+row.server:'原请求';
            var request=(row.dns?'第 '+row.dns+' 行':'默认值')+' · '+decision;
            if(row.loop)request+=' · 响应规则出现循环';
            if(d && d.rejected)request+=' · 应答与拒绝规则不一致';
            if(d && d.redirect)request+=' · 需核对后续转发';
            if(d && d.nonPublic)request+=' · 含非公网地址';
            line('DNS 请求',request);
            if(row.selection)line('按速度选路',(roles[row.selection]||'未确认')+' · '+(d?
                (d.exitMismatch?'实测应答存在差异':'本轮应答按同一出口处理'):'下方为应用测速结果前的原始路由'));
            if(d) {
                line('地址归属',d.unique+' 个不同地址，'+d.uniqueCN+' 个命中 ChinaRoute，'+d.uniquePF+' 个进入 PF 旁路');
                line('样本计数',d.requests+' 次查询，共 '+d.answers+' 条 A 记录。下方按每次应答内去重的记录数统计。');
                list.forEach(function(p){
                    var target=roles[targets[p[3]]]||'其他组';
                    var original=row[p[1]?'udp':'tcp'];
                    var changed=row.selection && original && original.line===p[2] && roles[original.action]!==target;
                    var match='第 '+p[2]+' 行 · '+(changed?roles[original.action]+'，择优后'+target:target);
                    line((p[1]?'UDP':'TCP')+' 443',p[5]+' 条 · '+(p[4]?'PF 旁路，跳过路由。若进入核心会命中'+match:match));
                });
            }else{
                line('判断范围','已识别域名，按没有其他 IP 条件命中的 IPv4 地址推演。');
                line('PF 旁路',row.conditional?'部分目标地址可提前旁路，后续规则可能不执行。':'在本次推演范围内未发现域名规则被提前旁路。');
                ['tcp','udp'].forEach(function(proto){
                    var hit=row[proto]||{};
                    line(proto.toUpperCase()+' 443',row.server<0?'请求已拒绝':
                        hit.line?'第 '+hit.line+' 行 · '+(roles[hit.action]||'其他组'):'未确认');
                });
            }
            inner.hidden=true;
            inner.id='cx-detail-'+row.id;
            var td=auditNode(tr,'div','cx-name');
            td.setAttribute('role','cell');
            var toggle=button(td,'cx-toggle',label,function(){
                inner.hidden=!inner.hidden;
                toggle.setAttribute('aria-expanded',String(!inner.hidden));
            });
            toggle.setAttribute('aria-expanded','false');
            toggle.setAttribute('aria-controls',inner.id);
            toggle.setAttribute('aria-label',label+' 分流明细');
        }
        function draw() {
            if(actual)actual.setAttribute('aria-pressed',String(sampled));
            model.setAttribute('aria-pressed',String(!sampled));
            filter.hidden=!sampled || !warnings.length;
            filter.setAttribute('aria-pressed',String(only));
            labels[3]=sampled?'旁路 / 地址':'旁路影响';
            intro.textContent=sampled?routeTime(sample.checked)+' · 两台受管设备 · '+t.requests+
                ' 次 DNS 查询。按站点去重，结合已选规则回放。点击站点可查看命中行号。':
                '假设识别到域名，目标在国内表外，未命中其他 IP 条件。点击站点可查看明细。';
            table.setAttribute('aria-label',sampled?'终端 A 记录回放':'站点规则推演');
            table.textContent='';
            var header=auditNode(table,'div','cx-row cx-head');header.setAttribute('role','row');
            labels.forEach(function(label){auditNode(header,'div','',label).setAttribute('role','columnheader');});
            var list=rows.slice();
            if(sampled)list=only?warnings.slice():warnings.concat(list.filter(function(r){return warnings.indexOf(r)<0;}));
            more.hidden=list.length<=6;
            more.textContent=expanded?'收起列表':'查看全部 '+list.length+' 个站点';
            more.setAttribute('aria-expanded',String(expanded));
            list.slice(0,expanded?list.length:6).forEach(function(row){
                var d=sampled?sample.detail[row.id]:null;
                var tr=auditNode(table,'div','cx-row'+(flagged(d)?' cx-hit':''));
                tr.setAttribute('role','row');
                siteDetails(table,tr,row,d);
                cell(tr,1,'',row.sites?(row.cn?'国内':'其他')+' · '+row.sites+' 类':'未命中');
                cell(tr,2,'',row.server<0?'拒绝':row.server?'上游 '+row.server:'原请求',row.dns);
                cell(tr,3,'cx-count',d?d.uniquePF+' / '+d.unique:row.conditional?'依赖解析结果':'未见差异');
                ['tcp','udp'].forEach(function(proto,index){
                    var hit=row[proto]||{};
                    cell(tr,index+4,'',d?describe(proto,d):row.server<0?'请求已拒绝':roles[hit.action]||'未确认',
                        d || row.server<0?null:hit.line);
                });
            });
        }
        draw();
        var details=auditNode(box,'details');
        auditNode(details,'summary','','查看分类、解析上游与规则行号');
        var stats=auditNode(details,'div','cx-notes');
        if(measured && sample.kernelAddresses) {
            auditPair(stats,'实查 PF 双表',routeNumber(sample.kernelAddresses)+' 个不同地址均一致');
        }
        auditPair(stats,'GeoSite 条目',routeNumber(x.patterns)+' 条');
        auditPair(stats,'正则表达式',routeNumber(x.regex)+' 条');
        auditPair(stats,'IPv4 区间',routeNumber(x.segments)+' 段');
        auditPair(stats,'域名样例',routeNumber(x.nameCount)+' 个');
        auditPair(stats,'DNS 请求 / 响应规则',x.request+' / '+x.response+' 条');
        auditPair(stats,'国内与其他分类重叠',routeNumber(x.literalOverlap)+' 处');
        auditPair(stats,'受解析结果影响的样例',routeNumber(h.conditional||0)+' 个');
        if(x.telegram)auditPair(stats,'Telegram 地址命中旁路',routeNumber(x.telegramOverlap)+' 个',x.telegramOverlap);
        var areas={cn:'地址在国内表内',private:'私网地址',outside:'地址在国内表外',host:'域名上游',ipv6:'IPv6 上游'};
        x.operators.forEach(function(op){auditPair(stats,'上游 '+op.id+' · 第 '+op.line+' 行',op.type.toUpperCase()+' · '+areas[op.area]);});
        auditNode(details,'div','dr-note','DNS 上游按配置顺序编号。上游地址分类只说明地址归属。网关连接上游与客户端进入 PF 使用各自的规则。');
        (x.overrides||[]).forEach(function(y){
            auditNode(details,'div','dr-note',y.count+' 个国内分类样例命中 DNS '+
                (y.dns?'第 '+y.dns+' 行':'默认值')+'。目标在国内表外时，TCP 443 命中路由第 '+y.route+' 行，动作是'+(roles[y.action]||'其他组')+'。');
        });
        if(h.family)auditNode(details,'div','dr-note',h.family+' 个样例的 A 与 AAAA 请求使用不同的 DNS 动作。');
        if(h.possibleLoop || h.redirect)auditNode(details,'div','dr-note','DNS 响应可能再次转发。上游返回的地址发生变化时，需要复核后续条件。');
        if(h.reject || h.dnsReject)auditNode(details,'div','dr-note','部分样例的请求或应答命中拒绝规则，请确认拦截符合预期。');
        auditNode(details,'div','dr-note','样例覆盖固定站点、显式域名与分类交集。分类可以重叠。推演只检查已保存的配置，终端回放使用上次验收的公开站点应答。');
    }
    function hideAudit() {
        ds('da-results').hidden=true;
        ds('da-results').dataset.revision='';
        ds('da-status').textContent='只读核对 IPv4、GeoSite、GeoIP、DNS 与 PF，保留当前设置。';
        ds('da-button').textContent='核验地址与规则';
    }
    function renderAudit(reply) {
        renderAddressAudit(reply||{});
        renderPolicyAudit(reply && reply.rules);
        renderEgress(reply && reply.preview && reply.preview.egress);
        renderCrossAudit(reply && reply.cross);
        ds('da-status').textContent='本次检查 '+routeTime(Date.now()/1000)+'，不包含未保存的修改。';
        ds('da-results').dataset.revision=(((reply||{}).preview||{}).proofs||{}).activeRevision||'';
        ds('da-results').hidden=false;
        ds('da-button').textContent='重新核验';
    }
    ds('da-dns').addEventListener('click',function(){activateTab('dns');});
    ds('da-routing').addEventListener('click',function(){activateTab('routing');});
    ds('da-button').addEventListener('click',function(){routeRequest('routePreview','da-status');});
    function routeRequest(action, boxId) {
        if(routeBusy || scopeBusy || serviceBusy || scopeTicket)return;
        var box=ds(boxId);
        if(boxId==='da-status' || action!=='routePreview')hideAudit();
        if(boxId==='da-status'){
            ds('da-button').textContent='正在核验…';
            ds('da-results').setAttribute('aria-busy','true');
        }
        box.hidden=false;
        box.textContent=action==='routePreview'?'正在读取防火墙地址库…':'正在核对并更新内核表…';
        routeBusy=true;scopeControls();
        apiPost('/api/daed/service/'+action).done(function(reply) {
            if(boxId==='da-status'){if(selectedTab==='diagnose')renderAudit(reply);return;}
            if(!reply || reply.status!=='ok') {
                box.textContent=(reply && reply.reason)||'操作结果未确认，请重新核对。';
                return;
            }
            if(action==='routePreview') {
                var p=reply.preview||{};
                var summary='IPv4 '+routeNumber(p.ipv4)+' 条，归并为 '+routeNumber(p.prefixes)+' 条。';
                if(boxId==='dr-options-preview') {
                    box.textContent=summary+' IPv6 '+routeNumber(p.ipv6)+' 条不参与联动。此预览不应用表单改动。'+(p.error||'');
                } else {
                    var changed=p.incoming || p.outgoing;
                    box.textContent=summary+(changed?' 相比当前旁路，新增 '+routeNumber(p.incoming)+' 个地址，移出 '+
                        routeNumber(p.outgoing)+' 个地址。':' 地址覆盖范围未变化。')+
                        (p.protected?' 其中 '+routeNumber(p.protected)+' 个例外仍由 DAED 判断。':'')+
                        ' 预计共 '+routeNumber(p.entries)+' 条 IPv4 旁路。'+(p.error||'');
                }
                return;
            }
            if(action==='routeRestore') {
                box.textContent='回退已核验。手动同步后才会继续自动更新。';
            } else {
                box.textContent=reply.changed?(reply.chinaroute && reply.chinaroute.mode==='alias_cn'?
                    '同步成功，已核对防火墙旁路表和 DAED 核心版本。':'同步成功，已逐条核对内核表。'):'核对完成，地址范围未变化。';
            }
        }).fail(function() {
            box.textContent=boxId==='da-status'?'连接失败，本次未完成核验，请重试。':'连接失败，未能确认联动状态。';
        }).always(function() {
            if(boxId==='da-status'){
                ds('da-results').removeAttribute('aria-busy');
                if(selectedTab==='diagnose')ds('da-button').textContent='重新核验';
                else hideAudit();
            }
            routeBusy=false;scopeControls();
            if(action!=='routePreview')refreshTelemetry();
        });
    }
    ds('dr-compare').addEventListener('click',function(){routeRequest('routePreview','dr-diff');});
    ds('dr-options-check').addEventListener('click',function(){routeRequest('routePreview','dr-options-preview');});
    ds('dr-settings').addEventListener('click',function(){
        activateTab('general');
        ds('f-bypass-mode').focus({preventScroll:true});
        ds('f-bypass-mode').scrollIntoView({block:'center'});
    });
    ds('f-bypass-mode').addEventListener('change',routeOptions);
    ds('dr-sync').addEventListener('click',function(){
        ds('dr-confirm').hidden=true;
        routeRequest('routeSync','dr-diff');
    });
    ds('dr-rollback').addEventListener('click',function(){
        var r=(lastTelemetry||{}).chinaroute||{};
        ds('dr-question').textContent=(r.previous?'恢复上一次通过校验的 ChinaRoute 快照？':'撤下别名新增的旁路，返回当前模式的基础表？')+
            ' 自动更新将暂停，防火墙别名保持原样。';
        ds('dr-confirm').hidden=false;
        ds('dr-no').focus();
    });
    ds('dr-no').addEventListener('click',function(){
        ds('dr-confirm').hidden=true;ds('dr-rollback').focus();
    });
    ds('dr-yes').addEventListener('click',function(){
        ds('dr-confirm').hidden=true;routeRequest('routeRestore','dr-diff');
    });

    function scopeControls() {
        var pending = !!scopeTicket;
        var operating = scopeBusy || serviceBusy || routeBusy || pending || !!(lastTelemetry && lastTelemetry.trial_pending);
        var locked = operating || !settingsReady;
        routeControls(locked);
        var status = lastTelemetry && lastTelemetry.status;
        ds('btn-start').disabled=operating || status==='running' || status==='observe' || status==='starting';
        ds('btn-stop').disabled=operating || status==='stopped' || status==='stopping';
        ds('btn-reload').disabled=operating || status==='stopped' || status==='stopping' || status==='starting';
        scopeButtons.forEach(function(b) {
            b.disabled=locked; b.setAttribute('aria-pressed', String(b.dataset.scope === scopeMode));
        });
        ds('ds-include').hidden=scopeMode !== 'selected';
        ds('f-include-sources').disabled=locked;
        ds('f-exclude-sources').disabled=locked || scopeMode === 'observe';
        ds('ds-cancel').hidden=!pending;
        ds('ds-cancel').disabled=scopeBusy;
        ds('ds-run').textContent=pending ? T('确认保留','Confirm Scope') : T('预检并试运行','Preflight & Trial');
        var running=lastTelemetry && ['running','observe'].indexOf(lastTelemetry.status)>=0;
        ds('ds-run').disabled=scopeBusy || (!pending && (locked || !scopeDirty() || !running || !planValid || generalDirty));
        ds('btn-save-apply').disabled=locked || !!scopeDirty();
        ds('btn-reload-cfg').disabled=operating;
        ds('ds-hint').textContent=pending ? T('等待确认','Awaiting confirmation') : (generalDirty ? T('先保存通用设置或重新读取配置','Save or reset General settings first') :
            (!running ? T('服务就绪后可试运行','Start the service before running a scope trial') : T('只切换接管范围，无需重启','Applies scope immediately without restarting DAED')));
    }
    function scopePreview(doneMessage,style) {
        clearTimeout(scopeTimer);
        var epoch=++scopeEpoch, p=currentScope();
        planValid=false; scopeControls();
        ds('ds-count').textContent='—';
        ds('ds-delta').textContent='正在核对范围';
        ds('ds-summary').textContent='';
        if (scopeMode==='selected' && !p.include_sources) {
            ds('ds-delta').textContent='尚未选择设备';
            scopeMessage('请输入 IP 或网段。要停止接管，请选择仅观察。','ds-warn');
            return;
        }
        scopeTimer=setTimeout(function(){
            apiPost('/api/daed/service/plan',p).done(function(result) {
                if (epoch!==scopeEpoch) return;
                if (!result || result.status!=='plan') {
                    ds('ds-delta').textContent='无法预览';
                    scopeMessage('请检查接管范围、地址格式和排除名单。','ds-bad'); return;
                }
                planValid=true; scopeControls();
                ds('ds-count').textContent=result.sampled ? result.before+' → '+result.after+' 台' : '未采集';
                ds('ds-delta').textContent=result.sampled ? '新增 '+result.added+' 台 · 退出 '+result.removed+' 台' : '设备数量未知';
                ds('ds-summary').textContent='覆盖 '+result.addresses+' 个 IPv4 地址 · 排除优先';
                if(doneMessage) {scopeMessage(doneMessage,style);return;}
                if(lastTelemetry && lastTelemetry.trial_pending && !scopeTicket){
                    scopeMessage('已有试运行，未确认会自动恢复。请稍后重新读取配置。','ds-warn');return;
                }
                if(!scopeDirty()){scopeMessage('排除设备沿用 OPNsense 原有网关。数量按近期 ARP 记录估算。');return;}
                var note=scopeMode==='lan'?'全部 LAN 包括之后加入的设备。':scopeMode==='observe'?'所有客户端将交回原有策略。':'仅接管指定设备。';
                scopeMessage(note+'试运行期间请验证客户端连接，60 秒内未确认将自动恢复。','ds-warn');
            }).fail(function(){
                if(epoch!==scopeEpoch)return;
                ds('ds-delta').textContent='未核实';scopeMessage('预览请求失败，当前配置未更改。','ds-bad');
            });
        },240);
    }
    function scopeFinish(message,kind) {
        clearInterval(scopeTick);scopeTicket='';scopeBusy=false;planValid=false;
        settingsReady=false;scopeControls();scopeMessage(message,kind);
        loadSettings(message,kind);refreshTelemetry();
    }
    function scopeAction(action) {
        if(scopeBusy)return;
        var trial=action==='trial';
        if(trial && (!planValid || !scopeDirty() || generalDirty))return;
        scopeBusy=true;scopeControls();clearInterval(scopeTick);
        ++scopeEpoch;
        scopeMessage(trial?'正在预检并回读防火墙规则…':'正在核对结果…');
        apiPost('/api/daed/service/'+action,trial?currentScope():{id:scopeTicket}).done(function(r){
            if(r && r.status==='pending' && r.id){
                scopeBusy=false;scopeTicket=r.id;scopeControls();refreshTelemetry();
                var deadline=Date.now()+Math.max(0,Number(r.remaining))*1000;
                function count() {
                    var left=Math.max(0,Math.ceil((deadline-Date.now())/1000));
                    if(!left){scopeAction('revert');return;}
                    scopeMessage('临时规则已核对，请验收客户端。剩余 '+left+' 秒，未确认将恢复原范围。','ds-warn');
                }
                scopeTick=setInterval(count,1000);count();
            } else if(r && r.status==='confirmed') {
                scopeFinish('已保存接管范围，实际规则回读通过。','ds-done');
            } else if(r && r.status==='restored') {
                scopeFinish('已恢复原有接管范围。','ds-done');
            } else {
                scopeFinish('操作未确认。请检查当前状态及体检结果。','ds-bad');
            }
        }).fail(function(){scopeFinish('通信中断，无法确认结果。未确认的试运行将自动到期。','ds-bad');});
    }
    scopeButtons.forEach(function(b) {
        b.addEventListener('click',function(){scopeMode=b.dataset.scope;renderLanHosts();updateOnboarding();scopePreview();});
    });
    ['f-include-sources','f-exclude-sources'].forEach(function(id){
        ds(id).addEventListener('input',function(){renderLanHosts();scopePreview();});
    });
    ds('ds-run').addEventListener('click',function(){scopeAction(scopeTicket?'confirm':'trial');});
    ds('ds-cancel').addEventListener('click',function(){scopeAction('revert');});
    ds('pane-general').addEventListener('change',function(e){
        if(!ds('ds-panel').contains(e.target)){generalDirty=true;scopeControls();}
    });

    function loadSettings(doneMessage,kind) {
        settingsReady=false;scopeControls();
        if(typeof doneMessage !== 'string')doneMessage='';
        $.when(apiGet('/api/daed/settings/interfaces'), apiGet('/api/daed/settings/get')).done(function(rIf, rCfg) {
            availableIfaces = (rIf[0] && rIf[0].interfaces) || [];
            var g = (rCfg[0] && rCfg[0].daed && rCfg[0].daed.general) || {};
            if (!Object.prototype.hasOwnProperty.call(g,'enabled')) {
                scopeMessage('无法读取当前配置，编辑已暂停。','ds-bad');return;
            }
            document.getElementById('f-enabled').checked = String(g.enabled) === '1';
            document.getElementById('f-dns-hijack').checked = String(g.dns_hijack) !== '0';
            document.getElementById('f-ipv6-proxy').checked = String(g.ipv6_proxy) === '1';
            document.getElementById('f-disable-lro').checked = String(g.disable_lan_lro) === '1';
            document.getElementById('f-listen-addr').value = pickSelectedOption(g.listen_addr, '127.0.0.1');
            document.getElementById('f-listen-port').value = asPlainText(g.listen_port) || '2023';
            document.getElementById('f-bypass-mode').value = pickSelectedOption(g.bypass_mode, 'geoip_cn');
            ds('f-route-auto').checked=String(g.route_auto)==='1';
            ds('f-route-keep').value=asPlainText(g.route_keep);
            routeOptions();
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
            savedLan = availableIfaces.filter(function(n) { return selectedIfaces.has(n.key); });
            renderLanSummary();
            if (!selectedIfaces.size && availableIfaces.length) selectedIfaces.add(availableIfaces[0].key);
            renderIfaceSelector();
            scopeMode=pickSelectedOption(g.scope_mode,'legacy');
            if(!scopeLabels[scopeMode]){
                var previous=normalizedList(ds('f-include-sources').value);
                scopeMode=previous.toLowerCase()==='none'?'observe':(previous?'selected':'lan');
            }
            if(normalizedList(ds('f-include-sources').value).toLowerCase()==='none')ds('f-include-sources').value='';
            settingsReady=true;generalDirty=false;scopeBaseline=JSON.stringify(currentScope());
            scopePreview(doneMessage,kind);
        }).fail(function(){scopeMessage('读取设置失败，请重试。','ds-bad');});
    }

    var renderedNics = '';
    function renderNicsTable(nics) {
        var tbody = document.getElementById('nic-tbody');
        var signature = JSON.stringify(nics || []);
        if (renderedNics === signature) return;
        renderedNics = signature;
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
                '<td data-label="驱动与型号">' + esc(n.model) + '</td>' +
                '<td data-label="链路速率 / MTU" class="daed-mono">' + esc(n.media) + ' · MTU ' + esc(n.mtu) + '</td>' +
                '<td data-label="硬件加速">' + b.join('') + '</td>' +
                '<td data-label="调优建议" class="' + (n.advice_level === 'warn' ? 'text-warning' : 'text-success') + '">' + esc(n.advice) + '</td>' +
                '</tr>';
        }).join('');
    }

    var dpPoints = [], dpWorker = '';
    function renderPerformance(d) {
        var p = d.performance || {}, state = ds('dp-state'), now = Date.now();
        var messages = {
            unsupported:'当前核心未提供性能采样。可继续使用下方体检。',
            inactive:'当前没有运行中的 TUN 工作线程。',
            failed:'TUN 工作线程已退出，请核对服务和 PF 规则。',
            warming:'正在等待第一份完整采样。',
            stale:'最新采样已经过期，请检查工作线程状态。',
            unknown:'暂时无法确认转发性能，请稍后重试。'
        };
        function set(name, value) { ds('dp-'+name).textContent=value; }
        function count(n) { return n.toLocaleString('zh-CN'); }
        function reading(name, val, unit) {
            var el = ds('dp-'+name), suffix = document.createElement('span');
            el.textContent = val;
            if (unit) { suffix.textContent=' '+unit; el.appendChild(suffix); }
        }
        function rate(name, v) {
            var unit = v >= 1e9 ? 1e9 : (v >= 1e6 ? 1e6 : (v >= 1000 ? 1000 : 1));
            reading(name, (v/unit).toFixed(unit===1 || v/unit>=100 ? 0 : 1),
                    unit===1e9?'Gbps':(unit===1e6?'Mbps':(unit===1000?'kbps':'bps')));
        }
        function dur(us) { return us >= 1000 ? (Math.ceil(us/10)/100).toFixed(2)+' ms' : count(us)+' µs'; }
        var ok=p.state==='active' && p.interval_ms>0 && Number.isFinite(p.rx_ip_bytes_window)
               && Number.isFinite(p.tx_ip_bytes_window) && (p.reactor==='kqueue'||p.reactor==='poll');
        var dark=isOpnsenseDark();
        ds('dp-panel').classList.toggle('ds-dark',dark);
        ds('pane-diagnose').classList.toggle('ds-dark',dark);
        ds('ds-panel').classList.toggle('ds-dark',dark);
        if (ds('daed-onboard')) ds('daed-onboard').classList.toggle('ds-dark',dark);
        if (ds('dm-panel')) ds('dm-panel').classList.toggle('ds-dark',dark);
        if (ds('du-panel')) ds('du-panel').classList.toggle('ds-dark',dark);
        ds('dp-values').hidden=!ok;
        ds('dp-empty').hidden=ok;
        state.className=ok?'dp-ok':'';
        if (!ok) {
            dpPoints=[]; dpWorker='';
            state.textContent=p.state==='warming'?'采样中':'暂无采样';
            set('empty',d.status==='stopped'?'服务已停止。':(messages[p.state]||messages.unknown));
            return;
        }
        var key=String((d.proc||{}).pid)+'-'+p.instance;
        if (key!==dpWorker) { dpPoints=[]; dpWorker=key; }
        state.textContent='FreeBSD · '+p.reactor;
        var rx=p.rx_ip_bytes_window*8000/p.interval_ms, tx=p.tx_ip_bytes_window*8000/p.interval_ms;
        rate('rx',rx); rate('tx',tx);
        var when=now-p.age_ms, last=dpPoints[dpPoints.length-1];
        if (!last || when-last.t>600) dpPoints.push({t:when,rx:rx,tx:tx});
        dpPoints=dpPoints.filter(function(x){return x.t>=now-60000 && x.t<=now;}).slice(-64);
        var top=dpPoints.reduce(function(m,x){return Math.max(m,x.rx,x.tx);},1);
        ['rx','tx'].forEach(function(k) {
            var path='',prev=0;
            dpPoints.forEach(function(x) {
                var at=((x.t-now+60000)/60000*478+1).toFixed(2), height=(65-56*x[k]/top).toFixed(2);
                path+=(x.t-prev>8200?'M':'L')+at+' '+height+'l.01 0 ';
                prev=x.t;
            });
            ds('dp-'+k+'-line').setAttribute('d',path);
        });
        set('scale','最近 60 秒 · 每 5 秒刷新');
        set('at',new Date(when).toLocaleTimeString('zh-CN',{hour12:false}));
        var cpu=Number.isFinite(p.cpu_permille)?p.cpu_permille/10:null;
        set('cpu',cpu===null?'—':cpu.toFixed(1)+'%');
        ds('dp-bar').style.width=(cpu===null?0:cpu)+'%';
        ds('dp-bar').parentNode.hidden=cpu===null;
        set('p95',p.turns_window?'≤ '+dur(p.work_p95_bound_us):'—');
        set('max',p.turns_window?dur(p.work_max_us):'—');
        reading('tcp',count(p.tcp_active),'/ '+count(p.tcp_capacity));
        set('peak','峰值 '+count(p.tcp_peak)+' 条');
        reading('udp',count(p.udp_in_depth+p.udp_out_depth),'包');
        set('queues','收 '+count(p.udp_in_depth)+' · 发 '+count(p.udp_out_depth));
        reading('pending',count(p.tun_pending),'/ '+count(p.tun_pending_capacity));
        set('retry','重试成功 '+count(p.tun_retries_ok)+' 包');
        reading('failed',count(p.tun_failed),'包');
        ds('dp-failed').classList.toggle('dp-warn',p.tun_failed>0);
        set('drops','UDP 丢弃 '+count(p.udp_dropped)+' 包');
        ds('dp-drops').classList.toggle('dp-warn',p.udp_dropped>0);
        var list=ds('dp-list');
        list.textContent='';
        function pair(label,n,warn) {
            var el=document.createElement('div'), item=document.createElement('b');
            el.className='dp-pair'; el.textContent=label;
            if (warn) item.className='dp-warn';
            item.textContent=n; el.appendChild(item); list.appendChild(el);
        }
        function usage(peak,cap) { return count(peak)+' / '+count(cap); }
        pair('采样窗口',count(p.interval_ms)+' ms');
        pair('窗口内处理轮数',count(p.turns_window));
        var link=d.tun && d.tun.counters_valid ? d.tun : {};
        function interfaceDrops(label,value) {
            var valid=Number.isSafeInteger(value) && value>=0;
            pair(label,valid?count(value):'未知',valid && value>0);
        }
        interfaceDrops('内核至 DAED 累计丢包',link.odrop);
        interfaceDrops('DAED 至内核累计丢包',link.idrop);
        if (p.schedule) {
            pair('TCP 分组数 / 单组连接峰值',usage(p.schedule.shards,p.schedule.peak));
            pair('窗口内桥接检查 / 跳过',usage(p.schedule.checked,p.schedule.skipped));
        }
        if (p.batch) {
            pair('启动后单轮处理 P99','≤ '+dur(p.batch.p99_us));
            pair('启动后最长处理耗时',dur(p.batch.max_us));
            pair('超过 5 / 25 ms 的轮数',usage(p.batch.over_5ms,p.batch.over_25ms));
            if (Number.isSafeInteger(p.batch.wait_excess_us)) {
                pair('事件等待最长超时',dur(p.batch.wait_excess_us));
            }
        }
        if (p.ingress) {
            var iq=p.ingress;
            pair('TUN 待读包数采样峰值',iq.samples?count(iq.peak):'未采样');
            pair('达到 128 包 / 采样次数',usage(iq.at_128,iq.samples));
            pair('达到 512 / 960 包次数',usage(iq.at_512,iq.at_960));
            pair('扩大收包批次的轮数',count(iq.bulk_turns));
            pair('读满批次 / 提前让出',usage(iq.full_batches,iq.yields));
            pair('近期活跃上传数峰值',count(iq.upload_peak));
            pair('启用窗口限额的轮数',count(iq.limited_turns));
            if (Number.isFinite(iq.download_peak)) {
                pair('近期活跃下载数峰值',count(iq.download_peak));
                pair('上下行同时活跃轮数',count(iq.mixed_turns));
            }
        } else if (p.parallel_upload) {
            pair('多路上传读到数据 / 尝试',usage(p.parallel_upload.hits,p.parallel_upload.probes));
        }
        if (p.writer) {
            var tx=p.writer;
            pair('回包线程',tx.fallback?'已回退到主循环':(tx.starts?'已就绪':'按需启动'),tx.fallback>0);
            pair('回包线程已发送包数 / 批次',usage(tx.frames,tx.groups));
            pair('未回报包数 / 峰值',usage(tx.pending,tx.peak));
            pair('回包队列容量',count(tx.capacity)+' 包');
            pair('回包队列满时等待次数',count(tx.full));
            pair('回包线程累计 CPU 时间',tx.cpu_us>=1000000?(tx.cpu_us/1000000).toFixed(2)+' s':dur(tx.cpu_us));
            if (Number.isSafeInteger(tx.slow_groups)) {
                pair('回包最长排队时间',dur(tx.queue_max_us));
                pair('单批回写最长耗时',dur(tx.write_max_us));
                pair('排队或回写超过 5 ms 的批次',count(tx.slow_groups));
            }
        }
        if (p.carrier) {
            pair('已监测的 XHTTP/2 连接',count(p.carrier.attached));
            pair('优选其他连接 / 总选择',usage(p.carrier.changed,p.carrier.choices));
            pair('无法采样，沿用原选择',count(p.carrier.unavailable));
            pair('选取连接时观察到的重传',count(p.carrier.observed_retransmissions));
        }
        if (p.h2_tail) {
            var tail=p.h2_tail;
            pair('HTTP/2 尾包辅助',tail.state==='armed'?'已启用':tail.state==='stopped'?'异常自动停用':'未启用');
            pair('符合辅助条件的连接',count(tail.matched));
            pair('辅助帧已确认 / 已发送',usage(tail.acked,tail.sent));
            pair('超时前观察到重传',count(tail.early_retransmissions));
            pair('因限频跳过',count(tail.limited));
        }
        pair('UDP 收队列峰值 / 容量',usage(p.udp_in_peak,p.udp_in_capacity));
        pair('UDP 发队列峰值 / 容量',usage(p.udp_out_peak,p.udp_out_capacity));
        pair('UDP 收满 / 发满',usage(p.udp_in_full,p.udp_out_full));
        pair('UDP 队列关闭或无效回包',count(p.udp_in_closed+p.udp_out_closed+p.udp_out_invalid));
        pair('TCP 累计接入 / 拒绝',usage(p.tcp_accepted,p.tcp_rejected));
        pair('握手 / 空闲 / 关闭超时',usage(p.half_open_expired,p.idle_expired)+' / '+count(p.closing_expired));
        pair('本机 TCP 桥接错误',count(p.bridge_errors));
        if (p.bridge_errors && p.bridge_details) {
            var bridge = p.bridge_details;
            pair('连接重置 / 管道断开',usage(bridge.reset,bridge.pipe));
            pair('拒绝连接 / 其他桥接错误',usage(bridge.refused,bridge.other));
        }
        pair('TUN 写入受阻次数',count(p.tun_backpressure));
        pair('TUN 待写峰值 / 满队列丢弃',usage(p.tun_pending_peak,p.tun_queue_full));
        pair('TUN 读 / 写错误',usage(p.tun_read_errors,p.tun_write_errors));
        pair('未处理的输入包',count(p.parse_rejects));
        if (p.parse_rejects && p.reject_details) {
            var rejected = p.reject_details;
            pair('短包或无效 IP / 其他协议',usage(rejected.ip,rejected.other));
            pair('分片 / UDP 格式异常',usage(rejected.fragment,rejected.udp));
            pair('TCP 格式异常 / SYN 未接入',usage(rejected.tcp,rejected.syn));
        }
        pair('等待 / 唤醒错误',usage(p.poll_errors,p.signal_errors));
    }

    // Use the installed binary's product field, not the upstream revision or the Web build.
    function renderProductVersion(raw) {
        var heading = document.querySelector('.page-content-head h1');
        if (!heading) return;
        var badge = heading.querySelector('#daed-product-version');
        var match = typeof raw === 'string' &&
            /^daed\s+rust-native\s+product\s+(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9][a-z0-9.-]{0,15})?)(?:\s|$)/i.exec(raw.trim());
        if (!match) {
            if (badge) badge.remove();
            return;
        }
        var version = 'v' + match[1];
        if (!badge) {
            badge = document.createElement('span');
            badge.id = 'daed-product-version';
            badge.title = T('Rust DAED 已安装版本', 'Installed Rust DAED version');
            heading.insertBefore(badge, heading.querySelector(':scope > .menu-favorite-star'));
        }
        if (badge.textContent !== version) badge.textContent = version;
    }

    var polling = false;
    function refreshTelemetry() {
        if(polling || document.hidden)return;
        polling=true;
        function render(d) {
            d=d||{};lastTelemetry=d;
            renderProductVersion(d.version);
            var tag=ds('ds-live'), pf=d.pf||{}, ok=d.status==='running'||d.status==='observe';
            var labels=hostEn?{running:'Running',observe:'Observe',standby:'Standby',starting:'Starting',stopping:'Stopping',
                stopped:'Stopped',degraded:'Degraded',unknown:'Unknown'}:
                {running:'运行中',observe:'仅观察',standby:'已暂停',starting:'启动中',stopping:'停止中',
                stopped:'已停止',degraded:'接管异常',unknown:'状态未知'};
            var label=labels[d.status]||labels.unknown;
            ds('srv-dot').className='daed-dot'+(ok?' is-up':(['unknown','degraded','starting','stopping'].indexOf(d.status)>=0?' is-starting':''));
            ds('srv-label').textContent=label;
            var rss=(d.proc||{}).rss_mb, direct=pf.direct_table_entries;
            ds('srv-ram').textContent=ok && Number.isFinite(rss)?' · '+rss.toFixed(1)+' MiB':'';
            var v4=pf.direct_table==='daed_route4';
            ds('srv-rules').textContent=ok && pf.routes>0 && Number.isSafeInteger(direct) && direct>=0?
                (hostEn?((v4?' · IPv4 bypass ':' · PF table ')+direct.toLocaleString('en-US')):
                ((v4?' · IPv4 旁路 ':' · PF 地址表 ')+direct.toLocaleString('zh-CN')+' 条')):'';
            var statusLink=ds('srv-status-tag');
            statusLink.title=ds('srv-summary').textContent+(hostEn?
                (v4?'. Each entry is an IPv4 address or CIDR. Click to open Diagnostics.':'. PF table counts IPv4 and IPv6 prefixes. Click to open Diagnostics.'):
                ((v4?'。每条代表一个 IPv4 地址或网段，包含本机和自定义直连。':'。PF 表统计 IPv4 和 IPv6 的地址与网段。')+'查看体检与网卡'));
            statusLink.setAttribute('aria-label',statusLink.title);
            tag.textContent=ok?(d.trial_pending?T('试运行 · ','Trial · '):T('生效中 · ','Active · '))+(scopeText(d.scope)||T('待核对','Pending')):label;
            tag.classList.toggle('ds-uncertain',!ok||!!d.trial_pending);
            if (Array.isArray(d.nics)) {
                reportLan = d.nics.filter(function(n) { return n && n.device; });
                renderNicsTable(d.nics);
            }
            renderLanSummary();
            renderPerformance(d);
            renderRoute(d);
            scopeControls();
        }
        apiGet('/api/daed/service/status').done(render).fail(function(){render({status:'unknown'});}).always(function(){polling=false;});
    }

    var diagNameEn = {
        'DAED 服务进程':'DAED Daemon Process',
        '控制通道':'Control Socket',
        '虚拟网卡':'TUN Interface',
        'PF 旁路与牵引':'PF Bypass & Redirection',
        '透明 DNS 劫持':'Transparent DNS Interception',
        'DAED DNS 出口':'DAED DNS Egress',
        '看门狗':'Watchdog',
        '本机 Unbound 协同':'Local Unbound Coordination',
        'WAN 状态健康':'WAN State Hygiene',
        '规则一致性自检':'Rule Consistency Audit',
        '终端加密 DNS 干扰':'Client DoH/DoT Bypass Check',
        '数据库热备':'Database Hot Backup'
    };

    function runDiagnostics() {
        loadUpgradeStatus();
        loadRuleLint();
        var tbody = document.getElementById('diag-tbody');
        tbody.innerHTML = '<tr><td colspan="3" class="text-muted"><i class="fa fa-spinner fa-spin"></i> ' +
            esc(T('正在核对服务、PF、DNS 与备份…','Checking daemon, PF, DNS, Unbound coordination and backups…')) + '</td></tr>';
        apiGet('/api/daed/service/diagnose').done(function(res) {
            var checks = (res && res.checks) || [];
            var countSpan = document.querySelector('#diag-heading span');
            if (countSpan && checks.length) {
                countSpan.textContent = hostEn ? (' · ' + checks.length + ' Checks') : (' · ' + checks.length + ' 项体检');
            }
            if (!checks.length) { tbody.innerHTML='<tr><td colspan="3">' + esc(T('未读取到体检结果','No diagnostic checks returned')) + '</td></tr>'; return; }
            tbody.innerHTML = checks.map(function(c) {
                var badge = '<span class="daed-badge daed-badge-err">' + T('异常','Error') + '</span>';
                if (c.status === 'pass') badge = '<span class="daed-badge daed-badge-ok">' + T('正常','OK') + '</span>';
                if (c.status === 'warn') badge = '<span class="daed-badge daed-badge-warn">' + T('注意','Warn') + '</span>';
                if (c.status === 'idle') badge = '<span class="daed-badge text-muted">' + T('空闲','Idle') + '</span>';
                var title = hostEn ? (diagNameEn[c.name] || c.name) : c.name;
                return '<tr><td><b>' + esc(title) + '</b></td><td>' + badge + '</td><td>' + esc(c.detail) + '</td></tr>';
            }).join('');
            if (res && res.nics) renderNicsTable(res.nics);
        }).fail(function(){tbody.innerHTML='<tr><td colspan="3">' + esc(T('体检请求失败，状态未知','Diagnostic request failed')) + '</td></tr>';});
    }

    function loadMigratePreview(manual) {
        if (migrateBusy) return;
        var panel = ds('dm-panel'), badge = ds('dm-badge'), summary = ds('dm-summary'), applyBtn = ds('dm-apply');
        if (!panel) return;
        if (manual) {
            panel.hidden = false;
            badge.className = 'dm-badge';
            badge.textContent = T('检测中','Checking');
            summary.className = 'dm-body';
            summary.textContent = T('正在扫描 daed.db 配置中的 Linux 接口名…','Scanning daed.db configs for Linux interface names…');
            applyBtn.hidden = true;
        }
        apiGet('/api/daed/service/migratePreview').done(function(res) {
            if (!res || (res.status !== 'ok' && res.status !== 'migrated')) {
                if (manual) {
                    badge.className = 'dm-badge dm-warn';
                    badge.textContent = res && res.status === 'no_db' ? T('未初始化','No DB') : T('未确认','Unverified');
                    summary.className = 'dm-body dm-warn';
                    summary.textContent = (res && (res.error || res.reason)) || T('未能读取配置库状态，请确认服务已初始化。','Could not inspect daed.db yet.');
                }
                return;
            }
            var items = Array.isArray(res.items) ? res.items : [];
            var targetLan = Array.isArray(res.lan_devices) && res.lan_devices.length ? res.lan_devices.join(', ') : 'lan';
            if (res.changed && items.length) {
                panel.hidden = false;
                badge.className = 'dm-badge dm-warn';
                badge.textContent = hostEn ? (items.length + ' to adapt') : ('待适配 ' + items.length + ' 份');
                var sampleIfaces = [];
                items.forEach(function(it) {
                    (it.changes || []).forEach(function(ch) {
                        (ch.from || []).forEach(function(n) { if (sampleIfaces.indexOf(n) < 0) sampleIfaces.push(n); });
                    });
                });
                summary.className = 'dm-body dm-warn';
                summary.textContent = hostEn
                    ? ('Detected Linux NIC names (' + (sampleIfaces.join(', ') || 'eth*') + ') in ' + items.length + ' config(s). Click below to map them cleanly to OPNsense (' + targetLan + ') without touching nodes or routing rules.')
                    : ('检测到 ' + items.length + ' 份配置含有 Linux 网卡名（' + (sampleIfaces.join(', ') || 'eth*') + '），可一键无损映射为当前 OPNsense 接口（' + targetLan + '），节点与分流规则完全保留。');
                applyBtn.hidden = false;
                applyBtn.disabled = false;
            } else if (manual) {
                panel.hidden = false;
                badge.className = 'dm-badge dm-good';
                badge.textContent = T('已适配 FreeBSD','FreeBSD Ready');
                summary.className = 'dm-body dm-ok';
                summary.textContent = hostEn
                    ? ('Checked daed.db configs: no Linux NIC names remain (target LAN: ' + targetLan + ').')
                    : ('已检查 daed.db 全部配置：均已适配 OPNsense FreeBSD 接口（' + targetLan + '），无需迁移。');
                applyBtn.hidden = true;
            } else {
                panel.hidden = true;
            }
        }).fail(function() {
            if (manual) {
                badge.className = 'dm-badge dm-warn';
                badge.textContent = T('请求失败','Failed');
                summary.className = 'dm-body dm-warn';
                summary.textContent = T('连接失败，未能检查配置迁移状态。','Connection failed while checking config migration.');
            }
        });
    }

    function applyMigration() {
        if (migrateBusy) return;
        migrateBusy = true;
        var applyBtn = ds('dm-apply'), summary = ds('dm-summary'), badge = ds('dm-badge');
        applyBtn.disabled = true;
        summary.textContent = T('正在备份 daed.db 并重写接口字段…','Backing up daed.db and adapting interface bindings…');
        apiPost('/api/daed/service/migrateApply').done(function(res) {
            if (!res || (res.status !== 'migrated' && res.status !== 'ok')) {
                summary.className = 'dm-body dm-warn';
                summary.textContent = (res && (res.error || res.reason)) || T('迁移未完成，数据库保持原状。','Migration did not complete; database left untouched.');
                applyBtn.disabled = false;
                return;
            }
            badge.className = 'dm-badge dm-good';
            badge.textContent = T('迁移完成','Migrated');
            summary.className = 'dm-body dm-ok';
            var count = Array.isArray(res.items) ? res.items.length : 0;
            summary.textContent = hostEn
                ? ('Adapted ' + count + ' config(s) to OPNsense interfaces with automatic SQLite backup. Running DAED has been reloaded.')
                : ('已自动备份数据库并完成 ' + count + ' 份配置的接口迁移，运行中的服务已自动重载。');
            applyBtn.hidden = true;
            showToast(T('Linux 配置接口迁移已完成','Linux config interfaces adapted to OPNsense'));
        }).fail(function() {
            summary.className = 'dm-body dm-warn';
            summary.textContent = T('迁移请求失败，请检查服务日志。','Migration request failed.');
            applyBtn.disabled = false;
        }).always(function() { migrateBusy = false; });
    }

    function renderUpgradePanel(res) {
        var badge = ds('du-badge'), msg = ds('du-msg'), startBtn = ds('du-start'), revBtn = ds('du-revert'), input = ds('du-pkg-path');
        if (!badge || !res || !res.status) return;
        lastUpgrade = res;
        clearInterval(upgradeTick);
        var backups = Array.isArray(res.backups) ? res.backups : [];
        var sel = ds('du-backup-select');
        if (sel) {
            var prevVal = sel.value;
            sel.textContent = '';
            if (backups.length) {
                backups.forEach(function(b) {
                    var fn = b.filename || b.name || '';
                    if (!fn) return;
                    var opt = document.createElement('option');
                    opt.value = fn;
                    var verLabel = b.version ? ('v' + b.version + ' · ') : '';
                    var timeLabel = b.mtime ? (' · ' + routeTime(b.mtime)) : '';
                    opt.textContent = verLabel + fn + timeLabel;
                    sel.appendChild(opt);
                });
                var recFn = (res.recommended_rollback && res.recommended_rollback.filename) || '';
                if (prevVal && Array.from(sel.options).some(function(o){return o.value===prevVal;})) sel.value = prevVal;
                else if (recFn && Array.from(sel.options).some(function(o){return o.value===recFn;})) sel.value = recFn;
            } else {
                var emptyOpt = document.createElement('option');
                emptyOpt.value = '';
                emptyOpt.textContent = T('暂无已归档历史版本', 'No archived rollback packages yet');
                sel.appendChild(emptyOpt);
            }
            sel.disabled = upgradeBusy || !!upgradeTicket || backups.length === 0;
        }
        var pend = (res.pending && typeof res.pending === 'object') ? res.pending : (res.status === 'pending' && res.id ? res : null);
        if (res.status === 'pending' && pend && pend.id) {
            upgradeTicket = pend.id;
            input.disabled = true;
            if (ds('du-upload-btn')) ds('du-upload-btn').disabled = true;
            if (ds('du-check-btn')) ds('du-check-btn').disabled = true;
            if (sel) sel.disabled = true;
            startBtn.disabled = upgradeBusy;
            startBtn.textContent = T('确认留用新版本','Confirm Upgrade');
            revBtn.disabled = upgradeBusy;
            revBtn.textContent = T('立即撤回并回滚','Revert Trial Now');
            var fromVer = pend.from_version || '?';
            var toVer = pend.to_version || '?';
            var deadline = Date.now() + Math.max(0, Number(pend.remaining || 0)) * 1000;
            function tick() {
                var left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
                badge.className = 'du-badge du-warn';
                badge.textContent = hostEn ? ('Trial · ' + left + 's') : ('试运行 · ' + left + ' 秒');
                msg.className = 'du-status du-warn';
                msg.textContent = hostEn
                    ? ('Candidate v' + toVer + ' (from v' + fromVer + ') is live. Confirm within ' + left + 's or watchdog will automatically roll back.')
                    : ('候选版本 v' + toVer + '（原 v' + fromVer + '）正在试运行。请在 ' + left + ' 秒内验证代理并点击确认留用，超时将自动无损回滚。');
                if (!left) { clearInterval(upgradeTick); setTimeout(loadUpgradeStatus, 1200); }
            }
            upgradeTick = setInterval(tick, 1000);
            tick();
            return;
        }
        upgradeTicket = '';
        input.disabled = upgradeBusy;
        if (ds('du-upload-btn')) ds('du-upload-btn').disabled = upgradeBusy;
        if (ds('du-check-btn')) ds('du-check-btn').disabled = upgradeBusy;
        startBtn.disabled = upgradeBusy;
        startBtn.textContent = T('预检并试装 (180s)','Preflight & Trial (180s)');
        revBtn.textContent = backups.length > 1 ? T('回退选中版本','Rollback Selected') : T('回退上一版本','Rollback Previous');
        revBtn.disabled = upgradeBusy || backups.length === 0;
        if (backups.length > 0) {
            var rec = (res.recommended_rollback && res.recommended_rollback.filename) || backups[0].filename || backups[0].name || '';
            badge.className = 'du-badge du-good';
            badge.textContent = hostEn ? ('Rollback Ready (' + backups.length + ')') : ('已归档 ' + backups.length + ' 份');
            msg.className = 'du-status';
            msg.textContent = hostEn
                ? ('Installed v' + (res.installed_version || '—') + '. Latest rollback archive: ' + rec + ' (preserves current daed.db).')
                : ('当前版本 v' + (res.installed_version || '—') + '，最近回退归档：' + rec + '（回退时完整保留当前 daed.db）。');
        } else {
            badge.className = 'du-badge';
            badge.textContent = T('就绪','Ready');
            msg.className = 'du-status';
            msg.textContent = T('支持浏览器直传、HTTPS 在线检查或本机路径预检试装（180 秒确认窗口），回退时完整保留当前 daed.db 配置。',
                'Upload a .pkg, check HTTPS releases, or enter a local path for a 180s protected trial while preserving daed.db.');
        }
    }

    function loadUpgradeStatus() {
        apiGet('/api/daed/service/upgradeStatus').done(function(res) {
            if (res && res.status) renderUpgradePanel(res);
        });
    }

    function handleUpgradeStartOrConfirm() {
        if (upgradeBusy) return;
        var msg = ds('du-msg');
        if (upgradeTicket) {
            upgradeBusy = true;
            ds('du-start').disabled = true;
            apiPost('/api/daed/service/upgradeConfirm', {id: upgradeTicket}).done(function(res) {
                if (res && res.status === 'confirmed') {
                    clearInterval(upgradeTick);
                    upgradeTicket = '';
                    msg.className = 'du-status du-ok';
                    msg.textContent = hostEn
                        ? ('Upgrade to v' + (res.version || '') + ' confirmed.')
                        : ('新版本 v' + (res.version || '') + ' 已确认留用。');
                    showToast(T('升级已确认留用','Upgrade confirmed'));
                    refreshTelemetry();
                } else {
                    msg.className = 'du-status du-err';
                    msg.textContent = (res && (res.error || res.reason)) || T('确认失败，请刷新状态。','Confirm failed; refresh status.');
                }
            }).fail(function() {
                msg.className = 'du-status du-err';
                msg.textContent = T('确认请求失败，请检查连接。','Confirm request failed.');
            }).always(function() { upgradeBusy = false; loadUpgradeStatus(); });
            return;
        }
        var pkgPath = (ds('du-pkg-path').value || '').trim();
        if (!pkgPath) {
            msg.className = 'du-status du-warn';
            msg.textContent = T('请先输入路由器本机上的离线 .pkg 文件路径（如 /tmp/os-daed-3.11.0.pkg）。',
                'Enter the local .pkg path on this router first (e.g. /tmp/os-daed-3.11.0.pkg).');
            ds('du-pkg-path').focus();
            return;
        }
        upgradeBusy = true;
        ds('du-start').disabled = true;
        ds('du-revert').disabled = true;
        msg.className = 'du-status du-warn';
        msg.textContent = T('正在校验包清单 SHA-256、归档当前版本并启动 180 秒受保护试装…',
            'Verifying package SHA-256, archiving current package & DB, and starting 180s protected trial…');
        apiPost('/api/daed/service/upgradeTrial', {pkg_path: pkgPath, timeout: 180}).done(function(res) {
            if (res && res.status === 'pending') {
                showToast(T('试装已就绪，请在 180 秒内确认','Trial upgrade active; confirm within 180s'));
                renderUpgradePanel(res);
                refreshTelemetry();
            } else {
                msg.className = 'du-status du-err';
                msg.textContent = (res && (res.error || res.reason)) || T('试装未通过就绪核验，已保留或恢复原版本。','Trial preflight/readiness failed; previous version kept.');
                showToast(msg.textContent, true);
            }
        }).fail(function() {
            msg.className = 'du-status du-err';
            msg.textContent = T('试装请求中断，若超时未确认守护进程将自动回滚。','Trial request interrupted; watchdog will roll back on timeout.');
        }).always(function() { upgradeBusy = false; loadUpgradeStatus(); });
    }

    function handleUpgradeRevert() {
        if (upgradeBusy) return;
        var isTrial = !!upgradeTicket;
        var chosenArchive = (!isTrial && ds('du-backup-select')) ? ds('du-backup-select').value : '';
        if (!isTrial) {
            var ask = hostEn
                ? ('Roll back to ' + (chosenArchive || 'the previous archived package') + '? Your current daed.db nodes and rules will be preserved.')
                : ('确定无损回退到 ' + (chosenArchive || '上一归档版本') + ' 吗？当前 daed.db 节点与规则将完整保留。');
            if (!window.confirm(ask)) return;
        }
        upgradeBusy = true;
        ds('du-revert').disabled = true;
        var msg = ds('du-msg');
        msg.className = 'du-status du-warn';
        msg.textContent = T('正在回退到上一版本并核对服务就绪…','Rolling back to previous package and verifying readiness…');
        var revPayload = isTrial ? {target: upgradeTicket} : (chosenArchive ? {target: chosenArchive} : {});
        apiPost('/api/daed/service/upgradeRevert', revPayload).done(function(res) {
            if (res && (res.status === 'rolled_back' || res.status === 'restored')) {
                clearInterval(upgradeTick);
                upgradeTicket = '';
                msg.className = 'du-status du-ok';
                msg.textContent = hostEn
                    ? ('Restored v' + (res.restored_version || '') + ' cleanly with daed.db preserved.')
                    : ('已无损回退至 v' + (res.restored_version || '') + '，daed.db 配置完整保留。');
                showToast(msg.textContent);
                refreshTelemetry();
            } else {
                msg.className = 'du-status du-err';
                msg.textContent = (res && (res.error || res.reason)) || T('回退未完成，请检查备份与体检状态。','Rollback did not complete; check diagnostics.');
            }
        }).fail(function() {
            msg.className = 'du-status du-err';
            msg.textContent = T('回退请求失败，请重试。','Rollback request failed.');
        }).always(function() { upgradeBusy = false; loadUpgradeStatus(); });
    }

    function handleUpgradeUpload(file) {
        if (!file || upgradeBusy || upgradeTicket) return;
        var msg = ds('du-msg');
        if (!/^os-daed-[0-9A-Za-z._+,-]+\.pkg$/.test(file.name)) {
            msg.className = 'du-status du-err';
            msg.textContent = T('文件名必须符合 os-daed-<版本号>.pkg 格式。', 'Filename must match os-daed-<version>.pkg.');
            return;
        }
        upgradeBusy = true;
        ds('du-upload-btn').disabled = true;
        ds('du-start').disabled = true;
        msg.className = 'du-status du-warn';
        msg.textContent = hostEn
            ? ('Uploading ' + file.name + ' and running SHA-256 package verification…')
            : ('正在上传 ' + file.name + ' 并执行逐文件 SHA-256 验签…');
        var fd = new FormData();
        fd.append('pkg', file, file.name);
        $.ajax({
            url: '/api/daed/service/upgradeUpload',
            type: 'POST',
            data: fd,
            processData: false,
            contentType: false,
            dataType: 'json'
        }).done(function(res) {
            if (res && res.status === 'ok' && res.pkg_path) {
                ds('du-pkg-path').value = res.pkg_path;
                msg.className = 'du-status du-ok';
                msg.textContent = hostEn
                    ? ('Uploaded & verified v' + (res.version || '?') + ' (' + (res.files || 0) + ' files, SHA-256 OK). Click "Preflight & Trial (180s)" to install safely.')
                    : ('已上传并验签通过 v' + (res.version || '?') + '（' + (res.files || 0) + ' 个文件 SHA-256 全部一致），可直接点击「预检并试装 (180s)」。');
                showToast(T('安装包上传验签通过','Package uploaded and verified'));
            } else {
                msg.className = 'du-status du-err';
                msg.textContent = (res && (res.error || res.reason)) || T('上传或验签失败，已自动清理暂存文件。','Upload or SHA-256 verification failed.');
                showToast(msg.textContent, true);
            }
        }).fail(function() {
            msg.className = 'du-status du-err';
            msg.textContent = T('上传请求失败，请检查文件体积与网络连接。','Upload request failed.');
        }).always(function() {
            upgradeBusy = false;
            if (ds('du-file-input')) ds('du-file-input').value = '';
            loadUpgradeStatus();
        });
    }

    function handleUpgradeCheck() {
        if (upgradeBusy || upgradeTicket) return;
        var box = ds('du-remote-box'), txt = ds('du-remote-text'), fetchBtn = ds('du-fetch-btn');
        var sourceUrl = (ds('du-source-url').value || '').trim();
        upgradeBusy = true;
        ds('du-check-btn').disabled = true;
        box.hidden = false;
        box.className = 'du-remote';
        txt.textContent = T('正在通过 HTTPS 检查最新版本…','Checking remote HTTPS source for updates…');
        fetchBtn.hidden = true;
        remoteUpdateInfo = null;
        apiPost('/api/daed/service/upgradeCheck', sourceUrl ? {source_url: sourceUrl} : {}).done(function(res) {
            if (!res || (res.status !== 'ok' && res.status !== 'no_pkg_asset')) {
                txt.textContent = (res && (res.error || res.reason)) || T('无法读取远程更新源，请检查网络或 HTTPS 地址。','Failed to query remote update source.');
                return;
            }
            if (res.status === 'no_pkg_asset') {
                txt.textContent = hostEn
                    ? ('Latest release v' + (res.latest_version || '?') + ' has no attached .pkg asset yet.')
                    : ('最新 Release v' + (res.latest_version || '?') + ' 暂未附带 .pkg 资产，请上传本地包或使用静态软件源。');
                return;
            }
            if (!res.update_available) {
                box.className = 'du-remote du-remote-ok';
                txt.textContent = hostEn
                    ? ('Already up to date (installed v' + (res.installed_version || '?') + ', latest v' + (res.latest_version || '?') + ').')
                    : ('当前已是最新版本（已装 v' + (res.installed_version || '?') + '，远端最新 v' + (res.latest_version || '?') + '）。');
                return;
            }
            remoteUpdateInfo = res;
            var shaHint = res.expected_sha256 ? (' · SHA-256 ' + res.expected_sha256.slice(0, 12)) : '';
            txt.textContent = hostEn
                ? ('New version available: v' + res.latest_version + ' (' + res.filename + shaHint + ')')
                : ('发现新版本 v' + res.latest_version + '（' + res.filename + shaHint + '）');
            fetchBtn.hidden = false;
            fetchBtn.disabled = false;
        }).fail(function() {
            txt.textContent = T('检查更新请求失败，请确认路由器可访问 HTTPS 源。','Update check request failed.');
        }).always(function() {
            upgradeBusy = false;
            ds('du-check-btn').disabled = false;
        });
    }

    function handleUpgradeFetch() {
        if (upgradeBusy || upgradeTicket || !remoteUpdateInfo || !remoteUpdateInfo.download_url) return;
        var box = ds('du-remote-box'), txt = ds('du-remote-text'), fetchBtn = ds('du-fetch-btn'), msg = ds('du-msg');
        upgradeBusy = true;
        fetchBtn.disabled = true;
        ds('du-check-btn').disabled = true;
        txt.textContent = T('正在下载远程 .pkg 并核对 SHA-256 摘要…','Downloading remote .pkg and verifying SHA-256…');
        apiPost('/api/daed/service/upgradeFetch', {
            download_url: remoteUpdateInfo.download_url,
            expected_sha256: remoteUpdateInfo.expected_sha256 || ''
        }).done(function(res) {
            if (res && res.status === 'ok' && res.pkg_path) {
                ds('du-pkg-path').value = res.pkg_path;
                box.className = 'du-remote du-remote-ok';
                txt.textContent = hostEn
                    ? ('Downloaded & verified v' + (res.version || '?') + ' -> ' + res.pkg_path)
                    : ('已下载并验签通过 v' + (res.version || '?') + '，已自动填入暂存路径。');
                fetchBtn.hidden = true;
                msg.className = 'du-status du-ok';
                msg.textContent = hostEn
                    ? ('Remote package v' + (res.version || '?') + ' is verified and staged. Click "Preflight & Trial (180s)" to upgrade safely.')
                    : ('远端包 v' + (res.version || '?') + ' 验签通过并已暂存，可直接点击「预检并试装 (180s)」。');
                showToast(T('远端安装包下载验签完成','Remote package downloaded and verified'));
            } else {
                txt.textContent = (res && (res.error || res.reason)) || T('下载或 SHA-256 校验失败，已丢弃文件。','Download or SHA-256 verification failed.');
                fetchBtn.disabled = false;
            }
        }).fail(function() {
            txt.textContent = T('下载请求失败，请检查网络连接。','Download request failed.');
            fetchBtn.disabled = false;
        }).always(function() {
            upgradeBusy = false;
            ds('du-check-btn').disabled = false;
        });
    }

    function parseListEntries(val) {
        return String(val || '').trim().split(/[,;\s]+/).filter(Boolean);
    }

    function listContainsIp(val, ip) {
        var list = parseListEntries(val);
        return list.indexOf(ip) >= 0 || list.indexOf(ip + '/32') >= 0;
    }

    function toggleIpInInput(inputId, ip) {
        var el = ds(inputId);
        if (!el || el.disabled) return;
        var list = parseListEntries(el.value);
        var cidr = ip + '/32';
        var exists = list.indexOf(ip) >= 0 || list.indexOf(cidr) >= 0;
        var next = exists
            ? list.filter(function(item) { return item !== ip && item !== cidr; })
            : list.concat([cidr]);
        el.value = next.join(', ');
        renderLanHosts();
        scopePreview();
    }

    function renderLanHosts() {
        var box = ds('ds-hosts-list'), warnBox = ds('ds-self-warn'), warnText = ds('ds-self-text');
        if (!box) return;
        var q = (ds('ds-host-filter') ? ds('ds-host-filter').value : '').trim().toLowerCase();
        var incVal = ds('f-include-sources').value;
        var excVal = ds('f-exclude-sources').value;
        var selfAtRisk = !!currentClientIp && !listContainsIp(excVal, currentClientIp) &&
            (scopeMode === 'lan' || (scopeMode === 'selected' && listContainsIp(incVal, currentClientIp)));
        if (warnBox && warnText) {
            warnBox.hidden = !selfAtRisk;
            if (selfAtRisk) {
                warnText.textContent = hostEn
                    ? ('Current admin client (' + currentClientIp + ') is not excluded yet. Exclude it first so trials never disrupt your management session.')
                    : ('当前访问本页面的管理端（' + currentClientIp + '）尚未排除，建议先一键排除，确保试运行期间不断开管理通道。');
            }
        }
        if (!hostsLoaded) return;
        var items = lanHostsCache.filter(function(h) {
            if (!q) return true;
            return (h.hostname || '').toLowerCase().indexOf(q) >= 0 ||
                (h.ip || '').toLowerCase().indexOf(q) >= 0 ||
                (h.mac || '').toLowerCase().indexOf(q) >= 0;
        });
        box.textContent = '';
        if (!items.length) {
            var empty = document.createElement('span');
            empty.className = 'ds-note';
            empty.textContent = lanHostsCache.length
                ? T('没有匹配当前搜索词的局域网设备。', 'No LAN hosts match your filter.')
                : T('暂未发现局域网活跃 IPv4 设备，可随时点击刷新。', 'No active LAN IPv4 hosts discovered yet.');
            box.appendChild(empty);
            return;
        }
        items.slice(0, 64).forEach(function(h) {
            var inExc = listContainsIp(excVal, h.ip);
            var inInc = scopeMode === 'selected' && listContainsIp(incVal, h.ip);
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'dh-chip' + (inExc ? ' dh-exc' : (inInc ? ' dh-inc' : '')) + (h.is_current_client ? ' dh-self' : '');
            btn.dataset.hostIp = h.ip;
            var primary = document.createElement('span');
            primary.textContent = h.hostname || h.ip;
            btn.appendChild(primary);
            if (h.hostname) {
                var sub = document.createElement('small');
                sub.textContent = h.ip;
                btn.appendChild(sub);
            }
            if (h.is_current_client) {
                var selfTag = document.createElement('span');
                selfTag.className = 'dh-tag';
                selfTag.textContent = T('本机', 'This Device');
                btn.appendChild(selfTag);
            }
            if (inExc) {
                var excTag = document.createElement('span');
                excTag.className = 'dh-tag';
                excTag.textContent = T('已排除', 'Excluded');
                btn.appendChild(excTag);
            } else if (inInc) {
                var incTag = document.createElement('span');
                incTag.className = 'dh-tag';
                incTag.textContent = T('已指定', 'Included');
                btn.appendChild(incTag);
            }
            btn.title = scopeMode === 'selected'
                ? T('点击切换「指定设备」，按住 Shift 点击切换「排除名单」', 'Click to toggle Included; Shift+Click to toggle Excluded')
                : T('点击加入或移出「排除名单」', 'Click to add/remove from Excluded hosts');
            btn.addEventListener('click', function(ev) {
                if (scopeMode === 'selected' && !ev.shiftKey && !h.is_current_client) {
                    toggleIpInInput('f-include-sources', h.ip);
                } else if (scopeMode !== 'observe') {
                    toggleIpInInput('f-exclude-sources', h.ip);
                } else {
                    showToast(T('请先切换到「指定设备」或「全部 LAN」模式再点选设备。', 'Switch to Selected Hosts or All LAN first to pick devices.'));
                }
            });
            box.appendChild(btn);
        });
    }

    function loadLanHosts() {
        var box = ds('ds-hosts-list');
        if (!box) return;
        apiGet('/api/daed/service/lanHosts').done(function(res) {
            hostsLoaded = true;
            if (res && res.status === 'ok' && Array.isArray(res.hosts)) {
                lanHostsCache = res.hosts;
                currentClientIp = res.current_client_ip || '';
            } else {
                lanHostsCache = [];
            }
            renderLanHosts();
        }).fail(function() {
            hostsLoaded = true;
            lanHostsCache = [];
            renderLanHosts();
        });
    }

    function updateOnboarding() {
        var card = ds('daed-onboard');
        if (!card) return;
        var dismissed = false;
        try { dismissed = window.localStorage.getItem('daed_onboard_dismissed') === '1'; } catch (e) {}
        var isNew = scopeMode === 'observe' || (lastTelemetry && lastTelemetry.status === 'standby');
        card.hidden = dismissed || !isNew;
    }

    hostTabs.forEach(function(tab, index) {
        tab.addEventListener('click', function(e) {
            e.preventDefault();
            activateTab(tab.dataset.daedTab);
        });
        tab.addEventListener('keydown', function(e) {
            var n = hostTabs.length;
            var next = {ArrowRight: (index+1)%n, ArrowLeft: (index+n-1)%n, Home: 0, End: n-1}[e.key];
            if (e.key === ' ') {
                e.preventDefault();
                activateTab(tab.dataset.daedTab);
                return;
            }
            if (typeof next !== 'number') return;
            e.preventDefault();
            hostTabs[next].focus({preventScroll:true});
            activateTab(hostTabs[next].dataset.daedTab);
        });
    });

    document.getElementById('btn-save-apply').addEventListener('click', function() {
        var btn = this;
        var msg = document.getElementById('save-status-msg');
        if(!settingsReady||scopeTicket||scopeBusy||scopeDirty())return;
        scopeBusy=true;scopeControls();
        msg.textContent = '正在保存并核对运行状态…';
        var payload = {
            daed: {
                general: {
                    enabled: document.getElementById('f-enabled').checked ? '1' : '0',
                    listen_addr: document.getElementById('f-listen-addr').value,
                    listen_port: document.getElementById('f-listen-port').value,
                    lan_interfaces: Array.from(selectedIfaces).join(','),
                    bypass_mode: document.getElementById('f-bypass-mode').value,
                    route_auto: !ds('dr-options').hidden && ds('f-route-auto').checked ? '1' : '0',
                    route_keep: normalizedList(ds('f-route-keep').value),
                    dns_hijack: document.getElementById('f-dns-hijack').checked ? '1' : '0',
                    ipv6_proxy: document.getElementById('f-ipv6-proxy').checked ? '1' : '0',
                    tun_mtu: document.getElementById('f-tun-mtu').value,
                    disable_lan_lro: document.getElementById('f-disable-lro').checked ? '1' : '0',
                    extra_direct_cidrs: document.getElementById('f-extra-direct').value
                }
            }
        };
        apiPost('/api/daed/settings/set', payload).done(function(res) {
            if (res && res.result === 'saved') {
                apiPost('/api/daed/service/reconfigure').done(function(result) {
                    if(!result || result.status!=='ok'){
                        msg.textContent='已保存，生效未确认';showToast('运行状态核对失败，请检查上方状态。',true);refreshTelemetry();return;
                    }
                    generalDirty=false;
                    msg.textContent = '已保存并生效';
                    showToast('通用设置已生效，运行状态核对通过');
                    refreshTelemetry();
                }).fail(function() {
                    msg.textContent = '应用失败';
                    showToast('应用服务失败，请检查日志', true);
                }).always(function() { scopeBusy=false;scopeControls(); });
            } else {
                msg.textContent = '校验失败';
                showToast('保存校验失败：' + JSON.stringify(res && res.validations || res), true);
                scopeBusy=false;scopeControls();
            }
        }).fail(function() {
            msg.textContent = '请求失败';
            showToast('保存请求失败', true);
            scopeBusy=false;scopeControls();
        });
    });

    function runServiceAction(btn, url, pendingText, okText, reloadFrame) {
        if (btn.disabled || serviceBusy) return;
        serviceBusy=true;
        scopeControls();
        showToast(pendingText);
        apiPost(url).done(function(result) {
            if(!result||result.status!=='ok'){
                showToast('操作未通过运行状态核对，请检查服务。',true);refreshTelemetry();return;
            }
            showToast(okText);
            refreshTelemetry();
            if (reloadFrame) {
                setTimeout(function() {
                    var frame = document.getElementById('daed-console-frame');
                    if (frame && frame.src && !frame.hidden) frame.src = frame.src;
                    refreshTelemetry();
                }, 800);
            }
        }).fail(function() {
            showToast('操作请求失败，请检查服务日志', true);
            refreshTelemetry();
        }).always(function() {
            serviceBusy=false;
            scopeControls();
        });
    }

    ds('srv-status-tag').addEventListener('click',function() {
        activateTab('diagnose');
        ds('daed-tab-diagnose').focus();
    });
    document.getElementById('btn-reload-cfg').addEventListener('click', loadSettings);
    document.getElementById('btn-start').addEventListener('click', function() {
        runServiceAction(this, '/api/daed/service/start', '正在启动 Rust DAED...', '已启动', true);
    });
    var stopDialog=ds('daed-stop-dialog');
    function confirmStop() {
        runServiceAction(ds('btn-stop'), '/api/daed/service/stop', '正在停止并交回原有网关…', '已停止', false);
    }
    ds('btn-stop').addEventListener('click', function() {
        if (typeof stopDialog.showModal !== 'function') {
            if (window.confirm(ds('daed-stop-heading').textContent+' '+ds('daed-stop-note').textContent)) confirmStop();
            return;
        }
        stopDialog.classList.toggle('ds-dark',isOpnsenseDark());
        stopDialog.showModal();
    });
    ds('daed-stop-cancel').addEventListener('click',function(){ stopDialog.close(); });
    ds('daed-stop-confirm').addEventListener('click',function(){
        stopDialog.close();
        confirmStop();
    });
    document.getElementById('btn-reload').addEventListener('click', function() {
        runServiceAction(this, '/api/daed/service/reload', T('正在重载配置...','Reloading configuration...'), T('热重载完成','Reloaded'), false);
    });
    var lastTraceRes = null;
    function renderTraceResult(res) {
        var box = ds('dt-verdict'), grid = ds('dt-grid');
        if (!box || !grid) return;
        if (!res || res.status !== 'ok') {
            box.hidden = false;
            grid.hidden = true;
            box.className = 'dt-verdict dt-err';
            box.textContent = (res && res.error) || T('追踪失败，请检查域名或 IPv4 格式。', 'Trace failed. Please verify the domain or IPv4 address.');
            return;
        }
        lastTraceRes = res;
        box.hidden = false;
        grid.hidden = false;
        var v = res.verdict, vt = res.verdict_target || '-';
        if (v === 'bypass_by_scope') {
            box.className = 'dt-verdict dt-warn';
            box.textContent = hostEn
                ? ('Verdict: Client is outside DAED interception (' + (res.scope && res.scope.reason || 'scope') + ') → falls back to OPNsense gateway.')
                : ('综合结论：该客户端未被 DAED 接管（' + (res.scope && res.scope.reason || '接管范围') + '），流量直接走 OPNsense 原网关。');
        } else if (v === 'pf_kernel_direct') {
            box.className = 'dt-verdict dt-ok';
            box.textContent = hostEn
                ? ('Verdict: Matched PF kernel bypass table <' + (res.pf && res.pf.table || 'daed_direct') + '> → direct at kernel layer (never enters TUN).')
                : ('综合结论：命中 PF 内核旁路表 <' + (res.pf && res.pf.table || 'daed_direct') + '>，数据包在内核层直接直连，不进入 TUN。');
        } else if (v === 'daed_rule') {
            box.className = 'dt-verdict dt-ok';
            var mismatchNote = (res.dns && res.dns.host_dns_mismatch)
                ? (hostEn
                    ? ' (Note: router local resolver returned a CN IP, but managed clients under DNS hijack resolve overseas via ' + (res.dns.upstream || 'overseas DNS') + ' and bypass <daed_route4>)'
                    : '（注：宿主机本地缓存返回大陆 IP，但受管设备在透明 DNS 劫持下将经 ' + (res.dns.upstream || '海外上游') + ' 解析海外 IP，自动绕开 <daed_route4> 进入 TUN）')
                : '';
            box.textContent = hostEn
                ? ('Verdict: Enters TUN → matched DAED routing rule (line ' + (res.route && res.route.rule_line || 0) + ') → outbound "' + vt + '".' + mismatchNote)
                : ('综合结论：进入 DAED TUN → 命中路由规则（第 ' + (res.route && res.route.rule_line || 0) + ' 行）→ 最终出口「' + vt + '」。' + mismatchNote);
        } else {
            box.className = 'dt-verdict dt-warn';
            box.textContent = T('综合结论：未能完全判定最终出口，请检查 DAED 路由配置。', 'Verdict: Unable to determine final outbound; inspect DAED routing rules.');
        }

        var sc = res.scope || {}, dn = res.dns || {}, pf = res.pf || {}, rt = res.route || {};
        var scVal = sc.intercepted ? T('已纳入接管', 'Intercepted') : T('未接管 / 排除', 'Bypassed / Excluded');
        var scSub = (sc.client_ip ? (sc.client_ip + ' · ') : T('模拟受管设备 · ', 'Simulated host · ')) + (sc.mode || '-') + ' (' + (sc.reason || '-') + ')';
        var ips = Array.isArray(dn.resolved_ips) ? dn.resolved_ips : [];
        var upKindTag = dn.upstream_kind === 'overseas' ? T(' (海外)', ' (overseas)') : (dn.upstream_kind === 'cn' ? T(' (国内)', ' (CN)') : '');
        var dnVal = dn.upstream ? (T('上游: ', 'Upstream: ') + dn.upstream + upKindTag) : (ips.length ? ips[0] : T('未解析到 A 记录', 'No IPv4 answer'));
        var dnSub = (ips.length ? (T('宿主机解析: ', 'Host IPv4: ') + ips.slice(0, 3).join(', ')) : T('无 A 记录', 'No A record')) +
            (dn.rule_summary ? (' · ' + dn.rule_summary) : '');
        var pfVal = dn.host_dns_mismatch
            ? T('受管设备经海外 DNS 绕开旁路 → 进 TUN', 'Overseas DNS avoids PF bypass → TUN')
            : (pf.all_bypassed ? T('内核直连旁路', 'Kernel Direct Bypass')
                : (pf.any_bypassed ? T('部分 IP 命中旁路', 'Partial PF Bypass') : T('未命中旁路 → 进 TUN', 'Not Bypassed → TUN')));
        var pfSub = '<' + (pf.table || 'daed_direct') + '> · ' +
            (Array.isArray(pf.ips) && pf.ips.length ? pf.ips.slice(0, 3).map(function(x) { return x.ip + (x.pf_bypass ? ' ✓' : ' ×'); }).join(', ') : '-');
        var rtVal = rt.matched ? (T('出口: ', 'Outbound: ') + rt.outbound) : T('未匹配', 'Unmatched');
        var rtSub = (rt.rule_line ? (T('第 ', 'Line ') + rt.rule_line + T(' 行 · ', ' · ')) : '') +
            (rt.rule_summary || rt.error || (res.proto + '/' + res.port));

        var steps = [
            [T('① 客户端接管判定', '1. Client Scope'), scVal, scSub],
            [T('② DNS 策略与解析', '2. DNS Policy & A Record'), dnVal, dnSub],
            [T('③ PF 内核直连旁路', '3. PF Kernel Bypass'), pfVal, pfSub],
            [T('④ DAED 路由规则', '4. DAED Routing Rule'), rtVal, rtSub]
        ];
        grid.innerHTML = steps.map(function(s) {
            return '<div class="dt-step"><strong>' + esc(s[0]) + '</strong><span class="dt-val">' + esc(s[1]) + '</span><span class="dt-sub">' + esc(s[2]) + '</span></div>';
        }).join('');
    }

    function handleRouteTrace() {
        var target = (ds('dt-target').value || '').trim();
        var clientIp = (ds('dt-client').value || '').trim();
        var pp = (ds('dt-proto-port').value || 'tcp:443').split(':');
        var btn = ds('dt-run');
        if (!target) {
            renderTraceResult({status: 'failed', error: T('请输入要追踪的域名或 IPv4 地址。', 'Please enter a domain or IPv4 address.')});
            return;
        }
        btn.disabled = true;
        var box = ds('dt-verdict');
        box.hidden = false;
        box.className = 'dt-verdict dt-warn';
        box.textContent = T('正在追踪全链路规则与 PF 状态…', 'Tracing scope, DNS, PF bypass and DAED routing…');
        $.ajax({
            url: '/api/daed/service/traceRoute',
            type: 'POST',
            data: {
                target: target,
                client_ip: clientIp,
                proto: pp[0] || 'tcp',
                port: pp[1] || '443'
            },
            dataType: 'json'
        }).done(function(res) {
            renderTraceResult(res);
        }).fail(function() {
            renderTraceResult({status: 'failed', error: T('追踪请求失败，请重试。', 'Trace request failed.')});
        }).always(function() {
            btn.disabled = false;
        });
    }

    function handleSweepStates() {
        var btn = ds('btn-sweep-states');
        if (!btn || btn.disabled) return;
        btn.disabled = true;
        $.ajax({
            url: '/api/daed/service/sweepStates',
            type: 'POST',
            data: {dry_run: '0'},
            dataType: 'json'
        }).done(function(res) {
            if (res && res.status === 'ok') {
                var k = Number(res.un_natted_killed || 0);
                var oldNote = res.old_wan_killed ? (hostEn ? (', retired WAN ' + res.old_wan_ip + ' cleared') : ('，已清旧 WAN ' + res.old_wan_ip)) : '';
                showToast(hostEn
                    ? ('WAN state sweep done (' + (res.wan_iface || 'wan') + '): ' + k + ' un-NATted killed' + oldNote)
                    : ('WAN 状态清扫完成（' + (res.wan_iface || 'wan') + '）：清除 ' + k + ' 条无 NAT 旧状态' + oldNote));
                runDiagnostics();
            } else {
                showToast((res && res.error) || T('WAN 状态清扫失败', 'WAN state sweep failed'), true);
            }
        }).fail(function() {
            showToast(T('WAN 状态清扫请求失败', 'WAN state sweep request failed'), true);
        }).always(function() {
            btn.disabled = false;
        });
    }

    var lastLintRes = null;
    function renderRuleLint(res) {
        var badge = ds('dl-badge'), list = ds('dl-list');
        if (!badge || !list) return;
        if (!res || res.status !== 'ok') {
            badge.className = 'du-badge du-warn';
            badge.textContent = T('读取失败', 'Unavailable');
            list.innerHTML = '<div class="dl-item"><span>' + esc((res && res.error) || T('未能读取规则自检结果。', 'Unable to read rule audit result.')) + '</span></div>';
            return;
        }
        lastLintRes = res;
        var rulesObj = res.rules || {};
        var findings = Array.isArray(rulesObj.findings) ? rulesObj.findings : [];
        var dohObj = res.doh_dot || {};
        var dohClients = Array.isArray(dohObj.clients) ? dohObj.clients : [];
        var warnCount = findings.filter(function(f) { return f.severity === 'warn'; }).length + dohClients.length;
        if (warnCount === 0) {
            badge.className = 'du-badge du-good';
            badge.textContent = T('零冲突 · 健康', '0 Conflicts · Healthy');
        } else {
            badge.className = 'du-badge du-warn';
            badge.textContent = hostEn ? (warnCount + ' Warning(s)') : (warnCount + ' 项待关注');
        }
        var html = [];
        if (findings.length === 0) {
            var st = rulesObj.stats || {};
            html.push('<div class="dl-item dl-ok"><strong>' + esc(T('DNS 与路由规则一致性通过', 'DNS & Routing Rules Consistent')) + '</strong><span>' +
                esc(hostEn
                    ? ('Checked ' + (st.dns_rules || 0) + ' DNS / ' + (st.route_rules || 0) + ' routing rules: no asymmetry, geosite:cn shadowing, or Apple subscription split detected.')
                    : ('已扫描 ' + (st.dns_rules || 0) + ' 条 DNS 与 ' + (st.route_rules || 0) + ' 条路由规则：未发现 DNS/路由不对称、geosite:cn 遮蔽或外区苹果订阅跨区撕裂。')) +
                '</span></div>');
        } else {
            findings.forEach(function(f) {
                var cls = f.severity === 'warn' ? 'dl-warn' : 'dl-info';
                html.push('<div class="dl-item ' + cls + '"><strong>' + esc(f.summary || f.code) + '</strong><span>' + esc(f.detail || '') + '</span></div>');
            });
        }
        if (dohClients.length === 0) {
            html.push('<div class="dl-item dl-ok"><strong>' + esc(T('局域网透明 DNS 干净无绕过', 'No LAN DoH/DoT Bypass Detected')) + '</strong><span>' +
                esc(T('近 1 小时未检测到终端私连外部加密 DNS（853 / DoH），路由器分流 DNS 生效完整。', 'No LAN devices bypassed transparent DNS via external DoH/DoT in the last hour.')) +
                '</span></div>');
        } else {
            dohClients.forEach(function(c) {
                var eps = Array.isArray(c.endpoints) ? c.endpoints.join(', ') : '';
                html.push('<div class="dl-item dl-warn"><strong>' +
                    esc(hostEn ? ('LAN Device Using External DoH/DoT: ' + c.ip) : ('终端直连外部加密 DNS：' + c.ip)) +
                    '</strong><span>' +
                    esc(hostEn
                        ? ('Observed ' + c.hits + ' connections to ' + eps + ' (last ' + (c.last_seen || '-') + '). May bypass router split DNS and cause CDN/direct mismatch.')
                        : ('近 1 小时命中 ' + c.hits + ' 次：' + eps + '（最近 ' + (c.last_seen || '-') + '）。私开加密 DNS 会绕过路由器分流解析，建议关闭手机/浏览器端 DoH/DoT 描述文件。')) +
                    '</span></div>');
            });
        }
        list.innerHTML = html.join('');
    }

    function loadRuleLint() {
        var btn = ds('dl-run');
        if (btn) btn.disabled = true;
        apiGet('/api/daed/service/ruleLint').done(function(res) {
            renderRuleLint(res);
        }).fail(function() {
            renderRuleLint({status: 'failed'});
        }).always(function() {
            if (btn) btn.disabled = false;
        });
    }

    document.getElementById('btn-run-diag').addEventListener('click', runDiagnostics);
    ds('dl-run').addEventListener('click', loadRuleLint);
    ds('btn-sweep-states').addEventListener('click', handleSweepStates);
    ds('dt-run').addEventListener('click', handleRouteTrace);
    ds('dt-target').addEventListener('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); handleRouteTrace(); } });
    ds('btn-check-migrate').addEventListener('click', function() { loadMigratePreview(true); });
    ds('dm-apply').addEventListener('click', applyMigration);
    ds('dm-dismiss').addEventListener('click', function() { ds('dm-panel').hidden = true; });
    ds('du-start').addEventListener('click', handleUpgradeStartOrConfirm);
    ds('du-revert').addEventListener('click', handleUpgradeRevert);
    ds('du-refresh').addEventListener('click', loadUpgradeStatus);
    ds('du-upload-btn').addEventListener('click', function() { if (ds('du-file-input')) ds('du-file-input').click(); });
    ds('du-file-input').addEventListener('change', function() {
        if (this.files && this.files[0]) handleUpgradeUpload(this.files[0]);
    });
    ds('du-check-btn').addEventListener('click', handleUpgradeCheck);
    ds('du-fetch-btn').addEventListener('click', handleUpgradeFetch);
    ds('ds-host-filter').addEventListener('input', renderLanHosts);
    ds('ds-host-refresh').addEventListener('click', loadLanHosts);
    ds('ds-exclude-self').addEventListener('click', function() {
        if (currentClientIp) toggleIpInInput('f-exclude-sources', currentClientIp);
    });
    ds('ob-dismiss').addEventListener('click', function() {
        ds('daed-onboard').hidden = true;
        try { window.localStorage.setItem('daed_onboard_dismissed', '1'); } catch (e) {}
    });
    ds('ob-go-console').addEventListener('click', function() { activateTab('overview'); });
    ds('ob-go-diag').addEventListener('click', function() { activateTab('diagnose'); });
    ds('ob-go-scope').addEventListener('click', function() {
        ds('ds-panel').scrollIntoView({block: 'center'});
        ds('ds-run').focus({preventScroll: true});
    });

    var i18nStaticCache = null;
    function applyHostLocale() {
        var tabMap = {
            overview:['总览','Overview'], log:['日志','Logs'], config:['配置','Configs'],
            dns:['DNS','DNS'], routing:['路由','Routing'], group:['群组','Groups'],
            node:['节点','Nodes'], subscription:['订阅','Subscriptions'],
            general:['通用设置','General'], diagnose:['体检与网卡','Diagnostics']
        };
        hostTabs.forEach(function(t) {
            var pair = tabMap[t.dataset.daedTab];
            if (pair) t.textContent = hostEn ? pair[1] : pair[0];
        });
        var attrs = [
            ['btn-start', '启动服务', 'Start Service'],
            ['btn-stop', '停止并交回原有网关', 'Stop and Restore Gateway'],
            ['btn-reload', '重载配置', 'Reload Config'],
            ['btn-popout', '独立标签页打开', 'Open in Standalone Tab']
        ];
        attrs.forEach(function(a) {
            var el = ds(a[0]);
            if (!el) return;
            var val = hostEn ? a[2] : a[1];
            el.title = val;
            el.setAttribute('aria-label', val);
        });
        var texts = [
            ['daed-stop-heading', '停止内置 DAED？', 'Stop Built-in DAED?'],
            ['daed-stop-note', '当前代理连接可能中断。受管设备的新连接将沿用原有防火墙和网关策略。', 'Active proxied connections may drop. New connections from managed hosts will fall back to existing OPNsense gateway rules.'],
            ['daed-stop-cancel', '取消', 'Cancel'],
            ['daed-stop-confirm', '停止服务', 'Stop Service'],
            ['ds-title', '接管范围', 'Interception Scope'],
            ['ds-cancel', '立即恢复', 'Revert Now'],
            ['dm-title', '配置接口平滑迁移', 'Linux Config Migration'],
            ['dm-hint', '仅替换 global 接口字段，节点、订阅、DNS 与路由规则完全不变，变更前自动备份数据库。', 'Adapts only global interface bindings; nodes, subscriptions, DNS and routing rules stay intact with automatic DB backup.'],
            ['dm-apply', '一键适配 OPNsense 接口', 'Adapt to OPNsense Interfaces'],
            ['dm-dismiss', '收起', 'Dismiss'],
            ['lbl-save-apply', '保存通用设置', 'Save General Settings'],
            ['lbl-reload-cfg', '重置', 'Reset'],
            ['lbl-check-migrate', '检测 Linux 配置迁移', 'Check Linux Migration'],
            ['dp-title', '转发性能', 'Forwarding Telemetry'],
            ['dr-title', 'ChinaRoute 联动', 'ChinaRoute Sync'],
            ['du-title', '受保护升级与版本回退', 'Safe Upgrade & Rollback'],
            ['du-lead', '试装前自动归档原包与数据库，超时未确认或核心就绪失败自动秒级回滚。', 'Archives current package & DB before trial; auto-rolls back on timeout or readiness failure.'],
            ['lbl-du-upload', '上传本地 .pkg', 'Upload .pkg'],
            ['lbl-du-check', '在线检查更新', 'Check Updates'],
            ['du-fetch-btn', '下载并验签', 'Download & Verify'],
            ['du-refresh', '刷新', 'Refresh'],
            ['ds-hosts-title', '局域网设备快捷点选（ARP / DHCP）', 'Quick LAN Host Picker (ARP / DHCP)'],
            ['ds-host-refresh', '刷新设备', 'Refresh Hosts'],
            ['ds-exclude-self', '一键排除本机', 'Exclude This Device'],
            ['ob-sub', 'Rust DAED · 快速上手', 'Rust DAED · Quick Start'],
            ['ob-title', '首次部署 3 步安全启用', '3-Step Safe First-Time Setup'],
            ['ob-dismiss', '不再提示', 'Dismiss'],
            ['ob-s1-t', '1. 导入节点、订阅或 Linux 备份', '1. Import Nodes, Subscriptions or Linux Backup'],
            ['ob-s1-d', '在控制台创建账号并导入订阅或 .dae / .json 配置，当前默认处于「仅观察」模式不会影响现有网络。', 'Create your console account and import subscriptions or a .dae / .json backup while Observe mode keeps traffic untouched.'],
            ['ob-go-console', '前往总览控制台', 'Open Overview Console'],
            ['ob-s2-t', '2. 核对接口、迁移与 Unbound', '2. Verify Interfaces, Migration & Unbound'],
            ['ob-s2-d', '确认下方受管 LAN 接口；从 Linux 迁入可一键适配接口，并查看体检页中的「本机 Unbound 协同」。', 'Confirm managed LAN interfaces below, run Linux config adaptation if migrating, and check Local Unbound Coordination.'],
            ['ob-go-diag', '查看 10 项体检', 'Open Diagnostics'],
            ['ob-s3-t', '3. 排除管理端并 60s 试运行', '3. Exclude Admin Host & Run 60s Trial'],
            ['ob-s3-d', '先在下方一键排除当前浏览器管理端，再点击「预检并试运行」，60 秒内未确认将自动回退。', 'Exclude your current browser host first, then run a 60s scope trial with automatic rollback if unconfirmed.'],
            ['ob-go-scope', '定位到接管范围', 'Jump to Scope'],
            ['nic-heading', '网卡与硬件卸载', 'NICs & Hardware Offload'],
            ['dt-title', '全链路路由追踪 · 排障诊断', 'End-to-End Route Trace'],
            ['dt-note', '只读输入任意域名或 IPv4，1 秒定位「客户端接管 → DNS 上游与解析 → PF 内核旁路 → DAED 路由规则」完整路径。', 'Read-only trace for any domain or IPv4 across Client Scope → DNS → PF Kernel Bypass → DAED Routing Rule.'],
            ['lbl-dt-run', '开始追踪', 'Trace Route'],
            ['lbl-sweep-states', '清扫 WAN 旧状态', 'Sweep Stale WAN States'],
            ['dl-title', '规则隐蔽冲突与 DoH/DoT 干扰自检', 'Rule Conflict Audit & DoH/DoT Detector'],
            ['dl-note', '只读扫描 DNS/路由不对称（防 <daed_route4> 截胡）、被前置 geosite:cn 遮蔽的死规则、外区 App Store 跨区撕裂，以及局域网私连 DoH/DoT 终端。', 'Read-only audit for DNS/routing asymmetry, geosite:cn shadowed rules, Apple subscription split-brain, and LAN clients bypassing transparent DNS via DoH/DoT.'],
            ['lbl-dl-run', '重新扫描', 'Rescan']
        ];
        texts.forEach(function(item) {
            var el = ds(item[0]);
            if (el) el.textContent = hostEn ? item[2] : item[1];
        });
        if (ds('ds-host-filter')) ds('ds-host-filter').placeholder = T('搜索主机名或 IP', 'Filter hostname or IP');
        if (ds('du-source-url')) ds('du-source-url').placeholder = T('留空默认检查 GitHub Releases，或填自建静态 pkg 源 HTTPS URL', 'Leave blank for GitHub Releases, or enter a custom HTTPS pkg repo URL');
        if (ds('dt-target')) ds('dt-target').placeholder = T('域名或 IPv4，例如 openai.com / www.baidu.com / 1.1.1.1', 'Domain or IPv4, e.g. openai.com / 1.1.1.1');
        if (ds('dt-client')) ds('dt-client').placeholder = T('客户端 IP（留空模拟受管设备）', 'Optional client IPv4');
        if (lastTraceRes) renderTraceResult(lastTraceRes);
        if (lastLintRes) renderRuleLint(lastLintRes);
        renderLanHosts();
        scopeButtons.forEach(function(b) {
            var label = scopeText(b.dataset.scope);
            if (label) b.textContent = label;
        });
        var diagH = ds('diag-heading');
        if (diagH && diagH.firstChild && diagH.firstChild.nodeType === 3) {
            diagH.firstChild.nodeValue = hostEn ? 'Service & Network' : '服务与网络';
            var sp = diagH.querySelector('span');
            if (sp) sp.textContent = hostEn ? sp.textContent.replace(/(\d+)\s*项体检/, '$1 Checks') : sp.textContent.replace(/(\d+)\s*Checks/, '$1 项体检');
        }
        var runDiagBtn = ds('btn-run-diag');
        if (runDiagBtn) runDiagBtn.innerHTML = '<i class="fa fa-refresh"></i> ' + esc(T('重新体检', 'Run Checks'));
        if (!i18nStaticCache) {
            i18nStaticCache = Array.from(document.querySelectorAll('#pane-general .daed-table-form td:first-child, #pane-diagnose thead th')).map(function(el) {
                return {el: el, zh: el.innerHTML};
            });
        }
        var enCells = {
            '启用服务':'Enable Service',
            '托管 LAN / VLAN 接口':'Managed LAN / VLAN Interfaces',
            '内核旁路':'Kernel Bypass Mode',
            '透明 DNS 劫持':'Transparent DNS Hijack',
            'IPv6 透明代理牵引':'IPv6 Transparent Proxy',
            '虚拟网卡 MTU':'TUN MTU',
            'ConnectX / 万兆网卡 LRO 护航':'10GbE LRO / TOE Guard',
            'WebUI 监听地址与端口':'WebUI Listen Address & Port',
            '额外内核直连目的 CIDR':'Extra Direct Destination CIDRs',
            '检查项':'Check', '状态':'Status', '详细信息':'Detail',
            '接口':'Interface', '驱动与型号识别':'Driver & Model', '链路速率 / MTU':'Media / MTU',
            '硬件加速特性':'Offload Flags', '调优建议':'Tuning Advice'
        };
        i18nStaticCache.forEach(function(item) {
            if (!hostEn) { item.el.innerHTML = item.zh; return; }
            var plain = item.el.textContent.trim();
            for (var k in enCells) {
                if (plain === k || plain.indexOf(k) >= 0) {
                    var hasIcon = item.zh.indexOf('fa-info-circle') >= 0;
                    item.el.innerHTML = (hasIcon ? '<i class="fa fa-info-circle text-muted"></i> ' : '') +
                        (plain.indexOf('daed0') >= 0 ? '<code>daed0</code> ' : '') + enCells[k];
                    break;
                }
            }
        });
        routeOptions();
        if (lastUpgrade) renderUpgradePanel(lastUpgrade);
        else renderUpgradePanel({status: 'idle', backups: []});
        if (lastTelemetry) {
            var snap = lastTelemetry;
            polling = false;
            renderPerformance(snap);
            renderRoute(snap);
            scopeControls();
        }
    }
    window.setDaedHostLang = function(lang) {
        window.daedHostLang = lang;
        hostEn = detectHostEnglish();
        applyHostLocale();
        renderedNics = '';
        if (lastTelemetry && Array.isArray(lastTelemetry.nics)) renderNicsTable(lastTelemetry.nics);
        refreshTelemetry();
    };
    if (hostEn) applyHostLocale();

    if (mountConsole()) return;
    // OPNsense default.volt scrolls $('html,aside') on ready to center active sidebar items,
    // which pushes .page-content-head ("服务: Rust DAED v3.10.0") under the fixed navbar.
    // Reset only the document scroll to top once after ready without touching <aside>.
    if (!window.location.hash && window.jQuery) {
        window.jQuery(function() {
            if (document.documentElement.scrollTop > 0) document.documentElement.scrollTop = 0;
            requestAnimationFrame(function() {
                if (document.documentElement.scrollTop > 0) document.documentElement.scrollTop = 0;
            });
        });
    }
    document.addEventListener("visibilitychange",refreshTelemetry);
    loadSettings();
    refreshTelemetry();
    layoutConsole();
    setInterval(refreshTelemetry, 5000);
})();
</script>
