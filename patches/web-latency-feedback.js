// Included in the pinned Orchestrate chunk. Both pages share its existing
// query and mutations. Never echo raw transport errors (they can contain URLs).
function daedLatencyFeedback(language, job, progress, issue, unavailable) {
    const zh = language?.startsWith("zh") ?? true;
    const t = (cn, en) => zh ? cn : en;
    const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
    const total = count(progress?.total ?? job?.total);
    const done = count(progress?.completed ?? job?.completed);
    const ok = count(job?.succeeded);
    const failed = count(job?.failed);
    const date = new Date(job?.finishedAt || NaN);
    const when = Number.isFinite(date.getTime())
        ? date.toLocaleTimeString(zh ? "zh-CN" : "en-GB", { hour12: false }) : "";
    const stats = [t(ok + " 可用", ok + " available"), t(failed + " 未连通", failed + " unreachable")];
    let status = progress?.state ?? job?.status;
    let text, error = false;
    if (progress) {
        if (issue?.type === "cancel" && job?.id === issue.id) {
            text = t("取消失败，可重试", "Could not cancel. Try again.");
            error = true;
        } else if (status === "cancelling") {
            text = t("正在取消测速", "Cancelling test");
        } else if (status === "starting") {
            text = t("正在启动测速", "Starting test");
        } else if (unavailable) {
            text = t("进度更新中断，正在重试", "Waiting for a progress update");
            error = true;
        } else {
            text = job?.status === "queued" ? t("测速排队中", "Queued") : t("正在测速", "Testing");
        }
        text += " · " + done + "/" + total;
    } else if (issue && issue.id === (job?.id ?? null) && issue.type !== "cancel") {
        status = issue.type;
        error = status !== "aborted";
        if (status === "empty") text = t("暂无可测节点，请先添加节点或更新订阅", "Add nodes or update a subscription first.");
        else if (status === "aborted") text = t("已取消启动测速", "Test start cancelled");
        else text = t("测速请求未确认，请检查连接后重试", "Test request unconfirmed. Check your connection and retry.");
    } else if (job) {
        if (status === "finished" || status === "completed") {
            if (total === 0) text = t("暂无可测节点", "No nodes to test");
            else {
                if (total > done) stats.push(t((total - done) + " 未测", (total - done) + " untested"));
                text = [t("测速完成", "Test finished"), ...stats].join(" · ");
            }
        } else if (status === "cancelled" || status === "canceled") {
            text = t("测速已取消", "Test cancelled") + " · " + done + "/" + total;
        } else if (status === "failed") {
            error = true;
            text = /group .+ has no matched nodes/i.test(job.message || "")
                ? t("测速失败，请检查群组是否匹配节点", "Test failed. Check group node assignments.")
                : t("测速失败，请检查节点配置后重试", "Test failed. Check node settings and retry.");
        } else return null;
    } else return null;
    const stamp = !progress && status === job?.status && when;
    return (0, J.jsxs)("div", {
        role: "status", "aria-live": "polite", "aria-atomic": true, "data-daed-probe": status,
        className: "rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs font-medium tabular-nums",
        style: { flexShrink: 0, overflowWrap: "anywhere" },
        children: [
            (0, J.jsxs)("div", {
                className: "flex flex-wrap items-center justify-between gap-2",
                children: [
                    (0, J.jsx)("span", { className: error ? "text-destructive" : "text-primary", children: text }),
                    stamp && (0, J.jsx)("time", { className: "text-muted-foreground", dateTime: job.finishedAt,
                        title: date.toLocaleString(), children: stamp })
                ]
            }),
            progress && total > 0 && (0, J.jsx)("progress", {
                value: Math.min(done, total), max: total, "aria-label": t("测速进度", "Test progress"),
                style: { display: "block", width: "100%", height: 5, marginTop: 6, accentColor: "var(--primary)" }
            })
        ]
    });
}
