#!/bin/sh
# Fail-Open Watchdog for Rust DAED on OPNsense
# 1. 进程意外退出时，释放 daed 自己的 PF 规则，交还 OPNsense 原有策略
# 2. 每 10 秒对 control.sock 执行 Liveness 假死探针：连续 2 次超时即判定进程死锁/假死，立即 Fail-Open 清 PF 并强杀重启
# 3. 指数退避拉起，约每 10 秒检测锚点是否为空，每 60 个周期核对完整策略

set -u

ENVFILE="/usr/local/etc/daed/daed.env"
DAED_BIN="/usr/local/bin/daed"
HELPER="/usr/local/libexec/daed/daed-helper.py"
RUN_DIR="/var/run/daed"
LOG_DIR="/var/log/daed"
PIDFILE="$RUN_DIR/daed.pid"
LOGD_PIDFILE="$RUN_DIR/daed-logd.pid"
WATCHDOG_PIDFILE="$RUN_DIR/watchdog.pid"
STOP_FLAG="$RUN_DIR/stopping"
CTRL_SOCK="$RUN_DIR/control.sock"
WD_LOG="$LOG_DIR/watchdog.log"

mkdir -p "$RUN_DIR" "$LOG_DIR" /usr/local/etc/daed /usr/local/share/dae
if [ "${DAED_WATCHDOG_LOCKED:-0}" != "1" ]; then
    exec /usr/bin/lockf -k -t 0 "$RUN_DIR/watchdog.lock" env DAED_WATCHDOG_LOCKED=1 "$0" "$@"
fi
echo $$ > "$WATCHDOG_PIDFILE"

log_msg() {
    printf '%s [watchdog] %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$1" >> "$WD_LOG"
    case "$1" in
        ALERT:*|*Fail-Open*|*hung/deadlocked*|*unverified*)
            if [ -x /usr/bin/logger ]; then
                /usr/bin/logger -t daed -p daemon.err "$1" >/dev/null 2>&1 || true
            fi
            ;;
    esac
}

load_env() {
    if [ -f "$ENVFILE" ]; then
        set -a
        . "$ENVFILE"
        set +a
    fi
    : ${DAED_LISTEN_ADDR:="127.0.0.1"}
    : ${DAED_LISTEN_PORT:="2023"}
    : ${DAED_TUN_MTU:="1500"}
    : ${DAED_PF_GEOIP_CN:="1"}
    : ${DAED_PF_TABLE_NAME:="daed_direct"}
    : ${DAE_LOCATION_ASSET:="/usr/local/share/dae"}
    if [ -z "${SSL_CERT_FILE:-}" ] && [ -f /usr/local/share/certs/ca-root-nss.crt ]; then
        SSL_CERT_FILE="/usr/local/share/certs/ca-root-nss.crt"
    fi
    : ${SSL_CERT_DIR:="/etc/ssl/certs"}
    export DAED_TUN_MTU DAED_PF_GEOIP_CN DAED_PF_EXTRA_DIRECT DAED_EXTRA_DIRECT_CIDRS DAED_PF_TABLE_NAME DAE_LOCATION_ASSET SSL_CERT_FILE SSL_CERT_DIR
}

clear_pf_only() {
    local remaining
    if [ -x "$HELPER" ] && "$HELPER" clear-pf >/dev/null 2>&1; then
        return 0
    fi
    if /sbin/pfctl -a daed -F all >/dev/null 2>&1 &&
       remaining=$(/sbin/pfctl -a daed -sr 2>/dev/null) && [ -z "$remaining" ]; then
        return 0
    fi
    log_msg "ALERT: PF release unverified; emergency cleanup required"
    return 1
}

destroy_tun_after_exit() {
    /sbin/ifconfig daed0 destroy >/dev/null 2>&1 || true
}

fail_open_clear_pf() {
    clear_pf_only
    destroy_tun_after_exit
}

sync_pf_consistency() {
    local rules
    [ ! -f "$STOP_FLAG" ] || return 0
    if ! rules=$(/sbin/pfctl -a daed -sr 2>/dev/null); then
        log_msg "WARN: PF state unavailable"
        return 1
    fi
    if /sbin/ifconfig daed0 2>/dev/null | grep -q 'flags=.*<.*UP,.*RUNNING'; then
        # Full policy readback every 60 ticks. Never equate a nonempty anchor with a valid plan.
        if [ -z "$rules" ] || { [ $((tick % 60)) -eq 0 ] && ! "$HELPER" verify-pf >/dev/null 2>&1; }; then
            if [ ! -f "$STOP_FLAG" ] && "$HELPER" apply-pf >/dev/null 2>&1; then
                log_msg "PF policy restored and verified"
            else
                log_msg "WARN: PF reconciliation failed; releasing local interception"
                clear_pf_only
            fi
        fi
        # A rejected source update must never clear a verified working policy.
        if [ $((tick % 60)) -eq 0 ] && [ ! -f "$STOP_FLAG" ] &&
           grep -q '^DAED_ROUTE_AUTO="1"$' "$ENVFILE" 2>/dev/null; then
            "$HELPER" route-auto >/dev/null 2>&1 || log_msg "WARN: ChinaRoute update deferred; check synchronization status"
            # The bounded probe uses its own nonblocking lock and never
            # delays the liveness check or the PF reconciliation above.
            if [ -f /usr/local/etc/daed/route-cache/domain-selection.enabled ]; then
                "$HELPER" egress-auto </dev/null >/dev/null 2>&1 &
            fi
        fi
    elif [ -n "$rules" ]; then
        log_msg "No usable TUN interface; releasing local interception"
        clear_pf_only
    fi
}

check_liveness() {
    # 探测本地控制通道响应（无论是 running 还是 standby，健康进程均在 <50ms 内响应）
    if [ ! -S "$CTRL_SOCK" ]; then
        return 1
    fi
    "$DAED_BIN" wait-ready --control "$CTRL_SOCK" --timeout 3s --json >/dev/null 2>&1
    return $?
}

DAEMON_PID=""
CHILD_PID=""

stop_daed_pair() {
    local sig="${1:-TERM}"
    if [ -n "$CHILD_PID" ] && kill -0 "$CHILD_PID" 2>/dev/null; then
        kill "-$sig" "$CHILD_PID" 2>/dev/null || true
    fi
    if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        kill "-$sig" "$DAEMON_PID" 2>/dev/null || true
    fi
}

on_term() {
    log_msg "received stop signal; shutting down cleanly"
    touch "$STOP_FLAG"
    clear_pf_only
    if [ -n "$DAEMON_PID" ] || [ -n "$CHILD_PID" ]; then
        stop_daed_pair TERM
        local i=0
        while [ $i -lt 25 ]; do
            if { [ -z "$DAEMON_PID" ] || ! kill -0 "$DAEMON_PID" 2>/dev/null; } && \
               { [ -z "$CHILD_PID" ] || ! kill -0 "$CHILD_PID" 2>/dev/null; }; then
                break
            fi
            sleep 0.2
            i=$((i + 1))
        done
        stop_daed_pair KILL
        [ -n "$DAEMON_PID" ] && wait "$DAEMON_PID" 2>/dev/null || true
    fi
    destroy_tun_after_exit
    rm -f "$PIDFILE" "$LOGD_PIDFILE" "$WATCHDOG_PIDFILE" "$CTRL_SOCK"
    exit 0
}

trap on_term INT TERM HUP

backoff=2
log_msg "started (pid=$$)"

while [ ! -f "$STOP_FLAG" ]; do
    load_env
    if [ "${DAED_BYPASS_MODE:-}" = "alias_cn" ] && ! "$HELPER" route-init >/dev/null 2>&1; then
        clear_pf_only
        log_msg "WARN: ChinaRoute startup snapshot unavailable; will retry"
        sleep 5
        continue
    fi
    rm -f "$CTRL_SOCK" "$PIDFILE" "$LOGD_PIDFILE"
    start_ts=$(date +%s)

    /usr/sbin/daemon -H -P "$LOGD_PIDFILE" -p "$PIDFILE" -o "$LOG_DIR/daed.log" \
        "$DAED_BIN" run \
        -c /usr/local/etc/daed \
        --listen "${DAED_LISTEN_ADDR}:${DAED_LISTEN_PORT}" \
        --web-root /usr/local/share/daed/web \
        --control "$CTRL_SOCK" &
    DAEMON_PID=$!
    CHILD_PID=""
    w=0
    while [ ! -s "$PIDFILE" ] && kill -0 "$DAEMON_PID" 2>/dev/null && [ "$w" -lt 30 ]; do
        sleep 0.1
        w=$((w + 1))
    done
    CHILD_PID=$(cat "$PIDFILE" 2>/dev/null || true)
    log_msg "spawned daed child pid=${CHILD_PID:-unknown} supervisor=$DAEMON_PID listen=${DAED_LISTEN_ADDR}:${DAED_LISTEN_PORT}"

    if "$DAED_BIN" wait-ready --control "$CTRL_SOCK" --timeout 20s >/dev/null 2>&1 &&
       kill -0 "$DAEMON_PID" 2>/dev/null && [ ! -f "$STOP_FLAG" ] && /sbin/ifconfig daed0 >/dev/null 2>&1; then
        "$HELPER" apply-pf >/dev/null 2>&1 || log_msg "WARN: startup PF verification failed"
    else
        clear_pf_only
    fi

    tick=0
    hang_fails=0
    hung_killed=0
    while [ ! -f "$STOP_FLAG" ] && kill -0 "$DAEMON_PID" 2>/dev/null; do
        sleep 1
        tick=$((tick + 1))
        if [ $((tick % 10)) -eq 0 ]; then
            if check_liveness; then
                sync_pf_consistency
                hang_fails=0
            else
                hang_fails=$((hang_fails + 1))
                log_msg "WARN: daed pid=${CHILD_PID:-$DAEMON_PID} liveness probe timeout (${hang_fails}/2)"
                if [ "$hang_fails" -ge 2 ]; then
                    log_msg "ALERT: daed pid=${CHILD_PID:-$DAEMON_PID} failed 2 consecutive liveness probes (hung/deadlocked); attempting local PF release before restart"
                    # 必须先清 PF 再 kill -9 释放 /dev/tun fd，避免 ifconfig daed0 destroy 在冻结进程持有 fd 时阻塞
                    clear_pf_only
                    stop_daed_pair KILL
                    hung_killed=1
                    break
                fi
            fi
        fi
    done

    # 若主动停止则直接退出
    if [ -f "$STOP_FLAG" ]; then
        on_term
    fi

    # 进程异常崩溃或假死强杀：第一时间 Fail-Open 清 PF 保全屋直连不断网！
    wait "$DAEMON_PID" 2>/dev/null
    exit_code=$?
    fail_open_clear_pf
    rm -f "$PIDFILE" "$LOGD_PIDFILE" "$CTRL_SOCK"
    DAEMON_PID=""
    CHILD_PID=""

    now_ts=$(date +%s)
    lived=$((now_ts - start_ts))
    if [ "$lived" -ge 30 ]; then
        backoff=2
    fi
    if [ "$hung_killed" -eq 0 ]; then
        log_msg "ALERT: daed supervisor exited unexpectedly (code=$exit_code, lived=${lived}s); local PF release attempted, restarting in ${backoff}s"
    fi

    # 退避等待期间可随时响应停止信号
    waited=0
    while [ "$waited" -lt "$backoff" ] && [ ! -f "$STOP_FLAG" ]; do
        sleep 1
        waited=$((waited + 1))
    done

    if [ "$backoff" -lt 30 ]; then
        backoff=$((backoff * 2))
        [ "$backoff" -gt 30 ] && backoff=30
    fi
done

on_term
