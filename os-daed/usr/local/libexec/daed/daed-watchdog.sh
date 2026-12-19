#!/bin/sh
# Fail-Open Watchdog for Rust DAED on OPNsense
# 1. 进程意外崩溃（OOM/Panic/SIGKILL）时 1 秒内清空 PF 锚点并销毁 daed0，确保全屋直连不断网
# 2. 每 10 秒对 control.sock 执行 Liveness 假死探针：连续 2 次超时即判定进程死锁/假死，立即 Fail-Open 清 PF 并强杀重启
# 3. 按指数退避自动拉起 daed，待就绪后自动恢复 PF 锚点，并每 10 秒自愈 PF 锚点一致性

set -u

ENVFILE="/usr/local/etc/daed/daed.env"
DAED_BIN="/usr/local/bin/daed"
HELPER="/usr/local/libexec/daed/daed-helper.py"
RUN_DIR="/var/run/daed"
LOG_DIR="/var/log/daed"
PIDFILE="$RUN_DIR/daed.pid"
WATCHDOG_PIDFILE="$RUN_DIR/watchdog.pid"
STOP_FLAG="$RUN_DIR/stopping"
CTRL_SOCK="$RUN_DIR/control.sock"
WD_LOG="$LOG_DIR/watchdog.log"

mkdir -p "$RUN_DIR" "$LOG_DIR" /usr/local/etc/daed /usr/local/share/dae
echo $$ > "$WATCHDOG_PIDFILE"

log_msg() {
    printf '%s [watchdog] %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$1" >> "$WD_LOG"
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
    export DAED_TUN_MTU DAED_PF_GEOIP_CN DAED_PF_EXTRA_DIRECT DAED_PF_TABLE_NAME DAE_LOCATION_ASSET SSL_CERT_FILE SSL_CERT_DIR
}

clear_pf_only() {
    if [ -x "$HELPER" ]; then
        "$HELPER" clear-pf >/dev/null 2>&1 || /sbin/pfctl -a daed -F all >/dev/null 2>&1 || true
    else
        /sbin/pfctl -a daed -F all >/dev/null 2>&1 || true
    fi
}

destroy_tun_after_exit() {
    /sbin/ifconfig daed0 destroy >/dev/null 2>&1 || true
}

fail_open_clear_pf() {
    clear_pf_only
    destroy_tun_after_exit
}

sync_pf_consistency() {
    local pf_rules
    pf_rules=$(/sbin/pfctl -a daed -sr 2>/dev/null | wc -l | tr -d ' ')
    if /sbin/ifconfig daed0 >/dev/null 2>&1; then
        # 运行态：若 PF 锚点被外部防火墙重载清空，立即自动补刷
        if [ "${pf_rules:-0}" -eq 0 ]; then
            log_msg "detected empty PF anchor while daed0 is UP; self-healing via apply-pf"
            [ -x "$HELPER" ] && "$HELPER" apply-pf >/dev/null 2>&1 || true
        fi
    else
        # 待机态：绝不允许 PF 锚点残留导致黑洞
        if [ "${pf_rules:-0}" -gt 0 ]; then
            log_msg "detected stale PF anchor while daed0 is absent; clearing PF anchor"
            fail_open_clear_pf
        fi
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

CHILD_PID=""

on_term() {
    log_msg "received stop signal; shutting down cleanly"
    touch "$STOP_FLAG"
    clear_pf_only
    if [ -n "$CHILD_PID" ] && kill -0 "$CHILD_PID" 2>/dev/null; then
        kill "$CHILD_PID" 2>/dev/null || true
        local i=0
        while [ $i -lt 25 ] && kill -0 "$CHILD_PID" 2>/dev/null; do
            sleep 0.2
            i=$((i + 1))
        done
        if kill -0 "$CHILD_PID" 2>/dev/null; then
            kill -9 "$CHILD_PID" 2>/dev/null || true
        fi
        wait "$CHILD_PID" 2>/dev/null || true
    fi
    destroy_tun_after_exit
    rm -f "$PIDFILE" "$WATCHDOG_PIDFILE" "$CTRL_SOCK"
    exit 0
}

trap on_term INT TERM HUP

backoff=2
log_msg "started (pid=$$)"

while [ ! -f "$STOP_FLAG" ]; do
    load_env
    rm -f "$CTRL_SOCK"
    start_ts=$(date +%s)

    "$DAED_BIN" run \
        -c /usr/local/etc/daed \
        --listen "${DAED_LISTEN_ADDR}:${DAED_LISTEN_PORT}" \
        --web-root /usr/local/share/daed/web \
        --control "$CTRL_SOCK" >> "$LOG_DIR/daed.log" 2>&1 &
    CHILD_PID=$!
    echo "$CHILD_PID" > "$PIDFILE"
    log_msg "spawned daed child pid=$CHILD_PID listen=${DAED_LISTEN_ADDR}:${DAED_LISTEN_PORT}"

    # 等待就绪后再加载 PF 锚点
    "$DAED_BIN" wait-ready --control "$CTRL_SOCK" --timeout 20s >/dev/null 2>&1 || true
    if kill -0 "$CHILD_PID" 2>/dev/null && /sbin/ifconfig daed0 >/dev/null 2>&1; then
        [ -x "$HELPER" ] && "$HELPER" apply-pf >/dev/null 2>&1 || true
    fi

    tick=0
    hang_fails=0
    hung_killed=0
    while [ ! -f "$STOP_FLAG" ] && kill -0 "$CHILD_PID" 2>/dev/null; do
        sleep 1
        tick=$((tick + 1))
        if [ $((tick % 10)) -eq 0 ]; then
            sync_pf_consistency
            if check_liveness; then
                hang_fails=0
            else
                hang_fails=$((hang_fails + 1))
                log_msg "WARN: daed pid=$CHILD_PID liveness probe timeout (${hang_fails}/2)"
                if [ "$hang_fails" -ge 2 ]; then
                    log_msg "ALERT: daed pid=$CHILD_PID failed 2 consecutive liveness probes (hung/deadlocked); Fail-Open PF cleared, force-restarting"
                    # 必须先清 PF 再 kill -9 释放 /dev/tun fd，避免 ifconfig daed0 destroy 在冻结进程持有 fd 时阻塞
                    clear_pf_only
                    kill -9 "$CHILD_PID" 2>/dev/null || true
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
    wait "$CHILD_PID" 2>/dev/null
    exit_code=$?
    fail_open_clear_pf
    rm -f "$PIDFILE" "$CTRL_SOCK"

    now_ts=$(date +%s)
    lived=$((now_ts - start_ts))
    if [ "$lived" -ge 30 ]; then
        backoff=2
    fi
    if [ "$hung_killed" -eq 0 ]; then
        log_msg "ALERT: daed pid=$CHILD_PID exited unexpectedly (code=$exit_code, lived=${lived}s); Fail-Open PF cleared, restarting in ${backoff}s"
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
