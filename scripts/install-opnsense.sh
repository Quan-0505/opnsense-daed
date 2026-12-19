#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
PKG_DIR="$ROOT_DIR/os-daed"

echo "=== Installing os-daed (Rust DAED for OPNsense) ==="

# 1. 复制插件文件到 OPNsense 标准路径
cp -R "$PKG_DIR/usr" /
chmod +x /usr/local/etc/rc.d/daed /usr/local/libexec/daed/daed-helper.py /usr/local/libexec/daed/daed-watchdog.sh
mkdir -p /usr/local/etc/daed /usr/local/etc/daed/backups /usr/local/share/daed/web /usr/local/share/dae /var/run/daed /var/log/daed
chmod 750 /usr/local/etc/daed /usr/local/etc/daed/backups

# 2. 若同目录提供了预编译二进制或前端资源，顺带安装
if [ -f "$ROOT_DIR/daed-freebsd-amd64" ]; then
    /usr/local/etc/rc.d/daed onestop >/dev/null 2>&1 || true
    cp -f "$ROOT_DIR/daed-freebsd-amd64" /usr/local/bin/daed
    chmod +x /usr/local/bin/daed
fi
if [ -f "$ROOT_DIR/daed-web.tar.gz" ]; then
    rm -rf /usr/local/share/daed/web
    mkdir -p /usr/local/share/daed/web
    tar -xzf "$ROOT_DIR/daed-web.tar.gz" -C /usr/local/share/daed
    if [ -d /usr/local/share/daed/daed-web ]; then
        rm -rf /usr/local/share/daed/web
        mv /usr/local/share/daed/daed-web /usr/local/share/daed/web
    fi
fi

# 3. 刷新 OPNsense configd、菜单/ACL 缓存、模板与 PF 顶部锚点
service configd restart >/dev/null 2>&1 || true
sleep 1
/usr/local/sbin/configctl template reload OPNsense/Daed >/dev/null 2>&1 || true
if [ -f /usr/local/etc/lighttpd_webgui/conf.d/daed.conf ]; then
    if ! /usr/local/sbin/lighttpd -tt -f /usr/local/etc/lighttpd_webgui/lighttpd.conf >/dev/null 2>&1; then
        echo "WARN: lighttpd mod_proxy check failed, removing daed.conf to keep WebGUI safe."
        rm -f /usr/local/etc/lighttpd_webgui/conf.d/daed.conf
    fi
fi
/usr/local/sbin/pluginctl -m >/dev/null 2>&1 || true
/usr/local/bin/php -r 'require_once("/usr/local/opnsense/mvc/script/load_phalcon.php"); (new \OPNsense\Base\Menu\MenuSystem())->invalidateCache(); (new \OPNsense\Core\ACL())->invalidateCache();' >/dev/null 2>&1 || true
/usr/local/sbin/configctl webgui restart >/dev/null 2>&1 || true
/usr/local/sbin/configctl filter reload >/dev/null 2>&1 || true

echo "=== os-daed installed successfully! Open Services -> Rust DAED ==="
