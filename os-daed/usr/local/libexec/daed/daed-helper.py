#!/usr/local/bin/python3
import json
import contextlib
import base64
import io
import ipaddress
import tempfile
from contextlib import contextmanager
import os
import re
import socket
import struct
import sqlite3
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from daed_policy import build_pf_anchor_lines, compile_plan as _compile_plan, linked, mode_of, networks
import daed_egress as egress
import daed_chinaroute as china
import daed_rule_audit as rule_audit
import daed_upgrade as upgrade
import daed_migrate as migrate
import daed_hosts as hosts_mod
import daed_states as states_mod
import daed_trace as trace_mod
import daed_lint as lint_mod

ENV_FILE = Path("/usr/local/etc/daed/daed.env")
PID_FILE = Path("/var/run/daed/daed.pid")
WATCHDOG_PID_FILE = Path("/var/run/daed/watchdog.pid")
CTRL_SOCK = "/var/run/daed/control.sock"
DB_FILE = Path("/usr/local/etc/daed/daed.db")
BACKUP_DIR = Path("/usr/local/etc/daed/backups")
PKG_BACKUP_DIR = BACKUP_DIR / "packages"
PF_TABLE_FILE = Path("/var/run/daed/pf_direct.table")
PF_ANCHOR_FILE = Path("/var/run/daed/pf.anchor")
LOG_FILE = Path("/usr/local/etc/daed/logs/current.jsonl")
CONFIG_XML = Path("/conf/config.xml")
STATS_CACHE = Path("/var/run/daed/rate_cache.json")


def run_cmd(args, timeout=8):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as exc:
        return 1, "", str(exc)


def compile_plan(env, *args):
    return _compile_plan(env, *args, domain_egress=egress.enabled(env))


def _egress_host():
    # Also used by the isolated audit runner, which loads this file via runpy.
    from types import SimpleNamespace
    return SimpleNamespace(DB_FILE=DB_FILE, PF_ANCHOR_FILE=PF_ANCHOR_FILE, TRIAL_FILE=TRIAL_FILE,
                           parse_env=parse_env, pf_lock=pf_lock, _pf=_pf, _active_sources=_active_sources,
                           _desired_direct=_desired_direct, _verify_base_plan=_verify_base_plan,
                           _ready=_ready, write_atomic=write_atomic)


def _egress_status(env):
    if not egress.enabled(env):
        return {"status": "off", "rows": []}, []
    import daed_egress_probe as probe
    return probe.status(_egress_host(), env)


def parse_env():
    env = {
        "DAED_ENABLED": "0",
        "DAED_LISTEN_ADDR": "127.0.0.1",
        "DAED_LISTEN_PORT": "2023",
        "DAED_LAN_INTERFACES": "lan",
        "DAED_BYPASS_MODE": "geoip_cn",
        "DAED_ROUTE_AUTO": "0",
        "DAED_ROUTE_KEEP": "",
        "DAED_DNS_HIJACK": "1",
        "DAED_IPV6_PROXY": "0",
        "DAED_TUN_MTU": "1500",
        "DAED_DISABLE_LAN_LRO": "1",
        "DAED_INCLUDE_SOURCES": "none",
        "DAED_SCOPE_MODE": "legacy",
        "DAED_EXCLUDE_SOURCES": "",
        "DAED_EXTRA_DIRECT_CIDRS": "",
    }
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def resolve_opnsense_interfaces(keys_csv):
    """将 OPNsense 逻辑接口名（如 lan,opt1）解析为真实物理设备名、描述和网段。"""
    wanted = [k.strip() for k in keys_csv.split(",") if k.strip()]
    if not wanted:
        wanted = ["lan"]
    mapping = {}
    if CONFIG_XML.exists():
        try:
            root = ET.parse(CONFIG_XML).getroot()
            ifaces = root.find("interfaces")
            if ifaces is not None:
                for child in ifaces:
                    key = child.tag
                    dev = (child.findtext("if") or "").strip()
                    descr = (child.findtext("descr") or key.upper()).strip()
                    ip = (child.findtext("ipaddr") or "").strip()
                    sub = (child.findtext("subnet") or "").strip()
                    if dev:
                        mapping[key] = {
                            "key": key,
                            "device": dev,
                            "descr": descr,
                            "ip": ip,
                            "subnet": sub,
                            "ip6": (child.findtext("ipaddrv6") or "").strip(),
                            "subnet6": (child.findtext("subnetv6") or "").strip(),
                        }
        except Exception:
            pass
    out = []
    seen = set()
    for key in wanted:
        info = mapping.get(key)
        if info and info["device"] not in seen:
            seen.add(info["device"])
            out.append(info)
        elif key not in mapping and re.match(r"^[a-zA-Z0-9_.-]+$", key) and key not in seen:
            seen.add(key)
            out.append({"key": key, "device": key, "descr": key, "ip": "", "subnet": ""})
    return out


# 主流服务器/软路由高速网卡精确 PCI Device ID 数据库 (vendor_id, device_id) -> (型号名, 是否 SR-IOV VF)
NIC_PCI_MODELS = {
    # NVIDIA / Mellanox ConnectX 全系
    ("0x15b3", "0x1003"): ("NVIDIA ConnectX-3 (10/40GbE)", False),
    ("0x15b3", "0x1007"): ("NVIDIA ConnectX-3 Pro (10/40GbE)", False),
    ("0x15b3", "0x1013"): ("NVIDIA ConnectX-4 (100GbE)", False),
    ("0x15b3", "0x1014"): ("NVIDIA ConnectX-4 SR-IOV VF", True),
    ("0x15b3", "0x1015"): ("NVIDIA ConnectX-4 Lx (10/25GbE)", False),
    ("0x15b3", "0x1016"): ("NVIDIA ConnectX-4 Lx SR-IOV VF", True),
    ("0x15b3", "0x1017"): ("NVIDIA ConnectX-5 (25/100GbE)", False),
    ("0x15b3", "0x1018"): ("NVIDIA ConnectX-5 SR-IOV VF", True),
    ("0x15b3", "0x1019"): ("NVIDIA ConnectX-5 Ex (100GbE)", False),
    ("0x15b3", "0x101a"): ("NVIDIA ConnectX-5 Ex SR-IOV VF", True),
    ("0x15b3", "0x101b"): ("NVIDIA ConnectX-6 (100/200GbE)", False),
    ("0x15b3", "0x101c"): ("NVIDIA ConnectX-6 SR-IOV VF", True),
    ("0x15b3", "0x101d"): ("NVIDIA ConnectX-6 Dx (10/25/100GbE)", False),
    ("0x15b3", "0x101e"): ("NVIDIA ConnectX-6 / 6 Dx SR-IOV VF", True),
    ("0x15b3", "0x101f"): ("NVIDIA ConnectX-6 Lx (25GbE)", False),
    ("0x15b3", "0x1021"): ("NVIDIA ConnectX-7 (200/400GbE)", False),
    # Intel 10GbE 82599 / X520 / X540 / X550 / X552 / X553 (ix / ixv)
    ("0x8086", "0x10fb"): ("Intel 82599ES / X520 (10GbE SFP+)", False),
    ("0x8086", "0x10fc"): ("Intel 82599 / X520-T2 (10GbE)", False),
    ("0x8086", "0x154d"): ("Intel X520-DA2 (10GbE SFP+)", False),
    ("0x8086", "0x1528"): ("Intel X540-AT2 (10GBASE-T)", False),
    ("0x8086", "0x1563"): ("Intel X550 / X550-T2 (10GBASE-T)", False),
    ("0x8086", "0x15d1"): ("Intel X550-T1 (10GBASE-T)", False),
    ("0x8086", "0x15aa"): ("Intel X552 Backplane (10GbE)", False),
    ("0x8086", "0x15ab"): ("Intel X552 KR (10GbE)", False),
    ("0x8086", "0x15ac"): ("Intel X552 SFP+ (10GbE)", False),
    ("0x8086", "0x15ad"): ("Intel X552 10GBASE-T", False),
    ("0x8086", "0x15c2"): ("Intel X553 Backplane (10GbE)", False),
    ("0x8086", "0x15c4"): ("Intel X553 SFP+ (10GbE)", False),
    ("0x8086", "0x15ce"): ("Intel X553 10GBASE-T", False),
    ("0x8086", "0x10ed"): ("Intel 82599 / X520 SR-IOV VF", True),
    ("0x8086", "0x1515"): ("Intel X540 SR-IOV VF", True),
    ("0x8086", "0x1565"): ("Intel X550 SR-IOV VF", True),
    # Intel 700 系列 X710 / XL710 / XXV710 / X722 (ixl)
    ("0x8086", "0x1572"): ("Intel X710 (10GbE SFP+)", False),
    ("0x8086", "0x1580"): ("Intel XL710 (40GbE Backplane)", False),
    ("0x8086", "0x1583"): ("Intel XL710 (40GbE QSFP+)", False),
    ("0x8086", "0x158b"): ("Intel XXV710 (25GbE SFP28)", False),
    ("0x8086", "0x15ff"): ("Intel X710-T2L/T4L (10GBASE-T)", False),
    ("0x8086", "0x37d0"): ("Intel X722 (10GbE SFP+)", False),
    ("0x8086", "0x37d2"): ("Intel X722 (10GBASE-T)", False),
    # Intel 800 系列 E810 / E822 / E823 (ice / iavf)
    ("0x8086", "0x1591"): ("Intel E810-C (100GbE Backplane)", False),
    ("0x8086", "0x1592"): ("Intel E810-C (100GbE QSFP)", False),
    ("0x8086", "0x1593"): ("Intel E810-XXV (25GbE SFP28)", False),
    ("0x8086", "0x1599"): ("Intel E810-XXV Backplane (25GbE)", False),
    ("0x8086", "0x159b"): ("Intel E810-XXVDA2/DA4 (25GbE SFP28)", False),
    ("0x8086", "0x1891"): ("Intel E822-L (10GbE SFP+)", False),
    ("0x8086", "0x1898"): ("Intel E823-L (10GbE SFP+)", False),
    ("0x8086", "0x1889"): ("Intel E810 / X710 SR-IOV VF (iavf)", True),
    ("0x8086", "0x154c"): ("Intel X710 SR-IOV VF (iavf)", True),
    # Intel 2.5G / 1G (igc / igb / em)
    ("0x8086", "0x15f2"): ("Intel I225-LM (2.5GbE)", False),
    ("0x8086", "0x15f3"): ("Intel I225-V (2.5GbE)", False),
    ("0x8086", "0x125b"): ("Intel I226-LM (2.5GbE)", False),
    ("0x8086", "0x125c"): ("Intel I226-V (2.5GbE)", False),
    ("0x8086", "0x1533"): ("Intel I210 (1GbE)", False),
    ("0x8086", "0x1539"): ("Intel I211 (1GbE)", False),
    ("0x8086", "0x1521"): ("Intel I350 (1GbE)", False),
    # Broadcom / AMD / Chelsio / Marvell Aquantia / Realtek
    ("0x14e4", "0x16d7"): ("Broadcom BCM57414 NetXtreme-E (25GbE)", False),
    ("0x14e4", "0x16d8"): ("Broadcom BCM57416 NetXtreme-E (10GBASE-T)", False),
    ("0x14e4", "0x16d1"): ("Broadcom BCM57412 NetXtreme-E (10GbE SFP+)", False),
    ("0x14e4", "0x1750"): ("Broadcom BCM57508 NetXtreme-E (100GbE)", False),
    ("0x14e4", "0x168e"): ("Broadcom BCM57810 NetXtreme II (10GbE)", False),
    ("0x14e4", "0x1657"): ("Broadcom BCM5719 NetXtreme (1GbE)", False),
    ("0x14e4", "0x165f"): ("Broadcom BCM5720 NetXtreme (1GbE)", False),
    ("0x1022", "0x1458"): ("AMD EPYC Embedded / DEC 10GbE (axgbe)", False),
    ("0x1022", "0x1459"): ("AMD EPYC Embedded / DEC 10GbE (axgbe)", False),
    ("0x1425", "0x5401"): ("Chelsio T520-CR Unified Wire (10GbE)", False),
    ("0x1425", "0x540d"): ("Chelsio T520-SO-CR Unified Wire (10GbE)", False),
    ("0x1425", "0x6401"): ("Chelsio T6225-CR Unified Wire (25GbE)", False),
    ("0x1425", "0x640d"): ("Chelsio T62100-LP-CR Unified Wire (100GbE)", False),
    ("0x1d6a", "0x07b1"): ("Marvell / Aquantia AQC107 (10GBASE-T)", False),
    ("0x1d6a", "0x04c0"): ("Marvell / Aquantia AQC113 (10GBASE-T)", False),
    ("0x10ec", "0x8168"): ("Realtek RTL8111/8168 (1GbE)", False),
    ("0x10ec", "0x8125"): ("Realtek RTL8125 (2.5GbE)", False),
    ("0x10ec", "0x8126"): ("Realtek RTL8126 (5GbE)", False),
    ("0x10ec", "0x8127"): ("Realtek RTL8127 (10GbE)", False),
    # Intel 经典千兆与虚拟化补充
    ("0x8086", "0x10d3"): ("Intel 82574L (1GbE)", False),
    ("0x8086", "0x10c9"): ("Intel 82576 (1GbE)", False),
    ("0x8086", "0x150e"): ("Intel 82580 (1GbE)", False),
    ("0x8086", "0x15bb"): ("Intel I219-LM (1GbE)", False),
    ("0x8086", "0x15bc"): ("Intel I219-V (1GbE)", False),
    ("0x1af4", "0x1000"): ("VirtIO Network Device (Legacy)", False),
    ("0x1af4", "0x1041"): ("VirtIO Network Device (Modern 1.0)", False),
    ("0x15ad", "0x07b0"): ("VMware VMXNET3 Ethernet", False),
}

# FreeBSD 驱动家族画像（缺省型号与针对路由/PF/TUN 的调优建议）
NIC_DRIVER_PROFILES = {
    "mce": {
        "family": "NVIDIA ConnectX-4/5/6/7 (mlx5en)",
        "pci_prefix": "mlx5_core",
        "lro_advice": "ConnectX (mlx5en) 路由转发建议关闭 LRO（可在设置一键关闭），完整保留 RXCSUM/TXCSUM/MEXTPG/VLAN_HWCSUM",
        "ok_advice": "ConnectX (mlx5en) 硬件卸载健康，MEXTPG + 内核直连全速运行",
    },
    "mlxen": {
        "family": "NVIDIA ConnectX-3 / 3 Pro (mlx4en)",
        "pci_prefix": "mlx4_core",
        "lro_advice": "ConnectX-3 (mlx4en) 路由转发建议关闭 LRO，保留 RXCSUM/TXCSUM 保障 PF 转发稳定",
        "ok_advice": "ConnectX-3 (mlx4en) 硬件卸载健康，内核直连全速运行",
    },
    "ix": {
        "family": "Intel 82599 / X520 / X540 / X550 (ixgbe)",
        "pci_prefix": "ix",
        "lro_advice": "Intel X520/X540/X550 (ix) 在 FreeBSD 路由 + PF 场景强烈建议关闭 LRO，保留 RXCSUM/TXCSUM/TSO 降低抖动",
        "ok_advice": "Intel 10GbE (ix) 硬件卸载健康，支持万兆线速直连与巨帧",
    },
    "ixv": {
        "family": "Intel X520/X540/X550 SR-IOV VF (ixv)",
        "pci_prefix": "ixv",
        "lro_advice": "Intel SR-IOV VF (ixv) 建议关闭 LRO，并在宿主机 PF 保留校验和卸载",
        "ok_advice": "Intel SR-IOV VF (ixv) 硬件卸载健康",
    },
    "ice": {
        "family": "Intel E810 / E822 / E823 (ice)",
        "pci_prefix": "ice",
        "lro_advice": "Intel E810 (ice) 路由转发建议关闭 LRO，保留 DDP/RSS/RXCSUM/TXCSUM/MEXTPG 发挥 25G/100G 性能",
        "ok_advice": "Intel E810 (ice) 多队列与硬件卸载健康，内核直连全速运行",
    },
    "iavf": {
        "family": "Intel E810 / X710 SR-IOV VF (iavf)",
        "pci_prefix": "iavf",
        "lro_advice": "Intel SR-IOV VF (iavf) 建议关闭 LRO，保留 RXCSUM/TXCSUM",
        "ok_advice": "Intel SR-IOV VF (iavf) 硬件卸载健康",
    },
    "ixl": {
        "family": "Intel X710 / XL710 / XXV710 (ixl)",
        "pci_prefix": "ixl",
        "lro_advice": "Intel 700 系列 (ixl) 路由转发建议关闭 LRO，保留 RXCSUM/TXCSUM/VLAN_HWCSUM（建议保持新版 NVM 固件）",
        "ok_advice": "Intel 700 系列 (ixl) 硬件卸载健康，内核直连全速运行",
    },
    "ixlv": {
        "family": "Intel 700 系列 SR-IOV VF (ixlv)",
        "pci_prefix": "ixlv",
        "lro_advice": "Intel SR-IOV VF (ixlv) 建议关闭 LRO",
        "ok_advice": "Intel SR-IOV VF (ixlv) 硬件卸载健康",
    },
    "axp": {
        "family": "AMD EPYC Embedded / OPNsense DEC 10GbE (axgbe)",
        "pci_prefix": "axp",
        "lro_advice": "AMD 10GbE (axp/axgbe，OPNsense 官方硬件标配) 路由转发建议关闭 LRO，保留 RXCSUM/TXCSUM",
        "ok_advice": "AMD 10GbE (axp/axgbe) 硬件卸载健康，内核直连全速运行",
    },
    "igc": {
        "family": "Intel I225 / I226 2.5GbE (igc)",
        "pci_prefix": "igc",
        "lro_advice": "Intel I225/I226 (igc) 建议关闭 LRO 并保留 RXCSUM/TXCSUM",
        "ok_advice": "Intel 2.5GbE (igc) 硬件卸载健康，低延迟稳定运行",
    },
    "igb": {
        "family": "Intel I210 / I211 / I350 1GbE (igb)",
        "pci_prefix": "igb",
        "lro_advice": "Intel (igb) 路由转发建议关闭 LRO，保留 RXCSUM/TXCSUM",
        "ok_advice": "Intel 1GbE (igb) 硬件卸载健康",
    },
    "em": {
        "family": "Intel 82574 / I219 1GbE (em)",
        "pci_prefix": "em",
        "lro_advice": "Intel (em) 路由转发建议关闭 LRO",
        "ok_advice": "Intel 1GbE (em) 硬件卸载健康",
    },
    "bnxt": {
        "family": "Broadcom NetXtreme-E 10/25/100GbE (bnxt)",
        "pci_prefix": "bnxt",
        "lro_advice": "Broadcom NetXtreme-E (bnxt) 路由转发建议关闭 LRO，保留 RXCSUM/TXCSUM/VLAN_HWCSUM",
        "ok_advice": "Broadcom NetXtreme-E (bnxt) 硬件卸载健康",
    },
    "bxe": {
        "family": "Broadcom NetXtreme II 10GbE (bxe)",
        "pci_prefix": "bxe",
        "lro_advice": "Broadcom (bxe) 建议关闭 LRO 以防大包转发异常",
        "ok_advice": "Broadcom 10GbE (bxe) 硬件卸载健康",
    },
    "bce": {
        "family": "Broadcom NetXtreme II 1GbE (bce)",
        "pci_prefix": "bce",
        "lro_advice": "Broadcom (bce) 建议关闭 LRO",
        "ok_advice": "Broadcom 1GbE (bce) 硬件卸载健康",
    },
    "bge": {
        "family": "Broadcom NetXtreme BCM57xx 1GbE (bge)",
        "pci_prefix": "bge",
        "lro_advice": "Broadcom NetXtreme (bge) 路由转发建议关闭 LRO",
        "ok_advice": "Broadcom NetXtreme 1GbE (bge) 硬件卸载健康",
    },
    "cxl": {
        "family": "Chelsio T5/T6 10/25/40/100GbE (cxgbe)",
        "pci_prefix": "t6nex",
        "lro_advice": "Chelsio (cxgbe) 路由转发建议关闭 LRO/TOE，保留 RXCSUM/TXCSUM/MEXTPG",
        "ok_advice": "Chelsio (cxgbe) 硬件卸载健康，FreeBSD 原生线速运行",
    },
    "cxlv": {
        "family": "Chelsio T5/T6 SR-IOV VF (cxlv)",
        "pci_prefix": "t6vf",
        "lro_advice": "Chelsio SR-IOV VF (cxlv) 建议关闭 LRO/TOE",
        "ok_advice": "Chelsio SR-IOV VF (cxlv) 硬件卸载健康",
    },
    "cc": {
        "family": "Chelsio T6/T7 25/100/200GbE (cc)",
        "pci_prefix": "t7nex",
        "lro_advice": "Chelsio (cc) 路由转发建议关闭 LRO/TOE，保留 RXCSUM/TXCSUM/MEXTPG",
        "ok_advice": "Chelsio (cc) 硬件卸载健康，FreeBSD 原生线速运行",
    },
    "ccv": {
        "family": "Chelsio T6/T7 SR-IOV VF (ccv)",
        "pci_prefix": "t7vf",
        "lro_advice": "Chelsio SR-IOV VF (ccv) 建议关闭 LRO/TOE",
        "ok_advice": "Chelsio SR-IOV VF (ccv) 硬件卸载健康",
    },
    "cxgbe": {
        "family": "Chelsio T4/T5/T6 (cxgbe)",
        "pci_prefix": "t5nex",
        "lro_advice": "Chelsio (cxgbe) 路由转发建议关闭 LRO/TOE",
        "ok_advice": "Chelsio (cxgbe) 硬件卸载健康",
    },
    "cxgb": {
        "family": "Chelsio T3 10GbE (cxgb)",
        "pci_prefix": "cxgb",
        "lro_advice": "Chelsio T3 (cxgb) 路由转发建议关闭 LRO/TOE",
        "ok_advice": "Chelsio T3 (cxgb) 硬件卸载健康",
    },
    "enic": {
        "family": "Cisco UCS VIC 10/40GbE (enic)",
        "pci_prefix": "enic",
        "lro_advice": "Cisco UCS VIC (enic) 路由转发建议关闭 LRO",
        "ok_advice": "Cisco UCS VIC (enic) 硬件卸载健康",
    },
    "oce": {
        "family": "Emulex OneConnect 10GbE (oce)",
        "pci_prefix": "oce",
        "lro_advice": "Emulex OneConnect (oce) 路由转发建议关闭 LRO",
        "ok_advice": "Emulex OneConnect (oce) 硬件卸载健康",
    },
    "mxge": {
        "family": "Myricom Myri10GE 10GbE (mxge)",
        "pci_prefix": "mxge",
        "lro_advice": "Myricom (mxge) 建议关闭 LRO",
        "ok_advice": "Myricom (mxge) 硬件卸载健康",
    },
    "lio": {
        "family": "Cavium LiquidIO 10/25GbE (lio)",
        "pci_prefix": "lio",
        "lro_advice": "Cavium LiquidIO (lio) 建议关闭 LRO",
        "ok_advice": "Cavium LiquidIO (lio) 硬件卸载健康",
    },
    "aq": {
        "family": "Marvell / Aquantia AQC107/113 10GbE (atlantic)",
        "pci_prefix": "aq",
        "lro_advice": "Aquantia 10GbE (aq) 路由转发建议关闭 LRO",
        "ok_advice": "Aquantia 10GbE (aq) 硬件卸载健康",
    },
    "qlnxe": {
        "family": "QLogic / Marvell FastLinQ 10/25/100GbE (qlnxe)",
        "pci_prefix": "qlnxe",
        "lro_advice": "QLogic FastLinQ (qlnxe) 建议关闭 LRO",
        "ok_advice": "QLogic FastLinQ (qlnxe) 硬件卸载健康",
    },
    "qlnxev": {
        "family": "QLogic FastLinQ SR-IOV VF (qlnxev)",
        "pci_prefix": "qlnxev",
        "lro_advice": "QLogic FastLinQ VF (qlnxev) 建议关闭 LRO",
        "ok_advice": "QLogic FastLinQ VF (qlnxev) 硬件卸载健康",
    },
    "qlxgb": {
        "family": "QLogic 3200 10GbE (qlxgb)",
        "pci_prefix": "qlxgb",
        "lro_advice": "QLogic (qlxgb) 建议关闭 LRO",
        "ok_advice": "QLogic (qlxgb) 硬件卸载健康",
    },
    "qlxgbe": {
        "family": "QLogic 83xx 10GbE (qlxgbe)",
        "pci_prefix": "qlxgbe",
        "lro_advice": "QLogic (qlxgbe) 建议关闭 LRO",
        "ok_advice": "QLogic (qlxgbe) 硬件卸载健康",
    },
    "qlxge": {
        "family": "QLogic 81xx 10GbE (qlxge)",
        "pci_prefix": "qlxge",
        "lro_advice": "QLogic (qlxge) 建议关闭 LRO",
        "ok_advice": "QLogic (qlxge) 硬件卸载健康",
    },
    "sfxge": {
        "family": "Solarflare / AMD XtremeScale 10/25GbE (sfxge)",
        "pci_prefix": "sfxge",
        "lro_advice": "Solarflare (sfxge) 建议关闭 LRO",
        "ok_advice": "Solarflare (sfxge) 硬件卸载健康",
    },
    "msk": {
        "family": "Marvell Yukon II 1GbE (msk)",
        "pci_prefix": "msk",
        "lro_advice": "Marvell Yukon II (msk) 建议关闭 LRO",
        "ok_advice": "Marvell Yukon II (msk) 卸载状态正常",
    },
    "alc": {
        "family": "Qualcomm Atheros AR813x/815x/816x 1GbE (alc)",
        "pci_prefix": "alc",
        "lro_advice": "Atheros (alc) 建议关闭 LRO",
        "ok_advice": "Atheros (alc) 卸载状态正常",
    },
    "ale": {
        "family": "Qualcomm Atheros AR8121/8113 1GbE (ale)",
        "pci_prefix": "ale",
        "lro_advice": "Atheros (ale) 建议关闭 LRO",
        "ok_advice": "Atheros (ale) 卸载状态正常",
    },
    "re": {
        "family": "Realtek RTL8111/8168/8125/8126 (re)",
        "pci_prefix": "re",
        "lro_advice": "Realtek (re) 建议关闭 LRO 并优先安装 os-realtek-re 官方驱动",
        "ok_advice": "Realtek (re) 卸载状态正常（高负载偶发断流时建议安装 os-realtek-re 驱动并在 OPNsense 接口设置关闭硬件卸载）",
    },
    "rge": {
        "family": "Realtek RTL8125/8126/8127 2.5G/5G/10G (rge)",
        "pci_prefix": "rge",
        "lro_advice": "Realtek (rge) 建议关闭 LRO 保障 PF 转发稳定",
        "ok_advice": "Realtek (rge) 硬件卸载健康",
    },
    "ure": {
        "family": "Realtek RTL8152/8153/8156 USB 1G/2.5GbE (ure)",
        "pci_prefix": "ure",
        "lro_advice": "USB Realtek (ure) 路由转发建议关闭 LRO",
        "ok_advice": "USB Realtek (ure) 工作正常（长期高负载建议优先使用 PCIe 网卡）",
    },
    "axge": {
        "family": "ASIX AX88179 USB 3.0 1GbE (axge)",
        "pci_prefix": "axge",
        "lro_advice": "USB ASIX (axge) 建议关闭 LRO",
        "ok_advice": "USB ASIX (axge) 工作正常",
    },
    "muge": {
        "family": "Microchip LAN78xx USB 1GbE (muge)",
        "pci_prefix": "muge",
        "lro_advice": "USB LAN78xx (muge) 建议关闭 LRO",
        "ok_advice": "USB LAN78xx (muge) 工作正常",
    },
    "cdce": {
        "family": "USB CDC ECM Ethernet (cdce)",
        "pci_prefix": "cdce",
        "lro_advice": "USB CDC (cdce) 建议关闭 LRO",
        "ok_advice": "USB CDC Ethernet (cdce) 工作正常",
    },
    "urndis": {
        "family": "USB RNDIS / 5G MIFI Tether (urndis)",
        "pci_prefix": "urndis",
        "lro_advice": "USB RNDIS (urndis) 建议关闭 LRO",
        "ok_advice": "USB RNDIS / 5G 共享网卡 (urndis) 工作正常",
    },
    "vtnet": {
        "family": "Proxmox / KVM VirtIO NIC (vtnet)",
        "pci_prefix": "vtnet",
        "lro_advice": "VirtIO (vtnet) 建议关闭 LRO，并在宿主机配置多队列 virtio-net 与 vCPU 匹配",
        "ok_advice": "VirtIO (vtnet) 卸载配置健康（建议在宿主机保持多队列开启）",
    },
    "vmx": {
        "family": "VMware VMXNET3 (vmx)",
        "pci_prefix": "vmx",
        "lro_advice": "VMware VMXNET3 (vmx) 默认开启 LRO，路由转发强烈建议关闭 LRO",
        "ok_advice": "VMware VMXNET3 (vmx) 卸载配置健康",
    },
    "hn": {
        "family": "Microsoft Hyper-V Synthetic NIC (hn)",
        "pci_prefix": "hn",
        "lro_advice": "Hyper-V (hn) 建议关闭 LRO",
        "ok_advice": "Hyper-V (hn) 卸载配置健康",
    },
    "ena": {
        "family": "AWS Elastic Network Adapter (ena)",
        "pci_prefix": "ena",
        "lro_advice": "AWS ENA (ena) 建议关闭 LRO",
        "ok_advice": "AWS ENA (ena) 卸载配置健康",
    },
    "gve": {
        "family": "Google Cloud gVNIC (gve)",
        "pci_prefix": "gve",
        "lro_advice": "Google Cloud gVNIC (gve) 建议关闭 LRO",
        "ok_advice": "Google Cloud gVNIC (gve) 卸载配置健康",
    },
    "mana": {
        "family": "Microsoft Azure MANA 100GbE (mana)",
        "pci_prefix": "mana",
        "lro_advice": "Azure MANA (mana) 建议关闭 LRO",
        "ok_advice": "Azure MANA (mana) 卸载配置健康",
    },
}


def parse_pciconf_inventory(pciconf_text):
    """解析 FreeBSD `pciconf -lv` 输出，返回 {pci_dev_name: {vendor_id, device_id, vendor, device}}。"""
    inv = {}
    cur_name = None
    for line in pciconf_text.splitlines():
        m_hdr = re.match(r"^([a-zA-Z0-9_]+)@pci[^\s]+\s+(.*)$", line)
        if m_hdr:
            cur_name = m_hdr.group(1)
            rest = m_hdr.group(2)
            v_m = re.search(r"vendor=(0x[0-9a-fA-F]+)", rest)
            d_m = re.search(r"device=(0x[0-9a-fA-F]+)", rest)
            inv[cur_name] = {
                "vendor_id": v_m.group(1).lower() if v_m else "",
                "device_id": d_m.group(1).lower() if d_m else "",
                "vendor": "",
                "device": "",
            }
            continue
        if cur_name and cur_name in inv:
            m_kv = re.match(r"^\s+(vendor|device)\s*=\s*'([^']*)'", line)
            if m_kv:
                inv[cur_name][m_kv.group(1)] = m_kv.group(2).strip()
    return inv


def resolve_underlying_physical_devs(dev, ifconfig_fn=None, _seen=None):
    """递归穿透 vlan / lagg / bridge 逻辑接口，解析出底层真实物理网卡名列表。"""
    if _seen is None:
        _seen = set()
    if dev in _seen:
        return []
    _seen.add(dev)
    if ifconfig_fn is None:
        def _default_ifcfg(name):
            rc, out, _ = run_cmd(["/sbin/ifconfig", name])
            return out if rc == 0 else ""
        ifconfig_fn = _default_ifcfg

    out = ifconfig_fn(dev)
    if not out:
        return [dev]

    parents = []
    # VLAN: "vlan: 10 vlanproto: 802.1q ... parent interface: ix0" 或 "parent: mce0"
    m_vlan = re.search(r"parent(?:\s+interface)?:\s+([a-zA-Z0-9_.-]+)", out)
    if m_vlan:
        parents.append(m_vlan.group(1))
    # LAGG: "laggport: ice0 flags=..."
    for m_lagg in re.finditer(r"laggport:\s+([a-zA-Z0-9_.-]+)", out):
        parents.append(m_lagg.group(1))
    # BRIDGE: "member: igc0 flags=..."
    for m_br in re.finditer(r"member:\s+([a-zA-Z0-9_.-]+)", out):
        parents.append(m_br.group(1))

    if not parents:
        return [dev]

    resolved = []
    for p in parents:
        for leaf in resolve_underlying_physical_devs(p, ifconfig_fn, _seen):
            if leaf not in resolved:
                resolved.append(leaf)
    return resolved or [dev]


def identify_nic_hardware(phys_dev, pci_inv=None, sysctl_desc_fn=None):
    """结合驱动名、pciconf PCI Device ID 与 sysctl %desc 精准识别主流网卡芯片型号与画像。"""
    m = re.match(r"^([a-zA-Z]+)(\d+)$", phys_dev)
    drv = m.group(1) if m else re.sub(r"\d+$", "", phys_dev)
    unit = m.group(2) if m else ""
    profile = NIC_DRIVER_PROFILES.get(drv, {})

    pci_entry = None
    if pci_inv:
        pci_prefix = profile.get("pci_prefix", drv)
        pci_entry = pci_inv.get(f"{pci_prefix}{unit}") or pci_inv.get(phys_dev)

    model = ""
    sriov_vf = drv in ("ixv", "iavf", "ixlv", "cxlv", "ccv", "qlnxev")
    if pci_entry:
        key = (pci_entry.get("vendor_id", ""), pci_entry.get("device_id", ""))
        if key in NIC_PCI_MODELS:
            model, sriov_vf = NIC_PCI_MODELS[key]
        elif pci_entry.get("device"):
            dev_desc = pci_entry["device"]
            model = dev_desc
            if "virtual function" in dev_desc.lower() or "vf" in dev_desc.lower().split():
                sriov_vf = True

    if not model and sysctl_desc_fn and unit != "":
        desc = (sysctl_desc_fn(drv, unit) or "").strip()
        if desc:
            model = desc

    if not model:
        model = profile.get("family") or f"FreeBSD NIC ({drv})"
    elif f"({drv})" not in model and "mlx5" not in model.lower() and drv in NIC_DRIVER_PROFILES:
        model = f"{model} [{drv}]"

    return {
        "driver": drv,
        "model": model,
        "sriov_vf": sriov_vf,
        "lro_advice": profile.get(
            "lro_advice",
            "检测到 LRO 已开启：物理网卡路由转发建议关闭 LRO（可在设置一键关闭），保留 RXCSUM/TXCSUM",
        ),
        "ok_advice": profile.get("ok_advice", "硬件卸载配置健康，内核直连全速运行"),
    }


# Trial state lives under /var/run. The on-disk OPNsense model stays unchanged
# until the administrator confirms a successfully verified candidate.
TRIAL_FILE = PF_ANCHOR_FILE.with_name("scope-trial.json")
UPGRADE_TRIAL_FILE = PF_ANCHOR_FILE.with_name("upgrade-trial.json")
SCOPE_KEYS = ("scope_mode", "include_sources", "exclude_sources")
TRIAL_SECONDS = 60


def _upgrade_host():
    from types import SimpleNamespace
    return SimpleNamespace(
        TRIAL_FILE=TRIAL_FILE,
        UPGRADE_TRIAL_FILE=UPGRADE_TRIAL_FILE,
        PKG_BACKUP_DIR=PKG_BACKUP_DIR,
        helper_path=Path(__file__).resolve(),
        run_cmd=run_cmd,
        parse_env=parse_env,
        pf_lock=pf_lock,
        verify_active_plan=verify_active_plan,
        backup_db=backup_db,
        write_atomic=write_atomic,
        read_pid_and_proc=read_pid_and_proc,
        _ready=_ready,
    )


def _scope_values(env):
    return {k: env.get("DAED_" + k.upper(), "legacy" if k == "scope_mode" else "") for k in SCOPE_KEYS}


def _merge(env, scope):
    return {**env, **{"DAED_" + k.upper(): scope[k] for k in SCOPE_KEYS}}


def _pending():
    try:
        return json.loads(TRIAL_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        # A confirmation can finish while the detached guard wakes up.
        return None


def policy_env():
    env = parse_env()
    trial = _pending()
    if trial and trial["deadline"] > time.monotonic() and trial["original"] == env:
        env = _merge(env, trial["desired"])
    return env


def _save_scope(before, after):
    p = subprocess.run(["/usr/local/bin/php", str(Path(__file__).with_name("daed-scope.php"))],
                       input=json.dumps({"before": before, "after": after}),
                       capture_output=True, text=True, timeout=12)
    if p.returncode or "SCOPE_SAVED" not in p.stdout:
        raise RuntimeError("scope model save failed or conflicting edit")
    rc, _, _ = run_cmd(["/usr/local/sbin/configctl", "template", "reload", "OPNsense/Daed"], timeout=15)
    if rc or _scope_values(parse_env()) != after:
        raise RuntimeError("template readback mismatch")


def _restore_trial(trial):
    if trial.get("committing"):
        # A failed template reload may have already committed the XML.
        section = ET.parse(CONFIG_XML).find("OPNsense/Daed/general")
        if section is None:
            raise RuntimeError("scope model unavailable")
        stored = {k: section.findtext(k) or ("legacy" if k == "scope_mode" else "") for k in SCOPE_KEYS}
        old = _scope_values(trial["original"])
        if stored == trial["desired"]:
            _save_scope(stored, old)
        elif stored != old:
            raise RuntimeError("scope changed concurrently")
    TRIAL_FILE.unlink(missing_ok=True)
    # Never start a manually stopped service during rollback.
    rc, out, _ = run_cmd(["/sbin/ifconfig", "daed0"])
    if rc or not parse_tun_flags(out):
        if _release():
            raise RuntimeError("PF release unverified")
        return
    _apply_locked()
    verify_active_plan(parse_env())


def _trial_request(payload):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,8192}", payload):
        raise ValueError("bad payload")
    obj = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if not isinstance(obj, dict) or not all(isinstance(obj.get(k), str) for k in SCOPE_KEYS):
        raise ValueError("missing scope fields")
    if obj["scope_mode"] not in {"selected", "lan", "observe"}:
        raise ValueError("choose a mode")
    selected = obj["scope_mode"] == "selected"
    desired = {"scope_mode": obj["scope_mode"], "include_sources": "none", "exclude_sources": ""}
    for k in ("include_sources", "exclude_sources"):
        if k == "include_sources" and not selected:
            continue
        nets = networks(obj[k])
        if len(nets) > 256:
            raise ValueError("too many prefixes")
        desired[k] = ",".join(str(n) for n in nets)
    return desired


def _spawn_guard(token):
    rc, _, _ = run_cmd(["/usr/sbin/daemon", "-f", sys.executable, str(Path(__file__).resolve()),
                        "expire-scope", token], timeout=4)
    if rc:
        raise RuntimeError("cannot arm rollback")


def scope_preview(env, desired):
    ifaces = resolve_opnsense_interfaces(env.get("DAED_LAN_INTERFACES", "lan"))
    def scope(values):
        _, tables = compile_plan(values, ifaces, PF_TABLE_FILE)
        return [ipaddress.ip_network(n) for k, prefixes in tables.items()
                if k.startswith("daed_clients4") for n in prefixes]
    current = scope(env)
    wanted = scope(_merge(env, desired))
    rc, listing, _ = run_cmd(["/usr/sbin/arp", "-an"], timeout=3)
    clients = set()
    for host, dev in re.findall(r"\(([0-9.]+)\) at [\da-fA-F:]{17} on (\S+)", listing):
        if dev in {i["device"] for i in ifaces} and host not in {i.get("ip") for i in ifaces}:
            clients.add(ipaddress.IPv4Address(host))
    before = {addr for addr in clients if any(addr in net for net in current)}
    after = {addr for addr in clients if any(addr in net for net in wanted)}
    return {"status": "plan", "sampled": rc == 0, "known": len(clients),
            "before": len(before), "after": len(after), "added": len(after - before),
            "removed": len(before - after), "addresses": sum(n.num_addresses for n in ipaddress.collapse_addresses(wanted))}


def _transaction(action, payload):
    with pf_lock():
        trial = _pending()
        if action == "plan":
            return scope_preview(parse_env(), _trial_request(payload))
        if action == "trial":
            if trial:
                raise RuntimeError("another scope is pending")
            old = parse_env()
            desired = _trial_request(payload)
            if old.get("DAED_ENABLED") != "1" or not _ready().get("runtimeRunning"):
                raise RuntimeError("start the service first")
            verify_active_plan(old)
            env = _merge(old, desired)
            ifaces = resolve_opnsense_interfaces(env.get("DAED_LAN_INTERFACES", "lan"))
            _, tables = compile_plan(env, ifaces, PF_TABLE_FILE)
            ticket = os.urandom(16).hex()
            trial = {"id": ticket, "original": old, "desired": desired,
                     "deadline": time.monotonic() + TRIAL_SECONDS}
            write_atomic(TRIAL_FILE, json.dumps(trial))
            try:
                _spawn_guard(ticket)
                _apply_locked()
                verify_active_plan(env)
            except Exception:
                _restore_trial(trial)
                return {"status": "restored"}
            return {"status": "pending", "id": ticket,
                    "remaining": max(0, int(trial["deadline"] - time.monotonic())),
                    "prefixes": sum(len(v) for v in tables.values())}
        if not trial or trial["id"] != payload:
            return {"status": "expired"}
        if action == "confirm" and time.monotonic() < trial["deadline"]:
            if parse_env() != trial["original"]:
                raise RuntimeError("configuration changed during trial")
            try:
                if not _ready().get("runtimeRunning"):
                    raise RuntimeError("runtime unavailable")
                verify_active_plan(policy_env())
                if time.monotonic() >= trial["deadline"]:
                    raise RuntimeError("expired")
                trial["committing"] = True
                write_atomic(TRIAL_FILE, json.dumps(trial))
                _save_scope(_scope_values(trial["original"]), trial["desired"])
                verify_active_plan(parse_env())
                TRIAL_FILE.unlink()
            except Exception:
                _restore_trial(trial)
                return {"status": "restored"}
            return {"status": "confirmed"}
        _restore_trial(trial)
        return {"status": "restored"}


def scope_action(action, payload):
    if action == "expire-scope":
        # One local bounded rollback process, independent of the browser connection.
        while True:
            trial = _pending()
            if not trial or trial["id"] != payload:
                return 0
            left = trial["deadline"] - time.monotonic()
            if left <= 0:
                break
            time.sleep(min(1.0, left))
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            result = _transaction(action, payload)
    except (ValueError, OSError, RuntimeError, KeyError, ET.ParseError, subprocess.SubprocessError):
        result = {"status": "unverified" if TRIAL_FILE.exists() else "failed"}
    print(json.dumps(result))
    return 0


def parse_tun_flags(out):
    flags = re.search(r"\bflags=[0-9a-fA-F]+<([^>]+)>", out)
    return flags is not None and {"UP", "RUNNING"} <= set(flags[1].split(","))


def _ready():
    rc, out, _ = run_cmd(["/usr/local/bin/daed", "wait-ready", "--control", CTRL_SOCK,
                          "--timeout", "2s", "--json"], timeout=4)
    if rc == 0:
        try:
            data = json.loads(out)
            if isinstance(data, dict):
                return data
        except ValueError:
            pass
    return {}


def write_atomic(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="."+path.name+".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


@contextmanager
def pf_lock():
    import fcntl
    lock = PF_ANCHOR_FILE.with_name("policy.lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open("a+") as f:
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("policy update busy")
                time.sleep(0.05)
        yield


def _pf(*args):
    rc, out, err = run_cmd(["/sbin/pfctl", "-a", "daed", *map(str, args)])
    if rc:
        raise RuntimeError("pfctl " + " ".join(str(a) for a in args[:3]) + " failed")
    return out


def _normal_table(text):
    return {str(ipaddress.ip_network(line.strip(), strict=True)) for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")}


def _active_sources(name):
    return _normal_table(_pf("-t", name, "-T", "show"))


def _native_addresses():
    rc, out, _ = run_cmd(["/sbin/ifconfig", "-a"])
    if rc:
        raise RuntimeError("cannot read firewall interface addresses")
    return {str(ipaddress.ip_network(addr.split("%", 1)[0]))
            for addr in re.findall(r"^\s+inet6?\s+(\S+)", out, re.MULTILINE)}


def _desired_direct(env):
    if not PF_TABLE_FILE.is_file() or PF_TABLE_FILE.stat().st_size == 0:
        raise ValueError("core direct table missing")
    entries = _normal_table(PF_TABLE_FILE.read_text(encoding="utf-8"))
    required = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}
    if not required <= entries:
        raise ValueError("incomplete private bypass table")
    if env.get("DAED_BYPASS_MODE") in ("geoip_cn", "hybrid_cn") and not any(
        ipaddress.ip_network(x).is_global for x in entries
    ):
        raise ValueError("no public prefixes in GeoIP bypass table")
    entries.update(str(net) for net in networks(env.get("DAED_EXTRA_DIRECT_CIDRS", "")))
    entries.update(_native_addresses())
    return entries


def _check_rules(expected, tables):
    actual = [l.strip() for l in _pf("-sr").splitlines() if l.strip()]
    if not any(re.match(r"^pass quick on daed0 all no state$", l) for l in actual):
        raise RuntimeError("missing TUN pass rule")
    routes = [l for l in actual if "route-to" in l]
    plans = [l for l in expected if "route-to" in l]
    blocks = [line for line in expected if line.startswith("block ")]
    active_blocks = [line for line in actual if line.startswith("block ")]
    if len(blocks) != len(active_blocks) or any(
        not any(line.split(" in quick ", 1)[1] in a for a in active_blocks) for line in blocks
    ):
        raise RuntimeError("IPv6 fallback policy differs from plan")
    if len(routes) != 2 * len(plans) or len(actual) != 1 + len(routes) + len(blocks):
        raise RuntimeError("loaded PF rule count differs from plan")
    canonical = [re.sub(r" port = (https|443) ", " port 443 ",
                        re.sub(r" port = (domain|53) ", " port 53 ", row)) for row in routes]
    for proto in ("tcp", "udp"):
        ordered = [line.replace("{ tcp, udp }", proto) for line in plans]
        if [line for line in canonical if f" proto {proto} " in line] != ordered:
            raise RuntimeError("loaded PF route or order differs from plan")
    for name, nets in tables.items():
        if _active_sources(name) != set(nets):
            raise RuntimeError("loaded PF client table differs from plan")
    return actual


def _release():
    try:
        _pf("-F", "all")
        if _pf("-sr").strip():
            raise RuntimeError("PF rules still present after clear")
    except RuntimeError as exc:
        print("PF_CLEAR_ERROR:", exc, file=sys.stderr)
        return 1
    print("PF_ANCHOR_CLEARED")
    return 0


def clear_pf():
    try:
        with pf_lock():
            return _release()
    except (RuntimeError, OSError) as exc:
        print("PF_CLEAR_ERROR:", exc, file=sys.stderr)
        return 1


def apply_pf(check_only=False):
    try:
        with pf_lock():
            return _apply_locked(check_only)
    except (RuntimeError, OSError, ValueError) as exc:
        print("PF_ANCHOR_ERROR:", exc, file=sys.stderr)
        return 1


def _apply_locked(check_only=False):
    env = policy_env()
    ifaces = resolve_opnsense_interfaces(env.get("DAED_LAN_INTERFACES", "lan"))
    rc, out, _ = run_cmd(["/sbin/ifconfig", "daed0"])
    if rc or not parse_tun_flags(out):
        if not check_only and _release():
            return 1
        raise RuntimeError("daed0 is not UP and RUNNING")
    if not check_only:
        readiness = _ready()
        if not (readiness.get("ready", True) and readiness.get("runtimeRunning") and readiness.get("productReady")
                and not readiness.get("shuttingDown")):
            if _release():
                return 1
            raise RuntimeError("data plane not ready")
    rc, root, _ = run_cmd(["/sbin/pfctl", "-sr"])
    if rc or not re.search(r'^\s*anchor "daed"(?:\s|$)', root, re.MULTILINE):
        raise RuntimeError("parent PF anchor missing; check the OPNsense filter hook")
    rootdir = PF_ANCHOR_FILE.parent
    # Alternate immutable inputs so a failed candidate never overwrites the prior generation.
    previous = PF_ANCHOR_FILE.read_text(encoding="utf-8") if PF_ANCHOR_FILE.is_file() else ""
    slot = "b" if "pf_bypass_a.table" in previous else "a"
    direct = rootdir / ("pf_bypass_" + slot + ".table")
    route_file = rootdir / ("pf_route4_" + slot + ".table")
    lines, tables = compile_plan(env, ifaces, direct, route_file)
    contents = "\n".join(lines) + "\n"
    entries = _desired_direct(env)
    if linked(env):
        routes, state, summary = china.prepare(env, entries, DB_FILE, CONFIG_XML, run_cmd, "start")
        if china.unified(env) and not check_only:
            try:
                china.verify_core(state["current"])
            except china.Unsafe:
                # Reconcile an interrupted handover from the committed generation.
                china.set_core(write_atomic, state["current"])
            summary["coreRevision"] = summary["revision"]
        write_atomic(route_file, "\n".join(routes) + "\n")
    staging = rootdir / "pf.candidate"
    write_atomic(direct, "\n".join(sorted(entries)) + "\n")
    write_atomic(staging, contents)
    _pf("-nf", staging)
    if check_only:
        print("PF_PLAN_OK")
        return 0
    try:
        _pf("-f", staging)
        _pf("-t", "daed_direct", "-T", "replace", "-f", direct)
        if linked(env):
            _replace_routes(route_file, routes)
        _check_rules(lines, tables)
        if _active_sources("daed_direct") != entries:
            raise RuntimeError("loaded bypass prefixes differ from plan")
        os.replace(staging, PF_ANCHOR_FILE)
        if linked(env):
            china.commit(write_atomic, state, summary)
    except (RuntimeError, OSError, ValueError):
        # A failed write is not evidence that the prior policy is still in force.
        # Return the traffic to OPNsense. Only re-apply a verified candidate.
        if _release():
            raise RuntimeError("PF_APPLY_AND_RELEASE_FAILED")
        raise
    if egress.enabled(env) and mode_of(env) != "observe":
        import daed_egress_probe as probe
        if not probe.bootstrap(_egress_host(), env):
            print("DOMAIN_SELECTION_DEFERRED", file=sys.stderr)
    if env.get("DAED_DISABLE_LAN_LRO", "1") == "1":
        _tune_interfaces(ifaces)
    print("PF_ANCHOR_APPLIED")
    return 0


def _tune_interfaces(ifaces):
    tuned = set()
    all_ifaces = list(ifaces)
    try:
        all_ifaces.extend(resolve_opnsense_interfaces("wan"))
    except Exception:
        pass
    for item in all_ifaces:
        dev = item["device"]
        for cand in [dev] + resolve_underlying_physical_devs(dev):
            if cand in tuned:
                continue
            tuned.add(cand)
            rc, raw, _ = run_cmd(["/sbin/ifconfig", cand])
            if rc:
                print("NIC_CHECK_FAILED", file=sys.stderr)
                continue
            opts = re.search(r"options=[0-9a-fA-F]+<([^>]+)>", raw)
            enabled = set(opts[1].split(",")) if opts else set()
            for flags, action in (({"LRO"}, "-lro"), ({"TOE4", "TOE6"}, "-toe")):
                if flags & enabled and run_cmd(["/sbin/ifconfig", cand, action])[0]:
                    print("NIC_TUNING_FAILED", file=sys.stderr)


def sync_pf():
    rc, out, _ = run_cmd(["/sbin/ifconfig", "daed0"])
    if rc or not parse_tun_flags(out):
        return clear_pf()
    return apply_pf()


def _verify_base_plan(env, base):
    ifaces = resolve_opnsense_interfaces(env.get("DAED_LAN_INTERFACES", "lan"))
    lines, tables = compile_plan(env, ifaces, PF_TABLE_FILE)
    _check_rules(lines, tables)
    if _active_sources("daed_direct") != base:
        raise RuntimeError("bypass table out of sync")
    rc, root, _ = run_cmd(["/sbin/pfctl", "-sr"])
    if rc or not re.search(r'^\s*anchor "daed"(?:\s|$)', root, re.MULTILINE):
        raise RuntimeError("missing parent anchor")
    return tables


def verify_active_plan(env):
    base = _desired_direct(env)
    _verify_base_plan(env, base)
    if linked(env) and _active_sources(china.TABLE) != set(china.expected(env, base, DB_FILE)):
        raise RuntimeError("linked IPv4 table out of sync")


def _audit_selected(env, active, base, proofs):
    # This optional report must never write data, download databases or
    # prevent an independent source preview when a matcher is unavailable.
    ranges, named = [], {}
    if active and proofs.get("anchor") and not proofs.get("invalidTable"):
        try:
            ranges = china.ipv4(active)
            if proofs.get("core"):
                named["cn"] = china.ipv4(china.cached()["current"]["nets"])
            for group in ("private", "telegram"):
                named[group] = china.ipv4(china.protected_geo({group}))
        except (OSError, ValueError, TypeError):
            pass
    return rule_audit.selected(DB_FILE, pf=ranges, base=china.ipv4(base), named=named,
                               dns=env.get("DAED_DNS_HIJACK", "1") == "1")


def _replace_routes(path, entries):
    _pf("-t", china.TABLE, "-T", "replace", "-f", path)
    if _active_sources(china.TABLE) != set(entries):
        raise RuntimeError("IPv4 alias readback mismatch")


def _current_route_file():
    contents = PF_ANCHOR_FILE.read_text(encoding="utf-8")
    for slot in ("a", "b"):
        path = PF_ANCHOR_FILE.with_name("pf_route4_" + slot + ".table")
        if f'table <{china.TABLE}> persist file "{path}"' in contents.splitlines():
            return path
    raise RuntimeError("no managed table file")


def _capture_cross(view, env, base, active, tables, proof):
    """Capture only already verified running objects, never a staged update."""
    if (view is None or not china.unified(env) or env.get("DAED_ENABLED") != "1"
            or not proof.get("anchor") or not proof.get("core") or not proof.get("live", {}).get("equal")
            or TRIAL_FILE.exists() or not active or not tables):
        return
    sources = {k: sorted(v) for k, v in tables.items() if k.startswith("daed_clients4")}
    if not sources:
        return
    try:
        current = china.cached()["current"]
        china.verify_core(current)
        if current["id"][:12] != proof["activeRevision"]:
            return
        status, policies = _egress_status(env)
        if status["status"] in ("unavailable", "expired", "changed"):
            return
        view.update(egress=policies, alias=china.ipv4(current["nets"]), base=china.ipv4(base),
                    pf=china.ipv4(active), sources=sources, token=china.core_request(b"?").hex(),
                    hijack=env.get("DAED_DNS_HIJACK", "1") == "1")
    except (OSError, RuntimeError, TypeError, ValueError, KeyError):
        view.clear()


def _cross_current(view):
    """Check for a policy change while the optional geo analysis ran unlocked."""
    try:
        if not view or TRIAL_FILE.exists():
            return False
        env = parse_env()
        if not china.unified(env) or env.get("DAED_ENABLED") != "1" or mode_of(env) == "observe":
            return False
        base = _desired_direct(env)
        tables = _verify_base_plan(env, base)
        sources = {k: sorted(v) for k, v in tables.items() if k.startswith("daed_clients4")}
        return (view["hijack"] == (env.get("DAED_DNS_HIJACK", "1") == "1")
                and view["sources"] == sources and view["base"] == china.ipv4(base)
                and view["pf"] == china.ipv4(_active_sources(china.TABLE))
                and view.get("egress", []) == _egress_status(env)[1]
                and view["token"] == china.core_request(b"?").hex())
    except (OSError, RuntimeError, TypeError, ValueError, KeyError):
        return False


def _route_change(action, env, cross=None):
    if action not in ("auto", "preview", "sync", "restore"):
        raise china.Unsafe("未知联动操作")
    if action == "auto" and (not china.due(env) or TRIAL_FILE.exists() or mode_of(env) == "observe"):
        return {"status": "idle"}
    base = _desired_direct(env)
    if action != "preview":
        if not linked(env) or mode_of(env) == "observe" or env.get("DAED_ENABLED") != "1":
            raise china.Unsafe("请先启用联动并应用接管设置")
        if TRIAL_FILE.exists() or PF_ANCHOR_FILE.with_name("stopping").exists():
            raise china.Unsafe("服务或接管范围正在切换，请稍后重试")
        if not _ready().get("runtimeRunning"):
            raise china.Unsafe("服务尚未就绪")
        verify_active_plan(env)
    if action == "preview":
        active, anchor, tables = None, None, None
        if linked(env) and mode_of(env) != "observe":
            try:
                active = _active_sources(china.TABLE)
                tables = _verify_base_plan(env, base)
                anchor = True
            except (RuntimeError, OSError, ValueError):
                anchor = False
        _, _, info = china.prepare(env, base, DB_FILE, CONFIG_XML, run_cmd, action, active_pf=active)
        info["proofs"]["anchor"] = anchor
        info["egress"] = _egress_status(env)[0]
        _capture_cross(cross, env, base, active, tables, info["proofs"])
        return {"status": "ok", "preview": info, "rules": _audit_selected(env, active, base, info["proofs"])}
    routes, state, info = china.prepare(env, base, DB_FILE, CONFIG_XML, run_cmd, action)
    path = _current_route_file()
    previous = path.read_text(encoding="utf-8")
    before = _active_sources(china.TABLE)
    if not before or _normal_table(previous) != before:
        raise china.Unsafe("当前运行表与上次记录不一致，已暂停更新")
    pf_changed = before != set(routes)
    current = china.cached()["current"] if china.unified(env) else None
    core_changed = current is not None and current["id"] != state["current"]["id"]
    if china.unified(env):
        info["coreRevision"] = info["revision"]
    if pf_changed or core_changed:
        candidate = path.with_suffix(".candidate")
        if pf_changed:
            write_atomic(candidate, "\n".join(routes) + "\n")
        try:
            if core_changed:
                china.set_core(write_atomic, state["current"])
            if pf_changed:
                _replace_routes(candidate, routes)
            if _desired_direct(env) != base or parse_env() != env:
                raise RuntimeError("base changed during update")
            if current is not None:
                china.verify_core(state["current"])
            if pf_changed:
                os.replace(candidate, path)
            china.commit(write_atomic, state, info)
        except (OSError, RuntimeError, ValueError):
            try:
                if core_changed:
                    china.set_core(write_atomic, current)
                if pf_changed:
                    write_atomic(path, previous)
                    _replace_routes(path, before)
            except (OSError, RuntimeError, ValueError):
                _release()
                raise china.Unsafe("旧表恢复未确认，请立即检查接管状态")
            raise china.Unsafe("更新未通过校验，已恢复原表")
        finally:
            candidate.unlink(missing_ok=True)
    else:
        china.commit(write_atomic, state, info)
    return {"status": "ok", "changed": pf_changed or core_changed, "chinaroute": china.overview(env)}


def route_init():
    try:
        with pf_lock():
            if china.unified(parse_env()):
                china.bootstrap(write_atomic, CONFIG_XML, run_cmd)
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(str(exc) if isinstance(exc, china.Unsafe) else "ChinaRoute 初始化失败", file=sys.stderr)
        return 1


def route_action(action):
    cross = {} if action == "preview" else None
    try:
        with pf_lock():
            result = _route_change(action, parse_env(), cross)
    except (OSError, RuntimeError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, china.Unsafe) else "无法验证联动，请检查服务和地址库"
        if action != "preview":
            china.warn(write_atomic, reason)
        result = {"status": "failed", "reason": reason}
        if action == "preview":
            result["rules"] = rule_audit.selected(DB_FILE)
    if action == "preview":
        # Large geo files are only opened on an explicit preview, after the
        # policy lock is released. Sync and watchdog never import this code.
        try:
            import daed_crosslayer
            result["cross"] = daed_crosslayer.safe_inspect(DB_FILE, cross)
            if result["cross"]["status"] != "unavailable" and not _cross_current(cross):
                result["cross"] = {"status": "unavailable", "reason": "changed"}
        except (ImportError, AttributeError, MemoryError, RecursionError):
            result["cross"] = {"status": "unavailable", "reason": "input"}
    print(json.dumps(result, ensure_ascii=False))
    # configd script_output must return the structured error to WebGUI.
    return int(action == "auto" and result["status"] == "failed")


def verify_pf():
    """Read back the active anchor and tables without mutating the runtime."""
    try:
        with pf_lock():
            verify_active_plan(policy_env())
        print("PF_VERIFIED")
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print("PF_VERIFY_ERROR:", exc, file=sys.stderr)
        return 1


def backup_db(db_path=DB_FILE, backup_dir=BACKUP_DIR, keep=5, min_interval_sec=60):
    """使用 SQLite 在线备份 API 安全生成 daed.db 原子快照，自动清理旧快照仅留最近 keep 份。"""
    db_path = Path(db_path)
    backup_dir = Path(backup_dir)
    if not db_path.exists():
        print("DB_NOT_FOUND_SKIPPED")
        return 0
    backup_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(backup_dir, 0o750)
    except Exception:
        pass

    existing = sorted(backup_dir.glob("daed-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
    now = time.time()
    if existing and (now - existing[0].stat().st_mtime) < min_interval_sec:
        print(f"DB_BACKUP_RECENT_SKIPPED: {existing[0].name}")
        return 0

    ts = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    tmp_dst = backup_dir / f".daed-{ts}.db.tmp"
    final_dst = backup_dir / f"daed-{ts}.db"
    try:
        src_conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        dst_conn = sqlite3.connect(str(tmp_dst), timeout=5.0)
        with dst_conn:
            src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()
        os.replace(tmp_dst, final_dst)
        try:
            os.chmod(final_dst, 0o640)
        except Exception:
            pass
    except Exception as exc:
        try:
            if tmp_dst.exists():
                tmp_dst.unlink()
        except Exception:
            pass
        print(f"DB_BACKUP_WARN: {exc}", file=sys.stderr)
        return 1

    all_snaps = sorted(backup_dir.glob("daed-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in all_snaps[keep:]:
        try:
            old.unlink()
        except Exception:
            pass
    print(f"DB_BACKUP_OK: {final_dst.name}")
    return 0


def read_watchdog_pid():
    if WATCHDOG_PID_FILE.exists():
        try:
            wp = int(WATCHDOG_PID_FILE.read_text().strip())
            os.kill(wp, 0)
            return wp
        except Exception:
            return None
    return None


def reconfigure():
    if TRIAL_FILE.exists() or UPGRADE_TRIAL_FILE.exists():
        print("SCOPE_TRIAL_PENDING")
        return 1
    enabled = parse_env().get("DAED_ENABLED") == "1"
    action = "onerestart" if enabled else "onestop"
    rc, out, _ = run_cmd(["/usr/local/etc/rc.d/daed", action], timeout=60)
    marker = "DAED_OK_STARTED" if enabled else "DAED_OK_STOPPED"
    if rc or marker not in out.splitlines():
        print("DAED_RECONFIGURE_FAILED")
        return 1
    print(marker)
    return 0


def read_pid_and_proc():
    pid = None
    if PID_FILE.exists():
        try:
            p = int(PID_FILE.read_text().strip())
            os.kill(p, 0)
            pid = p
        except Exception:
            pid = None
    if pid is None:
        rc, out, _ = run_cmd(["/bin/pgrep", "-f", "/usr/local/bin/daed run"])
        if rc == 0 and out.strip():
            try:
                pid = int(out.strip().splitlines()[0])
            except Exception:
                pid = None
    if pid is None:
        return None
    rc, out, _ = run_cmd(["/bin/ps", "-p", str(pid), "-o", "rss=", "-o", "etime="])
    rss_kb = 0
    etime = ""
    if rc == 0 and out.strip():
        parts = out.strip().split()
        if parts:
            try:
                rss_kb = int(parts[0])
            except Exception:
                pass
        if len(parts) > 1:
            etime = parts[1]
    return {"pid": pid, "rss_mb": round(rss_kb / 1024.0, 1), "uptime": etime}


def _tun_link_counts(output):
    """Only the interface row carries queue losses. Address rows repeat traffic."""
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if not rows or rows[0][:3] != ["Name", "Mtu", "Network"]:
        return {}
    header = rows[0]
    links = [row for row in rows[1:] if len(row) > 2 and row[0] == "daed0"
             and row[2].startswith("<Link#")]
    if len(links) != 1 or len(links[0]) != len(header) or len(set(header)) != len(header):
        return {}
    row = dict(zip(header, links[0]))
    required = ("Ipkts", "Ierrs", "Idrop", "Ibytes", "Opkts", "Oerrs", "Obytes")
    fields = required + (("Drop",) if "Drop" in row else ())
    if any(not re.fullmatch(r"[0-9]{1,20}", row.get(key, "")) for key in fields):
        return {}
    # FreeBSD's Drop is the interface *output* queue. On TUN this is the
    # direction from PF to the daemon, distinct from Idrop and write retries.
    counts = {key.lower(): int(row[key]) for key in required}
    counts["odrop"] = int(row["Drop"]) if "Drop" in row else None
    return counts


def inspect_tun():
    rc, out, _ = run_cmd(["/sbin/ifconfig", "daed0"])
    if rc != 0:
        return {"exists": False, "up": False}
    mtu_m = re.search(r"mtu (\d+)", out)
    ipv4_m = re.search(r"inet (\S+) --> (\S+)", out)
    ipv6_m = re.search(r"inet6 (fd00:daed::\S+)", out)
    info = {
        "exists": True,
        "up": parse_tun_flags(out),
        "mtu": int(mtu_m.group(1)) if mtu_m else 1500,
        "ipv4": f"{ipv4_m.group(1)} -> {ipv4_m.group(2)}" if ipv4_m else "",
        "ipv6": ipv6_m.group(1) if ipv6_m else "",
        "ipkts": 0,
        "ibytes": 0,
        "opkts": 0,
        "obytes": 0,
        "ierrs": 0,
        "oerrs": 0,
        "idrop": 0,
        "odrop": None,
        "counters_valid": False,
        "rx_bps": 0,
        "tx_bps": 0,
    }
    rc2, ns_out, _ = run_cmd(["/usr/bin/netstat", "-I", "daed0", "-n", "-b", "-d"])
    if rc2 == 0:
        counts = _tun_link_counts(ns_out)
        if counts:
            info.update(counts, counters_valid=True)
    if not info["counters_valid"]:
        return info
    # 计算实时速率（基于上一次缓存快照）
    now = time.time()
    prev = None
    if STATS_CACHE.exists():
        try:
            prev = json.loads(STATS_CACHE.read_text(encoding="utf-8"))
        except Exception:
            prev = None
    if prev and now > prev.get("ts", 0):
        dt = now - prev["ts"]
        if 0.2 <= dt <= 60:
            info["rx_bps"] = max(0, int((info["ibytes"] - prev.get("ibytes", info["ibytes"])) / dt))
            info["tx_bps"] = max(0, int((info["obytes"] - prev.get("obytes", info["obytes"])) / dt))
    try:
        STATS_CACHE.parent.mkdir(parents=True, exist_ok=True)
        write_atomic(STATS_CACHE, json.dumps({"ts": now, "ibytes": info["ibytes"], "obytes": info["obytes"]}))
    except Exception:
        pass
    return info


# Only these aggregate fields ever reach the web API. Addresses, interface
# names, per-connection details and arbitrary future fields stay private.
_PERF_FIELDS = (
    "instance", "rx_ip_bytes_window", "tx_ip_bytes_window",
    "age_ms", "interval_ms", "turns_window", "work_p95_bound_us", "work_max_us",
    "tcp_active", "tcp_peak", "tcp_capacity", "tcp_accepted", "tcp_rejected",
    "bridge_errors", "half_open_expired", "idle_expired", "closing_expired",
    "tun_read_packets", "tun_written_packets", "tun_read_bytes", "tun_written_bytes",
    "tun_read_errors", "tun_write_errors", "parse_rejects", "poll_errors", "signal_errors",
    "tun_backpressure", "tun_retries_ok", "tun_queue_full", "tun_pending",
    "tun_pending_peak", "tun_pending_capacity",
    "udp_in_depth", "udp_in_peak", "udp_in_capacity", "udp_in_full", "udp_in_closed",
    "udp_out_depth", "udp_out_peak", "udp_out_capacity", "udp_out_full",
    "udp_out_closed", "udp_out_invalid",
)
_READINESS_FIELDS = ("ok", "ready", "productReady", "runtimeRunning", "runtimeRequired", "shuttingDown")


def performance_sample(readiness):
    """Expose a complete, recent worker sample or an explicit unavailable state."""
    unknown = {"state": "unknown"}
    if not isinstance(readiness, dict) or not readiness:
        return unknown
    if "freebsdTun" not in readiness:
        return {"state": "unsupported"}
    engine = readiness["freebsdTun"]
    if not isinstance(engine, dict) or engine.get("busy"):
        return unknown
    if engine.get("workerFailed") is True:
        return {"state": "failed"}
    if engine.get("active") is False:
        return {"state": "inactive"}
    metrics = engine.get("stats")
    if engine.get("active") is not True or not isinstance(metrics, dict):
        return unknown
    if type(metrics.get("schema")) is not int or metrics["schema"] != 1:
        return {"state": "unsupported"}
    if metrics.get("valid") is False:
        return {"state": "warming"}
    if metrics.get("valid") is not True or metrics.get("reactor") not in ("kqueue", "poll"):
        return unknown
    sample = {key: metrics.get(key) for key in _PERF_FIELDS}
    if any(type(v) is not int or not 0 <= v <= 2**53-1 for v in sample.values()):
        return unknown
    cpu = metrics.get("cpu_permille")
    if cpu is not None and (type(cpu) is not int or not 0 <= cpu <= 1000):
        return unknown
    if not sample["interval_ms"] or sample["work_p95_bound_us"] > sample["work_max_us"]:
        return unknown
    for prefix, used in (("tcp", "active"), ("udp_in", "depth"), ("udp_out", "depth"),
                         ("tun_pending", "")):
        capacity = sample[prefix + "_capacity"]
        current = sample[prefix + "_" + used if used else prefix]
        if not capacity or max(current, sample[prefix + "_peak"]) > capacity:
            return unknown
    if sample["age_ms"] > 3500 or sample["interval_ms"] > 5000:
        return {"state": "stale", "age_ms": sample["age_ms"]}
    # Optional on older cores. The two visit counts cover the same window
    # as turns_window. Never expose flow keys or an unvalidated worker object.
    sched = metrics.get("schedule")
    if isinstance(sched, dict):
        counters = {key: sched.get(key) for key in ("shards", "peak", "checked", "skipped")}
        if (all(type(v) is int and 0 <= v <= 2**53 - 1 for v in counters.values())
                and 1 <= counters["shards"] <= sample["tcp_capacity"]
                and counters["peak"] <= sample["tcp_peak"]
                and counters["checked"] + counters["skipped"] <= sample["turns_window"] * sample["tcp_peak"]):
            sample["schedule"] = counters
    # Only TUN read notifications carry an if_snd sample. Direct poll reads do not.
    # This peak is a lower bound, distinct from interface drops and write backlog.
    queue = metrics.get("ingress")
    if isinstance(queue, dict):
        fields = ("samples", "peak", "at_128", "at_512", "at_960", "full_batches",
                  "bulk_turns", "upload_peak", "limited_turns", "yields")
        if "download_peak" in queue or "mixed_turns" in queue:
            fields += ("download_peak", "mixed_turns")
        values = {k: queue.get(k) for k in fields}
        turns = metrics.get("turns")
        if (type(turns) is int and 0 <= turns <= 2**53 - 1
                and all(type(v) is int and 0 <= v <= 2**53 - 1 for v in values.values())
                and values["at_960"] <= values["at_512"] <= values["at_128"] <= values["samples"] <= turns
                and all(bool(values["at_" + str(n)]) == (values["peak"] >= n) for n in (128, 512, 960))
                and bool(values["samples"]) == bool(values["peak"])
                and max(values["upload_peak"], values.get("download_peak", 0)) <= sample["tcp_accepted"]
                and values["yields"] <= values["bulk_turns"]
                and values.get("mixed_turns", 0) <= turns
                and values["full_batches"] + values["yields"] <= turns
                and max(values["bulk_turns"], values["limited_turns"]) <= turns):
            sample["ingress"] = values
    # Queued return traffic uses a separate bounded pool. Pending includes
    # writes that have completed but whose receipts have not been collected.
    writer = metrics.get("writer")
    if isinstance(writer, dict):
        fields = ("starts", "fallback", "full", "pending", "peak", "capacity",
                  "cpu_us", "frames", "groups")
        timing = ("queue_max_us", "write_max_us", "slow_groups")
        if any(k in writer for k in timing):
            fields += timing
        values = {k: writer.get(k) for k in fields}
        turns = metrics.get("turns")
        if (type(turns) is int and 0 < turns <= 2**53 - 1
                and all(type(v) is int and 0 <= v <= 2**53 - 1 for v in values.values())
                and max(values["starts"], values["fallback"]) <= 1
                and 0 < values["capacity"] <= 256
                and values["pending"] <= values["peak"] <= values["capacity"]
                and values["frames"] <= sample["tun_written_packets"]
                and values["groups"] <= values["frames"] + sample["tun_write_errors"]
                and values["frames"] <= values["groups"] * values["capacity"]
                and values["full"] <= turns
                and values.get("slow_groups", 0) <= values["groups"]
                and bool(values.get("slow_groups")) == (max(
                    values.get("queue_max_us", 0), values.get("write_max_us", 0)) > 5000)
                and (values["groups"] or not any(values.get(k) for k in timing))
                and (values["starts"] or not any(values[k] for k in
                     ("full", "peak", "cpu_us", "frames", "groups")))):
            sample["writer"] = values
    # Aggregate time spent servicing runnable work only. Never report this as RTT.
    batch = metrics.get("batch")
    if isinstance(batch, dict):
        values = {k: batch.get(k) for k in ("p99_us", "max_us", "over_5ms", "over_25ms", "turns")}
        if "wait_excess_us" in batch:
            values["wait_excess_us"] = batch["wait_excess_us"]
        if (all(type(v) is int and 0 <= v <= 2**53 - 1 for v in values.values())
                and type(metrics.get("turns")) is int
                and 0 < values["turns"] == metrics["turns"]
                and values["p99_us"] <= values["max_us"]
                and values["over_25ms"] <= values["over_5ms"] <= values["turns"]
                and bool(values["over_5ms"]) == (values["max_us"] > 5000)
                and bool(values["over_25ms"]) == (values["max_us"] > 25000)):
            sample["batch"] = values
    # Carrier counters are per process. Burst counters reset with the TUN worker.
    # A scheduled ACK may be counted one turn before the following probe.
    for key, fields in (
        ("carrier", ("attached", "choices", "changed", "unavailable", "observed_retransmissions")),
        ("parallel_upload", ("probes", "hits")),
    ):
        block = metrics.get(key)
        if not isinstance(block, dict):
            continue
        known = {field: block.get(field) for field in fields}
        if not all(type(v) is int and 0 <= v <= 2**53 - 1 for v in known.values()):
            continue
        if key == "carrier":
            if known["changed"] + known["unavailable"] > known["choices"]:
                continue
        elif known["hits"] > known["probes"]:
            continue
        sample[key] = known
    # The guard is optional and has a separate circuit breaker. Never forward
    # the original sample or any descriptor, remote address, or stream ID.
    tail = metrics.get("h2_tail")
    if isinstance(tail, dict) and tail.get("state") in ("off", "armed", "stopped"):
        known = {field: tail.get(field) for field in (
            "sent", "acked", "early_retransmissions", "limited", "frame_bytes", "matched")}
        if (all(type(v) is int and 0 <= v <= 2**53 - 1 for v in known.values())
                and known["early_retransmissions"] <= known["acked"] <= known["sent"]
                and known["frame_bytes"] == 3072):
            sample["h2_tail"] = dict(known, state=tail["state"])
    # A blocked write can succeed on retry. Count only terminal failures.
    sample["udp_dropped"] = sum(sample[k] for k in (
        "udp_in_full", "udp_in_closed", "udp_out_full", "udp_out_closed", "udp_out_invalid"))
    sample["tun_failed"] = sample["tun_queue_full"] + sample["tun_write_errors"]
    # Older workers expose totals only. Publish a breakdown only if it agrees
    # with the total and contains nothing except known integer counters.
    for key, total, fields in (
        ("reject_details", "parse_rejects", ("ip", "other", "fragment", "udp", "tcp", "syn")),
        ("bridge_details", "bridge_errors", ("reset", "pipe", "refused", "other")),
    ):
        details = metrics.get(key)
        if not isinstance(details, dict):
            continue
        counts = {name: details.get(name) for name in fields}
        if (all(type(v) is int and v >= 0 for v in counts.values())
                and sum(counts.values()) == sample[total]):
            sample[key] = counts
    sample.update(state="active", reactor=metrics["reactor"], cpu_permille=cpu)
    return sample


def _direct_count(table="daed_direct"):
    # Request only the table metadata on normal refreshes. Plan verification
    # still reads the full tables and compares contents and rules exactly.
    rc, out, _ = run_cmd(["/sbin/pfctl", "-a", "daed", "-vvs", "Tables"])
    if rc == 0:
        counts = re.findall(
            r"(?m)^[^\s]+[ \t]+" + re.escape(table) + r"[ \t]+daed[ \t]*\r?\n[ \t]+Addresses:[ \t]+([0-9]{1,10})[ \t]*\r?$",
            out)
        if len(counts) == 1:
            return int(counts[0])
    rc, out, _ = run_cmd(["/sbin/pfctl", "-a", "daed", "-t", table, "-T", "show"])
    return sum(bool(line.strip()) for line in out.splitlines()) if rc == 0 else None


def inspect_pf():
    rc, rules_out, _ = run_cmd(["/sbin/pfctl", "-a", "daed", "-vsr"])
    rule_count = hit_packets = hit_bytes = routes = 0
    active = False
    if rc == 0:
        for line in rules_out.splitlines():
            s = re.sub(r"^@\d+\s+", "", line.strip())
            if re.match(r"^(pass|block)\s", s):
                rule_count += 1
                active = "route-to (daed0 " in s
                if active:
                    routes += 1
            match = re.search(r"Packets:\s+(\d+)\s+Bytes:\s+(\d+)", s)
            if match and active:
                hit_packets += int(match[1])
                hit_bytes += int(match[2])
    selected = china.TABLE if "<daed_route4>" in rules_out and not rc else "daed_direct"
    table_count = _direct_count(selected)
    return {
        "readable": rc == 0,
        "anchor_loaded": rule_count > 0,
        "rule_count": rule_count,
        "routes": routes,
        "hit_packets": hit_packets,
        "hit_bytes": hit_bytes,
        "direct_table_entries": table_count,
        "direct_table": selected,
        "table_readable": table_count is not None,
    }


def cached_inventory(env, ttl=120):
    """Cache immutable and slow-changing hardware data, never PF or readiness."""
    cache = STATS_CACHE.with_name("nic_inventory.json")
    key = [env.get("DAED_LAN_INTERFACES"), CONFIG_XML.stat().st_mtime_ns if CONFIG_XML.is_file() else 0]
    try:
        saved = json.loads(cache.read_text(encoding="utf-8"))
        if (saved.get("key") == key and 0 <= time.time() - saved["at"] < ttl
                and isinstance(saved.get("nics"), list)):
            return saved["nics"]
    except (ValueError, OSError, AttributeError, TypeError, KeyError):
        pass
    nics = inspect_nics(env)
    try:
        write_atomic(cache, json.dumps({"key": key, "at": time.time(), "nics": nics}))
    except OSError:
        pass
    return nics


def inspect_nics(env, ifconfig_fn=None, pciconf_text=None, sysctl_desc_fn=None):
    ifaces = resolve_opnsense_interfaces(env.get("DAED_LAN_INTERFACES", "lan"))
    if ifconfig_fn is None:
        def _default_ifcfg(name):
            rc, out, _ = run_cmd(["/sbin/ifconfig", name])
            return out if rc == 0 else ""
        ifconfig_fn = _default_ifcfg
    if pciconf_text is None:
        rc_pci, pci_out, _ = run_cmd(["/usr/sbin/pciconf", "-lv"])
        pciconf_text = pci_out if rc_pci == 0 else ""
    if sysctl_desc_fn is None:
        def _default_desc(drv, unit):
            rc_d, d_out, _ = run_cmd(["/sbin/sysctl", "-n", f"dev.{drv}.{unit}.%desc"])
            return d_out.strip() if rc_d == 0 else ""
        sysctl_desc_fn = _default_desc

    pci_inv = parse_pciconf_inventory(pciconf_text)
    nics = []
    for item in ifaces:
        dev = item["device"]
        out = ifconfig_fn(dev)
        if not out:
            continue
        phys_devs = resolve_underlying_physical_devs(dev, ifconfig_fn=ifconfig_fn)
        primary_phys = phys_devs[0] if phys_devs else dev
        phys_out = ifconfig_fn(primary_phys) if primary_phys != dev else out
        hw = identify_nic_hardware(primary_phys, pci_inv=pci_inv, sysctl_desc_fn=sysctl_desc_fn)

        # 汇总逻辑口与全部底层物理口的卸载开关，确保 VLAN/LAGG 下也能准确暴露底层 LRO/TOE
        all_opts = set()
        for target_out in [out] + [ifconfig_fn(p) for p in phys_devs]:
            opt_m = re.search(r"options=[0-9a-fA-F]+<([^>]+)>", target_out or "")
            if opt_m:
                all_opts.update(opt_m.group(1).split(","))

        media_m = re.search(r"media:\s+(.+)", phys_out or out)
        mtu_m = re.search(r"mtu (\d+)", out)
        has_lro = "LRO" in all_opts
        has_toe = "TOE4" in all_opts or "TOE6" in all_opts
        has_rxcsum = "RXCSUM" in all_opts
        has_txcsum = "TXCSUM" in all_opts
        has_tso = "TSO4" in all_opts or "TSO6" in all_opts
        has_mextpg = "MEXTPG" in all_opts
        has_vlan_hwcsum = "VLAN_HWCSUM" in all_opts

        if has_lro or has_toe:
            advice = hw["lro_advice"]
            advice_level = "warn"
        else:
            advice = hw["ok_advice"]
            advice_level = "ok"

        nics.append(
            {
                "key": item["key"],
                "device": dev,
                "physical_devs": phys_devs,
                "driver": hw["driver"],
                "sriov_vf": hw["sriov_vf"],
                "descr": item["descr"],
                "model": hw["model"],
                "media": media_m.group(1).strip() if media_m else "active",
                "mtu": int(mtu_m.group(1)) if mtu_m else 1500,
                "lro": has_lro,
                "toe": has_toe,
                "rxcsum": has_rxcsum,
                "txcsum": has_txcsum,
                "tso": has_tso,
                "mextpg": has_mextpg,
                "vlan_hwcsum": has_vlan_hwcsum,
                "advice": advice,
                "advice_level": advice_level,
            }
        )
    return nics


def set_db_running(val_str):
    """仅当 daed.db 已初始化且存在 systems 行时，更新 running 标记（供 rc.d/daed start 唤醒待机态）。"""
    db_path = Path("/usr/local/etc/daed/daed.db")
    if not db_path.exists():
        return 0
    target = 1 if str(val_str).strip() in ("1", "true", "True") else 0
    try:
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='systems'")
        if cur.fetchone():
            cur.execute("UPDATE systems SET running = ?", (target,))
            conn.commit()
        conn.close()
    except Exception as exc:
        print(f"SET_DB_RUNNING_WARN: {exc}", file=sys.stderr)
        return 1
    return 0


def health_state(proc, readiness, tun, pf, mode):
    if not pf.get("readable"):
        return "unknown"
    if not proc:
        return "degraded" if pf["routes"] else "stopped"
    if not readiness:
        return "unknown"
    if readiness.get("shuttingDown"):
        return "stopping"
    if not readiness.get("runtimeRunning"):
        if pf["routes"]:
            return "degraded"
        if readiness.get("productReady") and not readiness.get("runtimeRequired"):
            return "standby"
        return "starting"
    if readiness.get("ready") is False:
        return "degraded"
    if not readiness.get("productReady") or not tun.get("up"):
        return "degraded"
    if mode == "observe":
        return "observe" if pf["routes"] == 0 else "degraded"
    if not pf.get("table_readable"):
        return "unknown"
    if not pf["routes"] or not pf.get("direct_table_entries"):
        return "degraded"
    return "running"


def telemetry():
    env = policy_env()
    proc = read_pid_and_proc()
    rc_v, out_v, _ = run_cmd(["/usr/local/bin/daed", "--version"])
    readiness = _ready() if proc else {}
    tun = inspect_tun()
    pf = inspect_pf()
    scope = mode_of(env)
    svc_status = health_state(proc, readiness, tun, pf, scope)
    data = {
        "running": proc is not None,
        "status": svc_status,
        "scope": scope,
        "trial_pending": TRIAL_FILE.exists(),
        "upgrade_pending": UPGRADE_TRIAL_FILE.exists(),
        "enabled": env.get("DAED_ENABLED", "0") == "1",
        "listen_addr": env.get("DAED_LISTEN_ADDR", "127.0.0.1"),
        "listen_port": int(env.get("DAED_LISTEN_PORT", "2023") or 2023),
        "bypass_mode": env.get("DAED_BYPASS_MODE", "geoip_cn"),
        "chinaroute": china.overview(env),
        "dns_hijack": env.get("DAED_DNS_HIJACK", "1") == "1",
        "ipv6_proxy": env.get("DAED_IPV6_PROXY", "0") == "1",
        "version": out_v.strip() if rc_v == 0 else "",
        "proc": proc or {"pid": None, "rss_mb": 0, "uptime": "-"},
        "readiness": {k: readiness[k] for k in _READINESS_FIELDS if type(readiness.get(k)) is bool},
        "performance": performance_sample(readiness),
        "tun": tun,
        "pf": pf,
        "nics": cached_inventory(env),
    }
    print(json.dumps(data, ensure_ascii=False))
    return 0


def _skip_dns_name(packet, position):
    while position < len(packet):
        length = packet[position]
        if length & 0xc0 == 0xc0:
            if position + 2 > len(packet):
                raise ValueError("incomplete DNS pointer")
            return position + 2
        if length > 63:
            raise ValueError("invalid DNS label")
        position += 1 + length
        if length == 0:
            return position
    raise ValueError("truncated DNS name")


def validate_dns_reply(query, packet):
    if len(packet) < 12 or packet[:2] != query[:2]:
        raise ValueError("DNS transaction mismatch")
    _, flags, qd, an, _, _ = struct.unpack_from("!6H", packet)
    if not flags & 0x8000 or flags & 0x7a00:
        raise ValueError("DNS response invalid or truncated")
    code = flags & 15
    if code:
        raise ValueError({2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(code, f"RCODE {code}"))
    if qd != 1 or packet[12:len(query)].lower() != query[12:].lower():
        raise ValueError("DNS question mismatch")
    i = len(query)
    for _ in range(an):
        i = _skip_dns_name(packet, i)
        if i + 10 > len(packet):
            raise ValueError("incomplete DNS answer")
        kind, klass, _, length = struct.unpack_from("!HHIH", packet, i)
        i += 10
        if i + length > len(packet):
            raise ValueError("incomplete DNS data")
        if kind == 1 and klass == 1 and length == 4:
            return True
        i += length
    raise ValueError("no usable A record")


def dns_probe():
    t0 = time.monotonic()
    try:
        q = os.urandom(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05baidu\x03com\x00\x00\x01\x00\x01"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3.0)
            sock.connect(("223.5.5.5", 53))
            sock.send(q)
            validate_dns_reply(q, sock.recv(4096))
        return True, f"收到有效的 A 记录，耗时 {int((time.monotonic()-t0)*1000)} ms"
    except (ValueError, OSError) as exc:
        return False, f"DNS 探测异常 · {exc}"


def _dns_route_source(peer):
    # UDP connect selects the source without sending a packet. Only use numeric
    # addresses obtained from the running daemon, never a hostname or a URL.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((str(peer), 53))
        return ipaddress.IPv4Address(probe.getsockname()[0])


def dns_route_check(pid):
    """Compare live direct UDP/53 sockets with a newly selected IPv4 source."""
    rc, output, _ = run_cmd(["/usr/bin/sockstat", "-4", "-c", "-P", "udp", "-p", "53"], timeout=3)
    if rc:
        return "warn", "无法读取 DAED 的 DNS 连接"
    sources = {}
    checked = stale = 0
    for line in output.splitlines():
        row = line.split()
        if len(row) < 7 or row[2] != str(pid) or row[4] != "udp4":
            continue
        remote, _, port = row[6].rpartition(":")
        if port != "53":
            continue
        try:
            peer = ipaddress.IPv4Address(remote)
            local = ipaddress.IPv4Address(row[5].rpartition(":")[0])
            if peer not in sources:
                if len(sources) >= 32:
                    return "warn", "上游较多，未能核对全部 UDP 连接"
                sources[peer] = _dns_route_source(peer)
        except (OSError, ValueError):
            return "warn", "暂时无法确认 DNS 出口，请在网络恢复后复查"
        checked += 1
        stale += int(sources[peer] != local)
    if not checked:
        return "idle", "当前没有可核对的 IPv4 UDP 53 连接"
    if stale:
        return "warn", f"{stale}/{checked} 条连接的源地址与当前路由不同。发起新查询后再核对"
    return "pass", f"{checked} 条 IPv4 UDP 53 连接的源地址与当前路由一致"


def diagnose():
    env = policy_env()
    proc = read_pid_and_proc()
    readiness = _ready() if proc else {}
    tun = inspect_tun()
    pf = inspect_pf()
    nics = inspect_nics(env)
    checks = []
    mode = mode_of(env)
    status = health_state(proc, readiness, tun, pf, mode)
    standby = status in ("standby", "stopped")
    active = status in ("running", "observe")

    def add(name, level, detail):
        checks.append({"name": name, "status": level, "detail": detail})

    add("核心进程与控制通道", "pass" if proc and readiness.get("productReady") else "fail",
        f"PID {proc['pid']} · 内存 {proc['rss_mb']} MiB · {status}" if proc else "未检测到核心进程")
    if not tun.get("up"):
        add("TUN 数据面", "warn" if standby else "fail",
            "当前未接管" if standby else "daed0 未就绪")
    elif not tun.get("counters_valid"):
        add("TUN 数据面", "warn", "接口在线，无法读取收发计数")
    else:
        errors = tun["ierrs"] + tun["oerrs"]
        outgoing = tun.get("odrop")
        behind = "未知" if outgoing is None else str(outgoing)
        add("TUN 数据面", "warn" if tun["idrop"] or outgoing or errors else "pass",
            f"MTU {tun['mtu']} · 收 {tun['ipkts']} / 发 {tun['opkts']} 包 · "
            f"内核至 DAED 累计丢包 {behind} · DAED 至内核累计丢包 {tun['idrop']} · 错误 {errors}")
    if standby and pf["readable"] and not pf["routes"]:
        add("PF 规则与直连表", "warn", "已停止牵引，沿用系统策略")
    elif not active:
        add("PF 规则与直连表", "fail", "运行状态与数据面不一致或暂时无法核实")
    else:
        try:
            with pf_lock():
                verify_active_plan(env)
            level = "pass"
            detail = f"已核对 {pf['routes']} 条牵引规则 · {pf['direct_table_entries']} 条直连前缀"
        except (RuntimeError, OSError, ValueError):
            level, detail = "fail", "活动规则或直连表未通过回读校验"
        add("PF 规则与直连表", level, detail)
    warnings = [n["device"] for n in nics if n.get("lro") or n.get("toe")]
    add("网卡与卸载", "warn" if warnings or not nics else "pass",
        ("开启 LRO 或 TOE · " + ", ".join(warnings)) if warnings else
        "、".join(n["device"] + " · " + n["model"] for n in nics) or "未获取接口状态")
    dns_ok, dns_msg = dns_probe()
    add("路由器上游 DNS", "pass" if dns_ok else "fail", dns_msg)
    if proc and active:
        add("DAED DNS 出口", *dns_route_check(proc["pid"]))
    assets = [Path("/usr/local/share/dae") / name for name in ("geoip.dat", "geosite.dat")]
    present = all(p.is_file() and p.stat().st_size > 0 for p in assets)
    add("GeoIP / GeoSite 文件", "pass" if present else "warn",
        "已找到两个非空规则文件" if present else "文件缺失或为空")
    wd_pid = read_watchdog_pid()
    add("看门狗", "pass" if wd_pid else ("warn" if standby else "fail"),
        f"守护进程在线 · PID {wd_pid}" if wd_pid else "未检测到守护进程")
    if CONFIG_XML.is_file():
        ub_level, ub_detail, _ = migrate.check_unbound_coordination(CONFIG_XML, DB_FILE, env)
        add("本机 Unbound 协同", ub_level, ub_detail)
        wan_sweep = states_mod.sweep_stale_states(run_cmd, dry_run=True, record_wan_ip=False)
        if wan_sweep.get("status") == "ok":
            bad_cnt = int(wan_sweep.get("un_natted_found") or 0)
            old_wan = str(wan_sweep.get("old_wan_ip") or "")
            w_if = wan_sweep.get("wan_iface") or "wan"
            if bad_cnt > 0 or old_wan:
                parts = []
                if bad_cnt > 0:
                    parts.append(f"发现 {bad_cnt} 条无 NAT 外发旧状态")
                if old_wan:
                    parts.append(f"检测到旧 WAN IP ({old_wan}) 残留待清扫")
                add("WAN 状态健康", "warn", f"{w_if} · " + "，".join(parts))
            else:
                add("WAN 状态健康", "pass", f"{w_if} · 未发现无 NAT 或换址陈旧状态")
        rule_report = lint_mod.audit_rules(DB_FILE, env)
        if rule_report.get("status") == "ok":
            warns = [f for f in rule_report.get("findings", []) if f.get("severity") == "warn"]
            st = rule_report.get("stats", {})
            if warns:
                add("规则一致性自检", "warn", f"发现 {len(warns)} 项冲突 · {warns[0]['summary']}")
            else:
                add("规则一致性自检", "pass", f"已核查 {st.get('dns_rules', 0)} 条 DNS / {st.get('route_rules', 0)} 条路由规则，未发现不对称或遮蔽冲突")
        doh_report = lint_mod.detect_client_doh_dot(LOG_FILE.parent)
        if doh_report.get("status") == "ok":
            doh_clients = doh_report.get("clients", [])
            if doh_clients:
                top = "；".join(f"{c['ip']} → {', '.join(c['endpoints'][:2])}" for c in doh_clients[:3])
                add("终端加密 DNS 干扰", "warn", f"近 1 小时发现 {len(doh_clients)} 台设备直连外部 DoH/DoT（可能绕过分流 DNS）：{top}")
            else:
                add("终端加密 DNS 干扰", "pass", "近 1 小时未发现局域网设备直连外部 DoH/DoT 绕过分流 DNS")
    snaps = [p for p in BACKUP_DIR.glob("daed-*.db") if p.is_file() and p.stat().st_size]
    add("数据库热备", "pass" if snaps else "warn",
        f"现有 {len(snaps)} 份非空快照" if snaps else "尚无可见的非空快照")
    ok_all = active and all(c["status"] in ("pass", "idle") for c in checks)
    print(json.dumps({"ok": ok_all, "status": status, "checks": checks, "nics": nics}, ensure_ascii=False))
    return 0


def load_host_directory():
    """聚合 OPNsense DHCP/Kea/Unbound/Hosts 的设备主机名映射（支持 IP 与 MAC 双键查询）。"""
    by_ip = {}
    by_mac = {}

    def put(ip, mac, name):
        name = (name or "").strip().strip('"').strip(".")
        if not name or name in ("*", "-", "localhost", "localhost.localdomain"):
            return
        if ip:
            by_ip.setdefault(ip.strip(), name)
        if mac:
            by_mac.setdefault(mac.strip().lower(), name)

    # 1. config.xml 静态 DHCP 映射与 Unbound 主机覆盖
    if CONFIG_XML.exists():
        try:
            root = ET.parse(CONFIG_XML).getroot()
            for sm in root.findall(".//staticmap"):
                put(sm.findtext("ipaddr"), sm.findtext("mac"), sm.findtext("hostname") or sm.findtext("descr"))
            for res in root.findall(".//reservation"):
                put(res.findtext("ip_address"), res.findtext("hw_address"), res.findtext("hostname") or res.findtext("description"))
            for h in root.findall(".//unbound/hosts"):
                put(h.findtext("server"), None, h.findtext("host"))
        except Exception:
            pass

    # 2. Kea DHCPv4 租约表 (address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,...)
    kea_csv = Path("/var/db/kea/kea-leases4.csv")
    if kea_csv.exists():
        try:
            for line in kea_csv.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                cols = line.split(",")
                if len(cols) >= 9:
                    put(cols[0], cols[1], cols[8])
        except Exception:
            pass

    # 3. ISC DHCPd 租约表
    dhcpd_leases = Path("/var/dhcpd/var/db/dhcpd.leases")
    if dhcpd_leases.exists():
        try:
            cur_ip, cur_mac, cur_host = "", "", ""
            for line in dhcpd_leases.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if s.startswith("lease ") and s.endswith("{"):
                    cur_ip = s.split()[1]
                    cur_mac, cur_host = "", ""
                elif s.startswith("hardware ethernet "):
                    cur_mac = s.split()[2].rstrip(";")
                elif s.startswith("client-hostname "):
                    cur_host = s.split(" ", 1)[1].rstrip(";").strip('"')
                elif s == "}" and cur_ip:
                    put(cur_ip, cur_mac, cur_host)
                    cur_ip = ""
        except Exception:
            pass

    # 4. /etc/hosts 与 /var/unbound/host_entries.conf
    for p in (Path("/etc/hosts"), Path("/var/unbound/host_entries.conf")):
        if not p.exists():
            continue
        try:
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if "local-data:" in s:
                    m = re.search(r'"([^"\s]+)\s+IN\s+A\s+([0-9.]+)"', s)
                    if m:
                        put(m.group(2), None, m.group(1).split(".")[0])
                else:
                    parts = s.split()
                    if len(parts) >= 2 and re.match(r"^[0-9.:a-fA-F]+$", parts[0]):
                        put(parts[0], None, parts[1].split(".")[0])
        except Exception:
            pass

    return by_ip, by_mac


def split_host_port(endpoint):
    s = (endpoint or "").strip()
    if s.startswith("[") and "]:" in s:
        h, p = s[1:].split("]:", 1)
        return h, p
    if s.count(":") == 1:
        h, p = s.split(":", 1)
        return h, p
    return s, ""


def read_logs():
    entries = []
    by_ip, by_mac = load_host_directory()
    if LOG_FILE.exists():
        try:
            with LOG_FILE.open("rb") as log:
                log.seek(max(0, os.fstat(log.fileno()).st_size - 512 * 1024))
                lines = log.read().decode("utf-8", errors="replace").splitlines()[-180:]
            for raw in reversed(lines):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except Exception:
                    continue
                fields = obj.get("fields") or {}
                msg = obj.get("message", "")
                if msg == "[Startup] step completed":
                    continue
                is_flow = "<->" in msg
                src, dst, src_ip, src_port = "", "", "", ""
                if is_flow:
                    parts = msg.split("<->", 1)
                    src = parts[0].strip()
                    dst = parts[1].strip()
                    src_ip, src_port = split_host_port(src)
                mac = (fields.get("mac") or "").strip().lower()
                host = by_mac.get(mac) or by_ip.get(src_ip) or ""
                proto_parts = [
                    p
                    for p in [
                        fields.get("protocolFraming"),
                        fields.get("securityUnderlay"),
                        fields.get("streamWrapper"),
                    ]
                    if p
                ]
                entries.append(
                    {
                        "id": obj.get("id"),
                        "ts": (obj.get("ts") or "")[11:19],
                        "level": obj.get("level", "info"),
                        "is_flow": is_flow,
                        "src": src,
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "host": host,
                        "dst": dst,
                        "mac": mac,
                        "sniffed": fields.get("sniffed", ""),
                        "outbound": fields.get("outbound", ""),
                        "dialer": fields.get("dialer", ""),
                        "protocol": " · ".join(proto_parts) if proto_parts else fields.get("capability", ""),
                        "message": msg,
                    }
                )
        except Exception:
            pass
    print(json.dumps({"entries": entries[:120]}, ensure_ascii=False))
    return 0


def upgrade_action(action, payload=""):
    host = _upgrade_host()
    if action == "expire-upgrade":
        return upgrade.expire_daemon(host, payload)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            if action == "status":
                res = upgrade.status(host)
            elif action == "trial":
                pkg_path = payload
                timeout_sec = upgrade.DEFAULT_UPGRADE_TIMEOUT
                if payload and not payload.endswith(".pkg"):
                    if not re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", payload):
                        raise ValueError("bad upgrade payload")
                    obj = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
                    pkg_path = obj.get("pkg_path", "")
                    timeout_sec = obj.get("timeout", upgrade.DEFAULT_UPGRADE_TIMEOUT)
                res = upgrade.start_trial(host, pkg_path, timeout_sec=timeout_sec)
            elif action == "confirm":
                res = upgrade.confirm_trial(host, payload)
            elif action == "revert":
                res = upgrade.revert_or_rollback(host, payload)
            elif action == "inspect":
                res = upgrade.inspect_staged_pkg(payload)
            elif action == "check":
                source_url = ""
                if payload:
                    if not re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", payload):
                        raise ValueError("bad upgrade check payload")
                    obj = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
                    source_url = str(obj.get("source_url") or "")
                res = upgrade.check_remote_update(host, source_url=source_url)
            elif action == "fetch":
                if not payload or not re.fullmatch(r"[A-Za-z0-9_-]{1,3072}", payload):
                    raise ValueError("bad upgrade fetch payload")
                obj = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
                dl_url = str(obj.get("download_url") or "")
                expected_sha = str(obj.get("expected_sha256") or "")
                res = upgrade.fetch_remote_pkg(host, dl_url, expected_sha256=expected_sha)
            else:
                raise ValueError("unknown upgrade action")
    except (ValueError, OSError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        res = {"status": "failed", "error": str(exc)}
    print(json.dumps(res, ensure_ascii=False))
    return 0


def lan_hosts_action(current_client_ip=""):
    try:
        env = parse_env()
        ifaces = resolve_opnsense_interfaces(env.get("DAED_LAN_INTERFACES", "lan"))
        lan_nets = []
        gw_ips = []
        for item in ifaces:
            cidr = item.get("cidr")
            if cidr:
                lan_nets.append(cidr)
                gw_ips.append(cidr.split("/", 1)[0])
        rc_arp, arp_out, _ = run_cmd(["/usr/sbin/arp", "-an"], timeout=5)
        arp_text = arp_out if rc_arp == 0 else ""
        kea_text = hosts_mod.read_text_if_exists("/var/db/kea/kea-leases4.csv")
        dhcpd_text = hosts_mod.read_text_if_exists("/var/dhcpd/var/db/dhcpd.leases")
        cfg_xml = hosts_mod.read_text_if_exists("/conf/config.xml")
        res = hosts_mod.discover_lan_hosts(
            lan_networks=lan_nets,
            gateway_ips=gw_ips,
            arp_text=arp_text,
            kea_text=kea_text,
            dhcpd_text=dhcpd_text,
            config_xml=cfg_xml,
            current_client_ip=current_client_ip,
        )
    except (ValueError, OSError, RuntimeError) as exc:
        res = {"status": "failed", "error": str(exc), "hosts": [], "count": 0}
    print(json.dumps(res, ensure_ascii=False))
    return 0


def migrate_action(apply=False):
    try:
        env = parse_env()
        lan_ifaces = [i["device"] for i in resolve_opnsense_interfaces(env.get("DAED_LAN_INTERFACES", "lan")) if i.get("device")]
        wan_ifaces = [i["device"] for i in resolve_opnsense_interfaces("wan") if i.get("device") and i.get("device") != "wan"]
        with contextlib.redirect_stdout(io.StringIO()):
            res = migrate.migrate_sqlite_configs(
                DB_FILE,
                opnsense_lan_devs=lan_ifaces,
                opnsense_wan_devs=(),
                apply=apply,
                backup_fn=lambda: backup_db(min_interval_sec=0),
            )
            if apply and res.get("applied") and read_pid_and_proc():
                run_cmd(["/usr/local/etc/rc.d/daed", "onereload"], timeout=20)
        res["lan_devices"] = lan_ifaces
        res["wan_devices"] = wan_ifaces
    except (ValueError, OSError, RuntimeError, sqlite3.Error) as exc:
        res = {"status": "failed", "changed": False, "error": str(exc), "items": []}
    print(json.dumps(res, ensure_ascii=False))
    return 0


def _watchdog_alerts_24h(log_path=Path("/var/log/daed/watchdog.log")):
    if not log_path.is_file():
        return 0
    cutoff = time.time() - 86400
    count = 0
    try:
        lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-400:]
        for line in lines:
            if "ALERT:" not in line and "hung/deadlocked" not in line:
                continue
            ts_tok = line.split(" ", 1)[0]
            try:
                # 2026-12-22T22:05:32+0800
                t_clean = re.sub(r"([+-]\d{2}):(\d{2})$", r"\1\2", ts_tok)
                ts = time.mktime(time.strptime(t_clean[:19], "%Y-%m-%dT%H:%M:%S"))
                if ts >= cutoff:
                    count += 1
            except ValueError:
                count += 1
    except OSError:
        return 0
    return count


def health_action():
    """Lightweight health summary for OPNsense Dashboard Widget, Monit & external probes."""
    env = policy_env()
    proc = read_pid_and_proc()
    readiness = _ready() if proc else {}
    tun = inspect_tun()
    pf = inspect_pf()
    mode = mode_of(env)
    status = health_state(proc, readiness, tun, pf, mode)
    wd_pid = read_watchdog_pid()
    drops = int(tun.get("idrop") or 0) + int(tun.get("odrop") or 0) + int(tun.get("ierrs") or 0) + int(tun.get("oerrs") or 0)
    last_sweep = states_mod.read_last_sweep()
    stale_cnt = int(last_sweep.get("un_natted_found") or 0) if last_sweep.get("dry_run") else max(
        0, int(last_sweep.get("un_natted_found") or 0) - int(last_sweep.get("un_natted_killed") or 0)
    )
    excluded = [x for x in re.split(r"[\s,;]+", env.get("DAED_EXCLUDE_SOURCES", "")) if x.strip()]
    included = [x for x in re.split(r"[\s,;]+", env.get("DAED_INCLUDE_SOURCES", "")) if x.strip()]
    ver = ""
    try:
        ver_file = Path("/usr/local/opnsense/version/daed")
        if ver_file.is_file():
            ver = str(json.loads(ver_file.read_text(encoding="utf-8")).get("product_version") or "")
    except (OSError, ValueError):
        pass
    if status == "running":
        level = "warn" if (drops > 0 or not wd_pid or stale_cnt > 0) else "ok"
    elif status == "observe":
        level = "observe"
    elif status == "standby":
        level = "warn"
    else:
        level = "fail"
    res = {
        "ok": status in ("running", "observe") and bool(proc) and bool(readiness.get("productReady")),
        "level": level,
        "status": status,
        "running": bool(proc),
        "version": ver or str(readiness.get("productVersion") or ""),
        "pid": proc["pid"] if proc else 0,
        "rss_mib": float(proc["rss_mb"]) if proc else 0.0,
        "watchdog_online": bool(wd_pid),
        "watchdog_alerts_24h": _watchdog_alerts_24h(),
        "scope_mode": mode,
        "included_count": len(included),
        "excluded_count": len(excluded),
        "tun_up": bool(tun.get("up")),
        "tun_rx_packets": int(tun.get("ipkts") or 0),
        "tun_tx_packets": int(tun.get("opkts") or 0),
        "tun_drops": drops,
        "pf_rules": int(pf.get("routes") or 0),
        "direct_table": str(pf.get("direct_table") or "daed_direct"),
        "direct_entries": int(pf.get("direct_table_entries") or 0),
        "stale_wan_states": stale_cnt,
    }
    print(json.dumps(res, ensure_ascii=False))
    return 0


def sweep_states_action(dry_run=False):
    try:
        res = states_mod.sweep_stale_states(run_cmd, dry_run=bool(dry_run))
    except (ValueError, OSError, RuntimeError) as exc:
        res = {"status": "failed", "error": str(exc)}
    print(json.dumps(res, ensure_ascii=False))
    return 0


def trace_route_action(payload=""):
    try:
        if not payload or not re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", payload):
            raise ValueError("bad trace payload")
        obj = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if not isinstance(obj, dict):
            raise ValueError("invalid trace payload object")
        env = policy_env()
        ifaces = resolve_opnsense_interfaces(env.get("DAED_LAN_INTERFACES", "lan"))
        pf = inspect_pf()
        table_name = pf.get("direct_table") or ("daed_route4" if linked(env) else "daed_direct")

        def _pf_test(tbl, ip_addr):
            rc, out, err = run_cmd(["/sbin/pfctl", "-a", "daed", "-t", tbl, "-T", "test", ip_addr], timeout=4)
            combined = (out or "") + "\n" + (err or "")
            return rc == 0 and ("1/1 addresses match" in combined or ("match" in combined and "0/1" not in combined))

        res = trace_mod.trace_target(
            target=str(obj.get("target") or ""),
            env=env,
            ifaces=ifaces,
            db_path=DB_FILE,
            client_ip=str(obj.get("client_ip") or ""),
            proto=str(obj.get("proto") or "tcp"),
            port=int(obj.get("port") or 443),
            pf_table=table_name,
            pf_test_fn=_pf_test,
        )
    except (ValueError, OSError, RuntimeError, KeyError, sqlite3.Error) as exc:
        res = {"status": "failed", "error": str(exc)}
    print(json.dumps(res, ensure_ascii=False))
    return 0


def rule_lint_action():
    try:
        env = policy_env()
        rules_res = lint_mod.audit_rules(DB_FILE, env)
        doh_res = lint_mod.detect_client_doh_dot(LOG_FILE.parent)
        res = {
            "status": "ok",
            "ok": bool(rules_res.get("ok")) and doh_res.get("count", 0) == 0,
            "rules": rules_res,
            "doh_dot": doh_res,
        }
    except (ValueError, OSError, RuntimeError, sqlite3.Error) as exc:
        res = {"status": "failed", "error": str(exc)}
    print(json.dumps(res, ensure_ascii=False))
    return 0


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "telemetry"
    if cmd == "health":
        sys.exit(health_action())
    if cmd == "rule-lint":
        sys.exit(rule_lint_action())
    if cmd in ("sweep-states", "sweep-states-dry"):
        sys.exit(sweep_states_action(dry_run=(cmd == "sweep-states-dry")))
    if cmd == "trace-route":
        sys.exit(trace_route_action(sys.argv[2] if len(sys.argv) == 3 else ""))
    if cmd in ("egress-auto", "egress-refresh", "egress-dry"):
        import daed_egress_probe as probe
        sys.exit(probe.command(_egress_host(), cmd[7:]))
    if cmd == "route-init":
        sys.exit(route_init())
    if cmd in ("route-preview", "route-sync", "route-restore", "route-auto"):
        sys.exit(route_action(cmd[6:]))
    if cmd in ("plan", "trial", "confirm", "revert", "expire-scope"):
        sys.exit(scope_action(cmd, sys.argv[2] if len(sys.argv) == 3 else ""))
    if cmd == "expire-upgrade":
        sys.exit(upgrade_action("expire-upgrade", sys.argv[2] if len(sys.argv) == 3 else ""))
    if cmd in ("upgrade-status", "upgrade-trial", "upgrade-confirm", "upgrade-revert", "upgrade-inspect", "upgrade-check", "upgrade-fetch"):
        sys.exit(upgrade_action(cmd[8:], sys.argv[2] if len(sys.argv) == 3 else ""))
    if cmd == "lan-hosts":
        sys.exit(lan_hosts_action(sys.argv[2] if len(sys.argv) == 3 else ""))
    if cmd in ("migrate-preview", "migrate-apply"):
        sys.exit(migrate_action(apply=(cmd == "migrate-apply")))
    if cmd == "apply-pf":
        sys.exit(apply_pf())
    elif cmd == "check-pf":
        sys.exit(apply_pf(True))
    elif cmd == "verify-pf":
        sys.exit(verify_pf())
    elif cmd == "clear-pf":
        sys.exit(clear_pf())
    elif cmd == "reconfigure":
        sys.exit(reconfigure())
    elif cmd == "telemetry":
        sys.exit(telemetry())
    elif cmd == "diagnose":
        sys.exit(diagnose())
    elif cmd == "logs":
        sys.exit(read_logs())
    elif cmd == "set-db-running":
        val = sys.argv[2] if len(sys.argv) > 2 else "1"
        sys.exit(set_db_running(val))
    elif cmd == "sync-pf":
        sys.exit(sync_pf())
    elif cmd == "backup-db":
        sys.exit(backup_db())
    else:
        print(f"unknown action: {cmd}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
