#!/bin/sh
# Read-only lab ISO. Never run this on an installed system.
set -eu
test "$(cat /etc/daed-lab-only)" = offline-vm-39
test "$(uname -s)" = FreeBSD
mount -p | awk '$2=="/" && $3=="cd9660" {ok=1} END{exit !ok}'
case "$1" in
  vnet)
    test "$(ifconfig -l)" = lo0
    kldload /boot/kernel/if_epair.ko ;;
  wire)
    test "$(ifconfig -l)" = "vtnet0 lo0"
    ifconfig vtnet0 | grep -q "ether 02:bc:31:10:00:01" ;;
  *) exit 2 ;;
esac

kldload /boot/kernel/pf.ko
test -c /dev/pf
echo NG-START
pfctl -e

# Only this transient kernel uses the measured benchmark profile.
for setting in net.isr.dispatch=hybrid \
               net.isr.maxthreads=4 \
               net.isr.numthreads=4 \
               net.isr.bindthreads=1 \
               net.isr.maxqlimit=10240 \
               net.isr.defaultqlimit=2048 \
               net.link.ifqmaxlen=1024 \
               net.bpf.zerocopy_enable=0 \
               net.bpf.maxbufsize=8388608 \
               net.inet.ip.forwarding=1 \
               kern.ipc.maxsockbuf=4262144 \
               kern.smp.cpus=4 \
               net.inet.tcp.functions_default=freebsd \
               net.inet.tcp.cc.algorithm=cubic \
               net.inet.tcp.delayed_ack=0 \
               net.inet.tcp.mssdflt=536 \
               net.inet.tcp.sendspace=65228 \
               net.inet.tcp.recvspace=65228 \
               net.inet.ip.intr_queue_maxlen=1000; do
    key=${setting%%=*}
    value=${setting#*=}
    if [ "$(sysctl -n "$key")" != "$value" ]; then
        sysctl "$setting"
    fi
    sysctl "$key"
    test "$(sysctl -n "$key")" = "$value"
done
echo NETISR-MATCH
echo RSS-AUDIT
sysctl net.inet.rss.enabled net.inet.rss.bits net.inet.rss.buckets net.inet.rss.ncpus net.inet.rss.hashalgo net.inet.rss.mask net.inet.rss.bucket_mapping net.inet.ip.intr_queue_maxlen || echo RSS-PARTIAL
netstat -Q || echo Q-UNAVAILABLE
echo RSS-AUDIT-END
test "$(sysctl -n net.inet.rss.enabled)" = "1"
test "$(sysctl -n net.inet.rss.bits)" = "2"
test "$(sysctl -n net.inet.rss.buckets)" = "4"
test "$(sysctl -n net.inet.rss.ncpus)" = "4"
test "$(sysctl -n net.inet.rss.hashalgo)" = "2"
test "$(sysctl -n net.inet.rss.mask)" = "3"
test "$(sysctl -n net.inet.rss.bucket_mapping)" = "0:0 1:1 2:2 3:3"
test "$(sysctl -n net.inet.ip.intr_queue_maxlen)" = "1000"
echo RSS-READY
sysctl kern.clockrate

case "$1" in
  vnet)
    jail -c name=guest39 path=/ host.hostname=client.local vnet persist
    jexec guest39 ifconfig lo0 inet 127.0.0.1/8 up
    for i in 0 1 2; do
        a="epair${i}a"
        b="epair${i}b"
        test "$(ifconfig epair create)" = "$a"
        ifconfig "$b" vnet guest39
        ifconfig "$a" ether 02:aa:39:00:0${i}:01
        ifconfig "$a" inet 198.18.1${i}.1/24 up
        ifconfig "$a" -txcsum -rxcsum -tso -lro >/dev/null 2>&1 || true
        jexec guest39 ifconfig "$b" ether 02:aa:39:00:0${i}:02
        jexec guest39 ifconfig "$b" inet 198.18.1${i}.2/24 up
        jexec guest39 ifconfig "$b" -txcsum -rxcsum -tso -lro >/dev/null 2>&1 || true
        arp -s 198.18.1${i}.2 02:aa:39:00:0${i}:02
        jexec guest39 arp -s 198.18.1${i}.1 02:aa:39:00:0${i}:01
        jexec guest39 route add -host 198.19.8.1${i} 198.18.1${i}.1
    done
    ifconfig -l
    jexec guest39 ifconfig -l
    ifconfig epair0a
    echo NG-EPAIR

    ;;
  wire)
    ifconfig -l
    ifconfig vtnet0 inet 198.18.10.1/24 up
    ifconfig vtnet0 -tso -lro -txcsum -rxcsum
    arp -s 198.18.10.2 02:bc:31:10:00:02
    ifconfig vtnet0
    netstat -rn -f inet
    ;;
esac

ulimit -n 4096
export DAED_TUN_NAME=vmtun39
while read -r variant; do
    case "$variant" in ''|*[!a-z0-9]*) exit 3;; esac
    cp "/lab/$variant" "/var/tmp/$variant"
done < /lab/variants
/var/tmp/control /lab/plan310
echo NG-DONE
