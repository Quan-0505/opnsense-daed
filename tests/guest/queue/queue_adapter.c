/* Offline, disposable FreeBSD VM only. The client runs in a private VNET jail. */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/param.h>
#include <sys/jail.h>
#include <sys/wait.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <jail.h>
#include <fcntl.h>
#include <unistd.h>
#include <err.h>
#include <errno.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#define C(x)                                                                                   \
    do {                                                                                       \
        if (!(x))                                                                              \
            err(1, "adapter line %d: %s", __LINE__, #x);                                       \
    } while (0)

#ifndef WIRE
static pid_t child;
static int address_slot, rxchan, rcount, joined, probe;
static void clients(int side, int n, int jid) {
    C(jail_attach(jid) == 0);
    int af = AF_INET;
    struct sockaddr_in d = {.sin_len = sizeof d, .sin_family = AF_INET, .sin_port = htons(443)};
    d.sin_addr.s_addr = htonl(0xc613080a + address_slot);
    char x = 'x';
    struct iovec io = {.iov_base = &x, .iov_len = 1};
    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(sizeof(int))];
    } ancillary;
    for (int i = 0; i < n; i++) {
        int s = socket(af, probe && i == 0 ? SOCK_DGRAM : SOCK_STREAM, 0);
        C(s >= 0);
        C(connect(s, (struct sockaddr *)&d, sizeof d) == 0);
        memset(&ancillary, 0, sizeof ancillary);
        struct msghdr m = {.msg_iov = &io,
                           .msg_iovlen = 1,
                           .msg_control = ancillary.buf,
                           .msg_controllen = sizeof ancillary.buf};
        struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
        C(cm);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &s, sizeof(int));
        C(sendmsg(side, &m, 0) == 1);
        close(s);
        C(read(side, &x, 1) == 1);
    }
    _exit(0);
}
int open_client(int type, int fd, int cnt, int extra) {
    FILE *flag = fopen("/etc/daed-lab-only", "r");
    char p[64];
    C(flag && fgets(p, sizeof p, flag) && strcmp(p, "offline-vm-39\n") == 0);
    fclose(flag);
    C(type >= 0 && type < 3 && cnt > 0 && cnt <= 256);
    probe = extra;
    cnt += probe;
    address_slot = type;
    rcount = cnt;
    C(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
    int jid = jail_getid("guest39");
    C(jid > 0);
    int pair[2];
    C(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    child = fork();
    C(child >= 0);
    if (child == 0) {
        close(pair[0]);
        close(fd);
        alarm(14);
        clients(pair[1], cnt, jid);
        _exit(7);
    }
    close(pair[1]);
    rxchan = pair[0];
    return fd;
}
int next_client(void) {
    char x = 0;
    if (joined)
        C(write(rxchan, &x, 1) == 1);
    struct iovec io = {.iov_base = &x, .iov_len = 1};
    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(sizeof(int))];
    } ancillary;
    struct msghdr m = {.msg_iov = &io,
                       .msg_iovlen = 1,
                       .msg_control = ancillary.buf,
                       .msg_controllen = sizeof ancillary.buf};
    C(recvmsg(rxchan, &m, 0) == 1 && !(m.msg_flags & (MSG_CTRUNC | MSG_TRUNC)));
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    C(cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
      cm->cmsg_len == CMSG_LEN(sizeof(int)));
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cm), sizeof fd);
    C(fd >= 0);
    if (++joined == rcount) {
        C(write(rxchan, &x, 1) == 1);
        int st;
        C(waitpid(child, &st, 0) == child && WIFEXITED(st) && !WEXITSTATUS(st));
        close(rxchan);
    }
    return fd;
}

#endif
#include <sys/sysctl.h>
#include <sys/cpuset.h>
#include <sys/resource.h>
// Read the kernel counters twice, outside the timed region. The VM profile
// fixes four worker CPUs. Keep the workstream id separate from its CPU id.
#include <net/netisr.h>
struct queue_sample {
    uint64_t ip_handled[4], ip_queued[4], ip_drops[4], other_drops;
};
static struct queue_sample isr_start;
static struct queue_sample isr_counts(void) {
    struct sysctl_netisr_workstream streams[4];
    struct sysctl_netisr_work work[96];
    struct queue_sample sample = {0};
    size_t size = sizeof(streams);
    C(sysctlbyname("net.isr.workstream", streams, &size, NULL, 0) == 0);
    C(size == sizeof(streams));
    size = sizeof(work);
    C(sysctlbyname("net.isr.work", work, &size, NULL, 0) == 0);
    C(size && !(size % sizeof(work[0])));
    unsigned mask = 0;
    for (size_t i = 0; i < size / sizeof(work[0]); i++) {
        const struct sysctl_netisr_work *w = &work[i];
        C(w->snw_version == sizeof(*w));
        if (w->snw_proto != NETISR_IP) {
            sample.other_drops += w->snw_qdrops;
            continue;
        }
        for (size_t j = 0; j < 4; j++) {
            C(streams[j].snws_version == sizeof(streams[j]));
            if (streams[j].snws_wsid != w->snw_wsid)
                continue;
            unsigned cpu = streams[j].snws_cpu;
            C(cpu < 4 && !(mask & (1u << cpu)));
            mask |= 1u << cpu;
            sample.ip_handled[cpu] = w->snw_handled;
            sample.ip_queued[cpu] = w->snw_queued;
            sample.ip_drops[cpu] = w->snw_qdrops;
        }
    }
    C(mask == 15);
    return sample;
}
static void print_diff(const uint64_t v[4], const uint64_t prev[4]) {
    for (size_t i = 0; i < 4; i++) {
        C(v[i] >= prev[i]);
        printf(" %llu", (unsigned long long)(v[i] - prev[i]));
    }
}
static void isr_report(void) {
    struct queue_sample last = isr_counts();
    printf("NETISR310");
    print_diff(last.ip_handled, isr_start.ip_handled);
    print_diff(last.ip_queued, isr_start.ip_queued);
    print_diff(last.ip_drops, isr_start.ip_drops);
    C(last.other_drops >= isr_start.other_drops);
    printf(" %llu\n", (unsigned long long)(last.other_drops - isr_start.other_drops));
    fflush(stdout);
}
static long ticks[CPUSTATES];
static struct if_data begin;
#ifdef WIRE
static struct if_data virtio;
#endif
static struct if_data link_data(const char *name) {
    struct ifaddrs *items;
    C(getifaddrs(&items) == 0);
    struct if_data d;
    int found = 0;
    for (struct ifaddrs *it = items; it; it = it->ifa_next) {
        if (it->ifa_addr && it->ifa_addr->sa_family == AF_LINK && !strcmp(it->ifa_name, name)) {
            C(!found && it->ifa_data);
            d = *(struct if_data *)it->ifa_data;
            found = 1;
            C(d.ifi_datalen >= sizeof(d));
        }
    }
    freeifaddrs(items);
    C(found);
    return d;
}
void begin_counts(void) {
    isr_start = isr_counts();
    begin = link_data("tun0");
#ifdef WIRE
    virtio = link_data("vtnet0");
#endif
    size_t n = sizeof ticks;
    C(sysctlbyname("kern.cp_time", ticks, &n, NULL, 0) == 0 && n == sizeof ticks);
}
void end_counts(void) {
    long v[CPUSTATES];
    size_t n = sizeof v;
    C(sysctlbyname("kern.cp_time", v, &n, NULL, 0) == 0 && n == sizeof v);
    struct if_data d = link_data("tun0");
#ifdef WIRE
    struct if_data last = link_data("vtnet0");
    printf("VIRTIO310 %lu %lu %lu %lu %lu %lu\n",
           (unsigned long)(last.ifi_ipackets - virtio.ifi_ipackets),
           (unsigned long)(last.ifi_opackets - virtio.ifi_opackets),
           (unsigned long)(last.ifi_ierrors - virtio.ifi_ierrors),
           (unsigned long)(last.ifi_oerrors - virtio.ifi_oerrors),
           (unsigned long)(last.ifi_iqdrops - virtio.ifi_iqdrops),
           (unsigned long)(last.ifi_oqdrops - virtio.ifi_oqdrops));
#endif
    isr_report();
    printf("LINK310 %lu %lu %lu %lu", (unsigned long)(d.ifi_opackets - begin.ifi_opackets),
           (unsigned long)(d.ifi_oqdrops - begin.ifi_oqdrops),
           (unsigned long)(d.ifi_ipackets - begin.ifi_ipackets),
           (unsigned long)(d.ifi_iqdrops - begin.ifi_iqdrops));
    for (int i = 0; i < CPUSTATES; i++) {
        C(v[i] >= ticks[i]);
        printf(" %ld", v[i] - ticks[i]);
    }
    printf("\n");
    fflush(stdout);
}
void pin_lab_thread(int cpu) {
    if (cpu < 0)
        return;
    C(cpu < 4);
    cpuset_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu, &cpuset);
    C(cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID, -1, sizeof(cpuset), &cpuset) == 0);
}

#include <pthread.h>
#include <time.h>
clockid_t lab_thread_clock(void) {
    clockid_t which;
    C(pthread_getcpuclockid(pthread_self(), &which) == 0);
    return which;
}

#include <netinet/tcp.h>
#include <stddef.h>
unsigned int count_retransmissions(int fd) {
    struct tcp_info info = {0};
    socklen_t n = sizeof(info);
    C(getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &n) == 0);
    C(n >= offsetof(struct tcp_info, tcpi_snd_rexmitpack) + sizeof(info.tcpi_snd_rexmitpack));
    return info.tcpi_snd_rexmitpack;
}
