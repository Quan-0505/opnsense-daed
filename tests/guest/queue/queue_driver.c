/* FreeBSD 15.1 isolated forwarding path lab. No physical link or live PF. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/if_tun.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#define CHECK(x)                                                                               \
    do {                                                                                       \
        if (!(x))                                                                              \
            err(2, "line %d: %s", __LINE__, #x);                                               \
    } while (0)
#define COUNT(x) (sizeof(x) / sizeof((x)[0]))

static int tunnel(int id) {
    int fd = open("/dev/tun", O_RDWR), zero = 1;
    CHECK(fd >= 0);
    char nm[16];
    snprintf(nm, sizeof nm, "tun%d", id);
    CHECK(!strcmp(fdevname(fd), nm));
    CHECK(ioctl(fd, TUNSIFHEAD, &zero) == 0);
    return fd;
}

#include <sys/wait.h>
static void run(const char *cmd) { CHECK(system(cmd) == 0); }
static int fd;
static int active_slot = -1;
static void attach(int slot) {
    if (active_slot == slot)
        return;
    FILE *f = popen("pfctl -q -f -", "w");
    CHECK(f);
    fputs("pass all no state\n", f);

#ifdef WIRE
    fprintf(f,
            "pass in quick on vtnet0 route-to (tun0 198.18.100.2) inet proto { tcp, udp } from "
            "198.18.10.2 to 198.19.8.%d port 443 flags any no state\n",
            10 + slot);
    fputs("block drop in quick on vtnet0 all\n", f);
#else
    fprintf(f,
            "pass in quick on epair%da route-to (tun0 198.18.100.2) inet proto { tcp, udp } "
            "from 198.18.%d.2 to 198.19.8.%d port 443 flags any no state\n",
            slot, 10 + slot, 10 + slot);
    fputs("block drop in quick on epair0a all\nblock drop in quick on epair1a all\nblock drop "
          "in quick on epair2a all\n",
          f);
#endif
    CHECK(pclose(f) == 0);
    active_slot = slot;
}
static unsigned long micro(struct timeval t) {
    return (unsigned long)t.tv_sec * 1000000 + t.tv_usec;
}
int main(int argc, char **argv) {
    CHECK(argc == 2 && strcmp(argv[1], "/lab/plan310") == 0);
    FILE *flag = fopen("/etc/daed-lab-only", "r");
    char s[64];
    CHECK(flag && fgets(s, sizeof s, flag) && strcmp(s, "offline-vm-39\n") == 0);
    fclose(flag);

#ifdef WIRE
    run("test \"$(ifconfig -l | tr ' ' '\\n' | sort | tr '\\n' ' ')\" = 'lo0 vtnet0 '");
#else
    run("test \"$(ifconfig -l)\" = 'lo0 epair0a epair1a epair2a'");
    run("test \"$(jexec guest39 ifconfig -l)\" = 'lo0 epair0b epair1b epair2b'");
#endif
    fd = tunnel(0);
    run("ifconfig tun0 inet 198.18.100.1 198.18.100.2 up");
    CHECK(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
    FILE *plan = fopen(argv[1], "r");
    CHECK(plan);
    int id = 0, slot, pin;
    char label[28], count[8], busy[8], size[16], verb[10], device[12], group[4], cpu[8],
        binary[48];
    snprintf(device, sizeof device, "%d", fd);
    int n;
    while ((n = fscanf(plan, "%27[a-z0-9] %d %d %7[0-9] %7[0-9] %15[0-9] %9[a-z]\n", label,
                       &slot, &pin, count, busy, size, verb)) == 7) {
        CHECK(slot >= 0 && slot <= 2 && pin >= -1 && pin <= 3);
        attach(slot);
        snprintf(group, sizeof group, "%d", slot);
        snprintf(cpu, sizeof cpu, "%d", pin);
        snprintf(binary, sizeof binary, "/var/tmp/%s", label);
        usleep(2500);
        unsigned char buf[4096];
        int rem = 0;
        while (read(fd, buf, sizeof(buf)) > 0) {
            rem++;
        }
        CHECK(errno == EWOULDBLOCK);
        printf("RUN310 %d %s %d %d %s %s %s %s %d\n", id, label, slot, pin, count, busy, size,
               verb, rem);
        fflush(stdout);
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            CHECK(fcntl(fd, F_SETFD, 0) == 0);
            alarm(32);
            CHECK(setenv("DAED_LAB_RUN", argv[1], 1) == 0);
            char seq[16];
            snprintf(seq, sizeof(seq), "%d", id);
            CHECK(setenv("WIRE_ID", seq, 1) == 0);
            execl(binary, label, count, busy, size, verb, group, device, cpu, (char *)0);
            _exit(125);
        }
        int st = 0;
        struct rusage u = {0};
        CHECK(wait4(child, &st, 0, &u) == child);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            printf("FAIL310 %d %d\n", id, st);
            exit(9);
        }
        printf("CPU310 %lu %lu %ld\n", micro(u.ru_utime), micro(u.ru_stime), u.ru_maxrss);
        fflush(stdout);
        id++;
    }
    CHECK(n == EOF && !ferror(plan) && id > 0);
    run("pfctl -vvsr; netstat -i -n -b -d; netstat -s -p tcp; netstat -Q");
    printf("DONE-SUITE %d\n", id);
    return 0;
}
