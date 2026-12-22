#include <sys/socket.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <assert.h>
#include <stddef.h>
unsigned int wire_retrans(int fd) {
    struct tcp_info info = {0};
    socklen_t len = sizeof info;
    int rc = getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len);
    assert(!rc && len >= offsetof(struct tcp_info, tcpi_total_retrans) +
                             sizeof(info.tcpi_total_retrans));
    return info.tcpi_total_retrans;
}

/* Only for completed lab sockets after the VM has stopped that TUN worker. */
void wire_finish(int fd) {
    const struct linger immediate = {.l_onoff = 1, .l_linger = 0};
    assert(setsockopt(fd, SOL_SOCKET, SO_LINGER, &immediate, sizeof immediate) == 0);
}
