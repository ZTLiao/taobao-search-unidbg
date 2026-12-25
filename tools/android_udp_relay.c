/* 极简 UDP 中继：监听本地端口，将每个客户端的 UDP 包转发到固定上游，并回传响应。
 * 用于把 PC 的 XQUIC 流量经真机网络出口转发（换出口 IP）。
 * 编译：aarch64-linux-android28-clang -O2 -o udp_relay android_udp_relay.c
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_CLIENTS 16
#define MAX_PKT 65536
#define IDLE_SEC 600

typedef struct {
    int active;
    int fd;
    struct sockaddr_in client;
    socklen_t client_len;
    time_t last;
} client_t;

static int make_udp(int port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons((unsigned short)port);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) { close(fd); return -1; }
    return fd;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <listen_port> <upstream_ip> <upstream_port>\n", argv[0]);
        return 2;
    }
    int listen_port = atoi(argv[1]);
    struct sockaddr_in up;
    memset(&up, 0, sizeof(up));
    up.sin_family = AF_INET;
    up.sin_port = htons((unsigned short)atoi(argv[3]));
    if (inet_pton(AF_INET, argv[2], &up.sin_addr) != 1) {
        fprintf(stderr, "bad upstream ip\n");
        return 2;
    }
    int lfd = make_udp(listen_port);
    if (lfd < 0) { perror("bind listen"); return 1; }
    client_t clients[MAX_CLIENTS];
    memset(clients, 0, sizeof(clients));
    static unsigned char buf[MAX_PKT];
    fprintf(stderr, "[relay] listen=%d upstream=%s:%d\n", listen_port, argv[2], atoi(argv[3]));
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        int maxfd = lfd;
        time_t now = time(NULL);
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!clients[i].active) continue;
            if (now - clients[i].last > IDLE_SEC) {
                close(clients[i].fd);
                clients[i].active = 0;
                continue;
            }
            FD_SET(clients[i].fd, &rfds);
            if (clients[i].fd > maxfd) maxfd = clients[i].fd;
        }
        struct timeval tv = { 1, 0 };
        int r = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (r <= 0) continue;
        if (FD_ISSET(lfd, &rfds)) {
            ssize_t n = recvfrom(lfd, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&clients[0].client, &clients[0].client_len);
            if (n > 0) {
                int slot = -1;
                for (int i = 0; i < MAX_CLIENTS; i++) {
                    if (clients[i].active &&
                        clients[i].client.sin_addr.s_addr == clients[0].client.sin_addr.s_addr &&
                        clients[i].client.sin_port == clients[0].client.sin_port) { slot = i; break; }
                }
                if (slot < 0) {
                    for (int i = 0; i < MAX_CLIENTS; i++) {
                        if (!clients[i].active) {
                            int fd = make_udp(0);
                            if (fd < 0) break;
                            clients[i].fd = fd;
                            clients[i].active = 1;
                            clients[i].client = clients[0].client;
                            clients[i].client_len = clients[0].client_len;
                            slot = i;
                            break;
                        }
                    }
                }
                if (slot >= 0) {
                    clients[slot].last = now;
                    sendto(clients[slot].fd, buf, (size_t)n, 0, (struct sockaddr *)&up, sizeof(up));
                }
            }
        }
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!clients[i].active || !FD_ISSET(clients[i].fd, &rfds)) continue;
            ssize_t n = recv(clients[i].fd, buf, sizeof(buf), 0);
            if (n > 0) {
                clients[i].last = now;
                sendto(lfd, buf, (size_t)n, 0,
                       (struct sockaddr *)&clients[i].client, clients[i].client_len);
            }
        }
    }
    return 0;
}
