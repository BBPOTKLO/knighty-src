#import "Prefs.h"

#import <arpa/inet.h>
#import <errno.h>
#import <netinet/in.h>
#import <substrate.h>
#import <sys/socket.h>

static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;

static bool KnightyIsLoopbackPortScan(const struct sockaddr *addr, socklen_t addrlen, uint16_t port) {
    if (!addr || addrlen < sizeof(struct sockaddr_in)) return false;
    if (addr->sa_family != AF_INET) return false;

    const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
    if (ntohs(in->sin_port) != port) return false;

    in_addr_t ip = in->sin_addr.s_addr;
    return ip == htonl(INADDR_LOOPBACK) || ip == htonl(INADDR_ANY);
}

static int replaced_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    /* Apps probe Frida / debug ports on localhost */
    if (KnightyHidePorts() &&
        (KnightyIsLoopbackPortScan(addr, addrlen, 27042) ||
         KnightyIsLoopbackPortScan(addr, addrlen, 27043))) {
        errno = ECONNREFUSED;
        return -1;
    }

    return orig_connect(sockfd, addr, addrlen);
}

void KnightyInstallNetHooks(void) {
    MSHookFunction((void *)connect, (void *)replaced_connect, (void **)&orig_connect);
}
