#import "HookUtil.h"
#import "NetHooks.h"
#import "Prefs.h"

#import <arpa/inet.h>
#import <dlfcn.h>
#import <errno.h>
#import <netinet/in.h>
#import <string.h>
#import <substrate.h>
#import <sys/socket.h>

static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static int (*orig_connect_nocancel)(int, const struct sockaddr *, socklen_t) = NULL;
static int (*orig___connect)(int, const struct sockaddr *, socklen_t) = NULL;

static bool KnightyIsFridaPort(uint16_t host_port) {
    return host_port == 27042 || host_port == 27043;
}

static bool KnightyIsLocalIPv4(in_addr_t ip) {
    return ip == htonl(INADDR_LOOPBACK) || ip == htonl(INADDR_ANY);
}

static bool KnightyIsLocalIPv6(const struct in6_addr *ip) {
    if (!ip) return false;
    if (IN6_IS_ADDR_LOOPBACK(ip) || IN6_IS_ADDR_UNSPECIFIED(ip)) return true;
    if (IN6_IS_ADDR_V4MAPPED(ip)) {
        in_addr_t v4;
        memcpy(&v4, &ip->s6_addr[12], sizeof(v4));
        return KnightyIsLocalIPv4(v4);
    }
    return false;
}

bool KnightyShouldRefuseConnect(const struct sockaddr *addr, socklen_t addrlen) {
    if (!addr) return false;

    if (addr->sa_family == AF_INET && addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        if (!KnightyIsFridaPort(ntohs(in->sin_port))) return false;
        return KnightyIsLocalIPv4(in->sin_addr.s_addr);
    }

    if (addr->sa_family == AF_INET6 && addrlen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
        if (!KnightyIsFridaPort(ntohs(in6->sin6_port))) return false;
        return KnightyIsLocalIPv6(&in6->sin6_addr);
    }

    return false;
}

static int replaced_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (KnightyHidePorts() && KnightyShouldRefuseConnect(addr, addrlen)) {
        errno = ECONNREFUSED;
        return -1;
    }
    return orig_connect(sockfd, addr, addrlen);
}

static int replaced_connect_nocancel(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (KnightyHidePorts() && KnightyShouldRefuseConnect(addr, addrlen)) {
        errno = ECONNREFUSED;
        return -1;
    }
    return orig_connect_nocancel(sockfd, addr, addrlen);
}

static int replaced___connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (KnightyHidePorts() && KnightyShouldRefuseConnect(addr, addrlen)) {
        errno = ECONNREFUSED;
        return -1;
    }
    return orig___connect(sockfd, addr, addrlen);
}

void KnightyInstallNetHooks(void) {
    KnightyHookUnique("connect", (void *)replaced_connect, (void **)&orig_connect);
    KnightyHookUnique("connect$NOCANCEL", (void *)replaced_connect_nocancel, (void **)&orig_connect_nocancel);
    KnightyHookUnique("__connect", (void *)replaced___connect, (void **)&orig___connect);

    KnightyRegisterDlsym("connect", (void *)replaced_connect);
    KnightyRegisterDlsym("connect$NOCANCEL", (void *)replaced_connect_nocancel);
    KnightyRegisterDlsym("__connect", (void *)replaced___connect);
}
