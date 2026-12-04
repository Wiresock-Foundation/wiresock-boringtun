// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause
//
// DPLPMTUD Task 5 conformance host: a real Linux C host of the additive
// wireguard_pmtu_*_v1 API, linked against the candidate library and using
// only its exported C functions (wireguard_ffi.h). It never constructs
// evidence: confirmation can only come from datagrams the library itself
// authenticated in wireguard_pmtu_read_v1.
//
// What the host owns, as R3 section 9 assigns it:
//   * one qualified UDP socket (IP_PMTUDISC_PROBE / IPV6_PMTUDISC_PROBE with
//     IPV6_DONTFRAG, UDP_SEGMENT 0, UDP_GRO 0 -- each read back; a bit is
//     reported only when the readback matches), connected or unconnected;
//   * exact receive: a 65536-byte buffer and MSG_TRUNC, so a truncated
//     datagram is flagged rather than mistaken for its prefix;
//   * path tokens: the trusted path, a fresh tentative token per new
//     observed source, a new trusted token on every socket replacement;
//   * every returned ciphertext, byte for byte, until Sent, a terminal
//     refusal/unknown, cancellation or its local deadline; WouldBlock keeps
//     the bytes until POLLOUT and the Writable event;
//   * a TUN interface: received inner packets are delivered to it, local
//     feedback (result kind 4) is injected into it toward the original
//     source, and packets the local stack routes into it are written;
//   * deadlines: by default (--schedule deadline) the loop sleeps until the
//     next deadline the library advertised, a held output's local deadline,
//     or a socket/TUN/control event -- it has no timer of its own: no
//     periodic poll, no periodic status call, and a kept application packet
//     is retried only when the host is awake anyway. Every sleep and wake
//     is logged. --schedule interval restores the old 20 ms safety net,
//     for comparison only; the legacy-API mode keeps its own tick.
//
// Every call, result and send outcome is logged as one JSON line for the
// independent decoder (task5_ffi_conformance.py). Control commands arrive
// on a FIFO: activate, replace-socket, rebind PORT, limits T C K, status,
// quit.
//
// Build (the conformance runner does this):
//   gcc -std=c11 -Wall -Wextra -Wpedantic -Werror tests/pmtu/task5_ffi_host.c
//       -Iboringtun/src -L<lib dir> -Wl,-rpath,<lib dir> -lboringtun -o task5-ffi-host

#define _GNU_SOURCE
#include "wireguard_ffi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif

#define BUF 65536
#define HELD 4
#define PATHS 8

struct held {
    int used;
    uint64_t handle;
    struct wgp_u64 path;
    struct wgp_u64 profile;
    uint32_t len;
    int blocked;
    uint64_t deadline;
    uint8_t bytes[BUF];
};

struct route {
    int used;
    uint64_t token;
    struct sockaddr_storage to;
    socklen_t to_len;
};

static struct {
    int family;
    int connected;
    int sock;
    int tun;
    int ctl;
    FILE *log;
    const char *ifname;
    int hard_delta;
    int qualify;
    uint32_t host_features;
    uint32_t policy;
    struct sockaddr_storage bind;
    socklen_t bind_len;
    struct sockaddr_storage peer;
    socklen_t peer_len;
    int have_peer;
    struct wireguard_tunnel *tunnel;
    wireguard_pmtu_v1 *ctx;
    struct wgp_path_v1 path;
    uint64_t next_token;
    uint64_t profile;
    struct wgp_limits_v1 limits;
    struct held held[HELD];
    struct route routes[PATHS];
    uint8_t inner_v4[4];
    uint8_t inner_v6[16];
    uint32_t inner_flags;
    uint64_t next_deadline;
    uint8_t pending[BUF];
    uint32_t pending_len;
    uint64_t pending_retry;
    int legacy;
    int deadline_only;
    uint32_t qual_bits;
} H;

static volatile sig_atomic_t stop_now;

static void on_signal(int sig)
{
    (void)sig;
    stop_now = 1;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static struct wgp_u64 u64v(uint64_t v)
{
    struct wgp_u64 r;
    r.lo = (uint32_t)v;
    r.hi = (uint32_t)(v >> 32);
    return r;
}

static uint64_t u64g(struct wgp_u64 v)
{
    return (uint64_t)v.lo | ((uint64_t)v.hi << 32);
}

static struct wgp_hdr hdr_of(uint32_t size)
{
    struct wgp_hdr h;
    memset(&h, 0, sizeof h);
    h.struct_size = size;
    h.abi_version = WGP_ABI_VERSION;
    return h;
}

static void logf_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logf_line(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(H.log, "{\"t\":%" PRIu64 ",", now_ms());
    vfprintf(H.log, fmt, ap);
    fprintf(H.log, "}\n");
    fflush(H.log);
    va_end(ap);
}

static int parse_addr(const char *s, struct sockaddr_storage *ss, socklen_t *len)
{
    char host[128];
    const char *colon = strrchr(s, ':');
    if (!colon || (size_t)(colon - s) >= sizeof host)
        return -1;
    memcpy(host, s, (size_t)(colon - s));
    host[colon - s] = 0;
    int port = atoi(colon + 1);
    memset(ss, 0, sizeof *ss);
    char *h = host;
    if (h[0] == '[') {
        h++;
        h[strlen(h) - 1] = 0;
    }
    struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
    if (inet_pton(AF_INET, h, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons((uint16_t)port);
        *len = sizeof *a4;
        return 4;
    }
    if (inet_pton(AF_INET6, h, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons((uint16_t)port);
        *len = sizeof *a6;
        return 6;
    }
    return -1;
}

static void fmt_addr(const struct sockaddr_storage *ss, char *out, size_t n)
{
    char ip[64] = "?";
    int port = 0;
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)ss;
        inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip);
        port = ntohs(a->sin_port);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
        inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof ip);
        port = ntohs(a->sin6_port);
    }
    snprintf(out, n, "%s:%d", ip, port);
}

static int same_addr(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
    const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
    return x->sin6_port == y->sin6_port &&
           memcmp(&x->sin6_addr, &y->sin6_addr, sizeof x->sin6_addr) == 0;
}

// ---------------------------------------------------------------- sockets

static int intopt(int fd, int level, int name)
{
    int v = -1;
    socklen_t l = sizeof v;
    if (getsockopt(fd, level, name, &v, &l) != 0)
        return -1;
    return v;
}

// Open, qualify and read back the socket; the reported bits are what the
// kernel confirmed, never what was asked for.
static int open_socket(void)
{
    int fd = socket(H.family == 4 ? AF_INET : AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    int one = 1, zero = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int disc_ok = 0, dontfrag_ok = 1;
    if (H.family == 4) {
        int probe = IP_PMTUDISC_PROBE;
        if (H.qualify)
            setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &probe, sizeof probe);
        disc_ok = intopt(fd, IPPROTO_IP, IP_MTU_DISCOVER) == IP_PMTUDISC_PROBE;
    } else {
        int probe = IPV6_PMTUDISC_PROBE;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
        if (H.qualify) {
            setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &probe, sizeof probe);
            setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &one, sizeof one);
        }
        disc_ok = intopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER) == IPV6_PMTUDISC_PROBE;
        dontfrag_ok = intopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG) == 1;
    }
    setsockopt(fd, IPPROTO_UDP, UDP_SEGMENT, &zero, sizeof zero);
    setsockopt(fd, IPPROTO_UDP, UDP_GRO, &zero, sizeof zero);
    int seg = intopt(fd, IPPROTO_UDP, UDP_SEGMENT);
    int gro = intopt(fd, IPPROTO_UDP, UDP_GRO);
    if (bind(fd, (struct sockaddr *)&H.bind, H.bind_len) != 0) {
        logf_line("\"error\":\"bind\",\"errno\":%d", errno);
        close(fd);
        return -1;
    }
    if (H.connected && H.have_peer &&
        connect(fd, (struct sockaddr *)&H.peer, H.peer_len) != 0) {
        logf_line("\"error\":\"connect\",\"errno\":%d", errno);
        close(fd);
        return -1;
    }
    uint32_t bits = WGP_QUAL_DIRECT_UDP | WGP_QUAL_EXACT_RECEIVE;
    if (disc_ok && dontfrag_ok)
        bits |= WGP_QUAL_NO_FRAGMENTATION | WGP_QUAL_CACHE_BYPASS;
    if (seg == 0 && gro == 0)
        bits |= WGP_QUAL_ONE_DATAGRAM;
    H.qual_bits = bits;
    logf_line("\"qualification\":{\"pmtudisc_probe\":%d,\"dontfrag\":%d,\"udp_segment\":%d,"
              "\"udp_gro\":%d,\"bits\":%u,\"connected\":%d}",
              disc_ok, dontfrag_ok, seg, gro, bits, H.connected);
    return fd;
}

static uint32_t interface_u(void)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", H.ifname);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int mtu = 1500;
    if (fd >= 0 && ioctl(fd, SIOCGIFMTU, &ifr) == 0)
        mtu = ifr.ifr_mtu;
    if (fd >= 0)
        close(fd);
    int headers = H.family == 4 ? 20 : 40;
    return (uint32_t)(mtu - headers - 8 + H.hard_delta);
}

static void fill_path(uint64_t token)
{
    memset(&H.path, 0, sizeof H.path);
    H.path.hdr = hdr_of(sizeof H.path);
    H.path.path_generation = u64v(token);
    H.path.profile_generation = u64v(H.profile);
    H.path.hard_u = interface_u();
    H.path.ip_header_bytes = H.family == 4 ? 20 : 40;
    H.path.qualification_bits = H.qual_bits;
    H.path.family = H.family == 4 ? WGP_FAMILY_IPV4 : WGP_FAMILY_IPV6;
}

static void set_route(uint64_t token, const struct sockaddr_storage *to, socklen_t len)
{
    int slot = 0;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < PATHS; i++) {
        if (!H.routes[i].used || H.routes[i].token == token) {
            slot = i;
            break;
        }
        if (H.routes[i].token < oldest) {
            oldest = H.routes[i].token;
            slot = i;
        }
    }
    H.routes[slot].used = 1;
    H.routes[slot].token = token;
    H.routes[slot].to = *to;
    H.routes[slot].to_len = len;
}

static struct route *route_of(uint64_t token)
{
    for (int i = 0; i < PATHS; i++)
        if (H.routes[i].used && H.routes[i].token == token)
            return &H.routes[i];
    return NULL;
}

// ---------------------------------------------------------------- events

static int event(uint32_t kind, uint32_t code, const struct held *h, uint32_t actual,
                 uint64_t accepted, uint32_t limit)
{
    struct wgp_event_v1 e;
    memset(&e, 0, sizeof e);
    e.hdr = hdr_of(sizeof e);
    e.kind = kind;
    e.code = code;
    if (h) {
        e.handle = u64v(h->handle);
        e.path_generation = h->path;
        e.profile_generation = h->profile;
    } else {
        e.path_generation = H.path.path_generation;
        e.profile_generation = H.path.profile_generation;
    }
    e.actual_u = actual;
    e.accepted_at_ms = u64v(accepted);
    e.numeric_limit_u = limit;
    uint64_t now = now_ms();
    if (accepted > now)
        now = accepted;
    int r = wireguard_pmtu_event_v1(H.ctx, &e, u64v(now));
    logf_line("\"event\":%u,\"code\":%u,\"handle\":%" PRIu64 ",\"actual\":%u,\"ret\":%d", kind,
              code, h ? h->handle : 0, actual, r);
    return r;
}

// One actual send attempt of a retained output, then its completion.
static void send_held(struct held *h)
{
    struct route *rt = route_of(u64g(h->path));
    ssize_t n;
    if (H.connected && u64g(h->path) == u64g(H.path.path_generation))
        n = send(H.sock, h->bytes, h->len, 0);
    else if (rt)
        n = sendto(H.sock, h->bytes, h->len, 0, (struct sockaddr *)&rt->to, rt->to_len);
    else {
        logf_line("\"send\":%" PRIu64 ",\"result\":\"no_route\"", h->handle);
        event(WGP_EVENT_REFUSED, WGP_REFUSED_OTHER, h, 0, 0, 0);
        h->used = 0;
        return;
    }
    int err = n < 0 ? errno : 0;
    uint64_t at = now_ms();
    if (n == (ssize_t)h->len) {
        logf_line("\"send\":%" PRIu64 ",\"len\":%u,\"result\":\"sent\",\"path\":%" PRIu64,
                  h->handle, h->len, u64g(h->path));
        event(WGP_EVENT_SENT, 0, h, h->len, at, 0);
        h->used = 0;
    } else if (n >= 0) {
        logf_line("\"send\":%" PRIu64 ",\"len\":%u,\"result\":\"short\",\"n\":%zd", h->handle,
                  h->len, n);
        event(WGP_EVENT_SENT, 0, h, (uint32_t)n, at, 0);
        h->used = 0;
    } else if (err == EAGAIN || err == EWOULDBLOCK) {
        logf_line("\"send\":%" PRIu64 ",\"len\":%u,\"result\":\"would_block\"", h->handle,
                  h->len);
        event(WGP_EVENT_WOULD_BLOCK, 0, h, 0, 0, 0);
        h->blocked = 1;
    } else {
        // EMSGSIZE carries no numeric MTU here: a refusal, never evidence.
        uint32_t code = err == EMSGSIZE ? WGP_REFUSED_SIZE_NO_MTU
                        : err == ENOBUFS ? WGP_REFUSED_QUEUE_PRESSURE
                                         : WGP_REFUSED_OTHER;
        logf_line("\"send\":%" PRIu64 ",\"len\":%u,\"result\":\"refused\",\"errno\":%d",
                  h->handle, h->len, err);
        event(WGP_EVENT_REFUSED, code, h, 0, 0, 0);
        h->used = 0;
    }
}

static void tun_write(const uint8_t *p, uint32_t len, const char *what)
{
    ssize_t n = H.tun >= 0 ? write(H.tun, p, len) : -1;
    logf_line("\"tun\":\"%s\",\"len\":%u,\"written\":%zd,\"version\":%u", what, len, n,
              len ? p[0] >> 4 : 0);
}

static void take_result(const char *call, int ret, const struct wgp_result_v1 *r, uint8_t *buf)
{
    logf_line("\"call\":\"%s\",\"ret\":%d,\"kind\":%u,\"code\":%u,\"handle\":%" PRIu64
              ",\"len\":%u,\"path\":%" PRIu64 ",\"profile\":%" PRIu64 ",\"consumed\":%u,"
              "\"flags\":%u,\"reason\":%u,\"required\":%u,\"allowed\":%u,\"deadline\":%" PRIu64,
              call, ret, r->kind, r->code, u64g(r->handle), r->output_len,
              u64g(r->path_generation), u64g(r->profile_generation), r->input_consumed,
              r->event_flags, r->reason, r->required_len, r->allowed_len,
              u64g(r->next_deadline_ms));
    if (ret < 0)
        return;
    uint64_t d = u64g(r->next_deadline_ms);
    if (r->kind != WGP_RESULT_NETWORK && d)
        H.next_deadline = d;
    switch (r->kind) {
    case WGP_RESULT_NETWORK: {
        struct held *h = NULL;
        for (int i = 0; i < HELD; i++)
            if (!H.held[i].used) {
                h = &H.held[i];
                break;
            }
        if (!h) {
            logf_line("\"error\":\"no_held_slot\"");
            return;
        }
        h->used = 1;
        h->blocked = 0;
        h->handle = u64g(r->handle);
        h->path = r->path_generation;
        h->profile = r->profile_generation;
        h->len = r->output_len;
        h->deadline = d;
        memcpy(h->bytes, buf, r->output_len);
        send_held(h);
        break;
    }
    case WGP_RESULT_INNER_IPV4:
    case WGP_RESULT_INNER_IPV6:
        tun_write(buf, r->output_len, "deliver");
        break;
    case WGP_RESULT_FEEDBACK:
        tun_write(buf, r->output_len, "feedback");
        break;
    case WGP_RESULT_CANCELED:
        for (int i = 0; i < HELD; i++)
            if (H.held[i].used && H.held[i].handle == u64g(r->handle)) {
                logf_line("\"dropped\":%" PRIu64 ",\"why\":\"canceled\"", H.held[i].handle);
                H.held[i].used = 0;
            }
        break;
    default:
        break;
    }
}

static void expire_held(void)
{
    uint64_t now = now_ms();
    for (int i = 0; i < HELD; i++)
        if (H.held[i].used && H.held[i].deadline && now >= H.held[i].deadline) {
            // Never retried after its local deadline.
            logf_line("\"dropped\":%" PRIu64 ",\"why\":\"deadline\"", H.held[i].handle);
            H.held[i].used = 0;
        }
}

static void poll_all(void)
{
    static uint8_t buf[BUF];
    for (int i = 0; i < 32; i++) {
        struct wgp_result_v1 r;
        memset(&r, 0, sizeof r);
        r.hdr = hdr_of(sizeof r);
        int ret = wireguard_pmtu_poll_v1(H.ctx, &H.limits, u64v(now_ms()), buf, BUF, &r);
        if (ret == WGP_NO_OUTPUT) {
            uint64_t d = u64g(r.next_deadline_ms);
            H.next_deadline = d;
            return;
        }
        take_result("poll", ret, &r, buf);
        if (ret != WGP_OK)
            return;
    }
}

static void status(void)
{
    struct wgp_status_v1 s;
    memset(&s, 0, sizeof s);
    s.hdr = hdr_of(sizeof s);
    int r = wireguard_pmtu_status_v1(H.ctx, u64v(now_ms()), &s);
    logf_line("\"status\":{\"ret\":%d,\"state\":%u,\"tier\":%u,\"capability\":%u,\"reason\":%u,"
              "\"path\":%" PRIu64 ",\"session\":%" PRIu64 ",\"profile\":%" PRIu64
              ",\"evidence\":%" PRIu64 ",\"operational\":%u,\"configured\":%u,"
              "\"confirmed\":%u,\"observed\":%u,\"inner_mps\":%u,\"flags\":%u,"
              "\"outstanding\":%u,\"queued\":%u,\"inbound_base_seen\":%u}",
              r, s.state, s.tier, s.capability_outcome, s.reason, u64g(s.path_generation),
              u64g(s.session_generation), u64g(s.profile_generation),
              u64g(s.evidence_generation), s.operational_u, s.configured_u, s.confirmed_u,
              s.observed_u, s.inner_mps, s.value_flags, s.outstanding_outputs,
              s.queued_inner_bytes, s.inbound_base_seen);
}

// ---------------------------------------------------------------- ingress

static void rx_record(struct wgp_rx_v1 *x, const struct sockaddr_storage *from, uint32_t len,
                      int truncated)
{
    memset(x, 0, sizeof *x);
    x->hdr = hdr_of(sizeof *x);
    x->candidate_path = H.path;
    x->original_u = len;
    x->receive_flags = truncated ? WGP_RX_TRUNCATED : 0;
    if (from->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)from;
        x->source_family = WGP_FAMILY_IPV4;
        x->source_port = ntohs(a->sin_port);
        memcpy(x->source_address, &a->sin_addr, 4);
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)from;
        x->source_family = WGP_FAMILY_IPV6;
        x->source_port = ntohs(a->sin6_port);
        memcpy(x->source_address, &a->sin6_addr, 16);
    }
}

static void on_datagram(uint8_t *in, uint32_t len, int truncated,
                        const struct sockaddr_storage *from, socklen_t from_len)
{
    static uint8_t out[BUF];
    struct wgp_rx_v1 x;
    rx_record(&x, from, len, truncated);
    // A new observed source gets a fresh tentative token; the library adopts
    // it only on authentication. The current endpoint keeps the current token.
    struct route *cur = route_of(u64g(H.path.path_generation));
    if (!cur || !same_addr(&cur->to, from)) {
        uint64_t token = 0;
        for (int i = 0; i < PATHS; i++)
            if (H.routes[i].used && H.routes[i].token > u64g(H.path.path_generation) &&
                same_addr(&H.routes[i].to, from))
                token = H.routes[i].token;
        if (!token) {
            token = H.next_token++;
            set_route(token, from, from_len);
        }
        x.candidate_path.path_generation = u64v(token);
    }
    char src[96];
    fmt_addr(from, src, sizeof src);
    logf_line("\"recv\":%u,\"from\":\"%s\",\"truncated\":%d,\"token\":%" PRIu64, len, src,
              truncated, u64g(x.candidate_path.path_generation));
    struct wgp_result_v1 r;
    memset(&r, 0, sizeof r);
    r.hdr = hdr_of(sizeof r);
    int ret =
        wireguard_pmtu_read_v1(H.ctx, in, len, &x, &H.limits, u64v(now_ms()), out, BUF, &r);
    if (ret >= 0 && (r.event_flags & WGP_EV_PATH_ADOPTED)) {
        // Commit the endpoint only now, after authenticated adoption.
        H.path.path_generation = x.candidate_path.path_generation;
        H.path.hard_u = x.candidate_path.hard_u;
        H.peer = *from;
        H.peer_len = from_len;
        H.have_peer = 1;
        set_route(u64g(H.path.path_generation), from, from_len);
        logf_line("\"adopted\":%" PRIu64 ",\"from\":\"%s\"", u64g(H.path.path_generation), src);
    } else if (ret >= 0 && !cur && (r.event_flags & WGP_EV_PEER_AUTHENTICATED)) {
        set_route(u64g(H.path.path_generation), from, from_len);
    }
    take_result("read", ret, &r, out);
}

static void read_socket(void)
{
    static uint8_t in[BUF];
    for (int i = 0; i < 64; i++) {
        struct sockaddr_storage from;
        struct iovec iov = {in, BUF};
        struct msghdr m;
        memset(&m, 0, sizeof m);
        m.msg_name = &from;
        m.msg_namelen = sizeof from;
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        ssize_t n = recvmsg(H.sock, &m, MSG_TRUNC);
        if (n < 0)
            return;
        int truncated = (m.msg_flags & MSG_TRUNC) != 0 || n > BUF;
        uint32_t len = truncated ? (uint32_t)(n > BUF ? BUF : n) : (uint32_t)n;
        if (H.legacy) {
            static uint8_t out[BUF];
            struct wireguard_result r = wireguard_read(H.tunnel, in, len, out, BUF);
            logf_line("\"legacy_read\":%u,\"op\":%d,\"size\":%zu", len, r.op, r.size);
            while (r.op == WRITE_TO_NETWORK) {
                sendto(H.sock, out, r.size, 0, (struct sockaddr *)&H.peer, H.peer_len);
                // The legacy drain: an empty datagram, never a NULL pointer
                // (the legacy entry points form a slice from it).
                r = wireguard_read(H.tunnel, in, 0, out, BUF);
            }
            if (r.op == WRITE_TO_TUNNEL_IPV4 || r.op == WRITE_TO_TUNNEL_IPV6)
                tun_write(out, (uint32_t)r.size, "deliver");
            continue;
        }
        on_datagram(in, len, truncated, &from, m.msg_namelen);
        poll_all();
    }
}

static int write_inner(const uint8_t *p, uint32_t len)
{
    static uint8_t out[BUF];
    struct wgp_inner_v1 in;
    memset(&in, 0, sizeof in);
    in.hdr = hdr_of(sizeof in);
    memcpy(in.local_ipv4, H.inner_v4, 4);
    memcpy(in.local_ipv6, H.inner_v6, 16);
    in.address_flags = H.inner_flags;
    struct wgp_result_v1 r;
    memset(&r, 0, sizeof r);
    r.hdr = hdr_of(sizeof r);
    int ret = wireguard_pmtu_write_v1(H.ctx, p, len, &in, &H.limits, u64v(now_ms()), out, BUF,
                                      &r);
    take_result("write", ret, &r, out);
    return r.input_consumed || ret < 0 ? 1 : 0;
}

// The packet the library did not consume is the host's: retried at most
// every 50 ms (readiness changes on the library's own schedule), never in a
// busy loop, and the interface is not read while it waits.
static void retry_pending(void)
{
    // Deadline-only: retried once per wake, which only an advertised
    // deadline or an event causes; never on a timer of the host's own.
    if (!H.pending_len || (!H.deadline_only && now_ms() < H.pending_retry))
        return;
    if (write_inner(H.pending, H.pending_len))
        H.pending_len = 0;
    else
        H.pending_retry = now_ms() + 50;
}

static void read_tun(void)
{
    static uint8_t p[BUF];
    for (int i = 0; i < 16; i++) {
        if (H.pending_len)
            return;
        ssize_t n = read(H.tun, p, BUF);
        if (n <= 0)
            return;
        logf_line("\"tun_read\":%zd,\"version\":%u", n, p[0] >> 4);
        if (H.legacy) {
            static uint8_t out[BUF];
            struct wireguard_result r = wireguard_write(H.tunnel, p, (uint32_t)n, out, BUF);
            if (r.op == WRITE_TO_NETWORK)
                sendto(H.sock, out, r.size, 0, (struct sockaddr *)&H.peer, H.peer_len);
            continue;
        }
        if (!write_inner(p, (uint32_t)n)) {
            memcpy(H.pending, p, (size_t)n);
            H.pending_len = (uint32_t)n;
            H.pending_retry = now_ms() + 50;
        }
        poll_all();
    }
}

// ---------------------------------------------------------------- control

static void command(char *line)
{
    char *nl = strchr(line, '\n');
    if (nl)
        *nl = 0;
    logf_line("\"command\":\"%s\"", line);
    if (strcmp(line, "activate") == 0) {
        event(WGP_EVENT_ACTIVATE, 0, NULL, 0, 0, 0);
    } else if (strcmp(line, "status") == 0) {
        status();
    } else if (strcmp(line, "replace-socket") == 0 || strncmp(line, "rebind ", 7) == 0) {
        // A trusted socket replacement: a new path generation even when the
        // endpoint bytes are unchanged.
        if (line[0] == 'r' && line[1] == 'e' && line[2] == 'b') {
            int port = atoi(line + 7);
            if (H.bind.ss_family == AF_INET)
                ((struct sockaddr_in *)&H.bind)->sin_port = htons((uint16_t)port);
            else
                ((struct sockaddr_in6 *)&H.bind)->sin6_port = htons((uint16_t)port);
        }
        int old = H.sock;
        int fd = open_socket();
        if (fd < 0)
            return;
        H.sock = fd;
        close(old);
        uint64_t token = H.next_token++;
        uint64_t old_token = u64g(H.path.path_generation);
        fill_path(token);
        struct route *rt = route_of(old_token);
        if (rt)
            set_route(token, &rt->to, rt->to_len);
        int r = wireguard_pmtu_path_v1(H.ctx, &H.path, u64v(now_ms()));
        logf_line("\"path_change\":%" PRIu64 ",\"ret\":%d", token, r);
    } else if (strncmp(line, "limits ", 7) == 0) {
        unsigned t, c, k;
        if (sscanf(line + 7, "%u %u %u", &t, &c, &k) == 3) {
            H.limits.transport_u = t;
            H.limits.control_u = c;
            H.limits.candidate_u = k;
        }
    } else if (strcmp(line, "quit") == 0) {
        stop_now = 1;
    }
}

static void read_ctl(void)
{
    static char buf[4096];
    static size_t have;
    ssize_t n = read(H.ctl, buf + have, sizeof buf - 1 - have);
    if (n <= 0)
        return;
    have += (size_t)n;
    buf[have] = 0;
    char *start = buf;
    char *nl;
    while ((nl = strchr(start, '\n'))) {
        *nl = 0;
        command(start);
        start = nl + 1;
    }
    have = strlen(start);
    memmove(buf, start, have);
}

static int open_tun(const char *name)
{
    int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", name);
    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static const char *arg(int argc, char **argv, const char *name, const char *dflt)
{
    for (int i = 1; i + 1 < argc; i++)
        if (strcmp(argv[i], name) == 0)
            return argv[i + 1];
    return dflt;
}

static int genkey(void)
{
    struct x25519_key s = x25519_secret_key();
    struct x25519_key p = x25519_public_key(s);
    const char *sb = x25519_key_to_base64(s);
    const char *pb = x25519_key_to_base64(p);
    printf("%s %s\n", sb, pb);
    x25519_key_to_str_free(sb);
    x25519_key_to_str_free(pb);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--genkey") == 0)
        return genkey();
    memset(&H, 0, sizeof H);
    H.tun = -1;
    H.ctl = -1;
    H.next_token = 100;
    H.profile = 1;
    H.log = fopen(arg(argc, argv, "--log", "/dev/stdout"), "a");
    if (!H.log)
        return 2;
    H.family = atoi(arg(argc, argv, "--family", "4"));
    H.connected = atoi(arg(argc, argv, "--connected", "0"));
    H.ifname = arg(argc, argv, "--ifname", "eth0");
    H.hard_delta = atoi(arg(argc, argv, "--hard-delta", "0"));
    H.qualify = atoi(arg(argc, argv, "--qualify", "1"));
    H.host_features = (uint32_t)atoi(arg(argc, argv, "--host-features", "7"));
    H.policy = (uint32_t)atoi(arg(argc, argv, "--policy", "1"));
    H.deadline_only = strcmp(arg(argc, argv, "--schedule", "deadline"), "interval") != 0;
    if (parse_addr(arg(argc, argv, "--listen", ""), &H.bind, &H.bind_len) < 0)
        return 2;
    const char *peer = arg(argc, argv, "--peer", NULL);
    if (peer && parse_addr(peer, &H.peer, &H.peer_len) > 0)
        H.have_peer = 1;
    const char *v4 = arg(argc, argv, "--inner4", NULL);
    const char *v6 = arg(argc, argv, "--inner6", NULL);
    if (v4 && inet_pton(AF_INET, v4, H.inner_v4) == 1)
        H.inner_flags |= WGP_INNER_IPV4_VALID;
    if (v6 && inet_pton(AF_INET6, v6, H.inner_v6) == 1)
        H.inner_flags |= WGP_INNER_IPV6_VALID;
    unsigned lt = 65507, lc = 65507, lk = 65507;
    sscanf(arg(argc, argv, "--limits", "65507,65507,65507"), "%u,%u,%u", &lt, &lc, &lk);
    H.limits.hdr = hdr_of(sizeof H.limits);
    H.limits.transport_u = lt;
    H.limits.control_u = lc;
    H.limits.candidate_u = lk;
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    unsigned s4 = (unsigned)atoi(arg(argc, argv, "--s4", "0"));
    const char *key = arg(argc, argv, "--key", "");
    const char *peer_key = arg(argc, argv, "--peer-key", "");
    uint32_t index = (uint32_t)atoi(arg(argc, argv, "--index", "1"));
    if (s4) {
        struct wireguard_awg_params p;
        memset(&p, 0, sizeof p);
        p.size = sizeof p;
        p.s4_transport_junk = s4;
        H.tunnel = new_tunnel_with_awg_params(key, peer_key, NULL, 0, index, &p, NULL);
    } else {
        H.tunnel = new_tunnel(key, peer_key, NULL, 0, index, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    if (!H.tunnel) {
        logf_line("\"error\":\"tunnel\"");
        return 3;
    }
    H.sock = open_socket();
    if (H.sock < 0)
        return 4;
    const char *tun = arg(argc, argv, "--tun", NULL);
    if (tun) {
        H.tun = open_tun(tun);
        logf_line("\"tun_open\":\"%s\",\"fd\":%d", tun, H.tun);
    }
    const char *ctl = arg(argc, argv, "--ctl", NULL);
    if (ctl)
        H.ctl = open(ctl, O_RDWR | O_NONBLOCK);

    fill_path(H.next_token++);
    if (H.have_peer)
        set_route(u64g(H.path.path_generation), &H.peer, H.peer_len);
    struct wgp_config_v1 c;
    memset(&c, 0, sizeof c);
    c.hdr = hdr_of(sizeof c);
    c.policy = H.policy;
    c.family = H.family == 4 ? WGP_FAMILY_IPV4 : WGP_FAMILY_IPV6;
    c.host_features = H.host_features;
    c.profile_id = WGP_PROFILE_1;
    c.fallback_u = (uint32_t)atoi(arg(argc, argv, "--fallback", "0"));
    int r = wireguard_pmtu_create_v1(H.tunnel, &c, &H.path, u64v(now_ms()), &H.ctx);
    logf_line("\"create\":%d,\"ctx\":%d,\"hard_u\":%u,\"qualification\":%u,\"policy\":%u,"
              "\"host_features\":%u,\"s4\":%u,\"schedule\":\"%s\"",
              r, H.ctx != NULL, H.path.hard_u, H.path.qualification_bits, H.policy,
              H.host_features, s4, H.deadline_only ? "deadline" : "interval");
    if (r == WGP_NO_OUTPUT) {
        H.legacy = 1;
    } else if (r != WGP_OK) {
        tunnel_free(H.tunnel);
        return 5;
    } else {
        // While attached, the legacy door is refused before it runs.
        uint8_t probe[128] = {0x45};
        struct wireguard_packet_info info;
        memset(&info, 0, sizeof info);
        info.size = sizeof info;
        static uint8_t out[BUF];
        struct wireguard_result lr =
            wireguard_write_ex(H.tunnel, probe, sizeof probe, out, BUF, &info);
        logf_line("\"legacy_ex_refused\":{\"op\":%d,\"size\":%zu,\"info_written\":%u}", lr.op,
                  lr.size, info.written_size);
    }
    uint64_t end = now_ms() + (uint64_t)atoll(arg(argc, argv, "--duration-ms", "60000"));
    uint64_t last_status = 0;
    while (!stop_now && now_ms() < end) {
        if (!H.legacy) {
            expire_held();
            if (H.deadline_only && now_ms() - last_status >= 1000) {
                // Observation only, while awake for another reason: a status
                // call never wakes this host (it would hide a missing
                // deadline). Before the poll, which then sees its effects.
                status();
                last_status = now_ms();
            }
            poll_all();
            retry_pending();
        } else {
            static uint8_t out[BUF];
            struct wireguard_result t = wireguard_tick(H.tunnel, out, BUF);
            if (t.op == WRITE_TO_NETWORK)
                sendto(H.sock, out, t.size, 0, (struct sockaddr *)&H.peer, H.peer_len);
        }
        int blocked = 0;
        for (int i = 0; i < HELD; i++)
            blocked |= H.held[i].used && H.held[i].blocked;
        struct pollfd fds[3];
        int nf = 0;
        fds[nf].fd = H.sock;
        fds[nf].events = (short)(POLLIN | (blocked ? POLLOUT : 0));
        nf++;
        if (H.tun >= 0 && !H.pending_len) {
            fds[nf].fd = H.tun;
            fds[nf].events = POLLIN;
            nf++;
        }
        if (H.ctl >= 0) {
            fds[nf].fd = H.ctl;
            fds[nf].events = POLLIN;
            nf++;
        }
        uint64_t now = now_ms();
        int timeout = 20;
        if (H.next_deadline > now && H.next_deadline - now < 20)
            timeout = (int)(H.next_deadline - now);
        uint64_t until = 0;
        if (H.deadline_only && !H.legacy) {
            // The earliest of: the library's advertised deadline, a held
            // output's local deadline (its bytes are dropped then), the end
            // of the run. Nothing else.
            until = end;
            if (H.next_deadline && H.next_deadline < until)
                until = H.next_deadline;
            for (int i = 0; i < HELD; i++)
                if (H.held[i].used && H.held[i].deadline && H.held[i].deadline < until)
                    until = H.held[i].deadline;
            timeout = until > now ? (int)((until - now) > 3600000 ? 3600000 : until - now) : 0;
            logf_line("\"sleep\":%d,\"until\":%" PRIu64 ",\"advertised\":%" PRIu64, timeout, until,
                      H.next_deadline);
        }
        int woke = poll(fds, (nfds_t)nf, timeout);
        if (woke < 0 && errno != EINTR)
            break;
        if (H.deadline_only && !H.legacy)
            logf_line("\"woke\":\"%s\"", woke > 0 ? "event" : "deadline");
        if (fds[0].revents & POLLOUT) {
            for (int i = 0; i < HELD; i++)
                if (H.held[i].used && H.held[i].blocked) {
                    H.held[i].blocked = 0;
                    if (event(WGP_EVENT_WRITABLE, 0, &H.held[i], 0, 0, 0) == WGP_OK)
                        send_held(&H.held[i]);
                    else
                        H.held[i].used = 0;
                }
        }
        if (fds[0].revents & POLLIN)
            read_socket();
        for (int i = 1; i < nf; i++) {
            if (!(fds[i].revents & POLLIN))
                continue;
            if (fds[i].fd == H.tun)
                read_tun();
            else
                read_ctl();
        }
        if (!H.legacy && !H.deadline_only && now_ms() - last_status >= 1000) {
            status();
            last_status = now_ms();
        }
    }
    if (!H.legacy) {
        status();
        wireguard_pmtu_destroy_v1(H.ctx);
    }
    tunnel_free(H.tunnel);
    logf_line("\"exit\":0");
    return 0;
}
