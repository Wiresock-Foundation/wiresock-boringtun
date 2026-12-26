// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause
//
// Conformance driver of the version 2 PMTU entry points (stage 7.F): a real
// Linux C host, linked against the candidate library and using only what
// wireguard_ffi.h declares. tests/pmtu/task5_ffi_host.c, the version 1 host,
// stays as it is and serves as the peer.
//
//   task7-ffi-v2-host --abi v2 --self-check
//   task7-ffi-v2-host --abi v2 --program NAME --run-id ID --log FILE
//       --secrets FILE --ifname eth0 --listen A:P --peer B:P [--tun NAME] ...
//
// `--abi v2` selects this suite and says nothing about any context: each
// record names the function called and the call that created its subject.
//
// One process runs one program, a fixed script (see `programs`), and logs
// one JSON record per step. The driver judges nothing. It logs what it
// passed, the bytes before and after each call, what it sent and received,
// and task7_ffi_v2_conformance.py derives every verdict from those bytes
// and from captures the driver never sees.
//
// The host's duties are those of the version 1 host: one qualified,
// connected UDP socket whose options are read back; exact receive; every
// output kept byte for byte until Sent, cancellation or its deadline; a TUN
// device; and no timer of its own. The loop sleeps until the deadline the
// library advertised, a held output's own deadline, or an event. A clause
// that must hold an output for a while gives the loop a limit, which the
// record of that sleep shows.
//
// Secrets (the tunnel key and the test credentials) come from a file. The
// log holds sizes, versions and key identifiers, never a secret byte: where
// a snapshot would hold one it says `xx`.
//
// Build (the conformance runner does this):
//   gcc -std=c11 -Wall -Wextra -Wpedantic -Werror tests/pmtu/task7_ffi_v2_host.c
//       -Iboringtun/src -L<lib dir> -Wl,-rpath,<lib dir> -lboringtun -o task7-ffi-v2-host

#define _GNU_SOURCE
#include "wireguard_ffi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/errqueue.h>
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
#include <time.h>
#include <unistd.h>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif

#define BUF 65536
#define SLACK_MS 50
#define PING 84 // the inner packet the scripts write: U 116
#define ACK_U 136 // an endpoint tier acknowledgement
#define ARRAY(a) (sizeof(a) / sizeof *(a))

static volatile sig_atomic_t stop_now;

static struct {
    FILE *log;
    const char *program, *run_id, *ifname;
    unsigned seq;
    // The clause that records now belong to; "setup" outside one.
    char kase[16], sub[40], tier[8], fixture[48], attempt[16];
    const char *program_tier;
    unsigned attempts;
    int control;

    struct sockaddr_in bind, peer;
    int sock, tun, ctl, recverr;
    uint32_t qual_bits;
    char priv[64], peer_pub[64];
    struct {
        uint32_t id;
        uint8_t secret[32];
    } cred[2];

    // The one live subject.
    struct wireguard_tunnel *tunnel;
    wireguard_pmtu_v1 *ctx;
    int by;
    char token[16];
    unsigned tokens;
    struct wgp_path_v1 path;
    uint32_t hint_features;
    uint64_t created_at;

    uint64_t advertised;
    int delivered; // inner packets written to the TUN
    uint8_t waiting[BUF];
    uint32_t waiting_len;
} H;

// The last published result and status, whichever version was called.
static struct wgp_result_v2 R;
static struct wgp_status_v2 S;
static _Alignas(16) uint8_t dst_buf[BUF];

// The one output a script holds instead of sending.
static struct {
    int held;
    uint64_t handle, deadline, at;
    struct wgp_u64 path, profile;
    uint32_t len;
    uint8_t bytes[2048];
} W;

// Called on each network output before it is logged; nonzero: the script
// takes the output (it goes to W, unsent).
static int (*claim)(const struct wgp_result_v2 *r);

static void on_signal(int sig)
{
    (void)sig;
    stop_now = 1;
}

static uint64_t clock_us(clockid_t id)
{
    struct timespec ts;
    clock_gettime(id, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static uint64_t now_ms(void)
{
    return clock_us(CLOCK_MONOTONIC) / 1000u;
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

static struct wgp_hdr hdr_of(uint32_t size, uint32_t version)
{
    struct wgp_hdr h;
    memset(&h, 0, sizeof h);
    h.struct_size = size;
    h.abi_version = version;
    return h;
}

static void nap(unsigned ms)
{
    struct timespec ts = {(time_t)(ms / 1000), (long)(ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR && !stop_now)
        ;
}

// ---------------------------------------------------------------- the log

static void out(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void out(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(H.log, fmt, ap);
    va_end(ap);
}

static void begin(const char *record)
{
    out("{\"suite\":\"v2\",\"run_id\":\"%s\",\"process_id\":\"%s:%ld\",\"role\":\"driver\","
        "\"seq\":%u,\"t\":%" PRIu64 ",\"wall\":%" PRIu64 ",\"case\":\"%s\",\"subcase\":\"%s\","
        "\"tier\":\"%s\",\"fixture\":\"%s\",\"attempt_id\":\"%s\",\"control\":%s,"
        "\"record\":\"%s\"",
        H.run_id, H.program, (long)getpid(), H.seq++, now_ms(), clock_us(CLOCK_REALTIME), H.kase,
        H.sub, H.tier, H.fixture, H.attempt, H.control ? "true" : "false", record);
}

static void finish(void)
{
    out("}\n");
    fflush(H.log);
}

static void hex(const char *name, const uint8_t *p, size_t n)
{
    static const char digit[] = "0123456789abcdef";
    out("%s\"%s\":\"", name[0] == ',' ? "," : "", name[0] == ',' ? name + 1 : name);
    for (size_t i = 0; i < n; i++) {
        putc(digit[p[i] >> 4], H.log);
        putc(digit[p[i] & 15], H.log);
    }
    putc('"', H.log);
}

static void failure(const char *what)
{
    begin("error");
    out(",\"what\":\"%s\",\"errno\":%d", what, errno);
    finish();
}

static int fatal(const char *what)
{
    failure(what);
    begin("end");
    out(",\"exit\":3");
    finish();
    exit(3);
}

static void clause(const char *kase, const char *sub, const char *tier, const char *fixture)
{
    snprintf(H.kase, sizeof H.kase, "%s", kase);
    snprintf(H.sub, sizeof H.sub, "%s", sub);
    snprintf(H.tier, sizeof H.tier, "%s", tier);
    snprintf(H.fixture, sizeof H.fixture, "%s", fixture);
    snprintf(H.attempt, sizeof H.attempt, "a%u", ++H.attempts);
    H.control = strcmp(kase, "V2-03") == 0 ||
                (strcmp(kase, "V2-10") == 0 && strcmp(sub, "S5") == 0) ||
                (strcmp(kase, "V2-11") == 0 && strcmp(sub, "S5.kind") == 0);
}

static void setup(void)
{
    clause("setup", H.program, H.program_tier, "default");
    snprintf(H.attempt, sizeof H.attempt, "setup");
}

// ---------------------------------------------------------------- snapshots

// An input record as the call sees it: its bytes before, kept to compare and
// log afterwards. `secret_at` nonzero: 32 bytes from there are logged as xx.
struct snap {
    const char *name;
    const uint8_t *p;
    uint32_t n, declared;
    uint32_t secret_at;
    uint8_t before[1100];
};

static struct snap in[3];
static unsigned n_in;

static void input(const char *name, const void *p, uint32_t n, uint32_t secret_at)
{
    struct snap *s = &in[n_in++];
    s->name = name;
    s->p = p;
    s->n = n;
    s->secret_at = secret_at;
    s->declared = 0;
    if (p) {
        memcpy(s->before, p, n);
        memcpy(&s->declared, p, 4);
    }
}

static void redacted(const char *name, const uint8_t *p, uint32_t n, uint32_t at)
{
    if (!at) {
        hex(name, p, n);
        return;
    }
    out(",\"%s\":\"", name + 1);
    for (uint32_t i = 0; i < n; i++)
        if (i >= at && i < at + 32)
            out("xx");
        else
            out("%02x", p[i]);
    out("\"");
}

static void log_inputs(void)
{
    out(",\"inputs\":[");
    for (unsigned i = 0; i < n_in; i++) {
        struct snap *s = &in[i];
        out("%s{\"name\":\"%s\"", i ? "," : "", s->name);
        if (!s->p) {
            out(",\"view\":\"absent\"}");
            continue;
        }
        unsigned align = (unsigned)((uintptr_t)s->p % 8);
        out(",\"view\":\"%s\",\"align\":%u,\"declared\":%u,\"unchanged\":%s",
            align % 4 ? "backing" : "slot", align, s->declared,
            memcmp(s->before, s->p, s->n) == 0 ? "true" : "false");
        redacted(",before", s->before, s->n, s->secret_at);
        redacted(",after", s->p, s->n, s->secret_at);
        out("}");
    }
    out("]");
    n_in = 0;
}

// A credential is described, never shown. `shared` is set when it lies in
// another input's allocation, at that offset.
struct cred_view {
    const struct wgp_credential_v2 *p;
    uint8_t before[sizeof(struct wgp_credential_v2)];
    uint32_t shared;
};

static void cred_take(struct cred_view *c, const struct wgp_credential_v2 *p, uint32_t shared)
{
    c->p = p;
    c->shared = shared;
    if (p)
        memcpy(c->before, p, sizeof c->before);
}

static void log_cred(const struct cred_view *c)
{
    if (!c->p) {
        out(",\"credential\":null");
        return;
    }
    struct wgp_credential_v2 v;
    static const uint8_t zero[32];
    memcpy(&v, c->before, sizeof v);
    out(",\"credential\":{\"declared\":%u,\"backing\":64,\"version\":%u,\"align\":%u,"
        "\"key_id\":%u,\"secret_zero\":%s,\"clean\":%s,\"unchanged\":%s",
        v.hdr.struct_size, v.hdr.abi_version, (unsigned)((uintptr_t)c->p % 8), v.key_id,
        memcmp(v.secret, zero, 32) == 0 ? "true" : "false",
        v.hdr.flags || v.hdr.reserved || v.reserved0 || v.reserved[0] || v.reserved[1] ? "false"
                                                                                       : "true",
        memcmp(c->before, c->p, sizeof c->before) == 0 ? "true" : "false");
    if (c->shared)
        out(",\"of\":\"update\",\"offset\":%u", c->shared);
    out("}");
    explicit_bzero(&v, sizeof v);
}

// ---------------------------------------------------------------- output records

// What a fixture changes about the next output record; zero: nothing.
static struct {
    uint32_t declared;
    uint32_t fault_at, fault_width, fault;
    int misaligned, absent, overlap;
    uint32_t dst_len;
} K;

static _Alignas(16) uint8_t area[2048];
static uint8_t area_before[2048];

struct record {
    uint8_t *p;         // the argument
    uint32_t known;     // the record's own size
    uint32_t declared;
    uint32_t shown;     // bytes of `area` logged
    const char *name;
};

// Contract 13.4 and the plan's recipe: a valid header, A5 over the body the
// library must publish, zero over an extension, then the fixture's fault.
static struct record prepare(const char *kind, uint32_t version, uint32_t known)
{
    static char name[16];
    struct record r;
    snprintf(name, sizeof name, "%s%u", kind, version);
    r.name = name;
    r.known = known;
    r.declared = K.declared ? K.declared : K.overlap ? known + 4 : known;
    uint32_t extent = r.declared > known ? r.declared : known;
    r.shown = extent + (K.misaligned ? 2 : 0) + (K.overlap ? 60 : 0);
    memset(area, 0xCC, sizeof area);
    r.p = area + (K.misaligned ? 1 : 0);
    struct wgp_hdr h = hdr_of(r.declared, version);
    memcpy(r.p, &h, sizeof h);
    memset(r.p + 16, 0xA5, known - 16);
    memset(r.p + known, 0, extent - known);
    if (K.fault_width == 4)
        memcpy(r.p + K.fault_at, &K.fault, 4);
    else if (K.fault_width == 1)
        r.p[K.fault_at] = (uint8_t)K.fault;
    memcpy(area_before, area, sizeof area);
    if (K.absent)
        r.p = NULL;
    return r;
}

static void log_record(const struct record *r)
{
    out(",\"out\":{\"name\":\"%s\"", r->name);
    if (!r->p) {
        out(",\"view\":\"absent\"}");
        return;
    }
    out(",\"view\":\"%s\",\"align\":%u,\"declared\":%u",
        K.misaligned || K.overlap ? "backing" : "slot", (unsigned)((uintptr_t)r->p % 8),
        r->declared);
    if (K.misaligned || K.overlap)
        out(",\"offset\":%u", (unsigned)(r->p - area));
    hex(",before", area_before, r->shown);
    hex(",after", area, r->shown);
    out("}");
}

static void log_call(const char *api, int version, uint64_t now, int ret)
{
    begin("call");
    out(",\"api\":\"wireguard_pmtu_%s_v%d\",\"api_version\":%d,\"subject\":\"%s\","
        "\"subject_created_by\":\"create_v%d\",\"now\":%" PRIu64 ",\"return\":%d",
        api, version, version, H.token, H.by, now, ret);
}

// ---------------------------------------------------------------- the calls

static struct wgp_limits_v1 limits(void)
{
    struct wgp_limits_v1 l;
    memset(&l, 0, sizeof l);
    l.hdr = hdr_of(sizeof l, 1);
    l.transport_u = l.control_u = l.candidate_u = 65507;
    return l;
}

static int status_at(int version, uint64_t now)
{
    struct record r = prepare("status", (uint32_t)version,
                              version == 1 ? (uint32_t)sizeof(struct wgp_status_v1)
                                           : (uint32_t)sizeof(struct wgp_status_v2));
    int ret = version == 1
                  ? wireguard_pmtu_status_v1(H.ctx, u64v(now), (struct wgp_status_v1 *)(void *)r.p)
                  : wireguard_pmtu_status_v2(H.ctx, u64v(now), (struct wgp_status_v2 *)(void *)r.p);
    if (ret == WGP_OK) {
        memset(&S, 0, sizeof S);
        memcpy(&S, r.p, r.known);
        H.advertised = u64g(S.next_deadline_ms);
    }
    log_call("status", version, now, ret);
    log_inputs();
    log_record(&r);
    finish();
    memset(&K, 0, sizeof K);
    return ret;
}

static int status(void)
{
    return status_at(H.by, now_ms());
}

enum io { WRITE, READ, POLL };

static int inner_flags = WGP_INNER_IPV4_VALID;

static int io(enum io op, int version, const uint8_t *src, uint32_t len, uint64_t now)
{
    static const char *const names[] = {"write", "read", "poll"};
    struct record r = prepare("result", (uint32_t)version,
                              version == 1 ? (uint32_t)sizeof(struct wgp_result_v1)
                                           : (uint32_t)sizeof(struct wgp_result_v2));
    struct wgp_limits_v1 lim = limits();
    struct wgp_inner_v1 inner;
    struct wgp_rx_v1 rx;
    memset(&inner, 0, sizeof inner);
    inner.hdr = hdr_of(sizeof inner, 1);
    inner.address_flags = (uint32_t)inner_flags;
    inet_pton(AF_INET, "10.77.0.2", inner.local_ipv4);
    memset(&rx, 0, sizeof rx);
    rx.hdr = hdr_of(sizeof rx, 1);
    rx.candidate_path = H.path;
    rx.source_family = WGP_FAMILY_IPV4;
    rx.source_port = ntohs(H.peer.sin_port);
    memcpy(rx.source_address, &H.peer.sin_addr, 4);
    rx.original_u = len;
    if (op == WRITE)
        input("inner", &inner, sizeof inner, 0);
    if (op == READ)
        input("rx", &rx, sizeof rx, 0);
    input("limits", &lim, sizeof lim, 0);

    uint8_t *dst = dst_buf, small[64];
    uint32_t dst_len = BUF;
    memset(dst_buf, 0xCC, BUF);
    if (K.overlap) {
        dst = area + r.known;
        dst_len = 64;
    } else if (K.dst_len) {
        dst_len = K.dst_len;
        memcpy(small, dst_buf, sizeof small);
    }
    struct wgp_u64 t = u64v(now);
    void *p = r.p;
    int ret;
    if (op == WRITE)
        ret = version == 1
                  ? wireguard_pmtu_write_v1(H.ctx, src, len, &inner, &lim, t, dst, dst_len, p)
                  : wireguard_pmtu_write_v2(H.ctx, src, len, &inner, &lim, t, dst, dst_len, p);
    else if (op == READ)
        ret = version == 1
                  ? wireguard_pmtu_read_v1(H.ctx, src, len, &rx, &lim, t, dst, dst_len, p)
                  : wireguard_pmtu_read_v2(H.ctx, src, len, &rx, &lim, t, dst, dst_len, p);
    else
        ret = version == 1 ? wireguard_pmtu_poll_v1(H.ctx, &lim, t, dst, dst_len, p)
                           : wireguard_pmtu_poll_v2(H.ctx, &lim, t, dst, dst_len, p);
    int published = ret != WGP_E_INVALID && ret != WGP_E_UNSUPPORTED;
    memset(&R, 0, sizeof R);
    if (published)
        memcpy(&R, r.p, r.known);
    int network = published && ret >= 0 && R.kind == WGP_RESULT_NETWORK;
    if (published && ret >= 0 && !network)
        H.advertised = u64g(R.next_deadline_ms);
    // Before the record is written: a claimed output belongs to the clause.
    int claimed = network && claim && claim(&R);

    log_call(names[op], version, now, ret);
    log_inputs();
    log_record(&r);
    if (K.overlap) {
        out(",\"dst\":{\"len\":%u,\"of\":\"%s\",\"offset\":%u}", dst_len, r.name, r.known);
    } else if (K.dst_len && K.dst_len <= sizeof small) {
        out(",\"dst\":{\"len\":%u", dst_len);
        hex(",before", small, dst_len);
        hex(",after", dst_buf, dst_len);
        out("}");
    } else {
        uint32_t n = published ? R.output_len : 0;
        uint32_t i = n;
        while (i < BUF && dst_buf[i] == 0xCC)
            i++;
        out(",\"dst\":{\"len\":%u", dst_len);
        hex(",output", dst_buf, n);
        out(",\"clean\":%s}", i == BUF ? "true" : "false");
    }
    if (op != POLL) {
        out(",\"src\":{\"len\":%u", len);
        hex(",bytes", src, len);
        out("}");
    }
    finish();
    memset(&K, 0, sizeof K);
    if (claimed) {
        if (R.output_len > sizeof W.bytes)
            fatal("a held output is too long");
        W.held = 1;
        W.handle = u64g(R.handle);
        W.deadline = u64g(R.next_deadline_ms);
        W.at = now;
        W.path = R.path_generation;
        W.profile = R.profile_generation;
        W.len = R.output_len;
        memcpy(W.bytes, dst_buf, W.len);
    }
    return ret;
}

static int event_at(uint32_t kind, uint64_t handle, struct wgp_u64 path, struct wgp_u64 profile,
                    uint32_t actual, uint64_t accepted, uint32_t code, uint64_t now)
{
    struct wgp_event_v1 e;
    memset(&e, 0, sizeof e);
    e.hdr = hdr_of(sizeof e, 1);
    e.kind = kind;
    e.code = code;
    e.handle = u64v(handle);
    e.accepted_at_ms = u64v(accepted);
    e.path_generation = path;
    e.profile_generation = profile;
    e.actual_u = actual;
    input("event", &e, sizeof e, 0);
    int ret = wireguard_pmtu_event_v1(H.ctx, &e, u64v(now));
    log_call("event", 1, now, ret);
    log_inputs();
    finish();
    return ret;
}

// An event of the held output W.
static int event(uint32_t kind, uint32_t actual, uint64_t accepted)
{
    return event_at(kind, W.handle, W.path, W.profile, actual, accepted, 0, now_ms());
}

// One send of the exact bytes and its completion.
static int send_output(uint64_t handle, struct wgp_u64 path, struct wgp_u64 profile,
                       const uint8_t *p, uint32_t len)
{
    ssize_t n = send(H.sock, p, len, 0);
    int err = n < 0 ? errno : 0;
    uint64_t at = now_ms();
    begin("send");
    out(",\"handle\":%" PRIu64 ",\"len\":%u,\"n\":%zd,\"errno\":%d,\"accepted\":%" PRIu64, handle,
        len, n, err, at);
    hex(",bytes", p, len);
    finish();
    if (n >= 0)
        return event_at(WGP_EVENT_SENT, handle, path, profile, (uint32_t)n, at, 0, at);
    uint32_t code = err == EMSGSIZE  ? WGP_REFUSED_SIZE_NO_MTU
                    : err == ENOBUFS ? WGP_REFUSED_QUEUE_PRESSURE
                                     : WGP_REFUSED_OTHER;
    return event_at(WGP_EVENT_REFUSED, handle, path, profile, 0, 0, code, at);
}

static void send_held(void)
{
    send_output(W.handle, W.path, W.profile, W.bytes, W.len);
    W.held = 0;
}

static void to_tun(const uint8_t *p, uint32_t len)
{
    ssize_t n = H.tun >= 0 ? write(H.tun, p, len) : -1;
    if (n == (ssize_t)len)
        H.delivered++;
    begin("tun");
    out(",\"dir\":\"write\",\"written\":%zd", n);
    hex(",bytes", p, len);
    finish();
}

// The host's part of a result the script did not claim.
static void take(int ret)
{
    if (ret < 0 || (W.held && R.kind == WGP_RESULT_NETWORK && W.handle == u64g(R.handle)))
        return;
    if (R.kind == WGP_RESULT_NETWORK) {
        static uint8_t copy[BUF];
        memcpy(copy, dst_buf, R.output_len);
        send_output(u64g(R.handle), R.path_generation, R.profile_generation, copy, R.output_len);
    } else if (R.kind == WGP_RESULT_INNER_IPV4 || R.kind == WGP_RESULT_INNER_IPV6 ||
               R.kind == WGP_RESULT_FEEDBACK) {
        to_tun(dst_buf, R.output_len);
    }
}

// The application packet the scripts write: `PING` bytes of ICMP echo to the
// peer's tunnel address. Its kernel answers a request and drops a reply
// nobody asked for, which `unanswered` makes of it.
static int unanswered;

static const uint8_t *ping_packet(void)
{
    static uint8_t p[PING];
    static uint16_t seq;
    memset(p, 0, sizeof p);
    p[0] = 0x45;
    p[3] = PING;
    p[8] = 64;
    p[9] = 1;
    inet_pton(AF_INET, "10.77.0.2", p + 12);
    inet_pton(AF_INET, "10.77.0.1", p + 16);
    p[20] = unanswered ? 0 : 8;
    p[24] = 0x56;
    p[25] = 0x32;
    p[27] = (uint8_t)++seq;
    for (int part = 0; part < 2; part++) {
        int from = part ? 20 : 0, to = part ? PING : 20;
        uint32_t sum = 0;
        for (int i = from; i < to; i += 2)
            sum += (uint32_t)(p[i] << 8 | p[i + 1]);
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        p[part ? 22 : 10] = (uint8_t)(~sum >> 8);
        p[part ? 23 : 11] = (uint8_t)~sum;
    }
    return p;
}

static int claim_any(const struct wgp_result_v2 *r)
{
    (void)r;
    return 1;
}

// Write one application packet and keep its output, unsent.
static void write_held(int version, uint64_t now)
{
    W.held = 0;
    claim = claim_any;
    io(WRITE, version, ping_packet(), PING, now);
    claim = NULL;
}

// ---------------------------------------------------------------- a subject

static _Alignas(16) uint8_t cfg_area[256], path_area[128], slot_area[32], up_area[256];
static _Alignas(16) struct wgp_credential_v2 cred_area;
static char sentinel_object;

static struct wgp_config_v2 config(uint32_t tier, uint32_t policy, const char *target,
                                   uint32_t scope)
{
    struct wgp_config_v2 c;
    memset(&c, 0, sizeof c);
    c.hdr = hdr_of(sizeof c, 2);
    c.policy = policy;
    c.family = WGP_FAMILY_IPV4;
    c.base_u = 1200;
    c.floor_u = c.bootstrap_u = 548;
    c.maximum_u = c.receive_max_u = 1472;
    c.fallback_u = 1300;
    c.host_features = tier ? 15 : 7;
    c.profile_id = WGP_PROFILE_1;
    if (tier) {
        c.secondary_tier = tier;
        c.secondary_scope = scope;
        c.inner_family = WGP_FAMILY_IPV4;
        c.target_port = tier == WGP_SEC_TIER_R ? 4797 : 0;
        inet_pton(AF_INET, target, c.target_address);
        inet_pton(AF_INET, "10.77.0.2", c.source_address);
    }
    c.hint_features = H.hint_features;
    return c;
}

static struct wgp_path_v1 path_record(uint64_t token)
{
    struct wgp_path_v1 p;
    memset(&p, 0, sizeof p);
    p.hdr = hdr_of(sizeof p, 1);
    p.path_generation = u64v(token);
    p.profile_generation = u64v(1);
    p.hard_u = 1472;
    p.ip_header_bytes = 20;
    p.qualification_bits = H.qual_bits;
    p.family = WGP_FAMILY_IPV4;
    return p;
}

static struct wgp_credential_v2 *credential(unsigned which)
{
    memset(&cred_area, 0, sizeof cred_area);
    cred_area.hdr = hdr_of(sizeof cred_area, 2);
    cred_area.key_id = H.cred[which].id;
    memcpy(cred_area.secret, H.cred[which].secret, 32);
    return &cred_area;
}

static struct wireguard_tunnel *tunnel(uint32_t s4, int real)
{
    char priv[64], pub[64];
    if (real) {
        memcpy(priv, H.priv, sizeof priv);
        memcpy(pub, H.peer_pub, sizeof pub);
    } else {
        // A tunnel no peer ever answers: throwaway keys.
        struct x25519_key k = x25519_secret_key();
        const char *a = x25519_key_to_base64(k);
        const char *b = x25519_key_to_base64(x25519_public_key(x25519_secret_key()));
        snprintf(priv, sizeof priv, "%s", a);
        snprintf(pub, sizeof pub, "%s", b);
        x25519_key_to_str_free(a);
        x25519_key_to_str_free(b);
        explicit_bzero(&k, sizeof k);
    }
    struct wireguard_awg_params p;
    memset(&p, 0, sizeof p);
    p.size = sizeof p;
    p.s4_transport_junk = (uint16_t)s4;
    struct wireguard_tunnel *t =
        new_tunnel_with_awg_params(priv, pub, NULL, 0, 1, s4 ? &p : NULL, NULL);
    explicit_bzero(priv, sizeof priv);
    if (!t)
        fatal("no tunnel");
    return t;
}

// What a creation fixture passes. Zeroed: a valid none/preferred attach.
struct create {
    int version;
    uint32_t s4;
    int real;
    uint8_t *cfg;               // in cfg_area
    uint32_t cfg_len;
    uint8_t *path;              // in path_area, or NULL
    struct wgp_credential_v2 *cred;
    int out_absent, out_misaligned;
    uint32_t overlap;           // offset of `out` inside cfg_area
};

static void log_slot(const char *view, const uint8_t *before, const uint8_t *after, uint32_t n,
                     const struct create *c)
{
    if (strcmp(view, "slot") == 0) {
        uint64_t a = 0, b = 0;
        memcpy(&a, before, sizeof(void *));
        memcpy(&b, after, sizeof(void *));
        out(",\"out\":{\"view\":\"slot\",\"sentinel\":\"0x%016" PRIxPTR "\",\"width\":%zu,"
            "\"before\":\"0x%016" PRIx64 "\",\"after\":\"0x%016" PRIx64 "\"}",
            (uintptr_t)&sentinel_object, sizeof(void *), a, b);
        return;
    }
    out(",\"out\":{\"view\":\"backing\",\"of\":\"%s\",\"align\":%u,\"offset\":%u,\"width\":%zu",
        c->overlap ? "config" : "slot", c->overlap ? c->overlap % 8 : 1,
        c->overlap ? c->overlap : 1, sizeof(void *));
    hex(",before", before, n);
    hex(",after", after, n);
    out("}");
}

// One creation attempt, logged with everything it was given. A subject token
// is issued only for return 0 with a new pointer whose status call succeeds.
static int create(const struct create *c)
{
    int version = c->version ? c->version : 2;
    H.tunnel = tunnel(c->s4, c->real);
    struct cred_view cv;
    cred_take(&cv, c->cred, 0);
    void *sentinel = &sentinel_object;
    memset(slot_area, 0xCC, sizeof slot_area);
    memcpy(slot_area, &sentinel, sizeof sentinel);
    uint8_t *slot = slot_area;
    const uint8_t *shown = slot_area;
    uint32_t shown_len = 24;
    if (c->out_misaligned) {
        memset(slot_area, 0xCC, sizeof slot_area);
        slot = slot_area + 1;
    } else if (c->overlap) {
        slot = c->cfg + c->overlap;
        shown = c->cfg;
        shown_len = c->cfg_len;
    } else if (c->out_absent) {
        slot = NULL;
    }
    uint8_t before[256];
    memcpy(before, shown, shown_len);
    input("config", c->cfg, c->cfg_len, 0);
    input("path", c->path, sizeof(struct wgp_path_v1), 0);
    uint64_t now = now_ms();
    int ret = version == 1
                  ? wireguard_pmtu_create_v1(H.tunnel, (void *)c->cfg, (void *)c->path, u64v(now),
                                             (void *)slot)
                  : wireguard_pmtu_create_v2(H.tunnel, (void *)c->cfg, c->cred, (void *)c->path,
                                             u64v(now), (void *)slot);
    int plain = !c->out_absent && !c->out_misaligned && !c->overlap;
    void *made = NULL;
    if (plain)
        memcpy(&made, slot_area, sizeof made);
    int attached = ret == WGP_OK && made && made != sentinel;
    struct record probe = {0};
    int probed = 0;
    if (attached) {
        H.ctx = made;
        H.by = version;
        H.created_at = now;
        snprintf(H.token, sizeof H.token, "ctx-%u", ++H.tokens);
        probe = prepare("status", (uint32_t)version,
                        version == 1 ? (uint32_t)sizeof(struct wgp_status_v1)
                                     : (uint32_t)sizeof(struct wgp_status_v2));
        probed = version == 1 ? wireguard_pmtu_status_v1(H.ctx, u64v(now), (void *)probe.p)
                              : wireguard_pmtu_status_v2(H.ctx, u64v(now), (void *)probe.p);
        if (probed == WGP_OK) {
            memset(&S, 0, sizeof S);
            memcpy(&S, probe.p, probe.known);
            H.advertised = u64g(S.next_deadline_ms);
        }
    }
    begin("create");
    out(",\"api\":\"wireguard_pmtu_create_v%d\",\"api_version\":%d,\"now\":%" PRIu64
        ",\"return\":%d,\"s4\":%u,\"attached\":false,\"live\":[]",
        version, version, now, ret, c->s4);
    if (attached)
        out(",\"subject\":\"%s\",\"subject_created_by\":\"create_v%d\"", H.token, version);
    else
        out(",\"subject\":\"none\",\"subject_created_by\":\"none\"");
    log_inputs();
    log_cred(&cv);
    if (c->out_absent)
        out(",\"out\":{\"view\":\"absent\"}");
    else
        log_slot(plain ? "slot" : "backing", before, shown, shown_len, c);
    if (attached) {
        out(",\"probe\":{\"api\":\"wireguard_pmtu_status_v%d\",\"return\":%d,\"now\":%" PRIu64
            ",\"pointer\":\"0x%016" PRIxPTR "\"",
            version, probed, now, (uintptr_t)made);
        log_record(&probe);
        out("}");
    } else {
        out(",\"probe\":null");
    }
    finish();
    explicit_bzero(&cred_area, sizeof cred_area);
    explicit_bzero(&cv, sizeof cv);
    if (!attached) {
        // Never leave a context behind the driver's back.
        tunnel_free(H.tunnel);
        H.tunnel = NULL;
    }
    return ret;
}

static void destroy(void)
{
    wireguard_pmtu_destroy_v1(H.ctx);
    begin("call");
    out(",\"api\":\"wireguard_pmtu_destroy_v1\",\"api_version\":1,\"subject\":\"%s\","
        "\"subject_created_by\":\"create_v%d\",\"now\":%" PRIu64 ",\"return\":null,\"inputs\":[],"
        "\"out\":null",
        H.token, H.by, now_ms());
    finish();
    tunnel_free(H.tunnel);
    H.ctx = NULL;
    H.tunnel = NULL;
}

static uint8_t *put(uint8_t *area_, size_t area_len, const void *record, size_t n)
{
    memset(area_, 0, area_len);
    return memcpy(area_, record, n);
}

// Attach the subject of a program or a fixture; anything but success ends
// the driver, since every later step needs it.
static void attach(int version, uint32_t tier, const char *target, uint32_t scope,
                   uint32_t policy, uint32_t host, uint32_t s4, int real)
{
    struct create c;
    memset(&c, 0, sizeof c);
    c.version = version;
    c.s4 = s4;
    c.real = real;
    H.path = path_record(1);
    c.path = put(path_area, sizeof path_area, &H.path, sizeof H.path);
    if (version == 1) {
        struct wgp_config_v1 v;
        memset(&v, 0, sizeof v);
        v.hdr = hdr_of(sizeof v, 1);
        v.policy = policy;
        v.family = WGP_FAMILY_IPV4;
        v.base_u = 1200;
        v.floor_u = v.bootstrap_u = 548;
        v.maximum_u = v.receive_max_u = 1472;
        v.fallback_u = 1300;
        v.host_features = 7;
        v.profile_id = WGP_PROFILE_1;
        c.cfg = put(cfg_area, sizeof cfg_area, &v, sizeof v);
        c.cfg_len = sizeof v;
    } else {
        struct wgp_config_v2 v = config(tier, policy, target, scope);
        if (host)
            v.host_features = host;
        // Above S4 = 0 the mandatory datagrams need a larger bootstrap; the
        // floor stays what the secondary tiers are measured against.
        if (s4)
            v.bootstrap_u = 1200;
        c.cfg = put(cfg_area, sizeof cfg_area, &v, sizeof v);
        c.cfg_len = sizeof v;
        if (tier == WGP_SEC_TIER_R)
            c.cred = credential(0);
    }
    if (create(&c) != WGP_OK)
        fatal("the subject did not attach");
}

// ---------------------------------------------------------------- the loop

// Read and serve one datagram; its length, 0 when there is none.
static int read_socket(int version)
{
    static uint8_t buf[BUF];
    struct sockaddr_in from;
    struct iovec iov = {buf, BUF};
    struct msghdr m;
    memset(&m, 0, sizeof m);
    memset(&from, 0, sizeof from);
    m.msg_name = &from;
    m.msg_namelen = sizeof from;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    ssize_t n = recvmsg(H.sock, &m, MSG_TRUNC);
    if (n < 0)
        return 0;
    char ip[32] = "?";
    inet_ntop(AF_INET, &from.sin_addr, ip, sizeof ip);
    int truncated = n > BUF || (m.msg_flags & MSG_TRUNC);
    begin("recv");
    out(",\"len\":%zd,\"truncated\":%s,\"from\":\"%s:%d\"", n, truncated ? "true" : "false", ip,
        ntohs(from.sin_port));
    hex(",bytes", buf, truncated ? 0 : (size_t)n);
    finish();
    if (truncated)
        return (int)n;
    take(io(READ, version, buf, (uint32_t)n, now_ms()));
    status();
    return (int)n;
}

// One queued size report of the socket; returns its MTU and keeps the quote.
static uint32_t quoted_len;
static uint8_t quoted[1500];

static uint32_t read_errqueue(void)
{
    struct sockaddr_in to;
    struct iovec iov = {quoted, sizeof quoted};
    _Alignas(struct cmsghdr) uint8_t control[512];
    struct msghdr m;
    memset(&m, 0, sizeof m);
    memset(&to, 0, sizeof to);
    m.msg_name = &to;
    m.msg_namelen = sizeof to;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = control;
    m.msg_controllen = sizeof control;
    ssize_t n = recvmsg(H.sock, &m, MSG_ERRQUEUE);
    if (n < 0)
        return 0;
    quoted_len = (uint32_t)n;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level != IPPROTO_IP || c->cmsg_type != IP_RECVERR)
            continue;
        struct sock_extended_err e;
        struct sockaddr_in who;
        memcpy(&e, CMSG_DATA(c), sizeof e);
        memcpy(&who, CMSG_DATA(c) + sizeof e, sizeof who);
        char a[32] = "?", b[32] = "?";
        inet_ntop(AF_INET, &who.sin_addr, a, sizeof a);
        inet_ntop(AF_INET, &to.sin_addr, b, sizeof b);
        begin("errqueue");
        out(",\"errno\":%u,\"origin\":%u,\"type\":%u,\"code\":%u,\"info\":%u,\"from\":\"%s\","
            "\"to\":\"%s:%d\"",
            e.ee_errno, e.ee_origin, e.ee_type, e.ee_code, e.ee_info, a, b, ntohs(to.sin_port));
        hex(",quote", quoted, quoted_len);
        finish();
        return e.ee_errno == EMSGSIZE ? e.ee_info : 0;
    }
    return 0;
}

static void write_waiting(void)
{
    if (!H.waiting_len)
        return;
    int ret = io(WRITE, H.by, H.waiting, H.waiting_len, now_ms());
    if (R.input_consumed || ret < 0)
        H.waiting_len = 0;
    take(ret);
}

static void read_tun(void)
{
    for (int i = 0; i < 16 && !H.waiting_len; i++) {
        ssize_t n = read(H.tun, H.waiting, BUF);
        if (n <= 0)
            return;
        begin("tun");
        out(",\"dir\":\"read\"");
        hex(",bytes", H.waiting, (size_t)n);
        finish();
        H.waiting_len = (uint32_t)n;
        write_waiting();
    }
}

// Poll until there is no more work, or the script claimed an output.
static void pump(void)
{
    for (int i = 0; i < 32; i++) {
        int was = W.held;
        int ret = io(POLL, H.by, NULL, 0, now_ms());
        if (ret != WGP_OK)
            return;
        take(ret);
        if (W.held && !was)
            return;
    }
}

// Service the subject until `done` holds. `limit`: a time the clause itself
// ends the wait at, 0 for none. Returns whether `done` held.
static int run(int (*done)(void), uint64_t limit)
{
    while (!stop_now) {
        write_waiting();
        pump();
        status();
        if (done && done())
            return 1;
        uint64_t now = now_ms(), until = H.advertised;
        if (limit && now >= limit)
            return 0;
        if (limit && (!until || limit < until))
            until = limit;
        if (W.held && now < W.deadline && (!until || W.deadline < until))
            until = W.deadline;
        struct pollfd fds[2] = {{H.sock, POLLIN, 0}, {H.tun, POLLIN, 0}};
        nfds_t nf = H.tun >= 0 && !H.waiting_len && H.kase[0] == 's' ? 2 : 1;
        int timeout = !until ? -1 : until <= now ? 0 : (int)(until - now);
        int woke = poll(fds, nf, timeout);
        uint64_t at = now_ms();
        begin("wake");
        out(",\"reason\":\"%s\"", woke > 0 ? "event" : woke == 0 ? "deadline" : "signal");
        if (until)
            out(",\"until\":%" PRIu64, until);
        else
            out(",\"until\":null");
        if (limit)
            out(",\"limit\":%" PRIu64, limit);
        out(",\"advertised\":%" PRIu64 ",\"at\":%" PRIu64 ",\"slept\":%" PRIu64, H.advertised, at,
            at - now);
        finish();
        if (woke <= 0)
            continue;
        if (fds[0].revents & POLLERR)
            read_errqueue();
        // A script that waits to take an output looks at it before the next read.
        if (fds[0].revents & POLLIN)
            for (int i = 0; i < 64 && !(claim && W.held) && read_socket(H.by); i++)
                ;
        if (nf > 1 && (fds[1].revents & POLLIN))
            read_tun();
    }
    return 0;
}

static void need(int ok, const char *what)
{
    if (!ok)
        fatal(what);
}

// ---------------------------------------------------------------- creation fixtures

enum {
    F_DISABLED = 1, F_KEY_ID = 2, F_TARGET = 4, F_HOST = 8, F_S4 = 0x10, F_REQUIRED = 0x20,
    F_PATH_NULL = 0x40, F_PATH_MISALIGNED = 0x80, F_OUT_NULL = 0x100, F_OUT_MISALIGNED = 0x200,
    F_OVERLAP = 0x400, F_OVERLAP_TAIL = 0x800, F_TAIL = 0x1000, F_CRED_SIZE = 0x2000,
    F_CRED_VERSION = 0x4000, F_PATH_VERSION = 0x8000, F_CONFIG_VERSION = 0x10000,
    F_CONFIG_HEADER = 0x20000, F_CONFIG_RESERVED = 0x40000, F_HINT_FLAGS = 0x80000,
    F_CRED_MISSING = 0x100000, F_CRED_UNEXPECTED = 0x200000,
};

struct fixture {
    const char *sub, *tier, *name;
    uint32_t faults;
};

// Contract 13.4, in admission order; each row breaks its named rules only.
static const struct fixture creates[] = {
    {"S1", "none", "default", F_DISABLED},
    {"S1", "I", "default", F_DISABLED},
    {"S1", "R", "default", F_DISABLED},
    {"S2.key-id", "R", "default", F_DISABLED | F_KEY_ID},
    {"S2.target", "I", "default", F_DISABLED | F_TARGET},
    {"S2.target", "R", "default", F_DISABLED | F_TARGET},
    {"S2.host", "I", "default", F_DISABLED | F_HOST},
    {"S2.host", "R", "default", F_DISABLED | F_HOST},
    {"S2.target", "I", "target+host", F_TARGET | F_HOST},
    {"S2.target", "R", "target+host", F_TARGET | F_HOST},
    {"S2.host", "I", "host+size-admission", F_HOST | F_S4},
    {"S2.host", "R", "host+size-admission", F_HOST | F_S4},
    {"S3.pointer", "none", "default", F_PATH_NULL},
    {"S3.pointer.record-misaligned", "none", "default", F_PATH_MISALIGNED},
    {"S3.pointer.out-null", "none", "default", F_OUT_NULL},
    {"S3.pointer.out-misaligned", "none", "default", F_OUT_MISALIGNED},
    {"S3.overlap", "none", "default", F_OVERLAP},
    {"S3.overlap.tail", "none", "default", F_OVERLAP_TAIL},
    {"S3.overlap.tail", "none", "overlap.tail+tail", F_OVERLAP_TAIL | F_TAIL},
    {"S3.size", "R", "default", F_CRED_SIZE},
    {"S3.pointer", "R", "pointer+size", F_PATH_NULL | F_CRED_SIZE},
    {"S3.size", "R", "size+overlap", F_CRED_SIZE | F_OVERLAP},
    {"S3.size", "R", "size+version", F_CRED_SIZE | F_CRED_VERSION},
    {"S4.version.shared", "none", "default", F_PATH_VERSION},
    {"S4.version.v2", "none", "default", F_CONFIG_VERSION},
    {"S4.version.v2", "none", "version+unknown-flag", F_CONFIG_VERSION | F_HINT_FLAGS},
    {"S4.tail", "none", "default", F_TAIL},
    {"S4.header-reserved", "none", "default", F_CONFIG_HEADER},
    {"S4.reserved", "none", "default", F_CONFIG_RESERVED},
    {"S4.flags", "none", "default", F_HINT_FLAGS},
    {"S4.flags", "R", "flags+missing-credential", F_HINT_FLAGS | F_CRED_MISSING},
    {"S4.presence.missing", "R", "default", F_CRED_MISSING},
    {"S4.presence.missing", "R", "missing-credential+target", F_CRED_MISSING | F_TARGET},
    {"S4.presence.unexpected", "I", "default", F_CRED_UNEXPECTED},
    {"S4.presence.unexpected", "I", "unexpected-credential+target",
     F_CRED_UNEXPECTED | F_TARGET},
    {"S4.size-admission", "I", "default", F_S4},
    {"S4.size-admission", "R", "default", F_S4},
    {"S4.size-admission", "I", "size-admission+required", F_S4 | F_REQUIRED},
    {"S4.size-admission", "R", "size-admission+required", F_S4 | F_REQUIRED},
    {"S4.attach", "none", "default", 0},
};

static uint32_t tier_code(const char *tier)
{
    return tier[0] == 'R' ? WGP_SEC_TIER_R : tier[0] == 'I' ? WGP_SEC_TIER_I : 0;
}

// A datagram that is not the tunnel's, to mark a window in the captures.
static void mark(const char *edge)
{
    char text[64];
    snprintf(text, sizeof text, "BTV2MARK %s %s", H.attempt, edge);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = H.peer;
    to.sin_port = htons(9);
    if (fd < 0 || sendto(fd, text, strlen(text), 0, (struct sockaddr *)&to, sizeof to) < 0)
        fatal("no marker was sent");
    close(fd);
    begin("mark");
    out(",\"edge\":\"%s\",\"text\":\"%s\"", edge, text);
    finish();
}

static void create_fixture(const char *kase, const struct fixture *f)
{
    uint32_t tier = tier_code(f->tier), x = f->faults;
    clause(kase, f->sub, f->tier, f->name);
    struct wgp_config_v2 v =
        config(tier, x & F_DISABLED ? 0 : x & F_REQUIRED ? 2 : 1,
               x & F_TARGET ? "239.1.2.3" : "10.77.0.1", WGP_SEC_SCOPE_TUNNEL_HOST);
    struct wgp_path_v1 p = path_record(1);
    struct create c;
    memset(&c, 0, sizeof c);
    c.cfg_len = sizeof v;
    if (x & F_HOST)
        v.host_features = 7;
    if (x & F_S4)
        c.s4 = 1064;
    if (x & F_CONFIG_VERSION)
        v.hdr.abi_version = 1;
    if (x & F_CONFIG_HEADER)
        v.hdr.reserved = 1;
    if (x & F_CONFIG_RESERVED)
        v.reserved[0] = 1;
    if (x & F_HINT_FLAGS)
        v.hint_features = 2;
    if (x & F_PATH_VERSION)
        p.hdr.abi_version = 7;
    if (x & (F_TAIL | F_OVERLAP_TAIL))
        v.hdr.struct_size = c.cfg_len = sizeof v + 8;
    c.cfg = put(cfg_area, sizeof cfg_area, &v, sizeof v);
    if (x & F_TAIL)
        c.cfg[x & F_OVERLAP_TAIL ? sizeof v + 7 : sizeof v] = 1;
    memset(path_area, 0xCC, sizeof path_area);
    c.path = x & F_PATH_NULL
                 ? NULL
                 : memcpy(path_area + (x & F_PATH_MISALIGNED ? 1 : 0), &p, sizeof p);
    if ((tier == WGP_SEC_TIER_R && !(x & F_CRED_MISSING)) || (x & F_CRED_UNEXPECTED)) {
        c.cred = credential(0);
        if (x & F_KEY_ID)
            c.cred->key_id = 0;
        if (x & F_CRED_SIZE)
            c.cred->hdr.struct_size = 63;
        if (x & F_CRED_VERSION)
            c.cred->hdr.abi_version = 1;
    }
    c.out_absent = (x & F_OUT_NULL) != 0;
    c.out_misaligned = (x & F_OUT_MISALIGNED) != 0;
    c.overlap = x & F_OVERLAP ? 104 : x & F_OVERLAP_TAIL ? 120 : 0;
    int quiet = strcmp(kase, "V2-04") == 0 && strcmp(f->sub, "S1") == 0;
    if (quiet)
        mark("begin");
    int ret = create(&c);
    if (quiet) {
        nap(300);
        mark("end");
    }
    if (ret == WGP_OK && H.ctx)
        destroy();
}

// ---------------------------------------------------------------- output-region fixtures

struct region {
    const char *name;
    uint32_t declared, at, width, value;
    int misaligned, absent, overlap;
};

static const struct region regions[] = {
    {"exact", 0, 0, 0, 0, 0, 0, 0},      {"extended", 1, 0, 0, 0, 0, 0, 0},
    {"tail", 1, 1, 1, 1, 0, 0, 0},       {"version", 0, 4, 4, 1, 0, 0, 0},
    {"flags", 0, 8, 4, 1, 0, 0, 0},      {"reserved", 0, 12, 4, 1, 0, 0, 0},
    {"short", 2, 0, 0, 0, 0, 0, 0},      {"oversize", 1025, 0, 0, 0, 0, 0, 0},
    {"null", 0, 0, 0, 0, 0, 1, 0},       {"misaligned", 0, 0, 0, 0, 1, 0, 0},
    {"overlap", 0, 0, 0, 0, 0, 0, 1},    {"overlap+version", 0, 4, 4, 1, 0, 0, 1},
};

static void region_fixture(int is_status, const struct region *g)
{
    char name[48];
    uint32_t known = is_status ? 272 : 112;
    snprintf(name, sizeof name, "%s-%s", is_status ? "status" : "result", g->name);
    clause("V2-01", "S4", "none", name);
    uint64_t t = now_ms();
    status_at(2, t);
    K.declared = g->declared == 1   ? known + (is_status ? 8 : 4)
                 : g->declared == 2 ? known - 1
                                    : g->declared;
    K.fault_at = g->at == 1 ? known + (is_status ? 3 : 2) : g->at;
    K.fault_width = g->width;
    K.fault = g->value;
    K.misaligned = g->misaligned;
    K.absent = g->absent;
    K.overlap = g->overlap;
    if (is_status) {
        status_at(2, t);
    } else {
        K.dst_len = 64;
        io(POLL, 2, NULL, 0, t);
    }
    status_at(2, t);
}

// ---------------------------------------------------------------- update fixtures

enum {
    U_NULL = 1, U_MISALIGNED = 2, U_OVERLAP = 4, U_VERSION = 8, U_UNKNOWN = 0x10,
    U_MIX = 0x20, U_CRED_FLIP = 0x40, U_TARGET = 0x80, U_R_TARGET = 0x100, U_CLOCK = 0x200,
    U_CRED_SIZE = 0x400, U_CRED_VERSION = 0x800, U_KIND = 0x1000, U_FEATURE = 0x2000,
    U_REQUIRED = 0x4000, U_S4 = 0x8000,
};

static const struct fixture updates[] = {
    {"S1", "I", "default", U_UNKNOWN},
    {"S1", "R", "default", U_UNKNOWN},
    {"S1", "R", "unknown-mask+missing-credential", U_UNKNOWN | U_CRED_FLIP},
    {"S2", "I", "default", U_MIX},
    {"S2", "R", "default", U_MIX},
    {"S3", "I", "default", U_CRED_FLIP},
    {"S3", "R", "default", U_CRED_FLIP},
    {"S5.pointer", "I", "default", U_NULL},
    {"S5.pointer", "R", "default", U_NULL},
    {"S5.pointer", "I", "misaligned", U_MISALIGNED},
    {"S5.pointer", "R", "misaligned", U_MISALIGNED},
    {"S5.overlap", "I", "default", U_OVERLAP},
    {"S5.overlap", "R", "default", U_OVERLAP},
    {"S5.overlap", "I", "overlap+version", U_OVERLAP | U_VERSION},
    {"S5.overlap", "R", "overlap+version", U_OVERLAP | U_VERSION},
    {"S5.feature", "I", "default", U_FEATURE},
    {"S5.feature", "R", "default", U_FEATURE},
    {"S5.kind", "I", "default", U_KIND},
    {"S5.kind", "R", "default", U_KIND},
    {"S5.size-admission", "I", "default", U_S4},
    {"S5.size-admission", "R", "default", U_S4},
    {"S5.size-admission", "I", "target+size-admission", U_S4 | U_TARGET},
    {"S5.size-admission", "R", "target+size-admission", U_S4 | U_TARGET},
    {"S5.size-admission", "I", "size-admission+clock", U_S4 | U_CLOCK},
    {"S5.size-admission", "R", "size-admission+clock", U_S4 | U_CLOCK},
    {"S5.short-r", "R", "default", U_CRED_SIZE},
    {"S5.short-r", "R", "size+version", U_CRED_SIZE | U_CRED_VERSION},
    {"S5.r-target", "R", "default", U_R_TARGET},
    {"S5.r-target", "R", "r-target+clock", U_R_TARGET | U_CLOCK},
};

static struct wgp_secondary_v2 update_record(uint32_t mask, uint32_t tier, const char *target)
{
    struct wgp_secondary_v2 u;
    memset(&u, 0, sizeof u);
    u.hdr = hdr_of(sizeof u, 2);
    u.update_mask = mask;
    if (mask & WGP_SEC_UPDATE_TARGET) {
        u.secondary_tier = tier;
        u.secondary_scope = WGP_SEC_SCOPE_TUNNEL_HOST;
        u.inner_family = WGP_FAMILY_IPV4;
        u.target_port = tier == WGP_SEC_TIER_R ? 4797 : 0;
        inet_pton(AF_INET, target, u.target_address);
        inet_pton(AF_INET, "10.77.0.2", u.source_address);
    }
    return u;
}

// `shared`: the credential lies in the update's own zeroed extension.
static int secondary(uint8_t *update, uint32_t len, struct wgp_credential_v2 *cred,
                     uint32_t shared, uint64_t now)
{
    struct cred_view cv;
    cred_take(&cv, cred, shared);
    input("update", update, len, shared ? shared + 24 : 0);
    int ret = wireguard_pmtu_secondary_v2(H.ctx, (void *)update, cred, u64v(now));
    log_call("secondary", 2, now, ret);
    log_inputs();
    log_cred(&cv);
    finish();
    explicit_bzero(&cv, sizeof cv);
    explicit_bzero(in, sizeof in);
    explicit_bzero(&cred_area, sizeof cred_area);
    explicit_bzero(up_area, sizeof up_area);
    return ret;
}

static void update_fixture(const char *kase, const struct fixture *f)
{
    uint32_t tier = tier_code(f->tier), x = f->faults;
    clause(kase, f->sub, f->tier, f->name);
    if (x & U_KIND)
        attach(1, 0, NULL, 0, 1, 0, 0, 0);
    else if (x & (U_REQUIRED | U_FEATURE | U_S4))
        attach(2, 0, NULL, 0, x & U_REQUIRED ? 2 : 1, x & U_FEATURE ? 7 : 15, x & U_S4 ? 500 : 0,
               0);
    else
        attach(2, tier, "10.77.0.1", WGP_SEC_SCOPE_TUNNEL_HOST, 1, 0, 0, 0);
    int is_r = tier == WGP_SEC_TIER_R;
    uint32_t mask = is_r && !(x & U_R_TARGET) ? 3 : 1;
    if (x & U_UNKNOWN)
        mask |= 8;
    if (x & U_MIX)
        mask = is_r ? 6 : 5;
    struct wgp_secondary_v2 u =
        update_record(mask, tier, x & U_TARGET ? "239.1.2.3" : "10.77.0.3");
    if (x & U_VERSION)
        u.hdr.abi_version = 1;
    int with = (mask & 2) != 0;
    if (x & U_CRED_FLIP)
        with = !with;
    struct wgp_credential_v2 *cred = with ? credential(1) : NULL;
    if (x & U_CRED_SIZE)
        cred->hdr.struct_size = 63;
    if (x & U_CRED_VERSION)
        cred->hdr.abi_version = 1;
    uint32_t len = sizeof u, shared = 0;
    if (x & U_OVERLAP)
        u.hdr.struct_size = len = sizeof u + sizeof cred_area;
    memset(up_area, 0, sizeof up_area);
    uint8_t *update = memcpy(up_area + (x & U_MISALIGNED ? 1 : 0), &u, sizeof u);
    if (x & U_OVERLAP) {
        shared = sizeof u;
        memcpy(up_area + shared, credential(1), sizeof cred_area);
        cred = (void *)(up_area + shared);
    }
    // The owner's clock stands at the creation: the update comes 1 ms later,
    // or 1 ms before it, and the snapshots are of the creation's own time.
    uint64_t t = H.created_at;
    nap(2);
    status_at(H.by, t);
    secondary(x & U_NULL ? NULL : update, len, cred, shared, x & U_CLOCK ? t - 1 : t + 1);
    status_at(H.by, t);
    destroy();
}

// ---------------------------------------------------------------- report fixtures

static int hint_at(uint32_t mtu, uint64_t received, const uint8_t *quote, uint32_t len,
                   uint64_t now)
{
    struct wgp_hint_v2 h;
    memset(&h, 0, sizeof h);
    h.hdr = hdr_of(sizeof h, 2);
    h.origin = WGP_HINT_ORIGIN_ICMP;
    h.icmp_type = 3;
    h.icmp_code = 4;
    h.kind = WGP_HINT_SIZE_TOO_BIG;
    h.mtu = mtu;
    h.path_generation = H.path.path_generation;
    h.received_at_ms = u64v(received);
    h.dst_family = WGP_FAMILY_IPV4;
    h.dst_port = ntohs(H.peer.sin_port);
    memcpy(h.dst_address, &H.peer.sin_addr, 4);
    h.quote_flags = WGP_QUOTE_UDP_PAYLOAD;
    input("hint", &h, sizeof h, 0);
    int ret = wireguard_pmtu_hint_v2(H.ctx, &h, quote, len, u64v(now));
    log_call("hint", 2, now, ret);
    log_inputs();
    out(",\"quote\":{\"len\":%u", len);
    hex(",bytes", quote, len);
    out("}");
    finish();
    return ret;
}

static void hint_fixture(const char *sub, uint32_t len, int future, int enabled, int version)
{
    static uint8_t quote[1281];
    clause("V2-10", sub, "none", "default");
    H.hint_features = enabled ? WGP_HINT_HOST_REPORTS : 0;
    attach(version, 0, NULL, 0, 1, 0, 0, 0);
    H.hint_features = 0;
    memset(quote, 4, sizeof quote);
    uint64_t t = H.created_at;
    status_at(H.by, t);
    hint_at(1400, t + (future ? 1 : 0), quote, len, t);
    status_at(H.by, t);
    destroy();
}

// ---------------------------------------------------------------- the programs

static void old_calls(void)
{
    static const char *const names[] = {"write", "read", "poll"};
    static uint8_t datagram[64];
    for (int op = WRITE; op <= POLL; op++) {
        clause("V2-02", "S1", "none", names[op]);
        uint64_t t = now_ms();
        status_at(2, t);
        K.dst_len = 64;
        K.declared = op == WRITE ? 100 : 0;
        io((enum io)op, 1, op == WRITE ? ping_packet() : op == READ ? datagram : NULL,
           op == WRITE ? PING : op == READ ? sizeof datagram : 0, t);
        status_at(2, t);
    }
    clause("V2-02", "S2", "none", "default");
    uint64_t t = now_ms();
    status_at(2, t);
    K.declared = 200;
    status_at(1, t);
    status_at(2, t);

    clause("V2-02", "S3", "none", "path");
    status();
    H.path = path_record(5);
    input("path", &H.path, sizeof H.path, 0);
    t = now_ms();
    int ret = wireguard_pmtu_path_v1(H.ctx, &H.path, u64v(t));
    log_call("path", 1, t, ret);
    log_inputs();
    finish();
    status();

    clause("V2-02", "S3", "none", "update");
    status();
    struct wgp_update_v1 u;
    memset(&u, 0, sizeof u);
    u.hdr = hdr_of(sizeof u, 1);
    u.update_mask = WGP_UPDATE_PADDING_MTU;
    u.content_padding_mtu = 1400;
    u.new_profile_generation = u64v(9);
    input("update", &u, sizeof u, 0);
    t = now_ms();
    ret = wireguard_pmtu_update_v1(H.ctx, &u, u64v(t));
    log_call("update", 1, t, ret);
    log_inputs();
    finish();
    H.path.profile_generation = u64v(9);
    status();

    clause("V2-02", "S3", "none", "event");
    status();
    write_held(2, now_ms());
    if (!W.held) {
        claim = claim_any;
        io(POLL, 2, NULL, 0, now_ms());
        claim = NULL;
    }
    need(W.held, "no output for the event fixture");
    status();
    send_held();
    status();
}

static void fixtures(void)
{
    static const struct fixture required[] = {
        {"S1", "I", "default", F_REQUIRED},          {"S1", "R", "default", F_REQUIRED},
        {"S2", "I", "default", U_REQUIRED},          {"S2", "R", "default", U_REQUIRED},
        {"S2", "I", "required+field", U_REQUIRED | U_TARGET},
        {"S2", "R", "required+field", U_REQUIRED | U_TARGET},
    };
    for (size_t i = 0; i < ARRAY(creates); i++)
        create_fixture("V2-04", &creates[i]);
    for (size_t i = 0; i < 2; i++)
        create_fixture("V2-05", &required[i]);

    setup();
    attach(2, 0, NULL, 0, 1, 0, 0, 0);
    pump(); // the notice of the attachment itself
    for (size_t i = 0; i < ARRAY(regions); i++) {
        region_fixture(0, &regions[i]);
        if (i > 0 && !regions[i].overlap)
            region_fixture(1, &regions[i]);
    }
    clause("V2-01", "S4", "none", "semantic-write");
    uint64_t t = now_ms();
    status_at(2, t);
    K.declared = 116;
    K.dst_len = 64;
    inner_flags = 0;
    io(WRITE, 2, ping_packet(), PING, t);
    inner_flags = WGP_INNER_IPV4_VALID;
    status_at(2, t);
    old_calls();
    setup();
    destroy();

    for (size_t i = 2; i < ARRAY(required); i++)
        update_fixture("V2-05", &required[i]);
    for (size_t i = 0; i < ARRAY(updates); i++)
        update_fixture("V2-11", &updates[i]);
    hint_fixture("S2", 1281, 0, 1, 2);
    hint_fixture("S3", 64, 1, 1, 2);
    hint_fixture("S4", 64, 0, 0, 2);
    hint_fixture("S5", 64, 0, 0, 1);
}

static int e_complete(void)
{
    // Both directions carried an application packet, and discovery is idle.
    return S.state == 4 && S.confirmed_u >= 1200 && H.delivered > 0;
}

static int past_deadline(void)
{
    return now_ms() >= W.deadline;
}

static void lifecycle(int force_wouldblock)
{
    attach(2, 0, NULL, 0, 1, 0, 0, 1);
    need(run(e_complete, 0), "discovery did not complete");

    clause("V2-01", "S2", "none", "default");
    for (int n = 1; n <= force_wouldblock; n++) {
        status();
        write_held(2, now_ms());
        need(W.held, "no output to block");
        status();
        if (n < force_wouldblock) {
            send_held();
            continue;
        }
        // The n-th output meets a full socket: reported, not sent.
        event(WGP_EVENT_WOULD_BLOCK, 0, 0);
        status();
        event(WGP_EVENT_WRITABLE, 0, 0);
        status();
        send_held();
        status();
    }

    clause("V2-13", "S1", "none", "default");
    status();
    K.dst_len = 32;
    io(WRITE, 2, ping_packet(), PING, now_ms());
    status();
    // Exactly the length the refusal named.
    K.dst_len = R.required_len;
    write_held(2, now_ms());
    need(W.held, "no output on the retry");
    status();
    send_held();
    status();

    // Nothing answers the packets from here on. The held outputs keep this
    // host silent, and a peer whose own data went unanswered for 15 seconds
    // would start a new session in the middle of S4.
    unanswered = 1;
    clause("V2-13", "S2", "none", "default");
    status();
    write_held(2, now_ms());
    need(W.held, "no output to retain");
    status();
    run(NULL, now_ms() + 300);
    send_held();
    status();

    clause("V2-13", "S3", "none", "default");
    status();
    write_held(2, now_ms());
    need(W.held, "no output for the short Sent");
    status();
    event(WGP_EVENT_SENT, W.len - 1, now_ms());
    status();
    event(WGP_EVENT_SENT, W.len, now_ms());
    W.held = 0;
    status();

    clause("V2-13", "S4", "none", "default");
    status();
    write_held(2, now_ms());
    need(W.held, "no output to let expire");
    status();
    need(run(past_deadline, 0), "the output's deadline did not pass");
    event(WGP_EVENT_SENT, W.len, W.deadline - 1);
    W.held = 0;
    status();
    setup();
    destroy();
}

static void wait_readable(uint64_t until)
{
    struct pollfd p = {H.sock, POLLIN, 0};
    uint64_t now = now_ms();
    if (now < until)
        poll(&p, 1, (int)(until - now));
}

static void cross(void)
{
    attach(1, 0, NULL, 0, 1, 0, 0, 1);
    need(run(e_complete, 0), "discovery did not complete");
    // The status that showed completion may itself have queued the notice of
    // it. The setup serves whatever waits, so the clause starts with nothing.
    int left = WGP_OK;
    for (int i = 0; i < 32 && left == WGP_OK; i++) {
        left = io(POLL, 1, NULL, 0, now_ms());
        need(!W.held, "the setup held an output");
        take(left);
    }
    need(left == WGP_NO_OUTPUT, "the setup did not run out of work");
    clause("V2-03", "S1", "none", "default");
    for (int version = 1; version <= 2; version++) {
        write_held(version, now_ms());
        need(W.held, "no data output");
        send_held();
        // The peer's kernel answers; anything else it sends is served too.
        int data = 0;
        for (uint64_t end = now_ms() + 5000; !data && now_ms() < end;) {
            wait_readable(end);
            struct sockaddr_in none;
            (void)none;
            int before = H.delivered;
            H.by = 1;
            if (read_socket(version))
                data = H.delivered > before;
        }
        need(data, "no data came back");
        io(POLL, version, NULL, 0, now_ms());
        take(WGP_OK);
    }
    uint64_t t = now_ms();
    status_at(1, t);
    status_at(2, t);
    setup();
    destroy();
}

// V2-11.S4 and S5.clock: one held ordinary output, one refused update.
static void clock_trace(uint32_t tier, int expiry)
{
    attach(2, tier, "10.77.0.1", WGP_SEC_SCOPE_TUNNEL_HOST, 1, 0, 0, 1);
    need(run(e_complete, 0), "discovery did not complete");
    clause("V2-11", expiry ? "S4" : "S5.clock", H.program_tier, "default");
    write_held(2, now_ms());
    need(W.held, "no ordinary output to hold");
    int is_r = tier == WGP_SEC_TIER_R;
    if (!expiry) {
        uint64_t t = W.at;
        struct wgp_secondary_v2 u = update_record(is_r ? 3 : 1, tier, "10.77.0.3");
        status_at(2, t);
        secondary(put(up_area, sizeof up_area, &u, sizeof u), sizeof u,
                  is_r ? credential(1) : NULL, 0, t - 1);
        status_at(2, t);
    } else {
        uint64_t d = W.deadline;
        while (now_ms() <= d && !stop_now)
            nap((unsigned)(d + 1 - now_ms()));
        struct wgp_secondary_v2 u =
            update_record(1, tier, is_r ? "10.77.0.3" : "239.1.2.3");
        status_at(2, d - 1);
        secondary(put(up_area, sizeof up_area, &u, sizeof u), sizeof u, NULL, 0, d);
        status_at(2, d - 1);
        K.dst_len = 32;
        io(WRITE, 2, ping_packet(), PING, d);
        event_at(WGP_EVENT_SENT, W.handle, W.path, W.profile, W.len, d - 1, 0, d);
        status_at(2, d - 1);
    }
    W.held = 0;
    setup();
    destroy();
}

static int confirmed(void)
{
    return S.confirmed_u >= 1200 && S.tier >= 2;
}

static void positive(uint32_t tier, const char *target, uint32_t scope)
{
    attach(2, tier, target, scope, 1, 0, 0, 1);
    need(run(confirmed, 0), "nothing was confirmed");
    destroy();
}

static int consumed; // secondary replies the subject consumed

static int claim_secondary(const struct wgp_result_v2 *r)
{
    if (!(r->event_flags & WGP_EV_SECONDARY_OUTPUT))
        return 0;
    if (H.program_tier[0] == 'I')
        clause("V2-08", "S1", "I", "default");
    else
        clause("V2-08", "S2", "R", "default");
    return 1;
}

static int is_held(void)
{
    return W.held;
}

static int is_ready(void)
{
    return S.secondary_outcome == WGP_SEC_READY;
}

static void retarget(uint32_t tier)
{
    attach(2, tier, "10.77.0.1", WGP_SEC_SCOPE_TUNNEL_HOST, 1, 0, 0, 1);
    claim = claim_secondary;
    need(run(is_held, 0), "no secondary request to withhold");
    claim = NULL;
    int is_r = tier == WGP_SEC_TIER_R;
    struct wgp_secondary_v2 u = update_record(is_r ? 3 : 1, tier, "10.77.0.3");
    status();
    secondary(put(up_area, sizeof up_area, &u, sizeof u), sizeof u, is_r ? credential(1) : NULL,
              0, now_ms());
    status();
    // Nothing is polled yet: the cancellation is still unread.
    io(WRITE, 2, ping_packet(), PING, now_ms());
    take(io(POLL, 2, NULL, 0, now_ms()));
    event(WGP_EVENT_SENT, W.len, now_ms());
    W.held = 0;
    status();
    setup();
    need(run(is_ready, 0), "the new target did not answer");
    destroy();
}

static void change_credential(const char *kase, const char *sub)
{
    struct wgp_secondary_v2 u = update_record(2, 0, NULL);
    clause(kase, sub, "R", "default");
    status();
    secondary(put(up_area, sizeof up_area, &u, sizeof u), sizeof u, credential(1), 0, now_ms());
    status();
}

static void recredential(void)
{
    attach(2, WGP_SEC_TIER_R, "10.77.0.1", WGP_SEC_SCOPE_TUNNEL_HOST, 1, 0, 0, 1);
    need(run(is_ready, 0), "the service did not answer");
    clause("V2-08", "S4", "R", "default");
    struct wgp_secondary_v2 u = update_record(1, WGP_SEC_TIER_R, "10.77.0.3");
    uint64_t t = now_ms();
    status_at(2, t);
    secondary(put(up_area, sizeof up_area, &u, sizeof u), sizeof u, NULL, 0, t + 1);
    status_at(2, t);
    change_credential("V2-08", "S3");
    setup();
    need(run(is_ready, 0), "the new credential was not accepted");
    destroy();
}

static int claim_search(const struct wgp_result_v2 *r)
{
    return (r->event_flags & WGP_EV_SECONDARY_OUTPUT) && S.confirmed_u >= 1200;
}

static void rotate(void)
{
    attach(2, WGP_SEC_TIER_R, "10.77.0.1", WGP_SEC_SCOPE_TUNNEL_HOST, 1, 0, 0, 1);
    need(run(confirmed, 0), "nothing was confirmed");
    claim = claim_search;
    need(run(is_held, 0), "no request after the confirmation");
    claim = NULL;
    send_held();
    // Its acknowledgement arrives and stays unread across the change.
    nap(700);
    change_credential("V2-12", "S1");
    consumed = 0;
    while (!consumed && read_socket(2))
        consumed = (R.event_flags & WGP_EV_SECONDARY_CONSUMED) != 0;
    need(consumed, "the old acknowledgement did not arrive");
    status();
    setup();
    need(run(is_ready, 0), "the new credential was not accepted");
    destroy();
}

static const char *hint_fixture_name;
static char hint_attempt[16];

static int claim_candidate(const struct wgp_result_v2 *r)
{
    if (!(r->event_flags & WGP_EV_PROBE_OUTPUT) || r->output_len <= 1200)
        return 0;
    clause("V2-09", "S1", "none", hint_fixture_name);
    if (hint_attempt[0])
        memcpy(H.attempt, hint_attempt, sizeof hint_attempt);
    else
        memcpy(hint_attempt, H.attempt, sizeof hint_attempt);
    return 1;
}

// V2-09: the exact candidate dies at the bottleneck, which reports it; the
// lab hands the same datagram to the peer and holds the peer's answer until
// this program says so.
static void hint_program(int report)
{
    hint_fixture_name = report ? "report" : "no-hint-control";
    H.hint_features = WGP_HINT_HOST_REPORTS;
    attach(2, 0, NULL, 0, 1, 0, 0, 1);
    claim = claim_candidate;
    need(run(is_held, 0), "no search request");
    uint64_t end = now_ms() + 12000;
    send_held();
    status();
    uint32_t mtu = 0;
    while (!mtu && now_ms() < end) {
        struct pollfd p = {H.sock, 0, 0};
        if (poll(&p, 1, (int)(end - now_ms())) > 0 && (p.revents & POLLERR))
            mtu = read_errqueue();
    }
    need(mtu, "no size report");
    uint64_t received = now_ms();
    uint32_t len = quoted_len < 1280 ? quoted_len : 1280;
    if (report) {
        hint_at(mtu, received, quoted, len, received);
        status();
    }
    need(write(H.ctl, "release\n", 8) == 8, "the lab was not told to release the answer");
    // The peer's own requests, already on their way, may come first.
    int got = 0;
    while (got != ACK_U && now_ms() < end) {
        wait_readable(end);
        got = read_socket(2);
    }
    need(got == ACK_U, "the held answer did not arrive");
    if (report) {
        event(WGP_EVENT_SENT, W.len, W.at);
        clause("V2-10", "S1", "none", "default");
        uint64_t t = now_ms();
        status_at(2, t);
        hint_at(mtu, received, quoted, len, t);
        status_at(2, t);
        setup();
        need(run(is_held, 0), "no replacement");
        send_held();
        setup();
    }
    claim = NULL;
    destroy();
}

// ---------------------------------------------------------------- start

static int intopt(int fd, int level, int name)
{
    int v = -1;
    socklen_t l = sizeof v;
    return getsockopt(fd, level, name, &v, &l) == 0 ? v : -1;
}

// Qualified as the version 1 host's: only what the kernel reads back counts.
static void open_socket(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    int probe = IP_PMTUDISC_PROBE, zero = 0, one = 1;
    need(fd >= 0, "no socket");
    setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &probe, sizeof probe);
    setsockopt(fd, IPPROTO_UDP, UDP_SEGMENT, &zero, sizeof zero);
    setsockopt(fd, IPPROTO_UDP, UDP_GRO, &zero, sizeof zero);
    if (H.recverr)
        setsockopt(fd, IPPROTO_IP, IP_RECVERR, &one, sizeof one);
    H.qual_bits = WGP_QUAL_DIRECT_UDP | WGP_QUAL_EXACT_RECEIVE;
    if (intopt(fd, IPPROTO_IP, IP_MTU_DISCOVER) == IP_PMTUDISC_PROBE)
        H.qual_bits |= WGP_QUAL_NO_FRAGMENTATION | WGP_QUAL_CACHE_BYPASS;
    if (intopt(fd, IPPROTO_UDP, UDP_SEGMENT) == 0 && intopt(fd, IPPROTO_UDP, UDP_GRO) == 0)
        H.qual_bits |= WGP_QUAL_ONE_DATAGRAM;
    need(bind(fd, (struct sockaddr *)&H.bind, sizeof H.bind) == 0, "bind");
    need(connect(fd, (struct sockaddr *)&H.peer, sizeof H.peer) == 0, "connect");
    H.sock = fd;
}

static void open_tun(const char *name)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", name);
    H.tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    need(H.tun >= 0 && ioctl(H.tun, TUNSETIFF, &ifr) == 0, "tun");
}

static int parse_addr(const char *s, struct sockaddr_in *a)
{
    char host[32];
    const char *colon = s ? strrchr(s, ':') : NULL;
    if (!colon || (size_t)(colon - s) >= sizeof host)
        return 0;
    memcpy(host, s, (size_t)(colon - s));
    host[colon - s] = 0;
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)atoi(colon + 1));
    return inet_pton(AF_INET, host, &a->sin_addr) == 1;
}

// `private KEY`, `peer KEY` and up to two `credential ID HEX` lines.
static int read_secrets(const char *path)
{
    FILE *f = path ? fopen(path, "r") : NULL;
    char line[256];
    unsigned n = 0;
    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        unsigned id;
        char text[80];
        if (sscanf(line, "private %60s", H.priv) == 1 || sscanf(line, "peer %60s", H.peer_pub) == 1)
            continue;
        if (n < 2 && sscanf(line, "credential %u %64s", &id, text) == 2 && strlen(text) == 64) {
            H.cred[n].id = id;
            for (int i = 0; i < 32; i++) {
                unsigned b;
                if (sscanf(text + 2 * i, "%2x", &b) != 1)
                    return 0;
                H.cred[n].secret[i] = (uint8_t)b;
            }
            n++;
        }
        explicit_bzero(text, sizeof text);
    }
    explicit_bzero(line, sizeof line);
    fclose(f);
    return H.priv[0] && H.peer_pub[0] && n == 2;
}

// The library this process really loaded.
static void library_path(char *to, size_t n)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[4096];
    to[0] = 0;
    while (f && fgets(line, sizeof line, f)) {
        char *p = strchr(line, '/');
        if (p && strstr(p, "libboringtun")) {
            p[strcspn(p, "\n")] = 0;
            snprintf(to, n, "%s", p);
            break;
        }
    }
    if (f)
        fclose(f);
}

// Waits at a FIFO, the library loaded and nothing of it called, until the lab
// has seen what this process runs and closes its end.
static int hold_at(const char *path)
{
    char c;
    ssize_t n;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    while ((n = read(fd, &c, 1)) > 0 || (n < 0 && errno == EINTR))
        ;
    close(fd);
    return n == 0;
}

static const char *arg(int argc, char **argv, const char *name, const char *dflt)
{
    for (int i = 1; i + 1 < argc; i++)
        if (strcmp(argv[i], name) == 0)
            return argv[i + 1];
    return dflt;
}

int main(int argc, char **argv)
{
    static char library[4096];
    const char *abi = arg(argc, argv, "--abi", "");
    if (strcmp(abi, "v2") != 0) {
        fprintf(stderr, "task7-ffi-v2-host: --abi v2 is the only suite\n");
        return 2;
    }
    library_path(library, sizeof library);
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], "--self-check") == 0) {
            printf("{\"suite\":\"v2\",\"driver\":\"task7_ffi_v2_host\",\"library\":\"%s\","
                   "\"contexts_created\":0}\n",
                   library);
            return 0;
        }
    H.program = arg(argc, argv, "--program", "");
    H.run_id = arg(argc, argv, "--run-id", "");
    H.ifname = arg(argc, argv, "--ifname", "eth0");
    H.program_tier = strstr(H.program, "-I") || strncmp(H.program, "echo", 4) == 0        ? "I"
                     : strstr(H.program, "-R") || strncmp(H.program, "responder", 9) == 0 ? "R"
                                                                                          : "none";
    H.tun = H.ctl = -1;
    H.log = fopen(arg(argc, argv, "--log", "/dev/stdout"), "w");
    if (!H.log)
        return 2;
    setvbuf(H.log, NULL, _IOFBF, 1 << 20);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    setup();
    begin("start");
    out(",\"program\":\"%s\",\"abi\":\"%s\",\"slack_ms\":%d,\"library\":\"%s\","
        "\"sentinel\":\"0x%016" PRIxPTR "\"",
        H.program, abi, SLACK_MS, library, (uintptr_t)&sentinel_object);
    finish();
    const char *hold = arg(argc, argv, "--hold", NULL);
    if (hold)
        need(hold_at(hold), "the start could not be held");
    need(parse_addr(arg(argc, argv, "--listen", NULL), &H.bind) &&
             parse_addr(arg(argc, argv, "--peer", NULL), &H.peer),
         "--listen and --peer are required");
    need(read_secrets(arg(argc, argv, "--secrets", NULL)), "no usable secrets file");
    int hints = strncmp(H.program, "hint-", 5) == 0;
    H.recverr = hints;
    open_socket();
    const char *tun = arg(argc, argv, "--tun", NULL);
    if (tun)
        open_tun(tun);
    const char *ctl = arg(argc, argv, "--ctl", NULL);
    if (ctl)
        H.ctl = open(ctl, O_RDWR | O_NONBLOCK);

    uint32_t tier = tier_code(H.program_tier);
    int beyond = strstr(H.program, "beyond_peer") != NULL;
    if (strcmp(H.program, "fixtures") == 0)
        fixtures();
    else if (strcmp(H.program, "lifecycle") == 0)
        lifecycle(atoi(arg(argc, argv, "--force-wouldblock", "1")));
    else if (strcmp(H.program, "cross") == 0)
        cross();
    else if (strncmp(H.program, "expiry-", 7) == 0)
        clock_trace(tier, 1);
    else if (strncmp(H.program, "regress-", 8) == 0)
        clock_trace(tier, 0);
    else if (strncmp(H.program, "echo-", 5) == 0 || strncmp(H.program, "responder-", 10) == 0)
        positive(tier, beyond ? "10.78.0.10" : "10.77.0.1",
                 beyond ? WGP_SEC_SCOPE_BEYOND_PEER : WGP_SEC_SCOPE_TUNNEL_HOST);
    else if (strncmp(H.program, "retarget-", 9) == 0)
        retarget(tier);
    else if (strcmp(H.program, "recredential-R") == 0)
        recredential();
    else if (strcmp(H.program, "rotate-R") == 0)
        rotate();
    else if (hints)
        hint_program(strcmp(H.program, "hint-report") == 0);
    else
        fatal("unknown program");
    explicit_bzero(H.priv, sizeof H.priv);
    explicit_bzero(H.cred, sizeof H.cred);
    setup();
    begin("end");
    out(",\"exit\":0");
    finish();
    fclose(H.log);
    return 0;
}
