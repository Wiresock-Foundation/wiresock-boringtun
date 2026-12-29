// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h> // size_t, used by wireguard_result and stats below

// Every declaration here is `extern "C"` in the Rust library. Without this
// guard a C++ translation unit that includes the header directly mangles the
// names and fails to link -- and the consumer this header is written for is a
// C++ product, so the only reason it has not bitten is that callers have been
// wrapping the include themselves. A nested `extern "C"` is harmless, so doing
// it here breaks nothing that already works.
#ifdef __cplusplus
extern "C"
{
#endif

struct wireguard_tunnel; // This corresponds to the Rust type

enum
{
    MAX_WIREGUARD_PACKET_SIZE = 65536 + 64,
};

enum result_type
{
    WIREGUARD_DONE = 0,
    WRITE_TO_NETWORK = 1,
    WIREGUARD_ERROR = 2,
    WRITE_TO_TUNNEL_IPV4 = 4,
    WRITE_TO_TUNNEL_IPV6 = 6,
};

struct wireguard_result
{
    enum result_type op;
    size_t size;
};

struct stats
{
    int64_t time_since_last_handshake;
    size_t tx_bytes;
    size_t rx_bytes;
    float estimated_loss;
    int32_t estimated_rtt; // rtt estimated on time it took to complete latest initiated handshake in ms
    uint8_t reserved[56];  // decrement appropriately when adding new fields
};

struct x25519_key
{
    uint8_t key[32];
};

// Generates a fresh x25519 secret key
struct x25519_key x25519_secret_key();
// Computes an x25519 public key from a secret key
struct x25519_key x25519_public_key(struct x25519_key private_key);
// Encodes a public or private x25519 key to base64. Must be freed with x25519_key_to_str_free.
const char *x25519_key_to_base64(struct x25519_key key);
// Encodes a public or private x25519 key to hex. Must be freed with x25519_key_to_str_free.
const char *x25519_key_to_hex(struct x25519_key key);
// Free string pointer obtained from either x25519_key_to_base64 or x25519_key_to_hex
void x25519_key_to_str_free(const char *key_str);
// Check if a null terminated string represents a valid x25519 key
// Returns 0 if not
int check_base64_encoded_x25519_key(const char *key);

/// Sets the default tracing_subscriber to write to `log_func`.
///
/// Uses Compact format without level, target, thread ids, thread names, or ansi control characters.
/// Subscribes to TRACE level events.
///
/// This function should only be called once as setting the default tracing_subscriber
/// more than once will result in an error.
///
/// Returns false on failure.
///
/// # Safety
///
/// `c_char` will be freed by the library after calling `log_func`. If the value needs
/// to be stored then `log_func` needs to create a copy, e.g. `strcpy`.
bool set_logging_function(void (*log_func)(const char *));

/// ---------------------------------------------------------------------------
/// Tunnel constructors
///
/// New code should call new_tunnel_with_awg_params(), declared at the end of
/// this header: it takes one extensible struct, is the only entry point that
/// can express the AmneziaWG 3.0 features (header protection, content padding,
/// tunable timers), and validates the whole configuration before a tunnel
/// exists.
///
/// The seven constructors immediately below are the earlier interface, one per
/// combination of features, and they remain supported -- their signatures and
/// behaviour are unchanged and existing callers need do nothing. They cannot
/// reach the 3.0 parameters, and each new feature would have doubled their
/// number again, which is why the struct form exists.
/// ---------------------------------------------------------------------------

/// Allocate a new tunnel, returning NULL on failure.
///
/// Keys must be valid base64-encoded 32-byte keys.
/// `preshared_key` may be NULL if no PSK is used.
///
/// ## Amnezia obfuscation tag ranges (H1-H4)
///
/// Each WireGuard packet type has an associated 4-byte "message type" tag.
/// The h1-h4 start/end pairs let you override these tags with inclusive
/// ranges [start, end].  On outgoing packets a value is chosen uniformly
/// at random from the range; on incoming packets any value within the range
/// is accepted for that packet type.
///
/// **Sentinel rules for each (start, end) pair:**
///
/// | start | end   | Resolved range                              |
/// |-------|-------|---------------------------------------------|
/// | 0     | 0     | Default WireGuard constant (1, 2, 3, or 4)  |
/// | S > 0 | 0     | Fixed value [S, S]  (back-compat shorthand) |
/// | S     | E >= S| Custom inclusive range [S, E]                |
/// | S     | E < S | **Invalid** - returns NULL                   |
///
/// **Non-overlap requirement:**
///
/// The four resolved ranges must not overlap (including at boundaries).
/// For example H1=[10, 20] and H4=[20, 30] is rejected because value 20
/// belongs to both.  On conflict the function returns NULL.
///
/// **Quick-start examples:**
///
///   // Standard WireGuard (no obfuscation):
///   new_tunnel(priv, pub, NULL, 25, idx, 0,0, 0,0, 0,0, 0,0);
///
///   // Fixed Amnezia-style tags (single values):
///   new_tunnel(priv, pub, NULL, 25, idx, 10,10, 20,20, 30,30, 40,40);
///
///   // Random tags from non-overlapping ranges:
///   new_tunnel(priv, pub, NULL, 25, idx, 100,199, 200,299, 300,399, 400,499);
///
struct wireguard_tunnel *new_tunnel(const char *static_private,
                                    const char *server_static_public,
                                    const char *preshared_key,
                                    uint16_t keep_alive,       // Keep alive interval in seconds
                                    uint32_t index,            // The 24bit index prefix for session indexes
                                    uint32_t h1_init_start,    // H1 (handshake init) inclusive range start
                                    uint32_t h1_init_end,      // H1 (handshake init) inclusive range end
                                    uint32_t h2_resp_start,    // H2 (handshake resp) inclusive range start
                                    uint32_t h2_resp_end,      // H2 (handshake resp) inclusive range end
                                    uint32_t h3_cookie_start,  // H3 (cookie reply)   inclusive range start
                                    uint32_t h3_cookie_end,    // H3 (cookie reply)   inclusive range end
                                    uint32_t h4_data_start,    // H4 (transport data) inclusive range start
                                    uint32_t h4_data_end);     // H4 (transport data) inclusive range end

/// Allocates a new tunnel with AmneziaWG S1-S4 junk prefix handling.
///
/// This preserves the H1-H4 tag range behavior from new_tunnel() and additionally
/// configures byte prefixes for each WireGuard packet type:
///   S1: handshake initiation junk
///   S2: handshake response junk
///   S3: cookie reply junk
///   S4: transport-data junk
///
/// Passing zero for all S-values gives the same packet sizes as new_tunnel().
///
/// Callers must size output buffers for the configured prefixes. For example,
/// handshake initiation may require 148 + S1 bytes, handshake response 92 + S2
/// bytes, cookie reply 64 + S3 bytes, and transport packets their encrypted
/// WireGuard size + S4 bytes. If the destination buffer is too small, the
/// operation returns WIREGUARD_ERROR.
struct wireguard_tunnel *new_tunnel_with_amnezia(
                                    const char *static_private,
                                    const char *server_static_public,
                                    const char *preshared_key,
                                    uint16_t keep_alive,
                                    uint32_t index,
                                    uint32_t h1_init_start,
                                    uint32_t h1_init_end,
                                    uint32_t h2_resp_start,
                                    uint32_t h2_resp_end,
                                    uint32_t h3_cookie_start,
                                    uint32_t h3_cookie_end,
                                    uint32_t h4_data_start,
                                    uint32_t h4_data_end,
                                    uint16_t s1_init_junk,
                                    uint16_t s2_response_junk,
                                    uint16_t s3_cookie_junk,
                                    uint16_t s4_transport_junk);

/// Allocates a new tunnel with AmneziaWG pre-handshake junk packets and S1-S4
/// junk prefix handling.
///
/// Jc/Jmin/Jmax/Jd configure standalone junk packets emitted before each
/// handshake initiation:
///   Jc: number of junk packets; values above 128 disable standalone junk
///   Jmin/Jmax: random junk packet size bounds for random junk. When junk is
///     enabled, both zero values or invalid ranges fall back to 50..1000 bytes;
///     valid custom ranges require 1 <= Jmin <= Jmax <= 1280.
///   Jd: delay in milliseconds after each junk packet before the next packet
///     or handshake initiation; values above 200 are treated as zero delay.
///
/// BoringTun returns one UDP datagram per API call. After a call returns a junk
/// packet, call wireguard_tick() periodically to emit the remaining junk packets
/// and the delayed handshake initiation.
/// Output buffers used with wireguard_write(), wireguard_force_handshake(), and
/// wireguard_tick() must also fit standalone junk packets (up to 1280 bytes).
struct wireguard_tunnel *new_tunnel_with_amnezia_junk(
                                    const char *static_private,
                                    const char *server_static_public,
                                    const char *preshared_key,
                                    uint16_t keep_alive,
                                    uint32_t index,
                                    uint32_t h1_init_start,
                                    uint32_t h1_init_end,
                                    uint32_t h2_resp_start,
                                    uint32_t h2_resp_end,
                                    uint32_t h3_cookie_start,
                                    uint32_t h3_cookie_end,
                                    uint32_t h4_data_start,
                                    uint32_t h4_data_end,
                                    uint16_t s1_init_junk,
                                    uint16_t s2_response_junk,
                                    uint16_t s3_cookie_junk,
                                    uint16_t s4_transport_junk,
                                    uint16_t junk_packet_count,
                                    uint16_t junk_packet_size_min,
                                    uint16_t junk_packet_size_max,
                                    uint16_t junk_packet_delay_ms);

// Protocol imitation selector. Beyond shaping the S1-S4 junk prefixes, a
// non-NONE protocol emits a standalone, protocol-natural datagram sequence
// before the handshake initiation: DNS sends A/AAAA/HTTPS queries; SIP sends an
// INVITE then a matching CANCEL; STUN sends two ICE Binding Requests (the second
// with USE-CANDIDATE) carrying MESSAGE-INTEGRITY and FINGERPRINT. QUIC sends full
// browser-fingerprinted QUIC Initial(s); the browser defaults to curl when none
// is given (see new_tunnel_with_amnezia_imitation_browser and
// wireguard_amnezia_browser_profile). The imitation sequence is followed by the
// Jc protocol-shaped junk packets (if any) and then the handshake. The caller
// must drain all of these via wireguard_write()/wireguard_tick() (one datagram
// per call) as for any pre-handshake junk.
enum wireguard_amnezia_imitation_protocol {
    WIREGUARD_AMNEZIA_IMITATION_NONE = 0,
    WIREGUARD_AMNEZIA_IMITATION_DNS = 1,
    WIREGUARD_AMNEZIA_IMITATION_QUIC = 2,
    WIREGUARD_AMNEZIA_IMITATION_SIP = 3,
    WIREGUARD_AMNEZIA_IMITATION_STUN = 4,
    // Responder mode: feed initial client datagrams to wireguard_read; the
    // detected protocol is pinned after an authenticated handshake initiation.
    WIREGUARD_AMNEZIA_IMITATION_AUTO = 5,
};

/// Allocates a new tunnel with AmneziaWG S1-S4 junk prefix handling and protocol
/// imitation.
///
/// `imitation_protocol` uses enum wireguard_amnezia_imitation_protocol values
/// and triggers the pre-handshake imitation sequence described on that enum.
/// `imitation_domain` may be NULL; it is the DNS query name / SIP URI host / QUIC
/// SNI. DNS and SIP require a strict LDH host name; the QUIC SNI also accepts
/// UTF-8/IDN. Invalid values are dropped and a random host is generated instead.
/// If both this protocol imitation and a non-zero junk_packet_count (Jc) are
/// configured, the imitation sequence is emitted first, then the Jc
/// protocol-shaped junk packets, then the handshake.
struct wireguard_tunnel *new_tunnel_with_amnezia_imitation(
                                    const char *static_private,
                                    const char *server_static_public,
                                    const char *preshared_key,
                                    uint16_t keep_alive,
                                    uint32_t index,
                                    uint32_t h1_init_start,
                                    uint32_t h1_init_end,
                                    uint32_t h2_resp_start,
                                    uint32_t h2_resp_end,
                                    uint32_t h3_cookie_start,
                                    uint32_t h3_cookie_end,
                                    uint32_t h4_data_start,
                                    uint32_t h4_data_end,
                                    uint16_t s1_init_junk,
                                    uint16_t s2_response_junk,
                                    uint16_t s3_cookie_junk,
                                    uint16_t s4_transport_junk,
                                    uint8_t imitation_protocol,
                                    const char *imitation_domain);

/// Allocates a new tunnel with AmneziaWG pre-handshake junk packets, S1-S4 junk
/// prefix handling, and protocol-shaped junk bytes.
///
/// When imitation is enabled, standalone pre-handshake junk packets use
/// protocol-appropriate sizes instead of Jmin/Jmax. S1-S4 padding still uses the
/// configured S sizes. The imitation_protocol and imitation_domain rules are the
/// same as new_tunnel_with_amnezia_imitation. The Jc/Jd bounds and output buffer
/// requirements are the same as new_tunnel_with_amnezia_junk.
struct wireguard_tunnel *new_tunnel_with_amnezia_junk_imitation(
                                    const char *static_private,
                                    const char *server_static_public,
                                    const char *preshared_key,
                                    uint16_t keep_alive,
                                    uint32_t index,
                                    uint32_t h1_init_start,
                                    uint32_t h1_init_end,
                                    uint32_t h2_resp_start,
                                    uint32_t h2_resp_end,
                                    uint32_t h3_cookie_start,
                                    uint32_t h3_cookie_end,
                                    uint32_t h4_data_start,
                                    uint32_t h4_data_end,
                                    uint16_t s1_init_junk,
                                    uint16_t s2_response_junk,
                                    uint16_t s3_cookie_junk,
                                    uint16_t s4_transport_junk,
                                    uint16_t junk_packet_count,
                                    uint16_t junk_packet_size_min,
                                    uint16_t junk_packet_size_max,
                                    uint16_t junk_packet_delay_ms,
                                    uint8_t imitation_protocol,
                                    const char *imitation_domain);

// Browser fingerprint selector for QUIC protocol imitation. Every value emits a
// full browser-fingerprinted QUIC Initial; DEFAULT resolves to CURL (matching
// wgbooster's default when a domain is set but no browser is given), and RANDOM
// picks Chrome, Firefox, or curl per connection. Only meaningful when
// imitation_protocol is QUIC.
enum wireguard_amnezia_browser_profile {
    WIREGUARD_AMNEZIA_BROWSER_DEFAULT = 0,
    WIREGUARD_AMNEZIA_BROWSER_CHROME = 1,
    WIREGUARD_AMNEZIA_BROWSER_FIREFOX = 2,
    WIREGUARD_AMNEZIA_BROWSER_CURL = 3,
    WIREGUARD_AMNEZIA_BROWSER_RANDOM = 4,
};

/// Allocates a new tunnel with AmneziaWG S1-S4 junk prefix handling and a
/// browser-fingerprinted QUIC Initial imitation.
///
/// `imitation_browser` uses enum wireguard_amnezia_browser_profile and is only
/// meaningful when imitation_protocol is QUIC. For any value (DEFAULT resolves to
/// curl), the pre-handshake phase emits the standalone browser QUIC Initial(s)
/// (two for Chrome/Firefox, one for curl) carrying a ClientHello whose SNI is
/// imitation_domain (a random host is generated when NULL/invalid).
struct wireguard_tunnel *new_tunnel_with_amnezia_imitation_browser(
                                    const char *static_private,
                                    const char *server_static_public,
                                    const char *preshared_key,
                                    uint16_t keep_alive,
                                    uint32_t index,
                                    uint32_t h1_init_start,
                                    uint32_t h1_init_end,
                                    uint32_t h2_resp_start,
                                    uint32_t h2_resp_end,
                                    uint32_t h3_cookie_start,
                                    uint32_t h3_cookie_end,
                                    uint32_t h4_data_start,
                                    uint32_t h4_data_end,
                                    uint16_t s1_init_junk,
                                    uint16_t s2_response_junk,
                                    uint16_t s3_cookie_junk,
                                    uint16_t s4_transport_junk,
                                    uint8_t imitation_protocol,
                                    const char *imitation_domain,
                                    uint8_t imitation_browser);

/// Allocates a new tunnel with AmneziaWG pre-handshake junk packets, S1-S4 junk
/// prefix handling, and a browser-fingerprinted QUIC Initial imitation.
///
/// As new_tunnel_with_amnezia_imitation_browser plus the Jc/Jmin/Jmax/Jd
/// pre-handshake junk knobs. When a QUIC browser is selected the standalone
/// browser Initial(s) are emitted before the handshake regardless of Jc; output
/// buffers must fit them (up to 1252 bytes).
struct wireguard_tunnel *new_tunnel_with_amnezia_junk_imitation_browser(
                                    const char *static_private,
                                    const char *server_static_public,
                                    const char *preshared_key,
                                    uint16_t keep_alive,
                                    uint32_t index,
                                    uint32_t h1_init_start,
                                    uint32_t h1_init_end,
                                    uint32_t h2_resp_start,
                                    uint32_t h2_resp_end,
                                    uint32_t h3_cookie_start,
                                    uint32_t h3_cookie_end,
                                    uint32_t h4_data_start,
                                    uint32_t h4_data_end,
                                    uint16_t s1_init_junk,
                                    uint16_t s2_response_junk,
                                    uint16_t s3_cookie_junk,
                                    uint16_t s4_transport_junk,
                                    uint16_t junk_packet_count,
                                    uint16_t junk_packet_size_min,
                                    uint16_t junk_packet_size_max,
                                    uint16_t junk_packet_delay_ms,
                                    uint8_t imitation_protocol,
                                    const char *imitation_domain,
                                    uint8_t imitation_browser);

/// An inclusive [lo, hi] range.
///
/// {0, 0} is the unset sentinel, exactly as it is in the AmneziaWG UAPI and on
/// the wire: the built-in default governs and nothing is drawn. A degenerate
/// range (lo == hi) is a fixed value.
///
/// {lo, 0} MEANS DIFFERENT THINGS PER FIELD. One type, but the destination
/// decides:
///
///   * h1_init..h4_data: {n, 0} with n != 0 is the FIXED tag n -- not "n and
///     above", and not unset.
///   * everything else -- content_padding_addition and the five timers -- has
///     no such shorthand. {n, 0} there is simply lo > hi.
///
/// lo > hi IS A HARD ERROR IN EVERY FIELD, and new_tunnel_with_awg_params
/// returns NULL naming the field. The two core builders behind these values
/// (with_content_padding_addition, with_tunable_timers) do normalise a
/// transposed pair to (min, max), which is right for the crate's long-standing
/// Rust API, but this entry point exists to refuse exactly the slip that a
/// long positional argument list invited -- so it rejects rather than re-sorts.
/// Write {n, n} for a fixed value, never {n, 0}.
///
/// Write lo <= hi, or {0, 0} for unset, and none of this applies.
struct wireguard_awg_range
{
    uint32_t lo;
    uint32_t hi;
};

/// Every AmneziaWG parameter this build understands, in one extensible struct.
///
/// Pass to new_tunnel_with_awg_params. This is the only way to reach the
/// AmneziaWG 3.0 features -- header protection, content padding and the tunable
/// timers -- which none of the new_tunnel_with_amnezia* constructors above can
/// express.
///
/// VERSIONING. Set `size` to sizeof(struct wireguard_awg_params) and zero the
/// rest, e.g.
///
///     struct wireguard_awg_params p = {0};
///     p.size = sizeof(p);
///
/// That is what lets this struct grow without another entry point. A struct
/// SMALLER than the library knows is a caller built against an older header;
/// the missing tail reads as unset -- but it must be a size this library
/// actually published, not merely a smaller one, since a value landing inside a
/// field would copy that field in half. A LARGER one is accepted only if every byte
/// past what the library understands is zero -- i.e. the caller is not using
/// the newer fields. If any is non-zero the call fails rather than silently
/// dropping a parameter that was set: a discarded header-protection key would
/// produce a tunnel that is mutually unreachable with its peer, which is far
/// worse than a refused constructor.
///
/// Published sizes so far: 160 bytes (the first version), 164 (which added
/// random_trailers) and 168 (which added disable_cookies). A caller built
/// against any of these headers works with this library; see VERSIONING.
///
/// LAYOUT. Every field is a uint32_t, an array of them, or a fixed byte array;
/// there is no pointer and no sub-word member, so the struct has no padding and
/// the same size (168 bytes) and layout in 32- and 64-bit builds. The imitation
/// domain is a string and so is passed as its own argument.
struct wireguard_awg_params
{
    /// sizeof(struct wireguard_awg_params). See VERSIONING above.
    uint32_t size;

    /// S1-S4: junk prepended to handshake initiation, handshake response,
    /// cookie reply and transport packets. 0 disables that prefix. Output
    /// buffers must fit the base packet plus the configured prefix.
    uint32_t s1_init_junk;
    uint32_t s2_response_junk;
    uint32_t s3_cookie_junk;
    uint32_t s4_transport_junk;

    /// Jc/Jmin/Jmax/Jd: the pre-handshake junk burst -- packet count, size
    /// bounds, and the delay between packets in milliseconds.
    ///
    /// BOUNDED, and out of bounds is a refused constructor, not a clamp:
    /// junk_packet_count <= 128, junk_packet_delay_ms <= 200, and a size pair
    /// that is either {0, 0} (meaning "use the defaults") or satisfies
    /// 1 <= min <= max <= 1280. Anything else would be silently rewritten --
    /// a count of 200 becomes 0, switching the burst off entirely -- so
    /// new_tunnel_with_awg_params refuses it instead. With junk_packet_count
    /// == 0 there is no burst, so those BOUNDS are not applied to the sizes
    /// and the delay; every one of the four fields is still rejected above
    /// 65535, because it is narrowed to uint16_t before anything looks at the
    /// count. The size bounds are likewise enforced when imitation_protocol is
    /// non-zero, even though the burst then draws protocol-shaped sizes and
    /// never reads Jmin/Jmax -- a legacy constructor accepts such a profile and
    /// this one does not.
    ///
    /// A non-zero junk_packet_count means the tunnel emits junk_packet_count
    /// EXTRA datagrams before each handshake initiation, one per API call: keep
    /// calling wireguard_tick() to drain them and release the initiation. The
    /// output buffers passed to wireguard_write(), wireguard_force_handshake()
    /// and wireguard_tick() must fit a standalone junk packet (up to 1280
    /// bytes), as they must for the constructors above.
    uint32_t junk_packet_count;
    uint32_t junk_packet_size_min;
    uint32_t junk_packet_size_max;
    uint32_t junk_packet_delay_ms;

    /// H1-H4: message-type tag ranges for initiation, response, cookie reply
    /// and transport packets. Unset leaves the vanilla WireGuard type.
    struct wireguard_awg_range h1_init;
    struct wireguard_awg_range h2_resp;
    struct wireguard_awg_range h3_cookie;
    struct wireguard_awg_range h4_data;

    /// Protocol imitation, and the browser profile QUIC imitates. Values are
    /// enum wireguard_amnezia_imitation_protocol and
    /// enum wireguard_amnezia_browser_profile, exactly as the constructors
    /// above take them; see the imitation-protocol enum for the extra
    /// pre-handshake datagrams a non-NONE protocol emits and the caller's
    /// obligation to drain them.
    ///
    /// imitation_browser is read ONLY for QUIC. An out-of-range value is a
    /// refused constructor under QUIC and is silently reset to DEFAULT under
    /// every other protocol -- the same asymmetry the constructors above have.
    uint32_t imitation_protocol;
    uint32_t imitation_browser;

    /// AmneziaWG 3.0 content_padding_addition: zero bytes appended to each
    /// transport plaintext, inside the AEAD. Unset still rounds the plaintext
    /// up to a 16-byte multiple, as every WireGuard implementation does.
    /// The addition is CLAMPED, silently, to whatever room is left in one
    /// content_padding_mtu unit after the plaintext. A range whose lo exceeds
    /// that room therefore degenerates to a constant "pad up to the MTU" for
    /// every packet -- the variable-length fingerprint you configured becomes a
    /// fixed one, and nothing reports it. Keep hi small relative to the MTU.
    struct wireguard_awg_range content_padding_addition;
    /// The TUNNEL MTU -- the MTU of the virtual interface whose packets you
    /// hand to wireguard_write(), i.e. the size of the INNER IP packet -- NOT
    /// the MTU of the physical link the encrypted datagram travels over. The
    /// padding is measured against it so a full-MTU packet is not grown. Pass
    /// the physical link MTU by mistake and the clamp lets the padding consume
    /// the encapsulation overhead too. Measured on a 1420-byte tunnel carrying
    /// a full-size inner packet, with content_padding_addition = {8, 200}:
    ///
    ///     content_padding_mtu    UDP payload    on the wire (+28 IPv4/UDP)
    ///     1420 (the tunnel MTU)         1452                          1480
    ///     1500 (the link MTU)           1532                          1560
    ///     1500, with s4 = 40            1572                          1600
    ///
    /// So the mistake costs 80 bytes plus S4 and puts the datagram 60-100 bytes
    /// over the 1500-byte link -- the fragmentation this field exists to
    /// prevent.
    ///
    /// 0 means "no MTU known" and is ONLY legal while content_padding_addition
    /// is unset: with a range set, new_tunnel_with_awg_params refuses 0, since
    /// it would disable the clamp entirely and leave the caller's buffer (64
    /// KiB in a typical embedder) as the only bound.
    ///
    /// With content_padding_addition unset the field still matters: the
    /// always-on 16-byte rounding is capped by it too, so leaving it 0 makes a
    /// full-MTU packet up to 15 bytes larger than amneziawg-go and the kernel
    /// module would send. Set it to the tunnel MTU whenever you know it.
    ///
    /// It is a construction-time SNAPSHOT, but not a permanent one: call
    /// wireguard_set_content_padding_mtu() when the MTU moves. A tunnel whose
    /// interface MTU later changes does NOT have to be rebuilt.
    uint32_t content_padding_mtu;

    /// AmneziaWG 3.0 tunable timers, in seconds -- except
    /// max_handshake_attempts, which is a count. Unset means the classic
    /// WireGuard constant governs, so an all-zero block is vanilla timing.
    ///
    /// keepalive_timeout is NOT the persistent keepalive: it replaces
    /// WireGuard's 10-second passive KEEPALIVE_TIMEOUT (send a keepalive after
    /// receiving data without replying). The persistent keepalive interval is
    /// the separate `keep_alive` ARGUMENT of new_tunnel_with_awg_params. Setting
    /// keepalive_timeout when you meant keep_alive builds a tunnel with no
    /// persistent keepalive at all and no diagnostic.
    struct wireguard_awg_range rekey_after_time;
    struct wireguard_awg_range rekey_timeout;
    struct wireguard_awg_range reject_after_time;
    struct wireguard_awg_range keepalive_timeout;
    struct wireguard_awg_range max_handshake_attempts;

    /// AmneziaWG 3.0 header_protection_key: a 32-byte key masking the
    /// message-type field. All zero means off, matching amneziawg-go, so this
    /// is also how it is disabled again. Both ends must carry the same key --
    /// it is not negotiated, so a mismatch is a tunnel that never forms.
    ///
    /// SETTING A KEY REQUIRES EVERY ONE OF s1_init_junk..s4_transport_junk TO
    /// BE AT LEAST 12. The masking keystream is nonced from the S-prefix bytes
    /// of each datagram, so a prefix shorter than the 12-byte nonce cannot
    /// carry one, and new_tunnel_with_awg_params returns NULL naming the
    /// offending S value. A struct carrying only a key -- the obvious first
    /// use -- is therefore refused; set the four S sizes as well.
    ///
    /// With a non-zero imitation_protocol the imitation prefix is the nonce,
    /// so the protocol decides what is left of it. QUIC is ACCEPTED silently.
    /// STUN (about 2^32 nonces) and DNS (65,536) are ACCEPTED with a warning
    /// that header-protection masks repeat, emitted through the tracing log
    /// (see set_logging_function), not through last_tunnel_error(). SIP with
    /// any S value of 31 or more is REFUSED (NULL): its request line leaves
    /// the masking effectively absent. Payload encryption is unaffected.
    uint8_t header_protection_key[32];

    /// AmneziaWG 3.1 RandomTrailers: 1 turns it on, 0 (the default) leaves it
    /// off. Any other value is refused. A uint32_t rather than bool, because
    /// the size of a C bool is the implementation's choice and this struct's
    /// layout must not be.
    ///
    /// On, each handshake message this tunnel sends carries a random suffix
    /// after its canonical bytes, and handshake messages it receives are read
    /// as minimum sizes rather than exact ones. Transport padding stays inside
    /// the encryption, drawn against the largest datagram the tunnel has seen
    /// rather than against content_padding_mtu (which is still required when
    /// content_padding_addition is set). BOTH ENDS MUST AGREE -- it is not
    /// negotiated, and a peer with it off rejects every extended handshake
    /// message.
    ///
    /// No larger output buffer is needed: the suffix is optional and shrinks to
    /// fit the buffer you pass.
    ///
    /// Added in the 164-byte version of this struct. A caller built against the
    /// 160-byte header does not have it, and gets it off.
    uint32_t random_trailers;

    /// AmneziaWG 3.1 DisableCookies: 1 turns it on, 0 (the default) leaves it
    /// off. Any other value is refused. A uint32_t for the same reason as
    /// random_trailers.
    ///
    /// On, a handshake message whose mac1 is valid skips the whole under-load
    /// cookie defense and goes straight on to authentication: no mac2 is
    /// required, no cookie reply is sent, and a tunnel under load does not
    /// refuse handshakes for want of a source address (which wireguard_read
    /// never has). It does NOT disable mac1, handshake authentication, replay
    /// protection, or the cookie replies the peer sends this tunnel -- those
    /// are still accepted and used. Local policy: the peer need not agree.
    ///
    /// With it on, an S3 that would make cookie replies larger than the
    /// packets provoking them no longer draws the reflection warning, since
    /// this tunnel sends none.
    ///
    /// Added in the 168-byte version of this struct. A caller built against
    /// the 160- or 164-byte header does not have it, and gets it off.
    uint32_t disable_cookies;
};

/// Allocate a new tunnel from a full set of AmneziaWG parameters.
///
/// The one constructor that can express every AmneziaWG feature this build
/// implements. Keys must be valid base64-encoded 32-byte keys.
///
/// `params` may be NULL, which is a plain WireGuard tunnel with no AmneziaWG
/// behaviour at all. `imitation_domain` may be NULL, and is ignored by the
/// protocols that do not carry a hostname.
///
/// Unlike the constructors above, the whole configuration is validated before a
/// tunnel exists, and a failure is a NULL return rather than a tunnel that
/// silently never works. Four classes are refused:
///
///   * parameters that could never emit a valid datagram, or that would be
///     silently rewritten into a different configuration -- an out-of-range
///     junk burst (Jc/Jmin/Jmax/Jd), or an imitation_domain that is not a valid
///     hostname for the imitated protocol. This class is stricter here than
///     elsewhere in the library: the UAPI set=1 path takes the silent rewrite,
///     so a profile refused here can still load in boringtun-cli. Refusing is
///     the point -- the rewrite is invisible until someone takes a capture;
///   * any range with lo > hi, in any field, named individually. The two core
///     builders re-sort a transposed pair; this entry point refuses it, because
///     a transposition is the slip it was created to make impossible. Note that
///     {n, 0} is a fixed value ONLY for h1_init..h4_data;
///   * header_protection_key set while any of s1_init_junk..s4_transport_junk
///     is below 12, the header-protection nonce length, or set with SIP
///     imitation while any of them is 31 or more. See that field;
///   * content_padding_addition set while content_padding_mtu is 0, which would
///     disable the clamp that keeps a padded packet inside the tunnel MTU.
///
/// Timer ranges ordered so that a session can expire before its renewal --
/// min(reject_after_time) < max(rekey_after_time) + max(rekey_timeout), or
/// min(reject_after_time) <= max(keepalive_timeout) + max(rekey_timeout), unset
/// ranges taking their defaults -- are NOT refused: the tunnel is built with
/// exactly the requested values and one WARN is logged per construction, never
/// through last_tunnel_error(). Such a profile can stall traffic until a new
/// handshake completes; whether it does depends on the draws and the peer.
/// Malformed timer values (a transposed range, a 0 inside a set duration range)
/// are still refused.
///
/// ONE CLASS IS DELIBERATELY NOT REFUSED HERE, nor by the UAPI set=1 path:
/// S-value combinations that make the cookie reply larger than the request it
/// answers -- an amplification-prone configuration (s3_cookie_junk >
/// s2_response_junk + 28, or > s1_init_junk + 84). Accepting it is safe
/// because the reflection is stopped where the packet would be sent, not at
/// configuration time: the tunnel itself refuses to emit a cookie reply larger
/// than the datagram that provoked it, however the tunnel was built. (Through
/// this ABI the reply path is doubly unreachable -- cookie replies are only
/// formatted for a known source address, and wireguard_read() has no address
/// parameter to supply one.) And accepting it is NECESSARY because
/// s3_cookie_junk is symmetric and interface-wide: both ends must configure
/// the same value or cookie replies do not parse, so it is dictated by the
/// server you are connecting to, not chosen here. Refusing would decline a
/// profile you cannot change, that the AmneziaWG kernel module and
/// amneziawg-go both run, and that the constructors above accept. It is
/// logged at WARN instead, so it reaches a host that installed a callback
/// with set_logging_function() and nothing at all otherwise -- it is NOT
/// reported through last_tunnel_error(), which stays reserved for the NULL
/// return, and a non-NULL return never means "read the error". boringtun-cli's
/// set=1 accepts and warns the same way. What such a profile can cost is
/// liveness, never safety: a suppressed cookie reply is one the peer never
/// learns, so handshakes can fail while that end is overloaded.
///
/// Returns NULL on failure, with the reason in last_tunnel_error().
struct wireguard_tunnel *new_tunnel_with_awg_params(
                                    const char *static_private,
                                    const char *server_static_public,
                                    const char *preshared_key,
                                    uint16_t keep_alive,       // Persistent keepalive interval in
                                                               // seconds; NOT params.keepalive_timeout
                                    uint32_t index,            // The 24bit index prefix for session indexes
                                    const struct wireguard_awg_params *params,
                                    const char *imitation_domain);

// Returns a pointer to the last error message from any tunnel constructor, or
// NULL if no error is stored. The pointer is valid until the next constructor
// call on the same thread, or until freed with last_tunnel_error_free.
const char *last_tunnel_error();

// Frees the last error string stored by a tunnel constructor. After this call
// last_tunnel_error will return NULL until the next failure.
void last_tunnel_error_free();

// Deallocate the tunnel
void tunnel_free(struct wireguard_tunnel *);

struct wireguard_result wireguard_write(const struct wireguard_tunnel *tunnel,
                                        const uint8_t *src,
                                        uint32_t src_size,
                                        uint8_t *dst,
                                        uint32_t dst_size);

struct wireguard_result wireguard_read(const struct wireguard_tunnel *tunnel,
                                       const uint8_t *src,
                                       uint32_t src_size,
                                       uint8_t *dst,
                                       uint32_t dst_size);

struct wireguard_result wireguard_tick(const struct wireguard_tunnel *tunnel,
                                       uint8_t *dst,
                                       uint32_t dst_size);

struct wireguard_result wireguard_force_handshake(const struct wireguard_tunnel *tunnel,
                                                  uint8_t *dst,
                                                  uint32_t dst_size);

// ---------------------------------------------------------------------------
// Operation metadata: wireguard_*_ex
//
// Each _ex call is the legacy call of the same name, plus -- when info is not
// NULL -- what that operation did, computed under the same tunnel lock and
// returned with the result it describes. With info NULL it IS the legacy call;
// the legacy entry points are that same body. There is no global and no "last
// result" query.
//
// The metadata changes nothing the operation does. The two budget inputs bound
// what it may produce -- see "Output budgets" below; both 0 is the legacy call.
//
// Protocol, in order. info NULL: no metadata. Otherwise only the 4-byte size
// is read first; it must be in [48, 1024]. Then the 16-byte input head:
// in_flags may hold only WIREGUARD_INFO_F_* bits defined below, and any budget
// value is valid. Then every byte of
// [48, size) must be 0 (a newer caller's field this library cannot honour).
// Any failure returns WIREGUARD_ERROR with size 19 BEFORE the tunnel is
// locked: nothing ran, no sequence number was taken, src was not read, and no
// byte of info was written -- its output fields may still hold an older call's
// values and must not be read. Otherwise the call writes [16, 48) exactly
// once, after it has run; [0, 16) and [48, size) are never written. info needs
// no alignment.
//
// Reading a result, in order:
//   1. op WIREGUARD_ERROR with size 19: see above; nothing is available.
//   2. written_size < 48: treat as unavailable (a conforming library writes 48).
//   3. op WIREGUARD_ERROR: size is an error code. An error is NOT "nothing
//      happened": events/input_kind still report what happened before it (an
//      authenticated datagram whose inner packet was malformed is ERROR 12 with
//      INPUT_ACCEPTED | PEER_AUTHENTICATED; a tick whose keepalive is over the
//      budget is ERROR 18 with TICK_DEMAND_REFUSED).
//   4. output_kind is meaningful only with WRITE_TO_NETWORK. Route by it; never
//      by the bytes. An unknown value means bytes this caller cannot route.
//   5. Unknown event/state bits are ignored; no fact is inferred from them.
//   6. op_seq = ((uint64_t)op_seq_hi << 32) | op_seq_lo -- widen first.
//
// Plaintext ownership is the legacy rule, unchanged: wireguard_write(_ex)
// accepted src -- exactly once -- iff op is WRITE_TO_NETWORK or WIREGUARD_DONE.
// It was either encrypted into dst (output_kind TRANSPORT_*) or queued
// (WIREGUARD_EV_QUEUE_ADMITTED) while the output is a burst item, the
// initiation, or nothing at all. Never submit it again. Any WIREGUARD_ERROR
// means src was not accepted. Queued packets are emitted by draining: call
// wireguard_read(_ex) with src_size 0 (src still non-NULL) until DONE.
// WIREGUARD_DONE from a drain or tick does NOT mean the queue is empty -- it
// can be a pacing wait or a handshake wait; WIREGUARD_ST_QUEUE_NONEMPTY says.
//
// Output budgets. max_transport_output bounds a TRANSPORT_DATA or
// TRANSPORT_KEEPALIVE datagram; max_control_output a HANDSHAKE_INITIATION,
// HANDSHAKE_RESPONSE, JUNK or IMITATION one. The unit is the whole UDP payload
// this call returns in dst -- S prefix, trailer and padding included; outer IP,
// UDP and SOCKS headers not. 0 is unbounded, for each field on its own, and a
// budget holds for this one call only: nothing is remembered. Decrypted
// plaintext (WRITE_TO_TUNNEL_*) is never bounded.
//
// A datagram's mandatory part -- the message, its S1-S4 prefix, and an
// imitation datagram whole -- is never cut. Over a finite budget the call
// returns WIREGUARD_ERROR with size WIREGUARD_ERROR_OUTPUT_BUDGET_EXCEEDED
// (18), before it has consumed anything for that datagram; over both the
// budget and dst_size, it is 18, and over dst_size alone, 0. Equal fits.
// Optional bytes (RandomTrailers, content padding) shrink to what both leave.
// What is refused stays where it was: a write's src is not accepted; a
// response or initiation offered by read is not accepted, so offer it again
// with room; a burst item, the initiation behind a burst, or a queued packet
// stays pending; a tick's refused demand is given back. Pre-handshake junk
// (Jc) is drawn from [min(Jmin, max_control_output), min(Jmax, max_control_output)];
// with an imitation protocol its protocol minimum stays, and a control budget
// below it is 18. A drain (src_size 0) with a session and a transport budget
// DELETES each queued packet whose mandatory frame exceeds that budget -- it
// could never be sent under it -- and reports WIREGUARD_EV_QUEUE_HEAD_DROPPED;
// a packet short of dst_size only is kept, with error 0. Without metadata, or
// with both budgets 0, every call is the legacy call.
//
// WIREGUARD_INFO_F_CONTROL_ORDINARY_JUNK_ONLY in in_flags: for this call only,
// max_control_output bounds ordinary Jc junk -- junk with no imitation
// protocol -- and nothing else. That junk is drawn from the clamped range
// above, unchanged. The initiation, the response, every imitation datagram and
// Jc junk shaped by an imitation protocol are produced exactly as with
// max_control_output 0: neither their mandatory part nor their optional bytes
// are bounded by it, while dst_size still bounds them. With
// max_control_output 0 the flag changes nothing. max_transport_output is not
// affected. A library that predates this bit refuses it with 19: use the
// matching library, never retry the call with the flag cleared, and never take
// 19 as leave to send unbounded junk.
// ---------------------------------------------------------------------------

#define WIREGUARD_PACKET_INFO_SIZE_V1 48u       // smallest accepted size
#define WIREGUARD_PACKET_INFO_SIZE_MAX 1024u    // largest accepted size
#define WIREGUARD_PACKET_INFO_OUTPUT_START 16u  // fixed start of the output region
#define WIREGUARD_BURST_DUE_NONE 0xFFFFFFFFu    // burst_due_ms when no burst is pending
#define WIREGUARD_ERROR_OUTPUT_BUDGET_EXCEEDED 18u // wireguard_result.size: over a finite budget
#define WIREGUARD_ERROR_INVALID_PACKET_INFO 19u // wireguard_result.size: info refused, nothing ran
#define WIREGUARD_INFO_F_CONTROL_ORDINARY_JUNK_ONLY 0x00000001u // in_flags: control budget bounds ordinary junk only

// Kind of a datagram, stored in uint32_t fields. Values never change.
enum wireguard_packet_kind
{
    WIREGUARD_PACKET_NONE = 0,
    WIREGUARD_PACKET_HANDSHAKE_INITIATION = 1,
    WIREGUARD_PACKET_HANDSHAKE_RESPONSE = 2,
    WIREGUARD_PACKET_COOKIE_REPLY = 3, // as output: unreachable through this API
    WIREGUARD_PACKET_TRANSPORT_DATA = 4,
    WIREGUARD_PACKET_TRANSPORT_KEEPALIVE = 5,
    WIREGUARD_PACKET_JUNK = 6,      // Jc pre-handshake junk
    WIREGUARD_PACKET_IMITATION = 7, // DNS/QUIC/SIP/STUN imitation datagram
};

// events: facts of THIS operation; a set bit means "at least once".
// INPUT_ACCEPTED: src was accepted -- authenticated and committed -- as
//   input_kind; no other reading of it is tried. Header shape, a valid mac1 or
//   a failed trial is never acceptance.
// PEER_AUTHENTICATED: that input was authenticated under the peer's keys
//   (initiation, response, transport). Never for a cookie reply.
// SESSION_STORED: a session was written into the ring (either role); it is
//   not necessarily the current one.
// CURRENT_SESSION_CHANGED: the session selected for sending at exit is a
//   different instance from the one at entry (absent <-> present included).
// INITIATION_PRODUCED: a handshake initiation was formatted AND returned in
//   dst by this call. Production only, not transmission.
// QUEUE_ADMITTED: the plaintext (an empty one from a tick keepalive) was
//   queued, once, to be sent when a session exists.
// HANDSHAKE_EXPIRED: this call ended the handshake cycle; sessions, the queue
//   and any burst were cleared. Not set for an already expired handshake.
// SESSIONS_AGED_OUT: at least one stored session was dropped by age.
// BURST_PREPARED: this call built a new pre-handshake burst.
// TICK_DEMAND_REFUSED: a tick selected a handshake or keepalive demand and
//   producing it failed (the result is the error).
// QUEUE_HEAD_DROPPED: a drain deleted one or more queued packets whose
//   mandatory frame exceeded max_transport_output. No count, no order.
#define WIREGUARD_EV_INPUT_ACCEPTED 0x00000001u
#define WIREGUARD_EV_PEER_AUTHENTICATED 0x00000002u
#define WIREGUARD_EV_SESSION_STORED 0x00000004u
#define WIREGUARD_EV_CURRENT_SESSION_CHANGED 0x00000008u
#define WIREGUARD_EV_INITIATION_PRODUCED 0x00000010u
#define WIREGUARD_EV_QUEUE_ADMITTED 0x00000020u
#define WIREGUARD_EV_HANDSHAKE_EXPIRED 0x00000040u
#define WIREGUARD_EV_SESSIONS_AGED_OUT 0x00000080u
#define WIREGUARD_EV_BURST_PREPARED 0x00000100u
#define WIREGUARD_EV_TICK_DEMAND_REFUSED 0x00000200u
#define WIREGUARD_EV_QUEUE_HEAD_DROPPED 0x00010000u
// Reserved; never set by this library (burst items are never skipped).
#define WIREGUARD_EV_BURST_ITEM_SKIPPED 0x00020000u

// state: snapshot after this operation, under the same lock hold.
#define WIREGUARD_ST_SESSION_CURRENT 0x00000001u    // a session is selected for sending
#define WIREGUARD_ST_INITIATION_PENDING 0x00000002u // an initiation awaits its response
#define WIREGUARD_ST_HANDSHAKE_EXPIRED 0x00000004u  // the handshake cycle has expired
#define WIREGUARD_ST_QUEUE_NONEMPTY 0x00000008u     // queued plaintext awaits a drain
#define WIREGUARD_ST_BURST_PENDING 0x00000010u      // burst items or its initiation remain
#define WIREGUARD_ST_COOKIE_HELD 0x00000020u        // a cookie for our next mac2 is held

// All uint32_t: size 48, alignment 4 on every target. Do not include this
// header under a non-default packing pragma.
struct wireguard_packet_info
{
    uint32_t size;                 //  0 in : declared readable extent; never written
    uint32_t in_flags;             //  4 in : WIREGUARD_INFO_F_*; any other bit is 19
    uint32_t max_transport_output; //  8 in : transport datagram budget, bytes; 0 = unbounded
    uint32_t max_control_output;   // 12 in : control datagram budget, bytes; 0 = unbounded
    uint32_t written_size;         // 16 out: exclusive end offset of what this call wrote (48)
    uint32_t input_kind;           // 20 out: kind of the ACCEPTED input, else NONE
    uint32_t output_kind;          // 24 out: kind of dst[0, size) iff op == WRITE_TO_NETWORK
    uint32_t events;               // 28 out: WIREGUARD_EV_*
    uint32_t state;                // 32 out: WIREGUARD_ST_*
    uint32_t op_seq_lo;            // 36 out: operation sequence, low 32 bits
    uint32_t op_seq_hi;            // 40 out: operation sequence, high 32 bits
    uint32_t burst_due_ms;         // 44 out: see below
};

// op_seq: per tunnel object, 1 for its first operation, +1 for every
// wireguard_read/write/tick/force_handshake call, legacy or _ex, taken when
// the lock is acquired -- so a larger value ran later. Not for _ex calls
// refused with 19, wireguard_stats, the MTU setter or constructors. A new
// tunnel object starts again at 1.
//
// burst_due_ms: WIREGUARD_BURST_DUE_NONE iff no pre-handshake burst is
// pending; 0 if its next item would pass the pacing gate now; otherwise the
// milliseconds until it does, rounded up. A hint for when to call again (deadline =
// your clock read just before the call + burst_due_ms), not a schedule: the
// library still enforces the pacing itself, and an early call returns DONE
// with a fresh value. 0 together with an ERROR means due but blocked (dst too
// small, or over the budget): calling again with the same dst and budgets
// cannot progress. Retransmission, keepalive, rekey and expiry still need the
// periodic wireguard_tick.

struct wireguard_result wireguard_write_ex(const struct wireguard_tunnel *tunnel,
                                           const uint8_t *src,
                                           uint32_t src_size,
                                           uint8_t *dst,
                                           uint32_t dst_size,
                                           struct wireguard_packet_info *info);

struct wireguard_result wireguard_read_ex(const struct wireguard_tunnel *tunnel,
                                          const uint8_t *src,
                                          uint32_t src_size,
                                          uint8_t *dst,
                                          uint32_t dst_size,
                                          struct wireguard_packet_info *info);

struct wireguard_result wireguard_tick_ex(const struct wireguard_tunnel *tunnel,
                                          uint8_t *dst,
                                          uint32_t dst_size,
                                          struct wireguard_packet_info *info);

struct wireguard_result wireguard_force_handshake_ex(const struct wireguard_tunnel *tunnel,
                                                     uint8_t *dst,
                                                     uint32_t dst_size,
                                                     struct wireguard_packet_info *info);

struct stats wireguard_stats(const struct wireguard_tunnel *tunnel);

/// Refresh the tunnel MTU that content_padding_addition pads against.
///
/// params.content_padding_mtu is a construction-time snapshot, and your MTU
/// does not hold still -- it is recomputed on every reconnect and every roam
/// between links, while the tunnel handle lives on. Without this call the
/// padding keeps clamping to whatever the MTU was when the tunnel was built:
/// too small wastes payload, too large emits packets the path drops. Call it
/// wherever you already recompute your MTU; you do not have to rebuild the
/// tunnel to track a link change.
///
/// Only the clamp moves. The configured padding range is untouched, live
/// sessions are kept, and a queued pre-handshake junk burst survives --
/// deliberately, since the MTU tends to move at exactly the moment the first
/// handshake's burst is in flight.
///
/// mtu is the TUNNEL MTU -- the size of the packets you hand to
/// wireguard_write() -- not the link MTU. See content_padding_mtu in
/// struct wireguard_awg_params for what passing the link MTU costs.
///
/// Returns true if the clamp was updated. Returns false, changing nothing, if
/// tunnel is NULL, mtu is 0, or mtu is above UINT16_MAX.
///
/// Both numeric refusals are the same refusal: neither value can bound
/// anything. Zero does not mean "a zero-byte MTU", it means NO CLAMP AT ALL,
/// so the padding would run unbounded. 65536 and above is that same state from
/// the other end -- no real plaintext comes near it, so the clamp never binds
/// -- and it is where you land when link_mtu - overhead underflows or an
/// uninitialised field arrives as a sentinel. new_tunnel_with_awg_params
/// already refuses an out-of-range content_padding_mtu, and a setter that
/// answered true where the constructor answers NULL would let you reach by the
/// back door a state the front door rejects. Note this is stricter than the
/// constructor in one direction: it refuses a zero mtu unconditionally, while
/// the constructor refuses it only when content_padding_addition is set, so a
/// tunnel may START with no clamp but cannot be returned to that state here.
///
/// ORDERING, when you are lowering the MTU: lower the size of the packets you
/// hand to wireguard_write() FIRST. content_padding sizes its draw against
/// src_len % mtu, so a plaintext that is still larger than the new clamp gets
/// MORE padding, not less -- a 1420-byte packet under a fresh 1280 clamp can
/// grow by the full configured range rather than being capped at zero. Refresh
/// the clamp once your write size has followed the link down.
///
/// Unlike the older entry points above, a NULL tunnel returns false rather
/// than aborting. Those call unwrap() internally, and this library installs a
/// panic hook that raises SIGSEGV, so a NULL passed to one of them takes your
/// process down. New entry points return a value instead.
bool wireguard_set_content_padding_mtu(const struct wireguard_tunnel *tunnel,
                                       uint32_t mtu);

/// Set a randomized persistent-keepalive interval of low..high seconds,
/// inclusive, on a live tunnel. Each time authenticated traffic in either
/// direction rearms the keepalive, the next one is due a fresh uniform draw
/// from the range (amneziawg-go's PersistentKeepalive = low-high). low == high
/// is a fixed interval and 0, 0 disables keepalives. Normalization is this
/// library's policy: both bounds saturate at 65535, and unequal bounds draw at
/// least 1 second, so 0, 30 means 1..30, never off.
///
/// Additive: the constructors' keep_alive argument is unchanged, and the range
/// does not enable any other AmneziaWG behaviour. Sessions and queued packets
/// are kept; turning keepalives on owes one at the next tick.
///
/// Returns false, changing nothing, for a NULL tunnel or low > high.
bool wireguard_set_persistent_keepalive_range(const struct wireguard_tunnel *tunnel,
                                              uint32_t low,
                                              uint32_t high);

/// The configured persistent-keepalive bounds after normalization: *low ==
/// *high for a fixed interval, both 0 when keepalives are off. Never the last
/// random draw. Returns false, writing nothing, for a NULL tunnel or output
/// pointer.
bool wireguard_get_persistent_keepalive_range(const struct wireguard_tunnel *tunnel,
                                              uint32_t *low,
                                              uint32_t *high);

// ---------------------------------------------------------------------------
// DPLPMTUD owning API, ABI version 1 (docs/DPLPMTUD_FFI.md).
//
// Opt-in and additive. A wireguard_pmtu_v1 context is exclusively attached to
// an existing tunnel by wireguard_pmtu_create_v1 and detached by
// wireguard_pmtu_destroy_v1, which must precede tunnel_free. While attached,
// every legacy call above that would run the tunnel (write/read/tick/
// force_handshake and their _ex forms) returns WIREGUARD_ERROR with size
// WIREGUARD_ERROR_PMTU_API_REQUIRED before it touches anything, and the two
// setters return false; read-only getters keep working. Without a context,
// or with policy 0 (disabled, which attaches nothing), every legacy behavior
// is unchanged.
//
// Records: uint32_t, uint8_t arrays and wgp_u64 only, native endianness,
// alignment 4, identical on 32- and 64-bit targets. Every record starts with
// wgp_hdr: struct_size from the record's known size to 1024 (bytes past the
// known size must be zero), abi_version 1, flags and reserved 0. The library
// writes only the known part of an output record after its 16-byte header,
// never the header or a declared tail. Pointers are borrowed for the call
// only; the host supplies valid memory for every declared size, and no two
// ranges of one call (src, dst, records) may overlap. All calls on one
// context and its tunnel are serialized by the host. No host callback (the
// logging function included) runs while the library holds a lock.
// ---------------------------------------------------------------------------

#define WIREGUARD_ERROR_PMTU_API_REQUIRED 20u // wireguard_result.size: a DPLPMTUD context is attached

typedef struct wireguard_pmtu_v1 wireguard_pmtu_v1;

// A 64-bit value as two native uint32_t, low word first (not a byte cast).
struct wgp_u64
{
    uint32_t lo;
    uint32_t hi;
};

struct wgp_hdr
{
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t flags;
    uint32_t reserved;
};

#define WGP_ABI_VERSION 1u
#define WGP_MAX_RECORD_SIZE 1024u

// Function results. Negative values are a new namespace, never legacy errors.
#define WGP_OK 0
#define WGP_NO_OUTPUT 1
#define WGP_BACKPRESSURE 2
#define WGP_E_INVALID (-1)             // invalid record/pointer/overlap: nothing written
#define WGP_E_UNSUPPORTED (-2)         // unsupported ABI/version/flags/tail: nothing written
#define WGP_E_BOUNDS (-3)              // invalid bounds or time
#define WGP_E_BUSY (-4)                // busy or already attached
#define WGP_E_UNQUALIFIED (-5)         // transport not qualified
#define WGP_E_BOOTSTRAP_TOO_LARGE (-6) // a mandatory datagram cannot fit the bootstrap cap
#define WGP_E_STALE_HANDLE (-7)        // stale, unknown or duplicate handle or token
#define WGP_E_DST_TOO_SMALL (-8)       // destination too small (required_len/allowed_len)
#define WGP_E_ENTROPY (-9)
#define WGP_E_UNSUPPORTED_ADAPTER (-10)
#define WGP_E_UNAVAILABLE (-11)        // unavailable / no return evidence
#define WGP_E_OVERSIZED_INNER (-12)
#define WGP_E_INNER_IPV6_UNSUPPORTED (-13)
#define WGP_E_SEND_OUTCOME_UNKNOWN (-14)

// wgp_config_v1.policy, family; profile_id 1.
#define WGP_POLICY_DISABLED 0u
#define WGP_POLICY_PREFERRED 1u
#define WGP_POLICY_REQUIRED 2u
#define WGP_FAMILY_IPV4 4u
#define WGP_FAMILY_IPV6 6u
#define WGP_PROFILE_1 1u
// wgp_path_v1.qualification_bits; E requires all five.
#define WGP_QUAL_DIRECT_UDP 1u
#define WGP_QUAL_NO_FRAGMENTATION 2u
#define WGP_QUAL_CACHE_BYPASS 4u
#define WGP_QUAL_ONE_DATAGRAM 8u
#define WGP_QUAL_EXACT_RECEIVE 16u
// wgp_config_v1.host_features; the enabled scope requires all three.
#define WGP_HOST_FEEDBACK_INJECTION 1u
#define WGP_HOST_ENCRYPTED_FRAGMENTS 2u
#define WGP_HOST_IPV6_UNSUPPORTED 4u
// wgp_rx_v1.receive_flags (0: exact reception).
#define WGP_RX_TRUNCATED 1u
#define WGP_RX_RETIRED_SOCKET 2u
// wgp_inner_v1.address_flags.
#define WGP_INNER_IPV4_VALID 1u
#define WGP_INNER_IPV6_VALID 2u
// wgp_update_v1.update_mask.
#define WGP_UPDATE_PADDING_MTU 1u
#define WGP_UPDATE_KEEPALIVE_RANGE 2u
// wgp_event_v1.kind, and Refused codes.
#define WGP_EVENT_SENT 1u
#define WGP_EVENT_WOULD_BLOCK 2u
#define WGP_EVENT_REFUSED 3u
#define WGP_EVENT_OUTCOME_UNKNOWN 4u
#define WGP_EVENT_WRITABLE 5u
#define WGP_EVENT_ACTIVATE 6u
#define WGP_REFUSED_SIZE_NO_MTU 1u
#define WGP_REFUSED_LOCAL_BOUND 2u
#define WGP_REFUSED_QUEUE_PRESSURE 3u
#define WGP_REFUSED_OTHER 4u
// wgp_result_v1.kind.
#define WGP_RESULT_NONE 0u
#define WGP_RESULT_NETWORK 1u
#define WGP_RESULT_INNER_IPV4 2u
#define WGP_RESULT_INNER_IPV6 3u
#define WGP_RESULT_FEEDBACK 4u
#define WGP_RESULT_STATUS_CHANGED 5u
#define WGP_RESULT_CANCELED 6u
// wgp_result_v1.event_flags.
#define WGP_EV_INPUT_ACCEPTED 1u
#define WGP_EV_PEER_AUTHENTICATED 2u
#define WGP_EV_PATH_ADOPTED 4u
#define WGP_EV_SESSION_CHANGED 8u
#define WGP_EV_MORE_WORK 16u
#define WGP_EV_HANDLE_VALID 32u
#define WGP_EV_PROBE_OUTPUT 64u
#define WGP_EV_CONTROL_OUTPUT 128u
#define WGP_EV_APPLICATION_OUTPUT 256u
// wgp_status_v1.value_flags (absent values are 0, never unbounded).
#define WGP_VAL_OPERATIONAL 1u
#define WGP_VAL_HINTED 2u
#define WGP_VAL_CONFIRMED 4u
#define WGP_VAL_UPPER 8u
#define WGP_VAL_INNER_IPV6_UNSUPPORTED 16u
#define WGP_VAL_PROVISIONAL 32u
#define WGP_VAL_CONFIRMATION_AGE 64u
#define WGP_VAL_NEXT_DEADLINE 128u
#define WGP_VAL_CONFIRMATION_DUE 256u
#define WGP_VAL_EVIDENCE_EXPIRY 512u
#define WGP_VAL_ACTIVATION_DEADLINE 1024u
#define WGP_VAL_OBSERVED 2048u
#define WGP_VAL_READINESS 4096u
// States 0..7: disabled, capability, base, search, complete, recovery, error,
// local fallback. Tiers: 0 none, 1 E, 2 R, 3 I, 4 L. Capability outcomes: 0
// none, 1 pending, 2 confirmed, 3 unsupported version, 4 unconfirmed. Reasons
// 0..21 as R3 section 9 numbers them (17 legacy_api_refused, 18 partial_drop,
// 19 oversized_inner, 20 activation_expired, 21 readiness_handoff_expired).

struct wgp_config_v1
{
    struct wgp_hdr hdr;
    uint32_t policy;
    uint32_t family;
    uint32_t base_u;        // 0: profile default
    uint32_t floor_u;       // 0: profile default
    uint32_t maximum_u;     // 0: outer 1500; U plus the path's headers <= 1500
    uint32_t fallback_u;    // 0: no fallback
    uint32_t bootstrap_u;   // 0: the floor in use (floor_u, else the profile's)
    uint32_t receive_max_u; // 0: 65507
    uint32_t host_features;
    uint32_t profile_id;
    uint32_t reserved[2];
};

struct wgp_path_v1
{
    struct wgp_hdr hdr;
    struct wgp_u64 path_generation;    // nonzero, never reused
    struct wgp_u64 profile_generation; // the current profile token
    uint32_t hard_u;                   // the route/socket ceiling in U
    uint32_t ip_header_bytes;          // actual outer IP header bytes
    uint32_t qualification_bits;
    uint32_t family;
    uint32_t reserved[2];
};

struct wgp_rx_v1
{
    struct wgp_hdr hdr;
    struct wgp_path_v1 candidate_path; // nested header: exactly 56 bytes
    uint32_t source_family;
    uint32_t source_port;              // 1..65535, native integer
    uint8_t source_address[16];        // network order; IPv4 in the first 4, rest 0
    uint32_t original_u;               // full UDP payload length received
    uint32_t receive_flags;
};

struct wgp_limits_v1
{
    struct wgp_hdr hdr;
    uint32_t transport_u; // all three nonzero, at most 65507
    uint32_t control_u;
    uint32_t candidate_u; // only a PROBE may use it
    uint32_t reserved;
};

struct wgp_inner_v1
{
    struct wgp_hdr hdr;
    uint8_t local_ipv4[4];
    uint8_t local_ipv6[16];
    uint32_t address_flags; // unset addresses are all zero
    uint32_t reserved[6];
};

struct wgp_event_v1
{
    struct wgp_hdr hdr;
    uint32_t kind;
    uint32_t code; // Refused only
    struct wgp_u64 handle; // 0 for Activate
    struct wgp_u64 accepted_at_ms; // Sent only
    struct wgp_u64 path_generation; // as returned with the output
    struct wgp_u64 profile_generation;
    uint32_t actual_u;        // Sent only: bytes the socket accepted
    uint32_t numeric_limit_u; // Refused code 2 only: lowers, never confirms
};

struct wgp_result_v1
{
    struct wgp_hdr hdr;
    uint32_t kind;
    uint32_t code; // 0, or the positive magnitude of a negative return
    struct wgp_u64 handle;
    struct wgp_u64 path_generation; // route a network output by this token
    struct wgp_u64 session_generation;
    struct wgp_u64 profile_generation;
    struct wgp_u64 evidence_generation;
    uint32_t output_len;
    uint32_t required_len;
    uint32_t allowed_len;
    uint32_t input_consumed;
    struct wgp_u64 next_deadline_ms; // network output: its local deadline
    uint32_t event_flags;
    uint32_t reason;
};

struct wgp_status_v1
{
    struct wgp_hdr hdr;
    uint32_t state;
    uint32_t tier;
    uint32_t capability_outcome;
    uint32_t reason;
    struct wgp_u64 path_generation;
    struct wgp_u64 session_generation;
    struct wgp_u64 profile_generation;
    struct wgp_u64 evidence_generation;
    uint32_t operational_u;
    uint32_t configured_u;
    uint32_t hinted_u;
    uint32_t confirmed_u;
    uint32_t inner_mps;
    uint32_t upper_u;
    struct wgp_u64 confirmation_age_ms;
    struct wgp_u64 next_deadline_ms;
    uint32_t value_flags;
    uint32_t attempts;
    uint32_t queued_inner_bytes;
    uint32_t pending_count;
    struct wgp_u64 confirmation_due_ms;
    struct wgp_u64 evidence_expiry_ms;
    struct wgp_u64 activation_deadline_ms;
    struct wgp_u64 readiness_deadline_ms;
    uint32_t evidence_scope; // 0 none, 1 endpoint_forward
    uint32_t upper_provenance;
    uint32_t operational_provenance;
    uint32_t observed_u;
    uint32_t outstanding_outputs;
    uint32_t inbound_base_seen;
    uint32_t reserved[4];
};

struct wgp_update_v1
{
    struct wgp_hdr hdr;
    uint32_t update_mask;
    uint32_t content_padding_mtu; // with WGP_UPDATE_PADDING_MTU, else 0
    uint32_t keepalive_low;       // with WGP_UPDATE_KEEPALIVE_RANGE, else 0
    uint32_t keepalive_high;
    struct wgp_u64 new_profile_generation; // must be fresh
    uint32_t reserved[2];
};

/// Attach a context. Policy 0 returns WGP_NO_OUTPUT and attaches nothing.
/// *out is set to NULL as soon as out is validated, and to the context only
/// on WGP_OK. A second attach to one tunnel is WGP_E_BUSY.
int32_t wireguard_pmtu_create_v1(const struct wireguard_tunnel *tunnel,
                                 const struct wgp_config_v1 *config,
                                 const struct wgp_path_v1 *path,
                                 struct wgp_u64 now_ms,
                                 wireguard_pmtu_v1 **out);

/// A trusted route/socket change (a fresh path_generation), even when the
/// endpoint bytes are unchanged: evidence and unsent outputs are invalidated.
int32_t wireguard_pmtu_path_v1(wireguard_pmtu_v1 *ctx, const struct wgp_path_v1 *path,
                               struct wgp_u64 now_ms);

/// Change the content-padding MTU and/or keepalive range atomically.
int32_t wireguard_pmtu_update_v1(wireguard_pmtu_v1 *ctx, const struct wgp_update_v1 *update,
                                 struct wgp_u64 now_ms);

/// One outbound inner IP packet. At most one output; see input_consumed.
int32_t wireguard_pmtu_write_v1(wireguard_pmtu_v1 *ctx, const uint8_t *src, uint32_t src_len,
                                const struct wgp_inner_v1 *inner,
                                const struct wgp_limits_v1 *limits, struct wgp_u64 now_ms,
                                uint8_t *dst, uint32_t dst_len, struct wgp_result_v1 *result);

/// One received datagram with tentative path metadata. dst must hold
/// max(src_len, the transport cap, the largest mandatory datagram).
int32_t wireguard_pmtu_read_v1(wireguard_pmtu_v1 *ctx, const uint8_t *src, uint32_t src_len,
                               const struct wgp_rx_v1 *rx, const struct wgp_limits_v1 *limits,
                               struct wgp_u64 now_ms, uint8_t *dst, uint32_t dst_len,
                               struct wgp_result_v1 *result);

/// Deadlines, then cancellations, notices and at most one new output. dst may
/// be NULL with dst_len 0.
int32_t wireguard_pmtu_poll_v1(wireguard_pmtu_v1 *ctx, const struct wgp_limits_v1 *limits,
                               struct wgp_u64 now_ms, uint8_t *dst, uint32_t dst_len,
                               struct wgp_result_v1 *result);

/// A send completion for a handle, a Writable event, or Activate.
int32_t wireguard_pmtu_event_v1(wireguard_pmtu_v1 *ctx, const struct wgp_event_v1 *event,
                                struct wgp_u64 now_ms);

/// Status at now_ms, with deadlines processed first.
int32_t wireguard_pmtu_status_v1(wireguard_pmtu_v1 *ctx, struct wgp_u64 now_ms,
                                 struct wgp_status_v1 *status);

/// Destroy a context and restore legacy operation; NULL is a no-op.
void wireguard_pmtu_destroy_v1(wireguard_pmtu_v1 *ctx);

// ---------------------------------------------------------------------------
// DPLPMTUD, version 2: one configured secondary target and host size reports.
//
// Additive. A context from wireguard_pmtu_create_v2 is the same opaque type,
// driven and destroyed like any other: the v1 path, update, event and destroy
// calls work on it, while the v1 write, read, poll and status calls refuse it
// with WGP_E_UNSUPPORTED (nothing written), because their records cannot say
// what it may report. The v2 result calls work on both kinds of context.
//
// The secondary target is a UDP responder (tier 2, R) or the target's own
// ICMP echo (tier 3, I) inside the tunnel. The operator configures it; it is
// never chosen automatically, is probed only after the primary exchange with
// the peer has failed for good, and needs WGP_HOST_TARGET_ROUTED: the host's
// assertion that it routes the target into this tunnel's peer. Neither that
// assertion, nor secondary_scope, nor a size report is evidence of delivery.
//
// The six wgp_*_v2 records use abi_version 2; the v1 records passed to a v2
// call keep abi_version 1. A call is validated in this order: pointers,
// sizes, ends and overlap (WGP_E_INVALID), then every record's version,
// reserved fields, unknown bits and tail (WGP_E_UNSUPPORTED), then values.
// ---------------------------------------------------------------------------

#define WGP_ABI_VERSION_2 2u

// wgp_config_v2.host_features, besides the three v1 bits.
#define WGP_HOST_TARGET_ROUTED 8u
// wgp_config_v2.hint_features.
#define WGP_HINT_HOST_REPORTS 1u
// secondary_tier (0: none).
#define WGP_SEC_TIER_R 2u
#define WGP_SEC_TIER_I 3u
// secondary_scope (0 with tier 0): where the operator says the target resides.
#define WGP_SEC_SCOPE_TUNNEL_HOST 1u
#define WGP_SEC_SCOPE_BEYOND_PEER 2u
// wgp_secondary_v2.update_mask. DISABLE stands alone.
#define WGP_SEC_UPDATE_TARGET 1u
#define WGP_SEC_UPDATE_CREDENTIAL 2u
#define WGP_SEC_DISABLE 4u
// wgp_hint_v2.origin, kind and quote_flags.
#define WGP_HINT_ORIGIN_LOCAL 1u
#define WGP_HINT_ORIGIN_ICMP 2u
#define WGP_HINT_ORIGIN_ICMP6 3u
#define WGP_HINT_SIZE_TOO_BIG 1u
#define WGP_HINT_OTHER 2u
#define WGP_QUOTE_UDP_PAYLOAD 1u
// wgp_result_v2.event_flags, besides the v1 bits.
#define WGP_EV_SECONDARY_OUTPUT 512u    // a request to the secondary target
#define WGP_EV_SECONDARY_CONSUMED 1024u // a secondary reply, never delivered
// wgp_result_v2.secondary_disposition.
#define WGP_SEC_DISP_NONE 0u
#define WGP_SEC_DISP_EVIDENCE 1u
#define WGP_SEC_DISP_READINESS 2u
#define WGP_SEC_DISP_UNMATCHED 3u
#define WGP_SEC_DISP_STALE 4u
#define WGP_SEC_DISP_MALFORMED 5u
#define WGP_SEC_DISP_FRAGMENT 6u
#define WGP_SEC_DISP_INEXACT 7u
// wgp_status_v2.secondary_outcome.
#define WGP_SEC_NONE 0u
#define WGP_SEC_PENDING 1u
#define WGP_SEC_READY 2u
#define WGP_SEC_UNREACHABLE 3u
// wgp_status_v2.os_hint_grade.
#define WGP_HINT_MATCHED 1u
#define WGP_HINT_FLOW_ONLY 2u
// wgp_status_v2.value_flags2 (absent values are 0).
#define WGP_VAL2_RR_UPPER 1u
#define WGP_VAL2_LOCAL_BOUND 2u
#define WGP_VAL2_OS_HINT 4u
#define WGP_VAL2_OS_HINT_AGE 8u
#define WGP_VAL2_REVERSE_ENVELOPE 16u
#define WGP_VAL2_SEARCH_BOUND 32u
#define WGP_VAL2_L_HINT_CAP 64u
// On a v2-created context, evidence_scope also has 2 responder_tunnel_host,
// 3 responder_tunnel_plus_path, 4 echo_tunnel_host and 5
// echo_tunnel_plus_path; the provenance words also have 256 os_hint, 512
// request_response and 1024 secondary_receipt; and reasons continue with 22
// secondary_unreachable, 23 target_changed, 24 credential_changed, 25
// request_response_failure, 26 os_hint, 27 target_not_routed and 28
// secondary_unsupported_profile.

struct wgp_config_v2
{
    struct wgp_hdr hdr;
    uint32_t policy; // as wgp_config_v1 through profile_id
    uint32_t family;
    uint32_t base_u;
    uint32_t floor_u;
    uint32_t maximum_u;
    uint32_t fallback_u;
    uint32_t bootstrap_u;
    uint32_t receive_max_u;
    uint32_t host_features;
    uint32_t profile_id;
    uint32_t secondary_tier; // 0: none, and the next five fields are zero
    uint32_t secondary_scope;
    uint32_t inner_family;      // 4 or 6
    uint32_t target_port;       // R: 1..65535; I: 0
    uint8_t target_address[16]; // network order; IPv4 in the first 4, rest 0
    uint8_t source_address[16]; // this host's address inside the tunnel
    uint32_t hint_features;
    uint32_t reserved[3];
};

// Read during the call only; the library keeps its own copy, wiped when it
// is replaced, disabled or destroyed.
struct wgp_credential_v2
{
    struct wgp_hdr hdr;
    uint32_t key_id; // nonzero
    uint32_t reserved0;
    uint8_t secret[32]; // not all zero
    uint32_t reserved[2];
};

struct wgp_secondary_v2
{
    struct wgp_hdr hdr;
    uint32_t update_mask;
    uint32_t secondary_tier; // with WGP_SEC_UPDATE_TARGET, else 0, as all below
    uint32_t secondary_scope;
    uint32_t inner_family;
    uint32_t target_port;
    uint8_t target_address[16];
    uint8_t source_address[16];
    uint32_t reserved[3];
};

struct wgp_hint_v2
{
    struct wgp_hdr hdr;
    uint32_t origin;
    uint32_t icmp_type; // 0 for WGP_HINT_ORIGIN_LOCAL
    uint32_t icmp_code; // 0 for WGP_HINT_ORIGIN_LOCAL
    uint32_t kind;
    uint32_t mtu; // the reported next-hop MTU; 0: none
    struct wgp_u64 path_generation; // the path token of the reporting socket
    struct wgp_u64 received_at_ms;  // at most now_ms
    uint32_t dst_family; // the original datagram's destination
    uint32_t dst_port;
    uint8_t dst_address[16];
    uint32_t quote_flags; // WGP_QUOTE_UDP_PAYLOAD iff a quote is given
    uint32_t reserved[4];
};

struct wgp_result_v2
{
    struct wgp_hdr hdr;
    uint32_t kind; // as wgp_result_v1 through reason
    uint32_t code;
    struct wgp_u64 handle;
    struct wgp_u64 path_generation;
    struct wgp_u64 session_generation;
    struct wgp_u64 profile_generation;
    struct wgp_u64 evidence_generation;
    uint32_t output_len;
    uint32_t required_len;
    uint32_t allowed_len;
    uint32_t input_consumed;
    struct wgp_u64 next_deadline_ms;
    uint32_t event_flags;
    uint32_t reason;
    uint32_t secondary_disposition;
    uint32_t reserved[3];
};

struct wgp_status_v2
{
    struct wgp_hdr hdr;
    uint32_t state; // as wgp_status_v1 through reserved0
    uint32_t tier;
    uint32_t capability_outcome;
    uint32_t reason;
    struct wgp_u64 path_generation;
    struct wgp_u64 session_generation;
    struct wgp_u64 profile_generation;
    struct wgp_u64 evidence_generation;
    uint32_t operational_u;
    uint32_t configured_u;
    uint32_t hinted_u;
    uint32_t confirmed_u;
    uint32_t inner_mps;
    uint32_t upper_u;
    struct wgp_u64 confirmation_age_ms;
    struct wgp_u64 next_deadline_ms;
    uint32_t value_flags;
    uint32_t attempts;
    uint32_t queued_inner_bytes;
    uint32_t pending_count;
    struct wgp_u64 confirmation_due_ms;
    struct wgp_u64 evidence_expiry_ms;
    struct wgp_u64 activation_deadline_ms;
    struct wgp_u64 readiness_deadline_ms;
    uint32_t evidence_scope;
    uint32_t upper_provenance;
    uint32_t operational_provenance;
    uint32_t observed_u;
    uint32_t outstanding_outputs;
    uint32_t inbound_base_seen;
    uint32_t reserved0[4];
    uint32_t secondary_outcome;
    uint32_t rr_upper_u;    // the secondary search's own upper bound
    uint32_t local_bound_u; // a local interface bound the host reported
    uint32_t os_hint_u;     // the latest validated size report, a diagnostic
    uint32_t os_hint_grade;
    uint32_t value_flags2;
    struct wgp_u64 os_hint_age_ms;
    struct wgp_u64 secondary_generation; // committed secondary changes
    uint32_t reverse_envelope_u;         // the last reply's size, a diagnostic
    uint32_t hints_applied;              // these three counters saturate
    uint32_t hints_ignored;
    uint32_t claimed_unmatched;
    uint32_t secondary_scope_asserted; // the configured assertion, or 0
    uint32_t search_bound_u;
    uint32_t l_hint_cap_u;
    uint32_t reserved[3];
};

/// Attach (policy 1 or 2), or validate only (policy 0: returns
/// WGP_NO_OUTPUT with *out NULL). credential: non-NULL exactly when
/// config->secondary_tier is 2. *out is untouched while pointers, sizes or
/// overlap are refused, NULL after that, and the context only on WGP_OK.
/// A target whose requests cannot fit the configured floor and bootstrap
/// cap, and any target under policy 2, is WGP_E_UNSUPPORTED_ADAPTER.
int32_t wireguard_pmtu_create_v2(const struct wireguard_tunnel *tunnel,
                                 const struct wgp_config_v2 *config,
                                 const struct wgp_credential_v2 *credential,
                                 const struct wgp_path_v1 *path,
                                 struct wgp_u64 now_ms,
                                 wireguard_pmtu_v1 **out);

/// As wireguard_pmtu_write_v1, with a v2 result.
int32_t wireguard_pmtu_write_v2(wireguard_pmtu_v1 *ctx,
                                const uint8_t *src, uint32_t src_len,
                                const struct wgp_inner_v1 *inner,
                                const struct wgp_limits_v1 *limits,
                                struct wgp_u64 now_ms,
                                uint8_t *dst, uint32_t dst_len,
                                struct wgp_result_v2 *result);

/// As wireguard_pmtu_read_v1 (the same dst sizing rule), with a v2 result:
/// a claimed secondary reply is consumed with WGP_EV_SECONDARY_CONSUMED and
/// secondary_disposition says what became of it.
int32_t wireguard_pmtu_read_v2(wireguard_pmtu_v1 *ctx,
                               const uint8_t *src, uint32_t src_len,
                               const struct wgp_rx_v1 *rx,
                               const struct wgp_limits_v1 *limits,
                               struct wgp_u64 now_ms,
                               uint8_t *dst, uint32_t dst_len,
                               struct wgp_result_v2 *result);

/// As wireguard_pmtu_poll_v1, with a v2 result: cancellations first; a
/// secondary request carries WGP_EV_SECONDARY_OUTPUT.
int32_t wireguard_pmtu_poll_v2(wireguard_pmtu_v1 *ctx,
                               const struct wgp_limits_v1 *limits,
                               struct wgp_u64 now_ms,
                               uint8_t *dst, uint32_t dst_len,
                               struct wgp_result_v2 *result);

/// As wireguard_pmtu_status_v1, with a v2 record, written only on WGP_OK.
int32_t wireguard_pmtu_status_v2(wireguard_pmtu_v1 *ctx, struct wgp_u64 now_ms,
                                 struct wgp_status_v2 *status);

/// Change the secondary of a v2-created context. credential: non-NULL
/// exactly with WGP_SEC_UPDATE_CREDENTIAL; a new R target needs one. The
/// primary exchange starts again and no size is raised. A refusal before
/// entry changes nothing, time included; WGP_E_UNAVAILABLE may follow it.
/// Poll afterwards: unsent outputs were canceled; a fully Sent request ends
/// silently.
int32_t wireguard_pmtu_secondary_v2(wireguard_pmtu_v1 *ctx,
                                    const struct wgp_secondary_v2 *update,
                                    const struct wgp_credential_v2 *credential,
                                    struct wgp_u64 now_ms);

/// Submit one outer size report to a v2-created context that enabled
/// WGP_HINT_HOST_REPORTS. quote: the start of the original UDP payload as
/// the report carried it, at most 1280 bytes, NULL iff quote_len is 0.
/// WGP_OK: validated and counted in hints_applied. It may only be recorded;
/// otherwise it can limit the search, end a probe, lower a size or bring the
/// next confirmation forward. It never confirms or raises a size.
/// WGP_NO_OUTPUT: ignored and counted in hints_ignored. Only an IPv4 ICMP
/// type 3, code 4 report with an MTU can be validated; ICMPv6 and local
/// reports, duplicates and stale ones never are, whatever flow they name.
int32_t wireguard_pmtu_hint_v2(wireguard_pmtu_v1 *ctx,
                               const struct wgp_hint_v2 *hint,
                               const uint8_t *quote, uint32_t quote_len,
                               struct wgp_u64 now_ms);

#ifdef __cplusplus
} // extern "C"
#endif
