// SPDX-License-Identifier: GPL-2.0
//
// tc_redirect.c - eBPF transparent redirect for socksgate.
//
// Ingress: TCP packets that are not addressed to this host are rewritten so
//          they are delivered to the local intercept listener.  The original
//          destination is remembered in flow_map, keyed by the client's
//          source address/port.
// Egress:  replies from the intercept listener are rewritten back to the
//          original destination, so the client never notices the detour.
//
// No netfilter, no policy routing, no iptables/nftables are involved.  The
// programs are attached with TCX (kernel >= 6.6).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <stddef.h>

#ifndef IP_FRAG_MASK
#define IP_FRAG_MASK 0x1fff
#endif

#define SEC(name) __attribute__((section(name), used))

// BTF-style map definition macros (same shape as libbpf's bpf_helpers.h).
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#else
#define bpf_htons(x) (x)
#define bpf_htonl(x) (x)
#endif

// ---------------------------------------------------------------------------
// Map types shared with Go.  Keep the layout in sync with
// internal/redirect/redirect.go.
// ---------------------------------------------------------------------------

struct flow_key {
	__u32 addr; // client IPv4 address, network byte order
	__u16 port; // client TCP source port, network byte order
	__u16 pad;
};

struct flow_value {
	__u32 daddr; // original destination IPv4 address
	__u16 dport; // original destination TCP port
	__u8 dscp; // IPv4 DSCP (TOS >> 2)
	__u8 pad;
	__u64 ts; // bpf_ktime_get_ns() when the flow was first seen
	// Chosen upstream name and sniffed host name, written by userspace after
	// the SOCKS5/WG dial succeeds. The eBPF programs never touch them.
	__u8 upstream[32];
	__u8 domain[64];
	__u8 group[32];
};

// Sampled UDP packet, exported through a ring buffer.
struct udp_event {
	__u64 ts;
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
	__u16 len;
	__u8 action; // 0 = blocked, 1 = passed
	__u8 proto;  // IPPROTO_*
	__u8 payload[64]; // UDP payload sample (DNS questions)
};

struct redirect_config {
	__u32 intercept_ip;   // network byte order
	__u16 intercept_port; // network byte order
	__u8 icmp_mode; // 0 = direct, 1 = tunnel, 2 = drop
	__u8 block_all_udp;
};

// ICMP echo request captured for the userspace relay.
struct icmp_event {
	__u32 saddr;
	__u32 daddr;
	__u16 len;
	__u8 action; // 0 = dropped, 1 = captured for tunneling
	__u8 pad;
	__u8 data[128]; // IPv4 packet, starting at the IP header
};

enum stat_idx {
	STAT_INGRESS_PKTS = 0,
	STAT_REDIRECTED_PKTS,
	STAT_EGRESS_PKTS,
	STAT_NEW_FLOWS,
	STAT_UDP_DROPPED,
	STAT_UDP_PASSED_BYTES,
	STAT_UDP_DROPPED_BYTES,
	STAT_IPV6_BYTES,
	STAT_OTHER_BYTES,
	STAT_ICMP_BYTES,
	STAT_ICMP_TUNNELED,
	STAT_ICMP_DROPPED,
	STAT_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 262144);
	__type(key, struct flow_key);
	__type(value, struct flow_value);
} flow_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct redirect_config);
} cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u8);
} local_ip_map SEC(".maps");

// Sample counter for UDP events (per CPU).
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} udp_sample_map SEC(".maps");

// ICMP echo requests for the userspace relay.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
} icmp_events SEC(".maps");

// Sampled UDP events for userspace.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
} udp_events SEC(".maps");

// Destination ports of forwarded UDP packets to drop. Port 0 means "all".
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);
	__type(value, __u8);
} udp_block_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats_map SEC(".maps");

// ---------------------------------------------------------------------------
// Helper prototypes (avoids a libbpf dependency).
// ---------------------------------------------------------------------------

static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
	(void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
				  __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static long (*bpf_skb_store_bytes)(struct __sk_buff *skb, __u32 offset,
				  const void *from, __u32 len, __u64 flags) =
	(void *)BPF_FUNC_skb_store_bytes;
static long (*bpf_l3_csum_replace)(struct __sk_buff *skb, __u32 offset,
				  __u64 from, __u64 to, __u64 size) =
	(void *)BPF_FUNC_l3_csum_replace;
static long (*bpf_l4_csum_replace)(struct __sk_buff *skb, __u32 offset,
				  __u64 from, __u64 to, __u64 flags) =
	(void *)BPF_FUNC_l4_csum_replace;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) =
	(void *)BPF_FUNC_ringbuf_output;
static long (*bpf_skb_load_bytes)(struct __sk_buff *skb, __u32 offset, void *to, __u32 len) =
	(void *)BPF_FUNC_skb_load_bytes;

static __always_inline void stat_add(__u32 idx, __u64 n)
{
	__u64 *v = bpf_map_lookup_elem(&stats_map, &idx);
	if (v)
		*v += n;
}

static __always_inline void stat_inc(__u32 idx)
{
	stat_add(idx, 1);
}

struct packet {
	struct ethhdr *eth;
	struct iphdr *ip;
	struct tcphdr *tcp;
	__u32 l4_off; // offset of the TCP header from skb->data
};

// Parses Ethernet + IPv4. Returns 0 for an unfragmented IPv4/TCP packet.
static __always_inline int parse_ip(struct __sk_buff *skb, struct packet *p)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	p->eth = data;
	if ((void *)(p->eth + 1) > data_end)
		return -1;
	if (p->eth->h_proto != bpf_htons(ETH_P_IP))
		return -1;

	p->ip = (void *)(p->eth + 1);
	if ((void *)(p->ip + 1) > data_end)
		return -1;
	if (p->ip->frag_off & bpf_htons(IP_FRAG_MASK))
		return -1;

	__u32 ihl = (__u32)p->ip->ihl * 4;
	if (ihl < sizeof(struct iphdr))
		return -1;

	p->l4_off = sizeof(struct ethhdr) + ihl;
	return 0;
}

// Parses the TCP header. Call only after parse_ip().
static __always_inline int parse_tcp(struct __sk_buff *skb, struct packet *p)
{
	void *data_end = (void *)(long)skb->data_end;

	p->tcp = (void *)(long)skb->data + p->l4_off;
	if ((void *)(p->tcp + 1) > data_end)
		return -1;
	return 0;
}

// emit_udp records a UDP event. Blocked packets are always recorded; passed
// packets are sampled 1:64 so bulk UDP stays cheap.
static __always_inline void emit_packet(struct __sk_buff *skb, struct packet *p,
					__u8 action, __u8 proto, __u16 sport, __u16 dport)
{
	__u32 zero = 0;
	__u64 *counter = bpf_map_lookup_elem(&udp_sample_map, &zero);
	struct udp_event ev = {};

	if (!counter)
		return;
	*counter += 1;
	if (action && (*counter & 63))
		return;

	ev.ts = bpf_ktime_get_ns();
	ev.saddr = p->ip->saddr;
	ev.daddr = p->ip->daddr;
	ev.sport = sport;
	ev.dport = dport;
	ev.len = skb->len;
	ev.action = action;
	ev.proto = proto;

	if ((dport == bpf_htons(53) || sport == bpf_htons(53)) &&
	    p->l4_off + sizeof(struct udphdr) <= skb->len)
		bpf_skb_load_bytes(skb, p->l4_off + sizeof(struct udphdr), ev.payload, sizeof(ev.payload));

	bpf_ringbuf_output(&udp_events, &ev, sizeof(ev), 0);
}

// Captures ICMP echo requests for tunneling through WireGuard. Returns
// TC_ACT_SHOT when the packet was handed to userspace.
static __always_inline int handle_icmp(struct __sk_buff *skb, struct packet *p,
				      struct redirect_config *cfg)
{
	__u8 *icmp;
	struct icmp_event ev = {};
	void *data_end = (void *)(long)skb->data_end;
	__u32 daddr = p->ip->daddr;
	__u32 avail;
	__u8 action;

	if (cfg->icmp_mode == 0)
		return TC_ACT_OK;
	if (bpf_map_lookup_elem(&local_ip_map, &daddr))
		return TC_ACT_OK;

	// ICMP header: type, code, checksum, then id/sequence. Only the type
	// is needed here, and pulling in linux/icmp.h drags in libc headers.
	icmp = (void *)(long)skb->data + p->l4_off;
	if ((void *)(icmp + 8) > data_end)
		return TC_ACT_OK;

	if (cfg->icmp_mode == 2) {
		action = 0;
	} else {
		if (icmp[0] != 8) // ICMP echo request
			return TC_ACT_OK;
		action = 1;
	}

	avail = skb->len > sizeof(struct ethhdr) ? skb->len - sizeof(struct ethhdr) : 0;
	if (avail > sizeof(ev.data))
		avail = sizeof(ev.data);
	if (avail < 20) // the verifier rejects a possibly zero-length load
		return TC_ACT_OK;

	ev.saddr = p->ip->saddr;
	ev.daddr = p->ip->daddr;
	ev.len = avail;
	ev.action = action;
	if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), ev.data, avail))
		return TC_ACT_OK;

	bpf_ringbuf_output(&icmp_events, &ev, sizeof(ev), 0);
	if (action)
		stat_inc(STAT_ICMP_TUNNELED);
	else
		stat_inc(STAT_ICMP_DROPPED);
	return TC_ACT_SHOT;
}

// Drops forwarded UDP to configured ports (e.g. 443 to force QUIC onto TCP).
// Traffic addressed to this host is never touched.
static __always_inline int handle_udp(struct __sk_buff *skb, struct packet *p, struct redirect_config *cfg)
{
	void *data_end = (void *)(long)skb->data_end;
	struct udphdr *udp;
	__u32 daddr = p->ip->daddr;
	__u16 dport;

	if (bpf_map_lookup_elem(&local_ip_map, &daddr))
		return TC_ACT_OK;

	udp = (void *)(long)skb->data + p->l4_off;
	if ((void *)(udp + 1) > data_end)
		return TC_ACT_OK;

	dport = udp->dest;
	if (cfg->block_all_udp || bpf_map_lookup_elem(&udp_block_map, &dport)) {
		stat_inc(STAT_UDP_DROPPED);
		stat_add(STAT_UDP_DROPPED_BYTES, skb->len);
		emit_packet(skb, p, 0, IPPROTO_UDP, udp->source, dport);
		return TC_ACT_SHOT;
	}
	stat_add(STAT_UDP_PASSED_BYTES, skb->len);
	emit_packet(skb, p, 1, IPPROTO_UDP, udp->source, dport);
	return TC_ACT_OK;
}

// Incrementally fix IP and TCP checksums for a 4 byte address change.
static __always_inline void rewrite_addr(struct __sk_buff *skb,
					 __u32 l3_csum_off, __u32 l4_csum_off,
					 __u32 from, __u32 to)
{
	bpf_l3_csum_replace(skb, l3_csum_off, from, to, 4);
	bpf_l4_csum_replace(skb, l4_csum_off, from, to, BPF_F_PSEUDO_HDR | 4);
}

// Incrementally fix the TCP checksum for a 2 byte port change. The IPv4
// header checksum does not cover TCP ports, so it must not be touched.
static __always_inline void rewrite_port(struct __sk_buff *skb,
					 __u32 l4_csum_off, __u16 from, __u16 to)
{
	bpf_l4_csum_replace(skb, l4_csum_off, from, to, 2);
}

SEC("tc")
int tc_ingress(struct __sk_buff *skb)
{
	struct packet p;
	struct redirect_config *cfg;
	struct flow_value *val;
	struct flow_key key = {};
	struct flow_value fresh = {};
	__u32 zero = 0;
	__u32 daddr, saddr;
	__u16 dport, sport;
	__u32 new_daddr, new_dport;
	__u32 l3_csum_off, l4_csum_off;
	struct ethhdr *eth;
	void *data_end;

	// IPv6 is not intercepted; account for it so bypass traffic is visible.
	eth = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	if ((void *)(eth + 1) <= data_end && eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		stat_add(STAT_IPV6_BYTES, skb->len);
		return TC_ACT_OK;
	}

	if (parse_ip(skb, &p))
		return TC_ACT_OK;

	stat_inc(STAT_INGRESS_PKTS);

	cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!cfg)
		return TC_ACT_OK;

	if (p.ip->protocol == IPPROTO_UDP)
		return handle_udp(skb, &p, cfg);
	if (p.ip->protocol == IPPROTO_ICMP) {
		if (handle_icmp(skb, &p, cfg) == TC_ACT_SHOT)
			return TC_ACT_SHOT;
		stat_add(STAT_ICMP_BYTES, skb->len);
		return TC_ACT_OK;
	}
	if (p.ip->protocol != IPPROTO_TCP) {
		stat_add(STAT_OTHER_BYTES, skb->len);
		emit_packet(skb, &p, 1, p.ip->protocol, 0, 0);
		return TC_ACT_OK;
	}

	daddr = p.ip->daddr;
	saddr = p.ip->saddr;

	// Never intercept traffic that is already addressed to this host (this
	// includes replies to the proxy's own upstream connections). Check this
	// before touching the TCP header.
	if (daddr == cfg->intercept_ip)
		return TC_ACT_OK;
	if (bpf_map_lookup_elem(&local_ip_map, &daddr))
		return TC_ACT_OK;

	if (parse_tcp(skb, &p))
		return TC_ACT_OK;
	dport = p.tcp->dest;
	sport = p.tcp->source;
	if (dport == cfg->intercept_port)
		return TC_ACT_OK;

	new_daddr = cfg->intercept_ip;
	new_dport = cfg->intercept_port;

	key.addr = saddr;
	key.port = sport;

	val = bpf_map_lookup_elem(&flow_map, &key);
	if (!val) {
		// Only a fresh SYN may create a flow.  Every later packet must
		// match an existing entry, otherwise we would rewrite return
		// traffic for unrelated sockets.
		if (!(p.tcp->syn && !p.tcp->ack)) {
			stat_add(STAT_OTHER_BYTES, skb->len);
			return TC_ACT_OK;
		}

		fresh.daddr = daddr;
		fresh.dport = dport;
		fresh.dscp = p.ip->tos >> 2;
		fresh.ts = bpf_ktime_get_ns();
		if (bpf_map_update_elem(&flow_map, &key, &fresh, BPF_ANY)) {
			stat_add(STAT_OTHER_BYTES, skb->len);
			return TC_ACT_OK;
		}
		stat_inc(STAT_NEW_FLOWS);

		val = bpf_map_lookup_elem(&flow_map, &key);
		if (!val) {
			stat_add(STAT_OTHER_BYTES, skb->len);
			return TC_ACT_OK;
		}
	}

	l3_csum_off = sizeof(struct ethhdr) + offsetof(struct iphdr, check);
	l4_csum_off = p.l4_off + offsetof(struct tcphdr, check);

	rewrite_addr(skb, l3_csum_off, l4_csum_off, daddr, new_daddr);
	rewrite_port(skb, l4_csum_off, dport, new_dport);

	bpf_skb_store_bytes(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, daddr),
			    &new_daddr, 4, 0);
	bpf_skb_store_bytes(skb, p.l4_off + offsetof(struct tcphdr, dest),
			    &new_dport, 2, 0);

	stat_inc(STAT_REDIRECTED_PKTS);
	return TC_ACT_OK;
}

SEC("tc")
int tc_egress(struct __sk_buff *skb)
{
	struct packet p;
	struct redirect_config *cfg;
	struct flow_value *val;
	struct flow_key key = {};
	__u32 zero = 0;
	__u32 new_saddr;
	__u16 new_sport;
	__u32 old_saddr;
	__u16 old_sport;
	__u32 l3_csum_off, l4_csum_off;

	if (parse_ip(skb, &p))
		return TC_ACT_OK;

	if (p.ip->protocol != IPPROTO_TCP)
		return TC_ACT_OK;

	cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!cfg)
		return TC_ACT_OK;

	// Only packets that originate from the intercept listener are rewritten.
	// This cheap check happens before parsing the TCP header.
	if (p.ip->saddr != cfg->intercept_ip)
		return TC_ACT_OK;

	if (parse_tcp(skb, &p))
		return TC_ACT_OK;
	if (p.tcp->source != cfg->intercept_port)
		return TC_ACT_OK;

	key.addr = p.ip->daddr;
	key.port = p.tcp->dest;

	val = bpf_map_lookup_elem(&flow_map, &key);
	if (!val)
		return TC_ACT_OK;

	new_saddr = val->daddr;
	new_sport = val->dport;
	old_saddr = p.ip->saddr;
	old_sport = p.tcp->source;

	l3_csum_off = sizeof(struct ethhdr) + offsetof(struct iphdr, check);
	l4_csum_off = p.l4_off + offsetof(struct tcphdr, check);

	rewrite_addr(skb, l3_csum_off, l4_csum_off, old_saddr, new_saddr);
	rewrite_port(skb, l4_csum_off, old_sport, new_sport);

	bpf_skb_store_bytes(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, saddr),
			    &new_saddr, 4, 0);
	bpf_skb_store_bytes(skb, p.l4_off + offsetof(struct tcphdr, source),
			    &new_sport, 2, 0);

	stat_inc(STAT_EGRESS_PKTS);
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
