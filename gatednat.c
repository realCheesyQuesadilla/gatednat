// SPDX-License-Identifier: MIT OR GPL-2.0
/*
 * gatednat - in-kernel DNAT via the nf_nat + conntrack core.
 *
 * Redirects new flows from an allowlisted source network to a target
 * address/port (default 127.0.0.1) by joining the nf_nat lookup list.
 *
 * Usage -- everything is set on the insmod line, no wrapper needed:
 *
 *   sudo modprobe nf_nat                # insmod does NOT pull dependencies;
 *                                       # load nf_nat/nf_conntrack first
 *   sudo insmod gatednat.ko allow_ip=172.16.190.135 port=8443 target_port=8080
 *   sudo sysctl -w net.ipv4.conf.enp2s0.route_localnet=1   # required: target is lo
 *   ...
 *   sudo rmmod gatednat
 *   sudo sysctl -w net.ipv4.conf.enp2s0.route_localnet=0
 *
 * Params (read once at load time; sysfs nodes are root-only):
 *   allow_ip     source CIDR allowed to connect, a.b.c.d[/len]   (REQUIRED)
 *   port         port clients hit on this host                   (default 8080)
 *   target_ip    address to deliver to                           (default 127.0.0.1)
 *   target_port  port to deliver to                              (default: = port)
 *   ifname       only accept on this ingress interface           (default: any)
 *   sport        only accept this client source port             (default: any)
 *   proto        tcp (default) or udp
 *   nat_priority order within the nf_nat lookup list             (default NF_IP_PRI_NAT_DST)
 *   flush_on_load  delete matching conntracks at load            (default 1)
 *   flush_on_exit  delete matching conntracks at unload          (default 1)
 *
 * Authorized testing only.
 *
 * Operational notes:
 *  - route_localnet=1 is required on the ingress interface when target_ip
 *    is a loopback address; the module deliberately does not set it.
 *  - The source-IP allowlist is spoofable. TCP relies on the handshake to
 *    keep others out. UDP has no handshake: anyone who can spoof allow_ip
 *    can inject one-way datagrams into the target service, so only enable
 *    proto=udp on networks where that risk is acceptable.
 *  - flush_on_load deletes pre-existing conntracks that match this rule's
 *    fingerprint, otherwise a flow established before insmod would never
 *    be seen as IP_CT_NEW. flush_on_exit prevents translated flows from
 *    outliving rmmod (the mapping lives in the conntrack entry).
 *  - init_net only; other network namespaces are not redirected.
 */

/* Keep log prefixes in sync with the module name from the Makefile. */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/moduleparam.h>
#include <linux/inet.h>			/* in4_pton() */
#include <linux/kstrtox.h>		/* kstrtouint() */
#include <linux/string.h>		/* strscpy(), strchr(), memcpy() */
#include <linux/net.h>			/* net_ratelimit() */
#include <linux/netdevice.h>		/* dev_get_by_name(), dev_put() */
#include <linux/in.h>			/* ipv4_is_*(), IPPROTO_* */
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>	/* NF_IP_PRI_NAT_DST */
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/skbuff.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>	/* nf_ct_get, nf_conn, tuples */
#include <net/netfilter/nf_nat.h>	/* nf_nat_setup_info, nf_nat_range2 */

/*
 * IP_OFFSET lives in <net/ip.h> on current kernels and in <uapi/linux/ip.h>
 * on older ones.  Keep the module self-contained rather than pulling in the
 * whole IPv4 stack header.
 */
#ifndef IP_OFFSET
#define IP_OFFSET	0x1FFF
#endif

/* Required: insmod passes allow_ip=<src>; empty means "not set" and load fails. */
static char *allow_ip;
module_param(allow_ip, charp, 0400);
MODULE_PARM_DESC(allow_ip, "Source CIDR allowed to connect (a.b.c.d[/len], required)");

/* Port clients connect to on THIS host. */
static unsigned short port = 8080;
module_param(port, ushort, 0400);
MODULE_PARM_DESC(port, "Port clients connect to on this host");

/* Where to deliver it. 0 means "same as port". */
static unsigned short target_port;
module_param(target_port, ushort, 0400);
MODULE_PARM_DESC(target_port, "Port to deliver to (default: same as port)");

/* Destination address; loopback by default. */
static char *target_ip = "127.0.0.1";
module_param(target_ip, charp, 0400);
MODULE_PARM_DESC(target_ip, "Address to deliver to (default 127.0.0.1)");

/* Optional ingress interface filter, by name. */
static char *ifname;
module_param(ifname, charp, 0400);
MODULE_PARM_DESC(ifname, "Only accept on this ingress interface");

/* Optional client source port filter; 0 means any. */
static unsigned short sport;
module_param(sport, ushort, 0400);
MODULE_PARM_DESC(sport, "Only accept this client source port (default: any)");

/* tcp or udp. */
static char *proto = "tcp";
module_param(proto, charp, 0400);
MODULE_PARM_DESC(proto, "Transport protocol: tcp (default) or udp");

/*
 * Ordering inside the per-hook nf_nat lookup list.  This does NOT order us
 * against the nf_nat core hook (we run from inside it); it orders us against
 * other nat lookup hooks such as nftables nat chains at the same hook point.
 * Lower runs first; at equal priority, insertion order decides.
 */
static int nat_priority = NF_IP_PRI_NAT_DST;
module_param(nat_priority, int, 0400);
MODULE_PARM_DESC(nat_priority, "Ordering within the nf_nat lookup list");

static bool flush_on_load = true;
module_param(flush_on_load, bool, 0400);
MODULE_PARM_DESC(flush_on_load, "Delete matching conntracks at load");

static bool flush_on_exit = true;
module_param(flush_on_exit, bool, 0400);
MODULE_PARM_DESC(flush_on_exit, "Delete matching conntracks at unload");

/*
 * Logging is a COMPILE-TIME switch: `make DEBUG=1` emits, the default build
 * compiles every GATEDNAT_LOG() away to nothing.  pr_fmt() supplies the
 * "gatednat: " prefix, so the messages track the module name automatically.
 */
#ifdef GATEDNAT_DEBUG
#define GATEDNAT_LOG(fmt, ...)				\
	do {						\
		if (net_ratelimit())			\
			pr_info(fmt, ##__VA_ARGS__);	\
	} while (0)
#else
#define GATEDNAT_LOG(fmt, ...)	no_printk(fmt, ##__VA_ARGS__)
#endif

static __be32 allow_addr;
static __be32 allow_mask;
static unsigned int allow_bits;
static __be32 target_addr;
static int ingress_ifindex = -1;	/* -1: any interface */
static u8 proto_num = IPPROTO_TCP;
static bool is_udp;
static struct nf_hook_ops nfho;

/*
 * Parse "a.b.c.d" or "a.b.c.d/len".  in4_pton() writes the address in
 * network byte order, so the result can be compared against iph->saddr
 * after applying allow_mask.
 */
static int gatednat_parse_cidr(const char *s, __be32 *addr, __be32 *mask,
			    unsigned int *prefix)
{
	char buf[32];
	char *slash;
	unsigned int bits = 32;
	u8 a[4];

	if (!s || !*s || strlen(s) >= sizeof(buf))
		return -EINVAL;

	strscpy(buf, s, sizeof(buf));
	slash = strchr(buf, '/');
	if (slash) {
		*slash = '\0';
		if (kstrtouint(slash + 1, 10, &bits) || bits > 32)
			return -EINVAL;
	}

	if (in4_pton(buf, -1, a, -1, NULL) != 1)
		return -EINVAL;

	memcpy(addr, a, 4);
	*mask = htonl(bits ? (~0U << (32 - bits)) : 0);
	*prefix = bits;
	return 0;
}

static int gatednat_parse_params(void)
{
	int ret;

	/* No default: with no allow_ip the module would DNAT every source, so
	 * refuse to load rather than accept traffic that was not asked for.
	 */
	if (!allow_ip || !*allow_ip)
		return -EINVAL;

	ret = gatednat_parse_cidr(allow_ip, &allow_addr, &allow_mask,
			       &allow_bits);
	if (ret)
		return ret;

	/* Fail closed: /0 is "the whole Internet", and none of these can be a
	 * legitimate remote source.
	 */
	if (!allow_mask) {
		pr_err("allow_ip=/0 would match every source\n");
		return -EINVAL;
	}
	if (ipv4_is_zeronet(allow_addr) || ipv4_is_multicast(allow_addr) ||
	    ipv4_is_lbcast(allow_addr) || ipv4_is_loopback(allow_addr)) {
		pr_err("allow_ip is not a valid remote source\n");
		return -EINVAL;
	}

	if (!target_ip ||
	    in4_pton(target_ip, -1, (u8 *)&target_addr, -1, NULL) != 1)
		return -EINVAL;
	if (ipv4_is_zeronet(target_addr) || ipv4_is_multicast(target_addr) ||
	    ipv4_is_lbcast(target_addr))
		return -EINVAL;

	if (!port)
		return -EINVAL;			/* nothing to listen for */
	if (!target_port)
		target_port = port;		/* default: same port */

	if (ifname && *ifname) {
		struct net_device *dev = dev_get_by_name(&init_net, ifname);

		if (!dev) {
			pr_err("no such interface: %s\n", ifname);
			return -ENODEV;
		}
		ingress_ifindex = dev->ifindex;
		dev_put(dev);
	}

	if (!strcmp(proto, "tcp")) {
		proto_num = IPPROTO_TCP;
		is_udp = false;
	} else if (!strcmp(proto, "udp")) {
		proto_num = IPPROTO_UDP;
		is_udp = true;
	} else {
		pr_err("proto must be tcp or udp\n");
		return -EINVAL;
	}

	return 0;
}

/*
 * Delete confirmed conntracks that carry this rule's fingerprint.  Needed in
 * both directions: before load, an established flow is never IP_CT_NEW, so it
 * would bypass the redirect; after unload, the translation lives in the ct and
 * would otherwise survive until the conntrack times out (days for TCP).
 *
 * Runs under nf_conntrack_mutex (may sleep), from module init/exit only.
 * Returns true to delete.
 */
static int gatednat_ct_match(struct nf_conn *ct, void *data)
{
	const struct nf_conntrack_tuple *o, *r;

	(void)data;

	if (!nf_ct_is_confirmed(ct))
		return 0;

	o = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	r = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;

	if (o->dst.protonum != proto_num ||
	    o->dst.u.all != htons(port) ||
	    (o->src.u3.ip & allow_mask) != (allow_addr & allow_mask))
		return 0;
	if (sport && o->src.u.all != htons(sport))
		return 0;

	/* For a flow this module translated, the reply source is the target. */
	return r->src.u3.ip == target_addr &&
	       r->src.u.all == htons(target_port);
}

static void gatednat_flush_ct(void)
{
	struct nf_ct_iter_data it = { .net = &init_net };

	nf_ct_iterate_cleanup_net(gatednat_ct_match, &it);
}

static unsigned int gatednat_hook(void *priv, struct sk_buff *skb,
			       const struct nf_hook_state *state)
{
	struct nf_conn *ct;
	enum ip_conntrack_info ctinfo = 0;
	struct nf_nat_range2 range;
	struct iphdr *iph;
	__be16 dport, sport_be;

	(void)priv;

	if (ingress_ifindex >= 0 &&
	    (!state->in || state->in->ifindex != ingress_ifindex)) {
		GATEDNAT_LOG("skip: ingress %s != %s\n",
			  state->in ? state->in->name : "(none)", ifname);
		return NF_ACCEPT;
	}

	iph = ip_hdr(skb);

	/* ip_hdr() is always valid in a netfilter hook, but a malformed
	 * header must not be parsed as TCP/UDP.
	 */
	if (iph->version != 4 || iph->ihl < 5) {
		GATEDNAT_LOG("skip: bad IPv4 header (version=%u ihl=%u)\n",
			  iph->version, iph->ihl);
		return NF_ACCEPT;
	}
	if (iph->frag_off & htons(IP_OFFSET)) {
		GATEDNAT_LOG("skip: non-first fragment\n");
		return NF_ACCEPT;
	}
	if (iph->protocol != proto_num) {
		GATEDNAT_LOG("skip: proto=%u, want %u\n", iph->protocol, proto_num);
		return NF_ACCEPT;
	}
	if ((iph->saddr & allow_mask) != (allow_addr & allow_mask)) {
		GATEDNAT_LOG("skip: %pI4 not in allowlist\n", &iph->saddr);
		return NF_ACCEPT;
	}

	/* skb_header_pointer handles non-linear skbs safely. */
	if (is_udp) {
		struct udphdr _udph, *udph;

		udph = skb_header_pointer(skb, iph->ihl * 4, sizeof(_udph),
					  &_udph);
		if (!udph) {
			GATEDNAT_LOG("skip: UDP header not in linear data\n");
			return NF_ACCEPT;
		}
		dport = udph->dest;
		sport_be = udph->source;
	} else {
		struct tcphdr _tcph, *tcph;

		tcph = skb_header_pointer(skb, iph->ihl * 4, sizeof(_tcph),
					  &_tcph);
		if (!tcph) {
			GATEDNAT_LOG("skip: TCP header not in linear data\n");
			return NF_ACCEPT;
		}
		dport = tcph->dest;
		sport_be = tcph->source;
	}

	if (dport != htons(port) ||
	    (sport && sport_be != htons(sport))) {
		GATEDNAT_LOG("skip: %pI4:%u, want %pI4:%u\n",
			  &iph->saddr, ntohs(dport), &allow_addr, port);
		return NF_ACCEPT;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || ctinfo != IP_CT_NEW) {
		GATEDNAT_LOG("skip: ctinfo=%d, not IP_CT_NEW\n", (int)ctinfo);
		return NF_ACCEPT;
	}

	/*
	 * The nat core checks this before invoking lookup hooks, so this is
	 * belt-and-braces: nf_nat_setup_info() WARNs and returns NF_DROP if
	 * the destination manipulation was already installed on this ct.
	 */
	if (nf_nat_initialized(ct, NF_NAT_MANIP_DST)) {
		GATEDNAT_LOG("skip: DST NAT already initialized\n");
		return NF_ACCEPT;
	}

	memset(&range, 0, sizeof(range));
	range.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
	range.min_addr.ip = range.max_addr.ip = target_addr;
	if (is_udp)
		range.min_proto.udp.port = range.max_proto.udp.port =
			htons(target_port);
	else
		range.min_proto.tcp.port = range.max_proto.tcp.port =
			htons(target_port);

	GATEDNAT_LOG("DNAT %pI4:%u -> %pI4:%u (%s, in=%s)\n",
		  &iph->saddr, port, &target_addr, target_port,
		  is_udp ? "udp" : "tcp", state->in ? state->in->name : "?");

	/* Record destination manipulation; the nf_nat core applies AND reverses
	 * it, and rewrites the ct's reply tuple.
	 */
	if (nf_nat_setup_info(ct, &range, NF_NAT_MANIP_DST) == NF_DROP)
		return NF_DROP;
	return NF_ACCEPT;
}

static int __init gatednat_init(void)
{
	int ret;

	ret = gatednat_parse_params();
	if (ret)
		return ret;

	ret = nf_ct_netns_get(&init_net, NFPROTO_IPV4);
	if (ret)
		return ret;

	nfho.hook     = gatednat_hook;
	nfho.hooknum  = NF_INET_PRE_ROUTING;
	nfho.pf       = NFPROTO_IPV4;
	nfho.priority = nat_priority;

	/*
	 * Registering through the nf_nat lookup API (rather than a plain
	 * nf_register_net_hook()) guarantees that the nat core invokes us
	 * before it applies its null binding, and applies the mapping in the
	 * same packet via do_nat -> nf_nat_packet.
	 */
	ret = nf_nat_ipv4_register_fn(&init_net, &nfho);
	if (ret)
		goto err_put;

	/* Make pre-existing flows eligible for the redirect. */
	if (flush_on_load)
		gatednat_flush_ct();

	GATEDNAT_LOG("loaded: DNAT %pI4/%u:%u -> %pI4:%u (%s, in=%s)\n",
		  &allow_addr, allow_bits, port, &target_addr, target_port,
		  is_udp ? "udp" : "tcp", ifname ? ifname : "any");
	return 0;

err_put:
	nf_ct_netns_put(&init_net, NFPROTO_IPV4);
	return ret;
}

static void __exit gatednat_exit(void)
{
	nf_nat_ipv4_unregister_fn(&init_net, &nfho);

	/* The ct owns the translation, so tear matching flows down explicitly. */
	if (flush_on_exit)
		gatednat_flush_ct();

	nf_ct_netns_put(&init_net, NFPROTO_IPV4);
	GATEDNAT_LOG("unloaded\n");
}

module_init(gatednat_init);
module_exit(gatednat_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("quesadilla");
MODULE_DESCRIPTION("Source-gated in-kernel DNAT via nf_nat");
MODULE_VERSION("0.2");
MODULE_SOFTDEP("pre: nf_nat");
