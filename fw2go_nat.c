// SPDX-License-Identifier: MIT OR GPL-2.0
/*
 * fw2go_nat - in-kernel DNAT via the nf_nat + conntrack core.
 *
 * Registration uses nf_nat_ipv4_register_fn(), the same path iptable_nat and
 * nft nat chains use. That call does two things a bare nf_register_net_hook()
 * cannot: it registers the nf_nat core hooks for IPv4 (guaranteeing a hook
 * exists to APPLY the mapping, not merely record it), and it chains this
 * callback into the core's per-hooknum lookup list so the mapping is applied
 * to the very packet that set it up. No external nat table needs to exist.
 *
 *  - Conntrack must be tracking (CONFIG_NF_CONNTRACK). The module forces this
 *    itself via nf_ct_netns_get() -- nf_conntrack being loaded is not enough,
 *    its hooks register on demand.
 *  - The target is loopback, so you STILL need route_localnet=1 on the ingress
 *    interface (e.g. net.ipv4.conf.enp2s0.route_localnet=1) or the rewritten
 *    packet is dropped as a martian.
 *  - struct nf_nat_range2 and the setup/registration APIs have changed across
 *    kernel versions; this targets 4.19+.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/moduleparam.h>
#include <linux/inet.h>                   /* in4_pton() to parse the IP param  */
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>         /* NF_IP_PRI_NAT_DST                 */
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/skbuff.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>   /* nf_ct_get, nf_conn, ip_conntrack_info */
#include <net/netfilter/nf_nat.h>         /* nf_nat_setup_info, nf_nat_range2, manip */

static char *allow_ip = "203.0.113.5";
module_param(allow_ip, charp, 0444);
MODULE_PARM_DESC(allow_ip, "Only DNAT connections originating from this source IPv4");

/* Port clients connect to on THIS host. */
static unsigned short port = 8080;
module_param(port, ushort, 0444);
MODULE_PARM_DESC(port, "TCP port on this host to accept and DNAT (default 8080)");

/* Where to deliver it on loopback. 0 means "same as port". */
static unsigned short target_port;
module_param(target_port, ushort, 0444);
MODULE_PARM_DESC(target_port,
                 "Loopback port to deliver to, 127.0.0.1:<target_port> (0 = same as port)");

/*
 * Logging is a COMPILE-TIME switch (same scheme as fw2go.c): `make DEBUG=1`
 * emits, the default build compiles every FW2GO_LOG() away to nothing.
 */
#ifdef FW2GO_DEBUG
#define FW2GO_LOG(fmt, ...)                          \
    do {                                             \
        if (net_ratelimit())                         \
            pr_info("fw2go_nat: " fmt, ##__VA_ARGS__); \
    } while (0)
#else
#define FW2GO_LOG(fmt, ...)  do { } while (0)
#endif

static __be32 allow_addr;                 /* parsed form of allow_ip           */
static struct nf_hook_ops nfho;

static unsigned int fw2go_nat_hook(void *priv, struct sk_buff *skb,
                                  const struct nf_hook_state *state)
{
    struct nf_conn *ct;
    enum ip_conntrack_info ctinfo = 0;
    struct nf_nat_range2 range;
    struct iphdr *iph;
    struct tcphdr *tcph, _tcph;

    iph = ip_hdr(skb);
    ct  = nf_ct_get(skb, &ctinfo);

    /*
     * Trace BEFORE every guard, so the log distinguishes the two failure
     * modes that look identical from outside: "the hook never ran for this
     * packet" (nothing printed) vs. "a guard below bailed" (a skip line).
     * Do not move this below the guards.
     *
     * FW2GO_LOG() is rate limited; `sysctl -w kernel.printk_ratelimit=0`
     * while testing, or unrelated traffic can eat the budget and swallow
     * the very line you are looking for.
     */
    if (!iph) {
        FW2GO_LOG("seen: no IPv4 header\n");
        return NF_ACCEPT;
    }
    FW2GO_LOG("seen: %pI4 -> %pI4 proto=%u ct=%s ctinfo=%d\n",
              &iph->saddr, &iph->daddr, iph->protocol,
              ct ? "yes" : "no", ct ? (int)ctinfo : -1);

    if (!ct) {
        FW2GO_LOG("skip: untracked -- conntrack hooks not registered?\n");
        return NF_ACCEPT;                 /* untracked flow -> leave alone     */
    }

    /* Set the mapping up exactly once, on the first packet of the flow. */
    if (ctinfo != IP_CT_NEW) {
        FW2GO_LOG("skip: ctinfo=%d, not IP_CT_NEW (stale ct? conntrack -D)\n",
                  (int)ctinfo);
        return NF_ACCEPT;
    }

    if (iph->protocol != IPPROTO_TCP) {
        FW2GO_LOG("skip: proto=%u, not TCP\n", iph->protocol);
        return NF_ACCEPT;
    }

    /* skb_header_pointer handles non-linear skbs safely (vs. raw pointer math). */
    tcph = skb_header_pointer(skb, iph->ihl * 4, sizeof(_tcph), &_tcph);
    if (!tcph) {
        FW2GO_LOG("skip: TCP header not in linear data\n");
        return NF_ACCEPT;
    }

    /* The access policy: only our one source IP, only the configured port. */
    if (iph->saddr != allow_addr || tcph->dest != htons(port)) {
        FW2GO_LOG("skip: saw %pI4:%u, want %pI4:%u\n",
                  &iph->saddr, ntohs(tcph->dest), &allow_addr, port);
        return NF_ACCEPT;
    }

    memset(&range, 0, sizeof(range));
    range.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
    range.min_addr.ip = range.max_addr.ip = htonl(0x7f000001);   /* 127.0.0.1  */
    range.min_proto.tcp.port = range.max_proto.tcp.port = htons(target_port);

    FW2GO_LOG("DNAT %pI4:%u -> 127.0.0.1:%u\n",
              &iph->saddr, port, target_port);

    /* Record destination manipulation; the nf_nat core applies AND reverses it. */
    return nf_nat_setup_info(ct, &range, NF_NAT_MANIP_DST);
}

/* Invalid allow_ip is reported only through the return value (-EINVAL aborts
 * the insmod); nothing is written to the kernel log on any path. */
static int __init fw2go_nat_init(void)
{
    int ret;

    if (in4_pton(allow_ip, -1, (u8 *)&allow_addr, -1, NULL) != 1)
        return -EINVAL;

    if (!port)
        return -EINVAL;                    /* nothing to listen for */
    if (!target_port)
        target_port = port;                /* default: deliver to the same port */

    /*
     * Ensure the conntrack hooks exist for IPv4 in init_net, and hold a
     * reference so they stay up while we are loaded. Since 4.19 conntrack
     * registers its hooks on demand -- `modprobe nf_conntrack` alone leaves
     * nf_ct_get() returning NULL, and every packet then silently fails our
     * first guard. This is the same call iptable_nat/nft_ct make; it is
     * refcounted and must be paired with nf_ct_netns_put() on the way out.
     */
    ret = nf_ct_netns_get(&init_net, NFPROTO_IPV4);
    if (ret)
        return ret;

    nfho.hook     = fw2go_nat_hook;
    nfho.hooknum  = NF_INET_PRE_ROUTING;
    nfho.pf       = NFPROTO_IPV4;
    nfho.priority = NF_IP_PRI_NAT_DST;   /* informational only; see below */

    /*
     * We are invoked from *inside* the nf_nat core lookup, so nfho.priority
     * does not order us relative to the core (the core's own priority governs).
     * The core walks its lookup list, calls us, then sees nf_nat_initialized()
     * and applies the mapping via do_nat -> nf_nat_packet -- all on this one
     * packet. The old bare-hook-at-(-101) trick is no longer needed.
     */
    ret = nf_nat_ipv4_register_fn(&init_net, &nfho);
    if (ret) {
        nf_ct_netns_put(&init_net, NFPROTO_IPV4);
        return ret;
    }

    FW2GO_LOG("loaded: DNAT %pI4:%u -> 127.0.0.1:%u "
              "(route_localnet=1 on the ingress iface still required)\n",
              &allow_addr, port, target_port);
    return 0;
}

static void __exit fw2go_nat_exit(void)
{
    nf_nat_ipv4_unregister_fn(&init_net, &nfho);
    nf_ct_netns_put(&init_net, NFPROTO_IPV4);
    FW2GO_LOG("unloaded\n");
}

module_init(fw2go_nat_init);
module_exit(fw2go_nat_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("quesadilla");
MODULE_DESCRIPTION("In-kernel DNAT via nf_nat + conntrack");
MODULE_VERSION("0.1");
