// SPDX-License-Identifier: MIT OR GPL-2.0
/*
 * fw2go_nat - ILLUSTRATIVE in-kernel DNAT via the nf_nat + conntrack core.
 *
 *  - Conntrack must be active (CONFIG_NF_CONNTRACK) and the flow tracked.
 *  - The nf_nat core hooks must already be registered, i.e. some NAT table or
 *    chain must exist. Simplest: `sudo modprobe iptable_nat` (or create any
 *    nft nat chain) BEFORE loading this -- otherwise the mapping is recorded
 *    but never applied to packets.
 *  - The target is loopback, so you STILL need route_localnet=1 on the ingress
 *  - struct nf_nat_range2 and the setup/registration APIs have changed across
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

    /* The access policy: only our one source IP, only tcp/8080. */
    if (iph->saddr != allow_addr || tcph->dest != htons(8080)) {
        FW2GO_LOG("skip: saw %pI4:%u, want %pI4:8080\n",
                  &iph->saddr, ntohs(tcph->dest), &allow_addr);
        return NF_ACCEPT;
    }

    memset(&range, 0, sizeof(range));
    range.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
    range.min_addr.ip = range.max_addr.ip = htonl(0x7f000001);   /* 127.0.0.1  */
    range.min_proto.tcp.port = range.max_proto.tcp.port = htons(8080);

    FW2GO_LOG("DNAT %pI4 -> 127.0.0.1:8080\n", &iph->saddr);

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
    /*
     * One step AHEAD of the nf_nat core (NF_IP_PRI_NAT_DST == -100), and still
     * well behind conntrack (-200). At exactly -100 we run *after* the core
     * hook whenever a nat table is loaded (iptable_nat registers the core at
     * -100 first, and equal priority breaks ties by registration order). The
     * core would then apply an identity mapping to the first packet, which is
     * rewritten unchanged -- the SYN reaches the real port and gets a RST.
     * Ahead of it, the core picks up our mapping on the very first packet.
     */
    nfho.priority = NF_IP_PRI_NAT_DST - 1;

    ret = nf_register_net_hook(&init_net, &nfho);
    if (ret) {
        nf_ct_netns_put(&init_net, NFPROTO_IPV4);
        return ret;
    }

    /* Note: this module only RECORDS the mapping. The nf_nat core hooks, which
     * apply it to packets, are registered by an actual nat table instance --
     * running `iptables -t nat ...` or creating an nft `type nat` chain. That
     * still has to exist, or the mapping is queued and never used. */
    FW2GO_LOG("loaded; still needs an active nat table instance for the "
              "nf_nat core to apply the mapping (route_localnet=1 too)\n");
    return 0;
}

static void __exit fw2go_nat_exit(void)
{
    nf_unregister_net_hook(&init_net, &nfho);
    nf_ct_netns_put(&init_net, NFPROTO_IPV4);
    FW2GO_LOG("unloaded\n");
}

module_init(fw2go_nat_init);
module_exit(fw2go_nat_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("quesadilla");
MODULE_DESCRIPTION("In-kernel DNAT via nf_nat + conntrack");
MODULE_VERSION("0.1");
