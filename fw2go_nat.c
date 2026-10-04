// SPDX-License-Identifier: GPL-2.0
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

static __be32 allow_addr;                 /* parsed form of allow_ip           */
static struct nf_hook_ops nfho;

static unsigned int fw2go_nat_hook(void *priv, struct sk_buff *skb,
                                  const struct nf_hook_state *state)
{
    struct nf_conn *ct;
    enum ip_conntrack_info ctinfo;
    struct nf_nat_range2 range;
    struct iphdr *iph;
    struct tcphdr *tcph, _tcph;

    ct = nf_ct_get(skb, &ctinfo);
    if (!ct)
        return NF_ACCEPT;                 /* untracked flow -> leave alone     */

    /* Set the mapping up exactly once, on the first packet of the flow. */
    if (ctinfo != IP_CT_NEW)
        return NF_ACCEPT;

    iph = ip_hdr(skb);
    if (!iph || iph->protocol != IPPROTO_TCP)
        return NF_ACCEPT;

    /* skb_header_pointer handles non-linear skbs safely (vs. raw pointer math). */
    tcph = skb_header_pointer(skb, iph->ihl * 4, sizeof(_tcph), &_tcph);
    if (!tcph)
        return NF_ACCEPT;

    /* The access policy: only our one source IP, only tcp/8080. */
    if (iph->saddr != allow_addr || tcph->dest != htons(8080))
        return NF_ACCEPT;

    memset(&range, 0, sizeof(range));
    range.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
    range.min_addr.ip = range.max_addr.ip = htonl(0x7f000001);   /* 127.0.0.1  */
    range.min_proto.tcp.port = range.max_proto.tcp.port = htons(8080);

    net_info_ratelimited("fw2go_nat: DNAT %pI4 -> 127.0.0.1:8080\n", &iph->saddr);

    /* Record destination manipulation; the nf_nat core applies AND reverses it. */
    return nf_nat_setup_info(ct, &range, NF_NAT_MANIP_DST);
}

static int __init fw2go_nat_init(void)
{
    if (in4_pton(allow_ip, -1, (u8 *)&allow_addr, -1, NULL) != 1) {
        pr_err("fw2go_nat: invalid allow_ip '%s'\n", allow_ip);
        return -EINVAL;
    }

    nfho.hook     = fw2go_nat_hook;
    nfho.hooknum  = NF_INET_PRE_ROUTING;
    nfho.pf       = NFPROTO_IPV4;
    nfho.priority = NF_IP_PRI_NAT_DST;    /* -100: the destination-NAT slot    */

    pr_info("fw2go_nat: loaded; DNAT tcp/8080 from %pI4 to 127.0.0.1:8080\n",
            &allow_addr);
    pr_info("fw2go_nat: REQUIRES conntrack + an active NAT table "
            "(e.g. `modprobe iptable_nat`) and route_localnet=1\n");
    return nf_register_net_hook(&init_net, &nfho);
}

static void __exit fw2go_nat_exit(void)
{
    nf_unregister_net_hook(&init_net, &nfho);
    pr_info("fw2go_nat: unloaded\n");
}

module_init(fw2go_nat_init);
module_exit(fw2go_nat_exit);

MODULE_LICENSE("MIT");
MODULE_AUTHOR("quesadilla");
MODULE_DESCRIPTION("In-kernel DNAT via nf_nat + conntrack");
MODULE_VERSION("0.1");
