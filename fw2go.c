// SPDX-License-Identifier: MIT OR GPL-2.0
/*
 */

#include <linux/module.h>          /* MODULE_* macros, module_init/exit, THIS_MODULE */
#include <linux/kernel.h>          /* pr_info / printk, general kernel helpers       */
#include <linux/init.h>            /* __init / __exit section annotations            */
#include <linux/moduleparam.h>     /* module_param(), so config is externally visible*/
#include <linux/netfilter.h>       /* struct nf_hook_ops, NF_ACCEPT/NF_DROP, NFPROTO_**/
#include <linux/netfilter_ipv4.h>  /* NF_INET_* hook points, NF_IP_PRI_* priorities  */
#include <linux/ip.h>              /* struct iphdr + ip_hdr()                         */
#include <linux/tcp.h>             /* struct tcphdr                                  */
#include <linux/skbuff.h>          /* struct sk_buff, skb_network_header()           */
#include <linux/in.h>              /* IPPROTO_TCP and friends                        */
#include <net/net_namespace.h>     /* init_net -- the network namespace to hook      */

static unsigned short block_port;  /* 0 = observe only; otherwise drop TCP to this port */
module_param(block_port, ushort, 0644);
MODULE_PARM_DESC(block_port,
    "TCP destination port to DROP on local input (0 = drop nothing)");

/*
 * Logging is a COMPILE-TIME switch. Build with `make DEBUG=1` and every log
 * below emits; build the default (DEBUG=0) and the calls compile away to
 * nothing -- the format strings are not placed in the .ko at all, so there is
 * nothing in the shipped binary to read back either.
 *
 * FW2GO_LOG() still delegates to net_ratelimit() so a debug build can't
 * flood the ring buffer, and the level stays info: the default console
 * verbosity (KERN_WARNING+) keeps even a debug build off the console.
 */
#ifdef FW2GO_DEBUG
#define FW2GO_LOG(fmt, ...)                     \
    do {                                        \
        if (net_ratelimit())                    \
            pr_info("fw2go: " fmt, ##__VA_ARGS__); \
    } while (0)
#else
#define FW2GO_LOG(fmt, ...)  do { } while (0)
#endif

static struct nf_hook_ops nfho;

/*
 * The hook callback. Runs for every packet reaching the chosen hook point.
 * Signature for kernels >= 4.13: (void *priv, struct sk_buff *skb,
 * const struct nf_hook_state *state). Return NF_ACCEPT to let the packet
 * continue, NF_DROP to discard it.
 */
static unsigned int fw2go_hook(void *priv,
                              struct sk_buff *skb,
                              const struct nf_hook_state *state)
{
    struct iphdr *iph;
    struct tcphdr *tcph;
    unsigned short dport;

    if (!skb)
        return NF_ACCEPT;

    iph = ip_hdr(skb);
    if (!iph)
        return NF_ACCEPT;

    /* Only inspect TCP here; everything else passes untouched. */
    if (iph->protocol != IPPROTO_TCP)
        return NF_ACCEPT;

    /* Locate the TCP header from the IP header + IHL (in 32-bit words). */
    tcph = (struct tcphdr *)(skb_network_header(skb) + (iph->ihl * 4));
    dport = ntohs(tcph->dest);

    if (block_port && dport == block_port) {
        FW2GO_LOG("DROP TCP %pI4 -> %pI4:%u\n",
                  &iph->saddr, &iph->daddr, dport);
        return NF_DROP;
    }

    if (tcph->syn && !tcph->ack)
        FW2GO_LOG("SYN %pI4 -> %pI4:%u\n", &iph->saddr, &iph->daddr, dport);

    return NF_ACCEPT;
}

/*
 * Registration failure is reported only through the return value: init
 * returns non-zero and the kernel aborts the insmod, so the caller already
 * knows it failed. Nothing is written to the kernel log on any path.
 */
static int __init fw2go_init(void)
{
    int ret;

    nfho.hook     = fw2go_hook;
    nfho.hooknum  = NF_INET_LOCAL_IN;   /* traffic destined to this host */
    nfho.pf       = NFPROTO_IPV4;
    nfho.priority = NF_IP_PRI_FIRST;    /* run early; pick deliberately in real use */

    ret = nf_register_net_hook(&init_net, &nfho);
    if (ret)
        return ret;

    FW2GO_LOG("loaded (block_port=%u) on NF_INET_LOCAL_IN/IPv4\n", block_port);
    return 0;
}

static void __exit fw2go_exit(void)
{
    nf_unregister_net_hook(&init_net, &nfho);
    FW2GO_LOG("unloaded\n");
}

module_init(fw2go_init);
module_exit(fw2go_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("quesadilla");
MODULE_DESCRIPTION("Netfilter LOCAL_IN hook");
MODULE_VERSION("0.1");

/*
 * Pre-4.13 differences, if you ever target an older kernel:
 *  - Register with nf_register_hook(&nfho) (no net namespace argument).
 *  - The hook signature was:
 *      unsigned int (*hook)(const struct nf_hook_ops *ops,
 *                           struct sk_buff *skb,
 *                           const struct nf_hook_state *state);
 *    and even earlier (<4.1) the in/out net_devices were passed directly
 *    instead of via struct nf_hook_state.
 */
