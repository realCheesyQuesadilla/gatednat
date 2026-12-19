# gatednat

Source-gated, in-kernel DNAT to a loopback (or arbitrary) target, implemented
against the `nf_nat` lookup API and conntrack. No userspace process, no
listening socket, and no iptables/nftables rule.

```text
client:port ──► PRE_ROUTING ──► nf_nat lookup list ──► DNAT target:target_port
                       │                    (gatednat hook + nf_nat core)
                       └─ conntrack owns the mapping; replies are reverse-NATed
```

## Build

```sh
sudo apt install build-essential linux-headers-$(uname -r)
make                 # quiet build
make DEBUG=1         # verbose GATEDNAT_LOG() build
```

## Load / unload

```sh
sudo modprobe nf_nat                 # insmod does not resolve dependencies
sudo insmod gatednat.ko allow_ip=172.16.190.135 port=8443 target_port=8080
sudo sysctl -w net.ipv4.conf.enp2s0.route_localnet=1

# ... use it ...

sudo rmmod gatednat
sudo sysctl -w net.ipv4.conf.enp2s0.route_localnet=0
```

`route_localnet=1` is required on the ingress interface whenever the target is
a loopback address: a loopback destination arriving on a non-`lo` device is
otherwise treated as martian. The module does not change sysctls itself.

## Parameters

All parameters are read once at load time and exposed root-only under
`/sys/module/gatednat/parameters/`.

| Param | Default | Meaning |
|---|---|---|
| `allow_ip` | **required** | Source CIDR, `a.b.c.d` or `a.b.c.d/len`. `/0` is rejected. |
| `port` | `8080` | Port clients connect to on this host. |
| `target_ip` | `127.0.0.1` | Address to deliver to. |
| `target_port` | `= port` | Port to deliver to. |
| `ifname` | any | Only accept on this ingress interface. |
| `sport` | any | Only accept this client source port. |
| `proto` | `tcp` | `tcp` or `udp`. |
| `nat_priority` | `NF_IP_PRI_NAT_DST` (-100) | Ordering within the nf_nat lookup list (not vs. the core hook). |
| `flush_on_load` | `1` | Delete matching confirmed conntracks at load. |
| `flush_on_exit` | `1` | Delete matching confirmed conntracks at unload. |

## Why flushing exists

The translation is stored in the conntrack entry, not in a module data
structure. Two consequences:

* A flow that was established **before** `insmod` is not `IP_CT_NEW`, so the
  hook would never see it. `flush_on_load` removes matching entries so the
  next SYN/flow is redirected.
* After `rmmod`, existing translated flows keep their NAT until the conntrack
  times out (the default established-TCP timeout is measured in days).
  `flush_on_exit` tears them down.

Flush matching uses the original source CIDR, the destination port, and the
reply tuple's target address/port. With `ifname` set, the conntrack entry does
not record the ingress interface, so a matching flow that arrived elsewhere can
also be deleted; disable the flush parameters if that matters.

## Security model / caveats

* The allowlist is source-IP based and spoofable. For TCP the handshake is the
  real gate; for UDP there is no handshake, so `proto=udp` lets anyone who can
  spoof `allow_ip` inject one-way datagrams into the target. Use `ifname`,
  `sport`, or a non-obvious port if that matters.
* Loading an out-of-tree module taints the kernel and is visible in `dmesg`,
  `lsmod`/`/proc/modules`, `/sys/module/gatednat/`, and audit records for
  `finit_module`. Secure Boot / `module_sig_force` may refuse the load.
* Registered in the initial network namespace only; traffic in other netns is
  not redirected.
* Nothing survives a reboot. Making it persistent (`modules-load.d`, initramfs)
  is a disk artifact and a much larger forensic footprint.
* `conntrack -L` shows the DNAT'd flows even though no firewall rule exists,
  and `route_localnet=1` is itself a configuration tell. `flush_on_exit`
  removes the conntrack evidence but not the load-time artifacts.
* Use only on systems you are authorized to test.

## Kernel compatibility

Written against the 7.0.0-43 headers. Two spots are version-sensitive:

* `IP_OFFSET` moved between `<uapi/linux/ip.h>` and `<net/ip.h>`; the module
  carries a fallback definition.
* `nf_ct_iterate_cleanup_net()` takes `struct nf_ct_iter_data *` on current
  kernels; older kernels take `(iter, data, portid, report)`. Adjust
  `gatednat_flush_ct()` if building against an older tree.
