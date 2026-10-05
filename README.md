# fw2go

An out-of-tree Linux kernel module that DNATs one source IP hitting one port on
this host to a loopback service (`127.0.0.1:<target_port>`).

It registers through `nf_nat_ipv4_register_fn()` — the same path `iptable_nat`
and nft `nat` chains use — so no `nft`/`iptables` NAT table needs to exist.

```
client 172.16.190.135 ──▶ this host 172.16.190.134:8443
                            └─DNAT─▶ 127.0.0.1:8080
```

## Requirements

- Linux 4.19+ (`CONFIG_NF_CONNTRACK`), matching kernel headers installed.
- `nf_nat` and `nf_conntrack` loaded (see the two load methods below).
- `route_localnet=1` on the ingress interface — the target is loopback, so
  without it the rewritten packet is dropped as a martian. This is **not**
  optional and is not something the module can set for you.

Get the headers:

```sh
sudo apt install linux-headers-$(uname -r) build-essential   # Debian/Ubuntu
sudo dnf install kernel-devel-$(uname -r) gcc make           # Fedora/RHEL
```

Confirm the headers match the running kernel — a mismatch is the single most
common cause of a confusing build:

```sh
uname -r
ls -d /lib/modules/$(uname -r)/build
```

## Build

```sh
make                    # hides logging
make DEBUG=1            # debug build: logs to dmesg via pr_info()
```

`make DEBUG=1` is compile-time, not a runtime flag. The release build compiles
the log calls out entirely, so the module emits nothing to `dmesg` and carries
none of the log format strings:

```
warning: the compiler differs from the one used to build the kernel
warning: pahole version differs from the one used to build the kernel
```

## Load : `insmod` after preloading dependencies (recommended)

`insmod` does **not** resolve dependencies, and neither does `modprobe` when
handed a bare path — `modprobe` reads dependencies from `modules.dep`, the
database `depmod` builds, and a loose `.ko` in your home directory is in no
database. Its own `depends=` field is empty too, because MODPOST only fills
that in from modules inside the same build. So a path-based `modprobe` behaves
exactly like `insmod`. Load the dependencies yourself:

```sh
sudo modprobe nf_nat            # nf_nat depends on nf_conntrack; this gets both
sudo sysctl -w net.ipv4.conf.enp2s0.route_localnet=1

sudo insmod fw2go_nat.ko \
    allow_ip=172.16.190.135 \
    port=8443 \
    target_port=8080
```

Verify the dependencies are up before inserting:

```sh
lsmod | grep -E 'nf_nat|nf_conntrack'    # both must be listed
```

Skipping could give the classic load error:

```
modprobe: ERROR: could not insert 'fw2go_nat': Unknown symbol in module
fw2go_nat: Unknown symbol nf_nat_setup_info (err -2)
```

`err -2` is `ENOENT`: the symbol is referenced but no loaded module exports it.
`nf_nat` supplies `nf_nat_setup_info`, `nf_nat_ipv4_register_fn` and
`nf_nat_ipv4_unregister_fn`; `nf_conntrack` supplies `nf_ct_netns_get` and
`nf_ct_netns_put`.

## Parameters

All three are read once, at load time. There is no runtime reconfiguration.

| Parameter | Required | Default | Meaning |
|---|---|---|---|
| `allow_ip` | **yes** | — | Source IPv4 allowed to connect. Load fails if absent or unparseable, so the module can never end up DNATing every source. |
| `port` | no | `8080` | Port clients hit on this host. |
| `target_port` | no | `= port` | Loopback port to deliver to. |

Inspect what took effect:

```sh
cat /sys/module/fw2go_nat/parameters/allow_ip
cat /sys/module/fw2go_nat/parameters/port
cat /sys/module/fw2go_nat/parameters/target_port
modinfo fw2go_nat.ko | grep parm
```

### Common combinations

```sh
# Simplest: same port in and out, one source, default 8080
sudo insmod fw2go_nat.ko allow_ip=172.16.190.135

# Expose 8443, deliver to loopback 8080
sudo insmod fw2go_nat.ko allow_ip=172.16.190.135 port=8443 target_port=8080

# Expose 8080, deliver to a different loopback port
sudo insmod fw2go_nat.ko allow_ip=172.16.190.135 port=8080 target_port=9090

# Non-default interface
sudo insmod fw2go_nat.ko allow_ip=172.16.190.135 port=443 target_port=8443
```

## `route_localnet`

Required whenever the DNAT target is `127.0.0.1`. Without it the packet is
dropped as a martian and the connection resets — it looks exactly like the
module doing nothing.

```sh
# current value
cat /proc/sys/net/ipv4/conf/enp2s0/route_localnet

# set it for the session
sudo sysctl -w net.ipv4.conf.enp2s0.route_localnet=1

# ...or for every interface at once
sudo sysctl -w net.ipv4.conf.all.route_localnet=1
```

Setting it directly under `/proc/sys` is not persistent; it survives until
reboot or until you write it back:

```sh
sudo sysctl -w net.ipv4.conf.enp2s0.route_localnet=0
```

## Verify

```sh
# module is loaded, with the parameters you asked for
lsmod | grep fw2go_nat
cat /sys/module/fw2go_nat/parameters/allow_ip

# the nf_nat core hooks are present for IPv4
nft list hooks | grep -i nf_nat

# from the client, then watch the rewrite happen
curl -v http://172.16.190.134:8443/
sudo tcpdump -ni enp2s0 port 8443
```

With `make DEBUG=1`, the hook traces each packet, including the reason it
skipped one:

```sh
sudo dmesg -w | grep fw2go_nat
```

## Change the settings

The parameters are fixed at load time, so changing the source IP or port means
reloading:

```sh
sudo rmmod fw2go_nat
sudo insmod fw2go_nat.ko allow_ip=172.16.190.135 port=8443 target_port=8080
```

## Unload

```sh
sudo rmmod fw2go_nat
sudo sysctl -w net.ipv4.conf.enp2s0.route_localnet=0
```

## Troubleshooting

**Load fails with `Invalid argument`.** `allow_ip` is missing or not valid
IPv4, or a port is out of range (`1`–`65535`). The module logs nothing on any
failure path, so check the three parameters first.

**Load fails with `unknown symbol` (err -2).** `nf_nat`/`nf_conntrack` aren't
loaded. `modprobe` with a path does **not** fix this — it resolves dependencies
from `depmod`'s database, which a loose `.ko` isn't in. Either
`sudo modprobe nf_nat` first (Option 1), or install the module so `modprobe`
can find the dependency (Option 2).

**Client gets a reset, and nothing rewrites.** In order:

1. `route_localnet=1` on the correct ingress interface? (`ip route get`)
2. Is the source IP exactly what `allow_ip` expects — check the actual client
   address, not the one you assumed.
3. Stale conntrack entry from an earlier attempt: `sudo conntrack -D -p tcp --dport 8443`
4. `rp_filter` is usually fine — this module changes the destination, not the
   source — but `2` (loose) is the safe setting while testing.


## Comparison: doing it with one nft rule instead

If you don't need a loadable module — for example you want the change to be
visible and conventional — a single nft NAT rule does the same job:

```sh
sudo nft -f - <<'EOF'
table ip fw2go {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "enp2s0" ip saddr 172.16.190.135 tcp dport 8443 dnat to 127.0.0.1:8080
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "lo" ip daddr 127.0.0.1 tcp dport 8080 snat to 127.0.0.1
    }
}
EOF
```

## License

Dual MIT / GPL-2.0. GPL-2.0 is required to link against the `EXPORT_SYMBOL_GPL`
nf_nat registration symbols; see `LICENSE`.
