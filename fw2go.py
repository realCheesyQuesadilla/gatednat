#!/usr/bin/env python3
"""fw2go.py - load/unload fw2go_nat.ko and set up what it needs.

Commands:
  start     Prompt for (or take) the source IP, load the module, set
            route_localnet on the ingress interface.
  stop      Unload the module and restore route_localnet.
  status    Show module state, params, nf_nat core hooks and sysctl.
  restart   stop + start with the same options.
  flush     Drop conntrack entries for the configured port.
  logs      Tail fw2go_nat lines out of the kernel ring buffer.

Options (env vars in parens do the same thing):
  -s, --src IP          source IP allowed to connect   (FW2GO_SRC)
  -p, --port N          port clients hit on this host  (FW2GO_PORT, default 8080)
  -t, --target-port N   loopback port to deliver to    (FW2GO_TARGET_PORT, default = --port)
  -i, --iface IFACE     ingress interface              (FW2GO_IFACE, default: autodetect)
  -d, --debug           build with DEBUG=1 and unthrottle printk (FW2GO_DEBUG=1)
  -n, --lines N         lines to show for `logs` (default 30)

Prompts are only used when no option/env is set AND stdin is a terminal; a
non-interactive run needs --src (or FW2GO_SRC).

Examples:
  sudo ./fw2go.py start
  sudo ./fw2go.py start --src 172.16.190.135 --port 8443
  sudo ./fw2go.py start -s 172.16.190.135 -p 8080 -t 9090   # expose 8080, deliver to lo:9090
  sudo ./fw2go.py status
  sudo ./fw2go.py stop
"""

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import textwrap

NAME = "fw2go_nat"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
KO = os.path.join(SCRIPT_DIR, f"{NAME}.ko")
STATE = f"/run/{NAME}.state"
PROC_MODULES = "/proc/modules"
SYS_MOD = f"/sys/module/{NAME}/parameters"


def die(msg):
    print(f"fw2go: {msg}", file=sys.stderr)
    raise SystemExit(1)


def info(msg):
    print(f"fw2go: {msg}", file=sys.stderr)


def require_root():
    if os.geteuid() != 0:
        die("must run as root (use sudo)")


def run(cmd):
    """Run a command, returning the CompletedProcess, or None if it is absent."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        return None


def run_check(cmd):
    res = run(cmd)
    if res is None:
        die(f"command not found: {cmd[0]}")
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        die(f"{' '.join(cmd)} failed: {detail}")
    return res


def sys_read(path):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return None


def sys_write(path, value):
    with open(path, "w") as fh:
        fh.write(str(value))


def module_loaded():
    """True if fw2go_nat is in /proc/modules (i.e. actually loaded)."""
    try:
        with open(PROC_MODULES) as fh:
            for line in fh:
                if line.split(maxsplit=1)[0] == NAME:
                    return True
    except OSError:
        pass
    return False


def load_state():
    try:
        with open(STATE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def save_state(data):
    with open(STATE, "w") as fh:
        json.dump(data, fh, indent=2)


def ask(prompt, default=None):
    """Prompt, but only on a terminal; otherwise just return the default."""
    if not sys.stdin.isatty():
        return default
    suffix = f" [{default}]" if default else ""
    try:
        reply = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return reply or default


def valid_ipv4(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def valid_port(value):
    try:
        return 1 <= int(value) <= 65535
    except (TypeError, ValueError):
        return False


def detect_iface(ipv4):
    """Interface the given source IP is reached over (ip route get)."""
    res = run(["ip", "-4", "route", "get", ipv4])
    if res is None or res.returncode != 0:
        return None
    toks = res.stdout.split()
    for i, tok in enumerate(toks):
        if tok == "dev" and i + 1 < len(toks):
            return toks[i + 1]
    return None


def build_if_needed(debug):
    if os.path.exists(KO):
        return
    info("module not found, building...")
    target = "debug" if debug else "all"
    run_check(["make", "-C", SCRIPT_DIR, target])


def collect_params(args):
    """Resolve src/port/target/iface from args, env, then an interactive prompt."""
    src = args.src or os.environ.get("FW2GO_SRC") or ask("Source IP to accept")
    if not src:
        die("no source IP: pass --src IP or set FW2GO_SRC")
    if not valid_ipv4(src):
        die(f"not an IPv4 address: {src}")

    port = args.port or os.environ.get("FW2GO_PORT") \
        or ask("Port clients hit on this host", "8080")
    if not valid_port(port):
        die(f"bad port: {port}")
    port = int(port)

    target = args.target_port or os.environ.get("FW2GO_TARGET_PORT") \
        or ask("Loopback port to deliver to", str(port))
    if not valid_port(target):
        die(f"bad target port: {target}")
    target = int(target)

    iface = args.iface or os.environ.get("FW2GO_IFACE") or detect_iface(src)
    if not iface:
        die("could not detect ingress interface; pass --iface")
    if not os.path.isdir(f"/proc/sys/net/ipv4/conf/{iface}"):
        die(f"no such interface: {iface}")

    return src, port, target, iface


def cmd_start(args):
    require_root()

    if module_loaded():
        info("already loaded; unloading first")
        run_check(["rmmod", NAME])

    src, port, target, iface = collect_params(args)
    build_if_needed(args.debug)

    # Pull in conntrack/nat if they are modules (no-op when built in).
    run(["modprobe", "nf_conntrack"])
    run(["modprobe", "nf_nat"])

    # route_localnet on the ingress interface, remembering the old value.
    rl_path = f"/proc/sys/net/ipv4/conf/{iface}/route_localnet"
    prev = sys_read(rl_path)
    sys_write(rl_path, "1")

    try:
        run_check(["insmod", KO, f"allow_ip={src}",
                   f"port={port}", f"target_port={target}"])
    except SystemExit:
        # Do not leave the host loosened because the load failed.
        if prev is not None:
            sys_write(rl_path, prev)
        raise

    save_state({"src": src, "port": port, "target_port": target,
                "iface": iface, "prev_route_localnet": prev})

    if args.debug:
        sys_write("/proc/sys/kernel/printk_ratelimit", "0")
        info("debug: printk ratelimit disabled "
             "(restore with: sysctl -w kernel.printk_ratelimit=5)")

    info(f"loaded: accepting {src} on tcp/{port} -> 127.0.0.1:{target}")
    info(f"ingress {iface}, route_localnet=1 (was {prev})")
    cmd_status(args)


def cmd_stop(args):
    require_root()

    if module_loaded():
        run_check(["rmmod", NAME])
        info(f"unloaded {NAME}")
    else:
        info("not loaded")

    state = load_state()
    if state:
        iface = state.get("iface")
        prev = state.get("prev_route_localnet")
        if iface and prev is not None:
            sys_write(f"/proc/sys/net/ipv4/conf/{iface}/route_localnet", prev)
            info(f"restored route_localnet on {iface} to {prev}")
        try:
            os.remove(STATE)
        except OSError:
            pass


def cmd_status(args):
    if module_loaded():
        print("module:     loaded")
        for param in ("allow_ip", "port", "target_port"):
            val = sys_read(f"{SYS_MOD}/{param}")
            if val is not None:
                print(f"{param + ':':<11} {val}")
    else:
        print("module:     not loaded")

    state = load_state()
    if state:
        iface = state.get("iface")
        print(f"ingress:    {iface or '?'}")
        if iface:
            val = sys_read(f"/proc/sys/net/ipv4/conf/{iface}/route_localnet")
            if val is not None:
                print(f"localnet:   {val} (route_localnet)")

    res = run(["nft", "list", "hooks"])
    if res is not None and res.returncode == 0 and "nf_nat_ipv4" in res.stdout:
        print("nf_nat:     core hooks registered")
    else:
        print("nf_nat:     no core hooks (module not loaded?)")


def cmd_flush(args):
    require_root()
    state = load_state() or {}
    port = args.port or os.environ.get("FW2GO_PORT") or state.get("port") or 8080
    if run(["conntrack", "-h"]) is None:
        die("conntrack tool not installed (apt install conntrack)")
    run(["conntrack", "-D", "-p", "tcp", "--dport", str(port)])
    info(f"flushed conntrack entries for tcp/{port}")


def cmd_logs(args):
    res = run(["dmesg"])
    if res is None:
        die("dmesg not available")
    lines = [ln for ln in res.stdout.splitlines()
             if NAME in ln or "fw2go" in ln]
    for ln in lines[-args.lines:]:
        print(ln)


def main():
    _, _, examples = __doc__.partition("Examples:")
    parser = argparse.ArgumentParser(
        prog="fw2go.py",
        description="load/unload fw2go_nat.ko and set up what it needs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(examples).strip(),
    )
    parser.add_argument("command", nargs="?", default=None,
                        choices=["start", "stop", "status", "restart",
                                 "flush", "logs"],
                        help="action to perform")
    parser.add_argument("-s", "--src", help="source IP allowed to connect")
    parser.add_argument("-p", "--port", help="port clients hit on this host")
    parser.add_argument("-t", "--target-port",
                        help="loopback port to deliver to (default: same as --port)")
    parser.add_argument("-i", "--iface", help="ingress interface")
    parser.add_argument("-d", "--debug", action="store_true",
                        help="build with DEBUG=1 and unthrottle printk")
    parser.add_argument("-n", "--lines", type=int, default=30,
                        help="lines to show for `logs` (default 30)")

    args = parser.parse_args()
    if args.command is None:
        parser.print_help()
        return

    {"start": cmd_start,
     "stop": cmd_stop,
     "status": cmd_status,
     "restart": lambda a: (cmd_stop(a), cmd_start(a)),
     "flush": cmd_flush,
     "logs": cmd_logs}[args.command](args)


if __name__ == "__main__":
    main()
