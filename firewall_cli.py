#!/usr/bin/env python3
"""
Personal Firewall — CLI Interface
Run without a display. Ctrl-C to stop.
"""

import sys
import time
import threading
import argparse
from datetime import datetime

from firewall_engine import FirewallEngine, SCAPY_AVAILABLE

# ANSI colours
R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"
B = "\033[94m"; C = "\033[96m"; W = "\033[97m"; DIM = "\033[2m"; X = "\033[0m"

BANNER = f"""{C}
╔══════════════════════════════════════════════════════╗
║  🛡  P y F i r e w a l l   —   Personal Firewall    ║
║     Python · Scapy · iptables · Rule Engine          ║
╚══════════════════════════════════════════════════════╝{X}
"""

def action_fmt(action):
    if "BLOCK"     in action: return f"{R}{action:<11}{X}"
    if "SUSPICIOUS"in action: return f"{Y}{action:<11}{X}"
    return f"{G}{action:<11}{X}"

def print_packet(entry):
    ts = f"{DIM}{entry.timestamp}{X}"
    proto = f"{C}{entry.protocol:<5}{X}"
    src  = f"{entry.src_ip}:{entry.src_port}"
    dst  = f"{entry.dst_ip}:{entry.dst_port}"
    rule = f"{DIM}[{entry.rule_name}]{X}"
    print(f"  {ts}  {action_fmt(entry.action)}  {proto}  {src:<22} → {dst:<22}  {rule}")


def cmd_monitor(engine, args):
    """Live packet monitoring."""
    print(f"\n{W}[*] Starting packet monitor...{X}")
    print(f"    Mode: {'LIVE (scapy)' if SCAPY_AVAILABLE else 'SIMULATION'}\n")
    print(f"  {'Time':<9}  {'Action':<11}  {'Proto':<5}  {'Src':<22}   {'Dst':<22}  Rule")
    print("  " + "─"*100)

    engine.add_callback(print_packet)
    engine.start()

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        engine.stop()
        print(f"\n{Y}[!] Stopped.{X}")


def cmd_rules(engine, args):
    """List current rules."""
    rules = engine.get_rules()
    print(f"\n{W}  {'ID':<4} {'Name':<22} {'Action':<7} {'Dir':<5} {'Proto':<6} {'Src IP':<16} {'Dst Port':<10} {'En':<3} {'Hits'}{X}")
    print("  " + "─"*85)
    for r in rules:
        status = f"{G}✓{X}" if r.enabled else f"{R}✗{X}"
        action = f"{R}{r.action}{X}" if r.action=="BLOCK" else f"{G}{r.action}{X}"
        print(f"  {r.id:<4} {r.name:<22} {r.action:<7} {r.direction:<5} {r.protocol:<6} "
              f"{r.src_ip:<16} {r.dst_port:<10} {r.enabled!s:<3} {r.hits}")


def cmd_add(engine, args):
    """Add a rule interactively or via flags."""
    if args.ip:
        rule = engine.add_rule(
            name=f"Block {args.ip}",
            action="BLOCK", direction="BOTH", protocol="ANY",
            src_ip=args.ip, description="CLI quick-block",
        )
        print(f"{G}[+] Added rule #{rule.id}: Block {args.ip}{X}")
    elif args.port:
        rule = engine.add_rule(
            name=f"Block port {args.port}",
            action="BLOCK", direction="BOTH", protocol=args.proto or "TCP",
            dst_port=str(args.port), description="CLI port-block",
        )
        print(f"{G}[+] Added rule #{rule.id}: Block port {args.port}{X}")
    else:
        print(f"{Y}Use --ip <IP> or --port <PORT> [--proto TCP/UDP/ANY]{X}")


def cmd_delete(engine, args):
    if args.id is None:
        print(f"{R}[!] Specify rule ID with --id{X}")
        return
    engine.remove_rule(args.id)
    print(f"{G}[+] Rule #{args.id} deleted.{X}")


def cmd_stats(engine, args):
    stats = engine.get_stats()
    print(f"\n{W}  Firewall Statistics{X}")
    print(f"  Total packets : {W}{stats['total']}{X}")
    print(f"  Allowed       : {G}{stats['allowed']}{X}")
    print(f"  Blocked       : {R}{stats['blocked']}{X}")
    print(f"  Suspicious    : {Y}{stats['suspicious']}{X}\n")


def cmd_export(engine, args):
    path = args.output or f"firewall_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    # run briefly to capture some packets
    print(f"{W}[*] Collecting packets for 5 seconds...{X}")
    engine.start()
    time.sleep(5)
    engine.stop()
    engine.export_log(path)
    print(f"{G}[+] Log exported to: {path}{X}")


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(prog="pyfirewall", description="Personal Firewall CLI")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("monitor",   help="Live packet monitoring (Ctrl-C to stop)")
    sub.add_parser("rules",     help="List all firewall rules")
    sub.add_parser("stats",     help="Show packet statistics")

    p_add = sub.add_parser("add", help="Add a quick rule")
    p_add.add_argument("--ip",    help="IP to block")
    p_add.add_argument("--port",  type=int, help="Port to block")
    p_add.add_argument("--proto", default="TCP", help="Protocol (TCP/UDP/ANY)")

    p_del = sub.add_parser("delete", help="Delete a rule by ID")
    p_del.add_argument("--id", type=int, help="Rule ID to delete")

    p_exp = sub.add_parser("export", help="Export packet log to CSV")
    p_exp.add_argument("--output", help="Output CSV file path")

    args = parser.parse_args()
    engine = FirewallEngine()

    dispatch = {
        "monitor": cmd_monitor,
        "rules":   cmd_rules,
        "add":     cmd_add,
        "delete":  cmd_delete,
        "stats":   cmd_stats,
        "export":  cmd_export,
    }

    if args.cmd in dispatch:
        dispatch[args.cmd](engine, args)
    else:
        parser.print_help()
        print(f"\n{W}Quick start:{X}")
        print(f"  python firewall_cli.py monitor      {DIM}# live monitor{X}")
        print(f"  python firewall_cli.py rules         {DIM}# list rules{X}")
        print(f"  python firewall_cli.py add --ip 1.2.3.4")
        print(f"  python firewall_cli.py add --port 23 --proto TCP")
        print(f"  python firewall_cli.py delete --id 3")
        print(f"  python firewall_cli.py stats")
        print(f"  python firewall_cli.py export --output log.csv\n")


if __name__ == "__main__":
    main()
