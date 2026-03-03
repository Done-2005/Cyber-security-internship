"""
Personal Firewall Engine
Handles packet sniffing, rule matching, and logging.
"""

import json
import logging
import os
import platform
import subprocess
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional

# ── Optional scapy import ──────────────────────────────────────────────────
try:
    from scapy.all import IP, TCP, UDP, ICMP, sniff, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# ── Constants ──────────────────────────────────────────────────────────────
LOG_FILE = "firewall.log"
RULES_FILE = "rules.json"
MAX_LOG_ENTRIES = 1000


# ── Data models ────────────────────────────────────────────────────────────
@dataclass
class FirewallRule:
    id: int
    name: str
    action: str          # "ALLOW" | "BLOCK"
    direction: str       # "IN" | "OUT" | "BOTH"
    protocol: str        # "TCP" | "UDP" | "ICMP" | "ANY"
    src_ip: str = "*"    # IP or CIDR or "*"
    dst_ip: str = "*"
    src_port: str = "*"  # port, range "80-443", or "*"
    dst_port: str = "*"
    enabled: bool = True
    description: str = ""
    hits: int = 0


@dataclass
class PacketLog:
    timestamp: str
    action: str          # "ALLOWED" | "BLOCKED" | "SUSPICIOUS"
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    rule_name: str
    flags: str = ""
    size: int = 0


# ── Rule helpers ───────────────────────────────────────────────────────────
def _port_matches(port_spec: str, port: int) -> bool:
    if port_spec == "*":
        return True
    if "-" in port_spec:
        lo, hi = port_spec.split("-", 1)
        return int(lo) <= port <= int(hi)
    return int(port_spec) == port


def _ip_matches(ip_spec: str, ip: str) -> bool:
    if ip_spec == "*":
        return True
    if "/" in ip_spec:                       # CIDR – simple prefix check
        try:
            import ipaddress
            return ipaddress.ip_address(ip) in ipaddress.ip_network(ip_spec, strict=False)
        except Exception:
            return False
    return ip_spec == ip


# ── Core engine ────────────────────────────────────────────────────────────
class FirewallEngine:
    def __init__(self):
        self.rules: List[FirewallRule] = []
        self.packet_log: deque = deque(maxlen=MAX_LOG_ENTRIES)
        self.stats = {"total": 0, "allowed": 0, "blocked": 0, "suspicious": 0}
        self.running = False
        self._sniff_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        self._rule_id_counter = 1
        self._lock = threading.Lock()

        # File logger
        logging.basicConfig(
            filename=LOG_FILE,
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
        )
        self.logger = logging.getLogger("firewall")

        self._load_rules()
        if not self.rules:
            self._load_default_rules()

    # ── Rules persistence ──────────────────────────────────────────────────
    def _load_rules(self):
        if os.path.exists(RULES_FILE):
            try:
                with open(RULES_FILE) as f:
                    data = json.load(f)
                self.rules = [FirewallRule(**r) for r in data]
                if self.rules:
                    self._rule_id_counter = max(r.id for r in self.rules) + 1
            except Exception:
                self.rules = []

    def save_rules(self):
        with open(RULES_FILE, "w") as f:
            json.dump([asdict(r) for r in self.rules], f, indent=2)

    def _load_default_rules(self):
        defaults = [
            FirewallRule(1, "Block Telnet",      "BLOCK", "BOTH", "TCP", dst_port="23",   description="Block insecure Telnet"),
            FirewallRule(2, "Block FTP",          "BLOCK", "BOTH", "TCP", dst_port="21",   description="Block plain FTP"),
            FirewallRule(3, "Allow HTTP",         "ALLOW", "BOTH", "TCP", dst_port="80",   description="Allow HTTP traffic"),
            FirewallRule(4, "Allow HTTPS",        "ALLOW", "BOTH", "TCP", dst_port="443",  description="Allow HTTPS traffic"),
            FirewallRule(5, "Allow DNS",          "ALLOW", "BOTH", "UDP", dst_port="53",   description="Allow DNS queries"),
            FirewallRule(6, "Allow SSH",          "ALLOW", "BOTH", "TCP", dst_port="22",   description="Allow SSH"),
            FirewallRule(7, "Block Port Scan",    "BLOCK",  "IN",  "TCP", dst_port="1-1024", description="Block low-port scanning"),
            FirewallRule(8, "Allow ICMP Ping",    "ALLOW", "BOTH", "ICMP",                description="Allow ping"),
        ]
        self.rules = defaults
        self._rule_id_counter = 9
        self.save_rules()

    # ── Rule management ────────────────────────────────────────────────────
    def add_rule(self, **kwargs) -> FirewallRule:
        with self._lock:
            rule = FirewallRule(id=self._rule_id_counter, **kwargs)
            self._rule_id_counter += 1
            self.rules.append(rule)
            self.save_rules()
        return rule

    def remove_rule(self, rule_id: int):
        with self._lock:
            self.rules = [r for r in self.rules if r.id != rule_id]
            self.save_rules()

    def toggle_rule(self, rule_id: int):
        with self._lock:
            for r in self.rules:
                if r.id == rule_id:
                    r.enabled = not r.enabled
            self.save_rules()

    def get_rules(self) -> List[FirewallRule]:
        return list(self.rules)

    # ── Matching ───────────────────────────────────────────────────────────
    def _match_rule(self, rule: FirewallRule, proto: str, src_ip: str,
                    src_port: int, dst_ip: str, dst_port: int, direction: str) -> bool:
        if not rule.enabled:
            return False
        if rule.direction not in (direction, "BOTH"):
            return False
        if rule.protocol != "ANY" and rule.protocol != proto:
            return False
        if not _ip_matches(rule.src_ip, src_ip):
            return False
        if not _ip_matches(rule.dst_ip, dst_ip):
            return False
        if not _port_matches(rule.src_port, src_port):
            return False
        if not _port_matches(rule.dst_port, dst_port):
            return False
        return True

    def evaluate_packet(self, proto: str, src_ip: str, src_port: int,
                        dst_ip: str, dst_port: int, direction: str = "IN",
                        flags: str = "", size: int = 0) -> PacketLog:
        with self._lock:
            matched_rule = None
            for rule in self.rules:
                if self._match_rule(rule, proto, src_ip, src_port, dst_ip, dst_port, direction):
                    rule.hits += 1
                    matched_rule = rule
                    break

        # Determine action
        if matched_rule:
            action = matched_rule.action + "ED"   # ALLOWED / BLOCKED
            rule_name = matched_rule.name
        else:
            action = "ALLOWED"                    # default-allow
            rule_name = "Default Allow"

        # Heuristic: suspicious if blocked or anomalous port range
        if action == "BLOCKED" or (proto == "TCP" and 1 <= dst_port <= 1023 and direction == "IN"):
            if action != "BLOCKED":
                action = "SUSPICIOUS"
            rule_name = matched_rule.name if matched_rule else "Heuristic"

        entry = PacketLog(
            timestamp=datetime.now().strftime("%H:%M:%S"),
            action=action,
            protocol=proto,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            rule_name=rule_name,
            flags=flags,
            size=size,
        )
        with self._lock:
            self.packet_log.appendleft(entry)
            self.stats["total"] += 1
            if action == "ALLOWED":
                self.stats["allowed"] += 1
            elif action == "BLOCKED":
                self.stats["blocked"] += 1
            else:
                self.stats["suspicious"] += 1

        self.logger.info(
            f"{action} {proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} [{rule_name}]"
        )
        for cb in self._callbacks:
            try:
                cb(entry)
            except Exception:
                pass
        return entry

    # ── Scapy packet handler ───────────────────────────────────────────────
    def _process_scapy_packet(self, pkt):
        if not IP in pkt:
            return
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        size = len(pkt)
        proto = "OTHER"
        src_port = dst_port = 0
        flags = ""

        if TCP in pkt:
            proto = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            proto = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        elif ICMP in pkt:
            proto = "ICMP"

        self.evaluate_packet(proto, src_ip, src_port, dst_ip, dst_port,
                             direction="IN", flags=flags, size=size)

    # ── Sniff thread ───────────────────────────────────────────────────────
    def start(self):
        if self.running:
            return
        self.running = True
        if SCAPY_AVAILABLE:
            self._sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
            self._sniff_thread.start()
        else:
            # Simulation mode
            self._sniff_thread = threading.Thread(target=self._simulate_traffic, daemon=True)
            self._sniff_thread.start()

    def stop(self):
        self.running = False

    def _sniff_loop(self):
        try:
            sniff(prn=self._process_scapy_packet, store=False,
                  stop_filter=lambda _: not self.running)
        except Exception as e:
            self.logger.error(f"Sniff error: {e}")
            self._simulate_traffic()   # fall back to simulation

    def _simulate_traffic(self):
        """Generate realistic fake traffic for demo / when scapy unavailable."""
        import random
        scenarios = [
            ("TCP",  "192.168.1.10",  45231, "8.8.8.8",      443,  "IN",  "S",    128),
            ("UDP",  "192.168.1.1",   53,    "192.168.1.100", 53,   "IN",  "",     64),
            ("TCP",  "10.0.0.5",      22,    "192.168.1.100", 22,   "IN",  "S",    64),
            ("TCP",  "185.220.101.5", 55234, "192.168.1.100", 23,   "IN",  "S",    60),
            ("ICMP", "192.168.1.50",  0,     "192.168.1.100", 0,    "IN",  "",     84),
            ("TCP",  "203.0.113.50",  80,    "192.168.1.100", 80,   "IN",  "A",    512),
            ("UDP",  "8.8.4.4",       53,    "192.168.1.100", 1024, "IN",  "",     128),
            ("TCP",  "172.16.0.1",    443,   "192.168.1.100", 443,  "IN",  "SA",   256),
            ("TCP",  "198.51.100.9",  0,     "192.168.1.100", 21,   "IN",  "S",    60),
            ("TCP",  "10.10.10.10",   4444,  "192.168.1.100", 4444, "IN",  "S",    60),
        ]
        while self.running:
            s = random.choice(scenarios)
            self.evaluate_packet(*s)
            time.sleep(random.uniform(0.3, 1.8))

    # ── iptables integration ───────────────────────────────────────────────
    def apply_iptables(self):
        if platform.system() != "Linux":
            return False, "iptables only available on Linux"
        results = []
        for rule in self.rules:
            if not rule.enabled or rule.action != "BLOCK":
                continue
            cmd = ["iptables", "-A", "INPUT" if rule.direction in ("IN","BOTH") else "OUTPUT"]
            if rule.protocol != "ANY":
                cmd += ["-p", rule.protocol.lower()]
            if rule.src_ip != "*":
                cmd += ["-s", rule.src_ip]
            if rule.dst_port != "*":
                cmd += ["--dport", rule.dst_port]
            cmd += ["-j", "DROP"]
            try:
                subprocess.run(cmd, check=True, capture_output=True)
                results.append(f"✓ {rule.name}")
            except subprocess.CalledProcessError as e:
                results.append(f"✗ {rule.name}: {e.stderr.decode()}")
        return True, "\n".join(results) if results else "No BLOCK rules to apply."

    # ── Callbacks ──────────────────────────────────────────────────────────
    def add_callback(self, fn: Callable):
        self._callbacks.append(fn)

    def get_log(self) -> List[PacketLog]:
        return list(self.packet_log)

    def get_stats(self) -> Dict:
        return dict(self.stats)

    def export_log(self, path: str):
        entries = self.get_log()
        with open(path, "w") as f:
            f.write("Timestamp,Action,Protocol,Src IP,Src Port,Dst IP,Dst Port,Rule,Flags,Size\n")
            for e in entries:
                f.write(f"{e.timestamp},{e.action},{e.protocol},{e.src_ip},{e.src_port},"
                        f"{e.dst_ip},{e.dst_port},{e.rule_name},{e.flags},{e.size}\n")
