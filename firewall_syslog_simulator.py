#!/usr/bin/env python3
"""
Router/Firewall Syslog Simulator
Simulates a router/firewall device generating syslog messages for network security events
"""

import time
import random
import socket
import json
from datetime import datetime

class RouterFirewallSyslogSimulator:
    def __init__(self, device_name="FW-Router-001", device_ip="10.0.0.1"):
        self.device_name = device_name
        self.device_ip = device_ip
        self.facility = 4  # security/authorization messages
        
        # Syslog severity levels
        self.EMERGENCY = 0
        self.ALERT = 1
        self.CRITICAL = 2
        self.ERROR = 3
        self.WARNING = 4
        self.NOTICE = 5
        self.INFO = 6
        self.DEBUG = 7
        
        # Router/Firewall event types
        self.event_types = [
            {"type": "traffic_allowed", "severity": self.INFO, "weight": 35},
            {"type": "traffic_blocked", "severity": self.NOTICE, "weight": 25},
            {"type": "port_scan_detected", "severity": self.WARNING, "weight": 8},
            {"type": "ddos_attempt", "severity": self.ALERT, "weight": 3},
            {"type": "intrusion_attempt", "severity": self.CRITICAL, "weight": 4},
            {"type": "vpn_connection", "severity": self.INFO, "weight": 6},
            {"type": "vpn_disconnection", "severity": self.NOTICE, "weight": 4},
            {"type": "admin_login", "severity": self.NOTICE, "weight": 2},
            {"type": "admin_logout", "severity": self.INFO, "weight": 2},
            {"type": "config_change", "severity": self.WARNING, "weight": 2},
            {"type": "rule_violation", "severity": self.WARNING, "weight": 5},
            {"type": "malware_detected", "severity": self.CRITICAL, "weight": 2},
            {"type": "bandwidth_threshold", "severity": self.WARNING, "weight": 2},
        ]
        
        # Sample IP pools
        self.internal_ips = [f"192.168.1.{i}" for i in range(10, 50)]
        self.external_ips = [
            "203.0.113.45", "198.51.100.22", "8.8.8.8", "1.1.1.1",
            "185.220.101.{}", "104.244.42.{}", "23.95.67.{}"
        ]
        self.malicious_ips = [
            "185.220.101.50", "45.142.212.61", "89.248.165.23",
            "103.99.0.122", "194.165.16.88"
        ]
        
        # Common ports and protocols
        self.common_ports = {
            "http": 80, "https": 443, "ssh": 22, "ftp": 21,
            "smtp": 25, "dns": 53, "rdp": 3389, "smb": 445
        }
        self.protocols = ["TCP", "UDP", "ICMP"]
    
    def calculate_priority(self, facility, severity):
        """Calculate syslog priority value"""
        return (facility * 8) + severity
    
    def get_random_ip(self, ip_type="external"):
        """Generate random IP address"""
        if ip_type == "internal":
            return random.choice(self.internal_ips)
        elif ip_type == "malicious":
            return random.choice(self.malicious_ips)
        else:
            template = random.choice(self.external_ips)
            if "{}" in template:
                return template.format(random.randint(1, 254))
            return template
    
    def generate_event_data(self, event_type):
        """Generate realistic data based on event type"""
        if event_type == "traffic_allowed":
            protocol = random.choice(self.protocols)
            service = random.choice(list(self.common_ports.keys()))
            return {
                "action": "ACCEPT",
                "src_ip": self.get_random_ip("internal"),
                "dst_ip": self.get_random_ip("external"),
                "src_port": random.randint(49152, 65535),
                "dst_port": self.common_ports[service],
                "protocol": protocol,
                "service": service,
                "bytes": random.randint(500, 50000)
            }
        
        elif event_type == "traffic_blocked":
            protocol = random.choice(self.protocols)
            return {
                "action": "DROP",
                "src_ip": self.get_random_ip("external"),
                "dst_ip": self.get_random_ip("internal"),
                "src_port": random.randint(1024, 65535),
                "dst_port": random.randint(1, 65535),
                "protocol": protocol,
                "reason": random.choice(["policy_violation", "geo_blocked", "blacklist", "invalid_packet"])
            }
        
        elif event_type == "port_scan_detected":
            return {
                "src_ip": self.get_random_ip("malicious"),
                "dst_ip": self.get_random_ip("internal"),
                "scan_type": random.choice(["SYN", "FIN", "NULL", "XMAS"]),
                "ports_scanned": random.randint(50, 1000),
                "duration": f"{random.randint(5, 300)}s"
            }
        
        elif event_type == "ddos_attempt":
            return {
                "src_ips": random.randint(50, 500),
                "dst_ip": self.get_random_ip("internal"),
                "attack_type": random.choice(["SYN_FLOOD", "UDP_FLOOD", "ICMP_FLOOD", "HTTP_FLOOD"]),
                "packets_per_sec": random.randint(10000, 100000),
                "action": "MITIGATED"
            }
        
        elif event_type == "intrusion_attempt":
            return {
                "src_ip": self.get_random_ip("malicious"),
                "dst_ip": self.get_random_ip("internal"),
                "dst_port": random.choice([22, 23, 3389, 445]),
                "attack_signature": random.choice([
                    "SQL_INJECTION", "XSS_ATTEMPT", "BUFFER_OVERFLOW",
                    "RCE_ATTEMPT", "BRUTE_FORCE"
                ]),
                "action": "BLOCKED"
            }
        
        elif event_type == "vpn_connection":
            return {
                "user": random.choice(["jdoe", "asmith", "mjohnson", "remote_user"]),
                "src_ip": self.get_random_ip("external"),
                "vpn_pool_ip": f"10.10.10.{random.randint(10, 250)}",
                "protocol": random.choice(["IPSec", "OpenVPN", "WireGuard", "L2TP"]),
                "status": "CONNECTED"
            }
        
        elif event_type == "vpn_disconnection":
            return {
                "user": random.choice(["jdoe", "asmith", "mjohnson", "remote_user"]),
                "vpn_pool_ip": f"10.10.10.{random.randint(10, 250)}",
                "duration": f"{random.randint(5, 7200)}s",
                "bytes_tx": random.randint(1000000, 100000000),
                "bytes_rx": random.randint(500000, 50000000),
                "reason": random.choice(["user_logout", "timeout", "connection_lost"])
            }
        
        elif event_type == "admin_login":
            return {
                "user": random.choice(["admin", "root", "netadmin"]),
                "src_ip": self.get_random_ip("internal"),
                "method": random.choice(["web_ui", "ssh", "console"]),
                "status": random.choice(["success", "success", "success", "failed"]),
                "session_id": f"sess_{random.randint(10000, 99999)}"
            }
        
        elif event_type == "admin_logout":
            return {
                "user": random.choice(["admin", "root", "netadmin"]),
                "session_duration": f"{random.randint(60, 3600)}s",
                "session_id": f"sess_{random.randint(10000, 99999)}"
            }
        
        elif event_type == "config_change":
            return {
                "user": random.choice(["admin", "netadmin"]),
                "action": random.choice([
                    "firewall_rule_added", "firewall_rule_deleted", "nat_rule_modified",
                    "routing_table_updated", "acl_modified"
                ]),
                "config_section": random.choice(["firewall", "nat", "routing", "vpn", "interfaces"])
            }
        
        elif event_type == "rule_violation":
            return {
                "src_ip": self.get_random_ip("internal"),
                "dst_ip": self.get_random_ip("external"),
                "dst_port": random.randint(1, 65535),
                "protocol": random.choice(self.protocols),
                "violated_policy": random.choice(["time_restriction", "app_control", "url_filter", "bandwidth_limit"]),
                "action": "BLOCKED"
            }
        
        elif event_type == "malware_detected":
            return {
                "src_ip": self.get_random_ip("external"),
                "dst_ip": self.get_random_ip("internal"),
                "malware_type": random.choice(["trojan", "ransomware", "spyware", "botnet"]),
                "file_hash": f"{random.randint(1000000000, 9999999999):x}",
                "action": "QUARANTINED"
            }
        
        elif event_type == "bandwidth_threshold":
            return {
                "interface": random.choice(["WAN1", "WAN2", "LAN1"]),
                "current_usage": random.randint(80, 99),
                "threshold": 80,
                "unit": "percent"
            }
        
        return {}
    
    def format_syslog_message(self, severity, event_type, data):
        """Format message in standard syslog format (RFC 3164)"""
        priority = self.calculate_priority(self.facility, severity)
        timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        
        # Create structured message
        message = f"{event_type.upper()}: {json.dumps(data)}"
        
        # RFC 3164 format: <priority>timestamp hostname tag: message
        syslog_msg = f"<{priority}>{timestamp} {self.device_name} FIREWALL[{random.randint(1000,9999)}]: {message}"
        
        return syslog_msg
    
    def select_random_event(self):
        """Select a random event based on weights"""
        events = [e["type"] for e in self.event_types]
        weights = [e["weight"] for e in self.event_types]
        return random.choices(events, weights=weights)[0]
    
    def get_event_severity(self, event_type):
        """Get severity level for an event type"""
        for event in self.event_types:
            if event["type"] == event_type:
                return event["severity"]
        return self.INFO
    
    def generate_log(self):
        """Generate a single syslog message"""
        event_type = self.select_random_event()
        severity = self.get_event_severity(event_type)
        data = self.generate_event_data(event_type)
        
        syslog_msg = self.format_syslog_message(severity, event_type, data)
        return syslog_msg
    
    def send_to_syslog_server(self, syslog_msg, server_host="127.0.0.1", server_port=514):
        """Send syslog message to a syslog server via UDP"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(syslog_msg.encode('utf-8'), (server_host, server_port))
            sock.close()
            return True
        except Exception as e:
            print(f"Error sending to syslog server: {e}")
            return False
    
    def run(self, mode="console", interval=2, count=None, server_host="127.0.0.1", server_port=514):
        """
        Run the simulator
        
        Args:
            mode: "console" to print logs, "network" to send to syslog server, "both" for both
            interval: seconds between log generation
            count: number of logs to generate (None for infinite)
            server_host: syslog server hostname/IP
            server_port: syslog server port
        """
        print(f"Router/Firewall Syslog Simulator Started")
        print(f"Device: {self.device_name} ({self.device_ip})")
        print(f"Mode: {mode}")
        if mode in ["network", "both"]:
            print(f"Target Server: {server_host}:{server_port}")
        print(f"Interval: {interval}s")
        print("-" * 80)
        
        log_count = 0
        try:
            while count is None or log_count < count:
                syslog_msg = self.generate_log()
                
                if mode in ["console", "both"]:
                    print(f"[{log_count + 1}] {syslog_msg}")
                
                if mode in ["network", "both"]:
                    success = self.send_to_syslog_server(syslog_msg, server_host, server_port)
                    if mode == "network" and success:
                        print(f"[{log_count + 1}] Sent to {server_host}:{server_port}")
                
                log_count += 1
                time.sleep(interval)
                
        except KeyboardInterrupt:
            print(f"\n\nSimulator stopped. Generated {log_count} logs.")


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Router/Firewall Syslog Simulator")
    parser.add_argument("--device-name", default="FW-Router-001", help="Device name")
    parser.add_argument("--device-ip", default="10.0.0.1", help="Device IP address")
    parser.add_argument("--mode", choices=["console", "network", "both"], default="console",
                        help="Output mode: console (print), network (send to server), or both")
    parser.add_argument("--interval", type=float, default=2.0, help="Seconds between logs")
    parser.add_argument("--count", type=int, default=None, help="Number of logs to generate (default: infinite)")
    parser.add_argument("--server", default="127.0.0.1", help="Syslog server host")
    parser.add_argument("--port", type=int, default=514, help="Syslog server port")
    
    args = parser.parse_args()
    
    simulator = RouterFirewallSyslogSimulator(
        device_name=args.device_name,
        device_ip=args.device_ip
    )
    
    simulator.run(
        mode=args.mode,
        interval=args.interval,
        count=args.count,
        server_host=args.server,
        server_port=args.port
    )
