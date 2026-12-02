"""
ioc_manager.py — Loads and queries Indicators of Compromise (IOCs).

Sources:
  - blocklist.txt  (local, one IP/CIDR per line)
  - Threat feeds   (Phase 2: pull from abuse.ch, AlienVault OTX, etc.)

Used by enricher.py to flag known-bad IPs in every event.
"""

from __future__ import annotations
import ipaddress
import os
import structlog

log = structlog.get_logger()

BLOCKLIST_PATH = os.getenv("BLOCKLIST_PATH", "/app/threat_intel/blocklist.txt")


class IOCManager:
    def __init__(self):
        self._ips: set[str] = set()
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._domains: set[str] = set()
        self._loaded = False

    def load(self):
        if not os.path.exists(BLOCKLIST_PATH):
            log.warning("Blocklist not found", path=BLOCKLIST_PATH)
            return
        count = 0
        with open(BLOCKLIST_PATH) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    if "/" in line:
                        self._networks.append(ipaddress.ip_network(line, strict=False))
                    elif line.replace(".", "").isdigit() or ":" in line:
                        self._ips.add(line)
                    else:
                        self._domains.add(line.lower())
                    count += 1
                except ValueError:
                    pass
        self._loaded = True
        log.info("IOC blocklist loaded", entries=count)

    def is_malicious_ip(self, ip: str) -> bool:
        if not self._loaded:
            return False
        if ip in self._ips:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self._networks)
        except ValueError:
            return False

    def is_malicious_domain(self, domain: str) -> bool:
        if not self._loaded:
            return False
        d = domain.lower().rstrip(".")
        # Exact match or parent domain match
        return d in self._domains or any(d.endswith("." + bd) for bd in self._domains)


# Singleton
ioc_manager = IOCManager()
