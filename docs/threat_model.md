# NetShield Threat Model

## Threats Detected

### Network-Level
| Threat | Detection Method | Source |
|--------|-----------------|--------|
| Port scanning | Suricata ET rules + anomaly IF | Suricata + Zeek conn.log |
| Brute force (SSH/FTP) | Suricata threshold rules | Suricata alert |
| DDoS / flood | IF anomaly on flow volume | Zeek conn.log |
| ARP spoofing | Suricata + Zeek arp.log | Suricata |
| ICMP tunneling | IF anomaly + Suricata | Suricata + Zeek |

### Application-Level
| Threat | Detection Method | Source |
|--------|-----------------|--------|
| SQL injection | Suricata HTTP rules | Suricata http |
| XSS attempts | Suricata HTTP rules | Suricata http |
| Command injection | Suricata + XGBoost | Suricata alert |
| Directory traversal | Suricata + URI entropy | Suricata http |
| Shellshock | Suricata ET rules | Suricata alert |

### DNS-Based
| Threat | Detection Method | Source |
|--------|-----------------|--------|
| DGA (Domain Generation Algorithm) | DNS entropy feature in XGBoost | Zeek dns.log |
| DNS tunneling | High subdomain count feature | Zeek dns.log |
| DNS exfiltration | IF anomaly on DNS volume | Zeek dns.log |
| Fast-flux DNS | Multiple answer detection | Zeek dns.log |

### TLS/Encrypted Traffic
| Threat | Detection Method | Source |
|--------|-----------------|--------|
| Malicious JA3 fingerprints | IOC blocklist + Suricata | Suricata tls |
| Expired/self-signed certs | Zeek ssl.log | Zeek ssl |
| TLS downgrade attack | Suricata TLS rules | Suricata alert |
| C2 over HTTPS | JA3/JA3S matching | Suricata + Zeek |

### Behavioral / ML-Detected
| Threat | Detection Method | Model |
|--------|-----------------|-------|
| Novel attack (0-day style) | High reconstruction error | Autoencoder |
| Slow exfiltration | Long-term flow IF anomaly | Isolation Forest |
| Lateral movement | Internal IP behavior change | Isolation Forest |
| Beaconing (C2 heartbeat) | Periodic flow LSTM pattern | LSTM |

## Out of Scope (Phase 1)
- Encrypted payload inspection (needs TLS interception proxy)
- Host-based detection (requires agent on endpoints)
- Email-based threats (SMTP parsed but not fully analyzed)
- Physical layer attacks

## False Positive Mitigation
1. Suricata alerts run through XGBoost — known FP signatures get low scores
2. Severity threshold: events below confidence 0.45 stay "benign"
3. ACK workflow in dashboard for analyst triage
4. Custom rule suppression via detection_rules table
