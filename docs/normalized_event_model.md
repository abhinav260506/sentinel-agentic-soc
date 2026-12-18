# Normalized Security Event Model Specification

## 1. Overview
The platform defines a unified, vendor-agnostic `SecurityEvent` model that normalizes disparate telemetry streams into a single forensic contract. This model acts as the input foundation for correlation engines, detection rules, and multi-agent reasoning.

---

## 2. Core Field Dictionary

| Field | Type | Description | Example |
|---|---|---|---|
| `event_id` | String(100) | Unique identifier for event tracking & idempotency | `"c8a91b2f-410a-4710-8b9a-7a56102a11bf"` |
| `timestamp` | ISO-8601 UTC | Event occurrence timestamp | `"2026-09-06T18:10:04.120Z"` |
| `event_type` | String(100) | Normalized activity classification | `"process_creation"`, `"authentication_failed"`, `"dns_query"` |
| `source` | String(100) | Telemetry sensor or log generator | `"crowdstrike_edr"`, `"windows_security"`, `"palo_alto_fw"` |
| `severity` | String(50) | Event severity (`INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) | `"HIGH"` |
| `host` | String(100) | Originating machine or endpoint | `"WKSTN-01.corp.internal"` |
| `user` | String(100) | Associated identity or username | `"alice"`, `"SYSTEM"`, `"bob@corp.internal"` |
| `source_ip` | String(50) | Ingress / Client IP address | `"203.0.113.15"`, `"10.0.4.15"` |
| `destination_ip` | String(50) | Egress / Target IP address | `"198.51.100.42"` |
| `source_port` | Integer | Client / Ingress port (0-65535) | `51420` |
| `destination_port`| Integer | Target port (0-65535) | `443`, `53`, `22` |
| `protocol` | String(50) | Network protocol | `"TCP"`, `"UDP"`, `"ICMP"` |
| `process_name` | String(255) | Executable basename | `"powershell.exe"`, `"mimikatz.exe"` |
| `process_id` | Integer | Target process ID (PID) | `4820` |
| `parent_process` | String(255) | Parent process executable | `"explorer.exe"`, `"cmd.exe"` |
| `command_line` | Text | Sanitized process execution command line | `"powershell.exe -NoP -W Hidden -Enc ..."` |
| `file_hash` | String(128) | Cryptographic hash (MD5, SHA1, SHA256) | `"a1b2c3...6789abcdef"` |
| `file_path` | String(1000)| File system location | `"C:\\Windows\\System32\\lsass.exe"` |
| `domain` | String(255) | Resolved or requested domain name | `"malicious-c2-beacon.com"` |
| `url` | String(2000)| Full web request URI | `"https://malicious-c2-beacon.com/stage"` |
| `action` | String(50) | Security decision or operation | `"ALLOWED"`, `"BLOCKED"`, `"LOGGED_IN"`, `"EXECUTED"` |
| `status` | String(50) | Outcome state | `"SUCCESS"`, `"FAILURE"`, `"ATTEMPTED"` |
| `raw_event` | JSON | Original unmodified vendor payload | `{ ... }` |
| `metadata` | JSON | Vendor-specific extracted attributes | `{"event_code": 4625, "bytes_out": 4820}` |
| `trust_level` | Enum | Telemetry authenticity classification | `"TRUSTED"`, `"UNTRUSTED"`, `"SYSTEM_GENERATED"` |

---

## 3. Trust Classification Matrix

| Trust Level | Classification Meaning | Usage |
|---|---|---|
| `TRUSTED` | Cryptographically signed telemetry or internal verified sensor | Authenticated forwarders, Mutual TLS sensors |
| `UNTRUSTED` | Default classification for untrusted inputs | External syslog, unauthenticated webhooks, public endpoints |
| `EXTERNAL` | 3rd party intelligence feeds | VirusTotal, AlienVault OTX, MISP feeds |
| `ANALYST_GENERATED` | Telemetry submitted directly by SOC staff | Simulation, incident re-testing, manual evidence attachment |
| `SYSTEM_GENERATED` | Platform-generated telemetry | Synthetic scenario replays, internal health tests |
