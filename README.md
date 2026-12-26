# Network Configuration Backup & Compliance Audit

Offline network operations automation for authorized exported Cisco-style configurations. It creates permission-restricted, checksummed sanitized snapshots, highlights ordered drift and flags a defined training policy. It does not collect from or modify live equipment.

## Run

Python 3.10+, no dependencies.

```bash
python3 -m unittest -v test_audit.py
python3 audit.py demo
```

The fictional baseline/current fixture represents a VTY configuration change from SSH-only to Telnet plus SSH and removal of a syslog destination. The code detects non-redacted differences, reports findings and verifies snapshot hashes.

```bash
python3 audit.py snapshot LAB-R1 authorized-config.txt --out snapshots
python3 audit.py verify snapshots/ACTUAL_FOLDER
python3 audit.py audit snapshots/ACTUAL_FOLDER
python3 audit.py compare snapshots/BASELINE_FOLDER snapshots/CURRENT_FOLDER
```

Replace placeholder paths. Use approved exports only; no SSH or network connection is made. Output snapshots are created in new folders with permission-restricted files. SHA-256 detects accidental mutation but metadata is not signed.

## Policy rules

SSH v2, all observed VTY blocks SSH only, local login, plain HTTP explicitly disabled, remote IPv4 syslog destination observed, log timestamps configured. PASS means observed text matches the training rule; FAIL flags a VTY violation; REVIEW means absent/incomplete evidence. Not a complete IOS parser, formal compliance assessment or production security certification. Enterprise AAA and host-name syslog may require different rules.

## Data handling

Common credential-bearing lines are removed, but redaction is heuristic, NOT a guarantee of safety. Real configurations may contain identifiers, IPs, keys and other secrets; never publish employer/device configs, even if redacted. The fixtures use fictional placeholders only.

The sanitized snapshots are not fully recoverable device backups and cannot detect changes confined to redacted secrets. Production backups require approved encrypted access-controlled storage and proper restore testing.

## Workplace assignment

On an authorized Packet Tracer or virtual lab, export a known-good config. Make a harmless approved lab change, export again, compare, report impact, rollback, and verify. For insecure VTY examples use the fictional fixture; do not enable Telnet on production equipment. Document the smallest relevant evidence and separate config drift from confirmed service impact.

Evidence.txt contains actual local tests and snapshot comparison. No live Cisco SSH session or actual production compliance review was performed. AI-assisted implementation; add your own independent lab evidence before claiming network automation experience.
