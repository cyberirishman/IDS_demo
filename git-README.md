# ASA Log Generator

A lightweight, single-file Python tool that emulates a small-business **Cisco ASA firewall** and streams realistic syslog to a file in real time — a benign traffic "haystack" with injectable attacker scenarios for blue-team training.

Point your own IDS/IPS/SIEM at the output log, run a demo, trigger a scenario, and let analysts hunt the needle.

## Features

- Emulates one ASA edge firewall logging a segmented network (5 employee workstations, a domain controller, database, app server, and public web server).
- ~5 events/sec of mostly-inert traffic, weighted by time of day (busy weekdays, quiet nights/weekends).
- Six on-demand IOC/IOA scenarios, each woven into the live stream.
- Standard Cisco ASA syslog format — parses cleanly in any SIEM.
- Pure Python standard library. No dependencies. Python 3.8+.
- Heavily commented; every attack subroutine documents how a defender would detect it.

## Quick start

```bash
python3 asa_log_generator.py            # interactive, writes ./asa_firewall.log
python3 asa_log_generator.py --stdout   # also mirror lines to the console
```

At the `asa>` prompt, type a number to inject a scenario:

| Key | Scenario |
|-----|----------|
| 1 / brute   | VPN/DC brute force & password spray |
| 2 / exfil   | Data exfiltration |
| 3 / c2      | C2 beaconing |
| 4 / privesc | Privilege escalation |
| 5 / travel  | Phishing → impossible-travel login |
| 6 / lateral | Lateral movement |

Headless: `python3 asa_log_generator.py --auto lateral --duration 60`.

All hosts, users, IPs, and the event rate are tunable in the `CONFIG` block at the top of the script.

## Note

Generates **synthetic** logs for training and detection-engineering only. All addresses use documentation ranges. See `README.md` for the full topology and per-scenario detection guidance.

## License

MIT (or your choice).
