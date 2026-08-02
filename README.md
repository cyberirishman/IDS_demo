# Cisco ASA Real-Time Log Generator and basic 2 event IDS Detector

A single-file Python tool that emulates a small-business **Cisco ASA edge firewall**, streaming realistic syslog to a file at ~5 events/second. It produces a mostly-inert ("benign") background of traffic and lets you **manually inject six attacker scenarios (IOC/IOA)** on demand, so you can point your own IDS/IPS/SIEM at the log and run blue-team detection training.

Standard library only — no installs. Runs on Python 3.8+.  

All code is heavily commented for explanation.  

There is also a companion file **Basic_IDS.py** Which detects 2 of the 6 classes.
Students should use the readme to build a full 6 class detector as a capstone project.

---

## 1. The emulated environment

One ASA firewall (`ASA-FW01`) logs all traffic that crosses between its interfaces, plus VPN and AAA (authentication) events. The network is **segmented** — and that segmentation is deliberate (see scenario 6).

| Host | IP | Segment / interface |
|---|---|---|
| WKS01–WKS05 (employees) | 10.10.10.101–105 | `workstations` — 10.10.10.0/24 |
| DC01 (domain controller) | 10.10.20.10 | `servers` — 10.10.20.0/24 |
| SQL01 (database) | 10.10.20.20 | `servers` — 10.10.20.0/24 |
| APP01 (app server) | 172.16.20.30 | `dmz` — 172.16.20.0/24 |
| WEB01 (web server) | 172.16.20.40 | `dmz` — 172.16.20.0/24 |
| ASA outside (public NAT) | 203.0.113.10 | `outside` — the internet |

Users: `ahoward, jsmith, mjones, rlee, kpatel`. Remote workers connect over SSL VPN (AnyConnect), assigned addresses from `10.10.50.0/24`.

All addresses use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for benign traffic, so nothing resolves to a real host. Attacker source IPs use realistic-looking public ranges purely for training flavor.

Everything is tunable at the top of `asa_log_generator.py` in the **CONFIG** section — hosts, users, IP pools, rate, hostname, output path.

---

## 2. Log format

Standard Cisco ASA syslog:

```
<PRI>Mmm DD YYYY HH:MM:SS ASA-FW01 : %ASA-<severity>-<message-id>: <message body>
```

Example (an employee browsing the web):

```
<166>Aug 02 2026 14:23:01 ASA-FW01 : %ASA-6-302013: Built outbound TCP connection 9924 for outside:198.51.100.23/443 (198.51.100.23/443) to workstations:10.10.10.103/51422 (203.0.113.10/44112)
```

The `<PRI>` value is `facility*8 + severity` (facility `local4`=20), kept consistent with the `%ASA-<severity>-...` tag. Message IDs used in the baseline include `302013/302014` (TCP build/teardown), `302015/302016` (UDP), `106023` (ACL deny), `113004/113005` (AAA accept/reject), `722022/722023` and `716001/716039` (VPN/WebVPN), `605005/611101` (mgmt login).

---

## 3. Running it

```bash
# Interactive (recommended for demos): writes to ./asa_firewall.log
python3 asa_log_generator.py

# Choose the output file and rate
python3 asa_log_generator.py --file /var/log/asa.log --rate 5

# Also mirror every line to the console
python3 asa_log_generator.py --stdout

# Headless/scripted: fire one scenario, run 60s, exit
python3 asa_log_generator.py --auto lateral --duration 60 --file asa.log
```

While it runs, type a command and press Enter:

| Command | Scenario |
|---|---|
| `1` or `brute` | VPN/DC brute force & password spray |
| `2` or `exfil` | Data exfiltration |
| `3` or `c2` | C2 beaconing |
| `4` or `privesc` | Privilege escalation |
| `5` or `travel` | Phishing → impossible-travel VPN login |
| `6` or `lateral` | Lateral movement |
| `list` | show the menu |
| `quit` / `q` | stop |

Operator status notes (e.g. "Injecting scenario…") print to **stderr**, so they never pollute the log file. The log file stays clean and "real."

**Point your IDS/IPS at the file** by tailing it, e.g. `tail -F asa_firewall.log | your-parser`, or ingest it into your SIEM.

### Rate & time-of-day

`--rate` is the **business-hours peak**. The generator scales the actual rate by a time-of-day multiplier: full rate 8am–6pm on weekdays, ~half in the shoulder hours, and ~10–15% overnight and on weekends. This gives the logs a believable diurnal rhythm — and it means off-hours attacker activity stands out against a smaller haystack, exactly as in real life. (If you demo on a weekend or at night and want more baseline volume, just raise `--rate`.)

### Log rotation

No rotation is built in (you run this only during demos). To rotate, stop the tool, move/compress `asa_firewall.log`, and restart — or use the OS: `logrotate`, or `--file` pointed at a path your rotation tooling manages.

---

## 4. Scenario reference & detection guidance

Each scenario weaves its events **into** the live benign stream, so trainees must find the needle. Timings are compressed so a scenario completes within a short demo; the code comments note the realistic cadence. Every scenario subroutine in the script carries a full DETECTION GUIDANCE header — this table is the summary.

### 1 — VPN/DC brute force & password spray (IOA)
**Behavior:** external attacker sprays one/few passwords across many usernames from a single IP, then lands one valid credential.
**Emits:** a burst of `%ASA-6-113005` and `%ASA-4-716039` auth **rejects** (different usernames, same source IP), terminated by one `%ASA-6-113004` **success** + `722022` VPN session.
**Detect:** threshold of ≥N rejects from one src IP in a short window; **higher fidelity** — many-usernames rejects from one IP *followed by* a success from that same IP = credential compromise. Enrich the source IP with geo/threat-intel.

### 2 — Data exfiltration (IOC)
**Behavior:** a compromised internal server (SQL01/APP01) ships gigabytes out to an unfamiliar external host, typically off-hours.
**Emits:** `%ASA-6-302013` outbound from a server to a **rare, never-before-seen** external IP, and `%ASA-6-302014` teardown carrying an **abnormally large byte count** (well outside the benign 2KB–900KB range), often across several chunked connections.
**Detect:** egress-volume anomaly (teardown `bytes` from an internal server exceeding a baseline); rare-destination scoring; and the direction itself — servers *initiating* outbound to the internet is abnormal.

### 3 — C2 beaconing (IOA)
**Behavior:** malware on a workstation phones home at a regular interval with small, consistent payloads.
**Emits:** repeated `302013/302014` from **one** workstation to **one** suspicious external IP, at a **fixed cadence**, each with a **small, low-variance** byte count.
**Detect:** periodicity / low-jitter analysis (metronomic inter-arrival times vs. bursty human browsing); consistent small transfer size to a single external IP over a long window; rare/low-reputation destination.

### 4 — Privilege escalation (IOA)
**Behavior:** a foothold is used to log into the ASA management plane, jump to privilege level 15, and change config (add a backdoor account, weaken AAA, disable logging).
**Emits:** `%ASA-6-605005` mgmt login from an unexpected internal host, `%ASA-5-502103` "priv level changed 1 → 15", then `%ASA-5-111008/111010` command/config changes.
**Detect:** alert on any `502103` escalation to level 15 outside a change window; alert on `111008/111010` config changes not tied to an approved ticket (especially `username`, `aaa`, `access-list`, `no logging`); correlate login → priv-change → config-edit from one session.

### 5 — Phishing → impossible-travel VPN login (IOC)
**Behavior:** credentials are phished; the real user logs in from home, then the attacker logs in as the same user from a distant country minutes later.
**Emits:** two `%ASA-6-113004` successes + `722022` SVC connects for the **same user**, one from a domestic IP (`geo=US`) and one from a foreign IP (`geo=RU`), seconds/minutes apart.
**Detect:** impossible-travel rule (two successful auths for one user whose source-IP geolocations are farther apart than is travelable in the elapsed time — needs GeoIP enrichment); concurrent-session-from-two-countries rule; or a simpler new-geo alert.

### 6 — Lateral movement (IOA) — *the segmentation lesson*
**Behavior:** after compromising one workstation, the attacker pivots to the server segment, probing multiple hosts over remote-admin/file-sharing protocols.
**Emits:** a **fan-out** of `%ASA-6-302013` from **one** workstation to **multiple** server-segment hosts (DC01, SQL01) on **445 (SMB), 3389 (RDP), 5985 (WinRM)** — ports the benign baseline never uses — interspersed with `%ASA-4-106023` **denies** where the ACL blocks a probe.
**Detect:** internal fan-out rule (one source opening 445/3389/5985 to several internal destinations quickly); anomalous-port rule (workstation→server admin/SMB ports absent from the host's learned baseline); a burst of internal ACL denies from one source.

> **Why scenario 6 is the teaching moment.** The ASA can log lateral movement *only because* workstations (10.10.10.0/24) and servers (10.10.20.0/24) live on **separate segments** the firewall routes between. On a **flat** network this east-west traffic would never cross the firewall and would be **invisible** here. Network segmentation is simultaneously the security best practice and the thing that makes this attack detectable at the perimeter — that's the lesson to draw for trainees.

---

## 5. File layout

```
asa_log_generator.py   # the generator (heavily commented; all config at the top)
README.md              # this document
asa_firewall.log       # created at runtime — the log stream your IDS/IPS consumes
```

## 6. Extending it

- **Add a scenario:** write a `scenario_*(writer)` function with a DETECTION GUIDANCE header, then add it to the `SCENARIOS` dict. It runs in its own thread automatically.
- **Retune the environment:** edit the CONFIG block (hosts, users, IP pools, rate, ports).
- **Change realism of a scenario:** each function's comments flag the compressed timings (e.g. C2 interval, spray breadth) so you can dial them toward real-world cadence.
