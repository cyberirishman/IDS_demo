#!/usr/bin/env python3
# =============================================================================
#  asa_log_generator.py
# -----------------------------------------------------------------------------
#  A real-time Cisco ASA (Adaptive Security Appliance) syslog generator for
#  cybersecurity / blue-team training.
#
#  WHAT IT DOES
#  ------------
#  Emulates a single small-business Cisco ASA edge firewall that logs all
#  network traffic crossing between its interfaces, plus VPN and AAA
#  (authentication) events. It emits a steady stream of realistic, MOSTLY
#  INERT ("benign") log lines at roughly 5 events/second, weighted by
#  time-of-day so business hours are busier than nights/weekends.
#
#  On top of that benign baseline, the operator can MANUALLY inject any of six
#  attacker scenarios (IOC / IOA bursts). Each scenario weaves its events into
#  the live stream so a trainee analyst has to *find the needle in the haystack*
#  rather than being handed a clean block of malicious logs.
#
#  The intended workflow: point your own IDS/IPS/SIEM tooling at the output log
#  file (tail it, or ingest it), run this generator during a demo, trigger a
#  scenario, and have trainees build/validate detections.
#
#  DESIGN NOTES
#  ------------
#  * Standard library ONLY. No pip installs. Runs anywhere Python 3.8+ runs.
#  * Single output file (rotation is left to the operator; see README).
#  * All tunables live in the CONFIG section directly below.
#  * Everything is heavily commented on purpose — this is a teaching tool.
#
#  A single ASA firewall can only log traffic that *crosses* it. That is why
#  the topology below is SEGMENTED (workstations, servers, and DMZ are on
#  separate subnets the ASA routes between). If everything were on one flat
#  LAN, east-west traffic — including the lateral-movement scenario — would be
#  INVISIBLE to the firewall. That is itself the teaching point of scenario 6.
#
#  USAGE
#  -----
#     python3 asa_log_generator.py                 # writes to ./asa_firewall.log
#     python3 asa_log_generator.py --file /var/log/asa.log --rate 5
#     python3 asa_log_generator.py --stdout        # also mirror lines to console
#
#  While running, type a command at the prompt and press Enter:
#     1 / brute      -> VPN/DC brute force & password spray
#     2 / exfil      -> Data exfiltration
#     3 / c2         -> C2 beaconing
#     4 / privesc    -> Privilege escalation
#     5 / travel     -> Phishing -> impossible-travel VPN login
#     6 / lateral    -> Lateral movement
#     list           -> show scenario menu
#     quit / q       -> stop the generator
# =============================================================================
 
import argparse
import datetime
import itertools
import random
import sys
import threading
import time
 
# =============================================================================
#  CONFIG  — edit these to retune the emulated environment
# =============================================================================
 
DEFAULT_LOG_FILE = "asa_firewall.log"   # where benign + malicious lines are written
DEFAULT_RATE = 5.0                      # target BENIGN events per second (business-hours peak)
HOSTNAME = "ASA-FW01"                   # the firewall's hostname as it appears in syslog
SYSLOG_FACILITY = 20                    # 20 = local4 (typical for ASA). PRI = facility*8 + severity
 
# ---- Network segments (the ASA routes between these; only cross-segment
#      traffic is visible to it) -----------------------------------------------
ASA_PUBLIC_IP = "203.0.113.10"          # firewall "outside" interface public IP (NAT address)
 
# Interface (a.k.a. security zone) names as they appear in ASA "src/dst" fields.
IF_OUTSIDE = "outside"                  # the internet
IF_WORKSTATIONS = "workstations"        # employee LAN                10.10.10.0/24
IF_SERVERS = "servers"                  # internal server VLAN        10.10.20.0/24
IF_DMZ = "dmz"                          # public-facing servers       172.16.20.0/24
 
# ---- Hosts -----------------------------------------------------------------
# Five employee workstations (source of internal user activity).
WORKSTATIONS = {
    "WKS01": "10.10.10.101",
    "WKS02": "10.10.10.102",
    "WKS03": "10.10.10.103",
    "WKS04": "10.10.10.104",
    "WKS05": "10.10.10.105",
}
 
# Internal servers live on their OWN segment so workstation->server flows must
# traverse the ASA (this is what makes lateral movement observable).
DC01 = "10.10.20.10"     # Domain Controller (AD auth, Kerberos/LDAP/SMB)
SQL01 = "10.10.20.20"    # Database server
 
# DMZ servers reachable from the internet.
APP01 = "172.16.20.30"   # Application server (used by employees AND customers)
WEB01 = "172.16.20.40"   # Public web server
 
# ---- People ----------------------------------------------------------------
# Legitimate user accounts. Used for VPN/AAA auth events.
USERS = ["ahoward", "jsmith", "mjones", "rlee", "kpatel"]
 
# A grab-bag of account names an attacker might spray (mix of real + guessed).
SPRAY_USERNAMES = USERS + [
    "admin", "administrator", "svc_backup", "helpdesk", "test",
    "guest", "root", "sqladmin", "vpnuser", "jdoe",
]
 
# ---- IP pools --------------------------------------------------------------
# We keep small pools so repeated "internet" IPs look like recurring customers.
# TEST-NET ranges (RFC 5737) and documentation ranges are used so nothing here
# resolves to a real host.
CUSTOMER_IPS = [
    "198.51.100.23", "198.51.100.24", "198.51.100.77", "198.51.100.90",
    "203.0.113.55", "203.0.113.60", "192.0.2.30", "192.0.2.44",
    "198.51.100.150", "192.0.2.201",
]
 
# Common destination ports for benign browsing/customer traffic.
WEB_PORTS = [443, 443, 443, 80, 8443]           # weighted toward HTTPS
# Common internal service ports (workstation -> server segment).
SERVICE_PORTS = {
    "LDAP": 389, "LDAPS": 636, "Kerberos": 88, "SMB": 445,
    "DNS": 53, "SQL": 1433, "APP": 8080,
}
 
# =============================================================================
#  CORE PLUMBING  — timestamps, PRI, connection IDs, thread-safe writing
# =============================================================================
 
# A monotonically increasing ASA "connection ID". Real ASAs number every
# connection; detections sometimes correlate the build/teardown pair by this ID.
_conn_counter = itertools.count(random.randint(10000, 90000))
_conn_lock = threading.Lock()
 
 
def next_conn_id():
    """Return the next unique connection ID (thread-safe)."""
    with _conn_lock:
        return next(_conn_counter)
 
 
def asa_timestamp():
    """ASA-style timestamp, e.g. 'Aug 02 2026 14:23:01' (local time)."""
    # ASA prints 'Mmm DD YYYY HH:MM:SS' when 'logging timestamp' + year are on.
    return datetime.datetime.now().strftime("%b %d %Y %H:%M:%S")
 
 
def pri(severity):
    """Compute the syslog PRI value from facility + severity.
 
    PRI = facility*8 + severity. Severities: 0=emerg ... 7=debug.
    ASA severity is embedded in the %ASA-<sev>-<id> tag too; we keep them
    consistent so the leading <PRI> matches the message tag.
    """
    return SYSLOG_FACILITY * 8 + severity
 
 
class LogWriter:
    """Thread-safe writer. Baseline + every scenario thread funnel through here
    so lines never interleave mid-string. Writes to the log file and, if
    enabled, mirrors to stdout. Operator status messages go to stderr instead,
    so the log file itself stays clean and 'real'."""
 
    def __init__(self, path, mirror_stdout=False):
        self._fh = open(path, "a", buffering=1)   # line-buffered append
        self._mirror = mirror_stdout
        self._lock = threading.Lock()
        self.count = 0                            # total lines written (all sources)
 
    def emit(self, severity, msgid, body):
        """Format one ASA syslog line and write it atomically.
 
        Final shape:
          <PRI>Mmm DD YYYY HH:MM:SS ASA-FW01 : %ASA-<sev>-<msgid>: <body>
        """
        line = "<%d>%s %s : %%ASA-%d-%d: %s" % (
            pri(severity), asa_timestamp(), HOSTNAME, severity, msgid, body,
        )
        with self._lock:
            self._fh.write(line + "\n")
            if self._mirror:
                sys.stdout.write(line + "\n")
            self.count += 1
 
    def close(self):
        with self._lock:
            self._fh.close()
 
 
def note(msg):
    """Print an OPERATOR-facing status note to stderr (never into the log file)."""
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()
 
 
# =============================================================================
#  SMALL HELPERS  — random-but-plausible values
# =============================================================================
 
def rnd_high_port():
    """Ephemeral client source port (the range OSes pick from)."""
    return random.randint(1024, 65535)
 
 
def rnd_bytes(lo, hi):
    """A plausible byte count for a completed connection."""
    return random.randint(lo, hi)
 
 
def rnd_duration():
    """A connection duration string 'H:MM:SS' as ASA prints in teardown msgs."""
    secs = random.randint(0, 3600)
    return "%d:%02d:%02d" % (secs // 3600, (secs % 3600) // 60, secs % 60)
 
 
def activity_multiplier():
    """Return 0.1 .. 1.0 describing how 'busy' the office is right now.
 
    Drives the baseline event rate up during business hours and way down at
    night / on weekends. This is what gives the logs a believable diurnal
    rhythm — and it is ALSO why off-hours attacker activity (exfil, lateral
    movement) stands out: the haystack is much smaller at 2am.
    """
    now = datetime.datetime.now()
    hour = now.hour
    weekday = now.weekday()          # 0=Mon .. 6=Sun
    if weekday >= 5:                 # weekend: low all day
        base = 0.15
    elif 8 <= hour < 18:             # core business hours
        base = 1.0
    elif 6 <= hour < 8 or 18 <= hour < 21:  # early / evening shoulder
        base = 0.5
    else:                            # overnight
        base = 0.12
    # A little randomness so the rate is never a perfectly flat line.
    return base * random.uniform(0.8, 1.2)
 
 
# =============================================================================
#  BASELINE ("INERT") TRAFFIC GENERATORS
# -----------------------------------------------------------------------------
#  Each function emits ONE plausible benign event via writer.emit(...). A
#  weighted picker calls them at random to build the background haystack.
#  None of these, individually, should trip a good detection — that is the
#  point. The attacker scenarios below are what your IDS/IPS should catch.
# =============================================================================
 
def b_employee_web(writer):
    """An employee workstation browses the internet (outbound HTTPS/HTTP).
    ASA 302013 = 'Built outbound TCP connection'."""
    wks_ip = random.choice(list(WORKSTATIONS.values()))
    dst = random.choice(CUSTOMER_IPS)             # reuse pool as generic internet dsts
    dport = random.choice(WEB_PORTS)
    cid = next_conn_id()
    writer.emit(6, 302013,
        "Built outbound TCP connection %d for %s:%s/%d (%s/%d) "
        "to %s:%s/%d (%s/%d)" % (
            cid, IF_OUTSIDE, dst, dport, dst, dport,
            IF_WORKSTATIONS, wks_ip, rnd_high_port(), ASA_PUBLIC_IP, rnd_high_port(),
        ))
 
 
def b_employee_teardown(writer):
    """Teardown of an employee browsing connection, with bytes transferred.
    ASA 302014 = 'Teardown TCP connection'. Benign byte counts stay modest."""
    wks_ip = random.choice(list(WORKSTATIONS.values()))
    dst = random.choice(CUSTOMER_IPS)
    cid = next_conn_id()
    writer.emit(6, 302014,
        "Teardown TCP connection %d for %s:%s/%d to %s:%s/%d "
        "duration %s bytes %d TCP FINs" % (
            cid, IF_OUTSIDE, dst, random.choice(WEB_PORTS),
            IF_WORKSTATIONS, wks_ip, rnd_high_port(),
            rnd_duration(), rnd_bytes(2_000, 900_000),
        ))
 
 
def b_customer_web(writer):
    """An internet customer connects INBOUND to the public web/app server.
    This is the bread-and-butter of a small business that serves customers."""
    src = random.choice(CUSTOMER_IPS)
    dst_host = random.choice([WEB01, APP01])
    dport = random.choice([443, 443, 80, 8443])
    cid = next_conn_id()
    writer.emit(6, 302013,
        "Built inbound TCP connection %d for %s:%s/%d (%s/%d) "
        "to %s:%s/%d (%s/%d)" % (
            cid, IF_OUTSIDE, src, rnd_high_port(), src, rnd_high_port(),
            IF_DMZ, dst_host, dport, ASA_PUBLIC_IP, dport,
        ))
 
 
def b_internal_service(writer):
    """A workstation talks to an internal server (DC or SQL) on a service port.
    Because servers are on their OWN segment, these flows cross the ASA and are
    logged. This is the benign 'normal east-west' the lateral-movement scenario
    hides among — but note the PORTS differ (LDAP/DNS/SQL here vs SMB/RDP there)."""
    wks_ip = random.choice(list(WORKSTATIONS.values()))
    # Benign internal service ports (NOT the admin/SMB ports used in lateral move).
    svc, dport = random.choice([
        ("LDAP", 389), ("Kerberos", 88), ("DNS", 53),
        ("SQL", 1433), ("APP", 8080), ("LDAPS", 636),
    ])
    dst = DC01 if svc in ("LDAP", "LDAPS", "Kerberos", "DNS") else SQL01
    cid = next_conn_id()
    proto = "UDP" if svc == "DNS" else "TCP"
    msgid = 302015 if proto == "UDP" else 302013
    writer.emit(6, msgid,
        "Built inbound %s connection %d for %s:%s/%d (%s/%d) "
        "to %s:%s/%d (%s/%d)" % (
            proto, cid, IF_WORKSTATIONS, wks_ip, rnd_high_port(), wks_ip, rnd_high_port(),
            IF_SERVERS, dst, dport, dst, dport,
        ))
 
 
def b_dc_auth_ok(writer):
    """A routine successful AAA authentication (employee logging on).
    ASA 113004 = 'AAA user authentication Successful'. In our model the ASA
    proxies auth to the DC, so these represent day-to-day domain logons."""
    user = random.choice(USERS)
    wks_ip = random.choice(list(WORKSTATIONS.values()))
    writer.emit(6, 113004,
        "AAA user authentication Successful : server = %s : user = %s : "
        "from %s" % (DC01, user, wks_ip))
 
 
def b_vpn_session(writer):
    """A remote employee connects over AnyConnect/SSL VPN, or disconnects.
    ASA 722022 = SVC connection established; 722023 = connection closed;
    716001/716002 = WebVPN session begin/end. All perfectly normal."""
    user = random.choice(USERS)
    client_ip = random.choice(CUSTOMER_IPS)                 # remote worker's ISP IP
    assigned = "10.10.50.%d" % random.randint(10, 200)      # VPN pool address
    if random.random() < 0.5:
        writer.emit(6, 722022,
            "Group <SSL-VPN> User <%s> IP <%s> TCP SVC connection established "
            "without compression" % (user, client_ip))
        writer.emit(6, 113004,
            "AAA user authentication Successful : server = %s : user = %s : "
            "from %s (VPN, assigned %s)" % (DC01, user, client_ip, assigned))
    else:
        writer.emit(6, 722023,
            "Group <SSL-VPN> User <%s> IP <%s> TCP SVC connection closed "
            "(Duration %s)" % (user, client_ip, rnd_duration()))
 
 
def b_acl_deny(writer):
    """An occasional benign ACL deny — misconfigured client, port scan noise
    from the internet, etc. ASA 106023 = 'Deny ... by access-group'. A FEW of
    these are normal internet background radiation; a BURST is not (see lateral
    movement / brute force)."""
    src = random.choice(CUSTOMER_IPS)
    dport = random.choice([23, 3389, 445, 8080, 1433, 22])
    writer.emit(4, 106023,
        'Deny tcp src %s:%s/%d dst %s:%s/%d by access-group "OUTSIDE_IN"' % (
            IF_OUTSIDE, src, rnd_high_port(), IF_DMZ,
            random.choice([WEB01, APP01]), dport,
        ))
 
 
def b_dns_lookup(writer):
    """A benign outbound DNS query (UDP/53). ASA 302015/302016 for UDP."""
    wks_ip = random.choice(list(WORKSTATIONS.values()))
    cid = next_conn_id()
    writer.emit(6, 302015,
        "Built outbound UDP connection %d for %s:8.8.8.8/53 (8.8.8.8/53) "
        "to %s:%s/%d (%s/%d)" % (
            cid, IF_OUTSIDE, IF_WORKSTATIONS, wks_ip, rnd_high_port(),
            ASA_PUBLIC_IP, rnd_high_port(),
        ))
 
 
# (generator function, relative weight) — higher weight = more common.
BASELINE_EVENTS = [
    (b_employee_web,      25),
    (b_employee_teardown, 20),
    (b_customer_web,      22),
    (b_internal_service,  15),
    (b_dns_lookup,        10),
    (b_dc_auth_ok,         6),
    (b_vpn_session,        4),
    (b_acl_deny,           3),
]
_BASE_FUNCS = [f for f, w in BASELINE_EVENTS]
_BASE_WEIGHTS = [w for f, w in BASELINE_EVENTS]
 
 
def emit_one_baseline(writer):
    """Pick and emit a single weighted-random benign event."""
    fn = random.choices(_BASE_FUNCS, weights=_BASE_WEIGHTS, k=1)[0]
    fn(writer)
 
 
# =============================================================================
#  ATTACKER SCENARIOS (IOC / IOA)
# -----------------------------------------------------------------------------
#  Each scenario runs in its own thread so the benign baseline keeps flowing
#  while the attack unfolds — the malicious lines interleave with normal ones.
#
#  Every scenario function opens with a DETECTION GUIDANCE block:
#    * WHAT IT SIMULATES  — the real-world attacker behavior
#    * WHAT IT EMITS      — the exact ASA messages/fields produced
#    * HOW TO DETECT IT   — the signature/threshold to build in your IDS/IPS
#
#  Timings are COMPRESSED so a scenario is watchable within a short demo. In the
#  wild these unfold over minutes-to-hours; the comments note the real cadence.
# =============================================================================
 
def scenario_brute_force(writer):
    """SCENARIO 1 — VPN / DC BRUTE FORCE & PASSWORD SPRAY  (IOA)
 
    ============================ DETECTION GUIDANCE ==========================
    WHAT IT SIMULATES
        An external attacker hammering the SSL-VPN / AAA login from a single
        source IP. We model a PASSWORD SPRAY (one/few passwords tried across
        MANY usernames to avoid per-account lockout), ending in ONE success —
        i.e., the attacker guessed a valid credential.
 
    WHAT IT EMITS
        * A rapid burst of  %ASA-6-113005  "AAA user authentication Rejected"
          and %ASA-6-716039 "Authentication rejected" lines, each with a
          DIFFERENT username but the SAME source IP.
        * Terminated by a single %ASA-6-113004 "Authentication Successful" for
          one of the sprayed accounts, immediately followed by a 722022 SVC
          connection established — the attacker is now IN.
 
    HOW TO DETECT IT
        * Threshold rule: N or more 113005/716039 REJECTS from one src IP within
          a short window (e.g. >=10 in 60s). Real spray is slower but wide.
        * Correlation rule (higher fidelity): a burst of REJECTS across MANY
          distinct usernames from one IP, FOLLOWED BY a 113004 SUCCESS from that
          same IP -> credential compromise. Alert as high severity.
        * Enrich the source IP with geo/threat-intel; VPN auth failures from a
          foreign or hosting-provider IP raise confidence.
    ==========================================================================
    """
    attacker_ip = "45.135.%d.%d" % (random.randint(1, 254), random.randint(1, 254))
    note("[*] Scenario 1: brute force / password spray from %s" % attacker_ip)
 
    attempts = random.randint(14, 22)          # spray breadth; > typical lockout threshold
    sprayed = random.sample(SPRAY_USERNAMES, min(attempts, len(SPRAY_USERNAMES)))
    for user in sprayed:
        # Mix of WebVPN (716039) and generic AAA (113005) rejects, as a real
        # ASA would emit depending on the auth path.
        if random.random() < 0.5:
            writer.emit(6, 113005,
                "AAA user authentication Rejected : reason = Invalid password : "
                "server = %s : user = %s : from %s" % (DC01, user, attacker_ip))
        else:
            writer.emit(4, 716039,
                "Group <SSL-VPN> User <%s> IP <%s> Authentication rejected : "
                "reason = AAA failure" % (user, attacker_ip))
        time.sleep(random.uniform(0.4, 1.2))   # compressed; real spray is minutes apart
 
    # The payoff: one valid credential found -> success + VPN session established.
    winner = random.choice(USERS)
    writer.emit(6, 113004,
        "AAA user authentication Successful : server = %s : user = %s : from %s"
        % (DC01, winner, attacker_ip))
    writer.emit(6, 722022,
        "Group <SSL-VPN> User <%s> IP <%s> TCP SVC connection established "
        "without compression" % (winner, attacker_ip))
    note("[*] Scenario 1 complete: %d rejects then success as '%s'" % (attempts, winner))
 
 
def scenario_exfiltration(writer):
    """SCENARIO 2 — DATA EXFILTRATION  (IOC)
 
    ============================ DETECTION GUIDANCE ==========================
    WHAT IT SIMULATES
        A compromised internal SERVER (DB or app) shipping a large volume of
        data OUT to an unfamiliar external host — the classic 'staging then
        exfil' step, typically OFF-HOURS to avoid notice.
 
    WHAT IT EMITS
        * %ASA-6-302013 "Built outbound TCP connection" from SQL01/APP01 to a
          RARE external IP (a destination never seen in the baseline) on 443/8443.
        * %ASA-6-302014 "Teardown" for that connection carrying an ABNORMALLY
          LARGE 'bytes' value (gigabytes) — far outside the benign 2KB-900KB range.
        * Often several chunked connections to the same destination.
 
    HOW TO DETECT IT
        * Egress volume anomaly: teardown 'bytes' from an INTERNAL SERVER to an
          external IP that exceeds a baseline threshold (e.g. > 100MB single
          conn, or > 1GB/hour to one dst). Servers should rarely push data OUT.
        * Rare-destination scoring: first-time-seen external IP receiving data
          from a server segment = suspicious, especially off-hours.
        * Direction matters: SQL01/APP01 INITIATING outbound to the internet is
          itself abnormal for most small-biz servers — alert on the direction.
    ==========================================================================
    """
    # A destination NOT in the benign CUSTOMER_IPS pool -> "never seen before".
    exfil_dst = "185.220.%d.%d" % (random.randint(1, 254), random.randint(1, 254))
    src_host = random.choice([SQL01, APP01])
    note("[*] Scenario 2: exfiltration from %s to %s" % (src_host, exfil_dst))
 
    chunks = random.randint(3, 6)              # data split across several connections
    for _ in range(chunks):
        cid = next_conn_id()
        dport = random.choice([443, 8443])
        writer.emit(6, 302013,
            "Built outbound TCP connection %d for %s:%s/%d (%s/%d) "
            "to %s:%s/%d (%s/%d)" % (
                cid, IF_OUTSIDE, exfil_dst, dport, exfil_dst, dport,
                IF_SERVERS, src_host, rnd_high_port(), ASA_PUBLIC_IP, rnd_high_port(),
            ))
        time.sleep(random.uniform(1.0, 2.0))
        # Teardown with a HUGE byte count — 0.5-4 GB per chunk. This is the IOC.
        huge = rnd_bytes(500_000_000, 4_000_000_000)
        writer.emit(6, 302014,
            "Teardown TCP connection %d for %s:%s/%d to %s:%s/%d "
            "duration %s bytes %d TCP FINs" % (
                cid, IF_OUTSIDE, exfil_dst, dport, IF_SERVERS, src_host,
                rnd_high_port(), rnd_duration(), huge))
    note("[*] Scenario 2 complete: %d large outbound transfers" % chunks)
 
 
def scenario_c2_beacon(writer):
    """SCENARIO 3 — COMMAND & CONTROL (C2) BEACONING  (IOA)
 
    ============================ DETECTION GUIDANCE ==========================
    WHAT IT SIMULATES
        Malware on a workstation 'phoning home' to its C2 server at a REGULAR
        interval with small, consistent payloads (check-in / task polling).
 
    WHAT IT EMITS
        * Repeated %ASA-6-302013/302014 pairs from ONE workstation to ONE
          suspicious external IP, on a FIXED interval, each transferring a
          SMALL and LOW-VARIANCE number of bytes.
 
    HOW TO DETECT IT
        * Periodicity / low-jitter analysis: connections to the same dst at a
          near-constant cadence (e.g. every 30-60s +/- a little). Human browsing
          is bursty and irregular; beacons are metronomic.
        * Consistent small transfer size to a single external IP over a long
          window is a strong beacon indicator.
        * Rare/low-reputation destination + long-lived repetition. Count of
          distinct connections to one dst over an hour, with tight inter-arrival
          times, is the classic beacon signature.
 
        NOTE: interval here is COMPRESSED (~a few seconds) so the demo is quick.
        Real beacons are often 30s-1h apart with small jitter — tune BEACONS /
        the sleep below to teach realistic cadence.
    ==========================================================================
    """
    victim_name, victim_ip = random.choice(list(WORKSTATIONS.items()))
    c2_ip = "91.240.%d.%d" % (random.randint(1, 254), random.randint(1, 254))
    interval = random.uniform(4.0, 6.0)        # the tell-tale FIXED cadence (compressed)
    beacons = random.randint(8, 12)
    note("[*] Scenario 3: C2 beacon %s -> %s every ~%.1fs" % (victim_name, c2_ip, interval))
 
    for i in range(beacons):
        cid = next_conn_id()
        writer.emit(6, 302013,
            "Built outbound TCP connection %d for %s:%s/443 (%s/443) "
            "to %s:%s/%d (%s/%d)" % (
                cid, IF_OUTSIDE, c2_ip, c2_ip,
                IF_WORKSTATIONS, victim_ip, rnd_high_port(), ASA_PUBLIC_IP, rnd_high_port(),
            ))
        # Small, low-variance byte count — beacons carry little data.
        writer.emit(6, 302014,
            "Teardown TCP connection %d for %s:%s/443 to %s:%s/%d "
            "duration 0:00:%02d bytes %d TCP FINs" % (
                cid, IF_OUTSIDE, c2_ip, IF_WORKSTATIONS, victim_ip,
                rnd_high_port(), random.randint(1, 5), rnd_bytes(1_200, 3_500)))
        # Fixed interval + only tiny jitter = the periodicity a detector keys on.
        time.sleep(interval + random.uniform(-0.4, 0.4))
    note("[*] Scenario 3 complete: %d beacons to %s" % (beacons, c2_ip))
 
 
def scenario_priv_esc(writer):
    """SCENARIO 4 — PRIVILEGE ESCALATION  (IOA)
 
    ============================ DETECTION GUIDANCE ==========================
    WHAT IT SIMULATES
        An attacker (or rogue insider) who has a foothold escalating rights on
        the firewall itself: logging into the ASA management plane, jumping to
        privilege level 15 (enable/admin), and making configuration changes —
        e.g. weakening ACLs or adding an account.
 
    WHAT IT EMITS
        * %ASA-6-605005 "Login permitted" to the management interface, or
          %ASA-6-611101 user authentication, from an UNEXPECTED internal host.
        * %ASA-5-502103 "User priv level changed" (e.g. 1 -> 15).
        * %ASA-5-111008 "User executed the ... command" and
          %ASA-5-111010 "User made configuration change" — the smoking gun.
 
    HOW TO DETECT IT
        * Alert on ANY 502103 privilege escalation to level 15 outside a known
          change window / from an unexpected source IP or account.
        * Alert on 111008/111010 config changes not tied to an approved change
          ticket — especially 'username', 'aaa', 'access-list', 'no logging'.
        * Correlate: mgmt login (605005) -> priv change (502103) -> config edits
          (111010) in quick succession from one session = hands-on-keyboard
          admin abuse. Baseline admin logins should be rare and from known IPs.
    ==========================================================================
    """
    # Source is an internal workstation that normally has NO business on the
    # firewall's admin plane — that anomaly is half the signal.
    rogue_name, rogue_ip = random.choice(list(WORKSTATIONS.items()))
    acct = random.choice(["helpdesk", "svc_backup", "jsmith"])
    note("[*] Scenario 4: privilege escalation via %s from %s" % (acct, rogue_ip))
 
    writer.emit(6, 605005,
        "Login permitted from %s/%d to %s:%s/ssh for user \"%s\"" % (
            rogue_ip, rnd_high_port(), IF_WORKSTATIONS, "10.10.10.1", acct))
    time.sleep(random.uniform(1.0, 2.0))
    # The escalation itself: priv level 1 -> 15.
    writer.emit(5, 502103,
        "User priv level changed: Uname: %s From: 1 To: 15" % acct)
    time.sleep(random.uniform(0.8, 1.5))
    # Config changes an attacker would make to persist / weaken defenses.
    for cmd in [
        "configure terminal",
        "username backdoor password ***** privilege 15",
        "aaa authentication ssh console LOCAL",
        "no logging host inside 10.10.20.50",
    ]:
        writer.emit(5, 111008, 'User \"%s\" executed the \'%s\' command.' % (acct, cmd))
        writer.emit(5, 111010,
            "User \"%s\", running \"CLI\" from IP %s, executed \"%s\"" % (acct, rogue_ip, cmd))
        time.sleep(random.uniform(0.5, 1.2))
    note("[*] Scenario 4 complete: '%s' reached priv 15 and changed config" % acct)
 
 
def scenario_impossible_travel(writer):
    """SCENARIO 5 — PHISHING -> IMPOSSIBLE-TRAVEL VPN LOGIN  (IOC)
 
    ============================ DETECTION GUIDANCE ==========================
    WHAT IT SIMULATES
        A user's credentials are phished. The legitimate user logs in over VPN
        from their normal location; then, minutes later, the ATTACKER logs in
        successfully with the same account from a geographically impossible
        distance away — the two sessions could not both be the real user.
 
    WHAT IT EMITS
        * %ASA-6-113004 "Authentication Successful" + %ASA-6-722022 SVC connect
          for user X from a DOMESTIC ISP IP (the real user).
        * Shortly after, ANOTHER 113004 + 722022 SVC connect for the SAME user X
          from a FOREIGN IP in a distant country. Same account, two locations,
          minutes apart.
 
    HOW TO DETECT IT
        * Impossible-travel rule: two successful auths for one user whose source
          IP geolocations are separated by more distance than is travelable in
          the elapsed time. Requires GeoIP enrichment of the source IPs.
        * Concurrent-session rule: the same VPN account active from two distinct
          public IPs / countries at once = account sharing or compromise.
        * Lower-fidelity fallback: successful VPN auth for a user from a country
          they have never logged in from before (new-geo alert).
 
        NOTE: the two logins are seconds apart here for demo speed; the geo gap
        (e.g. US -> RU) is what makes them 'impossible', not the raw time.
    ==========================================================================
    """
    user = random.choice(USERS)
    # 'home' IP = domestic; 'foreign' IP = far away. (Comments name the geo so a
    # trainee can see the intent; a real detector derives geo from the IP.)
    home_ip = random.choice(CUSTOMER_IPS)                       # e.g. US / local ISP
    foreign_ip = "5.188.%d.%d" % (random.randint(1, 254), random.randint(1, 254))  # e.g. RU hosting
    note("[*] Scenario 5: impossible travel for '%s' (%s then %s)" % (user, home_ip, foreign_ip))
 
    # 1) The real user logs in normally.
    writer.emit(6, 113004,
        "AAA user authentication Successful : server = %s : user = %s : from %s "
        "(VPN, geo=US)" % (DC01, user, home_ip))
    writer.emit(6, 722022,
        "Group <SSL-VPN> User <%s> IP <%s> TCP SVC connection established "
        "without compression" % (user, home_ip))
 
    time.sleep(random.uniform(3.0, 6.0))       # minutes in reality; seconds for demo
 
    # 2) The attacker logs in as the SAME user from a distant country.
    writer.emit(6, 113004,
        "AAA user authentication Successful : server = %s : user = %s : from %s "
        "(VPN, geo=RU)" % (DC01, user, foreign_ip))
    writer.emit(6, 722022,
        "Group <SSL-VPN> User <%s> IP <%s> TCP SVC connection established "
        "without compression" % (user, foreign_ip))
    note("[*] Scenario 5 complete: dual login for '%s' from US and RU" % user)
 
 
def scenario_lateral_movement(writer):
    """SCENARIO 6 — LATERAL MOVEMENT  (IOA)   *** the segmentation lesson ***
 
    ============================ DETECTION GUIDANCE ==========================
    WHAT IT SIMULATES
        After compromising one workstation, the attacker pivots toward the
        server segment, probing/connecting to multiple internal hosts over
        remote-admin and file-sharing protocols (SMB/RDP/WinRM) to spread.
 
    WHAT IT EMITS
        * A FAN-OUT of %ASA-6-302013 "Built ... connection" from ONE workstation
          to MULTIPLE server-segment hosts (DC01, SQL01) on 445 (SMB),
          3389 (RDP), and 5985 (WinRM) — ports that benign workstation->server
          baseline traffic NEVER uses (baseline uses LDAP/DNS/SQL/APP instead).
        * Interspersed %ASA-4-106023 "Deny" lines where the ACL blocks the
          attacker from a host it isn't allowed to reach (probing).
        * Typically OFF-HOURS, when the office is quiet.
 
    HOW TO DETECT IT
        * Internal fan-out rule: one internal source opening 445/3389/5985 to
          several distinct internal destinations in a short window = pivoting.
        * Anomalous-port rule: workstation->server traffic on admin/SMB ports
          that are absent from the learned baseline for that host.
        * Burst of internal ACL denies from one source = enumeration/probing.
 
        *** WHY THIS IS THE TEACHING MOMENT ***
        The ASA can log this ONLY because workstations (10.10.10.0/24) and
        servers (10.10.20.0/24) are on SEPARATE segments it routes between. On a
        FLAT network, this east-west traffic would never touch the firewall and
        would be INVISIBLE here. Network segmentation is what turns lateral
        movement into something the perimeter device can even see — the security
        best practice and the detection both depend on it.
    ==========================================================================
    """
    attacker_name, attacker_ip = random.choice(list(WORKSTATIONS.items()))
    targets = [DC01, SQL01]
    admin_ports = [445, 3389, 5985]            # SMB, RDP, WinRM — the lateral-move tells
    note("[*] Scenario 6: lateral movement from %s across server segment" % attacker_ip)
 
    for target in targets:
        for port in admin_ports:
            if random.random() < 0.25:
                # Some hosts/ports are blocked by ACL -> a Deny (probing signal).
                writer.emit(4, 106023,
                    'Deny tcp src %s:%s/%d dst %s:%s/%d by access-group "WKS_OUT"' % (
                        IF_WORKSTATIONS, attacker_ip, rnd_high_port(),
                        IF_SERVERS, target, port))
            else:
                cid = next_conn_id()
                writer.emit(6, 302013,
                    "Built inbound TCP connection %d for %s:%s/%d (%s/%d) "
                    "to %s:%s/%d (%s/%d)" % (
                        cid, IF_WORKSTATIONS, attacker_ip, rnd_high_port(),
                        attacker_ip, rnd_high_port(),
                        IF_SERVERS, target, port, target, port,
                    ))
            time.sleep(random.uniform(0.6, 1.4))
    note("[*] Scenario 6 complete: fan-out to %d hosts on SMB/RDP/WinRM" % len(targets))
 
 
# Registry mapping operator commands -> (label, function).
SCENARIOS = {
    "1": ("VPN/DC brute force & password spray", scenario_brute_force),
    "brute": ("VPN/DC brute force & password spray", scenario_brute_force),
    "2": ("Data exfiltration", scenario_exfiltration),
    "exfil": ("Data exfiltration", scenario_exfiltration),
    "3": ("C2 beaconing", scenario_c2_beacon),
    "c2": ("C2 beaconing", scenario_c2_beacon),
    "4": ("Privilege escalation", scenario_priv_esc),
    "privesc": ("Privilege escalation", scenario_priv_esc),
    "5": ("Phishing -> impossible-travel login", scenario_impossible_travel),
    "travel": ("Phishing -> impossible-travel login", scenario_impossible_travel),
    "6": ("Lateral movement", scenario_lateral_movement),
    "lateral": ("Lateral movement", scenario_lateral_movement),
}
 
 
# =============================================================================
#  ENGINE  — baseline thread + interactive controller
# =============================================================================
 
class Engine:
    """Owns the baseline-traffic thread and dispatches scenario threads."""
 
    def __init__(self, writer, rate):
        self.writer = writer
        self.rate = rate
        self._stop = threading.Event()
        self._baseline_thread = threading.Thread(target=self._baseline_loop, daemon=True)
 
    def start(self):
        self._baseline_thread.start()
 
    def stop(self):
        self._stop.set()
 
    def _baseline_loop(self):
        """Continuously emit benign events at the target rate, scaled by the
        time-of-day activity multiplier so nights are quiet and workdays busy."""
        while not self._stop.is_set():
            emit_one_baseline(self.writer)
            # Effective interval = base interval / how-busy-we-are. Busier office
            # (multiplier ~1.0) -> shorter sleep -> more events/sec. Quiet night
            # (multiplier ~0.12) -> longer sleep -> far fewer events/sec.
            interval = (1.0 / self.rate) / max(0.05, activity_multiplier())
            # Poll the stop flag while sleeping so 'quit' is responsive.
            self._stop.wait(timeout=interval)
 
    def trigger(self, key):
        """Launch a scenario by operator command key, in its own daemon thread."""
        label, fn = SCENARIOS[key]
        t = threading.Thread(target=fn, args=(self.writer,), daemon=True)
        t.start()
        return label
 
 
MENU = """
  Cisco ASA Log Generator — scenario menu
  ---------------------------------------
    1 / brute     VPN/DC brute force & password spray   (IOA)
    2 / exfil     Data exfiltration                     (IOC)
    3 / c2        C2 beaconing                          (IOA)
    4 / privesc   Privilege escalation                  (IOA)
    5 / travel    Phishing -> impossible-travel login   (IOC)
    6 / lateral   Lateral movement                      (IOA)
    list          show this menu
    quit / q      stop the generator
"""
 
 
def interactive_loop(engine, writer):
    """Read operator commands from stdin and trigger scenarios. Baseline traffic
    keeps flowing the entire time in the background thread."""
    note(MENU)
    note("[*] Baseline traffic running at ~%.1f events/sec (peak). "
         "Type a number/name to inject a scenario.\n" % engine.rate)
    while True:
        try:
            cmd = input("asa> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            break
        if cmd in ("quit", "q", "exit"):
            break
        if cmd in ("list", "help", "?", "menu"):
            note(MENU)
            continue
        if cmd == "":
            continue
        if cmd in SCENARIOS:
            label = engine.trigger(cmd)
            note("[+] Injecting scenario: %s" % label)
        else:
            note("[!] Unknown command '%s'. Type 'list' for the menu." % cmd)
    note("\n[*] Stopping... (%d total lines written)" % writer.count)
 
 
def main():
    parser = argparse.ArgumentParser(
        description="Real-time Cisco ASA syslog generator for blue-team training.")
    parser.add_argument("--file", default=DEFAULT_LOG_FILE,
                        help="output log file (appended). Default: %s" % DEFAULT_LOG_FILE)
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE,
                        help="peak benign events/sec. Default: %s" % DEFAULT_RATE)
    parser.add_argument("--stdout", action="store_true",
                        help="also mirror every log line to stdout")
    parser.add_argument("--auto", metavar="KEY",
                        help="non-interactive: inject one scenario (e.g. 'brute') "
                             "then run baseline. Useful for scripted/headless demos.")
    parser.add_argument("--duration", type=float, default=None,
                        help="with --auto/headless: seconds to run before exiting.")
    args = parser.parse_args()
 
    writer = LogWriter(args.file, mirror_stdout=args.stdout)
    engine = Engine(writer, args.rate)
    engine.start()
    note("[*] Writing Cisco ASA logs to: %s" % args.file)
 
    # Headless / scripted mode: optionally fire one scenario, run for a fixed
    # duration, then exit cleanly. Handy for automated lab setup.
    if args.auto or args.duration is not None:
        if args.auto:
            if args.auto in SCENARIOS:
                label = engine.trigger(args.auto)
                note("[+] (auto) Injecting scenario: %s" % label)
            else:
                note("[!] Unknown --auto scenario '%s'" % args.auto)
        run_for = args.duration if args.duration is not None else 30.0
        try:
            time.sleep(run_for)
        except KeyboardInterrupt:
            pass
        engine.stop()
        writer.close()
        note("[*] Done. %d total lines written to %s" % (writer.count, args.file))
        return
 
    # Normal interactive mode.
    try:
        interactive_loop(engine, writer)
    finally:
        engine.stop()
        writer.close()
 
 
if __name__ == "__main__":
    main()
