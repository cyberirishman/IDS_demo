#!/usr/bin/env python3
# =============================================================================
#  asa_detector.py  —  STARTER real-time detection skeleton
# -----------------------------------------------------------------------------
#  A reference IDS/IPS/DLP-style detector for the Cisco ASA log stream produced
#  by asa_log_generator.py. It demonstrates the full pipeline from the build
#  spec (see IDS_DETECTION.md):
#
#      INGEST  ->  PARSE  ->  NORMALIZE  ->  DETECT  ->  ALERT
#
#  This is a STARTER: it ships the parsing layer plus TWO detectors that
#  showcase both detector paradigms. Adding the remaining four scenarios is
#  just writing another Detector subclass and registering it in build_engine().
#
#      1. PrivEscDetector   — STATELESS signature + light session correlation
#                             (privilege escalation: %ASA-5-502103 / 111008 / 111010)
#      2. BruteForceDetector— STATEFUL sliding-window counter + escalation
#                             (password spray: 113005 / 716039 rejects -> 113004 success)
#
#  Standard library only. Python 3.8+.
#
#  USAGE
#  -----
#     # Follow a live log (default) — run the generator in another terminal:
#     python3 asa_detector.py --file asa_firewall.log
#
#     # Replay an existing log from the beginning, then exit:
#     python3 asa_detector.py --file asa_firewall.log --replay
#
#     # Emit alerts as JSON lines (for piping into another tool):
#     python3 asa_detector.py --file asa_firewall.log --json
# =============================================================================
 
import argparse
import collections
import datetime
import json
import re
import sys
import time
 
 
# =============================================================================
#  PARSE LAYER
# -----------------------------------------------------------------------------
#  Every ASA line shares one envelope; the body varies by message ID. We parse
#  the envelope once, then dispatch to a per-msgid body parser to pull out the
#  fields our detectors care about. Unknown message IDs still parse at the
#  envelope level (so you can add detectors later without touching this layer).
# =============================================================================
 
# <PRI>Mmm DD YYYY HH:MM:SS  HOSTNAME  : %ASA-<sev>-<msgid>: <body>
ENVELOPE_RE = re.compile(
    r"^<(?P<pri>\d+)>"
    r"(?P<ts>\w{3} \d{2} \d{4} \d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) : "
    r"%ASA-(?P<sev>\d)-(?P<msgid>\d+): "
    r"(?P<body>.*)$"
)
 
# ---- Body parsers: msgid -> (compiled regex, semantic 'type' label) ---------
# Each regex uses named groups that become fields on the normalized event.
BODY_PARSERS = {
    # --- Authentication (used by BruteForceDetector) ---
    113004: (re.compile(r"user = (?P<user>\S+) : from (?P<from_ip>[\d.]+)"),
             "auth_success"),
    113005: (re.compile(r"user = (?P<user>\S+) : from (?P<from_ip>[\d.]+)"),
             "auth_reject"),
    716039: (re.compile(r"User <(?P<user>[^>]+)> IP <(?P<from_ip>[^>]+)>"),
             "auth_reject"),
    722022: (re.compile(r"User <(?P<user>[^>]+)> IP <(?P<from_ip>[^>]+)>"),
             "vpn_session"),
 
    # --- Admin plane (used by PrivEscDetector) ---
    605005: (re.compile(r'Login permitted from (?P<src_ip>[\d.]+)/\d+ .* '
                        r'for user "(?P<user>[^"]+)"'),
             "mgmt_login"),
    502103: (re.compile(r"Uname: (?P<user>\S+) From: (?P<from_lvl>\d+) "
                        r"To: (?P<to_lvl>\d+)"),
             "priv_change"),
    111008: (re.compile(r'User "(?P<user>[^"]+)" executed the '
                        r"'(?P<command>[^']+)'"),
             "cmd_exec"),
    111010: (re.compile(r'User "(?P<user>[^"]+)", running "[^"]+" from IP '
                        r'(?P<src_ip>[\d.]+), executed "(?P<command>[^"]+)"'),
             "config_change"),
 
    # --- Connection / DLP primitives (parsed for FUTURE detectors; no detector
    #     below uses them yet, but they show how to extend the parse layer) ---
    302013: (re.compile(r"Built (?P<direction>inbound|outbound) "
                        r"(?P<proto>TCP|UDP) connection \d+ for "
                        r"(?P<src_if>\w+):(?P<src_ip>[\d.]+)/(?P<src_port>\d+).* to "
                        r"(?P<dst_if>\w+):(?P<dst_ip>[\d.]+)/(?P<dst_port>\d+)"),
             "conn_built"),
    302014: (re.compile(r"Teardown TCP connection \d+ for "
                        r"(?P<a_if>\w+):(?P<a_ip>[\d.]+)/\d+ to "
                        r"(?P<b_if>\w+):(?P<b_ip>[\d.]+)/\d+ duration [\d:]+ "
                        r"bytes (?P<bytes>\d+)"),
             "conn_teardown"),
    106023: (re.compile(r"Deny (?P<proto>\w+) src "
                        r"(?P<src_if>\w+):(?P<src_ip>[\d.]+)/\d+ dst "
                        r"(?P<dst_if>\w+):(?P<dst_ip>[\d.]+)/(?P<dst_port>\d+)"),
             "acl_deny"),
}
 
 
def parse_ts(ts_str):
    """Turn an ASA timestamp ('Aug 02 2026 14:23:01') into epoch seconds.
 
    We key all time-window math on LOG time, not wall-clock, so replaying a
    saved log behaves identically to watching a live one.
    """
    dt = datetime.datetime.strptime(ts_str, "%b %d %Y %H:%M:%S")
    return dt.timestamp()
 
 
def parse_line(line):
    """Parse one raw syslog line into a normalized event dict, or None.
 
    Returned event always has: ts (epoch), ts_str, msgid, sev, type, raw.
    Plus whatever named fields the body parser extracted (user, from_ip, ...).
    """
    m = ENVELOPE_RE.match(line.rstrip("\n"))
    if not m:
        return None  # not an ASA line we recognize
    msgid = int(m.group("msgid"))
    event = {
        "ts": parse_ts(m.group("ts")),
        "ts_str": m.group("ts"),
        "msgid": msgid,
        "sev": int(m.group("sev")),
        "type": "other",
        "raw": line.rstrip("\n"),
    }
    parser = BODY_PARSERS.get(msgid)
    if parser:
        regex, type_label = parser
        event["type"] = type_label
        bm = regex.search(m.group("body"))
        if bm:
            event.update(bm.groupdict())  # merge extracted fields
    return event
 
 
# =============================================================================
#  ALERTING
# =============================================================================
 
class Alert:
    """A structured detection result. Mirrors the alert schema in the spec."""
 
    def __init__(self, scenario, severity, mitre, event, entities, message,
                 action=""):
        self.scenario = scenario
        self.severity = severity            # LOW / MEDIUM / HIGH / CRITICAL
        self.mitre = mitre
        self.ts_str = event.get("ts_str", "")
        self.entities = entities
        self.message = message
        self.action = action
 
    def as_dict(self):
        return {
            "scenario": self.scenario,
            "severity": self.severity,
            "mitre": self.mitre,
            "timestamp": self.ts_str,
            "entities": self.entities,
            "message": self.message,
            "recommended_action": self.action,
        }
 
 
# =============================================================================
#  DETECTORS
# -----------------------------------------------------------------------------
#  Contract: each detector implements process(event) -> list[Alert]. The engine
#  feeds every parsed event to every detector in order. Detectors keep their own
#  state and are responsible for de-duplicating their own alerts (see _cooldown).
# =============================================================================
 
class Detector:
    """Base class: shared alert-cooldown so we don't fire on every single line
    of a burst. Cooldown is measured in LOG time, keyed by an entity string."""
 
    COOLDOWN = 120.0  # seconds (log time) to suppress a repeat alert per key
 
    def __init__(self):
        self._last_alert = {}  # key -> last alert epoch
 
    def _cool(self, key, ts):
        """Return True if we should SUPPRESS (still within cooldown for key)."""
        last = self._last_alert.get(key)
        if last is not None and (ts - last) < self.COOLDOWN:
            return True
        self._last_alert[key] = ts
        return False
 
    def process(self, event):
        raise NotImplementedError
 
 
class PrivEscDetector(Detector):
    """DETECTOR 1 — Privilege escalation  (stateless signature + correlation)
    MITRE T1548 / T1136 / T1562.001
 
    Strategy (from IDS_DETECTION.md 3.4):
      * FIRE immediately on a privilege jump to level 15 (502103 To:15).
      * FIRE on config/command changes touching sensitive keywords
        (username, aaa, access-list, no logging, password) via 111008/111010.
      * ESCALATE to CRITICAL when we can correlate, within a session window,
        a mgmt login (605005) -> priv change (502103) -> config edit (111010)
        by the same user = hands-on-keyboard admin abuse.
 
    This shows the 'signature' paradigm: most of the value is a direct match on
    a single high-signal event, enriched by a little per-user memory.
    """
 
    SESSION_WINDOW = 300.0  # seconds: how long login/priv-up 'count' toward correlation
    SENSITIVE = re.compile(r"username|aaa|access-list|no logging|password",
                           re.IGNORECASE)
 
    def __init__(self):
        super().__init__()
        # Per-user short-term memory of the escalation chain.
        self._session = collections.defaultdict(dict)  # user -> {login_ts, privup_ts}
 
    def process(self, event):
        alerts = []
        user = event.get("user")
        ts = event["ts"]
        etype = event["type"]
 
        # Remember an admin-plane login so we can correlate later.
        if etype == "mgmt_login" and user:
            self._session[user]["login_ts"] = ts
 
        # --- Signature: privilege escalation to level 15 ---
        if etype == "priv_change" and event.get("to_lvl") == "15":
            self._session[user]["privup_ts"] = ts
            if not self._cool("privesc:%s" % user, ts):
                alerts.append(Alert(
                    "privilege_escalation", "HIGH", "T1548",
                    event, {"user": user},
                    "User '%s' privilege level changed to 15 (enable/admin)." % user,
                    "Verify against change control; investigate the session."))
 
        # --- Signature: sensitive config change ---
        # Anchor on 111010 (config_change), the canonical "made a config change"
        # event. The ASA also emits 111008 (cmd_exec) for the same command, so
        # keying on one message type avoids double-counting a single change.
        if etype == "config_change":
            cmd = event.get("command", "")
            if self.SENSITIVE.search(cmd):
                # Correlate: was there a recent priv-up (and login) for this user?
                sess = self._session.get(user, {})
                privup = sess.get("privup_ts")
                login = sess.get("login_ts")
                correlated = (
                    privup is not None and (ts - privup) <= self.SESSION_WINDOW
                    and login is not None and (ts - login) <= self.SESSION_WINDOW
                )
                sev = "CRITICAL" if correlated else "HIGH"
                scen = ("privesc_hands_on_keyboard" if correlated
                        else "sensitive_config_change")
                key = "cfg:%s" % user
                # 'no logging' is defense-evasion — never suppress it.
                if "no logging" in cmd.lower() or not self._cool(key, ts):
                    msg = "User '%s' changed sensitive config: %r" % (user, cmd)
                    if correlated:
                        msg += "  [correlated login->priv15->config in one session]"
                    alerts.append(Alert(
                        scen, sev, "T1562.001", event,
                        {"user": user, "src_ip": event.get("src_ip")},
                        msg, "Roll back change; isolate device session."))
        return alerts
 
 
class BruteForceDetector(Detector):
    """DETECTOR 2 — VPN/DC brute force & password spray  (stateful window)
    MITRE T1110 / T1110.003
 
    Strategy (from IDS_DETECTION.md 3.1):
      * Keep a sliding window of auth REJECTS (113005 / 716039) per source IP.
      * FIRE 'password spray' when one IP accumulates >= FAIL_THRESHOLD rejects
        across >= USER_THRESHOLD distinct usernames within WINDOW.
      * ESCALATE to CRITICAL when a SUCCESS (113004) arrives from a source IP
        that just produced a spray = the attacker guessed a valid credential.
 
    This shows the 'stateful counter' paradigm: no single event is malicious;
    the pattern over a time window is.
    """
 
    WINDOW = 120.0          # seconds of log time to remember rejects
    FAIL_THRESHOLD = 10     # rejects from one IP within WINDOW to call it spray
    USER_THRESHOLD = 5      # distinct usernames sprayed (spray != single-user brute)
 
    def __init__(self):
        super().__init__()
        # src_ip -> deque of (ts, user) rejects within the window.
        self._rejects = collections.defaultdict(collections.deque)
        # Remember IPs we've flagged as spraying, so a later success escalates.
        self._sprayed = {}   # src_ip -> ts flagged
 
    def _evict(self, dq, now):
        while dq and (now - dq[0][0]) > self.WINDOW:
            dq.popleft()
 
    def process(self, event):
        alerts = []
        etype = event["type"]
        src = event.get("from_ip")
        ts = event["ts"]
        if not src:
            return alerts
 
        # --- Accumulate rejects and test the spray threshold ---
        if etype == "auth_reject":
            dq = self._rejects[src]
            dq.append((ts, event.get("user")))
            self._evict(dq, ts)
            distinct_users = len({u for _, u in dq})
            if (len(dq) >= self.FAIL_THRESHOLD
                    and distinct_users >= self.USER_THRESHOLD):
                self._sprayed[src] = ts
                if not self._cool("spray:%s" % src, ts):
                    alerts.append(Alert(
                        "password_spray", "MEDIUM", "T1110.003", event,
                        {"src_ip": src, "distinct_users": distinct_users,
                         "rejects": len(dq)},
                        "Source %s produced %d auth rejects across %d users in "
                        "%ds." % (src, len(dq), distinct_users, self.WINDOW),
                        "Block source IP; watch for a follow-on success."))
 
        # --- A success from a recently-spraying IP = credential compromise ---
        elif etype == "auth_success":
            flagged = self._sprayed.get(src)
            recent_rejects = len(self._rejects.get(src, ()))
            if (flagged is not None and (ts - flagged) <= self.WINDOW) \
                    or recent_rejects >= self.FAIL_THRESHOLD:
                # Do NOT cool this one down — a successful compromise is the
                # single most important alert this detector can raise.
                alerts.append(Alert(
                    "brute_force_success", "CRITICAL", "T1110.003", event,
                    {"src_ip": src, "user": event.get("user")},
                    "SUCCESSFUL login for '%s' from %s immediately after a "
                    "brute-force/spray burst — likely credential compromise."
                    % (event.get("user"), src),
                    "Disable account, force credential reset, block source IP."))
        return alerts
 
 
def build_engine():
    """Register the active detectors. Add new ones here as you implement the
    remaining scenarios (exfil/DLP, C2 beacon, impossible travel, lateral)."""
    return [PrivEscDetector(), BruteForceDetector()]
 
 
# =============================================================================
#  ENGINE + INGEST
# =============================================================================
 
SEV_TAG = {"LOW": "·", "MEDIUM": "!", "HIGH": "!!", "CRITICAL": "!!!"}
 
 
def emit_alert(alert, as_json):
    """Print an alert. JSON line to stdout (for piping) or a human summary."""
    if as_json:
        sys.stdout.write(json.dumps(alert.as_dict()) + "\n")
        sys.stdout.flush()
    else:
        d = alert.as_dict()
        sys.stdout.write(
            "[%s] %-28s %-9s %s\n    %s\n" % (
                SEV_TAG.get(d["severity"], "?"), d["scenario"],
                d["severity"] + "/" + d["mitre"], d["timestamp"], d["message"]))
        sys.stdout.flush()
 
 
def follow(path, from_start):
    """Generator yielding lines. If from_start is False, start at EOF and block
    for new lines (like `tail -F`). Basic — does not chase log rotation."""
    fh = open(path, "r")
    if not from_start:
        fh.seek(0, 2)  # jump to end
    while True:
        line = fh.readline()
        if line:
            yield line
        else:
            time.sleep(0.2)  # no new data; poll again
 
 
def replay(path):
    """Generator yielding every line in the file once, then stopping."""
    with open(path, "r") as fh:
        for line in fh:
            yield line
 
 
def main():
    ap = argparse.ArgumentParser(
        description="Starter real-time detector for Cisco ASA logs.")
    ap.add_argument("--file", default="asa_firewall.log",
                    help="log file to read. Default: asa_firewall.log")
    ap.add_argument("--replay", action="store_true",
                    help="read the whole file once and exit (else follow live)")
    ap.add_argument("--from-start", action="store_true",
                    help="when following, start at the beginning of the file")
    ap.add_argument("--json", action="store_true",
                    help="emit alerts as JSON lines instead of a text summary")
    args = ap.parse_args()
 
    detectors = build_engine()
    source = replay(args.file) if args.replay else follow(args.file, args.from_start)
 
    sys.stderr.write("[*] Detector online — watching %s with %d detectors: %s\n" % (
        args.file, len(detectors),
        ", ".join(d.__class__.__name__ for d in detectors)))
 
    parsed = matched = alerted = 0
    try:
        for line in source:
            event = parse_line(line)
            if event is None:
                continue
            parsed += 1
            if event["type"] != "other":
                matched += 1
            for det in detectors:
                for alert in det.process(event):
                    alerted += 1
                    emit_alert(alert, args.json)
    except KeyboardInterrupt:
        pass
    finally:
        sys.stderr.write(
            "\n[*] Stopped. Parsed %d ASA lines (%d with known fields), "
            "raised %d alerts.\n" % (parsed, matched, alerted))
 
 
if __name__ == "__main__":
    main()
