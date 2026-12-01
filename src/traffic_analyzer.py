from collections import deque
import numpy as np
import pandas as pd

try:
    from . import config
    from .zeek_io import load_conn_log      
except ImportError:
    import config
    from zeek_io import load_conn_log        

NORMAL_CONN_LOG = config.NORMAL_CONN_LOG
MONITOR_CONN_LOG = config.MONITOR_CONN_LOG
SCAN_CONN_LOG = config.SCAN_CONN_LOG
WINDOW_SECONDS = config.WINDOW_SECONDS
COMPLETED_STATES = config.COMPLETED_STATES


def load_connections(filepath):
    df = load_conn_log(filepath)
    df["ts"] = pd.to_numeric(df["ts"], errors="coerce")
    df["id.resp_p"] = pd.to_numeric(df["id.resp_p"], errors="coerce")
    df = df.dropna(subset=["ts", "id.orig_h", "id.resp_p"])
    df["id.resp_p"] = df["id.resp_p"].astype(int)
    return df.sort_values("ts").reset_index(drop=True)


# Sliding Window
class SlidingWindow:
    def __init__(self, window_seconds=WINDOW_SECONDS):
        self.window_seconds = window_seconds
        self.events = deque()

    def add(self, conn):
        """conn is one row of the conn.log (a dict or pandas Series)."""
        self.events.append(conn)
        self.evict(conn["ts"])

    def evict(self, now):
        cutoff = now - self.window_seconds
        while self.events and self.events[0]["ts"] < cutoff:
            self.events.popleft()

    def connections(self):
        return list(self.events)


# Unique Destination Port Counting
def count_unique_ports(events):
    """Number of different destination ports in the window."""
    ports = {int(e["id.resp_p"]) for e in events}
    return len(ports), sorted(ports)

def classify_handshake(conn):
    if str(conn.get("proto", "tcp")).lower() != "tcp":
        return "n/a"
    state = str(conn.get("conn_state", "-"))
    history = str(conn.get("history", "-"))

    if state in COMPLETED_STATES or ("S" in history and "h" in history and "A" in history):
        return "completed"
    if state == "REJ":
        return "rejected"
    return "incomplete"          


def handshake_stats(events):
    results = [classify_handshake(e) for e in events]
    tcp = [r for r in results if r != "n/a"]
    completed = tcp.count("completed")
    ratio = completed / len(tcp) if tcp else None
    return {
        "tcp_attempts": len(tcp),
        "handshakes_completed": completed,
        "handshake_ratio": ratio,
        # flag only if we have at least 3 TCP attempts and < 50% completed
        "low_handshake": (ratio is not None
                          and len(tcp) >= config.MIN_TCP_ATTEMPTS
                          and ratio < config.LOW_HANDSHAKE_RATIO),
    }


# Connection Timing Analysis
def timing_stats(events):
    times = np.array([e["ts"] for e in events], dtype=float)
    gaps = np.diff(times)
    if len(gaps) == 0:
        return {"mean_interval": None, "interval_cv": None, "regular_timing": False}

    mean = gaps.mean()
    cv = gaps.std() / mean if mean > 0 else None
    return {
        "mean_interval": round(float(mean), 3),
        "interval_cv": None if cv is None else round(float(cv), 3),
        # need at least 5 gaps before calling it "regular"
        "regular_timing": (cv is not None
                           and len(gaps) >= config.MIN_TIMING_GAPS
                           and cv < config.REGULAR_TIMING_CV),
    }


# Unusual HOST/PORT Analysis
def build_host_port_profile(normal_df):
    return set(zip(normal_df["id.resp_h"], normal_df["id.resp_p"].astype(int)))


def unusual_host_port_stats(events, profile):
    pairs = {(e["id.resp_h"], int(e["id.resp_p"])) for e in events}
    unusual = sorted(p for p in pairs if p not in profile)
    ratio = len(unusual) / len(pairs) if pairs else 0
    return {
        "unusual_pairs": len(unusual),
        "unusual_ratio": round(ratio, 3),
        "unusual_targets": ratio >= config.UNUSUAL_PAIR_RATIO,
    }


def analyze_traffic(df, profile):
    required = {"ts", "id.orig_h", "id.resp_h", "id.resp_p"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}")
    if df.empty:
        return pd.DataFrame()

    df = df.sort_values("ts").reset_index(drop=True)   # windows need time order
    windows = {}        # source IP -> SlidingWindow
    first_seen = {}     # source IP -> first timestamp
    rows = []

    for _, conn in df.iterrows():
        src = conn["id.orig_h"]
        window = windows.setdefault(src, SlidingWindow())
        first_seen.setdefault(src, conn["ts"])
        window.add(conn)

        events = window.connections()
        unique_count, ports = count_unique_ports(events)

        rows.append({
            "src_ip": src,
            "window_start": conn["ts"] - WINDOW_SECONDS,
            "window_end": conn["ts"],
            "seconds_since_first_seen": conn["ts"] - first_seen[src],
            "connections": len(events),
            "unique_dst_ports": unique_count,
            "dst_ports": ports,
            **handshake_stats(events),
            **timing_stats(events),
            **unusual_host_port_stats(events, profile),
        })

    return pd.DataFrame(rows)