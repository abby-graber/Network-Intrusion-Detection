from pathlib import Path
import pandas as pd

try:
    from .traffic_analyzer import (NORMAL_CONN_LOG, MONITOR_CONN_LOG, SCAN_CONN_LOG,
                                   WINDOW_SECONDS, load_connections,
                                   build_host_port_profile, analyze_traffic)
    from .anomaly_detector import detect_anomalies, assess, port_threshold, Z_THRESHOLD
except ImportError:
    from traffic_analyzer import (NORMAL_CONN_LOG, MONITOR_CONN_LOG, SCAN_CONN_LOG,
                                  WINDOW_SECONDS, load_connections,
                                  build_host_port_profile, analyze_traffic)
    from anomaly_detector import detect_anomalies, assess, port_threshold, Z_THRESHOLD

ALERT_OUTPUT = Path(__file__).resolve().parent.parent / "results" / "detection_results.csv"

# =====================================================
# ANOMALY ALERTS
# =====================================================

def print_alert(alert):
    print("====================================")
    print("NETWORK ANOMALY ALERT")
    print("====================================")
    print(f"Source IP: {alert['src_ip']}")
    print(f"Observation Window: {WINDOW_SECONDS // 60} minutes")
    print(f"Unique Destination Ports: {alert['unique_dst_ports']}")
    print(f"Calculated Z-Score: {alert['z_score']:.2f}")
    print(f"Severity: {alert['severity']}")
    print(f"Status: {alert['assessment']}")
    print(f"Time to Alert: {alert['time_to_alert_s']:.1f} seconds")
    for r in alert["reasons"]:
        print(f"  - {r}")
    print("====================================\n")


def generate_alerts(scored_df, dataset_name):
    """
    One alert per host per episode: the first anomalous window raises
    the alert; the host is re-armed only after it returns to normal.
    (Otherwise one scan would create an alert for every probe.)
    """
    alerts = []
    alerting_hosts = set()

    for _, row in scored_df.iterrows():
        host = row["src_ip"]
        if not row["is_anomaly"]:
            alerting_hosts.discard(host)
            continue
        if host in alerting_hosts:
            continue
        alerting_hosts.add(host)

        assessment, severity, reasons = assess(row)
        alert = {
            "dataset": dataset_name,
            "src_ip": host,
            "window_start": row["window_start"],
            "window_end": row["window_end"],
            "unique_dst_ports": row["unique_dst_ports"],
            "z_score": row["z_score"],
            "severity": severity,
            "assessment": assessment,
            "handshake_ratio": row["handshake_ratio"],
            "interval_cv": row["interval_cv"],
            "unusual_ratio": row["unusual_ratio"],
            "time_to_alert_s": row["seconds_since_first_seen"],
            "reasons": reasons,
        }
        print_alert(alert)
        alerts.append(alert)

    return alerts


def save_alerts(alerts, path=ALERT_OUTPUT):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(alerts, columns=[
        "dataset", "src_ip", "window_start", "window_end", "unique_dst_ports",
        "z_score", "severity", "assessment", "handshake_ratio", "interval_cv",
        "unusual_ratio", "time_to_alert_s", "reasons"])
    df["reasons"] = df["reasons"].apply(lambda r: "; ".join(r))
    df.to_csv(path, index=False)
    print(f"Alerts saved: {path}")


# =====================================================
# RUN THE IDS ON ALL THREE DATASETS
# =====================================================

def main():
    normal_df = load_connections(NORMAL_CONN_LOG)
    profile = build_host_port_profile(normal_df)

    print(f"Alert threshold: Z >= {Z_THRESHOLD} "
          f"(>= {port_threshold()} unique ports in 5 minutes)\n")

    all_alerts = []
    for name, path in [("normal", NORMAL_CONN_LOG),
                       ("monitoring", MONITOR_CONN_LOG),
                       ("port_scan", SCAN_CONN_LOG)]:
        print(f"---------- {name} ----------")
        windows = analyze_traffic(load_connections(path), profile)
        scored = detect_anomalies(windows)
        alerts = generate_alerts(scored, name)
        if not alerts:
            print(f"No alerts (max unique ports = {scored['unique_dst_ports'].max()})\n")
        all_alerts.extend(alerts)

    save_alerts(all_alerts)


if __name__ == "__main__":
    main()