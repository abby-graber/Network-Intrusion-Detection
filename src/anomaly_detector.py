import math

# =====================================================
# Z-SCORE ANOMALY DETECTION
# =====================================================

# Initial values from the proposal. The current normal dataset has
# only one 5-minute window (sigma = 0), so we use these for now.
MU = 4.0
SIGMA = 1.5
Z_THRESHOLD = 3.0


def calculate_z_score(x, mu=MU, sigma=SIGMA):
    """Z = (x - mu) / sigma"""
    return (x - mu) / sigma


def port_threshold(mu=MU, sigma=SIGMA, z=Z_THRESHOLD):
    """T = mu + Z*sigma, rounded up -> 4 + 3(1.5) = 8.5 -> 9 ports"""
    return math.ceil(mu + z * sigma)


def detect_anomalies(windows_df, mu=MU, sigma=SIGMA, z_threshold=Z_THRESHOLD):
    """Add a Z-score and an anomaly flag to every window snapshot."""
    df = windows_df.copy()
    raw_z = df["unique_dst_ports"].apply(
        lambda x: calculate_z_score(x, mu, sigma))
    df["is_anomaly"] = raw_z >= z_threshold     # decide on the exact value
    df["z_score"] = raw_z.round(2)               # round only for display
    return df


def assess(row):
    """
    Use the supporting indicators to describe an anomaly.
    (They never cancel the Z-score alert; they only label it.)
    """
    reasons = []
    if row["low_handshake"]:
        reasons.append("low TCP handshake completion")
    if row["regular_timing"]:
        reasons.append(f"machine-regular timing (every {row['mean_interval']}s)")
    if row["unusual_targets"]:
        reasons.append(f"{row['unusual_pairs']} host/port pairs not seen in baseline")

    if row["low_handshake"] or len(reasons) >= 2:
        return "LIKELY PORT SCAN", "HIGH", reasons
    if row["handshake_ratio"] is not None and row["handshake_ratio"] >= 0.9:
        return "POSSIBLE LEGITIMATE SCANNER (e.g. monitoring server)", "LOW", reasons
    return "SUSPICIOUS ACTIVITY DETECTED", "MEDIUM", reasons


if __name__ == "__main__":
    # Worked example from the guide: 10 ports -> Z = 4 -> alert
    z = calculate_z_score(10)
    print(f"x=10 -> Z = {z:.2f} -> {'ALERT' if z >= Z_THRESHOLD else 'normal'}")
    for z in [2, 2.5, 3, 3.5]:
        print(f"Z={z}: alert at >= {port_threshold(z=z)} ports")