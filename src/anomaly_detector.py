import math

try:
    from . import config
    from .detection_params import load_detection_params
except ImportError:
    import config
    from detection_params import load_detection_params


# Z-SCORE Anomaly Detection
def calculate_z_score(x, mu, sigma):
    if sigma <= 0:
        raise ValueError("sigma must be positive to compute a Z-score")
    return (x - mu) / sigma


def port_threshold(mu, sigma, z):
    return math.ceil(mu + z * sigma)


def detect_anomalies(windows_df, params=None):
    
    if params is None:
        params = load_detection_params()
    mu, sigma, z_threshold = params["mu"], params["sigma"], params["z"]

    df = windows_df.copy()
    raw_z = df["unique_dst_ports"].apply(
        lambda x: calculate_z_score(x, mu, sigma))
    df["is_anomaly"] = raw_z >= z_threshold     # decide on the exact value
    df["z_score"] = raw_z.round(2)               # round only for display
    return df


def assess(row):

    reasons = []
    if row["low_handshake"]:
        reasons.append("low TCP handshake completion")
    if row["regular_timing"]:
        reasons.append(f"machine-regular timing (every {row['mean_interval']}s)")
    if row["unusual_targets"]:
        reasons.append(f"{row['unusual_pairs']} host/port pairs not seen in baseline")

    if row["low_handshake"] or len(reasons) >= 2:
        return "LIKELY PORT SCAN", "HIGH", reasons
    if (row["handshake_ratio"] is not None
            and row["handshake_ratio"] >= config.LEGIT_HANDSHAKE_RATIO):
        return "POSSIBLE LEGITIMATE SCANNER (e.g. monitoring server)", "LOW", reasons
    return "SUSPICIOUS ACTIVITY DETECTED", "MEDIUM", reasons


if __name__ == "__main__":
    p = load_detection_params()
    print(f"Learned baseline: mu = {p['mu']:.3f}, sigma = {p['sigma']:.3f}")
    print(f"Z threshold: {p['z']} ({p['source']})")
    for z in config.Z_CANDIDATES:
        print(f"Z={z}: alert at >= {port_threshold(p['mu'], p['sigma'], z)} ports")