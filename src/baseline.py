import pandas as pd

try:
    from . import config
    from .zeek_io import load_conn_log
    from .traffic_analyzer import classify_handshake, build_host_port_profile
    from .evaluation import load_data, analyze_trials, calculate_baseline
except ImportError:
    import config
    from zeek_io import load_conn_log
    from traffic_analyzer import classify_handshake, build_host_port_profile
    from evaluation import load_data, analyze_trials, calculate_baseline

VALIDATION_OUTPUT = config.RESULTS_DIR / "validation_report.csv"
BASELINE_OUTPUT = config.RESULTS_DIR / "baseline_statistics.csv"

# DATA TYPE CLEANUP
def clean_conn_dataframe(df):
    for col in ["ts", "id.resp_p"]:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")
    return df.dropna(subset=["ts", "id.orig_h", "id.resp_p"])


# PROFILE THE CAPTURED TRAFFIC
def calculate_connection_frequency(df):
    duration_seconds = df["ts"].max() - df["ts"].min()
    if duration_seconds <= 0:
        return 0
    return len(df) / (duration_seconds / 60)


def calculate_port_distribution(df):
    return df["id.resp_p"].value_counts().sort_values(ascending=False)


def calculate_handshake_rate(df):
    results = [classify_handshake(row) for _, row in df.iterrows()]
    tcp = [r for r in results if r != "n/a"]
    if not tcp:
        return 0
    return tcp.count("completed") / len(tcp)


def connection_timing_statistics(df):
    intervals = df["ts"].sort_values().diff().dropna()
    if len(intervals) == 0:
        return {"mean_interval": 0, "std_interval": 0}
    return {"mean_interval": intervals.mean(), "std_interval": intervals.std()}


def validation_metrics(df):
    timing = connection_timing_statistics(df)
    return {
        "connections_per_minute": round(calculate_connection_frequency(df), 3),
        "handshake_completion_rate": round(calculate_handshake_rate(df), 4),
        "mean_interval_seconds": round(timing["mean_interval"], 3),
        "std_interval_seconds": round(timing["std_interval"], 3),
    }


def print_validation_report(dataset_name, df):
    metrics = validation_metrics(df)
    print(f"\n===== {dataset_name.upper()} =====")
    print(f"Connections/Minute: {metrics['connections_per_minute']}")
    print(f"Handshake Completion Rate: {metrics['handshake_completion_rate'] * 100:.2f}%")
    print(f"Average Interval: {metrics['mean_interval_seconds']} seconds")
    print(f"Interval Std Dev: {metrics['std_interval_seconds']} seconds")
    print("\nPort Distribution:")
    print(calculate_port_distribution(df))
    return metrics


# VALIDATE THE TRAINING BASELINE
def relative_drift(a, b):
    """|a - b| relative to their average (0 = identical)."""
    mean = (a + b) / 2
    return abs(a - b) / mean if mean else 0.0


def check(name, value, limit, passed):
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}: {value} (limit {limit})")
    return {"check": name, "value": value, "limit": limit, "passed": passed}


def validate_training_baseline(train_df):
    results = []

    # Normal traffic should complete handshakes (no SYN-scan-like host)
    rate = calculate_handshake_rate(train_df)
    results.append(check(
        "handshake completion rate", round(rate, 4),
        f">= {config.MIN_BASELINE_HANDSHAKE_RATE}",
        rate >= config.MIN_BASELINE_HANDSHAKE_RATE))

    
    profile = build_host_port_profile(train_df)
    trial_ids = sorted(train_df["trial"].unique())
    half = len(trial_ids) // 2
    first = train_df[train_df["trial"].isin(trial_ids[:half])]
    second = train_df[train_df["trial"].isin(trial_ids[half:])]
    mu1, sigma1 = calculate_baseline(analyze_trials(first, profile))
    mu2, sigma2 = calculate_baseline(analyze_trials(second, profile))
    print(f"First half:  mu = {mu1:.3f}, sigma = {sigma1:.3f}")
    print(f"Second half: mu = {mu2:.3f}, sigma = {sigma2:.3f}")

    mu_drift = relative_drift(mu1, mu2)
    sigma_drift = relative_drift(sigma1, sigma2)
    results.append(check("mu drift between halves", round(mu_drift, 4),
                         f"<= {config.MAX_BASELINE_MU_DRIFT}",
                         mu_drift <= config.MAX_BASELINE_MU_DRIFT))
    results.append(check("sigma drift between halves", round(sigma_drift, 4),
                         f"<= {config.MAX_BASELINE_SIGMA_DRIFT}",
                         sigma_drift <= config.MAX_BASELINE_SIGMA_DRIFT))
    return results


def main():
    config.RESULTS_DIR.mkdir(exist_ok=True)

    print("\n-------------------------------------")
    print("STEP 7: DATASET VALIDATION")
    print("-------------------------------------")

    normal_df = clean_conn_dataframe(load_conn_log(config.NORMAL_CONN_LOG))
    monitoring_df = clean_conn_dataframe(load_conn_log(config.MONITOR_CONN_LOG))

    report = pd.DataFrame([
        {"dataset": "normal", **print_validation_report("Normal Traffic", normal_df)},
        {"dataset": "monitoring", **print_validation_report("Monitoring Traffic", monitoring_df)},
    ])
    report.to_csv(VALIDATION_OUTPUT, index=False)
    print(f"\nValidation report saved: {VALIDATION_OUTPUT}")

    print("\n-------------------------------")
    print("STEP 8: TRAINING BASELINE CHECKS")
    print("----------------------------------")

    train_df = load_data(config.NORMAL_TRAINING)
    checks = validate_training_baseline(train_df)
    pd.DataFrame(checks).to_csv(BASELINE_OUTPUT, index=False)
    print(f"\nBaseline checks saved: {BASELINE_OUTPUT}")

    if all(c["passed"] for c in checks):
        print("\nBaseline is representative: OK to learn mu/sigma from it.")
    else:
        print("\nWARNING: baseline failed a check; do not trust the Z-score "
              "threshold until the training data is fixed.")
    return all(c["passed"] for c in checks)


if __name__ == "__main__":
    main()