import math
import numpy as np
import pandas as pd

try:
    from . import config
    from .traffic_analyzer import analyze_traffic, build_host_port_profile
    from .volume_detector import evaluate_volume_attacks, evaluate_volume_benign
except ImportError:
    import config
    from traffic_analyzer import analyze_traffic, build_host_port_profile
    from volume_detector import evaluate_volume_attacks, evaluate_volume_benign

DATA = config.DATA_DIR
RESULTS = config.RESULTS_DIR
Z_SCORES = config.Z_CANDIDATES
VOLUME_THRESHOLD = config.VOLUME_THRESHOLD


# Load datasets
def load_data(path):
    return pd.read_csv(DATA / path)


# Analyze each independent trial
def analyze_trials(df, profile):

    trials = []

    for trial_id, group in df.groupby("trial"):

        group = group.sort_values("ts")

        analysis = analyze_traffic(
            group.copy(),
            profile
        )

        counts = analysis["unique_dst_ports"]

        trials.append({
            "trial": trial_id,
            "max_ports": counts.max(),
            "counts": counts.to_numpy(),
            "timestamps": group["ts"].to_numpy()
        })

    return trials


# Calculate baseline statistics
def calculate_baseline(trials):

    counts = [
        trial["max_ports"]
        for trial in trials
    ]

    mu = np.mean(counts)
    sigma = np.std(counts, ddof=1)

    if sigma <= 0:
        raise ValueError(
            "Baseline standard deviation must be positive."
        )

    return mu, sigma


# Calculate integer port threshold
def calculate_threshold(mu, sigma, z):

    return math.ceil(mu + z * sigma)


# Evaluate benign traffic
def evaluate_benign(trials, threshold):

    fp = sum(
        trial["max_ports"] >= threshold
        for trial in trials
    )

    tn = len(trials) - fp

    fpr = fp / (fp + tn)

    return fp, tn, fpr


# Evaluate malicious traffic
def evaluate_attacks(trials, threshold):

    tp = 0
    fn = 0
    alert_times = []

    for trial in trials:

        if trial["max_ports"] >= threshold:

            tp += 1

            indices = np.where(
                trial["counts"] >= threshold
            )[0]

            timestamps = trial["timestamps"]

            if len(trial["counts"]) != len(timestamps):
                raise ValueError(
                    "Analysis rows do not match connection rows."
                )

            first_alert = timestamps[indices[0]]
            attack_start = timestamps[0]

            alert_times.append(
                first_alert - attack_start
            )

        else:
            fn += 1

    detection_rate = tp / (tp + fn)

    mean_alert_time = (
        np.mean(alert_times)
        if alert_times
        else np.nan
    )

    return tp, fn, detection_rate, mean_alert_time


def main():

    RESULTS.mkdir(exist_ok=True)

    # Load training data
    normal_train = load_data(
        config.NORMAL_TRAINING
    )

    monitor_train = load_data(
        config.MONITOR_TRAINING
    )

    # Load calibration data
    normal_cal = load_data(
        config.NORMAL_CALIBRATION
    )

    monitor_cal = load_data(
        config.MONITOR_CALIBRATION
    )

    # Load independent test data
    normal_test = load_data(
        config.NORMAL_TEST
    )

    monitor_test = load_data(
        config.MONITOR_TEST
    )

    scan_test = load_data(
        config.SCAN_TEST
    )

    # Build baseline profiles from training data only
    normal_profile = build_host_port_profile(
        normal_train
    )

    monitor_profile = build_host_port_profile(
        monitor_train
    )

    # Analyze training trials
    normal_training = analyze_trials(
        normal_train, normal_profile
    )

    monitor_training = analyze_trials(
        monitor_train, monitor_profile
    )

    normal_mu, normal_sigma = calculate_baseline(
        normal_training
    )

    monitor_mu, monitor_sigma = calculate_baseline(
        monitor_training
    )

    print("\n===== BASELINE STATISTICS =====")

    print(f"Normal mean: {normal_mu:.3f}")
    print(f"Normal std: {normal_sigma:.3f}")

    print(f"Monitoring mean: {monitor_mu:.3f}")
    print(f"Monitoring std: {monitor_sigma:.3f}")

    pd.DataFrame([
        {
            "role": "normal",
            "mean": normal_mu,
            "std_dev": normal_sigma
        },
        {
            "role": "monitoring",
            "mean": monitor_mu,
            "std_dev": monitor_sigma
        }
    ]).to_csv(
        config.BASELINE_FILE,
        index=False
    )

    # Analyze calibration datasets
    normal_calibration = analyze_trials(
        normal_cal, normal_profile
    )

    monitor_calibration = analyze_trials(
        monitor_cal, monitor_profile
    )

    calibration_results = []

    for z in Z_SCORES:

        normal_threshold = calculate_threshold(
            normal_mu, normal_sigma, z
        )

        nfp, ntn, nfpr = evaluate_benign(
            normal_calibration,
            normal_threshold
        )

        mfp, mtn, mfpr = evaluate_benign(
            monitor_calibration,
            normal_threshold     # the IDS uses ONE baseline for every host
        )

        calibration_results.append({
            "z_score": z,
            "port_threshold": normal_threshold,
            "normal_fpr": nfpr * 100,
            "monitor_fpr": mfpr * 100,
            "overall_fpr":
                (nfp + mfp) /
                (nfp + ntn + mfp + mtn) * 100
        })

    calibration_df = pd.DataFrame(
        calibration_results
    )

    calibration_df.to_csv(
        RESULTS / "calibration_results.csv",
        index=False
    )

    print("\n===== CALIBRATION RESULTS =====")
    print(calibration_df.to_string(index=False))

    # Select the smallest Z-score whose calibration FPR meets the target
    eligible = calibration_df[
        (calibration_df["normal_fpr"] <= config.MAX_CALIBRATION_FPR) &
        (calibration_df["monitor_fpr"] <= config.MAX_CALIBRATION_FPR)
    ]

    if not eligible.empty:
        selected_z = eligible["z_score"].min()
    else:
        selected_z = calibration_df.sort_values(
            ["overall_fpr", "z_score"]
        ).iloc[0]["z_score"]

        print(
            "Warning: No threshold met both "
            "calibration FPR targets."
        )

    print(f"\nCalibrated Z-score: {selected_z}")

    if config.Z_OVERRIDE is not None:
        selected_z = float(config.Z_OVERRIDE)
        print(f"Using manual override from config.Z_OVERRIDE: {selected_z}")

    test_z_scores = sorted(set(Z_SCORES) | {selected_z})

    # Analyze independent test datasets
    normal_testing = analyze_trials(
        normal_test, normal_profile
    )

    monitor_testing = analyze_trials(
        monitor_test, monitor_profile
    )

    scan_testing = analyze_trials(
        scan_test, normal_profile
    )

    volume_results = []

    results = []

    for z in test_z_scores:

        normal_threshold = calculate_threshold(
            normal_mu, normal_sigma, z
        )

        nfp, ntn, nfpr = evaluate_benign(
            normal_testing,
            normal_threshold
        )

        mfp, mtn, mfpr = evaluate_benign(
            monitor_testing,
            normal_threshold     # the IDS uses ONE baseline for every host
        )

        tp, fn, dr, alert_time = evaluate_attacks(
            scan_testing,
            normal_threshold
        )

        vtp, vfn, vdr = evaluate_volume_attacks(
            scan_testing,
            VOLUME_THRESHOLD
        )

        vnfp, vntn, vnfpr = evaluate_volume_benign(
            normal_testing,
            VOLUME_THRESHOLD
        )

        vmfp, vmtn, vmfpr = evaluate_volume_benign(
            monitor_testing,
            VOLUME_THRESHOLD
        )

        results.append({
            "z_score": z,
            "selected": z == selected_z,
            "port_threshold": normal_threshold,
            "true_positives": tp,
            "false_negatives": fn,
            "false_positives": nfp + mfp,
            "true_negatives": ntn + mtn,
            "detection_rate": dr * 100,
            "normal_fpr": nfpr * 100,
            "monitor_fpr": mfpr * 100,
            "overall_fpr":
                (nfp + mfp) /
                (nfp + ntn + mfp + mtn) * 100,
            "mean_time_to_alert": alert_time
        })

        volume_results.append({
            "z_score": z,
            "volume_threshold": VOLUME_THRESHOLD,
            "true_positives": vtp,
            "false_negatives": vfn,
            "false_positives":
                vnfp + vmfp,
            "true_negatives":
                vntn + vmtn,
            "detection_rate":
                vdr * 100,
            "normal_fpr":
                vnfpr * 100,
            "monitor_fpr":
                vmfpr * 100,
            "overall_fpr":
                (
                    vnfp + vmfp
                ) /
                (
                    vnfp + vntn +
                    vmfp + vmtn
                ) * 100
        })

    results_df = pd.DataFrame(results)

    results_df.to_csv(
        config.METRICS_FILE,
        index=False
    )

    volume_df = pd.DataFrame(
        volume_results
    )

    volume_df.to_csv(
        RESULTS / "volume_detection_metrics.csv",
        index=False
    )

    selected_row = results_df[results_df["selected"]].iloc[0]

    volume_row = volume_df.iloc[0]

    comparison_df = pd.DataFrame([
    {
        "method":"Traditional Volume-Based IDS",
        "detection_rate":volume_row["detection_rate"],
        "overall_fpr":volume_row["overall_fpr"]
    },
    {
        "method":"Statistical Anomaly IDS",
        "detection_rate":selected_row["detection_rate"],
        "overall_fpr":selected_row["overall_fpr"]
    }
    ])

    comparison_df.to_csv(
        RESULTS / "ids_comparison.csv",
        index=False
    )

    print("\n===== FINAL EVALUATION =====")

    print(
        results_df.round(3).to_string(
            index=False
        )
    )

    print("\n===== IDS COMPARISON =====")

    print(
        comparison_df.round(3).to_string(
            index=False
        )
    )

    print("\nEvaluation complete.")
    print(f"Results saved in: {RESULTS}")


if __name__ == "__main__":
    main()