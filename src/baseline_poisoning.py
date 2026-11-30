import pandas as pd

from evaluation import (
    RESULTS,
    load_data,
    analyze_trials,
    calculate_baseline,
    calculate_threshold
)

from traffic_analyzer import (
    build_host_port_profile
)

Z_THRESHOLD = 3.0
POISON_LEVELS = [0.10, 0.25, 0.50]


def detection_rate(scan_trials, threshold):
    detected = sum(
        trial["max_ports"] >= threshold
        for trial in scan_trials
    )

    total = len(scan_trials)

    return (
        detected,
        total,
        detected / total if total else 0
    )


def main():

    RESULTS.mkdir(exist_ok=True)

    # =====================================================
    # CLEAN BASELINE
    # =====================================================

    normal_train = load_data(
        "training/normal_training.csv"
    )

    normal_profile = build_host_port_profile(
        normal_train
    )

    normal_trials = analyze_trials(
        normal_train,
        normal_profile
    )

    clean_mu, clean_sigma = calculate_baseline(
        normal_trials
    )

    clean_threshold = calculate_threshold(
        clean_mu,
        clean_sigma,
        Z_THRESHOLD
    )

    print("\n===== CLEAN BASELINE =====")

    print(f"Mean:      {clean_mu:.3f}")
    print(f"Std Dev:   {clean_sigma:.3f}")
    print(f"Threshold: {clean_threshold}")

    # =====================================================
    # LOAD ATTACK DATA
    # =====================================================

    scan_data = load_data(
        "testing/port_scan/port_scan_test.csv"
    )

    scan_trials = analyze_trials(
        scan_data,
        normal_profile
    )

    # =====================================================
    # CLEAN DETECTION RATE
    # =====================================================

    clean_detected, clean_total, clean_rate = (
        detection_rate(
            scan_trials,
            clean_threshold
        )
    )

    baseline_results = [
        {
            "baseline": "clean",
            "poison_level": 0,
            "mean": clean_mu,
            "std_dev": clean_sigma,
            "threshold": clean_threshold
        }
    ]

    detection_results = [
        {
            "baseline": "clean",
            "poison_level": 0,
            "detected_attacks": clean_detected,
            "total_attacks": clean_total,
            "detection_rate": clean_rate * 100
        }
    ]

    # =====================================================
    # TEST POISONING LEVELS
    # =====================================================

    for level in POISON_LEVELS:

        poisoned_training = pd.concat(
            [
                normal_train,
                scan_data.sample(
                    frac=level,
                    random_state=42
                )
            ],
            ignore_index=True
        )

        poisoned_profile = build_host_port_profile(
            poisoned_training
        )

        poisoned_trials = analyze_trials(
            poisoned_training,
            poisoned_profile
        )

        poisoned_mu, poisoned_sigma = (
            calculate_baseline(
                poisoned_trials
            )
        )

        poisoned_threshold = (
            calculate_threshold(
                poisoned_mu,
                poisoned_sigma,
                Z_THRESHOLD
            )
        )

        detected, total, rate = (
            detection_rate(
                scan_trials,
                poisoned_threshold
            )
        )

        baseline_results.append(
            {
                "baseline": "poisoned",
                "poison_level": level,
                "mean": poisoned_mu,
                "std_dev": poisoned_sigma,
                "threshold": poisoned_threshold
            }
        )

        detection_results.append(
            {
                "baseline": "poisoned",
                "poison_level": level,
                "detected_attacks": detected,
                "total_attacks": total,
                "detection_rate": rate * 100
            }
        )

        print(
            f"\n===== {int(level * 100)}% POISONED ====="
        )

        print(
            f"Mean:      {poisoned_mu:.3f}"
        )

        print(
            f"Std Dev:   {poisoned_sigma:.3f}"
        )

        print(
            f"Threshold: {poisoned_threshold}"
        )

        print(
            f"Detection Rate: {rate * 100:.2f}%"
        )

    # =====================================================
    # SAVE RESULTS
    # =====================================================

    baseline_df = pd.DataFrame(
        baseline_results
    )

    baseline_df.to_csv(
        RESULTS / "baseline_poisoning.csv",
        index=False
    )

    detection_df = pd.DataFrame(
        detection_results
    )

    detection_df.to_csv(
        RESULTS /
        "poisoning_detection_comparison.csv",
        index=False
    )

    print(
        "\nSaved:"
    )

    print(
        RESULTS / "baseline_poisoning.csv"
    )

    print(
        RESULTS /
        "poisoning_detection_comparison.csv"
    )


if __name__ == "__main__":
    main()