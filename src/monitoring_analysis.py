import pandas as pd

from evaluation import (
    RESULTS,
    load_data
)

from traffic_analyzer import (
    analyze_traffic,
    build_host_port_profile
)

from anomaly_detector import (
    detect_anomalies,
    assess
)


def main():

    RESULTS.mkdir(exist_ok=True)

    # =====================================================
    # TRAINING DATA
    # =====================================================

    normal_train = load_data(
        "training/normal_training.csv"
    )

    baseline_profile = (
        build_host_port_profile(
            normal_train
        )
    )

    # =====================================================
    # MONITORING SERVER DATA
    # =====================================================

    monitoring_test = load_data(
        "testing/monitoring/monitoring_test.csv"
    )

    monitoring_windows = (
        analyze_traffic(
            monitoring_test,
            baseline_profile
        )
    )

    scored = detect_anomalies(
        monitoring_windows
    )

    # =====================================================
    # ANALYZE EACH WINDOW
    # =====================================================

    analysis_rows = []

    for _, row in scored.iterrows():

        assessment, severity, reasons = (
            assess(row)
        )

        analysis_rows.append({
            "src_ip":
                row["src_ip"],

            "window_start":
                row["window_start"],

            "window_end":
                row["window_end"],

            "unique_ports":
                row["unique_dst_ports"],

            "z_score":
                row["z_score"],

            "anomaly":
                row["is_anomaly"],

            "handshake_ratio":
                row["handshake_ratio"],

            "regular_timing":
                row["regular_timing"],

            "mean_interval":
                row["mean_interval"],

            "interval_cv":
                row["interval_cv"],

            "unusual_targets":
                row["unusual_targets"],

            "unusual_pairs":
                row["unusual_pairs"],

            "classification":
                assessment,

            "severity":
                severity,

            "reasons":
                "; ".join(reasons)
        })

    analysis_df = pd.DataFrame(
        analysis_rows
    )

    analysis_df.to_csv(
        RESULTS /
        "monitoring_analysis.csv",
        index=False
    )

    # =====================================================
    # SUMMARY METRICS
    # =====================================================

    total_windows = len(analysis_df)

    anomaly_windows = (
        analysis_df["anomaly"]
        .sum()
    )

    likely_scans = (
        analysis_df["classification"]
        ==
        "LIKELY PORT SCAN"
    ).sum()

    legitimate_scanners = (
        analysis_df["classification"]
        ==
        "POSSIBLE LEGITIMATE SCANNER (e.g. monitoring server)"
    ).sum()

    summary = pd.DataFrame(
        [{
            "total_windows":
                total_windows,

            "anomaly_windows":
                anomaly_windows,

            "false_positive_rate":
                (
                    anomaly_windows /
                    total_windows
                    * 100
                )
                if total_windows
                else 0,

            "likely_port_scans":
                likely_scans,

            "legitimate_monitoring":
                legitimate_scanners,

            "mean_handshake_ratio":
                analysis_df[
                    "handshake_ratio"
                ]
                .dropna()
                .mean()
        }]
    )

    summary.to_csv(
        RESULTS /
        "monitoring_summary.csv",
        index=False
    )

    # =====================================================
    # CONSOLE OUTPUT
    # =====================================================

    print(
        "\n===== MONITORING SERVER ANALYSIS ====="
    )

    print(
        f"Total windows: {total_windows}"
    )

    print(
        f"Anomalous windows: {anomaly_windows}"
    )

    print(
        f"Likely port scans: {likely_scans}"
    )

    print(
        f"Legitimate monitoring classifications: "
        f"{legitimate_scanners}"
    )

    print(
        f"Mean handshake ratio: "
        f"{summary.iloc[0]['mean_handshake_ratio']:.3f}"
    )

    print(
        "\nResults saved:"
    )

    print(
        RESULTS /
        "monitoring_analysis.csv"
    )

    print(
        RESULTS /
        "monitoring_summary.csv"
    )


if __name__ == "__main__":
    main()