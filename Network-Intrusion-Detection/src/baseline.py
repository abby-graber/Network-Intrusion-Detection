import pandas as pd
import numpy as np
import math
from pathlib import Path

# =====================================================
# CONFIGURATION
# =====================================================

NORMAL_CONN_LOG = "../data/normal_traffic/zeek_logs/conn.log"
MONITOR_CONN_LOG = "../data/monitoring_traffic/zeek_logs/conn.log"

BASELINE_OUTPUT = "../results/baseline_statistics.csv"
VALIDATION_OUTPUT = "../results/validation_report.csv"

# =====================================================
# LOAD ZEEK CONN.LOG
# =====================================================

def load_conn_log(filepath):
    """
    Load Zeek conn.log file.
    """

    with open(filepath, "r") as f:
        lines = f.readlines()

    fields = None
    rows = []

    for line in lines:

        if line.startswith("#fields"):
            fields = line.strip().split("\t")[1:]

        elif not line.startswith("#"):
            rows.append(line.strip().split("\t"))

    if fields is None:
        raise ValueError(
            f"Could not locate #fields in {filepath}"
        )

    return pd.DataFrame(
        rows,
        columns=fields
    )

# =====================================================
# DATA TYPE CLEANUP
# =====================================================

def clean_conn_dataframe(df):

    numeric_columns = [
        "ts",
        "id.resp_p"
    ]

    for col in numeric_columns:

        if col in df.columns:
            df[col] = pd.to_numeric(
                df[col],
                errors="coerce"
            )

    df = df.dropna(
        subset=[
            "ts",
            "id.orig_h",
            "id.resp_p"
        ]
    )

    return df

# =====================================================
# STEP 7 VALIDATION
# =====================================================

def calculate_connection_frequency(df):

    duration_seconds = (
        df["ts"].max()
        - df["ts"].min()
    )

    if duration_seconds <= 0:
        return 0

    duration_minutes = duration_seconds / 60

    return len(df) / duration_minutes


def calculate_port_distribution(df):

    return (
        df["id.resp_p"]
        .value_counts()
        .sort_values(ascending=False)
    )


def calculate_handshake_rate(df):

    if "conn_state" not in df.columns:
        return 0

    successful = (
        df["conn_state"]
        .eq("SF")
        .sum()
    )

    total = len(df)

    if total == 0:
        return 0

    return successful / total


def connection_timing_statistics(df):

    timestamps = (
        df["ts"]
        .sort_values()
    )

    intervals = (
        timestamps
        .diff()
        .dropna()
    )

    if len(intervals) == 0:

        return {
            "mean_interval": 0,
            "std_interval": 0
        }

    return {
        "mean_interval": intervals.mean(),
        "std_interval": intervals.std()
    }


def validation_metrics(df):

    timing = connection_timing_statistics(df)

    return {
        "connections_per_minute":
            round(
                calculate_connection_frequency(df),
                3
            ),

        "handshake_completion_rate":
            round(
                calculate_handshake_rate(df),
                4
            ),

        "mean_interval_seconds":
            round(
                timing["mean_interval"],
                3
            ),

        "std_interval_seconds":
            round(
                timing["std_interval"],
                3
            )
    }


def print_validation_report(
        dataset_name,
        df):

    metrics = validation_metrics(df)

    print(
        f"\n===== {dataset_name.upper()} ====="
    )

    print(
        f"Connections/Minute: "
        f"{metrics['connections_per_minute']}"
    )

    print(
        f"Handshake Completion Rate: "
        f"{metrics['handshake_completion_rate'] * 100:.2f}%"
    )

    print(
        f"Average Interval: "
        f"{metrics['mean_interval_seconds']} seconds"
    )

    print(
        f"Interval Std Dev: "
        f"{metrics['std_interval_seconds']} seconds"
    )

    print("\nPort Distribution:")

    print(
        calculate_port_distribution(df)
    )


def save_validation_report(
        normal_df,
        monitoring_df):

    normal_metrics = validation_metrics(
        normal_df
    )

    monitoring_metrics = validation_metrics(
        monitoring_df
    )

    report = pd.DataFrame([
        {
            "dataset": "normal",
            **normal_metrics
        },
        {
            "dataset": "monitoring",
            **monitoring_metrics
        }
    ])

    report.to_csv(
        VALIDATION_OUTPUT,
        index=False
    )

    print(
        f"\nValidation report saved:"
    )

    print(
        VALIDATION_OUTPUT
    )

# =====================================================
# STEP 8 BASELINE CALCULATIONS
# =====================================================

def calculate_unique_ports(df):

    working_df = df.copy()

    working_df["window"] = (
        working_df["ts"] // 300
    ).astype(int)

    grouped = (
        working_df
        .groupby(
            ["id.orig_h", "window"]
        )["id.resp_p"]
        .nunique()
    )

    return grouped.reset_index(
        name="unique_ports"
    )


def calculate_baseline_statistics(df):

    port_counts = calculate_unique_ports(df)

    mu = (
        port_counts["unique_ports"]
        .mean()
    )

    sigma = (
        port_counts["unique_ports"]
        .std()
    )

    if np.isnan(sigma):
        sigma = 0

    return mu, sigma, port_counts

# =====================================================
# STEP 9 Z-SCORE THRESHOLDS
# =====================================================

def calculate_threshold(
        mu,
        sigma,
        z_score):

    return math.ceil(
        mu + (z_score * sigma)
    )


def calculate_false_positive_rate(
        port_counts,
        threshold):

    flagged = (
        port_counts["unique_ports"]
        >= threshold
    )

    false_positives = flagged.sum()

    total = len(flagged)

    if total == 0:
        return 0

    return false_positives / total

# =====================================================
# MAIN PROGRAM
# =====================================================

def main():

    Path("../results").mkdir(
        exist_ok=True
    )

    print(
        "\nLoading Zeek conn.log files..."
    )

    normal_df = clean_conn_dataframe(
        load_conn_log(
            NORMAL_CONN_LOG
        )
    )

    monitoring_df = clean_conn_dataframe(
        load_conn_log(
            MONITOR_CONN_LOG
        )
    )

    # ==========================================
    # STEP 7 VALIDATION
    # ==========================================

    print(
        "\n=============================="
    )
    print(
        "STEP 7: DATASET VALIDATION"
    )
    print(
        "=============================="
    )

    print_validation_report(
        "Normal Traffic",
        normal_df
    )

    print_validation_report(
        "Monitoring Traffic",
        monitoring_df
    )

    save_validation_report(
        normal_df,
        monitoring_df
    )

    # ==========================================
    # STEP 8 BASELINE
    # ==========================================

    baseline_df = pd.concat(
        [
            normal_df,
            monitoring_df
        ],
        ignore_index=True
    )

    mu, sigma, port_counts = (
        calculate_baseline_statistics(
            baseline_df
        )
    )

    print("\n==============================")
    print("STEP 8: BASELINE STATISTICS")
    print("==============================")

    print(
        f"Mean (μ): {mu:.3f}"
    )

    print(
        f"Std Dev (σ): {sigma:.3f}"
    )

    # ==========================================
    # STEP 9 THRESHOLD TESTING
    # ==========================================

    print("\n==============================")
    print("STEP 9: Z-SCORE TESTING")
    print("==============================")

    z_scores = [
        2,
        2.5,
        3,
        3.5
    ]

    results = []

    for z in z_scores:

        threshold = calculate_threshold(
            mu,
            sigma,
            z
        )

        fpr = calculate_false_positive_rate(
            port_counts,
            threshold
        )

        print(
            f"Z={z:<4} "
            f"Threshold={threshold:<3} "
            f"False Positive Rate={fpr:.4f}"
        )

        results.append(
            {
                "z_score": z,
                "threshold": threshold,
                "false_positive_rate": round(
                    fpr,
                    4
                )
            }
        )

    results_df = pd.DataFrame(
        results
    )

    results_df.to_csv(
        BASELINE_OUTPUT,
        index=False
    )

    print(
        f"\nBaseline statistics saved:"
    )

    print(
        BASELINE_OUTPUT
    )

    print(
        "\nBaseline creation complete."
    )


if __name__ == "__main__":
    main()