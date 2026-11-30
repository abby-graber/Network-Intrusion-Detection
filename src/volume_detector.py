# volume_detector.py

"""
Traditional volume-based IDS.

This detector does NOT examine:
    - unique destination ports
    - timing patterns
    - handshake completion ratios

Instead, it only checks whether a host generates
a sufficiently large number of connections within
the observation window.

This serves as the comparison baseline for Step 16:
"with vs without the security mechanism."
"""

VOLUME_THRESHOLD = 50


def evaluate_volume_attacks(
    trials,
    volume_threshold=VOLUME_THRESHOLD
):
    """
    Evaluate attack trials using only
    a simple traffic volume threshold.
    """

    tp = 0
    fn = 0

    for trial in trials:

        packet_count = len(
            trial["timestamps"]
        )

        if packet_count >= volume_threshold:
            tp += 1
        else:
            fn += 1

    detection_rate = (
        tp / (tp + fn)
        if (tp + fn) > 0
        else 0
    )

    return (
        tp,
        fn,
        detection_rate
    )


def evaluate_volume_benign(
    trials,
    volume_threshold=VOLUME_THRESHOLD
):
    """
    Evaluate normal or monitoring traffic
    using only connection volume.
    """

    fp = 0
    tn = 0

    for trial in trials:

        packet_count = len(
            trial["timestamps"]
        )

        if packet_count >= volume_threshold:
            fp += 1
        else:
            tn += 1

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0
    )

    return (
        fp,
        tn,
        false_positive_rate
    )


def evaluate_volume_dataset(
    trials,
    volume_threshold=VOLUME_THRESHOLD
):
    """
    Utility function used for reporting.

    Returns per-trial statistics for CSV output.
    """

    results = []

    for trial in trials:

        packet_count = len(
            trial["timestamps"]
        )

        results.append({
            "trial":
                trial["trial"],

            "connections":
                packet_count,

            "volume_threshold":
                volume_threshold,

            "alert":
                packet_count >= volume_threshold
        })

    return results


if __name__ == "__main__":

    print(
        "\n===== VOLUME IDS SETTINGS ====="
    )

    print(
        f"Connection Threshold: "
        f"{VOLUME_THRESHOLD}"
    )

    print(
        "\nTraditional detector alerts "
        "only when total connections "
        "exceed the configured threshold."
    )