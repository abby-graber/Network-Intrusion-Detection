try:
    from . import config
except ImportError:
    import config

VOLUME_THRESHOLD = config.VOLUME_THRESHOLD   # set in config.py


def evaluate_volume_attacks(
    trials,
    volume_threshold=VOLUME_THRESHOLD
):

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