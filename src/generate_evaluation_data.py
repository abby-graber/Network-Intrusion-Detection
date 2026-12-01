import random
import pandas as pd

try:
    from . import config
except ImportError:
    import config

DATA = config.DATA_DIR
WINDOW = config.WINDOW_SECONDS

NORMAL_PORTS = [22, 53, 80, 443, 8080, 993]

MONITOR_PORTS = [
    22, 80, 443, 3306,
    5432, 8080, 8443, 3389
]


def generate_benign(seed, scenario, trials):
    rng = random.Random(seed)
    rows = []

    for trial in range(trials):

        start = config.START_TIME + trial * config.TRIAL_SPACING_SECONDS

        if scenario == "normal":
            source = "192.168.1.100"
            ports = rng.sample(
                NORMAL_PORTS,
                rng.randint(2, 6)
            )
            connections = rng.randint(12, 30)

        else:
            source = "192.168.1.200"
            ports = rng.sample(
                MONITOR_PORTS,
                rng.randint(4, 8)
            )
            connections = rng.randint(30, 60)

        timestamps = sorted(
            rng.sample(range(WINDOW), connections)
        )

        for i, timestamp in enumerate(timestamps):

            port = (
                ports[i] if i < len(ports)
                else rng.choice(ports)
            )

            target = rng.choice([
                "192.168.1.10",
                "192.168.1.20",
                "192.168.1.30"
            ])

            rows.append({
                "trial": trial,
                "ts": start + timestamp,
                "id.orig_h": source,
                "id.resp_h": target,
                "id.resp_p": port,
                "proto": "tcp",
                "conn_state": "S1",
                "history": "ShA",
                "malicious": False
            })

    return pd.DataFrame(rows)


def generate_scan(seed, trials):
    rng = random.Random(seed)
    rows = []

    for trial in range(trials):

        start = 1800000000 + trial * 600
        port_count = rng.randint(6, 18)

        ports = rng.sample(
            range(1024, 65536),
            port_count
        )

        for i, port in enumerate(ports):

            rows.append({
                "trial": trial,
                "ts": start + i * 2,
                "id.orig_h": "192.168.1.150",
                "id.resp_h": "192.168.1.10",
                "id.resp_p": port,
                "proto": "tcp",
                "conn_state": "S0",
                "history": "S",
                "malicious": True
            })

    return pd.DataFrame(rows)


def save_dataset(df, folder, filename):

    output = DATA / folder / filename

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(output, index=False)

    print(f"Saved: {output.name}")
    print(f"Connections: {len(df)}")
    print(f"Trials: {df['trial'].nunique()}")
    print()


def main():

    seeds = config.DATASET_SEEDS
    n = config.EVAL_TRIALS

    datasets = [
        (generate_benign(seeds["normal_training"], "normal", n), config.NORMAL_TRAINING),
        (generate_benign(seeds["monitoring_training"], "monitoring", n), config.MONITOR_TRAINING),
        (generate_benign(seeds["normal_calibration"], "normal", n), config.NORMAL_CALIBRATION),
        (generate_benign(seeds["monitoring_calibration"], "monitoring", n), config.MONITOR_CALIBRATION),
        (generate_benign(seeds["normal_test"], "normal", n), config.NORMAL_TEST),
        (generate_benign(seeds["monitoring_test"], "monitoring", n), config.MONITOR_TEST),
        (generate_scan(seeds["port_scan_test"], n), config.SCAN_TEST),
    ]

    for df, relative_path in datasets:
        folder, filename = relative_path.rsplit("/", 1)
        save_dataset(df, folder, filename)

    print("Evaluation dataset generation complete.")


if __name__ == "__main__":
    main()