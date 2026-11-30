import random
import pandas as pd
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

WINDOW = 300

NORMAL_PORTS = [22, 53, 80, 443, 8080, 993]

MONITOR_PORTS = [
    22, 80, 443, 3306,
    5432, 8080, 8443, 3389
]


def generate_benign(seed, scenario, trials):
    rng = random.Random(seed)
    rows = []

    for trial in range(trials):

        start = 1800000000 + trial * 600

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

    # Offline synthetic records only.
    # No network packets are transmitted.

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

    save_dataset(
        generate_benign(10, "normal", 50),
        "training",
        "normal_training.csv"
    )

    save_dataset(
        generate_benign(20, "monitoring", 50),
        "training",
        "monitoring_training.csv"
    )

    save_dataset(
        generate_benign(30, "normal", 50),
        "calibration",
        "normal_calibration.csv"
    )

    save_dataset(
        generate_benign(40, "monitoring", 50),
        "calibration",
        "monitoring_calibration.csv"
    )

    save_dataset(
        generate_benign(50, "normal", 50),
        "testing/normal",
        "normal_test.csv"
    )

    save_dataset(
        generate_benign(60, "monitoring", 50),
        "testing/monitoring",
        "monitoring_test.csv"
    )

    save_dataset(
        generate_scan(70, 50),
        "testing/port_scan",
        "port_scan_test.csv"
    )

    print("Evaluation dataset generation complete.")


if __name__ == "__main__":
    main()