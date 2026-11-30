import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
GRAPHS = RESULTS / "graphs"

GRAPHS.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(
    RESULTS / "evaluation_metrics.csv"
)

z = df["z_score"]

# Graph 1: Detection rate
plt.figure(figsize=(8, 5))

plt.bar(
    z.astype(str),
    df["detection_rate"],
    color="#2563eb"
)

plt.xlabel("Z-score Threshold")
plt.ylabel("Detection Rate (%)")
plt.title("Detection Rate vs. Z-score Threshold")
plt.ylim(0, 105)

for i, value in enumerate(df["detection_rate"]):
    plt.text(i, value + 1, f"{value:.0f}%",
             ha="center")

plt.tight_layout()
plt.savefig(
    GRAPHS / "detection_rate.png",
    dpi=300
)
plt.close()


# Graph 2: False-positive rate
plt.figure(figsize=(8, 5))

plt.plot(
    z,
    df["normal_fpr"],
    marker="o",
    label="Normal Clients"
)

plt.plot(
    z,
    df["monitor_fpr"],
    marker="s",
    linestyle="--",
    label="Monitoring Servers"
)

plt.xlabel("Z-score Threshold")
plt.ylabel("False-Positive Rate (%)")
plt.title("False-Positive Rate vs. Z-score")
plt.ylim(-1, 10)
plt.xticks(z)
plt.legend()
plt.grid(alpha=0.3)

plt.tight_layout()
plt.savefig(
    GRAPHS / "false_positive_rate.png",
    dpi=300
)
plt.close()


# Graph 3: Time to first alert
plt.figure(figsize=(8, 5))

plt.plot(
    z,
    df["mean_time_to_alert"],
    marker="o",
    color="#2563eb",
    linewidth=2
)

plt.xlabel("Z-score Threshold")
plt.ylabel("Mean Time to First Alert (seconds)")
plt.title("Detection Latency vs. Z-score")
plt.xticks(z)
plt.grid(alpha=0.3)

plt.tight_layout()
plt.savefig(
    GRAPHS / "time_to_alert.png",
    dpi=300
)
plt.close()


# Graph 4: Detected vs. missed attacks
plt.figure(figsize=(8, 5))

plt.bar(
    z.astype(str),
    df["true_positives"],
    label="Detected Attacks",
    color="#16a34a"
)

plt.bar(
    z.astype(str),
    df["false_negatives"],
    bottom=df["true_positives"],
    label="Missed Attacks",
    color="#dc2626"
)

plt.xlabel("Z-score Threshold")
plt.ylabel("Number of Attack Trials")
plt.title("Detected vs. Missed Attack Trials")
plt.legend()

plt.tight_layout()
plt.savefig(
    GRAPHS / "attack_comparison.png",
    dpi=300
)
plt.close()

print("All graphs generated successfully.")
print(f"Saved to: {GRAPHS}")