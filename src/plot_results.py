import pandas as pd
import matplotlib.pyplot as plt

try:
    from . import config
except ImportError:
    import config

RESULTS = config.RESULTS_DIR
GRAPHS = config.GRAPHS_DIR

df = pd.read_csv(
    config.METRICS_FILE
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
plt.axhline(
    config.MAX_CALIBRATION_FPR,
    color="gray",
    linestyle=":",
    label=f"FPR target ({config.MAX_CALIBRATION_FPR:g}%)"
)
highest_fpr = max(df["normal_fpr"].max(), df["monitor_fpr"].max())
plt.ylim(-1, max(10, highest_fpr + 5))   # fit the data, never cut it off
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
total_trials = (df["true_positives"] + df["false_negatives"]).max()
plt.ylim(0, total_trials * 1.25)          # leave room for the legend
plt.legend(loc="upper right", ncol=2)

plt.tight_layout()
plt.savefig(
    GRAPHS / "attack_comparison.png",
    dpi=300
)
plt.close()

print("All graphs generated successfully.")
print(f"Saved to: {GRAPHS}")