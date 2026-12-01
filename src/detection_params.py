import pandas as pd

try:
    from . import config
except ImportError:
    import config


def _run_evaluation():
    try:
        from . import evaluation
    except ImportError:
        import evaluation
    print("Learned parameters not found; running evaluation.py first...\n")
    evaluation.main()


def load_detection_params(role="normal"):
    if not (config.BASELINE_FILE.exists() and config.METRICS_FILE.exists()):
        _run_evaluation()

    baselines = pd.read_csv(config.BASELINE_FILE)
    row = baselines[baselines["role"] == role]
    if row.empty:
        raise ValueError(f"No baseline for role '{role}' in {config.BASELINE_FILE}")
    mu = float(row.iloc[0]["mean"])
    sigma = float(row.iloc[0]["std_dev"])

    if config.Z_OVERRIDE is not None:
        z, source = float(config.Z_OVERRIDE), "manual override (config.Z_OVERRIDE)"
    else:
        metrics = pd.read_csv(config.METRICS_FILE)
        selected = metrics[metrics["selected"].astype(str) == "True"]
        if selected.empty:
            raise ValueError(f"No selected Z-score in {config.METRICS_FILE}")
        z, source = float(selected.iloc[0]["z_score"]), "calibrated (evaluation.py)"

    return {"mu": mu, "sigma": sigma, "z": z, "source": source}