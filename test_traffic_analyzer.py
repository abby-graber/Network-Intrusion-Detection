from src.traffic_analyzer import (
    SlidingWindow, load_connections, analyze_traffic, build_host_port_profile,
    classify_handshake, NORMAL_CONN_LOG, MONITOR_CONN_LOG, SCAN_CONN_LOG)


def load_all():
    normal_df = load_connections(NORMAL_CONN_LOG)
    monitor_df = load_connections(MONITOR_CONN_LOG)
    scan_df = load_connections(SCAN_CONN_LOG)
    return normal_df, monitor_df, scan_df


def test_sliding_window_boundary():
    window = SlidingWindow(window_seconds=300)
    window.add({"ts": 100, "id.resp_p": 80})
    window.add({"ts": 200, "id.resp_p": 443})
    window.add({"ts": 400, "id.resp_p": 22})
    assert len(window.connections()) == 3      # ts=100 is exactly 300 s old: kept
    window.add({"ts": 400.001, "id.resp_p": 8080})
    assert len(window.connections()) == 3      # ts=100 now > 300 s old: removed


def test_load_datasets():
    normal_df, monitor_df, scan_df = load_all()
    assert (len(normal_df), len(monitor_df), len(scan_df)) == (12, 60, 18)


def test_traffic_analysis():
    normal_df, monitor_df, scan_df = load_all()
    profile = build_host_port_profile(normal_df)
    assert analyze_traffic(normal_df, profile)["unique_dst_ports"].max() == 4
    assert analyze_traffic(monitor_df, profile)["unique_dst_ports"].max() == 4
    assert analyze_traffic(scan_df, profile)["unique_dst_ports"].max() == 18


def test_port_scan_timing():
    normal_df, _, scan_df = load_all()
    last = analyze_traffic(scan_df, build_host_port_profile(normal_df)).iloc[-1]
    assert abs(last["mean_interval"] - 2.0) < 0.1
    assert last["regular_timing"]


def test_unsorted_input():
    normal_df, _, scan_df = load_all()
    shuffled = scan_df.sample(frac=1, random_state=1)
    out = analyze_traffic(shuffled, build_host_port_profile(normal_df))
    assert out["unique_dst_ports"].max() == 18


def test_handshake_classification():
    assert classify_handshake({"proto": "tcp", "conn_state": "S1", "history": "ShA"}) == "completed"
    assert classify_handshake({"proto": "tcp", "conn_state": "S0", "history": "S"}) == "incomplete"
    assert classify_handshake({"proto": "tcp", "conn_state": "REJ", "history": "Sr"}) == "rejected"
    assert classify_handshake({"proto": "TCP", "conn_state": "S0", "history": "S"}) == "incomplete"
    assert classify_handshake({"proto": "udp", "conn_state": "S0", "history": "D"}) == "n/a"

# deterministic data
from src import config
from src.detection_params import load_detection_params
from src.generate_evaluation_data import generate_benign, generate_scan


def test_params_are_learned_not_typed():
    """mu/sigma must match what evaluation.py learned from training data."""
    import pandas as pd
    p = load_detection_params()
    learned = pd.read_csv(config.BASELINE_FILE)
    normal = learned[learned["role"] == "normal"].iloc[0]
    assert p["mu"] == normal["mean"] and p["sigma"] == normal["std_dev"]
    assert p["sigma"] > 0
    assert p["z"] in config.Z_CANDIDATES or p["z"] == config.Z_OVERRIDE


def test_generators_are_deterministic():
    seed = config.DATASET_SEEDS["normal_training"]
    a = generate_benign(seed, "normal", 5)
    b = generate_benign(seed, "normal", 5)
    assert a.equals(b)
    assert generate_scan(7, 5).equals(generate_scan(7, 5))


if __name__ == "__main__":
    tests = [f for name, f in list(globals().items()) if name.startswith("test_")]
    for t in tests:
        t()
        print(f"PASS: {t.__name__}")
    print(f"\nAll {len(tests)} tests passed.")