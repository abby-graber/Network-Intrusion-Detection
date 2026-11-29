from src.traffic_analyzer import (
    SlidingWindow, load_connections, analyze_traffic, build_host_port_profile,
    NORMAL_CONN_LOG, MONITOR_CONN_LOG, SCAN_CONN_LOG)

print("\nTEST 1: Sliding Window")
window = SlidingWindow(window_seconds=300)
window.add({"ts": 100, "id.resp_p": 80})
window.add({"ts": 200, "id.resp_p": 443})
window.add({"ts": 400, "id.resp_p": 22})
assert len(window.connections()) == 3          # ts=100 is exactly 300 s old: kept
window.add({"ts": 400.001, "id.resp_p": 8080})
assert len(window.connections()) == 3          # ts=100 now > 300 s old: removed
print("PASS: Sliding-window boundary is correct.")

print("\nTEST 2: Load Zeek Datasets")
normal_df = load_connections(NORMAL_CONN_LOG)
monitor_df = load_connections(MONITOR_CONN_LOG)
scan_df = load_connections(SCAN_CONN_LOG)
print(f"PASS: normal={len(normal_df)}, monitoring={len(monitor_df)}, scan={len(scan_df)} connections")

print("\nTEST 3: Traffic Analysis")
profile = build_host_port_profile(normal_df)
for name, df in [("normal", normal_df), ("monitoring", monitor_df), ("port_scan", scan_df)]:
    out = analyze_traffic(df, profile)
    assert not out.empty
    print(f"PASS: {name:<10} max unique ports = {out['unique_dst_ports'].max()}")

print("\nTEST 4: Port-Scan Timing")
last = analyze_traffic(scan_df, profile).iloc[-1]
assert abs(last["mean_interval"] - 2.0) < 0.1 and last["regular_timing"]
print(f"PASS: probes every {last['mean_interval']} s (CV = {last['interval_cv']})")

print("\nTEST 5: Unsorted Input")
shuffled = scan_df.sample(frac=1, random_state=1)
assert analyze_traffic(shuffled, profile)["unique_dst_ports"].max() == 18
print("PASS: unsorted input is sorted before analysis.")

print("\nAll tests passed.")