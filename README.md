# Network Intrusion Detection

Statistical anomaly detection to identify low-and-slow TCP port scan attacks that evade traditional volume-based IDS detection.

## Installation

Clone the repository and install the required dependencies:

``` bash
git clone https://github.com/abby-graber/Network-Intrusion-Detection  
cd Network-Intrusion-Detection
python -m pip install -r requirements.txt
```

## Usage

Run the application with the following command:

```bash
pip install -r requirements.txt
python -m src.alerting          # run the IDS on all three datasets
pytest -v                       #run tests
```
## How to run

Run these from the project folder:

```bash
python -m src.generate_evaluation_data   # seeded train / calibration / test data
python -m src.evaluation                 # learn μ/σ, select Z, evaluate, compare to volume IDS
python -m src.baseline                   # baseline validation (PASS/FAIL)
python -m src.alerting                   # SUCCESS CASE: detects the scan
python -m src.baseline_poisoning         # FAILURE CASE: poisoned baseline
python -m src.monitoring_analysis        # monitoring-server false positives
python -m pytest -v                      # 8 tests
python -m src.plot_results               # graphs -> results/graphs/
```

To open the graphs, run explorer results\graphs on Windows or open results/graphs on macOS.

## Results                   Value
Learned baseline	         μ = 4.16, σ = 1.39
Selected Z (calibration)	 3.0, which means an alert at 9 or more ports
Anomaly IDS                  82% detection, 0% false positives, alert in 16 s
Volume-based IDS	         0% detection, 18% false positives
Baseline poisoned 50%	     Threshold rises from 9 to 14; detection falls to 42%

## Graph	                    Shows
detection_rate.png	            Detection rate for each Z threshold
false_positive_rate.png	        False positives for each Z, with the 5% target line (shows why
                                Z=3 was selected)
time_to_alert.png	            Seconds from scan start to first alert
attack_comparison.png	        Detected vs. missed scans for each Z

The success case (alerting) raises one HIGH alert for scanner 192.168.1.150 (9 ports, Z = 3.48) and no alerts for normal or monitoring hosts.

## Regenerating the packet captures (optional)

The Zeek logs in data/*/zeek_logs/ are already included. To rebuild them from scratch (requires Zeek):

```bash
python -m src.traffic_generator            # Scapy → captures/wireshark/*.pcap
cd data/port_scan_traffic/zeek_logs
zeek -r ../../../captures/wireshark/port_scan_traffic.pcap
```

# repeat for normal_traffic and monitoring_traffic

The .pcap files can be opened in Wireshark to inspect individual packets.

## Project Strcture:
```bash
Network-Intrusion-Detection/  
├── src/
│   ├── config.py                   # all settings  
│   ├── traffic_generator.py        # Scapy: normal, monitoring, low-and-slow scan pcaps  
│   ├── generate_evaluation_data.py # seeded train / calibration / test datasets  
│   ├── zeek_io.py                  # reads Zeek conn.log files  
│   ├── traffic_analyzer.py         # sliding window + supporting indicators  
│   ├── evaluation.py               # learns μ/σ, selects Z, evaluates, volume comparison  
│   ├── detection_params.py         # loads learned μ, σ, Z for the IDS  
│   ├── anomaly_detector.py         # Z-score detection + alert grading  
│   ├── alerting.py                 # runs the IDS, prints and saves alerts  
│   ├── baseline.py                 # baseline validation (PASS/FAIL)  
│   ├── volume_detector.py          # traditional volume-based IDS (failure case)  
│   ├── baseline_poisoning.py       # poisoning experiment (failure case)  
│   ├── monitoring_analysis.py      # monitoring-server false-positive analysis  
│   └── plot_results.py             # graphs  
├── data/  
│   ├── normal_traffic/zeek_logs/        # Zeek logs for the demo  
│   ├── monitoring_traffic/zeek_logs/  
│   ├── port_scan_traffic/zeek_logs/  
│   ├── training/  calibration/  testing/   # synthetic evaluation datasets  
├── captures/wireshark/             # .pcap files  
├── results/                        # CSV results + graphs/  
├── test_traffic_analyzer.py        # 8 tests  
└── requirements.txt
```

## Limitations
Evasion: an attacker who contacts at most 8 ports per 5-minute window stays below the Z = 3 threshold.  
Baseline poisoning: if attack traffic makes up a large share of the training data, the threshold rises and detection drops (42% at 50% poisoning).  
Synthetic data: the evaluation uses generated traffic. Real networks are noisier, so the baseline should be relearned and revalidated before deployment.  
Single baseline: every host is compared against the normal-client baseline. Busy legitimate scanners may raise alerts at lower Z values, which is why the supporting mechanisms grade alerts.  
Detection only: the IDS is passive. It alerts an analyst and does not block traffic.  
