from pathlib import Path

# PATHS 
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
RESULTS_DIR = PROJECT_ROOT / "results"
GRAPHS_DIR = RESULTS_DIR / "graphs"
CAPTURE_DIR = PROJECT_ROOT / "captures" / "wireshark"


NORMAL_CONN_LOG = DATA_DIR / "normal_traffic/zeek_logs/conn.log"
MONITOR_CONN_LOG = DATA_DIR / "monitoring_traffic/zeek_logs/conn.log"
SCAN_CONN_LOG = DATA_DIR / "port_scan_traffic/zeek_logs/conn.log"

# Synthetic evaluation datasets
NORMAL_TRAINING = "training/normal_training.csv"
MONITOR_TRAINING = "training/monitoring_training.csv"
NORMAL_CALIBRATION = "calibration/normal_calibration.csv"
MONITOR_CALIBRATION = "calibration/monitoring_calibration.csv"
NORMAL_TEST = "testing/normal/normal_test.csv"
MONITOR_TEST = "testing/monitoring/monitoring_test.csv"
SCAN_TEST = "testing/port_scan/port_scan_test.csv"

BASELINE_FILE = RESULTS_DIR / "evaluation_baselines.csv"
METRICS_FILE = RESULTS_DIR / "evaluation_metrics.csv"


# OBSERVATION WINDOW
WINDOW_SECONDS = 300            # five-minute sliding window


# THRESHOLD SELECTION
# Candidate Z-score thresholds tested on the calibration set.
Z_CANDIDATES = [2.0, 2.5, 3.0, 3.5]

MAX_CALIBRATION_FPR = 5.0      

Z_OVERRIDE = None


# TCP handshake analysis
MIN_TCP_ATTEMPTS = 3            
LOW_HANDSHAKE_RATIO = 0.5       # < 50% completed -> low handshake
LEGIT_HANDSHAKE_RATIO = 0.9     # >= 90% completed -> possible legit scanner

MIN_TIMING_GAPS = 5
REGULAR_TIMING_CV = 0.15       

# Host/port profiling
UNUSUAL_PAIR_RATIO = 0.5        
COMPLETED_STATES = {"SF", "S1", "S2", "S3"}


# Comparison And FAILURE-CASE Experiments
VOLUME_THRESHOLD = 50

POISON_RANDOM_STATE = 42

START_TIME = 1800000000

CAPTURE_SEED = 1

EVAL_TRIALS = 50
TRIAL_SPACING_SECONDS = 600    
DATASET_SEEDS = {
    "normal_training": 10,
    "monitoring_training": 20,
    "normal_calibration": 30,
    "monitoring_calibration": 40,
    "normal_test": 50,
    "monitoring_test": 60,
    "port_scan_test": 70,
}

# Baseline Validation 
MIN_BASELINE_HANDSHAKE_RATE = 0.9   # normal traffic should complete handshakes
MAX_BASELINE_SIGMA_DRIFT = 0.25     # sigma of each training half within 25%
MAX_BASELINE_MU_DRIFT = 0.25        # mu of each training half within 25%
# baseline poisoning
POISON_LEVELS = [0.10, 0.25, 0.50]
POISON_RANDOM_STATE = 42