# Network Intrusion Detection

Statistical anomaly detection to identify low-and-slow TCP port scan attacks that evade traditional volume-based IDS detection.

## Installation

Clone the repository and install the required dependencies:

git clone https://github.com/abby-graber/Network-Intrusion-Detection  
cd Network-Intrusion-Detection  
pip install -r requirements.txt  

## Usage

Run the application with the following commands:

python src/generate_evaluation_data.py  
Creates:  
data/training/  
data/calibration/  
data/testing/  

python src/evaluation.py  
Creates:  
evaluation_baselines.csv  
calibration_results.csv  
evaluation_metrics.csv  

python src/alerting.py  
Creates:  
detection_results.csv  

python src/baseline_poisoning.py  
Creates:  
baseline_poisoning.csv  
poisoning_detection_comparison.csv  

python src/monitoring_analysis.py  
Creates:  
monitoring_analysis.csv  
monitoring_summary.csv  

python src/plot_results.py  
Creates:  
results/graphs/  
