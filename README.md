# Network Intrusion Detection

Statistical anomaly detection to identify low-and-slow TCP port scan attacks that evade traditional volume-based IDS detection.

## Installation

Clone the repository and install the required dependencies:

git clone https://github.com/abby-graber/Network-Intrusion-Detection  
cd Network-Intrusion-Detection  
pip install -r requirements.txt  

## Usage

Run the application with the following command:

```bash
pip install -r requirements.txt
python -m src.alerting          # run the IDS on all three datasets
pytest -v                       #run tests
```
