Network Traffic Analyser

Live Streamlit deployment:
https://network-traffic-analyzer-pr5tkekvdnhvpxixoc8wpc.streamlit.app/

Objective: Develop a beginner-friendly cybersecurity tool that analyses network packets and identifies potentially suspicious traffic patterns.
Technologies Used:
•Python
•Scapy
•Pandas
•Wireshark
Features:
•PCAP/PCAPNG analysis
•Source and destination IP extraction
•TCP/UDP protocol identification
•Destination port analysis
•Basic suspicious traffic detection
•CSV report generation
•Protocol distribution chart
•Top communicating IP addresses
•Time-based traffic analysis
•Configurable port-scanning and ML thresholds
•Isolation Forest network anomaly detection
•Source/destination/time-window port-scan correlation
•Scaled machine-learning features
•UTC-normalized and sorted timestamps
•Upload size and packet-limit safeguards

Run the web frontend from the project directory:

```bash
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

The project includes `.streamlit/config.toml` with a 100 MB upload limit.

In the sidebar, choose the included sample capture or upload a `.pcap`, `.pcapng`,
or `.cap` file, then select **Analyze capture**. The dashboard shows packet
summaries, protocol and destination-port charts, potential port-scanning alerts,
top communicating IP addresses, traffic-over-time charts, configurable detection
settings, machine-learning anomaly results, and filterable packet details with a
CSV download.

The port-scanning detector groups traffic by source IP, destination IP, and a
configurable time window (the whole capture, 60 seconds, or 300 seconds). It
counts unique destination ports within each group, so 25 ports on one server
are distinguished from 25 ports spread across 25 servers.

The advanced intrusion detection section uses a standardized feature set with
an Isolation Forest model: packet volume, destination-IP diversity,
destination-port diversity, and protocol diversity. Its anomaly score is a
statistical outlier score, not a probability of malicious activity. Evaluation
should use labelled test data and comparison against rule-based detection;
false positives and false negatives are expected.

Capture timestamps are converted to numeric UTC values. Invalid or missing
timestamps are excluded from time charts, packet records are sorted by
timestamp, and out-of-order packet captures are handled consistently. Resampled
traffic intervals include zero-packet bins when appropriate.

The dashboard limits uploads to 100 MB and allows users to choose a packet
processing limit of 100,000, 250,000, 500,000, or 1,000,000 packets. These
limits reduce memory use and prevent very large captures from blocking the
interface. Larger operational workloads should use streaming capture storage
or a database-backed processing pipeline.

The original command-line workflow is also available:

```bash
python main.py
python detection.py
```