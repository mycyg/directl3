# Blind Traffic Evaluation Harness

Zero-dependency PCAP capture and offline traffic-flow classifier benchmark for DirectL3.

## Files

- `capture_suite.sh`: Multi-window `tcpdump` capture runner grouping multi-lane sessions by `session_group_id`.
- `eval_classifier.py`: Pure-Python PCAP parser, feature extractor, session-grouped Train/Val/Test evaluator, and Clopper-Pearson 95% UCB calculator.

## Classes

- `normal_https`
- `rfc9484_connect_ip`
- `directl3_perf`
- `directl3_stealth_bucket`
- `directl3_tfc_cbr`
