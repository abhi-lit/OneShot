# OneShot Wi-Fi Analyzer (passive edition)

A standalone, standard-library-only Python 3 utility for authorized Wi-Fi surveys. The original OneShot tool in the parent repository is unchanged.

## Features
- Lists nearby Wi-Fi network names (SSIDs), BSSIDs, signal strength, frequency, channel and approximate security mode
- Supports 2.4 GHz, 5 GHz and 6 GHz channel calculation
- Sorts stronger signals first
- Exports JSON and CSV
- Parses saved `iw` output for offline testing
- Handles missing dependencies, invalid interface names, timeouts and scan errors

## Usage (Linux)
Install `iw` with your distribution's package manager. Your Wi-Fi adapter and OS must support scanning. Some environments require elevated permissions.

```bash
python3 wifi_analyzer.py -i wlan0
python3 wifi_analyzer.py -i wlan0 --format json --output survey.json
python3 wifi_analyzer.py --input sample-iw-scan.txt --format csv
python3 -m unittest -v test_wifi_analyzer.py
```

Android/Termux support depends on device driver, root privileges and access to `iw`; it is not guaranteed.

## Notes
This is passive network discovery, not WPS exploitation. It does not attempt PIN guessing, password recovery, authentication or brute force. Security labels are heuristics from `iw` text and should not be treated as a definitive security audit. SSIDs are observed network names, not verified router manufacturers. Do not assume ownership or permission based on a network name.
