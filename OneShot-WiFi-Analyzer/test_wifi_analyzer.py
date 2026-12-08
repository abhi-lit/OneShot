import unittest
from wifi_analyzer import channel_for, parse_scan

SAMPLE = """BSS 00:11:22:33:44:55(on wlan0)
        freq: 2412
        signal: -42.00 dBm
        SSID: HomeWiFi
        RSN:
            Authentication suites: PSK
BSS AA:BB:CC:DD:EE:FF(on wlan0)
        freq: 5180
        signal: -68.00 dBm
        SSID: Guest WiFi
        RSN:
            Authentication suites: SAE
"""

class AnalyzerTests(unittest.TestCase):
    def test_channels(self):
        self.assertEqual(channel_for(2412), 1)
        self.assertEqual(channel_for(2484), 14)
        self.assertEqual(channel_for(5180), 36)
        self.assertEqual(channel_for(5955), 1)
    def test_parse_and_sort(self):
        networks = parse_scan(SAMPLE)
        self.assertEqual(len(networks), 2)
        self.assertEqual(networks[0]["ssid"], "HomeWiFi")
        self.assertEqual(networks[0]["channel"], 1)
        self.assertEqual(networks[1]["security"], "WPA3-capable (SAE)")
    def test_empty(self):
        self.assertEqual(parse_scan(""), [])

if __name__ == "__main__":
    unittest.main()
