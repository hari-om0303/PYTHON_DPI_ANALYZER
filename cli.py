import argparse

def parse_arguments():
    """
    Parses command-line arguments to configure the DPI Engine's rules and capture settings.
    """
    parser = argparse.ArgumentParser(
        description="Python-Based Real-Time Deep Packet Inspection (DPI) Engine",
        epilog="Example: python main.py --block-domain youtube --block-app FACEBOOK -i eth0"
    )

    # Capture Settings
    capture_group = parser.add_argument_group('Capture Options')
    capture_group.add_argument("-i", "--interface", help="Network interface to sniff on (e.g., eth0, wlan0). If omitted, uses default.")
    capture_group.add_argument("-r", "--read-pcap", help="Read packets from a PCAP file instead of live capture.")

    # Rule Settings
    rule_group = parser.add_argument_group('Blocking Rules')
    rule_group.add_argument("--block-ip", action="append", help="Block a specific IP address. Can be used multiple times.")
    rule_group.add_argument("--block-domain", action="append", help="Block a specific domain substring (e.g., youtube).")
    rule_group.add_argument("--block-app", action="append", help="Block an application by name (e.g., YOUTUBE, FACEBOOK).")
    rule_group.add_argument("-f", "--rules-file", help="Path to rules configuration JSON file.")

    # Execution Settings
    exec_group = parser.add_argument_group('Execution Options')
    exec_group.add_argument("-t", "--threads", type=int, default=4, help="Number of worker threads for packet processing (default: 4).")
    exec_group.add_argument("--time", type=int, default=0, help="Run for X seconds and then exit and print report (0 = run forever).")

    return parser.parse_args()
