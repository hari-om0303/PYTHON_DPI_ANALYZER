import logging
import threading
from collections import Counter
from datetime import datetime

class DPILogger:
    """
    Handles logging for the DPI Engine and maintains statistics for reporting.
    Thread-safe implementation for a multi-threaded architecture.
    """
    def __init__(self):
        self._lock = threading.Lock()
        
        # Setup basic Python logging
        logging.basicConfig(
            level=logging.INFO,
            format='[%(asctime)s] %(levelname)s: %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        self.logger = logging.getLogger("DPI_Engine")
        
        # Statistics tracking
        self.stats = {
            "total_packets": 0,
            "blocked_packets": 0,
            "protocols": Counter(),
            "applications": Counter(),
            "actions": Counter()
        }

    def info(self, message):
        self.logger.info(message)
        
    def warning(self, message):
        self.logger.warning(message)
        
    def error(self, message):
        self.logger.error(message)

    def log_packet(self, protocol):
        """Track basic packet protocol statistics."""
        with self._lock:
            self.stats["total_packets"] += 1
            self.stats["protocols"][protocol] += 1

    def log_flow_action(self, five_tuple, action, reason=""):
        """Log allow/block decisions for a flow."""
        with self._lock:
            self.stats["actions"][action] += 1
            if action == "BLOCK":
                self.stats["blocked_packets"] += 1
        
        src_ip, dst_ip, src_port, dst_port, proto = five_tuple
        flow_str = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} [{proto}]"
        
        if action == "BLOCK":
            self.warning(f"BLOCKED: {flow_str} | Reason: {reason}")
        else:
            self.info(f"ALLOWED: {flow_str} | Reason: {reason}")

    def log_classification(self, five_tuple, app_name):
        """Log when DPI identifies an application."""
        with self._lock:
            self.stats["applications"][app_name] += 1
            
        src_ip, dst_ip, src_port, dst_port, proto = five_tuple
        flow_str = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} [{proto}]"
        self.info(f"CLASSIFIED: {flow_str} as {app_name}")

    def generate_report(self):
        """Generate a formatted statistics report."""
        with self._lock:
            report = [
                "\n" + "="*50,
                " DPI ENGINE STATISTICS REPORT",
                "="*50,
                f"Total Packets Processed: {self.stats['total_packets']}",
                f"Total Packets Blocked:   {self.stats['blocked_packets']}",
                "",
                "--- Protocol Distribution ---"
            ]
            
            for proto, count in self.stats["protocols"].most_common():
                report.append(f"  {proto.ljust(10)}: {count}")
                
            report.append("\n--- Application Breakdown ---")
            if not self.stats["applications"]:
                report.append("  No applications identified.")
            for app, count in self.stats["applications"].most_common():
                report.append(f"  {app.ljust(10)}: {count}")
                
            report.append("="*50 + "\n")
            
            return "\n".join(report)

# Global singleton logger for the system
dpi_logger = DPILogger()
