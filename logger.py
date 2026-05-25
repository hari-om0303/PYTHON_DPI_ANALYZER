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

    def log_flow_new(self, flow):
        """Log when a new flow is detected."""
        src_ip, dst_ip, src_port, dst_port, proto = flow.five_tuple
        log_msg = (
            f"\n[NEW FLOW] {flow.flow_id}\n"
            f"  {src_ip}:{src_port} -> {dst_ip}:{dst_port} [{proto}]"
        )
        self.info(log_msg)

    def log_flow_classified(self, flow):
        """Log when DPI classifies a flow's application."""
        with self._lock:
            self.stats["applications"][flow.application] += 1
            
        log_msg = (
            f"\n[FLOW CLASSIFIED] {flow.flow_id}\n"
            f"  Application: {flow.application}\n"
            f"  Method:      {flow.classification_reason}"
        )
        self.info(log_msg)

    def log_flow_blocked(self, flow, reason):
        """Log when a flow matches a block rule."""
        with self._lock:
            self.stats["actions"]["BLOCK"] += 1
            self.stats["blocked_packets"] += 1
            
        log_msg = (
            f"\n[FLOW BLOCKED] {flow.flow_id}\n"
            f"  Reason: {reason}"
        )
        self.warning(log_msg)

    def log_flow_closed(self, flow, close_type="CLOSED"):
        """Log when a flow is closed or timed out."""
        duration = round(flow.last_seen_timestamp - flow.creation_timestamp, 2)
        bytes_kb = round(flow.byte_count / 1024, 2)
        log_msg = (
            f"\n[FLOW {close_type}] {flow.flow_id}\n"
            f"  Duration: {duration} sec\n"
            f"  Packets:  {flow.packet_count}\n"
            f"  Bytes:    {bytes_kb} KB"
        )
        if close_type == "TIMEOUT":
            self.warning(log_msg)
        else:
            self.info(log_msg)

    def log_stateless_blocked(self, src_ip, dst_ip, reason):
        """Log a stateless IP block decision."""
        with self._lock:
            self.stats["actions"]["BLOCK"] += 1
            self.stats["blocked_packets"] += 1
            
        log_msg = (
            f"\n[IP BLOCKED]\n"
            f"  {src_ip} -> {dst_ip}\n"
            f"  Reason: {reason}"
        )
        self.warning(log_msg)

    def log_flow_action(self, five_tuple, action, reason=""):
        """Backward compatibility for stateless or signature matches before FlowContext."""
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
        """Backward compatibility for legacy classification logging."""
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
                " DPI PACKET-LEVEL STATISTICS REPORT",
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
