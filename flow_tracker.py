import threading
import time
from logger import dpi_logger
from rules import rule_engine

class FlowContext:
    """
    Represents the state of a single TCP/UDP connection.
    This is what makes our DPI engine "stateful" instead of just "packet-level".
    """
    def __init__(self, flow_id, five_tuple, creation_time):
        self.flow_id = flow_id
        self.five_tuple = five_tuple
        self.creation_timestamp = creation_time
        self.last_seen_timestamp = creation_time
        self.packet_count = 1
        self.byte_count = 0
        self.current_state = "NEW"  # NEW, CLASSIFIED, BLOCKED, ACTIVE, CLOSED, TIMEOUT
        
        self.is_blocked = False
        self.domain = None
        self.application = "UNKNOWN"
        self.inspection_complete = False  # Set to True once we've successfully extracted SNI/Host and classified
        
        self.classification_reason = "None"
        self.block_reason = None

class FlowTracker:
    """
    Maintains the state table mapping Five-Tuples to FlowContexts.
    Thread-safe to allow multiple worker threads to update flow state simultaneously.
    """
    def __init__(self):
        self._lock = threading.RLock()
        self.active_flows = {}  # Dictionary: Five-Tuple -> FlowContext
        self.flow_history = []  # List of historical (closed/timed out) FlowContexts
        self._flow_id_counter = 0
        self._watcher_running = False
        self._watcher_thread = None

    def get_or_create_flow(self, five_tuple, packet_len, current_time):
        """Retrieve existing flow or initialize a new one."""
        with self._lock:
            # Flow is bidirectional. Try to check the reverse tuple as well.
            src_ip, dst_ip, src_port, dst_port, proto = five_tuple
            reverse_tuple = (dst_ip, src_ip, dst_port, src_port, proto)
            
            flow = None
            if five_tuple in self.active_flows:
                flow = self.active_flows[five_tuple]
            elif reverse_tuple in self.active_flows:
                flow = self.active_flows[reverse_tuple]
                
            if flow is None:
                self._flow_id_counter += 1
                flow_id = f"FLOW-{self._flow_id_counter:04d}"
                flow = FlowContext(flow_id, five_tuple, current_time)
                flow.byte_count = packet_len
                self.active_flows[five_tuple] = flow
                
                # Log [NEW FLOW]
                dpi_logger.log_flow_new(flow)
            else:
                flow.packet_count += 1
                flow.byte_count += packet_len
                flow.last_seen_timestamp = current_time
                
                # Transition NEW to ACTIVE if it wasn't classified or blocked yet
                if flow.current_state == "NEW":
                    flow.current_state = "ACTIVE"
                    
            return flow

    def update_flow_classification(self, flow, domain, application, method="DPI"):
        """Update flow with DPI results and evaluate rules."""
        with self._lock:
            if domain:
                flow.domain = domain
            if application:
                flow.application = application
                flow.classification_reason = method
                flow.current_state = "CLASSIFIED"
                # Log once per classification
                dpi_logger.log_flow_classified(flow)

            flow.inspection_complete = True

            # Re-evaluate rules now that we have L7 info
            is_blocked, reason = rule_engine.evaluate_domain(domain)
            if not is_blocked and application:
                is_blocked, reason = rule_engine.evaluate_app(application)

            if is_blocked:
                flow.is_blocked = True
                flow.current_state = "BLOCKED"
                flow.block_reason = reason
                dpi_logger.log_flow_blocked(flow, reason)

    def is_flow_blocked(self, five_tuple):
        """Fast path check to see if a flow is already blocked."""
        with self._lock:
            # Check if flow exists in active_flows (or reverse)
            src_ip, dst_ip, src_port, dst_port, proto = five_tuple
            reverse_tuple = (dst_ip, src_ip, dst_port, src_port, proto)
            
            if five_tuple in self.active_flows:
                return self.active_flows[five_tuple].is_blocked
            elif reverse_tuple in self.active_flows:
                return self.active_flows[reverse_tuple].is_blocked
            
            return False

    def close_flow(self, five_tuple, reason="Closed"):
        """Immediately closes a flow (e.g. TCP FIN/RST received) and records history."""
        with self._lock:
            src_ip, dst_ip, src_port, dst_port, proto = five_tuple
            reverse_tuple = (dst_ip, src_ip, dst_port, src_port, proto)
            
            flow = None
            key = None
            if five_tuple in self.active_flows:
                flow = self.active_flows[five_tuple]
                key = five_tuple
            elif reverse_tuple in self.active_flows:
                flow = self.active_flows[reverse_tuple]
                key = reverse_tuple
                
            if flow and flow.current_state not in ("CLOSED", "TIMEOUT"):
                flow.current_state = "CLOSED"
                dpi_logger.log_flow_closed(flow, "CLOSED")
                self.flow_history.append(flow)
                if key in self.active_flows:
                    del self.active_flows[key]

    def start_timeout_watcher(self, check_interval=5.0, timeout_seconds=30.0):
        """Starts a background thread to reap flows inactive for timeout_seconds."""
        with self._lock:
            if self._watcher_running:
                return
            self._watcher_running = True
            
        def watch_task():
            dpi_logger.info("Flow timeout watcher thread started.")
            while self._watcher_running:
                time.sleep(check_interval)
                current_time = time.time()
                timed_out_keys = []
                
                with self._lock:
                    for key, flow in self.active_flows.items():
                        if current_time - flow.last_seen_timestamp > timeout_seconds:
                            timed_out_keys.append((key, flow))
                            
                    for key, flow in timed_out_keys:
                        flow.current_state = "TIMEOUT"
                        dpi_logger.log_flow_closed(flow, "TIMEOUT")
                        self.flow_history.append(flow)
                        del self.active_flows[key]
                        
            dpi_logger.info("Flow timeout watcher thread exiting.")

        self._watcher_thread = threading.Thread(target=watch_task, daemon=True)
        self._watcher_thread.start()

    def stop_timeout_watcher(self):
        """Stops the flow timeout watcher thread."""
        with self._lock:
            self._watcher_running = False
        if self._watcher_thread:
            self._watcher_thread.join(timeout=3.0)

    def generate_flow_report(self):
        """Generates a structured flow statistics report."""
        with self._lock:
            active_count = len(self.active_flows)
            closed_flows = self.flow_history.copy()
            active_flows_copy = list(self.active_flows.values())
            
        all_flows = active_flows_copy + closed_flows
        total_flows = len(all_flows)
        blocked_count = sum(1 for f in all_flows if f.is_blocked)
        
        # Calculate durations of completed flows
        durations = [f.last_seen_timestamp - f.creation_timestamp for f in closed_flows]
        avg_duration = sum(durations) / len(durations) if durations else 0.0
        
        # Top applications
        app_counts = {}
        for f in all_flows:
            app = f.application or "UNKNOWN"
            app_counts[app] = app_counts.get(app, 0) + 1
            
        sorted_apps = sorted(app_counts.items(), key=lambda x: x[1], reverse=True)
        
        report = [
            "\n" + "="*50,
            " FLOW LIFE-CYCLE STATISTICS REPORT",
            "="*50,
            f"Total Tracked Flows:   {total_flows}",
            f"Active Flows:          {active_count}",
            f"Blocked Flows:         {blocked_count}",
            f"Average Flow Duration: {avg_duration:.2f} s",
            "",
            "--- Top Applications ---"
        ]
        
        if not app_counts:
            report.append("  No applications tracked.")
        else:
            for app, count in sorted_apps[:5]:
                report.append(f"  {app.ljust(15)}: {count} flows")
            
        report.append("="*50 + "\n")
        return "\n".join(report)

# Global instance for flow tracking
flow_tracker = FlowTracker()
