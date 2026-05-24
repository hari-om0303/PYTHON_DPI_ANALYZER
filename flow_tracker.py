import threading
from logger import dpi_logger
from rules import rule_engine

class FlowContext:
    """
    Represents the state of a single TCP/UDP connection.
    This is what makes our DPI engine "stateful" instead of just "packet-level".
    """
    def __init__(self, five_tuple):
        self.five_tuple = five_tuple
        self.is_blocked = False
        self.domain = None
        self.application = None
        self.inspection_complete = False  # Set to True once we've successfully extracted SNI/Host and classified
        self.packets_seen = 0

class FlowTracker:
    """
    Maintains the state table mapping Five-Tuples to FlowContexts.
    Thread-safe to allow multiple worker threads to update flow state simultaneously.
    """
    def __init__(self):
        self._lock = threading.RLock()
        self.active_flows = {}  # Dictionary: Five-Tuple -> FlowContext

    def get_or_create_flow(self, five_tuple):
        """Retrieve existing flow or initialize a new one."""
        with self._lock:
            if five_tuple not in self.active_flows:
                # Flow is bidirectional. Try to check the reverse tuple as well.
                src_ip, dst_ip, src_port, dst_port, proto = five_tuple
                reverse_tuple = (dst_ip, src_ip, dst_port, src_port, proto)
                
                if reverse_tuple in self.active_flows:
                    return self.active_flows[reverse_tuple]
                
                # If neither exists, create a new context
                self.active_flows[five_tuple] = FlowContext(five_tuple)
                
            return self.active_flows[five_tuple]

    def update_flow_classification(self, flow, domain, application):
        """Update flow with DPI results and evaluate rules."""
        with self._lock:
            if domain:
                flow.domain = domain
            if application:
                flow.application = application
                dpi_logger.log_classification(flow.five_tuple, application)

            flow.inspection_complete = True

            # Re-evaluate rules now that we have L7 info
            is_blocked, reason = rule_engine.evaluate_domain(domain)
            if not is_blocked and application:
                is_blocked, reason = rule_engine.evaluate_app(application)

            if is_blocked:
                flow.is_blocked = True
                dpi_logger.log_flow_action(flow.five_tuple, "BLOCK", reason)

    def is_flow_blocked(self, five_tuple):
        """Fast path check to see if a flow is already blocked."""
        with self._lock:
            flow = self.get_or_create_flow(five_tuple)
            return flow.is_blocked

# Global instance for flow tracking
flow_tracker = FlowTracker()
