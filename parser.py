from scapy.all import Ether, IP, TCP, UDP
from logger import dpi_logger
from rules import rule_engine
from flow_tracker import flow_tracker
from dpi_engine import dpi

class PacketParser:
    """
    Decapsulates the raw packet to extract the Five-Tuple and payload.
    In a high-speed C++ engine, this would be manual byte-offset arithmetic.
    Here we rely on Scapy's parsing, which is slower but conceptually identical.
    """
    
    def process_packet(self, packet):
        """Main processing pipeline for a single packet."""
        
        # Layer 3 Check
        if not packet.haslayer(IP):
            # We only care about IP traffic for DPI
            return
            
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        
        # Check stateless IP blocking first (Fast path)
        is_blocked, reason = rule_engine.evaluate_ip(src_ip, dst_ip)
        if is_blocked:
            dpi_logger.log_flow_action((src_ip, dst_ip, 0, 0, "IP"), "BLOCK", reason)
            return

        # Layer 4 Check
        protocol = None
        src_port = 0
        dst_port = 0
        payload = b""
        
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            protocol = "TCP"
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport
            if tcp_layer.payload:
                payload = bytes(tcp_layer.payload)
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            protocol = "UDP"
            src_port = udp_layer.sport
            dst_port = udp_layer.dport
            if udp_layer.payload:
                payload = bytes(udp_layer.payload)
        else:
            # We don't inspect ICMP or other L4 protocols for DPI
            dpi_logger.log_packet(f"IP-PROTO-{ip_layer.proto}")
            return
            
        dpi_logger.log_packet(protocol)
        
        # Generate the Five-Tuple
        five_tuple = (src_ip, dst_ip, src_port, dst_port, protocol)
        
        # --- FLOW LEVEL FILTERING LOGIC ---
        
        # 1. Retrieve or create flow context
        flow = flow_tracker.get_or_create_flow(five_tuple)
        flow.packets_seen += 1
        
        # 2. If the flow is already marked as blocked, drop the packet instantly.
        # This is the core optimization of stateful DPI engines.
        if flow.is_blocked:
            return  # Dropping silently as it's already logged when the flow was blocked
            
        # 3. If we haven't classified the flow yet, run DPI
        if not flow.inspection_complete and payload:
            domain, application = dpi.inspect_payload(src_port, dst_port, protocol, payload)
            
            # If DPI found something, update the flow state
            if domain or application:
                flow_tracker.update_flow_classification(flow, domain, application)

# Global instance
parser = PacketParser()
