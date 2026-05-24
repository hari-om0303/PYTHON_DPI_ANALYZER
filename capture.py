import threading
from scapy.all import sniff
from logger import dpi_logger

class PacketCapture:
    """
    Ingress layer for the DPI engine.
    Runs in its own thread (Producer) and pushes captured packets into a queue.
    """
    def __init__(self, packet_queue):
        self.packet_queue = packet_queue
        self.is_running = False
        self.capture_thread = None

    def _packet_handler(self, packet):
        """Callback for Scapy's sniff function. Pushes to queue."""
        if self.is_running:
            # We put the raw Scapy packet object into the queue.
            # In a C++ engine, this would be raw memory buffers (mbufs/skbuffs).
            self.packet_queue.put(packet)

    def start_live_capture(self, interface=None):
        """Starts live packet capture on the specified interface."""
        self.is_running = True
        
        def capture_task():
            dpi_logger.info(f"Starting live capture on interface: {interface if interface else 'default'}")
            try:
                sniff(iface=interface, prn=self._packet_handler, store=False, stop_filter=lambda x: not self.is_running)
            except Exception as e:
                dpi_logger.error(f"Capture error: {e}")
                self.is_running = False

        self.capture_thread = threading.Thread(target=capture_task, daemon=True)
        self.capture_thread.start()

    def start_pcap_replay(self, pcap_file):
        """Reads packets from a PCAP file and pushes them into the pipeline."""
        self.is_running = True
        
        def capture_task():
            dpi_logger.info(f"Replaying PCAP file: {pcap_file}")
            try:
                # We use sniff with offline=pcap_file to simulate live capture
                sniff(offline=pcap_file, prn=self._packet_handler, store=False)
            except Exception as e:
                dpi_logger.error(f"PCAP replay error: {e}")
            finally:
                self.is_running = False
                # Put a sentinel value to signal workers to shut down (optional depending on design)
                # But here we'll just let the orchestrator handle shutdown when queue is empty

        self.capture_thread = threading.Thread(target=capture_task, daemon=True)
        self.capture_thread.start()

    def stop(self):
        """Stops the capture thread gracefully."""
        self.is_running = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2.0)
            dpi_logger.info("Capture thread stopped.")
