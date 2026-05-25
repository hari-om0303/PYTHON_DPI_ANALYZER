import time
import threading
import queue
import sys

from cli import parse_arguments
from rules import rule_engine
from capture import PacketCapture
from parser import parser
from logger import dpi_logger
from flow_tracker import flow_tracker

def worker_thread(packet_queue, worker_id):
    """
    Consumer thread. Pulls raw packets from the queue and runs them through the DPI pipeline.
    """
    dpi_logger.info(f"Worker-{worker_id} started.")
    while True:
        try:
            # Block until a packet is available, timeout to check for shutdown
            packet = packet_queue.get(timeout=1.0)
            if packet is None: # Sentinel value for shutdown
                break
                
            parser.process_packet(packet)
            packet_queue.task_done()
        except queue.Empty:
            continue
        except Exception as e:
            dpi_logger.error(f"Worker-{worker_id} exception: {e}")

    dpi_logger.info(f"Worker-{worker_id} exiting.")

def main():
    args = parse_arguments()

    # 1. Initialize Rules
    if args.block_ip:
        for ip in args.block_ip:
            rule_engine.add_ip_rule(ip)
            dpi_logger.info(f"Loaded Rule: Block IP {ip}")
            
    if args.block_domain:
        for domain in args.block_domain:
            rule_engine.add_domain_rule(domain)
            dpi_logger.info(f"Loaded Rule: Block Domain {domain}")
            
    if args.block_app:
        for app in args.block_app:
            rule_engine.add_app_rule(app)
            dpi_logger.info(f"Loaded Rule: Block Application {app}")

    if args.rules_file:
        rule_engine.load_rules_from_file(args.rules_file)
        rule_engine.start_watcher(args.rules_file)

    # Start Flow Timeout Watcher
    flow_tracker.start_timeout_watcher(check_interval=5.0, timeout_seconds=30.0)

    # 2. Setup the Thread-Safe Queue
    # Max size prevents memory exhaustion if capture is faster than processing
    packet_queue = queue.Queue(maxsize=10000)

    # 3. Start Worker Threads (Consumers)
    workers = []
    for i in range(args.threads):
        t = threading.Thread(target=worker_thread, args=(packet_queue, i), daemon=True)
        t.start()
        workers.append(t)

    # 4. Start Capture Engine (Producer)
    capture_engine = PacketCapture(packet_queue)
    if args.read_pcap:
        capture_engine.start_pcap_replay(args.read_pcap)
    else:
        capture_engine.start_live_capture(args.interface)

    # 5. Main Control Loop
    try:
        start_time = time.time()
        while capture_engine.is_running:
            time.sleep(1)
            # If a runtime limit was provided
            if args.time > 0 and (time.time() - start_time) > args.time:
                dpi_logger.info(f"Time limit of {args.time}s reached. Stopping capture...")
                capture_engine.stop()
                break
                
        # Wait for queue to flush
        packet_queue.join()
        
    except KeyboardInterrupt:
        dpi_logger.info("Ctrl+C detected. Shutting down gracefully...")
        capture_engine.stop()
        
    finally:
        # Stop rules watcher
        if args.rules_file:
            rule_engine.stop_watcher()
            
        # Stop flow timeout watcher
        flow_tracker.stop_timeout_watcher()
        
        # Stop workers
        for _ in workers:
            packet_queue.put(None)
        for w in workers:
            w.join()
            
        # Print final reports
        print(dpi_logger.generate_report())
        print(flow_tracker.generate_flow_report())

if __name__ == "__main__":
    main()
