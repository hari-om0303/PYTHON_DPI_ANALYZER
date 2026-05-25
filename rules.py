import threading
import json
import os
import time

class RuleEngine:
    """
    Manages blocking rules and evaluates flows against them.
    Supports dynamic loading from a JSON configuration file and hot-reloading.
    Also features a Snort-lite signature engine for payload inspections.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self._watcher_running = False
        
        # CLI rules
        self.cli_blocked_ips = set()
        self.cli_blocked_domains = set()
        self.cli_blocked_apps = set()
        
        # File-based rules
        self.file_blocked_ips = set()
        self.file_blocked_domains = set()
        self.file_blocked_apps = set()
        self.file_signatures = []

    def add_ip_rule(self, ip_address):
        """Add an IP to the blocklist."""
        with self._lock:
            self.cli_blocked_ips.add(ip_address)

    def add_domain_rule(self, domain):
        """Add a domain to the blocklist."""
        with self._lock:
            self.cli_blocked_domains.add(domain.lower())

    def add_app_rule(self, app_name):
        """Add an application identifier to the blocklist (e.g., YOUTUBE)."""
        with self._lock:
            self.cli_blocked_apps.add(app_name.upper())

    def evaluate_ip(self, src_ip, dst_ip):
        """Check if the source or destination IP is blocked."""
        with self._lock:
            if src_ip in self.cli_blocked_ips or src_ip in self.file_blocked_ips:
                return True, f"Source IP {src_ip} is blocked"
            if dst_ip in self.cli_blocked_ips or dst_ip in self.file_blocked_ips:
                return True, f"Destination IP {dst_ip} is blocked"
        return False, ""

    def evaluate_domain(self, domain):
        """
        Check if a domain matches our blocklist.
        Supports basic substring matching.
        """
        if not domain:
            return False, ""
            
        domain_lower = domain.lower()
        with self._lock:
            all_blocked_domains = self.cli_blocked_domains.union(self.file_blocked_domains)
            
        for blocked_domain in all_blocked_domains:
            if blocked_domain in domain_lower:
                return True, f"Domain matches blocked rule: {blocked_domain}"
        return False, ""

    def evaluate_app(self, app_name):
        """Check if an application is blocked."""
        if not app_name:
            return False, ""
            
        app_upper = app_name.upper()
        with self._lock:
            is_blocked = (app_upper in self.cli_blocked_apps or app_upper in self.file_blocked_apps)
            
        if is_blocked:
            return True, f"Application matches blocked rule: {app_upper}"
        return False, ""

    def evaluate_signatures(self, protocol, src_port, dst_port, payload):
        """
        Evaluate raw payload bytes against Snort-lite signatures.
        Returns (is_blocked, msg) if a matching signature is found.
        """
        if not payload:
            return False, ""
            
        with self._lock:
            signatures = self.file_signatures.copy() # Safe snapshot
            
        for sig in signatures:
            if sig["protocol"] != protocol:
                continue
            if sig["dst_port"] is not None and sig["dst_port"] != dst_port:
                continue
            if sig["src_port"] is not None and sig["src_port"] != src_port:
                continue
            if sig["content_bytes"] in payload:
                return True, f"Blocked by Signature ID {sig['id']}: {sig['msg']}"
                
        return False, ""

    def load_rules_from_file(self, filepath):
        """Loads rules and signatures from the JSON configuration file."""
        from logger import dpi_logger
        
        if not os.path.exists(filepath):
            dpi_logger.error(f"Rules file {filepath} not found.")
            return False

        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
        except Exception as e:
            dpi_logger.error(f"Error reading rules file {filepath}: {e}")
            return False

        new_file_ips = set(data.get("blocked_ips", []))
        new_file_domains = set(d.lower() for d in data.get("blocked_domains", []))
        new_file_apps = set(a.upper() for a in data.get("blocked_apps", []))
        
        new_file_signatures = []
        for sig in data.get("signatures", []):
            try:
                sig_id = sig.get("id")
                protocol = sig.get("protocol", "TCP").upper()
                dst_port = sig.get("dst_port")
                src_port = sig.get("src_port")
                action = sig.get("action", "BLOCK").upper()
                msg = sig.get("msg", f"Signature {sig_id} matched")
                
                content_bytes = b""
                if "content" in sig:
                    content_bytes = sig["content"].encode('utf-8')
                elif "content_hex" in sig:
                    hex_str = sig["content_hex"].replace(" ", "")
                    content_bytes = bytes.fromhex(hex_str)
                else:
                    dpi_logger.warning(f"Signature {sig_id} missing content/content_hex. Skipping.")
                    continue
                
                new_file_signatures.append({
                    "id": sig_id,
                    "protocol": protocol,
                    "dst_port": int(dst_port) if dst_port is not None else None,
                    "src_port": int(src_port) if src_port is not None else None,
                    "content_bytes": content_bytes,
                    "action": action,
                    "msg": msg
                })
            except Exception as e:
                dpi_logger.error(f"Error parsing signature rule {sig}: {e}")
                continue

        with self._lock:
            self.file_blocked_ips = new_file_ips
            self.file_blocked_domains = new_file_domains
            self.file_blocked_apps = new_file_apps
            self.file_signatures = new_file_signatures

        dpi_logger.info(f"Successfully loaded configuration from {filepath}: "
                        f"{len(new_file_ips)} IPs, {len(new_file_domains)} domains, "
                        f"{len(new_file_apps)} apps, and {len(new_file_signatures)} signatures.")
        return True

    def start_watcher(self, filepath, poll_interval=2.0):
        """Starts a background thread to watch the rules file for modifications."""
        from logger import dpi_logger

        def watch_task():
            last_mtime = 0
            if os.path.exists(filepath):
                last_mtime = os.path.getmtime(filepath)
            
            dpi_logger.info(f"Rules watcher thread started for {filepath}")
            while self._watcher_running:
                time.sleep(poll_interval)
                if not os.path.exists(filepath):
                    continue
                try:
                    mtime = os.path.getmtime(filepath)
                    if mtime > last_mtime:
                        last_mtime = mtime
                        dpi_logger.info(f"Detected changes in {filepath}. Reloading rules...")
                        self.load_rules_from_file(filepath)
                except Exception as e:
                    dpi_logger.error(f"Error checking rules file modification time: {e}")

            dpi_logger.info("Rules watcher thread exiting.")

        self._watcher_running = True
        self._watcher_thread = threading.Thread(target=watch_task, daemon=True)
        self._watcher_thread.start()

    def stop_watcher(self):
        """Stops the rules watcher thread gracefully."""
        self._watcher_running = False
        if hasattr(self, '_watcher_thread'):
            self._watcher_thread.join(timeout=3.0)

# Global instance for rule management
rule_engine = RuleEngine()
