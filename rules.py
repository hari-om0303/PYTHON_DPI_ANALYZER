class RuleEngine:
    """
    Manages blocking rules and evaluates flows against them.
    In a real firewall, this would be highly optimized using structures like Trie
    or Radix trees for IP matching. Here we use sets and string matching.
    """
    def __init__(self):
        # We store rules in sets for O(1) lookups where possible
        self.blocked_ips = set()
        self.blocked_domains = set()
        self.blocked_apps = set()

    def add_ip_rule(self, ip_address):
        """Add an IP to the blocklist."""
        self.blocked_ips.add(ip_address)

    def add_domain_rule(self, domain):
        """Add a domain to the blocklist."""
        self.blocked_domains.add(domain.lower())

    def add_app_rule(self, app_name):
        """Add an application identifier to the blocklist (e.g., YOUTUBE)."""
        self.blocked_apps.add(app_name.upper())

    def evaluate_ip(self, src_ip, dst_ip):
        """Check if the source or destination IP is blocked."""
        if src_ip in self.blocked_ips:
            return True, f"Source IP {src_ip} is blocked"
        if dst_ip in self.blocked_ips:
            return True, f"Destination IP {dst_ip} is blocked"
        return False, ""

    def evaluate_domain(self, domain):
        """
        Check if a domain matches our blocklist.
        Supports basic substring matching (e.g., blocking 'youtube' will block 'www.youtube.com')
        """
        if not domain:
            return False, ""
            
        domain_lower = domain.lower()
        for blocked_domain in self.blocked_domains:
            if blocked_domain in domain_lower:
                return True, f"Domain matches blocked rule: {blocked_domain}"
        return False, ""

    def evaluate_app(self, app_name):
        """Check if an application is blocked."""
        if not app_name:
            return False, ""
            
        if app_name.upper() in self.blocked_apps:
            return True, f"Application matches blocked rule: {app_name.upper()}"
        return False, ""

# Global instance for rule management
rule_engine = RuleEngine()
