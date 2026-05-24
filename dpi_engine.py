import re
import struct

class DPIEngine:
    """
    The brain of the system. Inspects Layer 7 payloads (HTTP, DNS, TLS)
    to extract actionable metadata (like domain names) for classification.
    """
    def __init__(self):
        # Regular expression for HTTP Host header extraction
        self.http_host_re = re.compile(br"Host:\s*([^\r\n]+)")
        
        # Simple application signatures (Domain substring -> Application ID)
        self.app_signatures = {
            b"youtube": "YOUTUBE",
            b"googlevideo": "YOUTUBE",
            b"facebook": "FACEBOOK",
            b"fbcdn": "FACEBOOK",
            b"google": "GOOGLE",
            b"netflix": "NETFLIX",
            b"twitter": "TWITTER",
            b"x.com": "TWITTER"
        }

    def inspect_payload(self, src_port, dst_port, protocol, payload):
        """
        Main entry point for payload inspection.
        Returns (domain, application) if found, else (None, None).
        """
        if not payload:
            return None, None

        domain = None
        
        # Attempt protocol-specific parsing
        if protocol == "TCP":
            if dst_port == 80 or src_port == 80:
                domain = self._extract_http_host(payload)
            elif dst_port == 443 or src_port == 443:
                domain = self._extract_tls_sni(payload)
        elif protocol == "UDP":
            if dst_port == 53 or src_port == 53:
                domain = self._extract_dns_query(payload)

        if domain:
            # Decode bytes to string for rules processing
            try:
                domain_str = domain.decode('utf-8')
                application = self._classify_application(domain)
                return domain_str, application
            except UnicodeDecodeError:
                pass
                
        return None, None

    def _extract_http_host(self, payload):
        """Extract HTTP Host header from raw payload."""
        # A simple regex search on the first few packets is usually enough
        match = self.http_host_re.search(payload)
        if match:
            return match.group(1).strip()
        return None

    def _extract_tls_sni(self, payload):
        """
        Parses a TLS Client Hello to extract the SNI (Server Name Indication).
        This is a classic technical interview / systems programming exercise.
        """
        # TLS Record Header: Type(1) Version(2) Length(2)
        if len(payload) < 5:
            return None
            
        content_type = payload[0]
        # 0x16 (22) is Handshake
        if content_type != 22:
            return None
            
        # Handshake Type: 1 byte
        if len(payload) < 6 or payload[5] != 1: # 1 is Client Hello
            return None

        try:
            # This is a very simplified parsing that skips through the Client Hello
            # to find the extensions. In a production engine (like Snort/Suricata),
            # this is highly structured and resilient to malformed packets.
            
            # Skip Record Header (5) + Handshake Header (4) + Client Version (2) + Random (32)
            pos = 43
            if pos >= len(payload): return None
            
            # Skip Session ID
            session_id_length = payload[pos]
            pos += 1 + session_id_length
            if pos >= len(payload): return None
            
            # Skip Cipher Suites
            cipher_suites_length = struct.unpack(">H", payload[pos:pos+2])[0]
            pos += 2 + cipher_suites_length
            if pos >= len(payload): return None
            
            # Skip Compression Methods
            compression_methods_length = payload[pos]
            pos += 1 + compression_methods_length
            if pos >= len(payload): return None
            
            # We are now at the Extensions length
            if pos + 2 > len(payload): return None
            extensions_length = struct.unpack(">H", payload[pos:pos+2])[0]
            pos += 2
            
            end_pos = pos + extensions_length
            
            # Iterate through extensions looking for SNI (Type 0)
            while pos + 4 <= end_pos and pos + 4 <= len(payload):
                ext_type = struct.unpack(">H", payload[pos:pos+2])[0]
                ext_len = struct.unpack(">H", payload[pos+2:pos+4])[0]
                pos += 4
                
                if ext_type == 0: # SNI Extension
                    # SNI List Length (2 bytes)
                    # Server Name Type (1 byte) -> 0 is host_name
                    # Server Name Length (2 bytes)
                    if ext_len >= 5 and payload[pos+2] == 0:
                        sni_len = struct.unpack(">H", payload[pos+3:pos+5])[0]
                        sni = payload[pos+5:pos+5+sni_len]
                        return sni
                pos += ext_len
                
        except Exception:
            # Handle out-of-bounds cleanly
            pass
            
        return None

    def _extract_dns_query(self, payload):
        """
        Parses raw UDP payload for DNS queries to extract the requested domain.
        """
        # DNS Header is 12 bytes
        if len(payload) < 12:
            return None
            
        # Check if it's a standard query (Flags: QR=0, Opcode=0)
        flags = struct.unpack(">H", payload[2:4])[0]
        if (flags & 0x8000) != 0 or ((flags & 0x7800) >> 11) != 0:
            return None # Not a standard query
            
        qdcount = struct.unpack(">H", payload[4:6])[0]
        if qdcount == 0:
            return None
            
        try:
            # Parse the first question (QNAME)
            pos = 12
            domain_parts = []
            while pos < len(payload):
                length = payload[pos]
                if length == 0:
                    break
                # Pointer handling (simplified, ignores real pointers for basic DPI)
                if (length & 0xC0) == 0xC0: 
                    break 
                pos += 1
                domain_parts.append(payload[pos:pos+length])
                pos += length
                
            if domain_parts:
                return b".".join(domain_parts)
        except Exception:
            pass
            
        return None

    def _classify_application(self, domain_bytes):
        """Maps a domain to an application identifier using signatures."""
        domain_lower = domain_bytes.lower()
        for sig, app in self.app_signatures.items():
            if sig in domain_lower:
                return app
        return "UNKNOWN"

# Global instance for DPI
dpi = DPIEngine()
