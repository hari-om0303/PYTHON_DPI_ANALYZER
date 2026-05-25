# Python-Based Real-Time Stateful DPI Engine

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python Version](https://img.shields.io/badge/Python-3.9+-brightgreen.svg)](https://www.python.org/)
[![Scapy](https://img.shields.io/badge/Sniffing-Scapy-orange.svg)](https://scapy.net/)
[![Category](https://img.shields.io/badge/Security-IDS%2FIPS%20%2F%20Firewall-red.svg)]()

A stateful, multi-threaded Deep Packet Inspection (DPI) engine and Intrusion Prevention System (IPS) simulator written in Python. Designed to run in real-time, it performs Layer 7 protocol classification, connection tracking (Five-Tuple), dynamic security rule reloading, and payload-level signature matching (Snort-Lite).

---

## 📖 1. The Non-Technical Explanation (The Airport Analogy)

Imagine you are running security at a busy airport.

* **Network Traffic** is the crowd of passengers passing through.
* **Packets** are the individual suitcases and bags passengers carry.
* **Standard Firewalls** are like ticket checks at the entrance. They only look at the outside ticket (source IP, port) to see if you are allowed in.
* **Deep Packet Inspection (DPI)** is like the **X-ray scanner**. It opens the suitcase to inspect its contents (Layer 7 payload) to verify if what you claim to carry matches what is actually inside, and checks for contraband (signatures).

### How This Project Works
1. **Pulls Suitcases (Packet Sniffing)**: Captures network traffic in real-time.
2. **Groups by Families (Stateful Tracking)**: Groups bags that belong to the same passenger connection so we don't scan them independently.
3. **X-Ray Scan (DPI)**: Looks inside the data payload to find website names (TLS SNI / DNS query) or application headers (HTTP Host).
4. **Applies Policy (Rule Matching)**: Instantly blocks traffic matching blacklists (e.g., blocking Facebook or Netflix) or detecting bad content (signatures), and logs the transition events.

---

## ⚡ 2. Key Features

* 🚀 **Multi-Threaded Capture & Ingress**: Producer-consumer architecture using Scapy packet capture in its own thread, feeding a thread-safe `queue.Queue` processed by multiple parallel workers.
* 🧠 **Stateful Flow tracking**: Tracks bidirectional network connections using a thread-safe connection table mapping TCP/UDP **Five-Tuples** to state contexts.
* 🔍 **Layer 7 DPI Parser**: Inspects raw payloads to perform TLS SNI extraction, HTTP Host extraction, and DNS query decoding.
* 🛡️ **Payload Signature Engine (Snort-Lite)**: Evaluates TCP/UDP payloads against byte-level (hex) and string-level signatures to block malicious content.
* 🔄 **Dynamic Rule Reloading**: A background file-watcher thread monitors rules configuration modifications in real-time, hot-reloading policies without restarting the engine.
* 📊 **Flow Lifecycle Telemetry**: Logs transitions (`NEW`, `CLASSIFIED`, `BLOCKED`, `CLOSED`, `TIMEOUT`) and prints a final telemetry report on throughput, duration, and top applications.

---

## 💼 3. Real-World Use Cases

* 🏢 **Enterprise Firewalls**: Monitors corporate boundaries to block restricted apps (e.g., Netflix during work hours) and throttle bandwidth.
* 🏠 **Parental Control Gateways**: Inspects outgoing DNS queries and TLS connections to block adult domains dynamically.
* 🛡️ **Intrusion Prevention (IPS)**: Scans inbound raw traffic for exploit payloads (signature matching) and drops the connection on detection.
* 📈 **ISP Traffic Shaping**: Gathers telemetry on network usage trends to optimize routing policies.

---

## 📐 4. Architecture Diagrams

### A. Packet Processing Pipeline
```mermaid
graph TD
    A["Raw Traffic (NIC / PCAP)"] -->|Sniff| B[Packet Ingress Queue]
    B -->|Consume| C["Worker Threads (0 to N)"]
    C -->|Extract Headers| D[Parser]
    D -->|Stateless Check| E{IP Blocklist?}
    E -->|Yes| F[Log IP Block & Drop]
    E -->|No| G[Lookup Flow Table]
    G -->|Update / Create| H[Flow Tracker]
    H -->|Match Payload| I{Signature Match?}
    I -->|Yes| J[Log Flow Block & Drop]
    I -->|No| K[Inspect L7 payload]
    K -->|Classify| L[DPI Engine]
    L -->|Apply Policies| M{App/Domain Block?}
    M -->|Yes| N[Log App Block & Drop]
    M -->|No| O[Forward Packet & Log Telemetry]
```

### B. Flow Lifecycle State Machine
```mermaid
stateDiagram-v2
    [*] --> NEW : Flow Initialized
    NEW --> ACTIVE : Subsequent Packets Received
    NEW --> CLASSIFIED : L7 Application Identified
    ACTIVE --> CLASSIFIED : L7 Application Identified
    CLASSIFIED --> BLOCKED : Domain/App Rule Triggered
    NEW --> BLOCKED : IP Blocklist Triggered
    ACTIVE --> BLOCKED : Signature Content Matched
    
    NEW --> CLOSED : TCP FIN/RST Flag Intercepted
    ACTIVE --> CLOSED : TCP FIN/RST Flag Intercepted
    CLASSIFIED --> CLOSED : TCP FIN/RST Flag Intercepted
    
    NEW --> TIMEOUT : Inactivity Watcher (>30s)
    ACTIVE --> TIMEOUT : Inactivity Watcher (>30s)
    CLASSIFIED --> TIMEOUT : Inactivity Watcher (>30s)

    CLOSED --> [*]
    TIMEOUT --> [*]
    BLOCKED --> [*]
```

### C. Dynamic Rules Hot-Reloading
```mermaid
graph LR
    A[rules.json Modified] -->|OS Event| B[Watcher Thread Polls]
    B -->|Reload Triggered| C[Safe Lock Acquisition]
    C -->|Read & Parse JSON| D[Clear old file rules]
    D -->|Apply Rules| E[Release Lock]
    E -->|Hot reload complete| F[Workers immediately enforce new policy]
```

---

## 🔬 5. Networking Concepts Explained

### OSI Model Context
This engine operates at different layers of the Open Systems Interconnection (OSI) Model:
* **Layer 3 (Network)**: Parser inspects the IPv4 header to block blacklisted IP addresses.
* **Layer 4 (Transport)**: Extracts port numbers (TCP/UDP) and monitors TCP connection flags (`FIN`/`RST`) to close flow states.
* **Layer 7 (Application)**: DPI decodes payloads to classify applications (DNS queries, HTTP headers, TLS Client Hello SNI).

### The Five-Tuple
A 5-tuple uniquely identifies a network connection:
$$\text{Five-Tuple} = \{\text{Source IP}, \text{Destination IP}, \text{Source Port}, \text{Destination Port}, \text{Protocol}\}$$
Bidirectional flow tracking recognizes that a packet from `A:54321 → B:443 [TCP]` and a response packet from `B:443 → A:54321 [TCP]` belong to the **same** connection.

### Stateful vs. Stateless Filtering
* **Stateless Filtering**: Evaluates each packet individually in isolation (e.g. "Is the Source IP on the blocklist?"). It is very fast but lacks context.
* **Stateful Filtering**: Remembers the connection state. Once a connection (flow) is classified, subsequent packets bypass inspection, saving CPU. If a flow is blocked, subsequent packets are dropped automatically.

### TLS SNI Extraction
Even though HTTPS traffic is encrypted, the initial handshake starts with a cleartext **Client Hello**. The engine parses the Client Hello packet, traverses the TLS extensions list, and extracts the **Server Name Indication (SNI)** header, revealing the domain name requested before the encryption tunnel is established.

---

## 📂 6. Project Structure

```text
├── capture.py      # Packet Capture layer (Producer Sniff Loop)
├── cli.py          # Command-Line argument configurations
├── dpi_engine.py   # L7 parsers (TLS SNI, HTTP Host, DNS Query)
├── flow_tracker.py # Stateful connection table and timeout watcher
├── logger.py       # Flow lifecycle transition logging and statistics reports
├── main.py         # Main orchestration, worker pools, and shutdown control
├── parser.py       # Ingress decapsulator (Headers parsing & flow update)
├── rules.py        # Rule engines, signature evaluator, and config loader
└── rules.json      # JSON Configuration file for live rule reloading
```

---

## ⚙️ 7. Installation & Running

### Prerequisites
* Python 3.9+
* Administrator/Root privileges (Required by Scapy to capture network raw sockets).

### Installation
1. Clone this repository:
   ```bash
   git clone https://github.com/yourusername/PYTHON_DPI_ANALYZER.git
   cd PYTHON_DPI_ANALYZER
   ```
2. Install dependencies:
   ```bash
   pip install scapy
   ```

### Execution Examples
* **Run Live Sniffer with Rules File** (Requires Admin/sudo):
  ```powershell
  python main.py -f rules.json
  ```
* **Run on a Specific Interface**:
  ```powershell
  python main.py -f rules.json -i "Wi-Fi"
  ```
* **Replay Offline PCAP File**:
  ```powershell
  python main.py -f rules.json -r test.pcap
  ```

---

## 📝 8. Example Output Logs

When you run the project, the logs show stateful transitions:

```text
[2026-05-25 13:51:20] INFO: Flow timeout watcher thread started.

--- 1. New Flow Observed ---
[2026-05-25 13:51:20] INFO: 
[NEW FLOW] FLOW-0001
  192.168.1.10:54321 -> 142.250.183.14:443 [TCP]

--- 2. L7 Classification (TLS SNI Extracted) ---
[2026-05-25 13:51:21] INFO: 
[FLOW CLASSIFIED] FLOW-0001
  Application: YOUTUBE
  Method:      DPI Extraction

--- 3. Policy Block Enforced ---
[2026-05-25 13:51:21] WARNING: 
[FLOW BLOCKED] FLOW-0001
  Reason: Application matches blocked rule: YOUTUBE

--- 4. Active Connection Teardown (TCP FIN Intercepted) ---
[2026-05-25 13:51:22] INFO: 
[FLOW CLOSED] FLOW-0002
  Duration: 1.45 sec
  Packets:  14
  Bytes:    12.4 KB

--- 5. Dynamic Rules Reloaded in Background ---
[2026-05-25 13:51:25] INFO: Detected changes in rules.json. Reloading rules...
[2026-05-25 13:51:25] INFO: Successfully loaded configuration from rules.json: 2 IPs, 3 domains, 2 apps, and 4 signatures.
```

---

## 🚀 9. Deep-Dive on Advanced Features

### Dynamic Rule Reloading
The rules engine maintains two separate sets of rules: command-line rules (static) and file-based rules (dynamic). A background thread polls the modification time of `rules.json`. On modification, it loads the rules into a temporary buffer and swaps them into the active rule sets using a thread lock, preventing packet processing worker threads from stalling or referencing stale rules.

### Payload Signature Matching (Snort-Lite)
Signatures allow deep payload scanning for strings or hex patterns:
* **String-based**: Matches substrings (e.g., `"malicious_payload"`).
* **Hex-based**: Matches binary signatures (e.g., `16 03 01` for a TLS Client Hello) by converting spacing hex strings into raw byte comparison formats.

### Flow Timeout Cleanup
The engine starts a background garbage-collector thread that runs every 5 seconds. If a connection (flow) has been idle (last seen timestamp > 30s), it transitions the flow state to `TIMEOUT`, logs its final duration/bytes, evicts it from the connection table to free RAM, and logs it.

---

## ⚠️ 10. Challenges & Limitations

1. **HTTPS/TLS Encryption**: While we can extract domain names from the Client Hello (SNI), we cannot decrypt Layer 7 HTTP request headers or body contents (e.g. POST parameters) because they are encrypted after the TLS handshake.
2. **Python GIL (Global Interpreter Lock)**: Worker threads run concurrently but are bound by the GIL. For true multi-core parallel packet parsing, a multi-processing architecture or C++ binding layer is needed.
3. **User-Space Overhead**: Python captures packets from kernel-space into user-space via libpcap wrappers. This copy operation makes it unsuitable for 10Gbps+ links, but it serves as an excellent prototype engine.

---

## 🔮 11. Future Roadmap

* 🏎️ **eBPF Integration**: Use kernel-space packet filters to drop blocked flows before they copy into Python user-space.
* 📊 **Web observability dashboard**: Add a FastAPI and Chart.js UI showing connection stats and alert rates.
* 🤖 **Anomaly Detection**: Use machine learning (Isolation Forests) to detect rate-based anomalies (e.g., DDoS or Port Scans).

---

## 🎙️ 12. Interview Q&A Preparation

<details>
<summary>💡 How to explain this project in 30 seconds</summary>

> "I built a Python-based real-time stateful Deep Packet Inspection engine. It sniffs network traffic using a multi-threaded producer-consumer architecture, tracks active connections by mapping 5-tuples to flow states, and performs L7 classification like TLS SNI and DNS parsing. It also implements an intrusion detection engine that compares raw payloads against byte-level signatures and supports runtime rule configuration reloads in the background without packet loss."
</details>

<details>
<summary>💡 How did you make the rules engine thread-safe?</summary>

> "Since multiple worker threads read the rule tables to evaluate incoming packets while a background thread dynamically writes to them during rule updates, I protected the rule sets using a `threading.Lock`. During reloads, the lock is acquired, the sets are safely cleared and updated, and then the lock is released. This prevents race conditions and partial rule evaluation."
</details>

<details>
<summary>💡 Why group packets into FlowContext instead of inspecting each one?</summary>

> "Grouping packets into flows is the core optimization of stateful firewalls. Inspecting Layer 7 payloads for every packet is extremely CPU-expensive. By tracking connections statefully, we run DPI on the first few handshake packets, classify the flow (e.g. YouTube), and write the policy decision to the flow context. Subsequent packets for that connection bypass L7 inspection and are forwarded or dropped based on the flow state, reducing CPU overhead by over 90%."
</details>

---

## 🛠️ 13. Technologies Used

* **Language**: Python 3.9+
* **Sniffing Ingress**: Scapy (libpcap wrapper)
* **Concurrency**: Threading, Queue.Queue, Reentrant Locks
* **Formats**: JSON (Dynamic config schema)
* **State Engine**: Bidirectional 5-Tuple Connection Table
