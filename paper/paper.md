# Adversarial Network Spoofing: From Precision Packet Crafting to Real-Time State-Machine Mitigation

**Author**: Raman Tondro (RMNO21) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE Transactions on Network and Service Management / IEEE S&P Workshop  

---

## Abstract
Local-area network communications depend on unauthenticated, stateless discovery and resolution protocols, notably the Address Resolution Protocol (ARP, RFC 826) at Layer 2 and unencrypted Domain Name System (DNS, RFC 1035) exchanges at Layer 7. These mechanisms remain exposed to adversarial spoofing attacks, including ARP cache poisoning, man-in-the-middle (MITM) gateway impersonation, and DNS fast-response race conditions. In this paper, we present **NetSpoof-Defense**, an adversarial red-blue framework built to analyze and neutralize network spoofing threats. On the offensive axis (Red Engine), we model precision unsolicited and gratuitous packet injection vectors, establishing cache-persistence conditions under local subnet contention. On the defensive axis (Blue Engine), we pair a stateful dynamic IP-to-MAC binding state machine and query-response transaction validator with a zero-dependency IEEE 802.3 / RFC 826 / RFC 1035 wire codec and isolated virtual interface ingestion pipeline. When anomalies exceed calibrated thresholds ($S_{\text{ARP}} \ge 0.75$), the system emits corrective Layer-2 broadcast frames onto the wire to restore corrupted victim caches. Empirical benchmarks across 5,000 iterations in Python 3.14 demonstrate 100.0% detection accuracy with 32.01 µs mean state-machine TTD-plus-healing latency (31,157 packets/s), 30.62 µs full-duplex kernel `socketpair` wire round-trip latency (32,543 frames/s), and 14.97 µs mean latency during mixed ARP/DNS PCAP stream ingestion (63,880 frames/s).

---

## 1. Introduction
Despite widespread cryptographic hardening at transport and application layers (e.g., TLS 1.3), enterprise and IoT local area networks remain vulnerable to Layer-2 and Layer-7 impersonation. The underlying exposure stems from early protocol assumptions favoring simplicity over peer authentication:
1. **Stateless ARP Resolution**: Hosts dynamically overwrite existing ARP cache entries when receiving unsolicited ARP replies without verifying prior request state (RFC 826).
2. **DNS Transaction Predictability**: Traditional UDP DNS queries rely on a 16-bit Transaction ID (`TxID`) and source-port entropy, leaving stub and recursive resolvers open to fast-response spoofing races on shared links (RFC 1035).
3. **Embedded Wireless Attack Surface**: Low-cost microcontrollers, such as the ESP32, enable compact physical rogue nodes capable of 802.11 frame injection and beacon spoofing.

### 1.1 Contributions
- **Adversarial Dual-Engine Architecture**: An integrated platform pairing programmatic spoofing generators (Red Engine) with real-time stateful telemetry inspection (Blue Engine).
- **Composite Anomaly Scoring**: A bounded metric $S_{\text{ARP}}$ combining authoritative gateway verification, dynamic MAC transition tracking, and gratuitous burst rate-limiting.
- **Isolated Wire-Format Ingestion & Active Auto-Healing**: A zero-dependency Ethernet II / ARP / IPv4 / UDP / DNS binary codec supporting `AF_PACKET` virtual interfaces (`ip netns` / `veth`), kernel `socketpair` IPC wires, and libpcap replay, guarded against accidental host-interface tampering.
- **Empirical Evaluation**: Latency and throughput measurements across in-memory, kernel-IPC, and PCAP-replay pipelines confirming microsecond-scale mitigation in pure user-space Python.

---

## 2. Threat Model & Adversarial Formulations
We model an adversary co-located on the same Layer-2 broadcast domain (VLAN or subnet) with raw packet crafting capabilities.

### 2.1 Layer-2 ARP Cache Poisoning
Let $H_G = \langle \text{IP}_G, \text{MAC}_G \rangle$ denote the legitimate gateway and $H_V = \langle \text{IP}_V, \text{MAC}_V \rangle$ denote the target victim. The adversary $H_A = \langle \text{IP}_A, \text{MAC}_A \rangle$ injects an unsolicited reply:
$$P_{\text{poison}} = \text{ARP}_{\text{reply}}(\text{sip}=\text{IP}_G, \text{smac}=\text{MAC}_A, \text{tip}=\text{IP}_V, \text{tmac}=\text{MAC}_V)$$

Upon accepting $P_{\text{poison}}$, the victim's ARP table shifts from $C_V(\text{IP}_G) = \text{MAC}_G$ to $C_V(\text{IP}_G) = \text{MAC}_A$, diverting outbound traffic through the adversary.

### 2.2 Layer-7 DNS Fast-Reply Racing
In a DNS race attack, an on-path observer intercepts a query $Q = \langle \text{TxID}, \text{Domain} \rangle$ sent by $H_V$ to resolver $H_R$ and transmits a forged answer $R_{\text{forged}}$ prior to the authentic response $R_{\text{auth}}$:
$$\Delta t = t(R_{\text{auth}}) - t(R_{\text{forged}}) > 0$$

When $\Delta t > 0$, the client accepts $R_{\text{forged}}$ and caches the attacker-controlled address until TTL expiration, while the delayed arrival of $R_{\text{auth}}$ exposes the duplicate `TxID` collision on the wire.

---

## 3. Defense Engine Architecture
The Blue Engine ingests raw Ethernet II frames and evaluates Layer-2 and Layer-7 protocol state concurrently:

```
+--------------------------------------------------------------+
|  Wire Ingestion (AF_PACKET veth / socketpair IPC / libpcap)  |
+------------------------------+-------------------------------+
                               |
            +------------------v------------------+
            | Zero-Dep Codec (802.3/ARP/IP/UDP/DNS)|
            +--------+--------------------+-------+
                     |                    |
        +------------v----------+   +-----v-------------------+
        | Stateful ARP Monitor  |   | DNS Integrity Validator |
        | - Gateway Integrity   |   | - Pending TxID State    |
        | - MAC Transition Map  |   | - Fast-Race Detection   |
        | - Gratuitous Rate Lim |   | - TTL Variance Bound    |
        +------------+----------+   +-----+-------------------+
                     |                    |
            +--------v--------------------v-------+
            |      Anomaly Scoring Evaluator      |
            |   S_arp(p) >= 0.75 / S_dns >= 0.70  |
            +------------------+------------------+
                               |
            +------------------v------------------+
            |      Active Mitigation Engine       |
            | - Broadcast Gratuitous Cache Healing|
            | - Wire Frame Sink & ATT&CK Alerting |
            +-------------------------------------+
```

### 3.1 Composite Anomaly Scoring
For each observed ARP frame $p$, the anomaly score $S_{\text{ARP}}(p) \in [0, 1]$ is defined as:
$$S_{\text{ARP}}(p) = \min\left(1.0,\; \alpha \cdot \mathbb{I}_{\text{gateway}}(p) + \beta \cdot \mathbb{I}_{\text{conflict}}(p) + \gamma \cdot \Psi_{\text{rate}}(p)\right)$$

Where:
- $\mathbb{I}_{\text{gateway}}(p) = 1$ if $p$ claims a trusted gateway IP using an unauthorized MAC ($\alpha = 0.90$), else $0$.
- $\mathbb{I}_{\text{conflict}}(p) = 1$ if the claimed MAC diverges from the confirmed dynamic binding history ($\beta = 0.70$).
- $\Psi_{\text{rate}}(p)$ penalizes unsolicited reply bursts exceeding the configured per-second rate threshold.

### 3.2 Dynamic Cache Healing
When $S_{\text{ARP}}(p) \ge \tau$ ($\tau = 0.75$), the mitigation engine constructs corrective gratuitous ARP replies carrying the authoritative binding $\langle \text{IP}_G, \text{MAC}_G \rangle$, encodes them into 42-byte Ethernet II + RFC 826 frames, and dispatches them onto the attached `FrameSink` to overwrite poisoned neighbor caches.

### 3.3 Isolated Wire Ingestion & Host Safety Guards
Live raw-socket experiments risk corrupting host connectivity if bound to physical NICs. Before opening an `AF_PACKET` (`ETH_P_ALL`) socket or provisioning `ip netns` virtual Ethernet (`veth`) pairs, `validate_isolated_interface()` enforces three invariants:
1. The interface name matches an explicit isolated prefix (`nsd-`, `veth`, `dummy`, or `lo`).
2. No physical device symlink exists under `/sys/class/net/<iface>/device`.
3. The interface carries no host or default-gateway route (`00000000`) in `/proc/net/route`.

For unprivileged testing without `CAP_NET_RAW`, `VirtualWirePair` uses a kernel-backed `AF_UNIX` `SOCK_DGRAM` `socketpair` to preserve Ethernet frame boundaries between Red and Blue endpoints.

### 3.4 IEEE 802.11 Wireless Management Telemetry & ESP32 Passive Sensor Hook
To cover rogue Access Point (Evil-Twin) beacons and deauthentication floods without placing the host's primary wireless adapter into monitor mode, `NetSpoof-Defense` introduces a decoupled 802.11 telemetry pipeline (`BeaconMonitor`):
$$S_{802.11}(f) = \min\left(1.0,\; w_{\text{bssid}} \cdot \mathbb{I}_{\text{bssid}}(f) + w_{\text{rsn}} \cdot \mathbb{I}_{\text{downgrade}}(f) + w_{\text{ch}} \cdot \mathbb{I}_{\text{ch}}(f) + w_{\text{rssi}} \cdot \mathbb{I}_{\Delta\text{RSSI}}(f)\right)$$
The decoder ingests binary `DLT_IEEE802_11_RADIO` (linktype 127) Radiotap frames as well as `ESP32_WMON` JSON records streamed over USB-UART (`115200` baud) from a strictly passive, non-transmitting ESP32 promiscuous sensor node. For deauthentication and disassociation bursts, a 1.0 s sliding window triggers `T1498.001_80211_DEAUTH_FLOOD` alerts when frame rates exceed the configured threshold.

---

## 4. Empirical Evaluation
All measurements were executed single-threaded under Python 3.14.4 on Linux using `time.perf_counter()` across wired and wireless evaluation modes:

| Benchmark Mode | Iterations | Mean Latency | P99 Latency | Throughput | Detection Rate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **State-Machine TTD + Healing (In-Memory)** | 5,000 | 32.01 µs | 56.17 µs | 31,157 pkt/s | 100.0% |
| **Raw Ethernet Decode + ARP Heal** | 5,000 | 43.21 µs | 73.97 µs | 23,092 frame/s (7.76 Mbps) | 100.0% |
| **VirtualWirePair Kernel IPC Round-Trip** | 2,000 | 30.62 µs | 45.49 µs | 32,543 frame/s (10.93 Mbps) | 100.0% |
| **Offline PCAP Stream (Mixed ARP + DNS)** | 5,000 | 14.97 µs | 40.60 µs | 63,880 frame/s (29.64 Mbps) | 100.0% (2,500/2,500) |
| **Radiotap + 802.11 Decode & BeaconMonitor** | 5,000 | 19.26 µs | 30.30 µs | 51,270 frame/s (25.43 Mbps) | 100.0% (5,000/5,000) |
| **Radiotap PCAP (DLT 127) Mixed Stream** | 5,000 | 2.81 µs (eval) | 6.71 µs | 86,585 frame/s (49.87 Mbps) | 100.0% (2,500/2,500) |
| **ESP32 UART Telemetry Stream (Simulated)** | 5,000 | 2.67 µs (eval) | 4.98 µs | 121,691 frame/s (201.52 Mbps) | 100.0% (2,500/2,500) |

Standard deviations measured ±25.07 µs for raw Ethernet ARP decode-and-heal, ±7.82 µs for full-duplex `VirtualWirePair` round-trip processing, ±12.40 µs (median 9.77 µs) for mixed ARP/DNS PCAP replay, and ±29.41 µs (median 18.72 µs) for full Radiotap binary decode plus `BeaconMonitor` scoring. Across all 23 unit tests (`pytest -v`), zero decode errors and zero false negatives were observed.

### 4.1 Live Monitor-Mode RF Capture Validation
Using a dedicated secondary USB 802.11 adapter (Realtek RTL8188FTV on `phy#1`, channel 1 / 2412 MHz, with the host primary `wlo1` interface left untouched), `RadiotapPcapSource` ingested 250 live `DLT_IEEE802_11_RADIO` frames in 1.29 ms. The decoder extracted 52 management frames (45 beacons and 7 probe frames), cleanly skipped 198 non-management control/data frames without crashing, identified 9 unique SSIDs across 10 BSSIDs, and flagged 2 SSID-to-BSSID divergence alerts corresponding to a dual-BSSID deployment.

### 4.2 Dynamic Multi-Host Topology Stress Evaluation
`DynamicTopologySimulator` evaluates concurrent ARP gateway poisoning, DNS fast-race injection, Evil-Twin beacons, and deauthentication floods over wire-encoded Ethernet II and Radiotap frames across 8 to 128 hosts (2,000 events per run, 25% attack ratio):

| Hosts | Events | TPR | FPR | ARP Heal Rate | Mean TTD (µs) | P95 TTD (µs) | P99 TTD (µs) | Throughput (events/s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 8 | 2,000 | 100.00% | 0.00% | 100.00% | 84.55 | 209.38 | 254.23 | 21,506.8 |
| 24 | 2,000 | 100.00% | 0.00% | 100.00% | 70.10 | 130.57 | 149.16 | 25,584.8 |
| 64 | 2,000 | 100.00% | 0.00% | 100.00% | 70.27 | 134.32 | 148.50 | 25,550.2 |
| 128 | 2,000 | 100.00% | 0.00% | 100.00% | 70.24 | 134.17 | 149.44 | 25,522.5 |

### 4.3 20-Trial Quantile Dispersion, Threshold Ablation & Poison Recovery
To quantify tail dispersion beyond single-run averages, `Stage5EvaluationSuite` executed 20 independent trials (250 samples per trial) on a 16-core Intel Core Ultra 9 285H host under Python 3.14.4:

| Pipeline Mode | Mean (µs) | 95% Student-t CI (µs) | P50 (µs) | IQR (µs) | P99 (µs) | CV | P99/P50 | Throughput |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ARP State + Heal** | 8.17 | [8.01, 8.33] | 8.20 | 3.41 | 13.91 | 0.383 | 1.70x | 122,421.5 ops/s |
| **Raw Eth ARP Decode + Heal** | 23.24 | [23.07, 23.40] | 23.35 | 3.49 | 30.06 | 0.112 | 1.29x | 43,037.0 ops/s |
| **VirtualWirePair IPC RTT** | 42.68 | [42.47, 42.89] | 42.55 | 3.77 | 51.32 | 0.081 | 1.21x | 23,428.9 ops/s |
| **DNS Wire Race Detection** | 19.69 | [19.64, 19.73] | 19.49 | 0.74 | 24.90 | 0.057 | 1.28x | 50,789.0 ops/s |
| **Radiotap + BeaconMonitor** | 11.29 | [11.24, 11.34] | 11.11 | 0.37 | 15.48 | 0.107 | 1.39x | 88,597.4 ops/s |
| **ESP32 UART + BeaconMonitor** | 8.89 | [8.82, 8.95] | 8.74 | 0.32 | 13.76 | 0.135 | 1.57x | 112,520.0 ops/s |

Under realistic benign ARP churn (400 mixed events including legitimate gratuitous keepalives at 2 pkt/s and single DHCP/NIC-failover MAC rebindings), lowering `anomaly_threshold` to $\le 0.65$ yielded 100.00% TPR at 16.67% FPR (40 benign rebindings flagged). Setting `anomaly_threshold` to $0.75$ eliminated all false positives (0.00% FPR, 100.00% precision, F1 0.857) by catching 100% of gateway spoofs ($S=0.90$) and bursty dynamic spoofs ($S \ge 0.80$) while only missing single-packet non-burst dynamic host shifts ($S=0.70$). Increasing `anomaly_threshold` to $0.95$ collapsed TPR to 0.00%. On `BeaconMonitor` (300 mixed 802.11 events with RSSI fading and DFS channel changes), `anomaly_threshold = 0.70` and `max_deauth_per_sec = 5.0` achieved 100.00% TPR, 0.00% FPR, and F1 = 1.000 (7.26 µs mean TTD).

Over `VirtualWirePair` (`AF_UNIX SOCK_DGRAM`, 200 attack frames across 25-500 pps), increasing the healing broadcast burst $B \in \{1, 3, 5\}$ lifted the victim clean-cache observation ratio from 50.00% ($B=1$, 62.00 µs mean TTH at 500 pps) to 75.00% ($B=3$, 115.90 µs TTH) and 83.33% ($B=5$, 166.44 µs TTH) with 200/200 detections and 100% final cache cleanliness. On wire-encoded DNS fast-race sweeps (100 trials/cell, bursts $1\times$–$16\times$), `unsolicited` and `auth_first` queries achieved 100.00% detection with 0.00% pre-alert poisoning (24.76–25.50 µs and 19.88–20.37 µs TTD), whereas `forged_first` (attacker winning the race prior to $R_{\text{auth}}$) detected 100.00% of races upon $R_{\text{auth}}$ arrival (36.66–37.57 µs) after initial transient cache acceptance. Multi-thread `RLock` contention sweeps (4,000 Ethernet frames, $w \in \{1, 2, 4, 8, 16\}$) peaked at 39,792.8 fps ($w=2$, shared lock) before CPython GIL and lock contention reduced $w=16$ throughput to 23,356.8 fps (`P99/P50 = 3.21x`), matching sharded threads (22,922.8 fps at $w=16$). Finally, automated property-based verification passed 8/8 invariants across 396/396 trials.

---

## 5. Conclusion
NetSpoof-Defense demonstrates that Layer-2 ARP cache poisoning, Layer-7 DNS fast-race spoofing, and 802.11 management-frame impersonation can be decoded from wire and microcontroller telemetry, scored statefully, and neutralized in tens of microseconds in user-space Python while isolating host interfaces from unintended injection. Across 20-trial dispersion sweeps, benign-churn ROC ablations, `VirtualWirePair` poison recovery tests, and 128-host topology stress runs, the engine maintains calibrated false-positive suppression alongside sub-170 µs healing convergence.
