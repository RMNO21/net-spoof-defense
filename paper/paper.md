# NetSpoof-Defense: Multi-Layer Adversarial Spoofing Analysis and Real-Time State-Machine Mitigation Across Ethernet, DNS, and IEEE 802.11

**Author**: Raman Tondro (`RMNO21`, `tondroraman83@gmail.com`)  
**Repository**: `https://github.com/RMNO21/net-spoof-defense`  
**Manuscript**: `paper/paper.tex` / `paper/paper.pdf` (IEEEtran journal format, 13 pages, 5 vector figures, 34 BibTeX references)

---

## Abstract

Local area networks continue to depend on legacy discovery, naming, and wireless management protocols designed without cryptographic origin authentication. Specifically, the Address Resolution Protocol (ARP, RFC 826), unencrypted Domain Name System transactions (DNS, RFC 1035), and pre-association IEEE 802.11 management frames permit on-link and off-path adversaries to divert traffic, inject forged records, or disrupt client connectivity with minimal resource expenditure. We present **NetSpoof-Defense**, a unified multi-layer monitoring and active recovery framework that couples zero-dependency wire-format codecs with stateful binding verification, bounded composite anomaly scoring, and deterministic cache auto-healing across wired Ethernet, isolated kernel virtual networks, offline packet traces, and passive microcontroller wireless telemetry. Every live capture path enforces strict host-interface isolation against routing tables and device descriptors before opening raw sockets, preventing unintended perturbation of production network links.

We evaluate NetSpoof-Defense across five progressive experimental phases on a 16-core Intel Core Ultra 9 285H host under Python 3.14.4, supplemented by live `DLT_IEEE802_11_RADIO` capture from a dedicated secondary USB 802.11 interface (Realtek RTL8188FTV, 2412 MHz). Across 20-trial dispersion sweeps ($n=250$ samples per trial), 95% Student-$t$ confidence intervals remain tightly bounded: in-memory ARP verification and healing averages 8.17 µs (122,421.5 ops/s), raw Ethernet decode-and-heal 23.24 µs (43,037.0 ops/s), full-duplex `AF_UNIX` IPC round-trip 42.68 µs ($P_{99}/P_{50}=1.21\times$), DNS wire race detection 19.69 µs, Radiotap beacon monitoring 11.29 µs, and passive ESP32 UART telemetry ingestion 8.89 µs. Under realistic benign operational churn, calibrated thresholds ($\tau_{\text{ARP}}=0.75$, $\tau_{802.11}=0.70$) suppress false positives to 0.00%. Over virtual wire contention at 500 pps, increasing corrective broadcast multiplicity $B \in \{1,3,5\}$ elevates victim clean-cache observation ratios from 50.00% to 83.33% while maintaining 100% final cache cleanliness. Multi-thread scaling experiments expose CPython Global Interpreter Lock (GIL) saturation near 23.4 k fps at 16 workers, directly motivating kernel-offload deployment paths such as XDP. We strictly distinguish analytical security arguments from property-based automated verification, validating 8/8 safety invariants across 396 randomized trials.

**Keywords**: Address Resolution Protocol (ARP), DNS cache poisoning, IEEE 802.11 security, Evil-Twin detection, stateful anomaly detection, active cache healing, virtual network namespaces, man-in-the-middle defense.

---

## 1. Introduction

Modern transport and application security protocols (TLS 1.3 (RFC 8446), QUIC (RFC 9000), DoT (RFC 7858), and DoH (RFC 8484)) provide strong end-to-end confidentiality and authenticity once sessions are established. Yet the local-link substrate that bootstraps connectivity remains structurally unauthenticated across enterprise campuses, industrial control networks, and consumer IoT deployments:

1. **Stateless Address Resolution (Layer 2)**: Under RFC 826, hosts accept unsolicited or gratuitous ARP replies without correlating them against prior outbound requests.
2. **Predictable Cleartext Naming (Layer 7)**: Legacy UDP DNS exchanges (RFC 1034/1035) rely on a 16-bit transaction identifier (`TxID`) and ephemeral UDP source port (RFC 5452), leaving resolvers exposed to fast-response race conditions and side-channel pressure.
3. **Unprotected Wireless Management (IEEE 802.11)**: Pre-association beacon, probe response, and deauthentication frames remain unencrypted in legacy and mixed-mode deployments, enabling Evil-Twin impersonation, security downgrades, and forced disconnection.

### 1.1 Contributions
- **Unified Multi-Layer Stateful Architecture**: Thread-safe defensive engine uniting Layer-2 ARP binding verification, Layer-7 DNS transaction-race validation, and IEEE 802.11 management-frame anomaly tracking behind zero-dependency binary codecs.
- **Safety-Guarded Isolated Ingestion Pipeline**: Deterministic pre-flight validation against `/proc/net/route`, `/sys/class/net/<iface>/device`, and isolated prefix allowlists, paired with `AF_UNIX SOCK_DGRAM` virtual wires and libpcap replay.
- **Analytical Security Framing Separated from Automated Verification**: Conditional analytical arguments kept strictly separate from 8/8 property-based verification checks (396 randomized trials).
- **Comprehensive Empirical Evaluation with Root-Cause Analysis**: 20-trial dispersion with 95% Student-$t$ CIs, threshold ablations, poison-recovery burst trade-offs, DNS arrival-order matrices, 8–128 host dynamic topology scaling, RLock/GIL contention sweeps, and live 2.4 GHz RF capture validation.

---

## 2. Background and Formal Threat Model

We consider a local subnet containing a legitimate default gateway $H_G = \langle \text{IP}_G, \text{MAC}_G \rangle$ (provisioned as trusted static state), dynamic legitimate hosts $H_i$, DNS client $H_V$ querying resolver $H_R$, legitimate access points $AP_k$, and a Dolev–Yao-bounded local-link adversary $\mathcal{A}$ capable of passive eavesdropping, arbitrary frame injection, and rate control up to 500 pps.

For Layer-2 gateway impersonation:
$$P_{\text{poison}} = \mathrm{ARP}_{\mathrm{reply}}(\text{SPA}=\text{IP}_G, \text{SHA}=\text{MAC}_{\mathcal{A}}, \text{TPA}=\text{IP}_V, \text{THA}=\text{MAC}_V)$$

For Layer-7 DNS fast-response racing, letting $\Delta t = t(R_{\text{auth}}) - t(R_{\text{forged}})$, a stateless resolver transiently accepts $R_{\text{forged}}$ when $\Delta t > 0$, whereas $\Delta t < 0$ allows the authentic reply to establish state before the duplicate triggers an alert.

**Explicit Non-Goals**: Compromised monitor host/kernel, physical-layer RF jamming, cryptographic transport compromise (TLS 1.3/DNSSEC/WPA3 SAE), active wireless counter-attacking (our ESP32 and monitor-mode path is strictly passive), and on-path silent suppression where $R_{\text{auth}}$ never reaches the monitoring tap.

---

## 3. Related Work

NetSpoof-Defense is compared in the IEEEtran manuscript (`paper/paper.tex`, Table I) against 10 peer-reviewed and production baselines across 34 verified BibTeX references (`paper/references.bib`), including LBNL `arpwatch`, Cisco DAI, Autoencoder ARP (Sun et al., CCNC 2022), P4-HLDMC (Khedr et al., MDPI Mathematics 2023), RFC 7873 DNS Cookies / BIND 9, SAD DNS (Man et al., ACM CCS 2020), Client-Agnostic Wireless Fingerprinting (Lin et al., IEEE PerCom 2020), Rogue WiFi in the Wild (Yan et al., IEEE IoT-J 2022), WPFD (Hsu et al., Applied Sciences 2022), and XDP/eBPF (Høiland-Jørgensen et al., ACM CoNEXT 2018).

---

## 4. System and Protocol Design

1. **Host-Interface Isolation Safety Guard**: Enforces allowlist prefix (`nsd-`, `veth`, `dummy`, `lo`), non-physical sysfs backing, and default-route exclusion (`/proc/net/route`) prior to opening `AF_PACKET` sockets.
2. **Zero-Dependency Wire Codecs**: Pure standard-library `struct` codecs for 42-byte Ethernet II + RFC 826 ARP, IPv4/UDP + RFC 1035 DNS (with cycle-guarded `0xC0` pointer decompression), Radiotap (DLT 127) + 802.11 management frames, and passive `ESP32_WMON` JSON UART telemetry.
3. **Stateful ARP Binding Machine**:
   $$S_{\text{ARP}}(p) = \min\left(1.0,\; \alpha\,\mathbb{I}_{\text{gw}}(p) + \beta\,\mathbb{I}_{\text{conflict}}(p) + \gamma\,\Psi_{\text{rate}}(p)\right)$$
   with $\alpha=0.90$, $\beta=0.70$, $\gamma=0.25$, and $\tau_{\text{ARP}}=0.75$.
4. **DNS Transaction-Race Validator**: Tracks pending $(\text{TxID}, \text{QNAME})$ queries and flags unsolicited replies, duplicate-`TxID` race collisions, and anomalous TTL/address shifts.
5. **IEEE 802.11 Beacon and Deauthentication Monitor**: Scores BSSID conflicts, RSN downgrades, channel drift, and abrupt RSSI steps; flags deauthentication/disassociation bursts exceeding 5.0 frames/s over a 1.0 s sliding window.
6. **Active Auto-Healing Pipeline**: Under reentrant `RLock` serialization, dispatches $B \in \{1,3,5\}$ authoritative 42-byte broadcast ARP replies upon pinned-gateway violation.

---

## 5. Security Analysis and Property-Based Verification

We strictly separate four conditional analytical arguments: (1) immediate gateway impersonation detection ($S \ge 0.90 > 0.75$), (2) bounded benign-churn stability (isolated dynamic shift yields $S = 0.70 < 0.75$), (3) DNS race observability boundary, and (4) clean-cache convergence ratio $\rho_{\text{clean}}(B) = B/(B+1)$, from automated property-based verification. The automated suite verified **8/8 invariants across 396/396 randomized trials**:

| ID | Verified Operational Property | Trials | Pass |
| :--- | :--- | :---: | :---: |
| `INV-1` | Host interface isolation guard rejects NICs/default routes | 12 | 12/12 |
| `INV-2` | All ARP, DNS, and 802.11 anomaly scores in `[0.0, 1.0]` | 150 | 150/150 |
| `INV-3` | Byte-exact wire codec round-trip (802.3/ARP/DNS/Radiotap) | 60 | 60/60 |
| `INV-4` | Untrusted gateway claim triggers `S >= 0.90` + 42 B heal | 50 | 50/50 |
| `INV-5` | Unsolicited DNS and duplicate TxID races always alert | 60 | 60/60 |
| `INV-6` | Evil-Twin conflicts & `>5/s` deauth trigger; `<=5/s` quiet | 40 | 40/40 |
| `INV-7` | Non-mgmt 802.11 frames skipped without stream halt | 20 | 20/20 |
| `INV-8` | `RLock` preserves exact 400/400 alerts (4 threads) | 4 | 4/4 |

---

## 6. Implementation and Experimental Setup

Implemented in Python 3.14.4 with zero runtime dependencies outside the standard library (`26/26` pytest cases passing in 0.22 s). Benchmarks ran on a 16-core Intel Core Ultra 9 285H Linux host with monotonic `time.perf_counter()`. Live wireless capture used a dedicated secondary USB 802.11 adapter (Realtek RTL8188FTV, `phy#1`, channel 1 / 2412 MHz), leaving host `wlo1` untouched.

---

## 7. Empirical Evaluation

### 7.1 20-Trial Quantile Dispersion (95% Student-$t$ CI, $n=250$/trial)

| Pipeline Mode | Mean (µs) | 95% CI (µs) | P50 / IQR (µs) | P99 (µs) | Ops/s |
| :--- | :---: | :---: | :---: | :---: | :---: |
| ARP State + Heal | 8.17 | [8.01, 8.33] | 8.20 / 3.41 | 13.91 | 122,421.5 |
| Raw Eth ARP + Heal | 23.24 | [23.07, 23.40] | 23.35 / 3.49 | 30.06 | 43,037.0 |
| VirtualWirePair IPC | 42.68 | [42.47, 42.89] | 42.55 / 3.77 | 51.32 | 23,428.9 |
| DNS Wire Race | 19.69 | [19.64, 19.73] | 19.49 / 0.74 | 24.90 | 50,789.0 |
| Radiotap + Beacon | 11.29 | [11.24, 11.34] | 11.11 / 0.37 | 15.48 | 88,597.4 |
| ESP32 UART + Beacon | 8.89 | [8.82, 8.95] | 8.74 / 0.32 | 13.76 | 112,520.0 |

Wire decoding adds 15.07 µs above in-memory ARP state evaluation; full-duplex `AF_UNIX` kernel IPC adds another 19.44 µs with the tightest relative tail ratio (`P99/P50 = 1.21x`, `CV = 0.081`). ESP32 JSON telemetry saves 2.40 µs relative to raw Radiotap binary decoding because header parsing is offloaded to the microcontroller.

### 7.2 Threshold Ablation, Recovery, DNS Matrix & GIL Scaling
- **ARP Churn Ablation (400 events)**: $\tau_{\text{ARP}} \le 0.65$ produces 16.67% FPR (40 benign DHCP/failover rebindings flagged); $\tau_{\text{ARP}}=0.75$ eliminates all false positives (0.00% FPR, 100.00% precision, $F_1=0.857$, 3.51 µs mean TTD). Setting $\tau_{\text{ARP}}=0.95$ collapses TPR to 0.00%.
- **802.11 Churn Ablation (300 events)**: $\tau_{802.11}=0.70$ and `max_deauth_per_sec = 5.0` achieve 100.00% TPR, 0.00% FPR, and $F_1=1.000$ (7.26 µs TTD).
- **VirtualWirePair Poison Recovery (500 pps)**: Broadcast bursts $B \in \{1,3,5\}$ lift clean victim-cache ratio from 50.00% (62.00 µs TTH) to 75.00% (115.90 µs) and 83.33% (166.44 µs) with 100% final cleanliness.
- **DNS Fast-Race Matrix (1,200 trials)**: `unsolicited` and `auth_first` achieve 100.0% detection with 0.0% pre-alert poisoning (24.76–25.50 µs and 19.88–20.37 µs TTD); `forged_first` catches 100.0% upon delayed $R_{\text{auth}}$ arrival (36.66–37.57 µs).
- **Dynamic Topology Stress (8–128 hosts)**: 100.00% TPR, 0.00% FPR, 100.00% ARP healing, 25,522.5–25,584.8 events/s from 24–128 hosts.
- **Multi-Thread GIL Scaling (4,000 frames)**: Shared `RLock` peaks at 39,792.8 fps ($w=2$) and converges with sharded state at $w=16$ (23,356.8 vs. 22,922.8 fps), isolating CPython GIL serialization as the dominant concurrency bottleneck.

---

## 8. Discussion, Deployment, and Limitations

Deployable as either a SPAN/mirror sensor tap with isolated healing egress or a distributed edge node paired with passive ESP32 UART probes. Five explicit limitations remain: (1) CPython GIL throughput ceiling (~23–40 k fps), motivating eBPF/XDP fast-path offload for 10 GbE+ cores; (2) unauthenticated ARP healing race window between bursts; (3) intentional suppression of single-packet dynamic-host shifts at $\tau_{\text{ARP}}=0.75$ absent DHCP-lease telemetry; (4) passive DNS transient acceptance when $\Delta t > 0$; and (5) single-channel 2.4 GHz live RF capture scope.

---

## 9. Conclusion

NetSpoof-Defense demonstrates that multi-layer spoofing across Ethernet ARP, cleartext DNS, and IEEE 802.11 management frames can be decoded safely, scored statefully, and healed in tens of microseconds in pure user-space Python while strictly protecting host network interfaces. Empirical root-cause analyses across 20-trial dispersion sweeps, operational churn ablations, poison-recovery bursts, DNS arrival-order matrices, 128-host scaling, and multi-thread contention establish clear operational bounds and motivate hybrid kernel-offload deployment paths.
