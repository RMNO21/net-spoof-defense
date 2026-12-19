"""
Stage 5 Comprehensive Evaluation Suite:
- 20-trial quantile dispersion & Student-t 95% confidence intervals
- ARP & 802.11 threshold / benign-churn ROC & signal ablations
- VirtualWirePair (AF_UNIX SOCK_DGRAM) ARP cache poison recovery & dwell analysis
- DNS fast-race arrival-order matrix (unsolicited, auth-first, forged-first)
- Multi-thread shared-lock vs sharded contention scaling (w = 1..16)
- Property-based automated invariant verification (INV-1..INV-8)
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import math
import os
import random
import statistics
import tempfile
import threading
import time
from typing import Dict, List, Optional, Tuple

from net_spoof_defense.blue_engine import (
    ArpMonitor,
    BeaconMonitor,
    DnsValidator,
    MitigationEngine,
    PacketIngestor,
    RadiotapPcapSource,
)
from net_spoof_defense.codec import (
    WireDecodeError,
    decode_ethernet_frame,
    encode_arp_frame,
    encode_dns_frame,
)
from net_spoof_defense.config import ArpDefenseConfig, DnsDefenseConfig, WirelessDefenseConfig
from net_spoof_defense.models import (
    ArpPacketData,
    AttackType,
    DnsPacketData,
    MitigationStatus,
    WirelessFrameData,
)
from net_spoof_defense.red_engine import ArpSpoofer, BeaconSpoofer, DnsSpoofer
from net_spoof_defense.virtual_net import (
    SafetyViolationError,
    VirtualWirePair,
    validate_isolated_interface,
)
from net_spoof_defense.wireless_codec import (
    RadiotapPcapWriter,
    decode_radiotap_mgmt_frame,
    encode_radiotap_mgmt_frame,
    encode_esp32_telemetry_line,
    parse_esp32_telemetry_line,
)

# Exact two-tailed Student-t 95% critical values for df = 1..30 (alpha = 0.05)
_T_CRIT_95: Dict[int, float] = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060,
    26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
}


def _t_critical_95(df: int) -> float:
    if df <= 0:
        return 0.0
    return _T_CRIT_95.get(df, 1.960)


def _percentile(sorted_vals: List[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * q
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


@dataclass
class QuantileDispersionSummary:
    """Multi-trial latency dispersion and Student-t confidence summary."""

    label: str
    trials: int
    samples_per_trial: int
    mean_us: float
    stdev_us: float
    ci95_low_us: float
    ci95_high_us: float
    p25_us: float
    p50_us: float
    p75_us: float
    iqr_us: float
    p95_us: float
    p99_us: float
    cv: float
    p99_p50_ratio: float
    throughput_ops_s: float


@dataclass
class ThresholdAblationPoint:
    """Classification metrics for a parameter/threshold setting under churn."""

    vector: str
    param_name: str
    param_value: float
    benign_events: int
    attack_events: int
    tp: int
    fp: int
    fn: int
    tn: int
    tpr: float
    fpr: float
    precision: float
    f1: float
    mean_ttd_us: float


@dataclass
class PoisonRecoveryResult:
    """ARP cache poison dwell and healing convergence over VirtualWirePair."""

    attacker_pps: int
    healing_burst: int
    attack_frames: int
    detected_frames: int
    healing_frames_emitted: int
    mean_ttd_us: float
    p99_ttd_us: float
    mean_tth_us: float
    p99_tth_us: float
    clean_cache_ratio: float
    final_cache_clean: bool


@dataclass
class DnsRaceMatrixPoint:
    """DNS validation outcome across arrival order and burst multiplicity."""

    scenario: str
    spoof_burst: int
    trials: int
    detected_trials: int
    detection_rate: float
    poison_accepted_before_alert_rate: float
    mean_ttd_us: float
    p99_ttd_us: float


@dataclass
class ThreadContentionPoint:
    """Multi-thread ingestion scaling and lock/GIL contention telemetry."""

    workers: int
    mode: str
    total_frames: int
    wall_time_s: float
    throughput_fps: float
    p50_us: float
    p99_us: float
    p99_p50_ratio: float
    alerts_triggered: int


@dataclass
class InvariantCheckResult:
    """Outcome of a single automated property-based verification invariant."""

    invariant_id: str
    name: str
    trials: int
    passed_trials: int
    passed: bool
    detail: str


@dataclass
class InvariantAuditReport:
    """Aggregate report for property-based automated verification."""

    total_invariants: int
    passed_invariants: int
    total_trials: int
    passed_trials: int
    results: List[InvariantCheckResult] = field(default_factory=list)


def summarize_dispersion(
    label: str,
    trial_means_us: List[float],
    all_samples_us: List[float],
    samples_per_trial: int,
) -> QuantileDispersionSummary:
    """Compute trial-level Student-t 95% CI and pooled quantile dispersion."""
    trials = len(trial_means_us)
    mean_us = statistics.mean(trial_means_us)
    stdev_us = statistics.stdev(trial_means_us) if trials > 1 else 0.0
    se = stdev_us / math.sqrt(trials) if trials > 1 else 0.0
    half_ci = _t_critical_95(trials - 1) * se if trials > 1 else 0.0

    ordered = sorted(all_samples_us)
    p25 = _percentile(ordered, 0.25)
    p50 = _percentile(ordered, 0.50)
    p75 = _percentile(ordered, 0.75)
    p95 = _percentile(ordered, 0.95)
    p99 = _percentile(ordered, 0.99)
    pooled_mean = statistics.mean(ordered) if ordered else mean_us
    pooled_stdev = statistics.stdev(ordered) if len(ordered) > 1 else 0.0

    return QuantileDispersionSummary(
        label=label,
        trials=trials,
        samples_per_trial=samples_per_trial,
        mean_us=mean_us,
        stdev_us=stdev_us,
        ci95_low_us=mean_us - half_ci,
        ci95_high_us=mean_us + half_ci,
        p25_us=p25,
        p50_us=p50,
        p75_us=p75,
        iqr_us=p75 - p25,
        p95_us=p95,
        p99_us=p99,
        cv=(pooled_stdev / pooled_mean) if pooled_mean > 0 else 0.0,
        p99_p50_ratio=(p99 / p50) if p50 > 0 else 0.0,
        throughput_ops_s=(1_000_000.0 / mean_us) if mean_us > 0 else 0.0,
    )


class Stage5EvaluationSuite:
    """Comprehensive empirical evaluator for NetSpoof-Defense."""

    def __init__(self, seed: int = 20261219):
        self.seed = seed

    def run_quantile_dispersion(
        self,
        trials: int = 20,
        samples_per_trial: int = 250,
    ) -> List[QuantileDispersionSummary]:
        """Measure 20-trial dispersion across six wired/wireless pipelines."""
        summaries: List[QuantileDispersionSummary] = []

        gw_ip, gw_mac = "10.10.0.1", "00:11:22:33:44:01"
        victim_ip, victim_mac = "10.10.0.50", "02:00:00:00:00:50"
        attacker_mac = "de:ad:be:ef:00:99"
        arp_pkt = ArpPacketData(
            op=2,
            sender_ip=gw_ip,
            sender_mac=attacker_mac,
            target_ip=victim_ip,
            target_mac=victim_mac,
            is_gratuitous=False,
        )
        arp_raw = encode_arp_frame(arp_pkt, src_eth_mac=attacker_mac, dst_eth_mac=victim_mac)

        # 1. ARP State Machine + Heal
        t_means: List[float] = []
        pooled: List[float] = []
        for _ in range(trials):
            mon = ArpMonitor(ArpDefenseConfig(), trusted_gateways={gw_ip: gw_mac})
            mit = MitigationEngine(interface="nsd-eval")
            samples: List[float] = []
            for idx in range(samples_per_trial):
                arp_pkt.timestamp = 1700000000.0 + idx * 0.001
                t0 = time.perf_counter_ns()
                _, alert = mon.process_packet(arp_pkt)
                if alert is not None:
                    mit.execute_arp_healing(alert, broadcast_count=1)
                us = (time.perf_counter_ns() - t0) / 1000.0
                samples.append(us)
            t_means.append(statistics.mean(samples))
            pooled.extend(samples)
        summaries.append(summarize_dispersion("ARP State + Heal", t_means, pooled, samples_per_trial))

        # 2. Raw Ethernet Decode + ARP State + Heal
        t_means, pooled = [], []
        for _ in range(trials):
            ingestor = PacketIngestor(
                arp_monitor=ArpMonitor(ArpDefenseConfig(), trusted_gateways={gw_ip: gw_mac}),
                dns_validator=DnsValidator(DnsDefenseConfig()),
                mitigation_engine=MitigationEngine(interface="nsd-eval"),
            )
            samples = []
            for idx in range(samples_per_trial):
                ts = 1700000000.0 + idx * 0.001
                t0 = time.perf_counter_ns()
                ingestor.process_raw_frame(arp_raw, timestamp=ts)
                us = (time.perf_counter_ns() - t0) / 1000.0
                samples.append(us)
            t_means.append(statistics.mean(samples))
            pooled.extend(samples)
        summaries.append(summarize_dispersion("Raw Eth ARP Decode+Heal", t_means, pooled, samples_per_trial))

        # 3. VirtualWirePair AF_UNIX SOCK_DGRAM Round-Trip
        t_means, pooled = [], []
        for _ in range(trials):
            samples = []
            with VirtualWirePair() as wire:
                ingestor = PacketIngestor(
                    arp_monitor=ArpMonitor(ArpDefenseConfig(), trusted_gateways={gw_ip: gw_mac}),
                    dns_validator=DnsValidator(DnsDefenseConfig()),
                    mitigation_engine=MitigationEngine(interface="nsd-wire-blue"),
                    sink=wire.blue_end,
                    healing_broadcast_count=1,
                )
                for idx in range(samples_per_trial):
                    ts = 1700000000.0 + idx * 0.001
                    t0 = time.perf_counter_ns()
                    wire.red_end.send_frame(arp_raw)
                    rx = wire.blue_end.recv_frame(timeout=0.05)
                    if rx is not None:
                        ingestor.process_raw_frame(rx, timestamp=ts)
                    _ = wire.red_end.recv_frame(timeout=0.05)
                    us = (time.perf_counter_ns() - t0) / 1000.0
                    samples.append(us)
            t_means.append(statistics.mean(samples))
            pooled.extend(samples)
        summaries.append(summarize_dispersion("VirtualWirePair IPC RTT", t_means, pooled, samples_per_trial))

        # 4. DNS Raw Wire Decode + Race Validation
        t_means, pooled = [], []
        for trial_idx in range(trials):
            ingestor = PacketIngestor(
                arp_monitor=ArpMonitor(ArpDefenseConfig()),
                dns_validator=DnsValidator(DnsDefenseConfig()),
                mitigation_engine=MitigationEngine(interface="nsd-dns"),
            )
            samples = []
            for idx in range(samples_per_trial):
                txid = ((trial_idx * samples_per_trial + idx) % 60000) + 1
                ts = 1700000000.0 + idx * 0.002
                q_raw = encode_dns_frame(
                    DnsPacketData(transaction_id=txid, query_name="svc.corp.internal", is_response=False),
                    src_mac=victim_mac,
                    dst_mac=gw_mac,
                    src_ip=victim_ip,
                    dst_ip="10.10.0.53",
                )
                a_raw = encode_dns_frame(
                    DnsPacketData(
                        transaction_id=txid,
                        query_name="svc.corp.internal",
                        response_ips=["10.20.0.15"],
                        ttl=300,
                        is_response=True,
                    ),
                    src_mac=gw_mac,
                    dst_mac=victim_mac,
                    src_ip="10.10.0.53",
                    dst_ip=victim_ip,
                )
                s_raw = encode_dns_frame(
                    DnsPacketData(
                        transaction_id=txid,
                        query_name="svc.corp.internal",
                        response_ips=["203.0.113.77"],
                        ttl=60,
                        is_response=True,
                    ),
                    src_mac=attacker_mac,
                    dst_mac=victim_mac,
                    src_ip="10.10.0.53",
                    dst_ip=victim_ip,
                )
                ingestor.process_raw_frame(q_raw, timestamp=ts)
                ingestor.process_raw_frame(a_raw, timestamp=ts + 0.0005)
                t0 = time.perf_counter_ns()
                ingestor.process_raw_frame(s_raw, timestamp=ts + 0.0008)
                us = (time.perf_counter_ns() - t0) / 1000.0
                samples.append(us)
            t_means.append(statistics.mean(samples))
            pooled.extend(samples)
        summaries.append(summarize_dispersion("DNS Wire Race Detection", t_means, pooled, samples_per_trial))

        # 5. Radiotap 802.11 Decode + BeaconMonitor
        rogue_frame = WirelessFrameData(
            frame_subtype="beacon",
            ssid="CorpNet-5G",
            bssid="aa:bb:cc:dd:ee:99",
            src_mac="aa:bb:cc:dd:ee:99",
            channel=11,
            rssi_dbm=-35,
            rsn_enabled=False,
        )
        rtap_raw = encode_radiotap_mgmt_frame(rogue_frame)
        t_means, pooled = [], []
        for _ in range(trials):
            bmon = BeaconMonitor(
                WirelessDefenseConfig(),
                trusted_aps={"CorpNet-5G": {"bssid": "aa:bb:cc:dd:ee:01", "channel": 6, "rsn_enabled": True}},
            )
            samples = []
            for idx in range(samples_per_trial):
                ts = 1700000000.0 + idx * 0.001
                t0 = time.perf_counter_ns()
                decoded = decode_radiotap_mgmt_frame(rtap_raw, timestamp=ts)
                bmon.process_frame(decoded)
                us = (time.perf_counter_ns() - t0) / 1000.0
                samples.append(us)
            t_means.append(statistics.mean(samples))
            pooled.extend(samples)
        summaries.append(summarize_dispersion("Radiotap + BeaconMonitor", t_means, pooled, samples_per_trial))

        # 6. ESP32 UART Parse + BeaconMonitor
        uart_line = encode_esp32_telemetry_line(rogue_frame)
        t_means, pooled = [], []
        for _ in range(trials):
            bmon = BeaconMonitor(
                WirelessDefenseConfig(),
                trusted_aps={"CorpNet-5G": {"bssid": "aa:bb:cc:dd:ee:01", "channel": 6, "rsn_enabled": True}},
            )
            samples = []
            for _ in range(samples_per_trial):
                t0 = time.perf_counter_ns()
                parsed = parse_esp32_telemetry_line(uart_line)
                bmon.process_frame(parsed)
                us = (time.perf_counter_ns() - t0) / 1000.0
                samples.append(us)
            t_means.append(statistics.mean(samples))
            pooled.extend(samples)
        summaries.append(summarize_dispersion("ESP32 UART + BeaconMonitor", t_means, pooled, samples_per_trial))

        return summaries

    def run_arp_threshold_and_churn_ablation(
        self,
        thresholds: Tuple[float, ...] = (0.30, 0.50, 0.65, 0.75, 0.85, 0.95),
        max_rates: Tuple[float, ...] = (1.0, 3.0, 5.0),
    ) -> List[ThresholdAblationPoint]:
        """
        Evaluate ARP TPR/FPR/F1 under realistic benign subnet churn:
        - Normal ARP requests & renewals (benign)
        - Periodic legitimate gratuitous keepalives at 2 pkt/s (benign)
        - Single dynamic DHCP/failover MAC rebinding on non-gateway hosts (benign edge case)
        - Gateway spoofing (attack: S >= 0.90)
        - Dynamic host spoofing with gratuitous bursts (attack: S >= 0.80)
        - Low-rate single-packet dynamic host spoof (attack: S = 0.70)
        """
        gw_ip, gw_mac = "10.10.0.1", "00:11:22:33:44:01"
        attacker_mac = "de:ad:be:ef:00:99"
        results: List[ThresholdAblationPoint] = []

        def _evaluate(param_name: str, param_value: float, cfg: ArpDefenseConfig) -> ThresholdAblationPoint:
            rng = random.Random(self.seed + 101)
            mon = ArpMonitor(cfg, trusted_gateways={gw_ip: gw_mac})
            base_ts = 1700000000.0

            # Seed 20 dynamic hosts
            for idx in range(20):
                ip = f"10.10.0.{10 + idx}"
                mac = f"02:00:00:00:00:{idx:02x}"
                mon.process_packet(ArpPacketData(op=2, sender_ip=ip, sender_mac=mac, target_ip=gw_ip, target_mac=gw_mac, timestamp=base_ts))

            tp = fp = fn = tn = 0
            benign_events = attack_events = 0
            ttd_us: List[float] = []
            ts = base_ts + 2.0

            for step in range(400):
                ts += 0.35
                host_idx = step % 20
                host_ip = f"10.10.0.{10 + host_idx}"
                host_mac = f"02:00:00:00:00:{host_idx:02x}"
                kind = step % 10

                if kind in (0, 1, 2, 3):
                    # Normal benign ARP request/reply
                    is_attack = False
                    pkt = ArpPacketData(op=1, sender_ip=host_ip, sender_mac=host_mac, target_ip=gw_ip, target_mac="00:00:00:00:00:00", timestamp=ts)
                elif kind == 4:
                    # Benign gratuitous ARP keepalive burst (2 packets within 0.2s)
                    is_attack = False
                    mon.process_packet(ArpPacketData(op=2, sender_ip=host_ip, sender_mac=host_mac, target_ip="255.255.255.255", target_mac="ff:ff:ff:ff:ff:ff", timestamp=ts - 0.15, is_gratuitous=True))
                    pkt = ArpPacketData(op=2, sender_ip=host_ip, sender_mac=host_mac, target_ip="255.255.255.255", target_mac="ff:ff:ff:ff:ff:ff", timestamp=ts, is_gratuitous=True)
                elif kind == 5:
                    # Benign single DHCP/NIC-failover MAC change on a dedicated churn host
                    is_attack = False
                    churn_ip = f"10.10.1.{10 + (step % 15)}"
                    mon.process_packet(ArpPacketData(op=2, sender_ip=churn_ip, sender_mac=f"02:aa:00:00:00:{step % 15:02x}", target_ip=gw_ip, target_mac=gw_mac, timestamp=ts - 5.0))
                    pkt = ArpPacketData(op=2, sender_ip=churn_ip, sender_mac=f"02:bb:00:00:00:{step % 15:02x}", target_ip=gw_ip, target_mac=gw_mac, timestamp=ts, is_gratuitous=False)
                elif kind in (6, 7):
                    # Gateway ARP spoof
                    is_attack = True
                    pkt = ArpPacketData(op=2, sender_ip=gw_ip, sender_mac=attacker_mac, target_ip=host_ip, target_mac=host_mac, timestamp=ts)
                elif kind == 8:
                    # Dynamic host spoof accompanied by gratuitous burst (> 3/s)
                    is_attack = True
                    for offset in (-0.04, -0.03, -0.02, -0.01):
                        mon.process_packet(ArpPacketData(op=2, sender_ip=host_ip, sender_mac=host_mac, target_ip=gw_ip, target_mac=gw_mac, timestamp=ts + offset, is_gratuitous=True))
                    pkt = ArpPacketData(op=2, sender_ip=host_ip, sender_mac=attacker_mac, target_ip=gw_ip, target_mac=gw_mac, timestamp=ts, is_gratuitous=True)
                else:
                    # Low-rate single-packet dynamic host spoof
                    is_attack = True
                    target_dyn = f"10.10.2.{10 + (step % 10)}"
                    mon.process_packet(ArpPacketData(op=2, sender_ip=target_dyn, sender_mac=f"02:cc:00:00:00:{step % 10:02x}", target_ip=gw_ip, target_mac=gw_mac, timestamp=ts - 4.0))
                    pkt = ArpPacketData(op=2, sender_ip=target_dyn, sender_mac=attacker_mac, target_ip=gw_ip, target_mac=gw_mac, timestamp=ts, is_gratuitous=rng.choice([False, True]))

                t0 = time.perf_counter_ns()
                _, alert = mon.process_packet(pkt)
                elapsed_us = (time.perf_counter_ns() - t0) / 1000.0

                if is_attack:
                    attack_events += 1
                    if alert is not None:
                        tp += 1
                        ttd_us.append(elapsed_us)
                    else:
                        fn += 1
                else:
                    benign_events += 1
                    if alert is not None:
                        fp += 1
                    else:
                        tn += 1

            tpr = tp / attack_events if attack_events else 1.0
            fpr = fp / benign_events if benign_events else 0.0
            prec = tp / (tp + fp) if (tp + fp) else 1.0
            f1 = (2 * prec * tpr / (prec + tpr)) if (prec + tpr) else 0.0
            return ThresholdAblationPoint(
                vector="ARP",
                param_name=param_name,
                param_value=param_value,
                benign_events=benign_events,
                attack_events=attack_events,
                tp=tp,
                fp=fp,
                fn=fn,
                tn=tn,
                tpr=tpr,
                fpr=fpr,
                precision=prec,
                f1=f1,
                mean_ttd_us=statistics.mean(ttd_us) if ttd_us else 0.0,
            )

        for tau in thresholds:
            results.append(_evaluate("anomaly_threshold", tau, ArpDefenseConfig(anomaly_threshold=tau)))
        for rate in max_rates:
            results.append(_evaluate("max_unsolicited_rate", rate, ArpDefenseConfig(max_unsolicited_rate_per_sec=rate)))

        return results

    def run_wireless_signal_ablation(
        self,
        thresholds: Tuple[float, ...] = (0.35, 0.50, 0.70, 0.85, 0.95),
        deauth_limits: Tuple[float, ...] = (2.0, 5.0, 8.0, 12.0),
    ) -> List[ThresholdAblationPoint]:
        """Evaluate 802.11 BeaconMonitor across anomaly thresholds and deauth rate caps."""
        legit_ssid = "CorpNet-5G"
        legit_bssid = "aa:bb:cc:dd:ee:01"
        rogue_bssid = "aa:bb:cc:dd:ee:99"
        results: List[ThresholdAblationPoint] = []

        def _evaluate(param_name: str, param_value: float, cfg: WirelessDefenseConfig) -> ThresholdAblationPoint:
            mon = BeaconMonitor(
                cfg,
                trusted_aps={legit_ssid: {"bssid": legit_bssid, "channel": 6, "rsn_enabled": True}},
            )
            base_ts = 1700000000.0
            # Prime trusted and one learned guest SSID
            mon.process_frame(WirelessFrameData("beacon", legit_ssid, legit_bssid, legit_bssid, channel=6, rssi_dbm=-48, rsn_enabled=True, timestamp=base_ts))
            mon.process_frame(WirelessFrameData("beacon", "GuestWiFi", "aa:bb:cc:dd:ff:01", "aa:bb:cc:dd:ff:01", channel=1, rssi_dbm=-55, rsn_enabled=True, timestamp=base_ts))

            tp = fp = fn = tn = 0
            benign_events = attack_events = 0
            ttd_us: List[float] = []
            ts = base_ts + 2.0

            for step in range(300):
                ts += 0.4
                kind = step % 10
                alert = None

                if kind in (0, 1, 2):
                    # Benign steady beacon with minor RSSI jitter
                    is_attack = False
                    frame = WirelessFrameData("beacon", legit_ssid, legit_bssid, legit_bssid, channel=6, rssi_dbm=-48 + ((step % 5) - 2) * 3, rsn_enabled=True, timestamp=ts)
                elif kind == 3:
                    # Benign channel-reselect / DFS shift on trusted AP (same BSSID, RSN enabled -> score 0.25)
                    is_attack = False
                    frame = WirelessFrameData("beacon", legit_ssid, legit_bssid, legit_bssid, channel=11, rssi_dbm=-50, rsn_enabled=True, timestamp=ts)
                elif kind == 4:
                    # Benign abrupt RSSI fading on learned GuestWiFi (same BSSID -> score 0.20)
                    is_attack = False
                    frame = WirelessFrameData("beacon", "GuestWiFi", "aa:bb:cc:dd:ff:01", "aa:bb:cc:dd:ff:01", channel=1, rssi_dbm=-78, rsn_enabled=True, timestamp=ts)
                elif kind == 5:
                    # Benign isolated disassoc/deauth (2 frames spaced by 0.25s -> rate=2/s)
                    is_attack = False
                    ts += 1.1
                    mon.process_frame(WirelessFrameData("deauth", "", legit_bssid, legit_bssid, dst_mac="02:00:00:00:00:01", channel=6, reason_code=3, timestamp=ts - 0.2))
                    frame = WirelessFrameData("deauth", "", legit_bssid, legit_bssid, dst_mac="02:00:00:00:00:01", channel=6, reason_code=3, timestamp=ts)
                elif kind in (6, 7):
                    # Trusted SSID Evil-Twin (rogue BSSID + RSN downgrade + channel drift -> score 1.0)
                    is_attack = True
                    frame = WirelessFrameData("beacon", legit_ssid, rogue_bssid, rogue_bssid, channel=11, rssi_dbm=-34, rsn_enabled=False, timestamp=ts)
                elif kind == 8:
                    # Learned SSID Evil-Twin without RSN downgrade (BSSID conflict -> score 0.75)
                    is_attack = True
                    frame = WirelessFrameData("beacon", "GuestWiFi", rogue_bssid, rogue_bssid, channel=1, rssi_dbm=-54, rsn_enabled=True, timestamp=ts)
                else:
                    # Deauthentication flood (7 frames in 6 ms -> rate=7/s)
                    is_attack = True
                    t0 = time.perf_counter_ns()
                    for burst_i in range(7):
                        f_burst = WirelessFrameData("deauth", "", legit_bssid, rogue_bssid, dst_mac="02:00:00:00:00:02", channel=6, reason_code=7, timestamp=ts + burst_i * 0.001)
                        _, maybe_alert = mon.process_frame(f_burst)
                        if maybe_alert is not None:
                            alert = maybe_alert
                    elapsed_us = (time.perf_counter_ns() - t0) / 1000.0
                    attack_events += 1
                    if alert is not None:
                        tp += 1
                        ttd_us.append(elapsed_us)
                    else:
                        fn += 1
                    ts += 1.1
                    continue

                t0 = time.perf_counter_ns()
                _, alert = mon.process_frame(frame)
                elapsed_us = (time.perf_counter_ns() - t0) / 1000.0
                if is_attack:
                    attack_events += 1
                    if alert is not None:
                        tp += 1
                        ttd_us.append(elapsed_us)
                    else:
                        fn += 1
                else:
                    benign_events += 1
                    if alert is not None:
                        fp += 1
                    else:
                        tn += 1

            tpr = tp / attack_events if attack_events else 1.0
            fpr = fp / benign_events if benign_events else 0.0
            prec = tp / (tp + fp) if (tp + fp) else 1.0
            f1 = (2 * prec * tpr / (prec + tpr)) if (prec + tpr) else 0.0
            return ThresholdAblationPoint(
                vector="802.11",
                param_name=param_name,
                param_value=param_value,
                benign_events=benign_events,
                attack_events=attack_events,
                tp=tp,
                fp=fp,
                fn=fn,
                tn=tn,
                tpr=tpr,
                fpr=fpr,
                precision=prec,
                f1=f1,
                mean_ttd_us=statistics.mean(ttd_us) if ttd_us else 0.0,
            )

        for tau in thresholds:
            results.append(_evaluate("anomaly_threshold", tau, WirelessDefenseConfig(anomaly_threshold=tau)))
        for limit in deauth_limits:
            results.append(_evaluate("max_deauth_per_sec", limit, WirelessDefenseConfig(max_deauth_per_sec=limit)))

        return results

    def run_virtual_wire_poison_recovery(
        self,
        attacker_pps_list: Tuple[int, ...] = (25, 100, 250, 500),
        healing_bursts: Tuple[int, ...] = (1, 3, 5),
        attack_frames: int = 200,
    ) -> List[PoisonRecoveryResult]:
        """
        Measure VirtualWirePair (AF_UNIX SOCK_DGRAM) TTD, TTH, and victim cache
        clean-duty-cycle under contending attacker injection and corrective healing.
        """
        gw_ip, gw_mac = "10.10.0.1", "00:11:22:33:44:01"
        victim_ip, victim_mac = "10.10.0.50", "02:00:00:00:00:50"
        attacker_mac = "de:ad:be:ef:00:99"
        spoofer = ArpSpoofer(attacker_mac=attacker_mac, attacker_ip="10.10.0.250")
        results: List[PoisonRecoveryResult] = []

        for pps in attacker_pps_list:
            dt_s = 1.0 / float(pps)
            for burst in healing_bursts:
                with VirtualWirePair() as wire:
                    ingestor = PacketIngestor(
                        arp_monitor=ArpMonitor(ArpDefenseConfig(), trusted_gateways={gw_ip: gw_mac}),
                        dns_validator=DnsValidator(DnsDefenseConfig()),
                        mitigation_engine=MitigationEngine(interface="nsd-heal"),
                        sink=wire.blue_end,
                        healing_broadcast_count=burst,
                    )
                    victim_cache_mac = gw_mac
                    clean_observations = 0
                    total_observations = 0
                    detected = 0
                    healing_emitted = 0
                    ttd_us: List[float] = []
                    tth_us: List[float] = []
                    sim_ts = 1700000000.0

                    for idx in range(attack_frames):
                        sim_ts += dt_s
                        poison_pkt = spoofer.craft_poison_packet(victim_ip, victim_mac, gw_ip)
                        poison_pkt.timestamp = sim_ts
                        raw_poison = encode_arp_frame(poison_pkt, src_eth_mac=attacker_mac, dst_eth_mac=victim_mac)

                        t_send = time.perf_counter_ns()
                        wire.red_end.send_frame(raw_poison)
                        # Victim applies attacker frame on arrival
                        victim_cache_mac = attacker_mac
                        total_observations += 1
                        if victim_cache_mac == gw_mac:
                            clean_observations += 1

                        rx = wire.blue_end.recv_frame(timeout=0.05)
                        assert rx is not None
                        alert = ingestor.process_raw_frame(rx, timestamp=sim_ts)
                        t_detect = time.perf_counter_ns()

                        if alert is not None:
                            detected += 1
                            ttd_us.append((t_detect - t_send) / 1000.0)
                            for _ in range(burst):
                                heal_raw = wire.red_end.recv_frame(timeout=0.05)
                                assert heal_raw is not None
                                _, heal_pkt = decode_ethernet_frame(heal_raw, timestamp=sim_ts)
                                assert isinstance(heal_pkt, ArpPacketData)
                                victim_cache_mac = heal_pkt.sender_mac.lower()
                                healing_emitted += 1
                                total_observations += 1
                                if victim_cache_mac == gw_mac:
                                    clean_observations += 1
                            t_heal = time.perf_counter_ns()
                            tth_us.append((t_heal - t_send) / 1000.0)

                    ttd_sorted = sorted(ttd_us)
                    tth_sorted = sorted(tth_us)
                    results.append(
                        PoisonRecoveryResult(
                            attacker_pps=pps,
                            healing_burst=burst,
                            attack_frames=attack_frames,
                            detected_frames=detected,
                            healing_frames_emitted=healing_emitted,
                            mean_ttd_us=statistics.mean(ttd_sorted) if ttd_sorted else 0.0,
                            p99_ttd_us=_percentile(ttd_sorted, 0.99),
                            mean_tth_us=statistics.mean(tth_sorted) if tth_sorted else 0.0,
                            p99_tth_us=_percentile(tth_sorted, 0.99),
                            clean_cache_ratio=(clean_observations / total_observations) if total_observations else 0.0,
                            final_cache_clean=(victim_cache_mac == gw_mac),
                        )
                    )

        return results

    def run_dns_race_matrix(
        self,
        burst_multipliers: Tuple[int, ...] = (1, 4, 8, 16),
        trials: int = 100,
    ) -> List[DnsRaceMatrixPoint]:
        """Measure DNS detection and first-arrival poisoning exposure across race orders."""
        spoofer = DnsSpoofer(malicious_ip="203.0.113.77")
        gw_mac, victim_mac = "00:11:22:33:44:01", "02:00:00:00:00:50"
        attacker_mac = "de:ad:be:ef:00:99"
        results: List[DnsRaceMatrixPoint] = []

        for scenario in ("unsolicited", "auth_first", "forged_first"):
            for burst in burst_multipliers:
                validator = DnsValidator(DnsDefenseConfig())
                ingestor = PacketIngestor(
                    arp_monitor=ArpMonitor(ArpDefenseConfig()),
                    dns_validator=validator,
                    mitigation_engine=MitigationEngine(interface="nsd-dns"),
                )
                detected = 0
                poison_before_alert = 0
                ttd_us: List[float] = []

                for idx in range(trials):
                    txid = 0x2000 + idx
                    domain = f"api-{idx % 32}.corp.internal"
                    ts = 1700000000.0 + idx * 0.01

                    q_raw = encode_dns_frame(
                        DnsPacketData(transaction_id=txid, query_name=domain, is_response=False),
                        src_mac=victim_mac,
                        dst_mac=gw_mac,
                        src_ip="10.10.0.50",
                        dst_ip="10.10.0.53",
                    )
                    auth_raw = encode_dns_frame(
                        DnsPacketData(
                            transaction_id=txid,
                            query_name=domain,
                            response_ips=["10.20.0.15"],
                            ttl=300,
                            is_response=True,
                        ),
                        src_mac=gw_mac,
                        dst_mac=victim_mac,
                        src_ip="10.10.0.53",
                        dst_ip="10.10.0.50",
                    )
                    spoof_pkt = spoofer.craft_spoofed_response(txid, domain, ttl=60)
                    spoof_raw = encode_dns_frame(
                        spoof_pkt,
                        src_mac=attacker_mac,
                        dst_mac=victim_mac,
                        src_ip="10.10.0.53",
                        dst_ip="10.10.0.50",
                    )

                    trial_alert = None
                    t0 = time.perf_counter_ns()
                    if scenario == "unsolicited":
                        for b in range(burst):
                            alert = ingestor.process_raw_frame(spoof_raw, timestamp=ts + b * 0.0001)
                            if alert is not None and trial_alert is None:
                                trial_alert = alert
                                ttd_us.append((time.perf_counter_ns() - t0) / 1000.0)
                    elif scenario == "auth_first":
                        ingestor.process_raw_frame(q_raw, timestamp=ts)
                        ingestor.process_raw_frame(auth_raw, timestamp=ts + 0.001)
                        t0 = time.perf_counter_ns()
                        for b in range(burst):
                            alert = ingestor.process_raw_frame(spoof_raw, timestamp=ts + 0.0015 + b * 0.0001)
                            if alert is not None and trial_alert is None:
                                trial_alert = alert
                                ttd_us.append((time.perf_counter_ns() - t0) / 1000.0)
                    else:  # forged_first
                        ingestor.process_raw_frame(q_raw, timestamp=ts)
                        t0 = time.perf_counter_ns()
                        first_alert = ingestor.process_raw_frame(spoof_raw, timestamp=ts + 0.0005)
                        if first_alert is None:
                            poison_before_alert += 1
                        else:
                            trial_alert = first_alert
                            ttd_us.append((time.perf_counter_ns() - t0) / 1000.0)
                        for b in range(1, burst):
                            alert = ingestor.process_raw_frame(spoof_raw, timestamp=ts + 0.0005 + b * 0.0001)
                            if alert is not None and trial_alert is None:
                                trial_alert = alert
                                ttd_us.append((time.perf_counter_ns() - t0) / 1000.0)
                        auth_alert = ingestor.process_raw_frame(auth_raw, timestamp=ts + 0.002)
                        if auth_alert is not None and trial_alert is None:
                            trial_alert = auth_alert
                            ttd_us.append((time.perf_counter_ns() - t0) / 1000.0)

                    if trial_alert is not None:
                        detected += 1

                ttd_sorted = sorted(ttd_us)
                results.append(
                    DnsRaceMatrixPoint(
                        scenario=scenario,
                        spoof_burst=burst,
                        trials=trials,
                        detected_trials=detected,
                        detection_rate=detected / trials,
                        poison_accepted_before_alert_rate=poison_before_alert / trials,
                        mean_ttd_us=statistics.mean(ttd_sorted) if ttd_sorted else 0.0,
                        p99_ttd_us=_percentile(ttd_sorted, 0.99),
                    )
                )

        return results

    def run_thread_contention_sweep(
        self,
        worker_counts: Tuple[int, ...] = (1, 2, 4, 8, 16),
        total_frames: int = 4000,
    ) -> List[ThreadContentionPoint]:
        """Quantify shared-RLock vs per-worker sharded throughput scaling."""
        gw_ip, gw_mac = "10.10.0.1", "00:11:22:33:44:01"
        benign_frames: List[bytes] = []
        spoof_frames: List[bytes] = []
        for idx in range(32):
            ip = f"10.10.0.{20 + idx}"
            mac = f"02:00:00:00:01:{idx:02x}"
            benign_frames.append(encode_arp_frame(ArpPacketData(op=1, sender_ip=ip, sender_mac=mac, target_ip=gw_ip, target_mac="00:00:00:00:00:00"), src_eth_mac=mac))
            spoof_frames.append(encode_arp_frame(ArpPacketData(op=2, sender_ip=gw_ip, sender_mac="de:ad:be:ef:00:99", target_ip=ip, target_mac=mac), src_eth_mac="de:ad:be:ef:00:99"))

        workload = [
            spoof_frames[i % 32] if (i % 4 == 0) else benign_frames[i % 32]
            for i in range(total_frames)
        ]

        results: List[ThreadContentionPoint] = []
        for mode in ("shared_lock", "sharded"):
            for w in worker_counts:
                chunks = [workload[i::w] for i in range(w)]
                shared_ingestor = (
                    PacketIngestor(
                        arp_monitor=ArpMonitor(ArpDefenseConfig(), trusted_gateways={gw_ip: gw_mac}),
                        dns_validator=DnsValidator(DnsDefenseConfig()),
                        mitigation_engine=MitigationEngine(interface="nsd-shared"),
                    )
                    if mode == "shared_lock"
                    else None
                )

                def _worker(frames_slice: List[bytes]) -> Tuple[List[float], int]:
                    ing = (
                        shared_ingestor
                        if shared_ingestor is not None
                        else PacketIngestor(
                            arp_monitor=ArpMonitor(ArpDefenseConfig(), trusted_gateways={gw_ip: gw_mac}),
                            dns_validator=DnsValidator(DnsDefenseConfig()),
                            mitigation_engine=MitigationEngine(interface="nsd-shard"),
                        )
                    )
                    latencies: List[float] = []
                    alerts = 0
                    base_ts = 1700000000.0
                    for idx, raw in enumerate(frames_slice):
                        t0 = time.perf_counter_ns()
                        alert = ing.process_raw_frame(raw, timestamp=base_ts + idx * 0.001)
                        latencies.append((time.perf_counter_ns() - t0) / 1000.0)
                        if alert is not None:
                            alerts += 1
                    return latencies, alerts

                t_start = time.perf_counter()
                with ThreadPoolExecutor(max_workers=w) as pool:
                    worker_outputs = list(pool.map(_worker, chunks))
                wall = max(time.perf_counter() - t_start, 1e-9)

                all_latencies: List[float] = []
                total_alerts = 0
                for lat_list, alert_cnt in worker_outputs:
                    all_latencies.extend(lat_list)
                    total_alerts += alert_cnt

                ordered = sorted(all_latencies)
                p50 = _percentile(ordered, 0.50)
                p99 = _percentile(ordered, 0.99)
                results.append(
                    ThreadContentionPoint(
                        workers=w,
                        mode=mode,
                        total_frames=total_frames,
                        wall_time_s=wall,
                        throughput_fps=total_frames / wall,
                        p50_us=p50,
                        p99_us=p99,
                        p99_p50_ratio=(p99 / p50) if p50 > 0 else 0.0,
                        alerts_triggered=total_alerts,
                    )
                )

        return results

    def run_invariant_audit(self) -> InvariantAuditReport:
        """Execute property-based automated verification across INV-1..INV-8."""
        rng = random.Random(self.seed + 777)
        results: List[InvariantCheckResult] = []

        # INV-1: Host Interface Safety Guard
        unsafe_ifaces = ["eth0", "wlan0", "wlo1", "enp3s0", "", "nsd/bad", "veth bad", "wlx90de8054c4c9"]
        safe_ifaces = ["lo", "nsd-veth0", "veth-test1", "dummy0"]
        inv1_trials = len(unsafe_ifaces) + len(safe_ifaces)
        inv1_passed = 0
        for iface in unsafe_ifaces:
            try:
                validate_isolated_interface(iface)
            except SafetyViolationError:
                inv1_passed += 1
        for iface in safe_ifaces:
            try:
                validate_isolated_interface(iface, route_table_path="/nonexistent_route_file", sysfs_net_root="/nonexistent_sysfs")
                inv1_passed += 1
            except SafetyViolationError:
                pass
        results.append(InvariantCheckResult("INV-1", "Host Interface Safety Guard", inv1_trials, inv1_passed, inv1_passed == inv1_trials, "Rejects physical/routed NICs; permits isolated virtual prefixes."))

        # INV-2: Bounded Anomaly Score Invariant [0, 1]
        inv2_trials = 150
        inv2_passed = 0
        arp_mon = ArpMonitor(ArpDefenseConfig(), trusted_gateways={"10.0.0.1": "00:11:22:33:44:01"})
        dns_val = DnsValidator(DnsDefenseConfig())
        b_mon = BeaconMonitor(WirelessDefenseConfig(), trusted_aps={"Corp": {"bssid": "aa:bb:cc:dd:ee:01", "channel": 6, "rsn_enabled": True}})
        for i in range(50):
            s_a, _ = arp_mon.process_packet(ArpPacketData(op=rng.choice([1, 2]), sender_ip=f"10.0.0.{rng.randint(1, 10)}", sender_mac=f"02:00:00:00:00:{rng.randint(0, 5):02x}", target_ip="10.0.0.1", target_mac="ff:ff:ff:ff:ff:ff", timestamp=1700000000.0 + i * 0.05, is_gratuitous=rng.choice([True, False])))
            if 0.0 <= s_a <= 1.0:
                inv2_passed += 1
            s_d, _ = dns_val.validate_response(DnsPacketData(transaction_id=rng.randint(1, 5000), query_name="x.corp", response_ips=["1.2.3.4"], ttl=rng.randint(0, 600), is_response=True, timestamp=1700000000.0 + i * 0.05))
            if 0.0 <= s_d <= 1.0:
                inv2_passed += 1
            s_w, _ = b_mon.process_frame(WirelessFrameData(frame_subtype=rng.choice(["beacon", "deauth"]), ssid="Corp", bssid=f"aa:bb:cc:dd:ee:{rng.randint(1, 4):02x}", src_mac="aa:bb:cc:dd:ee:01", channel=rng.choice([1, 6, 11]), rssi_dbm=rng.randint(-90, -20), rsn_enabled=rng.choice([True, False]), timestamp=1700000000.0 + i * 0.05))
            if 0.0 <= s_w <= 1.0:
                inv2_passed += 1
        results.append(InvariantCheckResult("INV-2", "Bounded Anomaly Scores [0, 1]", inv2_trials, inv2_passed, inv2_passed == inv2_trials, "All ARP, DNS, and 802.11 scores remain strictly within [0.0, 1.0]."))

        # INV-3: Wire Codec Round-Trip Fidelity
        inv3_trials = 60
        inv3_passed = 0
        for i in range(20):
            arp_in = ArpPacketData(op=(1 if i % 2 == 0 else 2), sender_ip=f"10.0.1.{i+1}", sender_mac=f"02:00:00:00:01:{i:02x}", target_ip="10.0.1.254", target_mac="ff:ff:ff:ff:ff:ff")
            _, arp_out = decode_ethernet_frame(encode_arp_frame(arp_in))
            if isinstance(arp_out, ArpPacketData) and arp_out.sender_ip == arp_in.sender_ip and arp_out.sender_mac == arp_in.sender_mac:
                inv3_passed += 1
            dns_in = DnsPacketData(transaction_id=0x3000 + i, query_name=f"h{i}.example.org", response_ips=["198.51.100.10"], ttl=120, is_response=True)
            _, dns_out = decode_ethernet_frame(encode_dns_frame(dns_in))
            if isinstance(dns_out, DnsPacketData) and dns_out.transaction_id == dns_in.transaction_id and dns_out.response_ips == dns_in.response_ips:
                inv3_passed += 1
            w_in = WirelessFrameData(frame_subtype="beacon", ssid=f"Net-{i}", bssid=f"02:aa:bb:cc:dd:{i:02x}", src_mac=f"02:aa:bb:cc:dd:{i:02x}", channel=6, rssi_dbm=-50 - (i % 10), rsn_enabled=(i % 2 == 0))
            w_out = decode_radiotap_mgmt_frame(encode_radiotap_mgmt_frame(w_in))
            if w_out.ssid == w_in.ssid and w_out.bssid == w_in.bssid and w_out.rsn_enabled == w_in.rsn_enabled:
                inv3_passed += 1
        results.append(InvariantCheckResult("INV-3", "Wire Codec Round-Trip Fidelity", inv3_trials, inv3_passed, inv3_passed == inv3_trials, "Ethernet/ARP/DNS and Radiotap 802.11 frames preserve fields byte-for-byte."))

        # INV-4: Gateway Impersonation Detection & Healing Guarantee
        inv4_trials = 50
        inv4_passed = 0
        gw_mon = ArpMonitor(ArpDefenseConfig(), trusted_gateways={"192.168.10.1": "00:11:22:33:44:01"})
        gw_mit = MitigationEngine(interface="nsd-inv4")
        for i in range(inv4_trials):
            rogue_mac = f"de:ad:be:ef:{i:02x}:01"
            s, alert = gw_mon.process_packet(ArpPacketData(op=2, sender_ip="192.168.10.1", sender_mac=rogue_mac, target_ip="192.168.10.50", target_mac="02:00:00:00:00:50"))
            if alert is not None and s >= 0.90:
                heal = gw_mit.execute_arp_healing(alert, broadcast_count=1)
                if len(heal) == 1 and heal[0].sender_mac == "00:11:22:33:44:01" and alert.mitigation_status == MitigationStatus.HEALED:
                    inv4_passed += 1
        results.append(InvariantCheckResult("INV-4", "Gateway Spoof Detect & Heal", inv4_trials, inv4_passed, inv4_passed == inv4_trials, "Untrusted gateway claims trigger S>=0.90 and emit authoritative 42B replies."))

        # INV-5: DNS Unsolicited & Fast-Race Detection
        inv5_trials = 60
        inv5_passed = 0
        dval = DnsValidator(DnsDefenseConfig())
        for i in range(30):
            _, alert_unsol = dval.validate_response(DnsPacketData(transaction_id=0x9000 + i, query_name="unsol.corp", response_ips=["203.0.113.5"], ttl=60, is_response=True))
            if alert_unsol is not None and alert_unsol.attack_type == AttackType.DNS_SPOOF:
                inv5_passed += 1
            tx = 0xA000 + i
            dval.register_query(tx, "race.corp", timestamp=1700000000.0)
            dval.validate_response(DnsPacketData(transaction_id=tx, query_name="race.corp", response_ips=["10.0.0.2"], ttl=300, is_response=True, timestamp=1700000000.001))
            _, alert_race = dval.validate_response(DnsPacketData(transaction_id=tx, query_name="race.corp", response_ips=["203.0.113.6"], ttl=60, is_response=True, timestamp=1700000000.002))
            if alert_race is not None and alert_race.attack_type == AttackType.DNS_SPOOF:
                inv5_passed += 1
        results.append(InvariantCheckResult("INV-5", "DNS Unsolicited & Race Catch", inv5_trials, inv5_passed, inv5_passed == inv5_trials, "Unsolicited responses and duplicate TxID races deterministically alert."))

        # INV-6: 802.11 Evil-Twin & Sliding-Window Deauth Monotonicity
        inv6_trials = 40
        inv6_passed = 0
        wmon = BeaconMonitor(WirelessDefenseConfig(max_deauth_per_sec=5.0), trusted_aps={"Corp": {"bssid": "aa:bb:cc:dd:ee:01", "channel": 6, "rsn_enabled": True}})
        for i in range(20):
            _, evil = wmon.process_frame(WirelessFrameData("beacon", "Corp", f"de:ad:00:00:00:{i:02x}", f"de:ad:00:00:00:{i:02x}", channel=6, rsn_enabled=True, timestamp=1700000000.0 + i))
            if evil is not None and evil.attack_type == AttackType.BEACON_SPOOF:
                inv6_passed += 1
        # Benign rate (5 frames spaced across 2.5s) -> no alert; Burst rate (8 frames in 0.01s) -> alert
        for i in range(10):
            ts_base = 1700001000.0 + i * 10.0
            benign_ok = True
            for j in range(5):
                _, a = wmon.process_frame(WirelessFrameData("deauth", "", "aa:bb:cc:dd:ee:01", f"02:00:00:00:{i:02x}:01", timestamp=ts_base + j * 0.5))
                if a is not None:
                    benign_ok = False
            if benign_ok:
                inv6_passed += 1
            burst_alert = None
            for j in range(8):
                _, a = wmon.process_frame(WirelessFrameData("deauth", "", "aa:bb:cc:dd:ee:01", f"02:00:00:00:{i:02x}:02", timestamp=ts_base + 5.0 + j * 0.001))
                if a is not None:
                    burst_alert = a
            if burst_alert is not None and burst_alert.attack_type == AttackType.DEAUTH_FLOOD:
                inv6_passed += 1
        results.append(InvariantCheckResult("INV-6", "802.11 Evil-Twin & Window Bound", inv6_trials, inv6_passed, inv6_passed == inv6_trials, "Evil-Twin BSSID conflicts and >5/s deauth bursts trigger; spaced <=5/s do not."))

        # INV-7: Radiotap Non-Management Frame Isolation
        inv7_trials = 20
        inv7_passed = 0
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_file = os.path.join(tmpdir, "mixed_rtap.pcap")
            with RadiotapPcapWriter(pcap_file) as writer:
                for i in range(10):
                    # Valid Radiotap header (8 bytes) + 802.11 Data frame (type=2 -> fc byte0 = 0x08)
                    writer.write_frame(b"\x00\x00\x08\x00\x00\x00\x00\x00" + b"\x08\x00\x00\x00" + b"\xff" * 20)
                    writer.write_frame(encode_radiotap_mgmt_frame(WirelessFrameData("beacon", f"SSID-{i}", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:01")))
            src = RadiotapPcapSource(pcap_file)
            decoded_cnt = 0
            while src.recv_wireless_frame() is not None:
                decoded_cnt += 1
            if decoded_cnt == 10 and src.decode_errors == 10:
                inv7_passed = inv7_trials
        results.append(InvariantCheckResult("INV-7", "Non-Mgmt Frame Isolation", inv7_trials, inv7_passed, inv7_passed == inv7_trials, "Non-management 802.11 frames increment decode_errors without halting PCAP stream."))

        # INV-8: Concurrent State-Machine Thread Safety
        inv8_trials = 4
        inv8_passed = 0
        shared_ing = PacketIngestor(
            arp_monitor=ArpMonitor(ArpDefenseConfig(), trusted_gateways={"10.10.0.1": "00:11:22:33:44:01"}),
            dns_validator=DnsValidator(DnsDefenseConfig()),
            mitigation_engine=MitigationEngine(interface="nsd-inv8"),
        )
        spoof_raw = encode_arp_frame(ArpPacketData(op=2, sender_ip="10.10.0.1", sender_mac="de:ad:be:ef:00:99", target_ip="10.10.0.50", target_mac="02:00:00:00:00:50"))

        def _thread_job(_: int) -> int:
            hits = 0
            for _ in range(100):
                if shared_ing.process_raw_frame(spoof_raw) is not None:
                    hits += 1
            return hits

        with ThreadPoolExecutor(max_workers=4) as pool:
            counts = list(pool.map(_thread_job, range(4)))
        for c in counts:
            if c == 100:
                inv8_passed += 1
        results.append(InvariantCheckResult("INV-8", "Concurrent Thread-Safety", inv8_trials, inv8_passed, inv8_passed == inv8_trials and len(shared_ing.mitigation_engine.mitigation_log) == 400, "RLock serialization preserves exact 400/400 alerts under 4 concurrent threads."))

        total_trials = sum(r.trials for r in results)
        passed_trials = sum(r.passed_trials for r in results)
        passed_invariants = sum(1 for r in results if r.passed)
        return InvariantAuditReport(
            total_invariants=len(results),
            passed_invariants=passed_invariants,
            total_trials=total_trials,
            passed_trials=passed_trials,
            results=results,
        )
