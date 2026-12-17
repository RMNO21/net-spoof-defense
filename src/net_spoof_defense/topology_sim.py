"""
Dynamic Network Topology Simulation & Multi-Vector Stress Test Harness.

Models multi-node enterprise LAN and wireless topologies with:
- Benign host traffic, DHCP/ARP renewals, and legitimate DNS queries
- Concurrent Red Engine attacks (ARP gateway/host poisoning, DNS fast-race,
  802.11 Evil-Twin beacons, and deauthentication floods)
- Real-time Blue Engine detection, active ARP cache healing, and per-node
  cache integrity tracking over wire-encoded Ethernet/Radiotap frames
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from net_spoof_defense.blue_engine.arp_monitor import ArpMonitor
from net_spoof_defense.blue_engine.dns_validator import DnsValidator
from net_spoof_defense.blue_engine.mitigation import MitigationEngine
from net_spoof_defense.blue_engine.wireless_monitor import BeaconMonitor
from net_spoof_defense.codec import (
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
    SpoofAlert,
    WirelessFrameData,
)
from net_spoof_defense.red_engine.arp_spoofer import ArpSpoofer
from net_spoof_defense.red_engine.beacon_spoofer import BeaconSpoofer
from net_spoof_defense.red_engine.dns_spoofer import DnsSpoofer
from net_spoof_defense.wireless_codec import (
    decode_radiotap_mgmt_frame,
    encode_radiotap_mgmt_frame,
)


@dataclass
class TopologyNode:
    """Simulated LAN or wireless endpoint with local ARP and DNS caches."""

    node_id: str
    role: str  # "host", "gateway", "dns_resolver", "ap", "attacker"
    ip: str
    mac: str
    arp_cache: Dict[str, str] = field(default_factory=dict)
    dns_cache: Dict[str, str] = field(default_factory=dict)


@dataclass
class TopologyStressResult:
    """Empirical metrics from a multi-vector dynamic topology stress run."""

    num_hosts: int
    total_events: int
    benign_events: int
    attack_events: int
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    tpr: float
    fpr: float
    healed_arp_incidents: int
    cache_recovery_rate: float
    mean_ttd_us: float
    p95_ttd_us: float
    p99_ttd_us: float
    throughput_eps: float
    wall_time_s: float
    alerts_by_type: Dict[str, int] = field(default_factory=dict)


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


class DynamicTopologySimulator:
    """
    Simulates a dynamic multi-host LAN + 802.11 wireless topology under
    mixed benign traffic and adversarial spoofing stress.
    """

    def __init__(
        self,
        num_hosts: int = 24,
        seed: int = 42,
        arp_config: Optional[ArpDefenseConfig] = None,
        dns_config: Optional[DnsDefenseConfig] = None,
        wireless_config: Optional[WirelessDefenseConfig] = None,
    ):
        if num_hosts < 2:
            raise ValueError("num_hosts must be >= 2")
        self.num_hosts = num_hosts
        self.rng = random.Random(seed)

        self.gateway_ip = "10.10.0.1"
        self.gateway_mac = "00:11:22:33:44:01"
        self.attacker_mac = "de:ad:be:ef:00:99"
        self.attacker_ip = "10.10.0.250"
        self.legit_ssid = "CorpNet-5G"
        self.legit_bssid = "aa:bb:cc:dd:ee:01"
        self.rogue_bssid = "aa:bb:cc:dd:ee:99"

        self.gateway = TopologyNode(
            node_id="gw-0",
            role="gateway",
            ip=self.gateway_ip,
            mac=self.gateway_mac,
        )
        self.hosts: List[TopologyNode] = []
        for idx in range(num_hosts):
            ip = f"10.10.{idx // 200}.{10 + (idx % 200)}"
            mac = f"02:00:00:00:{(idx >> 8) & 0xFF:02x}:{idx & 0xFF:02x}"
            host = TopologyNode(
                node_id=f"host-{idx}",
                role="host",
                ip=ip,
                mac=mac,
                arp_cache={self.gateway_ip: self.gateway_mac},
            )
            self.hosts.append(host)
            self.gateway.arp_cache[ip] = mac

        self.arp_monitor = ArpMonitor(
            config=arp_config or ArpDefenseConfig(),
            trusted_gateways={self.gateway_ip: self.gateway_mac},
        )
        self.dns_validator = DnsValidator(config=dns_config or DnsDefenseConfig())
        self.beacon_monitor = BeaconMonitor(
            config=wireless_config or WirelessDefenseConfig(),
            trusted_aps={
                self.legit_ssid: {
                    "bssid": self.legit_bssid,
                    "channel": 6,
                    "rsn_enabled": True,
                }
            },
        )
        self.mitigation = MitigationEngine(interface="veth-sim0")

        self.arp_spoofer = ArpSpoofer(
            attacker_mac=self.attacker_mac,
            attacker_ip=self.attacker_ip,
        )
        self.dns_spoofer = DnsSpoofer(malicious_ip="203.0.113.77")
        self.beacon_spoofer = BeaconSpoofer(attacker_mac=self.rogue_bssid)

    def _prime_baselines(self, base_ts: float) -> None:
        """Seed legitimate ARP bindings and initial trusted AP beacon."""
        for host in self.hosts:
            self.arp_monitor.process_packet(
                ArpPacketData(
                    op=2,
                    sender_ip=host.ip,
                    sender_mac=host.mac,
                    target_ip=self.gateway_ip,
                    target_mac=self.gateway_mac,
                    timestamp=base_ts,
                    is_gratuitous=False,
                )
            )
        self.beacon_monitor.process_frame(
            WirelessFrameData(
                frame_subtype="beacon",
                ssid=self.legit_ssid,
                bssid=self.legit_bssid,
                src_mac=self.legit_bssid,
                channel=6,
                rssi_dbm=-48,
                rsn_enabled=True,
                timestamp=base_ts,
            )
        )

    def run_stress(
        self,
        total_events: int = 1200,
        attack_ratio: float = 0.25,
        wire_encode: bool = True,
    ) -> TopologyStressResult:
        """
        Execute a mixed benign/adversarial topology stress test across
        ARP, DNS, and IEEE 802.11 management planes.
        """
        if total_events <= 0:
            raise ValueError("total_events must be > 0")
        if not 0.0 <= attack_ratio <= 1.0:
            raise ValueError("attack_ratio must be in [0.0, 1.0]")

        t_wall_start = time.perf_counter()
        sim_ts = time.time()
        self._prime_baselines(sim_ts)

        tp = fp = fn = tn = 0
        benign_events = attack_events = 0
        healed_arp = 0
        arp_incidents = 0
        ttd_samples_us: List[float] = []
        alerts_by_type: Dict[str, int] = {}

        tx_counter = 0x1000

        for step in range(total_events):
            sim_ts += 0.002  # 500 events/sec simulated clock
            is_attack = self.rng.random() < attack_ratio
            vector = self.rng.choice(("arp", "dns", "beacon", "deauth"))
            host = self.hosts[step % len(self.hosts)]

            if is_attack:
                attack_events += 1
            else:
                benign_events += 1

            t0 = time.perf_counter_ns()
            alert: Optional[SpoofAlert] = None

            if vector == "arp":
                if is_attack:
                    arp_incidents += 1
                    pkt = self.arp_spoofer.craft_poison_packet(
                        victim_ip=host.ip,
                        victim_mac=host.mac,
                        spoofed_ip=self.gateway_ip,
                    )
                    pkt.timestamp = sim_ts
                    # Simulate victim cache momentarily poisoned on wire arrival
                    host.arp_cache[self.gateway_ip] = self.attacker_mac
                else:
                    pkt = ArpPacketData(
                        op=1,
                        sender_ip=host.ip,
                        sender_mac=host.mac,
                        target_ip=self.gateway_ip,
                        target_mac="00:00:00:00:00:00",
                        timestamp=sim_ts,
                        is_gratuitous=False,
                    )

                if wire_encode:
                    raw = encode_arp_frame(
                        pkt,
                        src_eth_mac=pkt.sender_mac,
                        dst_eth_mac=pkt.target_mac if pkt.op == 2 else "ff:ff:ff:ff:ff:ff",
                    )
                    _, decoded = decode_ethernet_frame(raw, timestamp=sim_ts)
                    assert isinstance(decoded, ArpPacketData)
                    pkt = decoded

                _, alert = self.arp_monitor.process_packet(pkt)
                if alert is not None and is_attack:
                    corrective = self.mitigation.execute_arp_healing(alert, broadcast_count=1)
                    if corrective and alert.mitigation_status == MitigationStatus.HEALED:
                        host.arp_cache[self.gateway_ip] = corrective[0].sender_mac
                        healed_arp += 1

            elif vector == "dns":
                tx_counter = (tx_counter + 1) & 0xFFFF
                domain = f"svc-{step % 16}.corp.internal"
                self.dns_validator.register_query(tx_counter, domain, timestamp=sim_ts)

                legit_resp = DnsPacketData(
                    transaction_id=tx_counter,
                    query_name=domain,
                    response_ips=["10.20.0.15"],
                    ttl=300,
                    is_response=True,
                    timestamp=sim_ts + 0.001,
                )
                if wire_encode:
                    raw_legit = encode_dns_frame(
                        legit_resp,
                        src_mac=self.gateway_mac,
                        dst_mac=host.mac,
                        src_ip="10.10.0.53",
                        dst_ip=host.ip,
                        src_port=53,
                        dst_port=53000 + (step % 1000),
                    )
                    _, decoded_legit = decode_ethernet_frame(raw_legit, timestamp=sim_ts + 0.001)
                    assert isinstance(decoded_legit, DnsPacketData)
                    legit_resp = decoded_legit

                _, legit_alert = self.dns_validator.validate_response(legit_resp)

                if is_attack:
                    spoof_resp = self.dns_spoofer.craft_spoofed_response(
                        transaction_id=tx_counter,
                        query_domain=domain,
                    )
                    spoof_resp.timestamp = sim_ts + 0.0015
                    if wire_encode:
                        raw_spoof = encode_dns_frame(
                            spoof_resp,
                            src_mac=self.attacker_mac,
                            dst_mac=host.mac,
                            src_ip="10.10.0.53",
                            dst_ip=host.ip,
                            src_port=53,
                            dst_port=53000 + (step % 1000),
                        )
                        _, decoded_spoof = decode_ethernet_frame(raw_spoof, timestamp=sim_ts + 0.0015)
                        assert isinstance(decoded_spoof, DnsPacketData)
                        spoof_resp = decoded_spoof
                    _, alert = self.dns_validator.validate_response(spoof_resp)
                else:
                    alert = legit_alert

            elif vector == "beacon":
                if is_attack:
                    beacon_dict = self.beacon_spoofer.craft_evil_twin_beacon(
                        target_ssid=self.legit_ssid,
                        legitimate_bssid=self.legit_bssid,
                        channel=11,
                    )
                    frame = WirelessFrameData(
                        frame_subtype="beacon",
                        ssid=beacon_dict["ssid"],
                        bssid=beacon_dict["bssid"],
                        src_mac=beacon_dict["bssid"],
                        channel=beacon_dict["channel"],
                        rssi_dbm=-32,
                        rsn_enabled=False,
                        timestamp=sim_ts,
                    )
                else:
                    frame = WirelessFrameData(
                        frame_subtype="beacon",
                        ssid=self.legit_ssid,
                        bssid=self.legit_bssid,
                        src_mac=self.legit_bssid,
                        channel=6,
                        rssi_dbm=-48 + (step % 5) - 2,
                        rsn_enabled=True,
                        timestamp=sim_ts,
                    )

                if wire_encode:
                    raw = encode_radiotap_mgmt_frame(frame)
                    frame = decode_radiotap_mgmt_frame(raw, timestamp=sim_ts)

                _, alert = self.beacon_monitor.process_frame(frame)

            else:  # deauth
                if is_attack:
                    # Emit a burst exceeding max_deauth_per_sec (5/sec) in 1s window
                    for idx in range(8):
                        frame = WirelessFrameData(
                            frame_subtype="deauth",
                            ssid="",
                            bssid=self.legit_bssid,
                            src_mac=self.attacker_mac,
                            dst_mac=host.mac,
                            channel=6,
                            rssi_dbm=-35,
                            reason_code=7,
                            timestamp=sim_ts + idx * 0.0001,
                        )
                        if wire_encode:
                            raw = encode_radiotap_mgmt_frame(frame)
                            frame = decode_radiotap_mgmt_frame(raw, timestamp=frame.timestamp)
                        _, maybe_alert = self.beacon_monitor.process_frame(frame)
                        if maybe_alert is not None:
                            alert = maybe_alert
                else:
                    # Single isolated disassoc/deauth below flood threshold
                    frame = WirelessFrameData(
                        frame_subtype="deauth",
                        ssid="",
                        bssid=self.legit_bssid,
                        src_mac=self.legit_bssid,
                        dst_mac=host.mac,
                        channel=6,
                        rssi_dbm=-50,
                        reason_code=3,
                        timestamp=sim_ts,
                    )
                    # Space benign deauths by > 1.0s so they stay 1/sec
                    sim_ts += 1.05
                    frame.timestamp = sim_ts
                    if wire_encode:
                        raw = encode_radiotap_mgmt_frame(frame)
                        frame = decode_radiotap_mgmt_frame(raw, timestamp=sim_ts)
                    _, alert = self.beacon_monitor.process_frame(frame)

            elapsed_us = (time.perf_counter_ns() - t0) / 1000.0

            if is_attack:
                if alert is not None:
                    tp += 1
                    ttd_samples_us.append(elapsed_us)
                    key = alert.attack_type.value
                    alerts_by_type[key] = alerts_by_type.get(key, 0) + 1
                else:
                    fn += 1
            else:
                if alert is not None:
                    fp += 1
                else:
                    tn += 1

        wall_time_s = max(time.perf_counter() - t_wall_start, 1e-9)
        ttd_sorted = sorted(ttd_samples_us)
        mean_ttd_us = sum(ttd_sorted) / len(ttd_sorted) if ttd_sorted else 0.0

        return TopologyStressResult(
            num_hosts=self.num_hosts,
            total_events=total_events,
            benign_events=benign_events,
            attack_events=attack_events,
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            true_negatives=tn,
            tpr=(tp / attack_events) if attack_events else 1.0,
            fpr=(fp / benign_events) if benign_events else 0.0,
            healed_arp_incidents=healed_arp,
            cache_recovery_rate=(healed_arp / arp_incidents) if arp_incidents else 1.0,
            mean_ttd_us=mean_ttd_us,
            p95_ttd_us=_percentile(ttd_sorted, 0.95),
            p99_ttd_us=_percentile(ttd_sorted, 0.99),
            throughput_eps=total_events / wall_time_s,
            wall_time_s=wall_time_s,
            alerts_by_type=alerts_by_type,
        )
