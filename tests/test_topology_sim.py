"""Unit tests for Stage 4 Dynamic Network Topology Simulation & Stress Harness."""

from pathlib import Path
import pytest

from net_spoof_defense.blue_engine.wireless_monitor import BeaconMonitor, RadiotapPcapSource
from net_spoof_defense.models import AttackType
from net_spoof_defense.topology_sim import DynamicTopologySimulator


def test_dynamic_topology_multi_vector_stress_and_cache_healing():
    sim = DynamicTopologySimulator(num_hosts=16, seed=1337)
    res = sim.run_stress(total_events=400, attack_ratio=0.25, wire_encode=True)

    assert res.total_events == 400
    assert res.attack_events > 0
    assert res.benign_events > 0
    assert res.tpr == pytest.approx(1.0)
    assert res.fpr == pytest.approx(0.0)
    assert res.cache_recovery_rate == pytest.approx(1.0)
    assert res.false_negatives == 0
    assert res.false_positives == 0

    for attack_type in (
        AttackType.ARP_POISON.value,
        AttackType.DNS_SPOOF.value,
        AttackType.BEACON_SPOOF.value,
        AttackType.DEAUTH_FLOOD.value,
    ):
        assert res.alerts_by_type.get(attack_type, 0) > 0

    for host in sim.hosts:
        assert host.arp_cache[sim.gateway_ip] == sim.gateway_mac


def test_dynamic_topology_invalid_parameters():
    with pytest.raises(ValueError):
        DynamicTopologySimulator(num_hosts=1)

    sim = DynamicTopologySimulator(num_hosts=4)
    with pytest.raises(ValueError):
        sim.run_stress(total_events=0)
    with pytest.raises(ValueError):
        sim.run_stress(total_events=10, attack_ratio=1.5)


def test_live_rf_capture_if_present():
    pcap_path = Path(__file__).resolve().parent.parent / "data" / "live_rf_capture.pcap"
    if not pcap_path.exists():
        pytest.skip("Optional local live_rf_capture.pcap not present")

    src = RadiotapPcapSource(str(pcap_path))
    mon = BeaconMonitor()
    mgmt_frames = 0
    while True:
        frame = src.recv_wireless_frame()
        if frame is None:
            break
        mgmt_frames += 1
        mon.process_frame(frame)

    assert mgmt_frames > 0
