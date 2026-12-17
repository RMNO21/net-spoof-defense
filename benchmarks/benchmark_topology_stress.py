"""Stage 4 benchmark: dynamic multi-host topology stress & live RF capture summary."""

from __future__ import annotations

from pathlib import Path
import time

from net_spoof_defense.blue_engine.wireless_monitor import BeaconMonitor, RadiotapPcapSource
from net_spoof_defense.topology_sim import DynamicTopologySimulator


def main() -> None:
    print("=== Stage 4: Dynamic Network Topology Stress Benchmark ===")
    print(
        f"{'Hosts':>6} | {'Events':>7} | {'TPR':>7} | {'FPR':>7} | "
        f"{'Heal%':>7} | {'Mean TTD(us)':>12} | {'P95(us)':>9} | {'P99(us)':>9} | {'EPS':>10}"
    )
    print("-" * 96)

    for num_hosts in (8, 24, 64, 128):
        sim = DynamicTopologySimulator(num_hosts=num_hosts, seed=42)
        res = sim.run_stress(total_events=2000, attack_ratio=0.25, wire_encode=True)
        print(
            f"{res.num_hosts:6d} | {res.total_events:7d} | {res.tpr * 100:6.2f}% | "
            f"{res.fpr * 100:6.2f}% | {res.cache_recovery_rate * 100:6.2f}% | "
            f"{res.mean_ttd_us:12.2f} | {res.p95_ttd_us:9.2f} | {res.p99_ttd_us:9.2f} | "
            f"{res.throughput_eps:10.1f}"
        )

    pcap_path = Path(__file__).resolve().parent.parent / "data" / "live_rf_capture.pcap"
    if pcap_path.exists():
        t0 = time.perf_counter()
        src = RadiotapPcapSource(str(pcap_path))
        mon = BeaconMonitor()
        mgmt_frames = 0
        beacons = 0
        alerts = 0
        ssids = set()
        bssids = set()
        while True:
            frame = src.recv_wireless_frame()
            if frame is None:
                break
            mgmt_frames += 1
            if frame.frame_subtype == "beacon":
                beacons += 1
            if frame.ssid:
                ssids.add(frame.ssid)
            bssids.add(frame.bssid)
            _, alert = mon.process_frame(frame)
            if alert is not None:
                alerts += 1
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        print("\n=== Stage 3 Live Monitor-Mode RF Capture Validation ===")
        print(
            f"mgmt_frames={mgmt_frames}, non_mgmt_skipped={src.decode_errors}, "
            f"beacons={beacons}, unique_ssids={len(ssids)}, unique_bssids={len(bssids)}, "
            f"alerts={alerts}, elapsed_ms={elapsed_ms:.2f}"
        )


if __name__ == "__main__":
    main()
