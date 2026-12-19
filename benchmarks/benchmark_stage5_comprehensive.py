#!/usr/bin/env python3
"""
Stage 5 Comprehensive Evaluation & Benchmark Runner:
  1. 20-trial quantile dispersion & 95% Student-t CIs
  2. ARP & 802.11 threshold / benign-churn ROC ablations
  3. VirtualWirePair (AF_UNIX SOCK_DGRAM) poison dwell & healing convergence
  4. DNS fast-race arrival-order matrix
  5. Multi-thread shared-RLock vs sharded contention scaling (w = 1..16)
  6. Automated property-based invariant verification (INV-1..INV-8)
"""

from __future__ import annotations

from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from net_spoof_defense.eval_suite import Stage5EvaluationSuite


def main() -> None:
    t0 = time.perf_counter()
    suite = Stage5EvaluationSuite(seed=20261219)

    print("=" * 98)
    print(" NetSpoof-Defense Stage 5: Comprehensive TTD, FPR & Poison Recovery Benchmarks")
    print("=" * 98)

    # 1. Quantile Dispersion
    dispersion = suite.run_quantile_dispersion(trials=20, samples_per_trial=250)
    print("\n[1] 20-Trial Quantile Dispersion & 95% Student-t Confidence Intervals (n=250/trial)")
    print(
        f"{'Pipeline':<27} | {'Mean(us)':>8} | {'95% CI (us)':>17} | "
        f"{'P50':>7} | {'IQR':>6} | {'P99':>7} | {'CV':>5} | {'P99/P50':>7} | {'Ops/s':>10}"
    )
    print("-" * 108)
    for r in dispersion:
        ci_str = f"[{r.ci95_low_us:.2f}, {r.ci95_high_us:.2f}]"
        print(
            f"{r.label:<27} | {r.mean_us:8.2f} | {ci_str:>17} | "
            f"{r.p50_us:7.2f} | {r.iqr_us:6.2f} | {r.p99_us:7.2f} | "
            f"{r.cv:5.3f} | {r.p99_p50_ratio:6.2f}x | {r.throughput_ops_s:10,.1f}"
        )

    # 2. ARP Threshold & Benign Churn Ablation
    arp_ablation = suite.run_arp_threshold_and_churn_ablation()
    print("\n[2] ARP Threshold & Benign-Churn Sensitivity Ablation (400 mixed events)")
    print(
        f"{'Parameter':<22} | {'Val':>5} | {'TP':>3} | {'FP':>3} | {'FN':>3} | "
        f"{'TPR':>7} | {'FPR':>7} | {'Prec':>7} | {'F1':>6} | {'TTD(us)':>8}"
    )
    print("-" * 88)
    for r in arp_ablation:
        print(
            f"{r.param_name:<22} | {r.param_value:5.2f} | {r.tp:3d} | {r.fp:3d} | {r.fn:3d} | "
            f"{r.tpr * 100:6.2f}% | {r.fpr * 100:6.2f}% | {r.precision * 100:6.2f}% | "
            f"{r.f1:6.3f} | {r.mean_ttd_us:8.2f}"
        )

    # 3. 802.11 Wireless Threshold & Deauth Ablation
    wifi_ablation = suite.run_wireless_signal_ablation()
    print("\n[3] IEEE 802.11 BeaconMonitor Threshold & Deauth Rate Ablation (300 mixed events)")
    print(
        f"{'Parameter':<22} | {'Val':>5} | {'TP':>3} | {'FP':>3} | {'FN':>3} | "
        f"{'TPR':>7} | {'FPR':>7} | {'Prec':>7} | {'F1':>6} | {'TTD(us)':>8}"
    )
    print("-" * 88)
    for r in wifi_ablation:
        print(
            f"{r.param_name:<22} | {r.param_value:5.2f} | {r.tp:3d} | {r.fp:3d} | {r.fn:3d} | "
            f"{r.tpr * 100:6.2f}% | {r.fpr * 100:6.2f}% | {r.precision * 100:6.2f}% | "
            f"{r.f1:6.3f} | {r.mean_ttd_us:8.2f}"
        )

    # 4. VirtualWirePair Poison Recovery
    recovery = suite.run_virtual_wire_poison_recovery()
    print("\n[4] VirtualWirePair (AF_UNIX SOCK_DGRAM) ARP Poison Recovery & Dwell Analysis")
    print(
        f"{'Atk PPS':>7} | {'Heal B':>6} | {'Det':>7} | {'HealTx':>6} | "
        f"{'TTD(us)':>8} | {'P99 TTD':>8} | {'TTH(us)':>8} | {'P99 TTH':>8} | {'CleanRatio':>10} | {'Final':>6}"
    )
    print("-" * 96)
    for r in recovery:
        det_str = f"{r.detected_frames}/{r.attack_frames}"
        print(
            f"{r.attacker_pps:7d} | {r.healing_burst:6d} | {det_str:>7} | {r.healing_frames_emitted:6d} | "
            f"{r.mean_ttd_us:8.2f} | {r.p99_ttd_us:8.2f} | {r.mean_tth_us:8.2f} | {r.p99_tth_us:8.2f} | "
            f"{r.clean_cache_ratio * 100:9.2f}% | {str(r.final_cache_clean):>6}"
        )

    # 5. DNS Race Matrix
    dns_matrix = suite.run_dns_race_matrix()
    print("\n[5] DNS Wire Fast-Race Arrival-Order Matrix (100 trials/cell)")
    print(
        f"{'Scenario':<14} | {'Burst':>5} | {'DetRate':>8} | "
        f"{'PreAlertPoison%':>15} | {'Mean TTD(us)':>12} | {'P99 TTD(us)':>11}"
    )
    print("-" * 78)
    for r in dns_matrix:
        print(
            f"{r.scenario:<14} | {r.spoof_burst:5d} | {r.detection_rate * 100:7.2f}% | "
            f"{r.poison_accepted_before_alert_rate * 100:14.2f}% | {r.mean_ttd_us:12.2f} | {r.p99_ttd_us:11.2f}"
        )

    # 6. Multi-Thread Contention Sweep
    contention = suite.run_thread_contention_sweep()
    print("\n[6] Multi-Thread Ingestion Scaling: Shared RLock vs Sharded (4,000 Ethernet Frames)")
    print(
        f"{'Mode':<12} | {'Workers':>7} | {'Wall(ms)':>9} | {'Throughput(fps)':>15} | "
        f"{'P50(us)':>8} | {'P99(us)':>8} | {'P99/P50':>7} | {'Alerts':>6}"
    )
    print("-" * 88)
    for r in contention:
        print(
            f"{r.mode:<12} | {r.workers:7d} | {r.wall_time_s * 1000:9.2f} | {r.throughput_fps:15,.1f} | "
            f"{r.p50_us:8.2f} | {r.p99_us:8.2f} | {r.p99_p50_ratio:6.2f}x | {r.alerts_triggered:6d}"
        )

    # 7. Automated Property-Based Invariant Verification
    audit = suite.run_invariant_audit()
    print(
        f"\n[7] Property-Based Automated Invariant Verification: "
        f"{audit.passed_invariants}/{audit.total_invariants} invariants passed "
        f"({audit.passed_trials}/{audit.total_trials} trials)"
    )
    for inv in audit.results:
        status = "PASS" if inv.passed else "FAIL"
        print(f"  [{status}] {inv.invariant_id} ({inv.name}): {inv.passed_trials}/{inv.trials} trials - {inv.detail}")

    out_path = Path(__file__).resolve().parent.parent / "data" / "stage5_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "dispersion": [asdict(x) for x in dispersion],
        "arp_ablation": [asdict(x) for x in arp_ablation],
        "wireless_ablation": [asdict(x) for x in wifi_ablation],
        "poison_recovery": [asdict(x) for x in recovery],
        "dns_race_matrix": [asdict(x) for x in dns_matrix],
        "thread_contention": [asdict(x) for x in contention],
        "invariant_audit": asdict(audit),
        "total_benchmark_wall_s": round(time.perf_counter() - t0, 3),
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nSaved verified JSON telemetry to {out_path} ({time.perf_counter() - t0:.2f}s total).")


if __name__ == "__main__":
    main()
