"""Unit tests for Stage 5 Comprehensive Evaluation & Benchmark Suite."""

from dataclasses import asdict
import pytest

from net_spoof_defense.eval_suite import Stage5EvaluationSuite


def test_stage5_quantile_dispersion_and_invariants():
    suite = Stage5EvaluationSuite(seed=42)
    dispersion = suite.run_quantile_dispersion(trials=3, samples_per_trial=25)
    assert len(dispersion) == 6
    for row in dispersion:
        assert row.trials == 3
        assert row.samples_per_trial == 25
        assert row.mean_us > 0.0
        assert row.ci95_low_us <= row.mean_us <= row.ci95_high_us
        assert row.p25_us <= row.p50_us <= row.p75_us <= row.p95_us <= row.p99_us
        assert row.iqr_us >= 0.0
        assert row.throughput_ops_s > 0.0

    audit = suite.run_invariant_audit()
    assert audit.total_invariants == 8
    assert audit.passed_invariants == 8
    assert audit.total_trials == audit.passed_trials
    assert audit.total_trials > 300


def test_stage5_threshold_ablations_and_dns_matrix():
    suite = Stage5EvaluationSuite(seed=42)
    arp_ablation = suite.run_arp_threshold_and_churn_ablation(
        thresholds=(0.30, 0.75, 0.95),
        max_rates=(1.0, 3.0),
    )
    assert len(arp_ablation) == 5
    # Verify default threshold 0.75 avoids dynamic DHCP false positives compared to 0.30
    row_030 = next(r for r in arp_ablation if r.param_name == "anomaly_threshold" and r.param_value == pytest.approx(0.30))
    row_075 = next(r for r in arp_ablation if r.param_name == "anomaly_threshold" and r.param_value == pytest.approx(0.75))
    assert row_030.fpr > row_075.fpr
    assert row_075.fpr == pytest.approx(0.0)
    assert row_075.tpr >= 0.70

    wifi_ablation = suite.run_wireless_signal_ablation(
        thresholds=(0.35, 0.70, 0.95),
        deauth_limits=(2.0, 5.0),
    )
    assert len(wifi_ablation) == 5
    wifi_070 = next(r for r in wifi_ablation if r.param_name == "anomaly_threshold" and r.param_value == pytest.approx(0.70))
    assert wifi_070.tpr == pytest.approx(1.0)
    assert wifi_070.fpr == pytest.approx(0.0)

    dns_matrix = suite.run_dns_race_matrix(burst_multipliers=(1, 4), trials=20)
    assert len(dns_matrix) == 6
    for point in dns_matrix:
        assert point.detection_rate == pytest.approx(1.0)
        if point.scenario == "forged_first":
            assert point.poison_accepted_before_alert_rate == pytest.approx(1.0)
        else:
            assert point.poison_accepted_before_alert_rate == pytest.approx(0.0)


def test_stage5_poison_recovery_and_thread_contention():
    suite = Stage5EvaluationSuite(seed=42)
    recovery = suite.run_virtual_wire_poison_recovery(
        attacker_pps_list=(100,),
        healing_bursts=(1, 3),
        attack_frames=30,
    )
    assert len(recovery) == 2
    assert recovery[0].detected_frames == 30
    assert recovery[0].final_cache_clean is True
    assert recovery[1].clean_cache_ratio > recovery[0].clean_cache_ratio
    assert recovery[1].healing_frames_emitted == 90

    contention = suite.run_thread_contention_sweep(worker_counts=(1, 2), total_frames=200)
    assert len(contention) == 4
    for pt in contention:
        assert pt.alerts_triggered == 50
        assert pt.throughput_fps > 0.0
        assert asdict(pt)["workers"] in (1, 2)
