//! Property-based invariant suite for TTL decay math, the envelope packer,
//! and the budget-constrained extension planner (issue #302).
//!
//! Adaptation notes (actual APIs at the time of writing):
//! - There is no `domain/fee_optimizer.rs` module. The fee/budget selection
//!   logic is `domain::planner::plan_extension_with_cost`, which greedily
//!   selects entries in urgency order under `max_budget_stroops` (and an
//!   optional `max_entries` cap), deferring entries that do not fit and
//!   continuing to cheaper later entries. The invariants below are stated
//!   against that algorithm's true semantics.
//! - TTL risk classification lives in `domain::risk::evaluate_risk`, composed
//!   here with `domain::ttl::calculate_remaining_ledgers` exactly as callers
//!   do. `RiskLevel`'s derived `Ord` is `Ok < Warn < Critical < Archived`
//!   (declaration order), the reverse of the health ordering in the issue
//!   (`Archived < Critical < Warn < Ok`), so this suite ranks levels
//!   explicitly instead of relying on the derived ordering.
//! - A negative budget is not a valid budget for the planner: every entry is
//!   deferred and the total is 0, which is greater than the negative budget.
//!   The "total fee never exceeds budget" invariant is therefore quantified
//!   over non-negative budgets (the negative case is pinned separately).
//! - `pack_extension_batches` returns no batches at all for
//!   `max_envelope_bytes == 0`, so entry preservation is quantified over
//!   positive ceilings (the zero case is pinned separately). For a positive
//!   ceiling, a batch may exceed it only as a singleton whose single entry
//!   does not fit; when every single entry fits, every batch respects it.

use std::collections::HashMap;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use sentinel_core::domain::{
    calculate_batch_envelope_size, calculate_remaining_ledgers, estimate_horizon_days,
    evaluate_risk, pack_extension_batches, plan_extension_with_cost, DeferralReason, Durability,
    EntryType, ExtensionPlanRequest, RiskLevel, StorageEntry, ThresholdConfig,
    BASE_ENVELOPE_OVERHEAD_BYTES,
};
use sentinel_core::usecases::scan::StorageEntryReport;

/// Deterministic configuration: fixed seed and case count, and no on-disk
/// failure persistence, so CI runs are reproducible.
fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        rng_seed: RngSeed::Fixed(0x0000_0302_2026_1219),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Health rank from the issue: `Archived < Critical < Warn < Ok`.
fn health_rank(level: RiskLevel) -> u8 {
    match level {
        RiskLevel::Archived => 0,
        RiskLevel::Critical => 1,
        RiskLevel::Warn => 2,
        RiskLevel::Ok => 3,
    }
}

/// Urgency rank: lower is more urgent (`Archived` first, `Ok` last).
fn urgency_rank(level: RiskLevel) -> u8 {
    match level {
        RiskLevel::Archived => 0,
        RiskLevel::Critical => 1,
        RiskLevel::Warn => 2,
        RiskLevel::Ok => 3,
    }
}

fn classify(live_until: u32, latest_ledger: u32, thresholds: &ThresholdConfig) -> RiskLevel {
    evaluate_risk(
        calculate_remaining_ledgers(live_until, latest_ledger),
        thresholds,
    )
}

/// Valid threshold configs: `0 < critical < warning`, spanning the full u32
/// range so overflow-adjacent values are exercised.
fn valid_thresholds() -> impl Strategy<Value = ThresholdConfig> {
    (1u32..u32::MAX)
        .prop_flat_map(|critical| (Just(critical), (critical + 1)..=u32::MAX))
        .prop_map(|(critical, warning)| ThresholdConfig::new(warning, critical))
}

/// Ledger numbers biased toward realistic magnitudes but including the full
/// u32 range (and 0, the archived/uninitialized sentinel).
fn ledger_number() -> impl Strategy<Value = u32> {
    prop_oneof![
        3 => 0u32..=2_000_000,
        1 => any::<u32>(),
    ]
}

proptest! {
    #![proptest_config(config())]

    /// Monotonic TTL risk classification: for a fixed latest ledger and valid
    /// thresholds, a later `live_until` never classifies as less healthy
    /// (`Archived < Critical < Warn < Ok`), with no panics or overflows over
    /// arbitrary ledger numbers. The remaining-ledger math and horizon
    /// estimate are pinned to their exact/monotonic semantics along the way.
    #[test]
    fn ttl_risk_classification_is_monotonic_in_live_until(
        live_until_a in ledger_number(),
        live_until_b in ledger_number(),
        latest_ledger in ledger_number(),
        thresholds in valid_thresholds(),
    ) {
        prop_assert!(thresholds.validate().is_ok());
        let (earlier, later) = if live_until_a <= live_until_b {
            (live_until_a, live_until_b)
        } else {
            (live_until_b, live_until_a)
        };

        let earlier_level = classify(earlier, latest_ledger, &thresholds);
        let later_level = classify(later, latest_ledger, &thresholds);
        prop_assert!(
            health_rank(earlier_level) <= health_rank(later_level),
            "live_until {earlier} -> {earlier_level:?} but {later} -> {later_level:?} \
             at latest {latest_ledger} with {thresholds:?}"
        );

        // Exact remaining-ledger semantics (0 is the archived sentinel).
        for live_until in [earlier, later] {
            let remaining = calculate_remaining_ledgers(live_until, latest_ledger);
            let expected = if live_until == 0 {
                0
            } else {
                i64::from(live_until) - i64::from(latest_ledger)
            };
            prop_assert_eq!(remaining, expected);

            // Classification oracle from the documented rules.
            let expected_level = if remaining <= 0 {
                RiskLevel::Archived
            } else if remaining < i64::from(thresholds.critical_ledgers) {
                RiskLevel::Critical
            } else if remaining < i64::from(thresholds.warning_ledgers) {
                RiskLevel::Warn
            } else {
                RiskLevel::Ok
            };
            prop_assert_eq!(
                classify(live_until, latest_ledger, &thresholds),
                expected_level
            );
        }

        // Horizon estimate: finite, non-negative, and monotonic in live_until.
        let earlier_days = estimate_horizon_days(earlier, latest_ledger);
        let later_days = estimate_horizon_days(later, latest_ledger);
        prop_assert!(earlier_days.is_finite() && earlier_days >= 0.0);
        prop_assert!(later_days.is_finite() && later_days >= earlier_days);
    }

    /// The dual monotonicity: for a fixed `live_until`, a later latest ledger
    /// never classifies as healthier.
    #[test]
    fn ttl_risk_classification_is_antitone_in_latest_ledger(
        live_until in ledger_number(),
        latest_a in ledger_number(),
        latest_b in ledger_number(),
        thresholds in valid_thresholds(),
    ) {
        let (earlier_latest, later_latest) = if latest_a <= latest_b {
            (latest_a, latest_b)
        } else {
            (latest_b, latest_a)
        };
        let earlier_level = classify(live_until, earlier_latest, &thresholds);
        let later_level = classify(live_until, later_latest, &thresholds);
        prop_assert!(
            health_rank(earlier_level) >= health_rank(later_level),
            "latest {earlier_latest} -> {earlier_level:?} but {later_latest} -> {later_level:?} \
             for live_until {live_until} with {thresholds:?}"
        );
    }
}

fn packer_entry(index: usize, byte_size: usize) -> StorageEntry {
    // The hyphen keeps the identifier from decoding as base64 XDR, so the
    // footprint estimate is exactly `byte_size` (or the default when 0).
    StorageEntry::new(
        format!("entry-{index}"),
        EntryType::PersistentData,
        Durability::Persistent,
        byte_size,
        1_000_000,
        900_000,
    )
}

fn sorted_keys<'a>(keys: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut keys: Vec<&str> = keys.collect();
    keys.sort_unstable();
    keys
}

proptest! {
    #![proptest_config(config())]

    /// When every single entry fits under the ceiling, every non-empty batch
    /// respects `max_envelope_bytes`, and all input entries are preserved
    /// without loss or duplication.
    #[test]
    fn packer_respects_ceiling_and_preserves_entries_when_singles_fit(
        (capacity, sizes) in (1usize..=2_048).prop_flat_map(|capacity| {
            (
                Just(capacity),
                prop::collection::vec(1usize..=capacity, 0..=48),
            )
        }),
    ) {
        let max_envelope_bytes = BASE_ENVELOPE_OVERHEAD_BYTES + capacity;
        let entries: Vec<StorageEntry> = sizes
            .iter()
            .enumerate()
            .map(|(index, &size)| packer_entry(index, size))
            .collect();

        let batches = pack_extension_batches(&entries, max_envelope_bytes);

        for batch in &batches {
            prop_assert!(!batch.is_empty());
            prop_assert!(
                calculate_batch_envelope_size(batch) <= max_envelope_bytes,
                "batch of {} entries is {} bytes, ceiling {max_envelope_bytes}",
                batch.len(),
                calculate_batch_envelope_size(batch)
            );
        }
        prop_assert_eq!(
            sorted_keys(batches.iter().flatten().map(StorageEntry::key_identifier)),
            sorted_keys(entries.iter().map(StorageEntry::key_identifier))
        );

        // Packing is deterministic.
        let repacked = pack_extension_batches(&entries, max_envelope_bytes);
        let batch_keys = |batches: &[Vec<StorageEntry>]| {
            batches
                .iter()
                .map(|batch| {
                    batch
                        .iter()
                        .map(|entry| entry.key_identifier().to_owned())
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        prop_assert_eq!(batch_keys(&batches), batch_keys(&repacked));
    }

    /// For an arbitrary positive ceiling (including entries too large to fit
    /// alone, and zero `byte_size` falling back to the default footprint),
    /// entries are still preserved exactly, and any batch over the ceiling
    /// is a singleton whose single entry does not fit.
    #[test]
    fn packer_preserves_entries_for_any_positive_ceiling(
        sizes in prop::collection::vec(0usize..=4_096, 0..=48),
        max_envelope_bytes in 1usize..=8_192,
    ) {
        let entries: Vec<StorageEntry> = sizes
            .iter()
            .enumerate()
            .map(|(index, &size)| packer_entry(index, size))
            .collect();

        let batches = pack_extension_batches(&entries, max_envelope_bytes);

        prop_assert_eq!(
            sorted_keys(batches.iter().flatten().map(StorageEntry::key_identifier)),
            sorted_keys(entries.iter().map(StorageEntry::key_identifier))
        );
        for batch in &batches {
            prop_assert!(!batch.is_empty());
            if calculate_batch_envelope_size(batch) > max_envelope_bytes {
                prop_assert_eq!(
                    batch.len(),
                    1,
                    "over-ceiling batch must be a singleton oversized entry"
                );
            }
        }
    }
}

const STATUS_BY_INDEX: [RiskLevel; 4] = [
    RiskLevel::Archived,
    RiskLevel::Critical,
    RiskLevel::Warn,
    RiskLevel::Ok,
];

proptest! {
    #![proptest_config(config())]

    /// Fee/budget selection invariants for `plan_extension_with_cost`:
    /// the total selected fee never exceeds a non-negative budget, selected
    /// and deferred entries partition the input, and a higher-urgency entry
    /// is never dropped in favour of a lower-urgency entry of equal or
    /// higher cost (the greedy planner only skips an entry that does not
    /// fit, so anything selected afterwards must be strictly cheaper; an
    /// entry deferred by the `max_entries` cap is followed by no selections
    /// at all, and anything selected before it is at least as urgent).
    #[test]
    fn planner_never_exceeds_budget_or_drops_urgent_for_costlier_relaxed(
        items in prop::collection::vec(
            (0usize..4, -1_000i64..=100_000, -1_000i64..=200_000),
            0..=32,
        ),
        budget in 0i64..=500_000,
        max_entries in prop::option::of(0usize..=32),
    ) {
        let entries: Vec<StorageEntryReport> = items
            .iter()
            .enumerate()
            .map(|(index, &(status_index, _cost, remaining))| {
                StorageEntryReport::new(
                    format!("entry-{index}"),
                    EntryType::PersistentData,
                    Durability::Persistent,
                    100,
                    1_000_000,
                    remaining,
                    0.0,
                    0.0,
                    STATUS_BY_INDEX[status_index],
                )
            })
            .collect();
        let costs: HashMap<String, i64> = items
            .iter()
            .enumerate()
            .map(|(index, &(_status, cost, _remaining))| (format!("entry-{index}"), cost))
            .collect();

        let mut request = ExtensionPlanRequest::new(entries, 50_000)
            .with_max_budget_stroops(budget);
        if let Some(cap) = max_entries {
            request = request.with_max_entries(cap);
        }
        let plan = plan_extension_with_cost(&request, |entry, _target| {
            costs[entry.key_identifier.as_str()]
        });

        // Total fee respects the budget and is the sum of selected fees
        // (negative estimates are clamped to zero by the planner).
        prop_assert!(plan.total_cost_stroops <= budget);
        prop_assert!(plan.total_cost_stroops >= 0);
        let selected_sum: i64 = plan
            .selected
            .iter()
            .map(|entry| entry.estimated_cost_stroops)
            .sum();
        prop_assert_eq!(plan.total_cost_stroops, selected_sum);
        prop_assert_eq!(plan.remaining_budget_stroops, Some(budget - selected_sum));
        for entry in plan.selected.iter().map(|e| e.estimated_cost_stroops)
            .chain(plan.deferred.iter().map(|e| e.estimated_cost_stroops))
        {
            prop_assert!(entry >= 0);
        }
        if let Some(cap) = max_entries {
            prop_assert!(plan.selected.len() <= cap);
        }

        // Selected and deferred partition the input exactly.
        let mut planned_keys: Vec<&str> = plan
            .selected
            .iter()
            .map(|entry| entry.key_identifier.as_str())
            .chain(
                plan.deferred
                    .iter()
                    .map(|entry| entry.key_identifier.as_str()),
            )
            .collect();
        planned_keys.sort_unstable();
        let mut input_keys: Vec<String> =
            (0..items.len()).map(|index| format!("entry-{index}")).collect();
        input_keys.sort_unstable();
        prop_assert_eq!(
            planned_keys,
            input_keys.iter().map(String::as_str).collect::<Vec<_>>()
        );

        // Urgency invariant: no deferred entry is more urgent than a
        // selected entry whose cost is equal or higher.
        for deferred in &plan.deferred {
            prop_assert!(matches!(
                deferred.reason,
                DeferralReason::BudgetExceeded | DeferralReason::MaxEntriesExceeded
            ));
            for selected in &plan.selected {
                if urgency_rank(deferred.status) < urgency_rank(selected.status) {
                    prop_assert!(
                        selected.estimated_cost_stroops < deferred.estimated_cost_stroops,
                        "deferred {:?} {} ({} stroops) but selected {:?} {} ({} stroops) \
                         under budget {budget}",
                        deferred.status,
                        deferred.key_identifier,
                        deferred.estimated_cost_stroops,
                        selected.status,
                        selected.key_identifier,
                        selected.estimated_cost_stroops,
                    );
                }
            }
        }
    }
}

/// Pinned edge semantics the properties above are quantified around.
#[test]
fn pinned_edge_semantics() {
    // A zero envelope ceiling packs nothing at all.
    let entries = vec![packer_entry(0, 10)];
    assert!(pack_extension_batches(&entries, 0).is_empty());

    // A negative budget defers everything; the (zero) total is not bounded
    // by the negative budget, which is why the property uses budget >= 0.
    let report = StorageEntryReport::new(
        "entry-0",
        EntryType::PersistentData,
        Durability::Persistent,
        100,
        1_000_000,
        10,
        0.0,
        0.0,
        RiskLevel::Critical,
    );
    let request = ExtensionPlanRequest::new(vec![report], 50_000).with_max_budget_stroops(-1);
    let plan = plan_extension_with_cost(&request, |_entry, _target| 0);
    assert!(plan.selected.is_empty());
    assert_eq!(plan.deferred.len(), 1);
    assert_eq!(plan.total_cost_stroops, 0);
}
