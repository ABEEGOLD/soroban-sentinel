//! Surge-aware inclusion fee lookup shared by `bump` and `estimate-gas`.

use std::time::Duration;

use sentinel_core::SorobanRpcClient;

/// Inclusion fee used when no percentile is requested or available.
pub const BASELINE_INCLUSION_FEE: u32 = 100;

/// Returns the requested `getFeeStats` percentile, never below the baseline.
/// Falls back to the baseline with a warning if the node cannot report it.
pub async fn resolve_inclusion_fee(rpc_url: &str, percentile: &str) -> u32 {
    let client = SorobanRpcClient::new_with_timeout(rpc_url, Duration::from_secs(10));
    match client.get_inclusion_fee(percentile).await {
        Ok(fee) => u32::try_from(fee)
            .unwrap_or(u32::MAX)
            .max(BASELINE_INCLUSION_FEE),
        Err(error) => {
            eprintln!(
                "Warning: getFeeStats is unavailable ({error}); \
                 using the base fee of {BASELINE_INCLUSION_FEE} stroops"
            );
            BASELINE_INCLUSION_FEE
        }
    }
}
