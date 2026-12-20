//! Shared dynamic ledger velocity estimation for CLI commands.

use sentinel_core::domain::consensus_velocity::{
    ConsensusRoundSample, ConsensusVelocityEstimator, DEFAULT_SAMPLE_SIZE,
    FALLBACK_VELOCITY_SECONDS,
};
use sentinel_core::{LedgerCloseSample, LedgerReader, SorobanRpcClient};

/// Where the estimated ledger close interval came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VelocitySource {
    /// Measured from recent ledger close timestamps returned by `getLedgers`.
    Dynamic,
    /// Default ledger close interval used when history is unavailable.
    Fallback,
}

impl VelocitySource {
    /// Stable string label for text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dynamic => "dynamic",
            Self::Fallback => "fallback",
        }
    }
}

/// Estimated ledger close interval plus a diagnostic note when a fallback was used.
#[derive(Debug, Clone)]
pub struct VelocityEstimate {
    pub seconds_per_ledger: f64,
    pub source: VelocitySource,
    pub note: Option<String>,
}

impl VelocityEstimate {
    /// Builds a fallback estimate with a diagnostic note.
    pub fn fallback(note: impl Into<String>) -> Self {
        Self {
            seconds_per_ledger: FALLBACK_VELOCITY_SECONDS,
            source: VelocitySource::Fallback,
            note: Some(note.into()),
        }
    }
}

/// Estimates ledger close velocity from recent ledger timestamps, falling back to 5.0s.
pub async fn estimate_ledger_velocity(
    client: &SorobanRpcClient,
    latest_ledger: u32,
) -> VelocityEstimate {
    let samples = match client
        .get_ledger_close_samples(latest_ledger, DEFAULT_SAMPLE_SIZE as u32)
        .await
    {
        Ok(Some(samples)) if samples.len() >= 2 => samples,
        Ok(_) => return VelocityEstimate::fallback(
            "getLedgers returned empty or MethodNotFound; falling back to default 5.0s ledger time",
        ),
        Err(error) => {
            return VelocityEstimate::fallback(format!(
                "getLedgers query failed ({error}); falling back to default 5.0s ledger time"
            ))
        }
    };

    let round_samples = samples
        .iter()
        .map(
            |LedgerCloseSample {
                 sequence,
                 close_time,
             }| { ConsensusRoundSample::new(*sequence, *close_time) },
        )
        .collect::<Vec<_>>();
    let seconds_per_ledger = ConsensusVelocityEstimator::default().estimate(&round_samples);
    if (seconds_per_ledger - FALLBACK_VELOCITY_SECONDS).abs() < f64::EPSILON {
        VelocityEstimate::fallback(
            "getLedgers samples had no usable consensus intervals; falling back to default 5.0s ledger time",
        )
    } else {
        VelocityEstimate {
            seconds_per_ledger,
            source: VelocitySource::Dynamic,
            note: None,
        }
    }
}
