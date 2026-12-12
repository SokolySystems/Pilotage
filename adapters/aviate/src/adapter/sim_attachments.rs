//! Build-variant seam for the simulation-truth oracle attachment: a
//! simulation build holds a live shared-memory truth-oracle handle; a
//! flight build holds an uninhabited type so the field is structurally
//! `None`.

/// The simulation-truth oracle handle in a simulation build.
#[cfg(feature = "sim")]
pub(super) type TruthOracle = super::shm_sampling::ShmSource;
/// A flight build has no simulator to borrow truth from.
#[cfg(not(feature = "sim"))]
pub(super) type TruthOracle = std::convert::Infallible;

impl super::AviateAdapter {
    /// The typed fault that has fail-closed the simulation-truth source,
    /// if any. A faulted source publishes no telemetry and does not
    /// re-attach. Only the shared-memory truth source carries a
    /// fail-closed fault state; the MAVLink estimate link reports `None`
    /// here.
    #[must_use]
    pub fn shm_fault(&self) -> Option<&super::AviateAdapterError> {
        #[cfg(feature = "sim")]
        {
            self.truth.as_ref().and_then(|source| source.fault())
        }
        #[cfg(not(feature = "sim"))]
        {
            None
        }
    }

    /// The truth oracle's sample for this tick, `None` in a flight build
    /// (the oracle type is uninhabited there).
    pub(super) fn take_truth_sample(&mut self) -> Option<pilotage_adapter_api::SimTruthSample> {
        #[cfg(feature = "sim")]
        {
            self.truth.as_mut().and_then(|source| source.truth_sample())
        }
        #[cfg(not(feature = "sim"))]
        {
            self.truth
                .as_ref()
                .map(|never| -> pilotage_adapter_api::SimTruthSample { match **never {} })
        }
    }

    /// The truth oracle's session tick in nanoseconds, `None` when no
    /// oracle is bound.
    pub(super) fn truth_tick_ns(&self) -> Option<u64> {
        #[cfg(feature = "sim")]
        {
            self.truth.as_ref().map(|source| source.tick())
        }
        #[cfg(not(feature = "sim"))]
        {
            self.truth.as_ref().map(|never| -> u64 { match **never {} })
        }
    }
}
