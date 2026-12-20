//! Authority class vocabulary shared between protocol capability tokens and
//! the authority engine (ADR-0006, ADR-0010).

use serde::{Deserialize, Serialize};

/// The authority class an actor exercises for privileged operations
/// (ADR-0006, ADR-0010).
///
/// Authority class gates which principals may revoke or emergency-override a
/// scope. Ordering reflects privilege progression for policy comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityClass {
    /// A peer operator exercising ordinary control authority.
    Operator,
    /// A supervisor or instructor exercising elevated authority.
    Supervisor,
    /// An administrator exercising the highest routine authority.
    Administrator,
    /// An automation agent acting on a policy's behalf.
    Automation,
}

impl AuthorityClass {
    /// Stable lowercase wire label used in audit records and digests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Supervisor => "supervisor",
            Self::Administrator => "administrator",
            Self::Automation => "automation",
        }
    }

    /// Returns whether this class holds at least the routine human privilege
    /// level of `required`.
    ///
    /// Automation never satisfies a human supervisor or administrator
    /// requirement by default.
    #[must_use]
    pub const fn satisfies_human_min(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Administrator, _)
                | (Self::Supervisor, Self::Operator | Self::Supervisor)
                | (Self::Operator, Self::Operator)
                | (Self::Automation, Self::Automation)
        )
    }
}
