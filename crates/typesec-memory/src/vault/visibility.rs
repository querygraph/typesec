//! Shared record-visibility rules for every vault read path.

use chrono::{DateTime, Utc};

use super::{RecalledMemory, RedactedHit};
use crate::label::Label;
use crate::record::StoredRecord;

/// Why a stored record cannot participate in an authorized read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordRejection {
    OutsideSpace,
    Quarantined,
    NotValid,
    RetentionExpired,
    PurposeDenied,
}

impl RecordRejection {
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::OutsideSpace => "outside target space",
            Self::Quarantined => "quarantined",
            Self::NotValid => "not valid at the requested time",
            Self::RetentionExpired => "retention expired",
            Self::PurposeDenied => "purpose is not allowed",
        }
    }
}

/// Immutable context used to re-check records returned by stores and indexes.
pub(crate) struct RecordVisibility<'a> {
    space_id: &'a str,
    purpose: Option<&'a str>,
    valid_at: DateTime<Utc>,
    retention_at: DateTime<Utc>,
    include_quarantined: bool,
}

impl<'a> RecordVisibility<'a> {
    pub(crate) fn new(
        space_id: &'a str,
        purpose: Option<&'a str>,
        valid_at: DateTime<Utc>,
        retention_at: DateTime<Utc>,
        include_quarantined: bool,
    ) -> Self {
        Self {
            space_id,
            purpose: purpose.filter(|value| !value.trim().is_empty()),
            valid_at,
            retention_at,
            include_quarantined,
        }
    }

    pub(crate) fn check(&self, record: &StoredRecord) -> Result<(), RecordRejection> {
        use crate::verified::{Verdict, verdict};
        let allowed = record.purposes.is_empty()
            || self
                .purpose
                .is_some_and(|p| record.purposes.iter().any(|a| a == p));
        match verdict(
            record.space_id == self.space_id,
            !record.quarantined || self.include_quarantined,
            record.is_valid_at(self.valid_at),
            record.is_expired_at(self.retention_at),
            allowed,
        ) {
            Verdict::Outside => Err(RecordRejection::OutsideSpace),
            Verdict::Quarantined => Err(RecordRejection::Quarantined),
            Verdict::Invalid => Err(RecordRejection::NotValid),
            Verdict::Expired => Err(RecordRejection::RetentionExpired),
            Verdict::Denied => Err(RecordRejection::PurposeDenied),
            Verdict::Visible => Ok(()),
        }
    }
}

/// Whether records above the ceiling are reported as redacted hits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AboveCeiling {
    /// Report them (id + label only). Safe only when the candidate set was
    /// chosen without looking at record content (space scans, explicit ids).
    Report,
    /// Drop them silently. Required whenever candidates were selected by
    /// content (text or entity filters, semantic ranking, graph
    /// neighborhoods): a redacted hit would otherwise answer "does this
    /// hidden record match X?", an oracle for its content.
    Suppress,
}

pub(super) fn split_visible(
    records: impl IntoIterator<Item = StoredRecord>,
    visibility: &RecordVisibility<'_>,
    ceiling: Label,
    limit: Option<usize>,
    above: AboveCeiling,
) -> (Vec<RecalledMemory>, Vec<RedactedHit>) {
    let mut hits = Vec::new();
    let mut redacted = Vec::new();
    use crate::verified::{Disclosure, disclosure};
    for (record, reveal) in records
        .into_iter()
        .filter(|record| visibility.check(record).is_ok())
        // Suppress before limiting so a hidden match cannot consume a slot.
        .filter_map(|record| {
            match disclosure(record.label <= ceiling, above == AboveCeiling::Report) {
                Disclosure::Suppress => None,
                Disclosure::Redact => Some((record, false)),
                Disclosure::Reveal => Some((record, true)),
            }
        })
        .take(limit.unwrap_or(usize::MAX))
    {
        if reveal {
            hits.push(RecalledMemory::from_record(&record));
        } else {
            redacted.push(RedactedHit::from_record(&record));
        }
    }
    (hits, redacted)
}
