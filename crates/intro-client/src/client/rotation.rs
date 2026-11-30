//! Handle rotation on the wallet side: finding every handle a restored
//! wallet used. SPEC § 22.

use std::collections::BTreeSet;

use intro_core::recovery::FirstContactDb;
use intro_core::rotation::{has_first_contact, HandleScan};
use intro_core::wire::ErrorCode;
use intro_core::{IntroKeys, SeedError};

use super::{Client, ClientError};

/// A handle found used during a restore, with what operators report for it.
pub struct UsedHandle {
    /// The handle's keys.
    pub keys: IntroKeys,
    /// The union of indices operators report as served (v0 and split mode).
    pub served: BTreeSet<u32>,
    /// The highest `next_index` any operator reports.
    pub high_water: u32,
    /// Operators that could not be asked.
    pub unreachable: usize,
}

impl Client {
    /// Split-mode counterpart of [`Client::served_everywhere`]: the union
    /// of indices served in split mode, and the highest `next_index`.
    /// SPEC § 20, § 22.
    pub async fn split_served_everywhere(
        &self,
        keys: &IntroKeys,
        now_hours: u32,
    ) -> (BTreeSet<u32>, u32, Vec<([u8; 32], ClientError)>) {
        let mut served = BTreeSet::new();
        let mut hw = 0;
        let mut failed = Vec::new();
        for op in self.operators.entries() {
            match self.split_status(keys, op, now_hours).await {
                Ok(s) => {
                    served.extend(s.served);
                    hw = hw.max(s.next_index);
                }
                Err(ClientError::Refused(ErrorCode::UnknownHandle)) => {}
                Err(e) => failed.push((op.server_id, e)),
            }
        }
        (served, hw, failed)
    }

    /// Finds every handle the seed has used: scans handle indices from 0
    /// and stops after `gap` consecutive unused ones. A handle is used if
    /// any operator knows it (v0 or split mode), or if one of its first
    /// `probe` addresses has a first-contact record, for when operators
    /// have forgotten it. SPEC § 22.
    pub async fn scan_handles(
        &self,
        seed: &[u8],
        gap: u32,
        probe: u32,
        db: &impl FirstContactDb,
        now_hours: u32,
    ) -> Result<Vec<UsedHandle>, SeedError> {
        let mut scan = HandleScan::new(gap);
        let mut out = Vec::new();
        while let Some(h) = scan.next_index() {
            let keys = IntroKeys::from_seed_at(seed, h)?;
            let (mut served, hw, failed) = self.served_everywhere(&keys, now_hours).await;
            let (split, split_hw, split_failed) =
                self.split_served_everywhere(&keys, now_hours).await;
            served.extend(split);
            let high_water = hw.max(split_hw);
            let used = high_water > 0 || has_first_contact(&keys, probe, db);
            scan.record(used);
            if used {
                out.push(UsedHandle {
                    keys,
                    served,
                    high_water,
                    unreachable: failed.len().max(split_failed.len()),
                });
            }
        }
        Ok(out)
    }
}
