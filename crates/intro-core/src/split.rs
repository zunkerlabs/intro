//! Split mode for public handles: XOR shares and operator-signed tickets.
//! SPEC § 20.
//!
//! Proposed by Phantom (Udoka-AM) on the forum thread. The recipient
//! splits each sealed entry into two XOR shares and uploads one to each of
//! two operators. Neither share alone reveals anything, so an operator that
//! knows a public handle still cannot open an entry on its own.
//!
//! ```text
//! mask_i  = first 1312 bytes of BLAKE2b-512("TachyonIntroSplM", root ‖ I2LEOSP_32(i) ‖ I2LEOSP_32(j)), j = 0, 1, …
//! share_1 = mask_i                    (uploaded to operator 1)
//! share_2 = sealed_i ⊕ mask_i         (uploaded to operator 2)
//! ```
//!
//! Index coordination: operator 1 serves its share together with a
//! **ticket** it signs under its Server List `operator_pubkey`:
//!
//! ```text
//! msg    = "TachyonIntro_Tkt" ‖ VERSION ‖ NETWORK ‖ issuer ‖ redeemer ‖ handle_id ‖ I2LEOSP_32(index) ‖ nonce[16]
//! ticket = issuer[32] ‖ redeemer[32] ‖ handle_id[32] ‖ I2LEOSP_32(index) ‖ nonce[16] ‖ sig[64]     (180 bytes)
//! ```
//!
//! Operator 2 serves the share for `index` only against a valid ticket,
//! once. Two different valid tickets for one `(issuer, handle_id, index)`
//! are [`DoubleServeEvidence`]: operator 1 issued two tickets for one
//! index, which it MUST NOT do. Needs human crypto review.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::derive::IntroKeys;
use crate::hash::blake2b_512;
use crate::params::{NETWORK_TESTNET, SEALED_LEN, SIG_LEN, VERSION};

/// Personalization of the share mask.
pub const SPLIT_MASK: &[u8; 16] = b"TachyonIntroSplM";
/// Context prefix of the ticket signature (operator key).
pub const TICKET_SIG: &[u8; 16] = b"TachyonIntro_Tkt";
/// Context prefix of the SplitUpload signature (handle key).
pub const SPLIT_UPLOAD_SIG: &[u8; 16] = b"TachyonIntro_SpU";
/// Context prefix of the SplitStatus signature (handle key).
pub const SPLIT_STATUS_SIG: &[u8; 16] = b"TachyonIntro_SpS";

/// One share: the same length as a sealed entry.
pub type Share = [u8; SEALED_LEN];

/// Length of a ticket's random nonce.
pub const TICKET_NONCE_LEN: usize = 16;
/// Length of an encoded ticket.
pub const TICKET_LEN: usize = 32 + 32 + 32 + 4 + TICKET_NONCE_LEN + SIG_LEN;

/// Which share an operator holds for a handle. SPEC § 20.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    /// Holds `share_1 = mask`; serves it with a ticket after proof of work.
    First = 1,
    /// Holds `share_2 = sealed ⊕ mask`; serves it only against a ticket.
    Second = 2,
}

impl Role {
    /// From the wire byte. SPEC § 20.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Role::First),
            2 => Some(Role::Second),
            _ => None,
        }
    }
}

/// XOR of two shares.
pub fn xor(a: &Share, b: &Share) -> Share {
    let mut out = [0u8; SEALED_LEN];
    for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *o = x ^ y;
    }
    out
}

impl IntroKeys {
    /// The share mask for index `i`. Secret. SPEC § 20.
    pub fn split_mask(&self, index: u32) -> Share {
        let mut out = [0u8; SEALED_LEN];
        for (j, chunk) in out.chunks_mut(64).enumerate() {
            let block = blake2b_512(
                SPLIT_MASK,
                &[
                    &self.root()[..],
                    &index.to_le_bytes(),
                    &(j as u32).to_le_bytes(),
                ],
            );
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        out
    }

    /// Splits the sealed entry for index `i` into `[share_1, share_2]`.
    /// SPEC § 20.
    pub fn split_shares(&self, index: u32, sealed: &[u8; SEALED_LEN]) -> [Share; 2] {
        let mask = self.split_mask(index);
        [mask, xor(sealed, &mask)]
    }
}

/// Operator 1's statement that it served `index` of `handle_id` once, and
/// that operator `redeemer` may serve the other share for it. SPEC § 20.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    /// Operator 1's `server_id`.
    pub issuer: [u8; 32],
    /// Operator 2's `server_id`.
    pub redeemer: [u8; 32],
    /// The handle.
    pub handle_id: [u8; 32],
    /// The index served.
    pub index: u32,
    /// Fresh randomness per ticket.
    pub nonce: [u8; TICKET_NONCE_LEN],
    /// Ed25519 signature under operator 1's `operator_pubkey`.
    pub sig: [u8; SIG_LEN],
}

impl Ticket {
    /// The message operator 1 signs. SPEC § 20.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(16 + 2 + 96 + 4 + TICKET_NONCE_LEN);
        m.extend_from_slice(TICKET_SIG);
        m.push(VERSION);
        m.push(NETWORK_TESTNET);
        m.extend_from_slice(&self.issuer);
        m.extend_from_slice(&self.redeemer);
        m.extend_from_slice(&self.handle_id);
        m.extend_from_slice(&self.index.to_le_bytes());
        m.extend_from_slice(&self.nonce);
        m
    }

    /// Issues a ticket. `key` is operator 1's operator key. SPEC § 20.
    pub fn sign(
        key: &SigningKey,
        issuer: [u8; 32],
        redeemer: [u8; 32],
        handle_id: [u8; 32],
        index: u32,
        nonce: [u8; TICKET_NONCE_LEN],
    ) -> Self {
        let mut t = Ticket {
            issuer,
            redeemer,
            handle_id,
            index,
            nonce,
            sig: [0u8; SIG_LEN],
        };
        t.sig = key.sign(&t.signed_message()).to_bytes();
        t
    }

    /// Whether the signature verifies, strictly, under `issuer_pubkey`
    /// (operator 1's `operator_pubkey` from the signed Server List).
    /// SPEC § 20.
    pub fn verify(&self, issuer_pubkey: &[u8; 32]) -> bool {
        VerifyingKey::from_bytes(issuer_pubkey).is_ok_and(|k| {
            k.verify_strict(&self.signed_message(), &Signature::from_bytes(&self.sig))
                .is_ok()
        })
    }

    /// `issuer ‖ redeemer ‖ handle_id ‖ index ‖ nonce ‖ sig`. SPEC § 20.
    pub fn to_bytes(&self) -> [u8; TICKET_LEN] {
        let mut out = [0u8; TICKET_LEN];
        out[..32].copy_from_slice(&self.issuer);
        out[32..64].copy_from_slice(&self.redeemer);
        out[64..96].copy_from_slice(&self.handle_id);
        out[96..100].copy_from_slice(&self.index.to_le_bytes());
        out[100..116].copy_from_slice(&self.nonce);
        out[116..].copy_from_slice(&self.sig);
        out
    }

    /// Inverse of [`Ticket::to_bytes`]. SPEC § 20.
    pub fn from_bytes(b: &[u8; TICKET_LEN]) -> Self {
        let a32 = |r: std::ops::Range<usize>| -> [u8; 32] { b[r].try_into().expect("32 bytes") };
        Ticket {
            issuer: a32(0..32),
            redeemer: a32(32..64),
            handle_id: a32(64..96),
            index: u32::from_le_bytes(b[96..100].try_into().expect("4 bytes")),
            nonce: b[100..116].try_into().expect("16 bytes"),
            sig: b[116..].try_into().expect("64 bytes"),
        }
    }
}

/// Two tickets from one issuer for one `(handle_id, index)`. Anyone holding
/// the issuer's `operator_pubkey` (from the signed Server List) can check
/// that the issuer served one index twice. SPEC § 20.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DoubleServeEvidence {
    /// The ticket operator 2 honoured.
    pub first: Ticket,
    /// A second, different ticket for the same index.
    pub second: Ticket,
}

impl DoubleServeEvidence {
    /// Checks the evidence against operator 1's `operator_pubkey`: both
    /// tickets verify, name the same issuer, handle and index, and differ.
    /// SPEC § 20.
    pub fn verify(&self, issuer_pubkey: &[u8; 32]) -> bool {
        let (a, b) = (&self.first, &self.second);
        a.issuer == b.issuer
            && a.handle_id == b.handle_id
            && a.index == b.index
            && a.signed_message() != b.signed_message()
            && a.verify(issuer_pubkey)
            && b.verify(issuer_pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::open_sealed;

    const NOW: u32 = 500_000;

    /// The two shares recombine to the sealed entry; neither share alone
    /// opens under the seal key, even for someone holding the handle.
    #[test]
    fn shares() {
        let bob = IntroKeys::from_seed(&[1u8; 32]).unwrap();
        let sealed = bob.sealed_entry(4, NOW + 24);
        let [s1, s2] = bob.split_shares(4, &sealed);
        assert_eq!(xor(&s1, &s2), sealed);
        let k = bob.handle().seal_key();
        assert!(open_sealed(&k, &sealed).is_some());
        assert!(open_sealed(&k, &s1).is_none());
        assert!(open_sealed(&k, &s2).is_none());
        assert_ne!(bob.split_mask(4), bob.split_mask(5));
        assert_eq!(bob.split_mask(4), bob.split_mask(4));
        // A rotated handle has its own masks.
        let bob1 = IntroKeys::from_seed_at(&[1u8; 32], 1).unwrap();
        assert_ne!(bob.split_mask(4), bob1.split_mask(4));
    }

    /// Tickets round-trip, bind every field and the issuer's key; evidence
    /// needs two different tickets for one index from one issuer.
    #[test]
    fn tickets_and_evidence() {
        let op1 = SigningKey::from_bytes(&[0x61; 32]);
        let pk = op1.verifying_key().to_bytes();
        let other = SigningKey::from_bytes(&[0x62; 32])
            .verifying_key()
            .to_bytes();
        let t = Ticket::sign(&op1, [1; 32], [2; 32], [3; 32], 7, [9; 16]);
        assert!(t.verify(&pk));
        assert!(!t.verify(&other));
        assert_eq!(Ticket::from_bytes(&t.to_bytes()), t);
        for at in [0usize, 40, 70, 97, 105, 120] {
            let mut b = t.to_bytes();
            b[at] ^= 1;
            assert!(!Ticket::from_bytes(&b).verify(&pk), "byte {at}");
        }
        let t2 = Ticket::sign(&op1, [1; 32], [2; 32], [3; 32], 7, [8; 16]);
        let ev = DoubleServeEvidence {
            first: t,
            second: t2,
        };
        assert!(ev.verify(&pk));
        assert!(!ev.verify(&other));
        // The same ticket twice is a replay, not evidence.
        assert!(!DoubleServeEvidence {
            first: t,
            second: t
        }
        .verify(&pk));
        // Different indices are two honest tickets.
        let t3 = Ticket::sign(&op1, [1; 32], [2; 32], [3; 32], 8, [8; 16]);
        assert!(!DoubleServeEvidence {
            first: t,
            second: t3
        }
        .verify(&pk));
    }
}
