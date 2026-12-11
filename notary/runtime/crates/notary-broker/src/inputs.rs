//! Input submission (lifecycle Phase 5, steps 30–33; Appendix B checks B1–B11; protocol-objects.md §23–§26).
//!
//! B1 (open with `K_job,epoch`) failures go back to the host as a plain error: no receipt is possible. Every other
//! outcome produces a signed `ValidationReceipt` sealed under the key exported from the input's own HPKE context, so
//! the host can't read whether the input was accepted. Plaintext lives only in `SecretBytes` and is zeroized on drop.
//!
//! The broker keeps, per accepted input, `root_key_hash → { revision, input_hash, epoch }` (plus the digest of the
//! signed input, to tell a resubmission from a conflict): who has a counted input, not what they chose.
//!
//! With q > 1 the receipt waits for q matching acknowledgments from peers (replication §4, `replication.rs`).
use crate::{env::HostIo, host_proto::{error, Broker}, jobs::State};
use notary_crypto::sealed_input_info_aad;
use notary_types::{b64u, formats, jcs, objects};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub revision: u64,
    pub input_hash: String,
    pub epoch: u64,
    pub input_digest: [u8; 32],
    /// The input's `chain_ref` block: its header stays pinned while the entry is held (6.3, R3).
    pub block: [u8; 32],
}

/// The outcome of B2–B11 for one decrypted input.
pub(crate) enum Verdict {
    Accepted { root: [u8; 32], entry: Entry },
    Superseded { revision: u64 },
    Rejected { code: &'static str, revision: u64 },
}

impl Broker {
    /// Returns the reply now (q = 1, or an error), or `None` while it waits for acknowledgments (the reply then goes
    /// out on its own with this `req_id`, replication §4).
    pub(crate) fn on_submit_input(&mut self, io: &mut dyn HostIo, req_id: &str, msg: &Value) -> Option<Value> {
        let Some(sealed) = msg.get("sealed_input").cloned() else { return Some(error(req_id, "INPUT_MALFORMED", "sealed_input missing")) };
        let Ok(typed) = objects::from_value::<objects::SealedInput>(&sealed, objects::types::SEALED_INPUT) else {
            return Some(error(req_id, "INPUT_MALFORMED", "not a SealedInput"));
        };
        let Some(hash) = b64u::decode_len(&typed.job_hash, 32).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
            return Some(error(req_id, "INPUT_MALFORMED", "job_hash"));
        };
        if msg.get("job_hash").and_then(Value::as_str) != Some(typed.job_hash.as_str()) {
            return Some(error(req_id, "INPUT_WRONG_JOB", "sealed input is for another job"));
        }
        let Some(job) = self.jobs.get(&hash) else { return Some(error(req_id, "NH_JOB_UNKNOWN", "no such job here")) };
        // an input for a past epoch (its key was erased at the restart) is undecryptable whatever state the new epoch is in
        let epoch_ok = typed.epoch == job.epoch || job.derive.as_ref().is_some_and(|d| d.grace.contains_key(&typed.epoch));
        if !epoch_ok || typed.kem != notary_crypto::KEM_ID {
            return Some(error(req_id, "INPUT_UNDECRYPTABLE", "wrong epoch or kem"));
        }
        if !job.serving && job.state.live() {
            return Some(error(req_id, "NH_ENCLAVE_UNAVAILABLE", "this replica does not serve the job yet"));
        }
        if job.state != State::Open {
            return Some(error(req_id, "NH_JOB_CLOSED", "the job is not open for inputs"));
        }
        let Ok(input_hash) = jcs::h(&sealed) else { return Some(error(req_id, "INPUT_MALFORMED", "not notary JSON")) };
        if self.jobs[&hash].pending_inputs.contains_key(&input_hash) {
            return Some(error(req_id, "NH_ENCLAVE_UNAVAILABLE", "this input is already waiting for acknowledgments; retry"));
        }
        let Some(opened) = self.open_sealed(&hash, &typed) else { return Some(error(req_id, "INPUT_UNDECRYPTABLE", "B1: cannot open with the job key")) };
        if self.now_iso().is_err() {
            return Some(error(req_id, "ATT_UNAVAILABLE", "the attested clock is unavailable"));
        }
        if self.jobs[&hash].derive.is_some() {
            // a derived-card job: D1–D4 and the offer, or a countersign (derive.rs). One replica: the receipt is final.
            let outcome = self.derive_submit(io, &hash, opened.plaintext.expose(), &input_hash, typed.epoch);
            let receipt_key = opened.receipt_key;
            drop(opened.plaintext);
            return Some(match self.issue_receipt_ext(&hash, &input_hash, typed.epoch, outcome.status, outcome.reason, outcome.revision, 1, &receipt_key, outcome.offer) {
                Ok(sealed) => json!({ "kind": "input_result", "req_id": req_id, "input_hash": input_hash, "receipt_sealed": sealed }),
                Err(c) => error(req_id, c, "receipt"),
            });
        }
        let verdict = self.check_input(io, &hash, opened.plaintext.expose(), &input_hash, typed.epoch, false);
        let ((status, reject_reason), revision) = self.apply_verdict(&hash, verdict);
        let receipt_key = opened.receipt_key;
        drop(opened.plaintext);
        if self.jobs[&hash].q > 1 {
            // replication step 12: forward to every live member; the receipt waits for q matching acknowledgments
            self.start_quorum(io, &hash, req_id, &sealed, &input_hash, status, reject_reason, revision, receipt_key);
            return None;
        }
        Some(match self.issue_receipt(&hash, &input_hash, status, reject_reason, revision, 1, &receipt_key) {
            Ok(sealed) => json!({ "kind": "input_result", "req_id": req_id, "input_hash": input_hash, "receipt_sealed": sealed }),
            Err(c) => error(req_id, c, "receipt"),
        })
    }

    pub(crate) fn open_sealed(&self, hash: &[u8; 32], s: &objects::SealedInput) -> Option<notary_crypto::Opened> {
        let key = self.keys.job_key(hash, s.epoch)?;
        let (info, aad) = sealed_input_info_aad(hash, s.epoch);
        let enc = b64u::decode(&s.enc).ok()?;
        let ct = b64u::decode(&s.ct).ok()?;
        key.open(&enc, &ct, &info, &aad).ok()
    }

    /// B2–B11 on a decrypted input. `at_close` re-runs against the closing chain state and skips B10/B11 updates
    /// (close recomputes the counted set itself).
    pub(crate) fn check_input(&mut self, io: &mut dyn HostIo, hash: &[u8; 32], plaintext: &[u8], input_hash: &str, epoch: u64, at_close: bool) -> Verdict {
        let core = match self.check_core(io, hash, plaintext, input_hash, epoch, at_close) {
            Ok(c) => c,
            Err(v) => return v,
        };
        let (root, rev, digest, bh) = (core.root, core.revision, core.digest, core.block);
        // B10
        let job = &self.jobs[hash];
        let latest_wins = job.notary.get("input_replacement").and_then(Value::as_str) == Some("latest_wins");
        let entry = Entry { revision: rev, input_hash: input_hash.to_string(), epoch, input_digest: digest, block: bh };
        match job.index.get(&root) {
            None => {
                if !latest_wins && rev != 0 {
                    return Verdict::Rejected { code: "INPUT_REVISION_INVALID", revision: rev };
                }
                // B11
                let max = job.admitted.limits.max_inputs as usize;
                if !at_close && job.index.len() >= max {
                    return Verdict::Rejected { code: "INPUT_CAPACITY", revision: rev };
                }
                Verdict::Accepted { root, entry }
            }
            Some(prev) => {
                if prev.input_digest == digest {
                    return Verdict::Accepted { root, entry }; // a resubmission of the same signed input
                }
                if !latest_wins {
                    return Verdict::Rejected { code: if rev != 0 { "INPUT_REVISION_INVALID" } else { "INPUT_DUPLICATE" }, revision: rev };
                }
                match rev.cmp(&prev.revision) {
                    std::cmp::Ordering::Less => Verdict::Superseded { revision: rev },
                    std::cmp::Ordering::Equal => Verdict::Rejected { code: "REVISION_CONFLICT", revision: rev },
                    std::cmp::Ordering::Greater => Verdict::Accepted { root, entry },
                }
            }
        }
    }

    /// B2–B9: the input parses, is for this job, names a known recent block inside the job's window, and its contributor's
    /// card chain, binding, trust, revocation and eligibility check out against the evidence and the snapshot; the payload
    /// fits `input_schema`. Shared by statement jobs (then B10, B11) and derived-card jobs (then D1–D4); a derived-card job
    /// reads the whole source card (`SourceCard`) instead of only the root key.
    pub(crate) fn check_core(&mut self, io: &mut dyn HostIo, hash: &[u8; 32], plaintext: &[u8], _input_hash: &str, _epoch: u64, at_close: bool) -> Result<Core, Verdict> {
        let reject = |code, revision| Verdict::Rejected { code, revision };
        // B2
        let Ok(input) = jcs::parse_canonical(plaintext) else { return Err(reject("INPUT_MALFORMED", 0)) };
        let Ok(typed) = objects::from_value::<objects::NotaryInput>(&input, objects::types::INPUT) else { return Err(reject("INPUT_MALFORMED", 0)) };
        let rev = typed.revision;
        let job = &self.jobs[hash];
        if typed.job_hash != job.job_hash_b64 {
            return Err(reject("INPUT_WRONG_JOB", rev));
        }
        // B3
        let Some(bh) = b64u::decode_len(&typed.chain_ref.block_hash, 32).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
            return Err(reject("INPUT_CHAIN_REF_UNKNOWN", rev));
        };
        let header_ms = match self.chain.lookup(&bh, typed.chain_ref.block_number) {
            Ok(h) => h.timestamp as i64 * 1000,
            Err(c) => return Err(reject(c, rev)),
        };
        // B4
        if header_ms < job.opens_ms {
            return Err(reject("INPUT_TOO_EARLY", rev));
        }
        if header_ms >= job.closes_ms {
            return Err(reject("INPUT_LATE", rev));
        }
        let (notary, params, derive) = (job.notary.clone(), job.job["parameters"].clone(), job.derive.is_some());
        // B5–B8: card chain, binding, trust, revocation, eligibility (notary-cards)
        let now = self.chain.chain_time_ms().unwrap_or(header_ms);
        let (root, source) = if derive {
            match self.oracle.source_card(io, &input, &notary, &params, now) {
                Ok(s) => (s.root_key_hash, Some(s)),
                Err(c) => return Err(reject(c, rev)),
            }
        } else {
            match self.oracle.contributor(io, &input, &notary, &params, now) {
                Ok(r) => (r, None),
                Err(c) => return Err(reject(c, rev)),
            }
        };
        // 6.0a (runtime §9, `fetch`): the contributor's own primary card and signing sub-card must come from a snapshot
        // of one of the job's contributor policies, never from the per-card fallback.
        let policies = notary_types::policy_set::policy_set(notary.get("contributor_predicate").unwrap_or(&Value::Null), &params).unwrap_or_default();
        let sub_pk = b64u::decode(&typed.contributor_signature.public_key).unwrap_or_default();
        if !self.oracle.contributor_from_snapshot(&typed.contributor_card, &formats::card_pointer(&sub_pk), &policies) {
            return Err(reject("INPUT_CARD_UNTRUSTED", rev));
        }
        // B9
        if crate::params::check(&typed.payload, notary.get("input_schema")).is_err() {
            return Err(reject("INPUT_SCHEMA_INVALID", rev));
        }
        let digest = jcs::h_bytes(&input).expect("parsed canonical");
        if !at_close {
            self.chain.raise_floor(typed.chain_ref.block_number);
        }
        Ok(Core { input, revision: rev, root, digest, block: bh, source })
    }
}

/// What B2–B9 established about an input.
pub(crate) struct Core {
    pub input: Value,
    pub revision: u64,
    pub root: [u8; 32],
    pub digest: [u8; 32],
    pub block: [u8; 32],
    pub source: Option<crate::env::SourceCard>,
}
