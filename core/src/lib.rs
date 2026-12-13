mod wire;

use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
};
use wire::{Action, Decision, Request, valid_record_id};

pub use wire::{LogEvent, ProviderResult};

pub const MAX_REQUEST_BYTES: usize = 32_768;
pub const MAX_LOG_ENTRIES: usize = 100;
pub const MAX_GRANTED_HOSTS: usize = 1_024;
const RECENT_BATCHES: usize = 4_096;
const RECENT_BLOCKS: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidRequest,
    InvalidGrants,
    HostNotGranted,
    BatchConflict,
}

/// Trusted current host grants of this installation. The transport must derive
/// these from authenticated Platform authority, never from the provider payload.
pub struct HostGrants(BTreeSet<String>);

impl HostGrants {
    pub fn from_platform<'a>(
        hosts: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, RequestError> {
        let mut grants = BTreeSet::new();
        for (index, host) in hosts.into_iter().enumerate() {
            if index >= MAX_GRANTED_HOSTS || !valid_record_id(host) {
                return Err(RequestError::InvalidGrants);
            }
            grants.insert(host.into());
        }
        Ok(Self(grants))
    }

    fn require(&self, host: &str) -> Result<(), RequestError> {
        if self.0.contains(host) {
            Ok(())
        } else {
            Err(RequestError::HostNotGranted)
        }
    }
}

/// Fully validated projected events. The destination must be scoped to the
/// installation and atomically bind `batch_id` and `digest` to its durable acceptance.
pub struct ApprovedBatch<'a> {
    pub batch_id: &'a str,
    pub digest: [u8; 32],
    pub entries: &'a [LogEvent],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Acceptance {
    Stored,
    AlreadyStored,
    Conflict,
    Unavailable,
}

/// A trusted local consumer owns durable deduplication, including uncertain
/// commit replies, process restarts and batches outside the recent receipt window.
/// Duplicate IDs with other digests must produce Conflict without appending.
pub trait LogSink {
    fn accept(&mut self, batch: ApprovedBatch<'_>) -> Acceptance;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecisionEvidence {
    ConfirmedAllow,
    ConfirmedDeny,
    Unavailable { cached_block: bool },
}

/// The trusted local source owns current decisions and persisted known blocks.
/// An outage returns Unavailable and includes any saved block for this exact
/// target. The in-memory cache adds protection for recently seen blocks.
pub trait DecisionSource {
    fn evaluate(&mut self, proxy_host_id: &str, client_address: IpAddr) -> DecisionEvidence;
}

struct Receipt {
    digest: [u8; 32],
    processed: bool,
}

/// Use one instance per authorized installation, never across installations.
/// Sharing a provider requires serializing calls to its local state.
#[derive(Default)]
pub struct Provider {
    receipts: BTreeMap<String, Receipt>,
    receipt_order: VecDeque<String>,
    blocks: BTreeSet<(String, IpAddr)>,
}

impl Provider {
    pub fn handle(
        &mut self,
        bytes: &[u8],
        grants: &HostGrants,
        sink: &mut impl LogSink,
        source: &mut impl DecisionSource,
    ) -> Result<ProviderResult, RequestError> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(RequestError::InvalidRequest);
        }
        let Request::Crowdsec { payload } =
            serde_json::from_slice(bytes).map_err(|_| RequestError::InvalidRequest)?;
        match payload {
            Action::ConsumeLogs { batch_id, entries } => {
                self.consume(grants, sink, batch_id, &entries)
            }
            Action::Evaluate {
                proxy_host_id,
                client_address,
            } => {
                grants.require(&proxy_host_id)?;
                Ok(self.evaluate(source, (proxy_host_id, client_address)))
            }
        }
    }

    fn consume(
        &mut self,
        grants: &HostGrants,
        sink: &mut impl LogSink,
        batch_id: String,
        entries: &[LogEvent],
    ) -> Result<ProviderResult, RequestError> {
        if !(1..=MAX_LOG_ENTRIES).contains(&entries.len()) {
            return Err(RequestError::InvalidRequest);
        }
        for event in entries {
            grants.require(&event.proxy_host_id)?;
        }
        let canonical = serde_json::to_vec(entries).map_err(|_| RequestError::InvalidRequest)?;
        let digest: [u8; 32] = Sha256::digest(canonical).into();
        if let Some(receipt) = self.receipts.get(&batch_id) {
            if receipt.digest != digest {
                return Err(RequestError::BatchConflict);
            }
            if receipt.processed {
                return Ok(ProviderResult::consumed(batch_id, true));
            }
        }
        let processed = match sink.accept(ApprovedBatch {
            batch_id: &batch_id,
            digest,
            entries,
        }) {
            Acceptance::Stored | Acceptance::AlreadyStored => true,
            Acceptance::Unavailable => false,
            Acceptance::Conflict => return Err(RequestError::BatchConflict),
        };
        if !self.receipts.contains_key(&batch_id) {
            if self.receipts.len() == RECENT_BATCHES
                && let Some(oldest) = self.receipt_order.pop_front()
            {
                self.receipts.remove(&oldest);
            }
            self.receipt_order.push_back(batch_id.clone());
        }
        self.receipts
            .insert(batch_id.clone(), Receipt { digest, processed });
        Ok(ProviderResult::consumed(batch_id, processed))
    }

    fn evaluate(
        &mut self,
        source: &mut impl DecisionSource,
        key: (String, IpAddr),
    ) -> ProviderResult {
        let decision = match source.evaluate(&key.0, key.1) {
            DecisionEvidence::ConfirmedAllow => {
                self.blocks.remove(&key);
                Decision::Allow
            }
            DecisionEvidence::ConfirmedDeny => {
                self.remember(key);
                Decision::Deny
            }
            DecisionEvidence::Unavailable { cached_block } => {
                let cached_block = cached_block || self.blocks.contains(&key);
                if cached_block {
                    self.remember(key);
                }
                Decision::Unavailable { cached_block }
            }
        };
        ProviderResult::evaluated(decision)
    }

    fn remember(&mut self, target: (String, IpAddr)) {
        // Never evict a known local block when the budget is full. The
        // trusted source supplies persistent blocks outside this cache.
        if self.blocks.len() < RECENT_BLOCKS {
            self.blocks.insert(target);
        }
    }
}
