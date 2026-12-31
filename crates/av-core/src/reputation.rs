//! Layer 1 hash reputation lookup abstractions (Allowlist / Blocklist).
//!
//! Keeping reputation lookup behind [`HashReputationLookup`] preserves strict
//! modular separation: `av-core` remains completely stateless while external
//! crates (such as `av-quarantine` with SQLite WAL) can plug in persistent
//! indexed hash databases.

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::EngineResult;

/// Reputation classification returned by a Layer 1 hash lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashReputation {
    /// Artifact hash is explicitly trusted and may bypass deeper heuristics.
    Allowlisted {
        /// Optional provenance note (e.g., vendor package or local exception).
        reason: Option<String>,
    },
    /// Artifact hash matches a known-malicious indicator.
    Blocklisted {
        /// Threat family or signature name associated with the hash.
        threat_name: String,
    },
    /// Hash was not present in either list; proceed to deeper analysis layers.
    Unknown,
}

/// Thread-safe Layer 1 hash reputation provider evaluated before YARA-X and binary parsing.
///
/// Implementations must be safe to share across `rayon` worker threads (`Send + Sync`).
pub trait HashReputationLookup: Send + Sync {
    /// Looks up a file by its lowercase hexadecimal `sha256` and `blake3` digests.
    ///
    /// Contract: implementations should prioritize blocklist hits or allowlist
    /// precedence deterministically and return [`HashReputation::Unknown`] on miss.
    ///
    /// Complexity: implementation-defined (typically $O(1)$ hash map or $O(\log n)$ B-tree index).
    fn lookup(&self, sha256: &str, blake3: &str) -> EngineResult<HashReputation>;
}

/// Default no-op reputation provider that always returns [`HashReputation::Unknown`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopHashStore;

impl HashReputationLookup for NoopHashStore {
    fn lookup(&self, _sha256: &str, _blake3: &str) -> EngineResult<HashReputation> {
        Ok(HashReputation::Unknown)
    }
}

/// Pure in-memory Layer 1 hash allowlist/blocklist store.
///
/// Lookup checks blocklist first (fail-safe security posture) and then allowlist,
/// supporting lookups by either `SHA-256` or `BLAKE3` lowercase hex digests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryHashStore {
    allowlist: HashMap<String, Option<String>>,
    blocklist: HashMap<String, String>,
}

impl InMemoryHashStore {
    /// Creates an empty in-memory hash reputation store.
    ///
    /// Complexity: $O(1)$ time and $O(1)$ space.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a `SHA-256` or `BLAKE3` hex digest on the allowlist.
    ///
    /// Complexity: amortized $O(1)$ time and $O(|hash|)$ space.
    pub fn allow_hash(&mut self, hash_hex: impl AsRef<str>, reason: Option<String>) {
        self.allowlist
            .insert(hash_hex.as_ref().to_ascii_lowercase(), reason);
    }

    /// Registers a `SHA-256` or `BLAKE3` hex digest on the blocklist.
    ///
    /// Complexity: amortized $O(1)$ time and $O(|hash|)$ space.
    pub fn block_hash(&mut self, hash_hex: impl AsRef<str>, threat_name: impl Into<String>) {
        self.blocklist
            .insert(hash_hex.as_ref().to_ascii_lowercase(), threat_name.into());
    }

    /// Returns the total number of allowlisted and blocklisted entries.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn len(&self) -> usize {
        self.allowlist.len() + self.blocklist.len()
    }

    /// Returns `true` if no hashes are registered.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn is_empty(&self) -> bool {
        self.allowlist.is_empty() && self.blocklist.is_empty()
    }
}

impl HashReputationLookup for InMemoryHashStore {
    fn lookup(&self, sha256: &str, blake3: &str) -> EngineResult<HashReputation> {
        let sha_key = sha256.to_ascii_lowercase();
        let b3_key = blake3.to_ascii_lowercase();

        if let Some(threat_name) = self
            .blocklist
            .get(&sha_key)
            .or_else(|| self.blocklist.get(&b3_key))
        {
            return Ok(HashReputation::Blocklisted {
                threat_name: threat_name.clone(),
            });
        }

        if let Some(reason) = self
            .allowlist
            .get(&sha_key)
            .or_else(|| self.allowlist.get(&b3_key))
        {
            return Ok(HashReputation::Allowlisted {
                reason: reason.clone(),
            });
        }

        Ok(HashReputation::Unknown)
    }
}

impl<T: HashReputationLookup + ?Sized> HashReputationLookup for Arc<T> {
    fn lookup(&self, sha256: &str, blake3: &str) -> EngineResult<HashReputation> {
        (**self).lookup(sha256, blake3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_and_allowlist_lookup_semantics() -> EngineResult<()> {
        let mut store = InMemoryHashStore::new();
        assert!(store.is_empty());

        store.allow_hash("AAAA", Some("trusted binary".to_string()));
        store.block_hash("BBBB", "Trojan.Test");
        assert_eq!(store.len(), 2);

        assert_eq!(
            store.lookup("aaaa", "0000")?,
            HashReputation::Allowlisted {
                reason: Some("trusted binary".to_string())
            }
        );
        assert_eq!(
            store.lookup("0000", "bbbb")?,
            HashReputation::Blocklisted {
                threat_name: "Trojan.Test".to_string()
            }
        );
        assert_eq!(store.lookup("cccc", "dddd")?, HashReputation::Unknown);
        Ok(())
    }
}
