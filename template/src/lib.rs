#[cfg(target_arch = "wasm32")]
use tari_template_lib::prelude::*;

use tari_template_lib::types::crypto::RistrettoPublicKeyBytes;

/// A single decision entry in the DAG.
/// Title and summary are encrypted client-side with a shared team key (AES-256-GCM).
/// Category and tags remain plaintext for on-chain filtering.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Decision {
    pub id: u64,
    pub encrypted_title: Vec<u8>,
    pub encrypted_summary: Vec<u8>,
    pub rfc_link: String,
    pub category: String,
    pub tags: Vec<String>,
    pub author: RistrettoPublicKeyBytes,
    pub supersedes: Option<u64>,
    pub status: u8, // 0=Active, 1=Superseded, 2=Revoked
}

#[cfg(target_arch = "wasm32")]
#[template]
mod dag {
    use super::*;

    pub struct DecisionAugmentedGraph {
        decisions: Vec<Decision>,
        next_id: u64,
        /// Monotonically increasing version counter. Incremented on every mutation.
        /// Used by clients for cache invalidation.
        state_version: u64,
    }

    impl DecisionAugmentedGraph {
        pub fn new() -> Component<Self> {
            let rules = AccessRules::new()
                .add_method_rule("query_all", rule!(allow_all))
                .add_method_rule("query_by_category", rule!(allow_all))
                .add_method_rule("query_by_tag", rule!(allow_all))
                .add_method_rule("get_decision", rule!(allow_all))
                .add_method_rule("get_active_count", rule!(allow_all))
                .add_method_rule("get_state_version", rule!(allow_all))
                .default(rule!(deny_all));

            Component::new(Self {
                decisions: Vec::new(),
                next_id: 1,
                state_version: 0,
            })
            .with_access_rules(rules)
            .create()
        }

        /// Commit a new decision. Returns the assigned decision ID.
        pub fn commit_decision(
            &mut self,
            encrypted_title: Vec<u8>,
            encrypted_summary: Vec<u8>,
            rfc_link: String,
            category: String,
            tags: Vec<String>,
            supersedes: Option<u64>,
        ) -> u64 {
            let author = CallerContext::transaction_signer_public_key();
            let id = self.next_id;

            if let Some(old_id) = supersedes {
                let old = self
                    .decisions
                    .iter_mut()
                    .find(|d| d.id == old_id)
                    .expect("Superseded decision not found");
                assert!(old.status == 0, "Can only supersede an active decision");
                old.status = 1;
            }

            self.decisions.push(Decision {
                id,
                encrypted_title,
                encrypted_summary,
                rfc_link,
                category,
                tags,
                author,
                supersedes,
                status: 0,
            });

            self.next_id += 1;
            self.state_version += 1;
            id
        }

        /// Revoke a decision by ID.
        pub fn revoke_decision(&mut self, id: u64) {
            let decision = self
                .decisions
                .iter_mut()
                .find(|d| d.id == id)
                .expect("Decision not found");
            assert!(decision.status == 0, "Can only revoke an active decision");
            decision.status = 2;
            self.state_version += 1;
        }

        /// Return all active decisions.
        pub fn query_all(&self) -> Vec<Decision> {
            self.decisions
                .iter()
                .filter(|d| d.status == 0)
                .cloned()
                .collect()
        }

        /// Return active decisions matching a category.
        pub fn query_by_category(&self, category: String) -> Vec<Decision> {
            self.decisions
                .iter()
                .filter(|d| d.status == 0 && d.category == category)
                .cloned()
                .collect()
        }

        /// Return active decisions that have a given tag.
        pub fn query_by_tag(&self, tag: String) -> Vec<Decision> {
            self.decisions
                .iter()
                .filter(|d| d.status == 0 && d.tags.contains(&tag))
                .cloned()
                .collect()
        }

        /// Fetch a single decision by ID (any status).
        pub fn get_decision(&self, id: u64) -> Decision {
            self.decisions
                .iter()
                .find(|d| d.id == id)
                .cloned()
                .expect("Decision not found")
        }

        /// Return the count of active decisions.
        pub fn get_active_count(&self) -> u64 {
            self.decisions.iter().filter(|d| d.status == 0).count() as u64
        }

        /// Return the current state version (monotonically increasing).
        /// Clients use this for cache invalidation.
        pub fn get_state_version(&self) -> u64 {
            self.state_version
        }
    }
}
