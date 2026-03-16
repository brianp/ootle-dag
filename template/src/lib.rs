#[cfg(target_arch = "wasm32")]
use tari_template_lib::prelude::*;

use tari_template_lib::types::crypto::RistrettoPublicKeyBytes;

/// Fee mode for the DAG component.
/// 0 = OrgPays: org vault pays network fees for members
/// 1 = MemberPays: each member pays their own fees
/// 2 = PublicFixedFee: anyone can use, must pay a set fee per write
pub const FEE_MODE_ORG_PAYS: u8 = 0;
pub const FEE_MODE_MEMBER_PAYS: u8 = 1;
pub const FEE_MODE_PUBLIC: u8 = 2;

/// Decision status codes.
pub const STATUS_ACTIVE: u8 = 0;
pub const STATUS_SUPERSEDED: u8 = 1;
pub const STATUS_REVOKED: u8 = 2;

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
        members: Vec<RistrettoPublicKeyBytes>,
        admin: RistrettoPublicKeyBytes,
        fee_mode: u8,
        public_fee: u64,
        org_vault: Option<Vault>,
        fee_collection_vault: Option<Vault>,
        next_id: u64,
        state_version: u64,
    }

    impl DecisionAugmentedGraph {
        /// Create a new DAG component with membership-based access.
        /// fee_mode: 0 = OrgPays, 1 = MemberPays
        pub fn new(fee_mode: u8) -> Component<Self> {
            assert!(
                fee_mode == FEE_MODE_ORG_PAYS || fee_mode == FEE_MODE_MEMBER_PAYS,
                "Use new_public() for public fee mode"
            );

            let admin = CallerContext::transaction_signer_public_key();

            let org_vault = if fee_mode == FEE_MODE_ORG_PAYS {
                Some(Vault::new_empty(TARI_TOKEN))
            } else {
                None
            };

            // Methods that members can call use allow_all at the access-rule level;
            // membership is enforced at runtime via assert_caller_is_member_or_admin().
            // Admin-only methods (add/remove member, deposit, withdraw, etc.) use deny_all
            // which restricts to the component owner.
            let rules = AccessRules::new()
                .add_method_rule("is_member", rule!(allow_all))
                .add_method_rule("get_state_version", rule!(allow_all))
                // Member-accessible methods (runtime-gated)
                .add_method_rule("commit_decision", rule!(allow_all))
                .add_method_rule("revoke_decision", rule!(allow_all))
                .add_method_rule("query_all", rule!(allow_all))
                .add_method_rule("query_by_category", rule!(allow_all))
                .add_method_rule("query_by_tag", rule!(allow_all))
                .add_method_rule("get_decision", rule!(allow_all))
                .add_method_rule("get_active_count", rule!(allow_all))
                .add_method_rule("list_members", rule!(allow_all))
                // Admin methods use allow_all at engine level, with runtime admin check
                // (needed because transfer_admin changes who the admin is)
                .add_method_rule("add_member", rule!(allow_all))
                .add_method_rule("remove_member", rule!(allow_all))
                .add_method_rule("transfer_admin", rule!(allow_all))
                .add_method_rule("deposit", rule!(allow_all))
                .add_method_rule("withdraw", rule!(allow_all))
                .add_method_rule("get_org_balance", rule!(allow_all))
                // pay_fee restricted to owner (prevents arbitrary drain)
                .default(rule!(deny_all));

            Component::new(Self {
                decisions: Vec::new(),
                members: Vec::new(),
                admin,
                fee_mode,
                public_fee: 0,
                org_vault,
                fee_collection_vault: None,
                next_id: 1,
                state_version: 0,
            })
            .with_access_rules(rules)
            .create()
        }

        /// Create a new DAG component in PublicFixedFee mode.
        /// Anyone can commit decisions by paying the fixed fee.
        pub fn new_public(public_fee: u64) -> Component<Self> {
            let admin = CallerContext::transaction_signer_public_key();

            let rules = AccessRules::new()
                .add_method_rule("is_member", rule!(allow_all))
                .add_method_rule("get_state_version", rule!(allow_all))
                .add_method_rule("commit_decision_public", rule!(allow_all))
                .add_method_rule("query_all", rule!(allow_all))
                .add_method_rule("query_by_category", rule!(allow_all))
                .add_method_rule("query_by_tag", rule!(allow_all))
                .add_method_rule("get_decision", rule!(allow_all))
                .add_method_rule("get_active_count", rule!(allow_all))
                .default(rule!(deny_all));

            Component::new(Self {
                decisions: Vec::new(),
                members: Vec::new(),
                admin,
                fee_mode: FEE_MODE_PUBLIC,
                public_fee,
                org_vault: None,
                fee_collection_vault: Some(Vault::new_empty(TARI_TOKEN)),
                next_id: 1,
                state_version: 0,
            })
            .with_access_rules(rules)
            .create()
        }

        // ------------------------------------------------------------------
        // Membership management (admin only via access rules deny_all default)
        // ------------------------------------------------------------------

        /// Add an approved member. Admin only.
        pub fn add_member(&mut self, pubkey: RistrettoPublicKeyBytes) {
            self.assert_caller_is_admin();
            assert!(!self.members.contains(&pubkey), "Member already exists");
            self.members.push(pubkey);
            self.state_version += 1;
        }

        /// Remove an approved member. Admin only.
        pub fn remove_member(&mut self, pubkey: RistrettoPublicKeyBytes) {
            self.assert_caller_is_admin();
            let pos = self
                .members
                .iter()
                .position(|m| *m == pubkey)
                .expect("Member not found");
            self.members.remove(pos);
            self.state_version += 1;
        }

        /// Transfer admin role to another public key. Admin only.
        pub fn transfer_admin(&mut self, new_admin: RistrettoPublicKeyBytes) {
            self.assert_caller_is_admin();
            self.admin = new_admin;
            self.state_version += 1;
        }

        /// List all approved members. Accessible to admin and members.
        pub fn list_members(&self) -> Vec<RistrettoPublicKeyBytes> {
            self.assert_caller_is_member_or_admin();
            self.members.clone()
        }

        /// Check if a public key is an approved member (or admin). Public.
        pub fn is_member(&self, pubkey: RistrettoPublicKeyBytes) -> bool {
            pubkey == self.admin || self.members.contains(&pubkey)
        }

        // ------------------------------------------------------------------
        // Decision write methods
        // ------------------------------------------------------------------

        /// Commit a new decision. Members and admin only (MemberPays/OrgPays modes).
        pub fn commit_decision(
            &mut self,
            encrypted_title: Vec<u8>,
            encrypted_summary: Vec<u8>,
            rfc_link: String,
            category: String,
            tags: Vec<String>,
            supersedes: Option<u64>,
        ) -> u64 {
            self.assert_caller_is_member_or_admin();
            self.do_commit(
                encrypted_title,
                encrypted_summary,
                rfc_link,
                category,
                tags,
                supersedes,
            )
        }

        /// Commit a decision in PublicFixedFee mode. Requires a payment bucket.
        pub fn commit_decision_public(
            &mut self,
            encrypted_title: Vec<u8>,
            encrypted_summary: Vec<u8>,
            rfc_link: String,
            category: String,
            tags: Vec<String>,
            supersedes: Option<u64>,
            payment: Bucket,
        ) -> u64 {
            assert!(
                self.fee_mode == FEE_MODE_PUBLIC,
                "commit_decision_public only available in PublicFixedFee mode"
            );
            assert!(
                payment.amount() >= Amount::new(self.public_fee as u128),
                "Insufficient fee payment"
            );
            self.fee_collection_vault
                .as_mut()
                .expect("Fee collection vault not initialized")
                .deposit(payment);
            self.do_commit(
                encrypted_title,
                encrypted_summary,
                rfc_link,
                category,
                tags,
                supersedes,
            )
        }

        /// Revoke a decision by ID. Members and admin only.
        pub fn revoke_decision(&mut self, id: u64) {
            self.assert_caller_is_member_or_admin();
            let decision = self
                .decisions
                .iter_mut()
                .find(|d| d.id == id)
                .expect("Decision not found");
            assert!(
                decision.status == STATUS_ACTIVE,
                "Can only revoke an active decision"
            );
            decision.status = STATUS_REVOKED;
            self.state_version += 1;
        }

        // ------------------------------------------------------------------
        // Decision read methods (member-gated in MemberPays/OrgPays, public in PublicFixedFee)
        // ------------------------------------------------------------------

        /// Return all active decisions.
        pub fn query_all(&self) -> Vec<Decision> {
            if self.fee_mode != FEE_MODE_PUBLIC {
                self.assert_caller_is_member_or_admin();
            }
            self.decisions
                .iter()
                .filter(|d| d.status == STATUS_ACTIVE)
                .cloned()
                .collect()
        }

        /// Return active decisions matching a category.
        pub fn query_by_category(&self, category: String) -> Vec<Decision> {
            if self.fee_mode != FEE_MODE_PUBLIC {
                self.assert_caller_is_member_or_admin();
            }
            self.decisions
                .iter()
                .filter(|d| d.status == STATUS_ACTIVE && d.category == category)
                .cloned()
                .collect()
        }

        /// Return active decisions that have a given tag.
        pub fn query_by_tag(&self, tag: String) -> Vec<Decision> {
            if self.fee_mode != FEE_MODE_PUBLIC {
                self.assert_caller_is_member_or_admin();
            }
            self.decisions
                .iter()
                .filter(|d| d.status == STATUS_ACTIVE && d.tags.contains(&tag))
                .cloned()
                .collect()
        }

        /// Fetch a single decision by ID (any status).
        pub fn get_decision(&self, id: u64) -> Decision {
            if self.fee_mode != FEE_MODE_PUBLIC {
                self.assert_caller_is_member_or_admin();
            }
            self.decisions
                .iter()
                .find(|d| d.id == id)
                .cloned()
                .expect("Decision not found")
        }

        /// Return the count of active decisions.
        pub fn get_active_count(&self) -> u64 {
            if self.fee_mode != FEE_MODE_PUBLIC {
                self.assert_caller_is_member_or_admin();
            }
            self.decisions
                .iter()
                .filter(|d| d.status == STATUS_ACTIVE)
                .count() as u64
        }

        /// Return the current state version (monotonically increasing). Public.
        pub fn get_state_version(&self) -> u64 {
            self.state_version
        }

        // ------------------------------------------------------------------
        // Org vault management (OrgPays mode, admin only via deny_all)
        // ------------------------------------------------------------------

        /// Deposit XTR into the org vault. Admin only.
        pub fn deposit(&mut self, bucket: Bucket) {
            self.assert_caller_is_admin();
            self.org_vault
                .as_mut()
                .expect("Org vault not available (not in OrgPays mode)")
                .deposit(bucket);
        }

        /// Withdraw XTR from the org vault. Admin only. Returns a Bucket.
        pub fn withdraw(&mut self, amount: u64) -> Bucket {
            self.assert_caller_is_admin();
            self.org_vault
                .as_mut()
                .expect("Org vault not available (not in OrgPays mode)")
                .withdraw(Amount::new(amount as u128))
        }

        /// Get the org vault balance. Admin only.
        pub fn get_org_balance(&self) -> u64 {
            self.assert_caller_is_admin();
            self.org_vault
                .as_ref()
                .map(|v| v.balance().to_u64_checked().unwrap_or(0))
                .unwrap_or(0)
        }

        /// Pay network fees from the org vault. Only callable from within
        /// this component's transaction context (scoped access).
        pub fn pay_fee(&mut self, amount: u64) {
            assert!(
                self.fee_mode == FEE_MODE_ORG_PAYS,
                "pay_fee only available in OrgPays mode"
            );
            let vault = self.org_vault.as_mut().expect("Org vault not available");
            vault.pay_fee(Amount::new(amount as u128));
        }

        // ------------------------------------------------------------------
        // Internal helpers
        // ------------------------------------------------------------------

        fn assert_caller_is_admin(&self) {
            let caller = CallerContext::transaction_signer_public_key();
            assert!(caller == self.admin, "Caller is not admin");
        }

        fn assert_caller_is_member_or_admin(&self) {
            let caller = CallerContext::transaction_signer_public_key();
            assert!(
                caller == self.admin || self.members.contains(&caller),
                "Caller is not a member or admin"
            );
        }

        fn do_commit(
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
                assert!(
                    old.status == STATUS_ACTIVE,
                    "Can only supersede an active decision"
                );
                old.status = STATUS_SUPERSEDED;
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
                status: STATUS_ACTIVE,
            });

            self.next_id += 1;
            self.state_version += 1;
            id
        }
    }
}
