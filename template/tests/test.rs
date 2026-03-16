use ootle_byte_type::ToByteType;
use tari_ootle_transaction::{Transaction, args};
use tari_template_lib::types::{ComponentAddress, constants::TARI_TOKEN};
use tari_template_test_tooling::TemplateTest;

// ==========================================================================
// Existing decision tests (updated for new constructor signature)
// ==========================================================================

/// Helper: create a MemberPays DAG component with the test owner as admin.
fn setup_member_pays() -> (TemplateTest, ComponentAddress) {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    // fee_mode 1 = MemberPays
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);
    (test, component)
}

#[test]
fn test_commit_and_query() {
    let (mut test, component) = setup_member_pays();

    // State version starts at 0
    let ver: u64 = test.call_method(component, "get_state_version", args![], vec![]);
    assert_eq!(ver, 0);

    // Commit a decision (owner is implicitly a member)
    let title = b"encrypted-title-bytes".to_vec();
    let summary = b"encrypted-summary-bytes".to_vec();

    let id: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            title,
            summary,
            "https://rfcs.example.com/001",
            "infrastructure",
            vec!["database", "migration"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );
    assert_eq!(id, 1);

    // State version incremented
    let ver: u64 = test.call_method(component, "get_state_version", args![], vec![]);
    assert_eq!(ver, 1);

    // Query all active
    let decisions: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_all",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].category, "infrastructure");
    assert_eq!(decisions[0].tags, vec!["database", "migration"]);
    assert_eq!(decisions[0].rfc_link, "https://rfcs.example.com/001");
    assert_eq!(
        decisions[0].encrypted_title,
        b"encrypted-title-bytes".to_vec()
    );

    // Query by category
    let infra: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_category",
        args!["infrastructure"],
        vec![test.owner_proof()],
    );
    assert_eq!(infra.len(), 1);

    // Query by category miss
    let empty: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_category",
        args!["security"],
        vec![test.owner_proof()],
    );
    assert_eq!(empty.len(), 0);

    // Query by tag
    let db_tagged: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_tag",
        args!["database"],
        vec![test.owner_proof()],
    );
    assert_eq!(db_tagged.len(), 1);

    // Query by tag miss
    let no_match: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_tag",
        args!["nonexistent"],
        vec![test.owner_proof()],
    );
    assert_eq!(no_match.len(), 0);

    // Count
    let count: u64 = test.call_method(
        component,
        "get_active_count",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(count, 1);
}

#[test]
fn test_supersede_decision() {
    let (mut test, component) = setup_member_pays();

    let _id1: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"title-1".to_vec(),
            b"summary-1".to_vec(),
            "https://rfcs.example.com/001",
            "infrastructure",
            vec!["database"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    let id2: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"title-2".to_vec(),
            b"summary-2".to_vec(),
            "https://rfcs.example.com/002",
            "infrastructure",
            vec!["database", "postgres"],
            Some(1u64)
        ],
        vec![test.owner_proof()],
    );
    assert_eq!(id2, 2);

    let ver: u64 = test.call_method(component, "get_state_version", args![], vec![]);
    assert_eq!(ver, 2);

    let active: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_all",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, 2);
    assert_eq!(active[0].supersedes, Some(1));

    let old: ootle_dag::Decision = test.call_method(
        component,
        "get_decision",
        args![1u64],
        vec![test.owner_proof()],
    );
    assert_eq!(old.status, 1);

    let count: u64 = test.call_method(
        component,
        "get_active_count",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(count, 1);
}

#[test]
fn test_revoke_decision() {
    let (mut test, component) = setup_member_pays();

    let _id: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"title".to_vec(),
            b"summary".to_vec(),
            "https://rfcs.example.com/003",
            "security",
            vec!["auth"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    let _: () = test.call_method(
        component,
        "revoke_decision",
        args![1u64],
        vec![test.owner_proof()],
    );

    let ver: u64 = test.call_method(component, "get_state_version", args![], vec![]);
    assert_eq!(ver, 2);

    let active: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_all",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(active.len(), 0);

    let revoked: ootle_dag::Decision = test.call_method(
        component,
        "get_decision",
        args![1u64],
        vec![test.owner_proof()],
    );
    assert_eq!(revoked.status, 2);

    let count: u64 = test.call_method(
        component,
        "get_active_count",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(count, 0);
}

#[test]
fn test_multiple_categories_and_tags() {
    let (mut test, component) = setup_member_pays();

    let _: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"t1".to_vec(),
            b"s1".to_vec(),
            "",
            "infrastructure",
            vec!["database", "postgres"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );
    let _: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"t2".to_vec(),
            b"s2".to_vec(),
            "",
            "security",
            vec!["auth", "oauth"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );
    let _: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"t3".to_vec(),
            b"s3".to_vec(),
            "",
            "infrastructure",
            vec!["database", "redis"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    let all: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_all",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(all.len(), 3);

    let infra: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_category",
        args!["infrastructure"],
        vec![test.owner_proof()],
    );
    assert_eq!(infra.len(), 2);

    let sec: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_category",
        args!["security"],
        vec![test.owner_proof()],
    );
    assert_eq!(sec.len(), 1);

    let db: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_tag",
        args!["database"],
        vec![test.owner_proof()],
    );
    assert_eq!(db.len(), 2);

    let oauth: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_tag",
        args!["oauth"],
        vec![test.owner_proof()],
    );
    assert_eq!(oauth.len(), 1);

    let count: u64 = test.call_method(
        component,
        "get_active_count",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(count, 3);

    let ver: u64 = test.call_method(component, "get_state_version", args![], vec![]);
    assert_eq!(ver, 3);
}

// ==========================================================================
// Membership management tests
// ==========================================================================

#[test]
fn test_admin_can_add_member() {
    let (mut test, component) = setup_member_pays();

    let (_member_proof, member_pk, _member_sk) = test.create_owner_proof();
    let member_pk_bytes = member_pk.to_byte_type();

    // Admin adds member
    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk_bytes],
        vec![test.owner_proof()],
    );

    // Verify member is listed
    let members: Vec<tari_template_lib::types::crypto::RistrettoPublicKeyBytes> = test.call_method(
        component,
        "list_members",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(members.len(), 1);

    // is_member returns true
    let is_mem: bool =
        test.call_method(component, "is_member", args![member_pk_bytes], vec![]);
    assert!(is_mem);
}

#[test]
fn test_admin_can_remove_member() {
    let (mut test, component) = setup_member_pays();

    let (_member_proof, member_pk, _member_sk) = test.create_owner_proof();
    let member_pk_bytes = member_pk.to_byte_type();

    // Add then remove
    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk_bytes],
        vec![test.owner_proof()],
    );
    let _: () = test.call_method(
        component,
        "remove_member",
        args![member_pk_bytes],
        vec![test.owner_proof()],
    );

    let is_mem: bool =
        test.call_method(component, "is_member", args![member_pk_bytes], vec![]);
    assert!(!is_mem);
}

#[test]
fn test_admin_is_implicitly_a_member() {
    let (mut test, component) = setup_member_pays();

    // Admin should be able to commit without being explicitly added
    let id: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"title".to_vec(),
            b"summary".to_vec(),
            "",
            "infrastructure",
            vec!["test"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );
    assert_eq!(id, 1);
}

#[test]
fn test_non_admin_cannot_add_member() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    let (_member_proof, member_pk, member_sk) = test.create_owner_proof();
    let (_other_proof, other_pk, _other_sk) = test.create_owner_proof();

    // Add member first
    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk.to_byte_type()],
        vec![test.owner_proof()],
    );

    // Member tries to add another member — should fail
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(component, "add_member", args![other_pk.to_byte_type()])
            .build_and_seal(&member_sk),
        vec![],
    );
}

#[test]
fn test_non_admin_cannot_remove_member() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    let (_m1_proof, m1_pk, m1_sk) = test.create_owner_proof();
    let (_m2_proof, m2_pk, _m2_sk) = test.create_owner_proof();

    // Admin adds both members
    let _: () = test.call_method(
        component,
        "add_member",
        args![m1_pk.to_byte_type()],
        vec![test.owner_proof()],
    );
    let _: () = test.call_method(
        component,
        "add_member",
        args![m2_pk.to_byte_type()],
        vec![test.owner_proof()],
    );

    // Member1 tries to remove member2 — should fail
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(component, "remove_member", args![m2_pk.to_byte_type()])
            .build_and_seal(&m1_sk),
        vec![],
    );
}

#[test]
fn test_transfer_admin() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    let old_admin_sk = test.secret_key().clone();

    let (_new_admin_proof, new_admin_pk, new_admin_sk) = test.create_owner_proof();
    let new_admin_pk_bytes = new_admin_pk.to_byte_type();

    // Transfer admin
    let _: () = test.call_method(
        component,
        "transfer_admin",
        args![new_admin_pk_bytes],
        vec![test.owner_proof()],
    );

    // New admin can add members
    let (_member_proof, member_pk, _member_sk) = test.create_owner_proof();
    test.execute_expect_success(
        Transaction::builder_localnet()
            .call_method(component, "add_member", args![member_pk.to_byte_type()])
            .build_and_seal(&new_admin_sk),
        vec![],
    );

    // Old admin can no longer add members
    let (_other_proof, other_pk, _other_sk) = test.create_owner_proof();
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(component, "add_member", args![other_pk.to_byte_type()])
            .build_and_seal(&old_admin_sk),
        vec![],
    );
}

// ==========================================================================
// Member-only access tests (MemberPays mode)
// ==========================================================================

#[test]
fn test_member_can_commit_decision() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    let (_member_proof, member_pk, member_sk) = test.create_owner_proof();

    // Admin adds member
    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk.to_byte_type()],
        vec![test.owner_proof()],
    );

    // Member commits a decision
    let result = test.execute_expect_success(
        Transaction::builder_localnet()
            .call_method(
                component,
                "commit_decision",
                args![
                    b"member-title".to_vec(),
                    b"member-summary".to_vec(),
                    String::new(),
                    "architecture",
                    vec!["api"],
                    Option::<u64>::None
                ],
            )
            .build_and_seal(&member_sk),
        vec![],
    );
    assert!(!result.finalize.execution_results.is_empty());
}

#[test]
fn test_non_member_cannot_commit_decision() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    let (_stranger_proof, _stranger_pk, stranger_sk) = test.create_owner_proof();

    // Stranger tries to commit — should fail
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(
                component,
                "commit_decision",
                args![
                    b"hacker-title".to_vec(),
                    b"hacker-summary".to_vec(),
                    String::new(),
                    "infrastructure",
                    vec!["hack"],
                    Option::<u64>::None
                ],
            )
            .build_and_seal(&stranger_sk),
        vec![],
    );
}

#[test]
fn test_non_member_cannot_revoke_decision() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    // Admin commits a decision
    let _id: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"t".to_vec(),
            b"s".to_vec(),
            "",
            "infrastructure",
            vec!["test"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    // Stranger tries to revoke
    let (_stranger_proof, _stranger_pk, stranger_sk) = test.create_owner_proof();
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(component, "revoke_decision", args![1u64])
            .build_and_seal(&stranger_sk),
        vec![],
    );
}

#[test]
fn test_removed_member_cannot_commit() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    let (_member_proof, member_pk, member_sk) = test.create_owner_proof();

    // Add then remove
    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk.to_byte_type()],
        vec![test.owner_proof()],
    );
    let _: () = test.call_method(
        component,
        "remove_member",
        args![member_pk.to_byte_type()],
        vec![test.owner_proof()],
    );

    // Removed member tries to commit — should fail
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(
                component,
                "commit_decision",
                args![
                    b"removed-title".to_vec(),
                    b"removed-summary".to_vec(),
                    String::new(),
                    "infrastructure",
                    vec!["test"],
                    Option::<u64>::None
                ],
            )
            .build_and_seal(&member_sk),
        vec![],
    );
}

// ==========================================================================
// Read access tests — members-only reads in MemberPays mode
// ==========================================================================

#[test]
fn test_member_can_query() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    let (_member_proof, member_pk, member_sk) = test.create_owner_proof();
    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk.to_byte_type()],
        vec![test.owner_proof()],
    );

    // Admin commits a decision
    let _: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"t".to_vec(),
            b"s".to_vec(),
            "",
            "infra",
            vec!["db"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    // Member can query
    let result = test.execute_expect_success(
        Transaction::builder_localnet()
            .call_method(component, "query_all", args![])
            .build_and_seal(&member_sk),
        vec![],
    );
    assert!(!result.finalize.execution_results.is_empty());
}

#[test]
fn test_non_member_cannot_query_in_member_pays_mode() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![1u8], vec![]);

    // Commit a decision as admin
    let _: u64 = test.call_method(
        component,
        "commit_decision",
        args![
            b"t".to_vec(),
            b"s".to_vec(),
            "",
            "infra",
            vec!["db"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    // Stranger tries to query — should fail in MemberPays mode
    let (_stranger_proof, _stranger_pk, stranger_sk) = test.create_owner_proof();
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(component, "query_all", args![])
            .build_and_seal(&stranger_sk),
        vec![],
    );
}

// ==========================================================================
// Fee mode: PublicFixedFee (mode 2)
// ==========================================================================

#[test]
fn test_public_fixed_fee_anyone_can_commit_with_fee() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);

    // fee_mode 2 = PublicFixedFee, public_fee = 100
    let component: ComponentAddress = test.call_function(
        "DecisionAugmentedGraph",
        "new_public",
        args![100u64],
        vec![],
    );

    // A random person commits a decision (no membership required)
    let (_user_proof, _user_pk, user_sk) = test.create_owner_proof();
    let (user_account, user_account_proof, _) = test.create_funded_account();

    // User must pay the fixed fee by passing a bucket
    let result = test.execute_expect_success(
        Transaction::builder_localnet()
            .call_method(user_account, "withdraw", args![TARI_TOKEN, 100u64])
            .put_last_instruction_output_on_workspace("fee_bucket")
            .call_method(
                component,
                "commit_decision_public",
                args![
                    b"public-title".to_vec(),
                    b"public-summary".to_vec(),
                    String::new(),
                    "infrastructure",
                    vec!["test"],
                    Option::<u64>::None,
                    Workspace("fee_bucket")
                ],
            )
            .build_and_seal(&user_sk),
        vec![user_account_proof],
    );
    assert!(!result.finalize.execution_results.is_empty());
}

#[test]
fn test_public_fixed_fee_rejects_insufficient_fee() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);

    // fee_mode 2, public_fee = 100
    let component: ComponentAddress = test.call_function(
        "DecisionAugmentedGraph",
        "new_public",
        args![100u64],
        vec![],
    );

    let (_user_proof, _user_pk, user_sk) = test.create_owner_proof();
    let (user_account, user_account_proof, _) = test.create_funded_account();

    // User tries to pay only 50 — should fail
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(user_account, "withdraw", args![TARI_TOKEN, 50u64])
            .put_last_instruction_output_on_workspace("fee_bucket")
            .call_method(
                component,
                "commit_decision_public",
                args![
                    b"cheap-title".to_vec(),
                    b"cheap-summary".to_vec(),
                    String::new(),
                    "infrastructure",
                    vec!["test"],
                    Option::<u64>::None,
                    Workspace("fee_bucket")
                ],
            )
            .build_and_seal(&user_sk),
        vec![user_account_proof],
    );
}

// ==========================================================================
// Fee mode: OrgPays (mode 0)
// ==========================================================================

#[test]
fn test_org_pays_admin_can_deposit() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![0u8], vec![]);

    let (admin_account, admin_proof, _) = test.create_funded_account();
    let admin_sk = test.secret_key().clone();

    // Admin deposits XTR into the org vault
    let result = test.execute_expect_success(
        Transaction::builder_localnet()
            .call_method(admin_account, "withdraw", args![TARI_TOKEN, 10000u64])
            .put_last_instruction_output_on_workspace("deposit_bucket")
            .call_method(component, "deposit", args![Workspace("deposit_bucket")])
            .build_and_seal(&admin_sk),
        vec![test.owner_proof(), admin_proof],
    );
    assert!(!result.finalize.execution_results.is_empty());
}

#[test]
fn test_org_pays_get_balance() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![0u8], vec![]);

    // Balance starts at 0
    let balance: u64 = test.call_method(
        component,
        "get_org_balance",
        args![],
        vec![test.owner_proof()],
    );
    assert_eq!(balance, 0);
}

#[test]
fn test_org_pays_non_admin_cannot_deposit() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![0u8], vec![]);

    let (_member_proof, member_pk, member_sk) = test.create_owner_proof();
    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk.to_byte_type()],
        vec![test.owner_proof()],
    );

    let (member_account, member_account_proof, _) = test.create_funded_account();

    // Member tries to deposit — should fail (admin only)
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(member_account, "withdraw", args![TARI_TOKEN, 1000u64])
            .put_last_instruction_output_on_workspace("deposit_bucket")
            .call_method(component, "deposit", args![Workspace("deposit_bucket")])
            .build_and_seal(&member_sk),
        vec![member_account_proof],
    );
}

#[test]
fn test_org_pays_admin_can_withdraw() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);
    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", args![0u8], vec![]);

    let (admin_account, admin_proof, _) = test.create_funded_account();
    let admin_sk = test.secret_key().clone();

    // Deposit first
    test.execute_expect_success(
        Transaction::builder_localnet()
            .call_method(admin_account, "withdraw", args![TARI_TOKEN, 10000u64])
            .put_last_instruction_output_on_workspace("deposit_bucket")
            .call_method(component, "deposit", args![Workspace("deposit_bucket")])
            .build_and_seal(&admin_sk),
        vec![test.owner_proof(), admin_proof.clone()],
    );

    // Admin withdraws some funds back
    let result = test.execute_expect_success(
        Transaction::builder_localnet()
            .call_method(component, "withdraw", args![5000u64])
            .put_last_instruction_output_on_workspace("withdrawn")
            .call_method(admin_account, "deposit", args![Workspace("withdrawn")])
            .build_and_seal(&admin_sk),
        vec![test.owner_proof(), admin_proof],
    );
    assert!(!result.finalize.execution_results.is_empty());
}

// ==========================================================================
// State version tracks membership changes
// ==========================================================================

#[test]
fn test_state_version_increments_on_membership_changes() {
    let (mut test, component) = setup_member_pays();

    let ver0: u64 = test.call_method(component, "get_state_version", args![], vec![]);
    assert_eq!(ver0, 0);

    let (_member_proof, member_pk, _member_sk) = test.create_owner_proof();

    // Add member bumps version
    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk.to_byte_type()],
        vec![test.owner_proof()],
    );
    let ver1: u64 = test.call_method(component, "get_state_version", args![], vec![]);
    assert_eq!(ver1, 1);

    // Remove member bumps version
    let _: () = test.call_method(
        component,
        "remove_member",
        args![member_pk.to_byte_type()],
        vec![test.owner_proof()],
    );
    let ver2: u64 = test.call_method(component, "get_state_version", args![], vec![]);
    assert_eq!(ver2, 2);
}

// ==========================================================================
// Cannot add duplicate member
// ==========================================================================

#[test]
fn test_cannot_add_duplicate_member() {
    let (mut test, component) = setup_member_pays();

    let (_member_proof, member_pk, _member_sk) = test.create_owner_proof();
    let member_pk_bytes = member_pk.to_byte_type();

    let _: () = test.call_method(
        component,
        "add_member",
        args![member_pk_bytes],
        vec![test.owner_proof()],
    );

    // Adding same member again should fail
    let admin_sk = test.secret_key().clone();
    let _reason = test.execute_expect_failure(
        Transaction::builder_localnet()
            .call_method(component, "add_member", args![member_pk_bytes])
            .build_and_seal(&admin_sk),
        vec![test.owner_proof()],
    );
}
