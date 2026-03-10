use tari_ootle_transaction::call_args;
use tari_template_lib::types::ComponentAddress;
use tari_template_test_tooling::TemplateTest;

#[test]
fn test_commit_and_query() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);

    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", call_args![], vec![]);

    // State version starts at 0
    let ver: u64 = test.call_method(component, "get_state_version", call_args![], vec![]);
    assert_eq!(ver, 0);

    // Commit a decision
    let title = b"encrypted-title-bytes".to_vec();
    let summary = b"encrypted-summary-bytes".to_vec();

    let id: u64 = test.call_method(
        component,
        "commit_decision",
        call_args![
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
    let ver: u64 = test.call_method(component, "get_state_version", call_args![], vec![]);
    assert_eq!(ver, 1);

    // Query all active
    let decisions: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_all",
        call_args![],
        vec![],
    );
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].category, "infrastructure");
    assert_eq!(decisions[0].tags, vec!["database", "migration"]);
    assert_eq!(decisions[0].rfc_link, "https://rfcs.example.com/001");
    assert_eq!(decisions[0].encrypted_title, b"encrypted-title-bytes".to_vec());

    // Query by category
    let infra: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_category",
        call_args!["infrastructure"],
        vec![],
    );
    assert_eq!(infra.len(), 1);

    // Query by category miss
    let empty: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_category",
        call_args!["security"],
        vec![],
    );
    assert_eq!(empty.len(), 0);

    // Query by tag
    let db_tagged: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_tag",
        call_args!["database"],
        vec![],
    );
    assert_eq!(db_tagged.len(), 1);

    // Query by tag miss
    let no_match: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_by_tag",
        call_args!["nonexistent"],
        vec![],
    );
    assert_eq!(no_match.len(), 0);

    // Count
    let count: u64 = test.call_method(component, "get_active_count", call_args![], vec![]);
    assert_eq!(count, 1);
}

#[test]
fn test_supersede_decision() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);

    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", call_args![], vec![]);

    // Commit first decision
    let _id1: u64 = test.call_method(
        component,
        "commit_decision",
        call_args![
            b"title-1".to_vec(),
            b"summary-1".to_vec(),
            "https://rfcs.example.com/001",
            "infrastructure",
            vec!["database"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    // Commit second that supersedes first
    let id2: u64 = test.call_method(
        component,
        "commit_decision",
        call_args![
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

    // State version should be 2 (two commits)
    let ver: u64 = test.call_method(component, "get_state_version", call_args![], vec![]);
    assert_eq!(ver, 2);

    // Only second decision is active
    let active: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_all",
        call_args![],
        vec![],
    );
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, 2);
    assert_eq!(active[0].supersedes, Some(1));

    // First decision still accessible but superseded
    let old: ootle_dag::Decision = test.call_method(
        component,
        "get_decision",
        call_args![1u64],
        vec![],
    );
    assert_eq!(old.status, 1); // Superseded

    // Count reflects only active
    let count: u64 = test.call_method(component, "get_active_count", call_args![], vec![]);
    assert_eq!(count, 1);
}

#[test]
fn test_revoke_decision() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);

    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", call_args![], vec![]);

    let _id: u64 = test.call_method(
        component,
        "commit_decision",
        call_args![
            b"title".to_vec(),
            b"summary".to_vec(),
            "https://rfcs.example.com/003",
            "security",
            vec!["auth"],
            Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    // Revoke it
    let _: () = test.call_method(
        component,
        "revoke_decision",
        call_args![1u64],
        vec![test.owner_proof()],
    );

    // State version = 2 (commit + revoke)
    let ver: u64 = test.call_method(component, "get_state_version", call_args![], vec![]);
    assert_eq!(ver, 2);

    // Should be gone from active queries
    let active: Vec<ootle_dag::Decision> = test.call_method(
        component,
        "query_all",
        call_args![],
        vec![],
    );
    assert_eq!(active.len(), 0);

    // But still retrievable by ID
    let revoked: ootle_dag::Decision = test.call_method(
        component,
        "get_decision",
        call_args![1u64],
        vec![],
    );
    assert_eq!(revoked.status, 2);

    // Count is 0
    let count: u64 = test.call_method(component, "get_active_count", call_args![], vec![]);
    assert_eq!(count, 0);
}

#[test]
fn test_multiple_categories_and_tags() {
    let mut test = TemplateTest::new(env!("CARGO_MANIFEST_DIR"), ["."]);

    let component: ComponentAddress =
        test.call_function("DecisionAugmentedGraph", "new", call_args![], vec![]);

    // Commit decisions across categories
    let _: u64 = test.call_method(
        component,
        "commit_decision",
        call_args![
            b"t1".to_vec(), b"s1".to_vec(),
            "", "infrastructure", vec!["database", "postgres"], Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );
    let _: u64 = test.call_method(
        component,
        "commit_decision",
        call_args![
            b"t2".to_vec(), b"s2".to_vec(),
            "", "security", vec!["auth", "oauth"], Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );
    let _: u64 = test.call_method(
        component,
        "commit_decision",
        call_args![
            b"t3".to_vec(), b"s3".to_vec(),
            "", "infrastructure", vec!["database", "redis"], Option::<u64>::None
        ],
        vec![test.owner_proof()],
    );

    // All active
    let all: Vec<ootle_dag::Decision> = test.call_method(
        component, "query_all", call_args![], vec![],
    );
    assert_eq!(all.len(), 3);

    // By category
    let infra: Vec<ootle_dag::Decision> = test.call_method(
        component, "query_by_category", call_args!["infrastructure"], vec![],
    );
    assert_eq!(infra.len(), 2);

    let sec: Vec<ootle_dag::Decision> = test.call_method(
        component, "query_by_category", call_args!["security"], vec![],
    );
    assert_eq!(sec.len(), 1);

    // By tag
    let db: Vec<ootle_dag::Decision> = test.call_method(
        component, "query_by_tag", call_args!["database"], vec![],
    );
    assert_eq!(db.len(), 2);

    let oauth: Vec<ootle_dag::Decision> = test.call_method(
        component, "query_by_tag", call_args!["oauth"], vec![],
    );
    assert_eq!(oauth.len(), 1);

    // Count
    let count: u64 = test.call_method(component, "get_active_count", call_args![], vec![]);
    assert_eq!(count, 3);

    // State version
    let ver: u64 = test.call_method(component, "get_state_version", call_args![], vec![]);
    assert_eq!(ver, 3);
}
