//! End-to-end regression: the top binary's `collect_findings` surfaces
//! `DEX_DUPLICATE_CLASS_DEF` Findings against a DEX with duplicate
//! `class_idx` rows. Closes the wiring gap the dex-side
//! `collect_duplicate_class_def_findings` walker alone cannot guarantee
//! — without the cap_findings extension at `commands/mod.rs`, the
//! walker's output would never reach the operator's audit envelope.

use std::path::PathBuf;

use droidsaw::commands::collect_findings;
use droidsaw::context::CrossLayerContext;

fn duplicate_class_def_seed() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("worktree has parent")
        .join("droidsaw-dex/fuzz/seeds/fuzz_parser/duplicate_class_def.dex")
}

#[test]
fn collect_findings_surfaces_dex_duplicate_class_def_against_fuzz_seed() {
    let path = duplicate_class_def_seed();
    assert!(
        path.exists(),
        "fuzz seed must exist at expected path: {}",
        path.display()
    );

    let ctx = CrossLayerContext::parse(&path, None).expect("seed parses as DEX");
    let findings = collect_findings(&ctx, 5.0).expect("collect_findings succeeds");
    let dup_findings: Vec<&droidsaw_common::finding::Finding> = findings
        .iter()
        .filter(|f| f.id == "DEX_DUPLICATE_CLASS_DEF")
        .collect();
    assert!(
        !dup_findings.is_empty(),
        "audit envelope must surface DEX_DUPLICATE_CLASS_DEF when the parsed DEX carries duplicate class_idx rows; got Finding ids: {:?}",
        findings.iter().map(|f| f.id.clone()).collect::<Vec<_>>()
    );
    for f in &dup_findings {
        assert_eq!(
            f.severity,
            droidsaw_common::finding::Severity::Medium,
            "DEX_DUPLICATE_CLASS_DEF must be Medium severity"
        );
        assert!(
            f.detail.contains("class_idx="),
            "detail must carry the shared class_idx for triage; got {:?}",
            f.detail
        );
    }
}
