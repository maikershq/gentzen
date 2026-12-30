use proptest::prelude::*;

use crate::{
    elf::{build_synthetic_sbpf_elf, enforce_sbpf_v3, inspect_sbpf_elf},
    flamegraph::{check_cu_regression, render_cu_flamegraph_svg, CuFrame},
    idl_stav::analyze_pinocchio_source,
    provenance::{audit_lean_sources, issue_provenance_attestation},
    GentzenError,
};

#[test]
fn epoch_1111_elf_gate_blocks_legacy_and_accepts_sbpf_v3() {
    let legacy = build_synthetic_sbpf_elf(2, 1024);
    let r_leg = inspect_sbpf_elf(&legacy).unwrap();
    assert!(!r_leg.epoch_1111_compliant);
    assert_eq!(
        enforce_sbpf_v3(&r_leg).unwrap_err(),
        GentzenError::LegacySbpfRejected { version: 2 }
    );

    let v3 = build_synthetic_sbpf_elf(3, 4096);
    let r_v3 = inspect_sbpf_elf(&v3).unwrap();
    assert!(r_v3.epoch_1111_compliant);
    assert_eq!(r_v3.estimated_instructions, 512);
    enforce_sbpf_v3(&r_v3).unwrap();
}

#[test]
fn cu_flamegraph_and_pr_regression_gate() {
    let base = vec![
        ("CheckOutflowOrQuarantine".into(), 2_654),
        ("SettleBatchMatch".into(), 10_801),
    ];
    let ok_cand = vec![
        ("CheckOutflowOrQuarantine".into(), 2_700),
        ("SettleBatchMatch".into(), 10_850),
    ];
    assert!(check_cu_regression(&base, &ok_cand, 500).unwrap().passed);

    let bad_cand = vec![("CheckOutflowOrQuarantine".into(), 3_500)];
    assert!(matches!(
        check_cu_regression(&base, &bad_cand, 500).unwrap_err(),
        GentzenError::CuRegressionExceeded { .. }
    ));

    let frames = vec![
        CuFrame {
            program: "levee".into(),
            instruction: "CheckOutflowOrQuarantine".into(),
            source_line: "guard_ops.rs:140".into(),
            depth: 0,
            cu_total: 2_654,
        },
        CuFrame {
            program: "levee_core".into(),
            instruction: "evaluate_outflow".into(),
            source_line: "math.rs:33".into(),
            depth: 1,
            cu_total: 980,
        },
    ];
    let svg = render_cu_flamegraph_svg("Levee Fast Path", &frames);
    assert!(svg.contains("<svg") && svg.contains("2654 CU") && svg.contains("<clipPath"));
}

#[test]
fn stav_detects_missing_signer_and_owner_and_provenance_rejects_custom_axiom() {
    let buggy_src = vec![(
        "programs/vuln/src/admin.rs".into(),
        "pub fn process_admin_withdraw(accts: &[AccountView]) { /* missing checks */ }".into(),
    )];
    let rep = analyze_pinocchio_source("vuln", &buggy_src);
    assert!(rep.stav_findings.iter().any(|f| f.severity == "CRITICAL"));
    assert!(rep.stav_findings.iter().any(|f| f.severity == "HIGH"));

    let bad_lean = audit_lean_sources(&[(
        "Bad.lean".into(),
        "axiom fake_solvency : True\ntheorem t : True := fake_solvency".into(),
    )]);
    assert!(issue_provenance_attestation("vuln", "abcd", 3, &bad_lean).is_err());

    let good_lean = audit_lean_sources(&[(
        "Good.lean".into(),
        "theorem conservation (a b : Nat) : a + b = b + a := by omega".into(),
    )]);
    let att = issue_provenance_attestation("unmoved", "283c37eb", 3, &good_lean).unwrap();
    assert_eq!(att.theorem_count, 1);
    assert!(att.zero_sorry && att.core_axioms_only);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]
    #[test]
    fn fuzz_cu_regression_gate_bounds(
        base in 100u64..200_000,
        delta in 0u64..50_000,
        max_bps in 0u64..2_000,
    ) {
        let cand = base + delta;
        let actual_bps = (delta as u128 * 10_000 / base as u128) as u64;
        let res = check_cu_regression(&[("ix".into(), base)], &[("ix".into(), cand)], max_bps);
        if actual_bps > max_bps {
            prop_assert!(res.is_err());
        } else {
            prop_assert!(res.is_ok());
        }
    }
}
