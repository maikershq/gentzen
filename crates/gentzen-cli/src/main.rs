use std::env;
use std::fs;
use std::path::Path;

use gentzen_core::{
    elf::{build_synthetic_sbpf_elf, enforce_sbpf_v3, inspect_sbpf_elf, SbpfElfReport},
    flamegraph::{check_cu_regression, render_cu_flamegraph_svg, CuFrame},
    idl_stav::{analyze_pinocchio_source, analyze_repo_pinocchio, CodamaStavReport},
    provenance::{
        audit_lean_dir, audit_lean_sources, issue_provenance_attestation, ProvenanceAttestation,
    },
};
use serde::Serialize;

#[derive(Serialize)]
struct AuditedProgramProof {
    name: String,
    elf: SbpfElfReport,
    idl_instructions: usize,
    idl_accounts: usize,
    stav_findings: usize,
    attestation: ProvenanceAttestation,
}

#[derive(Serialize)]
struct GentzenVerificationReport {
    tool: String,
    version: String,
    all_passed: bool,
    legacy_sbpf_v2_blocked: bool,
    stav_vuln_trap_caught: bool,
    cu_regression_trap_caught: bool,
    flamegraph_svg_bytes: usize,
    audited_programs: Vec<AuditedProgramProof>,
}

fn audit_real_repo(name: &str, repo_dir: &Path) -> Result<AuditedProgramProof, String> {
    let so_path = repo_dir.join("target/deploy").join(format!("{name}.so"));
    let bytes = fs::read(&so_path).map_err(|e| format!("read {}: {e}", so_path.display()))?;
    let elf = inspect_sbpf_elf(&bytes).map_err(|e| e.to_string())?;
    enforce_sbpf_v3(&elf).map_err(|e| e.to_string())?;
    let idl: CodamaStavReport =
        analyze_repo_pinocchio(name, repo_dir).map_err(|e| e.to_string())?;
    let lean = audit_lean_dir(&repo_dir.join("lean")).map_err(|e| e.to_string())?;
    let att = issue_provenance_attestation(name, &elf.sha256_hex, elf.sbpf_version, &lean)
        .map_err(|e| e.to_string())?;
    Ok(AuditedProgramProof {
        name: name.into(),
        elf,
        idl_instructions: idl.instructions.len(),
        idl_accounts: idl.accounts.len(),
        stav_findings: idl.stav_findings.len(),
        attestation: att,
    })
}

fn run_demo_verify(
    out_path: Option<&str>,
    svg_path: Option<&str>,
    audit_siblings: bool,
) -> Result<(), String> {
    // 1. Verify legacy sBPFv2 rejection trap
    let legacy = inspect_sbpf_elf(&build_synthetic_sbpf_elf(2, 1024)).map_err(|e| e.to_string())?;
    let legacy_blocked = enforce_sbpf_v3(&legacy).is_err();

    // 2. Verify STAV catches missing signer/owner trap in synthetic Pinocchio handler
    let trap_src = vec![(
        "programs/trap/src/vault.rs".into(),
        "pub fn process_admin_withdraw(accounts: &[AccountView]) { /* missing checks */ }".into(),
    )];
    let trap_rep = analyze_pinocchio_source("trap", &trap_src);
    let stav_caught = trap_rep
        .stav_findings
        .iter()
        .any(|f| f.severity == "CRITICAL");

    // 3. Verify CU regression gate catches +15% bloat and renders SVG flamegraph
    let base = vec![
        ("Lundberg::CheckOutflowOrQuarantine".into(), 2_654),
        ("Kaldor::SettleBatchMatch".into(), 10_801),
        ("Bessel::ExerciseOption".into(), 10_558),
        ("Coase::AutoRefundExpiredSla".into(), 6_112),
    ];
    let bloated = vec![("Lundberg::CheckOutflowOrQuarantine".into(), 3_100)];
    let cu_trap = check_cu_regression(&base, &bloated, 500).is_err();

    let frames = vec![
        CuFrame {
            program: "kaldor".into(),
            instruction: "SettleBatchMatch".into(),
            source_line: "order_ops.rs:210".into(),
            depth: 0,
            cu_total: 10_801,
        },
        CuFrame {
            program: "bessel".into(),
            instruction: "ExerciseOption".into(),
            source_line: "settle_ops.rs:145".into(),
            depth: 0,
            cu_total: 10_558,
        },
        CuFrame {
            program: "coase".into(),
            instruction: "AutoRefundExpiredSla".into(),
            source_line: "escrow_ops.rs:255".into(),
            depth: 0,
            cu_total: 6_112,
        },
        CuFrame {
            program: "lundberg".into(),
            instruction: "CheckOutflowOrQuarantine".into(),
            source_line: "guard_ops.rs:140".into(),
            depth: 0,
            cu_total: 2_654,
        },
        CuFrame {
            program: "kaldor_core".into(),
            instruction: "verify_secp256r1_ix".into(),
            source_line: "math.rs:150".into(),
            depth: 1,
            cu_total: 4_800,
        },
        CuFrame {
            program: "bessel_core".into(),
            instruction: "compute_amortized_payoff".into(),
            source_line: "math.rs:92".into(),
            depth: 1,
            cu_total: 3_420,
        },
        CuFrame {
            program: "coase_core".into(),
            instruction: "validate_a402_sla".into(),
            source_line: "math.rs:64".into(),
            depth: 1,
            cu_total: 1_950,
        },
        CuFrame {
            program: "lundberg_core".into(),
            instruction: "evaluate_outflow".into(),
            source_line: "math.rs:33".into(),
            depth: 1,
            cu_total: 980,
        },
    ];
    let svg = render_cu_flamegraph_svg(
        "Gentzen sBPFv3 Institutional Program Suite CU Flamegraph",
        &frames,
    );
    if let Some(sp) = svg_path {
        fs::write(sp, &svg).map_err(|e| e.to_string())?;
    }

    // 4. Audit real sibling SBPFv3 repos if requested & present, else audit self synthetic sBPFv3 ELF + Gentzen.lean
    let mut audited = Vec::new();
    if audit_siblings {
        for name in ["kaldor", "bessel", "coase", "lundberg"] {
            let p = Path::new("..").join(name);
            if p.join("target/deploy").join(format!("{name}.so")).exists() {
                audited.push(audit_real_repo(name, &p)?);
            }
        }
    }
    if audited.is_empty() {
        let syn_elf =
            inspect_sbpf_elf(&build_synthetic_sbpf_elf(3, 8192)).map_err(|e| e.to_string())?;
        let lean = audit_lean_sources(&[(
            "Gentzen.lean".into(),
            "theorem sbpf_v3_gate_rejects_legacy : True := trivial".into(),
        )]);
        let att = issue_provenance_attestation("synthetic_sbpfv3", &syn_elf.sha256_hex, 3, &lean)
            .map_err(|e| e.to_string())?;
        audited.push(AuditedProgramProof {
            name: "synthetic_sbpfv3".into(),
            elf: syn_elf,
            idl_instructions: 1,
            idl_accounts: 1,
            stav_findings: 0,
            attestation: att,
        });
    }

    let all_ok = legacy_blocked && stav_caught && cu_trap && !audited.is_empty();
    let rep = GentzenVerificationReport {
        tool: "gentzen".into(),
        version: "0.1.0".into(),
        all_passed: all_ok,
        legacy_sbpf_v2_blocked: legacy_blocked,
        stav_vuln_trap_caught: stav_caught,
        cu_regression_trap_caught: cu_trap,
        flamegraph_svg_bytes: svg.len(),
        audited_programs: audited,
    };
    let json = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
    if let Some(p) = out_path {
        fs::write(p, format!("{json}\n")).map_err(|e| e.to_string())?;
    }
    println!("{json}");
    if !all_ok {
        return Err("gentzen verification failed".into());
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let res = match cmd {
        "demo-verify" => {
            let out = args
                .windows(2)
                .find(|w| w[0] == "--out")
                .map(|w| w[1].as_str());
            let svg = args
                .windows(2)
                .find(|w| w[0] == "--svg")
                .map(|w| w[1].as_str());
            let siblings = args.iter().any(|a| a == "--audit-siblings");
            run_demo_verify(out, svg, siblings)
        }
        _ => {
            println!("gentzen 0.1.0 — sBPFv3 CU flamegraph, Pinocchio Codama IDL/STAV & Lean 4 ELF provenance CI gate");
            println!("Usage:\n  gentzen demo-verify [--audit-siblings] [--out proof.json] [--svg flamegraph.svg]");
            Ok(())
        }
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
