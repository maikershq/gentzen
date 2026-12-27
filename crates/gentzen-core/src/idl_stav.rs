use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::GentzenError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodamaInstruction {
    pub name: String,
    pub source_file: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodamaAccount {
    pub name: String,
    pub discriminator: String,
    pub source_file: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StavFinding {
    pub severity: String,
    pub file: String,
    pub handler: String,
    pub issue: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodamaStavReport {
    pub kind: String,
    pub standard: String,
    pub program_name: String,
    pub instructions: Vec<CodamaInstruction>,
    pub accounts: Vec<CodamaAccount>,
    pub safety_checks_observed: SafetyChecklist,
    pub stav_findings: Vec<StavFinding>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyChecklist {
    pub has_signer_checks: bool,
    pub has_owner_checks: bool,
    pub has_writable_checks: bool,
    pub has_pda_derivation: bool,
    pub has_checked_math: bool,
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), GentzenError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| GentzenError::Io(e.to_string()))? {
        let p = entry.map_err(|e| GentzenError::Io(e.to_string()))?.path();
        if p.is_dir() {
            collect_rs_files(&p, out)?;
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
    Ok(())
}

/// Static Pinocchio/Native Rust extractor producing Codama-compatible JSON IDL + STAV safety findings.
pub fn analyze_pinocchio_source(
    program_name: &str,
    source_files: &[(String, String)],
) -> CodamaStavReport {
    let mut instructions = Vec::new();
    let mut accounts = Vec::new();
    let mut checklist = SafetyChecklist::default();
    let mut findings = Vec::new();

    for (fname, content) in source_files {
        if content.contains("is_signer") {
            checklist.has_signer_checks = true;
        }
        if content.contains("owned_by")
            || content.contains(".owner()")
            || content.contains("program_id")
        {
            checklist.has_owner_checks = true;
        }
        if content.contains("is_writable") {
            checklist.has_writable_checks = true;
        }
        if content.contains("find_pda")
            || content.contains("find_program_address")
            || content.contains("create_program_address")
        {
            checklist.has_pda_derivation = true;
        }
        if content.contains("checked_add")
            || content.contains("checked_sub")
            || content.contains("checked_mul")
        {
            checklist.has_checked_math = true;
        }

        for (i, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("pub fn process_") {
                let name = rest
                    .split('(')
                    .next()
                    .unwrap_or("unknown")
                    .trim()
                    .to_string();
                instructions.push(CodamaInstruction {
                    name: name.clone(),
                    source_file: fname.clone(),
                    line: i + 1,
                });
                // STAV heuristic: check local file for signer/owner verification when handler exists
                let is_privileged = name.contains("admin")
                    || name.contains("authority")
                    || name.contains("pause")
                    || name.contains("withdraw")
                    || name.contains("settle")
                    || name.contains("veto")
                    || name.contains("register");
                if is_privileged && !content.contains("is_signer") {
                    findings.push(StavFinding {
                        severity: "CRITICAL".into(),
                        file: fname.clone(),
                        handler: format!("process_{name}"),
                        issue: "missing is_signer() verification in privileged Pinocchio handler"
                            .into(),
                    });
                }
                if !content.contains("owned_by") && !content.contains(".owner()") {
                    findings.push(StavFinding {
                        severity: "HIGH".into(),
                        file: fname.clone(),
                        handler: format!("process_{name}"),
                        issue: "missing account owner check in handler module".into(),
                    });
                }
            }
            if trimmed.starts_with("pub const ")
                && trimmed.contains("DISC")
                && trimmed.contains("b\"")
            {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                let cname = parts
                    .get(2)
                    .unwrap_or(&"DISC")
                    .trim_end_matches(':')
                    .to_string();
                let disc = trimmed
                    .split("b\"")
                    .nth(1)
                    .and_then(|s| s.split('"').next())
                    .unwrap_or("")
                    .to_string();
                accounts.push(CodamaAccount {
                    name: cname,
                    discriminator: disc,
                    source_file: fname.clone(),
                });
            }
        }
    }

    CodamaStavReport {
        kind: "rootNode".into(),
        standard: "codama-1.0".into(),
        program_name: program_name.into(),
        instructions,
        accounts,
        safety_checks_observed: checklist,
        stav_findings: findings,
    }
}

pub fn analyze_repo_pinocchio(
    program_name: &str,
    repo_root: &Path,
) -> Result<CodamaStavReport, GentzenError> {
    let mut paths = Vec::new();
    collect_rs_files(&repo_root.join("programs"), &mut paths)?;
    collect_rs_files(
        &repo_root
            .join("crates")
            .join(format!("{program_name}-core")),
        &mut paths,
    )?;
    paths.sort();
    let mut sources = Vec::new();
    for p in paths {
        let rel = p
            .strip_prefix(repo_root)
            .unwrap_or(&p)
            .to_string_lossy()
            .to_string();
        let body = fs::read_to_string(&p).map_err(|e| GentzenError::Io(e.to_string()))?;
        sources.push((rel, body));
    }
    Ok(analyze_pinocchio_source(program_name, &sources))
}
