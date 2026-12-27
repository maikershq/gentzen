use serde::{Deserialize, Serialize};

use crate::GentzenError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuFrame {
    pub program: String,
    pub instruction: String,
    pub source_line: String,
    pub depth: u32,
    pub cu_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuRegressionItem {
    pub instruction: String,
    pub baseline_cu: u64,
    pub candidate_cu: u64,
    pub delta_cu: i64,
    pub delta_bps: i64,
    pub regressed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuGateReport {
    pub max_allowed_regression_bps: u64,
    pub passed: bool,
    pub items: Vec<CuRegressionItem>,
}

/// Evaluates candidate instruction CU benchmarks against baseline with strict bps tolerance.
pub fn check_cu_regression(
    baseline: &[(String, u64)],
    candidate: &[(String, u64)],
    max_regression_bps: u64,
) -> Result<CuGateReport, GentzenError> {
    let mut items = Vec::new();
    let mut first_err: Option<GentzenError> = None;

    for (name, cand_cu) in candidate {
        let base_cu = baseline
            .iter()
            .find(|(b, _)| b == name)
            .map(|(_, v)| *v)
            .unwrap_or(*cand_cu);
        let delta = (*cand_cu as i64) - (base_cu as i64);
        let delta_bps = if base_cu == 0 {
            0
        } else {
            ((delta as i128) * 10_000 / (base_cu as i128)) as i64
        };
        let regressed = delta > 0 && (delta_bps as u64) > max_regression_bps;
        if regressed && first_err.is_none() {
            first_err = Some(GentzenError::CuRegressionExceeded {
                baseline: base_cu,
                candidate: *cand_cu,
                delta_bps: delta_bps as u64,
                max_bps: max_regression_bps,
            });
        }
        items.push(CuRegressionItem {
            instruction: name.clone(),
            baseline_cu: base_cu,
            candidate_cu: *cand_cu,
            delta_cu: delta,
            delta_bps,
            regressed,
        });
    }

    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(CuGateReport {
        max_allowed_regression_bps: max_regression_bps,
        passed: true,
        items,
    })
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Renders a crisp, white-background SVG CU flamegraph from hierarchical instruction frames.
pub fn render_cu_flamegraph_svg(title: &str, frames: &[CuFrame]) -> String {
    let width = 960u32;
    let row_h = 28u32;
    let pad = 20u32;
    let max_depth = frames.iter().map(|f| f.depth).max().unwrap_or(0);
    let height = 90 + (max_depth + 1) * (row_h + 6) + pad;
    let root_cu = frames
        .iter()
        .filter(|f| f.depth == 0)
        .map(|f| f.cu_total)
        .sum::<u64>()
        .max(1);

    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\">\n\
         <rect width=\"100%\" height=\"100%\" fill=\"#FFFFFF\"/>\n\
         <text x=\"20\" y=\"32\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"16\" font-weight=\"bold\" fill=\"#0F172A\">{}</text>\n\
         <text x=\"20\" y=\"52\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11\" fill=\"#475569\">Total Root CU: {} · Line-Attributed sBPFv3 Compute Profile</text>\n",
        xml_esc(title),
        root_cu
    );

    let palette = ["#DBEAFE", "#D1FAE5", "#FEF3C7", "#FEE2E2", "#E0E7FF"];
    let strokes = ["#1D4ED8", "#047857", "#B45309", "#B91C1C", "#4338CA"];

    let mut cursor_x_by_depth: std::collections::BTreeMap<u32, f64> =
        std::collections::BTreeMap::new();
    let usable_w = (width - 2 * pad) as f64;

    for (idx, f) in frames.iter().enumerate() {
        let w = ((f.cu_total as f64 / root_cu as f64) * usable_w).max(60.0);
        let x = *cursor_x_by_depth.entry(f.depth).or_insert(pad as f64);
        let clamped_w = w.min((pad as f64 + usable_w - x).max(40.0));
        let y = 70 + f.depth * (row_h + 6);
        let ci = idx % palette.len();
        let pct = (f.cu_total as f64 * 100.0) / (root_cu as f64);
        svg.push_str(&format!(
            "<rect x=\"{x:.1}\" y=\"{y}\" width=\"{clamped_w:.1}\" height=\"{row_h}\" rx=\"4\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1.2\"/>\n\
             <text x=\"{:.1}\" y=\"{}\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11\" fill=\"#0F172A\">{}::{} ({} CU · {:.1}%)</text>\n",
            palette[ci],
            strokes[ci],
            x + 6.0,
            y + 18,
            xml_esc(&f.program),
            xml_esc(&f.instruction),
            f.cu_total,
            pct
        ));
        *cursor_x_by_depth.entry(f.depth).or_insert(pad as f64) += clamped_w + 4.0;
    }
    svg.push_str("</svg>\n");
    svg
}
