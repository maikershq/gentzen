use std::collections::BTreeMap;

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
        .replace('"', "&quot;")
}

fn fit_bar_label(f: &CuFrame, pct: f64, bar_w: f64) -> String {
    let avail = (bar_w - 10.0).max(0.0);
    let max_chars = (avail / 6.5) as usize;
    if max_chars < 3 {
        return String::new();
    }
    let candidates = [
        format!(
            "{}::{} ({} CU · {:.1}%)",
            f.program, f.instruction, f.cu_total, pct
        ),
        format!("{}::{} ({:.1}%)", f.program, f.instruction, pct),
        format!("{} ({:.1}%)", f.instruction, pct),
        format!("{} ({:.1}%)", f.program, pct),
        f.program.clone(),
        format!("{pct:.1}%"),
    ];
    for c in &candidates {
        if c.chars().count() <= max_chars {
            return c.clone();
        }
    }
    String::new()
}

fn palette_index(program: &str, fallback: usize) -> usize {
    let root = program.strip_suffix("_core").unwrap_or(program);
    let mut h = 0usize;
    for b in root.bytes() {
        h = h.wrapping_mul(31).wrapping_add(b as usize);
    }
    if root.is_empty() {
        fallback % 5
    } else {
        h % 5
    }
}

/// Renders a crisp, white-background SVG CU flamegraph with clipped bar labels,
/// parent-aligned child frames, hover tooltips, and a readable breakdown table.
pub fn render_cu_flamegraph_svg(title: &str, frames: &[CuFrame]) -> String {
    let width = 1040u32;
    let pad = 24u32;
    let bar_h = 34u32;
    let bar_gap = 8u32;
    let col_gap = 6.0f64;
    let max_depth = frames.iter().map(|f| f.depth).max().unwrap_or(0);
    let bars_top = 78u32;
    let bars_h = (max_depth + 1) * bar_h + max_depth * bar_gap;
    let table_top = bars_top + bars_h + 26;
    let table_row_h = 26u32;
    let height = table_top + 28 + (frames.len() as u32) * table_row_h + 20;

    let root_cu = frames
        .iter()
        .filter(|f| f.depth == 0)
        .map(|f| f.cu_total)
        .sum::<u64>()
        .max(1);

    let usable_w = (width - 2 * pad) as f64;
    let root_count = frames.iter().filter(|f| f.depth == 0).count();
    let root_span_w = (usable_w - (root_count.saturating_sub(1) as f64) * col_gap).max(100.0);

    // Precompute root spans so matching *_core child frames align directly underneath their parent.
    let mut root_spans: BTreeMap<String, (f64, f64, usize)> = BTreeMap::new();
    let mut root_cursor = pad as f64;
    let mut root_color_idx = 0usize;
    let mut placements: Vec<(f64, f64, u32, usize)> = Vec::with_capacity(frames.len());
    let mut fallback_cursors: BTreeMap<u32, f64> = BTreeMap::new();

    for f in frames {
        if f.depth == 0 {
            let raw_w = (f.cu_total as f64 / root_cu as f64) * root_span_w;
            let remain = (pad as f64 + usable_w - root_cursor).max(24.0);
            let w = raw_w.clamp(48.0, remain);
            let ci = root_color_idx % 5;
            root_color_idx += 1;
            root_spans.insert(f.program.clone(), (root_cursor, w, ci));
            placements.push((root_cursor, w, bars_top, ci));
            root_cursor += w + col_gap;
        } else {
            let parent_key = f.program.strip_suffix("_core").unwrap_or(&f.program);
            let y = bars_top + f.depth * (bar_h + bar_gap);
            if let Some(&(px, pw, ci)) = root_spans.get(parent_key) {
                let raw_w = (f.cu_total as f64 / root_cu as f64) * root_span_w;
                let w = raw_w.clamp(36.0, pw);
                placements.push((px, w, y, ci));
            } else {
                let x = *fallback_cursors.entry(f.depth).or_insert(pad as f64);
                let raw_w = (f.cu_total as f64 / root_cu as f64) * root_span_w;
                let remain = (pad as f64 + usable_w - x).max(24.0);
                let w = raw_w.clamp(36.0, remain);
                let ci = palette_index(&f.program, placements.len());
                placements.push((x, w, y, ci));
                *fallback_cursors.entry(f.depth).or_insert(pad as f64) += w + col_gap;
            }
        }
    }

    let palette = ["#DBEAFE", "#D1FAE5", "#FEF3C7", "#FEE2E2", "#E0E7FF"];
    let strokes = ["#1D4ED8", "#047857", "#B45309", "#B91C1C", "#4338CA"];

    let mut defs = String::from("<defs>\n");
    for (idx, &(x, w, y, _)) in placements.iter().enumerate() {
        let cw = (w - 8.0).max(0.0);
        defs.push_str(&format!(
            "  <clipPath id=\"clip-{idx}\"><rect x=\"{:.1}\" y=\"{y}\" width=\"{cw:.1}\" height=\"{bar_h}\"/></clipPath>\n",
            x + 4.0
        ));
    }
    defs.push_str("</defs>\n");

    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\">\n\
         {defs}\
         <rect width=\"100%\" height=\"100%\" rx=\"8\" fill=\"#FFFFFF\" stroke=\"#E2E8F0\" stroke-width=\"1\"/>\n\
         <text x=\"{pad}\" y=\"36\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"18\" font-weight=\"bold\" fill=\"#0F172A\">{}</text>\n\
         <text x=\"{pad}\" y=\"58\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"12\" fill=\"#475569\">Total Root CU: {} · Parent-Aligned sBPFv3 Compute Profile ({} frames)</text>\n",
        xml_esc(title),
        root_cu,
        frames.len()
    );

    for (idx, (f, &(x, w, y, ci))) in frames.iter().zip(placements.iter()).enumerate() {
        let pct = (f.cu_total as f64 * 100.0) / (root_cu as f64);
        let label = fit_bar_label(f, pct, w);
        let tip = format!(
            "{}::{} [{}] — {} CU ({:.1}%)",
            f.program, f.instruction, f.source_line, f.cu_total, pct
        );
        svg.push_str(&format!(
            "<g>\n  <title>{}</title>\n  \
             <rect x=\"{x:.1}\" y=\"{y}\" width=\"{w:.1}\" height=\"{bar_h}\" rx=\"5\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1.3\"/>\n",
            xml_esc(&tip),
            palette[ci],
            strokes[ci]
        ));
        if !label.is_empty() {
            if w < 56.0 {
                svg.push_str(&format!(
                    "  <text x=\"{:.1}\" y=\"{}\" text-anchor=\"middle\" clip-path=\"url(#clip-{idx})\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11\" font-weight=\"600\" fill=\"#0F172A\">{}</text>\n",
                    x + w / 2.0,
                    y + 21,
                    xml_esc(&label)
                ));
            } else {
                svg.push_str(&format!(
                    "  <text x=\"{:.1}\" y=\"{}\" clip-path=\"url(#clip-{idx})\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11.5\" font-weight=\"600\" fill=\"#0F172A\">{}</text>\n",
                    x + 8.0,
                    y + 21,
                    xml_esc(&label)
                ));
            }
        }
        svg.push_str("</g>\n");
    }

    // Readable line-attributed breakdown table below the bars (never overlaps, crisp at any zoom)
    let table_w = width - 2 * pad;
    svg.push_str(&format!(
        "<rect x=\"{pad}\" y=\"{table_top}\" width=\"{table_w}\" height=\"26\" rx=\"4\" fill=\"#F1F5F9\"/>\n\
         <text x=\"{}\" y=\"{}\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11\" font-weight=\"bold\" fill=\"#334155\">FRAME (PROGRAM::INSTRUCTION)</text>\n\
         <text x=\"550\" y=\"{}\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11\" font-weight=\"bold\" fill=\"#334155\">SOURCE LINE</text>\n\
         <text x=\"760\" y=\"{}\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11\" font-weight=\"bold\" fill=\"#334155\">DEPTH</text>\n\
         <text x=\"910\" y=\"{}\" text-anchor=\"end\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11\" font-weight=\"bold\" fill=\"#334155\">COMPUTE UNITS</text>\n\
         <text x=\"{}\" y=\"{}\" text-anchor=\"end\" font-family=\"Helvetica,Arial,sans-serif\" font-size=\"11\" font-weight=\"bold\" fill=\"#334155\">ROOT SHARE</text>\n",
        pad + 24,
        table_top + 17,
        table_top + 17,
        table_top + 17,
        table_top + 17,
        width - pad - 10,
        table_top + 17
    ));

    for (idx, (f, &(_, _, _, ci))) in frames.iter().zip(placements.iter()).enumerate() {
        let ry = table_top + 28 + (idx as u32) * table_row_h;
        let bg = if idx % 2 == 1 { "#F8FAFC" } else { "#FFFFFF" };
        let pct = (f.cu_total as f64 * 100.0) / (root_cu as f64);
        let indent = if f.depth > 0 { "↳ " } else { "" };
        svg.push_str(&format!(
            "<rect x=\"{pad}\" y=\"{ry}\" width=\"{table_w}\" height=\"{table_row_h}\" fill=\"{bg}\"/>\n\
             <rect x=\"{}\" y=\"{}\" width=\"10\" height=\"10\" rx=\"2\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1.2\"/>\n\
             <text x=\"{}\" y=\"{}\" font-family=\"Menlo,Monaco,Consolas,monospace\" font-size=\"11.5\" fill=\"#0F172A\">{}{}::{}</text>\n\
             <text x=\"550\" y=\"{}\" font-family=\"Menlo,Monaco,Consolas,monospace\" font-size=\"11.5\" fill=\"#475569\">{}</text>\n\
             <text x=\"760\" y=\"{}\" font-family=\"Menlo,Monaco,Consolas,monospace\" font-size=\"11.5\" fill=\"#475569\">L{}</text>\n\
             <text x=\"910\" y=\"{}\" text-anchor=\"end\" font-family=\"Menlo,Monaco,Consolas,monospace\" font-size=\"11.5\" font-weight=\"bold\" fill=\"#0F172A\">{} CU</text>\n\
             <text x=\"{}\" y=\"{}\" text-anchor=\"end\" font-family=\"Menlo,Monaco,Consolas,monospace\" font-size=\"11.5\" fill=\"#334155\">{:.1}%</text>\n",
            pad + 8,
            ry + 8,
            palette[ci],
            strokes[ci],
            pad + 24,
            ry + 17,
            indent,
            xml_esc(&f.program),
            xml_esc(&f.instruction),
            ry + 17,
            xml_esc(&f.source_line),
            ry + 17,
            f.depth,
            ry + 17,
            f.cu_total,
            width - pad - 10,
            ry + 17,
            pct
        ));
    }

    svg.push_str("</svg>\n");
    svg
}
