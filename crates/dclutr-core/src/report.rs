//! Self-contained offline JSON & Dark-Mode HTML storage report exporters (0 KB network).
//! Redacts Windows profile usernames (`C:\Users\<USER>\...`) by default.

use crate::{FileTree, NodeId, ReportExportOptions, format_bytes, redact_user_path};

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn display_path(tree: &FileTree, id: NodeId, opts: &ReportExportOptions) -> String {
    let raw = tree.full_path(id);
    if opts.redact_personal_paths {
        redact_user_path(&raw)
    } else {
        raw
    }
}

/// Exports a clean, dependency-free JSON storage report.
pub fn export_json(tree: &FileTree, opts: &ReportExportOptions) -> String {
    let root = NodeId(0);
    let root_node = tree.node(root);
    let total_alloc = root_node.map(|n| n.allocated_size).unwrap_or(0);
    let total_logical = root_node.map(|n| n.logical_size).unwrap_or(0);
    let root_path = display_path(tree, root, opts);

    let mut out = String::with_capacity(4096);
    out.push_str("{\n");
    out.push_str("  \"generator\": \"DCLUTR\",\n");
    out.push_str(&format!(
        "  \"redacted_usernames\": {},\n",
        opts.redact_personal_paths
    ));
    out.push_str(&format!("  \"root\": \"{}\",\n", json_escape(&root_path)));
    out.push_str(&format!("  \"total_nodes\": {},\n", tree.len()));
    out.push_str(&format!(
        "  \"total_files\": {},\n",
        tree.descendant_file_count(root)
    ));
    out.push_str(&format!(
        "  \"total_dirs\": {},\n",
        tree.descendant_dir_count(root)
    ));
    out.push_str(&format!("  \"allocated_bytes\": {total_alloc},\n"));
    out.push_str(&format!("  \"logical_bytes\": {total_logical},\n"));

    // Top-level children
    out.push_str("  \"top_entries\": [\n");
    let children = tree.children_of(root);
    let show_c = children.len().min(opts.top_limit);
    for (i, &cid) in children.iter().take(show_c).enumerate() {
        let cn = tree.node(cid).expect("valid child");
        let name = tree.node_name(cid).unwrap_or("");
        let comma = if i + 1 < show_c { "," } else { "" };
        out.push_str(&format!(
            "    {{\"name\": \"{}\", \"is_dir\": {}, \"allocated_bytes\": {}, \"logical_bytes\": {}}}{comma}\n",
            json_escape(name),
            cn.is_dir(),
            cn.allocated_size,
            cn.logical_size
        ));
    }
    out.push_str("  ],\n");

    // Top files
    out.push_str("  \"top_files\": [\n");
    let top_files = tree.top_files(opts.top_limit);
    for (i, &fid) in top_files.iter().enumerate() {
        let fn_node = tree.node(fid).expect("valid file");
        let path = display_path(tree, fid, opts);
        let comma = if i + 1 < top_files.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"path\": \"{}\", \"allocated_bytes\": {}, \"logical_bytes\": {}}}{comma}\n",
            json_escape(&path),
            fn_node.allocated_size,
            fn_node.logical_size
        ));
    }
    out.push_str("  ],\n");

    // Extension breakdown
    out.push_str("  \"extensions\": [\n");
    let exts = tree.extension_stats();
    let show_e = exts.len().min(opts.top_limit);
    for (i, ext) in exts.iter().take(show_e).enumerate() {
        let comma = if i + 1 < show_e { "," } else { "" };
        out.push_str(&format!(
            "    {{\"ext\": \"{}\", \"files\": {}, \"allocated_bytes\": {}}}{comma}\n",
            json_escape(&ext.extension),
            ext.file_count,
            ext.allocated_bytes
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

/// Exports a self-contained, Dark-Mode, 0-KB-network HTML storage report styled with DCLUTR tokens.
pub fn export_html(tree: &FileTree, opts: &ReportExportOptions) -> String {
    let root = NodeId(0);
    let root_node = tree.node(root);
    let total_alloc = root_node.map(|n| n.allocated_size).unwrap_or(0);
    let root_path = display_path(tree, root, opts);

    let mut html = String::with_capacity(8192);
    html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    html.push_str("<title>DCLUTR Offline Storage Report</title><style>");
    html.push_str("body{font-family:'Segoe UI Variable','Segoe UI',sans-serif;background:#171c25;color:#f2f5f9;margin:0;padding:28px;line-height:1.5}");
    html.push_str(".wrap{max-width:1040px;margin:0 auto}.card{background:#1e2530;border:1px solid #2d3848;border-radius:14px;padding:18px 20px;margin-bottom:18px}");
    html.push_str("h1{margin:0 0 6px;font-size:22px}h2{margin:0 0 12px;font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:#93a2b7}");
    html.push_str(".meta{font-size:13px;color:#c2cddb}.pill{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;background:rgba(76,208,128,.14);color:#4cd080;border:1px solid rgba(76,208,128,.32)}");
    html.push_str("table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px 10px;border-bottom:1px solid #2d3848;text-align:left}");
    html.push_str("th{color:#93a2b7;font-weight:600}.num{text-align:right;font-variant-numeric:tabular-nums}.mono{font-family:'Cascadia Mono',Consolas,monospace;font-size:12px;word-break:break-all}");
    html.push_str(".bar{display:flex;height:22px;border-radius:8px;overflow:hidden;background:#262f3d;gap:2px;padding:2px}");
    html.push_str("</style></head><body><div class=\"wrap\">");

    html.push_str("<div class=\"card\">");
    html.push_str(&format!(
        "<h1>DCLUTR Storage Report</h1><div class=\"meta\">Target: <span class=\"mono\">{}</span> • Allocated: <strong>{}</strong> • Files: <strong>{}</strong> • Folders: <strong>{}</strong> <span class=\"pill\">100% Offline • {}</span></div>",
        html_escape(&root_path),
        format_bytes(total_alloc),
        tree.descendant_file_count(root),
        tree.descendant_dir_count(root),
        if opts.redact_personal_paths { "Usernames Redacted" } else { "Full Paths" }
    ));

    // Storage Strata Ribbon
    let palette = [
        "#0072ce", "#00b4f0", "#0060c8", "#4cd080", "#f5b74e", "#ff7a70",
    ];
    let children = tree.children_of(root);
    if total_alloc > 0 && !children.is_empty() {
        html.push_str("<div class=\"bar\" style=\"margin-top:14px\">");
        for (i, &cid) in children.iter().take(12).enumerate() {
            let cn = tree.node(cid).expect("child");
            let pct = (cn.allocated_size as f64 / total_alloc as f64) * 100.0;
            if pct >= 0.8 {
                let name = tree.node_name(cid).unwrap_or("");
                html.push_str(&format!(
                    "<div style=\"width:{pct:.2}%;background:{};border-radius:5px\" title=\"{}: {}\"></div>",
                    palette[i % palette.len()],
                    html_escape(name),
                    format_bytes(cn.allocated_size)
                ));
            }
        }
        html.push_str("</div>");
    }
    html.push_str("</div>");

    // Top-level folders/items
    html.push_str("<div class=\"card\"><h2>Top-Level Breakdown</h2><table><thead><tr><th>Name</th><th>Type</th><th class=\"num\">Allocated</th><th class=\"num\">Share</th></tr></thead><tbody>");
    for &cid in children.iter().take(opts.top_limit) {
        let cn = tree.node(cid).expect("child");
        let name = tree.node_name(cid).unwrap_or("");
        let pct = if total_alloc > 0 {
            (cn.allocated_size as f64 / total_alloc as f64) * 100.0
        } else {
            0.0
        };
        html.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{pct:.1}%</td></tr>",
            html_escape(name),
            if cn.is_dir() { "Folder" } else { "File" },
            format_bytes(cn.allocated_size)
        ));
    }
    html.push_str("</tbody></table></div>");

    // Top largest files
    html.push_str("<div class=\"card\"><h2>Largest Files</h2><table><thead><tr><th>Path</th><th class=\"num\">Allocated</th></tr></thead><tbody>");
    for fid in tree.top_files(opts.top_limit) {
        let fn_node = tree.node(fid).expect("file");
        let p = display_path(tree, fid, opts);
        html.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td class=\"num\">{}</td></tr>",
            html_escape(&p),
            format_bytes(fn_node.allocated_size)
        ));
    }
    html.push_str("</tbody></table></div>");

    html.push_str("</div></body></html>");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExtId, NO_PARENT, NodeInput, node_flags};

    #[test]
    fn exports_redacted_json_and_offline_html() {
        let mut tree = FileTree::with_capacity(4, 128);
        let root = tree.push_node(NodeInput {
            parent: NO_PARENT,
            name: r"C:\Users\Alice",
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        let ext = tree.intern_ext_for_name("backup.iso");
        tree.push_node(NodeInput {
            parent: root,
            name: "backup.iso",
            logical_size: 1024,
            allocated_size: 4096,
            modified_epoch_s: 1_700_000_000,
            ext_id: ext,
            flags: 0,
        });
        tree.finalize();

        let opts = ReportExportOptions::default();
        let json = export_json(&tree, &opts);
        assert!(json.contains("<USER>"));
        assert!(!json.contains("Alice"));

        let html = export_html(&tree, &opts);
        assert!(html.contains("DCLUTR Storage Report"));
        assert!(html.contains("&lt;USER&gt;"));
        assert!(!html.contains("Alice"));
        assert!(!html.contains("http://") && !html.contains("https://"));
    }
}
