//! Headless CLI for DCLUTR disk analysis, typo-tolerant fuzzy search, magic-byte/archive
//! inspection, clean app discovery, dry-run decluttering, deduplication, restore, and benchmarks.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use dclutr_cleaner::analyze_cleanup_candidates;
use dclutr_core::{
    DCLUTR_ABI_VERSION, ExtId, FileTree, NO_PARENT, NodeId, NodeInput, ReportExportOptions,
    export_html, export_json, format_bytes, node_flags, redact_user_path, search_fuzzy,
};
use dclutr_dedup::{DedupConfig, find_duplicates};
use dclutr_inspect::{InspectLimits, inspect_file};
use dclutr_safety::QuarantineVault;
use dclutr_scanner::{ScanMode, scan_path};
use dclutr_uninstaller::enumerate_installed_win32_apps;

fn print_usage() {
    println!(
        "DCLUTR CLI v{} (Core ABI v{})",
        env!("CARGO_PKG_VERSION"),
        DCLUTR_ABI_VERSION
    );
    println!("Usage:");
    println!("  dclutr-cli scan    <path> [--limit N] [--mode auto|mft|win32]");
    println!("  dclutr-cli top     <path> [--limit N]");
    println!("  dclutr-cli search  <path> <query...> [--limit N]");
    println!("  dclutr-cli inspect <file>");
    println!("  dclutr-cli apps    [--limit N]");
    println!("  dclutr-cli clean   <path> --dry-run [--min-mb N]");
    println!("  dclutr-cli dedup   <path> [--min-kb N] [--limit N]");
    println!("  dclutr-cli restore [list | <quarantine_id>]");
    println!("  dclutr-cli report  <path> --format html|json --out <file> [--no-redact]");
    println!("  dclutr-cli bench   [--nodes N]");
}

fn parse_flag_usize(args: &[String], flag: &str, default: usize) -> usize {
    for i in 0..args.len() {
        if args[i] == flag
            && let Some(val) = args.get(i + 1)
            && let Ok(n) = val.parse::<usize>()
        {
            return n;
        }
    }
    default
}

fn parse_flag_string(args: &[String], flag: &str) -> Option<String> {
    for i in 0..args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
    }
    None
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!("error: missing <path> for scan");
        return ExitCode::FAILURE;
    };
    let limit = parse_flag_usize(args, "--limit", 15);
    let mode = match parse_flag_string(args, "--mode")
        .unwrap_or_else(|| "auto".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "mft" => ScanMode::MftDirect,
        "win32" => ScanMode::Win32Parallel,
        _ => ScanMode::Auto,
    };
    let res = match scan_path(&PathBuf::from(target), mode) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let root = NodeId(0);
    let root_node = res.tree.node(root).expect("root node");
    let mem_mb = res.tree.estimated_memory_bytes() as f64 / (1024.0 * 1024.0);

    println!("Target:      {}", res.tree.full_path(root));
    println!(
        "Engine:      {:?} | Media: {:?} | Workers: {} | Cluster: {} B",
        res.summary.mode, res.summary.media, res.summary.worker_threads, res.summary.cluster_bytes
    );
    if let Some(reason) = &res.summary.fallback_reason {
        println!("Note:        {reason}");
    }
    println!(
        "Elapsed:     {:.2} ms | Nodes: {} ({} files, {} dirs, {} skipped)",
        res.summary.elapsed.as_secs_f64() * 1000.0,
        res.summary.node_count,
        res.tree.descendant_file_count(root),
        res.tree.descendant_dir_count(root),
        res.summary.skipped_dirs
    );
    println!(
        "Space:       {} allocated ({} logical) | Core RAM: {:.2} MB",
        format_bytes(root_node.allocated_size),
        format_bytes(root_node.logical_size),
        mem_mb
    );
    println!("\nTop-level breakdown:");
    for &cid in res.tree.children_of(root).iter().take(limit) {
        let cn = res.tree.node(cid).expect("child");
        let name = res.tree.node_name(cid).unwrap_or("");
        let share = if root_node.allocated_size > 0 {
            (cn.allocated_size as f64 / root_node.allocated_size as f64) * 100.0
        } else {
            0.0
        };
        let kind = if cn.is_dir() { "DIR " } else { "FILE" };
        println!(
            "  [{kind}] {:>10} ({:>5.1}%)  {}",
            format_bytes(cn.allocated_size),
            share,
            name
        );
    }
    ExitCode::SUCCESS
}

fn cmd_top(args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!("error: missing <path> for top");
        return ExitCode::FAILURE;
    };
    let limit = parse_flag_usize(args, "--limit", 20);
    let res = match scan_path(&PathBuf::from(target), ScanMode::Auto) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "Top {limit} largest files in {} (scanned in {:.2} ms):",
        res.tree.full_path(NodeId(0)),
        res.summary.elapsed.as_secs_f64() * 1000.0
    );
    for (rank, fid) in res.tree.top_files(limit).into_iter().enumerate() {
        let node = res.tree.node(fid).expect("file");
        println!(
            "  {:>2}. {:>10}  {}",
            rank + 1,
            format_bytes(node.allocated_size),
            res.tree.full_path(fid)
        );
    }
    ExitCode::SUCCESS
}

fn cmd_search(args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!("error: missing <path> and <query> for search");
        return ExitCode::FAILURE;
    };
    let limit = parse_flag_usize(args, "--limit", 20);

    let mut query_parts = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--limit" {
            i += 2;
            continue;
        }
        query_parts.push(args[i].as_str());
        i += 1;
    }
    let query = query_parts.join(" ");
    if query.trim().is_empty() {
        eprintln!("error: missing search query");
        return ExitCode::FAILURE;
    }

    let res = match scan_path(&PathBuf::from(target), ScanMode::Auto) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let t0 = Instant::now();
    let hits = search_fuzzy(&res.tree, &query, limit);
    let search_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!(
        "Fuzzy search \"{}\" -> {} hit(s) in {:.2} ms ({} nodes indexed):",
        query,
        hits.len(),
        search_ms,
        res.tree.len()
    );
    for hit in hits {
        println!(
            "  [score {:>3}] {:>10}  {}",
            hit.score,
            format_bytes(hit.allocated_size),
            res.tree.full_path(hit.node_id)
        );
    }
    ExitCode::SUCCESS
}

fn cmd_inspect(args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!("error: missing <file> for inspect");
        return ExitCode::FAILURE;
    };
    match inspect_file(&PathBuf::from(target), false, InspectLimits::default()) {
        Ok(info) => {
            println!("File:     {target}");
            println!("Detected: {} ({})", info.detected.label, info.detected.mime);
            if let Some(arch) = info.archive {
                println!(
                    "Archive:  {} entries (uncompressed {}, truncated={})",
                    arch.total_entries,
                    format_bytes(arch.total_uncompressed_bytes),
                    arch.truncated
                );
                for entry in arch.top_entries.iter().take(10) {
                    println!(
                        "  {:>10}  {}",
                        format_bytes(entry.uncompressed_bytes),
                        entry.name
                    );
                }
            } else if let Some(preview) = info.text_preview {
                let first_line = preview.lines().next().unwrap_or("");
                println!("Preview:  {}...", &first_line[..first_line.len().min(100)]);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("inspect failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_apps(args: &[String]) -> ExitCode {
    let limit = parse_flag_usize(args, "--limit", 15);
    let apps = enumerate_installed_win32_apps();
    println!(
        "Discovered {} installed Win32 apps (showing top {} by reported size):",
        apps.len(),
        limit.min(apps.len())
    );
    for app in apps.iter().take(limit) {
        let prot = if app.protected { " [Protected]" } else { "" };
        println!(
            "  {:>10}  {}{} ({})",
            format_bytes(app.mft_true_bytes),
            app.name,
            prot,
            app.publisher.as_deref().unwrap_or("Unknown")
        );
    }
    ExitCode::SUCCESS
}

fn cmd_clean(args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!("error: missing <path> for clean");
        return ExitCode::FAILURE;
    };
    let min_mb = parse_flag_usize(args, "--min-mb", 1) as u64;
    let res = match scan_path(&PathBuf::from(target), ScanMode::Auto) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let candidates = analyze_cleanup_candidates(&res.tree, min_mb * 1024 * 1024);
    let total: u64 = candidates.iter().map(|c| c.allocated_bytes).sum();
    println!(
        "Dry-run cleanup preview: {} candidate(s), {} reclaimable:",
        candidates.len(),
        format_bytes(total)
    );
    for c in candidates.iter().take(20) {
        println!(
            "  [{:?}/{:?}] {:>10}  {} — Why: {}",
            c.risk_tier,
            c.provenance.confidence,
            format_bytes(c.allocated_bytes),
            c.path,
            c.provenance.summary
        );
    }
    ExitCode::SUCCESS
}

fn cmd_dedup(args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!("error: missing <path> for dedup");
        return ExitCode::FAILURE;
    };
    let min_kb = parse_flag_usize(args, "--min-kb", 64) as u64;
    let limit = parse_flag_usize(args, "--limit", 15);
    let res = match scan_path(&PathBuf::from(target), ScanMode::Auto) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let groups = find_duplicates(
        &res.tree,
        DedupConfig {
            min_file_bytes: min_kb * 1024,
            ..DedupConfig::default()
        },
    );
    let reclaim: u64 = groups.iter().map(|g| g.reclaimable_bytes()).sum();
    println!(
        "3-stage SHA-256 dedup: {} duplicate group(s), {} reclaimable:",
        groups.len(),
        format_bytes(reclaim)
    );
    for g in groups.iter().take(limit) {
        println!(
            "  {} x {} copies (reclaim {}) [{}]",
            format_bytes(g.file_size),
            g.members.len(),
            format_bytes(g.reclaimable_bytes()),
            &g.digest_hex[..12]
        );
        for &id in &g.members {
            println!("    - {}", res.tree.full_path(id));
        }
    }
    ExitCode::SUCCESS
}

fn cmd_restore(args: &[String]) -> ExitCode {
    let vault = QuarantineVault::default_user_vault();
    match args.first().map(String::as_str) {
        None | Some("list") => {
            let entries = vault.list_entries();
            println!(
                "Quarantine Vault ({}): {} active entry(s)",
                vault.root_dir().display(),
                entries.len()
            );
            for e in entries {
                println!(
                    "  {}  {:>10}  {} ({})",
                    e.id,
                    format_bytes(e.allocated_bytes),
                    e.original_path.display(),
                    e.provenance_reason
                );
            }
            ExitCode::SUCCESS
        }
        Some(id) => match vault.restore_entry(id) {
            Ok(e) => {
                println!("Restored {} -> {}", e.id, e.original_path.display());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("restore failed: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

fn cmd_report(args: &[String]) -> ExitCode {
    let Some(target) = args.first() else {
        eprintln!("error: missing <path> for report");
        return ExitCode::FAILURE;
    };
    let format = parse_flag_string(args, "--format").unwrap_or_else(|| "html".to_string());
    let Some(out_path) = parse_flag_string(args, "--out") else {
        eprintln!("error: missing --out <file>");
        return ExitCode::FAILURE;
    };
    let no_redact = args.iter().any(|a| a == "--no-redact");
    let opts = ReportExportOptions {
        redact_personal_paths: !no_redact,
        top_limit: 25,
    };

    let res = match scan_path(&PathBuf::from(target), ScanMode::Auto) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let content = match format.to_ascii_lowercase().as_str() {
        "html" => export_html(&res.tree, &opts),
        "json" => export_json(&res.tree, &opts),
        other => {
            eprintln!("error: unsupported format '{other}' (expected html or json)");
            return ExitCode::FAILURE;
        }
    };

    if let Err(e) = std::fs::write(&out_path, content) {
        eprintln!("error writing {out_path}: {e}");
        return ExitCode::FAILURE;
    }

    println!(
        "Wrote offline {} report to {} (redacted_usernames={})",
        format.to_ascii_uppercase(),
        if opts.redact_personal_paths {
            redact_user_path(&out_path)
        } else {
            out_path
        },
        opts.redact_personal_paths
    );
    ExitCode::SUCCESS
}

fn cmd_bench(args: &[String]) -> ExitCode {
    let node_count = parse_flag_usize(args, "--nodes", 1_000_000).max(1_000);
    println!("Running synthetic {node_count}-node DCLUTR core benchmark...");

    let t_build = Instant::now();
    let mut tree = FileTree::with_capacity(node_count, node_count * 18);
    let root = tree.push_node(NodeInput {
        parent: NO_PARENT,
        name: "C:",
        logical_size: 0,
        allocated_size: 0,
        modified_epoch_s: 1_700_000_000,
        ext_id: ExtId(0),
        flags: node_flags::DIRECTORY,
    });

    let dir_count = (node_count / 20).max(10);
    let mut dirs = Vec::with_capacity(dir_count);
    for d in 0..dir_count {
        let parent = if d < 64 { root } else { dirs[d % 64] };
        let name = format!("folder_{d:05}");
        let id = tree.push_node(NodeInput {
            parent,
            name: &name,
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 1_700_000_000,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        dirs.push(id);
    }

    let exts = ["rs", "mp4", "iso", "zip", "log", "dll", "png", "txt"];
    let ext_ids: Vec<ExtId> = exts
        .iter()
        .map(|e| tree.intern_ext_for_name(&format!("a.{e}")))
        .collect();

    let files_to_add = node_count.saturating_sub(1 + dir_count);
    for f in 0..files_to_add {
        let parent = dirs[f % dir_count];
        let ext_idx = f % exts.len();
        let name = format!("asset_{f:06}.{}", exts[ext_idx]);
        let size = ((f as u64 % 500) + 1) * 4096;
        tree.push_node(NodeInput {
            parent,
            name: &name,
            logical_size: size,
            allocated_size: size,
            modified_epoch_s: 1_700_000_000,
            ext_id: ext_ids[ext_idx],
            flags: 0,
        });
    }
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

    let t_fin = Instant::now();
    tree.finalize();
    let fin_ms = t_fin.elapsed().as_secs_f64() * 1000.0;

    let t_top = Instant::now();
    let top = tree.top_files(50);
    let top_ms = t_top.elapsed().as_secs_f64() * 1000.0;

    let t_search = Instant::now();
    let hits = search_fuzzy(&tree, "asset 0999 ext:iso", 20);
    let search_ms = t_search.elapsed().as_secs_f64() * 1000.0;

    let mem_bytes = tree.estimated_memory_bytes();
    let mem_mb = mem_bytes as f64 / (1024.0 * 1024.0);
    let bytes_per_node = mem_bytes as f64 / tree.len() as f64;

    println!("  Nodes:         {}", tree.len());
    println!(
        "  Core RAM:      {mem_mb:.2} MB ({bytes_per_node:.1} bytes/node) [budget: < 85 MB @ 1M]"
    );
    println!("  Arena build:   {build_ms:.2} ms");
    println!("  CSR finalize:  {fin_ms:.2} ms");
    println!("  Top-50 files:  {top_ms:.2} ms (found {})", top.len());
    println!(
        "  Fuzzy search:  {search_ms:.2} ms (found {} hits) [budget: < 100 ms]",
        hits.len()
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };
    let rest = &args[1..];
    match cmd {
        "scan" => cmd_scan(rest),
        "top" => cmd_top(rest),
        "search" => cmd_search(rest),
        "inspect" => cmd_inspect(rest),
        "apps" => cmd_apps(rest),
        "clean" => cmd_clean(rest),
        "dedup" => cmd_dedup(rest),
        "restore" => cmd_restore(rest),
        "report" => cmd_report(rest),
        "bench" => cmd_bench(rest),
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}
