//! Fast, typo-tolerant, order-independent fuzzy global search across a [`FileTree`].
//!
//! Supports:
//! - Order-independent multi-word queries (`"documen 2019"` matches `"2019 - Document Name.txt"`)
//! - Typo tolerance (bounded 1-edit tolerance for tokens >= 4 chars + subsequence scoring)
//! - Structured filters (`ext:iso`, `>100mb`, `>1gb`, `type:dir`, `type:file`)

use crate::{FileTree, NodeId};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchHit {
    pub node_id: NodeId,
    pub score: i32,
    pub allocated_size: u64,
}

#[derive(Debug, Default)]
struct ParsedQuery {
    tokens: Vec<String>,
    ext_filter: Option<String>,
    min_bytes: Option<u64>,
    only_dirs: bool,
    only_files: bool,
}

fn parse_size_token(s: &str) -> Option<u64> {
    let lower = s.to_ascii_lowercase();
    let (num_part, mult) = if let Some(n) = lower.strip_suffix("tb") {
        (n, 1024u64 * 1024 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("gb") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("mb") {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix("kb") {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix('b') {
        (n, 1u64)
    } else {
        (lower.as_str(), 1u64)
    };
    let val: f64 = num_part.parse().ok()?;
    if val < 0.0 || !val.is_finite() {
        return None;
    }
    Some((val * mult as f64) as u64)
}

fn parse_query(raw: &str) -> ParsedQuery {
    let mut pq = ParsedQuery::default();
    for part in raw.split_whitespace() {
        let lower = part.to_ascii_lowercase();
        if let Some(ext) = lower.strip_prefix("ext:") {
            let cleaned = ext.trim_start_matches('.');
            if !cleaned.is_empty() {
                pq.ext_filter = Some(cleaned.to_string());
            }
        } else if let Some(sz) = lower.strip_prefix('>') {
            if let Some(bytes) = parse_size_token(sz) {
                pq.min_bytes = Some(bytes);
            }
        } else if lower == "type:dir" || lower == "is:dir" {
            pq.only_dirs = true;
        } else if lower == "type:file" || lower == "is:file" {
            pq.only_files = true;
        } else if !lower.is_empty() {
            pq.tokens.push(lower);
        }
    }
    pq
}

/// Scores how well a single lowercase `token` matches a lowercase `haystack`.
/// Returns `None` if no match (even with 1-character typo tolerance).
fn score_token(token: &str, haystack: &str) -> Option<i32> {
    if token.is_empty() {
        return Some(0);
    }

    // Fast path 1: exact substring match.
    if let Some(pos) = haystack.find(token) {
        let mut score = 100 + (token.len() as i32 * 4);
        if pos == 0 {
            score += 40; // Prefix bonus
        } else {
            let prev = haystack.as_bytes()[pos - 1];
            if matches!(prev, b' ' | b'_' | b'-' | b'.' | b'\\') {
                score += 25; // Word-boundary bonus
            }
        }
        if token.len() == haystack.len() {
            score += 50; // Exact name match
        }
        return Some(score);
    }

    // Fast path 2: ordered subsequence match (e.g., "dcui" -> "dclutr_ui").
    let t_bytes = token.as_bytes();
    let h_bytes = haystack.as_bytes();
    let mut ti = 0usize;
    let mut consecutive = 0i32;
    let mut subseq_score = 0i32;
    for &hb in h_bytes {
        if ti < t_bytes.len() && hb == t_bytes[ti] {
            ti += 1;
            consecutive += 1;
            subseq_score += 8 + consecutive * 3;
        } else {
            consecutive = 0;
        }
    }
    if ti == t_bytes.len() {
        return Some(35 + subseq_score);
    }

    // Fast path 3: 1-character typo tolerance (insertion, deletion, substitution, transposition)
    // against words in the filename for tokens >= 4 chars.
    if t_bytes.len() >= 4 {
        for word in haystack.split(|c: char| !c.is_ascii_alphanumeric()) {
            let wb = word.as_bytes();
            if wb.is_empty() {
                continue;
            }
            // Compare token against word or prefix of word with up to 1 edit.
            let cmp_len = wb.len().min(t_bytes.len() + 1);
            if within_one_edit(t_bytes, &wb[..cmp_len])
                || (wb.len() >= t_bytes.len() && within_one_edit(t_bytes, &wb[..t_bytes.len()]))
            {
                return Some(45 + token.len() as i32 * 2);
            }
        }
    }

    None
}

/// Checks if two ASCII byte slices are within Damerau-Levenshtein distance 1.
fn within_one_edit(a: &[u8], b: &[u8]) -> bool {
    let al = a.len();
    let bl = b.len();
    if al.abs_diff(bl) > 1 {
        return false;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    let mut edits = 0u8;

    while i < al && j < bl {
        if a[i] == b[j] {
            i += 1;
            j += 1;
            continue;
        }
        edits += 1;
        if edits > 1 {
            return false;
        }
        // Check adjacent transposition (e.g., "prototpye" vs "prototype").
        if i + 1 < al && j + 1 < bl && a[i] == b[j + 1] && a[i + 1] == b[j] {
            i += 2;
            j += 2;
        } else if al > bl {
            i += 1;
        } else if bl > al {
            j += 1;
        } else {
            i += 1;
            j += 1;
        }
    }
    if i < al || j < bl {
        edits += 1;
    }
    edits <= 1
}

/// Executes a typo-tolerant, order-independent fuzzy search over the entire [`FileTree`].
pub fn search_fuzzy(tree: &FileTree, query: &str, limit: usize) -> Vec<SearchHit> {
    if limit == 0 || tree.is_empty() {
        return Vec::new();
    }
    let pq = parse_query(query);
    if pq.tokens.is_empty()
        && pq.ext_filter.is_none()
        && pq.min_bytes.is_none()
        && !pq.only_dirs
        && !pq.only_files
    {
        return Vec::new();
    }

    let mut hits: Vec<SearchHit> = Vec::new();
    let mut lower_buf = String::with_capacity(128);

    for (idx, node) in tree.nodes().iter().enumerate() {
        if pq.only_dirs && !node.is_dir() {
            continue;
        }
        if pq.only_files && node.is_dir() {
            continue;
        }
        if let Some(min_b) = pq.min_bytes
            && node.allocated_size < min_b
        {
            continue;
        }
        if let Some(ref ext_want) = pq.ext_filter {
            let Some(ext_got) = tree.ext_table().name(node.ext_id) else {
                continue;
            };
            if ext_got != ext_want.as_str() {
                continue;
            }
        }

        let id = NodeId(idx as u32);
        let Some(name) = tree.node_name(id) else {
            continue;
        };

        let mut total_score = 0i32;
        if !pq.tokens.is_empty() {
            lower_buf.clear();
            lower_buf.push_str(name);
            lower_buf.make_ascii_lowercase();

            let mut all_matched = true;
            for tok in &pq.tokens {
                if let Some(s) = score_token(tok, &lower_buf) {
                    total_score += s;
                } else {
                    all_matched = false;
                    break;
                }
            }
            if !all_matched {
                continue;
            }
        }

        hits.push(SearchHit {
            node_id: id,
            score: total_score,
            allocated_size: node.allocated_size,
        });
    }

    hits.sort_unstable_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.allocated_size.cmp(&a.allocated_size))
    });
    hits.truncate(limit);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExtId, NO_PARENT, NodeInput, node_flags};

    #[test]
    fn matches_order_independent_and_typo_queries() {
        let mut tree = FileTree::with_capacity(4, 128);
        let root = tree.push_node(NodeInput {
            parent: NO_PARENT,
            name: "C:",
            logical_size: 0,
            allocated_size: 0,
            modified_epoch_s: 0,
            ext_id: ExtId(0),
            flags: node_flags::DIRECTORY,
        });
        let ext_txt = tree.intern_ext_for_name("2019 - Document Name.txt");
        let doc = tree.push_node(NodeInput {
            parent: root,
            name: "2019 - Document Name.txt",
            logical_size: 2048,
            allocated_size: 4096,
            modified_epoch_s: 1_700_000_000,
            ext_id: ext_txt,
            flags: 0,
        });
        let ext_iso = tree.intern_ext_for_name("Ubuntu_24.04.iso");
        let iso = tree.push_node(NodeInput {
            parent: root,
            name: "Ubuntu_24.04.iso",
            logical_size: 5_000_000_000,
            allocated_size: 5_000_000_000,
            modified_epoch_s: 1_700_000_000,
            ext_id: ext_iso,
            flags: 0,
        });
        tree.finalize();

        // Order-independent + typo ("documnet" instead of "document")
        let hits = search_fuzzy(&tree, "documnet 2019", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].node_id, doc);

        // Structured filters (`ext:iso >1gb`)
        let big_isos = search_fuzzy(&tree, "ext:iso >1gb", 10);
        assert_eq!(big_isos.len(), 1);
        assert_eq!(big_isos[0].node_id, iso);
    }
}
