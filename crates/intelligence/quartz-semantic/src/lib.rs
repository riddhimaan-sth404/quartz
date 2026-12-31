//! Phase 7: Rebuildable derived AST/symbol index (§14.1, INV-15).

use std::collections::BTreeMap;

use quartz_types::StateClass;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolEntry {
    pub symbol: String,
    pub file_path: String,
    pub line: usize,
}

/// Derived, rebuildable symbol index (INV-15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticIndex {
    pub state_class: StateClass,
    pub symbols: BTreeMap<String, Vec<SymbolEntry>>,
}

impl SemanticIndex {
    /// Rebuild the index deterministically from authoritative source files (INV-15).
    /// Extracts Rust, Python, and JS/TS symbols across files.
    pub fn rebuild_from_sources(files: &BTreeMap<String, String>) -> Self {
        let mut symbols: BTreeMap<String, Vec<SymbolEntry>> = BTreeMap::new();
        for (path, content) in files {
            for (idx, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                let extracted = extract_symbol_name(trimmed);
                if let Some(name) = extracted {
                    symbols.entry(name.clone()).or_default().push(SymbolEntry {
                        symbol: name,
                        file_path: path.clone(),
                        line: idx + 1,
                    });
                }
            }
        }
        Self {
            state_class: StateClass::Derived,
            symbols,
        }
    }

    /// Search indexed symbols by case-insensitive substring match (§18.2, §49).
    pub fn query(&self, needle: &str) -> Vec<&SymbolEntry> {
        let q = needle.to_ascii_lowercase();
        let mut out = Vec::new();
        for (sym, entries) in &self.symbols {
            if sym.to_ascii_lowercase().contains(&q) {
                out.extend(entries.iter());
            }
        }
        out
    }

    /// Incrementally re-index a single modified source file (INV-15).
    pub fn update_file(&mut self, path: &str, content: &str) {
        self.symbols.retain(|_, entries| {
            entries.retain(|e| e.file_path != path);
            !entries.is_empty()
        });
        for (idx, line) in content.lines().enumerate() {
            if let Some(name) = extract_symbol_name(line.trim()) {
                self.symbols
                    .entry(name.clone())
                    .or_default()
                    .push(SymbolEntry {
                        symbol: name,
                        file_path: path.to_string(),
                        line: idx + 1,
                    });
            }
        }
    }
}

fn extract_symbol_name(trimmed: &str) -> Option<String> {
    let prefixes = [
        "pub async fn ",
        "pub fn ",
        "async fn ",
        "fn ",
        "pub struct ",
        "struct ",
        "pub enum ",
        "enum ",
        "pub trait ",
        "trait ",
        "def ",
        "async def ",
        "class ",
        "export function ",
        "function ",
        "export class ",
    ];
    for p in prefixes {
        if let Some(rest) = trimmed.strip_prefix(p) {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_index_rebuilds_and_updates_incrementally() {
        let mut files = BTreeMap::new();
        files.insert(
            "src/main.rs".into(),
            "pub fn alpha() {}\nfn beta() {}\n".into(),
        );
        let mut idx = SemanticIndex::rebuild_from_sources(&files);
        assert_eq!(idx.query("alpha").len(), 1);
        idx.update_file("src/main.rs", "pub fn gamma() {}\n");
        assert_eq!(idx.query("alpha").len(), 0);
        assert_eq!(idx.query("gamma").len(), 1);
    }
}
