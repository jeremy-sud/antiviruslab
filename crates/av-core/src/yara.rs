//! Layer 2 signature detection powered by native Rust `yara-x`.
//!
//! Compiles `.yar` / `.yara` rule sets into immutable in-memory [`yara_x::Rules`]
//! instances that can be safely shared across threads (`Send + Sync`) while each
//! scan creates an isolated [`yara_x::Scanner`] with a strict timeout.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};

use crate::error::{EngineError, EngineResult};

/// Default per-buffer timeout applied to YARA-X scans to prevent regex/backtracking DoS.
pub const DEFAULT_YARA_TIMEOUT: Duration = Duration::from_secs(10);

/// Severity classification extracted from a YARA rule's `severity` metadata field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSeverity {
    /// Informational or weak heuristic match.
    Low,
    /// Suspicious indicator requiring correlation or analyst review.
    Medium,
    /// High-confidence malicious indicator.
    High,
    /// Critical deterministic signature match (e.g., known malware family or EICAR).
    Critical,
}

impl RuleSeverity {
    /// Parses a case-insensitive severity label from YARA metadata, defaulting to [`RuleSeverity::High`].
    ///
    /// Complexity: $O(|label|)$ time and $O(1)$ space.
    pub fn from_meta_str(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "low" | "info" => Self::Low,
            "medium" | "moderate" | "suspicious" => Self::Medium,
            "critical" | "severe" => Self::Critical,
            _ => Self::High,
        }
    }

    /// Returns the default heuristic score weight contributed by a rule of this severity.
    ///
    /// Complexity: $O(1)$ time and space.
    pub const fn default_weight(self) -> u32 {
        match self {
            Self::Low => 20,
            Self::Medium => 45,
            Self::High => 75,
            Self::Critical => 100,
        }
    }
}

/// Structured match record produced when a compiled YARA-X rule triggers on scanned bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatch {
    /// Rule identifier (name).
    pub rule_name: String,
    /// YARA namespace containing the rule.
    pub namespace: String,
    /// Severity level parsed from rule metadata (`severity`).
    pub severity: RuleSeverity,
    /// Optional threat family parsed from rule metadata (`family`).
    pub family: Option<String>,
    /// Optional human-readable description parsed from rule metadata (`description`).
    pub description: Option<String>,
    /// Tags declared on the YARA rule.
    pub tags: Vec<String>,
}

/// Thread-safe compiled YARA-X signature engine.
///
/// Cloning [`YaraEngine`] is cheap ($O(1)$) because compiled rules are held behind [`Arc`].
#[derive(Clone)]
pub struct YaraEngine {
    rules: Arc<Rules>,
    rule_count: usize,
    timeout: Duration,
}

impl std::fmt::Debug for YaraEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YaraEngine")
            .field("rule_count", &self.rule_count)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl YaraEngine {
    /// Creates an empty [`YaraEngine`] with zero compiled rules.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn empty() -> Self {
        let compiler = Compiler::new();
        let rules = compiler.build();
        Self {
            rules: Arc::new(rules),
            rule_count: 0,
            timeout: DEFAULT_YARA_TIMEOUT,
        }
    }

    /// Compiles a single YARA-X rule source string.
    ///
    /// Complexity: $O(|source|)$ for lexing, parsing, and Aho-Corasick/WASM compilation.
    pub fn from_source(source: &str) -> EngineResult<Self> {
        Self::from_sources([("<inline>", source)])
    }

    /// Compiles multiple named `(origin, source)` YARA-X rule sources into a single rule set.
    ///
    /// Returns [`EngineError::YaraCompile`] if any rule contains syntax or semantic errors.
    ///
    /// Complexity: $O(\sum |source_i|)$ time and space.
    pub fn from_sources<'a, I>(sources: I) -> EngineResult<Self>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut compiler = Compiler::new();
        for (origin, src) in sources {
            let source_code = SourceCode::from(src).with_origin(origin);
            compiler
                .add_source(source_code)
                .map_err(|err| EngineError::YaraCompile(format!("{origin}: {err}")))?;
        }

        let rules = compiler.build();
        let rule_count = rules.iter().count();
        Ok(Self {
            rules: Arc::new(rules),
            rule_count,
            timeout: DEFAULT_YARA_TIMEOUT,
        })
    }

    /// Recursively discovers and compiles all `.yar` and `.yara` files in `dir`.
    ///
    /// Files are loaded in deterministic lexicographical path order.
    /// Returns [`EngineError::Io`] if `dir` cannot be read or [`EngineError::YaraCompile`]
    /// if any rule fails validation.
    ///
    /// Complexity: $O(F \log F + \sum |file_i|)$ where $F$ is the number of rule files.
    pub fn from_directory(dir: &Path) -> EngineResult<Self> {
        if !dir.exists() {
            return Err(EngineError::io_with_path(
                dir,
                std::io::Error::new(std::io::ErrorKind::NotFound, "rules directory not found"),
            ));
        }

        let mut rule_files: Vec<PathBuf> = Vec::new();
        for entry_res in WalkDir::new(dir).follow_links(false) {
            let entry = entry_res.map_err(|err| {
                let io_err = err
                    .into_io_error()
                    .unwrap_or_else(|| std::io::Error::other("directory walk failed"));
                EngineError::io_with_path(dir, io_err)
            })?;
            if entry.file_type().is_file() && is_yara_extension(entry.path()) {
                rule_files.push(entry.into_path());
            }
        }
        rule_files.sort();

        let mut compiler = Compiler::new();
        for path in &rule_files {
            let content =
                fs::read_to_string(path).map_err(|err| EngineError::io_with_path(path, err))?;
            let origin = path.display().to_string();
            let source_code = SourceCode::from(content.as_str()).with_origin(origin.as_str());
            compiler
                .add_source(source_code)
                .map_err(|err| EngineError::YaraCompile(format!("{origin}: {err}")))?;
        }

        let rules = compiler.build();
        let rule_count = rules.iter().count();
        Ok(Self {
            rules: Arc::new(rules),
            rule_count,
            timeout: DEFAULT_YARA_TIMEOUT,
        })
    }

    /// Configures the per-scan execution timeout for this engine.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns the total number of compiled YARA-X rules held by this engine.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Evaluates all compiled YARA-X rules against an in-memory byte buffer.
    ///
    /// Safe to invoke concurrently from multiple threads; each call instantiates a
    /// lightweight [`Scanner`] referencing the shared compiled [`Rules`].
    ///
    /// Complexity: $O(|data| + M)$ typical Aho-Corasick scan time, bounded by `self.timeout`.
    pub fn scan_bytes(&self, data: &[u8]) -> EngineResult<Vec<YaraMatch>> {
        if self.rule_count == 0 {
            return Ok(Vec::new());
        }

        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(self.timeout);

        let results = scanner
            .scan(data)
            .map_err(|err| EngineError::YaraScan(err.to_string()))?;

        let mut matches = Vec::new();
        for rule in results.matching_rules() {
            let mut severity = RuleSeverity::High;
            let mut family = None;
            let mut description = None;

            for (key, value) in rule.metadata() {
                if let MetaValue::String(text) = value {
                    match key {
                        "severity" => severity = RuleSeverity::from_meta_str(text),
                        "family" => family = Some(text.to_string()),
                        "description" => description = Some(text.to_string()),
                        _ => {}
                    }
                }
            }

            let tags = rule
                .tags()
                .map(|tag| tag.identifier().to_string())
                .collect();

            matches.push(YaraMatch {
                rule_name: rule.identifier().to_string(),
                namespace: rule.namespace().to_string(),
                severity,
                family,
                description,
                tags,
            });
        }

        // Deterministic output ordering across scans.
        matches.sort_by(|a, b| a.rule_name.cmp(&b.rule_name));
        Ok(matches)
    }
}

/// Checks whether `path` ends with `.yar` or `.yara` (case-insensitive).
fn is_yara_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EICAR_RULE: &str = r#"
        rule EICAR_Test {
            meta:
                description = "Standard EICAR test string"
                family = "test"
                severity = "critical"
            strings:
                $s = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            condition:
                $s
        }
    "#;

    const EICAR_BYTES: &[u8] =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    #[test]
    fn detects_eicar_and_ignores_benign_data() -> EngineResult<()> {
        let engine = YaraEngine::from_source(EICAR_RULE)?;
        assert_eq!(engine.rule_count(), 1);

        let hits = engine.scan_bytes(EICAR_BYTES)?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_name, "EICAR_Test");
        assert_eq!(hits[0].severity, RuleSeverity::Critical);
        assert_eq!(hits[0].family.as_deref(), Some("test"));

        let clean = engine.scan_bytes(b"completely harmless application document")?;
        assert!(clean.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_invalid_yara_syntax_without_panicking() {
        let res = YaraEngine::from_source("rule broken { condition: invalid_syntax !!! }");
        assert!(matches!(res, Err(EngineError::YaraCompile(_))));
    }
}
