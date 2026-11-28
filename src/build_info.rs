//! Build-time version metadata: Cargo package version plus optional Git revision.

use std::env;

/// Cargo target triple compiled for (e.g. `armv7-unknown-linux-musleabi`).
pub const TARGET_TRIPLE: &str = env!("AEGISWOL_TARGET");

/// Short HEAD revision captured by `build.rs`, or `unknown` outside a Git checkout.
pub const GIT_REV: &str = env!("AEGISWOL_GIT_REV");

/// Raw dirty flag emitted by `build.rs` (`"true"` or `"false"`).
pub const GIT_DIRTY: &str = env!("AEGISWOL_GIT_DIRTY");

/// Whether tracked files were modified when the binary was built.
pub fn is_dirty() -> bool {
    matches!(GIT_DIRTY, "true" | "1")
}

/// Human-readable revision, with a `-dirty` suffix for modified working trees.
pub fn git_label() -> String {
    if GIT_REV == "unknown" {
        "unknown".to_owned()
    } else if is_dirty() {
        format!("{GIT_REV}-dirty")
    } else {
        GIT_REV.to_owned()
    }
}

/// Full one-line output for `aegiswol-client version`.
pub fn version_line() -> String {
    format!(
        "aegiswol-client {} (git {}, target={}, arch={}, os={}, tls={})",
        env!("CARGO_PKG_VERSION"),
        git_label(),
        TARGET_TRIPLE,
        env::consts::ARCH,
        env::consts::OS,
        cfg!(feature = "tls"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_label_uses_revision_and_dirty_suffix() {
        // Assert format invariants. The old version of this test copied the
        // body of `git_label()` verbatim and could never fail.
        let label = git_label();
        assert!(!label.is_empty());
        assert!(!label.chars().any(char::is_whitespace), "{label}");
        if GIT_REV == "unknown" {
            assert_eq!(label, "unknown");
        } else {
            assert!(label.starts_with(GIT_REV), "{label}");
            assert_eq!(label.ends_with("-dirty"), is_dirty(), "{label}");
        }
    }

    #[test]
    fn version_line_includes_git_and_platform_fields() {
        let line = version_line();
        assert!(line.starts_with("aegiswol-client "), "{line}");
        assert!(line.contains(&format!("git {}", git_label())), "{line}");
        assert!(line.contains(&format!("target={TARGET_TRIPLE}")), "{line}");
        assert!(!TARGET_TRIPLE.is_empty());
        assert!(line.contains("arch="), "{line}");
        assert!(line.contains("os="), "{line}");
        assert!(
            line.contains(&format!("tls={}", cfg!(feature = "tls"))),
            "{line}"
        );
    }
}
