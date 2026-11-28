use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const FALLBACK_REV: &str = "unknown";

/// Run a read-only git command inside the crate directory.
fn git_output(manifest_dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(manifest_dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Keep the value a single safe token so it cannot inject cargo directives.
fn clean_token(raw: &str) -> String {
    let token: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '/' | '@'))
        .take(64)
        .collect();
    if token.is_empty() {
        FALLBACK_REV.to_owned()
    } else {
        token
    }
}

fn main() {
    // Honour reproducible-build SOURCE_DATE_EPOCH when provided.
    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    println!("cargo:rustc-env=AEGISWOL_BUILD_EPOCH={epoch}");
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=AEGISWOL_TARGET={}", clean_token(&target));
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-changed=build.rs");
    // Source edits change the tree's dirty state; without this the embedded git label can go stale.
    println!("cargo:rerun-if-changed=src");

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());

    // Git metadata is optional: builds from a tarball without .git still work.
    // Explicit overrides make reproducible builds possible without consulting git.
    let rev = match std::env::var("AEGISWOL_GIT_REV")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(override_rev) => clean_token(override_rev.trim()),
        None => git_output(&manifest_dir, &["rev-parse", "--short=12", "HEAD"])
            .and_then(|stdout| stdout.lines().next().map(clean_token))
            .unwrap_or_else(|| FALLBACK_REV.to_owned()),
    };

    let dirty = match std::env::var("AEGISWOL_GIT_DIRTY")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(override_dirty) => matches!(
            override_dirty.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "dirty"
        ),
        None => git_output(
            &manifest_dir,
            &["status", "--porcelain", "--untracked-files=no"],
        )
        .map(|stdout| !stdout.trim().is_empty())
        .unwrap_or(false),
    };

    println!("cargo:rustc-env=AEGISWOL_GIT_REV={rev}");
    println!(
        "cargo:rustc-env=AEGISWOL_GIT_DIRTY={}",
        if dirty { "true" } else { "false" }
    );
    println!("cargo:rerun-if-env-changed=AEGISWOL_GIT_REV");
    println!("cargo:rerun-if-env-changed=AEGISWOL_GIT_DIRTY");
    for path in [".git/HEAD", ".git/refs", ".git/packed-refs"] {
        if manifest_dir.join(path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
}
