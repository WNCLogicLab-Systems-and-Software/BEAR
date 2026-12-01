use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=WORKBENCH_SOURCE_REVISION");

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
    let git_head = Path::new(&manifest_dir).join("../../.git/HEAD");
    if git_head.exists() {
        println!("cargo:rerun-if-changed={}", git_head.display());
        if let Ok(head_contents) = std::fs::read_to_string(&git_head) {
            if let Some(ref_path) = head_contents.trim().strip_prefix("ref: ") {
                let ref_file = Path::new(&manifest_dir).join("../../.git").join(ref_path);
                if ref_file.exists() {
                    println!("cargo:rerun-if-changed={}", ref_file.display());
                }
            }
        }
    }

    let revision = std::env::var("WORKBENCH_SOURCE_REVISION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--verify", "HEAD"])
                .current_dir(&manifest_dir)
                .output()
                .ok()
                .filter(|out| out.status.success())
                .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unverified".to_string());

    println!("cargo:rustc-env=WORKBENCH_SOURCE_REVISION={revision}");
}
