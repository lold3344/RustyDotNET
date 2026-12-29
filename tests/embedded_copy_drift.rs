use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const EMBEDDED_BASELINE_REVISION: &str =
    "d69dd3b86b48c3fa558804bedecaa145108bf3f2fb0ce5de46caa037ebcdfdb3";
const EMBEDDED_BASELINE_TREE: &str =
    "a0277267f7b06d5cc6cd98fbaff1154dcebc12b45c0ac84b1e0ec91b4ca45744";

fn source_snapshot(root: &Path) -> std::io::Result<BTreeMap<String, Vec<u8>>> {
    fn visit(
        root: &Path,
        dir: &Path,
        files: &mut BTreeMap<String, Vec<u8>>,
    ) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                visit(root, &path, files)?;
            } else if path.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .expect("walked file stays under source root")
                    .to_string_lossy()
                    .replace('\\', "/");
                files.insert(relative, std::fs::read(path)?);
            }
        }
        Ok(())
    }

    let mut files = BTreeMap::new();
    visit(root, root, &mut files)?;
    Ok(files)
}

fn drift(
    canonical: &BTreeMap<String, Vec<u8>>,
    embedded: &BTreeMap<String, Vec<u8>>,
) -> Vec<String> {
    let mut paths = canonical
        .keys()
        .chain(embedded.keys())
        .cloned()
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .filter(|path| canonical.get(path) != embedded.get(path))
        .collect()
}

#[test]
fn embedded_ksp_copy_drift_is_repeatable_read_only_and_baseline_pinned() {
    let canonical_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = canonical_root.parent().expect("RustyDotNET has a parent");
    let embedded_root = workspace_root.join("Kernel-Space-Program/crates/rustydotnet/src");
    let ksp_root = workspace_root.join("Kernel-Space-Program");
    assert!(
        embedded_root.is_dir(),
        "KSP embedded source path is required for the normal drift gate: {}",
        embedded_root.display()
    );

    let baseline = format!("{EMBEDDED_BASELINE_REVISION}:crates/rustydotnet/src");
    let tree = Command::new("git")
        .args([
            "-C",
            ksp_root.to_str().expect("KSP path is valid UTF-8"),
            "rev-parse",
            &baseline,
        ])
        .output()
        .expect("run git to resolve documented embedded baseline tree");
    assert!(
        tree.status.success(),
        "baseline revision/tree must exist in KSP repository"
    );
    let tree = String::from_utf8(tree.stdout).expect("git tree hash is UTF-8");
    assert_eq!(
        tree.trim(),
        EMBEDDED_BASELINE_TREE,
        "documented baseline tree ID changed; review and update intentionally"
    );
    let diff = Command::new("git")
        .args([
            "-C",
            ksp_root.to_str().expect("KSP path is valid UTF-8"),
            "diff",
            "--quiet",
            EMBEDDED_BASELINE_REVISION,
            "--",
            "crates/rustydotnet/src",
        ])
        .status()
        .expect("compare checked-out embedded source to documented baseline");
    assert!(
        diff.success(),
        "KSP embedded source differs from documented baseline revision {EMBEDDED_BASELINE_REVISION}"
    );

    let canonical = source_snapshot(&canonical_root.join("src")).expect("read canonical sources");
    let before = source_snapshot(&embedded_root).expect("read embedded sources");
    let first = drift(&canonical, &before);
    let after = source_snapshot(&embedded_root).expect("repeat read embedded sources");
    let second = drift(&canonical, &after);
    assert_eq!(before, after, "drift check must not modify embedded files");
    assert_eq!(first, second, "drift result must be repeatable");
}
