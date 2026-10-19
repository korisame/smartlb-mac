//! Guard the process-shared proxy authority against accidental new direct writers.
use std::{fs, path::Path};

fn inspect(directory: &Path, allowed: &Path, violations: &mut Vec<String>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            inspect(&path, allowed, violations);
        } else if path.extension().is_some_and(|extension| extension == "rs") && path != allowed {
            let source = fs::read_to_string(&path).unwrap();
            for mutation in [
                "-setsocksfirewallproxy",
                "-setwebproxy",
                "-setsecurewebproxy",
                "-setftpproxy",
                "-setautoproxy",
                "-setproxyautodiscovery",
                "-setproxybypassdomains",
            ] {
                if source.contains(mutation) {
                    violations.push(format!(
                        "{}: direct proxy mutation {mutation}",
                        path.display()
                    ));
                }
            }
        }
    }
}

#[test]
fn only_the_private_proxy_adapter_contains_system_proxy_mutators() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut violations = vec![];
    inspect(
        &source,
        &source.join("control/sysproxy.rs"),
        &mut violations,
    );
    assert!(violations.is_empty(), "{}", violations.join("\n"));
    let exports = fs::read_to_string(source.join("control/mod.rs")).unwrap();
    assert!(exports.lines().any(|line| line.trim() == "mod sysproxy;"));
}
