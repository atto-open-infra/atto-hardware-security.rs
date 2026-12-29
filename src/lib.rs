//! Inventory only. An independent verifier must qualify the resulting evidence.
use std::{collections::BTreeMap, fs, io, path::Path};
pub fn inventory(root: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for file in [
        "online",
        "smt/active",
        "vulnerabilities/spectre_v1",
        "vulnerabilities/spectre_v2",
        "vulnerabilities/spec_store_bypass",
    ] {
        let value = fs::read_to_string(root.join(file))?;
        if value.trim().is_empty() {
            return Err(io::Error::other("empty evidence"));
        }
        map.insert(file.into(), value.trim().into());
    }
    for e in fs::read_dir(root)? {
        let name = e?.file_name().to_string_lossy().into_owned();
        if name
            .strip_prefix("cpu")
            .and_then(|v| v.parse::<u32>().ok())
            .is_none()
        {
            continue;
        }
        for f in [
            "topology/thread_siblings_list",
            "microcode/version",
            "cache/index3/shared_cpu_list",
        ] {
            let k = format!("{name}/{f}");
            map.insert(k.clone(), fs::read_to_string(root.join(&k))?.trim().into());
        }
    }
    if map.len() == 5 || fs::read_to_string(root.join("online"))?.trim() != map["online"] {
        return Err(io::Error::other("missing or changing topology"));
    }
    Ok(map)
}
pub fn can_reserve(domain: &str, exclusive: bool, siblings: &[Option<&str>]) -> bool {
    !domain.is_empty()
        && !siblings.is_empty()
        && siblings
            .iter()
            .all(|s| s.is_none() || (!exclusive && *s == Some(domain)))
}
#[test]
fn topology_fixture() {
    let root = std::env::temp_dir().join(format!("atto-cpu-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    for f in [
        "online",
        "smt/active",
        "vulnerabilities/spectre_v1",
        "vulnerabilities/spectre_v2",
        "vulnerabilities/spec_store_bypass",
        "cpu0/topology/thread_siblings_list",
        "cpu0/microcode/version",
        "cpu0/cache/index3/shared_cpu_list",
    ] {
        let p = root.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "0").unwrap();
    }
    assert_eq!(inventory(&root).unwrap().len(), 8);
    std::fs::remove_file(root.join("cpu0/microcode/version")).unwrap();
    assert!(inventory(&root).is_err());
    std::fs::remove_dir_all(root).unwrap();
}
