use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(base: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            println!("cargo:rerun-if-changed={}", path.display());
            collect_files(base, &path, out);
        } else if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            let rel = path
                .strip_prefix(base)
                .expect("relative dist path")
                .to_string_lossy()
                .replace('\\', "/");
            if rel
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
            {
                out.push(rel);
            }
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist_dir = manifest_dir.join("web/dist");
    println!("cargo:rerun-if-changed={}", dist_dir.display());
    println!("cargo:rerun-if-changed={}", dist_dir.join("assets").display());

    let mut files = Vec::new();
    collect_files(&dist_dir, &dist_dir, &mut files);
    files.sort();
    assert!(
        files.iter().any(|f| f == "index.html"),
        "web/dist/index.html missing; run `npm run build` in web/ first"
    );
    assert!(
        files.iter().any(|f| f.starts_with("assets/index-") && f.ends_with(".js")),
        "web/dist/assets/index-*.js missing; run `npm run build` in web/ first"
    );

    let mut code = String::from("fn lookup_embedded_dist(rel_path: &str) -> Option<&'static [u8]> {\n    match rel_path {\n");
    for rel in &files {
        if rel == "index.html" {
            continue;
        }
        code.push_str(&format!(
            "        \"{rel}\" => Some(include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/web/dist/{rel}\"))),\n"
        ));
    }
    code.push_str("        _ => None,\n    }\n}\n");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("embedded_dist.rs"), code).expect("write embedded_dist.rs");
}
