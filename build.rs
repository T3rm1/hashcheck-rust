use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=res/hashcheck.rc");
    println!("cargo:rerun-if-changed=res/hashcheck.manifest");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-env-changed=HASHCHECK_SKIP_RESOURCES");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Allows `cargo check` / rust-analyzer without a resource compiler. The
    // resulting DLL would not work, so never use this for real builds.
    if std::env::var_os("HASHCHECK_SKIP_RESOURCES").is_some() {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    // Fill in the version from Cargo.toml, so there is only one place to change it
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let numbers = [
        std::env::var("CARGO_PKG_VERSION_MAJOR").unwrap(),
        std::env::var("CARGO_PKG_VERSION_MINOR").unwrap(),
        std::env::var("CARGO_PKG_VERSION_PATCH").unwrap(),
        "0".to_string(),
    ];
    let manifest = manifest_dir.join("res").join("hashcheck.manifest");

    let template = std::fs::read_to_string(manifest_dir.join("res").join("hashcheck.rc"))
        .expect("failed to read res/hashcheck.rc");
    let rc = template
        .replace("@VERSION_COMMA@", &numbers.join(","))
        .replace("@VERSION@", &version)
        .replace("@MANIFEST@", &manifest.display().to_string().replace('\\', "\\\\"));

    let rc_path = out_dir.join("hashcheck.rc");
    std::fs::write(&rc_path, rc).expect("failed to write generated .rc file");

    embed_resource::compile(&rc_path, embed_resource::NONE)
        .manifest_required()
        .expect("failed to compile resources");

    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // The common-controls manifest is embedded via the .rc file (ID 2);
        // make sure the linker does not try to generate another one.
        println!("cargo:rustc-cdylib-link-arg=/MANIFEST:NO");
    }
}
