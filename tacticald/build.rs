use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent().expect("workspace root");

    let crypto_dir = root.join("core-crypto").join("build");
    let pir_dir = root.join("core-pir-search").join("build");
    let ai_dir = root.join("core-ternary-ai").join("build");
    let vm_dir = root.join("core-vm-fabric").join("engine-io").join("build");

    println!("cargo:rustc-link-search=native={}", crypto_dir.display());
    println!("cargo:rustc-link-search=native={}", pir_dir.display());
    println!("cargo:rustc-link-search=native={}", ai_dir.display());
    println!("cargo:rustc-link-search=native={}", vm_dir.display());

    println!("cargo:rustc-link-lib=static=tactical_crypto");
    println!("cargo:rustc-link-lib=static=tactical_pir");
    println!("cargo:rustc-link-lib=static=tactical_ai");
    println!("cargo:rustc-link-lib=static=faultplane_io");

    println!("cargo:rustc-link-lib=dylib=stdc++");
    println!("cargo:rustc-link-lib=dylib=pthread");
    println!("cargo:rustc-link-lib=dylib=m");

    println!("cargo:rerun-if-changed={}", crypto_dir.join("libtactical_crypto.a").display());
    println!("cargo:rerun-if-changed={}", pir_dir.join("libtactical_pir.a").display());
    println!("cargo:rerun-if-changed={}", ai_dir.join("libtactical_ai.a").display());
    println!("cargo:rerun-if-changed={}", vm_dir.join("libfaultplane_io.a").display());
}
