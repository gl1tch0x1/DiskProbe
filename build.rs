fn main() {
    println!("cargo:rerun-if-changed=native/ata_passthrough.c");
    println!("cargo:rerun-if-changed=native/ata_passthrough.h");

    // Use the *target* OS (build scripts run on the host, so `cfg(target_os)`
    // would be wrong when cross-compiling). The ATA/NVMe shim uses Linux SG_IO
    // and NVMe ioctls only; elsewhere the Rust layer links against stubs.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        cc::Build::new()
            .file("native/ata_passthrough.c")
            .include("native")
            .flag_if_supported("-std=c11")
            .compile("ata_passthrough");
    }
}
