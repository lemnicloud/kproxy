fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/edge.proto");
    println!("cargo:rerun-if-changed=proto/storage.proto");
    tonic_prost_build::configure()
        .build_server(false)
        .compile_protos(&["proto/edge.proto", "proto/storage.proto"], &["proto"])?;
    Ok(())
}
