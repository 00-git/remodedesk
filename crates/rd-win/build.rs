fn main() {
    println!("cargo:rerun-if-changed=native/nvenc_shim.c");
    println!("cargo:rerun-if-changed=native/ffnvcodec/nvEncodeAPI.h");

    cc::Build::new()
        .file("native/nvenc_shim.c")
        .include("native")
        .warnings(false)
        .compile("nvenc_shim");
}
