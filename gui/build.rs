fn main() {
    // files (icons, fonts) are embedded as bytes; fonts are registered at startup.
    // Texts are not compiled in: they are translated at run time from lang/*.po (src/i18n.rs).
    let cfg = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("ui/main.slint", cfg).expect("slint compile failed");
    // exe icon + requireAdministrator manifest
    let _ = embed_resource::compile("app.rc", embed_resource::NONE);
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=icons");
    println!("cargo:rerun-if-changed=fonts");
}
