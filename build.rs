fn main() {
    // vpntui asks for administrator rights up front (UAC): the service pipe is admin-only,
    // and without elevation the console used to look as if there were no tunnels at all.
    // vpnctl and vpnd get no manifest: scripts, scheduled tasks and ssh must never hang on UAC.
    let _ = embed_resource::compile_for("vpntui.rc", ["vpntui"], embed_resource::NONE);
    println!("cargo:rerun-if-changed=vpntui.rc");
    println!("cargo:rerun-if-changed=vpntui.manifest");
}
