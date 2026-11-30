const COMMANDS: &[&str] = &[
    "snapshot",
    "list_ports",
    "connect",
    "confirm_pairing",
    "disconnect",
    "forget_device",
    "key_info",
    "start_provider",
    "stop_provider",
    "answer_prompt",
];

fn main() {
    let manifest = tauri_build::AppManifest::new().commands(COMMANDS);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)).expect("failed to prepare the application");
}
