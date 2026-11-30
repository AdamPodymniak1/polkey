#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]

mod commands;
mod state;
#[cfg(windows)]
mod ceremony;
#[cfg(windows)]
mod prompts;
#[cfg(windows)]
mod windows;

use tauri::Manager;

use crate::state::AppState;

const BACKGROUND_ARGUMENT: &str = "-PluginActivated";

fn main() {
    let background = std::env::args().any(|argument| argument == BACKGROUND_ARGUMENT);
    #[cfg(windows)]
    windows::prepare_process();
    tauri::Builder::default()
        .setup(move |app| {
            let directory = app.path().app_data_dir()?;
            app.manage(AppState::new(directory.join("device.json")));
            #[cfg(windows)]
            windows::serve(app.handle().clone());
            if !background {
                if let Some(window) = app.get_webview_window("main") {
                    window.show()?;
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::snapshot,
            commands::list_ports,
            commands::connect,
            commands::confirm_pairing,
            commands::disconnect,
            commands::forget_device,
            commands::key_info,
            commands::start_provider,
            commands::stop_provider,
            commands::answer_prompt,
        ])
        .run(tauri::generate_context!())
        .expect("the application could not start");
}
