// Scanner API surface is ahead of the UI wiring (Phase 2/3 consume the
// rest); dead-code lints would flag the not-yet-used parts.
#[allow(dead_code)]
mod scanner;

use scanner::{BuiltinHashes, CleanReport, Finding, ScanReport};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager, State, WindowEvent,
};

/// Findings from the most recent scan, keyed by finding id,
/// so clean_findings can act on exactly what the UI showed.
#[derive(Default)]
struct LastScan(Mutex<HashMap<String, Finding>>);

#[tauri::command]
async fn scan_path(path: String, state: State<'_, LastScan>) -> Result<ScanReport, String> {
    let report = tauri::async_runtime::spawn_blocking(move || {
        scanner::scan_path(Path::new(&path), &BuiltinHashes::default(), &mut |_| {})
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    let mut store = state.0.lock().map_err(|e| e.to_string())?;
    store.clear();
    for f in &report.findings {
        store.insert(f.id.clone(), f.clone());
    }
    Ok(report)
}

#[tauri::command]
fn clean_findings(
    ids: Vec<String>,
    dry_run: bool,
    state: State<'_, LastScan>,
) -> Result<CleanReport, String> {
    let store = state.0.lock().map_err(|e| e.to_string())?;
    let findings: Vec<Finding> = store.values().cloned().collect();
    Ok(scanner::clean_findings(&findings, &ids, dry_run))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(LastScan::default())
        .invoke_handler(tauri::generate_handler![scan_path, clean_findings])
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "JagaPC", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Keluar / Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            TrayIconBuilder::new()
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("JagaPC")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let tauri::tray::TrayIconEvent::DoubleClick { .. } = event {
                        let app = tray.app_handle();
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Close-to-tray: protection keeps running in the tray.
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running JagaPC");
}
