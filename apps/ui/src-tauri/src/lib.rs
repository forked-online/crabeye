//! The shell only hosts the React UI; every privileged operation stays in the
//! Hub and the agents. No Tauri commands or shell plugin are exposed.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Crabeye");
}
