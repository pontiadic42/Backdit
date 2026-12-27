//! Autostart management for the daemon CLI.

/// Enable autostart for the daemon.
pub fn enable_autostart() -> anyhow::Result<()> {
    backdit::autostart::enable_autostart()
}

/// Disable autostart for the daemon.
pub fn disable_autostart() -> anyhow::Result<()> {
    backdit::autostart::disable_autostart()
}

/// Show autostart status.
pub fn show_status() -> anyhow::Result<()> {
    let status = backdit::autostart::status()?;
    if !status.supported {
        tracing::info!("Autostart is UNSUPPORTED in this environment");
    } else if status.outdated {
        tracing::warn!(
            "Autostart is ENABLED, but for another program path or config folder than this one ({}). If Backdit was moved, it will not start at login: run `backdit autostart enable` again.",
            status.executable_path
        );
    } else if status.enabled {
        tracing::info!("Autostart is ENABLED");
    } else {
        tracing::info!("Autostart is DISABLED");
    }
    Ok(())
}
