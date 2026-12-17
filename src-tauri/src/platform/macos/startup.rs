use crate::models::{ErrorCode, ErrorPayload};
use std::path::Path;

pub const LAUNCH_AGENT_LABEL: &str = "dev.hoangphan.ai-account-switcher";

pub fn set_launch_on_startup(_enabled: bool) -> Result<(), ErrorPayload> {
    // Live LaunchAgent toggle is delegated through Tauri's `tauri-plugin-autostart`
    // in `AppController` startup backend when running under Tauri.
    Err(ErrorPayload::new(
        ErrorCode::ErrInvalidState,
        "LaunchAgent backend requires Tauri desktop runtime.",
    ))
}

pub fn validate_launch_agent_plist_path(plist_path: &Path) -> Result<(), ErrorPayload> {
    let raw = plist_path.to_str().ok_or_else(|| {
        ErrorPayload::new(ErrorCode::ErrValidation, "Invalid LaunchAgent plist path")
    })?;
    if raw.is_empty()
        || raw.chars().any(char::is_control)
        || !plist_path.is_absolute()
        || plist_path.extension().and_then(|e| e.to_str()) != Some("plist")
    {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Invalid LaunchAgent plist path",
        ));
    }
    Ok(())
}

pub fn render_launch_agent_plist(exe_path: &Path, label: &str) -> Result<String, ErrorPayload> {
    let exe = exe_path.to_str().ok_or_else(|| {
        ErrorPayload::new(ErrorCode::ErrValidation, "Invalid executable path")
    })?;
    if exe.is_empty() || !exe_path.is_absolute() || exe.chars().any(char::is_control) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Invalid executable path",
        ));
    }
    if label.is_empty() || label.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ErrorPayload::new(
            ErrorCode::ErrValidation,
            "Invalid LaunchAgent label",
        ));
    }
    let escaped_exe = exe
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let escaped_label = label
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key>\n\
           <string>{escaped_label}</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>{escaped_exe}</string>\n\
             <string>--minimized</string>\n\
           </array>\n\
           <key>RunAtLoad</key>\n\
           <true/>\n\
         </dict>\n\
         </plist>\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn launch_agent_plist_helpers_validate_paths_and_render_minimized_arg() {
        let exe = PathBuf::from("/Applications/AI Account Switcher.app/Contents/MacOS/ai-account-switcher");
        let plist = render_launch_agent_plist(&exe, LAUNCH_AGENT_LABEL).unwrap();
        assert!(plist.contains(LAUNCH_AGENT_LABEL));
        assert!(plist.contains("--minimized"));
        assert!(plist.contains("<true/>"));

        assert_eq!(
            render_launch_agent_plist(Path::new("relative/bin"), LAUNCH_AGENT_LABEL)
                .unwrap_err()
                .code,
            ErrorCode::ErrValidation
        );
        assert!(validate_launch_agent_plist_path(Path::new(
            "/Users/dev/Library/LaunchAgents/dev.hoangphan.ai-account-switcher.plist"
        ))
        .is_ok());
        assert!(validate_launch_agent_plist_path(Path::new("/tmp/bad.txt")).is_err());
    }
}
