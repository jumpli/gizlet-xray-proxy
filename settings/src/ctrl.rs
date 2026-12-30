use serde_json::Value;
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

fn socket_path() -> PathBuf {
    let dir = env::var("GIZLET_RUNTIME_DIR")
        .or_else(|_| env::var("GIZLET_STATE_DIR"))
        .or_else(|_| env::var("HOME"))
        .unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(dir).join("ctrl.sock")
}

/// Sends one newline-delimited JSON command to the background service.
pub fn call(req: Value) -> Result<Value, String> {
    let path = socket_path();
    let mut stream = UnixStream::connect(&path)
        .map_err(|e| format!("{e} ({})", path.display()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(25)))
        .ok();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .ok();
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut reply = String::new();
    BufReader::new(stream)
        .read_line(&mut reply)
        .map_err(|e| e.to_string())?;
    if reply.trim().is_empty() {
        return Err("service closed the connection".into());
    }
    serde_json::from_str(reply.trim()).map_err(|e| e.to_string())
}
