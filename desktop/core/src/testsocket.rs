use std::path::Path;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::mpsc;

use crate::ctaphid::{Report, REPORT};

pub fn listen(path: &Path) -> std::io::Result<(mpsc::Receiver<Vec<u8>>, mpsc::Sender<Report>)> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    let (received, reports) = mpsc::channel::<Vec<u8>>(256);
    let (replies, mut to_send) = mpsc::channel::<Report>(256);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let (mut reader, mut writer) = stream.into_split();
            let incoming = received.clone();
            let mut reading = tokio::spawn(async move {
                let mut report = [0u8; REPORT];
                while reader.read_exact(&mut report).await.is_ok() {
                    if incoming.send(report.to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            loop {
                tokio::select! {
                    report = to_send.recv() => {
                        let Some(report) = report else { return };
                        if writer.write_all(&report).await.is_err() {
                            break;
                        }
                    }
                    _ = &mut reading => break,
                }
            }
            reading.abort();
        }
    });
    Ok((reports, replies))
}
