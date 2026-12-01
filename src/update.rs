//! `baristore update` and Options › Update BariStore: the newest stable
//! release, checked against its SHA-256 and swapped in for the running
//! binary.

use sha2::{Digest, Sha256};
use std::path::PathBuf;

const BASE: &str = "https://github.com/fwx997/BariStore/releases/latest/download";

fn managed_recovery() -> bool {
    std::env::var_os("BARISTORE_MANAGED_RECOVERY").is_some()
}

pub enum Outcome {
    UpToDate,
    /// The version the new binary reports.
    Updated(String),
}

fn executable() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("找不到 BariStore 程序文件：{e}"))?;
    Ok(std::fs::canonicalize(&exe).unwrap_or(exe))
}

async fn get(http: &reqwest::Client, url: String) -> Result<reqwest::Response, String> {
    http.get(&url).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("下载失败：{e}"))
}

/// The SHA-256 of the published build.
async fn published(http: &reqwest::Client) -> Result<String, String> {
    let sums = get(http, format!("{BASE}/baristore-aarch64.sha256")).await?.text().await.map_err(|e| e.to_string())?;
    let want = sums.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    if want.len() != 64 {
        return Err("此发布版本没有有效校验值".into());
    }
    Ok(want)
}

/// Whether this file is the published build.
fn is_current(exe: &std::path::Path, want: &str) -> bool {
    tokio::task::block_in_place(|| std::fs::read(exe).map(|b| hex::encode(Sha256::digest(&b)) == want).unwrap_or(false))
}

/// Whether a build other than this one is published.
pub async fn newer_available() -> Result<bool, String> {
    if managed_recovery() { return Ok(false); }
    let want = published(&crate::store::client()).await?;
    Ok(!is_current(&executable()?, &want))
}

pub async fn download_and_replace(progress: &(dyn Fn(String) + Send + Sync)) -> Result<Outcome, String> {
    if managed_recovery() {
        return Err("请通过三合一云端安装命令或最新的本地 ZIP 更新 BariStore。".into());
    }
    let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(600)).build()
        .map_err(|e| e.to_string())?;
    progress("正在检查新版本".into());
    let want = published(&http).await?;
    let exe = executable()?;
    if is_current(&exe, &want) {
        return Ok(Outcome::UpToDate);
    }
    let mut resp = get(&http, format!("{BASE}/baristore-aarch64")).await?;
    let total = resp.content_length().unwrap_or(0);
    let mut bytes = Vec::with_capacity(total as usize);
    let mut shown = None;
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("下载失败：{e}"))? {
        bytes.extend_from_slice(&chunk);
        // Once per megabyte, not per chunk.
        let mb = bytes.len() / 1_000_000;
        if total > 0 && shown != Some(mb) {
            shown = Some(mb);
            progress(format!("正在下载：{mb} / {} MB", total / 1_000_000));
        }
    }
    if hex::encode(Sha256::digest(&bytes)) != want {
        return Err("下载内容与校验值不符，未更改现有文件".into());
    }
    let staged = exe.with_extension("new");
    std::fs::write(&staged, &bytes).map_err(|e| format!("无法写入 {}：{e}", staged.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    let version = std::process::Command::new(&staged).arg("--version").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().trim_start_matches("baristore ").to_string())
        .unwrap_or_default();
    if version.is_empty() {
        let _ = std::fs::remove_file(&staged);
        return Err("新版本无法在此设备运行，未更改现有文件".into());
    }
    std::fs::rename(&staged, &exe).map_err(|e| format!("无法替换 {}：{e}", exe.display()))?;
    Ok(Outcome::Updated(version))
}
