//! A single foreground installation from the verified recovery kit.
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use plist::{Dictionary, Value};
use tokio::sync::Notify;

use crate::{app::App, minis, state, web};

static ACTIVE: AtomicBool = AtomicBool::new(false);
static TERMINAL: AtomicBool = AtomicBool::new(false);
pub static STOP: Notify = Notify::const_new();
pub static SEEN: Notify = Notify::const_new();
pub const CANCELLED: &str = "已取消安装。";

pub fn active() -> bool { ACTIVE.load(Ordering::Relaxed) }
pub fn terminal() -> bool { TERMINAL.load(Ordering::Relaxed) }

pub struct Args {
    pub home: PathBuf,
    pub ipa: PathBuf,
    pub certificate: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
    pub pairing: Option<PathBuf>,
    pub email: Option<String>,
    pub cellular: bool,
    web: Option<bool>,
    check: bool,
}

impl Args {
    pub fn parse(values: &[String]) -> Result<Self, String> {
        let mut args = Self {
            home: PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".siboot"),
            ipa: PathBuf::new(), certificate: None, password_file: None, pairing: None,
            email: None, cellular: false, web: None, check: false,
        };
        let mut it = values.iter();
        while let Some(flag) = it.next() {
            let mut next = || it.next().filter(|v| !v.is_empty()).ok_or_else(|| format!("{flag} 缺少参数。"));
            match flag.as_str() {
                "--home" => args.home = next()?.into(),
                "--ipa" => args.ipa = next()?.into(),
                "--pairing-file" => args.pairing = Some(next()?.into()),
                "--certificate" => args.certificate = Some(next()?.into()),
                "--certificate-password-file" => args.password_file = Some(next()?.into()),
                "--apple-id" => args.email = Some(next()?.clone()),
                "--cellular" => args.cellular = true,
                "--web" => args.web = Some(true),
                "--terminal" | "--plain" => args.web = Some(false),
                "--check-package" => args.check = true,
                other => return Err(format!("无法识别的安装参数 {other}。")),
            }
        }
        if args.ipa.as_os_str().is_empty() { return Err("请选择三合一 IPA。".into()); }
        if args.password_file.is_some() && args.certificate.is_none() {
            return Err("指定证书密码文件时，还需通过 --certificate 选择 .p12 文件。".into());
        }
        Ok(args)
    }
}

pub struct Package {
    pub version: String,
    pub installer_id: String,
}

fn bundle_info(file: &mut zip::ZipArchive<io::BufReader<File>>, path: &str) -> Result<Dictionary, String> {
    let member = file.by_name(path).map_err(|_| format!("三合一 IPA 缺少 {path}。"))?;
    if member.size() > 2 << 20 { return Err(format!("IPA 中的 {path} 超出大小限制。")); }
    Value::from_reader(io::Cursor::new(read_limit(member, 2 << 20)?))
        .map_err(|_| format!("IPA 中的 {path} 格式有误。"))?
        .into_dictionary().ok_or_else(|| format!("IPA 中的 {path} 不是属性字典。"))
}

fn read_limit(input: impl Read, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > limit { return Err("文件超出大小限制。".into()); }
    Ok(bytes)
}

pub fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("无法打开 {}（{e}）。", path.display()))?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() { return Err("请选择普通文件。".into()); }
    read_limit(file, limit)
}

impl Package {
    pub fn inspect(path: &Path) -> Result<Self, String> {
        const HOST: &str = "Payload/LiveContainer.app/";
        let file = File::open(path).map_err(|e| format!("无法打开三合一 IPA（{e}）。"))?;
        let mut ipa = zip::ZipArchive::new(io::BufReader::new(file)).map_err(|_| "三合一 IPA 已损坏。")?;
        let host = bundle_info(&mut ipa, &format!("{HOST}Info.plist"))?;
        let store = bundle_info(&mut ipa, &format!("{HOST}Frameworks/SideStoreApp.framework/Info.plist"))?;
        let installer = bundle_info(&mut ipa, &format!("{HOST}Frameworks/SideInstallerApp.framework/Info.plist"))?;
        fn id(info: &Dictionary) -> &str {
            info.get("CFBundleIdentifier").and_then(Value::as_string).unwrap_or("")
        }
        if id(&host) != "com.kdt.livecontainer" || id(&store) != "com.SideStore.SideStore" ||
            !matches!(id(&installer), "com.frizzle.sideinstaller" | "com.frizzlem.sideinstaller") {
            return Err("三合一宿主或内置应用的标识与安装包不符。".into());
        }
        let version = host.get("CFBundleVersion").and_then(Value::as_string).filter(|v| !v.is_empty())
            .ok_or("安装包缺少构建号。")?.to_string();
        Ok(Package { version, installer_id: id(&installer).to_string() })
    }
}

// The kernel releases this descriptor even on Ctrl-C or an interrupted terminal.
pub fn profile_lock() -> Result<File, String> {
    let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600)
        .open(state::path("installer.lock")).map_err(|e| format!("无法锁定安装器数据目录（{e}）。"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Err("另一个 BariStore 会话正在使用安装数据。请在原终端退出该会话后重试。".into());
        }
        return Err(format!("无法锁定安装数据（{err}）。"));
    }
    Ok(lock)
}

struct Echo(i32, libc::termios);
impl Drop for Echo {
    fn drop(&mut self) { unsafe { libc::tcsetattr(self.0, libc::TCSANOW, &self.1); } }
}

fn hide_echo(secret: bool) -> Option<Option<Echo>> {
    let input = io::stdin();
    let echo = if secret && input.is_terminal() {
        let fd = input.as_raw_fd();
        let mut term = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, term.as_mut_ptr()) } != 0 { return None; }
        let saved = unsafe { term.assume_init() };
        let mut changed = saved;
        changed.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &changed) } != 0 { return None; }
        Some(Echo(fd, saved))
    } else { None };
    Some(echo)
}

fn read_line() -> Option<String> {
    let mut line = String::new();
    let read = io::stdin().read_line(&mut line).ok()?;
    (read > 0).then(|| line.trim_end_matches(['\r', '\n']).to_string())
}

async fn read_answer(secret: bool) -> Option<String> {
    // Keep terminal restoration on the async task, so Ctrl-C restores echo even
    // while the input thread is waiting. Detached input cannot hold Tokio open.
    let _echo = hide_echo(secret)?;
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || { let _ = send.send(read_line()); });
    let answer = receive.await.ok().flatten();
    if secret { println!(); }
    answer
}

pub async fn ask_terminal(kind: &str, title: &str, msg: &str, choices: &[&str]) -> Option<String> {
    println!("\n{title}\n{msg}");
    if kind != "choice" { return read_answer(matches!(kind, "password" | "code")).await; }
    for (i, choice) in choices.iter().enumerate() { println!("  {}. {choice}", i + 1); }
    loop {
        print!("请输入编号，输入 q 退出：");
        io::stdout().flush().ok()?;
        let answer = read_answer(false).await?;
        if answer.trim().eq_ignore_ascii_case("q") { return None; }
        if let Some(i) = answer.trim().parse::<usize>().ok().and_then(|n| n.checked_sub(1)) {
            if let Some(value) = choices.get(i) { return Some((*value).into()); }
        }
    }
}

async fn show_page(app: &App) -> Result<(), String> {
    let port = std::net::TcpListener::bind(("127.0.0.1", 0)).and_then(|l| l.local_addr())
        .map_err(|e| format!("无法打开本机安装页（{e}）。"))?.port();
    let token = uuid::Uuid::new_v4().simple().to_string();
    web::serve(app.clone(), port, &token).await?;
    let url = format!("http://127.0.0.1:{port}/{token}/");
    if !minis::open(&url) { println!("在 Open Minis 的浏览器打开 {url}"); }
    println!("BariStore 安装页已就绪。回车重新打开，输入 q 并回车可退出。");
    if io::stdin().is_terminal() {
        std::thread::spawn(move || {
            while let Some(line) = read_line() {
                if line.trim().eq_ignore_ascii_case("q") { STOP.notify_one(); break; }
                if line.trim().is_empty() { minis::open(&url); }
            }
        });
    }
    Ok(())
}

async fn interrupted() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut hangup = signal(SignalKind::hangup()).expect("SIGHUP handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = terminate.recv() => {},
        _ = hangup.recv() => {},
    }
}

pub async fn run(args: Args) -> Result<(), String> {
    let package = Package::inspect(&args.ipa)?;
    println!("BariStore · 三合一安装 · {}", package.version);
    if args.check { println!("安装包结构检查通过。"); return Ok(()); }
    let _lock = profile_lock()?;
    ACTIVE.store(true, Ordering::Relaxed);
    let page = args.web.unwrap_or_else(crate::app::minis_ok);
    TERMINAL.store(!page, Ordering::Relaxed);
    let app = App::new();
    if page { show_page(&app).await?; }
    let result = tokio::select! {
        result = app.install_recovery(&args, &package) => result,
        _ = STOP.notified() => Err(CANCELLED.into()),
        _ = interrupted() => Err(CANCELLED.into()),
    };
    app.recovery_finished(&result);
    if page { let _ = tokio::time::timeout(Duration::from_secs(3), SEEN.notified()).await; }
    let _ = std::fs::remove_file(crate::install::signed_path());
    if let Ok(note) = &result { println!("{note}"); }
    result.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_file_requires_a_selected_certificate() {
        let args: Vec<String> = ["--ipa","test.ipa","--certificate-password-file","pass"].map(String::from).to_vec();
        assert!(Args::parse(&args).is_err());
    }
}
