use std::path::Path;
use std::sync::Arc;
use plist::Value;
use rsa::{RsaPrivateKey, pkcs8::DecodePrivateKey};
use sha2::{Digest, Sha256};
use super::{App, Task};
use crate::apple::{gsa, portal::{self, DevCert, Portal}};
use crate::device::{services, session::Session};
use crate::install::{self, Installed, Options};
use crate::pairing::{flow, record::PairingRecord};
use crate::recovery::{self, Args, Package, CANCELLED};
use crate::state;

struct Device {
    udid: String,
    name: String,
    installed: Vec<String>,
}

impl App {
    pub fn recovery_snapshot(&self) -> serde_json::Value {
        let state = self.inner.lock().unwrap();
        serde_json::json!({"task": state.task, "question": state.question, "pairing_code": state.pairing_code})
    }
    pub fn recovery_finished(&self, result: &Result<String, String>) {
        self.set_task(|task| {
            task.done = true;
            task.progress = None;
            match result {
                Ok(message) => task.step = message.clone(),
                Err(error) => task.error = error.clone(),
            }
        });
    }

    async fn confirm_recovery(&self, title: &str, message: &str, yes: &str) -> Result<(), String> {
        let answer = self.ask("choice", title, message, &[yes, "退出安装"]).await;
        if answer.as_deref() == Some(yes) { Ok(()) } else { Err(CANCELLED.into()) }
    }

    async fn prepare_pairing(&self, args: &Args) -> Result<(), String> {
        let default = args.home.join("rp_pairing_file.plist");
        let has_record = flow::load_record().is_some();
        if has_record && args.pairing.is_none() {
            let current = flow::record_path();
            let bytes = recovery::read_file(&current, 1 << 20)?;
            let stored = PairingRecord::from_bytes(&bytes).and_then(|record| record.imported_xml(&bytes))
                .ok_or("已有配对记录无法读取，请重新配对。")?;
            if stored != bytes {
                state::write_private(&current, &stored).map_err(|e| format!("无法保存配对记录（{e}）。"))?;
            }
        }
        let path = match &args.pairing {
            Some(path) => Some(path.as_path()),
            None if !has_record && default.is_file() => {
                match self.ask("choice", "设备配对", "Open Minis 中有你先前保存的 siboot 配对记录。",
                               &["使用已有配对", "重新配对"]).await.as_deref() {
                    Some("使用已有配对") => Some(default.as_path()),
                    Some("重新配对") => None,
                    _ => return Err(CANCELLED.into()),
                }
            }
            _ => None,
        };
        if let Some(path) = path {
            let bytes = recovery::read_file(path, 1 << 20)?;
            let record = PairingRecord::from_bytes(&bytes).ok_or("无法读取所选配对记录。请重新选择或在系统设置中配对。")?;
            let stored = record.imported_xml(&bytes).ok_or("无法准备所选配对记录。")?;
            state::write_private(&flow::record_path(), &stored).map_err(|e| format!("无法保存配对记录（{e}）。"))?;
            let mut inner = self.inner.lock().unwrap();
            inner.setup.paired = true;
            inner.setup.udid = record.peer.udid;
            inner.setup.device_name = record.peer.name;
            return Ok(());
        }
        if !has_record {
            self.step("在「设置 → 隐私与安全性 → 开发者模式」中选择与 BariStore 配对，并输入本机通知中的验证码。");
            self.pair(false).await.map_err(|e| format!("设备配对失败。{e}"))?;
        }
        Ok(())
    }

    async fn verified_device(&self) -> Result<Arc<Session>, String> {
        let session = self.device().await.map_err(|e| format!("无法连接已配对的本机设备。请确认 LocalDevVPN 已连接。{e}"))?;
        match services::developer_mode(&session).await {
            Ok(Some(true)) => Ok(session),
            Ok(Some(false)) => Err("请在「设置 → 隐私与安全性 → 开发者模式」启用开发者模式，完成系统确认后再安装。".into()),
            _ => Err("设备未确认开发者模式状态。请解锁设备，检查配对和 LocalDevVPN 后重试。".into()),
        }
    }

    async fn choose_account(&self, selected: Option<&str>) -> Result<Arc<(gsa::GrandSlam, gsa::Account)>, String> {
        let saved = self.inner.lock().unwrap().setup.email.clone();
        if !saved.is_empty() && selected.is_none_or(|id| id.eq_ignore_ascii_case(&saved)) {
            let use_account = format!("继续使用 {saved}");
            let choice = self.ask("choice", "签名账号", "选择本次安装使用的 Apple 账号。", &[&use_account, "使用其他账号"]).await;
            if choice.is_none() { return Err(CANCELLED.into()); }
            if choice.as_deref() == Some(&use_account) {
                if let Ok(account) = self.apple().await { return Ok(account); }
                self.step("Apple 要求重新登录，请验证账号。");
            }
        }
        let email = match selected {
            Some(email) => email.to_string(),
            None => self.ask("text", "Apple 账号", "输入用于签名的 Apple 账号邮箱。", &[]).await.ok_or(CANCELLED)?,
        };
        let pass = self.ask("password", "登录 Apple", &format!("输入 {email} 的密码。"), &[]).await.ok_or(CANCELLED)?;
        self.login(email, pass).await.map_err(|e| format!("Apple 登录失败。{e}"))?;
        self.apple().await
    }

    async fn import_p12(&self, path: &Path, pass_file: Option<&Path>, portal: &Portal<'_>, team: &str) -> Result<(), String> {
        let bytes = recovery::read_file(path, 1 << 20)?;
        let password = if let Some(file) = pass_file {
            String::from_utf8(recovery::read_file(file, 4096)?).map_err(|_| "证书密码文件需要使用 UTF-8 编码。")?
                .trim_end_matches(['\n','\r']).to_string()
        } else if crate::sign::p12::open(&bytes, "").is_ok() {
            String::new()
        } else {
            self.ask("password", "证书密码", "输入导出这份 .p12 时设置的密码。", &[]).await.ok_or(CANCELLED)?
        };
        let (der, key) = crate::sign::p12::open(&bytes, &password).map_err(|e| format!("无法打开 .p12 证书（{e}）。"))?;
        portal.adopt(team, &der, &key).await.map_err(|e| format!("Apple 开发团队未确认此证书（{e}）。"))?;
        Ok(())
    }

    async fn existing_certificate(&self, args: &Args, portal: &Portal<'_>, team: &str,
                                  certs: &[plist::Dictionary]) -> Result<(), String> {
        let account = hex::encode(Sha256::digest(portal.account.email.as_bytes()));
        let previous = args.home.join("isideload").join(&account);
        if previous.is_dir() {
            let use_saved = self.ask("choice", "复用签名证书", "是否使用此 Apple 账号先前保存在 siboot 中的签名证书？",
                                     &["使用已有证书", "从 .p12 文件导入"]).await.ok_or(CANCELLED)?;
            if use_saved == "使用已有证书" {
                let mut candidates = vec![previous.join("key")];
                candidates.extend(std::fs::read_dir(&previous).map_err(|e| e.to_string())?.flatten()
                    .filter(|f| f.file_name().to_string_lossy().starts_with("key.replaced-")).take(32).map(|f| f.path()));
                for path in candidates {
                    let Ok(data) = recovery::read_file(&path, 16384) else { continue };
                    let Ok(key) = RsaPrivateKey::from_pkcs8_der(&data) else { continue };
                    let Some(cert) = portal::matching_certificate(certs, &key) else { continue };
                    portal.adopt(team, &cert.der, &key).await.map_err(|e| e.to_string())?;
                    return Ok(());
                }
                self.step("原安装器中未找到属于所选团队的有效签名证书。");
            }
        }
        let path = self.ask("text", "导入现有证书", "请输入自己从 SideInstaller 或 SideStore 导出的 .p12 在 Open Minis 中的路径。", &[]).await.ok_or(CANCELLED)?;
        self.import_p12(Path::new(path.trim()), None, portal, team).await
    }

    async fn recovery_certificate(&self, args: &Args, portal: &Portal<'_>, team: &str) -> Result<DevCert, String> {
        let certs = portal.certificates(team).await.map_err(|e| format!("无法读取该开发团队的证书（{e}）。"))?;
        if let Some(path) = &args.certificate {
            self.import_p12(path, args.password_file.as_deref(), portal, team).await?;
        } else if certs.is_empty() {
            return portal.certificate(team).await.map_err(|e| format!("申请首张开发证书失败（{e}）。"));
        } else if let Some(cert) = portal::saved_certificate(&certs) {
            return Ok(cert);
        } else {
            self.existing_certificate(args, portal, team, &certs).await?;
        }
        portal::saved_certificate(&certs).ok_or_else(|| "证书与所选开发团队不匹配。".into())
    }

    async fn sign_recovery(&self, args: &Args, device: &Device, apple: &(gsa::GrandSlam, gsa::Account))
        -> Result<(install::Prepared, DevCert, String), String> {
        let team = self.team_checked(apple).await?;
        let portal = Portal { gs: &apple.0, account: &apple.1 };
        let cert = self.recovery_certificate(args, &portal, &team.id).await?;
        if cert.serial.is_empty() || cert.machine_id.is_empty() { return Err("Apple 返回的签名证书缺少序列号或证书交接信息。".into()); }
        portal.ensure_device(&team.id, &device.udid, &device.name).await.map_err(|e| format!("设备注册失败（{e}）。"))?;
        let app_ids = portal.app_ids(&team.id).await.map_err(|e| format!("无法读取 App ID（{e}）。"))?;
        let mut shared = Some(install::Shared { cert: cert.clone(), app_ids, on_device: device.installed.clone() });
        let ask = self.asker();
        let host_id = install::new_identifier("com.kdt.livecontainer", &team.id);
        let previous = install::installed().into_iter().find(|i| i.bundle_id == host_id && i.original_id == "com.kdt.livecontainer");
        let ctx = install::Context {
            gs: &apple.0, account: &apple.1, team: &team, udid: &device.udid, device_name: &device.name,
            session: None, preserve_identifiers: true, ask: ask.as_ref(), reuse: install::Reuse { pick: Some(host_id.clone()), extensions: false },
            previous: previous.as_ref().map(|e| (e.bundle_id.as_str(), &e.ids)),
        };
        let status = |s: String| self.step(s);
        let progress = |s: String, n: u32| self.progress(s, n);
        let prepared = install::prepare_and_sign(&ctx, &mut shared, args.ipa.clone(), &Options::default(), &status, &progress)
            .await.map_err(|e| format!("签名失败。{e}"))?;
        if prepared.main_id != host_id { return Err("签名后的宿主标识有误，安装已停止。".into()); }
        Ok((prepared, cert, team.id))
    }

    pub async fn install_recovery(&self, args: &Args, package: &Package) -> Result<String, String> {
        let title = format!("安装三合一 {}", package.version);
        self.set_task(|t| *t = Task { title: title.clone(), ..Default::default() });
        let network = self.ask("choice", &title, "选择网络。安装使用自己的 Apple 账号，并将配对和签名证书交给此安装包内的 SideStore 和 SideInstaller。", &["Wi-Fi 安装", "蜂窝安装（测试）"]).await.ok_or(CANCELLED)?;
        let cellular = network == "蜂窝安装（测试）";
        if cellular {
            self.confirm_recovery("连接本机设备", "保持 LocalDevVPN 连接。请在前台临时关闭蜂窝数据，完成设备配对和本机连接后会提示恢复。", "开始连接").await?;
        }
        let result = self.recovery_stages(args, package, cellular).await;
        if cellular { self.step("蜂窝安装结束，请恢复原来的蜂窝数据设置。"); }
        result.map(|_| if cellular { "三合一安装及交接完成。请恢复蜂窝数据。".into() } else { "三合一安装及交接完成。".into() })
            .map_err(|e| if cellular { format!("{e}\n请恢复原来的蜂窝数据设置。") } else { e })
    }

    async fn recovery_stages(&self, args: &Args, package: &Package, cellular: bool) -> Result<(), String> {
        self.step("检查本机配对及开发者模式");
        self.prepare_pairing(args).await?;
        // Pairing has its own keep-alive. Retain one for every later network
        // switch, Apple login, signing, installation and configuration handoff.
        let _keep = crate::minis::KeepAlive::speech();
        let session = self.verified_device().await?;
        let name = session.properties.get("DeviceName").and_then(Value::as_string).unwrap_or("iPhone / iPad").to_string();
        let device = Device { udid: session.udid.clone(), name, installed: install::device_ids(&session).await? };
        if device.udid.is_empty() { return Err("无法识别本机设备，请重新配对。".into()); }
        drop(session);
        if cellular {
            self.session.lock().await.take();
            self.confirm_recovery("恢复蜂窝数据", "已读取设备信息。请开启蜂窝数据，联网登录 Apple 并签名。", "已恢复，继续签名").await?;
        }
        self.step("登录 Apple 账号");
        let apple = self.choose_account(args.email.as_deref()).await?;
        self.step("使用开发证书签名");
        let (prepared, cert, team) = self.sign_recovery(args, &device, &apple).await?;
        if cellular {
            self.confirm_recovery("安装到本机", "签名已完成。请临时关闭蜂窝数据并保持 LocalDevVPN 连接，安装器将重新验证本机连接。", "开始安装").await?;
        }
        let session = self.verified_device().await?;
        if session.udid != device.udid { return Err("设备与签名时不同，安装已停止。".into()); }
        let entry = Installed { original_id: "com.kdt.livecontainer".into(), bundle_id: prepared.main_id.clone(),
            name: "LiveContainer".into(), version: prepared.version, team, kind: prepared.kind.into(),
            cert_serial: cert.serial.clone(), ids: prepared.ids, main_profile: prepared.main_profile, expires: prepared.expires, increased_memory: prepared.increased_memory,
            ipa_path: args.ipa.to_string_lossy().into(), ..Default::default() };
        self.step("安装已签名的三合一");
        install::install_signed(&session, &prepared.ipa, entry, &|stage, pct| {
            self.progress(if stage == "Uploading" { "正在传输 IPA" } else { "正在安装" }, pct);
        }).await.map_err(|e| format!("设备安装失败。{e}"))?;
        self.step("交接内置应用的配对和签名证书");
        let server = apple.0.anisette.lock().await.server.clone();
        super::recovery_handoff::complete(&session, &prepared.main_id, package, &cert, &apple.1.email, &server)
            .await.map_err(|e| format!("三合一已安装，配置交接未完成。{e}"))?;
        state::save_settings(&serde_json::json!({"setup_done":true}));
        Ok(())
    }
}
