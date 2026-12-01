use std::path::Path;
use std::sync::Arc;
use plist::Value;
use rsa::{RsaPrivateKey, pkcs8::DecodePrivateKey};
use sha2::{Digest, Sha256};
use super::{App, Task};
use crate::apple::{gsa, portal::{self, DevCert, Portal}};
use crate::device::{services, session::{OpenError, Session}};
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
        let answer = self.ask("choice", title, message, &[yes]).await;
        if answer.as_deref() == Some(yes) { Ok(()) } else { Err(CANCELLED.into()) }
    }

    async fn guide_connection(&self, cellular: &mut bool) -> Result<(), String> {
        let use_cellular = "已关闭蜂窝数据，继续";
        let instructions = "保持 LocalDevVPN 连接。使用蜂窝网络时，请先临时关闭蜂窝数据，连接本机后会提示恢复。";
        if *cellular {
            return self.confirm_recovery("连接本机设备", instructions, use_cellular).await;
        }
        let message = format!("暂时无法连接本机。使用 Wi-Fi 时，请确认 Wi-Fi 和 LocalDevVPN 已连接，然后重试。\n{instructions}");
        let choice = self.ask("choice", "连接本机设备", &message, &["重试本机连接", use_cellular]).await.ok_or(CANCELLED)?;
        *cellular = choice == use_cellular;
        Ok(())
    }

    fn restore_pairing(&self, args: &Args) -> Result<bool, String> {
        let current = flow::record_path();
        let previous = args.home.join("rp_pairing_file.plist");
        let load = |path: &Path| {
            let bytes = recovery::read_file(path, 1 << 20)?;
            let record = PairingRecord::from_bytes(&bytes).ok_or("无法读取所选配对记录。请重新选择或在系统设置中配对。")?;
            let stored = record.imported_xml(&bytes).ok_or("无法准备所选配对记录。")?;
            let changed = path != current.as_path() || stored != bytes;
            Ok::<_, String>((record, stored, changed))
        };
        let saved = if let Some(path) = &args.pairing {
            Some(load(path)?)
        } else {
            [&current, &previous].into_iter().filter(|path| path.is_file()).find_map(|path| load(path).ok())
        };
        let Some((record, stored, changed)) = saved else { return Ok(false) };
        if changed {
            state::write_private(&current, &stored).map_err(|e| format!("无法保存配对记录（{e}）。"))?;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.setup.paired = true;
        inner.setup.udid = record.peer.udid;
        inner.setup.device_name = record.peer.name;
        Ok(true)
    }

    async fn verified_device(&self) -> Result<Arc<Session>, OpenError> {
        let session = self.device_connection().await?;
        match services::developer_mode(&session).await {
            Ok(Some(true)) => Ok(session),
            Ok(Some(false)) => Err(OpenError::Failed("请在「设置 → 隐私与安全性 → 开发者模式」启用开发者模式，完成系统确认后再安装。".into())),
            _ => Err(OpenError::Failed("设备未确认开发者模式状态。请解锁设备，检查配对和 LocalDevVPN 后重试。".into())),
        }
    }

    async fn verify_or_guide(&self, cellular: &mut bool) -> Result<Arc<Session>, String> {
        let result = match self.verified_device().await {
            Err(OpenError::NoVpn(_)) if !*cellular => {
                self.guide_connection(cellular).await?;
                self.verified_device().await
            }
            result => result,
        };
        result.map_err(|error| error.to_string())
    }

    async fn choose_account(&self, selected: Option<&str>) -> Result<Arc<(gsa::GrandSlam, gsa::Account)>, String> {
        let saved = self.inner.lock().unwrap().setup.email.clone();
        let mut recovery_hint = None;
        if !saved.is_empty() && selected.is_none_or(|id| id.eq_ignore_ascii_case(&saved)) {
            self.step("正在验证已保存的 Apple 登录");
            match self.apple_session().await {
                Ok(account) => return Ok(account),
                Err(error) if error.needs_sign_in() => recovery_hint = Some(error),
                Err(error) => return Err(format!("本次无法验证已保存的 Apple 登录（{error}）。登录资料已保留，请稍后重试。")),
            }
        }
        let email = match (selected, &recovery_hint) {
            (Some(email), _) => email.to_string(),
            (None, Some(_)) => saved,
            (None, None) => self.ask("text", "Apple 账号", "输入用于签名的 Apple 账号邮箱。", &[]).await.ok_or(CANCELLED)?,
        };
        let mut message = format!("输入 {email} 的密码。");
        if let Some(hint) = recovery_hint { message = format!("{hint}\n{message}"); }
        let pass = self.ask("password", "登录 Apple", &message, &[]).await.ok_or(CANCELLED)?;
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

    async fn recovery_certificate(&self, args: &Args, portal: &Portal<'_>, team: &str) -> Result<DevCert, String> {
        let certs = portal.certificates(team).await.map_err(|e| format!("无法读取该开发团队的证书（{e}）。"))?;
        if let Some(path) = &args.certificate {
            self.import_p12(path, args.password_file.as_deref(), portal, team).await?;
        } else if certs.is_empty() {
            return portal.certificate(team).await.map_err(|e| format!("申请首张开发证书失败（{e}）。"));
        } else if let Some(cert) = portal::saved_certificate(&certs) {
            return Ok(cert);
        } else if let Some(cert) = historical_certificate(&args.home, &portal.account.email, &certs) {
            self.step("正在复用历史签名证书");
            portal.adopt(team, &cert.der, &cert.key).await.map_err(|e| format!("无法复用历史签名证书（{e}）。"))?;
            return Ok(cert);
        } else {
            let hint = "未找到本机可复用的有效签名证书。请输入从 SideInstaller 或 SideStore 导出的 .p12 在 Open Minis 中的路径。";
            let path = self.ask("text", "导入现有证书", hint, &[]).await.ok_or(CANCELLED)?;
            self.import_p12(Path::new(path.trim()), None, portal, team).await?;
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
        self.set_task(|t| *t = Task { title, ..Default::default() });
        let mut cellular = args.cellular;
        let result = self.recovery_stages(args, package, &mut cellular).await;
        result.map(|_| if cellular { "三合一安装及交接完成。请恢复蜂窝数据。".into() } else { "三合一安装及交接完成。".into() })
            .map_err(|e| if cellular { format!("{e}\n请恢复原来的蜂窝数据设置。") } else { e })
    }

    async fn recovery_stages(&self, args: &Args, package: &Package, cellular: &mut bool) -> Result<(), String> {
        self.step("检查本机配对及开发者模式");
        if *cellular { self.guide_connection(cellular).await?; }
        if !self.restore_pairing(args)? {
            if !*cellular && !self.check_vpn().await { self.guide_connection(cellular).await?; }
            self.pair(false).await.map_err(|e| format!("设备配对失败。{e}"))?;
        }
        // Pairing has its own keep-alive. Retain one for every later network
        // switch, Apple login, signing, installation and configuration handoff.
        let _keep = crate::minis::KeepAlive::speech();
        let session = self.verify_or_guide(cellular).await?;
        let name = session.properties.get("DeviceName").and_then(Value::as_string).unwrap_or("iPhone / iPad").to_string();
        let device = Device { udid: session.udid.clone(), name, installed: install::device_ids(&session).await? };
        if device.udid.is_empty() { return Err("无法识别本机设备，请重新配对。".into()); }
        drop(session);
        if *cellular {
            self.session.lock().await.take();
            self.confirm_recovery("恢复蜂窝数据", "已读取设备信息。请开启蜂窝数据，联网登录 Apple 并签名。", "已恢复，继续签名").await?;
        }
        self.step("登录 Apple 账号");
        let apple = self.choose_account(args.email.as_deref()).await?;
        self.step("使用开发证书签名");
        let (prepared, cert, team) = self.sign_recovery(args, &device, &apple).await?;
        if *cellular {
            self.confirm_recovery("安装到本机", "签名已完成。请临时关闭蜂窝数据并保持 LocalDevVPN 连接，安装器将重新验证本机连接。", "开始安装").await?;
        }
        let session = self.verify_or_guide(cellular).await?;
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

fn historical_certificate(home: &Path, email: &str, certs: &[plist::Dictionary]) -> Option<DevCert> {
    let account = hex::encode(Sha256::digest(email.as_bytes()));
    let previous = home.join("isideload").join(account);
    let candidates = std::fs::read_dir(&previous).into_iter().flatten().flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("key.replaced-"))
        .take(32).map(|entry| entry.path());
    std::iter::once(previous.join("key")).chain(candidates).find_map(|path| {
        let data = recovery::read_file(&path, 16384).ok()?;
        let key = RsaPrivateKey::from_pkcs8_der(&data).ok()?;
        portal::matching_certificate(certs, &key)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};

    #[test]
    fn automatically_reuses_only_a_valid_historical_certificate_for_the_account() {
        let home = std::env::temp_dir().join(format!("baristore-history-{}", uuid::Uuid::new_v4()));
        let email = "account@example.test";
        let directory = home.join("isideload").join(hex::encode(Sha256::digest(email)));
        std::fs::create_dir_all(&directory).unwrap();
        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).unwrap();
        std::fs::write(directory.join("key"), b"unusable key").unwrap();
        std::fs::write(directory.join("key.replaced-fixture"), key.to_pkcs8_der().unwrap().as_bytes()).unwrap();

        let certificate = |serial: &str, until: &[u8]| {
            let validity = der::seq(&[der::tlv(0x18, b"20200101000000Z"), der::tlv(0x18, until)]);
            let public = key.to_public_key().to_public_key_der().unwrap();
            let body = der::seq(&[der::tlv(0x02, &[1]), der::seq(&[]), der::seq(&[]), validity,
                                  der::seq(&[]), public.as_bytes().to_vec()]);
            let mut row = plist::Dictionary::new();
            row.insert("certContent".into(), Value::Data(der::seq(&[body, der::seq(&[]), der::bits(&[])])));
            row.insert("serialNumber".into(), serial.into());
            row.insert("machineId".into(), "fixture".into());
            row
        };
        let expired = certificate("expired", b"20210101000000Z");
        let valid = certificate("valid", b"20900101000000Z");
        let found = historical_certificate(&home, email, &[expired.clone(), valid]);
        let only_expired = historical_certificate(&home, email, &[expired]);
        let different_account = historical_certificate(&home, "another@example.test", &[]);
        std::fs::remove_dir_all(home).unwrap();
        assert_eq!(found.unwrap().serial, "valid");
        assert!(only_expired.is_none() && different_account.is_none());
    }
}
