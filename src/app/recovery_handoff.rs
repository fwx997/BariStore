//! Seed only the freshly signed host and its two embedded apps.
use plist::Dictionary;
use rsa::pkcs8::EncodePrivateKey;
use sha2::{Digest, Sha256};

use crate::apple::portal::DevCert;
use crate::device::{services::{self, Afc}, session::Session};
use crate::pairing::{flow, record::{self, PairingRecord}};
use crate::recovery::{self, Package};

const STORE: &str = "/Documents/SideStore";
const INSTALLER: &str = "/Documents/SideInstaller";

async fn parents(afc: &mut Afc, path: &str) -> Result<(), String> {
    let mut dir = String::new();
    for part in path.rsplit_once('/').map(|p| p.0).unwrap_or("").split('/').filter(|p| !p.is_empty()) {
        dir.push('/');
        dir.push_str(part);
        if !afc.exists(&dir).await? { afc.mkdir(&dir).await?; }
    }
    Ok(())
}

async fn put(afc: &mut Afc, path: &str, data: &[u8]) -> Result<(), String> {
    parents(afc, path).await?;
    let pending = format!("{path}.{}.pending", uuid::Uuid::new_v4().simple());
    let result = async {
        afc.write_file(&pending, &mut &data[..], data.len() as u64, &mut |_, _| {}).await?;
        if afc.read_file(&pending, data.len() + 1).await? != data {
            return Err("配置文件写入后校验失败，原文件已保留。".into());
        }
        afc.rename(&pending, path).await
    }.await;
    if result.is_err() { let _ = afc.remove(&pending).await; }
    result
}

async fn preferences(afc: &mut Afc, path: &str) -> Result<Dictionary, String> {
    if !afc.exists(path).await? { return Ok(Dictionary::new()); }
    let bytes = afc.read_file(path, (1 << 20) + 1).await?;
    if bytes.len() > 1 << 20 { return Err("应用偏好文件超出大小限制。".into()); }
    plist::from_bytes(&bytes).map_err(|_| "无法读取已有偏好，已保留原文件。".into())
}

fn store_handoff(host_id: &str, cert: &DevCert, server: &str) -> Result<Dictionary, String> {
    if host_id.is_empty() || cert.serial.is_empty() {
        return Err("缺少宿主标识或签名证书信息，无法交接 SideStore。".into());
    }
    let mut handoff = Dictionary::new();
    handoff.insert("format".into(), 1u64.into());
    handoff.insert("hostBundleIdentifier".into(), host_id.into());
    handoff.insert("certificateSerial".into(), cert.serial.clone().into());
    handoff.insert("certificatePassword".into(), cert.machine_id.clone().into());
    handoff.insert("anisetteServerURL".into(), server.into());
    Ok(handoff)
}

async fn give_store(afc: &mut Afc, raw: &[u8], pairing: &PairingRecord, host_id: &str, cert: &DevCert, server: &str) -> Result<(), String> {
    let docs = format!("{STORE}/Documents");
    put(afc, &format!("{docs}/PairingFile_RemoteRP.plist"), &pairing.to_remote_only_xml()).await?;
    put(afc, &format!("{docs}/ALTPairingFile.mobiledevicepairing"), raw).await?;
    let mut lock: Dictionary = plist::from_bytes(raw).map_err(|_| "配对记录损坏。")?;
    for key in ["public_key","private_key","identifier","alt_irk"] { lock.remove(key); }
    if ["HostID","SystemBUID","EscrowBag","HostCertificate","DeviceCertificate"].iter().all(|k| lock.contains_key(*k)) {
        put(afc, &format!("{docs}/PairingFile_Lockdown.plist"), &record::plist_xml(&lock)).await?;
    }
    // The running app owns its preferences, including cfprefsd's cached values.
    // It imports this bounded handoff through UserDefaults at its next launch.
    let path = format!("{docs}/LCCombinedBootstrap.plist");
    let handoff = store_handoff(host_id, cert, server)?;
    put(afc, &path, &record::plist_xml(&handoff)).await?;
    save_server(afc, &docs, server).await
}

async fn save_server(afc: &mut Afc, docs: &str, server: &str) -> Result<(), String> {
    if server.is_empty() { return Ok(()); }
    let path = format!("{docs}/anisette-servers.json");
    let mut servers: Vec<serde_json::Value> = if afc.exists(&path).await? {
        let data = afc.read_file(&path, (1 << 20) + 1).await?;
        if data.len() > 1 << 20 { return Err("现有 Anisette 列表超出大小限制，已保留原文件。".into()); }
        serde_json::from_slice(&data).map_err(|_| "现有 Anisette 列表无法读取，已保留原文件。")?
    } else { Vec::new() };
    if servers.iter().any(|item| item["address"].as_str() == Some(server)) { return Ok(()); }
    servers.push(serde_json::json!({"name":"BariStore 安装服务器","address":server,"isHidden":false}));
    let data = serde_json::to_vec_pretty(&servers).map_err(|e| e.to_string())?;
    put(afc, &path, &data).await
}

async fn give_installer(afc: &mut Afc, raw: &[u8], package: &Package, cert: &DevCert, email: &str, server: &str) -> Result<(), String> {
    let library = format!("{INSTALLER}/Library");
    let support = format!("{library}/Application Support");
    let prefs_path = format!("{library}/Preferences/{}.plist", package.installer_id);
    let mut prefs = preferences(afc, &prefs_path).await?;
    put(afc, &format!("{support}/rp_pairing_file.plist"), raw).await?;
    let merged = format!("{support}/combined_pairing_file.plist");
    if afc.exists(&merged).await? { afc.remove(&merged).await?; }
    let account = hex::encode(Sha256::digest(email.as_bytes()));
    let target = format!("{support}/isideload/{account}/key");
    let key = cert.key.to_pkcs8_der().map_err(|_| "无法准备已选团队的签名证书。")?;
    let current = if afc.exists(&target).await? { Some(afc.read_file(&target, 16385).await?) } else { None };
    if current.as_deref() != Some(key.as_bytes()) {
        // Preserve an older key inside the app's own container, without exporting it.
        let backup = format!("{target}.replaced-{}", uuid::Uuid::new_v4().simple());
        if let Some(current) = current {
            if current.len() > 16384 { return Err("已有签名密钥超出大小限制，已保留原文件。".into()); }
            put(afc, &backup, &current).await?;
        }
        put(afc, &target, key.as_bytes()).await?;
    }
    prefs.insert("BariStoreCertificateSerial".into(), cert.serial.clone().into());
    prefs.insert("importedPairingFileName".into(), "BariStore.plist".into());
    if !prefs.contains_key("deviceIP") {
        prefs.insert("deviceIP".into(), crate::device::session::LOOPBACK.into());
    }
    if !server.is_empty() && !prefs.contains_key("anisetteServerURL") {
        prefs.insert("anisetteServerURL".into(), server.into());
    }
    put(afc, &prefs_path, &record::plist_xml(&prefs)).await
}

pub async fn complete(session: &Session, host_id: &str, package: &Package, cert: &DevCert, email: &str, server: &str)
    -> Result<(), String> {
    let raw = recovery::read_file(&flow::record_path(), 1 << 20)?;
    let record = PairingRecord::from_bytes(&raw).ok_or("配对记录已失效，请重新配对。")?;
    let raw = record.handoff_xml(&raw).ok_or("无法准备配对交接文件。")?;
    let mut afc = services::app_container(session, host_id, false).await?;
    give_store(&mut afc, &raw, &record, host_id, cert, server).await?;
    give_installer(&mut afc, &raw, package, cert, email, server).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_handoff_is_bound_to_the_installed_host_without_app_preferences() {
        let mut cert = DevCert { der: Vec::new(), key: rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 512).unwrap(),
                                 serial: "fixture-one".into(), machine_id: "fixture-password".into() };
        let fields = store_handoff("com.kdt.livecontainer.TEAM", &cert, "https://server.example").unwrap();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields["format"].as_unsigned_integer(), Some(1));
        assert_eq!(fields["hostBundleIdentifier"].as_string(), Some("com.kdt.livecontainer.TEAM"));
        assert_eq!(fields["certificateSerial"].as_string(), Some("fixture-one"));
        assert_eq!(fields["certificatePassword"].as_string(), Some("fixture-password"));
        assert_eq!(fields["anisetteServerURL"].as_string(), Some("https://server.example"));

        cert.machine_id.clear();
        let optional = store_handoff("com.kdt.livecontainer.TEAM", &cert, "").unwrap();
        assert_eq!(optional["certificatePassword"].as_string(), Some(""));
        assert_eq!(optional["anisetteServerURL"].as_string(), Some(""));
        assert!(store_handoff("", &cert, "https://server.example").is_err());
        cert.serial.clear();
        assert!(store_handoff("com.kdt.livecontainer.TEAM", &cert, "").is_err());
    }
}
