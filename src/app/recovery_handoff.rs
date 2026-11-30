//! Seed only the freshly signed host and its two embedded apps.
use plist::{Dictionary, Value};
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
    afc.write_file(&pending, &mut &data[..], data.len() as u64, &mut |_, _| {}).await?;
    let result = afc.rename(&pending, path).await;
    if result.is_err() { let _ = afc.remove(&pending).await; }
    result
}

async fn preferences(afc: &mut Afc, path: &str) -> Result<Dictionary, String> {
    if !afc.exists(path).await? { return Ok(Dictionary::new()); }
    let bytes = afc.read_file(path, 1 << 20).await?;
    if bytes.len() > 1 << 20 { return Err("应用偏好文件超出大小限制。".into()); }
    plist::from_bytes(&bytes).map_err(|_| "无法读取已有偏好，已保留原文件。".into())
}

fn store_settings(prefs: &mut Dictionary, cert: &DevCert, server: &str) {
    let seeded = prefs.get("LCCombinedBootstrapSeeded").and_then(Value::as_boolean) == Some(true);
    let rotated = prefs.get("LCCombinedBootstrapLastCertificateSerial").and_then(Value::as_string) != Some(&cert.serial);
    if !seeded || rotated { prefs.insert("LCCombinedBootstrapPending".into(), true.into()); }
    prefs.insert("LCCombinedBootstrapSeeded".into(), true.into());
    prefs.insert("LCCombinedBootstrapLastCertificateSerial".into(), cert.serial.clone().into());
    if prefs.get("LCCombinedBootstrapPending").and_then(Value::as_boolean) == Some(true) {
        prefs.insert("LCCombinedBootstrapCertificateSerial".into(), cert.serial.clone().into());
        prefs.insert("LCCombinedBootstrapCertificatePassword".into(), cert.machine_id.clone().into());
    } else {
        prefs.remove("LCCombinedBootstrapCertificateSerial");
        prefs.remove("LCCombinedBootstrapCertificatePassword");
    }
    prefs.insert("isPairingReset".into(), false.into());
    prefs.insert("activePairingProtocol".into(), "rppairing".into());
    if !server.is_empty() && !prefs.contains_key("menuAnisetteURL") {
        prefs.insert("menuAnisetteURL".into(), server.into());
        prefs.insert("useOnDeviceAnisette".into(), false.into());
        prefs.insert("disableAnisetteRotation".into(), true.into());
    }
}

async fn give_store(afc: &mut Afc, raw: &[u8], pairing: &PairingRecord, cert: &DevCert, server: &str) -> Result<(), String> {
    let docs = format!("{STORE}/Documents");
    put(afc, &format!("{docs}/PairingFile_RemoteRP.plist"), &pairing.to_remote_only_xml()).await?;
    put(afc, &format!("{docs}/ALTPairingFile.mobiledevicepairing"), raw).await?;
    let mut lock: Dictionary = plist::from_bytes(raw).map_err(|_| "配对记录损坏。")?;
    for key in ["public_key","private_key","identifier","alt_irk"] { lock.remove(key); }
    if ["HostID","SystemBUID","EscrowBag","HostCertificate","DeviceCertificate"].iter().all(|k| lock.contains_key(*k)) {
        put(afc, &format!("{docs}/PairingFile_Lockdown.plist"), &record::plist_xml(&lock)).await?;
    }
    let path = format!("{STORE}/Library/Preferences/com.SideStore.SideStore.plist");
    let mut prefs = preferences(afc, &path).await?;
    store_settings(&mut prefs, cert, server);
    put(afc, &path, &record::plist_xml(&prefs)).await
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
    let previous = prefs.get("BariStoreCertificateSerial").and_then(Value::as_string);
    if !afc.exists(&target).await? || previous != Some(&cert.serial) {
        // Preserve an older key inside the app's own container, without exporting it.
        let backup = format!("{target}.replaced-{}", uuid::Uuid::new_v4().simple());
        let existed = afc.exists(&target).await?;
        let key = cert.key.to_pkcs8_der().map_err(|_| "无法准备已选团队的签名证书。")?;
        if existed { afc.rename(&target, &backup).await?; }
        if let Err(e) = put(afc, &target, key.as_bytes()).await {
            if existed { afc.rename(&backup, &target).await?; }
            return Err(e);
        }
    }
    prefs.insert("BariStoreCertificateSerial".into(), cert.serial.clone().into());
    prefs.insert("importedPairingFileName".into(), "BariStore.plist".into());
    if !server.is_empty() && !prefs.contains_key("anisetteServerURL") {
        prefs.insert("anisetteServerURL".into(), server.into());
    }
    put(afc, &prefs_path, &record::plist_xml(&prefs)).await
}

pub async fn complete(session: &Session, host_id: &str, package: &Package, cert: &DevCert, email: &str, server: &str)
    -> Result<(), String> {
    let raw = recovery::read_file(&flow::record_path(), 1 << 20)?;
    let record = PairingRecord::from_bytes(&raw).ok_or("配对记录已失效，请重新配对。")?;
    let mut afc = services::app_container(session, host_id, false).await?;
    give_store(&mut afc, &raw, &record, cert, server).await?;
    give_installer(&mut afc, &raw, package, cert, email, server).await
}
