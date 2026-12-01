//! Our long-term host identity and the RemotePairing record.
//!
//! Internal records retain our advertising IRK in `alt_irk` and the device's
//! in `peer_alt_irk`. Standard RemotePairing files use `alt_irk` for the device
//! instead (idevice responder::pair). Keep these roles distinct at import and
//! export; a missing device IRK must not be replaced by a random host IRK.

use ed25519_dalek::SigningKey;
use plist::{Dictionary, Value};
use std::path::Path;

use crate::siphash::siphash24;

#[derive(Clone)]
pub struct HostIdentity {
    seed: [u8; 32],
    pub identifier: String,
    pub alt_irk: [u8; 16],
}

#[derive(Clone, Debug, Default)]
pub struct Peer {
    pub udid: String,
    pub identifier: String,
    pub name: String,
    pub model: String,
    pub alt_irk: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl HostIdentity {
    pub fn generate() -> Self {
        HostIdentity {
            seed: rand::random(),
            identifier: uuid::Uuid::new_v4().to_string().to_uppercase(),
            alt_irk: rand::random(),
        }
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    /// authTag for the TXT record: SipHash-2-4(altIRK, identifier), first six
    /// bytes of the little-endian result in reverse order.
    pub fn auth_tag(&self) -> [u8; 6] {
        let tag = siphash24(&self.alt_irk, self.identifier.as_bytes()).to_le_bytes();
        let mut out = [0u8; 6];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = tag[5 - i];
        }
        out
    }

    fn base_dict(&self) -> Dictionary {
        let mut d = Dictionary::new();
        d.insert("public_key".into(), Value::Data(self.public_key().to_vec()));
        d.insert("private_key".into(), Value::Data(self.seed.to_vec()));
        d.insert("identifier".into(), Value::String(self.identifier.clone()));
        d.insert("alt_irk".into(), Value::Data(self.alt_irk.to_vec()));
        d
    }

    pub fn from_dict(d: &Dictionary) -> Option<Self> {
        let seed: [u8; 32] = d.get("private_key")?.as_data()?.try_into().ok()?;
        let identifier = d.get("identifier")?.as_string()?.to_string();
        let alt_irk: [u8; 16] = d
            .get("alt_irk")
            .and_then(Value::as_data)
            .and_then(|v| v.try_into().ok())
            .unwrap_or_else(rand::random);
        let identity = HostIdentity { seed, identifier, alt_irk };
        if let Some(public) = d.get("public_key").and_then(Value::as_data) {
            if public != identity.public_key() {
                return None;
            }
        }
        Some(identity)
    }

    pub fn load_or_create(path: &Path) -> std::io::Result<Self> {
        if let Ok(Value::Dictionary(d)) = plist::from_file::<_, Value>(path) {
            if let Some(identity) = Self::from_dict(&d) {
                return Ok(identity);
            }
        }
        let identity = Self::generate();
        crate::state::write_private(path, &plist_xml(&identity.base_dict()))?;
        Ok(identity)
    }
}

pub struct PairingRecord {
    pub host: HostIdentity,
    pub peer: Peer,
}

impl PairingRecord {
    fn internal_fields(&self) -> Dictionary {
        let mut d = self.host.base_dict();
        d.insert("peer_udid".into(), Value::String(self.peer.udid.clone()));
        d.insert("peer_identifier".into(), Value::String(self.peer.identifier.clone()));
        d.insert("peer_name".into(), Value::String(self.peer.name.clone()));
        d.insert("peer_model".into(), Value::String(self.peer.model.clone()));
        d.insert("peer_alt_irk".into(), Value::Data(self.peer.alt_irk.clone()));
        d.insert("peer_public_key".into(), Value::Data(self.peer.public_key.clone()));
        d
    }

    pub fn to_xml(&self) -> Vec<u8> {
        plist_xml(&self.internal_fields())
    }

    /// Persist the imported identity once, preserving combined Lockdown fields.
    pub fn imported_xml(&self, original: &[u8]) -> Option<Vec<u8>> {
        let mut d = plist::from_bytes::<Value>(original).ok()?.into_dictionary()?;
        if self.internal_fields().iter().all(|(key, value)| d.get(key) == Some(value)) {
            return Some(original.to_vec());
        }
        for (key, value) in self.internal_fields() { d.insert(key, value); }
        Some(plist_xml(&d))
    }

    fn remote_fields(&self) -> Dictionary {
        let mut d = self.host.base_dict();
        d.remove("alt_irk");
        if self.peer.alt_irk.len() == 16 {
            d.insert("alt_irk".into(), Value::Data(self.peer.alt_irk.clone()));
        }
        d
    }

    /// Only the RemotePairing keys: what apps import (SideStore rejects a file
    /// that looks like it holds a second, lockdown record).
    pub fn to_remote_only_xml(&self) -> Vec<u8> {
        plist_xml(&self.remote_fields())
    }

    /// Standard RP fields plus any original Lockdown record, for SideInstaller.
    pub fn handoff_xml(&self, original: &[u8]) -> Option<Vec<u8>> {
        let mut d = plist::from_bytes::<Value>(original).ok()?.into_dictionary()?;
        for key in self.internal_fields().keys() { d.remove(key); }
        for (key, value) in self.remote_fields() { d.insert(key, value); }
        Some(plist_xml(&d))
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let d = plist::from_bytes::<Value>(bytes).ok()?.into_dictionary()?;
        // BariStore has always written peer_alt_irk, even when it is empty.
        // Its absence identifies a standard file from siboot/idevice.
        let internal = d.contains_key("peer_alt_irk");
        let mut host_fields = d.clone();
        if !internal { host_fields.remove("alt_irk"); }
        let host = HostIdentity::from_dict(&host_fields)?;
        let text = |k: &str| d.get(k).and_then(Value::as_string).unwrap_or("").to_string();
        let data = |k: &str| d.get(k).and_then(Value::as_data).map(<[u8]>::to_vec).unwrap_or_default();
        let peer_irk = data(if internal { "peer_alt_irk" } else { "alt_irk" });
        if !peer_irk.is_empty() && peer_irk.len() != 16 { return None; }
        Some(PairingRecord {
            host,
            peer: Peer {
                udid: text("peer_udid"),
                identifier: text("peer_identifier"),
                name: text("peer_name"),
                model: text("peer_model"),
                alt_irk: peer_irk,
                public_key: data("peer_public_key"),
            },
        })
    }
}

pub fn plist_xml(d: &Dictionary) -> Vec<u8> {
    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &Value::Dictionary(d.clone())).expect("plist to memory");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_roundtrip() {
        let host = HostIdentity::generate();
        let record = PairingRecord {
            host: host.clone(),
            peer: Peer { udid: "00008110-001A2C3E0E91801E".into(), ..Default::default() },
        };
        let back = PairingRecord::from_bytes(&record.to_xml()).unwrap();
        assert_eq!(back.host.identifier, host.identifier);
        assert_eq!(back.host.public_key(), host.public_key());
        assert_eq!(back.peer.udid, "00008110-001A2C3E0E91801E");
    }

    #[test]
    fn export_uses_the_paired_devices_irk_not_the_hosts() {
        let mut host = HostIdentity::generate();
        host.alt_irk = [0x11; 16];
        let record = PairingRecord { host, peer: Peer { alt_irk: vec![0x22; 16], ..Default::default() } };
        let exported: Dictionary = plist::from_bytes(&record.to_remote_only_xml()).unwrap();
        assert_eq!(exported["alt_irk"].as_data(), Some(&[0x22; 16][..]));
        assert!(!exported.contains_key("peer_alt_irk"));
        let old = PairingRecord::from_bytes(&record.to_xml()).unwrap();
        assert_eq!(old.host.alt_irk, [0x11; 16]);
        assert_eq!(old.to_remote_only_xml(), record.to_remote_only_xml());
    }

    #[test]
    fn importing_siboot_keeps_device_irk_and_lockdown_fields() {
        let host = HostIdentity::generate();
        let mut external = host.base_dict();
        external.insert("alt_irk".into(), Value::Data(vec![0x33; 16]));
        external.insert("HostID".into(), "fixture-host".into());
        external.insert("EscrowBag".into(), Value::Data(vec![0x44; 32]));
        external.insert("DeviceCertificate".into(), Value::Data(vec![0x55; 32]));
        let bytes = plist_xml(&external);
        let imported = PairingRecord::from_bytes(&bytes).unwrap();
        let stored = imported.imported_xml(&bytes).unwrap();
        let loaded = PairingRecord::from_bytes(&stored).unwrap();
        assert_eq!(loaded.host.alt_irk, imported.host.alt_irk);
        assert_eq!(loaded.imported_xml(&stored).unwrap(), stored);
        assert_eq!(loaded.peer.alt_irk, vec![0x33; 16]);
        assert_eq!(loaded.host.public_key(), host.public_key());
        let handoff: Dictionary = plist::from_bytes(&loaded.handoff_xml(&stored).unwrap()).unwrap();
        assert_eq!(handoff, external);
    }

    #[test]
    fn missing_device_irk_is_never_fabricated() {
        let mut external = HostIdentity::generate().base_dict();
        external.remove("alt_irk");
        let bytes = plist_xml(&external);
        let imported = PairingRecord::from_bytes(&bytes).unwrap();
        let stored = imported.imported_xml(&bytes).unwrap();
        let loaded = PairingRecord::from_bytes(&stored).unwrap();
        assert_eq!(loaded.host.alt_irk, imported.host.alt_irk);
        assert!(loaded.peer.alt_irk.is_empty());
        let handoff: Dictionary = plist::from_bytes(&loaded.handoff_xml(&stored).unwrap()).unwrap();
        assert_eq!(handoff, external);
        let remote: Dictionary = plist::from_bytes(&loaded.to_remote_only_xml()).unwrap();
        assert!(!remote.contains_key("alt_irk"));
    }

    #[test]
    fn older_internal_record_without_a_peer_irk_does_not_export_the_hosts() {
        let record = PairingRecord { host: HostIdentity::generate(), peer: Peer::default() };
        let loaded = PairingRecord::from_bytes(&record.to_xml()).unwrap();
        assert_eq!(loaded.host.alt_irk, record.host.alt_irk);
        let remote: Dictionary = plist::from_bytes(&loaded.to_remote_only_xml()).unwrap();
        assert!(!remote.contains_key("alt_irk"));
    }
}
