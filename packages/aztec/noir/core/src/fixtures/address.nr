//! Address committed inputs for tests, written record by record as @zkpassport/utils formats them.
use crate::address::{
    ADDRESS_COMMITTED_INPUTS_LENGTH, address_country_list, address_exclusion_list,
    ADDRESS_HOLDER_LINK_FACE_MATCH, ADDRESS_HOLDER_LINK_SAME_DOCUMENT, AddressAnchors,
};
use crate::app_attest::{
    ANDROID_APP_ID_HASH, ANDROID_INTEGRITY_PUBLIC_KEY_HASH, APPLE_ROOT_KEY_HASH,
    GOOGLE_ECDSA_ROOT_KEY_HASH, IOS_APP_ID_HASH,
};
use crate::constants::{VERIFICATION_METHOD_ICAO_CHIP, VERIFICATION_METHOD_SELF_DECLARED_ANDROID};

pub struct AddressWriter {
    pub bytes: [u8; ADDRESS_COMMITTED_INPUTS_LENGTH],
    offset: u32,
}

impl AddressWriter {
    pub fn new() -> Self {
        AddressWriter { bytes: [0; ADDRESS_COMMITTED_INPUTS_LENGTH], offset: 0 }
    }

    pub fn record<let L: u32>(mut self, tag: u8, value: [u8; L]) -> Self {
        self.bytes[self.offset] = tag;
        self.bytes[self.offset + 1] = (L / 256) as u8;
        self.bytes[self.offset + 2] = (L % 256) as u8;
        for i in 0..L {
            self.bytes[self.offset + 3 + i] = value[i];
        }
        self.offset += 3 + L;
        self
    }

    /// The address capsule's payload, one byte per Field
    pub fn payload(self) -> [Field; ADDRESS_COMMITTED_INPUTS_LENGTH] {
        self.bytes.map(|byte: u8| byte as Field)
    }
}

pub fn address_core(method: Field, holder_link: u8, anchors: AddressAnchors) -> [u8; 132] {
    let mut bytes = [0; 132];
    let method: [u8; 2] = method.to_be_bytes();
    bytes[0] = method[0];
    bytes[1] = method[1];
    bytes[2] = holder_link;
    let words = [
        anchors.root,
        anchors.app_id_hash,
        anchors.integrity_public_key_hash,
        anchors.revocation_root,
    ];
    let starts = [3, 36, 68, 100];
    for w in 0..4 {
        let word: [u8; 32] = words[w].to_be_bytes();
        for i in 0..32 {
            bytes[starts[w] + i] = word[i];
        }
    }
    bytes[35] = anchors.environment;
    bytes
}

pub fn address_text<let N: u32>(value: str<N>) -> [u8; 256] {
    let mut bytes = [0; 256];
    bytes[0] = 1;
    let value = value.as_bytes();
    for i in 0..N {
        bytes[i + 1] = value[i];
    }
    bytes
}

pub fn address_location(latitude: i32, longitude: i32, accuracy: u32, timestamp: u64) -> [u8; 21] {
    let mut bytes = [0; 21];
    bytes[0] = 1;
    let latitude: [u8; 4] = (latitude as u32 as Field).to_be_bytes();
    let longitude: [u8; 4] = (longitude as u32 as Field).to_be_bytes();
    let accuracy: [u8; 4] = (accuracy as Field).to_be_bytes();
    let timestamp: [u8; 8] = (timestamp as Field).to_be_bytes();
    for i in 0..4 {
        bytes[1 + i] = latitude[i];
        bytes[5 + i] = longitude[i];
        bytes[9 + i] = accuracy[i];
    }
    for i in 0..8 {
        bytes[13 + i] = timestamp[i];
    }
    bytes
}

pub fn no_address_anchors() -> AddressAnchors {
    AddressAnchors {
        root: 0,
        environment: 0,
        app_id_hash: 0,
        integrity_public_key_hash: 0,
        revocation_root: 0,
    }
}

pub fn ios_address_anchors() -> AddressAnchors {
    AddressAnchors {
        root: APPLE_ROOT_KEY_HASH,
        environment: 1,
        app_id_hash: IOS_APP_ID_HASH,
        integrity_public_key_hash: 0,
        revocation_root: 0,
    }
}

pub fn android_address_anchors() -> AddressAnchors {
    AddressAnchors {
        root: GOOGLE_ECDSA_ROOT_KEY_HASH,
        environment: 1,
        app_id_hash: ANDROID_APP_ID_HASH,
        integrity_public_key_hash: ANDROID_INTEGRITY_PUBLIC_KEY_HASH,
        revocation_root: 0xb0b0,
    }
}

pub fn chip_disclosed_address() -> [Field; ADDRESS_COMMITTED_INPUTS_LENGTH] {
    AddressWriter::new()
        .record(
            1,
            address_core(
                VERIFICATION_METHOD_ICAO_CHIP,
                ADDRESS_HOLDER_LINK_SAME_DOCUMENT,
                no_address_anchors(),
            ),
        )
        .record(2, address_text("HEIDESTRASSE 17\n51147 KÖLN"))
        .payload()
}

pub fn self_declared_android_address() -> [Field; ADDRESS_COMMITTED_INPUTS_LENGTH] {
    AddressWriter::new()
        .record(
            1,
            address_core(
                VERIFICATION_METHOD_SELF_DECLARED_ANDROID,
                ADDRESS_HOLDER_LINK_FACE_MATCH,
                android_address_anchors(),
            ),
        )
        .record(3, address_country_list(["FRA", "DEU"]))
        .record(4, address_exclusion_list(["USA", "CAN"]))
        .record(5, address_location(5093753, -696028, 3932, 1796256000))
        .payload()
}
