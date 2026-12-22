use crate::query::Query;
use aztec::{
    context::PrivateContext,
    oracle::capsules,
    protocol::{
        address::AztecAddress,
        hash::sha256_to_field,
        traits::{Deserialize, FromField, Serialize},
    },
};
use poseidon::poseidon2::Poseidon2;
use zkpassport::address::{
    Address, ADDRESS_COMMITTED_INPUTS_LENGTH, address_verification_tier, AddressAnchors,
    AddressInputs, assert_address_anchors, is_android_attestation,
};
use zkpassport::constants::{
    ADDRESS_CAPSULE_SLOT, ATTESTED_ID_CAPSULE_SLOT, CURRENT_DATE_MAX_SKEW, DISCLOSE_CAPSULE_SLOT,
    FACE_MATCH_CAPSULE_SLOT, FACE_MATCH_MODE_STRICT, NULLIFIER_TYPE_NON_SALTED,
    NULLIFIER_TYPE_NON_SALTED_MOCK, NULLIFIER_TYPE_NONE, NULLIFIER_TYPE_SALTED,
    NULLIFIER_TYPE_SALTED_MOCK, PROOF_CAPSULE_SLOT, PROOF_FIELDS, SANCTIONS_CAPSULE_SLOT,
    VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID, VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
    VERIFICATION_METHOD_ICAO_CHIP, VERIFICATION_METHOD_SELF_DECLARED_ANDROID,
    VERIFICATION_METHOD_SELF_DECLARED_IOS, VERIFICATION_METHOD_UIDAI_AADHAAR,
    VERIFICATION_TIER_DEVICE_ATTESTED, VERIFICATION_TIER_GOVERNMENT_SIGNED,
    VERIFICATION_TIER_SELF_DECLARED, VK_FIELDS,
};
use zkpassport::disclosed_data::{
    disclosed_birthdate, disclosed_document_number, disclosed_document_type, disclosed_expiry_date,
    disclosed_gender, disclosed_issuing_country, disclosed_name, disclosed_nationality,
};
use zkpassport::face_match::{
    assert_attested_id_policy, assert_face_match_policy, FaceMatch, parse_face_match_payload,
};
use zkpassport::parse::PublicInputs;
use zkpassport::verify::{verification_tier, verify_outer_proof_core};
use zkpassport::version::{assert_circuit_version_supported, MIN_SUPPORTED_CIRCUIT_VERSION};
use zkpassport_registry_contract::{
    local_network_registry::LOCAL_NETWORK_REGISTRY_ADDRESS, types::REGISTRY_CERTIFICATE,
    ZKPassportRegistry,
};

#[derive(Eq)]
pub struct ServiceConfig {
    // The oldest circuits release the app accepts, as `circuit_version(major, minor, patch)`
    // packs it. The proof capsule carries the release the proof was made with, which the registry
    // authenticates; MIN_SUPPORTED_CIRCUIT_VERSION accepts every release the library
    // can verify.
    pub min_version: Field,
    pub domain: Field, // scope_hash of the domain the app's requests come from, never 0
    pub scope: Field, // scope_hash of a scope within the domain, 0 for the whole domain
    pub unique_identifier_type: u8, // the real NULLIFIER_TYPE_* the proof must carry
    pub validity_period: u64, // max proof age in seconds
    pub dev_mode: bool,
    // The verification tiers (1, 2) and methods (100, 101, 200, 201) accepted, as the L1
    // PolicyEvaluator's allowedVerificationMethods: empty accepts tier 1
    pub verification_methods: BoundedVec<Field, 6>,
    // The address verification tiers (1, 2, 3) and methods (100, 101, 200, 201, 300, 301)
    // accepted: empty accepts tier 1
    pub address_verification_methods: BoundedVec<Field, 9>,
}

impl ServiceConfig {
    /// A config for proofs requested from `domain`, a hostname such as "example.com". It accepts
    /// proofs from every circuits release the library verifies, covers the whole domain, requires
    /// a non-salted unique identifier, accepts proofs up to 7 days old, as the ZKPassport SDK does
    /// by default, and rejects mock documents. The methods below change each of these.
    ///
    /// The domain is lowercased, as the SDK lowercases it, so their hashes match. It must be ASCII,
    /// as the hostname a browser reports is: write an internationalized domain in its `xn--` form.
    ///
    /// Build it in a global, so the domain is hashed at compile time and a mistake such as an
    /// empty domain fails to compile:
    /// `global SERVICE: ServiceConfig = ServiceConfig::new("example.com");`
    pub fn new<let N: u32>(domain: str<N>) -> Self {
        assert(N != 0, "service domain required");

        let mut hostname = domain.as_bytes();
        for i in 0..N {
            let byte = hostname[i];
            assert(
                byte < 128,
                "service domain must be ASCII, with an internationalized domain in its xn-- form",
            );
            if (byte >= 65) & (byte <= 90) {
                hostname[i] = byte + 32;
            }
            // What the SDK would strip: whitespace, and the ':', '/', '?' and '#' of a URL
            let byte = hostname[i];
            let stripped = (byte == 9)
                | (byte == 10)
                | (byte == 13)
                | (byte == 32)
                | (byte == 35)
                | (byte == 47)
                | (byte == 58)
                | (byte == 63);
            assert(!stripped, "service domain must be a hostname, such as example.com");
        }

        ServiceConfig::from_domain_hash(sha256_to_field(hostname))
    }

    /// `new` for a domain already hashed with `scope_hash`, such as one a contract reads from
    /// storage.
    pub fn from_domain_hash(domain: Field) -> Self {
        assert(domain != 0, "service domain required");

        ServiceConfig {
            min_version: MIN_SUPPORTED_CIRCUIT_VERSION,
            domain,
            scope: 0,
            unique_identifier_type: NULLIFIER_TYPE_NON_SALTED,
            validity_period: DEFAULT_VALIDITY_PERIOD,
            dev_mode: false,
            verification_methods: BoundedVec::new(),
            address_verification_methods: BoundedVec::new(),
        }
    }

    /// Accept only proofs from the circuits release `version` or later, packed with
    /// `circuit_version`, such as a release that fixed an issue the app cares about.
    pub fn min_version(mut self, version: Field) -> Self {
        self.min_version = version;
        self
    }

    /// Accept only proofs for `scope`, a scope within the domain.
    pub fn scope<let N: u32>(mut self, scope: str<N>) -> Self {
        self.scope = scope_hash(scope);
        self
    }

    /// Require a unique identifier of this type: `NULLIFIER_TYPE_NONE`, `NULLIFIER_TYPE_NON_SALTED`
    /// or `NULLIFIER_TYPE_SALTED`. A mock document's proof counts as the type it mocks.
    pub fn unique_identifier_type(mut self, unique_identifier_type: u8) -> Self {
        assert(
            (unique_identifier_type == NULLIFIER_TYPE_NONE)
                | (unique_identifier_type == NULLIFIER_TYPE_NON_SALTED)
                | (unique_identifier_type == NULLIFIER_TYPE_SALTED),
            "unique identifier type must be NULLIFIER_TYPE_NONE, NULLIFIER_TYPE_NON_SALTED or NULLIFIER_TYPE_SALTED",
        );
        self.unique_identifier_type = unique_identifier_type;
        self
    }

    /// Accept proofs up to `seconds` old.
    pub fn validity_period(mut self, seconds: u64) -> Self {
        self.validity_period = seconds;
        self
    }

    /// Accept proofs of mock documents too, such as the ones ZKPassport's apps make in dev mode.
    pub fn dev_mode(mut self) -> Self {
        self.dev_mode = true;
        self
    }

    /// Accept every verification method of `tier`: `VERIFICATION_TIER_GOVERNMENT_SIGNED` (1), an
    /// ID its issuer signed, or `VERIFICATION_TIER_DEVICE_ATTESTED` (2), an ID read by the camera
    /// of ZKPassport's app, which `verify_device_attested_proof` verifies. Without any
    /// `allow_tier` or `allow_method`, a config accepts tier 1 only.
    pub fn allow_tier(mut self, tier: Field) -> Self {
        assert(
            (tier == VERIFICATION_TIER_GOVERNMENT_SIGNED)
                | (tier == VERIFICATION_TIER_DEVICE_ATTESTED),
            "verification tier must be 1 or 2",
        );
        self.verification_methods.push(tier);
        self
    }

    /// Accept proofs made under `method`: `VERIFICATION_METHOD_ICAO_CHIP` (100),
    /// `VERIFICATION_METHOD_UIDAI_AADHAAR` (101), `VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS` (200)
    /// or `VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID` (201).
    pub fn allow_method(mut self, method: Field) -> Self {
        assert(
            (method == VERIFICATION_METHOD_ICAO_CHIP)
                | (method == VERIFICATION_METHOD_UIDAI_AADHAAR)
                | (method == VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS)
                | (method == VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID),
            "verification method must be 100, 101, 200 or 201",
        );
        self.verification_methods.push(method);
        self
    }

    /// Whether the config accepts a proof made under `method`, as the L1 `VerificationMethods`
    /// library's `isAllowed` decides it for a method in tier 1 or 2. No other method is accepted.
    pub fn accepts_method(self, method: Field) -> bool {
        let tier = verification_tier(method);
        if self.verification_methods.len() == 0 {
            tier == VERIFICATION_TIER_GOVERNMENT_SIGNED
        } else {
            (tier != 0) & self.verification_methods.any(|entry| (entry == method) | (entry == tier))
        }
    }

    /// Accept addresses of every verification method of `tier`: 1, an address its issuer signed
    /// (a chip's or an Aadhaar's), 2, one the camera of ZKPassport's app read from a document, or
    /// 3 (`VERIFICATION_TIER_SELF_DECLARED`), one the holder typed, with a location reading the app
    /// took. Without any `allow_address_tier` or `allow_address_method`, a config accepts tier 1
    /// addresses only.
    pub fn allow_address_tier(mut self, tier: Field) -> Self {
        assert(
            (tier == VERIFICATION_TIER_GOVERNMENT_SIGNED)
                | (tier == VERIFICATION_TIER_DEVICE_ATTESTED)
                | (tier == VERIFICATION_TIER_SELF_DECLARED),
            "address verification tier must be 1, 2 or 3",
        );
        self.address_verification_methods.push(tier);
        self
    }

    /// Accept addresses verified under `method`: 100, 101, 200, 201,
    /// `VERIFICATION_METHOD_SELF_DECLARED_IOS` (300) or `VERIFICATION_METHOD_SELF_DECLARED_ANDROID`
    /// (301).
    pub fn allow_address_method(mut self, method: Field) -> Self {
        assert(
            (method == VERIFICATION_METHOD_ICAO_CHIP)
                | (method == VERIFICATION_METHOD_UIDAI_AADHAAR)
                | (method == VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS)
                | (method == VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID)
                | (method == VERIFICATION_METHOD_SELF_DECLARED_IOS)
                | (method == VERIFICATION_METHOD_SELF_DECLARED_ANDROID),
            "address verification method must be 100, 101, 200, 201, 300 or 301",
        );
        self.address_verification_methods.push(method);
        self
    }

    /// Whether the config accepts an address verified under `method`.
    pub fn accepts_address_method(self, method: Field) -> bool {
        let tier = address_verification_tier(method);
        if self.address_verification_methods.len() == 0 {
            tier == VERIFICATION_TIER_GOVERNMENT_SIGNED
        } else {
            (tier != 0)
                & self.address_verification_methods.any(|entry| (entry == method) | (entry == tier))
        }
    }
}

/// The payload of a disclose subproof: which of the 90 MRZ bytes are disclosed, and the bytes.
pub struct Disclosure {
    pub mask: [bool; 90],
    pub bytes: [u8; 90],
}

/// A proof's unique identifier: the passport's identifier, scoped to the app's domain and scope.
#[derive(Deserialize, Eq, Serialize)]
pub struct UniqueIdentifier {
    pub value: Field,
}

pub struct VerifiedProof {
    pub unique_identifier: UniqueIdentifier,
    pub current_date: u64,
    pub verification_method: Field, // how the ID's data was verified, VERIFICATION_METHOD_*
    // The device attestation of a camera-read ID, some exactly for a proof of
    // verify_device_attested_proof
    pub attestation: Option<FaceMatch>,
    pub disclosure: Option<Disclosure>, // some exactly when the query discloses a field
    pub sanctions_root: Option<Field>, // some exactly when the query asks for sanctions
    pub face_match: Option<FaceMatch>, // some exactly when the query asks for a face match
    pub address: Option<Address>, // some exactly when the query asks for an address
}

impl VerifiedProof {
    /// Read the document code, such as "P<" for a passport or "I<" for an ID card.
    pub fn document_type(self) -> [u8; 2] {
        let disclosure = self.disclosed();
        disclosed_document_type(disclosure.mask, disclosure.bytes)
    }

    /// Read the issuing country's three-letter code as the MRZ carries it ("D<<" for Germany).
    pub fn issuing_country(self) -> [u8; 3] {
        let disclosure = self.disclosed();
        disclosed_issuing_country(disclosure.mask, disclosure.bytes)
    }

    /// Read the document number's nine MRZ characters, padded with '<'.
    pub fn document_number(self) -> [u8; 9] {
        let disclosure = self.disclosed();
        disclosed_document_number(disclosure.mask, disclosure.bytes)
    }

    /// Read the nationality's three-letter code as the MRZ carries it ("D<<" for Germany).
    pub fn nationality(self) -> [u8; 3] {
        let disclosure = self.disclosed();
        disclosed_nationality(disclosure.mask, disclosure.bytes).nationality
    }

    /// Read the date of birth as YYMMDD ASCII digits.
    pub fn birthdate(self) -> [u8; 6] {
        let disclosure = self.disclosed();
        disclosed_birthdate(disclosure.mask, disclosure.bytes)
    }

    /// Read the expiry date as YYMMDD ASCII digits.
    pub fn expiry_date(self) -> [u8; 6] {
        let disclosure = self.disclosed();
        disclosed_expiry_date(disclosure.mask, disclosure.bytes)
    }

    /// Read the gender: 'M', 'F' or '<'.
    pub fn gender(self) -> u8 {
        let disclosure = self.disclosed();
        disclosed_gender(disclosure.mask, disclosure.bytes)
    }

    /// Read the MRZ name field, such as "ERIKSSON<<ANNA<MARIA<<<", with 0 for each byte the proof
    /// does not disclose. A proof that discloses none of the name fails.
    pub fn name(self) -> BoundedVec<u8, 39> {
        let disclosure = self.disclosed();
        disclosed_name(disclosure.mask, disclosure.bytes)
    }

    fn disclosed(self) -> Disclosure {
        assert(self.disclosure.is_some(), "the proof discloses nothing");
        self.disclosure.unwrap()
    }
}

// The ZKPassport SDK's default for how old a proof may be: 7 days, in seconds.
global DEFAULT_VALIDITY_PERIOD: u64 = 7 * 86400;

// Domain separators for the uniqueness nullifiers.
global UNIQUENESS_NULLIFIER_DOMAIN: Field =
    sha256_to_field("ZKPASSPORT::AZTEC::UNIQUENESS_NULLIFIER".as_bytes());
global CUSTOM_UNIQUENESS_NULLIFIER_DOMAIN: Field =
    sha256_to_field("ZKPASSPORT::AZTEC::CUSTOM_UNIQUENESS_NULLIFIER".as_bytes());

// The L1 chain id and the rollup version TXE reports.
global TXE_CHAIN_ID: Field = 1;
global TXE_VERSION: Field = 1;

// Anvil's default chain id, the L1 of an Aztec local network.
global ANVIL_CHAIN_ID: Field = 31337;

// The L1 chain id and the rollup version of the Aztec testnet, and ZKPassport's registry on it.
global TESTNET_CHAIN_ID: Field = 11155111;
global TESTNET_VERSION: Field = 679261766;
global TESTNET_REGISTRY_ADDRESS: AztecAddress = AztecAddress::from_field(
    0x019de2b2c83e178733dce20707949a17ec3465caba6ccd24b3d861f151bf0f30,
);

// The L1 chain id and the rollup version of Aztec mainnet, and ZKPassport's registry on it.
global MAINNET_CHAIN_ID: Field = 1;
global MAINNET_VERSION: Field = 2070860440;
global MAINNET_REGISTRY_ADDRESS: AztecAddress = AztecAddress::from_field(
    0x1478d06759c62f151751aa08e2ce8950dd49e9891c40b9a93774a4686000e8fc,
);

// ZKPassport's registry deployments, as (chain id, version, registry address) tuples.
// Chain id refers to the L1 the network settles on and version to the network's rollup.
// A version of none matches every version on that chain.
global REGISTRY_DEPLOYMENTS: [(Field, Option<Field>, AztecAddress); 4] = [
    (TXE_CHAIN_ID, Option::some(TXE_VERSION), LOCAL_NETWORK_REGISTRY_ADDRESS),
    // A local network, at any rollup version: Anvil's chain id is never a live network's
    (ANVIL_CHAIN_ID, Option::none(), LOCAL_NETWORK_REGISTRY_ADDRESS),
    (TESTNET_CHAIN_ID, Option::some(TESTNET_VERSION), TESTNET_REGISTRY_ADDRESS),
    (MAINNET_CHAIN_ID, Option::some(MAINNET_VERSION), MAINNET_REGISTRY_ADDRESS),
];

/// Hashes a domain or scope string the way the ZKPassport SDK does, for `ServiceConfig`.
///
/// The empty string hashes to 0. Call it in a global so the hash is computed at compile time:
/// `global DOMAIN: Field = scope_hash("example.com");`
pub fn scope_hash<let N: u32>(value: str<N>) -> Field {
    if N == 0 {
        0
    } else {
        // sha256 truncated to its first 31 bytes, as getScopeHash in @zkpassport/utils
        sha256_to_field(value.as_bytes())
    }
}

/// The registry for an app that deploys its own in TXE and on a local network, to pass to
/// `verify_zkpassport_proof_with_registry` or `verify_device_attested_proof_with_registry`:
/// `local_registry` in TXE and on a local network (L1 chain id 31337, any rollup version), and
/// ZKPassport's registry on the Aztec testnet and mainnet, ignoring `local_registry`.
///
/// Use it when the app's local network registry isn't at `LOCAL_NETWORK_REGISTRY_ADDRESS`, such as
/// on a local network of another Aztec version than this library's, whose test accounts, the
/// registry's admin and operator, have other addresses.
///
/// On any other network it fails with "no default ZKPassport registry on this network", as
/// `verify_zkpassport_proof` does. It never returns `local_registry` outside TXE and local
/// networks.
pub fn registry_or(context: &mut PrivateContext, local_registry: AztecAddress) -> AztecAddress {
    default_registry_or(context.chain_id(), context.version(), local_registry)
}

/// Verify a zkPassport outer proof of an ID its issuer signed (tier 1) end-to-end, against
/// ZKPassport's registry on this network.
///
/// `capsule_scope` is the PXE account scope the proof capsule was delivered under. Consider the
/// transaction sender (`msg_sender`) is not necessarily the subject of the proof. It only
/// selects where the capsule is read from, nothing about the proof's validity depends on it.
///
/// `query` says what the proof must show. A query that discloses a field also reads the disclose
/// capsule, one that asks for sanctions reads the sanctions capsule, one that asks for a face
/// match reads the face match capsule, and one that asks for an address reads the address capsule.
///
/// The proof capsule is `vk ‖ proof ‖ public inputs (K + 6) ‖ circuit version`: an outer_count_K
/// proof, or the outer_aadhaar_count_(K - 2) proof answering the same request, and the release it
/// was made with, packed as `circuit_version` does. The proof's verification method must be the
/// chip (100) or Aadhaar (101), and `config` must accept it, which a config does unless it lists
/// only other methods; `allow_method(VERIFICATION_METHOD_ICAO_CHIP)` accepts chips only.
///
/// An Aadhaar passes only a query that asks for a `strict_face_match()`, as anyone with a copy of
/// its QR code could otherwise prove with it, and that asks nothing about nationality, which an
/// Aadhaar doesn't prove. It has another unique identifier than its holder's passport.
///
/// In TXE and on a local network this is the local network registry, see
/// `zkpassport_registry_contract::local_network_registry`. An app that deploys its own registry
/// there passes `registry_or(context, its_registry)` to `verify_zkpassport_proof_with_registry`.
/// On another network without a ZKPassport registry, use `verify_zkpassport_proof_with_registry`.
pub fn verify_zkpassport_proof<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
    context: &mut PrivateContext,
    capsule_scope: AztecAddress,
    config: ServiceConfig,
    query: Query<K, D, B, F, A>,
) -> VerifiedProof {
    let registry = default_registry(context.chain_id(), context.version());
    verify_zkpassport_proof_with_registry(context, registry, capsule_scope, config, query)
}

/// `verify_zkpassport_proof` for a proof bound to `user`. Use it whenever the proof grants
/// something to `user`: a proof bound to no one can be submitted by anyone who sees it. A query
/// that also binds custom data binds both itself and goes to `verify_zkpassport_proof`.
pub fn verify_zkpassport_proof_for_user<let K: u32, let D: u32, let F: u32, let A: u32>(
    context: &mut PrivateContext,
    capsule_scope: AztecAddress,
    user: AztecAddress,
    config: ServiceConfig,
    query: Query<K, D, 0, F, A>,
) -> VerifiedProof {
    verify_zkpassport_proof(
        context,
        capsule_scope,
        config,
        query.bind_user_address(user),
    )
}

/// `verify_zkpassport_proof` against the registry at `registry`.
///
/// For a network without a ZKPassport registry, or an app that trusts a registry of its own. An app
/// that deploys its own registry in TXE or on a local network passes `registry_or(context,
/// its_registry)`, which keeps ZKPassport's registry on the testnet and mainnet.
pub fn verify_zkpassport_proof_with_registry<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
    context: &mut PrivateContext,
    registry: AztecAddress,
    capsule_scope: AztecAddress,
    config: ServiceConfig,
    query: Query<K, D, B, F, A>,
) -> VerifiedProof {
    let capsule: ProofCapsule<K + 6> = load_proof_capsule(context, capsule_scope, config);
    let (disclosure, sanctions_root) = load_payloads(context, capsule_scope, query);
    let address = load_address(context, capsule_scope, config, query);

    let face_match = if query.face_match_mode().is_some() {
        // Safety: the loaded payload is untrusted input; parse_face_match_payload range-checks it,
        // the policy checks it the way the L1 verifier does, and the query's face match commitment
        // binds it to the proof.
        let payload: Option<[Field; 6]> = unsafe {
            capsules::load(
                context.this_address(),
                FACE_MATCH_CAPSULE_SLOT,
                capsule_scope,
            )
        };

        assert(payload.is_some(), "missing face match capsule");
        let face_match = parse_face_match_payload(payload.unwrap());
        assert_face_match_policy(face_match, query.face_match_mode().unwrap());
        Option::some(face_match)
    } else {
        Option::none()
    };

    // Stateless core: recursion, domain and scope, nullifier policy, multiset commitment coverage.
    let out = verify_outer_proof_core::<K - 3>(
        capsule.vk,
        capsule.proof,
        capsule.public_inputs,
        config.domain,
        config.scope,
        config.dev_mode,
        query.expected_commitments(
            disclosure,
            sanctions_root,
            face_match,
            address.map(|address: AddressInputsRead| address.commitment),
            context.version(),
        ),
    );
    let parsed = out.parsed;

    assert(
        (parsed.verification_method == VERIFICATION_METHOD_ICAO_CHIP)
            | (parsed.verification_method == VERIFICATION_METHOD_UIDAI_AADHAAR),
        "unsupported verification method",
    );
    assert(config.accepts_method(parsed.verification_method), "verification method not allowed");
    if parsed.verification_method == VERIFICATION_METHOD_UIDAI_AADHAAR {
        // Whoever holds a copy of the QR code holds the photo the face match compares against,
        // which only a strict face match's liveness checks stop
        assert(
            query.face_match_mode() == Option::some(FACE_MATCH_MODE_STRICT),
            "an Aadhaar needs a strict face match",
        );
        assert(!query.asks_nationality(), "an Aadhaar proves no nationality");
    }

    assert_proof_valid_now(
        context,
        registry,
        config,
        capsule.version,
        out.vk_hash,
        parsed,
        sanctions_root,
        face_match,
        address,
    );

    VerifiedProof {
        unique_identifier: UniqueIdentifier { value: parsed.scoped_nullifier },
        current_date: parsed.current_date,
        verification_method: parsed.verification_method,
        attestation: Option::none(),
        disclosure,
        sanctions_root,
        face_match,
        address: address.map(|address: AddressInputsRead| address.address),
    }
}

/// Verify a zkPassport outer proof of an ID read by the camera of ZKPassport's app and attested by
/// the device (tier 2) end-to-end, against ZKPassport's registry on this network. `config` must
/// accept the proof's method: `allow_tier(VERIFICATION_TIER_DEVICE_ATTESTED)` accepts both
/// platforms, `allow_method(VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS)` iPhones only. With a config
/// fixed at compile time that accepts neither, such as the default, no proof can pass, and bb
/// refuses the contract function as an unsatisfiable circuit.
///
/// The proof capsule is `vk ‖ proof ‖ public inputs (K + 7 - F) ‖ circuit version`: the
/// outer_attested_id_count_(K - 2 - F) proof answering the same request as an outer_count_K proof
/// would. The attestation stands in for the three chip proofs, and for the face match proof: it
/// covers a strict face match, so a query's `strict_face_match()` is met by it and `face_match()`
/// (regular) is refused, as on L1.
///
/// The device attestation arrives in the attested ID capsule (`ATTESTED_ID_CAPSULE_SLOT`), its six
/// parameters as in the face match capsule. The proof commits it first; the library checks it as
/// the L1 verifier does, and an Android attestation's revocation root against the registry.
///
/// A passport read by camera has another unique identifier than the same passport read by chip, so
/// a contract that accepts both tiers sees a passport once per tier.
pub fn verify_device_attested_proof<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
    context: &mut PrivateContext,
    capsule_scope: AztecAddress,
    config: ServiceConfig,
    query: Query<K, D, B, F, A>,
) -> VerifiedProof {
    let registry = default_registry(context.chain_id(), context.version());
    verify_device_attested_proof_with_registry(context, registry, capsule_scope, config, query)
}

/// `verify_device_attested_proof` for a proof bound to `user`, as
/// `verify_zkpassport_proof_for_user` is for tier 1.
pub fn verify_device_attested_proof_for_user<let K: u32, let D: u32, let F: u32, let A: u32>(
    context: &mut PrivateContext,
    capsule_scope: AztecAddress,
    user: AztecAddress,
    config: ServiceConfig,
    query: Query<K, D, 0, F, A>,
) -> VerifiedProof {
    verify_device_attested_proof(
        context,
        capsule_scope,
        config,
        query.bind_user_address(user),
    )
}

/// `verify_device_attested_proof` against the registry at `registry`.
pub fn verify_device_attested_proof_with_registry<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
    context: &mut PrivateContext,
    registry: AztecAddress,
    capsule_scope: AztecAddress,
    config: ServiceConfig,
    query: Query<K, D, B, F, A>,
) -> VerifiedProof {
    // The query is fixed when the contract compiles, so a regular face match fails compilation
    // rather than every call
    if query.face_match_mode().is_some() {
        std::static_assert(
            query.face_match_mode().unwrap() == FACE_MATCH_MODE_STRICT,
            "a device-attested ID comes with a strict face match, not a regular one",
        );
    }

    let capsule: ProofCapsule<K - 2 - F + 9> = load_proof_capsule(context, capsule_scope, config);
    let (disclosure, sanctions_root) = load_payloads(context, capsule_scope, query);
    let address = load_address(context, capsule_scope, config, query);

    // Safety: the loaded payload is untrusted input; parse_face_match_payload range-checks it, the
    // policy below checks it the way the L1 verifier does, and the proof's first param commitment
    // binds it.
    let payload: Option<[Field; 6]> = unsafe {
        capsules::load(
            context.this_address(),
            ATTESTED_ID_CAPSULE_SLOT,
            capsule_scope,
        )
    };
    assert(payload.is_some(), "missing attested ID capsule");
    let attestation = parse_face_match_payload(payload.unwrap());

    // The attested ID entry, then what the query asks for, but for the face match it stands for
    let asked = query.commitments_of(
        disclosure,
        sanctions_root,
        Option::none(),
        address.map(|address: AddressInputsRead| address.commitment),
        context.version(),
    );
    assert(asked.len() == K - 3 - F, "wrong number of expected commitments");
    let mut expected = [0; K - 2 - F];
    expected[0] = attestation.attested_id_commitment();
    for i in 0..K - 3 - F {
        expected[i + 1] = asked.get_unchecked(i);
    }

    let out = verify_outer_proof_core::<K - 2 - F>(
        capsule.vk,
        capsule.proof,
        capsule.public_inputs,
        config.domain,
        config.scope,
        config.dev_mode,
        expected,
    );
    let parsed = out.parsed;

    assert(
        verification_tier(parsed.verification_method) == VERIFICATION_TIER_DEVICE_ATTESTED,
        "not a device-attested proof",
    );
    assert(config.accepts_method(parsed.verification_method), "verification method not allowed");
    assert_attested_id_policy(attestation, parsed.verification_method);

    assert_proof_valid_now(
        context,
        registry,
        config,
        capsule.version,
        out.vk_hash,
        parsed,
        sanctions_root,
        Option::some(attestation),
        address,
    );

    VerifiedProof {
        unique_identifier: UniqueIdentifier { value: parsed.scoped_nullifier },
        current_date: parsed.current_date,
        verification_method: parsed.verification_method,
        attestation: Option::some(attestation),
        disclosure,
        sanctions_root,
        face_match: if F == 1 {
            Option::some(attestation)
        } else {
            Option::none()
        },
        address: address.map(|address: AddressInputsRead| address.address),
    }
}

// The proof capsule, `vk ‖ proof ‖ public inputs (N) ‖ circuit version`, split
struct ProofCapsule<let N: u32> {
    vk: [Field; VK_FIELDS],
    proof: [Field; PROOF_FIELDS],
    public_inputs: [Field; N],
    version: Field,
}

// Loads the proof capsule and checks its circuits release against `config`
fn load_proof_capsule<let N: u32>(
    context: &mut PrivateContext,
    capsule_scope: AztecAddress,
    config: ServiceConfig,
) -> ProofCapsule<N> {
    // Capsule load is unconstrained oracle data, everything downstream constrains it (as it must).
    // Safety: the loaded blob is untrusted input; verify_outer_proof_core and the freshness/
    // registry checks constrain every field derived from it.
    let blob: Option<[Field; VK_FIELDS + PROOF_FIELDS + N + 1]> =
        unsafe { capsules::load(context.this_address(), PROOF_CAPSULE_SLOT, capsule_scope) };

    assert(blob.is_some(), "missing zkpassport proof capsule");

    let blob = blob.unwrap();

    let mut vk = [0; VK_FIELDS];
    for i in 0..VK_FIELDS {
        vk[i] = blob[i];
    }

    let mut proof = [0; PROOF_FIELDS];
    for i in 0..PROOF_FIELDS {
        proof[i] = blob[VK_FIELDS + i];
    }

    let mut public_inputs = [0; N];
    for i in 0..N {
        public_inputs[i] = blob[VK_FIELDS + PROOF_FIELDS + i];
    }

    // The registry only accepts the proof's vk under the release that built it, which
    // authenticates this value.
    let version = blob[VK_FIELDS + PROOF_FIELDS + N];
    assert_circuit_version_supported(version, config.min_version);

    ProofCapsule { vk, proof, public_inputs, version }
}

// The disclose payload and the sanctions root, when the query asks for them. They are loaded once,
// here: a second load is a separate oracle call the sender's PXE can answer differently, so only
// these copies are bound to the proof.
fn load_payloads<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
    context: &mut PrivateContext,
    capsule_scope: AztecAddress,
    query: Query<K, D, B, F, A>,
) -> (Option<Disclosure>, Option<Field>) {
    let disclosure = if D == 1 {
        // Safety: the loaded payload is untrusted input; parse_disclose_payload range-constrains
        // every element, and the query's disclose commitment binds the result to the proof.
        let payload: Option<[Field; 180]> =
            unsafe { capsules::load(context.this_address(), DISCLOSE_CAPSULE_SLOT, capsule_scope) };

        assert(payload.is_some(), "missing disclose capsule");
        let disclosure = parse_disclose_payload(payload.unwrap());
        query.assert_disclosed(disclosure);
        Option::some(disclosure)
    } else {
        Option::none()
    };

    let sanctions_root = if query.sanctions_requested() {
        // Safety: the loaded root is untrusted input; the query's sanctions commitment binds it
        // to the proof, and the registry checks it.
        let root: Option<Field> = unsafe {
            capsules::load(
                context.this_address(),
                SANCTIONS_CAPSULE_SLOT,
                capsule_scope,
            )
        };

        assert(root.is_some(), "missing sanctions capsule");
        root
    } else {
        Option::none()
    };

    (disclosure, sanctions_root)
}

// An address's committed inputs, read as the query asks for them
struct AddressInputsRead {
    address: Address,
    anchors: AddressAnchors,
    commitment: Field,
}

// The address capsule, when the query asks for an address, checked against what the query and the
// config accept. Its commitment binds it to the proof; the registry checks its anchors later.
fn load_address<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
    context: &mut PrivateContext,
    capsule_scope: AztecAddress,
    config: ServiceConfig,
    query: Query<K, D, B, F, A>,
) -> Option<AddressInputsRead> {
    if A == 1 {
        // Safety: the loaded payload is untrusted input; from_payload range-checks every byte, read
        // and assert_address_anchors check its records, and its commitment binds it to the proof.
        let payload: Option<[Field; ADDRESS_COMMITTED_INPUTS_LENGTH]> =
            unsafe { capsules::load(context.this_address(), ADDRESS_CAPSULE_SLOT, capsule_scope) };

        assert(payload.is_some(), "missing address capsule");
        let inputs = AddressInputs::from_payload(payload.unwrap());
        let (address, anchors) = inputs.read(query.address_disclosed());
        assert_address_anchors(address, anchors);
        assert(
            config.accepts_address_method(address.verification_method),
            "address verification method not allowed",
        );
        Option::some(
            AddressInputsRead { address, anchors, commitment: inputs.commitment() },
        )
    } else {
        Option::none()
    }
}

// The checks both tiers share after the proof itself: the service policy, freshness, and the
// registry's view of the proof's roots, vk and OPRF key, its sanctions root and, for an Android
// device attestation, its revocation root
fn assert_proof_valid_now<let P: u32>(
    context: &mut PrivateContext,
    registry: AztecAddress,
    config: ServiceConfig,
    version: Field,
    vk_hash: Field,
    parsed: PublicInputs<P>,
    sanctions_root: Option<Field>,
    attestation: Option<FaceMatch>,
    address: Option<AddressInputsRead>,
) {
    assert_service_policy(config, parsed.nullifier_type, parsed.scoped_nullifier);

    // Freshness vs the anchor-block timestamp
    let anchor_ts = context.get_anchor_block_header().timestamp();
    assert(parsed.current_date <= anchor_ts + CURRENT_DATE_MAX_SKEW, "proof dated in the future");
    assert(parsed.current_date + config.validity_period > anchor_ts, "proof too old");

    // Registry view calls to verify roots + vk acceptance + OPRF, at the proof's date
    let registry = ZKPassportRegistry::at(registry);
    registry
        .assert_proof_valid(
            version,
            vk_hash,
            parsed.certificate_registry_root,
            parsed.circuit_registry_root,
            parsed.current_date,
            parsed.nullifier_type,
            parsed.oprf_pk_hash,
        )
        .view(context);
    if sanctions_root.is_some() {
        registry.assert_sanctions_root_valid(sanctions_root.unwrap(), parsed.current_date).view(
            context,
        );
    }
    if attestation.is_some() {
        let attestation = attestation.unwrap();
        // As on L1, when the transaction lands rather than at the proof's date
        if attestation.is_android() {
            registry.assert_attestation_revocation_root_accepted(attestation.revocation_root).view(
                context,
            );
        }
    }
    if address.is_some() {
        let address = address.unwrap();
        if address.address.verification_method == VERIFICATION_METHOD_UIDAI_AADHAAR {
            registry
                .assert_root_valid_at_timestamp(
                    REGISTRY_CERTIFICATE,
                    address.anchors.root,
                    parsed.current_date,
                )
                .view(context);
        }
        if is_android_attestation(address.anchors) {
            registry
                .assert_attestation_revocation_root_accepted(address.anchors.revocation_root)
                .view(context);
        }
    }
}

/// One-proof-per-passport-per-service: pushes a domain-separated nullifier derived from the
/// unique identifier. Siloed per app contract by the kernel → per-app uniqueness.
pub fn emit_uniqueness_nullifier(
    context: &mut PrivateContext,
    unique_identifier: UniqueIdentifier,
) {
    assert_unique_identifier(unique_identifier);
    context.push_nullifier_unsafe(Poseidon2::hash(
        [UNIQUENESS_NULLIFIER_DOMAIN, unique_identifier.value],
        2,
    ));
}

/// One proof per passport per set of `components`. Use it when an app counts something other than
/// one claim per passport. It never equals `emit_uniqueness_nullifier`'s for the same passport.
pub fn emit_custom_uniqueness_nullifier<let N: u32>(
    context: &mut PrivateContext,
    unique_identifier: UniqueIdentifier,
    components: [Field; N],
) {
    std::static_assert(N != 0, "custom uniqueness nullifier needs components");
    assert_unique_identifier(unique_identifier);
    context.push_nullifier_unsafe(Poseidon2::hash(
        [CUSTOM_UNIQUENESS_NULLIFIER_DOMAIN, unique_identifier.value].concat(components),
        N + 2,
    ));
}

fn assert_unique_identifier(unique_identifier: UniqueIdentifier) {
    // zkpassport::verify's "zero scoped nullifier" assert exempts a hidden nullifier
    // (NULLIFIER_TYPE_NONE, or a mock type in dev mode), so a zero identifier CAN reach here.
    // Pushing it would burn one nullifier shared by every such proof, so the first one would block
    // every later caller in this contract.
    assert(unique_identifier.value != 0, "no unique identifier in this proof");
}

pub(crate) fn default_registry(chain_id: Field, version: Field) -> AztecAddress {
    let mut registry = Option::none();
    for deployment in REGISTRY_DEPLOYMENTS {
        let (deployment_chain_id, deployment_version, address) = deployment;
        let version_matches =
            deployment_version.is_none() | (deployment_version.unwrap_unchecked() == version);
        if (deployment_chain_id == chain_id) & version_matches {
            registry = Option::some(address);
        }
    }

    assert(registry.is_some(), "no default ZKPassport registry on this network");
    registry.unwrap()
}

pub(crate) fn default_registry_or(
    chain_id: Field,
    version: Field,
    local_registry: AztecAddress,
) -> AztecAddress {
    let registry = default_registry(chain_id, version);
    // REGISTRY_DEPLOYMENTS maps only TXE and local networks to the local network registry
    if registry == LOCAL_NETWORK_REGISTRY_ADDRESS {
        local_registry
    } else {
        registry
    }
}

// The checks this library adds to the core's. A proof made for no domain (0) would pass in every
// app that also left it at 0, with the same unique identifier in each.
fn assert_service_policy(
    config: ServiceConfig,
    unique_identifier_type: u8,
    unique_identifier: Field,
) {
    assert(config.domain != 0, "service domain required");
    assert(
        real_unique_identifier_type(unique_identifier_type, unique_identifier)
            == config.unique_identifier_type,
        "wrong unique identifier type",
    );
}

// A mock document's proof counts as the real type it mocks. A non-salted mock keeps its type even
// when the identifier is hidden, so a hidden one counts as NULLIFIER_TYPE_NONE.
fn real_unique_identifier_type(unique_identifier_type: u8, unique_identifier: Field) -> u8 {
    if unique_identifier_type == NULLIFIER_TYPE_SALTED_MOCK {
        NULLIFIER_TYPE_SALTED
    } else if unique_identifier_type == NULLIFIER_TYPE_NON_SALTED_MOCK {
        if unique_identifier != 0 {
            NULLIFIER_TYPE_NON_SALTED
        } else {
            NULLIFIER_TYPE_NONE
        }
    } else {
        unique_identifier_type
    }
}

// The capsule holds mask ‖ bytes, one value per Field. Field-to-integer casts truncate silently,
// so every element is range-checked.
fn parse_disclose_payload(payload: [Field; 180]) -> Disclosure {
    let mut mask = [false; 90];
    let mut bytes = [0 as u8; 90];
    for i in 0..90 {
        assert((payload[i] == 0) | (payload[i] == 1), "mask element not a bit");
        mask[i] = payload[i] == 1;
        let b = payload[90 + i] as u8;
        assert(b as Field == payload[90 + i], "disclosed byte out of range");
        bytes[i] = b;
    }

    Disclosure { mask, bytes }
}

mod test {
    use crate::verify::{
        ANVIL_CHAIN_ID, assert_service_policy, default_registry, default_registry_or, Disclosure,
        emit_custom_uniqueness_nullifier, MAINNET_CHAIN_ID, MAINNET_REGISTRY_ADDRESS,
        MAINNET_VERSION, parse_disclose_payload, registry_or, scope_hash, ServiceConfig,
        TESTNET_CHAIN_ID, TESTNET_REGISTRY_ADDRESS, TESTNET_VERSION, TXE_CHAIN_ID, TXE_VERSION,
        UniqueIdentifier, VerifiedProof,
    };
    use aztec::protocol::{address::AztecAddress, traits::FromField};
    use aztec::test::helpers::test_environment::TestEnvironment;
    use zkpassport::constants::{
        NULLIFIER_TYPE_NON_SALTED, NULLIFIER_TYPE_NON_SALTED_MOCK, NULLIFIER_TYPE_NONE,
        NULLIFIER_TYPE_SALTED, NULLIFIER_TYPE_SALTED_MOCK,
    };
    use zkpassport::version::{circuit_version, MIN_SUPPORTED_CIRCUIT_VERSION};
    use zkpassport_registry_contract::local_network_registry::{
        deploy_local_network_registry, LOCAL_NETWORK_REGISTRY_ADDRESS,
    };

    fn service_config(domain: Field, unique_identifier_type: u8) -> ServiceConfig {
        ServiceConfig {
            min_version: 0,
            domain,
            scope: 0,
            unique_identifier_type,
            validity_period: 86400,
            dev_mode: false,
            verification_methods: BoundedVec::new(),
            address_verification_methods: BoundedVec::new(),
        }
    }

    fn verified_proof(disclosure: Option<Disclosure>) -> VerifiedProof {
        VerifiedProof {
            unique_identifier: UniqueIdentifier { value: 1 },
            current_date: 0,
            verification_method: 100,
            attestation: Option::none(),
            disclosure,
            sanctions_root: Option::none(),
            face_match: Option::none(),
            address: Option::none(),
        }
    }

    #[test]
    fn accepts_tier_1_by_default() {
        let config = ServiceConfig::new("example.com");
        assert(config.accepts_method(100));
        assert(config.accepts_method(101));
        assert(!config.accepts_method(200));
        assert(!config.accepts_method(201));
    }

    // As on L1, a listed tier or method replaces the default: tier 2 alone no longer accepts tier 1
    #[test]
    fn accepts_the_listed_tiers_and_methods_only() {
        let tier_2 = ServiceConfig::new("example.com").allow_tier(2);
        assert(tier_2.accepts_method(200) & tier_2.accepts_method(201));
        assert(!tier_2.accepts_method(100));

        let both = ServiceConfig::new("example.com").allow_tier(1).allow_tier(2);
        assert(both.accepts_method(100) & both.accepts_method(200));

        let iphones = ServiceConfig::new("example.com").allow_method(200);
        assert(iphones.accepts_method(200));
        assert(!iphones.accepts_method(201) & !iphones.accepts_method(100));
    }

    #[test]
    fn accepts_no_method_outside_the_tiers() {
        let config = ServiceConfig::new("example.com").allow_tier(1).allow_tier(2);
        assert(!config.accepts_method(0));
        assert(!config.accepts_method(1));
        assert(!config.accepts_method(300));
    }

    #[test(should_fail_with = "verification tier must be 1 or 2")]
    fn rejects_an_unknown_tier() {
        let _ = ServiceConfig::new("example.com").allow_tier(3);
    }

    // JPKI (102) and mDoc (103) have no circuits yet
    #[test(should_fail_with = "verification method must be 100, 101, 200 or 201")]
    fn rejects_a_method_no_circuit_proves() {
        let _ = ServiceConfig::new("example.com").allow_method(102);
    }

    #[test]
    fn accepts_tier_1_addresses_by_default() {
        let config = ServiceConfig::new("example.com");
        assert(config.accepts_address_method(100) & config.accepts_address_method(101));
        assert(!config.accepts_address_method(200) & !config.accepts_address_method(201));
        assert(!config.accepts_address_method(300) & !config.accepts_address_method(301));
    }

    #[test]
    fn accepts_the_listed_address_tiers_and_methods_only() {
        let self_declared = ServiceConfig::new("example.com").allow_address_tier(3);
        assert(
            self_declared.accepts_address_method(300) & self_declared.accepts_address_method(301),
        );
        assert(!self_declared.accepts_address_method(100));

        let android = ServiceConfig::new("example.com").allow_address_method(301);
        assert(android.accepts_address_method(301));
        assert(!android.accepts_address_method(300) & !android.accepts_address_method(201));
    }

    #[test]
    fn address_methods_leave_the_id_methods_alone() {
        let config = ServiceConfig::new("example.com").allow_address_tier(3);
        assert(config.accepts_method(100));
        assert(!config.accepts_method(300));
    }

    #[test(should_fail_with = "address verification tier must be 1, 2 or 3")]
    fn rejects_an_unknown_address_tier() {
        let _ = ServiceConfig::new("example.com").allow_address_tier(4);
    }

    #[test(should_fail_with = "address verification method must be 100, 101, 200, 201, 300 or 301")]
    fn rejects_an_unknown_address_method() {
        let _ = ServiceConfig::new("example.com").allow_address_method(302);
    }

    #[test]
    fn scope_hash_matches_the_sdk() {
        // getServiceScopeHash("example.com") in @zkpassport/utils
        assert(
            scope_hash("example.com")
                == 0x00a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce19,
        );
    }

    #[test]
    fn scope_hash_of_empty_string_is_zero() {
        assert(scope_hash("") == 0);
    }

    #[test]
    fn new_service_config_has_the_sdk_defaults() {
        let config = ServiceConfig::new("example.com");

        assert(config.min_version == MIN_SUPPORTED_CIRCUIT_VERSION);
        assert(config.domain == scope_hash("example.com"));
        assert(config.scope == 0);
        assert(config.unique_identifier_type == NULLIFIER_TYPE_NON_SALTED);
        assert(config.validity_period == 7 * 86400);
        assert(!config.dev_mode);
    }

    #[test(should_fail_with = "service domain required")]
    fn new_service_config_rejects_an_empty_domain() {
        let _ = ServiceConfig::new("");
    }

    #[test]
    fn service_config_methods_set_their_own_fields() {
        let config = ServiceConfig::new("example.com")
            .min_version(circuit_version(0, 23, 2))
            .scope("age-check")
            .unique_identifier_type(NULLIFIER_TYPE_SALTED)
            .validity_period(86400)
            .dev_mode();

        assert(config.min_version == circuit_version(0, 23, 2));
        assert(config.domain == scope_hash("example.com"));
        assert(config.scope == scope_hash("age-check"));
        assert(config.unique_identifier_type == NULLIFIER_TYPE_SALTED);
        assert(config.validity_period == 86400);
        assert(config.dev_mode);
    }

    #[test]
    fn new_service_config_lowercases_the_domain_as_the_sdk_does() {
        assert(ServiceConfig::new("Example.COM").domain == scope_hash("example.com"));
    }

    #[test]
    fn new_service_config_keeps_what_the_sdk_keeps() {
        assert(ServiceConfig::new("xn--bcher-kva.de").domain == scope_hash("xn--bcher-kva.de"));
        assert(ServiceConfig::new("my_app.example.com").domain == scope_hash("my_app.example.com"));
    }

    #[test(should_fail_with = "service domain must be a hostname, such as example.com")]
    fn new_service_config_rejects_a_url() {
        let _ = ServiceConfig::new("https://example.com");
    }

    #[test(should_fail_with = "service domain must be a hostname, such as example.com")]
    fn new_service_config_rejects_a_port() {
        let _ = ServiceConfig::new("example.com:443");
    }

    #[test(should_fail_with = "service domain must be a hostname, such as example.com")]
    fn new_service_config_rejects_a_path() {
        let _ = ServiceConfig::new("example.com/app");
    }

    #[test(should_fail_with = "service domain must be a hostname, such as example.com")]
    fn new_service_config_rejects_a_query() {
        let _ = ServiceConfig::new("example.com?ref=1");
    }

    #[test(should_fail_with = "service domain must be a hostname, such as example.com")]
    fn new_service_config_rejects_whitespace() {
        let _ = ServiceConfig::new(" example.com");
    }

    #[test(should_fail_with = "service domain must be ASCII, with an internationalized domain in its xn-- form")]
    fn new_service_config_rejects_a_non_ascii_domain() {
        let _ = ServiceConfig::new("bücher.example");
    }

    #[test]
    fn a_service_config_from_a_domain_hash_has_the_same_defaults() {
        assert(
            ServiceConfig::from_domain_hash(scope_hash("example.com"))
                == ServiceConfig::new("example.com"),
        );
    }

    #[test(should_fail_with = "service domain required")]
    fn a_service_config_from_a_domain_hash_rejects_zero() {
        let _ = ServiceConfig::from_domain_hash(0);
    }

    #[test(should_fail_with = "unique identifier type must be NULLIFIER_TYPE_NONE, NULLIFIER_TYPE_NON_SALTED or NULLIFIER_TYPE_SALTED")]
    fn rejects_a_mock_unique_identifier_type() {
        let _ =
            ServiceConfig::new("example.com").unique_identifier_type(NULLIFIER_TYPE_SALTED_MOCK);
    }

    #[test]
    fn service_policy_passes_for_a_domain_and_matching_type() {
        assert_service_policy(
            service_config(scope_hash("example.com"), NULLIFIER_TYPE_NON_SALTED),
            NULLIFIER_TYPE_NON_SALTED,
            1,
        );
    }

    #[test(should_fail_with = "service domain required")]
    fn service_without_domain_rejected() {
        assert_service_policy(
            service_config(0, NULLIFIER_TYPE_NON_SALTED),
            NULLIFIER_TYPE_NON_SALTED,
            1,
        );
    }

    #[test(should_fail_with = "wrong unique identifier type")]
    fn wrong_unique_identifier_type_rejected() {
        assert_service_policy(
            service_config(scope_hash("example.com"), NULLIFIER_TYPE_SALTED),
            NULLIFIER_TYPE_NON_SALTED,
            1,
        );
    }

    #[test]
    fn non_salted_mock_counts_as_non_salted() {
        assert_service_policy(
            service_config(scope_hash("example.com"), NULLIFIER_TYPE_NON_SALTED),
            NULLIFIER_TYPE_NON_SALTED_MOCK,
            1,
        );
    }

    #[test]
    fn salted_mock_counts_as_salted() {
        assert_service_policy(
            service_config(scope_hash("example.com"), NULLIFIER_TYPE_SALTED),
            NULLIFIER_TYPE_SALTED_MOCK,
            1,
        );
    }

    #[test]
    fn non_salted_mock_with_hidden_identifier_counts_as_none() {
        assert_service_policy(
            service_config(scope_hash("example.com"), NULLIFIER_TYPE_NONE),
            NULLIFIER_TYPE_NON_SALTED_MOCK,
            0,
        );
    }

    #[test(should_fail_with = "wrong unique identifier type")]
    fn non_salted_mock_with_hidden_identifier_is_not_non_salted() {
        assert_service_policy(
            service_config(scope_hash("example.com"), NULLIFIER_TYPE_NON_SALTED),
            NULLIFIER_TYPE_NON_SALTED_MOCK,
            0,
        );
    }

    #[test(should_fail_with = "wrong unique identifier type")]
    fn mock_type_in_config_matches_no_proof() {
        assert_service_policy(
            service_config(scope_hash("example.com"), NULLIFIER_TYPE_NON_SALTED_MOCK),
            NULLIFIER_TYPE_NON_SALTED_MOCK,
            1,
        );
    }

    #[test]
    fn the_testnet_uses_the_testnet_registry() {
        assert_eq(default_registry(TESTNET_CHAIN_ID, TESTNET_VERSION), TESTNET_REGISTRY_ADDRESS);
    }

    #[test(should_fail_with = "no default ZKPassport registry on this network")]
    fn another_rollup_on_the_testnets_l1_does_not_get_the_testnet_registry() {
        let _ = default_registry(TESTNET_CHAIN_ID, TESTNET_VERSION + 1);
    }

    #[test]
    fn the_mainnet_uses_the_mainnet_registry() {
        assert_eq(default_registry(MAINNET_CHAIN_ID, MAINNET_VERSION), MAINNET_REGISTRY_ADDRESS);
    }

    #[test(should_fail_with = "no default ZKPassport registry on this network")]
    fn another_rollup_on_the_mainnets_l1_does_not_get_the_mainnet_registry() {
        let _ = default_registry(MAINNET_CHAIN_ID, MAINNET_VERSION + 1);
    }

    #[test]
    fn txe_uses_the_local_network_registry() {
        assert_eq(default_registry(TXE_CHAIN_ID, TXE_VERSION), LOCAL_NETWORK_REGISTRY_ADDRESS);
    }

    #[test(should_fail_with = "no default ZKPassport registry on this network")]
    fn another_rollup_on_chain_1_does_not_get_the_local_network_registry() {
        let _ = default_registry(TXE_CHAIN_ID, TXE_VERSION + 1);
    }

    #[test(should_fail_with = "no unique identifier in this proof")]
    unconstrained fn a_custom_uniqueness_nullifier_rejects_a_zero_identifier() {
        let env = TestEnvironment::new();
        env.private_context(|context| {
            emit_custom_uniqueness_nullifier(context, UniqueIdentifier { value: 0 }, [1]);
        });
    }

    #[test]
    unconstrained fn verify_finds_the_local_network_registry_in_txe() {
        let mut env = TestEnvironment::new();
        let _ = deploy_local_network_registry(
            &mut env,
            "@zkpassport_registry_contract/ZKPassportRegistry",
        );
        env.private_context(|context| {
            assert_eq(
                default_registry(context.chain_id(), context.version()),
                LOCAL_NETWORK_REGISTRY_ADDRESS,
            );
        });
    }

    #[test]
    fn a_local_network_of_any_version_uses_the_local_network_registry() {
        assert_eq(default_registry(ANVIL_CHAIN_ID, 1), LOCAL_NETWORK_REGISTRY_ADDRESS);
        assert_eq(default_registry(ANVIL_CHAIN_ID, 2), LOCAL_NETWORK_REGISTRY_ADDRESS);
    }

    global APP_REGISTRY: AztecAddress = AztecAddress::from_field(0xa99);

    #[test]
    fn the_testnet_and_mainnet_ignore_the_apps_registry() {
        assert_eq(
            default_registry_or(TESTNET_CHAIN_ID, TESTNET_VERSION, APP_REGISTRY),
            TESTNET_REGISTRY_ADDRESS,
        );
        assert_eq(
            default_registry_or(MAINNET_CHAIN_ID, MAINNET_VERSION, APP_REGISTRY),
            MAINNET_REGISTRY_ADDRESS,
        );
    }

    #[test]
    fn a_local_network_of_any_version_uses_the_apps_registry() {
        assert_eq(default_registry_or(ANVIL_CHAIN_ID, 1, APP_REGISTRY), APP_REGISTRY);
        assert_eq(default_registry_or(ANVIL_CHAIN_ID, 2, APP_REGISTRY), APP_REGISTRY);
    }

    #[test(should_fail_with = "no default ZKPassport registry on this network")]
    fn another_rollup_on_chain_1_does_not_get_the_apps_registry() {
        let _ = default_registry_or(TXE_CHAIN_ID, TXE_VERSION + 1, APP_REGISTRY);
    }

    #[test]
    unconstrained fn registry_or_finds_the_apps_registry_in_txe() {
        let env = TestEnvironment::new();
        env.private_context(|context| {
            assert_eq(registry_or(context, APP_REGISTRY), APP_REGISTRY);
        });
    }

    // The conformance disclose payload: a TD3 mask disclosing only the nationality, "AUS"
    fn nationality_payload() -> [Field; 180] {
        let mut payload = [0; 180];
        payload[54] = 1;
        payload[55] = 1;
        payload[56] = 1;
        payload[90 + 54] = 65;
        payload[90 + 55] = 85;
        payload[90 + 56] = 83;
        payload
    }

    #[test]
    fn payload_parses_into_mask_and_bytes() {
        let disclosure = parse_disclose_payload(nationality_payload());
        assert(disclosure.mask[54] & disclosure.mask[55] & disclosure.mask[56]);
        assert(!disclosure.mask[53] & !disclosure.mask[57]);
        assert(
            [disclosure.bytes[54], disclosure.bytes[55], disclosure.bytes[56]] == "AUS".as_bytes(),
        );
    }

    #[test(should_fail_with = "mask element not a bit")]
    fn mask_element_not_a_bit_rejected() {
        let mut payload = nationality_payload();
        payload[54] = 2;
        let _ = parse_disclose_payload(payload);
    }

    #[test(should_fail_with = "disclosed byte out of range")]
    fn disclosed_byte_out_of_range_rejected() {
        let mut payload = nationality_payload();
        payload[90 + 54] = 256;
        let _ = parse_disclose_payload(payload);
    }

    // A passport's whole MRZ, disclosed
    fn passport_disclosure() -> Disclosure {
        let mrz = "P<SWEERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36NOR7408122F3204159ZE184226B<<<<<10"
            .as_bytes();
        let mut mask = [false; 90];
        let mut bytes = [0 as u8; 90];
        for i in 0..88 {
            mask[i] = true;
            bytes[i] = mrz[i];
        }
        Disclosure { mask, bytes }
    }

    #[test]
    fn reads_every_disclosed_field_of_a_verified_proof() {
        let verified = verified_proof(Option::some(passport_disclosure()));

        assert_eq(verified.document_type(), "P<".as_bytes());
        assert_eq(verified.issuing_country(), "SWE".as_bytes());
        assert_eq(verified.document_number(), "L898902C3".as_bytes());
        assert_eq(verified.nationality(), "NOR".as_bytes());
        assert_eq(verified.birthdate(), "740812".as_bytes());
        assert_eq(verified.expiry_date(), "320415".as_bytes());
        assert_eq(verified.gender(), "F".as_bytes()[0]);
        assert_eq(
            verified.name(),
            BoundedVec::from_array("ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<".as_bytes()),
        );
    }

    #[test(should_fail_with = "the proof discloses nothing")]
    fn a_proof_without_a_disclosure_has_no_field_to_read() {
        let _ = verified_proof(Option::none()).nationality();
    }

    // A passport's whole MRZ, disclosed except for `length` bytes from `start`
    fn passport_disclosure_hiding(start: u32, length: u32) -> Disclosure {
        let mut disclosure = passport_disclosure();
        for i in 0..length {
            disclosure.mask[start + i] = false;
            disclosure.bytes[start + i] = 0;
        }
        disclosure
    }

    #[test(should_fail_with = "document type not disclosed")]
    fn reading_a_hidden_document_type_fails() {
        let _ = verified_proof(Option::some(passport_disclosure_hiding(0, 2))).document_type();
    }

    #[test(should_fail_with = "issuing country not disclosed")]
    fn reading_a_hidden_issuing_country_fails() {
        let _ = verified_proof(Option::some(passport_disclosure_hiding(2, 3))).issuing_country();
    }

    #[test(should_fail_with = "document number not disclosed")]
    fn reading_a_hidden_document_number_fails() {
        let _ = verified_proof(Option::some(passport_disclosure_hiding(44, 9))).document_number();
    }

    #[test(should_fail_with = "nationality not disclosed")]
    fn reading_a_hidden_nationality_fails() {
        let _ = verified_proof(Option::some(passport_disclosure_hiding(54, 3))).nationality();
    }

    #[test(should_fail_with = "birthdate not disclosed")]
    fn reading_a_hidden_birthdate_fails() {
        let _ = verified_proof(Option::some(passport_disclosure_hiding(57, 6))).birthdate();
    }

    #[test(should_fail_with = "gender not disclosed")]
    fn reading_a_hidden_gender_fails() {
        let _ = verified_proof(Option::some(passport_disclosure_hiding(64, 1))).gender();
    }

    #[test(should_fail_with = "expiry date not disclosed")]
    fn reading_a_hidden_expiry_date_fails() {
        let _ = verified_proof(Option::some(passport_disclosure_hiding(65, 6))).expiry_date();
    }

    #[test(should_fail_with = "name not disclosed")]
    fn reading_a_wholly_hidden_name_fails() {
        let _ = verified_proof(Option::some(passport_disclosure_hiding(5, 39))).name();
    }

    #[test]
    fn reads_a_partly_hidden_name_with_zeros() {
        let last_name = "ERIKSSON<<".as_bytes();
        let verified = verified_proof(Option::some(passport_disclosure_hiding(15, 29)));

        let mut expected_name = [0; 39];
        for i in 0..10 {
            expected_name[i] = last_name[i];
        }
        assert_eq(verified.name(), BoundedVec::from_array(expected_name));
    }
}
