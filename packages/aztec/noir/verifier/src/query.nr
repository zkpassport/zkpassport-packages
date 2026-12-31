use crate::verify::Disclosure;
use aztec::protocol::{address::AztecAddress, traits::ToField};
use zkpassport::commitments::{
    age_commitment, bind_commitment, birthdate_commitment, disclose_commitment,
    expiry_date_commitment, issuing_country_exclusion_commitment,
    issuing_country_inclusion_commitment, nationality_exclusion_commitment,
    nationality_inclusion_commitment, sanctions_commitment,
};
use zkpassport::constants::{
    CUSTOM_DATA_MAX_LENGTH, FACE_MATCH_MODE_REGULAR, FACE_MATCH_MODE_STRICT,
};
use zkpassport::disclosed_data::{
    disclosed_birthdate, disclosed_document_number, disclosed_document_type, disclosed_expiry_date,
    disclosed_full_name, disclosed_gender, disclosed_issuing_country, disclosed_name,
    disclosed_nationality,
};
use zkpassport::face_match::FaceMatch;

/// What a contract asks a ZKPassport proof to show.
///
/// Start with [`Query::new`], call one method per check, and pass the query to
/// [`verify_zkpassport_proof`](crate::verify::verify_zkpassport_proof). `K` counts the outer
/// proof's subproofs, `D` is 1 once a field is disclosed, `B` is 1 once anything is bound and `F`
/// is 1 once a face match is asked for, and `A` is 1 once an address is asked for.
///
/// Disclosing any field but the document type or the issuing country needs the document type
/// disclosed too: the readers take the MRZ layout from it, a passport's when it starts with 'P' and
/// an ID card's otherwise. The ZKPassport SDK adds it to such requests from 0.20.1; a request from
/// an older SDK must ask for it.
///
/// ## Examples
///
/// ```noir
/// let query = Query::new().age_min(18).disclose_nationality().bind_user_address(user);
/// let verified = verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query);
/// ```
pub struct Query<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32> {
    commitments: BoundedVec<Field, K>,
    checks: u16,
    disclosed_fields: u16,
    sanctions: Option<bool>, // strict
    face_match: Option<u8>, // mode
    bound_address: Option<AztecAddress>,
    bound_custom_data: Option<BoundedVec<u8, CUSTOM_DATA_MAX_LENGTH>>,
    address_disclosed: bool,
}

// The checks a query asks for at most once. `B` tracks the bind.
global CHECK_AGE: u16 = 1;
global CHECK_BIRTHDATE: u16 = 2;
global CHECK_EXPIRY_DATE: u16 = 4;
global CHECK_NATIONALITY_INCLUSION: u16 = 8;
global CHECK_NATIONALITY_EXCLUSION: u16 = 16;
global CHECK_ISSUING_COUNTRY_INCLUSION: u16 = 32;
global CHECK_ISSUING_COUNTRY_EXCLUSION: u16 = 64;
global CHECK_SANCTIONS: u16 = 128;
global CHECK_FACE_MATCH: u16 = 256;

// The MRZ fields a query can ask to be disclosed
global FIELD_DOCUMENT_TYPE: u16 = 1;
global FIELD_ISSUING_COUNTRY: u16 = 2;
global FIELD_DOCUMENT_NUMBER: u16 = 4;
global FIELD_NATIONALITY: u16 = 8;
global FIELD_BIRTHDATE: u16 = 16;
global FIELD_EXPIRY_DATE: u16 = 32;
global FIELD_GENDER: u16 = 64;
global FIELD_NAME: u16 = 128;
global FIELD_FULL_NAME: u16 = 256;

impl Query<3, 0, 0, 0, 0> {
    /// Start a query that asks for nothing beyond what every proof shows.
    pub fn new() -> Self {
        Query {
            commitments: BoundedVec::new(),
            checks: 0,
            disclosed_fields: 0,
            sanctions: Option::none(),
            face_match: Option::none(),
            bound_address: Option::none(),
            bound_custom_data: Option::none(),
            address_disclosed: false,
        }
    }
}

impl<let K: u32> Query<K, 0, 1, 1, 0> {
    /// Start a query whose checks can be chosen at runtime, bound to `user` as by
    /// `bind_user_address`. Each `add_*` method adds a check in place, so a contract can call it
    /// under a condition.
    ///
    /// `K` is still fixed at compile time: 4, for the subproofs every proof has and the bind, and
    /// one more per check. Verification fails for another number of checks, so a contract that
    /// takes several needs one function per number. Use the query with `verify_zkpassport_proof`
    /// and its variants, not with `verify_device_attested_proof`, which needs the face match mode
    /// at compile time.
    pub fn sized(user: AztecAddress) -> Self {
        let mut query: Self = Query::new().resized();
        query.bound_address = Option::some(user);
        query
    }
}

impl<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32> Query<K, D, B, F, A> {
    /// Ask for an age of at least `min`, below 100.
    pub fn age_min(self, min: u8) -> Query<K + 1, D, B, F, A> {
        let mut query = self.resized();
        query.add_age_min(min);
        query
    }

    /// `age_min` for a query from `sized`.
    pub fn add_age_min(&mut self, min: u8) {
        assert(min != 0, "age bound is zero");
        self.add_age_bounds(min, 0);
    }

    /// Ask for an age of at most `max`, below 100.
    pub fn age_max(self, max: u8) -> Query<K + 1, D, B, F, A> {
        assert(max != 0, "age bound is zero");
        self.with_age_bounds(0, max)
    }

    /// Ask for an age between `min` and `max`, both included and below 100.
    pub fn age_between(self, min: u8, max: u8) -> Query<K + 1, D, B, F, A> {
        assert((min != 0) & (max != 0) & (min <= max), "invalid age range");
        self.with_age_bounds(min, max)
    }

    /// Ask for a date of birth on or after `min`, in Unix seconds.
    pub fn birthdate_min(self, min: i64) -> Query<K + 1, D, B, F, A> {
        assert(min != 0, "birthdate bound is zero");
        self.with_birthdate_bounds(min, 0)
    }

    /// Ask for a date of birth on or before `max`, in Unix seconds.
    pub fn birthdate_max(self, max: i64) -> Query<K + 1, D, B, F, A> {
        assert(max != 0, "birthdate bound is zero");
        self.with_birthdate_bounds(0, max)
    }

    /// Ask for a date of birth between `min` and `max`, both included, in Unix seconds.
    pub fn birthdate_between(self, min: i64, max: i64) -> Query<K + 1, D, B, F, A> {
        assert((min != 0) & (max != 0) & (min <= max), "invalid birthdate range");
        self.with_birthdate_bounds(min, max)
    }

    /// Ask for an expiry date on or after `min`, in Unix seconds.
    pub fn expiry_date_min(self, min: u64) -> Query<K + 1, D, B, F, A> {
        assert(min != 0, "expiry date bound is zero");
        self.with_expiry_date_bounds(min, 0)
    }

    /// Ask for an expiry date on or before `max`, in Unix seconds.
    pub fn expiry_date_max(self, max: u64) -> Query<K + 1, D, B, F, A> {
        assert(max != 0, "expiry date bound is zero");
        self.with_expiry_date_bounds(0, max)
    }

    /// Ask for an expiry date between `min` and `max`, both included, in Unix seconds.
    pub fn expiry_date_between(self, min: u64, max: u64) -> Query<K + 1, D, B, F, A> {
        assert((min != 0) & (max != 0) & (min <= max), "invalid expiry date range");
        self.with_expiry_date_bounds(min, max)
    }

    /// Ask for a nationality in `countries`, listed in the order the SDK request lists them.
    pub fn nationality_in<let N: u32>(self, countries: [str<3>; N]) -> Query<K + 1, D, B, F, A> {
        let mut query = self.resized();
        query.add_nationality_in_commitment(nationality_inclusion_commitment(countries));
        query
    }

    /// Ask for a nationality in the countries `commitment` commits to, as
    /// `nationality_inclusion_commitment` or `nationality_inclusion_commitment_sorted` gives it, for
    /// a query from `sized`.
    pub fn add_nationality_in_commitment(&mut self, commitment: Field) {
        self.add_commitment(
            CHECK_NATIONALITY_INCLUSION,
            "nationality inclusion requested twice",
            commitment,
        );
    }

    /// Ask for a nationality not in `countries`.
    pub fn nationality_out<let N: u32>(self, countries: [str<3>; N]) -> Query<K + 1, D, B, F, A> {
        self.nationality_out_commitment(nationality_exclusion_commitment(countries))
    }

    /// Ask for a nationality not in the countries `commitment` commits to, as
    /// `nationality_exclusion_commitment` or `nationality_exclusion_commitment_sorted` gives it, so
    /// the list can be data, such as a policy's list in storage.
    pub fn nationality_out_commitment(self, commitment: Field) -> Query<K + 1, D, B, F, A> {
        let mut query = self.resized();
        query.add_nationality_out_commitment(commitment);
        query
    }

    /// `nationality_out_commitment` for a query from `sized`.
    pub fn add_nationality_out_commitment(&mut self, commitment: Field) {
        self.add_commitment(
            CHECK_NATIONALITY_EXCLUSION,
            "nationality exclusion requested twice",
            commitment,
        );
    }

    /// Ask for an issuing country in `countries`, listed in the order the SDK request lists them.
    pub fn issuing_country_in<let N: u32>(
        self,
        countries: [str<3>; N],
    ) -> Query<K + 1, D, B, F, A> {
        self.with_commitment(
            CHECK_ISSUING_COUNTRY_INCLUSION,
            "issuing country inclusion requested twice",
            issuing_country_inclusion_commitment(countries),
        )
    }

    /// Ask for an issuing country not in `countries`.
    pub fn issuing_country_out<let N: u32>(
        self,
        countries: [str<3>; N],
    ) -> Query<K + 1, D, B, F, A> {
        self.with_commitment(
            CHECK_ISSUING_COUNTRY_EXCLUSION,
            "issuing country exclusion requested twice",
            issuing_country_exclusion_commitment(countries),
        )
    }

    /// Ask for the holder not to be on the sanctions lists, screened in strict mode, as the SDK's
    /// `sanctions()` does by default: a match on first and last name alone also fails. The client
    /// stashes the sanctions root the proof was made against in the sanctions capsule.
    pub fn sanctions(self) -> Query<K + 1, D, B, F, A> {
        self.with_sanctions(true)
    }

    /// Ask for the holder not to be on the sanctions lists, screened in non-strict mode: only a
    /// match on name and date or year of birth, or on document number and nationality, fails.
    pub fn non_strict_sanctions(self) -> Query<K + 1, D, B, F, A> {
        self.with_sanctions(false)
    }

    /// `sanctions` if `strict`, else `non_strict_sanctions`, for a query from `sized`.
    pub fn add_sanctions(&mut self, strict: bool) {
        self.add_check(CHECK_SANCTIONS, "sanctions requested twice");
        self.sanctions = Option::some(strict);
    }

    pub(crate) fn sanctions_requested(self) -> bool {
        self.sanctions.is_some()
    }

    pub(crate) fn face_match_mode(self) -> Option<u8> {
        self.face_match
    }

    pub(crate) fn address_disclosed(self) -> bool {
        self.address_disclosed
    }

    // Whether the query asks for a nationality in a list, or for it to be disclosed: only an
    // exclusion can be met without proving one
    pub(crate) fn asks_nationality(self) -> bool {
        ((self.checks & CHECK_NATIONALITY_INCLUSION) != 0)
            | ((self.disclosed_fields & FIELD_NATIONALITY) != 0)
    }

    pub(crate) fn expected_commitments(
        self,
        disclosure: Option<Disclosure>,
        sanctions_root: Option<Field>,
        face_match: Option<FaceMatch>,
        address: Option<Field>,
        chain_id: Field,
    ) -> [Field; K - 3] {
        let expected =
            self.commitments_of(disclosure, sanctions_root, face_match, address, chain_id);
        assert(expected.len() == K - 3, "wrong number of expected commitments");
        expected.storage()
    }

    // The param commitments the query asks for, the face match's only when `face_match` is some
    // and the address's only when `address` is some
    pub(crate) fn commitments_of(
        self,
        disclosure: Option<Disclosure>,
        sanctions_root: Option<Field>,
        face_match: Option<FaceMatch>,
        address: Option<Field>,
        chain_id: Field,
    ) -> BoundedVec<Field, K - 3> {
        assert(self.commitments.len() <= K - 3, "more checks than the proof has subproofs");

        let mut expected: BoundedVec<Field, K - 3> = BoundedVec::new();
        for i in 0..K - 3 {
            if i < self.commitments.len() {
                expected.push(self.commitments.get_unchecked(i));
            }
        }

        if B == 1 {
            expected.push(bind_commitment(
                self.bound_address.map(|address: AztecAddress| address.to_field()),
                chain_id,
                self.bound_custom_data,
            ));
        }

        if disclosure.is_some() {
            let disclosure = disclosure.unwrap();
            expected.push(disclose_commitment(disclosure.mask, disclosure.bytes));
        }

        if sanctions_root.is_some() {
            expected.push(sanctions_commitment(sanctions_root.unwrap(), self.sanctions.unwrap()));
        }

        if face_match.is_some() {
            expected.push(face_match.unwrap().commitment());
        }

        if address.is_some() {
            expected.push(address.unwrap());
        }

        expected
    }

    pub(crate) fn assert_disclosed(self, disclosure: Disclosure) {
        let (mask, bytes) = (disclosure.mask, disclosure.bytes);
        if self.disclosed_fields & FIELD_DOCUMENT_TYPE != 0 {
            let _ = disclosed_document_type(mask, bytes);
        }
        if self.disclosed_fields & FIELD_ISSUING_COUNTRY != 0 {
            let _ = disclosed_issuing_country(mask, bytes);
        }
        if self.disclosed_fields & FIELD_DOCUMENT_NUMBER != 0 {
            let _ = disclosed_document_number(mask, bytes);
        }
        if self.disclosed_fields & FIELD_NATIONALITY != 0 {
            let _ = disclosed_nationality(mask, bytes);
        }
        if self.disclosed_fields & FIELD_BIRTHDATE != 0 {
            let _ = disclosed_birthdate(mask, bytes);
        }
        if self.disclosed_fields & FIELD_EXPIRY_DATE != 0 {
            let _ = disclosed_expiry_date(mask, bytes);
        }
        if self.disclosed_fields & FIELD_GENDER != 0 {
            let _ = disclosed_gender(mask, bytes);
        }
        if self.disclosed_fields & FIELD_NAME != 0 {
            let _ = disclosed_name(mask, bytes);
        }
        if self.disclosed_fields & FIELD_FULL_NAME != 0 {
            let _ = disclosed_full_name(mask, bytes);
        }
    }

    // The age, birthdate and expiry date subproofs commit to both bounds, 0 for an unchecked one
    fn with_age_bounds(self, min: u8, max: u8) -> Query<K + 1, D, B, F, A> {
        let mut query = self.resized();
        query.add_age_bounds(min, max);
        query
    }

    fn add_age_bounds(&mut self, min: u8, max: u8) {
        assert((min < 100) & (max < 100), "age bound must be below 100");
        self.add_commitment(CHECK_AGE, "age requested twice", age_commitment(min, max));
    }

    fn with_birthdate_bounds(self, min: i64, max: i64) -> Query<K + 1, D, B, F, A> {
        self.with_commitment(
            CHECK_BIRTHDATE,
            "birthdate requested twice",
            birthdate_commitment(min, max),
        )
    }

    fn with_expiry_date_bounds(self, min: u64, max: u64) -> Query<K + 1, D, B, F, A> {
        self.with_commitment(
            CHECK_EXPIRY_DATE,
            "expiry date requested twice",
            expiry_date_commitment(min, max),
        )
    }

    fn with_commitment<let M: u32>(
        self,
        check: u16,
        message: str<M>,
        commitment: Field,
    ) -> Query<K + 1, D, B, F, A> {
        let mut query = self.resized();
        query.add_commitment(check, message, commitment);
        query
    }

    fn add_commitment<let M: u32>(&mut self, check: u16, message: str<M>, commitment: Field) {
        self.add_check(check, message);
        self.commitments.push(commitment);
    }

    fn with_sanctions(self, strict: bool) -> Query<K + 1, D, B, F, A> {
        let mut query = self.resized();
        query.add_sanctions(strict);
        query
    }

    fn add_check<let M: u32>(&mut self, check: u16, message: str<M>) {
        assert(self.checks & check == 0, message);
        self.checks |= check;
    }

    fn resized<let L: u32, let E: u32, let C: u32, let G: u32, let H: u32>(
        self,
    ) -> Query<L, E, C, G, H> {
        let mut commitments = BoundedVec::new();
        for i in 0..K {
            if i < self.commitments.len() {
                commitments.push(self.commitments.get_unchecked(i));
            }
        }
        Query {
            commitments,
            checks: self.checks,
            disclosed_fields: self.disclosed_fields,
            sanctions: self.sanctions,
            face_match: self.face_match,
            bound_address: self.bound_address,
            bound_custom_data: self.bound_custom_data,
            address_disclosed: self.address_disclosed,
        }
    }
}

impl<let K: u32, let D: u32, let B: u32, let A: u32> Query<K, D, B, 0, A> {
    /// Ask for a face match: ZKPassport's app matched the holder's face against the document's
    /// photo, as a request's `facematch("regular")` asks. The client stashes the face match's
    /// parameters in the face match capsule.
    ///
    /// Only a face match the L1 verifier accepts verifies: one made in production by ZKPassport's
    /// iOS app, App Clip or Android app. An Android face match's attestation must also have been
    /// checked against a revocation root the registry accepts.
    pub fn face_match(self) -> Query<K + 1, D, B, 1, A> {
        self.with_face_match(FACE_MATCH_MODE_REGULAR)
    }

    /// Ask for a strict face match, as a request's `facematch("strict")` asks. The ZKPassport SDK
    /// only makes a salted unique identifier with one. The same face matches verify as for
    /// `face_match`.
    pub fn strict_face_match(self) -> Query<K + 1, D, B, 1, A> {
        self.with_face_match(FACE_MATCH_MODE_STRICT)
    }

    fn with_face_match(self, mode: u8) -> Query<K + 1, D, B, 1, A> {
        let mut query = self.resized();
        query.add_face_match(mode);
        query
    }
}

impl<let K: u32, let D: u32, let B: u32, let A: u32> Query<K, D, B, 1, A> {
    /// `face_match` if `mode` is `FACE_MATCH_MODE_REGULAR`, `strict_face_match` if it is
    /// `FACE_MATCH_MODE_STRICT`, for a query from `sized`. Another mode fails.
    pub fn add_face_match(&mut self, mode: u8) {
        assert(
            (mode == FACE_MATCH_MODE_REGULAR) | (mode == FACE_MATCH_MODE_STRICT),
            "face match mode must be regular or strict",
        );
        self.add_check(CHECK_FACE_MATCH, "face match requested twice");
        self.face_match = Option::some(mode);
    }
}

impl<let K: u32, let D: u32, let F: u32, let A: u32> Query<K, D, 0, F, A> {
    /// Ask for the proof to be bound to `address` and to the network the contract runs on, whose
    /// chain id is its rollup version. The SDK request binds `user_address`, the chain `aztec` or
    /// `aztec_testnet`, and `custom_data` if the query binds it too.
    pub fn bind_user_address(self, address: AztecAddress) -> Query<K + 1, D, 1, F, A> {
        self.first_bind().bind_user_address(address)
    }

    /// Ask for the proof to be bound to `data` and to the network the contract runs on. `data`
    /// holds 1 to 464 bytes and is committed as its UTF-8 bytes, as the SDK writes its custom data
    /// string, so the two must match exactly. The SDK request binds `custom_data`, the chain
    /// `aztec` or `aztec_testnet`, and `user_address` if the query binds it too.
    pub fn bind_custom_data<let N: u32>(self, data: str<N>) -> Query<K + 1, D, 1, F, A> {
        self.first_bind().bind_custom_data(data)
    }

    fn first_bind(self) -> Query<K + 1, D, 1, F, A> {
        self.resized()
    }
}

// Once one thing is bound, the others share its bind subproof.
impl<let K: u32, let D: u32, let F: u32, let A: u32> Query<K, D, 1, F, A> {
    /// Ask for the proof to be bound to `address` and to the network the contract runs on, whose
    /// chain id is its rollup version. The SDK request binds `user_address`, the chain `aztec` or
    /// `aztec_testnet`, and `custom_data` if the query binds it too.
    pub fn bind_user_address(self, address: AztecAddress) -> Self {
        assert(self.bound_address.is_none(), "user address bound twice");

        let mut query = self;
        query.bound_address = Option::some(address);
        query
    }

    /// Ask for the proof to be bound to `data` and to the network the contract runs on. `data`
    /// holds 1 to 464 bytes and is committed as its UTF-8 bytes, as the SDK writes its custom data
    /// string, so the two must match exactly. The SDK request binds `custom_data`, the chain
    /// `aztec` or `aztec_testnet`, and `user_address` if the query binds it too.
    pub fn bind_custom_data<let N: u32>(self, data: str<N>) -> Self {
        // The SDK writes no custom data entry for an empty string
        std::static_assert(N != 0, "custom data is empty");
        std::static_assert(
            N <= CUSTOM_DATA_MAX_LENGTH,
            "custom data longer than 464 bytes",
        );
        assert(self.bound_custom_data.is_none(), "custom data bound twice");

        let mut query = self;
        query.bound_custom_data = Option::some(BoundedVec::from_array(data.as_bytes()));
        query
    }
}

impl<let K: u32, let B: u32, let F: u32, let A: u32> Query<K, 0, B, F, A> {
    /// Ask for the document code to be disclosed, such as "P<" for a passport.
    pub fn disclose_document_type(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_DOCUMENT_TYPE)
    }

    /// Ask for the issuing country to be disclosed.
    pub fn disclose_issuing_country(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_ISSUING_COUNTRY)
    }

    /// Ask for the document number to be disclosed.
    pub fn disclose_document_number(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_DOCUMENT_NUMBER)
    }

    /// Ask for the nationality to be disclosed.
    pub fn disclose_nationality(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_NATIONALITY)
    }

    /// Ask for the date of birth to be disclosed.
    pub fn disclose_birthdate(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_BIRTHDATE)
    }

    /// Ask for the expiry date to be disclosed.
    pub fn disclose_expiry_date(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_EXPIRY_DATE)
    }

    /// Ask for the gender to be disclosed.
    pub fn disclose_gender(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_GENDER)
    }

    /// Ask for the name to be disclosed. A request for the first or last name alone discloses
    /// only that part of the name field; use `disclose_full_name` to require all of it.
    pub fn disclose_name(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_NAME)
    }

    /// Ask for the whole name field to be disclosed, as the SDK's full name request does.
    pub fn disclose_full_name(self) -> Query<K + 1, 1, B, F, A> {
        self.first_disclosure(FIELD_FULL_NAME)
    }

    fn first_disclosure(self, field: u16) -> Query<K + 1, 1, B, F, A> {
        let mut query = self.resized();
        query.disclosed_fields = field;
        query
    }
}

// Once one field is disclosed, the others share its disclose subproof.
impl<let K: u32, let B: u32, let F: u32, let A: u32> Query<K, 1, B, F, A> {
    /// Ask for the document code to be disclosed, such as "P<" for a passport.
    pub fn disclose_document_type(self) -> Self {
        self.another_disclosure(FIELD_DOCUMENT_TYPE)
    }

    /// Ask for the issuing country to be disclosed.
    pub fn disclose_issuing_country(self) -> Self {
        self.another_disclosure(FIELD_ISSUING_COUNTRY)
    }

    /// Ask for the document number to be disclosed.
    pub fn disclose_document_number(self) -> Self {
        self.another_disclosure(FIELD_DOCUMENT_NUMBER)
    }

    /// Ask for the nationality to be disclosed.
    pub fn disclose_nationality(self) -> Self {
        self.another_disclosure(FIELD_NATIONALITY)
    }

    /// Ask for the date of birth to be disclosed.
    pub fn disclose_birthdate(self) -> Self {
        self.another_disclosure(FIELD_BIRTHDATE)
    }

    /// Ask for the expiry date to be disclosed.
    pub fn disclose_expiry_date(self) -> Self {
        self.another_disclosure(FIELD_EXPIRY_DATE)
    }

    /// Ask for the gender to be disclosed.
    pub fn disclose_gender(self) -> Self {
        self.another_disclosure(FIELD_GENDER)
    }

    /// Ask for the name to be disclosed. A request for the first or last name alone discloses
    /// only that part of the name field; use `disclose_full_name` to require all of it.
    pub fn disclose_name(self) -> Self {
        self.another_disclosure(FIELD_NAME)
    }

    /// Ask for the whole name field to be disclosed, as the SDK's full name request does.
    pub fn disclose_full_name(self) -> Self {
        self.another_disclosure(FIELD_FULL_NAME)
    }

    fn another_disclosure(self, field: u16) -> Self {
        let mut query = self;
        query.disclosed_fields |= field;
        query
    }
}

impl<let K: u32, let D: u32, let B: u32, let F: u32> Query<K, D, B, F, 0> {
    /// Ask for a proof of the holder's address without disclosing it. The client stashes the
    /// address's committed inputs in the address capsule, and
    /// [`VerifiedProof::address`](crate::verify::VerifiedProof::address) gives its verification
    /// method. The service config's address methods say which addresses verify.
    pub fn address(self) -> Query<K + 1, D, B, F, 1> {
        self.resized()
    }

    /// Ask for the holder's address to be disclosed, as a request's `address({ disclose: true })`
    /// asks.
    pub fn disclose_address(self) -> Query<K + 1, D, B, F, 1> {
        self.address().disclose_address()
    }
}

// Once an address is asked for, its disclosure shares its subproof.
impl<let K: u32, let D: u32, let B: u32, let F: u32> Query<K, D, B, F, 1> {
    /// Ask for the holder's address to be disclosed, as a request's `address({ disclose: true })`
    /// asks.
    pub fn disclose_address(self) -> Self {
        assert(!self.address_disclosed, "address disclosed twice");

        let mut query = self;
        query.address_disclosed = true;
        query
    }
}

mod test {
    use crate::query::Query;
    use crate::verify::Disclosure;
    use aztec::protocol::{address::AztecAddress, traits::{FromField, ToField}};
    use zkpassport::app_attest::{APPLE_ROOT_KEY_HASH, IOS_APP_ID_HASH};
    use zkpassport::commitments::{
        age_commitment, bind_commitment, birthdate_commitment, disclose_commitment,
        expiry_date_commitment, issuing_country_exclusion_commitment,
        issuing_country_inclusion_commitment, nationality_exclusion_commitment,
        nationality_inclusion_commitment, sanctions_commitment,
    };
    use zkpassport::constants::{
        APP_ATTEST_ENV_PRODUCTION, FACE_MATCH_MODE_REGULAR, FACE_MATCH_MODE_STRICT,
    };
    use zkpassport::face_match::FaceMatch;
    use zkpassport::fixtures::{SANCTIONS_COMMITMENT, SANCTIONS_ROOT};

    fn subproofs<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
        _query: Query<K, D, B, F, A>,
    ) -> u32 {
        K
    }

    // The chain id of the network a test's contract runs on, Aztec testnet's rollup version
    global CHAIN_ID: Field = 679261766;

    fn commitments_without_payloads<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
        query: Query<K, D, B, F, A>,
    ) -> [Field; K - 3] {
        query.expected_commitments(
            Option::none(),
            Option::none(),
            Option::none(),
            Option::none(),
            CHAIN_ID,
        )
    }

    fn ios_face_match(mode: u8) -> FaceMatch {
        FaceMatch {
            root_key_leaf: APPLE_ROOT_KEY_HASH,
            environment: APP_ATTEST_ENV_PRODUCTION,
            app_id_hash: IOS_APP_ID_HASH,
            integrity_public_key_hash: 0,
            mode,
            revocation_root: 0,
        }
    }

    // A passport's disclosure of its document type and `field` at `index`, nothing else
    fn passport_disclosure<let N: u32>(index: u32, field: [u8; N]) -> Disclosure {
        let mut mask = [false; 90];
        let mut bytes = [0 as u8; 90];
        mask[0] = true;
        mask[1] = true;
        bytes[0] = "P".as_bytes()[0];
        bytes[1] = "<".as_bytes()[0];
        for i in 0..N {
            mask[index + i] = true;
            bytes[index + i] = field[i];
        }
        Disclosure { mask, bytes }
    }

    #[test]
    fn asking_for_an_address_adds_one_subproof_and_its_commitment() {
        let query = Query::new().age_min(18).address().disclose_address();

        assert_eq(subproofs(query), 5);
        assert_eq(
            query.expected_commitments(
                Option::none(),
                Option::none(),
                Option::none(),
                Option::some(0xadd),
                CHAIN_ID,
            ),
            [age_commitment(18, 0), 0xadd],
        );
    }

    #[test]
    fn the_query_carries_whether_the_address_is_disclosed() {
        assert(!Query::new().address().address_disclosed());
        assert(Query::new().disclose_address().address_disclosed());
    }

    #[test(should_fail_with = "address disclosed twice")]
    fn refuses_disclosing_the_address_twice() {
        let _ = Query::new().disclose_address().disclose_address();
    }

    #[test]
    fn a_new_query_counts_the_three_subproofs_every_proof_has() {
        assert_eq(subproofs(Query::new()), 3);
    }

    #[test]
    fn each_check_adds_a_subproof_and_its_commitment() {
        let user = AztecAddress::from_field(0x1234);
        let query = Query::new()
            .age_between(18, 65)
            .birthdate_between(-86400, 86400)
            .expiry_date_between(1, 4102444800)
            .nationality_in(["FRA", "DEU"])
            .nationality_out(["ITA"])
            .issuing_country_in(["ESP"])
            .issuing_country_out(["USA"])
            .bind_user_address(user);

        assert_eq(subproofs(query), 11);
        assert_eq(
            commitments_without_payloads(query),
            [
                age_commitment(18, 65),
                birthdate_commitment(-86400, 86400),
                expiry_date_commitment(1, 4102444800),
                nationality_inclusion_commitment(["FRA", "DEU"]),
                nationality_exclusion_commitment(["ITA"]),
                issuing_country_inclusion_commitment(["ESP"]),
                issuing_country_exclusion_commitment(["USA"]),
                bind_commitment(Option::some(user.to_field()), CHAIN_ID, Option::none()),
            ],
        );
    }

    // The commitments a proof must carry for `query`, and what the query says about Aadhaar's limits
    fn asked<let K: u32, let D: u32, let B: u32, let F: u32, let A: u32>(
        query: Query<K, D, B, F, A>,
    ) -> ([Field; K - 3], Option<u8>, bool) {
        let mode = query.face_match_mode();
        let commitments = query.expected_commitments(
            Option::none(),
            if query.sanctions_requested() {
                Option::some(SANCTIONS_ROOT)
            } else {
                Option::none()
            },
            mode.map(|mode: u8| ios_face_match(mode)),
            Option::none(),
            CHAIN_ID,
        );
        (commitments, mode, query.asks_nationality())
    }

    #[test]
    fn a_sized_query_is_the_builders() {
        let user = AztecAddress::from_field(0x1234);
        let mut query: Query<9, 0, 1, 1, 0> = Query::sized(user);
        query.add_age_min(18);
        query.add_nationality_in_commitment(nationality_inclusion_commitment(["DEU", "FRA"]));
        query.add_nationality_out_commitment(nationality_exclusion_commitment(["PRK"]));
        query.add_sanctions(false);
        query.add_face_match(FACE_MATCH_MODE_STRICT);

        assert_eq(
            asked(query),
            asked(Query::new()
                .age_min(18)
                .nationality_in(["DEU", "FRA"])
                .nationality_out(["PRK"])
                .non_strict_sanctions()
                .strict_face_match()
                .bind_user_address(user)),
        );
    }

    #[test(should_fail_with = "wrong number of expected commitments")]
    fn a_sized_query_with_too_few_checks_fails() {
        let mut query: Query<6, 0, 1, 1, 0> = Query::sized(AztecAddress::from_field(0x1234));
        query.add_age_min(18);
        let _ = asked(query);
    }

    #[test(should_fail_with = "push out of bounds")]
    fn a_sized_query_with_too_many_checks_fails() {
        let mut query: Query<5, 0, 1, 1, 0> = Query::sized(AztecAddress::from_field(0x1234));
        query.add_age_min(18);
        query.add_nationality_out_commitment(nationality_exclusion_commitment(["PRK"]));
        let _ = asked(query);
    }

    // With no bind to take the last place, a check past the proof's length must not be left out
    #[test(should_fail_with = "more checks than the proof has subproofs")]
    fn a_check_added_past_the_size_fails() {
        let mut query = Query::new().age_min(18);
        query.add_nationality_out_commitment(nationality_exclusion_commitment(["PRK"]));
        let _ = asked(query);
    }

    #[test]
    fn a_min_or_max_leaves_the_other_bound_open() {
        assert_eq(commitments_without_payloads(Query::new().age_min(18)), [age_commitment(18, 0)]);
        assert_eq(commitments_without_payloads(Query::new().age_max(65)), [age_commitment(0, 65)]);
        assert_eq(
            commitments_without_payloads(Query::new().birthdate_min(-86400)),
            [birthdate_commitment(-86400, 0)],
        );
        assert_eq(
            commitments_without_payloads(Query::new().birthdate_max(86400)),
            [birthdate_commitment(0, 86400)],
        );
        assert_eq(
            commitments_without_payloads(Query::new().expiry_date_min(1)),
            [expiry_date_commitment(1, 0)],
        );
        assert_eq(
            commitments_without_payloads(Query::new().expiry_date_max(4102444800)),
            [expiry_date_commitment(0, 4102444800)],
        );
    }

    #[test]
    fn disclosing_several_fields_adds_one_subproof() {
        let query = Query::new()
            .disclose_document_type()
            .disclose_issuing_country()
            .disclose_document_number()
            .disclose_nationality()
            .disclose_birthdate()
            .disclose_expiry_date()
            .disclose_gender()
            .disclose_name()
            .disclose_full_name();

        assert_eq(subproofs(query), 4);
    }

    #[test]
    fn binding_an_address_and_custom_data_adds_one_subproof() {
        let user = AztecAddress::from_field(0x1234);
        let query = Query::new().bind_user_address(user).bind_custom_data("order-42");

        assert_eq(subproofs(query), 4);
        assert_eq(
            commitments_without_payloads(query),
            [bind_commitment(
                Option::some(user.to_field()),
                CHAIN_ID,
                Option::some(BoundedVec::from_array("order-42".as_bytes())),
            )],
        );
    }

    #[test]
    fn the_bind_order_does_not_change_the_commitment() {
        let user = AztecAddress::from_field(0x1234);

        assert_eq(
            commitments_without_payloads(Query::new()
                .bind_custom_data("order-42")
                .bind_user_address(user)),
            commitments_without_payloads(Query::new().bind_user_address(user).bind_custom_data(
                "order-42",
            )),
        );
    }

    #[test]
    fn binds_custom_data_without_an_address() {
        let query = Query::new().age_min(18).bind_custom_data("order-42");

        assert_eq(subproofs(query), 5);
        assert_eq(
            commitments_without_payloads(query),
            [
                age_commitment(18, 0),
                bind_commitment(
                    Option::none(),
                    CHAIN_ID,
                    Option::some(BoundedVec::from_array("order-42".as_bytes())),
                ),
            ],
        );
    }

    #[test(should_fail_with = "user address bound twice")]
    fn rejects_a_user_address_bound_twice() {
        let user = AztecAddress::from_field(0x1234);
        let _ = Query::new().bind_user_address(user).bind_user_address(user);
    }

    #[test(should_fail_with = "custom data bound twice")]
    fn rejects_custom_data_bound_twice() {
        let _ = Query::new().bind_custom_data("order-42").bind_custom_data("order-43");
    }

    #[test]
    fn a_disclosure_and_sanctions_complete_the_expected_commitments() {
        let disclosure = passport_disclosure(54, "FRA".as_bytes());
        let query = Query::new().age_min(18).disclose_nationality().sanctions();

        assert_eq(
            query.expected_commitments(
                Option::some(disclosure),
                Option::some(0xabc),
                Option::none(),
                Option::none(),
                CHAIN_ID,
            ),
            [
                age_commitment(18, 0),
                disclose_commitment(disclosure.mask, disclosure.bytes),
                sanctions_commitment(0xabc, true),
            ],
        );
    }

    #[test]
    fn sanctions_expects_the_commitment_the_sdks_sanctions_asks_for() {
        let query = Query::new().sanctions();

        assert_eq(
            query.expected_commitments(
                Option::none(),
                Option::some(SANCTIONS_ROOT),
                Option::none(),
                Option::none(),
                CHAIN_ID,
            ),
            [SANCTIONS_COMMITMENT],
        );
    }

    #[test]
    fn non_strict_sanctions_expects_a_non_strict_commitment() {
        let query = Query::new().non_strict_sanctions();

        assert_eq(
            query.expected_commitments(
                Option::none(),
                Option::some(0xabc),
                Option::none(),
                Option::none(),
                CHAIN_ID,
            ),
            [sanctions_commitment(0xabc, false)],
        );
    }

    #[test]
    fn a_face_match_adds_a_subproof_and_its_commitment() {
        let user = AztecAddress::from_field(0x1234);
        let face_match = ios_face_match(FACE_MATCH_MODE_STRICT);
        let query = Query::new().strict_face_match().bind_user_address(user);

        assert_eq(subproofs(query), 5);
        let commitments = query.expected_commitments(
            Option::none(),
            Option::none(),
            Option::some(face_match),
            Option::none(),
            CHAIN_ID,
        );
        let bind = bind_commitment(Option::some(user.to_field()), CHAIN_ID, Option::none());
        assert_eq(commitments.len(), 2);
        assert(commitments.any(|commitment| commitment == bind));
        assert(commitments.any(|commitment| commitment == face_match.commitment()));
    }

    #[test]
    fn face_match_asks_for_a_regular_face_match_and_strict_face_match_for_a_strict_one() {
        assert(Query::new().face_match_mode().is_none());
        assert_eq(
            Query::new().face_match().face_match_mode(),
            Option::some(FACE_MATCH_MODE_REGULAR),
        );
        assert_eq(
            Query::new().strict_face_match().face_match_mode(),
            Option::some(FACE_MATCH_MODE_STRICT),
        );
    }

    #[test(should_fail_with = "wrong number of expected commitments")]
    fn a_face_match_query_expects_the_face_match() {
        let _ = commitments_without_payloads(Query::new().face_match());
    }

    #[test(should_fail_with = "age requested twice")]
    fn rejects_age_asked_for_twice() {
        let _ = Query::new().age_min(18).age_max(65);
    }

    #[test(should_fail_with = "age bound is zero")]
    fn rejects_a_zero_age_bound() {
        let _ = Query::new().age_min(0);
    }

    #[test(should_fail_with = "invalid age range")]
    fn rejects_an_age_range_with_an_open_bound() {
        let _ = Query::new().age_between(18, 0);
    }

    #[test(should_fail_with = "invalid age range")]
    fn rejects_an_inverted_age_range() {
        let _ = Query::new().age_between(65, 18);
    }

    #[test(should_fail_with = "age bound must be below 100")]
    fn rejects_a_minimum_age_of_100() {
        let _ = Query::new().age_min(100);
    }

    #[test(should_fail_with = "age bound must be below 100")]
    fn rejects_a_maximum_age_of_100() {
        let _ = Query::new().age_max(100);
    }

    #[test(should_fail_with = "age bound must be below 100")]
    fn rejects_an_age_range_up_to_100() {
        let _ = Query::new().age_between(18, 100);
    }

    #[test(should_fail_with = "birthdate bound is zero")]
    fn rejects_a_zero_birthdate_bound() {
        let _ = Query::new().birthdate_max(0);
    }

    #[test(should_fail_with = "invalid birthdate range")]
    fn rejects_a_birthdate_range_with_an_open_bound() {
        let _ = Query::new().birthdate_between(-86400, 0);
    }

    #[test(should_fail_with = "invalid birthdate range")]
    fn rejects_an_inverted_birthdate_range() {
        let _ = Query::new().birthdate_between(86400, -86400);
    }

    #[test(should_fail_with = "expiry date bound is zero")]
    fn rejects_a_zero_expiry_date_bound() {
        let _ = Query::new().expiry_date_min(0);
    }

    #[test(should_fail_with = "invalid expiry date range")]
    fn rejects_an_inverted_expiry_date_range() {
        let _ = Query::new().expiry_date_between(4102444800, 1);
    }

    #[test(should_fail_with = "sanctions requested twice")]
    fn rejects_sanctions_asked_for_twice() {
        let _ = Query::new().sanctions().non_strict_sanctions();
    }

    #[test]
    fn nationality_out_commitment_expects_the_commitment_it_is_given() {
        let commitment = nationality_exclusion_commitment(["PRK", "IRN"]);

        assert_eq(
            commitments_without_payloads(Query::new().nationality_out_commitment(commitment)),
            [commitment],
        );
    }

    #[test(should_fail_with = "nationality exclusion requested twice")]
    fn rejects_a_nationality_exclusion_asked_for_by_list_and_by_commitment() {
        let _ = Query::new().nationality_out(["PRK"]).nationality_out_commitment(
            nationality_exclusion_commitment(["IRN"]),
        );
    }

    #[test]
    fn accepts_a_disclosure_of_every_field_asked_for() {
        let disclosure = passport_disclosure(54, "FRA".as_bytes());

        Query::new().disclose_nationality().assert_disclosed(disclosure);
    }

    #[test(should_fail_with = "birthdate not disclosed")]
    fn rejects_a_disclosure_missing_a_field_asked_for() {
        let disclosure = passport_disclosure(54, "FRA".as_bytes());

        Query::new().disclose_nationality().disclose_birthdate().assert_disclosed(disclosure);
    }

    #[test(should_fail_with = "document type not disclosed")]
    fn rejects_a_nationality_without_the_document_type() {
        let mut disclosure = passport_disclosure(54, "FRA".as_bytes());
        disclosure.mask[0] = false;

        Query::new().disclose_nationality().assert_disclosed(disclosure);
    }

    #[test(should_fail_with = "name not disclosed")]
    fn rejects_a_name_asked_for_but_wholly_hidden() {
        let disclosure = passport_disclosure(54, "FRA".as_bytes());

        Query::new().disclose_name().assert_disclosed(disclosure);
    }

    #[test]
    fn accepts_a_partial_name() {
        let disclosure = passport_disclosure(13, "<<ANNA".as_bytes());

        Query::new().disclose_name().assert_disclosed(disclosure);
    }

    #[test]
    fn accepts_a_full_name() {
        let disclosure =
            passport_disclosure(5, "ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<".as_bytes());

        Query::new().disclose_full_name().assert_disclosed(disclosure);
    }

    #[test(should_fail_with = "full name not disclosed")]
    fn rejects_a_partial_name_asked_for_in_full() {
        let disclosure = passport_disclosure(13, "<<ANNA".as_bytes());

        Query::new().disclose_full_name().assert_disclosed(disclosure);
    }
}
