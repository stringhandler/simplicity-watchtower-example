//! The oracle attestation format v1 and its key certificates, against the specifications'
//! own test vectors, and an attestation from Mycelia Signal's test signer.

use watchtower_oracle::attestation::parse_key;
use watchtower_oracle::witness::attestation_params;
use watchtower_oracle::{Attestation, CertStore, Certificate, Chain, RawAttestation};

const ROOT: &str = "02690003b8eb4acc4d85df482b63a0e84e065927f77b38043df17ef1561bfad4";
const DELEGATE: &str = "24e0f8125220c0a1c279c20cf79d0f203698e6bc6863bfb8f8d54a128f36a09d";
const ORACLE: &str = "de7664e3e108181916407ac3f53c69100b200428860aaa713a57ff2a40186262";
const FEED: &str = "BTC/USD:2";

fn raw(name: &str) -> RawAttestation {
    serde_json::from_str(&std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap()
}

fn cert(name: &str) -> Certificate {
    serde_json::from_str(&std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap()
}

fn key(hex: &str) -> elements::secp256k1_zkp::XOnlyPublicKey {
    parse_key(hex).unwrap()
}

#[test]
fn the_attestation_vectors_verify() {
    let one = Attestation::verify(&raw("attestation_vector1.json")).unwrap();
    assert_eq!((one.value, one.time), (8_423_150, 1_792_742_400));
    assert_eq!(hex::encode(one.digest()), "3b076ffd121a34dae99f48e97b734374d8e0b8a5c23824b0de5c0a59ecff6812");
    assert!(one.is_public());

    let two = Attestation::verify(&raw("attestation_vector2.json")).unwrap();
    assert_eq!(hex::encode(two.digest()), "4de91afb424fcc3122f380b0160c165d4d1e75b413368fb5bd094d314945c56f");
    assert!(!two.is_public(), "tied to a UTXO by its nonce");
}

/// A format vector only: the fixture's key is a test key, whose private key is derived
/// from a fixed phrase in the test signer's source. Mycelia's production key is another.
#[test]
fn mycelias_test_signer_is_this_format() {
    let a = Attestation::verify(&raw("mycelia_btcusd_2.json")).unwrap();
    assert_eq!((a.feed.as_str(), a.value, a.time), (FEED, 6_907_579, 1_794_554_294));
    assert!(a.is_public());
}

#[test]
fn a_changed_field_is_refused() {
    let edits: [fn(&mut RawAttestation); 5] = [
        |r| r.value = "8423151".into(),
        |r| r.time += 1,
        |r| r.feed = "BTC/USD:8".into(),
        |r| r.info = "00".repeat(32),
        |r| r.nonce = "01".repeat(32),
    ];
    for edit in edits {
        let mut r = raw("attestation_vector1.json");
        edit(&mut r);
        assert!(Attestation::verify(&r).is_err(), "{r:?}");
    }
    let mut r = raw("attestation_vector1.json");
    r.feed = "BTC USD".into();
    assert!(format!("{:#}", Attestation::verify(&r).unwrap_err()).contains("printable"));
}

#[test]
fn the_certificate_vectors_verify() {
    let (c1, c2, c3) = (cert("cert_c1_root_oracle.json"), cert("cert_c2_root_delegate.json"), cert("cert_c3_delegate_oracle.json"));
    assert_eq!(hex::encode(c1.digest().unwrap()), "c7a39249bbbcde64e62d1e35f61c6329e2458f144647d446f54fffca75638ff5");
    assert_eq!(hex::encode(c2.digest().unwrap()), "abdc71045e6078d6abd01ddb31ec35e329c2977056d2031bdc0b2c6ca65321d3");
    assert_eq!(c3.digest().unwrap(), c1.digest().unwrap(), "C3 has C1's fields; only the signer differs");
    c1.verify(&key(ROOT)).unwrap();
    c2.verify(&key(ROOT)).unwrap();
    c3.verify(&key(DELEGATE)).unwrap();
    // A signature commits to its signer: C3 doesn't verify under the root, nor C1 under the delegate.
    assert!(c3.verify(&key(ROOT)).is_err());
    assert!(c1.verify(&key(DELEGATE)).is_err());
}

#[test]
fn chains_of_one_and_two_certify_the_oracle() {
    let att = Attestation::verify(&raw("attestation_vector1.json")).unwrap();
    let (root, oracle) = (key(ROOT), key(ORACLE));

    let direct = CertStore::from_certs(vec![cert("cert_c1_root_oracle.json")]);
    assert!(matches!(direct.chain(&root, &oracle, FEED, att.time), Some(Chain::One(_))));

    let delegated = CertStore::from_certs(vec![cert("cert_c2_root_delegate.json"), cert("cert_c3_delegate_oracle.json")]);
    let chain = delegated.chain(&root, &oracle, FEED, att.time).expect("root, delegate, oracle");
    assert!(matches!(chain, Chain::Two(..)));
    assert_eq!(delegated.newest_expiry(&root, FEED), Some(1_794_700_799), "the oracle's certificate ends first");

    // The vectors' failures.
    let c1_as_link = CertStore::from_certs(vec![cert("cert_c1_root_oracle.json"), cert("cert_c3_delegate_oracle.json")]);
    assert!(c1_as_link.chain(&root, &key(DELEGATE), FEED, att.time).is_none(), "C1 used as a link");
    let c2_as_last = CertStore::from_certs(vec![cert("cert_c2_root_delegate.json")]);
    assert!(c2_as_last.chain(&root, &key(DELEGATE), FEED, att.time).is_none(), "C2 used as the last certificate");
    assert!(delegated.chain(&root, &oracle, FEED, 1_794_700_800).is_none(), "a time after valid_until");
    assert!(direct.chain(&root, &oracle, "ETH/USD:2", att.time).is_none(), "another feed");
    assert!(direct.chain(&key(DELEGATE), &oracle, FEED, att.time).is_none(), "another root");
}

#[test]
fn witnesses_for_the_covenant() {
    let att = Attestation::verify(&raw("attestation_vector1.json")).unwrap();
    let store = CertStore::from_certs(vec![cert("cert_c2_root_delegate.json"), cert("cert_c3_delegate_oracle.json")]);
    let chain = store.chain(&key(ROOT), &key(ORACLE), FEED, att.time).unwrap();
    let w = attestation_params("", &att, &chain).unwrap();
    assert_eq!(
        w["ATTESTATION"],
        "(8423150, 1792742400, 0xd3054da764b18575cdfbc6b803969696980823ea30c9395a775802b670e1246d, \
         0x913d23edb2648167f9ab19e934ca8751c4e59aa77c6ac875c71ed4d66ee7a614bec8e74a9c9fc8959e7f497844b814fb823834560e8a97b19669bba864766adf)"
    );
    let feed_id = "4254432f5553443a320000000000000000000000000000000000000000000000";
    assert!(w["CHAIN"].starts_with(&format!("Right(((0x{DELEGATE}, 0x{}, 1767225600, 1798761599, 0x93bab3", "00".repeat(32))), "{}", w["CHAIN"]);
    assert!(w["CHAIN"].contains(&format!("(0x{ORACLE}, 0x{feed_id}, 1792108800, 1794700799, 0xe03ad8")), "{}", w["CHAIN"]);
    assert_eq!(attestation_params("P", &att, &chain).unwrap().keys().collect::<Vec<_>>(), ["P_ATTESTATION", "P_CHAIN"]);

    // A nonce ties an attestation to one use, which the standard check doesn't take.
    let tied = Attestation::verify(&raw("attestation_vector2.json")).unwrap();
    assert!(attestation_params("", &tied, &chain).is_err());
}

/// One certificate file can hold a whole chain: the delegate's certificate and the oracle's.
#[test]
fn a_certificate_file_may_hold_a_chain() {
    let dir = tempfile::tempdir().unwrap();
    let chain = serde_json::json!([cert("cert_c2_root_delegate.json"), cert("cert_c3_delegate_oracle.json")]);
    let (both, one) = (dir.path().join("chain.json"), dir.path().join("one.json"));
    std::fs::write(&both, chain.to_string()).unwrap();
    std::fs::write(&one, serde_json::to_string(&cert("cert_c1_root_oracle.json")).unwrap()).unwrap();
    let store = CertStore::new(vec![both, one]);
    assert!(store.load_errors().is_empty());
    assert_eq!(store.certs().count(), 3);
    let att = Attestation::verify(&raw("attestation_vector1.json")).unwrap();
    let delegated = CertStore::new(vec![dir.path().join("chain.json")]);
    assert!(matches!(delegated.chain(&key(ROOT), &key(ORACLE), FEED, att.time), Some(Chain::Two(..))));
}
