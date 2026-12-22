// Single public positive case from each C2SP/Wycheproof suite, see README.md.
use ml_dsa::{MlDsa65, Signature, Verifier, VerifyingKey};
use ml_kem::{kem::TryKeyInit, ml_kem_768::EncapsulationKey};
use serde_json::Value;
use subtle::ConstantTimeEq;
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
#[test]
fn published_mldsa65_tc1() {
    let v: Value = serde_json::from_str(include_str!("vectors/mldsa_65_verify.sample")).unwrap();
    let t = &v["t"];
    assert_eq!(t["tcId"], 1);
    let pk = VerifyingKey::<MlDsa65>::decode(
        &bytes(&v["g"]["publicKey"]).as_slice().try_into().unwrap(),
    );
    let sig = Signature::try_from(bytes(&t["sig"]).as_slice()).unwrap();
    let mut m = bytes(&t["msg"]);
    pk.verify(&m, &sig).unwrap();
    m.push(1);
    assert!(pk.verify(&m, &sig).is_err());
}
#[test]
fn published_mlkem768_tc14() {
    let v: Value = serde_json::from_str(include_str!("vectors/mlkem_768_encaps.sample")).unwrap();
    let t = &v["t"];
    assert_eq!(t["tcId"], 14);
    let pk = EncapsulationKey::new_from_slice(&bytes(&t["ek"])).unwrap();
    let (ct, k) = pk.encapsulate_deterministic(&bytes(&t["m"]).as_slice().try_into().unwrap());
    assert!(bool::from(ct.as_slice().ct_eq(&bytes(&t["c"]))));
    assert!(bool::from(k.as_slice().ct_eq(&bytes(&t["K"]))));
}
