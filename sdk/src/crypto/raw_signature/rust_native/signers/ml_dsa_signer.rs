// Copyright 2026 Streamplace. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

use der::{asn1::OctetStringRef, Decode, Reader, SliceReader, Tag, TagMode, TagNumber};
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signer, SigningKey};
use x509_parser::{parse_x509_certificate, pem::Pem};
use zeroize::Zeroizing;

use crate::crypto::{
    raw_signature::{oids::*, RawSigner, RawSignerError, SigningAlg},
    time_stamp::TimeStampProvider,
};

enum Key {
    Dsa44(Box<SigningKey<MlDsa44>>),
    Dsa65(Box<SigningKey<MlDsa65>>),
    Dsa87(Box<SigningKey<MlDsa87>>),
}

impl Key {
    fn matches_public_key(&self, public_key: &[u8]) -> bool {
        fn matches<P: MlDsaParams>(key: &SigningKey<P>, public_key: &[u8]) -> bool {
            key.as_ref().encode().as_slice() == public_key
        }
        match self {
            Self::Dsa44(key) => matches(key, public_key),
            Self::Dsa65(key) => matches(key, public_key),
            Self::Dsa87(key) => matches(key, public_key),
        }
    }
}

pub(crate) struct MlDsaSigner {
    key: Key,
    alg: SigningAlg,
    cert_chain: Vec<Vec<u8>>,
    reserve_size: usize,
    time_stamp_service_url: Option<String>,
}

fn invalid(error: impl std::fmt::Display) -> RawSignerError {
    RawSignerError::InvalidSigningCredentials(error.to_string())
}

fn load_key<P: MlDsaParams>(private_key: &[u8]) -> Result<SigningKey<P>, RawSignerError> {
    let mut reader = SliceReader::new(private_key).map_err(invalid)?;
    let (seed, expanded) = match reader.peek_tag().map_err(invalid)? {
        Tag::ContextSpecific {
            constructed: false,
            number: TagNumber::N0,
        } => {
            let seed: OctetStringRef = reader
                .context_specific(TagNumber::N0, TagMode::Implicit)
                .map_err(invalid)?
                .ok_or_else(|| invalid("missing ML-DSA seed"))?;
            (seed, None)
        }
        Tag::Sequence => reader
            .sequence(|r| {
                Ok((
                    r.decode::<OctetStringRef>()?,
                    Some(r.decode::<OctetStringRef>()?),
                ))
            })
            .map_err(invalid)?,
        _ => return Err(invalid("expected ML-DSA seed or both private key")),
    };
    reader.finish(()).map_err(invalid)?;
    let seed = Zeroizing::new(ml_dsa::Seed::try_from(seed.as_bytes()).map_err(invalid)?);
    let key = SigningKey::<P>::from_seed(&seed);
    if let Some(expanded) = expanded {
        // RFC 9881's both form requires checking the redundant expanded key.
        #[allow(deprecated)]
        let expected_expanded = Zeroizing::new(key.expanded_key().to_expanded());
        if expanded.as_bytes() != expected_expanded.as_slice() {
            return Err(invalid("ML-DSA seed and expanded key do not match"));
        }
    }
    Ok(key)
}

impl MlDsaSigner {
    pub(crate) fn from_cert_chain_and_private_key(
        cert_chain: &[u8],
        private_key: &[u8],
        alg: SigningAlg,
        time_stamp_service_url: Option<String>,
    ) -> Result<Self, RawSignerError> {
        let (oid, signature_len) = match alg {
            SigningAlg::MlDsa44 => (ML_DSA_44_OID, 2420),
            SigningAlg::MlDsa65 => (ML_DSA_65_OID, 3309),
            SigningAlg::MlDsa87 => (ML_DSA_87_OID, 4627),
            _ => return Err(invalid("not an ML-DSA algorithm")),
        };
        let pem = pem::parse(private_key).map_err(invalid)?;
        if pem.tag() != "PRIVATE KEY" {
            return Err(invalid("expected PKCS#8 PRIVATE KEY"));
        }
        let private_key_der = Zeroizing::new(pem.into_contents());
        let info = pkcs8::PrivateKeyInfo::from_der(&private_key_der).map_err(invalid)?;
        if info.algorithm.oid.as_bytes() != oid.as_bytes() || info.algorithm.parameters.is_some() {
            return Err(invalid("ML-DSA private key algorithm does not match"));
        }
        let key = match alg {
            SigningAlg::MlDsa44 => Key::Dsa44(Box::new(load_key(info.private_key)?)),
            SigningAlg::MlDsa65 => Key::Dsa65(Box::new(load_key(info.private_key)?)),
            SigningAlg::MlDsa87 => Key::Dsa87(Box::new(load_key(info.private_key)?)),
            _ => return Err(invalid("not an ML-DSA algorithm")),
        };
        if info
            .public_key
            .is_some_and(|pk| !key.matches_public_key(pk))
        {
            return Err(invalid("ML-DSA PKCS#8 public key does not match"));
        }
        let cert_chain = Pem::iter_from_buffer(cert_chain)
            .map(|pem| {
                let pem = pem.map_err(invalid)?;
                if pem.label != "CERTIFICATE" {
                    return Err(invalid("expected CERTIFICATE"));
                }
                Ok(pem.contents)
            })
            .collect::<Result<Vec<_>, RawSignerError>>()?;
        let leaf = cert_chain
            .first()
            .ok_or_else(|| invalid("missing signing certificate"))?;
        let (remaining, cert) = parse_x509_certificate(leaf).map_err(invalid)?;
        let spki = cert.public_key();
        if !remaining.is_empty()
            || spki.algorithm.algorithm != oid
            || spki.algorithm.parameters.is_some()
            || spki.subject_public_key.unused_bits != 0
            || !key.matches_public_key(spki.subject_public_key.data.as_ref())
        {
            return Err(invalid(
                "ML-DSA signing certificate does not match private key",
            ));
        }
        let reserve_size = signature_len
            + cert_chain.iter().map(Vec::len).sum::<usize>()
            + 1024
            + if time_stamp_service_url.is_some() {
                10000
            } else {
                0
            };
        Ok(Self {
            key,
            alg,
            cert_chain,
            reserve_size,
            time_stamp_service_url,
        })
    }
}

impl RawSigner for MlDsaSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
        // RustCrypto's Signer uses deterministic, pure ML-DSA with empty context.
        match &self.key {
            Key::Dsa44(k) => k.try_sign(data).map(|sig| sig.encode().to_vec()),
            Key::Dsa65(k) => k.try_sign(data).map(|sig| sig.encode().to_vec()),
            Key::Dsa87(k) => k.try_sign(data).map(|sig| sig.encode().to_vec()),
        }
        .map_err(|err| RawSignerError::CryptoLibraryError(err.to_string()))
    }

    fn alg(&self) -> SigningAlg {
        self.alg
    }

    fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
        Ok(self.cert_chain.clone())
    }

    fn reserve_size(&self) -> usize {
        self.reserve_size
    }
}

impl TimeStampProvider for MlDsaSigner {
    fn time_stamp_service_url(&self) -> Option<String> {
        self.time_stamp_service_url.clone()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]

    use crate::crypto::raw_signature::{
        signer_from_cert_chain_and_private_key, validator_for_signing_alg, SigningAlg,
    };
    use x509_parser::{parse_x509_certificate, pem::Pem};

    type Fixture = (SigningAlg, &'static [u8], &'static [u8], &'static [u8]);

    fn fixtures() -> [Fixture; 3] {
        [
            (
                SigningAlg::MlDsa44,
                include_bytes!("../../../../../tests/fixtures/crypto/raw_signature/mldsa44.pub"),
                include_bytes!("../../../../../tests/fixtures/crypto/raw_signature/mldsa44.priv"),
                include_bytes!(
                    "../../../../../tests/fixtures/crypto/raw_signature/mldsa44-both.priv"
                ),
            ),
            (
                SigningAlg::MlDsa65,
                include_bytes!("../../../../../tests/fixtures/crypto/raw_signature/mldsa65.pub"),
                include_bytes!("../../../../../tests/fixtures/crypto/raw_signature/mldsa65.priv"),
                include_bytes!(
                    "../../../../../tests/fixtures/crypto/raw_signature/mldsa65-both.priv"
                ),
            ),
            (
                SigningAlg::MlDsa87,
                include_bytes!("../../../../../tests/fixtures/crypto/raw_signature/mldsa87.pub"),
                include_bytes!("../../../../../tests/fixtures/crypto/raw_signature/mldsa87.priv"),
                include_bytes!(
                    "../../../../../tests/fixtures/crypto/raw_signature/mldsa87-both.priv"
                ),
            ),
        ]
    }

    #[test]
    fn mldsa_round_trip_seed_and_both() {
        let data = b"ML-DSA claim signing";
        for (alg, certs, seed, both) in fixtures() {
            let leaf = Pem::iter_from_buffer(certs).next().unwrap().unwrap();
            let (_, cert) = parse_x509_certificate(&leaf.contents).unwrap();
            let validator = validator_for_signing_alg(alg).unwrap();
            let signer = signer_from_cert_chain_and_private_key(certs, seed, alg, None).unwrap();
            let signature = signer.sign(data).unwrap();
            assert_eq!(signature, signer.sign(data).unwrap());
            let both_signer =
                signer_from_cert_chain_and_private_key(certs, both, alg, None).unwrap();
            assert_eq!(signature, both_signer.sign(data).unwrap());
            assert!(signature.len() < signer.reserve_size());
            validator
                .validate(&signature, data, cert.public_key().raw)
                .unwrap();
            validator
                .validate(&signature, data, &cert.public_key().subject_public_key.data)
                .unwrap();
            assert!(validator
                .validate(&signature, b"tampered claim", cert.public_key().raw)
                .is_err());
            let mut tampered = signature.clone();
            tampered[0] ^= 1;
            assert!(validator
                .validate(&tampered, data, cert.public_key().raw)
                .is_err());
            assert!(validator
                .validate(
                    &signature[..signature.len() - 1],
                    data,
                    cert.public_key().raw
                )
                .is_err());
            assert!(validator
                .validate(
                    &signature,
                    data,
                    &cert.public_key().subject_public_key.data[..100]
                )
                .is_err());
            for (other_alg, other_certs, _, _) in fixtures() {
                if alg != other_alg {
                    assert!(
                        signer_from_cert_chain_and_private_key(certs, seed, other_alg, None)
                            .is_err()
                    );
                    assert!(
                        signer_from_cert_chain_and_private_key(other_certs, seed, alg, None)
                            .is_err()
                    );
                    assert!(validator_for_signing_alg(other_alg)
                        .unwrap()
                        .validate(&signature, data, cert.public_key().raw)
                        .is_err());
                }
            }
        }
    }

    #[test]
    fn mldsa_cose_algorithms_and_certificate_trust() {
        use std::borrow::Cow;

        use coset::{iana::EnumI64, CoseSign1, RegisteredLabelWithPrivate, TaggedCborSerializable};

        use crate::{
            crypto::cose::{self, CertificateTrustPolicy, TimeStampStorage, Verifier},
            status_tracker::StatusTracker,
        };

        for ((alg, certs, seed, _), id) in fixtures().into_iter().zip([-48, -49, -50]) {
            let signer = signer_from_cert_chain_and_private_key(certs, seed, alg, None).unwrap();
            let data = b"COSE ML-DSA round trip";
            let encoded = cose::sign(
                signer.as_ref(),
                data,
                None,
                TimeStampStorage::V2_sigTst2_CTT,
            )
            .unwrap();
            let sign1 = CoseSign1::from_tagged_slice(&encoded).unwrap();
            assert_eq!(cose::signing_alg_from_sign1(&sign1).unwrap(), alg);
            match sign1.protected.header.alg.unwrap() {
                RegisteredLabelWithPrivate::Assigned(assigned) => assert_eq!(assigned.to_i64(), id),
                _ => panic!("expected registered ML-DSA algorithm"),
            }
            let mut trust = CertificateTrustPolicy::default();
            let root = pem::parse_many(certs).unwrap().pop().unwrap();
            trust
                .add_user_trust_anchors(pem::encode(&root).as_bytes())
                .unwrap();
            let verifier = Verifier::VerifyTrustPolicy(Cow::Owned(trust));
            assert!(
                verifier
                    .verify_signature(&encoded, data, &[], None, &mut StatusTracker::default(),)
                    .unwrap()
                    .validated
            );
            assert!(verifier
                .verify_signature(
                    &encoded,
                    b"tampered COSE payload",
                    &[],
                    None,
                    &mut StatusTracker::default(),
                )
                .is_err());
        }
    }

    #[test]
    #[cfg(feature = "file_io")]
    fn mldsa65_builder_reader() {
        use std::io::Cursor;

        use crate::{status_tracker::StatusTracker, store::Store, Builder, Reader};

        let (_, certs, key, _) = fixtures()[1];
        let signer =
            crate::create_signer::from_keys(certs, key, SigningAlg::MlDsa65, None).unwrap();
        let mut builder = Builder::from_json(
            r#"{
            "title": "ML-DSA-65 signed asset",
            "claim_generator_info": [{"name": "Streamplace ML-DSA test"}],
            "assertions": [{"label": "c2pa.actions", "data": {"actions": [{
                "action": "c2pa.created",
                "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"
            }]}}]
        }"#,
        )
        .unwrap();
        let mut source = Cursor::new(include_bytes!("../../../../../tests/fixtures/CA.jpg"));
        let mut dest = Cursor::new(Vec::new());
        let manifest_data = builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();
        dest.set_position(0);
        let verify_trust: bool =
            crate::settings::get_settings_value("verify.verify_trust").unwrap();
        crate::settings::set_settings_value("verify.verify_trust", false).unwrap();
        let reader = Reader::from_stream("image/jpeg", &mut dest);
        crate::settings::set_settings_value("verify.verify_trust", verify_trust).unwrap();
        let reader = reader.unwrap();
        assert_eq!(reader.validation_status(), None, "{}", reader.json());
        assert_eq!(
            reader.active_manifest().unwrap().title(),
            Some("ML-DSA-65 signed asset")
        );
        let store = Store::from_jumbf(&manifest_data, &mut StatusTracker::default()).unwrap();
        let signature = store.provenance_claim().unwrap().signature_val();
        println!(
            "ML-DSA-65 leaf DER: {} bytes; COSE_Sign1 claim signature: {} bytes",
            signer.certs().unwrap()[0].len(),
            signature.len()
        );
    }

    #[test]
    fn mldsa_rejects_inconsistent_and_malformed_keys() {
        use der::{asn1::AnyRef, Decode, Encode};
        use pkcs8::PrivateKeyInfo;
        use spki::SubjectPublicKeyInfoRef;

        for (alg, certs, seed, both) in fixtures() {
            let mut bad_seed = pem::parse(seed).unwrap().into_contents();
            *bad_seed.last_mut().unwrap() ^= 1;
            let bad_seed = pem::encode(&pem::Pem::new("PRIVATE KEY", bad_seed));
            assert!(
                signer_from_cert_chain_and_private_key(certs, bad_seed.as_bytes(), alg, None)
                    .is_err()
            );
            let mut bad_both = pem::parse(both).unwrap().into_contents();
            *bad_both.last_mut().unwrap() ^= 1;
            let bad_both = pem::encode(&pem::Pem::new("PRIVATE KEY", bad_both));
            assert!(
                signer_from_cert_chain_and_private_key(certs, bad_both.as_bytes(), alg, None)
                    .is_err()
            );
            let seed_der = pem::parse(seed).unwrap();
            let mut private_info = PrivateKeyInfo::from_der(seed_der.contents()).unwrap();
            private_info.algorithm.parameters = Some(AnyRef::NULL);
            let bad_parameters = pem::encode(&pem::Pem::new(
                "PRIVATE KEY",
                private_info.to_der().unwrap(),
            ));
            assert!(signer_from_cert_chain_and_private_key(
                certs,
                bad_parameters.as_bytes(),
                alg,
                None
            )
            .is_err());

            let signer = signer_from_cert_chain_and_private_key(certs, seed, alg, None).unwrap();
            let signature = signer.sign(b"test").unwrap();
            let validator = validator_for_signing_alg(alg).unwrap();
            let leaf = Pem::iter_from_buffer(certs).next().unwrap().unwrap();
            let (_, cert) = parse_x509_certificate(&leaf.contents).unwrap();
            let mut spki = SubjectPublicKeyInfoRef::from_der(cert.public_key().raw).unwrap();
            spki.algorithm.parameters = Some(AnyRef::NULL);
            assert!(validator
                .validate(&signature, b"test", &spki.to_der().unwrap())
                .is_err());
        }
    }

    #[test]
    fn mldsa_certificate_profile_rejects_parameters_and_wrong_key_size() {
        use crate::{
            crypto::cose::{check_end_entity_certificate_profile, CertificateTrustPolicy},
            status_tracker::StatusTracker,
        };

        for (_, certs, _, _) in fixtures() {
            let leaf = Pem::iter_from_buffer(certs).next().unwrap().unwrap();
            let cert: rasn_pkix::Certificate = rasn::der::decode(&leaf.contents).unwrap();
            let trust = CertificateTrustPolicy::default();
            check_end_entity_certificate_profile(
                &leaf.contents,
                &trust,
                &mut StatusTracker::default(),
                None,
            )
            .unwrap();

            let null = rasn::types::Any::new(vec![0x05, 0x00]);
            let mut signature_parameters = cert.clone();
            signature_parameters.signature_algorithm.parameters = Some(null.clone());
            signature_parameters.tbs_certificate.signature.parameters = Some(null.clone());
            let mut key_parameters = cert.clone();
            key_parameters
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .parameters = Some(null);
            let mut wrong_key_size = cert;
            let public_key = &mut wrong_key_size
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key;
            public_key.truncate(public_key.len() - 8);
            for invalid in [signature_parameters, key_parameters, wrong_key_size] {
                let mut log = StatusTracker::default();
                assert!(check_end_entity_certificate_profile(
                    &rasn::der::encode(&invalid).unwrap(),
                    &trust,
                    &mut log,
                    None,
                )
                .is_err());
                assert!(!log.logged_items().is_empty());
            }
        }
    }
}
