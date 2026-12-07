// Copyright 2026 Streamplace. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

use asn1_rs::FromDer;
use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey,
};
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::crypto::raw_signature::{
    oids::*, RawSignatureValidationError, RawSignatureValidator, SigningAlg,
};

pub(crate) struct MlDsaValidator(pub(crate) SigningAlg);

fn verify<P: MlDsaParams>(
    sig: &[u8],
    data: &[u8],
    public_key: &[u8],
) -> Result<(), RawSignatureValidationError> {
    let encoded = <&EncodedVerifyingKey<P>>::try_from(public_key)
        .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
    let key = VerifyingKey::<P>::decode(encoded);
    let signature =
        Signature::<P>::try_from(sig).map_err(|_| RawSignatureValidationError::InvalidSignature)?;
    if key.verify_with_context(data, &[], &signature) {
        Ok(())
    } else {
        Err(RawSignatureValidationError::SignatureMismatch)
    }
}

impl RawSignatureValidator for MlDsaValidator {
    fn validate(
        &self,
        sig: &[u8],
        data: &[u8],
        public_key: &[u8],
    ) -> Result<(), RawSignatureValidationError> {
        let (oid, key_len) = match self.0 {
            SigningAlg::MlDsa44 => (ML_DSA_44_OID, 1312),
            SigningAlg::MlDsa65 => (ML_DSA_65_OID, 1952),
            SigningAlg::MlDsa87 => (ML_DSA_87_OID, 2592),
            _ => return Err(RawSignatureValidationError::UnsupportedAlgorithm),
        };
        // COSE and certificate trust pass full SPKI DER; raw callers may pass FIPS 204 bytes.
        let spki;
        let public_key = if public_key.len() == key_len {
            public_key
        } else {
            let (remaining, parsed) = SubjectPublicKeyInfo::from_der(public_key)
                .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
            spki = parsed;
            if !remaining.is_empty()
                || spki.algorithm.algorithm != oid
                || spki.algorithm.parameters.is_some()
                || spki.subject_public_key.unused_bits != 0
            {
                return Err(RawSignatureValidationError::InvalidPublicKey);
            }
            spki.subject_public_key.data.as_ref()
        };
        match self.0 {
            SigningAlg::MlDsa44 => verify::<MlDsa44>(sig, data, public_key),
            SigningAlg::MlDsa65 => verify::<MlDsa65>(sig, data, public_key),
            SigningAlg::MlDsa87 => verify::<MlDsa87>(sig, data, public_key),
            _ => Err(RawSignatureValidationError::UnsupportedAlgorithm),
        }
    }
}
