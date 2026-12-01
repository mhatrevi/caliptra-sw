/*++

Licensed under the Apache-2.0 license.

File Name:

    fmc_alis_csr.rs

Abstract:

    FMC Alias CSR Certificate Signing Request related code.

--*/

// Note: All the necessary code is auto generated
include! {"../build/fmc_alias_tbs_ml_dsa_87.rs"}

#[cfg(all(test, target_family = "unix"))]
mod tests {
    use openssl::pkey_ctx::PkeyCtx;
    use openssl::pkey_ml_dsa::Variant;
    use openssl::signature::Signature;
    use openssl::x509::X509Req;

    use x509_parser::cri_attributes::ParsedCriAttribute;
    use x509_parser::extensions::ParsedExtension;
    use x509_parser::oid_registry::asn1_rs::oid;
    use x509_parser::prelude::{FromDer, X509CertificationRequest};

    use super::*;
    use crate::test_util::tests::*;

    const TEST_UEID: &[u8] = &[0xAB; FmcAliasTbsMlDsa87::UEID_LEN];
    const TEST_OWNER_INFO_HASH: &[u8] =
        &[0xCDu8; FmcAliasTbsMlDsa87Params::TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN];
    const TEST_VENDOR_INFO_HASH: &[u8] =
        &[0xEFu8; FmcAliasTbsMlDsa87Params::TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN];
    const TEST_FMC_HASH: &[u8] = &[0x89u8; FmcAliasTbsMlDsa87Params::TCB_INFO_FMC_TCI_LEN];
    const TEST_TCB_INFO_FW_SVN: &[u8] = &[0xB7];
    const TEST_PCR_SIGNING_KEY_DIGEST: &[u8; 48] = &[0xA5; 48];

    fn make_test_csr(subject_key: &MlDsa87AsymKey) -> FmcAliasTbsMlDsa87 {
        let params = FmcAliasTbsMlDsa87Params {
            public_key: &subject_key.pub_key().try_into().unwrap(),
            subject_sn: &subject_key
                .hex_str()
                .into_bytes()
                .as_slice()
                .try_into()
                .unwrap(),
            ueid: &TEST_UEID.try_into().unwrap(),
            tcb_info_owner_device_info_hash: &TEST_OWNER_INFO_HASH.try_into().unwrap(),
            tcb_info_vendor_device_info_hash: &TEST_VENDOR_INFO_HASH.try_into().unwrap(),
            tcb_info_fmc_tci: &TEST_FMC_HASH.try_into().unwrap(),
            tcb_info_fw_svn: &TEST_TCB_INFO_FW_SVN.try_into().unwrap(),
            pcr_signing_key_digest: TEST_PCR_SIGNING_KEY_DIGEST,
        };

        FmcAliasTbsMlDsa87::new(&params)
    }

    #[test]
    fn test_csr_signing() {
        let key = MlDsa87AsymKey::default();
        let mldsa_key = key.priv_key();
        let csr = make_test_csr(&key);

        let sig = csr
            .sign(|b| {
                let mut signature = vec![];
                let mut ctx = PkeyCtx::new(mldsa_key)?;
                let mut algo = Signature::for_ml_dsa(Variant::MlDsa87)?;
                ctx.sign_message_init(&mut algo)?;
                ctx.sign_to_vec(b, &mut signature)?;
                Ok::<Vec<u8>, openssl::error::ErrorStack>(signature)
            })
            .unwrap();

        assert_ne!(csr.tbs(), FmcAliasTbsMlDsa87::TBS_TEMPLATE);
        assert_eq!(
            &csr.tbs()[FmcAliasTbsMlDsa87::PUBLIC_KEY_OFFSET
                ..FmcAliasTbsMlDsa87::PUBLIC_KEY_OFFSET + FmcAliasTbsMlDsa87::PUBLIC_KEY_LEN],
            key.pub_key(),
        );
        assert_eq!(
            &csr.tbs()[FmcAliasTbsMlDsa87::SUBJECT_SN_OFFSET
                ..FmcAliasTbsMlDsa87::SUBJECT_SN_OFFSET + FmcAliasTbsMlDsa87::SUBJECT_SN_LEN],
            key.hex_str().into_bytes(),
        );
        assert_eq!(
            &csr.tbs()[FmcAliasTbsMlDsa87::UEID_OFFSET
                ..FmcAliasTbsMlDsa87::UEID_OFFSET + FmcAliasTbsMlDsa87::UEID_LEN],
            TEST_UEID,
        );
        assert_eq!(
            &csr.tbs()[FmcAliasTbsMlDsa87::TCB_INFO_OWNER_DEVICE_INFO_HASH_OFFSET
                ..FmcAliasTbsMlDsa87::TCB_INFO_OWNER_DEVICE_INFO_HASH_OFFSET
                    + FmcAliasTbsMlDsa87::TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN],
            TEST_OWNER_INFO_HASH,
        );
        assert_eq!(
            &csr.tbs()[FmcAliasTbsMlDsa87::TCB_INFO_VENDOR_DEVICE_INFO_HASH_OFFSET
                ..FmcAliasTbsMlDsa87::TCB_INFO_VENDOR_DEVICE_INFO_HASH_OFFSET
                    + FmcAliasTbsMlDsa87::TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN],
            TEST_VENDOR_INFO_HASH,
        );
        assert_eq!(
            &csr.tbs()[FmcAliasTbsMlDsa87::TCB_INFO_FMC_TCI_OFFSET
                ..FmcAliasTbsMlDsa87::TCB_INFO_FMC_TCI_OFFSET
                    + FmcAliasTbsMlDsa87::TCB_INFO_FMC_TCI_LEN],
            TEST_FMC_HASH,
        );
        assert_eq!(
            &csr.tbs()[FmcAliasTbsMlDsa87::TCB_INFO_FW_SVN_OFFSET
                ..FmcAliasTbsMlDsa87::TCB_INFO_FW_SVN_OFFSET
                    + FmcAliasTbsMlDsa87::TCB_INFO_FW_SVN_LEN],
            TEST_TCB_INFO_FW_SVN,
        );

        let mldsa_sig = crate::MlDsa87Signature {
            sig: sig.try_into().unwrap(),
        };

        let builder = crate::MlDsa87CsrBuilder::new(csr.tbs(), &mldsa_sig).unwrap();
        let mut buf = vec![0u8; builder.len()];
        builder.build(&mut buf).unwrap();

        let req: X509Req = X509Req::from_der(&buf).unwrap();
        assert!(req.verify(&req.public_key().unwrap()).unwrap());
        assert!(req.verify(key.priv_key()).unwrap());
    }

    #[test]
    fn test_csr_fits_buffer() {
        let csr = make_test_csr(&MlDsa87AsymKey::default());
        let signature = crate::MlDsa87Signature { sig: [0; 4627] };
        let builder = crate::MlDsa87CsrBuilder::new(csr.tbs(), &signature).unwrap();
        let mut buffer = [0; 8192];
        assert_eq!(builder.build(&mut buffer), Some(builder.len()));
    }

    #[test]
    fn test_extensions() {
        let key = MlDsa87AsymKey::default();
        let mldsa_key = key.priv_key();
        let csr = make_test_csr(&key);

        let sig = csr
            .sign(|b| {
                let mut signature = vec![];
                let mut ctx = PkeyCtx::new(mldsa_key)?;
                let mut algo = Signature::for_ml_dsa(Variant::MlDsa87)?;
                ctx.sign_message_init(&mut algo)?;
                ctx.sign_to_vec(b, &mut signature)?;
                Ok::<Vec<u8>, openssl::error::ErrorStack>(signature)
            })
            .unwrap();

        let mldsa_sig = crate::MlDsa87Signature {
            sig: sig.try_into().unwrap(),
        };

        let builder = crate::MlDsa87CsrBuilder::new(csr.tbs(), &mldsa_sig).unwrap();
        let mut buf = vec![0u8; builder.len()];
        builder.build(&mut buf).unwrap();

        let (_, parsed_csr) = X509CertificationRequest::from_der(&buf).unwrap();

        let requested_extensions = parsed_csr
            .certification_request_info
            .iter_attributes()
            .find_map(|attr| {
                if let ParsedCriAttribute::ExtensionRequest(requested) = attr.parsed_attribute() {
                    Some(&requested.extensions)
                } else {
                    None
                }
            })
            .unwrap();

        // BasicConstraints
        let bc_ext = requested_extensions
            .iter()
            .find(|ext| matches!(ext.parsed_extension(), ParsedExtension::BasicConstraints(_)))
            .unwrap();
        let ParsedExtension::BasicConstraints(bc) = bc_ext.parsed_extension() else {
            panic!("Extension is not BasicConstraints");
        };

        assert!(bc_ext.critical);
        assert!(bc.ca);

        // KeyUsage
        let ku_ext = requested_extensions
            .iter()
            .find(|ext| matches!(ext.parsed_extension(), ParsedExtension::KeyUsage(_)))
            .unwrap();

        assert!(ku_ext.critical);

        // UEID
        let ueid_ext = requested_extensions
            .iter()
            .find(|ext| {
                if let ParsedExtension::UnsupportedExtension { oid } = ext.parsed_extension() {
                    oid == &oid!(2.23.133 .5 .4 .4)
                } else {
                    false
                }
            })
            .unwrap();
        assert!(!ueid_ext.critical);

        // TCB info
        let multi_tcb_info = requested_extensions
            .iter()
            .find(|ext| {
                if let ParsedExtension::UnsupportedExtension { oid } = ext.parsed_extension() {
                    oid == &oid!(2.23.133 .5 .4 .5)
                } else {
                    false
                }
            })
            .unwrap();
        assert!(!multi_tcb_info.critical);

        let binding_oid = oid!(1.3.6 .1 .4 .1 .42623 .2 .2);
        let bindings: Vec<_> = requested_extensions
            .iter()
            .filter(|ext| ext.oid == binding_oid)
            .collect();
        assert_eq!(bindings.len(), 1);
        assert!(!bindings[0].critical);
        assert_eq!(bindings[0].value.len(), 50);
        assert_eq!(&bindings[0].value[..2], &[0x04, 0x30]);
        assert_eq!(&bindings[0].value[2..], TEST_PCR_SIGNING_KEY_DIGEST);
    }
}
