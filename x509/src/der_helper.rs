/*++

Licensed under the Apache-2.0 license.

File Name:

    der_helper.rs

Abstract:

    Helpers for DER encoding and PCR key-binding extraction

--*/

/// DER Integer Tag
const DER_INTEGER_TAG: u8 = 0x02;

#[inline(never)]
fn trim_leading_zeros(val: &[u8]) -> &[u8] {
    // Count the leading zeros
    for i in 0..val.len() {
        if val[i] != 0 {
            return &val[i..];
        }
    }
    // If everything is 0, then we need len 1, and 0 as value
    &val[0..1] // single 0
}

#[inline(never)]
fn encode_length(val: &[u8]) -> usize {
    for i in 0..val.len() {
        if val[i] != 0 {
            return val.len() - i + (val[i] >> 7) as usize;
        }
    }
    1
}

/// Compute len of DER encoding of an unsigned integer
#[inline(never)]
pub fn der_uint_len(val: &[u8]) -> usize {
    let encode_length = encode_length(val);

    let len_field_size = match encode_length {
        0..=127 => 1,
        128.. => trim_leading_zeros(&encode_length.to_be_bytes()).len(),
    };

    // Tag + len + int
    1 + len_field_size + encode_length
}

/// Encode a DER length
#[inline(never)]
pub fn der_encode_len(len: usize, buf: &mut [u8]) -> Option<usize> {
    match len {
        1..=127 => {
            *buf.get_mut(0)? = len as u8;
            Some(1)
        }
        128.. => {
            let encode_len_be_bytes = len.to_be_bytes();
            let len_in_be_bytes = trim_leading_zeros(&encode_len_be_bytes);
            let len = len_in_be_bytes.len();
            *buf.get_mut(0)? = 0x80 | (len as u8);
            buf.get_mut(1..)?
                .get_mut(..len)?
                .copy_from_slice(len_in_be_bytes);
            Some(len + 1)
        }
        _ => None?,
    }
}

/// DER Encode unsigned integer
#[inline(never)]
pub fn der_encode_uint(val: &[u8], buf: &mut [u8]) -> Option<usize> {
    let mut pos = 0;

    *buf.get_mut(pos)? = DER_INTEGER_TAG;
    pos += 1;

    let sub_val = trim_leading_zeros(val);
    let encode_len = encode_length(val);

    pos += der_encode_len(encode_len, buf.get_mut(pos..)?)?;

    if *sub_val.first()? > 127 {
        *buf.get_mut(pos)? = 0;
        pos += 1;
    }

    buf.get_mut(pos..)?
        .get_mut(..sub_val.len())?
        .copy_from_slice(sub_val);
    pos += sub_val.len();

    Some(pos)
}

fn read_der<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&actual_tag, rest) = (*input).split_first()?;
    if actual_tag != tag {
        return None;
    }
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > core::mem::size_of::<usize>() {
            return None;
        }
        let (encoded_len, rest) = rest.split_at_checked(count)?;
        if encoded_len.first() == Some(&0) {
            return None;
        }
        let mut len = 0usize;
        for byte in encoded_len {
            len = len.checked_mul(256)?.checked_add(usize::from(*byte))?;
        }
        if len < 0x80 {
            return None;
        }
        (len, rest)
    };
    let (value, rest) = rest.split_at_checked(len)?;
    *input = rest;
    Some(value)
}

/// Read a unique, non-critical 48-byte PCR binding from an X.509 v3 TBS.
/// `oid` contains DER OID value bytes. This does not verify the certificate signature.
pub fn pcr_signing_key_digest_from_tbs<'a>(tbs: &'a [u8], oid: &[u8]) -> Option<&'a [u8; 48]> {
    let mut encoded = tbs;
    let mut tbs = read_der(&mut encoded, 0x30)?;
    if !encoded.is_empty() || read_der(&mut tbs, 0xa0)? != [0x02, 0x01, 0x02] {
        return None;
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    for tag in [0x02, 0x30, 0x30, 0x30, 0x30, 0x30] {
        read_der(&mut tbs, tag)?;
    }
    for tag in [0x81, 0x82] {
        if tbs.first() == Some(&tag) {
            read_der(&mut tbs, tag)?;
        }
    }
    let mut wrapper = read_der(&mut tbs, 0xa3)?;
    let mut extensions = read_der(&mut wrapper, 0x30)?;
    if !tbs.is_empty() || !wrapper.is_empty() {
        return None;
    }

    let mut result = None;
    while !extensions.is_empty() {
        let mut extension = read_der(&mut extensions, 0x30)?;
        let extension_oid = read_der(&mut extension, 0x06)?;
        if extension_oid.is_empty() {
            return None;
        }
        let critical = if extension.first() == Some(&0x01) {
            // DER omits the default FALSE value and encodes TRUE as 0xff.
            if read_der(&mut extension, 0x01)? != [0xff] {
                return None;
            }
            true
        } else {
            false
        };
        let mut value = read_der(&mut extension, 0x04)?;
        if !extension.is_empty() {
            return None;
        }
        if extension_oid == oid {
            if critical || result.is_some() {
                return None;
            }
            let digest = read_der(&mut value, 0x04)?;
            if !value.is_empty() {
                return None;
            }
            result = Some(digest.try_into().ok()?);
        }
    }
    result
}

#[cfg(all(test, target_family = "unix"))]
mod tests {
    use super::*;

    const OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xcc, 0x7f, 0x02, 0x01];
    const DIGEST: [u8; 48] = [0xa5; 48];

    fn der(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut result = vec![tag];
        if value.is_empty() {
            result.push(0);
        } else {
            let mut len = [0; 9];
            let count = der_encode_len(value.len(), &mut len).unwrap();
            result.extend_from_slice(&len[..count]);
        }
        result.extend_from_slice(value);
        result
    }

    fn extension(oid: &[u8], critical: Option<u8>, value: &[u8]) -> Vec<u8> {
        let mut body = der(0x06, oid);
        if let Some(critical) = critical {
            body.extend(der(0x01, &[critical]));
        }
        body.extend(der(0x04, value));
        der(0x30, &body)
    }

    fn tbs(extensions: &[Vec<u8>], unique_ids: bool) -> Vec<u8> {
        let mut body = der(0xa0, &[0x02, 0x01, 0x02]);
        body.extend(der(0x02, &[1]));
        for _ in 0..5 {
            body.extend(der(0x30, &[]));
        }
        if unique_ids {
            body.extend(der(0x81, &[0]));
            body.extend(der(0x82, &[0]));
        }
        body.extend(der(0xa3, &der(0x30, &extensions.concat())));
        der(0x30, &body)
    }

    #[test]
    fn test_pcr_digest_from_tbs() {
        let binding = extension(OID, None, &der(0x04, &DIGEST));
        for unique_ids in [false, true] {
            for other_len in [0, 128, 256] {
                let other = extension(&[0x2a, 0x03], Some(0xff), &vec![0; other_len]);
                let encoded = tbs(&[other.clone(), binding.clone(), other], unique_ids);
                assert_eq!(
                    pcr_signing_key_digest_from_tbs(&encoded, OID),
                    Some(&DIGEST)
                );
            }
        }
    }

    #[test]
    fn test_pcr_digest_rejects_missing_or_duplicate_extension() {
        let binding = extension(OID, None, &der(0x04, &DIGEST));
        let decoy = extension(&[0x2a, 0x03], None, &binding);
        for encoded in [
            tbs(&[], false),
            tbs(&[decoy], false),
            tbs(&[binding.clone(), binding], false),
        ] {
            assert_eq!(pcr_signing_key_digest_from_tbs(&encoded, OID), None);
        }
    }

    #[test]
    fn test_pcr_digest_rejects_invalid_binding() {
        for binding in [
            extension(OID, Some(0xff), &der(0x04, &DIGEST)),
            extension(OID, Some(0), &der(0x04, &DIGEST)),
            extension(OID, Some(1), &der(0x04, &DIGEST)),
            extension(OID, None, &der(0x04, &[0; 47])),
            extension(OID, None, &der(0x04, &[0; 49])),
            extension(OID, None, &der(0x03, &DIGEST)),
            extension(OID, None, &[der(0x04, &DIGEST), vec![0]].concat()),
            extension(OID, None, &DIGEST),
        ] {
            assert_eq!(
                pcr_signing_key_digest_from_tbs(&tbs(&[binding], false), OID),
                None
            );
        }
    }

    #[test]
    fn test_pcr_digest_rejects_truncated_or_trailing_der() {
        let binding = extension(OID, None, &der(0x04, &DIGEST));
        let encoded = tbs(core::slice::from_ref(&binding), false);
        for len in 0..encoded.len() {
            assert_eq!(pcr_signing_key_digest_from_tbs(&encoded[..len], OID), None);
        }
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(pcr_signing_key_digest_from_tbs(&trailing, OID), None);
        let malformed_after_binding = tbs(&[binding, vec![0x30, 0x01]], false);
        assert_eq!(
            pcr_signing_key_digest_from_tbs(&malformed_after_binding, OID),
            None
        );
    }

    #[test]
    fn test_read_der_rejects_invalid_lengths() {
        for encoded in [
            &[][..],
            &[0x30][..],
            &[0x30, 0x80, 0, 0][..],
            &[0x30, 0x81][..],
            &[0x30, 0x81, 0x01, 0][..],
            &[0x30, 0x82, 0, 0x80][..],
            &[0x30, 0x89][..],
            &[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
        ] {
            let mut input = encoded;
            assert_eq!(read_der(&mut input, 0x30), None);
        }
    }
}
