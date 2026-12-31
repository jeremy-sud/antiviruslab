//! Digital signature inspection (`PE` Authenticode / PKCS#7 X.509) and trusted publisher lookup.
//!
//! Parses PE `IMAGE_DIRECTORY_ENTRY_SECURITY` (`WIN_CERTIFICATE`) structures defensively
//! without panicking, extracts embedded DER X.509 certificates from PKCS#7 `SignedData`,
//! computes their `SHA-256` thumbprints, and checks them against [`TrustedSignerLookup`]
//! to reduce heuristic false positives on legitimately signed vendor executables.

use std::collections::HashMap;
use std::sync::Arc;

use der_parser::asn1_rs::{Any, Class, FromBer, Tag};
use serde::{Deserialize, Serialize};
use x509_parser::parse_x509_certificate;

use crate::error::EngineResult;
use crate::hashing::SinglePassAnalyzer;

/// Expected `WIN_CERTIFICATE.wCertificateType` for Authenticode PKCS#7 SignedData.
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

/// ASN.1 DER encoding of OID `1.2.840.113549.1.7.2` (`pkcs7-signedData`).
const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

/// Maximum number of X.509 certificates extracted from a single PKCS#7 blob (anti-DoS cap).
const MAX_CERTS_PER_SIGNATURE: usize = 16;

/// Summary of an X.509 certificate embedded inside an Authenticode PKCS#7 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateSummary {
    /// X.509 Subject distinguished name.
    pub subject: String,
    /// X.509 Issuer distinguished name.
    pub issuer: String,
    /// Lowercase hex `SHA-256` thumbprint of the raw DER-encoded X.509 certificate.
    pub sha256_thumbprint: String,
    /// Hexadecimal certificate serial number.
    pub serial_hex: String,
    /// `true` if `subject == issuer` (self-signed root or ad-hoc certificate).
    pub is_self_signed: bool,
}

/// Digital signature inspection report attached to a parsed executable [`crate::BinaryReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigitalSignatureInfo {
    /// `true` if the binary declares a non-empty digital signature container.
    pub present: bool,
    /// `true` if the container header, PKCS#7 SignedData envelope, and X.509 certificates parsed cleanly.
    pub structure_valid: bool,
    /// X.509 certificates extracted from the signature chain.
    pub certificates: Vec<CertificateSummary>,
    /// `true` if at least one extracted certificate thumbprint matches [`TrustedSignerLookup`].
    pub trusted_publisher: bool,
    /// Optional diagnostic detail when signature parsing failed or was anomalous.
    pub detail: Option<String>,
}

/// Thread-safe provider of trusted X.509 certificate `SHA-256` thumbprints.
///
/// Mirrors [`crate::HashReputationLookup`] so `av-core` remains pure/stateless while
/// `av-quarantine` (SQLite WAL) or caller configurations supply persistent trust lists.
pub trait TrustedSignerLookup: Send + Sync {
    /// Returns `true` if `cert_sha256_hex` (case-insensitive) belongs to an explicitly trusted publisher.
    ///
    /// Complexity: implementation-defined (typically $O(1)$ hash map or $O(\log N)$ SQLite index).
    fn is_trusted_thumbprint(&self, cert_sha256_hex: &str) -> EngineResult<bool>;
}

/// Default no-op trusted signer store that trusts no certificate thumbprints.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTrustedSigners;

impl TrustedSignerLookup for NoopTrustedSigners {
    fn is_trusted_thumbprint(&self, _cert_sha256_hex: &str) -> EngineResult<bool> {
        Ok(false)
    }
}

/// Pure in-memory trusted X.509 publisher certificate thumbprint registry.
#[derive(Debug, Default, Clone)]
pub struct InMemoryTrustedSigners {
    thumbprints: HashMap<String, String>,
}

impl InMemoryTrustedSigners {
    /// Creates an empty in-memory trusted signer store.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a trusted 64-char hex `SHA-256` X.509 certificate thumbprint with a publisher label.
    ///
    /// Complexity: amortized $O(1)$ time and space.
    pub fn trust_thumbprint(
        &mut self,
        sha256_hex: impl AsRef<str>,
        publisher_name: impl Into<String>,
    ) {
        self.thumbprints.insert(
            sha256_hex.as_ref().trim().to_ascii_lowercase(),
            publisher_name.into(),
        );
    }

    /// Returns the number of registered trusted certificate thumbprints.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn len(&self) -> usize {
        self.thumbprints.len()
    }

    /// Returns `true` if no trusted signers are registered.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn is_empty(&self) -> bool {
        self.thumbprints.is_empty()
    }
}

impl TrustedSignerLookup for InMemoryTrustedSigners {
    fn is_trusted_thumbprint(&self, cert_sha256_hex: &str) -> EngineResult<bool> {
        let key = cert_sha256_hex.trim().to_ascii_lowercase();
        Ok(self.thumbprints.contains_key(&key))
    }
}

impl<T: TrustedSignerLookup + ?Sized> TrustedSignerLookup for Arc<T> {
    fn is_trusted_thumbprint(&self, cert_sha256_hex: &str) -> EngineResult<bool> {
        (**self).is_trusted_thumbprint(cert_sha256_hex)
    }
}

/// Defensively inspects a PE `IMAGE_DIRECTORY_ENTRY_SECURITY` (`WIN_CERTIFICATE`) region.
///
/// Note: In the PE/COFF specification, `cert_table_offset` is a **raw file offset** (not an RVA).
/// Never panics on truncated, misaligned, or attacker-crafted DER/ASN.1 structures.
///
/// Complexity: $O(\text{cert\_table\_size})$ time and $O(C)$ space where $C \le 16$ certificates.
pub fn inspect_pe_authenticode(
    pe_bytes: &[u8],
    cert_table_offset: u32,
    cert_table_size: u32,
) -> DigitalSignatureInfo {
    if cert_table_offset == 0 && cert_table_size == 0 {
        return DigitalSignatureInfo {
            present: false,
            structure_valid: false,
            certificates: Vec::new(),
            trusted_publisher: false,
            detail: None,
        };
    }

    let start = match usize::try_from(cert_table_offset) {
        Ok(v) if v >= 0x40 => v,
        _ => {
            return invalid_sig(format!(
                "invalid PE certificate table file offset 0x{cert_table_offset:x}"
            ));
        }
    };
    let size = match usize::try_from(cert_table_size) {
        Ok(v) if v >= 8 => v,
        _ => {
            return invalid_sig(format!(
                "PE certificate table size ({cert_table_size}) is too small for WIN_CERTIFICATE"
            ));
        }
    };

    let Some(end) = start.checked_add(size) else {
        return invalid_sig("PE certificate table offset + size overflowed".to_string());
    };
    let Some(table_bytes) = pe_bytes.get(start..end) else {
        return invalid_sig(format!(
            "PE certificate table (offset=0x{start:x}, size={size}) exceeds file length ({})",
            pe_bytes.len()
        ));
    };

    let dw_length = u32::from_le_bytes([
        table_bytes[0],
        table_bytes[1],
        table_bytes[2],
        table_bytes[3],
    ]) as usize;
    let w_revision = u16::from_le_bytes([table_bytes[4], table_bytes[5]]);
    let w_cert_type = u16::from_le_bytes([table_bytes[6], table_bytes[7]]);

    if dw_length < 8 || dw_length > table_bytes.len() {
        return invalid_sig(format!(
            "WIN_CERTIFICATE dwLength ({dw_length}) out of bounds for table size ({})",
            table_bytes.len()
        ));
    }
    if w_revision != 0x0200 && w_revision != 0x0100 {
        return invalid_sig(format!(
            "unexpected WIN_CERTIFICATE revision 0x{w_revision:04x}"
        ));
    }
    if w_cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA {
        return invalid_sig(format!(
            "unsupported WIN_CERTIFICATE type 0x{w_cert_type:04x} (expected PKCS#7 SignedData 0x0002)"
        ));
    }

    let pkcs7_blob = &table_bytes[8..dw_length];
    match parse_pkcs7_certificates(pkcs7_blob) {
        Ok(certificates) if !certificates.is_empty() => DigitalSignatureInfo {
            present: true,
            structure_valid: true,
            certificates,
            trusted_publisher: false,
            detail: None,
        },
        Ok(_) => invalid_sig("PKCS#7 SignedData contains zero X.509 certificates".to_string()),
        Err(reason) => invalid_sig(reason),
    }
}

fn invalid_sig(reason: String) -> DigitalSignatureInfo {
    DigitalSignatureInfo {
        present: true,
        structure_valid: false,
        certificates: Vec::new(),
        trusted_publisher: false,
        detail: Some(reason),
    }
}

/// Parses an ASN.1 BER/DER PKCS#7 `ContentInfo` (`SignedData`) envelope and extracts
/// X.509 v3 certificates from the `[0] IMPLICIT certificates` set.
fn parse_pkcs7_certificates(blob: &[u8]) -> Result<Vec<CertificateSummary>, String> {
    let (_, content_info) =
        Any::from_ber(blob).map_err(|err| format!("invalid PKCS#7 ASN.1 outer TLV: {err}"))?;
    if content_info.header.class() != Class::Universal || content_info.header.tag() != Tag::Sequence
    {
        return Err("PKCS#7 ContentInfo is not an ASN.1 SEQUENCE".to_string());
    }

    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let (rem, oid_obj) = Any::from_ber(content_info.data)
        .map_err(|err| format!("missing PKCS#7 contentType OID: {err}"))?;
    if oid_obj.header.tag() != Tag::Oid || oid_obj.data != OID_PKCS7_SIGNED_DATA {
        return Err("PKCS#7 contentType OID is not signedData (1.2.840.113549.1.7.2)".to_string());
    }

    let (_, explicit_content) = Any::from_ber(rem)
        .map_err(|err| format!("missing PKCS#7 SignedData [0] content: {err}"))?;
    if explicit_content.header.class() != Class::ContextSpecific
        || explicit_content.header.tag().0 != 0
    {
        return Err("PKCS#7 SignedData content missing [0] EXPLICIT tag".to_string());
    }

    let (_, signed_data) = Any::from_ber(explicit_content.data)
        .map_err(|err| format!("invalid PKCS#7 SignedData SEQUENCE: {err}"))?;
    if signed_data.header.class() != Class::Universal || signed_data.header.tag() != Tag::Sequence {
        return Err("PKCS#7 SignedData inner object is not a SEQUENCE".to_string());
    }

    // Walk SignedData fields looking for optional `[0] IMPLICIT certificates`.
    let mut cursor = signed_data.data;
    let mut certs = Vec::new();

    while !cursor.is_empty() {
        let (next, elem) = Any::from_ber(cursor)
            .map_err(|err| format!("malformed SignedData field TLV: {err}"))?;
        if elem.header.class() == Class::ContextSpecific && elem.header.tag().0 == 0 {
            let mut cert_cursor = elem.data;
            while !cert_cursor.is_empty() && certs.len() < MAX_CERTS_PER_SIGNATURE {
                let (cert_next, _) = Any::from_ber(cert_cursor)
                    .map_err(|err| format!("malformed X.509 certificate TLV: {err}"))?;
                let consumed = cert_cursor.len().saturating_sub(cert_next.len());
                if consumed == 0 {
                    break;
                }
                let cert_der = &cert_cursor[..consumed];
                let (_, parsed) = parse_x509_certificate(cert_der)
                    .map_err(|err| format!("invalid X.509 certificate in PKCS#7 chain: {err}"))?;

                let subject = parsed.subject().to_string();
                let issuer = parsed.issuer().to_string();
                let is_self_signed = subject == issuer;
                let sha256_thumbprint = SinglePassAnalyzer::analyze_bytes(cert_der).sha256;
                let serial_hex = parsed.raw_serial_as_string();

                certs.push(CertificateSummary {
                    subject,
                    issuer,
                    sha256_thumbprint,
                    serial_hex,
                    is_self_signed,
                });
                cert_cursor = cert_next;
            }
            break;
        }
        cursor = next;
    }

    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = payload.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(payload);
        out
    }

    /// Constructs a syntactically valid minimal DER X.509 v3 certificate for unit tests.
    fn build_synthetic_x509_der(cn: &str) -> Vec<u8> {
        // CommonName OID 2.5.4.3 = 55 04 03
        let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn_val = der_tlv(0x0C, cn.as_bytes()); // UTF8String
        let atv = der_tlv(0x30, &[cn_oid, cn_val].concat());
        let rdn = der_tlv(0x31, &atv);
        let name = der_tlv(0x30, &rdn);

        // AlgorithmIdentifier: sha256WithRSAEncryption (1.2.840.113549.1.1.11)
        let sig_oid = der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
        );
        let alg_id = der_tlv(0x30, &[sig_oid, der_tlv(0x05, &[])].concat());

        // Version [0] EXPLICIT INTEGER 2 (v3)
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01, 0x23, 0x45]);

        // Validity: UTCTime 260101000000Z .. 300101000000Z
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x17, b"300101000000Z"),
            ]
            .concat(),
        );

        // SubjectPublicKeyInfo (minimal RSA OID + dummy BIT STRING)
        let rsa_oid = der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01],
        );
        let pk_alg = der_tlv(0x30, &[rsa_oid, der_tlv(0x05, &[])].concat());
        let spki = der_tlv(0x30, &[pk_alg, der_tlv(0x03, &[0x00, 0x30, 0x00])].concat());

        let tbs = der_tlv(
            0x30,
            &[
                version,
                serial,
                alg_id.clone(),
                name.clone(),
                validity,
                name,
                spki,
            ]
            .concat(),
        );
        let sig_bits = der_tlv(0x03, &[0x00, 0xAA, 0xBB, 0xCC]);
        der_tlv(0x30, &[tbs, alg_id, sig_bits].concat())
    }

    fn wrap_win_certificate_pkcs7(cert_der: &[u8]) -> Vec<u8> {
        let sd_version = der_tlv(0x02, &[0x01]);
        let digest_algs = der_tlv(0x31, &[]);
        let encap_content = der_tlv(
            0x30,
            &der_tlv(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01],
            ),
        );
        let certs_field = der_tlv(0xA0, cert_der);
        let signer_infos = der_tlv(0x31, &[]);

        let signed_data = der_tlv(
            0x30,
            &[
                sd_version,
                digest_algs,
                encap_content,
                certs_field,
                signer_infos,
            ]
            .concat(),
        );
        let content_info = der_tlv(
            0x30,
            &[
                der_tlv(0x06, OID_PKCS7_SIGNED_DATA),
                der_tlv(0xA0, &signed_data),
            ]
            .concat(),
        );

        let total_len = (8 + content_info.len()) as u32;
        let mut win_cert = Vec::with_capacity(total_len as usize);
        win_cert.extend_from_slice(&total_len.to_le_bytes());
        win_cert.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
        win_cert.extend_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
        win_cert.extend_from_slice(&content_info);
        win_cert
    }

    #[test]
    fn extracts_x509_thumbprint_from_valid_pe_authenticode() -> EngineResult<()> {
        let cert_der = build_synthetic_x509_der("Aegis Test Publisher");
        let expected_thumbprint = SinglePassAnalyzer::analyze_bytes(&cert_der).sha256;
        let win_cert = wrap_win_certificate_pkcs7(&cert_der);

        let mut fake_pe = vec![0u8; 0x100];
        let offset = fake_pe.len() as u32;
        fake_pe.extend_from_slice(&win_cert);

        let info = inspect_pe_authenticode(&fake_pe, offset, win_cert.len() as u32);
        assert!(info.present);
        assert!(info.structure_valid);
        assert_eq!(info.certificates.len(), 1);
        assert!(
            info.certificates[0]
                .subject
                .contains("Aegis Test Publisher")
        );
        assert_eq!(info.certificates[0].sha256_thumbprint, expected_thumbprint);

        let mut signers = InMemoryTrustedSigners::new();
        signers.trust_thumbprint(&expected_thumbprint, "Aegis Test Publisher");
        assert!(signers.is_trusted_thumbprint(&expected_thumbprint)?);
        Ok(())
    }

    #[test]
    fn rejects_corrupt_or_out_of_bounds_authenticode_safely() {
        let small = vec![0u8; 128];
        let oob = inspect_pe_authenticode(&small, 0x80, 64);
        assert!(oob.present);
        assert!(!oob.structure_valid);

        let mut bad_pkcs7 = vec![0u8; 0x80];
        bad_pkcs7.extend_from_slice(&24u32.to_le_bytes());
        bad_pkcs7.extend_from_slice(&0x0200u16.to_le_bytes());
        bad_pkcs7.extend_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
        bad_pkcs7.extend_from_slice(&[0xFF; 16]);
        let corrupt = inspect_pe_authenticode(&bad_pkcs7, 0x80, 24);
        assert!(corrupt.present);
        assert!(!corrupt.structure_valid);
        assert!(corrupt.detail.is_some());
    }
}
