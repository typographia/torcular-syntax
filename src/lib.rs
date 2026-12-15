//! L0 — the PDF object layer.
//!
//! The implementation is the vendored `lopdf` fork under `vendor/lopdf`; this
//! crate is the stable facade.  It adds the header/version helpers Torcular
//! needs and gives us one place to replace reader, xref or writer modules
//! without changing every consumer.
//!
//! Keeping the facade thin is deliberate: when the vendored fork is ready to
//! expose a different object model, only this crate's public surface changes.

pub mod error;
pub mod lazy;
pub mod linearization;

pub use error::{EngineError, ErrorKind};
pub use lazy::{LazyDocument, RecoveryPolicy};
pub use linearization::{linearization, Linearization};
pub use lopdf;
pub use lopdf::{
    Dictionary, Document, Error, IncrementalDocument, LoadOptions, Object, ObjectId, PdfName,
    PdfString, Result, SaveOptions, Stream,
};

/// The PDF version declared in the header, e.g. `"1.7"` or `"2.0"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdfVersion {
    pub major: u8,
    pub minor: u8,
}

impl PdfVersion {
    pub fn parse(raw: &str) -> Option<Self> {
        let (major, minor) = raw.split_once('.')?;
        Some(Self {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
        })
    }
}

/// Reads the `%PDF-x.y` header from the first 1024 bytes.
///
/// The grammar matches the lenient reader in `vendor/lopdf`
/// (`parser::header`): a bare `%PDF` or `%PDF-` with no digits defaults to
/// 1.7, and a missing minor version means `.0`.  A file the reader accepts
/// therefore always has a version the writer can emit.
///
/// The header is allowed to be preceded by junk, so this scans rather than
/// assuming offset zero.
pub fn header_version(bytes: &[u8]) -> Option<PdfVersion> {
    let window = &bytes[..bytes.len().min(1024)];
    let marker = b"%PDF";
    let start = window.windows(marker.len()).position(|w| w == marker)?;
    let rest = &window[start + marker.len()..];
    let Some(rest) = rest.strip_prefix(b"-") else {
        // The lenient reader repairs a bare `%PDF` header as 1.7.
        return Some(PdfVersion { major: 1, minor: 7 });
    };
    let end = rest
        .iter()
        .position(|b| !(b.is_ascii_digit() || *b == b'.'))
        .unwrap_or(rest.len());
    let raw = std::str::from_utf8(&rest[..end]).ok()?;
    if raw.is_empty() {
        return Some(PdfVersion { major: 1, minor: 7 });
    }
    let mut parts = raw.split('.');
    let major: u8 = parts.next()?.parse().ok()?;
    let minor: u8 = match parts.next() {
        Some(minor) => minor.parse().ok()?,
        None => 0,
    };
    Some(PdfVersion { major, minor })
}

/// Default per-stream ceiling for eagerly decoded object/xref streams.
/// pdfium uses 20 MiB (`fpdf_parser_decode.cpp:41`); 64 MiB leaves room for
/// large but legitimate object streams while still bounding a decompression
/// bomb before any caller code runs.
pub const DEFAULT_MAX_DECOMPRESSED_SIZE: usize = 64 * 1024 * 1024;

/// A parsed PDF file.  The full document is available through
/// [`lopdf::Document`]; this type keeps the original bytes and the header
/// version, which are both needed by the writer and the CLI.
#[derive(Clone, Debug)]
pub struct PdfFile {
    pub bytes: Vec<u8>,
    pub version: Option<PdfVersion>,
}

impl PdfFile {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let version = header_version(&bytes);
        Self { bytes, version }
    }

    /// Parses the document with the vendored syntax layer.
    ///
    /// Eagerly decoded object/xref streams are bounded by
    /// [`DEFAULT_MAX_DECOMPRESSED_SIZE`]; content and image streams keep
    /// their own lazy limits.
    pub fn document(&self) -> Result<Document> {
        Document::load_mem_with_options(
            &self.bytes,
            LoadOptions {
                max_decompressed_size: Some(DEFAULT_MAX_DECOMPRESSED_SIZE),
                intern_dictionaries: true,
                ..LoadOptions::default()
            },
        )
    }

    /// Whether the file was encrypted when loaded.  This remains true for an
    /// empty user password (decrypted during load) and for a file that still
    /// needs a password.
    pub fn was_encrypted(&self) -> Result<bool> {
        let document = self.document()?;
        Ok(document.was_encrypted() || document.is_encrypted())
    }

    /// Whether the trailer still carries `/Encrypt` and therefore needs a
    /// password before its objects can be read.
    pub fn is_encrypted(&self) -> Result<bool> {
        Ok(self.document()?.is_encrypted())
    }

    /// Parses and, when the file is encrypted, decrypts it with `password`.
    ///
    /// An encrypted file without a password returns
    /// [`lopdf::Error::PasswordRequired`].  Reading commands should use this
    /// entry point; [`PdfFile::document`] remains the raw loader for callers
    /// that only need the object structure or want to report encryption.
    /// CMS EnvelopedData blobs listed in the /Encrypt dictionary, so a host
    /// can unwrap the file key with its own recipient key before loading.
    pub fn pubsec_recipients(&self) -> Result<Vec<Vec<u8>>> {
        crate::lopdf::Reader::owned_with_options(self.bytes.clone(), LoadOptions::default())
            .read_pubsec_recipients()
    }

    /// Load with a host-unwrapped Adobe.PubSec file key (see
    /// torcular_content::PubSecRecipient).  The key must already be the final
    /// file-encryption key; lopdf only uses it, it does not parse CMS.
    pub fn document_with_pubsec_key(&self, key: Vec<u8>) -> Result<Document> {
        Document::load_mem_with_options(
            &self.bytes,
            LoadOptions {
                max_decompressed_size: Some(DEFAULT_MAX_DECOMPRESSED_SIZE),
                intern_dictionaries: true,
                pubsec_file_key: Some(key),
                ..LoadOptions::default()
            },
        )
    }

    pub fn document_with_password(&self, password: Option<&str>) -> Result<Document> {
        match password {
            Some(password) => {
                let mut options = LoadOptions::with_password(password);
                options.max_decompressed_size = Some(DEFAULT_MAX_DECOMPRESSED_SIZE);
                options.intern_dictionaries = true;
                Document::load_mem_with_options(&self.bytes, options)
            }
            None => {
                let document = self.document()?;
                if document.is_encrypted() {
                    // The reader deliberately stops before loading encrypted
                    // objects when no password was supplied.  A non-Standard
                    // security handler (Adobe.PubSec) cannot be opened with a
                    // password at all, so report it separately.
                    let filter = document
                        .get_encrypted()
                        .ok()
                        .and_then(|dict| dict.get(b"Filter").ok())
                        .and_then(|object| object.as_name().ok())
                        .map(|name| String::from_utf8_lossy(name).into_owned());
                    match filter {
                        Some(filter) if filter != "Standard" => {
                            Err(lopdf::Error::UnsupportedSecurityHandler(filter))
                        }
                        _ => Err(lopdf::Error::PasswordRequired),
                    }
                } else {
                    Ok(document)
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_normal_header() {
        assert_eq!(
            header_version(b"%PDF-1.7\n"),
            Some(PdfVersion { major: 1, minor: 7 })
        );
    }

    #[test]
    fn reads_a_pdf_2_header() {
        assert_eq!(
            header_version(b"%PDF-2.0\n"),
            Some(PdfVersion { major: 2, minor: 0 })
        );
    }

    #[test]
    fn tolerates_a_junk_prefix() {
        let mut bytes = vec![0u8; 300];
        bytes.extend_from_slice(b"%PDF-1.4\n");
        assert_eq!(
            header_version(&bytes),
            Some(PdfVersion { major: 1, minor: 4 })
        );
    }

    #[test]
    fn rejects_a_non_pdf() {
        assert_eq!(header_version(b"not a pdf"), None);
    }

    #[test]
    fn header_tolerance_is_read_write_consistent() {
        // The version probe accepts the same damaged headers as the lenient
        // reader, so a document that loads is always writable (gap P16).
        assert_eq!(
            header_version(b"%PDF\n"),
            Some(PdfVersion { major: 1, minor: 7 })
        );
        assert_eq!(
            header_version(b"%PDF-\n"),
            Some(PdfVersion { major: 1, minor: 7 })
        );
        assert_eq!(
            header_version(b"%PDF-1\n"),
            Some(PdfVersion { major: 1, minor: 0 })
        );
        assert_eq!(
            header_version(b"%PDF-1.7.2\n"),
            Some(PdfVersion { major: 1, minor: 7 })
        );
        assert_eq!(header_version(b"not a pdf"), None);

        // A bare `%PDF` line still parses through the reader and leaves a
        // version for the writer.
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n",
            "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n",
        ];
        let mut pdf = b"%PDF\n".to_vec();
        let mut offsets = Vec::new();
        for object in objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(object.as_bytes());
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(b"xref\n0 3\n0000000000 65535 f \n");
        for offset in offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(b"trailer\n<</Root 1 0 R/Size 3>>\nstartxref\n");
        pdf.extend_from_slice(format!("{xref_offset}\n%%EOF\n").as_bytes());

        let file = PdfFile::from_bytes(pdf);
        assert_eq!(file.version, Some(PdfVersion { major: 1, minor: 7 }));
        assert!(file.document().is_ok());
    }

    #[test]
    fn file_keeps_the_bytes() {
        let file = PdfFile::from_bytes(b"%PDF-1.6\n".to_vec());
        assert_eq!(file.version, Some(PdfVersion { major: 1, minor: 6 }));
        assert_eq!(file.len(), 9);
        assert!(!file.is_empty());
    }

    #[test]
    fn decrypts_a_password_protected_pdf() {
        use lopdf::{dictionary, EncryptionState, EncryptionVersion, Permissions};

        let mut document = Document::new();
        let pages_id = document.new_object_id();
        let page_id = document.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
        });
        document.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![Object::Reference(page_id)],
                "Count" => 1,
            }),
        );
        let catalog_id = document.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        document.trailer.set("Root", catalog_id);
        document.trailer.set(
            "ID",
            vec![
                Object::string_literal(b"0123456789abcdef".to_vec()),
                Object::string_literal(b"0123456789abcdef".to_vec()),
            ],
        );

        let state = EncryptionState::try_from(EncryptionVersion::V2 {
            document: &document,
            owner_password: "owner",
            user_password: "secret",
            key_length: 128,
            permissions: Permissions::PRINTABLE,
        })
        .unwrap();
        document.encrypt(&state).unwrap();
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();

        let file = PdfFile::from_bytes(bytes);
        assert!(file.was_encrypted().unwrap());
        assert!(file.document_with_password(None).is_err());
        let opened = file.document_with_password(Some("secret")).unwrap();
        assert_eq!(opened.get_pages().len(), 1);
        assert!(file.document_with_password(Some("wrong")).is_err());
    }

    #[test]
    fn standard_handler_probes_and_tags_permissions() {
        use lopdf::{dictionary, EncryptionState, EncryptionVersion, Permissions};

        fn encrypted(user_password: &str) -> Vec<u8> {
            let mut document = Document::new();
            let pages_id = document.new_object_id();
            let page_id = document.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
            });
            document.objects.insert(
                pages_id,
                Object::Dictionary(dictionary! {
                    "Type" => "Pages",
                    "Kids" => vec![Object::Reference(page_id)],
                    "Count" => 1,
                }),
            );
            let catalog_id = document.add_object(dictionary! {
                "Type" => "Catalog",
                "Pages" => pages_id,
            });
            document.trailer.set("Root", catalog_id);
            document.trailer.set(
                "ID",
                vec![
                    Object::string_literal(b"0123456789abcdef".to_vec()),
                    Object::string_literal(b"0123456789abcdef".to_vec()),
                ],
            );
            let state = EncryptionState::try_from(EncryptionVersion::V2 {
                document: &document,
                owner_password: "owner",
                user_password,
                key_length: 128,
                permissions: Permissions::PRINTABLE,
            })
            .expect("encryption state");
            document.encrypt(&state).expect("encrypt");
            let mut bytes = Vec::new();
            document.save_to(&mut bytes).expect("save");
            bytes
        }

        // The empty credential is tried as the user password only, and the
        // standard handler normalises /P (pdfium GetPermissions,
        // cpdf_security_handler.cpp:213-233,467-497).
        let file = PdfFile::from_bytes(encrypted(""));
        let document = file.document().expect("empty user password decrypts");
        let state = document.encryption_state.as_ref().expect("state");
        assert!(!state.is_owner_authenticated());
        assert_eq!(state.permissions().bits(), 0xffff_f0c4);

        // With a non-empty user password the empty credential opens nothing,
        // and the owner password is never accepted when empty.
        let file = PdfFile::from_bytes(encrypted("secret"));
        let locked = file.document().expect("locked document loads");
        assert!(locked.is_encrypted());
        assert!(locked.authenticate_password("").is_err());
        assert!(locked.authenticate_user_password("").is_err());
        assert!(locked.authenticate_owner_password("").is_err());
        assert!(locked.authenticate_user_password("secret").is_ok());
        assert!(locked.authenticate_owner_password("owner").is_ok());
        assert!(locked.authenticate_password("owner").is_ok());

        let owner = file.document_with_password(Some("owner")).expect("owner");
        let state = owner.encryption_state.as_ref().expect("state");
        assert!(state.is_owner_authenticated());
        // Granting every permission is 0xFFFFFFFF before the standard-handler
        // reserved-bit mask, which clears bits 0-1 again (pdfium
        // GetPermissions, cpdf_security_handler.cpp:222-233).
        assert_eq!(state.permissions().bits(), 0xffff_fffc);

        let user = file
            .document_with_password(Some("secret"))
            .expect("user password");
        let state = user.encryption_state.as_ref().expect("state");
        assert!(!state.is_owner_authenticated());
        assert_eq!(state.permissions().bits(), 0xffff_f0c4);
    }

    /// Balanced parentheses are string content, not delimiters (ISO 32000-1
    /// 7.3.4.2; pdfium ReadString appends both parens).  `weblinks.pdf`
    /// writes `(javascript:alert(0).  This might be a JS link.)` and the
    /// parens used to be dropped, giving `javascript:alert0.`.
    #[test]
    fn balanced_parentheses_stay_in_a_literal_string() {
        let content = lopdf::content::Content::decode(
            b"BT (javascript:alert(0).  This might be a JS link.) Tj ET",
        )
        .unwrap();
        let operands = &content.operations[1].operands;
        assert_eq!(
            operands[0].as_str().unwrap(),
            b"javascript:alert(0).  This might be a JS link."
        );
    }

    #[test]
    fn content_real_parser_matches_standard_float_parsing() {
        let content = lopdf::content::Content::decode(
            b"1.5 -1.5-5 0.00-4142502 0.99999994 0.123456789012345678 cm",
        )
        .unwrap();
        let operands = &content.operations[0].operands;
        assert_eq!(operands[0].as_float().unwrap(), 1.5);
        assert_eq!(operands[1].as_float().unwrap(), -1.55);
        assert_eq!(operands[2].as_float().unwrap(), 0.004142502);
        assert_eq!(operands[3].as_float().unwrap(), 0.99999994);
        assert_eq!(
            operands[4].as_float().unwrap(),
            "0.123456789012345678".parse::<f32>().unwrap()
        );
    }

    #[test]
    fn large_repeated_dictionaries_are_interned_and_copy_on_write() {
        use lopdf::dictionary;
        let big = || {
            let mut dict = Dictionary::new();
            for index in 0..24 {
                dict.set(
                    format!("State{index}").into_bytes(),
                    Object::Reference((index + 1, 0)),
                );
            }
            dict
        };

        let mut document = Document::new();
        let pages_id = document.new_object_id();
        let page_id = document.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
        });
        document.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![Object::Reference(page_id)],
                "Count" => 1,
            }),
        );
        let first_id = document.add_object(dictionary! {
            "Type" => "Test",
            "Big" => big(),
        });
        let second_id = document.add_object(dictionary! {
            "Type" => "Test",
            "Big" => big(),
        });
        let catalog_id = document.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        document.trailer.set("Root", catalog_id);
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();

        let file = PdfFile::from_bytes(bytes.clone());
        let interned = file.document().unwrap();
        let first = interned
            .get_dictionary(first_id)
            .unwrap()
            .get(b"Big")
            .unwrap()
            .as_dict()
            .unwrap();
        let second = interned
            .get_dictionary(second_id)
            .unwrap()
            .get(b"Big")
            .unwrap()
            .as_dict()
            .unwrap();
        assert_eq!(first, second);
        assert!(
            std::ptr::eq(first.as_ptr(), second.as_ptr()),
            "repeated large dictionaries must share one parsed map"
        );

        // Copy-on-write keeps the value semantics: editing one object does
        // not change the object whose map it shared.
        let mut interned = interned;
        interned
            .get_dictionary_mut(second_id)
            .unwrap()
            .get_mut(b"Big")
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set(b"Extra".to_vec(), Object::Integer(1));
        let first_after = interned
            .get_dictionary(first_id)
            .unwrap()
            .get(b"Big")
            .unwrap()
            .as_dict()
            .unwrap();
        assert!(!first_after.has(b"Extra"));
        assert_eq!(first_after.len(), 24);

        let eager = Document::load_mem_with_options(
            &bytes,
            LoadOptions {
                intern_dictionaries: false,
                ..LoadOptions::default()
            },
        )
        .unwrap();
        let eager_first = eager
            .get_dictionary(first_id)
            .unwrap()
            .get(b"Big")
            .unwrap()
            .as_dict()
            .unwrap();
        let eager_second = eager
            .get_dictionary(second_id)
            .unwrap()
            .get(b"Big")
            .unwrap()
            .as_dict()
            .unwrap();
        assert!(
            !std::ptr::eq(eager_first.as_ptr(), eager_second.as_ptr()),
            "interning must be opt-in"
        );
    }

    #[test]
    fn crypt_filter_name_overrides_stream_cipher() {
        use lopdf::encryption::crypt_filters::{Aes128CryptFilter, CryptFilter};
        use lopdf::{dictionary, EncryptionState, EncryptionVersion, Permissions, Stream};
        use std::collections::BTreeMap;
        use std::sync::Arc;

        let mut document = Document::new();
        document.trailer.set(
            "ID",
            vec![
                Object::string_literal(b"0123456789abcdef".to_vec()),
                Object::string_literal(b"0123456789abcdef".to_vec()),
            ],
        );
        let mut filters: BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> = BTreeMap::new();
        filters.insert(b"StdCF".to_vec(), Arc::new(Aes128CryptFilter));
        let state = EncryptionState::try_from(EncryptionVersion::V4 {
            document: &document,
            encrypt_metadata: true,
            crypt_filters: filters,
            stream_filter: b"StdCF".to_vec(),
            string_filter: b"StdCF".to_vec(),
            owner_password: "owner",
            user_password: "user",
            permissions: Permissions::all(),
        })
        .expect("encryption state");
        let id = (4, 0);

        // `/Crypt` in the chain replaces the document default, and the
        // per-index DecodeParms entry names it.  A decrypted stream drops
        // Crypt so FlateDecode sees plaintext (pdf.js parser.js:728-735,
        // crypto.js:1305-1352).
        let mut plain = Vec::new();
        for _ in 0..20 {
            plain.extend_from_slice(b"hello ");
        }
        let mut stream = Stream::new(dictionary! {}, plain.clone());
        stream.compress().expect("compress fixture");
        assert!(stream.dict.get(b"Filter").is_ok(), "fixture compressed");
        stream.dict.set(
            "Filter",
            vec![
                Object::Name(b"Crypt".to_vec().into()),
                Object::Name(b"FlateDecode".to_vec().into()),
            ],
        );
        stream.dict.set(
            "DecodeParms",
            Object::Array(vec![
                Object::Dictionary(dictionary! { "Name" => "StdCF" }),
                Object::Null,
            ]),
        );
        let compressed = stream.content.clone();
        let mut object = Object::Stream(stream);

        lopdf::encryption::encrypt_object(&state, id, &mut object).expect("encrypt");
        assert_ne!(
            object.as_stream().unwrap().content,
            compressed,
            "the named crypt filter encrypts the payload"
        );
        lopdf::encryption::decrypt_object(&state, id, &mut object).expect("decrypt");

        let stream = object.as_stream().unwrap();
        assert_eq!(stream.content, compressed);
        assert_eq!(
            stream.filters().unwrap(),
            vec![&b"FlateDecode"[..]],
            "Crypt is removed from the decode chain"
        );
        assert!(stream.dict.get(b"DecodeParms").is_err());
        assert_eq!(stream.get_plain_content().unwrap(), plain);

        // An unnamed /Crypt is Identity even though the default is AES.
        let mut object = Object::Stream(Stream::new(
            dictionary! {
                "Filter" => vec![Object::Name(b"Crypt".to_vec().into())],
                "DecodeParms" => Object::Array(vec![Object::Dictionary(dictionary! {})]),
            },
            b"plaintext".to_vec(),
        ));
        lopdf::encryption::encrypt_object(&state, id, &mut object).expect("encrypt identity");
        assert_eq!(object.as_stream().unwrap().content, b"plaintext");
        lopdf::encryption::decrypt_object(&state, id, &mut object).expect("decrypt identity");
        let stream = object.as_stream().unwrap();
        assert!(stream.dict.get(b"Filter").is_err());
        assert_eq!(stream.get_plain_content().unwrap(), b"plaintext");
    }

    #[test]
    fn stream_length_recovery_stays_inside_the_object() {
        fn document_with_stream(object3: &str) -> Document {
            let objects = [
                "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n".to_string(),
                "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n".to_string(),
                object3.to_string(),
                "4 0 obj\n<</Type/X>>\nendobj\n".to_string(),
            ];
            let mut pdf = b"%PDF-1.4\n".to_vec();
            let mut offsets = Vec::new();
            for object in &objects {
                offsets.push(pdf.len());
                pdf.extend_from_slice(object.as_bytes());
            }
            let xref_offset = pdf.len();
            pdf.extend_from_slice(b"xref\n0 5\n0000000000 65535 f \n");
            for offset in offsets {
                pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
            }
            pdf.extend_from_slice(b"trailer\n<</Root 1 0 R/Size 5>>\nstartxref\n");
            pdf.extend_from_slice(format!("{xref_offset}\n%%EOF\n").as_bytes());
            PdfFile::from_bytes(pdf).document().expect("document loads")
        }

        fn stream_content(document: &Document) -> Vec<u8> {
            document
                .get_object((3, 0))
                .expect("stream object")
                .as_stream()
                .expect("stream")
                .get_plain_content()
                .expect("plain content")
        }

        // ISO 32000-1 7.3.8.2: only one EOL-framed `endstream` immediately
        // followed by `endobj` identifies the payload. A producer that omits
        // `endstream` leaves the boundary ambiguous, so the object is dropped
        // (upstream 675f451, #568) while its neighbour still loads.
        let document =
            document_with_stream("3 0 obj\n<</Length 999>>\nstream\nBARE-ENDOBJ\nendobj\n");
        assert!(document.get_object((3, 0)).is_err());
        assert!(document.get_object((4, 0)).is_ok());

        // Misspelled terminators are not a recovery signal any more.
        let document =
            document_with_stream("3 0 obj\n<</Length 3>>\nstream\nMISSPELLED\nendsteam\nendobj\n");
        assert!(document.get_object((3, 0)).is_err());
        assert!(document.get_object((4, 0)).is_ok());

        // A negative length cannot delimit a payload and is not recovered.
        let document =
            document_with_stream("3 0 obj\n<</Length -7>>\nstream\nNEGATIVE\nendstream\nendobj\n");
        assert!(document.get_object((3, 0)).is_err());
        assert!(document.get_object((4, 0)).is_ok());

        // With no terminator at all the scan stops at the next xref object
        // start: the stream is dropped and the neighbour is untouched.
        let document = document_with_stream("3 0 obj\n<</Length 999>>\nstream\nunterminated\n");
        assert!(document.get_object((3, 0)).is_err());
        assert!(document.get_object((4, 0)).is_ok());

        // The single unambiguous fence still recovers a /Length mismatch, and
        // a missing /Length keeps the lenient empty-stream fallback.
        let document = document_with_stream(
            "3 0 obj\n<</Length 999>>\nstream\nRECOVERED\nendstream\nendobj\n",
        );
        assert_eq!(stream_content(&document), b"RECOVERED");
        assert!(document.get_object((4, 0)).is_ok());

        let document = document_with_stream("3 0 obj\n<<>>\nstream\nendstream\nendobj\n");
        assert!(stream_content(&document).is_empty());
        assert!(document.get_object((4, 0)).is_ok());
    }

    #[test]
    fn object_stream_index_matches_member_identity() {
        // Type-2 xref entries select a member by index.  The member at that
        // index must also carry the requested object number; a corrupt index
        // must not return a different member, and a stream that is not
        // /Type /ObjStm is not an object table (pdfium
        // cpdf_object_stream.cpp:23-101).
        let header = "%PDF-1.5\n";
        let mut pdf = header.as_bytes().to_vec();

        let object1 = "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n";
        let object2 = "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n";
        let index_block = "10 0 11 14 ";
        let members_body = "<< /Val 10 >> << /Val 11 >>";
        let content = format!("{index_block}{members_body}");
        let object3 = format!(
            "3 0 obj\n<</Type/ObjStm/N 2/First {}/Length {}>>\nstream\n{}\nendstream\nendobj\n",
            index_block.len(),
            content.len(),
            content
        );
        let object4 = "4 0 obj\n<</Type/Data/Length 4>>\nstream\ndata\nendstream\nendobj\n";

        let mut offsets = Vec::new();
        for object in [object1, object2, &object3, object4] {
            offsets.push(pdf.len() as u32);
            pdf.extend_from_slice(object.as_bytes());
        }
        let xref_offset = pdf.len() as u32;

        let mut entries = Vec::new();
        let push = |kind: u8, field2: u32, field3: u16, entries: &mut Vec<u8>| {
            entries.push(kind);
            entries.extend_from_slice(&field2.to_be_bytes());
            entries.extend_from_slice(&field3.to_be_bytes());
        };
        push(0, 0, 65535, &mut entries); // object 0
        for offset in &offsets {
            push(1, *offset, 0, &mut entries); // objects 1-4
        }
        push(1, xref_offset, 0, &mut entries); // object 5: the xref stream
        for _ in 6..=9 {
            push(0, 0, 0, &mut entries); // unused numbers
        }
        push(2, 3, 0, &mut entries); // object 10 -> index 0 (member 10)
        push(2, 3, 1, &mut entries); // object 11 -> index 1 (member 11)
        push(2, 3, 1, &mut entries); // object 12 -> index 1 (member 11: corrupt)
        push(2, 3, 5, &mut entries); // object 13 -> index out of range
        push(2, 4, 0, &mut entries); // object 14 -> a non-ObjStm container

        pdf.extend_from_slice(
            format!(
                "5 0 obj\n<</Type/XRef/Size 15/Root 1 0 R/W[1 4 2]/Length {}>>\nstream\n",
                entries.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&entries);
        pdf.extend_from_slice(b"\nendstream\nendobj\nstartxref\n");
        pdf.extend_from_slice(format!("{xref_offset}\n%%EOF\n").as_bytes());

        let document = PdfFile::from_bytes(pdf).document().expect("document loads");
        assert_eq!(
            document
                .get_object((10, 0))
                .expect("object 10")
                .as_dict()
                .expect("dict")
                .get(b"Val")
                .and_then(Object::as_i64)
                .expect("value"),
            10
        );
        assert_eq!(
            document
                .get_object((11, 0))
                .expect("object 11")
                .as_dict()
                .expect("dict")
                .get(b"Val")
                .and_then(Object::as_i64)
                .expect("value"),
            11
        );
        assert!(
            document.get_object((12, 0)).is_err(),
            "index pointing at another member must not resolve"
        );
        assert!(
            document.get_object((13, 0)).is_err(),
            "out-of-range index is not a member"
        );
        assert!(
            document.get_object((14, 0)).is_err(),
            "a non-ObjStm container is not an object table"
        );
        assert_eq!(document.get_pages().len(), 0);
    }

    #[test]
    fn compressed_members_must_match_the_declared_index() {
        // Bulk object-stream loading must honour the same identity as the
        // on-demand path: the member at a type-2 index must carry the xref's
        // object number, and only the first `/N` pairs are addressable
        // (pdfium CPDF_ObjectStream::ParseObject,
        // cpdf_object_stream.cpp:82-101; Init, :104-120).
        fn build(n: i64, entry12: Option<u16>, entry13: Option<u16>) -> Document {
            let mut pdf = b"%PDF-1.5\n".to_vec();
            let object1 = "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n";
            let object2 = "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n";
            // Index pairs: object 10 at offset 0, object 12 at offset 14.
            let index_block = "10 0 12 14 ";
            let body = "<< /Val 10 >> << /Val 12 >>";
            let content = format!("{index_block}{body}");
            let object3 = format!(
                "3 0 obj\n<</Type/ObjStm/N {n}/First {}/Length {}>>\nstream\n{}\nendstream\nendobj\n",
                index_block.len(),
                content.len(),
                content
            );

            let mut object_offsets = Vec::new();
            for object in [object1, object2, object3.as_str()] {
                object_offsets.push(pdf.len() as u32);
                pdf.extend_from_slice(object.as_bytes());
            }

            let mut entries = Vec::new();
            let push = |kind: u8, field2: u32, field3: u16, entries: &mut Vec<u8>| {
                entries.push(kind);
                entries.extend_from_slice(&field2.to_be_bytes());
                entries.extend_from_slice(&field3.to_be_bytes());
            };
            push(0, 0, 65535, &mut entries); // object 0
            for offset in &object_offsets {
                push(1, *offset, 0, &mut entries);
            }
            push(1, pdf.len() as u32, 0, &mut entries); // object 4: the xref stream
            for _ in 5..=9 {
                push(0, 0, 0, &mut entries);
            }
            push(2, 3, 0, &mut entries); // object 10 -> index 0 (member 10)
            push(0, 0, 0, &mut entries); // object 11 free
            match entry12 {
                Some(index) => push(2, 3, index, &mut entries),
                None => push(0, 0, 0, &mut entries),
            }
            match entry13 {
                Some(index) => push(2, 3, index, &mut entries),
                None => push(0, 0, 0, &mut entries),
            }

            let xref_offset = pdf.len() as u32;
            pdf.extend_from_slice(
                format!(
                    "4 0 obj\n<</Type/XRef/Size 14/Root 1 0 R/W[1 4 2]/Length {}>>\nstream\n",
                    entries.len()
                )
                .as_bytes(),
            );
            pdf.extend_from_slice(&entries);
            pdf.extend_from_slice(b"\nendstream\nendobj\nstartxref\n");
            pdf.extend_from_slice(format!("{xref_offset}\n%%EOF\n").as_bytes());

            PdfFile::from_bytes(pdf).document().expect("document loads")
        }

        let value = |document: &Document, id: u32| {
            document
                .get_object((id, 0))
                .ok()
                .and_then(|object| object.as_dict().ok())
                .and_then(|dict| dict.get(b"Val").and_then(Object::as_i64).ok())
        };

        // The declared index matches the member.
        assert_eq!(value(&build(2, Some(1), None), 12), Some(12));
        // The index points at member 10, not object 12.
        assert_eq!(value(&build(2, Some(0), None), 12), None);
        // The index points at member 12, not object 13.
        assert_eq!(value(&build(2, None, Some(1)), 13), None);
        // Member 12 exists at index 1, but /N = 1 leaves only index 0
        // addressable.
        assert_eq!(value(&build(1, Some(1), None), 12), None);
    }

    #[test]
    fn recovery_ignores_trailers_inside_streams() {
        // No usable xref section (startxref 0): recovery scans object headers
        // and trailers.  A trailer lookalike inside object 3's payload and a
        // later trailer whose /Root is object 3 (a stream, not a catalog) must
        // both lose to the real trailer (pdfium RebuildCrossRef,
        // cpdf_parser.cpp:809-859).
        let fake_in_payload = b"trailer <</Size 9/Root 3 0 R>>";
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n".to_string(),
            "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n".to_string(),
            "trailer\n<</Size 9/Root 1 0 R>>\n".to_string(),
            "trailer\n<</Size 9/Root 3 0 R>>\n".to_string(),
            format!(
                "3 0 obj\n<</Length {}>>\nstream\n{}\nendstream\nendobj\n",
                fake_in_payload.len(),
                String::from_utf8_lossy(fake_in_payload)
            ),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        for object in &objects {
            pdf.extend_from_slice(object.as_bytes());
        }
        pdf.extend_from_slice(b"startxref\n0\n%%EOF\n");

        let document = PdfFile::from_bytes(pdf).document().expect("recovered");
        assert!(document.catalog().is_ok());
        assert_eq!(document.get_pages().len(), 0);
        assert_eq!(
            document
                .trailer
                .get(b"Root")
                .and_then(Object::as_reference)
                .expect("real /Root")
                .0,
            1
        );
    }

    #[test]
    fn trailer_without_size_is_used_before_scanning_stream_payload() {
        // `/Size` is required, but some writers omit it.  A full-file scan
        // would find the fake `trailer` inside object 3's stream and use its
        // `/Root`; the table's own trailer is authoritative.
        let fake_trailer = b"trailer <</Size 99/Root 2 0 R>>\n";
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n".to_string(),
            "2 0 obj\n<</Type/Pages/Count 0/Kids[]>>\nendobj\n".to_string(),
            format!(
                "3 0 obj\n<</Length {}>>\nstream\n{}\nendstream\nendobj\n",
                fake_trailer.len(),
                String::from_utf8_lossy(fake_trailer)
            ),
        ];

        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for object in &objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(object.as_bytes());
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        for offset in offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(b"trailer\n<</Root 1 0 R>>\nstartxref\n");
        pdf.extend_from_slice(format!("{xref_offset}\n%%EOF\n").as_bytes());

        let document = PdfFile::from_bytes(pdf).document().expect("document loads");
        let root = document
            .trailer
            .get(b"Root")
            .and_then(Object::as_reference)
            .expect("trailer has a root");
        assert_eq!(root.0, 1);
        assert!(document.objects.contains_key(&(1, 0)));
    }
    #[test]
    fn inline_page_dictionaries_become_pages() {
        // A damaged producer can put page dictionaries straight into /Kids,
        // including a nested inline /Pages node.  Every leaf must get an id.
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n".to_string(),
            "2 0 obj\n<</Type/Pages/Kids[<</Type/Page/MediaBox[0 0 100 100]>>\
<</Type/Pages/Kids[<</Type/Page/MediaBox[0 0 200 200]>>]/Count 1>>]/Count 2>>\nendobj\n"
                .to_string(),
        ];

        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for object in &objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(object.as_bytes());
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(b"xref\n0 3\n0000000000 65535 f \n");
        for offset in offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(b"trailer\n<</Root 1 0 R/Size 3>>\nstartxref\n");
        pdf.extend_from_slice(format!("{xref_offset}\n%%EOF\n").as_bytes());

        let document = PdfFile::from_bytes(pdf).document().expect("document loads");
        let pages = document.get_pages();
        assert_eq!(pages.len(), 2);
        for page_id in pages.values() {
            let page = document.get_dictionary(*page_id).expect("page dictionary");
            assert_eq!(
                page.get(b"MediaBox")
                    .expect("MediaBox")
                    .as_array()
                    .expect("array")
                    .len(),
                4
            );
        }
    }
    #[test]
    fn newer_trailer_inherits_missing_keys_from_older_revisions() {
        let header = "%PDF-1.4\n";
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n",
            "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n",
            "3 0 obj\n<</Title(Old)>>\nendobj\n",
        ];
        let mut pdf = header.as_bytes().to_vec();
        let mut offsets = Vec::new();
        for object in objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(object.as_bytes());
        }
        let first_xref = pdf.len();
        pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        for offset in &offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(b"trailer\n<</Root 1 0 R/Info 3 0 R/Size 4>>\nstartxref\n");
        pdf.extend_from_slice(format!("{first_xref}\n%%EOF\n").as_bytes());

        // Incremental update: a new object and a trailer that omits /Root and
        // /Info.  Both must be inherited from the older revision.
        let object4 = pdf.len();
        pdf.extend_from_slice(b"4 0 obj\n<</Type/X>>\nendobj\n");
        let second_xref = pdf.len();
        pdf.extend_from_slice(b"xref\n0 1\n0000000000 65535 f \n4 1\n");
        pdf.extend_from_slice(format!("{object4:010} 00000 n \n").as_bytes());
        pdf.extend_from_slice(b"trailer\n<</Size 5/Prev ");
        pdf.extend_from_slice(
            format!("{first_xref}>>\nstartxref\n{second_xref}\n%%EOF\n").as_bytes(),
        );

        let document = PdfFile::from_bytes(pdf).document().expect("document loads");
        assert_eq!(
            document
                .trailer
                .get(b"Root")
                .and_then(Object::as_reference)
                .expect("inherited /Root")
                .0,
            1
        );
        assert!(document.trailer.get(b"Info").is_ok(), "inherited /Info");
        assert!(document.catalog().is_ok());
    }
    #[test]
    fn miscounted_to_unicode_sections_keep_their_entries() {
        use lopdf::ToUnicodeCMap;

        // The middle bfrange declares two entries but contains one line.
        // The declared count is a producer hint, not a gate: pdf.js reads
        // every entry until the end keyword (CMap.js bfchar/bfrange loops),
        // and pdfium's strict count check fails the painted content on
        // issue9949.pdf — its text layer keeps raw subset codes
        // ('0SVIQ MTWYQ') where the ToUnicode it drops plainly maps them to
        // 'Lorem ipsum'.  Malformed LINES still drop their section; a
        // mis-COUNTED one keeps everything that parses.
        let data = br#"/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CMapName /Adobe-Identity-UCS def
/CMapType 2 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
1 beginbfchar
<0041> <0058>
endbfchar
2 beginbfrange
<0010> <0011> <0061>
endbfrange
1 beginbfchar
<0042> <0059>
endbfchar
endcmap
CMapName currentdict /CMap defineresource pop
end
end"#;

        let cmap = ToUnicodeCMap::parse(data.to_vec()).expect("tolerant parse");
        assert_eq!(cmap.get(0x41, 2), Some(vec![0x0058]));
        assert_eq!(cmap.get(0x42, 2), Some(vec![0x0059]));
        // The miscounted bfrange still maps its range line.
        assert_eq!(cmap.get(0x10, 2), Some(vec![0x0061]));
        assert_eq!(cmap.get(0x11, 2), Some(vec![0x0062]));
    }

    #[test]
    fn to_unicode_duplicate_codes_last_wins() {
        use lopdf::ToUnicodeCMap;

        let data = br#"/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CMapType 2 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
1 beginbfrange
<0041> <0043> <0061>
endbfrange
1 beginbfchar
<0042> <0058>
endbfchar
1 beginbfchar
<0042> <005A>
endbfchar
endcmap
CMapName currentdict /CMap defineresource pop
end
end"#;

        let cmap = ToUnicodeCMap::parse(data.to_vec()).expect("parse");
        assert_eq!(cmap.get(0x41, 2), Some(vec![0x0061]));
        // The bfchar overrides the earlier range, and the later of two
        // duplicate bfchar entries wins.
        assert_eq!(cmap.get(0x42, 2), Some(vec![0x005A]));
        assert_eq!(cmap.get(0x43, 2), Some(vec![0x0063]));
    }

    #[test]
    fn to_unicode_usecmap_falls_back_to_adobe_collection() {
        use lopdf::ToUnicodeCMap;

        // `/Adobe-Japan1-UCS2 usecmap` supplies CID -> Unicode for codes the
        // bf sections omit; explicit entries still win (pdfium
        // cpdf_tounicodemap.cpp:50-63,154-173).
        let data = br#"/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CMapName /Adobe-Identity-UCS def
/CMapType 2 def
/Adobe-Japan1-UCS2 usecmap
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
1 beginbfchar
<1ED3> <0041>
endbfchar
endcmap
CMapName currentdict /CMap defineresource pop
end
end"#;

        let cmap = ToUnicodeCMap::parse(data.to_vec()).expect("parse");
        // CID 7891 is overridden by the explicit bfchar.
        assert_eq!(cmap.get(0x1ED3, 2), Some(vec![0x0041]));
        // CID 982 is not in the bf sections and resolves through Japan1.
        assert_eq!(cmap.get(0x03D6, 2), Some(vec![0x30DA]));
        // Codespace membership still gates decoding, and the fallback fills
        // the resulting text.
        assert_eq!(cmap.get(0x03D6, 2), Some(vec![0x30DA]));
    }

    #[test]
    fn truncated_or_mis_padded_aes_data_is_rejected() {
        use crate::lopdf::encryption::crypt_filters::{Aes128CryptFilter, CryptFilter};
        use crate::lopdf::encryption::DecryptionError;

        let filter = Aes128CryptFilter;
        let key = [7u8; 16];
        // Nothing to decrypt: an empty payload or one holding only the IV.
        assert_eq!(filter.decrypt(&key, &[]).unwrap(), Vec::<u8>::new());
        assert_eq!(filter.decrypt(&key, &[0u8; 16]).unwrap(), Vec::<u8>::new());

        // AES-CBC ciphertext is a whole number of blocks (ISO 32000-1,
        // 7.6.3.4): a truncated payload is reported, not decrypted into junk.
        assert!(matches!(
            filter.decrypt(&key, &[0u8; 10]),
            Err(DecryptionError::InvalidCipherTextLength)
        ));
        let ciphertext = filter.encrypt(&key, b"hello").unwrap();
        let mut partial = ciphertext.clone();
        partial.push(0);
        assert!(matches!(
            filter.decrypt(&key, &partial),
            Err(DecryptionError::InvalidCipherTextLength)
        ));

        // Invalid PKCS#5 padding is reported instead of returning junk.
        let mut corrupt = ciphertext;
        if let Some(last) = corrupt.last_mut() {
            *last ^= 0xff;
        }
        assert!(matches!(
            filter.decrypt(&key, &corrupt),
            Err(DecryptionError::Padding)
        ));
    }
    #[test]
    fn newer_free_entries_do_not_resurrect_older_objects() {
        use crate::lopdf::xref::{Xref, XrefEntry, XrefType};

        // Direct merge: a newer free entry shadows an older live one, while
        // a higher generation beats a lower one.
        let mut newer = Xref::new(0, XrefType::CrossReferenceTable);
        newer.insert(7, XrefEntry::Free { generation: 0 });
        newer.insert(
            8,
            XrefEntry::Normal {
                offset: 10,
                generation: 1,
            },
        );
        let mut older = Xref::new(0, XrefType::CrossReferenceTable);
        older.insert(
            7,
            XrefEntry::Normal {
                offset: 20,
                generation: 0,
            },
        );
        older.insert(
            8,
            XrefEntry::Normal {
                offset: 30,
                generation: 2,
            },
        );
        newer.merge(older);
        assert!(matches!(
            newer.get(7),
            Some(XrefEntry::Free { generation: 0 })
        ));
        assert!(matches!(
            newer.get(8),
            Some(XrefEntry::Normal {
                offset: 30,
                generation: 2
            })
        ));

        // A whole document: the second revision frees object 3.
        let header = "%PDF-1.4\n";
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n",
            "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n",
            "3 0 obj\n<</Type/X>>\nendobj\n",
        ];
        let mut pdf = header.as_bytes().to_vec();
        let mut offsets = Vec::new();
        for object in objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(object.as_bytes());
        }
        let first_xref = pdf.len();
        pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        for offset in &offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(b"trailer\n<</Root 1 0 R/Size 4>>\nstartxref\n");
        pdf.extend_from_slice(format!("{first_xref}\n%%EOF\n").as_bytes());

        let second_xref = pdf.len();
        pdf.extend_from_slice(b"xref\n3 1\n0000000000 00001 f \ntrailer\n");
        pdf.extend_from_slice(
            format!("<</Size 4/Prev {first_xref}>>\nstartxref\n{second_xref}\n%%EOF\n").as_bytes(),
        );

        let document = PdfFile::from_bytes(pdf).document().expect("document loads");
        assert!(document.get_object((3, 0)).is_err());
        assert!(document.get_object((3, 1)).is_err());
        assert!(document.catalog().is_ok());
    }
    #[test]
    fn recovery_reads_a_cross_reference_stream_trailer() {
        let header = "%PDF-1.5\n";
        let obj1 = "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n";
        let obj2 = "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n";
        let mut pdf = header.as_bytes().to_vec();
        let offset1 = pdf.len();
        pdf.extend_from_slice(obj1.as_bytes());
        let offset2 = pdf.len();
        pdf.extend_from_slice(obj2.as_bytes());
        let offset3 = pdf.len();

        let mut entries = Vec::new();
        let push = |kind: u8, offset: u32, generation: u16, entries: &mut Vec<u8>| {
            entries.push(kind);
            entries.extend_from_slice(&offset.to_be_bytes());
            entries.extend_from_slice(&generation.to_be_bytes());
        };
        push(0, 0, 65535, &mut entries); // object 0
        push(1, offset1 as u32, 0, &mut entries);
        push(1, offset2 as u32, 0, &mut entries);
        push(1, offset3 as u32, 0, &mut entries);

        pdf.extend_from_slice(
            format!(
                "3 0 obj\n<</Type/XRef/Size 4/Root 1 0 R/W[1 4 2]/Length {}>>\nstream\n",
                entries.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&entries);
        pdf.extend_from_slice(b"\nendstream\nendobj\nstartxref\n0\n%%EOF\n");

        let document = PdfFile::from_bytes(pdf)
            .document()
            .expect("recovered document");
        assert!(document.catalog().is_ok());
        assert_eq!(document.get_pages().len(), 0);
    }
    #[test]
    fn incremental_removal_writes_a_free_entry() {
        use crate::lopdf::xref::XrefEntry;
        use crate::lopdf::IncrementalDocument;

        let header = "%PDF-1.4\n";
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n",
            "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n",
            "3 0 obj\n<</Type/X>>\nendobj\n",
        ];
        let mut pdf = header.as_bytes().to_vec();
        let mut offsets = Vec::new();
        for object in objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(object.as_bytes());
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        for offset in &offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(b"trailer\n<</Root 1 0 R/Size 4>>\nstartxref\n");
        pdf.extend_from_slice(format!("{xref_offset}\n%%EOF\n").as_bytes());

        let file = PdfFile::from_bytes(pdf);
        let document = file.document().expect("document");
        assert!(document.get_object((3, 0)).is_ok());
        let mut incremental = IncrementalDocument::create_from(file.bytes.clone(), document);
        incremental.delete_object((3, 0));
        let mut output = Vec::new();
        incremental.save_to(&mut output).expect("incremental save");

        let loaded = PdfFile::from_bytes(output).document().expect("reloaded");
        assert!(loaded.get_object((3, 0)).is_err());
        assert!(matches!(
            loaded.reference_table.get(3),
            Some(XrefEntry::Free { generation: 1 })
        ));
        assert!(loaded.catalog().is_ok());
    }
    #[test]
    fn incremental_offsets_share_the_header_base() {
        use crate::lopdf::dictionary;
        use crate::lopdf::IncrementalDocument;

        // Junk before `%PDF-`.  Every reader keeps cross-reference offsets
        // relative to the header (pdfium GetHeaderOffset, pdf.js
        // `stream.start`), so the appended section must count from there too.
        let junk = b"JUNK-PREFIX-".repeat(11);
        let header = "%PDF-1.4\n";
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n",
            "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n",
            "3 0 obj\n<</Type/X>>\nendobj\n",
        ];
        let mut pdf = junk.clone();
        pdf.extend_from_slice(header.as_bytes());
        let header_base = pdf.len() - header.len();
        assert_eq!(header_base, junk.len());
        let mut offsets = Vec::new();
        for object in objects {
            offsets.push(pdf.len() - header_base);
            pdf.extend_from_slice(object.as_bytes());
        }
        let xref_offset = pdf.len() - header_base;
        pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        for offset in &offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(b"trailer\n<</Root 1 0 R/Size 4>>\nstartxref\n");
        pdf.extend_from_slice(format!("{xref_offset}\n%%EOF\n").as_bytes());

        let file = PdfFile::from_bytes(pdf);
        let document = file.document().expect("junk-prefixed document loads");
        assert_eq!(document.xref_start, xref_offset);

        let mut incremental = IncrementalDocument::create_from(file.bytes.clone(), document);
        incremental.new_document.objects.insert(
            (3, 0),
            Object::Dictionary(dictionary! { "Type" => "X", "Appended" => true }),
        );
        let mut output = Vec::new();
        incremental.save_to(&mut output).expect("incremental save");

        // The new `startxref` is at the last `xref` keyword, counted from the
        // header rather than from the physical start of the file.
        let last_xref = output
            .windows(6)
            .rposition(|window| window == b"\nxref\n")
            .map(|position| position + 1)
            .expect("appended xref section");
        let startxref_pos = output
            .windows(9)
            .rposition(|window| window == b"startxref")
            .expect("startxref")
            + 9;
        let startxref: usize = output[startxref_pos..]
            .iter()
            .skip_while(|byte| !byte.is_ascii_digit())
            .take_while(|byte| byte.is_ascii_digit())
            .fold(0usize, |value, digit| value * 10 + (digit - b'0') as usize);
        assert_eq!(
            startxref,
            last_xref - junk.len(),
            "startxref is header-relative"
        );

        // /Prev points at the original section with the same base.
        let prev_pos = output[last_xref..]
            .windows(6)
            .position(|window| window == b"/Prev ")
            .map(|position| last_xref + position + 6)
            .expect("/Prev");
        let prev: usize = output[prev_pos..]
            .iter()
            .skip_while(|byte| !byte.is_ascii_digit())
            .take_while(|byte| byte.is_ascii_digit())
            .fold(0usize, |value, digit| value * 10 + (digit - b'0') as usize);
        assert_eq!(prev, xref_offset, "/Prev is header-relative");

        // The result resolves both revisions without falling back to scanning.
        let loaded = PdfFile::from_bytes(output)
            .document()
            .expect("appended document loads");
        assert_eq!(loaded.xref_start, startxref);
        assert!(loaded.catalog().is_ok());
        assert!(loaded.get_object((1, 0)).is_ok());
        assert!(loaded
            .get_object((3, 0))
            .expect("appended object")
            .as_dict()
            .expect("dictionary")
            .get(b"Appended")
            .expect("appended key")
            .as_bool()
            .expect("boolean"));
    }

    #[test]
    fn incremental_save_refuses_a_reconstructed_xref() {
        use crate::lopdf::IncrementalDocument;

        // Readable objects but no readable cross-reference table: the reader
        // rebuilds the table by scanning and records `xref_start == 0`.  An
        // append would have no section to point `/Prev` at, so it must fail
        // rather than silently drop every unchanged object.
        let objects = [
            "1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n",
            "2 0 obj\n<</Type/Pages/Kids[]/Count 0>>\nendobj\n",
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        for object in objects {
            pdf.extend_from_slice(object.as_bytes());
        }
        pdf.extend_from_slice(b"trailer\n<</Root 1 0 R/Size 3>>\nstartxref\n999999\n%%EOF\n");

        let file = PdfFile::from_bytes(pdf);
        let document = file.document().expect("recovered document");
        assert_eq!(document.xref_start, 0);

        let mut incremental = IncrementalDocument::create_from(file.bytes.clone(), document);
        incremental
            .new_document
            .objects
            .insert((3, 0), Object::Dictionary(Dictionary::new()));
        let mut output = Vec::new();
        let error = incremental
            .save_to(&mut output)
            .expect_err("incremental save of a reconstructed document is refused");
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert!(output.is_empty());
    }

    #[test]
    fn filter_chains_stop_at_image_codecs() {
        use crate::lopdf::dictionary;
        use crate::lopdf::DecompressError;

        // The terminal codec is left to the renderer: the bytes handed back
        // are those after the basic decoders (pdfium PDF_DataDecode returns
        // the image encoding with the decoded prefix).
        let stream = Stream::new(
            dictionary! {
                "Filter" => vec![
                    Object::Name(b"ASCIIHexDecode".to_vec().into()),
                    Object::Name(b"DCTDecode".to_vec().into()),
                ],
            },
            b"4A504547>".to_vec(),
        );
        assert_eq!(stream.decompressed_before_image_filter().unwrap(), b"JPEG");
        assert_eq!(stream.get_plain_content().unwrap(), b"JPEG");

        // Flate before the image codec still runs.
        let mut stream = Stream::new(dictionary! {}, b"JPEGPAYLOAD".repeat(20));
        stream.compress().expect("compress fixture");
        stream.dict.set(
            "Filter",
            vec![
                Object::Name(b"FlateDecode".to_vec().into()),
                Object::Name(b"DCTDecode".to_vec().into()),
            ],
        );
        assert_eq!(
            stream.decompressed_before_image_filter().unwrap(),
            b"JPEGPAYLOAD".repeat(20)
        );

        // An image codec is terminal.  A decoder after it cannot be applied
        // to compressed image bytes, matching pdfium's
        // ValidateDecoderPipeline (fpdf_parser_decode.cpp:80-113).
        let stream = Stream::new(
            dictionary! {
                "Filter" => vec![
                    Object::Name(b"DCTDecode".to_vec().into()),
                    Object::Name(b"FlateDecode".to_vec().into()),
                ],
            },
            b"JPEG".to_vec(),
        );
        assert!(matches!(
            stream.decompressed_content(),
            Err(Error::Decompress(DecompressError::FilterChain(_)))
        ));
        assert!(matches!(
            stream.decompressed_before_image_filter(),
            Err(Error::Decompress(DecompressError::FilterChain(_)))
        ));

        // An unknown terminal name is treated like an image codec: decoding
        // stops and the bytes decoded so far are returned (pdfium assumes an
        // unknown decoder is an image decoder).
        let payload = b"IMAGE PAYLOAD ".repeat(20);
        let mut stream = Stream::new(dictionary! {}, payload.clone());
        stream.compress().expect("compress fixture"); // sets /Filter /FlateDecode
        stream.dict.set(
            "Filter",
            vec![
                Object::Name(b"FlateDecode".to_vec().into()),
                Object::Name(b"MysteryDecode".to_vec().into()),
            ],
        );
        assert_eq!(stream.get_plain_content().unwrap(), payload);

        // The in-place decoder must not drop an image codec from /Filter:
        // an image stream is left untouched and still decodes on demand.
        let mut stream = Stream::new(
            dictionary! {
                "Filter" => Object::Array(vec![Object::Name(b"DCTDecode".to_vec().into())]),
            },
            b"JPEG".to_vec(),
        );
        assert!(stream.decompress().is_err());
        assert_eq!(stream.filters().unwrap(), vec![&b"DCTDecode"[..]]);
        assert_eq!(stream.content, b"JPEG");
    }

    #[test]
    fn predictors_are_bounded_and_validated() {
        use crate::lopdf::dictionary;
        use crate::lopdf::DecompressError;

        fn params(predictor: i64, columns: i64, colors: i64, bits: i64) -> Dictionary {
            let mut params = Dictionary::new();
            params.set("Predictor", predictor);
            params.set("Columns", columns);
            params.set("Colors", colors);
            params.set("BitsPerComponent", bits);
            params
        }

        // A Flate stream whose `/DecodeParms` is the dictionary under test.
        // `compress` only writes `/Filter` when the data shrinks, and the
        // repeated payload guarantees that.
        fn flate_with_params(params: Dictionary) -> Stream {
            let mut stream = Stream::new(dictionary! {}, b"predictor payload ".repeat(20));
            stream.compress().expect("compress fixture");
            stream.dict.set("DecodeParms", Object::Dictionary(params));
            stream
        }

        // Negative parameters are rejected, not clamped to one (pdfium
        // GetAndCheckDecodeParams).
        for (predictor, columns, colors, bits) in
            [(2, -1, 1, 8), (2, 1, -1, 8), (2, 1, 1, -8), (12, 1, -1, 8)]
        {
            let stream = flate_with_params(params(predictor, columns, colors, bits));
            assert!(
                matches!(
                    stream.get_plain_content(),
                    Err(Error::Decompress(DecompressError::Predictor(_)))
                ),
                "predictor {predictor} params {columns}/{colors}/{bits}"
            );
        }

        // Unknown predictors are unsupported rather than silently ignored
        // (pdf.js predictor_stream.js:31-33).
        for predictor in [3, 9, 16, 255] {
            let stream = flate_with_params(params(predictor, 2, 1, 8));
            assert!(
                matches!(
                    stream.get_plain_content(),
                    Err(Error::Decompress(DecompressError::Predictor(_)))
                ),
                "predictor {predictor}"
            );
        }

        // Predictor 1 (and 0 or less) means no prediction, as in pdf.js.
        for predictor in [0, 1, -1] {
            let stream = flate_with_params(params(predictor, 1, 1, 8));
            assert_eq!(
                stream.get_plain_content().unwrap(),
                b"predictor payload ".repeat(20),
                "predictor {predictor}"
            );
        }

        // A row wider than the decoded data is rejected before sizing the two
        // row buffers; `/Columns` can otherwise request gigabytes per row.
        let stream = flate_with_params(params(12, 1_000_000_000, 1, 8));
        assert!(stream.get_plain_content().is_err());
    }

    #[test]
    fn signature_contents_are_never_encrypted_or_decrypted() {
        use crate::lopdf::dictionary;
        use crate::lopdf::encryption::{
            decrypt_object, encrypt_object, EncryptionState, EncryptionVersion, Permissions,
        };

        let mut document = Document::new();
        document.trailer.set(
            "ID",
            vec![
                Object::string_literal(vec![0u8; 16]),
                Object::string_literal(vec![1u8; 16]),
            ],
        );
        let state = EncryptionState::try_from(EncryptionVersion::V2 {
            document: &document,
            owner_password: "owner",
            user_password: "",
            key_length: 128,
            permissions: Permissions::all(),
        })
        .expect("encryption state");

        let raw_contents: [u8; 16] = *b"0123456789ABCDEF";
        let mut object = Object::Dictionary(dictionary! {
            "Type" => "Sig",
            "Contents" => Object::String(raw_contents.to_vec().into(), crate::lopdf::StringFormat::Hexadecimal),
            "Reason" => Object::string_literal(b"hello".to_vec()),
        });
        let id = (5, 0);
        encrypt_object(&state, id, &mut object).unwrap();
        {
            let dict = object.as_dict().unwrap();
            assert_eq!(
                dict.get(b"Contents").unwrap().as_str().unwrap(),
                raw_contents
            );
        }
        decrypt_object(&state, id, &mut object).unwrap();
        let dict = object.as_dict().unwrap();
        assert_eq!(
            dict.get(b"Contents").unwrap().as_str().unwrap(),
            raw_contents
        );
        assert_eq!(dict.get(b"Reason").unwrap().as_str().unwrap(), b"hello");
    }

    /// The shell reader resolves the page tree but leaves content and
    /// resources unmaterialised; `get_object` fetches them by xref on demand.
    #[test]
    fn shell_reader_loads_content_on_demand() {
        use lopdf::{dictionary, Document as LopdfDocument, LoadOptions, Object, Reader, Stream};

        let mut source = LopdfDocument::new();
        let pages_id = source.new_object_id();
        let font_id = source.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let content_id = source.add_object(Stream::new(
            dictionary! {},
            b"BT /F1 12 Tf 10 20 Td (hi) Tj ET".to_vec(),
        ));
        let page_id = source.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => Object::Reference(pages_id),
            "Contents" => Object::Reference(content_id),
            "Resources" => dictionary! {
                "Font" => dictionary! { "F1" => Object::Reference(font_id) },
            },
        });
        source.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![Object::Reference(page_id)],
                "Count" => 1,
            }),
        );
        let catalog_id = source.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => Object::Reference(pages_id),
        });
        source.trailer.set("Root", catalog_id);
        let mut bytes = Vec::new();
        source.save_to(&mut bytes).unwrap();

        let mut reader = Reader::owned_with_options(bytes, LoadOptions::default())
            .read_shell()
            .unwrap();
        assert_eq!(reader.document.get_pages().len(), 1);
        assert!(!reader.document.objects.contains_key(&content_id));
        let content = reader
            .get_object(content_id, &mut std::collections::HashSet::new())
            .unwrap();
        assert!(content.as_stream().is_ok());
        assert!(!reader.document.objects.contains_key(&font_id));
    }

    /// A range source is asked for the header, the cross-reference tail, the
    /// page-tree shell and (on demand) one content stream — not for an unused
    /// half-megabyte object in the middle of the file.
    #[test]
    fn a_range_source_fetches_only_the_shell_and_requested_objects() {
        use lopdf::{
            dictionary, Document as LopdfDocument, LoadOptions, Object, RangeSource, Reader, Stream,
        };
        use std::sync::{Arc, Mutex};

        #[derive(Debug)]
        struct RecordingSource {
            bytes: Vec<u8>,
            reads: Arc<Mutex<Vec<(usize, usize)>>>,
        }

        impl RangeSource for RecordingSource {
            fn len(&self) -> usize {
                self.bytes.len()
            }

            fn read(&self, offset: usize, len: usize) -> std::result::Result<Vec<u8>, String> {
                let end = offset.checked_add(len).ok_or("range overflow")?;
                self.reads.lock().unwrap().push((offset, end));
                self.bytes
                    .get(offset..end)
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| format!("read {offset}..{end} past {}", self.bytes.len()))
            }
        }

        let mut source = LopdfDocument::new();
        let pages_id = source.new_object_id();
        let font_id = source.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let content_id = source.add_object(Stream::new(
            dictionary! {},
            b"BT /F1 12 Tf 10 20 Td (hi) Tj ET".to_vec(),
        ));
        let page_id = source.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => Object::Reference(pages_id),
            "Contents" => Object::Reference(content_id),
            "Resources" => dictionary! {
                "Font" => dictionary! { "F1" => Object::Reference(font_id) },
            },
        });
        source.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![Object::Reference(page_id)],
                "Count" => 1,
            }),
        );
        let catalog_id = source.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => Object::Reference(pages_id),
        });
        // Never referenced: a lazy reader must not pull it in.
        let unused_id = source.add_object(Stream::new(dictionary! {}, vec![0u8; 512 * 1024]));
        source.trailer.set("Root", catalog_id);
        let mut bytes = Vec::new();
        source.save_to(&mut bytes).unwrap();
        let total = bytes.len();

        let reads = Arc::new(Mutex::new(Vec::new()));
        let recording = RecordingSource {
            bytes: bytes.clone(),
            reads: Arc::clone(&reads),
        };
        let mut reader = Reader::with_range_source(Box::new(recording), LoadOptions::default())
            .read_shell()
            .unwrap();
        assert_eq!(reader.document.get_pages().len(), 1);
        assert!(!reader.document.objects.contains_key(&unused_id));

        let content = reader
            .get_object(content_id, &mut std::collections::HashSet::new())
            .unwrap();
        assert_eq!(
            content.as_stream().unwrap().content,
            b"BT /F1 12 Tf 10 20 Td (hi) Tj ET"
        );

        // The wasm-side buffer is a parse window, not the file: mostly zeros
        // for a padded file must never be materialised.
        let (file_bytes, fetched_bytes, window_bytes) = reader.range_stats();
        assert_eq!(file_bytes, total);
        assert!(fetched_bytes < total / 2);
        assert!(window_bytes < total / 2);
        assert!(reader.is_sparse());

        let fetched: usize = reads
            .lock()
            .unwrap()
            .iter()
            .map(|(start, end)| end - start)
            .sum();
        assert!(
            fetched < bytes.len() / 2,
            "range reader fetched {fetched} of {} bytes",
            bytes.len()
        );
    }

    /// A shell document holds only the page tree, so its object count is a
    /// poor iteration bound; repeated page leaves must still be counted the
    /// same way the eager loader counts them (pdfium bug_680376 shape).
    /// A file with no `startxref`, no `xref`, and no `%%EOF` — just objects
    /// and a `trailer` — must be recovered by scanning (pdfium
    /// bug_1327884 fixture).  The reconstruction path must handle a
    /// malformed dict (`<</>`) and a stream with no `endstream`.
    #[test]
    fn reconstructs_without_startxref_or_eof() {
        use lopdf::{Document as LopdfDocument, Object};

        let bytes = b"%PDF\n1 0 obj<</Pages 2 0 R/AcroForm<</XFA 30 0 R>>>>2 0 obj<</>\n30 0 obj<<>>stream\n<xdp/>\nendobj\ntrailer<</Root 1 0 R>>";
        let document = LopdfDocument::load_mem(bytes).unwrap();
        assert_eq!(document.get_pages().len(), 0); // no page tree, but the load succeeds
        assert!(document.trailer.get(b"Root").is_ok());
    }

    #[test]
    fn repeated_page_leaves_survive_shell_loading() {
        use lopdf::{dictionary, Document as LopdfDocument, LoadOptions, Object, Reader, Stream};

        let mut source = LopdfDocument::new();
        let pages_id = source.new_object_id();
        let node_id = source.new_object_id();
        let content_id = source.add_object(Stream::new(dictionary! {}, Vec::new()));
        let page_id = source.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => node_id,
            "Contents" => Object::Reference(content_id),
        });
        source.objects.insert(
            node_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Parent" => pages_id,
                "Count" => 3,
                "Kids" => vec![
                    Object::Reference(page_id),
                    Object::Reference(page_id),
                    Object::Reference(page_id),
                ],
            }),
        );
        source.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![Object::Reference(node_id)],
                "Count" => 3,
            }),
        );
        let catalog_id = source.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => Object::Reference(pages_id),
        });
        source.trailer.set("Root", catalog_id);
        let mut bytes = Vec::new();
        source.save_to(&mut bytes).unwrap();

        let eager = LopdfDocument::load_mem(&bytes).unwrap();
        assert_eq!(eager.get_pages().len(), 3);
        let shell = Reader::owned_with_options(bytes, LoadOptions::default())
            .read_shell()
            .unwrap();
        assert_eq!(shell.document.get_pages().len(), 3);
    }

    /// A truncated producer may declare more `/Index` entries than the decoded
    /// xref-stream body holds. Complete records still resolve; the cut-off
    /// final record is dropped (pdfium leaves that object unresolved) instead
    /// of rejecting the whole file.
    #[test]
    fn a_truncated_xref_stream_keeps_complete_entries() {
        use lopdf::xref::{decode_xref_stream, XrefEntry};
        use lopdf::{dictionary, Object, Stream};

        let dict = dictionary! {
            "Size" => Object::Integer(3),
            "W" => vec![Object::Integer(1), Object::Integer(3), Object::Integer(2)],
            "Index" => vec![Object::Integer(0), Object::Integer(3)],
        };
        let content = vec![
            1, 0, 0, 9, 0, 0, // object 0: offset 9, generation 0
            1, 0, 0, 20, 0, 1, // object 1: offset 20, generation 1
            1, 0, 0, 30, // object 2: only 4 of the 6 bytes it needs
        ];
        let (xref, _) = decode_xref_stream(Stream::new(dict, content)).unwrap();
        assert!(matches!(
            xref.get(0),
            Some(XrefEntry::Normal {
                offset: 9,
                generation: 0
            })
        ));
        assert!(matches!(
            xref.get(1),
            Some(XrefEntry::Normal {
                offset: 20,
                generation: 1
            })
        ));
        assert!(xref.get(2).is_none());
    }

    /// The last predictor row of a cross-reference stream may be cut short.
    /// The bytes that are present decode, matching pdfium's PngPredictor,
    /// which sizes its last output row from the remainder; the partial record
    /// that results is then dropped or resolved by the xref reader.
    #[test]
    fn a_truncated_predictor_row_is_decoded() {
        use lopdf::filters::png::decode_frame;

        let mut content = Vec::new();
        content.push(0);
        content.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
        content.push(0);
        content.extend_from_slice(&[8, 9, 10, 11, 12, 13, 14]);
        // A valid Up row whose payload is cut short: three bytes remain.
        content.extend_from_slice(&[2, 0xAA, 0xAA, 0xAA]);
        let mut expected = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
        expected.extend_from_slice(&[0xAA + 8, 0xAA + 9, 0xAA + 10]);
        assert_eq!(decode_frame(&content, 1, 7).unwrap(), expected);
    }

    /// A file with no usable cross-reference table is rebuilt from
    /// `N G obj` headers. Damaged producers concatenate objects
    /// (`endobj 2 0 obj`, `>>2 0 obj`) without a line break, so the scan
    /// must accept a header anywhere a token can start, and a comment
    /// between `trailer` and its dictionary is whitespace.
    #[test]
    fn recovery_scans_concatenated_objects_and_commented_trailers() {
        let bytes = b"%PDF-1.4\n\
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Type/Pages/Kids[\
<</Type/Page/Parent 2 0 R/MediaBox[0 0 100 100]>>]/Count 1>>endobj\n\
xref % no entries provided\n\
trailer % The trailer part.\n\
<</Size 3/Root 1 0 R>>\n\
startxref\n0\n%%EOF\n";
        let document = lopdf::Document::load_mem(bytes).unwrap();
        assert_eq!(document.get_pages().len(), 1);
    }

    /// A stream with no `endstream` and no `/Length` is bounded at its
    /// `endobj`; the bytes after it (including the trailer) stay reachable
    /// and a fake `stream` inside the binary payload cannot swallow them.
    #[test]
    fn recovery_bounds_an_unterminated_stream_at_endobj() {
        let bytes = b"%PDF-1.4\n\
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Type/Pages/Kids[\
<</Type/Page/Parent 2 0 R/MediaBox[0 0 100 100]>>]/Count 1>>endobj \
3 0 obj<</Subtype/Image>>stream\n(binary content\nendobj\n\
trailer<</Size 4/Root 1 0 R>>\n%%EOF\n";
        let document = lopdf::Document::load_mem(bytes).unwrap();
        assert_eq!(document.get_pages().len(), 1);
    }

    /// When `/V` is 4+ and `/StmF` and `/StrF` are `/Identity`, pdfium accepts
    /// the document without a password check (`OnInit` returns true when the
    /// cipher is `kNone`): content and strings are plaintext, only `/EFF`
    /// embedded files are encrypted.  A file with real `/O` and `/U` values
    /// therefore still loads, and still counts as encrypted for writing.
    #[test]
    fn identity_crypt_filters_load_without_a_password() {
        let bytes = b"%PDF-1.7\n\
1 0 obj<</Type/Catalog/Pages 3 0 R>>endobj \
3 0 obj<</Type/Pages/Kids[4 0 R]/Count 1>>endobj \
4 0 obj<</Type/Page/Parent 3 0 R/MediaBox[0 0 100 100]>>endobj \
5 0 obj<</Filter/Standard/V 4/R 4/Length 128\
/CF<</StdCF<</CFM/AESV2/Length 16>>>>\
/StmF/Identity/StrF/Identity\
/O<0000000000000000000000000000000000000000000000000000000000000000>\
/U<1111111111111111111111111111111111111111111111111111111111111111>\
/P -1028>>endobj\n\
trailer<</Size 6/Root 1 0 R/Encrypt 5 0 R>>\n%%EOF\n";
        let document = lopdf::Document::load_mem(bytes).unwrap();
        assert_eq!(document.get_pages().len(), 1);
        assert!(document.was_encrypted());
        // The /Encrypt dictionary is stripped after load, so a plain write
        // would lose it; the writer still refuses via `was_encrypted`.
        assert!(!document.is_encrypted());
    }

    /// A stray `(` that never closes must not be treated as a string: doing so
    /// would hide every later object, including an appended revision that
    /// supersedes an earlier one (pdf.js renders the later `XXXX` object in
    /// `1m_same_xxxx.pdf`).
    #[test]
    fn an_unterminated_string_does_not_hide_later_revisions() {
        let bytes = b"%PDF-1.4\n\
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj \
2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj \
3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 100 100]>>endobj \
4 0 obj<</Resources 57a ((\n\
3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj \
trailer<</Root 1 0 R>>\n%%EOF\n";
        let document = lopdf::Document::load_mem(bytes).unwrap();
        let page = document
            .get_object((3, 0))
            .and_then(lopdf::Object::as_dict)
            .unwrap();
        let media = page.get(b"MediaBox").unwrap().as_array().unwrap();
        assert_eq!(media.first().unwrap().as_i64().unwrap(), 0);
        assert_eq!(media.get(2).unwrap().as_i64().unwrap(), 200);
    }

    /// A missing `]` closes the array at the enclosing `>>` without consuming
    /// it, as pdfium's loose object parser does, so the page tree survives.
    #[test]
    fn a_missing_array_bracket_ends_at_the_dictionary_close() {
        let bytes = b"%PDF-1.4\n\
1 0 obj<</Pages 3 0 R>>endobj 3 0 obj<</Kids[4 0 R>>endobj \
4 0 obj<</Contents 6 0 R/Resources 7 0 R>>endobj \
trailer<</Root 1 0 R>>\n%%EOF\n";
        let document = lopdf::Document::load_mem(bytes).unwrap();
        assert_eq!(document.get_pages().len(), 1);
    }
}
