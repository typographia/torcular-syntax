//! L0 — the PDF object layer.
//!
//! The implementation is the vendored `lopdf` fork under `vendor/lopdf`; this
//! crate is the stable facade.  It adds the header/version helpers Torcular
//! needs and gives us one place to replace reader, xref or writer modules
//! without changing every consumer.
//!
//! Keeping the facade thin is deliberate: when the vendored fork is ready to
//! expose a different object model, only this crate's public surface changes.

pub use lopdf;
pub use lopdf::{
    Dictionary, Document, Error, IncrementalDocument, LoadOptions, Object, ObjectId, Result,
    SaveOptions, Stream,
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
/// The header is allowed to be preceded by junk, so this scans rather than
/// assuming offset zero.
pub fn header_version(bytes: &[u8]) -> Option<PdfVersion> {
    let window = &bytes[..bytes.len().min(1024)];
    let marker = b"%PDF-";
    let start = window.windows(marker.len()).position(|w| w == marker)?;
    let rest = &window[start + marker.len()..];
    let end = rest
        .iter()
        .position(|b| !(b.is_ascii_digit() || *b == b'.'))
        .unwrap_or(rest.len());
    PdfVersion::parse(std::str::from_utf8(&rest[..end]).ok()?)
}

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
    pub fn document(&self) -> Result<Document> {
        Document::load_mem(&self.bytes)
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
    fn file_keeps_the_bytes() {
        let file = PdfFile::from_bytes(b"%PDF-1.6\n".to_vec());
        assert_eq!(file.version, Some(PdfVersion { major: 1, minor: 6 }));
        assert_eq!(file.len(), 9);
        assert!(!file.is_empty());
    }
}
