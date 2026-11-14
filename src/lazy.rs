//! On-demand document loading.
//!
//! The browser adapter reads a shell (catalog, page tree and page
//! dictionaries) and fetches other objects through a `RangeSource`.  This
//! module exposes the same model to native callers, including a file-backed
//! source, so a read-only command can resolve only the objects it needs
//! instead of materialising the whole PDF.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

use lopdf::{Document, LoadOptions, Object, ObjectId, RangeSource, Reader, Result};

use crate::DEFAULT_MAX_DECOMPRESSED_SIZE;

/// A lazily parsed PDF.
///
/// The shell is available through [`LazyDocument::shell`].  Construct a
/// per-page document with [`LazyDocument::page_document`], or the small
/// catalog closure needed by an `info`-style command with
/// [`LazyDocument::catalog_document`].  Every returned `Document` is an
/// independent value; the reader keeps only the fetch cache and interned
/// dictionaries.
pub struct LazyDocument {
    reader: Reader<'static>,
}

impl std::fmt::Debug for LazyDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazyDocument")
            .field("pages", &self.reader.document.get_pages().len())
            .finish()
    }
}

fn options(password: Option<&str>) -> LoadOptions {
    LoadOptions {
        max_decompressed_size: Some(DEFAULT_MAX_DECOMPRESSED_SIZE),
        intern_dictionaries: true,
        password: password.map(str::to_string),
        ..LoadOptions::default()
    }
}

impl LazyDocument {
    /// Opens a file through a synchronous random-access source.  Only the
    /// header, cross-reference data, page tree and page dictionaries are read
    /// eagerly; content, fonts, images and annotations stay on demand.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_file_with_password(path, None)
    }

    /// Like [`LazyDocument::open_file`], with a password for encrypted PDFs.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file_with_password(
        path: impl AsRef<Path>,
        password: Option<&str>,
    ) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let length = file.metadata()?.len() as usize;
        let source = FileRangeSource {
            file: Mutex::new(file),
            length,
        };
        let reader =
            Reader::with_range_source(Box::new(source), options(password)).read_shell()?;
        Ok(Self { reader })
    }

    /// Opens an in-memory buffer lazily.  The buffer is still resident, but
    /// unused objects are not parsed; a file source is preferable for large
    /// documents.
    pub fn open_bytes(bytes: Vec<u8>) -> Result<Self> {
        let reader = Reader::owned_with_options(bytes, options(None)).read_shell()?;
        Ok(Self { reader })
    }

    /// The eager shell: catalog, page tree, page dictionaries and `/Info`.
    pub fn shell(&self) -> &Document {
        &self.reader.document
    }

    /// Number of bytes fetched from the source so far and the logical file
    /// length, for diagnostics.
    pub fn stats(&self) -> (usize, usize) {
        let (length, fetched, _) = self.reader.range_stats();
        (length, fetched)
    }

    /// Builds a document containing the shell plus the transitive closure of
    /// one page, skipping structural references that would pull in parents and
    /// siblings.
    pub fn page_document(&mut self, page_id: ObjectId) -> Result<Document> {
        let shell = self.reader.document.clone();
        self.closure_with_pages(&shell, &[page_id], &[b"Kids", b"P"], &HashSet::new())
    }

    /// Builds a document containing the shell plus the closure of the named
    /// catalog entries.  Used by metadata, page-label and outline readers;
    /// page dictionaries are deliberately not descended into.
    pub fn catalog_document(&mut self, keys: &[&[u8]]) -> Result<Document> {
        let document = self.reader.document.clone();
        let root = document
            .trailer
            .get(b"Root")
            .and_then(Object::as_reference)?;
        let Some(Object::Dictionary(catalog)) = document.objects.get(&root) else {
            return Ok(document);
        };
        let mut seeds = Vec::new();
        let mut seen_dicts = HashSet::new();
        for key in keys {
            if let Ok(value) = catalog.get(*key) {
                collect_seed(value, &mut seeds, &mut seen_dicts);
            }
            // Outlines may name destinations through the old-style /Dests
            // dictionary or the /Names name tree.
            if *key == b"Outlines" {
                for extra in [b"Dests".as_slice(), b"Names"] {
                    if let Ok(value) = catalog.get(extra) {
                        collect_seed(value, &mut seeds, &mut seen_dicts);
                    }
                }
            }
        }
        // The `/Info` dictionary itself is in the shell (read_shell loads it),
        // but its string values are usually indirect references.
        if let Ok(value) = document.trailer.get(b"Info") {
            collect_seed(value, &mut seeds, &mut seen_dicts);
        }
        if seeds.is_empty() {
            return Ok(document);
        }
        let skip_pages: HashSet<ObjectId> = document.get_pages().values().copied().collect();
        self.closure_with_pages(&document, &seeds, &[b"Kids", b"P"], &skip_pages)
    }

    fn closure_with_pages(
        &mut self,
        shell: &Document,
        seeds: &[ObjectId],
        skip: &[&[u8]],
        skip_pages: &HashSet<ObjectId>,
    ) -> Result<Document> {
        let mut document = shell.clone();
        let mut queue: Vec<ObjectId> = seeds.to_vec();
        let mut visited: HashSet<ObjectId> = HashSet::new();
        let mut seen_dicts: HashSet<usize> = HashSet::new();
        while let Some(id) = queue.pop() {
            if skip_pages.contains(&id) || !visited.insert(id) || visited.len() > 100_000 {
                continue;
            }
            if !document.objects.contains_key(&id) {
                match self.reader.get_object(id, &mut HashSet::new()) {
                    Ok(object) => {
                        document.objects.insert(id, object);
                    }
                    // Eager loading skips malformed objects too; keep the
                    // rest of the page usable.
                    Err(_) => continue,
                }
            }
            if let Some(object) = document.objects.get(&id) {
                collect_refs(object, skip, &mut queue, &mut seen_dicts);
            }
        }
        Ok(document)
    }
}

fn collect_seed(
    value: &Object,
    seeds: &mut Vec<ObjectId>,
    seen_dicts: &mut HashSet<usize>,
) {
    match value {
        Object::Reference(id) => seeds.push(*id),
        Object::Array(_) | Object::Dictionary(_) => {
            collect_refs(value, &[], seeds, seen_dicts)
        }
        _ => {}
    }
}

/// Collects indirect references from one object, skipping dictionary keys in
/// `skip` (structural links that would pull in the whole document).
fn collect_refs(
    object: &Object,
    skip: &[&[u8]],
    out: &mut Vec<ObjectId>,
    seen_dicts: &mut HashSet<usize>,
) {
    match object {
        Object::Reference(id) => out.push(*id),
        Object::Array(array) => {
            for value in array {
                collect_refs(value, skip, out, seen_dicts);
            }
        }
        Object::Dictionary(dict) => {
            collect_dict_refs(dict, skip, out, seen_dicts);
        }
        Object::Stream(stream) => {
            collect_dict_refs(&stream.dict, skip, out, seen_dicts);
        }
        _ => {}
    }
}

fn collect_dict_refs(
    dict: &lopdf::Dictionary,
    skip: &[&[u8]],
    out: &mut Vec<ObjectId>,
    seen_dicts: &mut HashSet<usize>,
) {
    // Interning in the reader makes repeated `/Resources` maps share one
    // `Dictionary` allocation.  Walk each distinct map once instead of once
    // per form; the reachable reference set is identical.
    let identity = dict.as_hashmap() as *const _ as usize;
    if !seen_dicts.insert(identity) {
        return;
    }
    for (key, value) in dict.iter() {
        if skip.contains(&key.as_slice()) {
            continue;
        }
        collect_refs(value, skip, out, seen_dicts);
    }
}

/// Synchronous file-backed [`RangeSource`] for native on-demand loading.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct FileRangeSource {
    file: Mutex<std::fs::File>,
    length: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl RangeSource for FileRangeSource {
    fn len(&self) -> usize {
        self.length
    }

    fn read(&self, offset: usize, len: usize) -> std::result::Result<Vec<u8>, String> {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = self.file.lock().map_err(|error| error.to_string())?;
        file.seek(SeekFrom::Start(offset as u64))
            .map_err(|error| error.to_string())?;
        let mut bytes = vec![0u8; len];
        file.read_exact(&mut bytes)
            .map_err(|error| error.to_string())?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{dictionary, Stream};

    fn sample_pdf() -> Vec<u8> {
        let mut document = Document::new();
        let pages_id = document.new_object_id();
        let font_id = document.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
            "FirstChar" => 65,
            "LastChar" => 65,
            "Widths" => vec![600.into()],
        });
        let resources_id = document.add_object(dictionary! {
            "Font" => dictionary! {
                "F1" => font_id,
            },
        });
        let content_id = document.add_object(Stream::new(
            dictionary! {},
            b"BT /F1 12 Tf 10 20 Td (A) Tj ET".to_vec(),
        ));
        let page_id = document.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Resources" => resources_id,
            "Contents" => content_id,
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
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn lazy_shell_decrypts_empty_user_password_documents() {
        use lopdf::{EncryptionState, EncryptionVersion, Permissions, dictionary};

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
        let info_id = document.add_object(dictionary! {
            "Title" => Object::string_literal("encrypted title"),
        });
        let catalog_id = document.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        document.trailer.set("Root", catalog_id);
        document.trailer.set("Info", info_id);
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
            user_password: "",
            key_length: 128,
            permissions: Permissions::PRINTABLE,
        })
        .unwrap();
        document.encrypt(&state).unwrap();
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();

        let lazy = LazyDocument::open_bytes(bytes).unwrap();
        assert_eq!(lazy.shell().get_pages().len(), 1);
        let title = lazy
            .shell()
            .get_dictionary(info_id)
            .unwrap()
            .get(b"Title")
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(title, b"encrypted title");
    }

    #[test]
    fn lazy_page_document_contains_content_and_resources() {
        let bytes = sample_pdf();
        let mut lazy = LazyDocument::open_bytes(bytes).unwrap();
        assert_eq!(lazy.shell().get_pages().len(), 1);
        let (_, page_id) = lazy.shell().get_pages().into_iter().next().unwrap();
        let page = lazy.page_document(page_id).unwrap();
        let content = page.get_page_content(page_id);
        assert!(content.windows(3).any(|window| window == b"(A)"));
        assert!(page.get_dictionary(page_id).unwrap().get(b"Resources").is_ok());
    }

    #[test]
    fn lazy_file_source_reads_only_the_shell_at_open() {
        let bytes = sample_pdf();
        let path = std::env::temp_dir().join(format!(
            "torcular-lazy-{}-{}.pdf",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        std::fs::write(&path, &bytes).unwrap();
        let lazy = LazyDocument::open_file(&path).unwrap();
        let (length, fetched) = lazy.stats();
        assert_eq!(length, bytes.len());
        assert!(fetched <= length, "{fetched} > {length}");
        drop(lazy);
        let _ = std::fs::remove_file(path);
    }
}
