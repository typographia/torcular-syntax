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

/// How the open path treats a damaged cross-reference section.
///
/// `Strict` is the default and keeps today's behaviour: the stored table is
/// used when it resolves, and the single existing rebuild-by-scanning path is
/// attempted only when it does not.
///
/// `Scan` asks for that same rebuild up front (`LoadOptions::force_reconstruct`)
/// even when the stored table resolves.  It does **not** add a second recovery
/// mechanism; the only recovery path is the one already in the reader.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecoveryPolicy {
    #[default]
    Strict,
    Scan,
}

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

fn options(password: Option<&str>, policy: RecoveryPolicy) -> LoadOptions {
    options_with_pubsec_key(password, policy, None)
}

fn options_with_pubsec_key(
    password: Option<&str>,
    policy: RecoveryPolicy,
    pubsec_file_key: Option<Vec<u8>>,
) -> LoadOptions {
    LoadOptions {
        max_decompressed_size: Some(DEFAULT_MAX_DECOMPRESSED_SIZE),
        intern_dictionaries: true,
        password: password.map(str::to_string),
        force_reconstruct: policy == RecoveryPolicy::Scan,
        pubsec_file_key,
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

    /// Like [`LazyDocument::open_file`], choosing the cross-reference recovery
    /// policy.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file_with_policy(path: impl AsRef<Path>, policy: RecoveryPolicy) -> Result<Self> {
        Self::open_file_with_password_and_policy(path, None, policy)
    }

    /// Like [`LazyDocument::open_file`], with a password for encrypted PDFs.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file_with_password(path: impl AsRef<Path>, password: Option<&str>) -> Result<Self> {
        Self::open_file_with_password_and_policy(path, password, RecoveryPolicy::Strict)
    }

    /// Like [`LazyDocument::open_file_with_password`], choosing the
    /// cross-reference recovery policy.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file_with_password_and_policy(
        path: impl AsRef<Path>,
        password: Option<&str>,
        policy: RecoveryPolicy,
    ) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let length = file.metadata()?.len() as usize;
        let source = FileRangeSource {
            file: Mutex::new(file),
            length,
        };
        let reader =
            Reader::with_range_source(Box::new(source), options(password, policy)).read_shell()?;
        Ok(Self { reader })
    }

    /// Like [`LazyDocument::open_file_with_password`], but unlocks an
    /// Adobe.PubSec document with an already-unwrapped file-encryption key
    /// (see `torcular_content::pubsec`).  The key is used while reading the
    /// shell and page objects on demand.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file_with_pubsec_key(path: impl AsRef<Path>, key: Vec<u8>) -> Result<Self> {
        Self::open_file_with_pubsec_key_and_policy(path, key, RecoveryPolicy::Strict)
    }

    /// Like [`LazyDocument::open_file_with_pubsec_key`], choosing the
    /// cross-reference recovery policy.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file_with_pubsec_key_and_policy(
        path: impl AsRef<Path>,
        key: Vec<u8>,
        policy: RecoveryPolicy,
    ) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let length = file.metadata()?.len() as usize;
        let source = FileRangeSource {
            file: Mutex::new(file),
            length,
        };
        let reader = Reader::with_range_source(
            Box::new(source),
            options_with_pubsec_key(None, policy, Some(key)),
        )
        .read_shell()?;
        Ok(Self { reader })
    }

    /// Opens an in-memory buffer lazily.  The buffer is still resident, but
    /// unused objects are not parsed; a file source is preferable for large
    /// documents.
    pub fn open_bytes(bytes: Vec<u8>) -> Result<Self> {
        Self::open_bytes_with_policy(bytes, RecoveryPolicy::Strict)
    }

    /// Like [`LazyDocument::open_bytes`], choosing the cross-reference recovery
    /// policy.
    pub fn open_bytes_with_policy(bytes: Vec<u8>, policy: RecoveryPolicy) -> Result<Self> {
        let reader = Reader::owned_with_options(bytes, options(None, policy)).read_shell()?;
        Ok(Self { reader })
    }

    /// The eager shell: catalog, page tree, page dictionaries and `/Info`.
    pub fn shell(&self) -> &Document {
        &self.reader.document
    }

    /// Drop parse-time caches between page documents.  The shell and page
    /// tree stay resident; fetched ranges and decoded object streams are
    /// re-fetched on demand.
    pub fn clear_page_caches(&mut self) {
        self.reader.clear_parse_caches();
    }

    /// Number of bytes fetched from the source so far and the logical file
    /// length, for diagnostics.
    pub fn stats(&self) -> (usize, usize) {
        let (length, fetched, _) = self.reader.range_stats();
        (length, fetched)
    }

    /// Builds a document containing the shell plus the transitive closure of
    /// one page, skipping every other page so that /Parent and /Kids cannot
    /// pull in siblings.
    ///
    /// The exclusion is by object id, not by dictionary key name.  Resource
    /// names are arbitrary; a tiling pattern is commonly named `/P`, and
    /// skipping every key spelled `P` dropped such a pattern from the
    /// closure (rendering then failed with `ObjectNotFound`).
    pub fn page_document(&mut self, page_id: ObjectId) -> Result<Document> {
        let shell = self.reader.document.clone();
        let skip_pages: HashSet<ObjectId> = shell
            .get_pages()
            .values()
            .copied()
            .filter(|id| *id != page_id)
            .collect();
        let mut document = self.closure_with_pages(&shell, &[page_id], &[], &skip_pages)?;
        // The form model is catalog-level: a dynamic-XFA page keeps its
        // template in the catalog's /AcroForm, outside the page closure.  The
        // renderer cannot decide that the page only carries the fallback
        // content without it, so load that closure too when the catalog asks
        // for rendering.  Pages stay excluded, like `catalog_document`.
        let needs_rendering = document
            .catalog()
            .ok()
            .is_some_and(|catalog| catalog.get(b"NeedsRendering").is_ok());
        if needs_rendering {
            self.extend_catalog_keys(&mut document, &[b"AcroForm"])?;
        }
        Ok(document)
    }

    /// Extends a page document with the closure of the named catalog entries.
    /// Pages themselves stay excluded, exactly like `catalog_document`.
    fn extend_catalog_keys(&mut self, document: &mut Document, keys: &[&[u8]]) -> Result<()> {
        let seeds = {
            let Some(root) = document
                .trailer
                .get(b"Root")
                .and_then(Object::as_reference)
                .ok()
            else {
                return Ok(());
            };
            let Some(Object::Dictionary(catalog)) = document.objects.get(&root) else {
                return Ok(());
            };
            let mut seeds = Vec::new();
            let mut seen_dicts = HashSet::new();
            for key in keys {
                if let Ok(value) = catalog.get(key) {
                    collect_seed(value, &mut seeds, &mut seen_dicts);
                }
            }
            seeds
        };
        if seeds.is_empty() {
            return Ok(());
        }
        let skip_pages: HashSet<ObjectId> = document.get_pages().values().copied().collect();
        self.extend_closure(document, &seeds, &[b"Kids", b"P"], &skip_pages)?;
        document.inline_indirect_decode_params();
        Ok(())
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
            if let Ok(value) = catalog.get(key) {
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

    /// The page closure plus the structure elements that name this page.
    ///
    /// Loading the whole `/StructTreeRoot` closure for one page is expensive
    /// (and adversarial documents can make it enormous).  The page's
    /// `/StructParents` entry names the parent-tree array; its slots point at
    /// the owning structure elements.  Fetch only those elements, their `/P`
    /// ancestors and their `/A` attribute dictionaries, so `/K` order can be
    /// reconstructed from the fetched chain.
    pub fn page_document_with_structure(&mut self, page_id: ObjectId) -> Result<Document> {
        let mut document = self.page_document(page_id)?;
        let Some(root) = document
            .trailer
            .get(b"Root")
            .and_then(Object::as_reference)
            .ok()
        else {
            return Ok(document);
        };
        let Some(catalog) = document.get_dictionary(root).ok() else {
            return Ok(document);
        };
        let Some(struct_root) = catalog
            .get(b"StructTreeRoot")
            .and_then(Object::as_reference)
            .ok()
        else {
            return Ok(document);
        };
        self.fetch_object_into(&mut document, struct_root);

        let Some(root_dict) = document.get_dictionary(struct_root).ok() else {
            return Ok(document);
        };
        let role_map = root_dict
            .get(b"RoleMap")
            .and_then(Object::as_reference)
            .ok();
        let parent_tree = root_dict
            .get(b"ParentTree")
            .and_then(Object::as_reference)
            .ok();
        if let Some(role_map) = role_map {
            self.fetch_object_into(&mut document, role_map);
        }

        let Some(key) = document
            .get_dictionary(page_id)
            .ok()
            .and_then(|page| page.get(b"StructParents").and_then(Object::as_i64).ok())
            .and_then(|key| u32::try_from(key).ok())
        else {
            return Ok(document);
        };
        let Some(parent_tree) = parent_tree else {
            return Ok(document);
        };
        let Some(entries) = self.parent_tree_entries(&mut document, parent_tree, key) else {
            return Ok(document);
        };

        let mut elements = Vec::new();
        for entry in entries {
            if let Object::Reference(id) = entry {
                elements.push(id);
            }
        }
        for id in elements {
            self.fetch_ancestor_chain(&mut document, id, struct_root);
        }
        Ok(document)
    }

    fn fetch_object_into(&mut self, document: &mut Document, id: ObjectId) {
        if document.objects.contains_key(&id) {
            return;
        }
        if let Ok(object) = self.reader.get_object(id, &mut HashSet::new()) {
            document.objects.insert(id, object);
        }
    }

    /// Walk `/P` from a page-owned structure element to the root, fetching the
    /// chain.  Attribute dictionaries are fetched as well because /ActualText
    /// and /Alt live on them.
    fn fetch_ancestor_chain(&mut self, document: &mut Document, start: ObjectId, root: ObjectId) {
        let mut current = start;
        let mut visited = HashSet::new();
        while current != root && visited.insert(current) {
            self.fetch_object_into(document, current);
            let Some(dict) = document.get_dictionary(current).ok() else {
                break;
            };
            let attributes = dict.get(b"A").and_then(Object::as_reference).ok();
            let parent = dict.get(b"P").and_then(Object::as_reference).ok();
            if let Some(attributes) = attributes {
                self.fetch_object_into(document, attributes);
            }
            let Some(parent) = parent else {
                break;
            };
            current = parent;
        }
        self.fetch_object_into(document, root);
    }

    /// Find one `/StructParents` array in the parent-tree number tree without
    /// following the array's structure-element references.
    fn parent_tree_entries(
        &mut self,
        document: &mut Document,
        node: ObjectId,
        key: u32,
    ) -> Option<Vec<Object>> {
        self.fetch_object_into(document, node);
        let dict = document.get_dictionary(node).ok()?;
        let nums = dict.get(b"Nums").ok().and_then(|value| match value {
            Object::Array(array) => Some(array.clone()),
            Object::Reference(id) => document
                .get_object(*id)
                .and_then(Object::as_array)
                .ok()
                .cloned(),
            _ => None,
        });
        if let Some(nums) = nums {
            for pair in nums.chunks(2) {
                if pair.first().and_then(|value| value.as_i64().ok()) == Some(i64::from(key)) {
                    return pair.get(1).and_then(|value| match value {
                        Object::Array(array) => Some(array.clone()),
                        Object::Reference(id) => {
                            self.fetch_object_into(document, *id);
                            document
                                .get_object(*id)
                                .and_then(Object::as_array)
                                .ok()
                                .cloned()
                        }
                        _ => None,
                    });
                }
            }
        }
        let kids = dict.get(b"Kids").ok().and_then(|value| match value {
            Object::Array(array) => Some(array.clone()),
            Object::Reference(id) => document
                .get_object(*id)
                .and_then(Object::as_array)
                .ok()
                .cloned(),
            _ => None,
        });
        if let Some(kids) = kids {
            for kid in kids {
                if let Object::Reference(id) = kid {
                    if let Some(found) = self.parent_tree_entries(document, id, key) {
                        return Some(found);
                    }
                }
            }
        }
        None
    }

    fn closure_with_pages(
        &mut self,
        shell: &Document,
        seeds: &[ObjectId],
        skip: &[&[u8]],
        skip_pages: &HashSet<ObjectId>,
    ) -> Result<Document> {
        let mut document = shell.clone();
        self.extend_closure(&mut document, seeds, skip, skip_pages)?;
        // An indirect `/DecodeParms` cannot be resolved by the stream decoder
        // (it has no document); the eager loader does this once after load.
        document.inline_indirect_decode_params();
        Ok(document)
    }

    /// Add the transitive closure of `seeds` to an existing document.  Objects
    /// already present are traversed but not fetched again.
    fn extend_closure(
        &mut self,
        document: &mut Document,
        seeds: &[ObjectId],
        skip: &[&[u8]],
        skip_pages: &HashSet<ObjectId>,
    ) -> Result<()> {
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
        Ok(())
    }
}

fn collect_seed(value: &Object, seeds: &mut Vec<ObjectId>, seen_dicts: &mut HashSet<usize>) {
    match value {
        Object::Reference(id) => seeds.push(*id),
        Object::Array(_) | Object::Dictionary(_) => collect_refs(value, &[], seeds, seen_dicts),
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
    let identity = dict.as_ptr() as *const _ as usize;
    if !seen_dicts.insert(identity) {
        return;
    }
    // /Parent and /Kids are structural only on page-tree nodes.  Matching
    // those names everywhere would also drop a resource whose name happens to
    // be "P" or "Kids" (resource names are arbitrary).
    let page_tree_node = dict
        .get(b"Type")
        .and_then(Object::as_name)
        .map(|name| name == b"Page" || name == b"Pages")
        .unwrap_or(false);
    for (key, value) in dict.iter() {
        let name = key.as_slice();
        if skip.contains(&name) {
            continue;
        }
        if page_tree_node && (name == b"Parent" || name == b"Kids") {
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

    /// Page attributes are often indirect (`/MediaBox 1897 0 R` - one object
    /// shared by every page, as xdvipdfmx writes it).  The shell is what
    /// `document_info` reads them from, so it has to resolve them; without
    /// that every page fell back to US Letter and an A4 thesis rendered
    /// 612x792 in the wrong shape.
    #[test]
    fn the_shell_resolves_an_indirect_media_box() {
        let mut document = Document::new();
        let pages_id = document.new_object_id();
        let media_id = document.add_object(Object::Array(vec![
            Object::Real(0.0),
            Object::Real(0.0),
            Object::Real(595.28),
            Object::Real(841.89),
        ]));
        let content_id = document.add_object(Stream::new(dictionary! {}, b"".to_vec()));
        let page_id = document.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => Object::Reference(media_id),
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

        let lazy = LazyDocument::open_bytes(bytes).unwrap();
        let shell = lazy.shell();
        assert!(
            shell.objects.contains_key(&media_id),
            "the shell must fetch the /MediaBox object it refers to"
        );
        let media = shell
            .get_dictionary(page_id)
            .unwrap()
            .get_deref(b"MediaBox", shell)
            .unwrap();
        assert_eq!(media.as_array().unwrap().len(), 4);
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
        assert!(page
            .get_dictionary(page_id)
            .unwrap()
            .get(b"Resources")
            .is_ok());
    }

    /// A tiling pattern is commonly named `/P`.  The page closure used to
    /// skip every dictionary key spelled `P` (to avoid the page-tree
    /// `/Parent`) and therefore dropped the pattern object; rendering then
    /// reported `ObjectNotFound` for the `5 0 R` pattern stream.
    #[test]
    fn a_pattern_resource_named_p_is_in_the_page_closure() {
        let mut document = Document::new();
        let pages_id = document.new_object_id();
        let pattern_id = document.add_object(Stream::new(
            dictionary! {
                "Type" => "Pattern",
                "PatternType" => 1,
                "PaintType" => 1,
                "TilingType" => 1,
                "BBox" => vec![0.into(), 0.into(), 10.into(), 10.into()],
                "XStep" => 10,
                "YStep" => 10,
            },
            b"0 0 1 rg 0 0 5 10 re f".to_vec(),
        ));
        let resources_id = document.add_object(dictionary! {
            "Pattern" => dictionary! { "P" => pattern_id },
        });
        let content_id = document.add_object(Stream::new(
            dictionary! {},
            b"/Pattern cs /P scn 0 0 10 10 re f".to_vec(),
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

        let mut lazy = LazyDocument::open_bytes(bytes).unwrap();
        let page = lazy.page_document(page_id).unwrap();
        assert!(
            page.objects.contains_key(&pattern_id),
            "the /P pattern resource must be fetched for the page"
        );
        assert!(page.get_object(pattern_id).is_ok());
    }

    /// The closure walks /Parent and /Kids, so it must exclude the other page
    /// objects by id rather than trusting a key-name blacklist.
    #[test]
    fn the_page_closure_excludes_sibling_pages() {
        let mut document = Document::new();
        let pages_id = document.new_object_id();
        let content_id = document.add_object(Stream::new(dictionary! {}, b"q Q".to_vec()));
        let sibling_content_id = document.add_object(Stream::new(dictionary! {}, b"q Q".to_vec()));
        let first = document.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
        });
        let second = document.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => sibling_content_id,
        });
        document.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![Object::Reference(first), Object::Reference(second)],
                "Count" => 2,
            }),
        );
        let catalog_id = document.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        document.trailer.set("Root", catalog_id);
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();

        let mut lazy = LazyDocument::open_bytes(bytes).unwrap();
        let page = lazy.page_document(first).unwrap();
        assert!(page.objects.contains_key(&content_id));
        // Page dictionaries are part of the shell; their content must not be.
        assert!(!page.objects.contains_key(&sibling_content_id));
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
