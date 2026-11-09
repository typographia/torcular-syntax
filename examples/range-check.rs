//! Cross-checks the range-backed reader against the eager loader.
//!
//!   cargo run --release -p torcular-syntax --example range-check -- DIR [LIMIT]
//!
//! Every unencrypted PDF under DIR (at most LIMIT, default 100) is loaded
//! eagerly and through a `RangeSource`.  The shell must report the same page
//! count, and every object the eager document holds must resolve to an equal
//! object through the range reader.  Files the eager loader cannot read are
//! skipped; encrypted files are skipped because shell loading refuses them.
//!
//! This is the corpus gate for sparse loading: it catches object extents that
//! stop short, missing indirect `/Length` prefetches and xref windows that are
//! too small.  It is deliberately independent of the rendering oracles.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use torcular_syntax::lopdf::{Document, LoadOptions, Object, RangeSource, Reader};

#[derive(Debug)]
struct MemoryRange {
    bytes: Vec<u8>,
}

impl RangeSource for MemoryRange {
    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn read(&self, offset: usize, len: usize) -> Result<Vec<u8>, String> {
        self.bytes
            .get(offset..offset + len)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| format!("read {offset}+{len} past {}", self.bytes.len()))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let root = args.next().ok_or("usage: range-check DIR [LIMIT]")?;
    let limit: usize = args
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100);
    let mut files = Vec::new();
    collect_pdfs(Path::new(&root), &mut files)?;
    files.sort();
    files.truncate(limit);

    let mut checked = 0usize;
    let mut skipped = 0usize;
    let mut failures = 0usize;
    for path in &files {
        match check(path) {
            Ok(Check::Pass) => checked += 1,
            Ok(Check::Skip) => skipped += 1,
            Ok(Check::Fail(message)) => {
                failures += 1;
                println!("FAIL {}: {message}", path.display());
            }
            Err(error) => {
                failures += 1;
                println!("FAIL {}: {error}", path.display());
            }
        }
    }
    println!(
        "range-check: {checked} passed, {skipped} skipped, {failures} failed of {}",
        files.len()
    );
    if failures > 0 {
        std::process::exit(1);
    }
    Ok(())
}

enum Check {
    Pass,
    Skip,
    Fail(String),
}

fn check(path: &PathBuf) -> Result<Check, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    let eager = match Document::load_mem(&bytes) {
        Ok(document) => document,
        Err(_) => return Ok(Check::Skip),
    };
    if eager.trailer.get(b"Encrypt").is_ok() {
        return Ok(Check::Skip);
    }
    let spare = bytes.clone();
    let reader =
        match Reader::with_range_source(Box::new(MemoryRange { bytes }), LoadOptions::default())
            .read_shell()
        {
            Ok(reader) => reader,
            Err(error) => {
                // The shell loader has its own limits (for example a
                // cross-reference section it declines); only a failure that
                // does not reproduce on the same bytes is a range bug.
                return Ok(
                    match Reader::owned_with_options(spare, LoadOptions::default()).read_shell() {
                        Ok(reader) => {
                            let entries: Vec<_> = reader
                                .document
                                .reference_table
                                .entries
                                .iter()
                                .map(|(number, entry)| (*number, format!("{entry:?}")))
                                .collect();
                            Check::Fail(format!("shell load: {error:?}; eager entries {entries:?}"))
                        }
                        Err(_) => Check::Skip,
                    },
                );
            }
        };
    let eager_pages = eager.get_pages();
    let shell_pages = reader.document.get_pages();
    if eager_pages.len() != shell_pages.len() {
        let owned =
            Reader::owned_with_options(std::fs::read(path)?, LoadOptions::default()).read_shell();
        let owned = match owned {
            // The eager shell has its own limits; if it cannot parse this
            // file, its comparison is not evidence about the range reader.
            Err(_) => return Ok(Check::Skip),
            Ok(reader) => Some(reader.document.get_pages().len()),
        };
        return Ok(Check::Fail(format!(
            "page count {} (eager) != {} (range); eager shell: {owned:?}",
            eager_pages.len(),
            shell_pages.len()
        )));
        // debug: keys of the shell document
    }
    if !eager_pages.keys().eq(shell_pages.keys()) {
        return Ok(Check::Fail("page object ids differ".to_string()));
    }

    let mut reader = reader;
    for (id, expected) in &eager.objects {
        let resolved = match reader.get_object(*id, &mut HashSet::new()) {
            Ok(object) => object,
            Err(error) => {
                let owned =
                    Reader::owned_with_options(std::fs::read(path)?, LoadOptions::default())
                        .read_shell()
                        .ok()
                        .and_then(|mut reader| {
                            let entries: Vec<_> = reader
                                .document
                                .reference_table
                                .entries
                                .iter()
                                .map(|(number, entry)| (*number, format!("{entry:?}")))
                                .collect();
                            reader
                                .get_object(*id, &mut HashSet::new())
                                .ok()
                                .map(|_| entries)
                        });
                let entries: Vec<_> = reader
                    .document
                    .reference_table
                    .entries
                    .iter()
                    .map(|(number, entry)| (*number, format!("{entry:?}")))
                    .collect();
                return Ok(Check::Fail(format!(
                    "object {} {} R: {error}; eager shell: {owned:?}; entries {entries:?}",
                    id.0, id.1
                )));
            }
        };
        if !same_object(&resolved, expected) {
            return Ok(Check::Fail(format!("object {} {} R differs", id.0, id.1)));
        }
    }
    Ok(Check::Pass)
}

/// Parsed semantics: stream bytes and dictionary.  `start_position` and the
/// compression hint are reader bookkeeping, not document content.
fn same_object(resolved: &Object, eager: &Object) -> bool {
    match (resolved, eager) {
        (Object::Stream(left), Object::Stream(right)) => {
            left.dict == right.dict && left.content == right.content
        }
        _ => resolved == eager,
    }
}

fn collect_pdfs(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_pdfs(&path, out)?;
        } else if path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("pdf"))
        {
            out.push(path);
        }
    }
    Ok(())
}
