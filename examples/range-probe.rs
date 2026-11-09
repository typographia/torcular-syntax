//! Prints how many bytes a range-backed shell load fetches for one file.
//!
//!   cargo run -p torcular-syntax --example range-probe -- FILE.pdf [page]
//!
//! The number is what a browser Range reader would have to request to open the
//! document and resolve one page's content/fonts/images.  It is a diagnostic
//! for sparse loading; no oracle or network is involved.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use torcular_syntax::lopdf::{Document, LoadOptions, Object, RangeSource, Reader};

#[derive(Debug)]
struct RecordingSource {
    bytes: Vec<u8>,
    reads: Arc<Mutex<Vec<(usize, usize)>>>,
}

impl RangeSource for RecordingSource {
    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn read(&self, offset: usize, len: usize) -> Result<Vec<u8>, String> {
        let end = offset.checked_add(len).ok_or("range overflow")?;
        self.reads.lock().unwrap().push((offset, end));
        self.bytes
            .get(offset..end)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| format!("read {offset}..{end} past {}", self.bytes.len()))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args.next().ok_or("usage: range-probe FILE.pdf [page]")?;
    let page_number: usize = args
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1);
    let bytes = std::fs::read(&path)?;
    let total = bytes.len();
    let reads = Arc::new(Mutex::new(Vec::new()));
    let source = RecordingSource {
        bytes,
        reads: Arc::clone(&reads),
    };
    let mut reader =
        Reader::with_range_source(Box::new(source), LoadOptions::default()).read_shell()?;
    report(&reads, total, "shell");

    let pages: Vec<_> = reader.document.get_pages().into_values().collect();
    let page_id = pages
        .get(page_number.saturating_sub(1))
        .ok_or("page out of range")?;
    let mut seen = HashSet::new();
    let mut queue = vec![*page_id];
    let mut visited = 0usize;
    while let Some(id) = queue.pop() {
        if !seen.insert(id) || visited > 10_000 {
            continue;
        }
        visited += 1;
        let object = reader.get_object(id, &mut HashSet::new())?;
        // Same structural skip as the viewer: a page's /Parent and a page
        // tree's /Kids would otherwise pull every page of the document.
        collect_refs(&object, &[b"P", b"Kids"], &mut queue);
    }
    report(&reads, total, &format!("page {page_number} closure"));

    let eager = Document::load_mem(&std::fs::read(&path)?)?;
    println!(
        "eager object count {}; ranged closure objects {visited}",
        eager.objects.len()
    );
    Ok(())
}

fn collect_refs(object: &Object, skip: &[&[u8]], out: &mut Vec<(u32, u16)>) {
    match object {
        Object::Reference(id) => out.push(*id),
        Object::Array(values) => values
            .iter()
            .for_each(|value| collect_refs(value, skip, out)),
        Object::Dictionary(dict) => dict.iter().for_each(|(key, value)| {
            if !skip.contains(&key.as_slice()) {
                collect_refs(value, skip, out);
            }
        }),
        Object::Stream(stream) => stream.dict.iter().for_each(|(key, value)| {
            if !skip.contains(&key.as_slice()) {
                collect_refs(value, skip, out);
            }
        }),
        _ => {}
    }
}

fn report(reads: &Arc<Mutex<Vec<(usize, usize)>>>, total: usize, label: &str) {
    let reads = reads.lock().unwrap();
    let bytes: usize = reads.iter().map(|(start, end)| end - start).sum();
    println!(
        "{label}: {} requests, {bytes} bytes fetched of {total} ({:.1}%)",
        reads.len(),
        100.0 * bytes as f64 / total as f64,
    );
    for (start, end) in reads.iter().take(40) {
        println!("  {start}..{end} ({} bytes)", end - start);
    }
    if reads.len() > 40 {
        println!("  … {} more", reads.len() - 40);
    }
}
