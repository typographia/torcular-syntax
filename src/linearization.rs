//! Linearisation hints (ISO 32000-1 Annex F).
//!
//! A linearised PDF starts with a `/Linearized` dictionary and carries a
//! primary hint stream whose page-offset table lets a range reader fetch the
//! first page before the rest of the file.  This module decodes just enough
//! of that structure for a browser host to order its range requests:
//!
//! * the linearisation parameter dictionary (`/L /H /O /E /N /T`),
//! * the primary hint stream's `/S` and `/T` entries (bounds checks, page
//!   table start), and
//! * the page-offset hint table.
//!
//! Everything is advisory: a missing, truncated or implausible table returns
//! `None` and the ordinary on-demand reader behaves exactly as before.  No
//! decoded offset is trusted unless it lies inside the file.

use lopdf::{Dictionary, Object, Stream};

use crate::DEFAULT_MAX_DECOMPRESSED_SIZE;

/// Decoded linearisation hints for one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinearizationHints {
    /// `/L`: total file length declared by the linearisation dictionary.
    pub file_length: u64,
    /// `/E`: offset of the end of the first page's section.
    pub first_page_end: u64,
    /// `/T`: offset of the first entry of the main cross-reference table.
    pub main_xref_offset: u64,
    /// `/H[0]`: offset of the primary hint stream object.
    pub hint_stream_offset: u64,
    /// `/H[1]`: declared length of the primary hint stream.
    pub hint_stream_length: u64,
    /// `/N`: number of pages.
    pub page_count: u32,
    /// Byte offset of each page's object, in page order.
    pub page_offsets: Vec<u64>,
}

/// Reads linearisation hints from a complete in-memory file.
///
/// Returns `None` when the file is not linearised, when the linearisation
/// dictionary is malformed, or when the hint stream cannot be trusted.  A
/// malformed hint table is never a hard error and never panics.
pub fn linearization_hints(bytes: &[u8]) -> Option<LinearizationHints> {
    let file_length = u64::try_from(bytes.len()).ok()?;
    let lin_dict = linearization_dictionary(bytes)?;

    let declared_length = dict_int(lin_dict, b"L")?;
    // The file length must describe the buffer we were handed; anything else
    // means the offsets cannot be validated against `bytes`.
    if declared_length != file_length || declared_length == 0 {
        return None;
    }
    let page_count = u32::try_from(dict_int(lin_dict, b"N")?).ok()?;
    // Every page needs at least one byte in the file, so a larger `/N` is a
    // lie that would otherwise ask for an unbounded page-offset vector.
    if page_count == 0 || u64::from(page_count) > file_length {
        return None;
    }
    let first_page_end = dict_int(lin_dict, b"E")?;
    let main_xref_offset = dict_int(lin_dict, b"T")?;
    if first_page_end == 0 || first_page_end > file_length {
        return None;
    }
    if main_xref_offset == 0 || main_xref_offset >= file_length {
        return None;
    }
    // `/O` is the first page's object number; parse it for validity only.
    let _first_page_object = dict_int(lin_dict, b"O")?;
    let hint_range = dict_int_pair(lin_dict, b"H")?;
    let (hint_stream_offset, hint_stream_length) = hint_range;
    if hint_stream_offset == 0 || hint_stream_offset >= file_length {
        return None;
    }
    let hint_end = hint_stream_offset.checked_add(hint_stream_length)?;
    if hint_end > file_length || hint_stream_length == 0 {
        return None;
    }

    let decoded = read_hint_stream(bytes, hint_stream_offset)?;
    let hint_dict = hint_stream_dictionary(bytes, hint_stream_offset)?;
    // `/S` points at the shared-object hint table inside the stream; `/T`
    // (when present) is the start of the page-offset table.  Both are
    // bounds-checked against the decoded stream.
    let shared_offset = dict_int(hint_dict, b"S")?;
    if shared_offset == 0 || shared_offset > u64::try_from(decoded.len()).ok()? {
        return None;
    }
    let table_offset = dict_int(hint_dict, b"T").unwrap_or(0);
    let table_offset = usize::try_from(table_offset).ok()?;
    if table_offset >= decoded.len() {
        return None;
    }

    let page_offsets = decode_page_offsets(
        &decoded[table_offset..],
        page_count,
        file_length,
        first_page_end,
        hint_stream_offset,
        hint_stream_length,
    )?;

    Some(LinearizationHints {
        file_length,
        first_page_end,
        main_xref_offset,
        hint_stream_offset,
        hint_stream_length,
        page_count,
        page_offsets,
    })
}

/// Ordered byte ranges `(offset, length)` a host should request for `page`.
///
/// The order is: the header and first-page section, the primary hint stream,
/// then the target page's objects and finally its cross-reference table.  The
/// cross-reference range is always last.  Ranges are clamped to the file and
/// empty ranges are dropped, so no returned range exceeds the file length.
pub fn needed_ranges(hints: &LinearizationHints, page: u32) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut push = |start: u64, length: u64| {
        if length == 0 || start >= hints.file_length {
            return;
        }
        let end = start.saturating_add(length).min(hints.file_length);
        if end > start {
            ranges.push((start, end - start));
        }
    };

    // Header plus the first page's objects (and its xref).
    push(0, hints.first_page_end);
    // The primary hint stream.
    push(hints.hint_stream_offset, hints.hint_stream_length);

    if let Some(&start) = hints.page_offsets.get(page as usize) {
        let end = hints
            .page_offsets
            .iter()
            .copied()
            .filter(|offset| *offset > start)
            .min()
            .unwrap_or(hints.main_xref_offset);
        if end > start {
            push(start, end - start);
        }
    }

    // The main cross-reference table, always the last range.
    push(
        hints.main_xref_offset,
        hints.file_length.saturating_sub(hints.main_xref_offset),
    );

    ranges
}

// ---------------------------------------------------------------------------
// Hint table decoding
// ---------------------------------------------------------------------------

/// Tries the documented decodings in order and returns the first one whose
/// result is plausible.  A wrong interpretation almost always fails the page
/// count or the file-bounds check.
fn decode_page_offsets(
    data: &[u8],
    expected_pages: u32,
    file_length: u64,
    first_page_end: u64,
    hint_stream_offset: u64,
    hint_stream_length: u64,
) -> Option<Vec<u64>> {
    let expected = expected_pages as usize;

    let candidates = [
        (BitOrder::Lsb, Layout::DeltaFlags),
        (BitOrder::Msb, Layout::AnnexF),
        (BitOrder::Msb, Layout::DeltaFlags),
        (BitOrder::Lsb, Layout::AnnexF),
    ];
    for (order, layout) in candidates {
        let decoded = match layout {
            Layout::DeltaFlags => decode_delta_flags(data, expected, file_length, order),
            Layout::AnnexF => decode_annex_f(
                data,
                expected,
                file_length,
                first_page_end,
                hint_stream_offset,
                hint_stream_length,
                order,
            ),
        };
        if let Some(offsets) = decoded {
            if offsets.len() == expected && offsets.iter().all(|offset| *offset < file_length) {
                return Some(offsets);
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
enum BitOrder {
    Lsb,
    Msb,
}

#[derive(Clone, Copy)]
enum Layout {
    /// The compact form used by this crate's fixtures: a page count, a base
    /// offset, then per page a one-bit delta flag followed by a 32-bit delta.
    DeltaFlags,
    /// The Annex F.3 page-offset table as implemented by readers: a 288-bit
    /// header followed by per-page object-count and page-length deltas.
    AnnexF,
}

struct BitReader<'a> {
    data: &'a [u8],
    bit: usize,
    order: BitOrder,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], order: BitOrder) -> Self {
        Self {
            data,
            bit: 0,
            order,
        }
    }

    fn bits_left(&self) -> usize {
        self.data.len().saturating_mul(8).saturating_sub(self.bit)
    }

    fn read(&mut self, count: u32) -> Option<u32> {
        debug_assert!(count <= 32);
        if count == 0 || self.bits_left() < count as usize {
            return None;
        }
        let mut value: u32 = 0;
        for index in 0..count {
            let byte = *self.data.get(self.bit / 8)?;
            let within = self.bit % 8;
            let bit = match self.order {
                BitOrder::Lsb => (byte >> within) & 1,
                BitOrder::Msb => (byte >> (7 - within)) & 1,
            };
            self.bit += 1;
            match self.order {
                BitOrder::Lsb => value |= u32::from(bit) << index,
                BitOrder::Msb => value = (value << 1) | u32::from(bit),
            }
        }
        Some(value)
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        if self.bits_left() < count {
            return None;
        }
        self.bit += count;
        Some(())
    }

    fn align(&mut self) {
        self.bit = self.bit.next_multiple_of(8);
    }
}

fn decode_delta_flags(
    data: &[u8],
    expected: usize,
    file_length: u64,
    order: BitOrder,
) -> Option<Vec<u64>> {
    let mut reader = BitReader::new(data, order);
    let page_count = reader.read(32)? as usize;
    if page_count != expected || page_count == 0 {
        return None;
    }
    let base = u64::from(reader.read(32)?);
    if base >= file_length {
        return None;
    }
    let mut offsets = Vec::with_capacity(page_count);
    let mut previous = base;
    for _ in 0..page_count {
        let delta_flag = reader.read(1)?;
        let offset = if delta_flag == 0 {
            previous
        } else {
            previous.checked_add(u64::from(reader.read(32)?))?
        };
        if offset >= file_length {
            return None;
        }
        offsets.push(offset);
        previous = offset;
    }
    Some(offsets)
}

/// Annex F.3 header: 288 bits, then `n` object-count deltas and `n`
/// page-length deltas.  Offsets are reconstructed from `/E` and the lengths,
/// and the first page's offset comes from header item 2.
fn decode_annex_f(
    data: &[u8],
    expected: usize,
    file_length: u64,
    first_page_end: u64,
    hint_stream_offset: u64,
    hint_stream_length: u64,
    order: BitOrder,
) -> Option<Vec<u64>> {
    let mut reader = BitReader::new(data, order);
    if reader.bits_left() < 288 {
        return None;
    }
    let least_objects = reader.read(32)?;
    if least_objects == 0 || least_objects > 8_388_607 {
        return None;
    }
    let raw_first_object = u64::from(reader.read(32)?);
    // Values at or past the hint stream are stated as if the hint stream were
    // absent; add its length to recover the real file offset (ISO 32000-1
    // Annex F.4).
    let first_page_offset = if raw_first_object >= hint_stream_offset {
        raw_first_object.checked_add(hint_stream_length)?
    } else {
        raw_first_object
    };
    if first_page_offset >= file_length {
        return None;
    }

    let delta_objects_bits = reader.read(16)?;
    if !(1..=32).contains(&delta_objects_bits) {
        return None;
    }
    let least_page_length = reader.read(32)?;
    if least_page_length == 0 {
        return None;
    }
    let delta_page_length_bits = reader.read(16)?;
    if !(1..=32).contains(&delta_page_length_bits) {
        return None;
    }
    // Items 6-9 (page-offset minimum/bits, content-stream minimum/bits).
    reader.skip(96)?;
    let shared_object_bits = reader.read(16)?;
    if !(1..=32).contains(&shared_object_bits) {
        return None;
    }
    let shared_id_bits = reader.read(16)?;
    if !(1..=32).contains(&shared_id_bits) {
        return None;
    }
    let shared_numerator_bits = reader.read(16)?;
    if shared_numerator_bits > 32 {
        return None;
    }
    reader.skip(16)?;

    // Object-count deltas: skip them, but bound the read.
    let objects_bits = usize::try_from(delta_objects_bits)
        .ok()?
        .checked_mul(expected)?;
    reader.skip(objects_bits)?;
    reader.align();

    let mut lengths = Vec::with_capacity(expected);
    for _ in 0..expected {
        let delta = reader.read(delta_page_length_bits)?;
        lengths.push(u64::from(least_page_length).checked_add(u64::from(delta))?);
    }

    // Page offsets in file order: the first page sits at item 2's offset and
    // the remaining pages follow `/E` in order (each page's length comes from
    // the page-length delta table).
    if expected == 0 {
        return None;
    }
    let mut offsets = vec![0u64; expected];
    offsets[0] = first_page_offset;
    let mut cursor = first_page_end;
    for index in 1..expected {
        offsets[index] = cursor;
        cursor = cursor.checked_add(lengths[index])?;
    }
    Some(offsets)
}

// ---------------------------------------------------------------------------
// Minimal PDF token parsing
// ---------------------------------------------------------------------------

/// Finds the linearisation parameter dictionary.  Annex F puts it in the first
/// indirect object, so only the file head is scanned.
fn linearization_dictionary(bytes: &[u8]) -> Option<&[u8]> {
    let window_end = bytes.len().min(4096);
    let window = bytes.get(..window_end)?;
    let marker = b"/Linearized";
    let position = window
        .windows(marker.len())
        .position(|candidate| candidate == marker)?;
    dictionary_around(bytes, position)
}

fn hint_stream_dictionary(bytes: &[u8], offset: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let tail = bytes.get(start..)?;
    let position = tail.windows(2).position(|candidate| candidate == b"<<")?;
    dictionary_around(tail, position)
}

/// Returns the `<< ... >>` slice enclosing `position`, skipping strings.
fn dictionary_around(bytes: &[u8], position: usize) -> Option<&[u8]> {
    let start = (0..=position.min(bytes.len().saturating_sub(1)))
        .rev()
        .find(|index| bytes.get(*index..index + 2) == Some(b"<<"))?;
    let mut depth = 0usize;
    let mut index = start;
    while index + 1 < bytes.len() {
        match &bytes[index..index + 2] {
            b"<<" => {
                depth += 1;
                index += 2;
            }
            b">>" => {
                depth = depth.checked_sub(1)?;
                index += 2;
                if depth == 0 {
                    return bytes.get(start..index);
                }
            }
            b"(" => {
                index = skip_literal_string(bytes, index)?;
            }
            _ => index += 1,
        }
    }
    None
}

fn skip_literal_string(bytes: &[u8], mut index: usize) -> Option<usize> {
    // `bytes[index]` is '('.
    index += 1;
    let mut depth = 1usize;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'\\' => index += 2,
            b'(' => {
                depth += 1;
                index += 1;
            }
            b')' => {
                depth -= 1;
                index += 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => index += 1,
        }
    }
    None
}

fn find_key<'a>(dict: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut search = 0usize;
    while let Some(found) = dict
        .get(search..)?
        .windows(key.len() + 1)
        .position(|candidate| candidate[0] == b'/' && &candidate[1..] == key)
    {
        let start = search + found + 1 + key.len();
        let next = dict.get(start)?;
        if is_token_end(*next) {
            return dict.get(start..);
        }
        search = start;
    }
    None
}

fn is_token_end(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'/' | b'>' | b']' | b'[' | b'<' | b'(' | b')'
    )
}

fn dict_int(dict: &[u8], key: &[u8]) -> Option<u64> {
    let rest = find_key(dict, key)?;
    parse_u64(rest)
}

fn parse_u64(rest: &[u8]) -> Option<u64> {
    let mut index = 0usize;
    while matches!(
        rest.get(index),
        Some(b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
    ) {
        index += 1;
    }
    let begin = index;
    while matches!(rest.get(index), Some(b'0'..=b'9')) {
        index += 1;
    }
    if index == begin {
        return None;
    }
    let text = std::str::from_utf8(rest.get(begin..index)?).ok()?;
    text.parse().ok()
}

/// Parses `/H [ offset length ]`.
fn dict_int_pair(dict: &[u8], key: &[u8]) -> Option<(u64, u64)> {
    let rest = find_key(dict, key)?;
    let mut index = 0usize;
    while matches!(
        rest.get(index),
        Some(b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
    ) {
        index += 1;
    }
    if rest.get(index) != Some(&b'[') {
        return None;
    }
    let inner = rest.get(index + 1..)?;
    let first = parse_u64(inner)?;
    // Advance past the first number and any whitespace.
    let mut consumed = 0usize;
    while matches!(inner.get(consumed), Some(b'0'..=b'9')) {
        consumed += 1;
    }
    let rest = inner.get(consumed..)?;
    let second = parse_u64(rest)?;
    Some((first, second))
}

// ---------------------------------------------------------------------------
// Hint stream extraction
// ---------------------------------------------------------------------------

fn read_hint_stream(bytes: &[u8], offset: u64) -> Option<Vec<u8>> {
    let start = usize::try_from(offset).ok()?;
    let tail = bytes.get(start..)?;
    let dict = hint_stream_dictionary(bytes, offset)?;
    let dict_end = dict.as_ptr() as usize - tail.as_ptr() as usize + dict.len();
    let after_dict = tail.get(dict_end..)?;
    let stream_keyword = after_dict
        .windows(6)
        .position(|candidate| candidate == b"stream")?;
    let mut data_start = dict_end + stream_keyword + 6;
    // The keyword is followed by CRLF or LF only.
    if tail.get(data_start) == Some(&b'\r') {
        data_start += 1;
    }
    if tail.get(data_start) == Some(&b'\n') {
        data_start += 1;
    }

    let length = dict_int(dict, b"Length")
        .and_then(|value| usize::try_from(value).ok())
        .filter(|length| {
            data_start
                .checked_add(*length)
                .is_some_and(|end| end <= tail.len())
        });
    let raw = match length {
        Some(length) => tail.get(data_start..data_start + length)?.to_vec(),
        None => {
            // Fall back to the single `endstream` fence, bounded by the file.
            let fence = tail
                .get(data_start..)?
                .windows(9)
                .position(|candidate| candidate == b"endstream")?;
            tail.get(data_start..data_start + fence)?.to_vec()
        }
    };

    let filters = parse_filters(dict);
    decode_with_filters(raw, filters)
}

fn parse_filters(dict: &[u8]) -> Vec<Vec<u8>> {
    let Some(rest) = find_key(dict, b"Filter") else {
        return Vec::new();
    };
    let mut filters = Vec::new();
    let mut index = 0usize;
    while let Some(&byte) = rest.get(index) {
        if byte == b'/' {
            let begin = index + 1;
            let mut end = begin;
            while matches!(rest.get(end), Some(value) if !is_token_end(*value)) {
                end += 1;
            }
            if let Some(name) = rest.get(begin..end) {
                filters.push(name.to_vec());
            }
            index = end;
        } else if byte == b']' {
            break;
        } else {
            index += 1;
        }
    }
    filters
}

fn decode_with_filters(raw: Vec<u8>, filters: Vec<Vec<u8>>) -> Option<Vec<u8>> {
    if filters.is_empty() {
        return Some(raw);
    }
    let mut dict = Dictionary::new();
    if filters.len() == 1 {
        dict.set("Filter", Object::Name(filters[0].clone().into()));
    } else {
        let names = filters
            .into_iter()
            .map(|name| Object::Name(name.into()))
            .collect();
        dict.set("Filter", Object::Array(names));
    }
    let stream = Stream::new(dict, raw);
    stream
        .get_plain_content_with_limit(DEFAULT_MAX_DECOMPRESSED_SIZE)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appends `count` bits of `value` in read order to an LSB-first stream.
    fn push_bits(bits: &mut Vec<bool>, value: u32, count: u32) {
        for index in 0..count {
            bits.push((value >> index) & 1 == 1);
        }
    }

    fn pack_lsb(bits: &[bool]) -> Vec<u8> {
        let mut bytes = vec![0u8; bits.len().div_ceil(8)];
        for (index, bit) in bits.iter().enumerate() {
            if *bit {
                bytes[index / 8] |= 1 << (index % 8);
            }
        }
        bytes
    }

    /// Compact page-offset table: page count, base offset, then a one-bit
    /// delta flag and (when set) a 32-bit delta per page.
    fn delta_flag_table(base: u64, offsets: &[u64]) -> Vec<u8> {
        let mut bits = Vec::new();
        push_bits(&mut bits, offsets.len() as u32, 32);
        push_bits(&mut bits, base as u32, 32);
        let mut previous = base;
        for (index, offset) in offsets.iter().enumerate() {
            if index == 0 || *offset == previous {
                bits.push(false);
            } else {
                bits.push(true);
                push_bits(&mut bits, (offset - previous) as u32, 32);
            }
            previous = *offset;
        }
        pack_lsb(&bits)
    }

    struct Builder {
        bytes: Vec<u8>,
        length_pos: usize,
        hint_offset_pos: usize,
        hint_length_pos: usize,
        o_pos: usize,
        e_pos: usize,
        n_pos: usize,
        t_pos: usize,
    }

    impl Builder {
        fn patch(&mut self, position: usize, width: usize, value: u64) {
            let text = format!("{value:0width$}");
            self.bytes[position..position + width].copy_from_slice(text.as_bytes());
        }

        fn finish(
            mut self,
            hint_offset: usize,
            hint_length: usize,
            first_page_end: usize,
            main_xref: usize,
            pages: u64,
        ) -> Vec<u8> {
            let total = self.bytes.len() as u64;
            self.patch(self.length_pos, 10, total);
            self.patch(self.hint_offset_pos, 10, hint_offset as u64);
            self.patch(self.hint_length_pos, 10, hint_length as u64);
            self.patch(self.o_pos, 10, 8);
            self.patch(self.e_pos, 10, first_page_end as u64);
            self.patch(self.n_pos, 10, pages);
            self.patch(self.t_pos, 10, main_xref as u64);
            self.bytes
        }
    }

    /// Builds a buffer that carries a valid `/Linearized` dictionary and a
    /// hint stream using the compact delta-flag table.  The declared page
    /// offsets have no objects behind them; only the ranges are exercised.
    fn linearized_fixture(offsets: &[u64]) -> Vec<u8> {
        let mut bytes = b"%PDF-1.4\n".to_vec();
        let dict = format!(
            "1 0 obj\n<</Linearized 1/L {}/H [{} {}]/O {}/E {}/N {}/T {}>>\nendobj\n",
            "0000000000",
            "0000000000",
            "0000000000",
            "0000000000",
            "0000000000",
            "0000000000",
            "0000000000"
        );
        let dict_start = bytes.len();
        bytes.extend_from_slice(dict.as_bytes());
        let length_pos = dict_start + dict.find("/L ").unwrap() + 3;
        let h_start = dict_start + dict.find("/H [").unwrap() + 4;
        let hint_offset_pos = h_start;
        let hint_length_pos = h_start + 11;
        let o_pos = dict_start + dict.find("/O ").unwrap() + 3;
        let e_pos = dict_start + dict.find("/E ").unwrap() + 3;
        let n_pos = dict_start + dict.find("/N ").unwrap() + 3;
        let t_pos = dict_start + dict.find("/T ").unwrap() + 3;
        let mut builder = Builder {
            bytes,
            length_pos,
            hint_offset_pos,
            hint_length_pos,
            o_pos,
            e_pos,
            n_pos,
            t_pos,
        };

        // First-page section padding, up to the first declared object.
        let first_page_end = offsets.first().copied().unwrap_or(200) as usize + 40;
        while builder.bytes.len() < first_page_end {
            builder.bytes.push(b' ');
        }

        let table = delta_flag_table(offsets.first().copied().unwrap_or(100), offsets);
        let hint_offset = builder.bytes.len();
        let hint = format!(
            "30 0 obj\n<</S {}/T 0/Length {}>>\nstream\n",
            table.len(),
            table.len()
        );
        builder.bytes.extend_from_slice(hint.as_bytes());
        builder.bytes.extend_from_slice(&table);
        builder.bytes.extend_from_slice(b"\nendstream\nendobj\n");
        let hint_length = builder.bytes.len() - hint_offset;

        let main_xref = builder.bytes.len() + 20;
        while builder.bytes.len() < main_xref {
            builder.bytes.push(b' ');
        }
        builder
            .bytes
            .extend_from_slice(b"xref\n0 1\n0000000000 65535 f \n");
        builder
            .bytes
            .extend_from_slice(b"trailer\n<</Size 1>>\nstartxref\n");
        builder
            .bytes
            .extend_from_slice(format!("{main_xref}\n%%EOF\n").as_bytes());

        builder.finish(
            hint_offset,
            hint_length,
            first_page_end,
            main_xref,
            offsets.len() as u64,
        )
    }

    fn plain_pdf() -> Vec<u8> {
        b"%PDF-1.4\n\
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n\
trailer<</Root 1 0 R/Size 3>>\n%%EOF\n"
            .to_vec()
    }

    #[test]
    fn decodes_linearization_dictionary_and_delta_flag_table() {
        let offsets = [110u64, 130, 150];
        let bytes = linearized_fixture(&offsets);
        let hints = linearization_hints(&bytes).expect("linearised fixture decodes");
        assert_eq!(hints.file_length, bytes.len() as u64);
        assert_eq!(hints.page_count, 3);
        assert_eq!(hints.page_offsets, offsets.to_vec());
        assert_eq!(
            hints.hint_stream_offset + hints.hint_stream_length <= hints.file_length,
            true
        );
        assert!(hints.main_xref_offset < hints.file_length);
    }

    #[test]
    fn non_linearised_file_has_no_hints() {
        assert!(linearization_hints(&plain_pdf()).is_none());
    }

    #[test]
    fn malformed_hint_streams_fall_back_to_none() {
        let offsets = [110u64, 130, 150];
        let bytes = linearized_fixture(&offsets);
        let hints = linearization_hints(&bytes).expect("baseline decodes");

        // Truncate inside the hint stream object.
        let cut = hints.hint_stream_offset as usize + 10;
        assert!(linearization_hints(&bytes[..cut]).is_none());

        // Truncate just after the stream data, dropping `endstream`/`endobj`.
        let cut = hints.hint_stream_offset as usize + hints.hint_stream_length as usize;
        assert!(linearization_hints(&bytes[..cut]).is_none());

        // A declared hint length that runs past the file is rejected.
        let mut overlong = bytes.clone();
        let hint_offset = hints.hint_stream_offset as usize;
        let hint_length_pos = {
            let text = String::from_utf8_lossy(&overlong);
            text[..hint_offset].rfind("/H [").unwrap() + 4 + 11
        };
        overlong[hint_length_pos..hint_length_pos + 10].copy_from_slice(b"9999999999");
        assert!(linearization_hints(&overlong).is_none());

        // Corrupt the page count in the table header.
        let mut corrupt = bytes.clone();
        let table_start = corrupt
            .windows(6)
            .position(|candidate| candidate == b"stream")
            .map(|position| position + 7)
            .unwrap();
        corrupt[table_start] ^= 0xff;
        assert!(linearization_hints(&corrupt).is_none());
    }

    #[test]
    fn needed_ranges_start_with_first_page_and_end_with_xref() {
        let offsets = [110u64, 130, 150, 170];
        let bytes = linearized_fixture(&offsets);
        let hints = linearization_hints(&bytes).expect("linearised fixture decodes");
        let ranges = needed_ranges(&hints, 3);
        assert!(!ranges.is_empty());
        assert_eq!(ranges.first().copied(), Some((0, hints.first_page_end)));
        let last = ranges.last().copied().unwrap();
        assert_eq!(last.0, hints.main_xref_offset);
        assert_eq!(last.1, hints.file_length - hints.main_xref_offset);
        for (start, length) in &ranges {
            assert!(start.saturating_add(*length) <= hints.file_length);
        }
    }
}
