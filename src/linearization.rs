//! Linearized-PDF hint reading (ISO 32000-1 Annex F).
//!
//! This module parses the linearization parameter dictionary (F.2) and the
//! page-offset plus shared-object hint tables of the primary hint stream
//! (F.3.2 / F.3.3) far enough to answer which byte ranges the first page
//! needs.  Hint tables are bit-packed, so they are read through an explicit
//! bounded [`BitReader`]; every declared size is checked against the file
//! length before any slicing or allocation.
//!
//! The decoder is deliberately conservative.  When the parameter dictionary
//! is absent or invalid [`linearization`] returns `None`.  When the dictionary
//! is valid but the hint stream is missing, filtered or truncated the result
//! is still `Some`, with an empty [`Linearization::needed_ranges`] so the
//! caller falls back to loading the whole file.
//!
//! Only unfiltered hint streams are decoded.  A hint stream that carries a
//! `/Filter` is treated exactly like a missing one.

const MAX_PAGES: i64 = 1_000_000;
const MAX_COUNT: u64 = 1_000_000;
const MAX_DICT_DEPTH: usize = 32;

/// The linearization parameters of a file and the first page's byte ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Linearization {
    /// Value of `/L`.
    pub file_length: u64,
    /// Value of `/E`, the offset of the end of the first page.
    pub first_page_end: u64,
    /// Value of `/T`, the offset of the first main cross-reference entry.
    pub main_xref_offset: u64,
    /// First element of `/H`, the offset of the hint stream object.
    pub hint_offset: u64,
    /// Second element of `/H`, the length of the hint stream.
    pub hint_length: u64,
    /// Value of `/N`, the page count.
    pub page_count: u32,
    /// The first page's object numbers.  The hint tables locate objects only
    /// at page granularity, so each object is paired with the start offset of
    /// the first page section.
    pub first_page_objects: Vec<(u32, u64)>,
    needed: Vec<(u64, u64)>,
}

impl Linearization {
    /// Conservative byte ranges the first page needs, in file order, merged
    /// and non-overlapping.  They are guaranteed to cover the header, the
    /// linearization dictionary, the first-page cross-reference section, the
    /// first page's objects and the shared objects it references.  Empty when
    /// the hint stream could not be decoded.
    pub fn needed_ranges(&self) -> Vec<(u64, u64)> {
        self.needed.clone()
    }
}

/// Parses the linearization parameter dictionary and, when possible, its hint
/// stream.  Returns `None` for a non-linearized (or invalid) document.
pub fn linearization(bytes: impl AsRef<[u8]>) -> Option<Linearization> {
    let bytes = bytes.as_ref();
    let file_length = bytes.len() as u64;

    let entries = first_linearization_dict(bytes)?;

    let declared_length = int_field(&entries, b"L")?;
    if declared_length < 1 || declared_length as u64 != file_length {
        return None;
    }
    let page_count = int_field(&entries, b"N")?;
    if page_count < 1 || page_count > MAX_PAGES {
        return None;
    }
    let first_page_object = int_field(&entries, b"O")?;
    if first_page_object < 1 || first_page_object > u32::MAX as i64 {
        return None;
    }
    let first_page_end = int_field(&entries, b"E")?;
    if first_page_end < 1 || first_page_end as u64 > file_length {
        return None;
    }
    let main_xref_offset = int_field(&entries, b"T")?;
    if main_xref_offset < 1 || main_xref_offset as u64 >= file_length {
        return None;
    }
    let first_page_no = match entries.iter().find(|(key, _)| key == b"P") {
        Some((_, value)) => {
            let page = value.as_int()?;
            if page < 0 || page >= page_count {
                return None;
            }
            page as u32
        }
        None => 0,
    };

    let hints = entries.iter().find(|(key, _)| key == b"H")?.1.as_array()?;
    if hints.len() != 2 && hints.len() != 4 {
        return None;
    }
    let hint_offset = hints[0].as_int()?;
    let hint_length = hints[1].as_int()?;
    if hint_offset <= 0 || hint_length <= 0 {
        return None;
    }
    let hint_offset = hint_offset as u64;
    let hint_length = hint_length as u64;
    let hint_end = hint_offset.checked_add(hint_length)?;
    if hint_end > file_length {
        return None;
    }

    let page_count = page_count as u32;
    let first_page_end = first_page_end as u64;

    let mut needed = Vec::new();
    let mut first_page_objects = Vec::new();
    if let Some(stream) = parse_hint_stream(bytes, hint_offset) {
        if let Some(decoded) = decode_hints(
            &stream,
            hint_offset,
            hint_length,
            page_count,
            first_page_no,
            first_page_object as u32,
            first_page_end,
            file_length,
        ) {
            let mut complete = true;
            for index in 0..decoded.first_page_object_count {
                match decoded.first_page_object.checked_add(index) {
                    Some(number) => {
                        first_page_objects.push((number, decoded.first_page_offset));
                    }
                    None => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                needed.push((0, first_page_end));
                needed.push((hint_offset, hint_end));
                for identifier in &decoded.first_page_shared {
                    if let Some(&(offset, length)) = decoded.shared_groups.get(*identifier as usize)
                    {
                        if let Some(end) = offset.checked_add(length) {
                            if end <= file_length {
                                needed.push((offset, end));
                            }
                        }
                    }
                }
            } else {
                first_page_objects.clear();
            }
        }
    }

    Some(Linearization {
        file_length,
        first_page_end,
        main_xref_offset: main_xref_offset as u64,
        hint_offset,
        hint_length,
        page_count,
        first_page_objects,
        needed: merge_ranges(needed),
    })
}

fn merge_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if start >= end {
            continue;
        }
        match merged.last_mut() {
            Some(last) if start <= last.1 => {
                if end > last.1 {
                    last.1 = end;
                }
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

fn int_field(entries: &[(Vec<u8>, Value)], name: &[u8]) -> Option<i64> {
    entries
        .iter()
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| value.as_int())
}

struct HintStream<'a> {
    content: &'a [u8],
    shared_offset: usize,
}

fn parse_hint_stream(bytes: &[u8], hint_offset: u64) -> Option<HintStream<'_>> {
    let start = usize::try_from(hint_offset).ok()?;
    if start >= bytes.len() {
        return None;
    }
    let mut scanner = Scanner::new(bytes, start);
    scanner.integer()?;
    scanner.integer()?;
    if !scanner.keyword(b"obj") {
        return None;
    }
    let Value::Dict(entries) = scanner.value(0)? else {
        return None;
    };
    if !scanner.keyword(b"stream") {
        return None;
    }
    match bytes.get(scanner.pos) {
        Some(b'\r') => {
            scanner.pos += 1;
            if bytes.get(scanner.pos) == Some(&b'\n') {
                scanner.pos += 1;
            }
        }
        Some(b'\n') => scanner.pos += 1,
        _ => return None,
    }
    let content_start = scanner.pos;
    let length = usize::try_from(int_field(&entries, b"Length")?).ok()?;
    let content_end = content_start.checked_add(length)?;
    if content_end > bytes.len() {
        return None;
    }
    let shared = int_field(&entries, b"S")?;
    if shared <= 0 {
        return None;
    }
    let shared_offset = usize::try_from(shared).ok()?;
    if entries.iter().any(|(key, _)| key == b"Filter") {
        return None;
    }
    let content = &bytes[content_start..content_end];
    if shared_offset > content.len() {
        return None;
    }
    Some(HintStream {
        content,
        shared_offset,
    })
}

struct DecodedHints {
    first_page_object: u32,
    first_page_object_count: u32,
    first_page_offset: u64,
    first_page_shared: Vec<u32>,
    shared_groups: Vec<(u64, u64)>,
}

#[allow(clippy::too_many_arguments)]
fn decode_hints(
    stream: &HintStream<'_>,
    hint_offset: u64,
    hint_length: u64,
    page_count: u32,
    first_page_no: u32,
    first_page_object: u32,
    first_page_end: u64,
    file_length: u64,
) -> Option<DecodedHints> {
    let data = stream.content;
    let total_bits = data.len().checked_mul(8)?;
    let pages = page_count as usize;
    let first_page_index = first_page_no as usize;

    let mut bits = BitReader::new(data);
    let object_least = bits.get(32)? as u64;
    if object_least == 0 || object_least > MAX_COUNT {
        return None;
    }
    let first_location_raw = bits.get(32)? as u64;
    let first_location = convert_hint_offset(first_location_raw, hint_offset, hint_length)?;
    if first_location >= file_length {
        return None;
    }
    let delta_objects_bits = bits.get(16)?;
    if !(1..=32).contains(&delta_objects_bits) {
        return None;
    }
    let page_least_length = bits.get(32)? as u64;
    if page_least_length == 0 {
        return None;
    }
    let delta_page_length_bits = bits.get(16)?;
    if !(1..=32).contains(&delta_page_length_bits) {
        return None;
    }
    if !bits.skip(96) {
        return None;
    }
    let shared_count_bits = bits.get(16)?;
    if !(1..=32).contains(&shared_count_bits) {
        return None;
    }
    let shared_id_bits = bits.get(16)?;
    if !(1..=32).contains(&shared_id_bits) {
        return None;
    }
    let shared_numerator_bits = bits.get(16)?;
    if shared_numerator_bits > 32 {
        return None;
    }
    bits.get(16)?;

    if !has_bits(&bits, pages, delta_objects_bits)? {
        return None;
    }
    let mut object_counts = vec![0u32; pages];
    for count in &mut object_counts {
        let delta = bits.get(delta_objects_bits)? as u64;
        let total = object_least.checked_add(delta)?;
        if total > MAX_COUNT {
            return None;
        }
        *count = total as u32;
    }
    bits.align();

    if !has_bits(&bits, pages, delta_page_length_bits)? {
        return None;
    }
    let mut page_lengths = vec![0u64; pages];
    for length in &mut page_lengths {
        let delta = bits.get(delta_page_length_bits)? as u64;
        *length = page_least_length.checked_add(delta)?;
    }
    bits.align();

    let mut page_offsets = vec![0u64; pages];
    let mut previous = first_page_end;
    for index in 0..pages {
        if index == first_page_index {
            page_offsets[index] = first_location;
            continue;
        }
        page_offsets[index] = previous;
        previous = previous.checked_add(page_lengths[index])?;
        if previous > file_length {
            return None;
        }
    }
    bits.align();

    if !has_bits(&bits, pages, shared_count_bits)? {
        return None;
    }
    let mut shared_counts = vec![0u32; pages];
    for count in &mut shared_counts {
        let value = bits.get(shared_count_bits)?;
        if u64::from(value) > MAX_COUNT {
            return None;
        }
        *count = value;
    }
    bits.align();

    let mut first_page_shared = Vec::new();
    for index in 0..=first_page_index {
        let count = shared_counts[index] as usize;
        if !has_bits(&bits, count, shared_id_bits)? {
            return None;
        }
        let mut identifiers = Vec::with_capacity(count);
        for _ in 0..count {
            identifiers.push(bits.get(shared_id_bits)?);
        }
        if index == first_page_index {
            first_page_shared = identifiers;
        }
    }

    let shared_bit = stream.shared_offset.checked_mul(8)?;
    if shared_bit > total_bits {
        return None;
    }
    let mut shared_bits = BitReader::new(data);
    if !shared_bits.seek(shared_bit) {
        return None;
    }

    let first_shared_object = shared_bits.get(32)?;
    if first_shared_object == 0 {
        return None;
    }
    let first_shared_location_raw = shared_bits.get(32)? as u64;
    let first_shared_location =
        convert_hint_offset(first_shared_location_raw, hint_offset, hint_length)?;
    let first_page_shared_groups = shared_bits.get(32)?;
    let group_total = shared_bits.get(32)?;
    if u64::from(group_total) > MAX_COUNT {
        return None;
    }
    let group_object_bits = shared_bits.get(16)?;
    if group_object_bits > 32 {
        return None;
    }
    let group_least_length = shared_bits.get(32)? as u64;
    let delta_group_length_bits = shared_bits.get(16)?;
    if !(1..=32).contains(&delta_group_length_bits) {
        return None;
    }
    if first_page_shared_groups > group_total {
        return None;
    }

    let group_total_usize = group_total as usize;
    if !has_bits(&shared_bits, group_total_usize, delta_group_length_bits)? {
        return None;
    }
    let mut shared_groups = Vec::with_capacity(group_total_usize);
    let mut previous = first_location;
    for index in 0..group_total_usize {
        if index == first_page_shared_groups as usize {
            previous = first_shared_location;
        }
        let delta = shared_bits.get(delta_group_length_bits)? as u64;
        let length = group_least_length.checked_add(delta)?;
        let end = previous.checked_add(length)?;
        if end > file_length {
            return None;
        }
        shared_groups.push((previous, length));
        previous = end;
    }
    shared_bits.align();

    if !has_bits(&shared_bits, group_total_usize, 1)? {
        return None;
    }
    let mut signatures = 0u64;
    for _ in 0..group_total_usize {
        signatures = signatures.checked_add(u64::from(shared_bits.get(1)?))?;
    }
    shared_bits.align();
    if signatures > 0 {
        let signature_bits = signatures.checked_mul(128)?;
        let signature_bits = usize::try_from(signature_bits).ok()?;
        if !shared_bits.skip(signature_bits) {
            return None;
        }
        shared_bits.align();
    }

    if !has_bits(&shared_bits, group_total_usize, group_object_bits)? {
        return None;
    }
    for _ in 0..group_total_usize {
        shared_bits.get(group_object_bits)?;
    }
    shared_bits.align();

    let _ = (page_offsets, first_shared_object);

    Some(DecodedHints {
        first_page_object,
        first_page_object_count: object_counts[first_page_index],
        first_page_offset: first_location,
        first_page_shared,
        shared_groups,
    })
}

fn convert_hint_offset(raw: u64, hint_offset: u64, hint_length: u64) -> Option<u64> {
    if raw >= hint_offset {
        raw.checked_add(hint_length)
    } else {
        Some(raw)
    }
}

fn has_bits(bits: &BitReader<'_>, count: usize, width: u32) -> Option<bool> {
    let needed = (count as u64).checked_mul(u64::from(width))?;
    Some(needed <= bits.remaining() as u64)
}

struct BitReader<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() * 8 - self.bit
    }

    fn get(&mut self, width: u32) -> Option<u32> {
        if width == 0 {
            return Some(0);
        }
        if width > 32 || self.remaining() < width as usize {
            return None;
        }
        let mut value = 0u32;
        for _ in 0..width {
            let byte = self.data[self.bit / 8];
            let shift = 7 - (self.bit % 8);
            value = (value << 1) | u32::from((byte >> shift) & 1);
            self.bit += 1;
        }
        Some(value)
    }

    fn skip(&mut self, count: usize) -> bool {
        if self.remaining() < count {
            return false;
        }
        self.bit += count;
        true
    }

    fn align(&mut self) {
        let rem = self.bit % 8;
        if rem != 0 {
            self.bit += 8 - rem;
        }
    }

    fn seek(&mut self, bit: usize) -> bool {
        if bit > self.data.len() * 8 {
            return false;
        }
        self.bit = bit;
        true
    }
}

fn first_linearization_dict(bytes: &[u8]) -> Option<Vec<(Vec<u8>, Value)>> {
    let limit = bytes.len().min(4096);
    let window = &bytes[..limit];
    let mut search = 0;
    while let Some(relative) = find_subslice(&window[search..], b"<<") {
        let start = search + relative;
        let mut scanner = Scanner::new(bytes, start);
        if let Some(Value::Dict(entries)) = scanner.value(0) {
            let linearized = entries
                .iter()
                .find(|(key, _)| key == b"Linearized")
                .and_then(|(_, value)| value.as_number());
            if linearized.is_some_and(|value| value > 0.0) {
                return Some(entries);
            }
        }
        search = start + 2;
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[derive(Clone, Debug)]
enum Value {
    Int(i64),
    Real(f64),
    Name,
    Array(Vec<Value>),
    Dict(Vec<(Vec<u8>, Value)>),
    Other,
}

impl Value {
    fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(value) => Some(*value),
            _ => None,
        }
    }

    fn as_number(&self) -> Option<f64> {
        match self {
            Value::Int(value) => Some(*value as f64),
            Value::Real(value) => Some(*value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }
}

struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Scanner<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        loop {
            match self.peek() {
                Some(byte) if is_whitespace(byte) => self.pos += 1,
                Some(b'%') => {
                    while let Some(byte) = self.peek() {
                        self.pos += 1;
                        if byte == b'\n' || byte == b'\r' {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn keyword(&mut self, keyword: &[u8]) -> bool {
        self.skip_whitespace();
        if self.bytes[self.pos..].starts_with(keyword) {
            self.pos += keyword.len();
            true
        } else {
            false
        }
    }

    fn integer(&mut self) -> Option<i64> {
        self.skip_whitespace();
        let start = self.pos;
        if matches!(self.peek(), Some(b'+') | Some(b'-')) {
            self.pos += 1;
        }
        let digits = self.pos;
        while matches!(self.peek(), Some(byte) if byte.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == digits {
            self.pos = start;
            return None;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        raw.parse().ok()
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DICT_DEPTH {
            return None;
        }
        self.skip_whitespace();
        match self.peek()? {
            b'/' => {
                self.pos += 1;
                self.read_name();
                Some(Value::Name)
            }
            b'<' => {
                if self.bytes.get(self.pos + 1) == Some(&b'<') {
                    self.pos += 2;
                    Some(Value::Dict(self.read_dict(depth + 1)?))
                } else {
                    self.pos += 1;
                    self.skip_hex_string();
                    Some(Value::Other)
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_whitespace();
                    if self.peek()? == b']' {
                        self.pos += 1;
                        break;
                    }
                    items.push(self.value(depth + 1)?);
                    if items.len() > MAX_COUNT as usize {
                        return None;
                    }
                }
                Some(Value::Array(items))
            }
            b'(' => {
                self.pos += 1;
                self.skip_literal_string();
                Some(Value::Other)
            }
            b'+' | b'-' | b'.' | b'0'..=b'9' => self.number(),
            _ => {
                self.read_keyword();
                Some(Value::Other)
            }
        }
    }

    fn number(&mut self) -> Option<Value> {
        self.skip_whitespace();
        let start = self.pos;
        if matches!(self.peek(), Some(b'+') | Some(b'-')) {
            self.pos += 1;
        }
        let mut seen_dot = false;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_digit() {
                self.pos += 1;
            } else if byte == b'.' && !seen_dot {
                seen_dot = true;
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            self.pos = start;
            return None;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        if seen_dot {
            raw.parse().ok().map(Value::Real)
        } else {
            raw.parse().ok().map(Value::Int)
        }
    }

    fn read_dict(&mut self, depth: usize) -> Option<Vec<(Vec<u8>, Value)>> {
        let mut entries = Vec::new();
        loop {
            self.skip_whitespace();
            if self.peek()? == b'>' && self.bytes.get(self.pos + 1) == Some(&b'>') {
                self.pos += 2;
                break;
            }
            if self.peek()? != b'/' {
                return None;
            }
            self.pos += 1;
            let key = self.read_name();
            let value = self.value(depth)?;
            entries.push((key, value));
            if entries.len() > MAX_COUNT as usize {
                return None;
            }
        }
        Some(entries)
    }

    fn read_name(&mut self) -> Vec<u8> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if is_whitespace(byte) || is_delimiter(byte) {
                break;
            }
            self.pos += 1;
        }
        self.bytes[start..self.pos].to_vec()
    }

    fn read_keyword(&mut self) {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if is_whitespace(byte) || is_delimiter(byte) {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            self.pos += 1;
        }
    }

    fn skip_hex_string(&mut self) {
        while let Some(byte) = self.peek() {
            self.pos += 1;
            if byte == b'>' {
                break;
            }
        }
    }

    fn skip_literal_string(&mut self) {
        let mut depth = 1usize;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'\\' => self.pos += 1,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
    }
}

fn is_whitespace(byte: u8) -> bool {
    matches!(byte, b'\0' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_lin(
        length: u64,
        hint_offset: u64,
        hint_length: u64,
        first_object: u64,
        first_page_end: u64,
        page_count: u32,
        main_xref: u64,
    ) -> Vec<u8> {
        format!(
            "1 0 obj\n<< /Linearized 1 /L {length:010} /H [{hint_offset:010} {hint_length:010}] \
/O {first_object:010} /E {first_page_end:010} /N {page_count:02} /T {main_xref:010} >>\nendobj\n"
        )
        .into_bytes()
    }

    fn build_prefix(page_count: u32) -> (Vec<u8>, u64, u64, u64) {
        let mut prefix = Vec::new();
        prefix.extend_from_slice(b"%PDF-1.7\n");
        prefix.extend_from_slice(&build_lin(0, 0, 0, 0, 0, page_count, 0));
        prefix.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        let page_object_offset = prefix.len() as u64;
        prefix.extend_from_slice(b"5 0 obj\n<< /Type /Page >>\nendobj\n");
        prefix.extend_from_slice(b"6 0 obj\n<< /Length 0 >>\nstream\nendstream\nendobj\n");
        let first_page_end = prefix.len() as u64;
        prefix.extend_from_slice(b"rest\n");
        let hint_offset = prefix.len() as u64;
        (prefix, page_object_offset, first_page_end, hint_offset)
    }

    struct BitWriter {
        bytes: Vec<u8>,
        bit: usize,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                bit: 0,
            }
        }

        fn put(&mut self, value: u64, width: u32) {
            if width > 64 {
                for _ in 0..width {
                    self.put_bit(0);
                }
                return;
            }
            for shift in (0..width).rev() {
                let bit = ((value >> shift) & 1) as u8;
                self.put_bit(bit);
            }
        }

        fn put_bit(&mut self, bit: u8) {
            if self.bit % 8 == 0 {
                self.bytes.push(0);
            }
            let index = self.bytes.len() - 1;
            let shift = 7 - (self.bit % 8);
            self.bytes[index] |= bit << shift;
            self.bit += 1;
        }

        fn align(&mut self) {
            let rem = self.bit % 8;
            if rem != 0 {
                self.bit += 8 - rem;
            }
        }
    }

    const SHARED_GROUP_LENGTH: u64 = 40;

    fn make_hint_content(first_object_location: u64, shared_location_raw: u64) -> (Vec<u8>, usize) {
        let mut writer = BitWriter::new();
        writer.put(3, 32);
        writer.put(first_object_location, 32);
        writer.put(2, 16);
        writer.put(100, 32);
        writer.put(4, 16);
        writer.put(0, 96);
        writer.put(2, 16);
        writer.put(4, 16);
        writer.put(0, 16);
        writer.put(1, 16);
        writer.put(0, 2);
        writer.align();
        writer.put(5, 4);
        writer.align();
        writer.put(1, 2);
        writer.align();
        writer.put(0, 4);
        writer.align();
        let shared_offset = writer.bytes.len();
        writer.put(20, 32);
        writer.put(shared_location_raw, 32);
        writer.put(0, 32);
        writer.put(1, 32);
        writer.put(0, 16);
        writer.put(SHARED_GROUP_LENGTH, 32);
        writer.put(4, 16);
        writer.put(0, 4);
        writer.align();
        writer.put(0, 1);
        writer.align();
        (writer.bytes, shared_offset)
    }

    fn hint_object_length(content: &[u8], shared_offset: usize) -> u64 {
        let header = format!(
            "2 0 obj\n<< /Length {} /S {} >>\nstream\n",
            content.len(),
            shared_offset
        );
        (header.len() + content.len() + b"\nendstream\nendobj\n".len()) as u64
    }

    fn assemble(
        prefix: Vec<u8>,
        first_page_end: u64,
        content: &[u8],
        shared_offset: usize,
        page_count: u32,
        hint_length_override: Option<u64>,
    ) -> Vec<u8> {
        let header_length = b"%PDF-1.7\n".len();
        let placeholder_length = build_lin(0, 0, 0, 0, 0, page_count, 0).len();
        let hint_offset = prefix.len() as u64;

        let mut hint_object = Vec::new();
        hint_object.extend_from_slice(
            format!(
                "2 0 obj\n<< /Length {} /S {} >>\nstream\n",
                content.len(),
                shared_offset
            )
            .as_bytes(),
        );
        hint_object.extend_from_slice(content);
        hint_object.extend_from_slice(b"\nendstream\nendobj\n");
        let hint_length = hint_object.len() as u64;

        let mut bytes = prefix;
        bytes.extend_from_slice(&hint_object);
        let main_xref = bytes.len() as u64;
        bytes.extend_from_slice(
            b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 >>\nstartxref\n0\n%%EOF\n",
        );
        let total = bytes.len() as u64;

        let linearization_dictionary = build_lin(
            total,
            hint_offset,
            hint_length_override.unwrap_or(hint_length),
            5,
            first_page_end,
            page_count,
            main_xref,
        );
        assert_eq!(linearization_dictionary.len(), placeholder_length);
        bytes[header_length..header_length + linearization_dictionary.len()]
            .copy_from_slice(&linearization_dictionary);
        bytes
    }

    struct Fixture {
        bytes: Vec<u8>,
        page_object_offset: u64,
        first_page_end: u64,
        hint_offset: u64,
        hint_length: u64,
        shared_start: u64,
    }

    fn valid_fixture() -> Fixture {
        let (prefix, page_object_offset, first_page_end, hint_offset) = build_prefix(1);
        let (content, shared_offset) = make_hint_content(page_object_offset, hint_offset);
        let hint_length = hint_object_length(&content, shared_offset);
        let bytes = assemble(prefix, first_page_end, &content, shared_offset, 1, None);
        Fixture {
            bytes,
            page_object_offset,
            first_page_end,
            hint_offset,
            hint_length,
            shared_start: hint_offset + hint_length,
        }
    }

    #[test]
    fn parses_a_hand_built_linearized_fixture() {
        let fixture = valid_fixture();
        let linearization = linearization(&fixture.bytes).expect("linearized document");

        assert_eq!(linearization.file_length, fixture.bytes.len() as u64);
        assert_eq!(linearization.first_page_end, fixture.first_page_end);
        assert_eq!(linearization.hint_offset, fixture.hint_offset);
        assert_eq!(linearization.hint_length, fixture.hint_length);
        assert_eq!(linearization.page_count, 1);
        assert!(linearization.main_xref_offset > 0);
        assert!(linearization.main_xref_offset < linearization.file_length);
        assert_eq!(
            linearization.first_page_objects,
            vec![
                (5, fixture.page_object_offset),
                (6, fixture.page_object_offset),
                (7, fixture.page_object_offset),
            ]
        );

        let ranges = linearization.needed_ranges();
        assert!(!ranges.is_empty());
        assert_eq!(ranges[0].0, 0);
        for pair in ranges.windows(2) {
            assert!(
                pair[0].1 <= pair[1].0,
                "ranges overlap or are unsorted: {pair:?}"
            );
        }
        let covers = |start: u64, end: u64| {
            ranges
                .iter()
                .any(|&(range_start, range_end)| range_start <= start && range_end >= end)
        };
        assert!(covers(0, fixture.first_page_end), "first page section");
        assert!(
            covers(
                fixture.hint_offset,
                fixture.hint_offset + fixture.hint_length
            ),
            "hint stream"
        );
        assert!(
            covers(
                fixture.shared_start,
                fixture.shared_start + SHARED_GROUP_LENGTH
            ),
            "shared object group"
        );
        assert!(
            covers(fixture.page_object_offset, fixture.page_object_offset + 1),
            "first page object"
        );
    }

    #[test]
    fn rejects_a_hint_length_past_eof() {
        let (prefix, page_object_offset, first_page_end, hint_offset) = build_prefix(1);
        let (content, shared_offset) = make_hint_content(page_object_offset, hint_offset);
        let bytes = assemble(
            prefix,
            first_page_end,
            &content,
            shared_offset,
            1,
            Some(9_999_999_999),
        );
        assert!(linearization(&bytes).is_none());
    }

    #[test]
    fn rejects_a_zero_page_count() {
        let (prefix, page_object_offset, first_page_end, hint_offset) = build_prefix(0);
        let (content, shared_offset) = make_hint_content(page_object_offset, hint_offset);
        let bytes = assemble(prefix, first_page_end, &content, shared_offset, 0, None);
        assert!(linearization(&bytes).is_none());
    }

    #[test]
    fn truncated_hint_tables_never_panic_and_yield_empty_ranges() {
        let (prefix, page_object_offset, first_page_end, hint_offset) = build_prefix(1);
        let (content, shared_offset) = make_hint_content(page_object_offset, hint_offset);
        for length in 0..content.len() {
            let bytes = assemble(
                prefix.clone(),
                first_page_end,
                &content[..length],
                shared_offset,
                1,
                None,
            );
            if let Some(linearization) = linearization(&bytes) {
                assert!(
                    linearization.needed_ranges().is_empty(),
                    "truncation to {length} bytes produced ranges"
                );
            }
        }
    }

    #[test]
    fn a_non_linearized_document_has_no_hints() {
        use lopdf::{dictionary, Document, Object, Stream};

        let mut document = Document::new();
        let pages_id = document.new_object_id();
        let content_id = document.add_object(Stream::new(dictionary! {}, b"q Q".to_vec()));
        let page_id = document.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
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

        assert!(linearization(&bytes).is_none());
        assert!(linearization(&bytes).map_or(true, |lin| lin.needed_ranges().is_empty()));
    }
}
