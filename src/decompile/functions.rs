//! Function boundary recovery and address resolution.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};

use crate::binary::{BinaryFormat, BinaryImage, SectionInfo};
use crate::decompile::ir::FunctionClass;
use crate::decompile::names::{classify_function, demangle_symbol};
use crate::detect::Language;

/// A recovered function's address range and identity.
#[derive(Debug, Clone)]
pub struct FunctionSpan {
    /// Start address.
    pub start: u64,
    /// Exclusive end address.
    pub end: u64,
    /// Display name (demangled when possible).
    pub name: String,
    /// Raw symbol name, if a symbol covered this address.
    pub raw_name: Option<String>,
    /// Entry/user/runtime classification.
    pub class: FunctionClass,
    /// Whether this is the binary's entry point.
    pub is_entry: bool,
}

struct Candidate {
    raw: Option<String>,
    end: Option<u64>,
    is_entry: bool,
}

/// Maps addresses to readable names during lifting and emission.
#[derive(Debug)]
pub struct Resolver {
    /// Every recovered function start, including runtime functions.
    pub function_names: HashMap<u64, String>,
    /// Data symbol names.
    pub data_symbols: HashMap<u64, String>,
    /// IAT/GOT slot address to imported symbol name.
    pub import_slots: HashMap<u64, String>,
    /// Import thunk address to imported symbol name.
    pub thunks: HashMap<u64, String>,
    /// String table by virtual address.
    pub strings_by_addr: HashMap<u64, String>,
    /// Display language.
    pub language: Language,
}

impl Default for Resolver {
    fn default() -> Self {
        Self {
            function_names: HashMap::new(),
            data_symbols: HashMap::new(),
            import_slots: HashMap::new(),
            thunks: HashMap::new(),
            strings_by_addr: HashMap::new(),
            language: Language::C,
        }
    }
}

impl Resolver {
    /// Resolve a direct call target to a function or import name.
    #[must_use]
    pub fn resolve_call_target(&self, target: u64) -> String {
        if let Some(name) = self.thunks.get(&target) {
            return name.clone();
        }
        if let Some(name) = self.function_names.get(&target) {
            return name.clone();
        }
        format!("sub_{target:x}")
    }

    /// Whether a direct call target is an import thunk.
    #[must_use]
    pub fn is_import(&self, name: &str) -> bool {
        self.thunks.values().any(|import| import == name)
    }

    /// Resolve a code-referenced address to a string literal.
    #[must_use]
    pub fn resolve_string(&self, image: &BinaryImage, address: u64) -> Option<String> {
        if let Some(text) = self.strings_by_addr.get(&address) {
            return Some(text.clone());
        }
        image.c_string_at(address)
    }

    /// Resolve a data address to a symbol name.
    #[must_use]
    pub fn data_symbol(&self, address: u64) -> Option<&str> {
        self.data_symbols.get(&address).map(String::as_str)
    }
}

fn exec_section_at(image: &BinaryImage, address: u64) -> Option<&SectionInfo> {
    image
        .executable_sections()
        .find(|section| section.contains_address(address))
}

fn exec_section_end(section: &SectionInfo) -> u64 {
    section.address + section.data.len() as u64
}

fn insert_candidate(
    candidates: &mut BTreeMap<u64, Candidate>,
    address: u64,
    raw: Option<&str>,
    end: Option<u64>,
) {
    let entry = candidates.entry(address).or_insert_with(|| Candidate {
        raw: raw.map(str::to_owned),
        end: None,
        is_entry: false,
    });
    if entry.raw.is_none() {
        if let Some(raw) = raw {
            entry.raw = Some(raw.to_owned());
        }
    }
    if let Some(end) = end {
        if end > address && entry.end.is_none_or(|current| end < current) {
            entry.end = Some(end);
        }
    }
}

fn symbol_is_usable(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.starts_with(".L")
        && !raw.starts_with('$')
        && !raw.starts_with("type:")
        && !raw.starts_with("go:")
}

/// Recover functions and build the address resolver.
#[must_use]
pub fn recover(image: &BinaryImage, language: Language) -> (Vec<FunctionSpan>, Resolver) {
    let mut import_slots: HashMap<u64, String> = HashMap::new();
    for import in &image.imports {
        if let Some(slot) = import.slot {
            let display = demangle_symbol(language, &import.name, image.format);
            import_slots.entry(slot).or_insert(display);
        }
    }
    let thunks = detect_thunks(image, &import_slots);

    let mut candidates: BTreeMap<u64, Candidate> = BTreeMap::new();

    // 1. Function symbols.
    for symbol in &image.symbols {
        if !symbol.is_function || symbol.address == 0 {
            continue;
        }
        if !symbol_is_usable(&symbol.name) {
            continue;
        }
        let Some(section) = exec_section_at(image, symbol.address) else {
            continue;
        };
        let end = if symbol.size > 0 && symbol.size <= 0x10_0000 {
            let end = symbol.address.saturating_add(symbol.size);
            (end > symbol.address && end <= exec_section_end(section)).then_some(end)
        } else {
            None
        };
        insert_candidate(&mut candidates, symbol.address, Some(&symbol.name), end);
    }

    // 2. Entry point.
    if image.entry_point != 0 && exec_section_at(image, image.entry_point).is_some() {
        insert_candidate(&mut candidates, image.entry_point, None, None);
        if let Some(entry) = candidates.get_mut(&image.entry_point) {
            entry.is_entry = true;
        }
    }

    // 3. Unwind / exception metadata.
    match image.format {
        BinaryFormat::Pe => add_pe_pdata(image, &mut candidates),
        BinaryFormat::Elf => add_eh_frame_hdr(image, &mut candidates),
        _ => {}
    }

    // 4. Discover direct call targets from all known entry points.
    discover_call_targets(image, &mut candidates);

    // 5. Build spans.
    let mut spans = Vec::new();
    let mut function_names = HashMap::new();
    let starts: Vec<u64> = candidates.keys().copied().collect();
    for (index, &start) in starts.iter().enumerate() {
        let Some(candidate) = candidates.get(&start) else {
            continue;
        };
        let Some(section) = exec_section_at(image, start) else {
            continue;
        };
        let section_end = exec_section_end(section).min(section.end());
        let next_start = starts
            .get(index + 1)
            .copied()
            .filter(|&next| next > start && next < section_end);
        let end = candidate
            .end
            .filter(|&end| end > start && end <= section_end)
            .or(next_start)
            .unwrap_or(section_end);
        if end <= start {
            continue;
        }
        let raw_name = candidate.raw.clone();
        let display = match &raw_name {
            Some(raw) => demangle_symbol(language, raw, image.format),
            None if start == image.entry_point => "entry".to_owned(),
            None => format!("sub_{start:x}"),
        };
        let class = classify_function(language, &display, raw_name.as_deref());
        function_names.insert(start, display.clone());
        spans.push(FunctionSpan {
            start,
            end,
            name: display,
            raw_name,
            class,
            is_entry: candidate.is_entry,
        });
    }

    let mut data_symbols = HashMap::new();
    let strings_by_addr = image
        .strings
        .iter()
        .filter(|s| s.address != 0)
        .fold(HashMap::new(), |mut map, s| {
            map.entry(s.address).or_insert_with(|| s.text.clone());
            map
        });
    for symbol in &image.symbols {
        if symbol.is_function || symbol.address == 0 {
            continue;
        }
        data_symbols
            .entry(symbol.address)
            .or_insert_with(|| demangle_symbol(language, &symbol.name, image.format));
    }

    let resolver = Resolver {
        function_names,
        data_symbols,
        import_slots,
        thunks,
        strings_by_addr,
        language,
    };
    (spans, resolver)
}

fn add_pe_pdata(image: &BinaryImage, candidates: &mut BTreeMap<u64, Candidate>) {
    let Some(section) = image.sections.iter().find(|section| section.name == ".pdata") else {
        return;
    };
    // PE32 .pdata entries are 8-byte (BeginAddress, EndAddress) records;
    // PE32+ entries are 12 bytes and include UnwindInfoAddress.
    let entry_size = if image.bits == 32 { 8 } else { 12 };
    for entry in section.data.chunks_exact(entry_size).take(65_536) {
        let begin = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let end = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        let unwind = if entry_size == 12 {
            u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]])
        } else {
            1
        };
        if begin == 0 || end <= begin || unwind == 0 || end - begin > 0x10_0000 {
            continue;
        }
        let start_va = image.image_base.saturating_add(u64::from(begin));
        let end_va = image.image_base.saturating_add(u64::from(end));
        if exec_section_at(image, start_va).is_some() && exec_section_at(image, end_va - 1).is_some()
        {
            insert_candidate(candidates, start_va, None, Some(end_va));
        }
    }
}

// --- DWARF .eh_frame_hdr decoding -------------------------------------------

fn encoded_size(encoding: u8, pointer_size: usize) -> Option<usize> {
    if encoding == 0xff {
        return None;
    }
    match encoding & 0x0f {
        0x00 => Some(pointer_size), // absptr
        0x02 => Some(2),
        0x03 => Some(4),
        0x04 => Some(8),
        0x0a => Some(2),
        0x0b => Some(4),
        0x0c => Some(8),
        _ => None,
    }
}

fn read_encoded(
    data: &[u8],
    offset: usize,
    encoding: u8,
    field_address: u64,
    data_base: u64,
    pointer_size: usize,
) -> Option<(u64, usize)> {
    if encoding == 0xff {
        return None;
    }
    let format = encoding & 0x0f;
    let size = encoded_size(encoding, pointer_size)?;
    let bytes = data.get(offset..offset.checked_add(size)?)?;
    let delta: u64 = match format {
        // absptr and udataN are unsigned absolute/relative values.
        0x00 => {
            if size == 8 {
                u64::from_le_bytes(bytes.try_into().ok()?)
            } else {
                u64::from(u32::from_le_bytes(bytes.try_into().ok()?))
            }
        }
        0x02 => u64::from(u16::from_le_bytes(bytes.try_into().ok()?)),
        0x03 => u64::from(u32::from_le_bytes(bytes.try_into().ok()?)),
        0x04 => u64::from_le_bytes(bytes.try_into().ok()?),
        // sdataN are signed; two's-complement wrapping gives the right delta.
        0x0a => i64::from(i16::from_le_bytes(bytes.try_into().ok()?)) as u64,
        0x0b => i64::from(i32::from_le_bytes(bytes.try_into().ok()?)) as u64,
        0x0c => u64::from_le_bytes(bytes.try_into().ok()?),
        _ => return None,
    };
    let value = match encoding & 0x70 {
        0x00 => delta,
        0x10 => field_address.wrapping_add(delta),
        0x30 => data_base.wrapping_add(delta),
        _ => return None,
    };
    Some((value, offset + size))
}

fn add_eh_frame_hdr(image: &BinaryImage, candidates: &mut BTreeMap<u64, Candidate>) {
    let pointer_size = usize::from(image.bits / 8).max(4);
    for section in &image.sections {
        if section.name != ".eh_frame_hdr" || section.data.len() < 4 {
            continue;
        }
        let data = &section.data;
        let (ptr_enc, count_enc, table_enc) = (data[1], data[2], data[3]);
        if data[0] != 1 || table_enc == 0xff {
            continue;
        }
        let base = section.address;
        let mut offset = 4;
        let Some((_, next)) = read_encoded(data, offset, ptr_enc, base + offset as u64, base, pointer_size)
        else {
            continue;
        };
        offset = next;
        let Some((count, next)) =
            read_encoded(data, offset, count_enc, base + offset as u64, base, pointer_size)
        else {
            continue;
        };
        offset = next;
        let count = count.min(500_000);
        for _ in 0..count {
            let Some((start, next)) =
                read_encoded(data, offset, table_enc, base + offset as u64, base, pointer_size)
            else {
                break;
            };
            offset = next;
            let Some((_, next)) =
                read_encoded(data, offset, table_enc, base + offset as u64, base, pointer_size)
            else {
                break;
            };
            offset = next;
            if start != 0 && exec_section_at(image, start).is_some() {
                insert_candidate(candidates, start, None, None);
            }
        }
    }
}

// --- Import thunks ----------------------------------------------------------

fn detect_thunks(image: &BinaryImage, import_slots: &HashMap<u64, String>) -> HashMap<u64, String> {
    let mut thunks = HashMap::new();
    for section in image.executable_sections() {
        let bytes = &section.data;
        let mut index = 0usize;
        while index + 6 <= bytes.len() {
            if bytes[index] == 0xff && bytes[index + 1] == 0x25 {
                let target = if image.bits == 64 {
                    let displacement =
                        i32::from_le_bytes([bytes[index + 2], bytes[index + 3], bytes[index + 4], bytes[index + 5]]);
                    (section.address + index as u64 + 6).wrapping_add(displacement as i64 as u64)
                } else {
                    u64::from(u32::from_le_bytes([
                        bytes[index + 2],
                        bytes[index + 3],
                        bytes[index + 4],
                        bytes[index + 5],
                    ]))
                };
                if let Some(name) = import_slots.get(&target) {
                    thunks.insert(section.address + index as u64, name.clone());
                    index += 6;
                    continue;
                }
            }
            index += 1;
        }
    }
    thunks
}

// --- Direct call discovery --------------------------------------------------

fn discover_call_targets(image: &BinaryImage, candidates: &mut BTreeMap<u64, Candidate>) {
    if !image.arch.is_x86() {
        return;
    }
    let bitness = u32::from(image.bits);
    let mut queue: VecDeque<u64> = candidates.keys().copied().collect();
    let mut processed: HashSet<u64> = HashSet::new();
    let mut total_instructions = 0usize;

    while let Some(start) = queue.pop_front() {
        if processed.len() >= 20_000 || total_instructions >= 2_000_000 {
            break;
        }
        if !processed.insert(start) {
            continue;
        }
        let Some(section) = exec_section_at(image, start) else {
            continue;
        };
        let section_end = exec_section_end(section);
        let Some(start_offset) = usize::try_from(start.saturating_sub(section.address)).ok() else {
            continue;
        };
        if start_offset >= section.data.len() {
            continue;
        }
        let explicit_end = candidates
            .get(&start)
            .and_then(|candidate| candidate.end)
            .filter(|&end| end > start && end <= section_end);
        let next_candidate = candidates
            .range(start.saturating_add(1)..)
            .next()
            .map(|(&address, _)| address)
            .filter(|&address| address < section_end);
        let bound = explicit_end
            .or(next_candidate)
            .unwrap_or_else(|| section_end.min(start.saturating_add(65_536)));
        let code = &section.data[start_offset..];
        let mut decoder = Decoder::with_ip(bitness, code, start, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        let unknown_bounds = explicit_end.is_none();
        let mut count = 0usize;
        while decoder.can_decode() && count < 8192 {
            let ip = decoder.ip();
            if ip >= bound || ip >= section_end {
                break;
            }
            decoder.decode_out(&mut instruction);
            if instruction.is_invalid() {
                break;
            }
            count += 1;
            total_instructions += 1;
            if instruction.mnemonic() == Mnemonic::Int3 || instruction.mnemonic() == Mnemonic::Ud2 {
                break;
            }
            if instruction.flow_control() == FlowControl::Call
                && matches!(
                    instruction.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                )
            {
                let target = instruction.near_branch_target();
                if target != 0
                    && !(target >= start && target < bound)
                    && candidates.len() < 50_000
                    && exec_section_at(image, target).is_some()
                    && !candidates.contains_key(&target)
                {
                    candidates.insert(
                        target,
                        Candidate {
                            raw: None,
                            end: None,
                            is_entry: false,
                        },
                    );
                    queue.push_back(target);
                }
            }
            if unknown_bounds {
                let flow = instruction.flow_control();
                let stop = match flow {
                    FlowControl::Return | FlowControl::Exception | FlowControl::IndirectBranch => true,
                    FlowControl::UnconditionalBranch => {
                        let target = instruction.near_branch_target();
                        !(target >= start && target < section_end)
                    }
                    _ => false,
                };
                if stop {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_encoded_values() {
        let data = [0xf0, 0xff, 0xff, 0xff];
        let (value, next) = read_encoded(&data, 0, 0x3b, 0x1000, 0x2000, 8).unwrap();
        assert_eq!(value, 0x1ff0);
        assert_eq!(next, 4);
    }

    #[test]
    fn detects_eh_frame_hdr_starts() {
        let mut data = vec![1, 0x1b, 0x03, 0x3b];
        data.extend_from_slice(&0i32.to_le_bytes()); // eh_frame_ptr
        data.extend_from_slice(&2u32.to_le_bytes()); // fde_count
        let delta = 0x1000i32; // 0x2000 + 0x1000 = 0x3000
        data.extend_from_slice(&delta.to_le_bytes());
        data.extend_from_slice(&0i32.to_le_bytes());
        data.extend_from_slice(&(delta + 0x40).to_le_bytes());
        data.extend_from_slice(&0i32.to_le_bytes());
        let header_section = SectionInfo {
            name: ".eh_frame_hdr".to_owned(),
            address: 0x2000,
            size: data.len() as u64,
            file_offset: Some(0),
            data,
            executable: false,
            writable: false,
        };
        let image = BinaryImage {
            path: "synthetic".into(),
            format: BinaryFormat::Elf,
            arch: crate::binary::Architecture::X86_64,
            bits: 64,
            little_endian: true,
            entry_point: 0,
            image_base: 0,
            sections: vec![
                header_section,
                SectionInfo {
                    name: ".text".to_owned(),
                    address: 0x3000,
                    size: 0x1000,
                    file_offset: Some(0),
                    data: vec![0x90; 0x1000],
                    executable: true,
                    writable: false,
                },
            ],
            symbols: Vec::new(),
            imports: Vec::new(),
            libraries: Vec::new(),
            strings: Vec::new(),
            go_buildinfo: None,
            rich_header: None,
            pyc_info: None,
            warnings: Vec::new(),
            raw: Vec::new(),
        };
        let mut candidates = BTreeMap::new();
        add_eh_frame_hdr(&image, &mut candidates);
        let starts: Vec<u64> = candidates.keys().copied().collect();
        assert_eq!(starts, vec![0x3000, 0x3040]);
    }
}
