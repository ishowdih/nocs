//! Runtime metadata embedded by Go and CPython.

/// Go toolchain metadata recovered from `.go.buildinfo` or a `Go buildinf:`
/// magic anywhere in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBuildInfo {
    /// Toolchain version, e.g. `go1.22.1`.
    pub version: Option<String>,
    /// Main module path.
    pub module: Option<String>,
    /// `GOOS/GOARCH` pair.
    pub os_arch: Option<String>,
}

/// CPython bytecode header information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PycInfo {
    /// Four magic bytes.
    pub magic: [u8; 4],
    /// Python release when recognized, e.g. `3.12`.
    pub version: Option<&'static str>,
    /// PEP 552 flags.
    pub flags: u32,
}

const GO_MAGIC: &[u8] = b"\xff Go buildinf:";

/// Locate and parse Go build metadata.
#[must_use]
pub fn find_go_buildinfo(raw: &[u8]) -> Option<GoBuildInfo> {
    let magic_offset = find_bytes(raw, GO_MAGIC)?;
    let header = magic_offset + GO_MAGIC.len();
    let flags = *raw.get(header + 1)?;
    let inline = flags & 2 != 0;
    let mut version = None;
    let mut modinfo = None;

    if inline {
        let mut offset = header + 2;
        version = read_uvarint_string(raw, &mut offset);
        modinfo = read_uvarint_string(raw, &mut offset);
    }

    if version.is_none() {
        version = find_go_version(&raw[magic_offset..raw.len().min(magic_offset + 65_536)]);
    }
    if modinfo.is_none() {
        modinfo = find_modinfo(&raw[magic_offset..raw.len().min(magic_offset + 65_536)]);
    }

    let mut module = None;
    let mut goos = None;
    let mut goarch = None;
    if let Some(info) = &modinfo {
        for line in info.lines() {
            let mut fields = line.split('\t');
            match fields.next() {
                Some("path") => {
                    if module.is_none() {
                        module = fields.next().map(str::to_owned);
                    }
                }
                Some("mod") => {
                    if module.is_none() {
                        module = fields.next().map(str::to_owned);
                    }
                }
                Some("build") => {
                    let field = fields.next().unwrap_or("");
                    if let Some(os) = field.strip_prefix("GOOS=") {
                        goos = Some(os.to_owned());
                    } else if let Some(arch) = field.strip_prefix("GOARCH=") {
                        goarch = Some(arch.to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    let os_arch = match (goos, goarch) {
        (Some(os), Some(arch)) => Some(format!("{os}/{arch}")),
        (Some(os), None) => Some(os),
        (None, Some(arch)) => Some(format!("unknown/{arch}")),
        (None, None) => None,
    };

    if version.is_none() && module.is_none() && os_arch.is_none() {
        None
    } else {
        Some(GoBuildInfo {
            version,
            module,
            os_arch,
        })
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn read_uvarint(data: &[u8], offset: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*offset)?;
        *offset += 1;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift = shift.checked_add(7)?;
        if shift >= 64 {
            return None;
        }
    }
}

fn read_uvarint_string(data: &[u8], offset: &mut usize) -> Option<String> {
    let len = usize::try_from(read_uvarint(data, offset)?).ok()?;
    let end = offset.checked_add(len)?;
    let bytes = data.get(*offset..end)?;
    *offset = end;
    String::from_utf8(bytes.to_vec()).ok()
}

fn find_go_version(data: &[u8]) -> Option<String> {
    let needle = b"go1.";
    let mut search = 0usize;
    while let Some(relative) = find_bytes(&data[search..], needle) {
        let start = search + relative;
        let tail = &data[start..];
        let mut end = 0usize;
        while end < tail.len()
            && (tail[end].is_ascii_alphanumeric() || matches!(tail[end], b'.' | b'-'))
        {
            end += 1;
        }
        let candidate = String::from_utf8_lossy(&tail[..end]).into_owned();
        if candidate.len() > 4
            && candidate.as_bytes().get(4).is_some_and(u8::is_ascii_digit)
        {
            return Some(candidate);
        }
        search = start + needle.len();
        if search >= data.len() {
            break;
        }
    }
    None
}

fn find_modinfo(data: &[u8]) -> Option<String> {
    let start = find_bytes(data, b"path\t")?;
    let tail = &data[start..data.len().min(start + 16_384)];
    let mut end = 0usize;
    while end < tail.len() {
        let byte = tail[end];
        if byte == 0 {
            break;
        }
        if !(byte == b'\n' || byte == b'\t' || (0x20..=0x7e).contains(&byte)) {
            break;
        }
        end += 1;
    }
    let text = String::from_utf8(tail[..end].to_vec()).ok()?;
    if text.contains("mod\t") || text.contains("build\t") {
        Some(text)
    } else {
        None
    }
}

/// Detect a CPython 3 bytecode header.
///
/// Classification requires a recognized magic; Python 3.6 has a 12-byte
/// header with no PEP 552 flags field, while 3.7+ has a 16-byte header.
#[must_use]
pub fn detect_pyc(raw: &[u8]) -> Option<PycInfo> {
    let magic: [u8; 4] = raw.get(0..4)?.try_into().ok()?;
    let version = match &magic {
        b"\x33\x0d\x0d\x0a" => "3.6",
        b"\x42\x0d\x0d\x0a" => "3.7",
        b"\x55\x0d\x0d\x0a" => "3.8",
        b"\x61\x0d\x0d\x0a" => "3.9",
        b"\x6f\x0d\x0d\x0a" => "3.10",
        b"\xa7\x0d\x0d\x0a" => "3.11",
        b"\xcb\x0d\x0d\x0a" => "3.12",
        b"\xf3\x0d\x0d\x0a" => "3.13",
        b"\x2b\x0e\x0d\x0a" => "3.14",
        _ => return None,
    };
    if version == "3.6" {
        if raw.len() < 12 {
            return None;
        }
        return Some(PycInfo {
            magic,
            version: Some(version),
            flags: 0,
        });
    }
    if raw.len() < 16 {
        return None;
    }
    let flags = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?);
    // PEP 552 defines bit 0 as hash-based and bit 1 as check_source.
    // Other bits are reserved and must be zero.
    if flags & !0b11_u32 != 0 {
        return None;
    }
    Some(PycInfo {
        magic,
        version: Some(version),
        flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_go_buildinfo() {
        let version = "go1.22.3";
        let modinfo = "path\texample.com/hello\nmod\texample.com/hello\t(devel)\nbuild\tGOOS=linux\nbuild\tGOARCH=amd64\n";
        let mut data = Vec::new();
        data.extend_from_slice(GO_MAGIC);
        data.push(8);
        data.push(2);
        data.push(u8::try_from(version.len()).unwrap());
        data.extend_from_slice(version.as_bytes());
        data.push(u8::try_from(modinfo.len()).unwrap());
        data.extend_from_slice(modinfo.as_bytes());
        let info = find_go_buildinfo(&data).unwrap();
        assert_eq!(info.version.as_deref(), Some("go1.22.3"));
        assert_eq!(info.module.as_deref(), Some("example.com/hello"));
        assert_eq!(info.os_arch.as_deref(), Some("linux/amd64"));
    }

    #[test]
    fn detects_pyc_magic() {
        let mut data = vec![0xcb, 0x0d, 0x0d, 0x0a];
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&[0xe3, 0, 0, 0, 0, 0, 0, 0]);
        let info = detect_pyc(&data).unwrap();
        assert_eq!(info.version, Some("3.12"));
    }

    #[test]
    fn accepts_pep552_check_source_flags() {
        let with_flags = |flags: u32| {
            let mut data = vec![0xcb, 0x0d, 0x0d, 0x0a];
            data.extend_from_slice(&flags.to_le_bytes());
            data.extend_from_slice(&[0; 8]);
            data
        };
        for flags in [1, 2, 3] {
            let info = detect_pyc(&with_flags(flags)).unwrap();
            assert_eq!(info.flags, flags);
        }
        assert!(detect_pyc(&with_flags(4)).is_none());
    }

    #[test]
    fn ignores_random_data() {
        assert!(detect_pyc(&[0; 32]).is_none());
        assert!(find_go_buildinfo(b"no go metadata here").is_none());
    }
}
