//! Pure-Rust port of the EMBER2024 (`thrember`) PE feature extractor.
//!
//! Produces the exact 2568-dimensional `f32` vector layout used by
//! `PEFeatureExtractor.feature_vector`, in the extractor's group order:
//!
//! | offset | group                 | dim  |
//! |--------|-----------------------|------|
//! | 0      | GeneralFileInfo       | 7    |
//! | 7      | ByteHistogram         | 256  |
//! | 263    | ByteEntropyHistogram  | 256  |
//! | 519    | StringExtractor       | 177  |
//! | 696    | HeaderFileInfo        | 74   |
//! | 770    | SectionInfo           | 224  |
//! | 994    | ImportsInfo           | 1282 |
//! | 2276   | ExportsInfo           | 129  |
//! | 2405   | DataDirectories       | 34   |
//! | 2439   | RichHeader            | 33   |
//! | 2472   | AuthenticodeSignature | 8    |
//! | 2480   | PEFormatWarnings      | 88   |
//!
//! No external crates: the PE parser, the sklearn `FeatureHasher`
//! (MurmurHash3 x86_32, seed 0), the string regexes and the minimal
//! Authenticode ASN.1/DER walk are all implemented here.
//!
//! # Parity notes / known approximations
//!
//! The reference implementation is Python built on `pefile`, `signify`
//! and sklearn. This port reproduces the feature arithmetic, ordering,
//! hashing trick and several upstream bugs (see inline comments), but
//! `pefile`'s extremely lenient parsing cannot be matched bit-for-bit
//! in every pathological case:
//!
//! * A file is treated as a PE only with an `MZ` DOS header, an in-file
//!   `PE\0\0` signature and a recognised optional-header magic
//!   (PE32/PE32+/ROM). `pefile` accepts some files this rejects (and
//!   vice versa); when rejected here, all PE-derived groups are zero,
//!   exactly as when `pefile.PE` raises `PEFormatError` upstream.
//! * RVA→offset mapping, section `contains_rva`, overlay start and
//!   import/export walking follow pefile's documented behaviour but
//!   cap counts (sections 96, import descriptors/thunks, export
//!   functions) where pefile itself warns/aborts; partial results are
//!   kept on error like pefile does.
//! * `PEFormatWarnings` is inherently approximate: pefile emits
//!   warnings from deep parsers (resources, version info, unwind,
//!   relocations, load-config, …). This port emits the warnings it can
//!   detect from its own parse (sections, entry point, alignments,
//!   import/export/directory validity, rich header, basic reloc/debug
//!   checks) mapped to the same 87 warning ids; deep-parser warnings
//!   (resource tree, VS_VERSION_INFO, UNWIND_INFO, BDD/dynamic reloc,
//!   function-override) are not reproduced.
//! * Authenticode: a minimal DER walk extracts signed-data count,
//!   program name presence, countersignature / RFC 3161 timestamp
//!   signing time, certificate chain length and self-signed flag.
//!   `signify` validates more structure, so some malformed signatures
//!   that signify flags as `parse_error` may parse here (and the
//!   reverse for exotic encodings). Nested signatures are counted.
//! * Rich header: values are XOR-decoded like pefile; the Microsoft
//!   checksum validation behind the "not in Microsoft format" warning
//!   is not reproduced.
//! * Names (DLL/import/export/section) are decoded as UTF-8 dropping
//!   invalid sequences; Python's strict `.decode()` would raise on
//!   some of those inputs instead of producing a vector.
//! * Empty input: Python crashes (`bytez[0]`) / yields NaNs in the
//!   normalised histograms. Here empty/malformed input yields zeros in
//!   those slots and never panics, per this module's contract.
//! * Obscure section-characteristic flag names (pre-`IMAGE_SCN_ALIGN_*`
//!   aliases) follow `winnt.h`; pefile's table may differ for a few
//!   rarely-set bits, which only affects the hashed characteristics.

use std::collections::{BTreeMap, BTreeSet};

/// Total feature-vector length produced by [`extract_pe_features`].
pub const FEATURE_DIM: usize = 2568;

// Group offsets (see module table).
const OFF_GENERAL: usize = 0;
const OFF_HISTOGRAM: usize = 7;
const OFF_BYTE_ENTROPY: usize = 263;
const OFF_STRINGS: usize = 519;
const OFF_HEADER: usize = 696;
const OFF_SECTION: usize = 770;
const OFF_IMPORTS: usize = 994;
const OFF_EXPORTS: usize = 2276;
const OFF_DATA_DIRS: usize = 2405;
const OFF_RICH: usize = 2439;
const OFF_AUTHENTICODE: usize = 2472;
const OFF_WARNINGS: usize = 2480;

/// Extract the 2568-dim EMBER2024 feature vector for `data`.
///
/// Never panics, including on empty or malformed input; non-PE input
/// yields zeroed PE-derived groups (histogram/string groups are still
/// computed over the raw bytes, as upstream).
pub fn extract_pe_features(data: &[u8]) -> Vec<f32> {
    let mut out = vec![0.0f32; FEATURE_DIM];
    let pe = Pe::parse(data);

    general_file_info(data, pe.is_some(), &mut out);
    byte_histogram(data, &mut out);
    byte_entropy_histogram(data, &mut out);
    string_extractor(data, &mut out);

    if let Some(pe) = &pe {
        header_file_info(pe, &mut out);
        section_info(data, pe, &mut out);
        imports_info(data, pe, &mut out);
        exports_info(data, pe, &mut out);
        data_directories(data, pe, &mut out);
        rich_header(pe, &mut out);
        authenticode(data, pe, &mut out);
        pe_format_warnings(pe, &mut out);
    }
    out
}

fn set(out: &mut [f32], idx: usize, value: f32) {
    if let Some(slot) = out.get_mut(idx) {
        *slot = value;
    }
}

// ---------------------------------------------------------------------------
// Small binary readers (all bounds-checked, little-endian)
// ---------------------------------------------------------------------------

fn rd_u8(data: &[u8], off: usize) -> u8 {
    data.get(off).copied().unwrap_or(0)
}

fn rd_u16(data: &[u8], off: usize) -> u16 {
    let b = [rd_u8(data, off), rd_u8(data, off.wrapping_add(1))];
    u16::from_le_bytes(b)
}

fn rd_u32(data: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = rd_u8(data, off.wrapping_add(i));
    }
    u32::from_le_bytes(b)
}

fn rd_u64(data: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = rd_u8(data, off.wrapping_add(i));
    }
    u64::from_le_bytes(b)
}

/// Slice `data[off..off+len]`, clamped to the file; empty if `off` is past EOF.
fn clamped_slice(data: &[u8], off: usize, len: usize) -> &[u8] {
    if off >= data.len() {
        return &[];
    }
    let end = off.saturating_add(len).min(data.len());
    &data[off..end]
}

/// Shannon entropy (bits/byte) of a byte slice, pefile `entropy_H` style.
fn entropy_of(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let size = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / size;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Decode UTF-8 dropping invalid sequences (Python `errors="ignore"`).
fn decode_utf8_ignore(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match std::str::from_utf8(&bytes[i..]) {
            Ok(rest) => {
                s.push_str(rest);
                break;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                if valid > 0 {
                    // Safe: prefix up to valid_up_to is valid UTF-8.
                    if let Ok(prefix) = std::str::from_utf8(&bytes[i..i + valid]) {
                        s.push_str(prefix);
                    }
                    i += valid;
                }
                // Skip the invalid sequence (or one byte if incomplete).
                i += e.error_len().unwrap_or(1);
            }
        }
    }
    s
}

// ---------------------------------------------------------------------------
// MurmurHash3 x86_32 + sklearn FeatureHasher
// ---------------------------------------------------------------------------

/// MurmurHash3 x86_32 as used by sklearn (`murmurhash3_32`, seed 0).
/// Returns the signed 32-bit hash sklearn works with.
fn murmurhash3_32(data: &[u8], seed: u32) -> i32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let mut k = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        k = k.wrapping_mul(C1);
        k = k.rotate_left(15);
        k = k.wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13);
        h = h.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = chunks.remainder();
    let mut k: u32 = 0;
    if tail.len() == 3 {
        k ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k ^= tail[0] as u32;
        k = k.wrapping_mul(C1);
        k = k.rotate_left(15);
        k = k.wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    // fmix32
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h as i32
}

/// sklearn `FeatureHasher(n, input_type="string"|"pair")` for one sample:
/// each `(token, value)` adds `sign * value` at `abs(hash) % n`, where
/// `sign` is `+1` for positive hashes and `-1` otherwise when
/// `alternate_sign` is on (sklearn default), else always `+1`.
/// Accumulation is f64 like sklearn, written out as f32.
fn feature_hash<'a, I>(tokens: I, n_features: usize, alternate_sign: bool, out: &mut [f32])
where
    I: IntoIterator<Item = (&'a str, f64)>,
{
    if n_features == 0 {
        return;
    }
    let mut acc = vec![0.0f64; n_features];
    for (token, value) in tokens {
        let h = murmurhash3_32(token.as_bytes(), 0);
        let sign = if alternate_sign && h <= 0 { -1.0 } else { 1.0 };
        let idx = (h as i64).unsigned_abs() as usize % n_features;
        acc[idx] += sign * value;
    }
    for (i, v) in acc.into_iter().enumerate() {
        set(out, i, v as f32);
    }
}

// ---------------------------------------------------------------------------
// GeneralFileInfo / ByteHistogram / ByteEntropyHistogram
// ---------------------------------------------------------------------------

fn general_file_info(data: &[u8], is_pe: bool, out: &mut [f32]) {
    set(out, OFF_GENERAL, data.len() as f32);
    set(out, OFF_GENERAL + 1, entropy_of(data) as f32);
    set(out, OFF_GENERAL + 2, if is_pe { 1.0 } else { 0.0 });
    for i in 0..4 {
        // Upstream indexes bytez[0] unguarded (crashes on empty);
        // we emit 0 for missing start bytes instead.
        set(out, OFF_GENERAL + 3 + i, rd_u8(data, i) as f32);
    }
}

fn byte_histogram(data: &[u8], out: &mut [f32]) {
    if data.is_empty() {
        return; // upstream: 0/0 = NaN; we emit zeros
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let sum = data.len() as f32;
    for (i, &c) in counts.iter().enumerate() {
        set(out, OFF_HISTOGRAM + i, c as f32 / sum);
    }
}

fn byte_entropy_histogram(data: &[u8], out: &mut [f32]) {
    const WINDOW: usize = 2048;
    const STEP: usize = 1024;
    let mut output = [[0u64; 16]; 16];

    fn entropy_bin(block: &[u8], window: usize) -> (usize, [u64; 16]) {
        let mut c = [0u64; 16];
        for &b in block {
            c[(b >> 4) as usize] += 1;
        }
        let mut h = 0.0f64;
        for &count in c.iter() {
            if count > 0 {
                // Denominator is the full window even for a short
                // final/only block, matching upstream.
                let p = count as f64 / window as f64;
                h += -p * p.log2();
            }
        }
        h *= 2.0;
        let mut hbin = (h * 2.0) as i64; // int() truncation
        if hbin == 16 {
            hbin = 15;
        }
        (hbin.clamp(0, 15) as usize, c)
    }

    if data.len() < WINDOW {
        let (hbin, c) = entropy_bin(data, WINDOW);
        for i in 0..16 {
            output[hbin][i] += c[i];
        }
    } else {
        let mut start = 0usize;
        while start + WINDOW <= data.len() {
            let (hbin, c) = entropy_bin(&data[start..start + WINDOW], WINDOW);
            for i in 0..16 {
                output[hbin][i] += c[i];
            }
            start += STEP;
        }
    }

    let total: u64 = output.iter().flat_map(|row| row.iter()).sum();
    if total == 0 {
        return;
    }
    for row in 0..16 {
        for col in 0..16 {
            set(
                out,
                OFF_BYTE_ENTROPY + row * 16 + col,
                output[row][col] as f32 / total as f32,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// StringExtractor
// ---------------------------------------------------------------------------

/// Regex keys in `sorted(self._regexes)` order — the index of each key
/// in this table is its slot in the string-count block. (77 keys; the
/// upstream `dim = 5 + 96 + 76` formula is off by one in both terms
/// and still totals 177.)
const STRING_REGEX_KEYS: [&str; 77] = [
    ".click(",
    "/EmbeddedFile",
    "/FlateDecode",
    "/URI",
    "/bin/",
    "/dev/",
    "/proc/",
    "/tmp/",
    "/usr/",
    "<script",
    "Invoke-Command",
    "Invoke-Expression",
    "Start-process",
    "base64",
    "base64string",
    "btc_wallet",
    "cache",
    "certificate",
    "clipboard",
    "command",
    "connect",
    "cookie",
    "create",
    "crypt",
    "debug",
    "decode",
    "delete",
    "desktop",
    "directory",
    "disk",
    "dos_msg",
    "download",
    "email_addr",
    "encode",
    "enum",
    "environment",
    "exit",
    "file",
    "file_path",
    "ftp",
    "get",
    "hidden",
    "hostname",
    "html",
    "http",
    "http://",
    "https://",
    "install",
    "internet",
    "ipv4_addr",
    "ipv6_addr",
    "javascript",
    "keyboard",
    "mac_addr",
    "memory",
    "module",
    "mutex",
    "onlick",
    "password",
    "post",
    "powershell",
    "privilege",
    "process",
    "registry_key",
    "remote",
    "resource",
    "security",
    "service",
    "shell",
    "snapshot",
    "system",
    "thread",
    "token",
    "url",
    "useragent",
    "wallet",
    "window",
];

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Python `\b` at position `i` (start of a match) within `s`.
fn word_boundary_before(s: &[u8], i: usize) -> bool {
    let before_is_word = i > 0 && is_word_byte(s[i - 1]);
    let at_is_word = i < s.len() && is_word_byte(s[i]);
    before_is_word != at_is_word
}

/// Python `\b` at end position `i` (one past the match).
fn word_boundary_at(s: &[u8], i: usize) -> bool {
    let before_is_word = i > 0 && i <= s.len() && is_word_byte(s[i - 1]);
    let at_is_word = i < s.len() && is_word_byte(s[i]);
    before_is_word != at_is_word
}

fn contains_bytes(s: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && s.len() >= needle.len() && s.windows(needle.len()).any(|w| w == needle)
}

fn contains_ci(s: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && s.len() >= needle.len()
        && s.windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

/// `\b<needle>` with a word-char-leading needle.
fn contains_word_prefix(s: &[u8], needle: &[u8], case_insensitive: bool) -> bool {
    if needle.is_empty() || s.len() < needle.len() {
        return false;
    }
    (0..=s.len() - needle.len()).any(|i| {
        word_boundary_before(s, i)
            && if case_insensitive {
                s[i..i + needle.len()].eq_ignore_ascii_case(needle)
            } else {
                &s[i..i + needle.len()] == needle
            }
    })
}

/// `.click` with IGNORECASE: any single char followed by `click`.
fn contains_dot_click(s: &[u8]) -> bool {
    s.len() >= 6 && (0..=s.len() - 6).any(|i| s[i + 1..i + 6].eq_ignore_ascii_case(b"click"))
}

/// `\b(?:http|https|ftp):\/\/[<url chars>]+` (case-sensitive upstream).
fn matches_url(s: &[u8]) -> bool {
    fn is_url_char(b: u8) -> bool {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b':'
                    | b'?'
                    | b'#'
                    | b'['
                    | b']'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            )
    }
    for scheme in [&b"http"[..], &b"https"[..], &b"ftp"[..]] {
        let needle_len = scheme.len() + 3; // scheme + "://"
        if s.len() < needle_len + 1 {
            continue;
        }
        for i in 0..=s.len() - needle_len - 1 {
            if word_boundary_before(s, i)
                && &s[i..i + scheme.len()] == scheme
                && &s[i + scheme.len()..i + needle_len] == b"://"
                && is_url_char(s[i + needle_len])
            {
                return true;
            }
        }
    }
    false
}

/// One regex octet: `25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?`.
/// Returns the set of possible end positions (backtracking lengths).
fn octet_ends(s: &[u8], start: usize) -> Vec<usize> {
    let mut ends = Vec::new();
    let digit = |i: usize| s.get(i).map(|b| b.is_ascii_digit()).unwrap_or(false);
    // [01]?[0-9][0-9]?
    if digit(start) {
        ends.push(start + 1);
        if digit(start + 1) {
            ends.push(start + 2);
            // three-digit form only via [01] prefix or 2xx forms below
            if (s[start] == b'0' || s[start] == b'1') && digit(start + 2) {
                ends.push(start + 3);
            }
        }
    }
    // 25[0-5] / 2[0-4][0-9]
    if s.get(start) == Some(&b'2') && digit(start + 1) && digit(start + 2) {
        let d1 = s[start + 1];
        let d2 = s[start + 2];
        if (d1 == b'5' && (b'0'..=b'5').contains(&d2))
            || ((b'0'..=b'4').contains(&d1) && d2.is_ascii_digit())
        {
            ends.push(start + 3);
        }
    }
    ends.sort_unstable();
    ends.dedup();
    ends
}

fn matches_ipv4(s: &[u8]) -> bool {
    fn parse(s: &[u8], pos: usize, octet: usize) -> bool {
        for end in octet_ends(s, pos) {
            if octet == 3 {
                if word_boundary_at(s, end) {
                    return true;
                }
            } else if s.get(end) == Some(&b'.') && parse(s, end + 1, octet + 1) {
                return true;
            }
        }
        false
    }
    (0..s.len()).any(|i| s[i].is_ascii_digit() && word_boundary_before(s, i) && parse(s, i, 0))
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// Possible end positions of `[A-Fa-f0-9]{1,4}` at `start`.
fn hex_group_ends(s: &[u8], start: usize) -> Vec<usize> {
    let mut ends = Vec::new();
    let mut i = start;
    while i < s.len() && i - start < 4 && is_hex(s[i]) {
        i += 1;
        ends.push(i);
    }
    ends
}

/// `\b(?:[hex]{1,4}:){7}[hex]{1,4}\b
///  |\b(?:[hex]{1,4}:){1,7}:\b
///  |\b:[hex]{1,4}(?::[hex]{1,4}){1,6}\b`
fn matches_ipv6(s: &[u8]) -> bool {
    for i in 0..s.len() {
        if !word_boundary_before(s, i) {
            continue;
        }
        // Alternatives 1 and 2 start with a hex group.
        if is_hex(s[i]) && ipv6_alt1_or_2(s, i) {
            return true;
        }
        // Alternative 3: ':' group (':' group){1,6}
        if s[i] == b':' {
            for end in hex_group_ends(s, i + 1) {
                if ipv6_tail_groups(s, end, 0) {
                    return true;
                }
            }
        }
    }
    false
}

fn ipv6_alt1_or_2(s: &[u8], start: usize) -> bool {
    fn rec(s: &[u8], pos: usize, groups: usize) -> bool {
        // Alt 2: (group:){1,7} ':' \b
        if (1..=7).contains(&groups) && s.get(pos) == Some(&b':') && word_boundary_at(s, pos + 1) {
            return true;
        }
        // Alt 1: (group:){7} group \b
        if groups == 7 {
            for end in hex_group_ends(s, pos) {
                if word_boundary_at(s, end) {
                    return true;
                }
            }
            return false;
        }
        if groups >= 7 {
            return false;
        }
        for end in hex_group_ends(s, pos) {
            if s.get(end) == Some(&b':') && rec(s, end + 1, groups + 1) {
                return true;
            }
        }
        false
    }
    rec(s, start, 0)
}

fn ipv6_tail_groups(s: &[u8], pos: usize, groups: usize) -> bool {
    // (':' group){1,6} \b ; `groups` already consumed.
    if (1..=6).contains(&groups) && word_boundary_at(s, pos) {
        return true;
    }
    if groups >= 6 {
        return false;
    }
    if s.get(pos) == Some(&b':') {
        for end in hex_group_ends(s, pos + 1) {
            if ipv6_tail_groups(s, end, groups + 1) {
                return true;
            }
        }
    }
    false
}

/// `\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`
/// (used for both `mac_addr` and, by upstream bug, `email_addr`).
fn matches_mac(s: &[u8]) -> bool {
    if s.len() < 17 {
        return false;
    }
    (0..=s.len() - 17).any(|i| {
        if !word_boundary_before(s, i) || !word_boundary_at(s, i + 17) {
            return false;
        }
        (0..6).all(|g| {
            let p = i + g * 3;
            is_hex(s[p]) && is_hex(s[p + 1]) && (g == 5 || s[p + 2] == b':' || s[p + 2] == b'-')
        })
    })
}

/// `[13][a-km-zA-HJ-NP-Z1-9]{25,34}` (no boundaries upstream).
fn matches_btc(s: &[u8]) -> bool {
    fn is_base58(b: u8) -> bool {
        matches!(b, b'a'..=b'k' | b'm'..=b'z' | b'A'..=b'H' | b'J'..=b'N'
            | b'P'..=b'Z' | b'1'..=b'9')
    }
    (0..s.len()).any(|i| {
        (s[i] == b'1' || s[i] == b'3')
            && s[i + 1..].iter().take_while(|&&b| is_base58(b)).count() >= 25
    })
}

/// Does regex `key` match anywhere in string `s`? Mirrors the upstream
/// pattern table, including its typos (`KHEY_`, `onlick`, MAC regex
/// reused for email, case-sensitive `crypt`/`Invoke-*`, …).
fn string_regex_matches(key: &str, s: &[u8]) -> bool {
    match key {
        "url" => matches_url(s),
        "ipv4_addr" => matches_ipv4(s),
        "ipv6_addr" => matches_ipv6(s),
        "mac_addr" | "email_addr" => matches_mac(s),
        "btc_wallet" => matches_btc(s),
        "file_path" => contains_word_prefix(s, b"C:/", false),
        "dos_msg" => contains_bytes(s, b"!This program "),
        "registry_key" => {
            contains_word_prefix(s, b"KHEY_", false)
                || contains_word_prefix(s, b"KHLM", false)
                || contains_word_prefix(s, b"HKCU", false)
        }
        "/dev/" | "/proc/" | "/bin/" | "/usr/" | "/tmp/" | "/URI" | "/FlateDecode"
        | "/EmbeddedFile" => contains_bytes(s, key.as_bytes()),
        "html" => contains_ci(s, b"html"),
        "javascript" => contains_ci(s, b"javascript"),
        "<script" => contains_ci(s, b"<script"),
        ".click(" => contains_dot_click(s),
        "onlick" => contains_ci(s, b"onclick"),
        "powershell" => contains_ci(s, b"powershell"),
        "Invoke-Expression" => contains_bytes(s, b"Invoke-Expression"),
        "Invoke-Command" => contains_bytes(s, b"Invoke-Command"),
        "Start-process" => contains_bytes(s, b"Start-process"),
        "get" => contains_ci(s, b"GET /"),
        "post" => contains_ci(s, b"POST /"),
        "http" => contains_ci(s, b"HTTP/"),
        "http://" => contains_ci(s, b"http://"),
        "https://" => contains_ci(s, b"https://"),
        "ftp" => contains_ci(s, b"ftp:"),
        "useragent" => contains_ci(s, b"User-Agent"),
        "cookie" => contains_ci(s, b"cookie"),
        "internet" => contains_ci(s, b"internet"),
        "download" => contains_ci(s, b"download"),
        "connect" => contains_ci(s, b"connect"),
        "base64" => contains_ci(s, b"base64"),
        "base64string" => contains_bytes(
            s,
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        ),
        "crypt" => contains_bytes(s, b"crypt"),
        "encode" => contains_ci(s, b"encode"),
        "decode" => contains_ci(s, b"decode"),
        // Remaining misc keys are all IGNORECASE substring searches
        // for the key itself.
        _ => contains_ci(s, key.as_bytes()),
    }
}

fn string_extractor(data: &[u8], out: &mut [f32]) {
    // All consecutive runs of 0x20..=0x7f of length >= 5.
    let mut strings: Vec<&[u8]> = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if (0x20..=0x7f).contains(&data[i]) {
            let start = i;
            while i < data.len() && (0x20..=0x7f).contains(&data[i]) {
                i += 1;
            }
            if i - start >= 5 {
                strings.push(&data[start..i]);
            }
        } else {
            i += 1;
        }
    }

    let base = OFF_STRINGS;
    set(out, base, strings.len() as f32);
    if strings.is_empty() {
        return;
    }
    let total_len: usize = strings.iter().map(|s| s.len()).sum();
    let avlength = total_len as f64 / strings.len() as f64;
    set(out, base + 1, avlength as f32);
    set(out, base + 2, total_len as f32); // printables

    let mut dist = [0u64; 96];
    for s in &strings {
        for &b in s.iter() {
            dist[(b - 0x20) as usize] += 1;
        }
    }
    let divisor = if total_len > 0 { total_len as f64 } else { 1.0 };
    let mut entropy = 0.0f64;
    for (idx, &c) in dist.iter().enumerate() {
        set(out, base + 3 + idx, (c as f64 / divisor) as f32);
        if c > 0 {
            let p = c as f64 / total_len as f64;
            entropy -= p * p.log2();
        }
    }
    set(out, base + 3 + 96, entropy as f32);

    let counts_base = base + 3 + 96 + 1;
    for s in &strings {
        for (idx, key) in STRING_REGEX_KEYS.iter().enumerate() {
            if string_regex_matches(key, s) {
                let slot = counts_base + idx;
                if let Some(v) = out.get_mut(slot) {
                    *v += 1.0;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal lenient PE parser (pefile approximation)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Section {
    name: String,
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
}

impl Section {
    /// pefile `contains_rva`: within virtual size or raw size span.
    fn contains_rva(&self, rva: u32) -> bool {
        let span = self.virtual_size.max(self.size_of_raw_data) as u64;
        let start = self.virtual_address as u64;
        (rva as u64) >= start && (rva as u64) < start + span
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DataDir {
    virtual_address: u32,
    size: u32,
}

#[derive(Debug, Default)]
struct Pe {
    // DOS header members in HeaderFileInfo order.
    dos: [u32; 17],
    // COFF header
    machine: u16,
    number_of_sections: u16,
    timestamp: u32,
    pointer_to_symbol_table: u32,
    number_of_symbols: u32,
    size_of_optional_header: u16,
    characteristics: u16,
    // Optional header
    is_pe32_plus: bool,
    major_linker: u8,
    minor_linker: u8,
    size_of_code: u32,
    size_of_initialized_data: u32,
    size_of_uninitialized_data: u32,
    address_of_entry_point: u32,
    base_of_code: u32,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
    major_os: u16,
    minor_os: u16,
    major_image: u16,
    minor_image: u16,
    major_subsystem: u16,
    minor_subsystem: u16,
    size_of_image: u32,
    size_of_headers: u32,
    checksum: u32,
    subsystem: u16,
    dll_characteristics: u16,
    size_of_stack_reserve: u64,
    size_of_stack_commit: u64,
    size_of_heap_reserve: u64,
    size_of_heap_commit: u64,
    number_of_rva_and_sizes: u32,
    data_dirs: Vec<DataDir>,
    sections: Vec<Section>,
    rich_values: Vec<u32>,
    warnings: BTreeSet<usize>,
}

// Warning ids are 0-based line numbers in pefile_warnings.txt.
mod warn {
    pub const ENTRY_OUTSIDE_SECTIONS: usize = 0;
    pub const BAD_RVA_RELOC: usize = 1;
    pub const DAMAGED_IMPORT_TABLE: usize = 4;
    pub const TOO_MANY_IMPORTED_SYMBOLS: usize = 6;
    pub const EXPORT_DIR_RVA: usize = 8;
    pub const DELAY_IMPORT_DIR: usize = 11;
    pub const IMPORT_DIR_RVA: usize = 13;
    pub const IMPORT_INVALID_DATA_RVA: usize = 14;
    pub const IMPORT_ENTRIES_BEYOND_BOUNDS: usize = 15;
    pub const IMPORT_TABLE_INVALID_DATA: usize = 17;
    pub const EXCESSIVE_IMPORTS: usize = 31;
    pub const EXPORT_REPEATED: usize = 32;
    pub const FAILED_PROCESS_DIRECTORY: usize = 36;
    pub const SECTION_ALIGNMENT: usize = 38;
    pub const FILE_ALIGNMENT: usize = 39;
    pub const INVALID_DEBUG: usize = 43;
    pub const INVALID_LOAD_CONFIG: usize = 47;
    pub const RELOC_CANT_READ: usize = 48;
    pub const RELOC_SIZE_TOO_LARGE: usize = 49;
    pub const RELOC_VA_OUTSIDE: usize = 50;
    pub const RESOURCE_CANT_READ: usize = 51;
    pub const TLS_CANT_READ: usize = 53;
    pub const RELOC_OVERLAPPING: usize = 57;
    pub const ENTRY_OUTSIDE_FILE: usize = 58;
    pub const RICH_MALFORMED: usize = 61;
    pub const EXPORT_ADDR_FUNCTIONS_INVALID: usize = 63;
    pub const EXPORT_ADDR_NAMES_INVALID: usize = 64;
    pub const BOUND_IMPORT_RVA: usize = 65;
    pub const SUSPICIOUS_SECTION_FLAGS: usize = 67;
    pub const SUSPICIOUS_RVA_COUNT: usize = 68;
    pub const BOUND_IMPORT_UNPARSEABLE: usize = 70;
    pub const TOO_MANY_IMPORT_ERRORS: usize = 73;
    pub const TOO_MANY_SECTIONS: usize = 74;
    pub const SECTION_NULL_BYTES: usize = 77;
    pub const SECTION_NO_DATA: usize = 78;
    pub const SECTION_PTR_BEYOND_EOF: usize = 79;
    pub const SECTION_PTR_NOT_ALIGNED: usize = 80;
    pub const SECTION_RAW_LARGER_THAN_FILE: usize = 81;
    pub const SECTION_VSIZE_HUGE: usize = 82;
    pub const SECTION_VA_BEYOND: usize = 83;
}

impl Pe {
    fn parse(data: &[u8]) -> Option<Pe> {
        // pefile raises PEFormatError without MZ / PE signature.
        if data.len() < 64 || &data[0..2] != b"MZ" {
            return None;
        }
        let e_lfanew = rd_u32(data, 0x3c) as i32;
        if e_lfanew < 0 {
            return None;
        }
        let pe_offset = e_lfanew as usize;
        // NT signature (4) + COFF header (20) must be readable.
        if pe_offset
            .checked_add(24)
            .map_or(true, |end| end > data.len())
        {
            return None;
        }
        if &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
            return None;
        }
        let coff = pe_offset + 4;
        let opt = coff + 20;
        let size_of_optional_header = rd_u16(data, coff + 16);
        if size_of_optional_header < 2 || opt + 2 > data.len() {
            return None;
        }
        let magic = rd_u16(data, opt);
        let is_pe32_plus = match magic {
            0x10b => false, // PE32
            0x20b => true,  // PE32+
            0x107 => false, // ROM image: approximated as PE32 layout
            _ => return None,
        };

        // DOS members: e_magic..e_ovno at 0..28, e_oemid 36,
        // e_oeminfo 38, e_lfanew 60.
        let mut dos = [0u32; 17];
        for (i, slot) in dos.iter_mut().enumerate().take(14) {
            *slot = rd_u16(data, i * 2) as u32;
        }
        dos[14] = rd_u16(data, 36) as u32;
        dos[15] = rd_u16(data, 38) as u32;
        dos[16] = rd_u32(data, 60);

        let mut pe = Pe {
            dos,
            machine: rd_u16(data, coff),
            number_of_sections: rd_u16(data, coff + 2),
            timestamp: rd_u32(data, coff + 4),
            pointer_to_symbol_table: rd_u32(data, coff + 8),
            number_of_symbols: rd_u32(data, coff + 12),
            size_of_optional_header,
            characteristics: rd_u16(data, coff + 18),
            is_pe32_plus,
            major_linker: rd_u8(data, opt + 2),
            minor_linker: rd_u8(data, opt + 3),
            size_of_code: rd_u32(data, opt + 4),
            size_of_initialized_data: rd_u32(data, opt + 8),
            size_of_uninitialized_data: rd_u32(data, opt + 12),
            address_of_entry_point: rd_u32(data, opt + 16),
            base_of_code: rd_u32(data, opt + 20),
            image_base: if is_pe32_plus {
                rd_u64(data, opt + 24)
            } else {
                rd_u32(data, opt + 28) as u64
            },
            section_alignment: rd_u32(data, opt + 32),
            file_alignment: rd_u32(data, opt + 36),
            major_os: rd_u16(data, opt + 40),
            minor_os: rd_u16(data, opt + 42),
            major_image: rd_u16(data, opt + 44),
            minor_image: rd_u16(data, opt + 46),
            major_subsystem: rd_u16(data, opt + 48),
            minor_subsystem: rd_u16(data, opt + 50),
            size_of_image: rd_u32(data, opt + 56),
            size_of_headers: rd_u32(data, opt + 60),
            checksum: rd_u32(data, opt + 64),
            subsystem: rd_u16(data, opt + 68),
            dll_characteristics: rd_u16(data, opt + 70),
            size_of_stack_reserve: if is_pe32_plus {
                rd_u64(data, opt + 72)
            } else {
                rd_u32(data, opt + 72) as u64
            },
            size_of_stack_commit: if is_pe32_plus {
                rd_u64(data, opt + 80)
            } else {
                rd_u32(data, opt + 76) as u64
            },
            size_of_heap_reserve: if is_pe32_plus {
                rd_u64(data, opt + 88)
            } else {
                rd_u32(data, opt + 80) as u64
            },
            size_of_heap_commit: if is_pe32_plus {
                rd_u64(data, opt + 96)
            } else {
                rd_u32(data, opt + 84) as u64
            },
            number_of_rva_and_sizes: rd_u32(data, opt + if is_pe32_plus { 108 } else { 92 }),
            ..Pe::default()
        };

        // Data directories follow the fixed optional-header fields.
        let dirs_offset = opt + if is_pe32_plus { 112 } else { 96 };
        let opt_end = opt + size_of_optional_header as usize;
        let dir_count = (pe.number_of_rva_and_sizes as usize).min(16);
        for i in 0..dir_count {
            let off = dirs_offset + i * 8;
            if off + 8 > opt_end || off + 8 > data.len() {
                break;
            }
            pe.data_dirs.push(DataDir {
                virtual_address: rd_u32(data, off),
                size: rd_u32(data, off + 4),
            });
        }
        if pe.number_of_rva_and_sizes > 16 {
            pe.warnings.insert(warn::SUSPICIOUS_RVA_COUNT);
        }

        // Sections follow the optional header. pefile caps at 96.
        let sections_offset = opt + size_of_optional_header as usize;
        let declared = pe.number_of_sections as usize;
        if declared > 96 {
            pe.warnings.insert(warn::TOO_MANY_SECTIONS);
        }
        for i in 0..declared.min(96) {
            let off = sections_offset + i * 40;
            if off + 40 > data.len() {
                break;
            }
            let raw_name = &data[off..off + 8];
            // Python: Name.strip(b"\x00").decode(errors="ignore").lower()
            let mut start = 0;
            let mut end = raw_name.len();
            while start < end && raw_name[start] == 0 {
                start += 1;
            }
            while end > start && raw_name[end - 1] == 0 {
                end -= 1;
            }
            let name = decode_utf8_ignore(&raw_name[start..end]).to_lowercase();
            pe.sections.push(Section {
                name,
                virtual_size: rd_u32(data, off + 8),
                virtual_address: rd_u32(data, off + 12),
                size_of_raw_data: rd_u32(data, off + 16),
                pointer_to_raw_data: rd_u32(data, off + 20),
                characteristics: rd_u32(data, off + 36),
            });
        }

        pe.collect_warnings(data);
        pe.rich_values = parse_rich_header(data, pe_offset, &mut pe.warnings);
        Some(pe)
    }

    fn dir(&self, index: usize) -> DataDir {
        self.data_dirs.get(index).copied().unwrap_or_default()
    }

    /// pefile-style RVA → file offset. Header RVAs map 1:1; otherwise
    /// the first section containing the RVA wins.
    fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        for section in &self.sections {
            if section.contains_rva(rva) {
                let delta = (rva - section.virtual_address) as usize;
                return Some((section.pointer_to_raw_data as usize).saturating_add(delta));
            }
        }
        None
    }

    fn collect_warnings(&mut self, data: &[u8]) {
        let file_len = data.len() as u64;
        // Entry point checks.
        let entry = self.address_of_entry_point;
        if entry != 0 && !self.sections.iter().any(|s| s.contains_rva(entry)) {
            self.warnings.insert(warn::ENTRY_OUTSIDE_SECTIONS);
            if entry as u64 > file_len && entry >= self.size_of_image && self.size_of_image != 0 {
                self.warnings.insert(warn::ENTRY_OUTSIDE_FILE);
            }
        }
        // Alignment checks.
        if self.section_alignment != 0
            && self.section_alignment < 0x1000
            && self.file_alignment != self.section_alignment
        {
            self.warnings.insert(warn::SECTION_ALIGNMENT);
        }
        if self.file_alignment > 0x200 && !self.file_alignment.is_power_of_two() {
            self.warnings.insert(warn::FILE_ALIGNMENT);
        }
        // Per-section checks.
        for section in &self.sections {
            let ptr = section.pointer_to_raw_data as u64;
            let raw_size = section.size_of_raw_data as u64;
            if raw_size > 0 && ptr == 0 {
                self.warnings.insert(warn::SECTION_NO_DATA);
            }
            if raw_size > 0 && ptr > file_len {
                self.warnings.insert(warn::SECTION_PTR_BEYOND_EOF);
            }
            if self.file_alignment > 0 && ptr != 0 && ptr % (self.file_alignment as u64) != 0 {
                self.warnings.insert(warn::SECTION_PTR_NOT_ALIGNED);
            }
            if raw_size > file_len {
                self.warnings.insert(warn::SECTION_RAW_LARGER_THAN_FILE);
            }
            if section.virtual_size > 0x1000_0000 {
                self.warnings.insert(warn::SECTION_VSIZE_HUGE);
            }
            if section.virtual_address > 0x1000_0000 {
                self.warnings.insert(warn::SECTION_VA_BEYOND);
            }
            if raw_size > 0 && ptr > 0 && ptr < file_len {
                let bytes = clamped_slice(data, ptr as usize, section.size_of_raw_data as usize);
                if !bytes.is_empty() && bytes.iter().all(|&b| b == 0) {
                    self.warnings.insert(warn::SECTION_NULL_BYTES);
                }
            }
            // Bits outside every known IMAGE_SCN_* flag.
            const KNOWN_SCN_MASK: u32 = 0xFFFE_DFFF;
            if section.characteristics & !KNOWN_SCN_MASK != 0 {
                self.warnings.insert(warn::SUSPICIOUS_SECTION_FLAGS);
            }
        }
        self.directory_warnings(data);
    }

    /// Basic validity checks for directories pefile parses eagerly.
    /// Deep parsers (resources/version/unwind) are approximated by
    /// "RVA must map inside the file".
    fn directory_warnings(&mut self, data: &[u8]) {
        let check = |pe: &Pe, idx: usize| -> Option<bool> {
            let dir = pe.dir(idx);
            if dir.virtual_address == 0 && dir.size == 0 {
                return None;
            }
            Some(
                pe.rva_to_offset(dir.virtual_address)
                    .map_or(false, |off| off < data.len()),
            )
        };
        // (directory index, warning id when unmappable)
        let table: [(usize, usize); 8] = [
            (2, warn::RESOURCE_CANT_READ),        // RESOURCE
            (3, warn::FAILED_PROCESS_DIRECTORY),  // EXCEPTION
            (6, warn::INVALID_DEBUG),             // DEBUG
            (9, warn::TLS_CANT_READ),             // TLS
            (10, warn::INVALID_LOAD_CONFIG),      // LOAD_CONFIG
            (11, warn::BOUND_IMPORT_UNPARSEABLE), // BOUND_IMPORT
            (13, warn::DELAY_IMPORT_DIR),         // DELAY_IMPORT
            (5, warn::RELOC_CANT_READ),           // BASERELOC
        ];
        for (idx, warning) in table {
            if check(self, idx) == Some(false) {
                self.warnings.insert(warning);
                if idx == 11 {
                    self.warnings.insert(warn::BOUND_IMPORT_RVA);
                }
            }
        }
        // Debug directory: 28-byte entries, data pointer inside file.
        let debug = self.dir(6);
        if debug.virtual_address != 0 && debug.size != 0 {
            if debug.size % 28 != 0 {
                self.warnings.insert(warn::INVALID_DEBUG);
            }
            if let Some(off) = self.rva_to_offset(debug.virtual_address) {
                let entries = (debug.size / 28).min(1024);
                for i in 0..entries {
                    let e = off + (i as usize) * 28;
                    if e + 28 > data.len() {
                        self.warnings.insert(warn::INVALID_DEBUG);
                        break;
                    }
                    let size_of_data = rd_u32(data, e + 16) as usize;
                    let ptr = rd_u32(data, e + 24) as usize;
                    if size_of_data > 0 && ptr.saturating_add(size_of_data) > data.len() {
                        self.warnings.insert(warn::INVALID_DEBUG);
                    }
                }
            }
        }
        // Base relocations: block walk.
        let reloc = self.dir(5);
        if reloc.virtual_address != 0 && reloc.size != 0 {
            if let Some(mut off) = self.rva_to_offset(reloc.virtual_address) {
                let end = off.saturating_add(reloc.size as usize).min(data.len());
                let mut seen_vas = BTreeSet::new();
                let mut guard = 0usize;
                while off + 8 <= end && guard < 100_000 {
                    guard += 1;
                    let va = rd_u32(data, off);
                    let block_size = rd_u32(data, off + 4) as usize;
                    if block_size < 8 {
                        if va != 0 || block_size != 0 {
                            self.warnings.insert(warn::BAD_RVA_RELOC);
                        }
                        break;
                    }
                    if off + block_size > end {
                        self.warnings.insert(warn::RELOC_SIZE_TOO_LARGE);
                        break;
                    }
                    if self.size_of_image != 0 && va >= self.size_of_image {
                        self.warnings.insert(warn::RELOC_VA_OUTSIDE);
                    }
                    if !seen_vas.insert(va) {
                        self.warnings.insert(warn::RELOC_OVERLAPPING);
                    }
                    off += block_size;
                }
            }
        }
    }
}

/// Rich header: XOR-obfuscated `(comp_id, count)` dwords between the
/// `DanS` marker and the `Rich` signature before the PE header.
/// Returns the decoded value list (pefile `RICH_HEADER.values`).
fn parse_rich_header(data: &[u8], pe_offset: usize, warnings: &mut BTreeSet<usize>) -> Vec<u32> {
    let search_end = pe_offset.min(data.len());
    if search_end < 0x44 {
        return Vec::new();
    }
    // pefile searches for b"Rich" before the NT headers.
    let rich_pos = (0x40..search_end.saturating_sub(3))
        .rev()
        .find(|&i| &data[i..i + 4] == b"Rich");
    let rich_pos = match rich_pos {
        Some(p) => p,
        None => return Vec::new(),
    };
    if rich_pos + 8 > data.len() {
        warnings.insert(warn::RICH_MALFORMED);
        return Vec::new();
    }
    let key = rd_u32(data, rich_pos + 4);
    let dans = 0x536e_6144u32 ^ key; // "DanS" little-endian
    let mut start = None;
    let mut i = 0x40usize;
    while i + 4 <= rich_pos {
        if rd_u32(data, i) == dans {
            start = Some(i);
            break;
        }
        i += 4;
    }
    let start = match start {
        Some(s) => s,
        None => {
            warnings.insert(warn::RICH_MALFORMED);
            return Vec::new();
        }
    };
    // Values start after DanS + 3 padding dwords.
    let mut values = Vec::new();
    let mut pos = start + 16;
    while pos + 4 <= rich_pos {
        values.push(rd_u32(data, pos) ^ key);
        pos += 4;
    }
    values
}

/// Read a NUL-terminated string at a file offset (bounded).
fn read_c_string(data: &[u8], offset: usize, max_len: usize) -> Option<String> {
    if offset >= data.len() {
        return None;
    }
    let limit = offset.saturating_add(max_len).min(data.len());
    let slice = &data[offset..limit];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(decode_utf8_ignore(&slice[..end]))
}

// ---------------------------------------------------------------------------
// HeaderFileInfo
// ---------------------------------------------------------------------------

/// Machine code → index in upstream `_machine_types` (unknown → 0).
/// Note 0x284 is both ALPHA64 (20) and AXP64 (21) upstream; pefile's
/// dict keeps one name for the value — AXP64 is used here.
fn machine_type_index(machine: u16) -> f32 {
    let idx = match machine {
        0x014c => 1,  // I386
        0x0162 => 2,  // R3000
        0x0166 => 3,  // R4000
        0x0168 => 4,  // R10000
        0x0169 => 5,  // WCEMIPSV2
        0x0184 => 6,  // ALPHA
        0x01a2 => 7,  // SH3
        0x01a3 => 8,  // SH3DSP
        0x01a4 => 9,  // SH3E
        0x01a6 => 10, // SH4
        0x01a8 => 11, // SH5
        0x01c0 => 12, // ARM
        0x01c2 => 13, // THUMB
        0x01c4 => 14, // ARMNT
        0x01d3 => 15, // AM33
        0x01f0 => 16, // POWERPC
        0x01f1 => 17, // POWERPCFP
        0x0200 => 18, // IA64
        0x0266 => 19, // MIPS16
        0x0284 => 21, // ALPHA64 / AXP64 (see note above)
        0x0366 => 22, // MIPSFPU
        0x0466 => 23, // MIPSFPU16
        0x0520 => 24, // TRICORE
        0x0cef => 25, // CEF
        0x0ebc => 26, // EBC
        0x5032 => 27, // RISCV32
        0x5064 => 28, // RISCV64
        0x5128 => 29, // RISCV128
        0x6232 => 30, // LOONGARCH32
        0x6264 => 31, // LOONGARCH64
        0x8664 => 32, // AMD64
        0x9041 => 33, // M32R
        0xaa64 => 34, // ARM64
        0xc0ee => 35, // CEE
        _ => 0,       // UNKNOWN / unlisted
    };
    idx as f32
}

/// Subsystem value → index in upstream `_subsystem_types`.
fn subsystem_index(subsystem: u16) -> f32 {
    let idx = match subsystem {
        1 => 1,   // NATIVE
        2 => 2,   // WINDOWS_GUI
        3 => 3,   // WINDOWS_CUI
        5 => 4,   // OS2_CUI
        7 => 5,   // POSIX_CUI
        8 => 6,   // NATIVE_WINDOWS
        9 => 7,   // WINDOWS_CE_GUI
        10 => 8,  // EFI_APPLICATION
        11 => 9,  // EFI_BOOT_SERVICE_DRIVER
        12 => 10, // EFI_RUNTIME_DRIVER
        13 => 11, // EFI_ROM
        14 => 12, // XBOX
        16 => 13, // WINDOWS_BOOT_APPLICATION
        _ => 0,
    };
    idx as f32
}

fn header_file_info(pe: &Pe, out: &mut [f32]) {
    let b = OFF_HEADER;
    // Note: upstream collects `magic` and `base_of_data` in the raw
    // object but does not emit them in the vector.
    let scalars: [f32; 30] = [
        pe.timestamp as f32,
        pe.number_of_sections as f32,
        pe.number_of_symbols as f32,
        pe.size_of_optional_header as f32,
        pe.pointer_to_symbol_table as f32,
        machine_type_index(pe.machine),
        subsystem_index(pe.subsystem),
        pe.major_image as f32,
        pe.minor_image as f32,
        pe.major_linker as f32,
        pe.minor_linker as f32,
        pe.major_os as f32,
        pe.minor_os as f32,
        pe.major_subsystem as f32,
        pe.minor_subsystem as f32,
        pe.size_of_code as f32,
        pe.size_of_headers as f32,
        pe.size_of_image as f32,
        pe.size_of_initialized_data as f32,
        pe.size_of_uninitialized_data as f32,
        pe.size_of_stack_reserve as f32,
        pe.size_of_stack_commit as f32,
        pe.size_of_heap_reserve as f32,
        pe.size_of_heap_commit as f32,
        pe.address_of_entry_point as f32,
        pe.base_of_code as f32,
        pe.image_base as f32,
        pe.section_alignment as f32,
        pe.checksum as f32,
        pe.number_of_rva_and_sizes as f32,
    ];
    for (i, v) in scalars.iter().enumerate() {
        set(out, b + i, *v);
    }
    // IMAGE_FILE_* characteristics in upstream list order (bit order).
    for i in 0..16 {
        let flag = 1u16 << i;
        set(
            out,
            b + 30 + i,
            if pe.characteristics & flag != 0 {
                1.0
            } else {
                0.0
            },
        );
    }
    // IMAGE_DLLCHARACTERISTICS_* in upstream list order.
    let dll_bits: [u16; 11] = [
        0x0020, // HIGH_ENTROPY_VA
        0x0040, // DYNAMIC_BASE
        0x0080, // FORCE_INTEGRITY
        0x0100, // NX_COMPAT
        0x0200, // NO_ISOLATION
        0x0400, // NO_SEH
        0x0800, // NO_BIND
        0x1000, // APPCONTAINER
        0x2000, // WDM_DRIVER
        0x4000, // GUARD_CF
        0x8000, // TERMINAL_SERVER_AWARE
    ];
    for (i, bit) in dll_bits.iter().enumerate() {
        set(
            out,
            b + 46 + i,
            if pe.dll_characteristics & bit != 0 {
                1.0
            } else {
                0.0
            },
        );
    }
    for (i, v) in pe.dos.iter().enumerate() {
        set(out, b + 57 + i, *v as f32);
    }
}

// ---------------------------------------------------------------------------
// SectionInfo
// ---------------------------------------------------------------------------

/// `(name, value)` section characteristics, name already stripped of
/// the `IMAGE_SCN_` prefix like upstream `sc[10:]`. pefile sets each
/// flag to `bool(Characteristics & value)`, so multi-bit ALIGN values
/// can light several props at once — preserved here.
const SECTION_CHARACTERISTICS: &[(&str, u32)] = &[
    ("TYPE_REG", 0x0000_0000),
    ("TYPE_DSECT", 0x0000_0001),
    ("TYPE_NOLOAD", 0x0000_0002),
    ("TYPE_GROUP", 0x0000_0004),
    ("TYPE_NO_PAD", 0x0000_0008),
    ("TYPE_COPY", 0x0000_0010),
    ("CNT_CODE", 0x0000_0020),
    ("CNT_INITIALIZED_DATA", 0x0000_0040),
    ("CNT_UNINITIALIZED_DATA", 0x0000_0080),
    ("LNK_OTHER", 0x0000_0100),
    ("LNK_INFO", 0x0000_0200),
    ("TYPE_OVER", 0x0000_0400),
    ("LNK_REMOVE", 0x0000_0800),
    ("LNK_COMDAT", 0x0000_1000),
    ("NO_DEFER_SPEC_EXC", 0x0000_4000),
    ("GPREL", 0x0000_8000),
    ("MEM_FARDATA", 0x0000_8000),
    ("MEM_PURGEABLE", 0x0002_0000),
    ("MEM_16BIT", 0x0002_0000),
    ("MEM_LOCKED", 0x0004_0000),
    ("MEM_PRELOAD", 0x0008_0000),
    ("ALIGN_1BYTES", 0x0010_0000),
    ("ALIGN_2BYTES", 0x0020_0000),
    ("ALIGN_4BYTES", 0x0030_0000),
    ("ALIGN_8BYTES", 0x0040_0000),
    ("ALIGN_16BYTES", 0x0050_0000),
    ("ALIGN_32BYTES", 0x0060_0000),
    ("ALIGN_64BYTES", 0x0070_0000),
    ("ALIGN_128BYTES", 0x0080_0000),
    ("ALIGN_256BYTES", 0x0090_0000),
    ("ALIGN_512BYTES", 0x00a0_0000),
    ("ALIGN_1024BYTES", 0x00b0_0000),
    ("ALIGN_2048BYTES", 0x00c0_0000),
    ("ALIGN_4096BYTES", 0x00d0_0000),
    ("ALIGN_8192BYTES", 0x00e0_0000),
    ("LNK_NRELOC_OVFL", 0x0100_0000),
    ("MEM_DISCARDABLE", 0x0200_0000),
    ("MEM_NOT_CACHED", 0x0400_0000),
    ("MEM_NOT_PAGED", 0x0800_0000),
    ("MEM_SHARED", 0x1000_0000),
    ("MEM_EXECUTE", 0x2000_0000),
    ("MEM_READ", 0x4000_0000),
    ("MEM_WRITE", 0x8000_0000),
];

fn section_props(characteristics: u32) -> Vec<&'static str> {
    SECTION_CHARACTERISTICS
        .iter()
        .filter(|(_, value)| characteristics & value != 0)
        .map(|(name, _)| *name)
        .collect()
}

fn section_entropy(data: &[u8], section: &Section) -> f64 {
    // pefile get_entropy() over the section's raw data (clamped).
    let bytes = clamped_slice(
        data,
        section.pointer_to_raw_data as usize,
        section.size_of_raw_data as usize,
    );
    entropy_of(bytes)
}

/// pefile `get_overlay()`: bytes after the last section's raw data,
/// excluding the Authenticode certificate table when present.
fn overlay<'a>(data: &'a [u8], pe: &Pe) -> Option<&'a [u8]> {
    if pe.sections.is_empty() {
        return None;
    }
    let start = pe
        .sections
        .iter()
        .map(|s| (s.pointer_to_raw_data as usize).saturating_add(s.size_of_raw_data as usize))
        .max()
        .unwrap_or(0);
    if start >= data.len() {
        return None;
    }
    let mut end = data.len();
    let security = pe.dir(4);
    let cert_offset = security.virtual_address as usize; // file offset
    if security.size > 0 && cert_offset >= start && cert_offset < end {
        end = cert_offset;
    }
    if end <= start {
        return None;
    }
    Some(&data[start..end])
}

fn section_info(data: &[u8], pe: &Pe, out: &mut [f32]) {
    let b = OFF_SECTION;
    let file_len = data.len().max(1) as f64;

    // Entry section: last section containing the entry RVA, else the
    // first executable section, else "".
    let mut entry = String::new();
    for section in &pe.sections {
        if section.contains_rva(pe.address_of_entry_point) {
            entry = section.name.clone();
        }
    }
    if entry.is_empty() {
        for section in &pe.sections {
            if section.characteristics & 0x2000_0000 != 0 {
                entry = section.name.clone();
                break;
            }
        }
    }

    struct SecFeat {
        name: String,
        size: u32,
        entropy: f64,
        vsize: u32,
        size_ratio: f64,
        vsize_ratio: f64,
        props: Vec<&'static str>,
    }
    let sections: Vec<SecFeat> = pe
        .sections
        .iter()
        .map(|s| SecFeat {
            name: s.name.clone(),
            size: s.size_of_raw_data,
            entropy: section_entropy(data, s),
            vsize: s.virtual_size,
            size_ratio: s.size_of_raw_data as f64 / file_len,
            vsize_ratio: s.size_of_raw_data as f64 / (s.virtual_size.max(1) as f64),
            props: section_props(s.characteristics),
        })
        .collect();

    let (overlay_size, overlay_ratio, overlay_entropy) = match overlay(data, pe) {
        Some(bytes) => (
            bytes.len() as f64,
            bytes.len() as f64 / file_len,
            entropy_of(bytes),
        ),
        None => (0.0, 0.0, 0.0),
    };

    let n_rx = sections
        .iter()
        .filter(|s| s.props.contains(&"MEM_READ") && s.props.contains(&"MEM_EXECUTE"))
        .count();
    let n_w = sections
        .iter()
        .filter(|s| s.props.contains(&"MEM_WRITE"))
        .count();
    let mut entropies: Vec<f64> = sections.iter().map(|s| s.entropy).collect();
    entropies.push(overlay_entropy);
    entropies.push(0.0);
    let mut size_ratios: Vec<f64> = sections.iter().map(|s| s.size_ratio).collect();
    size_ratios.push(overlay_ratio);
    size_ratios.push(0.0);
    let mut vsize_ratios: Vec<f64> = sections.iter().map(|s| s.vsize_ratio).collect();
    vsize_ratios.push(0.0);
    let max_of = |v: &[f64]| v.iter().copied().fold(f64::MIN, f64::max);
    let min_of = |v: &[f64]| v.iter().copied().fold(f64::MAX, f64::min);

    let general: [f64; 11] = [
        sections.len() as f64,
        sections.iter().filter(|s| s.size == 0).count() as f64,
        sections.iter().filter(|s| s.name.is_empty()).count() as f64,
        n_rx as f64,
        n_w as f64,
        max_of(&entropies),
        min_of(&entropies),
        max_of(&size_ratios),
        min_of(&size_ratios),
        max_of(&vsize_ratios),
        min_of(&vsize_ratios),
    ];
    for (i, v) in general.iter().enumerate() {
        set(out, b + i, *v as f32);
    }

    feature_hash(
        sections.iter().map(|s| (s.name.as_str(), s.size as f64)),
        50,
        true,
        &mut out[b + 11..b + 61],
    );
    feature_hash(
        sections.iter().map(|s| (s.name.as_str(), s.vsize as f64)),
        50,
        true,
        &mut out[b + 61..b + 111],
    );
    feature_hash(
        sections.iter().map(|s| (s.name.as_str(), s.entropy)),
        50,
        true,
        &mut out[b + 111..b + 161],
    );
    let characteristics: Vec<String> = sections
        .iter()
        .flat_map(|s| s.props.iter().map(move |p| format!("{}:{}", s.name, p)))
        .collect();
    feature_hash(
        characteristics.iter().map(|c| (c.as_str(), 1.0)),
        50,
        true,
        &mut out[b + 161..b + 211],
    );
    // Entry name is hashed even when empty (hash("") == 0 → slot 0, -1).
    feature_hash(
        [(entry.as_str(), 1.0)],
        10,
        true,
        &mut out[b + 211..b + 221],
    );
    set(out, b + 221, overlay_size as f32);
    set(out, b + 222, overlay_ratio as f32);
    set(out, b + 223, overlay_entropy as f32);
}

// ---------------------------------------------------------------------------
// ImportsInfo / ExportsInfo
// ---------------------------------------------------------------------------

/// Parsed imports: dll name → function names / `dll:ordinalN` strings.
/// A repeated DLL name replaces the earlier entry (Python dict).
fn parse_imports(
    data: &[u8],
    pe: &Pe,
    warnings: &mut BTreeSet<usize>,
) -> Vec<(String, Vec<String>)> {
    let dir = pe.dir(1);
    let mut result: Vec<(String, Vec<String>)> = Vec::new();
    if dir.virtual_address == 0 {
        return result;
    }
    let mut desc_off = match pe.rva_to_offset(dir.virtual_address) {
        Some(off) if off < data.len() => off,
        _ => {
            warnings.insert(warn::IMPORT_DIR_RVA);
            warnings.insert(warn::DAMAGED_IMPORT_TABLE);
            return result;
        }
    };
    let thunk_size = if pe.is_pe32_plus { 8 } else { 4 };
    let ordinal_flag: u64 = if pe.is_pe32_plus {
        0x8000_0000_0000_0000
    } else {
        0x8000_0000
    };
    let mut total_imports = 0usize;
    let mut errors = 0usize;

    for _descriptor in 0..8192 {
        if desc_off + 20 > data.len() {
            warnings.insert(warn::IMPORT_ENTRIES_BEYOND_BOUNDS);
            break;
        }
        let original_first_thunk = rd_u32(data, desc_off);
        let name_rva = rd_u32(data, desc_off + 12);
        let first_thunk = rd_u32(data, desc_off + 16);
        desc_off += 20;
        if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        let dll_name = match pe
            .rva_to_offset(name_rva)
            .and_then(|off| read_c_string(data, off, 4096))
        {
            Some(name) => name,
            None => {
                warnings.insert(warn::IMPORT_INVALID_DATA_RVA);
                errors += 1;
                continue;
            }
        };
        let thunk_rva = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        let mut functions: Vec<String> = Vec::new();
        if thunk_rva != 0 {
            match pe.rva_to_offset(thunk_rva) {
                Some(mut thunk_off) => {
                    for _ in 0..65536 {
                        if thunk_off + thunk_size > data.len() {
                            warnings.insert(warn::IMPORT_TABLE_INVALID_DATA);
                            errors += 1;
                            break;
                        }
                        let value = if pe.is_pe32_plus {
                            rd_u64(data, thunk_off)
                        } else {
                            rd_u32(data, thunk_off) as u64
                        };
                        thunk_off += thunk_size;
                        if value == 0 {
                            break;
                        }
                        total_imports += 1;
                        if value & ordinal_flag != 0 {
                            let ordinal = (value & 0xffff) as u32;
                            functions.push(format!("{}:ordinal{}", dll_name, ordinal));
                        } else {
                            let hint_name_rva = (value & 0x7fff_ffff) as u32;
                            match pe.rva_to_offset(hint_name_rva).and_then(|off| {
                                // u16 hint, then the name; clipped to
                                // 10000 chars upstream.
                                read_c_string(data, off + 2, 10000)
                            }) {
                                Some(name) if !name.is_empty() => {
                                    functions.push(name.chars().take(10000).collect())
                                }
                                _ => {
                                    warnings.insert(warn::IMPORT_TABLE_INVALID_DATA);
                                    errors += 1;
                                }
                            }
                        }
                        if total_imports > 0x1_0000 {
                            warnings.insert(warn::TOO_MANY_IMPORTED_SYMBOLS);
                            warnings.insert(warn::EXCESSIVE_IMPORTS);
                            break;
                        }
                    }
                }
                None => {
                    warnings.insert(warn::IMPORT_TABLE_INVALID_DATA);
                    errors += 1;
                }
            }
        }
        // Python dict assignment: later DLL entry replaces earlier.
        if let Some(existing) = result.iter_mut().find(|(n, _)| *n == dll_name) {
            existing.1 = functions;
        } else {
            result.push((dll_name, functions));
        }
        if total_imports > 0x1_0000 {
            break;
        }
    }
    if errors > 10 {
        warnings.insert(warn::TOO_MANY_IMPORT_ERRORS);
    }
    result
}

fn imports_info(data: &[u8], pe: &Pe, out: &mut [f32]) {
    let mut warnings = BTreeSet::new();
    let imports = parse_imports(data, pe, &mut warnings);
    // Warnings are merged by pe_format_warnings via a re-parse-free
    // path: stash them into the vector later is not possible, so
    // imports_info records them directly in the warnings block and
    // pe_format_warnings ORs its own set on top (count recomputed).
    record_warnings(out, &warnings);
    if imports.is_empty() {
        return;
    }
    let b = OFF_IMPORTS;
    let libraries: BTreeSet<String> = imports.iter().map(|(dll, _)| dll.to_lowercase()).collect();
    let qualified: Vec<String> = imports
        .iter()
        .flat_map(|(dll, funcs)| {
            let lib = dll.to_lowercase();
            funcs.iter().map(move |f| format!("{}:{}", lib, f))
        })
        .collect();
    set(out, b, qualified.len() as f32);
    set(out, b + 1, libraries.len() as f32);
    feature_hash(
        libraries.iter().map(|l| (l.as_str(), 1.0)),
        256,
        false,
        &mut out[b + 2..b + 258],
    );
    feature_hash(
        qualified.iter().map(|q| (q.as_str(), 1.0)),
        1024,
        false,
        &mut out[b + 258..b + 1282],
    );
}

/// Parsed exports: names, or `ordinalN` for unnamed functions.
fn parse_exports(data: &[u8], pe: &Pe, warnings: &mut BTreeSet<usize>) -> Vec<String> {
    let dir = pe.dir(0);
    let mut result = Vec::new();
    if dir.virtual_address == 0 {
        return result;
    }
    let off = match pe.rva_to_offset(dir.virtual_address) {
        Some(off) if off + 40 <= data.len() => off,
        _ => {
            warnings.insert(warn::EXPORT_DIR_RVA);
            return result;
        }
    };
    let base = rd_u32(data, off + 16);
    let number_of_functions = rd_u32(data, off + 20) as usize;
    let number_of_names = rd_u32(data, off + 24) as usize;
    let addr_of_functions = rd_u32(data, off + 28);
    let addr_of_names = rd_u32(data, off + 32);
    let addr_of_name_ordinals = rd_u32(data, off + 36);

    if number_of_functions > 0
        && pe
            .rva_to_offset(addr_of_functions)
            .map_or(true, |o| o >= data.len())
    {
        warnings.insert(warn::EXPORT_ADDR_FUNCTIONS_INVALID);
    }
    // Repeated function-address entries (pefile warns past 10).
    if let Some(funcs_off) = pe.rva_to_offset(addr_of_functions) {
        let mut seen = BTreeSet::new();
        let mut repeats = 0usize;
        for i in 0..number_of_functions.min(100_000) {
            let entry_off = funcs_off + i * 4;
            if entry_off + 4 > data.len() {
                break;
            }
            if !seen.insert(rd_u32(data, entry_off)) {
                repeats += 1;
            }
        }
        if repeats > 10 {
            warnings.insert(warn::EXPORT_REPEATED);
        }
    }

    // ordinal index → name
    let mut names_by_index: BTreeMap<usize, String> = BTreeMap::new();
    if number_of_names > 0 {
        let names_off = pe.rva_to_offset(addr_of_names);
        let ordinals_off = pe.rva_to_offset(addr_of_name_ordinals);
        if names_off.map_or(true, |o| o >= data.len()) {
            warnings.insert(warn::EXPORT_ADDR_NAMES_INVALID);
        }
        if let (Some(names_off), Some(ordinals_off)) = (names_off, ordinals_off) {
            for i in 0..number_of_names.min(100_000) {
                let name_ptr_off = names_off + i * 4;
                let ordinal_off = ordinals_off + i * 2;
                if name_ptr_off + 4 > data.len() || ordinal_off + 2 > data.len() {
                    break;
                }
                let name_rva = rd_u32(data, name_ptr_off);
                let index = rd_u16(data, ordinal_off) as usize;
                if let Some(name) = pe
                    .rva_to_offset(name_rva)
                    .and_then(|o| read_c_string(data, o, 10000))
                {
                    if !name.is_empty() {
                        names_by_index
                            .entry(index)
                            .or_insert_with(|| name.chars().take(10000).collect());
                    }
                }
            }
        }
    }

    for i in 0..number_of_functions.min(100_000) {
        match names_by_index.get(&i) {
            Some(name) => result.push(name.clone()),
            None => result.push(format!("ordinal{}", base.wrapping_add(i as u32))),
        }
    }
    result
}

fn exports_info(data: &[u8], pe: &Pe, out: &mut [f32]) {
    let mut warnings = BTreeSet::new();
    let exports = parse_exports(data, pe, &mut warnings);
    record_warnings(out, &warnings);
    if exports.is_empty() {
        return;
    }
    let b = OFF_EXPORTS;
    // Upstream bug preserved: first slot is len(hashed vector) == 128,
    // not the number of exports.
    set(out, b, 128.0);
    feature_hash(
        exports.iter().map(|e| (e.as_str(), 1.0)),
        128,
        true,
        &mut out[b + 1..b + 129],
    );
}

// ---------------------------------------------------------------------------
// DataDirectories / RichHeader / PEFormatWarnings
// ---------------------------------------------------------------------------

fn data_directories(data: &[u8], pe: &Pe, out: &mut [f32]) {
    let b = OFF_DATA_DIRS;
    // Upstream loop `range(1, len(raw_obj) - 1)` drops the last parsed
    // directory (RESERVED when all 16 are present). Preserved.
    let parsed = pe.data_dirs.len();
    let emit = parsed.saturating_sub(1);
    for (idx, dir) in pe.data_dirs.iter().take(emit).enumerate() {
        set(out, b + 2 * idx, dir.size as f32);
        set(out, b + 2 * idx + 1, dir.virtual_address as f32);
    }
    // has_relocs: base-relocation directory present and mappable.
    let reloc = pe.dir(5);
    let has_relocs = reloc.virtual_address != 0
        && reloc.size != 0
        && pe
            .rva_to_offset(reloc.virtual_address)
            .map_or(false, |off| off < data.len());
    set(out, b + 32, if has_relocs { 1.0 } else { 0.0 });
    // has_dynamic_relocs: load-config DynamicValueRelocTableOffset.
    let load_config = pe.dir(10);
    let mut has_dynamic = false;
    if load_config.virtual_address != 0 {
        if let Some(off) = pe.rva_to_offset(load_config.virtual_address) {
            let field = if pe.is_pe32_plus { 224 } else { 136 };
            if (load_config.size as usize) >= field + 4 && rd_u32(data, off + field) != 0 {
                has_dynamic = true;
            }
        }
    }
    set(out, b + 33, if has_dynamic { 1.0 } else { 0.0 });
}

fn rich_header(pe: &Pe, out: &mut [f32]) {
    if pe.rich_values.is_empty() {
        return;
    }
    let b = OFF_RICH;
    let pairs: Vec<(String, f64)> = pe
        .rich_values
        .chunks_exact(2)
        .map(|pair| (pair[0].to_string(), pair[1] as f64))
        .collect();
    set(out, b, (pe.rich_values.len() / 2) as f32);
    feature_hash(
        pairs.iter().map(|(k, v)| (k.as_str(), *v)),
        32,
        true,
        &mut out[b + 1..b + 33],
    );
}

/// OR warning ids into the warnings block and recompute the count
/// slot (last dim), so multiple groups can contribute.
fn record_warnings(out: &mut [f32], warnings: &BTreeSet<usize>) {
    for &id in warnings {
        if id < 87 {
            set(out, OFF_WARNINGS + id, 1.0);
        }
    }
    let count = (0..87)
        .filter(|&i| out.get(OFF_WARNINGS + i).copied().unwrap_or(0.0) != 0.0)
        .count();
    set(out, OFF_WARNINGS + 87, count as f32);
}

fn pe_format_warnings(pe: &Pe, out: &mut [f32]) {
    record_warnings(out, &pe.warnings);
}

// ---------------------------------------------------------------------------
// AuthenticodeSignature (minimal ASN.1 DER walk)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Tlv {
    tag: u8,
    /// Content range within the parsed buffer.
    content_start: usize,
    content_end: usize,
    /// Full TLV range (tag + length + content).
    full_start: usize,
    full_end: usize,
}

impl Tlv {
    fn class(&self) -> u8 {
        self.tag & 0xc0
    }
    fn tag_number(&self) -> u8 {
        self.tag & 0x1f
    }
}

/// Parse one DER TLV at `pos`, bounded by `end`. `None` on malformed
/// or indefinite-length input (DER forbids the latter).
fn parse_tlv(data: &[u8], pos: usize, end: usize) -> Option<Tlv> {
    if pos + 2 > end || end > data.len() {
        return None;
    }
    let tag = data[pos];
    if tag & 0x1f == 0x1f {
        return None; // multi-byte tag numbers: not in Authenticode
    }
    let first_len = data[pos + 1];
    let (content_start, length) = if first_len & 0x80 == 0 {
        (pos + 2, first_len as usize)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || pos + 2 + n > end {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | data[pos + 2 + i] as usize;
        }
        (pos + 2 + n, len)
    };
    let content_end = content_start.checked_add(length)?;
    if content_end > end {
        return None;
    }
    Some(Tlv {
        tag,
        content_start,
        content_end,
        full_start: pos,
        full_end: content_end,
    })
}

/// Children of a constructed TLV (bounded count).
fn tlv_children(data: &[u8], parent: &Tlv) -> Option<Vec<Tlv>> {
    let mut children = Vec::new();
    let mut pos = parent.content_start;
    while pos < parent.content_end {
        let child = parse_tlv(data, pos, parent.content_end)?;
        pos = child.full_end;
        children.push(child);
        if children.len() > 4096 {
            return None;
        }
    }
    if pos != parent.content_end {
        return None;
    }
    Some(children)
}

fn oid_content<'a>(data: &'a [u8], tlv: &Tlv) -> Option<&'a [u8]> {
    if tlv.tag == 0x06 {
        Some(&data[tlv.content_start..tlv.content_end])
    } else {
        None
    }
}

// OID content bytes (DER value encoding).
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_COUNTERSIGNATURE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06];
const OID_SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
const OID_TIMESTAMP_TOKEN: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e,
];
const OID_SPC_NESTED_SIGNATURE: &[u8] =
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];

/// 1.3.6.1.4.1.311.2.1.12 (SpcSpOpusInfo) DER content bytes.
fn oid_spc_opus_info() -> &'static [u8] {
    // 1.3 = 0x2b, 6, 1, 4, 1, 311 = 0x82 0x37, 2, 1, 12
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0c]
}

#[derive(Default)]
struct AuthFeatures {
    num_certs: f64,
    self_signed: f64,
    empty_program_name: f64,
    no_countersigner: f64,
    parse_error: f64,
    chain_max_depth: f64,
    latest_signing_time: f64,
    signing_time_diff: f64,
}

/// Days from civil date (Howard Hinnant's algorithm) → Unix epoch.
fn epoch_seconds(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    offset_seconds: i64,
) -> Option<f64> {
    if !(1..=12).contains(&month) || day == 0 || day > 31 || hour > 23 || minute > 59 || second > 60
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((month + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs =
        days * 86400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64 - offset_seconds;
    Some(secs as f64)
}

/// Parse UTCTime (tag 0x17) or GeneralizedTime (tag 0x18) content.
fn parse_asn1_time(data: &[u8], tlv: &Tlv) -> Option<f64> {
    let s = std::str::from_utf8(&data[tlv.content_start..tlv.content_end]).ok()?;
    let bytes = s.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = s.get(range)?;
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let (year, rest) = if tlv.tag == 0x17 {
        // YYMMDDHHMM[SS]
        let yy = digits(0..2)? as i64;
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2usize)
    } else if tlv.tag == 0x18 {
        (digits(0..4)? as i64, 4usize)
    } else {
        return None;
    };
    let month = digits(rest..rest + 2)?;
    let day = digits(rest + 2..rest + 4)?;
    let hour = digits(rest + 4..rest + 6)?;
    let minute = digits(rest + 6..rest + 8)?;
    let mut idx = rest + 8;
    let mut second = 0u32;
    if idx + 2 <= bytes.len() && bytes[idx].is_ascii_digit() && bytes[idx + 1].is_ascii_digit() {
        second = digits(idx..idx + 2)?;
        idx += 2;
    }
    // Fractional seconds (GeneralizedTime): skip ".fff".
    if idx < bytes.len() && (bytes[idx] == b'.' || bytes[idx] == b',') {
        idx += 1;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
    }
    let mut offset = 0i64;
    if idx < bytes.len() && (bytes[idx] == b'+' || bytes[idx] == b'-') {
        let sign = if bytes[idx] == b'-' { -1 } else { 1 };
        let oh = digits(idx + 1..idx + 3)? as i64;
        let om = digits(idx + 3..idx + 5).unwrap_or(0) as i64;
        offset = sign * (oh * 3600 + om * 60);
    }
    epoch_seconds(year, month, day, hour, minute, second, offset)
}

/// Find an attribute by OID in an attributes `[0]`/`[1]` implicit set.
/// Returns the value TLVs from its SET.
fn find_attribute<'a>(data: &'a [u8], attrs: &Tlv, oid: &[u8]) -> Option<Vec<Tlv>> {
    for attr in tlv_children(data, attrs)? {
        if attr.tag != 0x30 {
            continue;
        }
        let parts = tlv_children(data, &attr)?;
        if parts.len() >= 2 && oid_content(data, &parts[0]) == Some(oid) {
            return tlv_children(data, &parts[1]);
        }
    }
    None
}

/// Signing time from a countersigner SignerInfo's authenticated attrs.
fn countersigner_signing_time(data: &[u8], signer_info: &Tlv) -> Option<f64> {
    let children = tlv_children(data, signer_info)?;
    for child in &children {
        if child.class() == 0x80 && child.tag_number() == 0 {
            let values = find_attribute(data, child, OID_SIGNING_TIME)?;
            let time_tlv = values.first()?;
            return parse_asn1_time(data, time_tlv);
        }
    }
    None
}

/// Signing time from an RFC 3161 timestamp token (ContentInfo whose
/// eContent is a TSTInfo with genTime as its 5th element).
fn timestamp_token_time(data: &[u8], content_info: &Tlv) -> Option<f64> {
    let signed_data = signed_data_of_content_info(data, content_info)?;
    let children = tlv_children(data, &signed_data)?;
    // version, digestAlgorithms, contentInfo, [certs], [crls], signerInfos
    let encap = children.get(2)?;
    let encap_children = tlv_children(data, encap)?;
    let econtent = encap_children.get(1)?;
    if !(econtent.class() == 0x80 && econtent.tag_number() == 0) {
        return None;
    }
    let octet = parse_tlv(data, econtent.content_start, econtent.content_end)?;
    if octet.tag != 0x04 {
        return None;
    }
    let tst_info = parse_tlv(data, octet.content_start, octet.content_end)?;
    let fields = tlv_children(data, &tst_info)?;
    // version, policy, messageImprint, serialNumber, genTime, ...
    let gen_time = fields.get(4)?;
    parse_asn1_time(data, gen_time)
}

/// ContentInfo SEQUENCE → inner SignedData SEQUENCE TLV.
fn signed_data_of_content_info(data: &[u8], content_info: &Tlv) -> Option<Tlv> {
    if content_info.tag != 0x30 {
        return None;
    }
    let children = tlv_children(data, content_info)?;
    if children.len() < 2 || oid_content(data, &children[0]) != Some(OID_SIGNED_DATA) {
        return None;
    }
    let explicit = &children[1];
    if !(explicit.class() == 0x80 && explicit.tag_number() == 0) {
        return None;
    }
    let inner = parse_tlv(data, explicit.content_start, explicit.content_end)?;
    if inner.tag != 0x30 {
        return None;
    }
    Some(inner)
}

/// Issuer/subject full-TLV bytes of an X.509 certificate SEQUENCE.
fn cert_issuer_subject<'a>(data: &'a [u8], cert: &Tlv) -> Option<(&'a [u8], &'a [u8])> {
    let children = tlv_children(data, cert)?;
    let tbs = children.first()?;
    if tbs.tag != 0x30 {
        return None;
    }
    let fields = tlv_children(data, tbs)?;
    // [0] version?, serial, signature, issuer, validity, subject, ...
    let base = if fields
        .first()
        .map(|f| f.class() == 0x80 && f.tag_number() == 0)
        .unwrap_or(false)
    {
        1
    } else {
        0
    };
    let issuer = fields.get(base + 2)?;
    let subject = fields.get(base + 4)?;
    Some((
        &data[issuer.full_start..issuer.full_end],
        &data[subject.full_start..subject.full_end],
    ))
}

fn process_signed_data(
    data: &[u8],
    signed_data: &Tlv,
    pe_timestamp: u32,
    features: &mut AuthFeatures,
    depth: usize,
) -> Option<()> {
    if depth > 4 {
        return None;
    }
    let children = tlv_children(data, signed_data)?;
    // version, digestAlgorithms, contentInfo, [0] certs?, [1] crls?,
    // signerInfos SET
    if children.len() < 4 {
        return None;
    }
    features.num_certs += 1.0;

    let mut signer_infos: Option<Tlv> = None;
    for child in &children[3..] {
        if child.class() == 0x80 && child.tag_number() == 0 {
            // certificates [0] IMPLICIT
            let certs = tlv_children(data, child).unwrap_or_default();
            if (certs.len() as f64) > features.chain_max_depth {
                features.chain_max_depth = certs.len() as f64;
            }
            // Upstream: all but the last cert checked for self-signed.
            let check = certs.len().saturating_sub(1);
            for cert in certs.iter().take(check) {
                if cert.tag == 0x30 {
                    if let Some((issuer, subject)) = cert_issuer_subject(data, cert) {
                        if issuer == subject {
                            features.self_signed = 1.0;
                        }
                    }
                }
            }
        } else if child.tag == 0x31 {
            signer_infos = Some(*child);
        }
    }

    let signer_infos = signer_infos?;
    let signers = tlv_children(data, &signer_infos)?;
    for signer in &signers {
        process_signer_info(data, signer, pe_timestamp, features, depth)?;
    }
    Some(())
}

fn process_signer_info(
    data: &[u8],
    signer: &Tlv,
    pe_timestamp: u32,
    features: &mut AuthFeatures,
    depth: usize,
) -> Option<()> {
    let children = tlv_children(data, signer)?;
    let mut authenticated: Option<Tlv> = None;
    let mut unauthenticated: Option<Tlv> = None;
    for child in &children {
        if child.class() == 0x80 && child.tag_number() == 0 {
            authenticated = Some(*child);
        } else if child.class() == 0x80 && child.tag_number() == 1 {
            unauthenticated = Some(*child);
        }
    }

    // Program name from SpcSpOpusInfo authenticated attribute.
    let mut has_program_name = false;
    if let Some(attrs) = &authenticated {
        if let Some(values) = find_attribute(data, attrs, oid_spc_opus_info()) {
            if let Some(opus) = values.first() {
                if let Some(parts) = tlv_children(data, opus) {
                    // [0] EXPLICIT programName, non-empty content.
                    has_program_name = parts.iter().any(|p| {
                        p.class() == 0x80 && p.tag_number() == 0 && p.content_end > p.content_start
                    });
                }
            }
        }
    }
    if !has_program_name {
        features.empty_program_name = 1.0;
    }

    // Countersigner (countersignature or RFC 3161 timestamp token)
    // and nested signatures live in unauthenticated attributes.
    let mut signing_time: Option<f64> = None;
    if let Some(attrs) = &unauthenticated {
        if let Some(values) = find_attribute(data, attrs, OID_COUNTERSIGNATURE) {
            if let Some(counter_signer) = values.first() {
                signing_time = countersigner_signing_time(data, counter_signer);
            }
        }
        if signing_time.is_none() {
            if let Some(values) = find_attribute(data, attrs, OID_TIMESTAMP_TOKEN) {
                if let Some(token) = values.first() {
                    signing_time = timestamp_token_time(data, token);
                }
            }
        }
        if let Some(values) = find_attribute(data, attrs, OID_SPC_NESTED_SIGNATURE) {
            for nested in &values {
                // Nested value is a bare SignedData SEQUENCE.
                if nested.tag == 0x30 {
                    let _ = process_signed_data(data, nested, pe_timestamp, features, depth + 1);
                }
            }
        }
    }

    match signing_time {
        Some(time) => {
            if time >= features.latest_signing_time {
                features.latest_signing_time = time;
            }
            features.signing_time_diff = time - pe_timestamp as f64;
        }
        None => {
            features.no_countersigner = 1.0;
        }
    }
    Some(())
}

fn authenticode(data: &[u8], pe: &Pe, out: &mut [f32]) {
    let security = pe.dir(4);
    if security.virtual_address == 0 || security.size == 0 {
        return; // unsigned: all-zero group, as upstream
    }
    let mut features = AuthFeatures::default();
    // Security directory VA is a file offset. Walk WIN_CERTIFICATE
    // entries (8-byte aligned): length, revision, type, PKCS#7 blob.
    let start = security.virtual_address as usize;
    let end = start.saturating_add(security.size as usize).min(data.len());
    let mut pos = start;
    let mut saw_entry = false;
    let mut ok = true;
    while pos + 8 <= end {
        let length = rd_u32(data, pos) as usize;
        let cert_type = rd_u16(data, pos + 6);
        if length < 8 || pos + length > end {
            ok = false;
            break;
        }
        saw_entry = true;
        if cert_type == 0x0002 {
            // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            let blob_start = pos + 8;
            let blob_end = pos + length;
            match parse_tlv(data, blob_start, blob_end)
                .and_then(|ci| signed_data_of_content_info(data, &ci))
                .and_then(|sd| process_signed_data(data, &sd, pe.timestamp, &mut features, 0))
            {
                Some(()) => {}
                None => {
                    ok = false;
                }
            }
        }
        // Entries are quadword aligned.
        let advance = (length + 7) & !7;
        if advance == 0 {
            break;
        }
        pos += advance;
    }
    if !saw_entry || !ok {
        features.parse_error = 1.0;
    }
    let b = OFF_AUTHENTICODE;
    let values = [
        features.num_certs,
        features.self_signed,
        features.empty_program_name,
        features.no_countersigner,
        features.parse_error,
        features.chain_max_depth,
        features.latest_signing_time,
        features.signing_time_diff,
    ];
    for (i, v) in values.iter().enumerate() {
        set(out, b + i, *v as f32);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(data: &mut [u8], off: usize, v: u16) {
        data[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(data: &mut [u8], off: usize, v: u32) {
        data[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(data: &mut [u8], off: usize, v: u64) {
        data[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_bytes(data: &mut [u8], off: usize, bytes: &[u8]) {
        data[off..off + bytes.len()].copy_from_slice(bytes);
    }

    /// Synthetic PE32+ (AMD64): .text + .rdata, one imported DLL
    /// (named + ordinal import), 3 exports (2 named), rich header,
    /// overlay, and assorted printable strings.
    fn synthetic_pe() -> Vec<u8> {
        let mut data = vec![0u8; 0x640];
        // DOS header
        put_bytes(&mut data, 0, b"MZ");
        put_u16(&mut data, 2, 0x90); // e_cblp
        put_u32(&mut data, 0x3c, 0x80); // e_lfanew
                                        // Rich header at 0x40: DanS, padding, 2 pairs, Rich, key
        let key: u32 = 0x1234_5678;
        put_u32(&mut data, 0x40, 0x536e_6144 ^ key);
        for i in 0..3 {
            put_u32(&mut data, 0x44 + i * 4, key); // padding (0 ^ key)
        }
        put_u32(&mut data, 0x50, 0x0001_0002 ^ key);
        put_u32(&mut data, 0x54, 3 ^ key);
        put_u32(&mut data, 0x58, 0x0002_0003 ^ key);
        put_u32(&mut data, 0x5c, 1 ^ key);
        put_bytes(&mut data, 0x60, b"Rich");
        put_u32(&mut data, 0x64, key);
        // NT signature + COFF header at 0x80
        put_bytes(&mut data, 0x80, b"PE\0\0");
        let coff = 0x84;
        put_u16(&mut data, coff, 0x8664); // AMD64
        put_u16(&mut data, coff + 2, 2); // sections
        put_u32(&mut data, coff + 4, 1_600_000_000); // timestamp
        put_u16(&mut data, coff + 16, 240); // optional header size
        put_u16(&mut data, coff + 18, 0x2022); // characteristics
                                               // Optional header (PE32+) at 0x98
        let opt = 0x98;
        put_u16(&mut data, opt, 0x20b);
        data[opt + 2] = 14; // major linker
        put_u32(&mut data, opt + 4, 0x200); // SizeOfCode
        put_u32(&mut data, opt + 8, 0x200); // SizeOfInitializedData
        put_u32(&mut data, opt + 16, 0x1000); // AddressOfEntryPoint
        put_u32(&mut data, opt + 20, 0x1000); // BaseOfCode
        put_u64(&mut data, opt + 24, 0x1_4000_0000); // ImageBase
        put_u32(&mut data, opt + 32, 0x1000); // SectionAlignment
        put_u32(&mut data, opt + 36, 0x200); // FileAlignment
        put_u16(&mut data, opt + 40, 6); // MajorOS
        put_u16(&mut data, opt + 48, 6); // MajorSubsystem
        put_u32(&mut data, opt + 56, 0x3000); // SizeOfImage
        put_u32(&mut data, opt + 60, 0x200); // SizeOfHeaders
        put_u16(&mut data, opt + 68, 3); // Subsystem CUI
        put_u16(&mut data, opt + 70, 0x8160); // DllCharacteristics
        put_u64(&mut data, opt + 72, 0x10_0000); // stack reserve
        put_u64(&mut data, opt + 80, 0x1000); // stack commit
        put_u64(&mut data, opt + 88, 0x10_0000); // heap reserve
        put_u64(&mut data, opt + 96, 0x1000); // heap commit
        put_u32(&mut data, opt + 108, 16); // NumberOfRvaAndSizes
        let dirs = opt + 112;
        // EXPORT dir -> RVA 0x2100, IMPORT dir -> RVA 0x1100
        put_u32(&mut data, dirs, 0x2100);
        put_u32(&mut data, dirs + 4, 0x80);
        put_u32(&mut data, dirs + 8, 0x1100);
        put_u32(&mut data, dirs + 12, 40);
        // Sections at opt + 240 = 0x188
        let sec = opt + 240;
        put_bytes(&mut data, sec, b".text\0\0\0");
        put_u32(&mut data, sec + 8, 0x200); // VirtualSize
        put_u32(&mut data, sec + 12, 0x1000); // VirtualAddress
        put_u32(&mut data, sec + 16, 0x200); // SizeOfRawData
        put_u32(&mut data, sec + 20, 0x200); // PointerToRawData
        put_u32(&mut data, sec + 36, 0x6000_0020); // CODE|EXECUTE|READ
        let sec2 = sec + 40;
        put_bytes(&mut data, sec2, b".rdata\0\0");
        put_u32(&mut data, sec2 + 8, 0x200);
        put_u32(&mut data, sec2 + 12, 0x2000);
        put_u32(&mut data, sec2 + 16, 0x200);
        put_u32(&mut data, sec2 + 20, 0x400);
        put_u32(&mut data, sec2 + 36, 0x4000_0040); // INIT_DATA|READ
                                                    // .text contents: strings, then import structures at 0x300.
        put_bytes(
            &mut data,
            0x200,
            b"http://example.com/path Download powershell 192.168.0.1 \
              C:/Windows/System32 HKCU\\Software hello-world-string",
        );
        // Import descriptor at file 0x300 (RVA 0x1100)
        put_u32(&mut data, 0x300, 0x1140); // OriginalFirstThunk
        put_u32(&mut data, 0x30c, 0x1180); // Name RVA
        put_u32(&mut data, 0x310, 0x1160); // FirstThunk
                                           // Thunks at 0x340 (OFT) and 0x360 (FT)
        for base in [0x340usize, 0x360] {
            put_u64(&mut data, base, 0x1190); // hint/name RVA
            put_u64(&mut data, base + 8, 0x8000_0000_0000_0000 | 42);
            put_u64(&mut data, base + 16, 0);
        }
        put_bytes(&mut data, 0x380, b"KERNEL32.dll\0");
        put_u16(&mut data, 0x390, 0); // hint
        put_bytes(&mut data, 0x392, b"CreateFileA\0");
        // .rdata contents: export directory at file 0x500 (RVA 0x2100)
        put_u32(&mut data, 0x510, 1); // Base
        put_u32(&mut data, 0x514, 3); // NumberOfFunctions
        put_u32(&mut data, 0x518, 2); // NumberOfNames
        put_u32(&mut data, 0x51c, 0x2140); // AddressOfFunctions
        put_u32(&mut data, 0x520, 0x2150); // AddressOfNames
        put_u32(&mut data, 0x524, 0x2160); // AddressOfNameOrdinals
        put_u32(&mut data, 0x540, 0x1000);
        put_u32(&mut data, 0x544, 0x1010);
        put_u32(&mut data, 0x548, 0x1020);
        put_u32(&mut data, 0x550, 0x2170);
        put_u32(&mut data, 0x554, 0x2180);
        put_u16(&mut data, 0x560, 0);
        put_u16(&mut data, 0x562, 2);
        put_bytes(&mut data, 0x570, b"ExportedFunc\0");
        put_bytes(&mut data, 0x580, b"OtherFunc\0");
        // Overlay after last section (raw ends at 0x600).
        for byte in &mut data[0x600..0x640] {
            *byte = b'Z';
        }
        data
    }

    #[test]
    fn dimension_is_2568() {
        assert_eq!(extract_pe_features(&synthetic_pe()).len(), 2568);
        assert_eq!(extract_pe_features(&[]).len(), FEATURE_DIM);
        assert_eq!(extract_pe_features(b"not a pe at all").len(), 2568);
    }

    #[test]
    fn general_and_histograms() {
        let data = synthetic_pe();
        let v = extract_pe_features(&data);
        assert_eq!(v[0], data.len() as f32); // size
        assert!(v[1] > 0.0 && v[1] <= 8.0); // entropy
        assert_eq!(v[2], 1.0); // is_pe
        assert_eq!(&v[3..7], &[b'M' as f32, b'Z' as f32, 0x90 as f32, 0.0]);
        let hist_sum: f32 = v[OFF_HISTOGRAM..OFF_HISTOGRAM + 256].iter().sum();
        assert!((hist_sum - 1.0).abs() < 1e-5, "hist sum {hist_sum}");
        let be_sum: f32 = v[OFF_BYTE_ENTROPY..OFF_BYTE_ENTROPY + 256].iter().sum();
        assert!((be_sum - 1.0).abs() < 1e-5, "byte-entropy sum {be_sum}");

        // Known histogram / byte-entropy values.
        let v = extract_pe_features(&[0, 0, 255, 255]);
        assert_eq!(v[OFF_HISTOGRAM], 0.5);
        assert_eq!(v[OFF_HISTOGRAM + 255], 0.5);
        assert_eq!(v[2], 0.0); // not a PE
        let v = extract_pe_features(&vec![0u8; 2048]);
        assert_eq!(v[OFF_BYTE_ENTROPY], 1.0); // entropy bin 0, byte bin 0
                                              // Empty input: zeros, no NaN.
        let v = extract_pe_features(&[]);
        assert!(v.iter().all(|x| x.is_finite()));
        assert_eq!(v[OFF_HISTOGRAM], 0.0);
    }

    #[test]
    fn strings_group() {
        let v = extract_pe_features(&synthetic_pe());
        assert!(v[OFF_STRINGS] >= 1.0); // numstrings
        assert!(v[OFF_STRINGS + 1] > 5.0); // avlength
        let dist_sum: f32 = v[OFF_STRINGS + 3..OFF_STRINGS + 3 + 96].iter().sum();
        assert!((dist_sum - 1.0).abs() < 1e-5);
        let counts = OFF_STRINGS + 3 + 96 + 1;
        let idx = |key: &str| counts + STRING_REGEX_KEYS.iter().position(|k| *k == key).unwrap();
        assert!(v[idx("url")] >= 1.0);
        assert!(v[idx("http://")] >= 1.0);
        assert!(v[idx("download")] >= 1.0);
        assert!(v[idx("powershell")] >= 1.0);
        assert!(v[idx("ipv4_addr")] >= 1.0);
        assert!(v[idx("file_path")] >= 1.0);
        assert!(v[idx("registry_key")] >= 1.0);
        // MAC and email share the upstream regex; neither present here.
        assert_eq!(v[idx("mac_addr")], v[idx("email_addr")]);
    }

    #[test]
    fn header_section_imports_exports() {
        let v = extract_pe_features(&synthetic_pe());
        // Header: timestamp, n_sections, machine AMD64=32, subsystem CUI=3
        assert_eq!(v[OFF_HEADER], 1_600_000_000f32);
        assert_eq!(v[OFF_HEADER + 1], 2.0);
        assert_eq!(v[OFF_HEADER + 5], 32.0);
        assert_eq!(v[OFF_HEADER + 6], 3.0);
        assert_eq!(v[OFF_HEADER + 24], 0x1000 as f32); // entry point
                                                       // IMAGE_FILE_EXECUTABLE_IMAGE (bit 1) set, DLL (bit 13) set.
        assert_eq!(v[OFF_HEADER + 30 + 1], 1.0);
        assert_eq!(v[OFF_HEADER + 30 + 13], 1.0);
        assert_eq!(v[OFF_HEADER + 30 + 0], 0.0);
        // DOS e_magic / e_lfanew are the first/last DOS slots.
        assert_eq!(v[OFF_HEADER + 57], 0x5a4d as f32);
        assert_eq!(v[OFF_HEADER + 57 + 16], 0x80 as f32);

        // Sections: 2 sections, 1 RX, 0 writable, overlay 0x40 bytes.
        assert_eq!(v[OFF_SECTION], 2.0);
        assert_eq!(v[OFF_SECTION + 3], 1.0); // n_rx
        assert_eq!(v[OFF_SECTION + 4], 0.0); // n_w
        assert_eq!(v[OFF_SECTION + 221], 0x40 as f32); // overlay size
        let hashed: f32 = v[OFF_SECTION + 11..OFF_SECTION + 211]
            .iter()
            .map(|x| x.abs())
            .sum();
        assert!(hashed > 0.0);

        // Imports: 2 functions (named + ordinal), 1 library.
        assert_eq!(v[OFF_IMPORTS], 2.0);
        assert_eq!(v[OFF_IMPORTS + 1], 1.0);
        let lib_sum: f32 = v[OFF_IMPORTS + 2..OFF_IMPORTS + 258].iter().sum();
        assert_eq!(lib_sum, 1.0); // alternate_sign=False
        let imp_sum: f32 = v[OFF_IMPORTS + 258..OFF_IMPORTS + 1282].iter().sum();
        assert_eq!(imp_sum, 2.0);

        // Exports: upstream bug — first slot is 128, not the count.
        assert_eq!(v[OFF_EXPORTS], 128.0);
        let exp_abs: f32 = v[OFF_EXPORTS + 1..OFF_EXPORTS + 129]
            .iter()
            .map(|x| x.abs())
            .sum();
        assert!(exp_abs >= 1.0 && exp_abs <= 3.0);
    }

    #[test]
    fn data_dirs_rich_auth_warnings() {
        let v = extract_pe_features(&synthetic_pe());
        // EXPORT (size, va), IMPORT (size, va) pairs first.
        assert_eq!(v[OFF_DATA_DIRS], 0x80 as f32);
        assert_eq!(v[OFF_DATA_DIRS + 1], 0x2100 as f32);
        assert_eq!(v[OFF_DATA_DIRS + 2], 40.0);
        assert_eq!(v[OFF_DATA_DIRS + 3], 0x1100 as f32);
        assert_eq!(v[OFF_DATA_DIRS + 32], 0.0); // has_relocs
        assert_eq!(v[OFF_DATA_DIRS + 33], 0.0); // has_dynamic_relocs
                                                // Rich header: 2 pairs.
        assert_eq!(v[OFF_RICH], 2.0);
        let rich_abs: f32 = v[OFF_RICH + 1..OFF_RICH + 33].iter().map(|x| x.abs()).sum();
        assert!(rich_abs > 0.0);
        // Unsigned: authenticode group all zero.
        assert!(v[OFF_AUTHENTICODE..OFF_AUTHENTICODE + 8]
            .iter()
            .all(|x| *x == 0.0));
        // Warnings count slot matches the number of set bits.
        let bits = v[OFF_WARNINGS..OFF_WARNINGS + 87]
            .iter()
            .filter(|x| **x != 0.0)
            .count();
        assert_eq!(v[OFF_WARNINGS + 87], bits as f32);
    }

    #[test]
    fn authenticode_garbage_is_parse_error() {
        let mut data = synthetic_pe();
        // Point SECURITY directory at the overlay garbage.
        let dirs = 0x98 + 112;
        put_u32(&mut data, dirs + 4 * 8, 0x600);
        put_u32(&mut data, dirs + 4 * 8 + 4, 0x40);
        let v = extract_pe_features(&data);
        assert_eq!(v[OFF_AUTHENTICODE + 4], 1.0); // parse_error
    }

    #[test]
    fn empty_entry_name_hashes_to_minus_one() {
        let mut data = synthetic_pe();
        // Entry point 0 and no executable section → entry name "".
        put_u32(&mut data, 0x98 + 16, 0);
        let sec = 0x98 + 240;
        put_u32(&mut data, sec + 36, 0x4000_0020); // drop MEM_EXECUTE
        let v = extract_pe_features(&data);
        // hash("") == 0 → slot 0, sign -1 under sklearn alternate_sign.
        assert_eq!(v[OFF_SECTION + 211], -1.0);
        assert!(v[OFF_SECTION + 212..OFF_SECTION + 221]
            .iter()
            .all(|x| *x == 0.0));
    }

    #[test]
    fn murmur_basics() {
        assert_eq!(murmurhash3_32(b"", 0), 0);
        assert_eq!(
            murmurhash3_32(b"kernel32.dll", 0),
            murmurhash3_32(b"kernel32.dll", 0)
        );
        assert_ne!(
            murmurhash3_32(b"kernel32.dll", 0),
            murmurhash3_32(b"kernel32.dlm", 0)
        );
    }

    #[test]
    fn deterministic() {
        let data = synthetic_pe();
        assert_eq!(extract_pe_features(&data), extract_pe_features(&data));
    }

    #[test]
    fn malformed_inputs_never_panic() {
        let pe = synthetic_pe();
        // Every prefix of a valid PE.
        for len in 0..pe.len() {
            let v = extract_pe_features(&pe[..len]);
            assert_eq!(v.len(), FEATURE_DIM);
            assert!(v.iter().all(|x| x.is_finite()), "prefix {len}");
        }
        // Deterministic pseudo-random garbage of many sizes, with and
        // without an MZ/PE skeleton poked in.
        let mut state: u32 = 0xdead_beef;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 24) as u8
        };
        for size in [0usize, 1, 2, 3, 63, 64, 65, 128, 512, 4096, 65536] {
            let mut data: Vec<u8> = (0..size).map(|_| next()).collect();
            let v = extract_pe_features(&data);
            assert_eq!(v.len(), FEATURE_DIM);
            assert!(v.iter().all(|x| x.is_finite()), "random size {size}");
            if size >= 128 {
                data[0..2].copy_from_slice(b"MZ");
                put_u32(&mut data, 0x3c, 0x40);
                data[0x40..0x44].copy_from_slice(b"PE\0\0");
                put_u16(&mut data, 0x40 + 4 + 16, 240);
                put_u16(&mut data, 0x40 + 24, 0x20b);
                let v = extract_pe_features(&data);
                assert_eq!(v.len(), FEATURE_DIM);
                assert!(v.iter().all(|x| x.is_finite()), "skeleton {size}");
            }
        }
        // Hostile header values.
        let mut data = synthetic_pe();
        put_u16(&mut data, 0x84 + 2, 0xffff); // absurd section count
        put_u32(&mut data, 0x98 + 108, 0xffff_ffff); // RVA count
        put_u32(&mut data, 0x98 + 16, 0xffff_ffff); // entry point
        let v = extract_pe_features(&data);
        assert_eq!(v.len(), FEATURE_DIM);
        assert!(v.iter().all(|x| x.is_finite()));
        assert_eq!(v[OFF_WARNINGS + warn::TOO_MANY_SECTIONS], 1.0);
        assert_eq!(v[OFF_WARNINGS + warn::SUSPICIOUS_RVA_COUNT], 1.0);
    }

    #[test]
    fn string_regex_edge_cases() {
        let text = b"addr 2001:0db8:85a3:0000:0000:8a2e:0370:7334 and \
                     fe80::1ff:fe23:4567 mac 00:1A:2B:3C:4D:5E \
                     wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa end";
        let v = extract_pe_features(text);
        let counts = OFF_STRINGS + 3 + 96 + 1;
        let idx = |key: &str| counts + STRING_REGEX_KEYS.iter().position(|k| *k == key).unwrap();
        assert!(v[idx("ipv6_addr")] >= 1.0);
        assert!(v[idx("mac_addr")] >= 1.0);
        assert_eq!(v[idx("mac_addr")], v[idx("email_addr")]);
        assert!(v[idx("btc_wallet")] >= 1.0);
        // "a:b" alone is not an IPv6 address.
        let v = extract_pe_features(b"xx a:b yy zz");
        assert_eq!(v[idx("ipv6_addr")], 0.0);
    }

    #[test]
    fn authenticode_synthetic_der() {
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 128 {
                out.push(content.len() as u8);
            } else {
                out.push(0x81);
                out.push(content.len() as u8);
            }
            out.extend_from_slice(content);
            out
        }
        fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
            parts.concat()
        }
        let oid = |bytes: &[u8]| tlv(0x06, bytes);
        let int1 = tlv(0x02, &[1]);
        let empty_seq = tlv(0x30, &[]);
        // Certificate with issuer == subject (empty Name).
        let tbs = tlv(
            0x30,
            &cat(&[
                tlv(0xa0, &tlv(0x02, &[2])),
                int1.clone(),
                empty_seq.clone(),
                empty_seq.clone(), // issuer
                empty_seq.clone(), // validity
                empty_seq.clone(), // subject
            ]),
        );
        let cert = tlv(0x30, &cat(&[tbs, empty_seq.clone(), tlv(0x03, &[0, 0])]));
        // Countersigner with signingTime 2024-01-01 12:00:00 UTC.
        let signing_time_attr = tlv(
            0x30,
            &cat(&[
                oid(OID_SIGNING_TIME),
                tlv(0x31, &tlv(0x17, b"240101120000Z")),
            ]),
        );
        let countersigner = tlv(
            0x30,
            &cat(&[
                int1.clone(),
                empty_seq.clone(),
                empty_seq.clone(),
                tlv(0xa0, &signing_time_attr),
                empty_seq.clone(),
                tlv(0x04, &[0]),
            ]),
        );
        // Main signer: opus program name + countersignature.
        let opus = tlv(0x30, &tlv(0xa0, &tlv(0x80, b"P\0r\0o\0g\0")));
        let opus_attr = tlv(0x30, &cat(&[oid(oid_spc_opus_info()), tlv(0x31, &opus)]));
        let counter_attr = tlv(
            0x30,
            &cat(&[oid(OID_COUNTERSIGNATURE), tlv(0x31, &countersigner)]),
        );
        let signer = tlv(
            0x30,
            &cat(&[
                int1.clone(),
                empty_seq.clone(),
                empty_seq.clone(),
                tlv(0xa0, &opus_attr),
                empty_seq.clone(),
                tlv(0x04, &[0]),
                tlv(0xa1, &counter_attr),
            ]),
        );
        let signed_data = tlv(
            0x30,
            &cat(&[
                int1.clone(),
                tlv(0x31, &[]),
                tlv(
                    0x30,
                    &cat(&[
                        oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
                        tlv(0xa0, &tlv(0x04, &[0])),
                    ]),
                ),
                tlv(0xa0, &cat(&[cert.clone(), cert])),
                tlv(0x31, &signer),
            ]),
        );
        let content_info = tlv(0x30, &cat(&[oid(OID_SIGNED_DATA), tlv(0xa0, &signed_data)]));

        let mut data = synthetic_pe();
        data.truncate(0x600);
        let win_cert_len = 8 + content_info.len();
        let mut entry = Vec::new();
        entry.extend_from_slice(&(win_cert_len as u32).to_le_bytes());
        entry.extend_from_slice(&0x0200u16.to_le_bytes());
        entry.extend_from_slice(&0x0002u16.to_le_bytes());
        entry.extend_from_slice(&content_info);
        while entry.len() % 8 != 0 {
            entry.push(0);
        }
        data.extend_from_slice(&entry);
        let dirs = 0x98 + 112;
        put_u32(&mut data, dirs + 4 * 8, 0x600);
        put_u32(&mut data, dirs + 4 * 8 + 4, entry.len() as u32);

        let v = extract_pe_features(&data);
        assert_eq!(v[OFF_AUTHENTICODE], 1.0); // num_certs (signed datas)
        assert_eq!(v[OFF_AUTHENTICODE + 1], 1.0); // self_signed
        assert_eq!(v[OFF_AUTHENTICODE + 2], 0.0); // empty_program_name
        assert_eq!(v[OFF_AUTHENTICODE + 3], 0.0); // no_countersigner
        assert_eq!(v[OFF_AUTHENTICODE + 4], 0.0); // parse_error
        assert_eq!(v[OFF_AUTHENTICODE + 5], 2.0); // chain_max_depth
        assert_eq!(v[OFF_AUTHENTICODE + 6], 1_704_110_400f32); // latest
        assert_eq!(
            v[OFF_AUTHENTICODE + 7],
            (1_704_110_400f64 - 1_600_000_000f64) as f32
        );
    }

    #[test]
    fn non_pe_groups_are_zero() {
        let v = extract_pe_features(b"hello world, this is plain text!!");
        assert_eq!(v[2], 0.0);
        assert!(v[OFF_HEADER..].iter().all(|x| *x == 0.0));
        assert!(v[OFF_STRINGS] >= 1.0);
    }
}
