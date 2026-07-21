//! Utils for working with foreign strings.
use anyhow::Result;
use std::borrow::Cow;
use std::ffi::CStr;
use uprobestats_bpf_structs::{CapturedBytes, JavaStringBytes};
use zerocopy::{Immutable, IntoBytes};

/// Create a `&str` from a `&[u8]` of bytes, returning an `anyhow::Result` on failure.
pub fn bytes_as_str(bytes: &(impl IntoBytes + Immutable)) -> Result<&str> {
    let string = CStr::from_bytes_until_nul(bytes.as_bytes())?;
    Ok(string.to_str()?)
}

/// Identical to `bytes_as_str`, but returns an error if the string is empty.
pub fn bytes_as_nonempty_str(bytes: &(impl IntoBytes + Immutable)) -> Result<&str> {
    let string = bytes_as_str(bytes)?;
    if string.is_empty() {
        Err(anyhow::anyhow!("bytes_as_str returned an unexpected empty string"))
    } else {
        Ok(string)
    }
}

/// Decodes a `JavaStringBytes` struct (populated by `readJavaStringAsBytes` in BPF) into a Rust String/Cow.
///
/// Why `Cow` is necessary:
/// `Cow` (Clone-on-Write) is used to optimize performance and avoid heap allocations on the happy path.
/// When the string is Latin-1/ASCII compatible and valid UTF-8, we borrow `&str` directly from the buffer
/// slice (`Cow::Borrowed`). We only incur the cost of heap allocation (`Cow::Owned`) when decoding UTF-16
/// or replacing Latin-1 characters outside the ASCII range.
pub fn java_string_bytes_as_string(jsb: &JavaStringBytes) -> Result<Cow<'_, str>> {
    let len = jsb.length_bytes as usize;
    let orig_chars = jsb.original_char_count as usize;
    let data_bytes = jsb.data.as_bytes(); // Safe slice access via zerocopy
    if len > data_bytes.len() {
        anyhow::bail!("Invalid length_bytes in JavaStringBytes: {} > {}", len, data_bytes.len());
    }

    let slice = &data_bytes[..len];

    if jsb.encoding == 0 {
        if orig_chars > len {
            log::warn!(
                "Java string cropped by BPF buffer limit from {} chars to {} bytes",
                orig_chars,
                len
            );
        }
        // Latin-1 / ASCII compatible
        // Explanation of Latin-1 Fallback Validity:
        // In ART, `kCompressed` strings use ISO-8859-1 (Latin-1). Characters `0x00..=0x7F` are identical
        // to ASCII (and valid UTF-8), allowing `std::str::from_utf8` to succeed as a zero-allocation fast path.
        // Characters `0x80..=0xFF` (e.g., `é`, `£`) are valid Latin-1 but INVALID in UTF-8 (causing `from_utf8`
        // to return Err). However, in Latin-1, every byte `b` directly maps to Unicode codepoint `U+0000` to `U+00FF`.
        // Therefore, `b as char` correctly reconstructs the exact String ART compressed without data loss.
        match std::str::from_utf8(slice) {
            Ok(s) => Ok(Cow::Borrowed(s)),
            Err(_) => {
                let s: String = slice.iter().map(|&b| b as char).collect();
                Ok(Cow::Owned(s))
            }
        }
    } else {
        if orig_chars * 2 > len {
            log::warn!(
                "Java string cropped by BPF buffer limit from {} chars to {} bytes",
                orig_chars,
                len
            );
        }
        // UTF-16 LE
        if !len.is_multiple_of(2) {
            anyhow::bail!("UTF-16 length_bytes must be even, got {}", len);
        }
        let code_units: Vec<u16> =
            slice.chunks_exact(2).map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]])).collect();

        // Explanation of Strict Error Propagation (No Replacement Characters):
        // `std::char::decode_utf16` returns `Result<char, DecodeUtf16Error>`. If BPF reads corrupted UTF-16 bytes
        // (e.g., due to a GC race condition or kernel read error), we explicitly propagate the error (`?`) rather
        // than silently inserting replacement characters. This ensures strict data integrity and triggers the daemon
        // to log a `UprobeStatsInternalError` atom, immediately alerting engineers to probe read corruption.
        let s = std::char::decode_utf16(code_units).collect::<Result<String, _>>()?;
        Ok(Cow::Owned(s))
    }
}

/// Decodes a `CapturedBytes` struct (populated by generic instrumentation V2 in BPF) into a Rust String/Cow.
pub fn captured_bytes_as_string(cb: &CapturedBytes) -> Result<String> {
    if cb.variant != 1 {
        anyhow::bail!("CapturedBytes is not a Java String (variant = {})", cb.variant);
    }
    let jsb = JavaStringBytes {
        encoding: cb.encoding,
        length_bytes: cb.length_bytes,
        original_char_count: cb.element_count,
        data: cb.data,
    };
    Ok(java_string_bytes_as_string(&jsb)?.into_owned())
}

/// Extracts raw bytes from a `CapturedBytes` struct (populated by generic instrumentation V2 in BPF) into a Vec<u8>.
pub fn captured_bytes_as_vec(cb: &CapturedBytes) -> Result<Vec<u8>> {
    if cb.variant != 2 {
        anyhow::bail!("CapturedBytes is not a Java Array (variant = {})", cb.variant);
    }
    let len = cb.length_bytes as usize;
    if len > cb.data.len() {
        anyhow::bail!("Invalid length in CapturedBytes: {} > {}", len, cb.data.len());
    }
    Ok(cb.data[..len].as_bytes().to_vec())
}

#[cfg(test)]
mod test {
    use super::*;
    use libc::c_char;
    use uprobestats_bpf_structs::JavaStringBytes;

    fn create_java_string_bytes(encoding: u32, bytes: &[u8]) -> JavaStringBytes {
        let mut data = [0; 128];
        for (i, &b) in bytes.iter().enumerate() {
            if i < 128 {
                data[i] = b as c_char;
            }
        }
        let char_count = if encoding == 0 { bytes.len() } else { bytes.len() / 2 };
        JavaStringBytes {
            encoding,
            length_bytes: bytes.len() as u32,
            original_char_count: char_count as u32,
            data,
        }
    }

    #[test]
    fn test_ascii_string() {
        let jsb = create_java_string_bytes(0, b"hello world");
        let res = java_string_bytes_as_string(&jsb).unwrap();
        assert_eq!(res, "hello world");
        assert!(matches!(res, Cow::Borrowed(_)));
    }

    #[test]
    fn test_latin1_extended_string() {
        // ISO-8859-1 bytes for "café" -> c, a, f, 0xE9
        let jsb = create_java_string_bytes(0, &[b'c', b'a', b'f', 0xE9]);
        let res = java_string_bytes_as_string(&jsb).unwrap();
        assert_eq!(res, "café");
        assert!(matches!(res, Cow::Owned(_)));
    }

    #[test]
    fn test_utf16_bmp_string() {
        // UTF-16 LE bytes for "テスト" (Katakana Te, Su, To)
        // Te = U+30C6 -> [0xC6, 0x30]
        // Su = U+30B9 -> [0xB9, 0x30]
        // To = U+30C8 -> [0xC8, 0x30]
        let jsb = create_java_string_bytes(1, &[0xC6, 0x30, 0xB9, 0x30, 0xC8, 0x30]);
        let res = java_string_bytes_as_string(&jsb).unwrap();
        assert_eq!(res, "テスト");
        assert!(matches!(res, Cow::Owned(_)));
    }

    #[test]
    fn test_utf16_surrogate_pair_string() {
        // UTF-16 LE bytes for "🚀" (Rocket emoji U+1F680)
        // High surrogate: U+D83D -> [0x3D, 0xD8]
        // Low surrogate: U+DE80 -> [0x80, 0xDE]
        let jsb = create_java_string_bytes(1, &[0x3D, 0xD8, 0x80, 0xDE]);
        let res = java_string_bytes_as_string(&jsb).unwrap();
        assert_eq!(res, "🚀");
        assert!(matches!(res, Cow::Owned(_)));
    }

    #[test]
    fn test_invalid_length() {
        let mut jsb = create_java_string_bytes(0, b"test");
        jsb.length_bytes = 150; // Exceeds 128 limit
        assert!(java_string_bytes_as_string(&jsb).is_err());
    }

    #[test]
    fn test_utf16_odd_length() {
        let jsb = create_java_string_bytes(1, &[0xC6, 0x30, 0xB9]);
        assert!(java_string_bytes_as_string(&jsb).is_err());
    }

    #[test]
    fn test_utf16_invalid_surrogate() {
        // Unpaired high surrogate: U+D83D -> [0x3D, 0xD8] followed by EOF or non-surrogate
        let jsb = create_java_string_bytes(1, &[0x3D, 0xD8, 0x30, 0x30]);
        assert!(java_string_bytes_as_string(&jsb).is_err());
    }

    #[test]
    fn test_truncated_warning() {
        let mut jsb = create_java_string_bytes(0, b"hello");
        jsb.original_char_count = 500; // Simulate truncation from 500 chars to 5 bytes
        let res = java_string_bytes_as_string(&jsb).unwrap();
        assert_eq!(res, "hello");
    }
}
