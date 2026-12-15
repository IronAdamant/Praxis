//! Sigillum core: SHA-256, the canonical forms and stamps, in one file.
//!
//! This file is the whole of Sigillum's hashing contract and is made to be
//! copied verbatim into other std-only crates (`docs/EMBEDDING.md`). It uses
//! nothing outside `std` and nothing else in this crate. Do not edit a copy:
//! a copy is checked by its own stamp and by `conformance/vectors.json`.
//!
//! Spec: SPEC.md version 1 (https://github.com/IronAdamant/Sigillum). Schemes
//! `sha256-c1` (canonical text) and `sha256` (exact bytes) are frozen.

use std::fmt;

/// SHA-256 (FIPS 180-4).
pub mod sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    /// An incremental SHA-256 hasher.
    #[derive(Clone)]
    pub struct Sha256 {
        state: [u32; 8],
        buf: [u8; 64],
        buf_len: usize,
        total: u64,
    }

    impl Default for Sha256 {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Sha256 {
        pub fn new() -> Self {
            Sha256 {
                state: H0,
                buf: [0; 64],
                buf_len: 0,
                total: 0,
            }
        }

        pub fn update(&mut self, mut data: &[u8]) {
            self.total = self.total.wrapping_add(data.len() as u64);
            if self.buf_len > 0 {
                let take = (64 - self.buf_len).min(data.len());
                self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                self.buf_len += take;
                data = &data[take..];
                if self.buf_len < 64 {
                    return;
                }
                let block = self.buf;
                compress(&mut self.state, &block);
                self.buf_len = 0;
            }
            let mut chunks = data.chunks_exact(64);
            for block in &mut chunks {
                compress(&mut self.state, block.try_into().expect("64-byte chunk"));
            }
            let rest = chunks.remainder();
            self.buf[..rest.len()].copy_from_slice(rest);
            self.buf_len = rest.len();
        }

        pub fn finish(mut self) -> [u8; 32] {
            let bits = self.total.wrapping_mul(8);
            let mut pad = [0u8; 72];
            pad[0] = 0x80;
            let pad_len = if self.buf_len < 56 {
                56 - self.buf_len
            } else {
                120 - self.buf_len
            };
            pad[pad_len..pad_len + 8].copy_from_slice(&bits.to_be_bytes());
            self.update(&pad[..pad_len + 8]);
            debug_assert_eq!(self.buf_len, 0);
            let mut out = [0u8; 32];
            for (i, w) in self.state.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            out
        }
    }

    /// SHA-256 of `data`.
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        h.finish()
    }

    /// Lowercase hex of a digest.
    pub fn hex(d: &[u8; 32]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in d {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 15) as usize] as char);
        }
        s
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

/// A canonical form together with its hash function. The name is the prefix
/// of a stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// SHA-256 of the c1 text canonical form.
    C1,
    /// SHA-256 of the bytes exactly as given.
    Raw,
}

impl Scheme {
    pub const ALL: [Scheme; 2] = [Scheme::C1, Scheme::Raw];

    pub fn name(self) -> &'static str {
        match self {
            Scheme::C1 => "sha256-c1",
            Scheme::Raw => "sha256",
        }
    }

    /// The short name used in arguments: `c1` or `raw`.
    pub fn short(self) -> &'static str {
        match self {
            Scheme::C1 => "c1",
            Scheme::Raw => "raw",
        }
    }

    /// The scheme a stamp prefix names. Exact: no aliases, no case folding.
    pub fn from_name(name: &str) -> Option<Scheme> {
        Scheme::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The scheme an argument names: the full name or the short one.
    pub fn from_arg(arg: &str) -> Option<Scheme> {
        Scheme::ALL
            .into_iter()
            .find(|s| s.name() == arg || s.short() == arg)
    }
}

/// Content that has no canonical form under the scheme asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum CanonError {
    /// Not valid UTF-8; `offset` is the first bad byte.
    NotUtf8 { offset: usize },
}

impl fmt::Display for CanonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonError::NotUtf8 { offset } => write!(
                f,
                "not valid UTF-8 (first bad byte at offset {offset}); hash binary content as raw bytes (scheme sha256)"
            ),
        }
    }
}

const BOM: &[u8] = b"\xEF\xBB\xBF";

/// The canonical bytes of `input` under `scheme`.
pub fn canonicalise(input: &[u8], scheme: Scheme) -> Result<Vec<u8>, CanonError> {
    match scheme {
        Scheme::Raw => Ok(input.to_vec()),
        Scheme::C1 => c1(input),
    }
}

fn c1(input: &[u8]) -> Result<Vec<u8>, CanonError> {
    if let Err(e) = std::str::from_utf8(input) {
        return Err(CanonError::NotUtf8 {
            offset: e.valid_up_to(),
        });
    }
    let mut body = input;
    while let Some(after) = body.strip_prefix(BOM) {
        body = after;
    }
    let mut out = Vec::with_capacity(body.len() + 1);
    // Length of `out` after the last line that had content once trimmed.
    let mut keep = 0;
    let mut rest = body;
    loop {
        let end = rest
            .iter()
            .position(|b| *b == b'\n' || *b == b'\r')
            .unwrap_or(rest.len());
        let mut line = &rest[..end];
        while let [head @ .., b' ' | b'\t'] = line {
            line = head;
        }
        out.extend_from_slice(line);
        if !line.is_empty() {
            keep = out.len();
        }
        if end == rest.len() {
            break;
        }
        let step = if rest[end] == b'\r' && rest.get(end + 1) == Some(&b'\n') {
            2
        } else {
            1
        };
        out.push(b'\n');
        rest = &rest[end + step..];
    }
    out.truncate(keep);
    if !out.is_empty() {
        out.push(b'\n');
    }
    Ok(out)
}

/// A digest together with the canonical form it was made under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub scheme: Scheme,
    pub digest: [u8; 32],
}

impl fmt::Display for Stamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.scheme.name(), sha256::hex(&self.digest))
    }
}

/// A stamp that could not be read.
#[derive(Debug, PartialEq, Eq)]
pub struct StampError(pub String);

impl fmt::Display for StampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Stamp {
    /// Read a stamp written as `<scheme>:<hex>`. The hex must be 64 digits;
    /// upper case is accepted and read as lower case. An unknown scheme is an
    /// error, never a mismatch: it means a newer canonical form, not drift.
    pub fn parse(text: &str) -> Result<Stamp, StampError> {
        let Some((name, hex)) = text.trim().split_once(':') else {
            return Err(StampError(format!(
                "not a stamp: {text:?} (expected <scheme>:<64 hex>, for example sha256-c1:...)"
            )));
        };
        let Some(scheme) = Scheme::from_name(name) else {
            let known: Vec<&str> = Scheme::ALL.iter().map(|s| s.name()).collect();
            return Err(StampError(format!(
                "unknown scheme {name:?}; this build knows {}. A newer Sigillum may have written it",
                known.join(", ")
            )));
        };
        Ok(Stamp {
            scheme,
            digest: parse_hex(hex)?,
        })
    }

    /// Like [`Stamp::parse`], but bare 64-digit hex (no scheme) is read under
    /// `bare`. For interop with plain `sha256sum` output (`sha256`).
    pub fn parse_or_bare(text: &str, bare: Scheme) -> Result<Stamp, StampError> {
        let t = text.trim();
        if !t.contains(':') {
            return Ok(Stamp {
                scheme: bare,
                digest: parse_hex(t)?,
            });
        }
        Stamp::parse(t)
    }
}

fn parse_hex(hex: &str) -> Result<[u8; 32], StampError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(StampError(format!(
            "digest must be 64 hex digits, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = nibble(pair[0]);
        let lo = nibble(pair[1]);
        match (hi, lo) {
            (Some(h), Some(l)) => out[i] = h << 4 | l,
            _ => return Err(StampError("digest must be hex digits 0-9 and a-f".into())),
        }
    }
    Ok(out)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Canonicalise `content` under `scheme`, then SHA-256 it.
pub fn hash(content: &[u8], scheme: Scheme) -> Result<Stamp, CanonError> {
    let bytes = canonicalise(content, scheme)?;
    Ok(Stamp {
        scheme,
        digest: sha256::digest(&bytes),
    })
}

/// The outcome of a check: `actual` is the stamp the content has now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub matches: bool,
    pub actual: Stamp,
}

/// Re-hash `content` under the expected stamp's scheme and compare.
pub fn verify(content: &[u8], expected: &Stamp) -> Result<Verdict, CanonError> {
    let actual = hash(content, expected.scheme)?;
    Ok(Verdict {
        matches: actual.digest == expected.digest,
        actual,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &[u8]) -> Vec<u8> {
        canonicalise(s, Scheme::C1).unwrap()
    }

    #[test]
    fn line_endings() {
        assert_eq!(c(b"a\r\nb\rc\n"), b"a\nb\nc\n");
        assert_eq!(c(b"a\r\r\nb"), b"a\n\nb\n");
        assert_eq!(c(b"a\n\r"), b"a\n");
    }

    #[test]
    fn whitespace_and_trailing_lines() {
        assert_eq!(c(b"a \t\n\t b\t\n\n \n"), b"a\n\t b\n");
        assert_eq!(c(b"\n\na\n\n\nb"), b"\n\na\n\n\nb\n");
        assert_eq!(c(b""), b"");
        assert_eq!(c(b" \r\n\t\n"), b"");
        assert_eq!(c("a\u{a0}".as_bytes()), "a\u{a0}\n".as_bytes());
    }

    #[test]
    fn leading_boms() {
        assert_eq!(c(b"\xEF\xBB\xBFa"), b"a\n");
        assert_eq!(c(b"\xEF\xBB\xBF\xEF\xBB\xBFa"), b"a\n");
        assert_eq!(c(b"a\xEF\xBB\xBF"), b"a\xEF\xBB\xBF\n");
    }

    #[test]
    fn idempotent() {
        for s in [
            &b"x \r\n\r\ny\t"[..],
            b"",
            b"\n",
            b"q",
            b"\xEF\xBB\xBF \n",
            b"\xEF\xBB\xBF\xEF\xBB\xBFz",
        ] {
            let once = c(s);
            assert_eq!(c(&once), once);
        }
    }

    #[test]
    fn bad_utf8() {
        assert_eq!(
            canonicalise(b"ab\xFFc", Scheme::C1),
            Err(CanonError::NotUtf8 { offset: 2 })
        );
        assert_eq!(canonicalise(b"ab\xFF", Scheme::Raw).unwrap(), b"ab\xFF");
    }
}
