//! ContentFrame (LIP 240, messaging/application/contentframe) carried as the
//! content of a chat message.
//!
//! ```text
//! message ContentFrame { uint32 domain_id = 1; uint32 tag = 2; bytes payload = 3; }
//! ```
//!
//! A frame travels in the same encrypted conversation as text, so only the
//! conversation's members can read it. Plain text stays raw UTF-8 on the wire,
//! as before, so text interoperates with any chat client. A frame is told
//! apart by decoding strictly: it must start with field 1 (byte 0x08), carry
//! the three fields in order with non-zero domain and tag, and its payload
//! must end exactly at the end of the message. Text that is valid UTF-8 and
//! starts with a backspace character followed by that exact structure does
//! not come out of a chat UI.

/// Largest payload send_frame accepts. A frame rides in one chat message, and
/// delivery refuses messages much larger than this.
pub(crate) const MAX_PAYLOAD: usize = 96 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ContentFrame {
    pub domain_id: u32,
    pub tag: u32,
    pub payload: Vec<u8>,
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    for shift in (0..64).step_by(7) {
        let b = *buf.get(*pos)?;
        *pos += 1;
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

pub(crate) fn encode(f: &ContentFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(f.payload.len() + 16);
    out.push(0x08);
    put_varint(&mut out, u64::from(f.domain_id));
    out.push(0x10);
    put_varint(&mut out, u64::from(f.tag));
    out.push(0x1a);
    put_varint(&mut out, f.payload.len() as u64);
    out.extend_from_slice(&f.payload);
    out
}

/// The frame `buf` holds, or None when it is not one (then it is text).
pub(crate) fn decode(buf: &[u8]) -> Option<ContentFrame> {
    let mut pos = 0;
    if *buf.first()? != 0x08 {
        return None;
    }
    pos += 1;
    let domain_id = u32::try_from(get_varint(buf, &mut pos)?).ok()?;
    if *buf.get(pos)? != 0x10 {
        return None;
    }
    pos += 1;
    let tag = u32::try_from(get_varint(buf, &mut pos)?).ok()?;
    if *buf.get(pos)? != 0x1a {
        return None;
    }
    pos += 1;
    let len = usize::try_from(get_varint(buf, &mut pos)?).ok()?;
    if domain_id == 0 || tag == 0 || buf.len() - pos != len {
        return None;
    }
    Some(ContentFrame { domain_id, tag, payload: buf[pos..].to_vec() })
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn b64_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        s.push(B64[(n >> 18) as usize & 63] as char);
        s.push(B64[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    s
}

pub(crate) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for c in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, b) in c.iter().enumerate() {
            n |= val(*b)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if c.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if c.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for len in [0usize, 1, 127, 128, 300, 70_000] {
            let f = ContentFrame { domain_id: 4242, tag: 1, payload: vec![0xab; len] };
            assert_eq!(decode(&encode(&f)), Some(f));
        }
    }

    #[test]
    fn text_is_not_a_frame() {
        for t in ["hello", "", "\u{8}", "Shared document “x”: chat-doc:abc"] {
            assert_eq!(decode(t.as_bytes()), None);
        }
        // Trailing bytes after the payload: not a frame.
        let mut b = encode(&ContentFrame { domain_id: 1, tag: 1, payload: vec![1] });
        b.push(0);
        assert_eq!(decode(&b), None);
        // Zero domain or tag: not a frame.
        assert_eq!(decode(&[0x08, 0, 0x10, 1, 0x1a, 0]), None);
    }

    #[test]
    fn base64() {
        for len in 0..10 {
            let d: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(b64_decode(&b64_encode(&d)).unwrap(), d);
        }
        assert_eq!(b64_encode(b"Man"), "TWFu");
        assert_eq!(b64_decode("TWE="), Some(b"Ma".to_vec()));
        assert_eq!(b64_decode("!!!!"), None);
    }
}
