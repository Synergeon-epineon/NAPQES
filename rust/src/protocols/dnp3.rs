//! DNP3 data-link framing (IEEE 1815) for the LegacyShield gateway.
//!
//! ```text
//! Link header (10 bytes):
//!   [0..2]  start bytes  : 0x05 0x64
//!   [2]     LENGTH       : u8, count of CONTROL + DEST + SRC + user-data
//!                          octets (5..=255). Block CRCs are NOT counted.
//!   [3]     CONTROL      : u8
//!   [4..6]  DESTINATION  : u16 little-endian
//!   [6..8]  SOURCE       : u16 little-endian (used as device_id)
//!   [8..10] header CRC   : CRC-16/DNP over bytes [2..8], little-endian
//! User data (LENGTH - 5 octets):
//!   blocks of up to 16 octets, each followed by its own 2-byte CRC.
//! ```
//!
//! Total frame length = `10 + d + 2 * ceil(d / 16)` with `d = LENGTH - 5`.
//!
//! # What the gateway seals
//!
//! [`strip`] verifies every CRC and returns the frame without its start bytes,
//! LENGTH and CRCs: `CONTROL(1) || DEST(2) || SRC(2) || user_data`. The CRCs
//! are redundant once the frame is covered by the NAPQES tag, and dropping them
//! keeps the sealed payload in the smallest possible padding bucket.
//! [`rebuild`] recomputes LENGTH and all CRCs on the far side, so the outstation
//! or master receives a bit-exact, standards-conformant frame.

pub const DNP3_START_BYTES: [u8; 2] = [0x05, 0x64];
pub const DLL_HEADER_SIZE: usize = 10;
/// Minimum LENGTH value (CONTROL + DEST + SRC, no user data).
pub const MIN_LENGTH: u8 = 5;
/// Bytes of the sealed form that precede the user data: CONTROL, DEST, SRC.
pub const SEALED_HEADER_SIZE: usize = 5;
/// Largest possible frame: LENGTH = 255 gives 250 user-data octets in 16 blocks.
pub const MAX_FRAME_SIZE: usize = DLL_HEADER_SIZE + 250 + 2 * 16;
const BLOCK: usize = 16;

// DNP3 CRC-16: reflected polynomial 0xA6BC (0x3D65 normal form), final XOR.
const CRC_TABLE: [u16; 256] = precompute_crc_table();

const fn precompute_crc_table() -> [u16; 256] {
    let poly: u16 = 0xA6BC;
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u16;
        let mut j = 0;
        while j < 8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Compute DNP3 CRC-16 over `data`.
pub fn crc16_dnp(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &b in data {
        let idx = ((crc ^ b as u16) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC_TABLE[idx];
    }
    !crc
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnpHeader {
    pub length:      u8,
    pub control:     u8,
    pub destination: u16,
    pub source:      u16,
}

#[derive(Debug)]
pub enum DnpError {
    TooShort { have: usize, need: usize },
    BadStartBytes([u8; 2]),
    BadLength(u8),
    HeaderCrcMismatch { expected: u16, got: u16 },
    BlockCrcMismatch { block: usize },
    SealedTooShort(usize),
    UserDataTooLong(usize),
}

impl std::fmt::Display for DnpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnpError::TooShort { have, need } =>
                write!(f, "DNP3 frame too short: have {} need {}", have, need),
            DnpError::BadStartBytes(b) =>
                write!(f, "DNP3 bad start bytes: {:02x}{:02x}", b[0], b[1]),
            DnpError::BadLength(l) =>
                write!(f, "DNP3 LENGTH {} below minimum {}", l, MIN_LENGTH),
            DnpError::HeaderCrcMismatch { expected, got } =>
                write!(f, "DNP3 header CRC mismatch: expected 0x{:04x} got 0x{:04x}", expected, got),
            DnpError::BlockCrcMismatch { block } =>
                write!(f, "DNP3 user-data block {} CRC mismatch", block),
            DnpError::SealedTooShort(n) =>
                write!(f, "DNP3 sealed form too short: {} bytes", n),
            DnpError::UserDataTooLong(n) =>
                write!(f, "DNP3 user data too long: {} bytes (max 250)", n),
        }
    }
}

/// Total on-the-wire frame length for a given LENGTH field value.
///
/// Returns `None` if `length < 5`.
pub fn total_frame_len(length: u8) -> Option<usize> {
    if length < MIN_LENGTH {
        return None;
    }
    let d = (length - MIN_LENGTH) as usize;
    Some(DLL_HEADER_SIZE + d + 2 * d.div_ceil(BLOCK))
}

/// Parse and verify the 10-byte link header.
pub fn parse_header(buf: &[u8]) -> Result<DnpHeader, DnpError> {
    if buf.len() < DLL_HEADER_SIZE {
        return Err(DnpError::TooShort { have: buf.len(), need: DLL_HEADER_SIZE });
    }
    if buf[0..2] != DNP3_START_BYTES {
        return Err(DnpError::BadStartBytes([buf[0], buf[1]]));
    }
    let length = buf[2];
    if length < MIN_LENGTH {
        return Err(DnpError::BadLength(length));
    }
    let expected = crc16_dnp(&buf[2..8]);
    let got = u16::from_le_bytes([buf[8], buf[9]]);
    if expected != got {
        return Err(DnpError::HeaderCrcMismatch { expected, got });
    }
    Ok(DnpHeader {
        length,
        control:     buf[3],
        destination: u16::from_le_bytes([buf[4], buf[5]]),
        source:      u16::from_le_bytes([buf[6], buf[7]]),
    })
}

/// Verify every CRC of a complete frame and return its header and the sealed
/// form `CONTROL || DEST(LE) || SRC(LE) || user_data` (CRCs removed).
pub fn strip(frame: &[u8]) -> Result<(DnpHeader, Vec<u8>), DnpError> {
    let hdr = parse_header(frame)?;
    let need = total_frame_len(hdr.length).ok_or(DnpError::BadLength(hdr.length))?;
    if frame.len() < need {
        return Err(DnpError::TooShort { have: frame.len(), need });
    }
    let d = (hdr.length - MIN_LENGTH) as usize;
    let mut sealed = Vec::with_capacity(SEALED_HEADER_SIZE + d);
    sealed.extend_from_slice(&frame[3..8]);
    let mut pos = DLL_HEADER_SIZE;
    let mut left = d;
    let mut block = 0;
    while left > 0 {
        let n = left.min(BLOCK);
        let data = &frame[pos..pos + n];
        let crc = u16::from_le_bytes([frame[pos + n], frame[pos + n + 1]]);
        if crc16_dnp(data) != crc {
            return Err(DnpError::BlockCrcMismatch { block });
        }
        sealed.extend_from_slice(data);
        pos += n + 2;
        left -= n;
        block += 1;
    }
    Ok((hdr, sealed))
}

/// Rebuild a complete frame, with LENGTH and every CRC recomputed, from the
/// sealed form produced by [`strip`].
pub fn rebuild(sealed: &[u8]) -> Result<Vec<u8>, DnpError> {
    if sealed.len() < SEALED_HEADER_SIZE {
        return Err(DnpError::SealedTooShort(sealed.len()));
    }
    let user = &sealed[SEALED_HEADER_SIZE..];
    if user.len() > 250 {
        return Err(DnpError::UserDataTooLong(user.len()));
    }
    let length = (MIN_LENGTH as usize + user.len()) as u8;
    let mut out = Vec::with_capacity(total_frame_len(length).unwrap_or(0));
    out.extend_from_slice(&DNP3_START_BYTES);
    out.push(length);
    out.extend_from_slice(&sealed[..SEALED_HEADER_SIZE]);
    let crc = crc16_dnp(&out[2..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    for chunk in user.chunks(BLOCK) {
        out.extend_from_slice(chunk);
        out.extend_from_slice(&crc16_dnp(chunk).to_le_bytes());
    }
    Ok(out)
}

/// Source address of a sealed form (used as the device id).
pub fn sealed_source(sealed: &[u8]) -> Option<u16> {
    (sealed.len() >= SEALED_HEADER_SIZE).then(|| u16::from_le_bytes([sealed[3], sealed[4]]))
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(control: u8, dst: u16, src: u16, user: &[u8]) -> Vec<u8> {
        let mut sealed = vec![control];
        sealed.extend_from_slice(&dst.to_le_bytes());
        sealed.extend_from_slice(&src.to_le_bytes());
        sealed.extend_from_slice(user);
        rebuild(&sealed).unwrap()
    }

    #[test]
    fn frame_length_formula() {
        assert_eq!(total_frame_len(5), Some(10));       // link-layer only
        assert_eq!(total_frame_len(6), Some(13));       // 1 data octet + CRC
        assert_eq!(total_frame_len(21), Some(28));      // exactly one full block
        assert_eq!(total_frame_len(22), Some(31));      // spills into a 2nd block
        assert_eq!(total_frame_len(255), Some(MAX_FRAME_SIZE));
        assert_eq!(total_frame_len(4), None);
    }

    #[test]
    fn strip_rebuild_roundtrip_multi_block() {
        let user: Vec<u8> = (0..40).collect(); // 3 blocks: 16 + 16 + 8
        let f = frame(0xC4, 0x0001, 0x0003, &user);
        assert_eq!(f.len(), total_frame_len(f[2]).unwrap());
        let (hdr, sealed) = strip(&f).unwrap();
        assert_eq!(hdr.source, 3);
        assert_eq!(hdr.destination, 1);
        assert_eq!(sealed.len(), SEALED_HEADER_SIZE + 40);
        assert_eq!(sealed_source(&sealed), Some(3));
        assert_eq!(rebuild(&sealed).unwrap(), f);
    }

    #[test]
    fn link_only_frame_roundtrip() {
        let f = frame(0x49, 10, 1024, &[]);
        assert_eq!(f.len(), 10);
        let (_, sealed) = strip(&f).unwrap();
        assert_eq!(rebuild(&sealed).unwrap(), f);
    }

    #[test]
    fn bad_start_bytes_rejected() {
        let mut bad = frame(0xC4, 1, 2, b"\x00\x00");
        bad[0] = 0xFF;
        assert!(matches!(strip(&bad), Err(DnpError::BadStartBytes(_))));
    }

    #[test]
    fn header_crc_mismatch_rejected() {
        let mut bad = frame(0xC4, 1, 2, b"\x00\x00");
        bad[4] ^= 0x01;
        assert!(matches!(strip(&bad), Err(DnpError::HeaderCrcMismatch { .. })));
    }

    #[test]
    fn block_crc_mismatch_rejected() {
        let mut bad = frame(0xC4, 1, 2, &[7u8; 20]);
        bad[DLL_HEADER_SIZE + 18 + 1] ^= 0x01; // second block data (after 16 data + 2 CRC)
        assert!(matches!(strip(&bad), Err(DnpError::BlockCrcMismatch { block: 1 })));
    }

    #[test]
    fn truncated_frame_rejected() {
        let f = frame(0xC4, 1, 2, &[1u8; 20]);
        assert!(matches!(strip(&f[..f.len() - 1]), Err(DnpError::TooShort { .. })));
    }

    #[test]
    fn crc16_dnp_reference_vector() {
        // Catalogued CRC-16/DNP check value: CRC("123456789") = 0xEA82.
        assert_eq!(crc16_dnp(b"123456789"), 0xEA82);
    }
}
