use std::fs::File;
use std::io::{BufReader, Read};
use std::slice;

/// Pure-Rust SHA-256 implementation (zero external crate dependencies so offline builds always succeed).
struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buffer: [u8; 64],
    buffer_len: usize,
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            bit_len: 0,
            buffer: [0u8; 64],
            buffer_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64) * 8);
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            self.compress(block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.bit_len;
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 56 {
            for b in &mut self.buffer[self.buffer_len..] {
                *b = 0;
            }
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
        }
        for b in &mut self.buffer[self.buffer_len..56] {
            *b = 0;
        }
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Returns ABI version (1) so managed callers can verify syno_core.dll loaded properly.
#[no_mangle]
pub extern "C" fn syno_core_version() -> u32 {
    1
}

/// Computes SHA-256 of an in-memory buffer into a 32-byte output buffer.
/// Returns 0 on success, -1 on invalid pointers.
#[no_mangle]
pub unsafe extern "C" fn syno_sha256_bytes(
    data: *const u8,
    len: usize,
    out_hash32: *mut u8,
) -> i32 {
    if out_hash32.is_null() || (len > 0 && data.is_null()) {
        return -1;
    }
    let input = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let out = unsafe { slice::from_raw_parts_mut(out_hash32, 32) };
    out.copy_from_slice(&digest);
    0
}

/// Streams a UTF-8 file path in 256 KiB chunks and writes its 32-byte SHA-256 digest.
/// Returns 0 on success, -1 on invalid args, -2 on I/O error.
#[no_mangle]
pub unsafe extern "C" fn syno_sha256_file(
    path_utf8: *const u8,
    path_len: usize,
    out_hash32: *mut u8,
) -> i32 {
    if path_utf8.is_null() || path_len == 0 || out_hash32.is_null() {
        return -1;
    }
    let path_bytes = unsafe { slice::from_raw_parts(path_utf8, path_len) };
    let Ok(path_str) = std::str::from_utf8(path_bytes) else {
        return -1;
    };
    let Ok(file) = File::open(path_str) else {
        return -2;
    };
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return -2,
        }
    }
    let digest = hasher.finalize();
    let out = unsafe { slice::from_raw_parts_mut(out_hash32, 32) };
    out.copy_from_slice(&digest);
    0
}

/// Builds a 102-byte Wake-on-LAN Magic Packet from a 6-byte MAC address.
/// Returns 102 on success, -1 on invalid pointers.
#[no_mangle]
pub unsafe extern "C" fn syno_wol_packet(mac6: *const u8, out_packet102: *mut u8) -> i32 {
    if mac6.is_null() || out_packet102.is_null() {
        return -1;
    }
    let mac = unsafe { slice::from_raw_parts(mac6, 6) };
    let out = unsafe { slice::from_raw_parts_mut(out_packet102, 102) };
    for b in &mut out[..6] {
        *b = 0xFF;
    }
    for i in 0..16 {
        let off = 6 + i * 6;
        out[off..off + 6].copy_from_slice(mac);
    }
    102
}

/// Scans an H.264 Annex-B byte buffer for NAL unit start codes (0x000001 or 0x00000001)
/// and classifies whether the buffer contains an IDR keyframe (type 5) or SPS/PPS (7/8).
/// Returns bitmask: bit 0 = has_idr, bit 1 = has_sps_pps, or -1 on error.
/// Writes total NAL count to `out_nal_count` if non-null.
#[no_mangle]
pub unsafe extern "C" fn syno_nal_scan(
    data: *const u8,
    len: usize,
    out_nal_count: *mut u32,
) -> i32 {
    if len > 0 && data.is_null() {
        return -1;
    }
    let buf = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    let mut i = 0usize;
    let mut count = 0u32;
    let mut flags = 0i32;

    while i + 3 < buf.len() {
        if buf[i] == 0 && buf[i + 1] == 0 {
            let nal_header_idx = if buf[i + 2] == 1 {
                Some(i + 3)
            } else if i + 4 < buf.len() && buf[i + 2] == 0 && buf[i + 3] == 1 {
                Some(i + 4)
            } else {
                None
            };
            if let Some(hdr_idx) = nal_header_idx {
                if hdr_idx < buf.len() {
                    count += 1;
                    let nal_type = buf[hdr_idx] & 0x1F;
                    if nal_type == 5 {
                        flags |= 1;
                    } else if nal_type == 7 || nal_type == 8 {
                        flags |= 2;
                    }
                    i = hdr_idx + 1;
                    continue;
                }
            }
        }
        i += 1;
    }

    if !out_nal_count.is_null() {
        unsafe { *out_nal_count = count };
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_standard_vector() {
        let mut out = [0u8; 32];
        let input = b"abc";
        let rc = unsafe { syno_sha256_bytes(input.as_ptr(), input.len(), out.as_mut_ptr()) };
        assert_eq!(rc, 0);
        let hex: String = out.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn wol_packet_builds_102_bytes() {
        let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut pkt = [0u8; 102];
        let rc = unsafe { syno_wol_packet(mac.as_ptr(), pkt.as_mut_ptr()) };
        assert_eq!(rc, 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
        }
    }

    #[test]
    fn nal_scan_detects_sps_and_idr() {
        let stream = [
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, // SPS (type 7)
            0x00, 0x00, 0x01, 0x65, 0x88, 0x84, // IDR (type 5)
        ];
        let mut count = 0u32;
        let flags = unsafe { syno_nal_scan(stream.as_ptr(), stream.len(), &mut count) };
        assert_eq!(count, 2);
        assert_eq!(flags, 3);
    }
}
