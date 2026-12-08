//! Software AES-GCM (TLS-DESK §11): a hand-rolled, dependency-free
//! AES block cipher (encrypt direction only — all GCM ever uses)
//! plus GHASH and the GCM AEAD construction.
//!
//! Why this exists: the KAT field run (TLS-DESK §10) proved that
//! ring's AES hardware path computes garbage inside iSH — both
//! AES-GCM seals wrong from the first byte, every other primitive
//! correct. This implementation uses only basic integer ops, the
//! class of computation iSH provably gets right (SHA-256/384,
//! HMAC, ECDH, ECDSA, PRF, RSA all passed). The real lockdownd
//! offers only AES suites, so AES has to work — in software.

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

pub struct AesKey {
    expanded: [u8; 240], // up to 15 round keys * 16 bytes (AES-256)
    rounds: usize,
}

impl AesKey {
    pub fn new(key: &[u8]) -> AesKey {
        let nk = key.len() / 4;
        assert!(nk == 4 || nk == 8, "AES-128 or AES-256 key");
        let rounds = nk + 6;
        let total_words = 4 * (rounds + 1);
        let mut w = [0u8; 240];
        w[..key.len()].copy_from_slice(key);
        for i in nk..total_words {
            let mut t = [
                w[4 * (i - 1)],
                w[4 * (i - 1) + 1],
                w[4 * (i - 1) + 2],
                w[4 * (i - 1) + 3],
            ];
            if i % nk == 0 {
                t = [
                    SBOX[t[1] as usize] ^ RCON[i / nk - 1],
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                    SBOX[t[0] as usize],
                ];
            } else if nk == 8 && i % nk == 4 {
                t = [
                    SBOX[t[0] as usize],
                    SBOX[t[1] as usize],
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                ];
            }
            for j in 0..4 {
                w[4 * i + j] = w[4 * (i - nk) + j] ^ t[j];
            }
        }
        AesKey { expanded: w, rounds }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut s = *block;
        add_round_key(&mut s, &self.expanded[0..16]);
        for round in 1..self.rounds {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, &self.expanded[16 * round..16 * round + 16]);
        }
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, &self.expanded[16 * self.rounds..16 * self.rounds + 16]);
        *block = s;
    }
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

// State layout is the AES column-major flat layout: byte (r + 4c)
// is row r, column c. Row r shifts left by r columns.
fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for r in 0..4 {
        for c in 0..4 {
            s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
        }
    }
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (if x & 0x80 != 0 { 0x1b } else { 0x00 })
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = 4 * c;
        let (a, b, cc, d) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = xtime(a) ^ (xtime(b) ^ b) ^ cc ^ d;
        s[i + 1] = a ^ xtime(b) ^ (xtime(cc) ^ cc) ^ d;
        s[i + 2] = a ^ b ^ xtime(cc) ^ (xtime(d) ^ d);
        s[i + 3] = (xtime(a) ^ a) ^ b ^ cc ^ xtime(d);
    }
}

// GF(2^128) multiplication, GCM's bit-reflected convention
// (SP 800-38D): scan the bits of x MSB-first, conditionally XOR
// the shifting v; reduce with R = 11100001 || 0^120.
fn gf_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        if (x[i / 8] >> (7 - (i % 8))) & 1 == 1 {
            for j in 0..16 {
                z[j] ^= v[j];
            }
        }
        let lsb = v[15] & 1;
        for j in (1..16).rev() {
            v[j] = (v[j] >> 1) | (v[j - 1] << 7);
        }
        v[0] >>= 1;
        if lsb == 1 {
            v[0] ^= 0xe1;
        }
    }
    z
}

fn ghash(h: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut absorb = |y: &mut [u8; 16], data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            for j in 0..16 {
                y[j] ^= block[j];
            }
            *y = gf_mul(y, h);
        }
    };
    absorb(&mut y, aad);
    absorb(&mut y, ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    for j in 0..16 {
        y[j] ^= lens[j];
    }
    gf_mul(&y, h)
}

fn ctr_crypt(key: &AesKey, j0: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter = *j0;
    for chunk in data.chunks(16) {
        // inc32: increment the rightmost 32 bits modulo 2^32.
        let n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
        let n = n.wrapping_add(1);
        counter[12..16].copy_from_slice(&n.to_be_bytes());
        let mut ks = counter;
        key.encrypt_block(&mut ks);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// GCM seal: returns ciphertext || 16-byte tag.
pub fn seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let k = AesKey::new(key);
    let mut h = [0u8; 16];
    k.encrypt_block(&mut h);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let ct = ctr_crypt(&k, &j0, plaintext);
    let s = ghash(&h, aad, &ct);
    let mut ej0 = j0;
    k.encrypt_block(&mut ej0);
    let mut out = ct;
    for j in 0..16 {
        out.push(s[j] ^ ej0[j]);
    }
    out
}

/// GCM open: verifies the tag, returns the plaintext.
pub fn open(key: &[u8], nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
    if ct_and_tag.len() < 16 {
        return None;
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let k = AesKey::new(key);
    let mut h = [0u8; 16];
    k.encrypt_block(&mut h);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s = ghash(&h, aad, ct);
    let mut ej0 = j0;
    k.encrypt_block(&mut ej0);
    let mut diff = 0u8;
    for j in 0..16 {
        diff |= tag[j] ^ (s[j] ^ ej0[j]);
    }
    if diff != 0 {
        return None;
    }
    Some(ctr_crypt(&k, &j0, ct))
}
