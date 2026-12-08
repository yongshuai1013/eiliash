//! `eiliash kat`: crypto known-answer self-test (v0.1.9, TLS-DESK §9).
//!
//! Why: against the cross-shell mock, every TLS form died with the
//! server answering bad_record_mac, while the same binary passes the
//! same mock under qemu on a desktop kernel. The suspicion is that a
//! crypto primitive computes differently inside iSH's emulation. Each
//! test below feeds one primitive fixed inputs and compares against a
//! fixed expected output produced by OpenSSL / published vectors, so a
//! field run names the guilty primitive (or clears computation as a
//! whole). No network, no pairing file, no arguments.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::digest::{digest, SHA256, SHA384};
use ring::{agreement, hmac};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("const hex"))
        .collect()
}

struct Score {
    passed: usize,
    total: usize,
}

impl Score {
    fn check(&mut self, name: &str, got: &[u8], want_hex: &str) {
        self.total += 1;
        if hex(got) == want_hex {
            self.passed += 1;
            println!("[kat] {name}: PASS");
        } else {
            println!("[kat] {name}: FAIL");
            println!("[kat]   got  {}", hex(got));
            println!("[kat]   want {want_hex}");
        }
    }
    fn fail(&mut self, name: &str, why: &str) {
        self.total += 1;
        println!("[kat] {name}: FAIL ({why})");
    }
}

fn test_hashes(s: &mut Score) {
    s.check("sha256('abc')", digest(&SHA256, b"abc").as_ref(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    s.check("sha384('abc')", digest(&SHA384, b"abc").as_ref(),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[0x0b; 20]);
    s.check("hmac-sha256 rfc4231#1", hmac::sign(&key, b"Hi There").as_ref(),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
}

fn test_aead(s: &mut Score) {
    for (name, alg, key_bytes, want) in [
        ("aes-128-gcm seal", &AES_128_GCM, vec![0u8; 16],
         "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"),
        ("aes-256-gcm seal", &AES_256_GCM, vec![0u8; 32],
         "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"),
    ] {
        let key = LessSafeKey::new(UnboundKey::new(alg, &key_bytes).expect("key"));
        let mut buf = vec![0u8; 16];
        match key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut buf,
        ) {
            Ok(()) => s.check(name, &buf, want),
            Err(_) => s.fail(name, "seal errored"),
        }
    }
}

fn test_chacha(s: &mut Score) {
    // v0.1.10 (TLS-DESK §10): the escape-route primitive. Fixed key
    // 00..1f, fixed nonce, 16 zero bytes in, no AAD; expected
    // output produced by OpenSSL (Node crypto) on the build host.
    let key_bytes: Vec<u8> = (0u8..32).collect();
    let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).expect("key"));
    let mut buf = vec![0u8; 16];
    let nonce: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    match key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf) {
        Ok(()) => s.check("chacha20-poly1305 seal", &buf,
            "224f51f3401bd9e12fde276fb8631dedc61852382607ad650a0d29727db32f22"),
        Err(_) => s.fail("chacha20-poly1305 seal", "seal errored"),
    }
}

fn test_swgcm(s: &mut Score) {
    // v0.1.12 (TLS-DESK §11): the hand-rolled software AES-GCM.
    // The two zero vectors are the same fixed inputs (and hence
    // the same expected outputs) as the ring AEAD items above;
    // the third carries AAD and a 64-byte input (expected output
    // produced by OpenSSL on the build host) and round-trips
    // through open().
    let out = crate::swgcm::seal(&[0u8; 16], &[0u8; 12], &[], &[0u8; 16]);
    s.check("sw aes-128-gcm seal", &out,
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf");
    let out = crate::swgcm::seal(&[0u8; 32], &[0u8; 12], &[], &[0u8; 16]);
    s.check("sw aes-256-gcm seal", &out,
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
    let key: Vec<u8> = (0u8..32).collect();
    let mut nonce = [0u8; 12];
    nonce[7] = 0x4a;
    let pt: Vec<u8> = (0u8..64).collect();
    let sealed = crate::swgcm::seal(&key, &nonce, b"eiliash-aad", &pt);
    s.check("sw aes-256-gcm seal (aad)", &sealed,
        "7599d032887a5d295bb9341c32b685e2803cc62a585ac0b74c173890d69eb104a60c85b1b97a6dedad94523f614890956d7e7c8f5d68677ad2cd7f7697ea2e0c33834583440165e90d880842d0d63cf1");
    let want_pt: String = (0u8..64).map(|i| format!("{i:02x}")).collect();
    match crate::swgcm::open(&key, &nonce, b"eiliash-aad", &sealed) {
        Some(back) => s.check("sw aes-256-gcm open (aad)", &back, &want_pt),
        None => s.fail("sw aes-256-gcm open (aad)", "tag rejected"),
    }
}

fn test_tls13_rfc8448(s: &mut Score) {
    // v0.3.5: the TLS 1.3 cell (RFC 8448 §3, client Finished).
    // client_handshake_traffic_secret -> traffic key/iv via
    // HKDF-Expand-Label driven through diag's SW_HKDF_SHA256 —
    // the HkdfUsingHmac over ring HMAC that backs the tls-k
    // suites — then a swgcm seal of Finished||0x16 under the
    // record-header AAD, sequence 0 (nonce = iv). Expected key,
    // iv and record are the RFC's printed values; the
    // transcription was cross-checked against Node/OpenSSL on
    // the build host before it landed here.
    use rustls::crypto::tls13::{Hkdf, OkmBlock};
    let name = "tls13 rfc8448 aes-128-gcm record";
    let secret = unhex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");
    let expander = crate::diag::SW_HKDF_SHA256.expander_for_okm(&OkmBlock::new(&secret));
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    if crate::diag::hkdf_expand_label(expander.as_ref(), b"key", b"", &mut key).is_err() {
        return s.fail(name, "hkdf expand \"key\" errored");
    }
    if crate::diag::hkdf_expand_label(expander.as_ref(), b"iv", b"", &mut iv).is_err() {
        return s.fail(name, "hkdf expand \"iv\" errored");
    }
    println!("[kat]   tls13 rfc8448 derived key {}", hex(&key));
    println!("[kat]   tls13 rfc8448 derived iv  {}", hex(&iv));
    if hex(&key) != "dbfaa693d1762c5b666af5d950258d01" {
        return s.fail(name, "derived key mismatch (HKDF wiring)");
    }
    if hex(&iv) != "5bd3c71b836e0b76bb73265f" {
        return s.fail(name, "derived iv mismatch (HKDF wiring)");
    }
    let mut pt = unhex("14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");
    pt.push(0x16); // TLSInnerPlaintext content type: handshake
    let aad: [u8; 5] = [0x17, 0x03, 0x03, 0x00, 0x35];
    let sealed = crate::swgcm::seal(&key, &iv, &aad, &pt);
    let mut record = aad.to_vec();
    record.extend_from_slice(&sealed);
    s.check(name, &record,
        "170303003575ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc44d87f38f80338ac98fc46deb384bd1caeacab6867d726c40546");
}

const P256_PEER_PUB: &str = "049c1d937d8b7d06acc64fd6804726f072a622da9d67947ee8551d33bcec50d85d1c891803b33210c1aab63f8e46027809530861c3dbf230b122440e268d0bdbce";
const ECDSA_SIG: &str = "8b9ddc6f9494f6bb45ff6996eab9e58e12c92e8794672a63fa8c7c0a313f0c5a38912f6d7c70576eb9b5ce517dcd74002880dbb0288b2247b5f0980219e292b9";
const ECDSA_MSG: &[u8] = b"eiliash kat ecdsa vector v1";

// ring 0.17 exposes no fixed-scalar ECDH, so the EC cell is covered by
// (a) a two-party ephemeral consistency check (both directions must
// derive the identical secret) and (b) a deterministic ECDSA verify
// against an OpenSSL-produced signature, which exercises the same
// P-256 field arithmetic.
fn test_ecdh(s: &mut Score) {
    use ring::rand::SystemRandom;
    let rng = SystemRandom::new();
    let gen = |rng: &SystemRandom| agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, rng);
    let (a, b) = match (gen(&rng), gen(&rng)) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return s.fail("ecdh-p256 consistency", "keygen errored"),
    };
    let (a_pub, b_pub) = match (a.compute_public_key(), b.compute_public_key()) {
        (Ok(x), Ok(y)) => (x, y),
        _ => return s.fail("ecdh-p256 consistency", "compute_public_key errored"),
    };
    let peer_b = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, b_pub.as_ref());
    let peer_a = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, a_pub.as_ref());
    let s1 = agreement::agree_ephemeral(a, &peer_b, |x| x.to_vec());
    let s2 = agreement::agree_ephemeral(b, &peer_a, |x| x.to_vec());
    match (s1, s2) {
        (Ok(x), Ok(y)) if x == y && x.len() == 32 => {
            s.total += 1;
            s.passed += 1;
            println!("[kat] ecdh-p256 consistency: PASS");
        }
        (Ok(x), Ok(y)) => s.fail("ecdh-p256 consistency",
            &format!("sides disagree: {} vs {}", hex(&x), hex(&y))),
        _ => s.fail("ecdh-p256 consistency", "agree errored"),
    }
}

fn test_ecdsa(s: &mut Score) {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, unhex(P256_PEER_PUB));
    match key.verify(ECDSA_MSG, &unhex(ECDSA_SIG)) {
        Ok(()) => {
            s.total += 1;
            s.passed += 1;
            println!("[kat] ecdsa-p256 verify: PASS");
        }
        Err(_) => s.fail("ecdsa-p256 verify", "valid OpenSSL signature rejected"),
    }
}

// TLS 1.2 PRF with SHA-384 (the 0xc030 cipher's PRF), P_hash expanded
// exactly as rustls' tls12 module does it, fixed inputs.
fn test_prf(s: &mut Score) {
    let secret: Vec<u8> = (0u8..48).collect();
    let mut seed = b"master secret".to_vec();
    seed.extend(0u8..32);
    seed.extend(32u8..64);
    let h = |key: &[u8], msg: &[u8]| {
        let k = hmac::Key::new(hmac::HMAC_SHA384, key);
        hmac::sign(&k, msg).as_ref().to_vec()
    };
    let mut out: Vec<u8> = Vec::new();
    let mut a = h(&secret, &seed);
    while out.len() < 48 {
        let mut input = a.clone();
        input.extend_from_slice(&seed);
        out.extend_from_slice(&h(&secret, &input));
        a = h(&secret, &a);
    }
    out.truncate(48);
    s.check("tls12-prf-sha384", &out,
        "c3e5ef7d93496e7ae5d17c26eec119de636b637b6bfc8634c61f384921e594ed89a57cff6f23beccc8af5d02d2e8ea2a");
}

const RSA_DER_HEX: &str = concat!(
    "308204bd020100300d06092a864886f70d0101010500048204a7308204a30201000282010100b4a90ecb2563ce97bc95",
    "e79caf000f3f2a1febbc242fa280e764abe8fb4d9b36b31e39e7a30e7099aef45b794c6fda6dc30fa3f5c48aff8f7d77",
    "883cd63c1a8c46d3873a5324d831d038082b6f109dbeffd925fe8ac4407f19236d083b362c9db2e9c849ba375d423ff7",
    "a261d9b39fefe924e3e8385fe23d4dcad3de85ebfec69a34ede332668771d591c2dca7566b493585ee38713633ef1b50",
    "7dae52ee4bd54536917dfffad317bb0f561da8d1e3aea0ae301736b7fb0e7815437a859a7b795403bd81fe9b854f1a20",
    "126173786fccf184a4b3561df503c323e0a4f511e0d2ff812c3c265caad5521ea3ebfe0822448aaeb603a5d6fda73af6",
    "ae3c4d59f7e902030100010282010008b2a3f8f157a50c66a2b3f835efb38c37b7ba36806a7fb12392d3f8ff525cf0ec",
    "fe3d4cf2eb80cdd15fc7e0a6e6b2b63aa02fe566fd47310e1a1967ce6badde87916b0f0a8e394f6aa62bf48560202c20",
    "2ec0f6c8910ac6e3bbb225e58de5e780c3e325f38e7351bb792d6af71b800d81a4ca49359f9e2993eb7a385a2bc2c411",
    "c6acabe55b5bfa20514bf78a6f38190abfdaac42375a41fcbddd10897f0f2951a807454316fffe69576336b9756d8c40",
    "bd1f0a5c857d71d3e7530b7bc85ab6b13a810a2fae3d61e2dc1e6b758bea02fc1eebf6b09272fdb76dcf26f6def0dbc1",
    "8b52e6be713e2bf77a7a9b7d60c976a78fe3578ec9bae2d4eae43b491a149502818100e885cb36883d387dfddea8b535",
    "5364918668a9d837bb9d3aeba354c43f7009f6109481104b04492a2469f17182767f284a95ad29d50e199fd69a940dd1",
    "163189c1a9c2ed9dddd2fddb62144b690c1612bfe1103476f285aa8e2fdaea5ca9f7b85686f4d961e24b26358a477785",
    "a0e5dd47746a01a59b07cc6a2d965debc82b4d02818100c6e6bcb91dd6afafb9f853d56d1f66842d0b2e2d28c6c183ee",
    "74cea900513c2e9c50b12c58101c1438cf55db36d5d303f333eebc7e2c9759ca9f578d17839ea8285a7c03b26de5427a",
    "ae1144a28f9948c1c83efdaea90184f1e4b39e6630f6bd336d59cd3a920e49fc45a7531077b8190bf8ba462f1b4f5229",
    "0586c3ecaa590d02818100d74c1b0f5132ae7e2a74e26d7704d257d4c6508d7d7d6066500d19cde4974f01e1f43f54e0",
    "c10525da35a673ddc2ee965609251f58c10784f2668ab40867ae52c958f0bea7afdf4f62b4fbe99f48ab9f8cbf4e0be6",
    "1f4518d9330256829a765edeef73035d18f55059bec1d1af8f7d875844386b71f58c50fff75a0578ee0cf90281804030",
    "6aab5b23d3a2e4636dbaacf2bb44e0bc80f475fa5ead532143286b3fcc2a46ac0be181b2013dcd6fac0788d4ccbab39c",
    "08e9afd67829b428643ad661d5abf309f087c8e78a5b3ff838fe6b6fe84a00afbd14656f895bfc2c908307fbb94529f9",
    "9a478f255f9324e4ddb102d980022548e9e4888349bffc191a7ad43fcd690281804e139df3961f7215d69f00a4ff4df7",
    "8ef9c18f78dbeef65fba875d284b1262f0e0f4cbd9d63f0dcd13e9c6fe8e9972bbad146510478b333d449a4b93316f59",
    "dcd0c24f51c46861ee5f8b195c394fac2f792c7d767dfe47bdd80f804d71648b1c0851cac3b594dcc56588fa62bc7965",
    "1f35a2a34b36f87f74a672c43ad9426b21",
);

const RSA_SIG_HEX: &str = concat!(
    "1ea1b5fb0e308a5770ba2c79ec36c6745772609af3c5d9725bf5e7e8b068863caffc2fcfce1fa7a3388d7db1ecabe45f",
    "f43ce717fb42e79f2b7a776f1ca5fd212c9639b52652dd8d5f7a64dd07dcb78d20136323641f9e5b61a5c67e5b77c557",
    "31b63f406b0024a8928c0d6f1972397f4a16dd306a59a711ee14e39c35ad1c8627d79bd40a6890cdbc12135edfe7e6f4",
    "804777e67c249e422b374d8e98b02b0d4af08bf39a3e5ebd162a330442f1e4b19d0b2484e233199daa97613f3f409d1d",
    "b1d570c5a8f7b163c39416debae0f252f1ae74ab0fd74b29f6f168feb0de8eb5ea1cf3dc1f3e22b04455e4c066284539",
    "489e73d351a4d97fe89be8ac6bbea949",
);
const RSA_MSG: &[u8] = b"eiliash kat rsa vector v1";

fn test_rsa(s: &mut Score) {
    use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
    let der = unhex(RSA_DER_HEX);
    let pair = match RsaKeyPair::from_pkcs8(&der) {
        Ok(p) => p,
        Err(_) => return s.fail("rsa2048-pkcs1-sha256 sign", "from_pkcs8 errored"),
    };
    let rng = ring::rand::SystemRandom::new();
    let mut sig = vec![0u8; pair.public().modulus_len()];
    match pair.sign(&RSA_PKCS1_SHA256, &rng, RSA_MSG, &mut sig) {
        Ok(()) => s.check("rsa2048-pkcs1-sha256 sign", &sig, RSA_SIG_HEX),
        Err(_) => s.fail("rsa2048-pkcs1-sha256 sign", "sign errored"),
    }
}

pub fn run() -> i32 {
    println!("== eiliash kat: crypto known-answer self-test ==");
    let mut s = Score { passed: 0, total: 0 };
    test_hashes(&mut s);
    test_aead(&mut s);
    test_chacha(&mut s);
    test_swgcm(&mut s);
    test_tls13_rfc8448(&mut s);
    test_ecdh(&mut s);
    test_ecdsa(&mut s);
    test_prf(&mut s);
    test_rsa(&mut s);
    println!("KAT SUMMARY: {}/{} PASS", s.passed, s.total);
    if s.passed == s.total { 0 } else { 6 }
}
