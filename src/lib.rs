//! Sarmal v2: an EXPERIMENTAL envelope cipher. It has not been reviewed by anyone but its authors.
//! Do not protect real secrets with it. See SPEC.md for the construction and the open problems.
//!
//! The picture: a cell is a public machine; the secret is the genome.
//!   genome  = strand 1 (X25519 with the recipient's long-term key) + strand 2 (X25519 with the epoch key)
//!             + strand 3 (ML-KEM-768 with the epoch's post-quantum key; strands 2 and 3 die with the epoch)
//!             + optionally a HAND strand (a secret two people shared without mathematics) + the epoch context
//!   machine = RandomX keyed with the genome. EVERY key of the envelope comes out of the machine.
//!   body    = room3(room2(room1(padded message)))   the order of the rooms comes out of the machine
//!   Room A: AES-256-GCM · Room B: 4-round wide-block Feistel over SHAKE256 (not a stream) · Room C: RandomX stream
//!   Seal: HMAC-SHA256 keyed from the machine. Stamp: a small proof of work checked before the machine is built.
pub mod randomx;

use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Nonce};
use ml_kem::{ml_kem_768, Decapsulate, KeyExport};
use hkdf::Hkdf;
use randomx::Machine;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use x25519_dalek::{PublicKey, StaticSecret};

pub const VERSION: u8 = 2;
/// ML-KEM-768 sizes (FIPS 203).
pub const PQ_CIPHERTEXT: usize = 1088;
pub const PQ_PUBLIC: usize = 1184;
/// version, flags, epoch, sender's ephemeral public key, salt, ML-KEM ciphertext
pub const HEADER: usize = 1 + 1 + 8 + 32 + 16 + PQ_CIPHERTEXT;
pub const SEAL: usize = 32;
pub const STAMP: usize = 8;
/// Leading zero bits required of the stamp hash (see `stamp_holds`). About eight million small hashes for the sender, so that
/// producing a junk envelope costs roughly what rejecting it costs the recipient.
pub const STAMP_BITS: u32 = 23;
/// Messages are padded to a multiple of this many bytes.
pub const PAD: usize = 64;
/// The longest message, in bytes: the padding writes the length in 4 bytes. Locking refuses a longer one.
pub const MAX_MESSAGE: u64 = u32::MAX as u64;

/// Whether a message of `len` bytes can be locked (its length fits the 4-byte length field).
pub fn message_fits(len: usize) -> bool { len as u64 <= MAX_MESSAGE }

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Room { A, B, C }
pub const ORDERS: [[Room; 3]; 6] = [[Room::A, Room::B, Room::C], [Room::A, Room::C, Room::B], [Room::B, Room::A, Room::C], [Room::B, Room::C, Room::A], [Room::C, Room::A, Room::B], [Room::C, Room::B, Room::A]];

/// 32 bytes from the operating system's random number generator.
pub fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    #[cfg(windows)]
    unsafe {
        #[link(name = "advapi32")]
        extern "system" { fn SystemFunction036(buffer: *mut u8, len: u32) -> u8; }
        assert!(SystemFunction036(b.as_mut_ptr(), 32) != 0, "no randomness from the operating system");
    }
    #[cfg(not(windows))]
    { use std::io::Read; std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("no randomness from the operating system"); }
    b
}

// ---- strand 3: ML-KEM-768
type PqSecret = ml_kem_768::DecapsulationKey;
type PqPublic = ml_kem_768::EncapsulationKey;
fn pq_secret(seed: &[u8; 64]) -> PqSecret { PqSecret::from_seed(ml_kem::Seed::from(*seed)) }
/// The encoded ML-KEM-768 public key of a 64-byte seed.
pub fn pq_public(seed: &[u8; 64]) -> Vec<u8> { pq_secret(seed).encapsulation_key().to_bytes().as_slice().to_vec() }
/// Encapsulates to `public` with the 32 uniform random bytes `m`. Returns the ciphertext and strand 3.
pub fn pq_encapsulate(public: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), &'static str> {
    let key = ml_kem::Key::<PqPublic>::try_from(public).map_err(|_| "pq-public-key")?;
    let ek = PqPublic::new(&key).map_err(|_| "pq-public-key")?;
    let (ct, k) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));
    let mut out = [0u8; 32];
    out.copy_from_slice(k.as_slice());
    Ok((ct.as_slice().to_vec(), out))
}
/// Recovers strand 3. ML-KEM rejects implicitly: a wrong ciphertext gives an unrelated key, caught by the seal.
pub fn pq_decapsulate(seed: &[u8; 64], ciphertext: &[u8]) -> Result<[u8; 32], &'static str> {
    let k = pq_secret(seed).decapsulate_slice(ciphertext).map_err(|_| "pq-ciphertext")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(k.as_slice());
    Ok(out)
}
/// Binds the genome to the recipient's three public keys.
pub fn recipient_hash(long_term: &[u8; 32], epoch_key: &[u8; 32], pq: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(b"sarmal-v2|recipient").chain_update(long_term).chain_update(epoch_key).chain_update(pq).finalize().into()
}

/// What a sender needs to know about a recipient. `hand_strand` is present only if the two have shared one.
#[derive(Clone)]
pub struct Card { pub long_term: PublicKey, pub epoch: u64, pub epoch_key: PublicKey, pub epoch_pq: Vec<u8>, pub context: [u8; 32], pub hand_strand: Option<[u8; 32]> }

/// The secrets of one epoch: the X25519 key (root of strand 2) and the ML-KEM seed (root of strand 3).
#[derive(Clone, Copy)]
pub struct EpochSecrets { pub x25519: [u8; 32], pub ml_kem_seed: [u8; 64] }
impl EpochSecrets {
    pub fn random() -> EpochSecrets { let (a, b) = (random32(), random32()); let mut s = [0u8; 64]; s[..32].copy_from_slice(&a); s[32..].copy_from_slice(&b); EpochSecrets { x25519: random32(), ml_kem_seed: s } }
}

/// A recipient: the long-term secret (root of strand 1), the epoch secrets (roots of strands 2 and 3, deleted when
/// an epoch ends) and optionally a hand strand. Fields are public because this crate is an experiment under attack.
pub struct Cell { pub long_term: StaticSecret, pub epochs: HashMap<u64, StaticSecret>, pub pq: HashMap<u64, [u8; 64]>, pub contexts: HashMap<u64, [u8; 32]>, pub hand_strand: Option<[u8; 32]> }

impl Cell {
    pub fn new() -> Cell { Cell::from_secret(random32()) }
    pub fn from_secret(long_term: [u8; 32]) -> Cell { Cell { long_term: StaticSecret::from(long_term), epochs: HashMap::new(), pq: HashMap::new(), contexts: HashMap::new(), hand_strand: None } }
    /// Opens an epoch (with fresh random secrets unless `secrets` is given) and returns the card for it.
    pub fn open_epoch(&mut self, epoch: u64, context: [u8; 32], secrets: Option<EpochSecrets>) -> Card {
        if !self.epochs.contains_key(&epoch) {
            let s = secrets.unwrap_or_else(EpochSecrets::random);
            self.epochs.insert(epoch, StaticSecret::from(s.x25519));
            self.pq.insert(epoch, s.ml_kem_seed);
        }
        self.contexts.insert(epoch, context);
        Card { long_term: PublicKey::from(&self.long_term), epoch, epoch_key: PublicKey::from(&self.epochs[&epoch]), epoch_pq: pq_public(&self.pq[&epoch]), context, hand_strand: self.hand_strand }
    }
    /// A card for exactly one envelope; `open_and_destroy` deletes its key on first use.
    pub fn one_time_card(&mut self, context: [u8; 32]) -> Card {
        let id = u64::from_le_bytes(random32()[..8].try_into().unwrap()) | (1 << 63);
        self.open_epoch(id, context, None)
    }
    /// Ends an epoch: the secret halves of strands 2 and 3 are deleted. Its envelopes can no longer be opened by anyone.
    pub fn end_epoch(&mut self, epoch: u64) { self.epochs.remove(&epoch); self.pq.remove(&epoch); }
    /// The same identity with the hand strand shared with one particular acquaintance.
    pub fn with_hand_strand(&self, strand: [u8; 32]) -> Cell { Cell { long_term: self.long_term.clone(), epochs: self.epochs.clone(), pq: self.pq.clone(), contexts: self.contexts.clone(), hand_strand: Some(strand) } }

    /// Recomputes the genome of an envelope. Cheap checks (format, stamp) come first: no machine is built for junk.
    pub fn genome_of(&self, envelope: &[u8]) -> Result<[u8; 32], &'static str> {
        if envelope.len() < HEADER + PAD + SEAL + STAMP || envelope[0] != VERSION { return Err("format"); }
        if !stamp_holds(envelope) { return Err("stamp"); }
        let with_hand = envelope[1] & 1 == 1;
        let epoch = u64::from_le_bytes(envelope[2..10].try_into().unwrap());
        let ephemeral = PublicKey::from(<[u8; 32]>::try_from(&envelope[10..42]).unwrap());
        let epoch_secret = self.epochs.get(&epoch).ok_or("no-epoch-key")?;
        let pq_seed = self.pq.get(&epoch).ok_or("no-epoch-key")?;
        let context = self.contexts.get(&epoch).ok_or("no-context")?;
        let hand = if with_hand { Some(self.hand_strand.ok_or("no-hand-strand")?) } else { None };
        let (s1, s2) = (self.long_term.diffie_hellman(&ephemeral), epoch_secret.diffie_hellman(&ephemeral));
        let s3 = pq_decapsulate(pq_seed, &envelope[58..HEADER])?;
        let rk = recipient_hash(PublicKey::from(&self.long_term).as_bytes(), PublicKey::from(epoch_secret).as_bytes(), &pq_public(pq_seed));
        Ok(genome(s1.as_bytes(), s2.as_bytes(), &s3, hand.as_ref(), &envelope[..HEADER], &rk, context))
    }
    pub fn open(&self, envelope: &[u8]) -> Result<Vec<u8>, &'static str> {
        let g = self.genome_of(envelope)?;
        open_with(envelope, &mut Locks::from_genome(&g))
    }
    /// "To solve it is to die": opens the envelope and deletes its key at once; nobody can open it a second time.
    pub fn open_and_destroy(&mut self, envelope: &[u8]) -> Result<Vec<u8>, &'static str> {
        let m = self.open(envelope)?;
        self.end_epoch(u64::from_le_bytes(envelope[2..10].try_into().unwrap()));
        Ok(m)
    }
}
impl Default for Cell { fn default() -> Self { Cell::new() } }

pub fn derive(key: &[u8; 32], label: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::from_prk(key).unwrap().expand(label.as_bytes(), &mut out).unwrap();
    out
}

/// genome = HKDF-SHA256(salt = context, ikm = s1 || s2 || s3 || hand strand,
///                      info = "sarmal-v2|genome" || SHA-256(envelope header) || recipient hash)
/// The header carries everything public about the envelope (flags, epoch, ephemeral key, salt, ML-KEM ciphertext).
pub fn genome(s1: &[u8; 32], s2: &[u8; 32], s3: &[u8; 32], hand: Option<&[u8; 32]>, header: &[u8], recipient: &[u8; 32], context: &[u8; 32]) -> [u8; 32] {
    let ikm = [s1.as_slice(), s2.as_slice(), s3.as_slice(), hand.map(|h| h.as_slice()).unwrap_or(&[])].concat();
    let info = [b"sarmal-v2|genome".as_slice(), &Sha256::digest(header), recipient].concat();
    let mut g = [0u8; 32];
    Hkdf::<Sha256>::new(Some(context), &ikm).expand(&info, &mut g).unwrap();
    g
}

/// All locks of one envelope. They all come out of the machine, so testing a guessed genome means building a machine.
pub struct Locks { pub a: [u8; 32], pub nonce: [u8; 12], pub b: [u8; 32], pub seal: [u8; 32], pub order: [Room; 3], pub machine: Machine }
impl Locks {
    pub fn from_genome(g: &[u8; 32]) -> Locks {
        let mut machine = Machine::new(&derive(g, "machine")).expect("RandomX machine could not be built");
        let master = machine.hash(b"sarmal-v2|master");
        let order = u64::from_le_bytes(derive(&master, "order")[..8].try_into().unwrap());
        Locks { a: derive(&master, "room-a"), nonce: derive(&master, "room-a-nonce")[..12].try_into().unwrap(), b: derive(&master, "room-b"), seal: derive(&master, "seal"), order: ORDERS[(order % 6) as usize], machine }
    }
}

fn shake(parts: &[&[u8]], n: usize) -> Vec<u8> {
    use shake::{ExtendableOutput, Shake256, Update, XofReader};
    let mut h = Shake256::default();
    for p in parts { h.update(p); }
    let mut out = vec![0u8; n];
    let mut r = h.finalize_xof();
    r.read(&mut out);
    out
}
fn xor(v: &mut [u8], a: &[u8]) { for (x, y) in v.iter_mut().zip(a) { *x ^= y; } }

/// Room B: a 4-round Feistel network over the whole input. Not a stream: flipping one input bit changes the whole
/// output, and reusing a key does not reveal the XOR of two messages.
pub fn room_b(key: &[u8; 32], mut v: Vec<u8>, inverse: bool) -> Vec<u8> {
    let half = v.len() / 2;
    for i in 0..4u8 {
        let round = if inverse { 3 - i } else { i };
        let (left, right) = v.split_at_mut(half);
        if round % 2 == 0 { let f = shake(&[b"sarmal-v2|room-b", key, &[round], right], left.len()); xor(left, &f); }
        else { let f = shake(&[b"sarmal-v2|room-b", key, &[round], left], right.len()); xor(right, &f); }
    }
    v
}
/// Room C: the stream of the machine; every 32 bytes are one run of the genome-keyed RandomX machine.
pub fn machine_stream(machine: &mut Machine, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut i = 0u64;
    while out.len() < n { out.extend(machine.hash(&[b"sarmal-v2|room-c".as_slice(), &i.to_le_bytes()].concat())); i += 1; }
    out.truncate(n);
    out
}
pub fn seal_of(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().into()
}
pub fn seal_holds(key: &[u8; 32], data: &[u8], expected: &[u8]) -> bool {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    m.update(data);
    m.verify_slice(expected).is_ok()        // constant-time comparison
}
fn zero_bits(h: &[u8]) -> u32 { let mut n = 0; for b in h { if *b == 0 { n += 8; } else { n += b.leading_zeros(); break; } } n }
fn stamp_hash(digest: &[u8], counter: &[u8]) -> [u8; 32] { Sha256::new().chain_update(b"sarmal-v2|stamp").chain_update(digest).chain_update(counter).finalize().into() }
/// The stamp holds if SHA-256("sarmal-v2|stamp" || SHA-256(envelope without stamp) || stamp) has enough leading zero bits.
pub fn stamp_holds(envelope: &[u8]) -> bool {
    if envelope.len() < STAMP { return false; }
    let (body, counter) = envelope.split_at(envelope.len() - STAMP);
    zero_bits(&stamp_hash(&Sha256::digest(body), counter)) >= STAMP_BITS
}
/// Appends the 8-byte stamp: the smallest counter that satisfies `stamp_holds`.
pub fn stamp(mut envelope: Vec<u8>) -> Vec<u8> {
    let digest = Sha256::digest(&envelope);
    let mut n = 0u64;
    while zero_bits(&stamp_hash(&digest, &n.to_le_bytes())) < STAMP_BITS { n += 1; }
    envelope.extend(n.to_le_bytes());
    envelope
}
/// Panics if the message does not fit the length field (`message_fits`): it would otherwise come back truncated.
pub fn pad(message: &[u8]) -> Vec<u8> {
    assert!(message_fits(message.len()), "message longer than MAX_MESSAGE bytes");
    let mut v = (message.len() as u32).to_le_bytes().to_vec();
    v.extend(message);
    v.resize(v.len().div_ceil(PAD).max(1) * PAD, 0);
    v
}
pub fn unpad(v: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    if v.len() < 4 { return Err("padding"); }
    let n = u32::from_le_bytes(v[..4].try_into().unwrap()) as usize;
    if n > v.len() - 4 { return Err("padding"); }
    Ok(v[4..4 + n].to_vec())
}
fn room_lock(room: Room, k: &mut Locks, mut v: Vec<u8>) -> Vec<u8> {
    match room {
        Room::A => Aes256Gcm::new_from_slice(&k.a).unwrap().encrypt(&Nonce::from(k.nonce), v.as_slice()).expect("aes"),
        Room::B => room_b(&k.b, v, false),
        Room::C => { let s = machine_stream(&mut k.machine, v.len()); xor(&mut v, &s); v }
    }
}
fn room_open(room: Room, k: &mut Locks, mut v: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    match room {
        Room::A => Aes256Gcm::new_from_slice(&k.a).unwrap().decrypt(&Nonce::from(k.nonce), v.as_slice()).map_err(|_| "room-a"),
        Room::B => Ok(room_b(&k.b, v, true)),
        Room::C => { let s = machine_stream(&mut k.machine, v.len()); xor(&mut v, &s); Ok(v) }
    }
}

/// Deterministic locking for tests and test vectors: the sender's ephemeral secret, the salt and the ML-KEM
/// randomness are given. They must be fresh and uniformly random in real use. Returns the envelope and its genome.
pub fn lock_with(message: &[u8], card: &Card, ephemeral: &StaticSecret, salt: [u8; 16], pq_random: [u8; 32]) -> Result<(Vec<u8>, [u8; 32]), &'static str> {
    if !message_fits(message.len()) { return Err("message-too-long"); }
    if card.epoch_pq.len() != PQ_PUBLIC { return Err("pq-public-key"); }
    let eph_pub = PublicKey::from(ephemeral);
    let (s1, s2) = (ephemeral.diffie_hellman(&card.long_term), ephemeral.diffie_hellman(&card.epoch_key));
    let (ct, s3) = pq_encapsulate(&card.epoch_pq, &pq_random)?;
    let mut e = vec![VERSION, card.hand_strand.is_some() as u8];
    e.extend(card.epoch.to_le_bytes()); e.extend(eph_pub.as_bytes()); e.extend(salt); e.extend(&ct);
    let rk = recipient_hash(card.long_term.as_bytes(), card.epoch_key.as_bytes(), &card.epoch_pq);
    let g = genome(s1.as_bytes(), s2.as_bytes(), &s3, card.hand_strand.as_ref(), &e, &rk, &card.context);
    let mut k = Locks::from_genome(&g);
    let mut body = pad(message);
    for room in k.order { body = room_lock(room, &mut k, body); }
    e.extend(body);
    let s = seal_of(&k.seal, &e);
    e.extend(s);
    Ok((stamp(e), g))
}
/// Locks a message for the owner of `card` with fresh randomness. Fails only if the message is longer than
/// `MAX_MESSAGE` bytes or the card's ML-KEM key is invalid.
pub fn lock(message: &[u8], card: &Card) -> Result<Vec<u8>, &'static str> {
    lock_with(message, card, &StaticSecret::from(random32()), random32()[..16].try_into().unwrap(), random32()).map(|(e, _)| e)
}
/// Opens an envelope with given locks: seal first, then the rooms in reverse, then the padding.
pub fn open_with(envelope: &[u8], k: &mut Locks) -> Result<Vec<u8>, &'static str> {
    // Same minimum as genome_of: a short envelope (e.g. a stamped file read by `challenge solve`) must not underflow.
    if envelope.len() < HEADER + PAD + SEAL + STAMP { return Err("format"); }
    let unstamped = &envelope[..envelope.len() - STAMP];
    let (sealed, s) = unstamped.split_at(unstamped.len() - SEAL);
    if !seal_holds(&k.seal, sealed, s) { return Err("seal"); }
    let mut v = sealed[HEADER..].to_vec();
    for room in k.order.iter().rev().copied().collect::<Vec<_>>() { v = room_open(room, k, v)?; }
    unpad(v)
}

/// Introduction: two people who never met each receive the same fresh secrets from common acquaintances, inside
/// envelopes protected by the hand strands they already share with them. The parts are combined; the resulting
/// strand leaks only if ALL introducers collude.
pub fn combine_introductions(parts: &[[u8; 32]]) -> [u8; 32] {
    let mut p = parts.to_vec();
    p.sort();
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"sarmal-v2|introduction"), &p.concat()).expand(b"hand-strand", &mut out).unwrap();
    out
}

// ---- gates: any `threshold` of `count` shares give the secret back (Shamir over GF(256))
fn gf_mul(mut a: u8, mut b: u8) -> u8 { let mut p = 0u8; for _ in 0..8 { if b & 1 == 1 { p ^= a; } let hi = a & 0x80; a <<= 1; if hi != 0 { a ^= 0x1b; } b >>= 1; } p }
fn gf_inv(a: u8) -> u8 { let mut r = 1u8; for _ in 0..254 { r = gf_mul(r, a); } r }
pub fn split_gates(secret: &[u8; 32], count: u8, threshold: u8) -> Vec<(u8, [u8; 32])> {
    let coefficients: Vec<[u8; 32]> = (1..threshold).map(|_| random32()).collect();
    (1..=count).map(|x| {
        let mut share = [0u8; 32];
        for i in 0..32 { let (mut y, mut xp) = (secret[i], 1u8); for c in &coefficients { xp = gf_mul(xp, x); y ^= gf_mul(c[i], xp); } share[i] = y; }
        (x, share)
    }).collect()
}
pub fn join_gates(shares: &[(u8, [u8; 32])]) -> [u8; 32] {
    let mut secret = [0u8; 32];
    for (j, (xj, yj)) in shares.iter().enumerate() {
        let mut l = 1u8;
        for (m, (xm, _)) in shares.iter().enumerate() { if m != j { l = gf_mul(l, gf_mul(*xm, gf_inv(*xm ^ *xj))); } }
        for i in 0..32 { secret[i] ^= gf_mul(yj[i], l); }
    }
    secret
}
