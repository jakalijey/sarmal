//! sarmal selftest | sarmal attack | sarmal vectors | sarmal challenge make|solve ...
mod challenge;
use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Nonce};
use sarmal::*;
use std::time::Instant;
use x25519_dalek::{PublicKey, StaticSecret};

struct Tally { ok: u32, failed: u32 }
impl Tally {
    fn check(&mut self, name: &str, cond: bool) { if cond { self.ok += 1; println!("  ok      {}", name); } else { self.failed += 1; println!("  FAILED  {}", name); } }
    fn finish(&self) -> ! { println!("\n{} ok, {} failed", self.ok, self.failed); std::process::exit(if self.failed > 0 { 1 } else { 0 }) }
}
fn bit_difference(a: &[u8], b: &[u8]) -> f64 { a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones() as f64).sum::<f64>() / (a.len().min(b.len()) as f64 * 8.0) }
/// An attacker who alters an envelope and does the stamp work again, so that it reaches the seal check.
fn alter_and_restamp(envelope: &[u8], at: usize) -> Vec<u8> { let mut b = envelope[..envelope.len() - STAMP].to_vec(); b[at] ^= 1; stamp(b) }
fn same_identity(c: &Cell, hand: Option<[u8; 32]>) -> Cell { Cell { long_term: c.long_term.clone(), epochs: c.epochs.clone(), pq: c.pq.clone(), contexts: c.contexts.clone(), hand_strand: hand } }

fn selftest() -> ! {
    let mut t = Tally { ok: 0, failed: 0 };
    let mut cell = Cell::new();
    let card = cell.open_epoch(7, [0x11; 32], None);
    let message = "Peace be upon you; this message is passing through the cell.".as_bytes();
    let c = Instant::now();
    let e = lock(message, &card).unwrap();
    let lock_time = c.elapsed().as_secs_f64();
    let c = Instant::now();
    let opened = cell.open(&e);
    t.check(&format!("lock and open: the message comes back (lock {:.2} s, open {:.2} s, envelope {} bytes, message {} bytes)", lock_time, c.elapsed().as_secs_f64(), e.len(), message.len()), opened.as_deref() == Ok(message));
    t.check("the envelope does not contain the plaintext", !e.windows(8).any(|w| message.windows(8).any(|m| m == w)));
    let e2 = lock(message, &card).unwrap();
    t.check(&format!("locking the same message twice gives different envelopes ({:.1}% of body bits differ)", bit_difference(&e[HEADER..], &e2[HEADER..]) * 100.0), (bit_difference(&e[HEADER..], &e2[HEADER..]) - 0.5).abs() < 0.08);
    let long = "JJ ".repeat(700);
    let (el, ee, es) = (lock(long.as_bytes(), &card).unwrap(), lock(b"", &card).unwrap(), lock(b"yes!", &card).unwrap());
    t.check(&format!("a 2100-byte and an empty message round-trip; empty and 4-byte messages give envelopes of the same size ({} bytes)", ee.len()), cell.open(&el).as_deref() == Ok(long.as_bytes()) && cell.open(&ee).as_deref() == Ok(b"".as_slice()) && ee.len() == es.len());
    let mut other = Cell::new();
    other.open_epoch(7, [0x11; 32], None);
    let mut only_strand1 = Cell::from_secret(cell.long_term.to_bytes());
    only_strand1.open_epoch(7, [0x11; 32], None);
    let mut only_strand2 = same_identity(&cell, None);
    only_strand2.long_term = StaticSecret::from(random32());
    t.check("another cell cannot open it; strand 1 alone is not enough; strand 2 alone is not enough", other.open(&e).is_err() && only_strand1.open(&e).is_err() && only_strand2.open(&e).is_err());
    let mut no_pq = same_identity(&cell, None);
    no_pq.pq.insert(7, [0x77; 64]);
    t.check("strand 3: with the right X25519 keys but a wrong ML-KEM seed it does not open", no_pq.open(&e).is_err());
    let mut broken_card = card.clone();
    broken_card.epoch_pq.truncate(100);
    t.check("a card with a damaged ML-KEM key is refused instead of locking", lock(message, &broken_card).is_err());
    let mut wrong_context = same_identity(&cell, None);
    wrong_context.contexts.insert(7, [0x22; 32]);
    t.check("a different epoch context does not open it", wrong_context.open(&e).is_err());
    let c = Instant::now();
    let mut cheap = true;
    for at in [0usize, 5, 20, 45, HEADER + 3, e.len() - STAMP - 1, e.len() - 1] { let mut b = e.clone(); b[at] ^= 1; let r = cell.open(&b); cheap &= r == Err("stamp") || r == Err("format"); }
    let cheap_time = c.elapsed().as_secs_f64();
    let c = Instant::now();
    let sealed = (cell.open(&alter_and_restamp(&e, HEADER + 9)), cell.open(&alter_and_restamp(&e, 3)), cell.open(&alter_and_restamp(&e, e.len() - STAMP - 2)));
    t.check(&format!("an envelope with one flipped bit is rejected at the stamp (7 tries in {:.4} s, no machine built); re-stamped by the attacker it is rejected at the seal (3 tries in {:.1} s)", cheap_time, c.elapsed().as_secs_f64()), cheap && cheap_time < 0.1 && sealed.0.is_err() && sealed.1.is_err() && sealed.2.is_err());
    let e8 = { let c8 = cell.open_epoch(8, [0x33; 32], None); lock(b"message of epoch eight", &c8).unwrap() };
    let before = cell.open(&e8).is_ok();
    cell.end_epoch(8);
    t.check("lifetime: after its epoch ends an envelope cannot be opened even by its owner; another epoch still opens", before && cell.open(&e8) == Err("no-epoch-key") && cell.open(&e).is_ok());
    let once = cell.one_time_card([0x55; 32]);
    let eo = lock(b"read once", &once).unwrap();
    let (first, second) = (cell.open_and_destroy(&eo), cell.open_and_destroy(&eo));
    t.check("to solve it is to die: a one-time envelope opens once; the second time even its owner cannot open it", first.as_deref() == Ok(b"read once".as_slice()) && second == Err("no-epoch-key"));
    let secret = random32();
    let mut hc = Cell::new(); hc.hand_strand = Some(secret);
    let hcard = hc.open_epoch(1, [0x66; 32], None);
    let he = lock(b"message with a hand strand", &hcard).unwrap();
    t.check("hand strand: opens when both sides hold it; not when the recipient lacks it or holds a wrong one", hc.open(&he).as_deref() == Ok(b"message with a hand strand".as_slice()) && same_identity(&hc, None).open(&he) == Err("no-hand-strand") && same_identity(&hc, Some(random32())).open(&he).is_err());
    let shares = split_gates(&secret, 5, 3);
    let (mut threes, mut twos) = (0, 0);
    for i in 0..5 { for j in i + 1..5 { if join_gates(&[shares[i], shares[j]]) == secret { twos += 1; } for k in j + 1..5 { if join_gates(&[shares[i], shares[j], shares[k]]) == secret { threes += 1; } } } }
    t.check(&format!("gates: the hand strand split into five shares; {} of the 10 triples give it back, {} of the 10 pairs do", threes, twos), threes == 10 && twos == 0);
    t.check("an envelope opens with the strand joined from three gates", same_identity(&hc, Some(join_gates(&[shares[4], shares[1], shares[2]]))).open(&he).is_ok());
    // introduction: A and C never met; two common acquaintances each send both of them one secret
    let (mut a, mut cc) = (Cell::new(), Cell::new());
    let (ca, ccard) = (a.open_epoch(1, [0x71; 32], None), cc.open_epoch(1, [0x72; 32], None));
    let (a_t1, a_t2, c_t1, c_t2) = (random32(), random32(), random32(), random32());
    let (r1, r2) = (random32(), random32());
    let send = |card: &Card, hand: [u8; 32], s: &[u8; 32]| lock(s, &Card { hand_strand: Some(hand), ..card.clone() }).unwrap();
    let receive = |cell: &Cell, hand: [u8; 32], env: &[u8]| -> [u8; 32] { cell.with_hand_strand(hand).open(env).unwrap().try_into().unwrap() };
    let a_strand = combine_introductions(&[receive(&a, a_t1, &send(&ca, a_t1, &r1)), receive(&a, a_t2, &send(&ca, a_t2, &r2))]);
    let c_strand = combine_introductions(&[receive(&cc, c_t2, &send(&ccard, c_t2, &r2)), receive(&cc, c_t1, &send(&ccard, c_t1, &r1))]);
    let eac = lock(b"we never met but we share a strand", &Card { hand_strand: Some(a_strand), ..ccard.clone() }).unwrap();
    let lone = cc.with_hand_strand(combine_introductions(&[r1])).open(&eac).is_err() && cc.with_hand_strand(combine_introductions(&[r2])).open(&eac).is_err();
    t.check("introduction: two strangers build the same strand through two acquaintances and the envelope opens; one introducer alone does not know the strand", a_strand == c_strand && cc.with_hand_strand(c_strand).open(&eac).is_ok() && lone);
    let mut seen = [0u32; 6];
    for i in 0..600u32 { let mut g = [0u8; 32]; g[..4].copy_from_slice(&i.to_le_bytes()); let o = u64::from_le_bytes(derive(&derive(&g, "test"), "order")[..8].try_into().unwrap()); seen[(o % 6) as usize] += 1; }
    // Not exactly even: 2^64 is not a multiple of 6, so orders 0-3 each have one u64 more than orders 4-5
    // (proved in proofs/SarmalProofs/RoomOrder.lean). The difference from 1/6 is below 2^-64, far too small to see here.
    t.check(&format!("the six room orders each come up about 1/6 of the time: {:?} in 600 trials", seen), seen.iter().all(|&n| n > 60 && n < 140));
    {
        let (mut c2, msg) = (Cell::new(), b"challenge round trip".to_vec());
        let card2 = c2.open_epoch(1, random32(), None);
        let (env2, g2) = lock_with(&msg, &card2, &StaticSecret::from(random32()), [3u8; 16], random32()).unwrap();
        let hint = challenge::hide(&g2, 4);
        let found = (0..16u64).find(|&x| open_with(&env2, &mut Locks::from_genome(&challenge::fill(&hint, 4, x))).ok().as_deref() == Some(msg.as_slice()));
        t.check("challenge: hiding 4 genome bits, exactly one of the 16 guesses opens the envelope", found.is_some() && (0..16u64).filter(|&x| open_with(&env2, &mut Locks::from_genome(&challenge::fill(&hint, 4, x))).is_ok()).count() == 1);
    }
    match std::fs::read_to_string("vectors.json") {
        Ok(file) => t.check("vectors.json matches what this build computes", file.trim() == vectors().trim()),
        Err(_) => println!("  (vectors.json not found in the current directory; skipped)"),
    }
    t.finish()
}

fn attack() -> ! {
    let mut t = Tally { ok: 0, failed: 0 };
    let mut cell = Cell::new();
    let card = cell.open_epoch(1, [0x44; 32], None);

    println!("1) can the machine's stream be told from noise (16,384 bytes)");
    let g0 = derive(&[7u8; 32], "attack");
    let mut k0 = Locks::from_genome(&g0);
    let c = Instant::now();
    let s = machine_stream(&mut k0.machine, 16384);
    let secs = c.elapsed().as_secs_f64();
    let ones = s.iter().map(|b| b.count_ones() as f64).sum::<f64>() / (s.len() as f64 * 8.0);
    let mut count = [0f64; 256];
    for b in &s { count[*b as usize] += 1.0; }
    let exp = s.len() as f64 / 256.0;
    let chi = count.iter().map(|n| (n - exp) * (n - exp) / exp).sum::<f64>();
    let mean = s.iter().map(|&b| b as f64).sum::<f64>() / s.len() as f64;
    let corr = s.windows(2).map(|w| (w[0] as f64 - mean) * (w[1] as f64 - mean)).sum::<f64>() / s.iter().map(|&b| (b as f64 - mean).powi(2)).sum::<f64>();
    t.check(&format!("ratio of one bits {:.4}; byte chi-square {:.0} (190-330 is ordinary for 255 degrees of freedom); neighbour correlation {:.4}; {:.0} bytes/s", ones, chi, corr, s.len() as f64 / secs), (ones - 0.5).abs() < 0.01 && chi > 190.0 && chi < 330.0 && corr.abs() < 0.03);

    println!("2) one bit of the genome changes");
    let mut ratios = Vec::new();
    for bit in [0usize, 77, 130, 201, 255] { let mut g = g0; g[bit / 8] ^= 1 << (bit % 8); let mut k = Locks::from_genome(&g); ratios.push(bit_difference(&s[..1024], &machine_stream(&mut k.machine, 1024))); }
    t.check(&format!("share of stream bits that change: {}", ratios.iter().map(|r| format!("{:.1}%", r * 100.0)).collect::<Vec<_>>().join(", ")), ratios.iter().all(|r| (r - 0.5).abs() < 0.03));

    println!("3) room B is not a stream: one bit of the message changes");
    let kb = derive(&g0, "b-test");
    let m1 = vec![0x41u8; 128];
    let mut m2 = m1.clone(); m2[100] ^= 1;
    let (c1, c2) = (room_b(&kb, m1.clone(), false), room_b(&kb, m2, false));
    let d = bit_difference(&c1, &c2);
    t.check(&format!("same key, messages one bit apart: {:.1}% of output bits differ (a stream would differ in 1 bit of 1024); the inverse gives the message back", d * 100.0), (d - 0.5).abs() < 0.08 && room_b(&kb, c1, true) == m1);

    println!("4) the keys of two of the three rooms are stolen");
    let message = b"a message walking through the rooms: if two fall, does the third hold?";
    let (e, g) = lock_with(message, &card, &StaticSecret::from(random32()), [9u8; 16], random32()).unwrap();
    let mut holds = 0;
    for unknown in [Room::A, Room::B, Room::C] {
        let mut k = Locks::from_genome(&g);        // the attacker knows the seal key and two room keys, not the third
        match unknown { Room::A => k.a = [0u8; 32], Room::B => k.b = [0u8; 32], Room::C => k.machine = randomx::Machine::new(&[0x99u8; 32]).unwrap() }
        if !open_with(&e, &mut k).as_ref().map(|v| v.windows(6).any(|w| message.windows(6).any(|m| m == w))).unwrap_or(false) { holds += 1; }
    }
    t.check(&format!("whichever two room keys are known, no part of the message can be read ({}/3)", holds), holds == 3);

    println!("5) the same genome is used twice (sender repeats ephemeral key and salt)");
    let eph = StaticSecret::from(random32());
    let (a1, a2) = (b"first secret: the meeting is at nine o'clock.".to_vec(), b"second secret: the money is kept in the safe".to_vec());
    let (e1, _) = lock_with(&a1, &card, &eph, [1u8; 16], random32()).unwrap();
    let (e2, _) = lock_with(&a2, &card, &eph, [1u8; 16], random32()).unwrap();
    let (p1, p2) = (pad(&a1), pad(&a2));
    let n = p1.len();
    let mut worst = 0usize;
    for shift in [0usize, 16] { if HEADER + shift + n <= e1.len() - SEAL - STAMP { worst = worst.max((0..n).filter(|&i| (e1[HEADER + shift + i] ^ e2[HEADER + shift + i]) == (p1[i] ^ p2[i])).count()); } }
    t.check(&format!("laying the two envelopes over each other shows the message difference in {} of {} bytes (about {:.1} expected by chance)", worst, n, n as f64 / 256.0), worst <= 4);

    println!("6) brute force: the cost of testing one genome");
    let c = Instant::now();
    for i in 0..6u8 { let k = Locks::from_genome(&derive(&[i; 32], "brute")); std::hint::black_box(k.seal); }
    let rx = c.elapsed().as_secs_f64() / 6.0;
    let c = Instant::now();
    let rounds = 200_000u32;
    let mut acc = 0u8;
    for i in 0..rounds { let mut k = [0u8; 32]; k[..4].copy_from_slice(&i.to_le_bytes()); acc ^= Aes256Gcm::new_from_slice(&k).unwrap().encrypt(&Nonce::from([0u8; 12]), &[0u8; 32][..]).unwrap()[0]; }
    std::hint::black_box(acc);
    let aes = c.elapsed().as_secs_f64() / rounds as f64;
    t.check(&format!("one guess through the machine {:.2} s; one AES guess {:.2} microseconds: about {:.0} times dearer", rx, aes * 1e6, rx / aes), rx / aes > 1000.0);

    println!("7) going around the machine: the attacker knows all but 20 bits of the genome");
    let (e7, g7) = lock_with(b"does the seal still let you skip the machine?", &card, &StaticSecret::from(random32()), [5u8; 16], random32()).unwrap();
    let unstamped = &e7[..e7.len() - STAMP];
    let (sealed, s7) = unstamped.split_at(unstamped.len() - SEAL);
    let c = Instant::now();
    let mut found = false;
    for guess in 0..(1u32 << 20) {
        let mut gg = g7;
        gg[0] = guess as u8; gg[1] = (guess >> 8) as u8; gg[2] = (g7[2] & 0xF0) | ((guess >> 16) as u8 & 0x0F);
        if seal_holds(&derive(&gg, "seal"), sealed, s7) || seal_holds(&derive(&derive(&gg, "machine"), "seal"), sealed, s7) { found = true; break; }
    }
    let cheap = c.elapsed().as_secs_f64();
    let mut right = Locks::from_genome(&g7);
    t.check(&format!("1,048,576 guesses without the machine took {:.1} s and did NOT find the genome; the right genome passes the seal through the machine; the same search through the machine would take {:.0} hours on average", cheap, (1u64 << 19) as f64 * rx / 3600.0), !found && open_with(&e7, &mut right).is_ok());

    println!("8) broken key agreements: X25519 (as a quantum computer would break it), ML-KEM (as a future lattice attack might), or both");
    // The attacker is handed the strands of the broken scheme(s); the other strands are unknown to him (zeros here).
    let attempt = |c: &Cell, env: &[u8], x25519_broken: bool, mlkem_broken: bool| -> bool {
        let epoch = u64::from_le_bytes(env[2..10].try_into().unwrap());
        let eph = PublicKey::from(<[u8; 32]>::try_from(&env[10..42]).unwrap());
        let es = &c.epochs[&epoch];
        let (s1, s2) = if x25519_broken { (*c.long_term.diffie_hellman(&eph).as_bytes(), *es.diffie_hellman(&eph).as_bytes()) } else { ([0u8; 32], [0u8; 32]) };
        let s3 = if mlkem_broken { pq_decapsulate(&c.pq[&epoch], &env[58..HEADER]).unwrap() } else { [0u8; 32] };
        let rk = recipient_hash(PublicKey::from(&c.long_term).as_bytes(), PublicKey::from(es).as_bytes(), &pq_public(&c.pq[&epoch]));
        let gg = genome(&s1, &s2, &s3, None, &env[..HEADER], &rk, &c.contexts[&epoch]);
        open_with(env, &mut Locks::from_genome(&gg)).is_ok()
    };
    let plain = lock(b"between strangers", &card).unwrap();
    let mut hc = Cell::new(); hc.hand_strand = Some(random32());
    let hcard = hc.open_epoch(1, [0x66; 32], None);
    let handed = lock(b"between acquaintances", &hcard).unwrap();
    let (x_only, k_only, both, both_hand) = (attempt(&cell, &plain, true, false), attempt(&cell, &plain, false, true), attempt(&cell, &plain, true, true), attempt(&hc, &handed, true, true));
    let w = |b: bool| if b { "OPENED it" } else { "could not open it" };
    println!("     strangers' envelope: X25519 broken -> {} · ML-KEM broken -> {} · both broken -> {}", w(x_only), w(k_only), w(both));
    println!("     acquaintances' envelope (hand strand): both broken -> {}", w(both_hand));
    t.check("breaking one of the two key agreements is not enough; breaking both opens a strangers' envelope (known, documented); a hand strand holds even then", !x_only && !k_only && both && !both_hand);

    println!("9) a flood of junk envelopes");
    let c = Instant::now();
    let mut passed = 0;
    for i in 0..20_000u32 { let mut j = e.clone(); let at = HEADER + (i as usize % 60); j[at] ^= (1 + i % 255) as u8; if cell.open(&j) != Err("stamp") { passed += 1; } }
    let junk = c.elapsed().as_secs_f64();
    let c = Instant::now();
    for i in 0..4usize { std::hint::black_box(alter_and_restamp(&e, HEADER + i)); }
    let stamp_cost = c.elapsed().as_secs_f64() / 4.0;
    t.check(&format!("20,000 unstamped junk envelopes rejected in {:.2} s ({} passed the stamp by luck); stamping one costs the attacker {:.2} s, rejecting it costs the recipient {:.2} s", junk, passed, stamp_cost, rx), passed <= 2 && junk < 2.0);
    t.finish()
}

/// Deterministic test vectors as JSON: fixed secrets, fixed salt; anyone's implementation must give the same envelopes.
fn vectors() -> String {
    let mut out = Vec::new();
    for (i, (message, hand)) in [(&b""[..], None), (&b"Sarmal test vector"[..], None), (&b"Sarmal test vector with a hand strand; long enough to need a second padding block of 64 bytes."[..], Some([0x06u8; 32]))].iter().enumerate() {
        let mut cell = Cell::from_secret([0x01; 32]);
        cell.hand_strand = *hand;
        let card = cell.open_epoch(1, [0x05; 32], Some(EpochSecrets { x25519: [0x02; 32], ml_kem_seed: [0x07; 64] }));
        let (envelope, genome) = lock_with(message, &card, &StaticSecret::from([0x03; 32]), [0x04; 16], [0x08; 32]).unwrap();
        assert_eq!(cell.open(&envelope).as_deref(), Ok(*message));
        let order = Locks::from_genome(&genome).order.iter().map(|r| format!("{:?}", r)).collect::<String>();
        out.push(format!("  {{\n    \"vector\": {},\n    \"recipient_long_term_secret\": \"{}\",\n    \"recipient_epoch_secret\": \"{}\",\n    \"recipient_epoch_ml_kem_seed\": \"{}\",\n    \"epoch\": 1,\n    \"context\": \"{}\",\n    \"sender_ephemeral_secret\": \"{}\",\n    \"salt\": \"{}\",\n    \"sender_ml_kem_randomness\": \"{}\",\n    \"hand_strand\": {},\n    \"message_hex\": \"{}\",\n    \"genome\": \"{}\",\n    \"room_order\": \"{}\",\n    \"envelope\": \"{}\"\n  }}",
            i + 1, hex::encode([0x01u8; 32]), hex::encode([0x02u8; 32]), hex::encode([0x07u8; 64]), hex::encode([0x05u8; 32]), hex::encode([0x03u8; 32]), hex::encode([0x04u8; 16]), hex::encode([0x08u8; 32]),
            hand.map(|h| format!("\"{}\"", hex::encode(h))).unwrap_or("null".into()), hex::encode(message), hex::encode(genome), order, hex::encode(&envelope)));
    }
    format!("[\n{}\n]\n", out.join(",\n"))
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("selftest") => selftest(),
        Some("attack") => attack(),
        Some("vectors") => print!("{}", vectors()),
        Some("challenge") => {
            let args: Vec<String> = std::env::args().skip(3).collect();
            let r = match std::env::args().nth(2).as_deref() { Some("make") => challenge::make(&args), Some("solve") => challenge::solve(&args), _ => Err("usage: sarmal challenge make <bits> <message-file> <out.json> | sarmal challenge solve <challenge.json> [threads]".into()) };
            if let Err(e) = r { eprintln!("{e}"); std::process::exit(1) }
        }
        _ => { eprintln!("usage: sarmal selftest | sarmal attack | sarmal vectors | sarmal challenge make|solve"); std::process::exit(2) }
    }
}
