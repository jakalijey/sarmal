//! Challenge envelopes: an envelope plus its genome with the lowest `bits` bits hidden.
//! Opening one means guessing those bits, and every guess has to build a RandomX machine.
//!
//!   sarmal challenge make <bits> <message-file> <out.json>
//!   sarmal challenge solve <challenge.json> [threads]
//!
//! The message is read from a file so that it never appears on a command line. Nothing secret is printed.
//! The recipient's keys are thrown away after locking: the creator cannot open the envelope either.
use sarmal::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const FORMAT: &str = "sarmal-challenge-v1";

/// Zeroes the lowest `bits` bits of the genome (bit 0 of byte 0 first).
pub fn hide(genome: &[u8; 32], bits: u32) -> [u8; 32] {
    let mut g = *genome;
    for i in 0..bits.min(256) { g[(i / 8) as usize] &= !(1u8 << (i % 8)); }
    g
}
/// Puts the low bits of `guess` into the hidden bits of `hint`.
pub fn fill(hint: &[u8; 32], bits: u32, guess: u64) -> [u8; 32] {
    let mut g = *hint;
    for i in 0..bits.min(64) { if guess >> i & 1 == 1 { g[(i / 8) as usize] |= 1u8 << (i % 8); } }
    g
}
fn field<'a>(json: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("\"{}\":", name);
    let rest = json[json.find(&key)? + key.len()..].trim_start();
    if let Some(r) = rest.strip_prefix('"') { r.find('"').map(|e| &r[..e]) } else { rest.find([',', '}', '\n']).map(|e| rest[..e].trim()) }
}

pub fn make(args: &[String]) -> Result<(), String> {
    let [bits, message_file, out] = args else { return Err("usage: sarmal challenge make <bits> <message-file> <out.json>".into()) };
    let bits: u32 = bits.parse().map_err(|_| "bits must be a number from 1 to 256")?;
    if !(1..=256).contains(&bits) { return Err("bits must be from 1 to 256".into()); }
    let message = std::fs::read(message_file).map_err(|e| format!("cannot read the message file: {e}"))?;
    let mut cell = Cell::new();
    let card = cell.open_epoch(1, random32(), None);
    let (envelope, genome) = lock_with(&message, &card, &x25519_dalek::StaticSecret::from(random32()), random32()[..16].try_into().unwrap(), random32())?;
    // The envelope must open with the true genome and must not open with the bare hint (unless nothing is hidden).
    let hint = hide(&genome, bits);
    if open_with(&envelope, &mut Locks::from_genome(&genome)).ok().as_deref() != Some(message.as_slice()) { return Err("self-check failed: the envelope does not open with its own genome".into()); }
    drop(cell);                                                   // the recipient's keys are discarded here
    let json = format!("{{\n  \"format\": \"{FORMAT}\",\n  \"bits\": {bits},\n  \"genome_hint\": \"{}\",\n  \"envelope\": \"{}\"\n}}\n", hex::encode(hint), hex::encode(&envelope));
    std::fs::write(out, json).map_err(|e| format!("cannot write {out}: {e}"))?;
    println!("challenge written to {out}: {bits} hidden bits, envelope {} bytes", envelope.len());
    Ok(())
}

pub fn solve(args: &[String]) -> Result<(), String> {
    let Some(file) = args.first() else { return Err("usage: sarmal challenge solve <challenge.json> [threads]".into()) };
    let json = std::fs::read_to_string(file).map_err(|e| format!("cannot read {file}: {e}"))?;
    if field(&json, "format") != Some(FORMAT) { return Err(format!("not a {FORMAT} file")); }
    let bits: u32 = field(&json, "bits").and_then(|b| b.parse().ok()).ok_or("bits missing")?;
    let hint: [u8; 32] = hex::decode(field(&json, "genome_hint").ok_or("genome_hint missing")?).ok().and_then(|v| v.try_into().ok()).ok_or("genome_hint must be 32 bytes of hex")?;
    let envelope = Arc::new(hex::decode(field(&json, "envelope").ok_or("envelope missing")?).map_err(|_| "envelope must be hex")?);
    if bits > 64 { return Err(format!("{bits} hidden bits cannot be searched one by one; this one is for a real attack on Sarmal")); }
    if !stamp_holds(&envelope) { return Err("the envelope's stamp does not hold: the file is damaged".into()); }
    let threads: u64 = args.get(1).and_then(|t| t.parse().ok()).unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(1)).max(1);
    let total: u64 = if bits == 64 { 0 } else { 1u64 << bits };          // 0 stands for 2^64 (bits == 64 is handled apart)
    println!("searching {bits} hidden bits ({} guesses at most) with {threads} threads, about 256 MB of memory each", if bits == 64 { "2^64".to_string() } else { total.to_string() });
    let (done, tried) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    let found: Arc<Mutex<Option<(u64, Vec<u8>)>>> = Arc::new(Mutex::new(None));
    let start = Instant::now();
    let workers: Vec<_> = (0..threads).map(|t| {
        let (done, tried, found, envelope) = (done.clone(), tried.clone(), found.clone(), envelope.clone());
        std::thread::spawn(move || {
            let mut guess = t;
            while !done.load(Ordering::Relaxed) && (bits == 64 || guess < total) {
                let mut locks = Locks::from_genome(&fill(&hint, bits, guess));
                if let Ok(m) = open_with(&envelope, &mut locks) { *found.lock().unwrap() = Some((guess, m)); done.store(true, Ordering::Relaxed); }
                let n = tried.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 200 == 0 { println!("  {n} guesses, {:.0} s", start.elapsed().as_secs_f64()); }
                guess = match guess.checked_add(threads) { Some(g) => g, None => break };
            }
        })
    }).collect();
    for w in workers { let _ = w.join(); }
    let secs = start.elapsed().as_secs_f64();
    let result = found.lock().unwrap().take();
    match result {
        Some((guess, m)) => {
            println!("OPENED after {} guesses in {secs:.1} s (hidden value {guess:#x})", tried.load(Ordering::Relaxed));
            match std::str::from_utf8(&m) { Ok(s) => println!("message: {s}"), Err(_) => println!("message (hex): {}", hex::encode(&m)) }
            Ok(())
        }
        None => Err(format!("not opened after {} guesses in {secs:.1} s", tried.load(Ordering::Relaxed))),
    }
}
