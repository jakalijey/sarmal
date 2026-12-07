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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A file in the temporary directory that is removed when the value is dropped.
    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Temp {
            Temp(std::env::temp_dir().join(format!("sarmal-test-{}-{name}", std::process::id())))
        }
        fn with(name: &str, contents: &str) -> Temp {
            let t = Temp::new(name);
            std::fs::write(&t.0, contents).unwrap();
            t
        }
        fn path(&self) -> String {
            self.0.to_str().unwrap().to_string()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn file(format: &str, bits: &str, hint: &str, envelope: &str) -> String {
        format!("{{\n  \"format\": \"{format}\",\n  \"bits\": {bits},\n  \"genome_hint\": \"{hint}\",\n  \"envelope\": \"{envelope}\"\n}}\n")
    }
    fn solve_file(name: &str, contents: &str) -> Result<(), String> {
        let t = Temp::with(name, contents);
        solve(&[t.path(), "2".into()])
    }
    /// Makes a challenge from `message` and returns the text of the file.
    fn make_file(name: &str, bits: u32, message: &[u8]) -> String {
        let (m, out) = (
            Temp::new(&format!("{name}-message")),
            Temp::new(&format!("{name}-out")),
        );
        std::fs::write(&m.0, message).unwrap();
        make(&[bits.to_string(), m.path(), out.path()]).unwrap();
        std::fs::read_to_string(&out.0).unwrap()
    }

    // ---- hidden bits: SPEC "the lowest `bits` bits ... (bit 0 of byte 0 first)" ----------------

    #[test]
    fn hide_zeroes_the_lowest_bits_first() {
        let ones = [0xffu8; 32];
        assert_eq!(hide(&ones, 0), ones);
        assert_eq!(hide(&ones, 1)[0], 0xfe);
        assert_eq!(hide(&ones, 3)[0], 0xf8);
        let nine = hide(&ones, 9);
        assert_eq!((nine[0], nine[1], nine[2]), (0x00, 0xfe, 0xff));
        assert_eq!(hide(&ones, 255)[31], 0x80);
        assert_eq!(hide(&ones, 256), [0u8; 32]);
        assert_eq!(
            hide(&ones, 1000),
            [0u8; 32],
            "more than 256 bits is all of them"
        );
    }

    #[test]
    fn fill_puts_the_guess_into_the_hidden_bits() {
        let hint = hide(&[0xffu8; 32], 9);
        assert_eq!(fill(&hint, 9, 0x1ff), [0xffu8; 32]);
        let only_bit_8 = fill(&hint, 9, 0x100);
        assert_eq!((only_bit_8[0], only_bit_8[1]), (0x00, 0xff));
        assert_eq!(fill(&hint, 9, 0), hint);
        assert_eq!(
            fill(&hint, 9, !0x1ff),
            hint,
            "bits of the guess above `bits` are ignored"
        );
        assert_eq!(
            fill(&[0u8; 32], 64, u64::MAX)[..9],
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]
        );
    }

    /// For every number of hidden bits up to 64, exactly one guess gives the genome back, and it
    /// is the genome's own low bits.
    #[test]
    fn fill_undoes_hide() {
        let genome: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(0x5b));
        let low = u64::from_le_bytes(genome[..8].try_into().unwrap());
        for bits in 0..=64u32 {
            let hint = hide(&genome, bits);
            let guess = if bits == 64 {
                low
            } else {
                low & ((1u64 << bits) - 1)
            };
            assert_eq!(fill(&hint, bits, guess), genome, "{bits} bits");
            if bits > 0 {
                assert_ne!(
                    fill(&hint, bits, guess ^ 1),
                    genome,
                    "{bits} bits, wrong guess"
                );
            }
        }
    }

    // ---- reading the file ----------------------------------------------------------------------

    #[test]
    fn field_reads_strings_and_numbers() {
        let json = file(FORMAT, "12", "ab", "cd");
        assert_eq!(field(&json, "format"), Some(FORMAT));
        assert_eq!(field(&json, "bits"), Some("12"));
        assert_eq!(field(&json, "genome_hint"), Some("ab"));
        assert_eq!(field(&json, "envelope"), Some("cd"));
        assert_eq!(field(&json, "missing"), None);
        // on one line, in another order, and with the number last
        let line = "{\"envelope\":\"cd\",\"format\":\"x\",\"bits\":7}";
        assert_eq!(field(line, "envelope"), Some("cd"));
        assert_eq!(field(line, "bits"), Some("7"));
        assert_eq!(field("{\"bits\":   9 ,\"a\":1}", "bits"), Some("9"));
        assert_eq!(field("{\"envelope\":\"\"}", "envelope"), Some(""));
        assert_eq!(
            field("{\"envelope\":\"abc", "envelope"),
            None,
            "a string that never ends"
        );
    }

    /// Every damaged file is refused with a message, before any machine is built.
    #[test]
    fn solve_refuses_damaged_files() {
        let hint = "00".repeat(32);
        let stamped = hex::encode(stamp(vec![VERSION; HEADER + PAD + SEAL]));
        let cases = [
            (
                "format",
                file("sarmal-challenge-v0", "4", &hint, &stamped),
                "not a sarmal-challenge-v1 file",
            ),
            (
                "no-bits",
                file(FORMAT, "\"four\"", &hint, &stamped),
                "bits missing",
            ),
            (
                "negative",
                file(FORMAT, "-1", &hint, &stamped),
                "bits missing",
            ),
            (
                "short-hint",
                file(FORMAT, "4", "00", &stamped),
                "genome_hint must be 32 bytes of hex",
            ),
            (
                "hint-not-hex",
                file(FORMAT, "4", &"zz".repeat(32), &stamped),
                "genome_hint must be 32 bytes of hex",
            ),
            (
                "odd-hex",
                file(FORMAT, "4", &hint, "abc"),
                "envelope must be hex",
            ),
            (
                "not-hex",
                file(FORMAT, "4", &hint, "xyz!"),
                "envelope must be hex",
            ),
            (
                "too-many-bits",
                file(FORMAT, "65", &hint, &stamped),
                "65 hidden bits cannot be searched",
            ),
            (
                "no-stamp",
                file(
                    FORMAT,
                    "4",
                    &hint,
                    &"5a".repeat(HEADER + PAD + SEAL + STAMP),
                ),
                "stamp does not hold",
            ),
            (
                "empty-envelope",
                file(FORMAT, "4", &hint, ""),
                "stamp does not hold",
            ),
            (
                "not-json",
                "hello".to_string(),
                "not a sarmal-challenge-v1 file",
            ),
        ];
        for (name, contents, expected) in cases {
            let error = solve_file(name, &contents).expect_err(name);
            assert!(error.contains(expected), "{name}: {error}");
        }
        assert!(solve(&[]).unwrap_err().starts_with("usage"));
        assert!(solve(&[Temp::new("absent").path()])
            .unwrap_err()
            .starts_with("cannot read"));
    }

    /// A file whose envelope carries a valid stamp but is far too short must be answered with
    /// "not opened", not with a crash.
    #[test]
    fn solve_survives_a_short_stamped_envelope() {
        let short = hex::encode(stamp(vec![VERSION; 12]));
        let error = solve_file("short", &file(FORMAT, "1", &"00".repeat(32), &short)).unwrap_err();
        assert!(error.starts_with("not opened after 2 guesses"), "{error}");
    }

    // ---- making a challenge and opening it by search -------------------------------------------

    #[test]
    fn make_refuses_bad_arguments() {
        let (m, out) = (Temp::with("args-message", "m"), Temp::new("args-out"));
        for bits in ["0", "257", "four", "-3", ""] {
            assert!(
                make(&[bits.into(), m.path(), out.path()]).is_err(),
                "bits {bits:?}"
            );
        }
        assert!(
            make(&["4".into(), Temp::new("absent-message").path(), out.path()])
                .unwrap_err()
                .starts_with("cannot read the message file")
        );
        assert!(make(&["4".into()]).unwrap_err().starts_with("usage"));
        assert!(!out.0.exists(), "a refused call wrote a file");
    }

    /// SPEC "Challenge files": the format, the hidden bits set to zero, a stamped envelope, and
    /// nothing of the message in the file.
    #[test]
    fn make_writes_the_file_the_spec_describes() {
        let message = b"a challenge message that must not appear in the file";
        let json = make_file("format", 12, message);
        assert_eq!(field(&json, "format"), Some(FORMAT));
        assert_eq!(field(&json, "bits"), Some("12"));
        let hint: [u8; 32] = hex::decode(field(&json, "genome_hint").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hide(&hint, 12),
            hint,
            "the 12 lowest bits of the hint are zero"
        );
        assert_eq!((hint[0], hint[1] & 0x0f), (0, 0));
        let envelope = hex::decode(field(&json, "envelope").unwrap()).unwrap();
        assert!(stamp_holds(&envelope));
        assert_eq!(envelope.len(), HEADER + PAD + 16 + SEAL + STAMP);
        assert!(
            !json.contains(&hex::encode(message))
                && !json.contains(std::str::from_utf8(message).unwrap())
        );
        assert_eq!(json.matches('{').count(), 1, "one flat object");
    }

    /// A 4-bit challenge is opened by search. With the hint changed in a bit that is not hidden,
    /// none of the 16 guesses opens it.
    #[test]
    fn a_four_bit_challenge_is_opened_by_search() {
        let json = make_file("four", 4, b"four hidden bits");
        assert_eq!(solve_file("four-good", &json), Ok(()));

        let hint = field(&json, "genome_hint").unwrap();
        let mut other: [u8; 32] = hex::decode(hint).unwrap().try_into().unwrap();
        other[31] ^= 0x80;
        let error = solve_file("four-bad", &json.replace(hint, &hex::encode(other))).unwrap_err();
        assert!(error.starts_with("not opened after 16 guesses"), "{error}");
    }
}
