//! The Rust side of the cross-check: `pad` and Room B on the fixed inputs of
//! tools/crosscheck_vectors.json. tools/crosscheck.py, written from SPEC.md with the Python
//! standard library only, checks the same file; the two implementations must agree.

use sarmal::*;

/// One flat object of the file, read without a JSON library: every value is a string without
/// quotes or commas inside.
fn cases() -> Vec<Vec<(String, String)>> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/crosscheck_vectors.json");
    let text = std::fs::read_to_string(path).unwrap();
    text.split('{')
        .skip(1)
        .map(|obj| {
            obj.split('}')
                .next()
                .unwrap()
                .split(',')
                .filter_map(|pair| {
                    let (k, v) = pair.split_once(':')?;
                    Some((
                        k.trim().trim_matches('"').to_string(),
                        v.trim().trim_matches('"').to_string(),
                    ))
                })
                .collect()
        })
        .collect()
}

fn get<'a>(case: &'a [(String, String)], key: &str) -> &'a str {
    &case
        .iter()
        .find(|(k, _)| k == key)
        .unwrap_or_else(|| panic!("missing {key}"))
        .1
}

#[test]
fn pad_and_room_b_match_the_python_implementation() {
    let (mut pads, mut rooms) = (0, 0);
    for case in cases() {
        let input = hex::decode(get(&case, "input")).unwrap();
        let output = get(&case, "output");
        match get(&case, "kind") {
            "pad" => {
                pads += 1;
                let padded = pad(&input);
                assert_eq!(hex::encode(&padded), output, "pad, {} bytes", input.len());
                assert_eq!(unpad(padded).unwrap(), input);
            }
            "room_b" => {
                rooms += 1;
                let key: [u8; 32] = hex::decode(get(&case, "key")).unwrap().try_into().unwrap();
                let locked = room_b(&key, input.clone(), false);
                assert_eq!(
                    hex::encode(&locked),
                    output,
                    "Room B, {} bytes",
                    input.len()
                );
                assert_eq!(room_b(&key, locked, true), input);
            }
            other => panic!("unknown kind {other}"),
        }
    }
    assert!(
        pads >= 6 && rooms >= 7,
        "the file lost cases: {pads} pad, {rooms} Room B"
    );
}
