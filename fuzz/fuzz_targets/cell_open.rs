#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use sarmal::STAMP;

const REFERENCE_MESSAGE: &[u8] = b"Sarmal test vector";

fuzz_target!(|data: &[u8]| {
    let result = common::cell().open(data);
    match result {
        Ok(message) => {
            assert_eq!(message.as_slice(), REFERENCE_MESSAGE);
            assert_eq!(data.len(), common::REFERENCE_ENVELOPE.len());
            let data_without_stamp = &data[..data.len() - STAMP];
            let reference_without_stamp =
                &common::REFERENCE_ENVELOPE[..common::REFERENCE_ENVELOPE.len() - STAMP];
            assert_eq!(data_without_stamp, reference_without_stamp);
        }
        Err(_) => assert_ne!(
            data,
            common::REFERENCE_ENVELOPE,
            "reference envelope did not open"
        ),
    }
});
