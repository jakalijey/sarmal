use sarmal::{Cell, EpochSecrets};
use std::sync::OnceLock;

pub const REFERENCE_ENVELOPE: &[u8] = include_bytes!("../seeds/cell_open/valid-envelope");

static CELL: OnceLock<Cell> = OnceLock::new();

pub fn cell() -> &'static Cell {
    CELL.get_or_init(|| {
        let mut cell = Cell::from_secret([1; 32]);
        cell.open_epoch(
            1,
            [5; 32],
            Some(EpochSecrets {
                x25519: [2; 32],
                ml_kem_seed: [7; 64],
            }),
        );
        cell
    })
}
