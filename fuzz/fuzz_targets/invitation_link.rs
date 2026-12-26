#![no_main]
//! Any string scanned from a QR code: parse or refuse, never panic.
use libfuzzer_sys::fuzz_target;
use passer_membership::pairing::{Invitation, Offer};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        // What parses must round-trip.
        if let Ok(inv) = Invitation::parse_link(s) {
            assert_eq!(Invitation::parse_link(&inv.to_link()), Ok(inv));
        }
        if let Ok(offer) = Offer::parse_link(s) {
            assert_eq!(Offer::parse_link(&offer.to_link()), Ok(offer));
        }
    }
});
