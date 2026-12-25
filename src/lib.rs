//! Reusable DNS protocol, DNSSEC algorithm, and authoritative-zone components.
//!
//! The server binary keeps its runtime wiring private; exposing these pure
//! components also lets standalone fuzz targets exercise the production
//! parsers without duplicating their implementations.

pub mod auth {
    pub mod cds;
    pub mod zone;
    pub mod zone_parser;
}

pub mod dnssec {
    pub mod algorithms;
}

pub mod fasthash;
pub mod protocol;
