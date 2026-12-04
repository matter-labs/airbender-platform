//! The oracle of Airbender guests: the query IDs.
//!
//! On the proving target the oracle is the non-determinism CSR, and every query starts with a
//! query ID. [`query_ids`] allocates them, so that the queries of the platform and of a guest
//! program never collide. The transport of the queries, and the encodings of their values, are
//! the querier's (ZKsync OS's `zk_ee::oracle`).
//!
//! # Security
//!
//! Everything the oracle sends is untrusted: the querier validates the encoding of a response,
//! and checks that the value is correct, before it uses it.

#![cfg_attr(not(test), no_std)]

pub mod query_ids;
