//! Read-only Fastmail JMAP sync for the hxmail store.
//!
//! The library exposes the pieces integration tests need: the JMAP transport,
//! the sync engine, and the Keychain adapter. The `hxmail-sync` binary is a
//! thin CLI over them.

pub mod engine;
pub mod jmap;
pub mod keychain;
pub mod sse;
pub mod watch;

pub use engine::{Engine, RunSummary, Stats};
pub use jmap::{
    expand_event_source_url, EventStream, EventStreamHandle, JmapClient, RequestLogger,
    SessionInfo, StreamConnectError, SyncError, READ_METHODS,
};
pub use keychain::{TokenStatus, ACCOUNT as KEYCHAIN_ACCOUNT, SERVICE as KEYCHAIN_SERVICE};

pub const DEFAULT_SESSION_URL: &str = "https://api.fastmail.com/jmap/session";
