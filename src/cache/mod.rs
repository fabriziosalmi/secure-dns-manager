pub mod entry;
pub mod fast_store;

/// Default recursive-cache accounting budget: 256 MiB.
pub const DEFAULT_MAX_ESTIMATED_BYTES: usize = 268_435_456;

pub use fast_store::FastCacheStore as CacheStore;
