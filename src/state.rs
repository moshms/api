use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use mc_crypto::MasterKey;
use mc_db::PgPool;
use mc_scanner::Scanner;
use uuid::Uuid;

use crate::transcoder::TranscoderClient;
use mc_runtime::StorageRegistry;

pub type ArtworkCache = Arc<Mutex<HashMap<(Uuid, u32), (String, Vec<u8>)>>>;
/// Tracks whose LRCLIB lookup recently found nothing better than what we have.
pub type LyricsMissCache = Arc<Mutex<HashMap<Uuid, std::time::Instant>>>;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub scanner: Arc<Scanner>,
    pub registry: Arc<tokio::sync::RwLock<StorageRegistry>>,
    pub master_key: Option<MasterKey>,
    pub session_ttl_hours: i64,
    pub setup_token: Option<String>,
    pub login_limiter: Arc<crate::rate_limit::LoginLimiter>,
    pub authz_cache: Arc<crate::authz_cache::AuthzCache>,
    pub cookie_secure: bool,
    pub scan_lock: Arc<tokio::sync::Mutex<()>>,
    pub transcoder: Option<TranscoderClient>,
    pub metrics: Option<mc_telemetry::PrometheusHandle>,
    pub staging_path: PathBuf,
    pub local_storage_roots: Vec<PathBuf>,
    pub max_upload_bytes: u64,
    pub upload_locks: Arc<Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>>,
    pub artwork_cache: ArtworkCache,
    pub lyrics_misses: LyricsMissCache,
}
