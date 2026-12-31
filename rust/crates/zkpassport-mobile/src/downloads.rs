//! Everything the proof flow gets over HTTP, with the files it keeps on the phone.

use crate::error::ZkPassportError;
use crate::platform::{HttpClient, HttpError, HttpRequest, HttpResponse};
use futures_util::lock::Mutex as AsyncMutex;
use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zkpassport_core::plan::sanctions_tree_url;

const TRIES_ON_A_LOST_CONNECTION: usize = 3;
const DOWNLOAD_TIMEOUT_SECONDS: u32 = 60;
const SRS_URL: &str = "https://crs.aztec.network/g1.dat";
const SRS_BYTES_PER_POINT: u64 = 64;
const SANCTIONS_TREE_FILE_PREFIX: &str = "sanctions_";

// Shared by all `ZkPassport` objects of the app, which use the same cache folder: whoever needs a file that is
// downloading waits for it
static SRS_DOWNLOAD: AsyncMutex<()> = AsyncMutex::new(());
static SANCTIONS_TREE_DOWNLOAD: AsyncMutex<()> = AsyncMutex::new(());

pub(crate) struct Downloads {
    http: Arc<dyn HttpClient>,
    cache_folder: PathBuf,
    /// Registry files never change for their URL, so they are kept for the life of the process.
    registry_files: Mutex<HashMap<String, Arc<Vec<u8>>>>,
}

impl Downloads {
    pub fn new(http: Arc<dyn HttpClient>, cache_folder: PathBuf) -> Self {
        Self { http, cache_folder, registry_files: Mutex::default() }
    }

    pub async fn registry_file(&self, url: &str) -> Result<Arc<Vec<u8>>, ZkPassportError> {
        if let Some(file) = self.registry_files.lock().unwrap().get(url) {
            return Ok(file.clone());
        }
        let file = Arc::new(self.body(get(url.to_string())).await?);
        self.registry_files.lock().unwrap().insert(url.to_string(), file.clone());
        Ok(file)
    }

    /// The prover's setup file (SRS) for circuits up to `circuit_size`. It never changes, so it
    /// is downloaded once.
    pub async fn srs_file(&self, circuit_size: u32) -> Result<PathBuf, ZkPassportError> {
        let _downloading = SRS_DOWNLOAD.lock().await;
        // The prover rounds the size up to a power of two and reads one more point
        let point_count = u64::from(circuit_size.next_power_of_two()) + 1;
        let byte_count = point_count * SRS_BYTES_PER_POINT;
        let path = self.cache_folder.join(format!("srs_g1_{point_count}.dat"));
        if fs::metadata(&path).is_ok_and(|file| file.len() >= byte_count) {
            return Ok(path);
        }
        let mut request = get(SRS_URL.to_string());
        request.headers.insert("Range".into(), format!("bytes=0-{}", byte_count - 1));
        if self.download(request, &path).await? < byte_count {
            let _ = fs::remove_file(&path);
            return Err(ZkPassportError::Network { reason: "the prover setup file is incomplete".into() });
        }
        Ok(path)
    }

    /// The file with the sanctions tree of this registry root, as JSON.
    pub async fn sanctions_tree_file(&self, chain_id: u64, root: &str) -> Result<PathBuf, ZkPassportError> {
        let _downloading = SANCTIONS_TREE_DOWNLOAD.lock().await;
        let root_digits: String = root.trim_start_matches("0x").to_lowercase().chars().take(16).collect();
        let path = self.cache_folder.join(format!("{SANCTIONS_TREE_FILE_PREFIX}{root_digits}.json"));
        if path.exists() {
            return Ok(path);
        }
        let url = sanctions_tree_url(chain_id, root).map_err(ZkPassportError::registry)?;
        // A tree is about 36 MB and every registry root has its own, so only the newest is kept
        for file in fs::read_dir(&self.cache_folder).into_iter().flatten().flatten() {
            if file.file_name().to_string_lossy().starts_with(SANCTIONS_TREE_FILE_PREFIX) {
                let _ = fs::remove_file(file.path());
            }
        }
        self.download(get(url), &path).await?;
        Ok(path)
    }

    pub async fn sanctions_tree(&self, chain_id: u64, root: &str) -> Result<Vec<u8>, ZkPassportError> {
        fs::read(self.sanctions_tree_file(chain_id, root).await?).map_err(cache_folder_error)
    }

    /// Downloads the body of a successful response straight into the file at `path`, and returns its size. Writes
    /// the whole file or nothing, so a stopped app leaves no half-written file behind.
    async fn download(&self, request: HttpRequest, path: &Path) -> Result<u64, ZkPassportError> {
        // The app's cache can be cleared while it runs
        if let Some(folder) = path.parent() {
            fs::create_dir_all(folder).map_err(cache_folder_error)?;
        }
        let unfinished = path.with_extension("unfinished");
        let unfinished_path = unfinished.to_string_lossy().into_owned();
        let host = host(&request.url).to_string();
        let download = || self.http.download(request.clone(), unfinished_path.clone());
        let downloaded = retry_lost_connections(&request.url, download)
            .await
            .and_then(|status| match status {
                200..=299 => Ok(()),
                _ => Err(ZkPassportError::Network { reason: format!("{host} answered with status {status}") }),
            });
        if let Err(error) = downloaded {
            let _ = fs::remove_file(&unfinished);
            return Err(error);
        }
        fs::rename(&unfinished, path).map_err(cache_folder_error)?;
        Ok(fs::metadata(path).map_err(cache_folder_error)?.len())
    }

    /// The body of a successful response.
    pub async fn body(&self, request: HttpRequest) -> Result<Vec<u8>, ZkPassportError> {
        let host = host(&request.url).to_string();
        let response = self.send(request).await?;
        if !(200..300).contains(&response.status) {
            return Err(ZkPassportError::Network { reason: format!("{host} answered with status {}", response.status) });
        }
        Ok(response.body)
    }

    /// Sends a request, again after a lost connection: the same request gives the same answer.
    pub async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ZkPassportError> {
        retry_lost_connections(&request.url, || self.http.send(request.clone())).await
    }

    pub fn http_client(&self) -> &dyn HttpClient {
        self.http.as_ref()
    }
}

pub(crate) fn get(url: String) -> HttpRequest {
    HttpRequest { url, headers: HashMap::new(), body: None, timeout_seconds: DOWNLOAD_TIMEOUT_SECONDS }
}

pub(crate) fn post_json(url: String, body: Vec<u8>, timeout_seconds: u32) -> HttpRequest {
    let headers = HashMap::from([("Content-Type".to_string(), "application/json".to_string())]);
    HttpRequest { url, headers, body: Some(body), timeout_seconds }
}

/// Error texts name the host only: a full URL can carry an API key.
pub(crate) fn host(url: &str) -> &str {
    url.split('/').nth(2).unwrap_or(url)
}

async fn retry_lost_connections<Answer, Call: Future<Output = Result<Answer, HttpError>>>(
    url: &str,
    call: impl Fn() -> Call,
) -> Result<Answer, ZkPassportError> {
    let mut tries_left = TRIES_ON_A_LOST_CONNECTION;
    loop {
        tries_left -= 1;
        match call().await {
            Ok(answer) => return Ok(answer),
            Err(HttpError::ConnectionLost) if tries_left > 0 => {}
            Err(error) => return Err(ZkPassportError::Network { reason: format!("{}: {error}", host(url)) }),
        }
    }
}

fn cache_folder_error(error: std::io::Error) -> ZkPassportError {
    ZkPassportError::Prover { reason: format!("could not use the app's cache folder: {error}") }
}
