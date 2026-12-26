use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use dashmap::DashMap;
use moka::future::Cache as MokaCache;
use tracing::{debug, warn};
use crate::drive::QuarkDrive;
use crate::drive::model::QuarkFile;

#[derive(Clone)]
pub struct Cache {
    inner: MokaCache<String, Vec<QuarkFile>>,
    drive: QuarkDrive,
    inflight: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}
const ONE_PAGE: u32 = 500;
const MAX_PAGES: u32 = 100;

/// 规范化目录缓存键：统一使用 `/` 分隔符、单个前导 `/`、去掉尾部 `/`（根目录为 `"/"`）。
pub fn normalize_cache_key(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let trimmed = normalized.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", trimmed)
    }
}

/// 按路径边界判断 `dir_path` 是否是 `target_path` 本身或其祖先目录。
/// 例如 `/movie` 不会误匹配 `/movies/a.mkv`。
fn is_path_prefix(target_path: &str, dir_path: &str) -> bool {
    if dir_path == "/" || target_path == dir_path {
        return true;
    }
    target_path
        .strip_prefix(dir_path)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn parent_cache_key(path: &str) -> Option<&str> {
    if path == "/" {
        return None;
    }
    match path.rsplit_once('/') {
        Some(("", _)) => Some("/"),
        Some((parent, _)) => Some(parent),
        None => None,
    }
}

impl Cache {
    pub fn new(max_capacity: u64, ttl: u64, drive: QuarkDrive) -> Self {
        let inner = MokaCache::builder()
            .max_capacity(max_capacity)
            .time_to_live(Duration::from_secs(ttl))
            .build();

        Self {
            inner,
            drive,
            inflight: Arc::new(DashMap::new()),
        }
    }

    fn cleanup_inflight(&self, key: &str, lock: &Arc<tokio::sync::Mutex<()>>) {
        self.inflight
            .remove_if(key, |_, v| Arc::ptr_eq(v, lock) && Arc::strong_count(v) <= 2);
    }

    pub async fn get_or_insert(&self, key: &str) -> Option<Vec<QuarkFile>> {
        let key = normalize_cache_key(key);
        debug!(key = %key, "cache: get_or_insert");
        if let Some(files) = self.get(&key).await {
            return Some(files);
        }

        // 单飞去重：同路径并发未命中时仅允许一个请求向上游拉取目录列表
        let lock = self
            .inflight
            .entry(key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .value()
            .clone();
        let guard = lock.lock().await;

        if let Some(files) = self.get(&key).await {
            drop(guard);
            self.cleanup_inflight(&key, &lock);
            return Some(files);
        }

        let result = self.fetch_and_insert(&key).await;
        drop(guard);
        self.cleanup_inflight(&key, &lock);
        result
    }

    async fn fetch_and_insert(&self, key: &str) -> Option<Vec<QuarkFile>> {
        if key == "/" {
            self.dfs(QuarkFile::new_root(), key, "/").await;
        } else {
            let mut current = key;
            let mut dfs_root_file = None;
            while let Some(parent) = parent_cache_key(current) {
                if let Some(c_files) = self.get(parent).await {
                    let file_name = current.rsplit_once('/').map(|(_, name)| name);
                    let found = c_files
                        .iter()
                        .find(|quark_file| Some(quark_file.file_name.as_str()) == file_name)
                        .cloned();
                    if found.is_none() {
                        debug!(key = %key, "cache: no file found for path: {}", current);
                        current = parent;
                        continue;
                    }
                    dfs_root_file = found;
                    break;
                }

                current = parent;
                if current == "/" {
                    break;
                }
            }
            if current == "/" {
                self.dfs(QuarkFile::new_root(), key, "/").await;
            } else {
                match dfs_root_file {
                    Some(dfs_root_fil) => {
                        debug!(key = %key, "cache: found root file: {}", dfs_root_fil.file_name);
                        self.dfs(dfs_root_fil, key, current).await;
                    }
                    None => {
                        debug!(key = %key, "cache: no root file found for path: {}", current);
                        return None;
                    }
                }
            }
        }
        if let Some(files) = self.get(key).await {
            Some(files)
        } else {
            debug!(key = %key, "cache: no files found for key");
            None
        }
    }

    async fn dfs(&self, file: QuarkFile, target_path: &str, dfs_path: &str) {
        if file.dir {
            let mut current_files = Vec::<QuarkFile>::new();
            let mut total_items = 0u32;
            for page_no in 1..=MAX_PAGES {
                let (files, total) =
                    match self.drive.get_files_by_pdir_fid(&file.fid, page_no, ONE_PAGE).await {
                        Ok((k, v)) => (k, v),
                        Err(e) => {
                            debug!(
                                error = %e,
                                file_id = &file.fid,
                                file_name = &file.file_name,
                                page_no = page_no,
                                "Failed to get files from drive"
                            );
                            return;
                        }
                    };
                let Some(mut files) = files else {
                    return;
                };
                total_items = total;
                // add dfs_path to each file
                for f in files.list.iter_mut() {
                    f.parent_path = Some(dfs_path.to_string());
                }
                let size = files.list.len();
                current_files.extend(files.list);
                if size < ONE_PAGE as usize || page_no > total / ONE_PAGE {
                    break;
                }
            }
            if total_items > MAX_PAGES * ONE_PAGE {
                warn!(
                    path = %dfs_path,
                    total = total_items,
                    loaded = current_files.len(),
                    "directory exceeds pagination limit and was truncated"
                );
            }

            self.insert(dfs_path.to_string(), current_files.clone()).await;
            debug!("{} in cache", &dfs_path);
            if dfs_path == target_path {
                return;
            }
            for curr_f in current_files {
                let file_path = if dfs_path == "/" {
                    format!("{}{}", dfs_path, curr_f.file_name)
                } else {
                    format!("{}/{}", dfs_path, curr_f.file_name)
                };
                if is_path_prefix(target_path, &file_path) {
                    Box::pin(self.dfs(curr_f, target_path, &file_path)).await;
                }
            }
        }
    }

    async fn get(&self, key: &str) -> Option<Vec<QuarkFile>> {
        let key = normalize_cache_key(key);
        debug!(key = %key, "cache: get");
        self.inner.get(&key).await
    }

    async fn insert(&self, key: String, value: Vec<QuarkFile>) {
        let key = normalize_cache_key(&key);
        debug!(key = %key, "cache: insert");
        self.inner.insert(key, value).await;
    }

    pub async fn invalidate(&self, path: &Path) {
        let key = normalize_cache_key(&path.to_string_lossy());
        debug!(path = %path.display(), key = %key, "cache: invalidate");
        self.inner.invalidate(&key).await;
    }

    pub async fn invalidate_parent(&self, path: &Path) {
        let key = normalize_cache_key(&path.to_string_lossy());
        if let Some(parent) = parent_cache_key(&key) {
            debug!(path = %path.display(), parent = %parent, "cache: invalidate parent");
            self.inner.invalidate(parent).await;
        }
    }

    pub fn invalidate_all(&self) {
        debug!("cache: invalidate all");
        self.inner.invalidate_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_cache_key() {
        assert_eq!(normalize_cache_key("/"), "/");
        assert_eq!(normalize_cache_key(""), "/");
        assert_eq!(normalize_cache_key("///"), "/");
        assert_eq!(normalize_cache_key("/a/b/"), "/a/b");
        assert_eq!(normalize_cache_key(r"\a\b\c\"), "/a/b/c");
        assert_eq!(normalize_cache_key(r"/a\b/c"), "/a/b/c");
        assert_eq!(normalize_cache_key("movies/4k"), "/movies/4k");
    }

    #[test]
    fn test_is_path_prefix_boundary() {
        assert!(is_path_prefix("/movies/a.mkv", "/"));
        assert!(is_path_prefix("/movie", "/movie"));
        assert!(is_path_prefix("/movie/a.mkv", "/movie"));
        assert!(!is_path_prefix("/movies/a.mkv", "/movie"));
        assert!(!is_path_prefix("/movies", "/movie"));
        assert!(!is_path_prefix("/a/b", "/a/bc"));
    }

    #[tokio::test]
    async fn test_inflight_cleanup_when_idle() {
        let cookie = Arc::new(DashMap::new());
        let drive = QuarkDrive::new(crate::drive::DriveConfig {
            api_base_url: "https://drive.quark.cn".to_string(),
            cookie,
            cookie_file: None,
        })
        .unwrap();
        let cache = Cache::new(10, 60, drive);

        let key = "/movies".to_string();
        let lock = cache
            .inflight
            .entry(key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .value()
            .clone();
        // When another clone is held, cleanup must keep the entry
        let extra_waiter = lock.clone();
        cache.cleanup_inflight(&key, &lock);
        assert!(cache.inflight.contains_key(&key));

        // Once waiter is dropped, cleanup removes the entry
        drop(extra_waiter);
        cache.cleanup_inflight(&key, &lock);
        assert!(!cache.inflight.contains_key(&key));
    }
}