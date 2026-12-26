use std::fmt::{Debug, Formatter};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use bytes::{Buf, Bytes, BytesMut};
use dashmap::DashMap;
use dav_server::{
    davpath::DavPath,
    fs::{
        DavDirEntry, DavFile, DavFileSystem, DavMetaData, FsError, FsFuture, FsStream, OpenOptions,
        ReadDirMeta,
    },
};
use futures_util::future::{ready, FutureExt};
use tracing::{debug, error, info, trace, warn};
use crate::{
    cache::Cache,
    drive::{QuarkDrive, QuarkFile},
};
use bytes::BufMut;

use md5::Context as Md5Context;
use sha1::Sha1;
use tokio::io::AsyncWriteExt;

use sha1::Digest;
use tokio::fs::File;

use crate::drive::model::{Callback, UpAuthAndCommitRequest, UpPartMethodRequest};
use tokio::io::AsyncReadExt;

#[derive(Clone, Default)]
struct UploadTracker {
    active: Arc<AtomicUsize>,
    notify: Arc<tokio::sync::Notify>,
}

struct UploadGuard {
    tracker: UploadTracker,
}

impl Drop for UploadGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.tracker.notify.notify_waiters();
        }
    }
}

impl UploadTracker {
    fn begin(&self) -> UploadGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        UploadGuard {
            tracker: self.clone(),
        }
    }

    async fn wait_all(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining_active = self.active.load(Ordering::SeqCst);
            if remaining_active == 0 {
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                warn!(
                    remaining = remaining_active,
                    "shutdown wait timed out with active background uploads"
                );
                return;
            }
            info!(
                active = remaining_active,
                "waiting for background uploads to finish..."
            );
            let notified = self.notify.notified();
            if self.active.load(Ordering::SeqCst) == 0 {
                return;
            }
            if tokio::time::timeout(deadline - now, notified)
                .await
                .is_err()
            {
                let still_active = self.active.load(Ordering::SeqCst);
                if still_active > 0 {
                    warn!(
                        remaining = still_active,
                        "shutdown wait timed out with active background uploads"
                    );
                }
                return;
            }
        }
    }
}

#[derive(Clone)]
pub struct QuarkDriveFileSystem {
    pub(crate) drive: QuarkDrive,
    pub(crate) dir_cache: Cache,
    /// 已拉回的分块，按 (fid, 块号) 共享。见 prefetch.rs——**必须在这一层**，
    /// 因为 dav-server 每个请求都新建一个 DavFile，挂在句柄上会随连接一起丢掉。
    pub(crate) chunk_cache: crate::prefetch::ChunkCache,
    uploading: Arc<DashMap<String, Vec<QuarkFile>>>,
    upload_tracker: UploadTracker,
    pub(crate) root: PathBuf,
    no_trash: bool,
    read_only: bool,
    upload_buffer_size: usize,
    skip_upload_same_size: bool,
    prefer_http_download: bool,
    upload_wait_timeout: u64,
    prefetch_ahead: usize,
}

impl QuarkDriveFileSystem {
    #[allow(clippy::too_many_arguments)]
    pub fn new(drive: QuarkDrive, root: String, cache_size: u64, cache_ttl: u64) -> Result<Self> {
        let dir_cache = Cache::new(cache_size, cache_ttl, drive.clone());
        debug!("dir cache initialized");
        let root = if root.starts_with('/') {
            PathBuf::from(root)
        } else {
            Path::new("/").join(root)
        };
        Ok(Self {
            drive,
            dir_cache,
            chunk_cache: crate::prefetch::new_chunk_cache(crate::prefetch::DEFAULT_CACHE_BYTES),
            uploading: Arc::new(DashMap::new()),
            upload_tracker: UploadTracker::default(),
            root,
            no_trash: false,
            read_only: false,
            upload_buffer_size: 16 * 1024 * 1024,
            skip_upload_same_size: false,
            prefer_http_download: false,
            upload_wait_timeout: 280,
            prefetch_ahead: crate::prefetch::AHEAD,
        })
    }

    pub fn set_prefetch_ahead(&mut self, prefetch_ahead: usize) -> &mut Self {
        self.prefetch_ahead = prefetch_ahead;
        self
    }

    pub async fn wait_active_uploads(&self, timeout: Duration) {
        self.upload_tracker.wait_all(timeout).await;
    }

    /// 分块预取缓存的上限（字节）。0 = 关掉缓存（每个窗口各拉各的）。
    ///
    /// 和其它选项一样做成 setter 而不是 `new` 的参数：`new` 的签名是这个库的
    /// 公开面，为一个可选项去动它，所有调用方都得跟着改。
    pub fn set_chunk_cache_bytes(&mut self, bytes: u64) -> &mut Self {
        self.chunk_cache = crate::prefetch::new_chunk_cache(bytes);
        self
    }

    pub fn set_read_only(&mut self, read_only: bool) -> &mut Self {
        self.read_only = read_only;
        self
    }

    pub fn set_no_trash(&mut self, no_trash: bool) -> &mut Self {
        self.no_trash = no_trash;
        self
    }

    pub fn set_upload_buffer_size(&mut self, upload_buffer_size: usize) -> &mut Self {
        self.upload_buffer_size = upload_buffer_size;
        self
    }

    pub fn set_skip_upload_same_size(&mut self, skip_upload_same_size: bool) -> &mut Self {
        self.skip_upload_same_size = skip_upload_same_size;
        self
    }

    pub fn set_prefer_http_download(&mut self, prefer_http_download: bool) -> &mut Self {
        self.prefer_http_download = prefer_http_download;
        self
    }

    pub fn set_upload_wait_timeout(&mut self, upload_wait_timeout: u64) -> &mut Self {
        self.upload_wait_timeout = upload_wait_timeout;
        self
    }
    fn list_uploading_files(&self, parent_file_path: &str) -> Vec<QuarkFile> {
        self.uploading
            .get(parent_file_path)
            .map(|val_ref| val_ref.value().clone())
            .unwrap_or_default()
    }

    fn remove_uploading_file(&self, parent_file_path: &str, file_name: &str) {
        if let Some(mut files) = self.uploading.get_mut(parent_file_path)
            && let Some(index) = files.iter().position(|x| x.file_name == file_name)
        {
            files.swap_remove(index);
        }
    }

    async fn find_in_cache(&self, path: &Path) -> Result<Option<QuarkFile>, FsError> {
        if let Some(parent) = path.parent() {
            let parent_str = parent.to_string_lossy();
            let file_name = path
                .file_name()
                .ok_or(FsError::NotFound)?
                .to_string_lossy()
                .into_owned();
            let file = self.dir_cache.get_or_insert(&parent_str).await.and_then(|files| {
                for file in &files {
                    if file.file_name == file_name {
                        return Some(file.clone());
                    }
                }
                None
            });
            Ok(file)
        } else {
            let root = QuarkFile::new_root();
            Ok(Some(root))
        }
    }

    pub(crate) async fn get_file(&self, path: PathBuf) -> Result<Option<QuarkFile>, FsError> {
        let file = self.find_in_cache(&path).await?;
        if let Some(file) = file {
            trace!(path = %path.display(), file_id = %file.fid, "file found in cache");
            Ok(Some(file))
        } else {
            // find in drive
            Ok(None)
        }
    }


    pub(crate) async fn get_file_md5_for_path(&self, path: &Path) -> Option<String> {
        let file = self.get_file(path.to_path_buf()).await.ok()??;
        if file.dir || file.fid.is_empty() {
            return None;
        }
        // Try cached md5 first (populated by get_download_urls during file serving)
        if let Some(md5) = self.drive.get_cached_md5(&file.fid) {
            return Some(md5);
        }
        // Fall back to API call
        self.drive.get_file_md5(&file.fid).await.ok()?
    }

    fn normalize_dav_path(&self, dav_path: &DavPath) -> PathBuf {
        let path = dav_path.as_pathbuf();
        if self.root.parent().is_none() || path.starts_with(&self.root) {
            return path;
        }
        let rel_path = dav_path.as_rel_ospath();
        if rel_path == Path::new("") {
            return self.root.clone();
        }
        self.root.join(rel_path)
    }
}

fn sanitize_temp_filename(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            _ => c,
        })
        .collect()
}

fn compute_seek_pos(current_pos: u64, file_size: u64, pos: SeekFrom) -> Result<u64, FsError> {
    match pos {
        SeekFrom::Start(p) => Ok(p),
        SeekFrom::End(offset) => file_size.checked_add_signed(offset).ok_or(FsError::GeneralFailure),
        SeekFrom::Current(offset) => {
            current_pos.checked_add_signed(offset).ok_or(FsError::GeneralFailure)
        }
    }
}

/// 覆写上传完成后删除旧文件并将新临时文件重命名为目标名称，避免上传失败时误删原文件。
async fn finalize_overwrite(
    drive: &QuarkDrive,
    old_fid: &str,
    new_fid: &str,
    target_name: &str,
    no_trash: bool,
) -> Result<(), FsError> {
    drive
        .remove_file(old_fid, !no_trash)
        .await
        .map_err(|err| {
            error!(old_fid = %old_fid, target_name = %target_name, error = %err, "failed to remove old file after overwrite upload");
            FsError::GeneralFailure
        })?;
    drive.rename_file(new_fid, target_name).await.map_err(|err| {
        error!(new_fid = %new_fid, target_name = %target_name, error = %err, "failed to rename uploaded file into place");
        FsError::GeneralFailure
    })?;
    Ok(())
}

impl DavFileSystem for QuarkDriveFileSystem {
    fn open<'a>(
        &'a self,
        dav_path: &'a DavPath,
        options: OpenOptions,
    ) -> FsFuture<'a, Box<dyn DavFile>> {
        let path = self.normalize_dav_path(dav_path);
        let mode = if options.write { "write" } else { "read" };
        debug!(path = %path.display(), mode = %mode, "fs: open");
        async move {
            if options.append {
                // Can't support open in write-append mode
                error!(path = %path.display(), "unsupported write-append mode");
                return Err(FsError::NotImplemented);
            }
            let parent_path = path.parent().ok_or(FsError::NotFound)?;
            let parent_file = self
                .get_file(parent_path.to_path_buf())
                .await?
                .ok_or(FsError::NotFound)?;
            let sha1 = options.checksum.and_then(|c| {
                if let Some((algo, hash)) = c.split_once(':') {
                    if algo.eq_ignore_ascii_case("sha1") {
                        Some(hash.to_string())
                    } else {
                        None
                    }
                } else {
                    None
                }
            });

            let mut dav_file = if let Some(file) = self.get_file(path.clone()).await? {
                if options.write && options.create_new {
                    return Err(FsError::Exists);
                }
                if options.write && self.read_only {
                    return Err(FsError::Forbidden);
                }
                QuarkDavFile::new(
                    self.clone(),
                    file,
                    parent_file.fid,
                    parent_path.to_path_buf(),
                    // Always start at 0: consume_buf() accumulates the actual bytes written
                    0u64,
                    options.write,
                )
            } else if options.write && (options.create || options.create_new) {
                if self.read_only {
                    return Err(FsError::Forbidden);
                }

                let size = options.size;
                let name = dav_path
                    .file_name()
                    .ok_or(FsError::GeneralFailure)?
                    .to_string();

                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();

                let parent_key = crate::cache::normalize_cache_key(&parent_path.to_string_lossy());
                let file = QuarkFile {
                    fid: "".to_string(),
                    file_name: name,
                    pdir_fid: parent_file.fid.clone(),
                    size: size.unwrap_or(0),
                    format_type: "application/octet-stream".to_string(),
                    status: 1,
                    dir: false,
                    file: true,
                    content_hash: sha1,
                    created_at: now as u64,
                    updated_at: now as u64,
                    download_url: None,
                    parent_path: Some(parent_key.clone()),
                };

                let mut uploading = self.uploading.entry(parent_key).or_default();
                uploading.push(file.clone());
                QuarkDavFile::new(
                    self.clone(),
                    file,
                    parent_file.fid,
                    parent_path.to_path_buf(),
                    // The client will not provide the size of large files,
                    // So the size is calculated uniformly by the post program
                    0u64,
                    true,
                )
            } else {
                return Err(FsError::NotFound);
            };
            dav_file.http_download = self.prefer_http_download;
            Ok(Box::new(dav_file) as Box<dyn DavFile>)
        }
            .boxed()
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        _meta: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        let path = self.normalize_dav_path(path);
        debug!(path = %path.display(), "fs: read_dir");
        async move {
            let files = self
                .dir_cache
                .get_or_insert(&path.to_string_lossy())
                .await
                .ok_or(FsError::NotFound)?;

            // 创建包含结果的向量
            let mut v: Vec<Result<Box<dyn DavDirEntry>, FsError>> = Vec::with_capacity(files.len());

            // 将每个文件转换为 trait 对象
            for file in files {
                v.push(Ok(Box::new(file))); // 现在类型匹配了
            }

            // 创建流并装箱
            let stream = futures_util::stream::iter(v);
            Ok(Box::pin(stream) as FsStream<Box<dyn DavDirEntry>>)
        }
            .boxed()
    }

    fn metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        let mut path = self.normalize_dav_path(path);
        if path.as_path().to_str() == Some("0") {
            // root path
            debug!("fs: metadata for root");
            path = PathBuf::from("/");
        }
        debug!(path = %path.display(), "fs: metadata");
        async move {
            // if root return
            if path == self.root {
                debug!("fs: metadata for root");
                let root_file = QuarkFile::new_root();
                return Ok(Box::new(root_file) as Box<dyn DavMetaData>);
            }

            // if not found in cache, get from uploading files: self.fs.uploading
            let mut file = self.get_file(path.clone()).await.unwrap_or(None);
            if file.is_none() {
                let parent_path = path.parent().ok_or(FsError::NotFound)?;
                let parent_key = crate::cache::normalize_cache_key(&parent_path.to_string_lossy());
                if let Some(target_name) = path.file_name().and_then(|n| n.to_str()) {
                    file = self
                        .list_uploading_files(&parent_key)
                        .into_iter()
                        .find(|f| f.file_name == target_name);
                }
            }

            let file = file.ok_or(FsError::NotFound)?;

            Ok(Box::new(file) as Box<dyn DavMetaData>)
        }
            .boxed()
    }
    fn have_props<'a>(
        &'a self,
        _path: &'a DavPath,
    ) -> std::pin::Pin<Box<dyn futures_util::Future<Output = bool> + Send + 'a>> {
        Box::pin(ready(true))
    }

    fn get_prop(&self, dav_path: &DavPath, prop: dav_server::fs::DavProp) -> FsFuture<'_, Vec<u8>> {
        let path = self.normalize_dav_path(dav_path);
        let prop_name = match prop.prefix.as_ref() {
            Some(prefix) => format!("{}:{}", prefix, prop.name),
            None => prop.name.to_string(),
        };
        debug!(path = %path.display(), prop = %prop_name, "fs: get_prop");
        async move {
            if prop.namespace.as_deref() == Some("http://owncloud.org/ns")
                && prop.name == "checksums"
            {
                let file = self.get_file(path).await?.ok_or(FsError::NotFound)?;
                if let Some(sha1) = file.content_hash {
                    let xml = format!(
                        r#"<?xml version="1.0"?>
                        <oc:checksums xmlns:d="DAV:" xmlns:nc="http://nextcloud.org/ns" xmlns:oc="http://owncloud.org/ns">
                            <oc:checksum>sha1:{}</oc:checksum>
                        </oc:checksums>
                    "#,
                        sha1
                    );
                    return Ok(xml.into_bytes());
                }
            }
            Err(FsError::NotImplemented)
        }
            .boxed()
    }

    fn get_quota(&self) -> FsFuture<'_, (u64, Option<u64>)> {
        debug!("fs: get_quota");
        async move {
            let (used, total) = self.drive.get_quota().await.map_err(|err| {
                error!(error = %err, "get quota failed");
                FsError::GeneralFailure
            })?;
            Ok((used, Some(total)))
        }
            .boxed()
    }

    fn create_dir<'a>(&'a self, dav_path: &'a DavPath) -> FsFuture<'a, ()> {
        let path = self.normalize_dav_path(dav_path);
        debug!(path = %path.display(), "fs: create_dir");
        async move {
            if self.read_only {
                return Err(FsError::Forbidden);
            }
            let parent_path = path.parent().ok_or(FsError::NotFound)?;
            let parent_file = self
                .get_file(parent_path.to_path_buf())
                .await?
                .ok_or(FsError::NotFound)?;
            if !parent_file.dir {
                return Err(FsError::Forbidden);
            }
            // check if the folder already exists
            if self.get_file(path.clone()).await?.is_some() {
                return Err(FsError::Exists);
            }
            if let Some(name) = path.file_name() {
                self.dir_cache.invalidate(parent_path).await;
                let name = name.to_string_lossy().into_owned();
                self.drive
                    .create_folder(&parent_file.fid, &name)
                    .await
                    .map_err(|err| {
                        error!(path = %path.display(), error = %err, "create folder failed");
                        FsError::GeneralFailure
                    })?;
                // sleep 1s for quark server to update cache
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                self.dir_cache.invalidate(&path).await;
                self.dir_cache.invalidate_parent(&path).await;
                Ok(())
            } else {
                Err(FsError::Forbidden)
            }
        }
            .boxed()
    }


    fn remove_dir<'a>(&'a self, dav_path: &'a DavPath) -> FsFuture<'a, ()> {
        let path = self.normalize_dav_path(dav_path);
        debug!(path = %path.display(), "fs: remove_dir");
        async move {
            if self.read_only {
                return Err(FsError::Forbidden);
            }

            let file = self
                .get_file(path.clone())
                .await?
                .ok_or(FsError::NotFound)?;
            if !file.dir {
                return Err(FsError::Forbidden);
            }
            self.drive
                .remove_file(&file.fid, !self.no_trash)
                .await
                .map_err(|err| {
                    error!(path = %path.display(), error = %err, "remove directory failed");
                    FsError::GeneralFailure
                })?;
            // sleep 1s for quark server to update cache
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            self.dir_cache.invalidate(&path).await;
            self.dir_cache.invalidate_parent(&path).await;
            Ok(())
        }
            .boxed()
    }

    fn remove_file<'a>(&'a self, dav_path: &'a DavPath) -> FsFuture<'a, ()> {
        let path = self.normalize_dav_path(dav_path);
        debug!(path = %path.display(), "fs: remove_file");
        async move {
            if self.read_only {
                return Err(FsError::Forbidden);
            }

            let file = self
                .get_file(path.clone())
                .await?
                .ok_or(FsError::NotFound)?;
            if !file.file {
                return Err(FsError::Forbidden);
            }
            self.drive
                .remove_file(&file.fid, !self.no_trash)
                .await
                .map_err(|err| {
                    error!(path = %path.display(), error = %err, "remove file failed");
                    FsError::GeneralFailure
                })?;
            // sleep 1s for quark server to update cache
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            self.dir_cache.invalidate_parent(&path).await;
            Ok(())
        }
            .boxed()
    }

    fn copy<'a>(&'a self, _from_dav: &'a DavPath, _to_dav: &'a DavPath) -> FsFuture<'a, ()> {
        // not support by quark api
        async move {
            Err(FsError::NotImplemented)
        }.boxed()
    }

    fn rename<'a>(&'a self, from_dav: &'a DavPath, to_dav: &'a DavPath) -> FsFuture<'a, ()> {
        let from = self.normalize_dav_path(from_dav);
        let to = self.normalize_dav_path(to_dav);
        debug!(from = %from.display(), to = %to.display(), "fs: rename");
        async move {
            if self.read_only {
                return Err(FsError::Forbidden);
            }

            let is_dir;
            if from.parent() == to.parent() {
                // rename
                if let Some(name) = to.file_name() {
                    let file = self
                        .get_file(from.clone())
                        .await?
                        .ok_or(FsError::NotFound)?;
                    is_dir = file.dir;
                    let name = name.to_string_lossy().into_owned();
                    self.drive
                        .rename_file(&file.fid, &name)
                        .await
                        .map_err(|err| {
                            error!(from = %from.display(), to = %to.display(), error = %err, "rename file failed");
                            FsError::GeneralFailure
                        })?;
                } else {
                    return Err(FsError::Forbidden);
                }
            } else {
                // move
                let file = self
                    .get_file(from.clone())
                    .await?
                    .ok_or(FsError::NotFound)?;
                is_dir = file.dir;
                let to_parent = to.parent().ok_or(FsError::NotFound)?;
                let to_parent_file = self
                    .get_file(to_parent.to_path_buf())
                    .await?
                    .ok_or(FsError::NotFound)?;
                let new_name = to_dav.file_name();
                self.drive
                    .move_file(&file.fid, &to_parent_file.fid)
                    // then rename ...
                    .await
                    .map_err(|err| {
                        error!(from = %from.display(), to = %to.display(), error = %err, "move file failed");
                        FsError::GeneralFailure
                    })?;
                if let Some(to_name) = new_name
                    && let Some(from_name) = from_dav.file_name()
                    && from_name != to_name
                {
                    self.drive
                        .rename_file(&file.fid, to_name)
                        .await
                        .map_err(|err| {
                            error!(from = %from.display(), to = %to.display(), error = %err, "rename file after move failed");
                            FsError::GeneralFailure
                        })?;
                }
            }

            // sleep 1s for quark server to update cache
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if is_dir {
                self.dir_cache.invalidate(&from).await;
            }
            self.dir_cache.invalidate_parent(&from).await;
            self.dir_cache.invalidate_parent(&to).await;
            Ok(())
        }
            .boxed()
    }

}

#[derive(Debug, Clone)]
struct UploadState {
    size: u64,
    buffer: BytesMut,
    chunk_count: u64,
    chunk_size: u64,
    upload_id: String,
    upload_url: String,
    task_id: String,
    temp_file_path: String,
    is_finished: bool,
    bucket: String,
    obj_key: String,
    mime_type: String,
    auth_info: String,
    callback: Option<Callback>,
    is_uploading: bool,
}

impl Default for UploadState {
    fn default() -> Self {
        Self {
            size: 0,
            buffer: BytesMut::new(),
            chunk_count: 0,
            chunk_size: 0,
            upload_id: String::new(),
            upload_url: "".to_string(),
            task_id: "".to_string(),
            temp_file_path: "".to_string(),
            is_finished: false,
            bucket: "".to_string(),
            obj_key: "".to_string(),
            mime_type: "application/octet-stream".to_string(),
            auth_info: "".to_string(),
            callback: None,
            is_uploading: false,
        }
    }
}

struct QuarkDavFile {
    fs: QuarkDriveFileSystem,
    file: QuarkFile,
    parent_file_id: String,
    parent_dir: PathBuf,
    current_pos: u64,
    upload_state: UploadState,
    temp_file: Option<File>,
    is_write_mode: bool,
    handed_off_to_bg: bool,
    http_download: bool,
    /// 滑动窗口预取器。见 prefetch.rs——单流被夸克压在 10 Mbps，并发能到 300。
    prefetch: Option<crate::prefetch::Prefetcher>,
    md5_ctx: Md5Context,
    sha1_ctx: Sha1,
}

impl Drop for QuarkDavFile {
    fn drop(&mut self) {
        if self.is_write_mode && !self.upload_state.is_finished && !self.handed_off_to_bg {
            // Windows 上须先释放写句柄才能删除临时文件
            self.temp_file = None;
            if !self.upload_state.temp_file_path.is_empty() {
                let _ = std::fs::remove_file(&self.upload_state.temp_file_path);
            }
            if let Some(parent_path) = self.file.parent_path.as_deref() {
                let parent_key = crate::cache::normalize_cache_key(parent_path);
                self.fs
                    .remove_uploading_file(&parent_key, &self.file.file_name);
            }
        }
    }
}

impl Debug for QuarkDavFile {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarkDavFile")
            .field("file", &self.file)
            .field("parent_file_id", &self.parent_file_id)
            .field("current_pos", &self.current_pos)
            .field("upload_state", &self.upload_state)
            .field("is_write_mode", &self.is_write_mode)
            .field("handed_off_to_bg", &self.handed_off_to_bg)
            .finish()
    }
}

impl QuarkDavFile {

    fn new(
        fs: QuarkDriveFileSystem,
        file: QuarkFile,
        parent_file_id: String,
        parent_dir: PathBuf,
        size: u64,
        is_write_mode: bool,
    ) -> Self {
        Self {
            fs,
            file,
            parent_file_id,
            parent_dir,
            current_pos: 0,
            prefetch: None,
            upload_state: UploadState {
                size,
                ..Default::default()
            },
            temp_file: None,
            is_write_mode,
            handed_off_to_bg: false,
            http_download: false,
            md5_ctx: Md5Context::new(),
            sha1_ctx: Sha1::default(),
        }
    }

    async fn prepare_for_upload(&mut self) -> Result<bool, FsError> {
        if self.upload_state.is_finished {
            return Ok(false);
        }
        if !self.upload_state.is_uploading {
            self.upload_state.is_uploading = true;
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let temp_path = std::env::temp_dir().join(format!(
                "quarkdrive_{}_{}_{}",
                std::process::id(),
                timestamp,
                sanitize_temp_filename(&self.file.file_name)
            ));
            let file = tokio::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&temp_path)
                .await
                .map_err(|e| {
                    error!(path = %temp_path.display(), error = %e, "failed to create temp file");
                    FsError::GeneralFailure
                })?;
            self.temp_file = Some(file);
            self.upload_state.temp_file_path = temp_path.to_string_lossy().into_owned();
        }
        Ok(true)
    }

    async fn do_flush(&mut self) -> Result<(), FsError> {
        // 先将内存缓冲中剩余的数据刷入临时文件并关闭写句柄
        self.consume_buf().await?;
        if let Some(mut f) = self.temp_file.take() {
            f.flush().await.map_err(|e| {
                error!(file_name = %self.file.file_name, error = %e, "flush temp file failed");
                FsError::GeneralFailure
            })?;
        }
        let size = self.upload_state.size;

        // Compute final SHA-1 and MD5 (all data has been written)
        let sha1 = format!("{:x}", self.sha1_ctx.clone().finalize());
        let md5 = format!("{:x}", self.md5_ctx.clone().compute());

        // If old file exists, compare hash before overwriting.
        // We do NOT delete old_fid until the new file upload finishes safely.
        let mut old_fid: Option<String> = None;
        let mut upload_name = self.file.file_name.clone();
        if !self.file.fid.is_empty() {
            // Fetch the cloud file's MD5 via download API and compare
            match self.fs.drive.get_file_md5(&self.file.fid).await {
                Ok(Some(cloud_md5)) if cloud_md5.eq_ignore_ascii_case(&md5) => {
                    debug!(file_name = %self.file.file_name, md5 = %md5,
                           "skip uploading: content hash unchanged");
                    self.upload_state.is_finished = true;
                    self.after_flush().await?;
                    return Ok(());
                }
                Ok(_) => {
                    // MD5 differs or not available, proceed with upload
                }
                Err(err) => {
                    // Failed to get MD5, proceed with upload anyway
                    debug!(file_name = %self.file.file_name, error = %err,
                           "failed to get cloud file md5, proceeding with upload");
                }
            }
            if self.fs.skip_upload_same_size && self.file.size == size {
                debug!(file_name = %self.file.file_name, size = size,
                       "skip uploading: same size");
                self.upload_state.is_finished = true;
                self.after_flush().await?;
                return Ok(());
            }
            let ts_millis = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            old_fid = Some(self.file.fid.clone());
            upload_name = format!(".{}.quarkdrive_tmp_{}", self.file.file_name, ts_millis);
        }

        // up_pre
        let res = self
            .fs
            .drive
            .up_pre(&upload_name, size, &self.parent_file_id)
            .await
            .map_err(|err| {
                error!(file_name = %self.file.file_name, error = %err, "create file with proof failed");
                FsError::GeneralFailure
            })?;

        let new_fid = res.data.fid.clone();
        if res.data.finish {
            // 秒传
            if let Some(ref old) = old_fid {
                finalize_overwrite(
                    &self.fs.drive,
                    old,
                    &new_fid,
                    &self.file.file_name,
                    self.fs.no_trash,
                )
                .await?;
            }
            self.file.fid = new_fid;
            self.upload_state.is_finished = true;
            self.after_flush().await?;
            return Ok(());
        }
        self.upload_state.auth_info = res.data.auth_info;
        self.upload_state.callback = Some(res.data.callback.clone());
        self.upload_state.task_id = res.data.task_id.clone();
        self.upload_state.upload_url =
            res.data.upload_url
                .strip_prefix("https://")
                .or_else(|| res.data.upload_url.strip_prefix("http://"))
                .unwrap_or(&res.data.upload_url)
                .to_string();
        self.upload_state.bucket = res.data.bucket;
        self.upload_state.obj_key = res.data.obj_key;
        if !res.data.format_type.is_empty() {
            self.upload_state.mime_type = res.data.format_type;
        }

        self.file.fid = new_fid.clone();

        if size > 0 && res.metadata.part_size == 0 {
            error!(file_name = %self.file.file_name, "upload pre returned zero part_size");
            return Err(FsError::GeneralFailure);
        }
        self.upload_state.chunk_size = res.metadata.part_size;
        let chunk_count = if size == 0 {
            1
        } else {
            size.div_ceil(res.metadata.part_size)
        };
        self.upload_state.chunk_count = chunk_count;
        let concurrency = if chunk_count <= 1 {
            1
        } else {
            (res.metadata.part_thread as usize).clamp(1, 4)
        };
        let Some(upload_id) = res.data.upload_id else {
            error!("create file with proof failed: missing upload_id");
            return Err(FsError::GeneralFailure);
        };
        self.upload_state.upload_id = upload_id;

        // up_hash (reuse already-computed md5 and sha1)
        let task_id = self.upload_state.task_id.clone();
        let res = self.fs.drive.up_hash(&md5, &sha1, &task_id).await.map_err(|err| {
            error!(file_id = %self.file.fid, file_name = %self.file.file_name, error = %err, "hash file failed");
            FsError::GeneralFailure
        })?;
        if res.data.finish {
            if let Some(ref old) = old_fid {
                finalize_overwrite(
                    &self.fs.drive,
                    old,
                    &new_fid,
                    &self.file.file_name,
                    self.fs.no_trash,
                )
                .await?;
            }
            self.upload_state.is_finished = true;
            self.after_flush().await?;
            return Ok(());
        }
        // Spawn upload task so it won't be cancelled if client disconnects.
        // We still await the result — if the client stays connected, it gets the real result.
        // If the client disconnects (e.g. timeout), the spawned task continues uploading.
        let drive = self.fs.drive.clone();
        let upload_state = self.upload_state.clone();
        let file_name = self.file.file_name.clone();
        let parent_path = self
            .file
            .parent_path
            .as_ref()
            .ok_or(FsError::GeneralFailure)?
            .clone();
        let parent_path = crate::cache::normalize_cache_key(&parent_path);
        let parent_dir = self.parent_dir.clone();
        let fs = self.fs.clone();
        let no_trash = self.fs.no_trash;
        let _upload_guard = self.fs.upload_tracker.begin();

        self.handed_off_to_bg = true;
        let handle = tokio::spawn(async move {
            let _upload_guard = _upload_guard;
            let temp_path = upload_state.temp_file_path.clone();
            let upload_result: Result<(), FsError> = async {
                let chunk_size = upload_state.chunk_size as usize;
                let chunk_count = upload_state.chunk_count;
                let mut etags = vec![String::new(); chunk_count as usize];

                let mime_type = upload_state.mime_type.clone();
                let obj_key = upload_state.obj_key.clone();
                let bucket = upload_state.bucket.clone();
                let task_id = upload_state.task_id.clone();
                let upload_id = upload_state.upload_id.clone();
                let upload_url = upload_state.upload_url.clone();
                let auth_info = upload_state.auth_info.clone();

                let mut early_finished = false;
                if upload_state.size == 0 {
                    let utc_time = chrono::Utc::now()
                        .format("%a, %d %b %Y %H:%M:%S GMT")
                        .to_string();
                    let auth_meta = drive
                        .up_part_auth_meta(&mime_type, &utc_time, &bucket, &obj_key, 1, &upload_id)
                        .await
                        .map_err(|err| {
                            error!(file_name = %file_name, error = %err, "get upload part auth meta failed");
                            FsError::GeneralFailure
                        })?;
                    let auth_res = drive.auth(&auth_info, &auth_meta, &task_id).await.map_err(|err| {
                        error!(file_name = %file_name, error = %err, "auth upload part failed");
                        FsError::GeneralFailure
                    })?;
                    let up_req = UpPartMethodRequest {
                        auth_key: auth_res.data.auth_key,
                        mime_type: mime_type.clone(),
                        utc_time,
                        bucket: bucket.clone(),
                        upload_url: upload_url.clone(),
                        obj_key: obj_key.clone(),
                        part_number: 1,
                        upload_id: upload_id.clone(),
                        part_bytes: Vec::new(),
                    };
                    let res = drive.up_part(up_req).await.map_err(|err| {
                        error!(file_name = %file_name, error = %err, "upload empty file chunk failed");
                        FsError::GeneralFailure
                    })?;
                    let etag = res.ok_or_else(|| {
                        error!(file_name = %file_name, "upload empty file chunk missing etag");
                        FsError::GeneralFailure
                    })?;
                    if etag == "finish" {
                        early_finished = true;
                    } else {
                        etags[0] = etag;
                    }
                } else {
                    let file = File::open(&temp_path).await.map_err(|err| {
                        error!(file_name = %file_name, error = %err, "open temp file failed");
                        FsError::GeneralFailure
                    })?;
                    let mut file = tokio::io::BufReader::new(file);
                    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency));
                    let mut join_set = tokio::task::JoinSet::new();

                    for chunk_idx in 1..=chunk_count {
                        // 先拿并发许可再读盘，将内存占用严格限制在 concurrency 个分块内
                        let permit = sem.clone().acquire_owned().await.map_err(|err| {
                            error!(file_name = %file_name, error = %err, "upload semaphore closed");
                            FsError::GeneralFailure
                        })?;
                        let remaining_bytes =
                            upload_state.size - ((chunk_idx - 1) * chunk_size as u64);
                        let bytes_to_read =
                            std::cmp::min(remaining_bytes, chunk_size as u64) as usize;
                        let mut buf = vec![0u8; bytes_to_read];
                        if let Err(e) = file.read_exact(&mut buf).await {
                            error!(file_name = %file_name, error = %e, "read temp file failed");
                            join_set.abort_all();
                            return Err(FsError::GeneralFailure);
                        }

                        let drive = drive.clone();
                        let file_name = file_name.clone();
                        let mime_type = mime_type.clone();
                        let obj_key = obj_key.clone();
                        let bucket = bucket.clone();
                        let task_id = task_id.clone();
                        let upload_id = upload_id.clone();
                        let upload_url = upload_url.clone();
                        let auth_info = auth_info.clone();

                        join_set.spawn(async move {
                            let _permit = permit;
                            let utc_time = chrono::Utc::now()
                                .format("%a, %d %b %Y %H:%M:%S GMT")
                                .to_string();
                            let auth_meta = drive
                                .up_part_auth_meta(
                                    &mime_type,
                                    &utc_time,
                                    &bucket,
                                    &obj_key,
                                    chunk_idx as u32,
                                    &upload_id,
                                )
                                .await
                                .map_err(|err| {
                                    error!(file_name = %file_name, chunk_idx = chunk_idx, error = %err, "get upload part auth meta failed");
                                    FsError::GeneralFailure
                                })?;
                            let auth_res = drive
                                .auth(&auth_info, &auth_meta, &task_id)
                                .await
                                .map_err(|err| {
                                    error!(file_name = %file_name, chunk_idx = chunk_idx, error = %err, "auth upload part failed");
                                    FsError::GeneralFailure
                                })?;
                            let up_req = UpPartMethodRequest {
                                auth_key: auth_res.data.auth_key,
                                mime_type,
                                utc_time,
                                bucket,
                                upload_url,
                                obj_key,
                                part_number: chunk_idx as u32,
                                upload_id,
                                part_bytes: buf,
                            };
                            let res = drive.up_part(up_req).await.map_err(|err| {
                                error!(file_name = %file_name, chunk_idx = chunk_idx, error = %err, "upload chunk failed");
                                FsError::GeneralFailure
                            })?;
                            let etag = res.ok_or_else(|| {
                                error!(file_name = %file_name, chunk_idx = chunk_idx, "upload chunk missing etag");
                                FsError::GeneralFailure
                            })?;
                            Ok::<(usize, String), FsError>((chunk_idx as usize - 1, etag))
                        });
                    }

                    while let Some(joined) = join_set.join_next().await {
                        match joined {
                            Ok(Ok((idx, etag))) => {
                                if etag == "finish" {
                                    join_set.abort_all();
                                    early_finished = true;
                                    break;
                                }
                                etags[idx] = etag;
                            }
                            Ok(Err(e)) => {
                                join_set.abort_all();
                                return Err(e);
                            }
                            Err(e) => {
                                error!(file_name = %file_name, error = %e, "upload chunk task panicked");
                                join_set.abort_all();
                                return Err(FsError::GeneralFailure);
                            }
                        }
                    }
                }

                if !early_finished {
                    let callback = upload_state.callback.clone().ok_or_else(|| {
                        error!(file_name = %file_name, "missing upload callback");
                        FsError::GeneralFailure
                    })?;
                    let commit_req = UpAuthAndCommitRequest {
                        md5s: etags,
                        callback,
                        bucket,
                        obj_key: obj_key.clone(),
                        upload_id,
                        auth_info,
                        task_id: task_id.clone(),
                        upload_url,
                    };
                    drive.up_auth_and_commit(commit_req).await.map_err(|err| {
                        error!(file_name = %file_name, error = %err, "commit upload failed");
                        FsError::GeneralFailure
                    })?;
                    drive.finish(&obj_key, &task_id).await.map_err(|err| {
                        error!(file_name = %file_name, error = %err, "finish upload failed");
                        FsError::GeneralFailure
                    })?;
                }

                if let Some(ref old) = old_fid {
                    finalize_overwrite(&drive, old, &new_fid, &file_name, no_trash).await?;
                }
                Ok(())
            }
            .await;

            // 无论上传成功或失败，均清理临时文件与 uploading 占位记录
            if !temp_path.is_empty() && tokio::fs::metadata(&temp_path).await.is_ok() {
                let _ = tokio::fs::remove_file(&temp_path).await;
            }
            fs.remove_uploading_file(&parent_path, &file_name);
            if upload_result.is_ok() {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                fs.dir_cache.invalidate(parent_dir.as_path()).await;
            }

            upload_result
        });

        // Wait for upload to complete, but return early if upload_wait_timeout is reached
        // to avoid client timeout. The spawned task continues uploading in the background.
        let upload_wait_timeout = self.fs.upload_wait_timeout;
        if upload_wait_timeout > 0 {
            match tokio::time::timeout(
                std::time::Duration::from_secs(upload_wait_timeout),
                handle,
            ).await {
                Ok(result) => {
                    // Upload finished within timeout, return real result
                    result.map_err(|err| {
                        error!(file_name = %self.file.file_name, error = %err, "upload task join failed");
                        FsError::GeneralFailure
                    })??;
                }
                Err(_) => {
                    // Timeout reached, upload continues in background
                    info!(file_name = %self.file.file_name, timeout_secs = upload_wait_timeout,
                          "upload still in progress, returning early to avoid client timeout");
                }
            }
        } else {
            // Wait indefinitely
            handle.await.map_err(|err| {
                error!(file_name = %self.file.file_name, error = %err, "upload task join failed");
                FsError::GeneralFailure
            })??;
        }

        self.upload_state = UploadState::default();
        self.upload_state.is_finished = true;
        Ok(())
    }


    async fn consume_buf(&mut self) -> Result<(), FsError> {
        if self.upload_state.buffer.is_empty() {
            return Ok(());
        }
        let temp_path = self.upload_state.temp_file_path.clone();
        let bytes = self.upload_state.buffer.split().freeze();
        self.upload_state.size += bytes.len() as u64;

        if self.temp_file.is_none() {
            if let Some(parent) = std::path::Path::new(&temp_path).parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = tokio::fs::create_dir_all(parent).await
            {
                error!("create_dir_all failed: {}, path: {:?}", e, parent);
            }
            let file = tokio::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .append(true)
                .open(&temp_path)
                .await
                .map_err(|e| {
                    error!("failed to open file: {}, {}", temp_path, e);
                    FsError::GeneralFailure
                })?;
            self.temp_file = Some(file);
        }

        if let Some(ref mut file) = self.temp_file {
            file.write_all(&bytes).await.map_err(|e| {
                error!(file_name = %self.file.file_name, error = %e, "write to temp file failed");
                FsError::GeneralFailure
            })?;
        }
        self.md5_ctx.consume(&bytes);
        self.sha1_ctx.update(&bytes);
        Ok(())
    }

    async fn delete_temp_file(&self) -> Result<(), FsError> {
        let temp_path = &self.upload_state.temp_file_path;
        if temp_path.is_empty() {
            return Ok(());
        }
        if tokio::fs::metadata(temp_path).await.is_ok()
            && let Err(err) = tokio::fs::remove_file(temp_path).await
        {
            error!(file_id = %self.file.fid, file_name = %self.file.file_name, error = %err, "remove temp file failed");
        }
        Ok(())
    }

    async fn after_flush(&mut self) -> Result<(), FsError> {
        self.temp_file = None;
        self.delete_temp_file().await?;
        if let Some(parent_path) = self.file.parent_path.as_deref() {
            let parent_key = crate::cache::normalize_cache_key(parent_path);
            self.fs.remove_uploading_file(&parent_key, &self.file.file_name);
        }
        self.upload_state = UploadState::default();
        // sleep 2s for quark server to update cache
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        self.fs.dir_cache.invalidate(self.parent_dir.as_path()).await;
        Ok(())
    }

    async fn get_download_url(&self) -> Result<String, FsError> {
        self.fs.drive.get_download_url(&self.file.fid).await.map_err(|err| {
            error!(file_id = %self.file.fid, file_name = %self.file.file_name, error = %err, "get download url failed");
            FsError::GeneralFailure
        })
    }

}

impl DavFile for QuarkDavFile {
    fn metadata(&'_ mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        debug!(file_id = %self.file.fid, file_name = %self.file.file_name, "file: metadata");
        async move {
            let file = self.file.clone();
            Ok(Box::new(file) as Box<dyn DavMetaData>)
        }
            .boxed()
    }

    fn redirect_url(&mut self) -> FsFuture<'_, Option<String>> {
        debug!(file_id = %self.file.fid, file_name = %self.file.file_name, "file: redirect_url");
        async move {
            if self.file.fid.is_empty() {
                return Err(FsError::NotFound);
            }
            let download_url = self
                .fs
                .drive
                .get_download_url(&self.file.fid)
                .await
                .map_err(|err| {
                    error!(file_id = %self.file.fid, file_name = %self.file.file_name, error = %err, "get redirect download url failed");
                    FsError::GeneralFailure
                })?;

            Ok(Some(download_url))
        }
            .boxed()
    }

    fn seek(&mut self, pos: SeekFrom) -> FsFuture<'_, u64> {
        debug!(
            file_id = %self.file.fid,
            file_name = %self.file.file_name,
            pos = ?pos,
            "file: seek"
        );
        async move {
            let new_pos = compute_seek_pos(self.current_pos, self.file.size, pos)?;
            self.current_pos = new_pos;
            Ok(new_pos)
        }
            .boxed()
    }

    /// write file : open -> metadata -> flush -> write_buf/write_byte -> flush
    fn write_buf(&mut self, buf: Box<dyn bytes::Buf + Send>) -> FsFuture<'_, ()> {
        debug!(file_id = %self.file.fid, file_name = %self.file.file_name, "file: write_buf");
        async move {
            if self.prepare_for_upload().await? {
                self.upload_state.buffer.put(buf);
                let flush_threshold = self.fs.upload_buffer_size.max(64 * 1024);
                if self.upload_state.buffer.len() >= flush_threshold {
                    self.consume_buf().await?;
                }
            }
            Ok(())
        }
            .boxed()
    }

    fn write_bytes(&mut self, buf: bytes::Bytes) -> FsFuture<'_, ()> {
        let buf: Box<dyn Buf + Send> = Box::new(buf);
        self.write_buf(buf)
    }

    fn read_bytes(&mut self, count: usize) -> FsFuture<'_, Bytes> {
        debug!(
            file_id = %self.file.fid,
            file_name = %self.file.file_name,
            pos = self.current_pos,
            count = count,
            size = self.file.size,
            "file: read_bytes",
        );
        async move {
            if self.file.fid.is_empty() {
                // upload in progress
                return Err(FsError::NotFound);
            }
            if count == 0 || self.current_pos >= self.file.size {
                return Ok(Bytes::new());
            }
            // 检查现有 URL 是否有效
            let is_valid = self.file.download_url.as_ref()
                .map(|url| !is_url_expired(url))
                .unwrap_or(false);

            if !is_valid {
                let new_url = self.get_download_url().await?;
                self.file.download_url = Some(new_url);
            }
            let download_url = match self.file.download_url.as_ref() {
                Some(url) => url,
                None => {
                    // 详细记录文件信息
                    error!(
                        "文件缺少下载URL: {:?}\n文件元数据: {:#?}",
                        self.file.download_url,
                        self.file);
                    return Err(dav_server::fs::FsError::NotFound);
                }
            };

            if download_url.is_empty() {
                return Err(FsError::NotFound);
            }

            /*
                走预取窗口，而不是原来那种「一次读 = 一次上游请求」。

                后者在夸克这里是最坏的访问模式：单条串行连接被限速压在 ~10 Mbps，
                而同一个文件用 4 个并发拉连续区间实测 303 Mbps（见 prefetch.rs 的
                文件头）。差 30 倍，而且**调 buffer size 和 cache TTL 都碰不到**
                ——那些只改请求的形状，不改并发度。

                窗口只在两种情况下重建：URL 换了（过期重取），或 pos 跳出窗口
                （播放器 seek）。顺序播放时它一直往前滚。
            */
            let url = download_url.clone();
            let size = self.file.size;
            let pos = self.current_pos;

            if self.fs.prefetch_ahead == 0 {
                let clamped_count = std::cmp::min(count as u64, size - pos) as usize;
                let content = self
                    .fs
                    .drive
                    .download(url, Some((pos, clamped_count)))
                    .await
                    .map_err(|_| FsError::NotFound)?;
                self.current_pos += content.len() as u64;
                return Ok(content);
            }

            let usable = self
                .prefetch
                .as_ref()
                .map(|p| p.serves(&url, pos))
                .unwrap_or(false);
            if !usable {
                // 旧窗口在这里被 drop。它的 Drop **不** abort 在途请求：让它们跑完
                // 进共享缓存，下一条连接能直接命中；并发上限由 prefetch.rs 里的
                // DOWNLOAD_SLOTS 信号量兜底。见 Prefetcher 的 Drop 注释。
                self.prefetch = Some(crate::prefetch::Prefetcher::new(
                    self.fs.drive.clone(),
                    url,
                    self.file.fid.clone(),
                    self.fs.chunk_cache.clone(),
                    size,
                    pos,
                    self.fs.prefetch_ahead,
                ));
            }

            let got = self.prefetch.as_mut().unwrap().read(pos, count).await;
            match got {
                Some(content) if !content.is_empty() => {
                    self.current_pos += content.len() as u64;
                    Ok(content)
                }
                _ => {
                    // 预取落空就退回原来那条路：先失效旧直链并尝试刷新一次，
                    // 避免因直链提前过期导致反复失败。
                    warn!(pos = pos, "prefetch miss, falling back to direct range read");
                    self.prefetch = None;
                    self.fs.drive.invalidate_download_url(&self.file.fid).await;
                    let fallback_url = match self.get_download_url().await {
                        Ok(u) => {
                            self.file.download_url = Some(u.clone());
                            u
                        }
                        Err(_) => self.file.download_url.clone().unwrap_or_default(),
                    };
                    let fallback_count = std::cmp::min(count as u64, size - pos) as usize;
                    let content = self
                        .fs
                        .drive
                        .download(fallback_url, Some((pos, fallback_count)))
                        .await
                        .map_err(|_| FsError::NotFound)?;
                    self.current_pos += content.len() as u64;
                    Ok(content)
                }
            }
        }
            .boxed()
    }

    fn flush(&mut self) -> FsFuture<'_, ()> {
        debug!(file_id = %self.file.fid, file_name = %self.file.file_name, "file: flush");
        async move {
            if !self.is_write_mode || self.upload_state.is_finished {
                debug!(file_id = %self.file.fid, file_name = %self.file.file_name, "file: flush - skipped");
                return Ok(());
            }

            let res = self.do_flush().await;
            if let Err(err) = res {
                error!(file_id = %self.file.fid, file_name = %self.file.file_name, error = %err, "file: flush failed");
                if !self.handed_off_to_bg {
                    self.after_flush().await?;
                }
                return Err(err);
            }
            Ok(())
        }.boxed()
    }
}



fn is_url_expired(url: &str) -> bool {
    crate::drive::is_url_expired(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_url_expired_with_past_timestamp() {
        // Expires=0 is definitely in the past
        let url = "https://example.com/file?Expires=0";
        assert!(is_url_expired(url));
    }

    #[test]
    fn test_is_url_expired_with_future_timestamp() {
        // Use a timestamp far in the future (year ~2100)
        let url = "https://example.com/file?Expires=4102444800";
        assert!(!is_url_expired(url));
    }

    #[test]
    fn test_is_url_expired_no_expires_param() {
        let url = "https://example.com/file?key=value";
        // No Expires param => not expired (returns false)
        assert!(!is_url_expired(url));
    }

    #[test]
    fn test_is_url_expired_invalid_url() {
        let url = "not a valid url";
        // Invalid URL => not expired (returns false)
        assert!(!is_url_expired(url));
    }

    #[test]
    fn test_is_url_expired_within_60s_buffer() {
        // Get current time + 30 seconds (within the 60s buffer)
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() + 30;
        let url = format!("https://example.com/file?Expires={}", expires);
        // Should be considered expired (within 60s buffer)
        assert!(is_url_expired(&url));
    }

    #[test]
    fn test_is_url_expired_beyond_60s_buffer() {
        // Get current time + 120 seconds (beyond the 60s buffer)
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() + 120;
        let url = format!("https://example.com/file?Expires={}", expires);
        assert!(!is_url_expired(&url));
    }

    #[test]
    fn test_is_url_expired_empty_string() {
        assert!(!is_url_expired(""));
    }

    #[test]
    fn test_is_url_expired_with_multiple_params() {
        // URL with multiple params, Expires in the middle
        let url = "https://example.com/file?OSSAccessKeyId=xxx&Expires=0&Signature=yyy";
        assert!(is_url_expired(url));
    }

    #[test]
    fn test_is_url_expired_exactly_at_boundary() {
        // Get current time + exactly 60 seconds (at boundary)
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() + 60;
        let url = format!("https://example.com/file?Expires={}", expires);
        // current_ts + 60 >= expires → should be expired at boundary
        assert!(is_url_expired(&url));
    }

    #[test]
    fn test_is_url_expired_non_numeric_expires() {
        let url = "https://example.com/file?Expires=not_a_number";
        // Non-numeric Expires should not cause a panic, returns false
        assert!(!is_url_expired(url));
    }

    #[test]
    fn test_sanitize_temp_filename() {
        assert_eq!(sanitize_temp_filename("normal.mp4"), "normal.mp4");
        assert_eq!(sanitize_temp_filename(r"a/b\c:d*e?f"), "a_b_c_d_e_f");
        assert_eq!(sanitize_temp_filename("x\"<y>|z"), "x__y__z");
    }

    #[test]
    fn test_compute_seek_pos_start_current_end() {
        assert_eq!(compute_seek_pos(10, 100, SeekFrom::Start(42)).unwrap(), 42);
        assert_eq!(compute_seek_pos(10, 100, SeekFrom::Current(5)).unwrap(), 15);
        assert_eq!(compute_seek_pos(10, 100, SeekFrom::Current(-10)).unwrap(), 0);
        assert_eq!(compute_seek_pos(10, 100, SeekFrom::End(-20)).unwrap(), 80);
        assert_eq!(compute_seek_pos(10, 100, SeekFrom::End(0)).unwrap(), 100);
        assert!(compute_seek_pos(5, 100, SeekFrom::Current(-6)).is_err());
        assert!(compute_seek_pos(0, 100, SeekFrom::End(-101)).is_err());
    }

    #[tokio::test]
    async fn test_upload_tracker_waits_for_guard_drop() {
        let tracker = UploadTracker::default();
        let guard = tracker.begin();
        let tracker_clone = tracker.clone();
        let waiter = tokio::spawn(async move {
            tracker_clone.wait_all(Duration::from_secs(2)).await;
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!waiter.is_finished());

        drop(guard);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
    }
}