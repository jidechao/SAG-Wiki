//! Multi-tenant dynamic folder creation and HTTP streaming file upload
//! (supports both `application/octet-stream` and `multipart/form-data`).
use super::{
    response,
    tenant::{normalize_logical_path, validate_component, Permission, TenantContext},
    ApiError, HttpResponse,
};
use crate::{
    indexer::{self, IndexRequest},
    service::Service,
    store::path_text,
};
use http_body_util::{BodyExt, Limited};
use hyper::{body::Incoming, header, Request, StatusCode};
use sag_protocol::{EventEnvelope, ServiceEvent};
use serde::Deserialize;
use serde_json::json;
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

const MAX_UPLOAD_BYTES: usize = 512 * 1024 * 1024;
const MAX_JSON_BODY: usize = 1024 * 1024;
const MAX_FORM_FIELD_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateFolderRequest {
    path: String,
}

fn emit_data_changed(service: &Service) {
    let _ = service.events.send((
        None,
        EventEnvelope {
            request_id: None,
            event: ServiceEvent::DataChanged,
        },
    ));
}

fn ensure_root_registered(service: &Service, kb_root_path: &Path) -> Result<String, ApiError> {
    let canon = kb_root_path.canonicalize().map_err(ApiError::internal)?;
    let canon_text = path_text(&canon).map_err(ApiError::internal)?;
    let roots = service.store.roots().map_err(ApiError::internal)?;
    if let Some(existing) = roots.iter().find(|r| {
        Path::new(&r.path)
            .canonicalize()
            .ok()
            .is_some_and(|p| p == canon)
    }) {
        return Ok(existing.path.clone());
    }
    let root = service
        .store
        .add_root(&canon)
        .map_err(ApiError::internal)?;
    let _ = service.scan.send(IndexRequest::ResetWatch {
        root: root.clone(),
    });
    indexer::queue_scan(&service.store, &service.scan, root.clone())
        .map_err(ApiError::internal)?;
    Ok(if root.is_empty() { canon_text } else { root })
}

/// Ensure a directory chain exists under `org_root` without following escaping symlinks.
fn ensure_directory_chain(
    org_root: &Path,
    logical_path: &str,
) -> Result<(PathBuf, PathBuf, bool), ApiError> {
    let mut current = org_root.to_path_buf();
    let mut kb_root = None;
    let mut created_any = false;
    for part in logical_path.split('/') {
        validate_component(part)?;
        current.push(part);
        match fs::create_dir(&current) {
            Ok(()) => {
                created_any = true;
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&current).map_err(ApiError::bad)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ApiError::bad("目标路径与已有文件或符号链接冲突"));
                }
            }
            Err(err) => return Err(ApiError::internal(err)),
        }
        let canon = current.canonicalize().map_err(ApiError::internal)?;
        if !canon.starts_with(org_root) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "path_not_allowed",
                "路径超出当前组织隔离范围",
            ));
        }
        if kb_root.is_none() {
            kb_root = Some(canon);
        }
    }
    let kb_root = kb_root.ok_or_else(|| ApiError::bad("目录路径不能为空"))?;
    let final_dir = current.canonicalize().map_err(ApiError::internal)?;
    Ok((kb_root, final_dir, created_any))
}

pub(super) async fn create_folder(
    request: Request<Incoming>,
    service: &Service,
    tenant: &TenantContext,
) -> Result<HttpResponse, ApiError> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type
        .split(';')
        .next()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(ApiError::bad("Content-Type 必须为 application/json"));
    }
    let bytes = tokio::time::timeout(
        Duration::from_secs(15),
        Limited::new(request.into_body(), MAX_JSON_BODY).collect(),
    )
    .await
    .map_err(|_| ApiError::bad("请求体接收超时"))?
    .map_err(ApiError::bad)?
    .to_bytes();
    let input: CreateFolderRequest = serde_json::from_slice(&bytes).map_err(ApiError::bad)?;
    let logical = normalize_logical_path(&input.path, false)?;
    tenant.check_permission(&logical, Permission::Write)?;

    let org_root = tenant.ensure_org_root(&service.data_dir)?;
    let kb_name = TenantContext::kb_root_name(&logical)?.to_owned();
    let (kb_root, _final_dir, created) = ensure_directory_chain(&org_root, &logical)?;
    ensure_root_registered(service, &kb_root)?;
    emit_data_changed(service);

    Ok(response(
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        json!({
            "path": logical,
            "root": kb_name,
            "created": created
        }),
    ))
}

fn too_large_error() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "upload_too_large",
        "单个文件不能超过 512 MB",
    )
}

fn parse_bool(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    )
}

struct StagedUpload {
    folder: String,
    rel_path: String,
    overwrite: bool,
    size: usize,
    staged: tempfile::NamedTempFile,
}

fn extract_boundary(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("boundary=")
            .or_else(|| trimmed.strip_prefix("BOUNDARY="))
        {
            let unquoted = rest.trim().trim_matches('"');
            if !unquoted.is_empty() {
                return Some(unquoted.to_owned());
            }
        }
    }
    None
}

fn parse_disposition(header_value: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut filename = None;
    for part in header_value.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix("name=") {
            name = Some(v.trim().trim_matches('"').to_owned());
        } else if let Some(v) = trimmed.strip_prefix("filename=") {
            filename = Some(v.trim().trim_matches('"').to_owned());
        }
    }
    (name, filename)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn read_octet_stream_upload(
    mut request: Request<Incoming>,
    org_root: &Path,
    query_folder: Option<String>,
    query_path: Option<String>,
    query_overwrite: bool,
) -> Result<StagedUpload, ApiError> {
    let folder = query_folder.ok_or_else(|| ApiError::bad("缺少 folder 参数"))?;
    let rel_path = query_path.ok_or_else(|| ApiError::bad("缺少 path 参数"))?;
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .is_some_and(|len| len > MAX_UPLOAD_BYTES)
    {
        return Err(too_large_error());
    }
    let staged = tempfile::NamedTempFile::new_in(org_root).map_err(ApiError::internal)?;
    let mut output = tokio::fs::File::from_std(staged.reopen().map_err(ApiError::internal)?);
    let mut size = 0usize;
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(60), request.body_mut().frame())
        .await
        .map_err(|_| ApiError::bad("文件上传超时"))?
    {
        if let Ok(bytes) = frame.map_err(ApiError::bad)?.into_data() {
            size += bytes.len();
            if size > MAX_UPLOAD_BYTES {
                return Err(too_large_error());
            }
            output.write_all(&bytes).await.map_err(ApiError::internal)?;
        }
    }
    output.flush().await.map_err(ApiError::internal)?;
    drop(output);
    Ok(StagedUpload {
        folder,
        rel_path,
        overwrite: query_overwrite,
        size,
        staged,
    })
}

async fn read_multipart_upload(
    mut request: Request<Incoming>,
    boundary: &str,
    org_root: &Path,
    query_folder: Option<String>,
    query_path: Option<String>,
    query_overwrite: bool,
) -> Result<StagedUpload, ApiError> {
    let start_marker = format!("--{boundary}").into_bytes();
    let part_delim = format!("\r\n--{boundary}").into_bytes();
    let header_end = b"\r\n\r\n";

    let mut folder = query_folder;
    let mut rel_path = query_path;
    let mut overwrite = query_overwrite;
    let mut uploaded_filename: Option<String> = None;
    let mut staged_file: Option<(tempfile::NamedTempFile, usize)> = None;

    let mut buf: Vec<u8> = Vec::new();
    let mut eof = false;

    async fn fill_more(
        request: &mut Request<Incoming>,
        buf: &mut Vec<u8>,
        eof: &mut bool,
    ) -> Result<bool, ApiError> {
        if *eof {
            return Ok(false);
        }
        loop {
            match tokio::time::timeout(Duration::from_secs(60), request.body_mut().frame())
                .await
                .map_err(|_| ApiError::bad("文件上传超时"))?
            {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            buf.extend_from_slice(&data);
                            return Ok(true);
                        }
                    }
                }
                Some(Err(err)) => return Err(ApiError::bad(err)),
                None => {
                    *eof = true;
                    return Ok(false);
                }
            }
        }
    }

    // Locate initial boundary
    loop {
        if let Some(pos) = find_bytes(&buf, &start_marker) {
            buf.drain(..pos + start_marker.len());
            break;
        }
        if buf.len() > MAX_FORM_FIELD_BYTES {
            return Err(ApiError::bad("multipart 请求格式无效"));
        }
        if !fill_more(&mut request, &mut buf, &mut eof).await? {
            return Err(ApiError::bad("multipart 缺少分隔边界"));
        }
    }

    loop {
        // Ensure at least 2 bytes to distinguish "--" (closing) vs "\r\n" (next part)
        while buf.len() < 2 {
            if !fill_more(&mut request, &mut buf, &mut eof).await? {
                break;
            }
        }
        if buf.starts_with(b"--") || buf.is_empty() {
            break;
        }
        if buf.starts_with(b"\r\n") {
            buf.drain(..2);
        } else {
            return Err(ApiError::bad("multipart 分隔符格式无效"));
        }

        // Read part headers
        let headers_pos = loop {
            if let Some(pos) = find_bytes(&buf, header_end) {
                break pos;
            }
            if buf.len() > MAX_FORM_FIELD_BYTES {
                return Err(ApiError::bad("multipart 头部过大"));
            }
            if !fill_more(&mut request, &mut buf, &mut eof).await? {
                return Err(ApiError::bad("multipart 头部不完整"));
            }
        };
        let header_text = String::from_utf8_lossy(&buf[..headers_pos]).into_owned();
        buf.drain(..headers_pos + header_end.len());

        let mut field_name = None;
        let mut field_filename = None;
        for line in header_text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-disposition") {
                    let (n, f) = parse_disposition(v);
                    field_name = n;
                    field_filename = f;
                }
            }
        }

        let is_file = field_name.as_deref() == Some("file") || field_filename.is_some();
        if is_file {
            if staged_file.is_some() {
                return Err(ApiError::bad("单次上传仅支持一个 file 字段"));
            }
            if uploaded_filename.is_none() {
                uploaded_filename = field_filename;
            }
            let staged = tempfile::NamedTempFile::new_in(org_root).map_err(ApiError::internal)?;
            let mut output =
                tokio::fs::File::from_std(staged.reopen().map_err(ApiError::internal)?);
            let mut size = 0usize;
            loop {
                if let Some(pos) = find_bytes(&buf, &part_delim) {
                    size += pos;
                    if size > MAX_UPLOAD_BYTES {
                        return Err(too_large_error());
                    }
                    output
                        .write_all(&buf[..pos])
                        .await
                        .map_err(ApiError::internal)?;
                    buf.drain(..pos + part_delim.len());
                    break;
                }
                let keep = part_delim.len().saturating_sub(1);
                if buf.len() > keep {
                    let flush_len = buf.len() - keep;
                    size += flush_len;
                    if size > MAX_UPLOAD_BYTES {
                        return Err(too_large_error());
                    }
                    output
                        .write_all(&buf[..flush_len])
                        .await
                        .map_err(ApiError::internal)?;
                    buf.drain(..flush_len);
                }
                if !fill_more(&mut request, &mut buf, &mut eof).await? {
                    return Err(ApiError::bad("multipart 文件流未正常结束"));
                }
            }
            output.flush().await.map_err(ApiError::internal)?;
            drop(output);
            staged_file = Some((staged, size));
        } else {
            let mut value_bytes = Vec::new();
            loop {
                if let Some(pos) = find_bytes(&buf, &part_delim) {
                    if value_bytes.len() + pos > MAX_FORM_FIELD_BYTES {
                        return Err(ApiError::bad("表单字段内容过大"));
                    }
                    value_bytes.extend_from_slice(&buf[..pos]);
                    buf.drain(..pos + part_delim.len());
                    break;
                }
                let keep = part_delim.len().saturating_sub(1);
                if buf.len() > keep {
                    let take = buf.len() - keep;
                    if value_bytes.len() + take > MAX_FORM_FIELD_BYTES {
                        return Err(ApiError::bad("表单字段内容过大"));
                    }
                    value_bytes.extend_from_slice(&buf[..take]);
                    buf.drain(..take);
                }
                if !fill_more(&mut request, &mut buf, &mut eof).await? {
                    return Err(ApiError::bad("multipart 字段未正常结束"));
                }
            }
            let text = String::from_utf8(value_bytes)
                .map_err(|_| ApiError::bad("表单字段必须为 UTF-8"))?;
            match field_name.as_deref() {
                Some("folder") => folder = Some(text),
                Some("path") => rel_path = Some(text),
                Some("overwrite") => overwrite = parse_bool(Some(&text)),
                _ => {}
            }
        }
    }

    let (staged, size) = staged_file.ok_or_else(|| ApiError::bad("multipart 缺少 file 字段"))?;
    let folder = folder.ok_or_else(|| ApiError::bad("缺少 folder 参数"))?;
    let rel_path = rel_path
        .or(uploaded_filename)
        .ok_or_else(|| ApiError::bad("缺少 path 参数或上传文件名"))?;

    Ok(StagedUpload {
        folder,
        rel_path,
        overwrite,
        size,
        staged,
    })
}

pub(super) async fn upload_file(
    request: Request<Incoming>,
    service: &Service,
    tenant: &TenantContext,
) -> Result<HttpResponse, ApiError> {
    let url = reqwest::Url::parse(&format!("http://localhost{}", request.uri()))
        .map_err(ApiError::bad)?;
    let mut query_folder = None;
    let mut query_path = None;
    let mut query_overwrite = false;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "folder" => query_folder = Some(v.into_owned()),
            "path" => query_path = Some(v.into_owned()),
            "overwrite" => query_overwrite = parse_bool(Some(v.as_ref())),
            _ => {}
        }
    }

    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    // Early permission check when folder is already in query params
    if let Some(ref f) = query_folder {
        let normalized_folder = normalize_logical_path(f, false)?;
        tenant.check_permission(&normalized_folder, Permission::Write)?;
    }

    let org_root = tenant.ensure_org_root(&service.data_dir)?;
    let staged_upload = match media_type.as_str() {
        "application/octet-stream" => {
            read_octet_stream_upload(
                request,
                &org_root,
                query_folder,
                query_path,
                query_overwrite,
            )
            .await?
        }
        "multipart/form-data" => {
            let boundary = extract_boundary(&content_type)
                .ok_or_else(|| ApiError::bad("multipart/form-data 缺少 boundary"))?;
            read_multipart_upload(
                request,
                &boundary,
                &org_root,
                query_folder,
                query_path,
                query_overwrite,
            )
            .await?
        }
        _ => {
            return Err(ApiError::bad(
                "Content-Type 必须为 application/octet-stream 或 multipart/form-data",
            ));
        }
    };

    let folder_logical = normalize_logical_path(&staged_upload.folder, false)?;
    let rel_logical = normalize_logical_path(&staged_upload.rel_path, false)?;
    let full_logical = format!("{folder_logical}/{rel_logical}");

    tenant.check_permission(&folder_logical, Permission::Write)?;
    tenant.check_permission(&full_logical, Permission::Write)?;

    let parts: Vec<&str> = full_logical.split('/').collect();
    let (file_name, parent_parts) = parts
        .split_last()
        .ok_or_else(|| ApiError::bad("文件路径无效"))?;
    let parent_logical = parent_parts.join("/");
    let kb_name = TenantContext::kb_root_name(&full_logical)?.to_owned();

    let (kb_root, parent_dir, _) = ensure_directory_chain(&org_root, &parent_logical)?;
    let root_str = ensure_root_registered(service, &kb_root)?;

    let target_path = parent_dir.join(file_name);
    if service
        .store
        .is_excluded(&target_path)
        .map_err(ApiError::internal)?
    {
        return Err(ApiError::bad("此路径已从知识库移除，请先重新添加"));
    }

    let existed = target_path.exists();
    if staged_upload.overwrite {
        if existed {
            let meta = fs::symlink_metadata(&target_path).map_err(ApiError::bad)?;
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(ApiError::bad("目标路径与已有目录或符号链接冲突"));
            }
        }
        staged_upload
            .staged
            .persist(&target_path)
            .map_err(|e| ApiError::internal(e.error))?;
    } else {
        staged_upload.staged.persist_noclobber(&target_path).map_err(|err| {
            if err.error.kind() == ErrorKind::AlreadyExists {
                ApiError::new(StatusCode::CONFLICT, "file_exists", "同名文件已存在")
            } else {
                ApiError::internal(err.error)
            }
        })?;
    }

    service
        .scan
        .send(IndexRequest::Paths {
            root: root_str,
            paths: vec![target_path],
        })
        .map_err(ApiError::internal)?;
    emit_data_changed(service);

    Ok(response(
        StatusCode::CREATED,
        json!({
            "path": full_logical,
            "root": kb_name,
            "size": staged_upload.size,
            "overwritten": existed && staged_upload.overwrite,
            "index_queued": true
        }),
    ))
}
