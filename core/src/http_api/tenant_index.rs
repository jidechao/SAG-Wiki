//! Multi-tenant full indexing, incremental indexing, and index status endpoints.
use super::{
    response,
    tenant::{normalize_logical_path, Permission, TenantContext},
    ApiError, HttpResponse,
};
use crate::{indexer::IndexRequest, service::Service};
use http_body_util::{BodyExt, Limited};
use hyper::{body::Incoming, header, Request, StatusCode};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_JSON_BODY: usize = 1024 * 1024;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FullIndexRequest {
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default = "default_verify")]
    verify: bool,
}

fn default_verify() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncrementalIndexRequest {
    paths: Vec<String>,
    #[serde(default)]
    force_reindex: bool,
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    request: Request<Incoming>,
) -> Result<T, ApiError> {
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
    serde_json::from_slice(&bytes).map_err(ApiError::bad)
}

fn find_owning_root(
    service: &Service,
    canonical_target: &Path,
) -> Result<String, ApiError> {
    let roots = service.store.roots().map_err(ApiError::internal)?;
    roots
        .into_iter()
        .find(|r| {
            Path::new(&r.path)
                .canonicalize()
                .ok()
                .is_some_and(|canon| canonical_target.starts_with(&canon))
        })
        .map(|r| r.path)
        .ok_or_else(|| ApiError::bad("目标目录尚未加入知识库"))
}

pub(super) async fn full_index(
    request: Request<Incoming>,
    service: &Service,
    tenant: &TenantContext,
) -> Result<HttpResponse, ApiError> {
    let input: FullIndexRequest = read_json_body(request).await?;
    let mut target_roots: BTreeMap<String, String> = BTreeMap::new(); // abs_root -> logical_root

    if input.paths.is_empty() {
        let org_root = tenant.org_root(&service.data_dir)?;
        if let Ok(canon_org) = org_root.canonicalize() {
            for r in service.store.roots().map_err(ApiError::internal)? {
                let p = PathBuf::from(&r.path);
                let Ok(canon) = p.canonicalize() else {
                    continue;
                };
                if !canon.starts_with(&canon_org) || canon == canon_org {
                    continue;
                }
                let Some(logical) = tenant.to_logical_path(&service.data_dir, &canon) else {
                    continue;
                };
                if tenant.check_permission(&logical, Permission::Write).is_ok() {
                    target_roots.insert(r.path, logical);
                }
            }
        }
    } else {
        for raw in &input.paths {
            let logical = normalize_logical_path(raw, false)?;
            tenant.check_permission(&logical, Permission::Write)?;
            let phys = tenant.physical_path(&service.data_dir, &logical)?;
            let canon = tenant.verify_within_org(&service.data_dir, &phys)?;
            let root = find_owning_root(service, &canon)?;
            let root_logical = tenant
                .to_logical_path(&service.data_dir, Path::new(&root))
                .ok_or_else(|| ApiError::internal("无法解析知识库逻辑路径"))?;
            target_roots.insert(root, root_logical);
        }
    }

    let mut queued = Vec::with_capacity(target_roots.len());
    for (root, logical_root) in target_roots {
        service
            .scan
            .send(IndexRequest::ResetWatch { root: root.clone() })
            .map_err(ApiError::internal)?;
        service
            .scan
            .send(IndexRequest::Scan {
                root,
                verify: input.verify,
            })
            .map_err(ApiError::internal)?;
        queued.push(logical_root);
    }

    Ok(response(
        StatusCode::ACCEPTED,
        json!({
            "mode": "full",
            "verify": input.verify,
            "queued_roots": queued
        }),
    ))
}

pub(super) async fn incremental_index(
    request: Request<Incoming>,
    service: &Service,
    tenant: &TenantContext,
) -> Result<HttpResponse, ApiError> {
    let input: IncrementalIndexRequest = read_json_body(request).await?;
    if input.paths.is_empty() {
        return Err(ApiError::bad("paths 不能为空"));
    }

    let mut by_root: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let mut queued_logical: BTreeSet<String> = BTreeSet::new();
    let mut reindex_file_paths: Vec<PathBuf> = Vec::new();

    for raw in &input.paths {
        let logical = normalize_logical_path(raw, false)?;
        tenant.check_permission(&logical, Permission::Write)?;
        let phys = tenant.physical_path(&service.data_dir, &logical)?;
        let canon = tenant.verify_within_org(&service.data_dir, &phys)?;
        let root = find_owning_root(service, &canon)?;
        queued_logical.insert(logical);
        if input.force_reindex && canon.is_file() {
            reindex_file_paths.push(canon);
        } else {
            by_root.entry(root).or_default().push(canon);
        }
    }

    if !reindex_file_paths.is_empty() {
        let prepared = service
            .store
            .prepare_file_reindex(&reindex_file_paths)
            .map_err(ApiError::internal)?;
        for (root, paths) in prepared {
            service
                .scan
                .send(IndexRequest::Reindex { root, paths })
                .map_err(ApiError::internal)?;
        }
    }

    for (root, paths) in by_root {
        service
            .scan
            .send(IndexRequest::Paths { root, paths })
            .map_err(ApiError::internal)?;
    }

    Ok(response(
        StatusCode::ACCEPTED,
        json!({
            "mode": "incremental",
            "force_reindex": input.force_reindex,
            "queued_paths": queued_logical.into_iter().collect::<Vec<_>>()
        }),
    ))
}

pub(super) fn index_status(
    service: &Service,
    tenant: &TenantContext,
    query_path: Option<&str>,
) -> Result<HttpResponse, ApiError> {
    let filter_logical = match query_path {
        Some(raw) => {
            let logical = normalize_logical_path(raw, false)?;
            tenant.check_permission(&logical, Permission::Read)?;
            Some(logical)
        }
        None => None,
    };

    let dirs = match &filter_logical {
        Some(logical) => {
            let phys = tenant.physical_path(&service.data_dir, logical)?;
            let canon = tenant.verify_within_org(&service.data_dir, &phys)?;
            vec![crate::store::path_text(&canon).map_err(ApiError::internal)?]
        }
        None => tenant.readable_physical_dirs(&service.data_dir, &service.store)?,
    };

    let roots = service.store.roots().map_err(ApiError::internal)?;
    let mut items = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let dir_path = Path::new(&dir);
        let Some(root) = roots.iter().find(|r| {
            Path::new(&r.path)
                .canonicalize()
                .ok()
                .is_some_and(|canon| dir_path.starts_with(&canon))
                || dir_path.starts_with(&r.path)
        }) else {
            continue;
        };
        let count = service
            .store
            .indexed_file_count(dir_path)
            .map_err(ApiError::internal)?;
        let logical = tenant
            .to_logical_path(&service.data_dir, dir_path)
            .unwrap_or_else(|| dir.clone());
        items.push(json!({
            "path": logical,
            "status": root.status,
            "indexed_files": count,
            "error": root.error
        }));
    }

    Ok(response(StatusCode::OK, json!({ "roots": items })))
}
