//! Stateless multi-tenant (organization + user) authentication and path sandbox.
use super::{access::KeyScope, ApiError};
use crate::store::{path_text, Store};
use base64::{engine::general_purpose, Engine as _};
use hyper::{body::Incoming, Request, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

const TENANTS_DIR: &str = "tenants";
pub(super) const HEADER_ORG_ID: &str = "x-sag-org-id";
pub(super) const HEADER_USER_ID: &str = "x-sag-user-id";
pub(super) const HEADER_GRANTS: &str = "x-sag-grants";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Permission {
    Read,
    Write,
}

impl Permission {
    pub(super) fn allows(self, required: Permission) -> bool {
        matches!((self, required), (Self::Write, _) | (Self::Read, Self::Read))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FolderGrant {
    pub(super) path: String,
    pub(super) permission: Permission,
}

#[derive(Clone, Debug)]
pub(super) struct TenantContext {
    pub(super) org_id: String,
    pub(super) user_id: String,
    pub(super) grants: Vec<FolderGrant>,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
}

#[derive(Deserialize)]
struct JwtClaims {
    org_id: String,
    user_id: String,
    grants: Vec<FolderGrant>,
    exp: i64,
}

pub(super) fn validate_org_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ApiError::bad(
            "X-SAG-Org-Id 无效：仅允许 1–64 位字母、数字、下划线或连字符",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(super) fn validate_user_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
    {
        return Err(ApiError::bad(
            "X-SAG-User-Id 无效：仅允许 1–128 位字母、数字及 _ - . @",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(super) fn validate_component(name: &str) -> Result<&str, ApiError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.ends_with([' ', '.'])
        || name.len() > 255
        || name
            .chars()
            .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
    {
        return Err(ApiError::bad(format!("路径片段无效：{name}")));
    }
    Ok(name)
}

/// Normalize a logical path inside an organization.
/// `allow_wildcard`: true for grant declarations ("*" or "" means org-wide).
pub(super) fn normalize_logical_path(
    raw: &str,
    allow_wildcard: bool,
) -> Result<String, ApiError> {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.trim_matches('/');
    if stripped.is_empty() || stripped == "*" {
        if allow_wildcard {
            return Ok("*".into());
        }
        return Err(ApiError::bad("目录路径不能为空"));
    }
    let mut parts = Vec::new();
    for segment in stripped.split('/') {
        if segment.is_empty() {
            return Err(ApiError::bad("目录路径不能包含连续斜杠"));
        }
        validate_component(segment)?;
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

fn normalize_grants(raw: Vec<FolderGrant>) -> Result<Vec<FolderGrant>, ApiError> {
    if raw.is_empty() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "empty_grants",
            "未分配任何知识库访问权限",
        ));
    }
    raw.into_iter()
        .map(|g| {
            Ok(FolderGrant {
                path: normalize_logical_path(&g.path, true)?,
                permission: g.permission,
            })
        })
        .collect()
}

pub(super) fn parse_headers(request: &Request<Incoming>) -> Result<TenantContext, ApiError> {
    let org_raw = request
        .headers()
        .get(HEADER_ORG_ID)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::bad("租户服务密钥请求缺少 X-SAG-Org-Id 请求头"))?;
    let user_raw = request
        .headers()
        .get(HEADER_USER_ID)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::bad("租户服务密钥请求缺少 X-SAG-User-Id 请求头"))?;
    let grants_raw = request
        .headers()
        .get(HEADER_GRANTS)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::bad("租户服务密钥请求缺少 X-SAG-Grants 请求头"))?;

    let org_id = validate_org_id(org_raw)?;
    let user_id = validate_user_id(user_raw)?;
    let grants_json = if grants_raw.trim_start().starts_with('[') {
        grants_raw.as_bytes().to_vec()
    } else {
        decode_base64_any(grants_raw.trim())
            .ok_or_else(|| ApiError::bad("X-SAG-Grants 不是有效的 Base64URL 或 JSON 数组"))?
    };
    let parsed: Vec<FolderGrant> = serde_json::from_slice(&grants_json)
        .map_err(|e| ApiError::bad(format!("X-SAG-Grants 解析失败：{e}")))?;
    let grants = normalize_grants(parsed)?;
    Ok(TenantContext {
        org_id,
        user_id,
        grants,
    })
}

fn decode_base64_any(input: &str) -> Option<Vec<u8>> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| general_purpose::URL_SAFE.decode(input))
        .or_else(|_| general_purpose::STANDARD.decode(input))
        .ok()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hash = Sha256::digest(key);
        k[..32].copy_from_slice(&hash);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Verify an HS256 JWT signed with a tenant service key's secret.
pub(super) fn verify_hs256_jwt(token: &str, secret: &str) -> Result<TenantContext, ApiError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ApiError::unauthorized());
    };
    let header_bytes = decode_base64_any(header_b64).ok_or_else(ApiError::unauthorized)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| ApiError::unauthorized())?;
    if header.alg != "HS256" {
        return Err(ApiError::unauthorized());
    }
    let sig_bytes = decode_base64_any(sig_b64).ok_or_else(ApiError::unauthorized)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let expected = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    if sig_bytes.len() != expected.len() || !bool::from(sig_bytes.as_slice().ct_eq(&expected)) {
        return Err(ApiError::unauthorized());
    }
    let payload_bytes = decode_base64_any(payload_b64).ok_or_else(ApiError::unauthorized)?;
    let claims: JwtClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| ApiError::bad(format!("JWT payload 无效：{e}")))?;
    let now = chrono::Utc::now().timestamp();
    if claims.exp <= now {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "token_expired",
            "JWT 已过期",
        ));
    }
    let org_id = validate_org_id(&claims.org_id)?;
    let user_id = validate_user_id(&claims.user_id)?;
    let grants = normalize_grants(claims.grants)?;
    Ok(TenantContext {
        org_id,
        user_id,
        grants,
    })
}

fn path_covers(grant_path: &str, target_path: &str) -> bool {
    if grant_path == "*" {
        return true;
    }
    if target_path == grant_path {
        return true;
    }
    target_path
        .strip_prefix(grant_path)
        .is_some_and(|rest| rest.starts_with('/'))
}

impl TenantContext {
    pub(super) fn org_root(&self, data_dir: &Path) -> Result<PathBuf, ApiError> {
        let base = data_dir.canonicalize().map_err(ApiError::internal)?;
        Ok(base.join(TENANTS_DIR).join(&self.org_id))
    }

    pub(super) fn ensure_org_root(&self, data_dir: &Path) -> Result<PathBuf, ApiError> {
        let root = self.org_root(data_dir)?;
        fs::create_dir_all(&root).map_err(ApiError::internal)?;
        let canonical = root.canonicalize().map_err(ApiError::internal)?;
        if canonical != root {
            return Err(ApiError::internal("租户存储根目录路径无效"));
        }
        Ok(canonical)
    }

    pub(super) fn check_permission(
        &self,
        logical_path: &str,
        required: Permission,
    ) -> Result<(), ApiError> {
        let allowed = self
            .grants
            .iter()
            .any(|g| g.permission.allows(required) && path_covers(&g.path, logical_path));
        if !allowed {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "path_not_allowed",
                "当前用户无权对该目录执行此操作",
            ));
        }
        Ok(())
    }

    /// Top-level knowledge-base directory name (first path segment).
    pub(super) fn kb_root_name(logical_path: &str) -> Result<&str, ApiError> {
        logical_path
            .split('/')
            .next()
            .filter(|s| !s.is_empty() && *s != "*")
            .ok_or_else(|| ApiError::bad("知识库路径无效"))
    }

    /// Map a validated logical path to a physical path under the org sandbox.
    pub(super) fn physical_path(
        &self,
        data_dir: &Path,
        logical_path: &str,
    ) -> Result<PathBuf, ApiError> {
        let org_root = self.org_root(data_dir)?;
        let mut path = org_root;
        for part in logical_path.split('/') {
            validate_component(part)?;
            path.push(part);
        }
        Ok(path)
    }

    /// Verify an existing path resides strictly within the org sandbox (no symlink escape).
    pub(super) fn verify_within_org(
        &self,
        data_dir: &Path,
        path: &Path,
    ) -> Result<PathBuf, ApiError> {
        let org_root = self.org_root(data_dir)?;
        let canonical_org = org_root
            .canonicalize()
            .map_err(|_| ApiError::new(StatusCode::FORBIDDEN, "path_not_allowed", "组织目录不存在"))?;
        let canonical = path
            .canonicalize()
            .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "not_found", "目录或文件不存在"))?;
        if !canonical.starts_with(&canonical_org) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "path_not_allowed",
                "路径超出当前组织隔离范围",
            ));
        }
        Ok(canonical)
    }

    /// Convert an absolute physical path inside the org into a clean forward-slash logical path.
    pub(super) fn to_logical_path(&self, data_dir: &Path, abs_path: &Path) -> Option<String> {
        let org_root = self.org_root(data_dir).ok()?;
        let rel: PathBuf = abs_path
            .strip_prefix(&org_root)
            .ok()
            .map(Path::to_path_buf)
            .or_else(|| {
                let canon_org = org_root.canonicalize().ok()?;
                let canon_abs = abs_path.canonicalize().ok()?;
                canon_abs
                    .strip_prefix(&canon_org)
                    .ok()
                    .map(Path::to_path_buf)
            })?;
        let mut parts = Vec::new();
        for comp in rel.components() {
            let std::path::Component::Normal(os) = comp else {
                return None;
            };
            parts.push(os.to_str()?);
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("/"))
        }
    }

    /// Collect all existing, indexed directory paths that this user is allowed to read.
    pub(super) fn readable_physical_dirs(
        &self,
        data_dir: &Path,
        store: &Store,
    ) -> Result<Vec<String>, ApiError> {
        let org_root = self.org_root(data_dir)?;
        let Ok(canonical_org) = org_root.canonicalize() else {
            return Ok(vec![]);
        };
        let roots = store.roots().map_err(ApiError::internal)?;
        let org_roots: Vec<PathBuf> = roots
            .into_iter()
            .filter_map(|r| {
                let p = PathBuf::from(&r.path);
                let canon = p.canonicalize().ok()?;
                if canon.starts_with(&canonical_org) && canon != canonical_org {
                    Some(p)
                } else {
                    None
                }
            })
            .collect();

        let mut dirs = Vec::new();
        let has_wildcard = self.grants.iter().any(|g| g.path == "*");
        if has_wildcard {
            for r in org_roots {
                dirs.push(path_text(&r).map_err(ApiError::internal)?);
            }
        } else {
            for grant in &self.grants {
                let candidate = self.physical_path(data_dir, &grant.path)?;
                let Ok(canonical) = candidate.canonicalize() else {
                    continue;
                };
                if !canonical.is_dir() || !canonical.starts_with(&canonical_org) {
                    continue;
                }
                if org_roots
                    .iter()
                    .any(|r| canonical.starts_with(r) || candidate.starts_with(r))
                {
                    dirs.push(path_text(&canonical).map_err(ApiError::internal)?);
                }
            }
        }
        dirs.sort();
        dirs.dedup();
        Ok(dirs)
    }

    /// Build a concrete `KeyScope::Folders` for the user's currently existing readable directories.
    /// Returns `Ok(None)` when the user has valid grants but no indexed directories exist yet.
    pub(super) fn effective_key_scope(
        &self,
        data_dir: &Path,
        store: &Store,
    ) -> Result<Option<KeyScope>, ApiError> {
        let dirs = self.readable_physical_dirs(data_dir, store)?;
        if dirs.is_empty() {
            return Ok(None);
        }
        let scope = KeyScope::create(store, sag_protocol::ApiScope::Folders { paths: dirs })
            .map_err(|e| ApiError::internal(e))?;
        Ok(Some(scope))
    }

    /// Resolve caller-supplied logical paths into validated absolute paths for search/ask.
    pub(super) fn resolve_requested_logical_paths(
        &self,
        data_dir: &Path,
        requested: &[String],
        required: Permission,
    ) -> Result<Vec<String>, ApiError> {
        let mut out = Vec::with_capacity(requested.len());
        for raw in requested {
            let logical = normalize_logical_path(raw, false)?;
            self.check_permission(&logical, required)?;
            let phys = self.physical_path(data_dir, &logical)?;
            let canon = self.verify_within_org(data_dir, &phys)?;
            out.push(path_text(&canon).map_err(ApiError::internal)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_roundtrip_and_tamper_detection() {
        let secret = "sag_test_secret_123456";
        let header = general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let exp = chrono::Utc::now().timestamp() + 300;
        let payload_json = format!(
            r#"{{"org_id":"org_a","user_id":"u1@corp.com","grants":[{{"path":"kb-1","permission":"write"}}],"exp":{exp}}}"#
        );
        let payload = general_purpose::URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let sig = hmac_sha256(secret.as_bytes(), format!("{header}.{payload}").as_bytes());
        let token = format!(
            "{header}.{payload}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(sig)
        );

        let ctx = verify_hs256_jwt(&token, secret).unwrap();
        assert_eq!(ctx.org_id, "org_a");
        assert_eq!(ctx.user_id, "u1@corp.com");
        assert_eq!(ctx.grants.len(), 1);
        assert!(ctx.check_permission("kb-1/sub", Permission::Write).is_ok());
        assert!(ctx.check_permission("kb-10", Permission::Read).is_err());

        // Wrong secret must fail
        assert!(verify_hs256_jwt(&token, "wrong_secret").is_err());
    }

    #[test]
    fn logical_path_rejects_traversal() {
        assert!(normalize_logical_path("../other", false).is_err());
        assert!(normalize_logical_path("kb/../../etc", false).is_err());
        assert!(normalize_logical_path(".hidden/a", false).is_err());
        assert_eq!(
            normalize_logical_path("/kb-a/2026/q1/", false).unwrap(),
            "kb-a/2026/q1"
        );
    }
}
