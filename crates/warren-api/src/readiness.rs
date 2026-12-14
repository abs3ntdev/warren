use sha2::{Digest, Sha256};

use crate::{ApiError, ApiRequest, ApiResponse, ApiResult, AppState, auth, ok};

/// Shared gate for peer reads (including popularity hints). Require the
/// raw peer credential in addition to normal admin authorization.
fn require_peer(token: Option<String>, bearer: Option<&str>) -> ApiResult<()> {
    let supplied = bearer.and_then(|s| s.strip_prefix("Bearer "));
    if token
        .zip(supplied)
        .is_some_and(|(a, b)| auth::ct_eq(&Sha256::digest(a).into(), &Sha256::digest(b).into()))
    {
        return Ok(());
    }
    Err(ApiError::new(403, "forbidden", "peer token required"))
}

pub(super) async fn peer_snapshot(state: &AppState, req: &ApiRequest) -> ApiResult<ApiResponse> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let slot = SLOTS
        .try_acquire()
        .map_err(|_| ApiError::new(503, "busy", "parity checks busy"))?;
    let server = state.server.clone();
    let bearer = req.authorization.clone();
    let warm = req.query == "warm=1";
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let cfg = server.resolver.config();
        let token = warren_server::config_sync::peer_token(&cfg, server.config_path.as_deref());
        require_peer(token, bearer.as_deref())?;
        ok(server.parity_snapshot(&cfg, warm))
    })
    .await
    .map_err(|e| ApiError::internal(e.into()))?
}
