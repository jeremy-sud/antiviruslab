//! Asynchronous TCP server hosting the embedded Aegis web interface, JSON API,
//! and live automatic real-time protection loop.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::api::handle_request;
use crate::error::UiResult;
use crate::http::{HttpResponse, ParseRequestError, read_http_request, write_http_response};
use crate::state::{UiConfig, UiState};

/// Handle to a running [`UiServer`] instance exposing its bound address and session token.
pub struct RunningUiServer {
    /// Local socket address actively listening for HTTP/1.1 requests.
    pub addr: SocketAddr,
    /// Shared [`UiState`] backing the web UI, REST API, and automatic protection.
    pub state: Arc<UiState>,
    /// Background accept-loop [`JoinHandle`].
    pub handle: JoinHandle<()>,
}

/// Self-contained local HTTP/1.1 server for the Aegis Antivirus interface (`av-ui`).
pub struct UiServer;

impl UiServer {
    /// Initializes [`UiState`], validates loopback binding policy, starts automatic real-time
    /// protection, binds the TCP listener, and serves requests until `shutdown` signals `true`.
    ///
    /// Complexity: $O(R)$ initial YARA-X compilation + $O(1)$ per accepted connection.
    pub async fn start(
        config: UiConfig,
        mut shutdown: watch::Receiver<bool>,
    ) -> UiResult<RunningUiServer> {
        let state = Arc::new(UiState::new(config.clone())?);
        let listener = TcpListener::bind(config.bind_addr).await?;
        let addr = listener.local_addr()?;

        // Launch automatic real-time protection and background scan scheduler immediately.
        state.protection().apply_runtime(&state)?;
        let sched_handle = state
            .scheduler()
            .spawn_background(Arc::clone(&state), shutdown.clone());

        info!(
            url = %format!("http://{addr}"),
            allow_remote = config.allow_remote,
            "Aegis Antivirus local UI listening"
        );

        let loop_state = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            debug!("Aegis UI server shutting down");
                            loop_state.protection().stop();
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let Ok((mut stream, peer)) = accept_res else {
                            continue;
                        };
                        let req_state = Arc::clone(&loop_state);
                        tokio::spawn(async move {
                            let response = match read_http_request(&mut stream).await {
                                Ok(req) => handle_request(req_state, req).await,
                                Err(ParseRequestError::Closed) => return,
                                Err(ParseRequestError::BadRequest(msg)) => {
                                    HttpResponse::error_json(400, "Bad Request", &msg)
                                }
                                Err(ParseRequestError::PayloadTooLarge(msg)) => {
                                    HttpResponse::error_json(413, "Payload Too Large", &msg)
                                }
                            };
                            if let Err(err) = write_http_response(&mut stream, &response).await {
                                warn!(peer = %peer, error = %err, "failed writing HTTP response");
                            }
                        });
                    }
                }
            }
            let _ = sched_handle.await;
        });

        Ok(RunningUiServer {
            addr,
            state,
            handle,
        })
    }
}
