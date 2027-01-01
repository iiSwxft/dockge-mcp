//! Stateful Streamable HTTP client for Dockge MCP (JSON response mode).
use anyhow::{Result, anyhow, ensure};
use reqwest::{
    Client, StatusCode, Url,
    header::{ACCEPT, AUTHORIZATION, HeaderValue},
};
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Mutex;

const SESSION: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";
const MAX_BODY: usize = 4 * 1024 * 1024; // Bridge sends both text and structured copies.
struct Session {
    id: HeaderValue,
    version: &'static str,
}

pub struct Bridge {
    client: Client,
    url: Url,
    auth: HeaderValue,
    next: AtomicU64,
    session: Mutex<Option<Arc<Session>>>,
}

// Never propagate transport errors containing a URL, server error bodies, or tool arguments.
#[derive(Debug, PartialEq)]
enum Failure {
    Expired,
    Transient,
    Other(&'static str),
}

impl Failure {
    fn message(&self) -> &'static str {
        match self {
            Self::Expired => "Dockge MCP session expired. Check the endpoint and connection.",
            Self::Transient => {
                "Dockge MCP unavailable or timed out. Check the private network and bridge health."
            }
            Self::Other(msg) => msg,
        }
    }
}

fn local_endpoint(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    if host == "localhost" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            ip.is_loopback()
                || ip.is_private()
                || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
        }
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || ip.is_unique_local(),
        _ => false,
    }
}

fn read_only(name: &str) -> bool {
    matches!(
        name,
        "status"
            | "list_agents"
            | "list_stacks"
            | "stack_status"
            | "list_services"
            | "list_networks"
            | "operation_status"
            | "operation_logs"
            | "get_stack"
            | "stack_logs"
    )
}

fn decode(mut reply: Value) -> std::result::Result<Value, Failure> {
    let body = &mut reply["structuredContent"];
    if body["ok"] == true && body.get("data").is_some() {
        return Ok(body["data"].take());
    }
    let msg = match body["error"]["code"].as_str() {
        Some("unavailable") => return Err(Failure::Transient),
        Some("forbidden") => "Dockge bridge permissions do not allow this action.",
        Some("conflict") => {
            "The saved stack changed. Review the current revision before continuing."
        }
        Some("not_found") => "Dockge could not find that stack or operation.",
        Some("busy") => "Dockge is busy. Inspect pending operations before continuing.",
        Some("unsupported") => "This request is unsupported by the configured Dockge profile.",
        Some("invalid_input") => "Dockge rejected the arguments. Check the tool schema.",
        Some("command_failed") => "Dockge command failed. Inspect the stack for partial effects.",
        _ => "Dockge returned an error or an unexpected response.",
    };
    Err(Failure::Other(msg))
}

impl Bridge {
    pub fn new(url: String, token: String) -> Result<Self> {
        let url = Url::parse(&url).map_err(|_| anyhow!("Invalid Dockge bridge URL"))?;
        ensure!(
            url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "Expected a bridge URL without credentials, fragment or query"
        );
        ensure!(
            url.scheme() == "https" || (url.scheme() == "http" && local_endpoint(&url)),
            "Use HTTPS for external Dockge endpoints"
        );
        ensure!(
            !token.trim().is_empty(),
            "Missing Dockge bridge bearer token"
        );
        let mut auth = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
            .map_err(|_| anyhow!("Invalid bridge bearer token"))?;
        auth.set_sensitive(true);
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(25))
            .build()
            .map_err(|_| anyhow!("Cannot initialize Dockge HTTP client"))?;
        Ok(Self {
            client,
            url,
            auth,
            next: AtomicU64::new(1),
            session: Mutex::new(None),
        })
    }

    async fn post(
        &self,
        method: &str,
        params: &Value,
        session: Option<&Session>,
    ) -> std::result::Result<(Value, Option<HeaderValue>), Failure> {
        let notification = method == "notifications/initialized";
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut body = json!({"jsonrpc":"2.0","method":method,"params":params});
        if !notification {
            body["id"] = json!(id)
        }
        let mut req = self
            .client
            .post(self.url.clone())
            .header(AUTHORIZATION, self.auth.clone())
            .header(ACCEPT, "application/json, text/event-stream");
        if let Some(s) = session {
            req = req.header(SESSION, s.id.clone()).header(VERSION, s.version)
        }
        let mut response = req
            .json(&body)
            .send()
            .await
            .map_err(|_| Failure::Transient)?;
        match response.status() {
            StatusCode::NOT_FOUND if session.is_some() => return Err(Failure::Expired),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(Failure::Other(
                    "Dockge MCP rejected authentication or the configured host.",
                ));
            }
            StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::REQUEST_TIMEOUT => return Err(Failure::Transient),
            code if !code.is_success() => {
                return Err(Failure::Other("Dockge MCP rejected the HTTP request."));
            }
            _ => {}
        }
        if notification {
            return Ok((Value::Null, None));
        }
        let sid = response.headers().get(SESSION).cloned();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Transient)? {
            if bytes.len() + chunk.len() > MAX_BODY {
                return Err(Failure::Other("Dockge response exceeds size limit."));
            }
            bytes.extend_from_slice(&chunk)
        }
        let invalid = Failure::Other("Invalid Dockge MCP reply. Check the endpoint and protocol.");
        let mut data: Value = serde_json::from_slice(&bytes)
            .map_err(|_| Failure::Other("Expected JSON from the Dockge MCP endpoint."))?;
        if data["jsonrpc"] != "2.0"
            || data["id"] != id
            || !data["result"].is_object()
            || data.get("error").is_some()
        {
            return Err(invalid);
        }
        Ok((data["result"].take(), sid))
    }

    // Hold the lock only across initialization. All established requests run concurrently.
    async fn acquire(&self) -> std::result::Result<Arc<Session>, Failure> {
        let mut slot = self.session.lock().await;
        if let Some(s) = slot.as_ref() {
            return Ok(s.clone());
        }
        let params = json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"dockge-mcp","version":env!("CARGO_PKG_VERSION")}});
        let (info, id) = self.post("initialize", &params, None).await?;
        let mut id = id.ok_or(Failure::Other("Missing Dockge MCP session ID."))?;
        id.set_sensitive(true);
        if info["serverInfo"]["name"] != "dockge-mcp" {
            return Err(Failure::Other("Unexpected MCP server."));
        }
        let version = match info["protocolVersion"].as_str() {
            Some("2025-03-26") => "2025-03-26",
            Some("2025-06-18") => "2025-06-18",
            Some("2025-11-25") => "2025-11-25",
            _ => return Err(Failure::Other("Unsupported MCP protocol version.")),
        };
        let session = Arc::new(Session { id, version });
        self.post("notifications/initialized", &json!({}), Some(&session))
            .await?;
        *slot = Some(session.clone());
        Ok(session)
    }

    pub async fn call(&self, name: &str, args: Value) -> Result<Value> {
        let params = json!({"name":name,"arguments":args});
        let read = read_only(name);
        for attempt in 0..2 {
            let failure = match self.acquire().await {
                Err(e) => e,
                Ok(session) => {
                    let result = self
                        .post("tools/call", &params, Some(&session))
                        .await
                        .and_then(|(result, _)| decode(result));
                    match result {
                        Ok(data) => return Ok(data),
                        Err(e) => {
                            if e == Failure::Expired {
                                let mut slot = self.session.lock().await;
                                if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
                                    *slot = None
                                }
                            }
                            if !read {
                                return Err(anyhow!(
                                    "{} No automatic replay. Inspect the stack and operation status before retrying.",
                                    e.message()
                                ));
                            }
                            e
                        }
                    }
                }
            };
            if !read || attempt > 0 || matches!(failure, Failure::Other(_)) {
                return Err(anyhow!(failure.message()));
            }
            if failure == Failure::Transient {
                tokio::time::sleep(Duration::from_millis(200)).await
            }
        }
        unreachable!()
    }

    pub async fn close(&self) {
        let session = self.session.lock().await.take();
        if let Some(s) = session {
            let _ = self
                .client
                .delete(self.url.clone())
                .header(AUTHORIZATION, self.auth.clone())
                .header(SESSION, s.id.clone())
                .header(VERSION, s.version)
                .timeout(Duration::from_secs(2))
                .send()
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::State,
        http::HeaderMap,
        response::{IntoResponse, Response},
        routing::post,
    };

    #[derive(Default)]
    struct Counts {
        sessions: AtomicU64,
        calls: AtomicU64,
    }

    async fn mock(
        State(c): State<Arc<Counts>>,
        headers: HeaderMap,
        Json(r): Json<Value>,
    ) -> Response {
        let reply = |result: Value| Json(json!({"jsonrpc":"2.0","id":r["id"],"result":result}));
        match r["method"].as_str() {
            Some("initialize") => {
                let session = c.sessions.fetch_add(1, Ordering::SeqCst);
                (
                    [(SESSION, session.to_string())],
                    reply(
                        json!({"serverInfo":{"name":"dockge-mcp"},"protocolVersion":"2025-06-18"}),
                    ),
                )
                    .into_response()
            }
            Some("notifications/initialized") => StatusCode::ACCEPTED.into_response(),
            Some("tools/call") => {
                c.calls.fetch_add(1, Ordering::SeqCst);
                if headers[SESSION] == "0" {
                    return StatusCode::NOT_FOUND.into_response();
                }
                reply(json!({"structuredContent":{"ok":true,"data":{"ready":true}}}))
                    .into_response()
            }
            _ => StatusCode::BAD_REQUEST.into_response(),
        }
    }

    async fn fixture() -> (Bridge, Arc<Counts>) {
        let counts = Arc::new(Counts::default());
        let app = Router::new()
            .route("/mcp", post(mock))
            .with_state(counts.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Bridge::new(endpoint, "fixture".into()).unwrap(), counts)
    }

    #[tokio::test]
    async fn concurrent_reads_recover_an_expired_session_once() {
        let (b, c) = fixture().await;
        let (a, z) = tokio::join!(
            b.call("status", json!({})),
            b.call("list_agents", json!({}))
        );
        assert_eq!(a.unwrap()["ready"], true);
        assert_eq!(z.unwrap()["ready"], true);
        assert_eq!(c.sessions.load(Ordering::SeqCst), 2);
        b.close().await;
    }

    #[tokio::test]
    async fn write_never_replayed_after_session_loss() {
        let (b, c) = fixture().await;
        let err = b
            .call("deploy_stack", json!({}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("No automatic replay"));
        assert_eq!(c.calls.load(Ordering::SeqCst), 1);
        assert!(b.call("status", json!({})).await.is_ok());
        assert_eq!(c.sessions.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn upstream_error_messages_and_endpoints_are_private() {
        let err=decode(json!({"structuredContent":{"ok":false,"error":{"code":"conflict","message":"untrusted"}}})).unwrap_err();
        assert!(!err.message().contains("untrusted"));
        for url in [
            "http://example.com/mcp",
            "https://example.com/mcp?q=untrusted",
            "https://user@example.com/",
        ] {
            assert!(Bridge::new(url.into(), "fixture".into()).is_err());
        }
    }
}
