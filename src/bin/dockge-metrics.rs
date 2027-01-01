//! Private, fixed-function Docker telemetry. No caller-controlled Docker URLs.
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    extract::{OriginalUri, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::{StreamExt, stream};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{sync::Mutex, time::timeout};

type Cache = Mutex<Option<(Instant, Value)>>;

struct App {
    docker: Client,
    auth_hash: [u8; 32],
    inventory: Cache,
    stats: Cache,
    storage: Cache,
}

#[cfg(unix)]
fn docker_client() -> Result<Client> {
    Ok(Client::builder()
        .unix_socket("/var/run/docker.sock")
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(20))
        .build()?)
}

#[cfg(not(unix))]
fn docker_client() -> Result<Client> {
    bail!("The telemetry service requires a Linux Docker host")
}

fn authorized(headers: &HeaderMap, expected: &[u8; 32]) -> bool {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(input) = values.next() else {
        return false;
    };
    values.next().is_none()
        && bool::from(Sha256::digest(input.as_bytes()).as_slice().ct_eq(expected))
}

async fn read(
    State(app): State<Arc<App>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    if !authorized(&headers, &app.auth_hash) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if uri.query().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let (mutex, ttl) = match uri.path() {
        "/v1/inventory" => (&app.inventory, 3),
        "/v1/stats" => (&app.stats, 2),
        "/v1/storage" => (&app.storage, 60),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    // Collapse concurrent scrapes. Never cache failures.
    let fetch = async {
        let mut cached = mutex.lock().await;
        if let Some((ts, data)) = cached.as_ref()
            && ts.elapsed() < Duration::from_secs(ttl)
        {
            return Ok(data.clone());
        }
        let mut result = match uri.path() {
            "/v1/inventory" => inventory(&app.docker).await?,
            "/v1/stats" => stats(&app.docker).await?,
            _ => storage(&app.docker).await?,
        };
        result["observed_at"] = json!(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs());
        *cached = Some((Instant::now(), result.clone()));
        Ok::<_, anyhow::Error>(result)
    };
    match timeout(Duration::from_secs(26), fetch).await {
        Ok(Ok(data)) => ([(header::CACHE_CONTROL, "no-store")], Json(data)).into_response(),
        Ok(Err(_)) => (StatusCode::BAD_GATEWAY, "Docker telemetry unavailable").into_response(),
        Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let token = std::env::var("METRICS_TOKEN").context("Set METRICS_TOKEN")?;
    ensure!(
        token.len() >= 32 && token.bytes().all(|b| b.is_ascii_graphic()),
        "A strong, independent bearer token is required"
    );
    let state = Arc::new(App {
        docker: docker_client()?,
        auth_hash: Sha256::digest(format!("Bearer {token}")).into(),
        inventory: Mutex::default(),
        stats: Mutex::default(),
        storage: Mutex::default(),
    });
    let app = Router::new()
        .route("/v1/inventory", get(read))
        .route("/v1/stats", get(read))
        .route("/v1/storage", get(read))
        .with_state(state);
    axum::serve(tokio::net::TcpListener::bind("0.0.0.0:3000").await?, app).await?;
    Ok(())
}

async fn fetch(client: &Client, path: &str) -> Result<Value> {
    // v1.45 supports the container, image and disk usage shapes used by Docker 26+.
    let mut resp = client
        .get(format!("http://localhost/v1.45/{path}"))
        .send()
        .await?
        .error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= 8 * 1024 * 1024,
            "Response too large"
        );
        bytes.extend(chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn rows(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn id(v: &Value) -> Option<&str> {
    v.as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

// Never return raw labels, arguments, mount paths, health output, or environment.
fn field(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| {
        s.len() <= 512
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:/@[]".contains(&b))
    })
}

fn container(c: &Value) -> Value {
    json!({
        "id": id(&c["Id"]),
        "name": field(&c["Names"][0]).map(|n| n.trim_start_matches('/')),
        "stack": field(&c["Labels"]["com.docker.compose.project"]),
        "service": field(&c["Labels"]["com.docker.compose.service"]),
        "state": field(&c["State"]),
        "image": field(&c["Image"]).filter(|s| !s.contains('@') || s.contains("@sha256:")),
        "image_id": field(&c["ImageID"]),
    })
}

fn digest(v: &Value) -> Option<&str> {
    let d = field(v)?.split_once('@')?.1;
    let h = d.strip_prefix("sha256:")?;
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then_some(d)
}

fn inventory_row(c: &Value, image: &Value) -> Value {
    let mut item = container(c);
    let digests: Vec<_> = rows(&image["RepoDigests"])
        .iter()
        .filter(|v| digest(v).is_some())
        .collect();
    item["digest"] = json!(digests.first().and_then(|v| digest(v)));
    item["repo_digests"] = json!(digests);
    item["ports"] = Value::Array(
        rows(&c["Ports"])
            .iter()
            .map(|p| {
                json!({
                    "ip":field(&p["IP"]), "host_port":p["PublicPort"].as_u64(),
                    "container_port":p["PrivatePort"].as_u64(), "protocol":field(&p["Type"])
                })
            })
            .collect(),
    );
    item
}

async fn inventory(client: &Client) -> Result<Value> {
    let (containers, images) = tokio::join!(
        fetch(client, "containers/json?all=1"),
        fetch(client, "images/json")
    );
    let containers = containers?;
    let images = images.unwrap_or(Value::Null);
    let index: HashMap<_, _> = rows(&images)
        .iter()
        .filter_map(|i| Some((i["Id"].as_str()?, i)))
        .collect();
    let data: Vec<_> = containers
        .as_array()
        .context("Container list")?
        .iter()
        .map(|c| {
            let image = c["ImageID"]
                .as_str()
                .and_then(|k| index.get(k).copied())
                .unwrap_or(&Value::Null);
            inventory_row(c, image)
        })
        .collect();
    Ok(json!({"containers": data,"partial":!images.is_array()}))
}

fn cpu(v: &Value) -> Option<f64> {
    let now = &v["cpu_stats"];
    let prev = &v["precpu_stats"];
    let delta = now["cpu_usage"]["total_usage"]
        .as_u64()?
        .checked_sub(prev["cpu_usage"]["total_usage"].as_u64()?)?;
    let system = now["system_cpu_usage"]
        .as_u64()?
        .checked_sub(prev["system_cpu_usage"].as_u64()?)?;
    let cpus = now["online_cpus"]
        .as_u64()
        .filter(|&n| n > 0)
        .unwrap_or_else(|| rows(&now["cpu_usage"]["percpu_usage"]).len() as u64);
    (system > 0 && cpus > 0).then(|| (delta as f64 / system as f64) * cpus as f64 * 100.)
}

fn stats_row(c: &Value, v: &Value) -> Value {
    let mut row = container(c);
    let mem = &v["memory_stats"];
    let cache = mem["stats"]["total_inactive_file"]
        .as_u64()
        .or_else(|| mem["stats"]["inactive_file"].as_u64())
        .unwrap_or(0);
    let net = |key: &str| {
        v["networks"]
            .as_object()?
            .values()
            .try_fold(0u64, |n, item| n.checked_add(item[key].as_u64()?))
    };
    let io = |op: &str| {
        v["blkio_stats"]["io_service_bytes_recursive"]
            .as_array()?
            .iter()
            .filter(|i| i["op"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(op)))
            .try_fold(0u64, |n, item| n.checked_add(item["value"].as_u64()?))
    };
    row["cpu_percent"] = json!(cpu(v));
    row["memory_bytes"] =
        json!(
            mem["usage"]
                .as_u64()
                .map(|n| if n > cache { n - cache } else { n })
        );
    row["memory_limit_bytes"] = json!(mem["limit"].as_u64());
    row["network_rx_bytes"] = json!(net("rx_bytes"));
    row["network_tx_bytes"] = json!(net("tx_bytes"));
    row["block_read_bytes"] = json!(io("Read"));
    row["block_write_bytes"] = json!(io("Write"));
    row["pids"] = json!(v["pids_stats"]["current"].as_u64());
    row
}

async fn stats(client: &Client) -> Result<Value> {
    let raw = fetch(client, "containers/json").await?;
    let mut partial = false;
    let mut data = Vec::new();
    let samples = stream::iter(raw.as_array().context("Container list")?.clone())
        .map(|c: Value| async move {
            let path = format!("containers/{}/stats?stream=false", id(&c["Id"])?);
            let sample = timeout(Duration::from_secs(5), fetch(client, &path))
                .await
                .ok()?
                .ok()?;
            Some(stats_row(&c, &sample))
        })
        .buffered(12);
    tokio::pin!(samples);
    for c in rows(&raw) {
        if let Some(Some(sample)) = samples.next().await {
            data.push(sample);
        } else {
            partial = true;
            data.push(stats_row(c, &Value::Null));
        }
    }
    Ok(json!({"containers":data,"partial":partial}))
}

fn disk_usage(v: &Value) -> Value {
    let containers: Vec<_> = rows(&v["Containers"])
        .iter()
        .map(|c| {
            let mut item = container(c);
            item["writable_bytes"] = json!(c["SizeRw"].as_u64());
            item["rootfs_bytes"] = json!(c["SizeRootFs"].as_u64());
            item
        })
        .collect();
    let images:Vec<_>=rows(&v["Images"]).iter().map(|i|json!({
        "id":field(&i["Id"]), "bytes":i["Size"].as_u64(), "shared_bytes":i["SharedSize"].as_u64(), "containers":i["Containers"].as_u64()
    })).collect();
    let volumes:Vec<_>=rows(&v["Volumes"]).iter().map(|i|json!({
        "name":field(&i["Name"]), "bytes":i["UsageData"]["Size"].as_u64(), "containers":i["UsageData"]["RefCount"].as_u64()
    })).collect();
    let cache = v["BuildCache"].as_array().and_then(|r| {
        r.iter()
            .try_fold(0u64, |acc, i| acc.checked_add(i["Size"].as_u64()?))
    });
    json!({"containers":containers,"images":images,"volumes":volumes,"partial":!v["Containers"].is_array()||!v["Images"].is_array()||!v["Volumes"].is_array(),
        "layer_bytes":v["LayersSize"].as_u64(), "build_cache_bytes":cache})
}

async fn storage(client: &Client) -> Result<Value> {
    let data = fetch(client, "system/df").await?;
    if !data.is_object() {
        bail!("Invalid usage data");
    }
    Ok(disk_usage(&data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_requires_one_exact_value() {
        let expected: [u8; 32] = Sha256::digest(b"Bearer test-only").into();
        let mut h = HeaderMap::new();
        assert!(!authorized(&h, &expected));
        h.insert(header::AUTHORIZATION, "Bearer incorrect".parse().unwrap());
        assert!(!authorized(&h, &expected));
        h.insert(header::AUTHORIZATION, "Bearer test-only".parse().unwrap());
        assert!(authorized(&h, &expected));
        h.append(header::AUTHORIZATION, "Bearer test-only".parse().unwrap());
        assert!(!authorized(&h, &expected));
    }

    #[test]
    fn inventory_allows_metadata_only() {
        let c = json!({
            "Id":"abcdef", "Names":["/db"], "State":"running", "Image":"db:v1",
            "Command":"private", "Health":"private", "Mounts":[{"Source":"private"}],
            "Labels":{"com.docker.compose.project":"work","com.docker.compose.service":"db","other":"private"},
            "Ports":[{"IP":"127.0.0.1","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"PrivatePort":3306,"Type":"tcp"}]
        });
        let digest = format!("sha256:{}", "a".repeat(64));
        let row = inventory_row(&c, &json!({"RepoDigests":[format!("db@{digest}")]}));
        assert_eq!(row["stack"], "work");
        assert_eq!(row["name"], "db");
        assert_eq!(row["digest"], digest);
        assert_eq!(row["ports"][0]["host_port"], 8080);
        assert!(row["ports"][1]["host_port"].is_null());
        assert!(!row.to_string().contains("private"));
        assert!(id(&c["Id"]).is_none());
        assert!(id(&json!("0".repeat(64))).is_some());
    }

    #[test]
    fn cpu_and_memory_follow_docker_rules() {
        let mut v = json!({
            "cpu_stats":{"online_cpus":4,"cpu_usage":{"total_usage":145},"system_cpu_usage":600},
            "precpu_stats":{"cpu_usage":{"total_usage":20},"system_cpu_usage":100},
            "memory_stats":{"usage":900,"stats":{"inactive_file":100}},
            "networks":{"eth0":{"rx_bytes":10},"eth1":{"rx_bytes":20}},
            "blkio_stats":{"io_service_bytes_recursive":[{"op":"Read","value":20},{"op":"Total","value":55}]}
        });
        let sample = stats_row(&Value::Null, &v);
        assert_eq!(sample["cpu_percent"], 100.0);
        assert_eq!(sample["memory_bytes"], 800);
        assert_eq!(sample["network_rx_bytes"], 30);
        assert!(sample["network_tx_bytes"].is_null());
        assert_eq!(sample["block_read_bytes"], 20);
        v["cpu_stats"]["system_cpu_usage"] = json!(100);
        assert!(cpu(&v).is_none());
        v["cpu_stats"]["system_cpu_usage"] = json!(0);
        assert!(cpu(&v).is_none());
    }

    #[test]
    fn storage_limits_fields_and_handles_unknown_sizes() {
        let usage = disk_usage(&json!({
            "Containers":[{"SizeRw":123,"SizeRootFs":300,"Command":"private"}],
            "Images":[{"Size":1000,"SharedSize":500,"Containers":1,"Labels":{"key":"private"}}],
            "Volumes":[{"Name":"logs","Mountpoint":"private","UsageData":{"Size":-1,"RefCount":2}}],
            "BuildCache":[{"Size":12},{"Size":13}],"LayersSize":600
        }));
        assert_eq!(usage["containers"][0]["writable_bytes"], 123);
        assert_eq!(usage["images"][0]["shared_bytes"], 500);
        assert!(usage["volumes"][0]["bytes"].is_null());
        assert_eq!(usage["build_cache_bytes"], 25);
        assert!(!usage.to_string().contains("private"));
        assert_eq!(usage["partial"], false);
        assert_eq!(disk_usage(&json!({}))["partial"], true);
    }
}
