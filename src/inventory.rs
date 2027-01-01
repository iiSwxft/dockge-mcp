//! Optional read-only telemetry plus a clearly labelled Compose fallback.
use crate::Bridge;
use anyhow::{Result, anyhow, bail, ensure};
use futures_util::{StreamExt, stream};
use reqwest::Url;
use serde_json::{Value, json};
use std::{env, net::IpAddr, time::Duration};

pub fn tools() -> Vec<Value> {
    [
        ("container_inventory", "List Docker containers, or the declared Dockge services if telemetry is unavailable."),
        ("container_stats", "Sample live Docker CPU, memory, network and disk I/O counters. Compose alone cannot supply utilization."),
        ("port_inventory", "List Docker port publications, falling back to static managed Compose port declarations. This does not test host port availability."),
        ("storage_report", "Report Docker storage usage, or declared mounts without usage estimates if telemetry is unavailable."),
    ].into_iter().map(|(name,description)|json!({
        "name":name,"description":description,
        "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
        "annotations":{"readOnlyHint":true,"destructiveHint":false}
    })).collect()
}

fn base_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| anyhow!("Invalid metrics endpoint"))?;
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/"
            && url.host().is_some(),
        "Use a metrics origin without credentials or paths"
    );
    let local = match url
        .host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok())
    {
        Some(IpAddr::V4(ip)) => {
            ip.is_loopback() || ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1])
        }
        Some(IpAddr::V6(ip)) => ip.is_loopback(),
        _ => false,
    };
    ensure!(
        url.scheme() == "https" || url.scheme() == "http" && local,
        "Use HTTPS or a literal loopback or Tailscale address"
    );
    Ok(url)
}

async fn fetch(path: &str) -> Result<Value> {
    let origin = env::var("DOCKGE_METRICS_URL").map_err(|_| anyhow!("Metrics not configured"))?;
    let mut url = base_url(&origin)?;
    url.set_path(path);
    let token = env::var("DOCKGE_METRICS_TOKEN").or_else(|_| crate::secret::metrics_token())?;
    ensure!(!token.trim().is_empty(), "Missing metrics token");
    static CLIENT: tokio::sync::OnceCell<reqwest::Client> = tokio::sync::OnceCell::const_new();
    let client = CLIENT
        .get_or_try_init(|| async {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(30))
                .connect_timeout(Duration::from_secs(4))
                .build()
        })
        .await?;
    let mut r = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| anyhow!("Metrics request failed"))?;
    ensure!(
        r.status().is_success(),
        "Metrics returned HTTP {}",
        r.status().as_u16()
    );
    let mut data = Vec::new();
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|_| anyhow!("Metrics response interrupted"))?
    {
        ensure!(
            data.len() + chunk.len() <= 4 * 1024 * 1024,
            "Metrics response too large"
        );
        data.extend_from_slice(&chunk);
    }
    let raw: Value =
        serde_json::from_slice(&data).map_err(|_| anyhow!("Invalid metrics response"))?;
    project(&raw)
}

// Only forward known scalar metadata, never an arbitrary upstream document.
fn fields(v: &Value, keys: &str) -> Value {
    let mut out = json!({});
    for k in keys.split_ascii_whitespace() {
        if let Some(x) = v.get(k)
            && !x.is_object()
            && !x.is_array()
        {
            out[k] = x.clone()
        }
    }
    out
}

fn project(raw: &Value) -> Result<Value> {
    let rows = raw["containers"]
        .as_array()
        .ok_or_else(|| anyhow!("Invalid telemetry dataset"))?;
    let mut out = fields(raw, "partial observed_at build_cache_bytes layer_bytes");
    let mut containers = Vec::new();
    for row in rows {
        let mut c = fields(
            row,
            "id name stack service state image digest image_id cpu_percent memory_bytes memory_limit_bytes network_rx_bytes network_tx_bytes block_read_bytes block_write_bytes pids writable_bytes rootfs_bytes",
        );
        if let Some(digests) = row["repo_digests"].as_array() {
            c["repo_digests"] = json!(digests.iter().filter_map(Value::as_str).collect::<Vec<_>>());
        }
        if let Some(ports) = row["ports"].as_array() {
            c["ports"] = Value::Array(
                ports
                    .iter()
                    .map(|p| fields(p, "ip host_port container_port protocol"))
                    .collect(),
            );
        }
        containers.push(c);
    }
    out["containers"] = Value::Array(containers);
    for (k, keys) in [
        ("images", "id bytes shared_bytes containers"),
        ("volumes", "name bytes containers"),
    ] {
        if let Some(items) = raw[k].as_array() {
            out[k] = Value::Array(items.iter().map(|item| fields(item, keys)).collect());
        }
    }
    Ok(out)
}

pub async fn image_inventory() -> Result<Value> {
    fetch("/v1/inventory").await
}

fn scalar(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::to_owned)
        .or_else(|| value.as_u64().map(|n| n.to_string()))
}
fn range(s: &str) -> Option<&str> {
    let (start, end) = s.split_once('-').unwrap_or((s, s));
    let (a, b) = (start.parse::<u16>().ok()?, end.parse::<u16>().ok()?);
    (a > 0 && a <= b).then_some(s)
}
fn port(x: &Value) -> Option<Value> {
    let (host, published, target, protocol) = if x.is_object() {
        (
            x.get("host_ip")
                .map(scalar)
                .unwrap_or(Some(String::new()))?,
            x.get("published")
                .map(scalar)
                .unwrap_or(Some(String::new()))?,
            scalar(&x["target"])?,
            x.get("protocol")
                .map(scalar)
                .unwrap_or(Some("tcp".into()))?,
        )
    } else {
        let s = scalar(x)?;
        let (spec, proto) = s.split_once('/').unwrap_or((&s, "tcp"));
        let mut parts = spec.rsplitn(3, ':');
        let target = parts.next()?;
        let published = parts.next().unwrap_or("");
        (
            parts.next().unwrap_or("").into(),
            published.into(),
            target.into(),
            proto.into(),
        )
    };
    let host = if host.is_empty() {
        None
    } else {
        Some(
            host.trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .ok()?
                .to_string(),
        )
    };
    let published = if published.is_empty() || published == "0" {
        None
    } else {
        Some(range(&published)?)
    };
    if !matches!(protocol.as_str(), "tcp" | "udp" | "sctp") {
        return None;
    }
    Some(json!({"host_ip":host,"published":published,"target":range(&target)?,"protocol":protocol}))
}

// Emit only mount kind and container path. Host-side paths can identify secret files.
fn mount(x: &Value) -> Option<Value> {
    let (kind, target, ro) = if x.is_object() {
        (
            x["type"].as_str()?,
            x["target"].as_str()?,
            x["read_only"].as_bool().unwrap_or(false),
        )
    } else {
        let s = x.as_str()?;
        let (paths, ro) = match s.rsplit_once(':') {
            Some((head, last)) if !last.contains('/') => (head, last.split(',').any(|m| m == "ro")),
            _ => (s, false),
        };
        match paths.rsplit_once(':') {
            Some((src, target)) if src.contains('$') => ("unresolved", target, ro),
            Some((src, target)) if src.starts_with(['.', '/', '~']) || src.contains('\\') => {
                ("bind", target, ro)
            }
            Some((_, target)) => ("volume", target, ro),
            None => ("anonymous", paths, ro),
        }
    };
    if !matches!(
        kind,
        "volume" | "bind" | "tmpfs" | "npipe" | "cluster" | "image" | "anonymous" | "unresolved"
    ) || !target.starts_with('/')
        || target.contains('$')
        || target.contains(char::is_control)
        || target.len() > 512
    {
        return None;
    }
    Some(json!({"kind":kind,"container_path":target,"read_only":ro}))
}

fn declarations(yaml: &str, tool: &str) -> Option<Value> {
    let compose = serde_yaml::from_str::<Value>(yaml).ok()?;
    let mut rows = Vec::new();
    for (name, s) in compose["services"].as_object()? {
        if name.len() > 128
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        {
            continue;
        }
        let mut row = json!({"service":name});
        match tool {
            "port_inventory" | "storage_report" => {
                let key = if tool == "port_inventory" {
                    "ports"
                } else {
                    "volumes"
                };
                let parser = if key == "ports" { port } else { mount };
                let Some(entries) = s[key].as_array() else {
                    if key == "ports" && s["network_mode"] == "host" {
                        row["host_network"] = json!(true);
                        rows.push(row)
                    }
                    continue;
                };
                let resolved: Vec<_> = entries.iter().filter_map(parser).collect();
                row["unresolved"] = json!(entries.len() - resolved.len());
                row[key] = json!(resolved);
            }
            "container_inventory" => {}
            _ => return None,
        }
        rows.push(row);
    }
    Some(json!(rows))
}

async fn fallback(b: &Bridge, tool: &str, reason: &str) -> Result<Value> {
    if tool == "container_stats" {
        return Ok(
            json!({"source":"unavailable","reason":reason,"stats":null,"action":"Connect the read-only Docker metrics service. Compose does not report usage."}),
        );
    }
    let listing = b.call("list_stacks", json!({"agent_id":"primary"})).await?;
    let stacks = listing["stacks"]
        .as_array()
        .ok_or_else(|| anyhow!("Invalid stack list"))?;
    let mut missing = Vec::new();
    let mut selected = Vec::new();
    for stack in stacks {
        if let Some(n) = stack["name"].as_str() {
            if stack["managed"] == true {
                selected.push(n.to_owned())
            } else {
                missing.push(n.to_owned())
            }
        }
    }
    let mut responses = stream::iter(selected)
        .map(|name| async move {
            let doc = b
                .call("get_stack", json!({"agent_id":"primary","stack_name":name}))
                .await
                .ok();
            let services = doc
                .as_ref()
                .and_then(|d| declarations(d["compose_yaml"].as_str()?, tool));
            (name, services)
        })
        .buffer_unordered(4);
    let mut rows = std::collections::BTreeMap::new();
    while let Some((name, services)) = responses.next().await {
        if let Some(services) = services {
            rows.insert(name, services);
        } else {
            missing.push(name)
        }
    }
    missing.sort();
    Ok(
        json!({"source":"saved_compose","reason":reason,"unavailable_stacks":missing,
        "stacks":rows,"limitations":"Static declarations only. Includes stopped stacks and drafts. Dynamic ports, running containers and byte usage require the metrics service. Host mount paths omitted."}),
    )
}

pub async fn run(b: &Bridge, name: &str, args: Value) -> Result<Value> {
    ensure!(
        args.as_object().is_some_and(|a| a.is_empty()),
        "Inventory tools take no arguments"
    );
    let path = match name {
        "container_inventory" | "port_inventory" => "/v1/inventory",
        "storage_report" => "/v1/storage",
        "container_stats" => "/v1/stats",
        _ => bail!("Unknown inventory tool"),
    };
    let Ok(mut response) = fetch(path).await else {
        let reason = if env::var_os("DOCKGE_METRICS_URL").is_none() {
            "DOCKGE_METRICS_URL is unset"
        } else {
            "Check private metrics service, endpoint and authorization"
        };
        return fallback(b, name, reason).await;
    };
    if name == "port_inventory" {
        let containers = response["containers"]
            .as_array()
            .ok_or_else(|| anyhow!("Invalid container inventory"))?;
        let ports: Vec<_> = containers
            .iter()
            .filter_map(|c| {
                let ports:Vec<_> = c["ports"].as_array()?.iter().filter(|p|p["host_port"].as_u64().is_some_and(|n|n>0)).collect();
                if ports.is_empty() {
                    return None;
                }
                Some(json!({"container":c["name"],"stack":c["stack"],"ports":ports,"state":c["state"]}))
            })
            .collect();
        response = json!({"partial": response["partial"],"publications":ports,"limitations":"Only Docker-reported ports. Host-network listeners and other processes may occupy additional ports."})
    }
    Ok(json!({"source":"docker_metrics","data":response}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn telemetry_projection() {
        let input = json!({"raw":"example-private","partial":true,"containers":[{"name":"worker","Env":["example-private"],"ports":[{"host_port":8080,"unexpected":"example-private"}],"repo_digests":["worker@sha256:digest"]}],"volumes":[{"name":"worker-data","bytes":42,"labels":"example-private"}]});
        let output = project(&input).unwrap();
        assert!(!output.to_string().contains("example-private"));
        assert_eq!(output["containers"][0]["ports"][0]["host_port"], 8080);
        assert_eq!(output["volumes"][0]["bytes"], 42);
        assert!(project(&json!({"error":"bad"})).is_err());
    }
    #[test]
    fn protected_origin() {
        assert!(base_url("https://collector.example").is_ok());
        assert!(base_url("http://100.64.0.1:3001").is_ok());
        assert!(base_url("http://[::1]:9001").is_ok());
        for raw in [
            "http://100.128.0.1",
            "http://example.org",
            "https://person@collector.example",
            "https://example.org/v1",
            "file:///",
        ] {
            assert!(base_url(raw).is_err())
        }
    }
    #[test]
    fn compose_ports() {
        assert_eq!(
            port(&json!("[::1]:8080:80/udp")).unwrap(),
            json!({"host_ip":"::1","target":"80","published":"8080","protocol":"udp"})
        );
        assert_eq!(
            port(&json!({"target":80,"published":"8080-8090"})).unwrap()["published"],
            "8080-8090"
        );
        assert!(port(&json!(8080)).unwrap()["published"].is_null());
        assert!(port(&json!("65536:8080")).is_none());
        assert!(port(&json!("$UNRESOLVED:80")).is_none());
    }
    #[test]
    fn compose_safe_projection() {
        let yaml = "services:\n  demo:\n    environment: {KEY: private-example}\n    ports: ['8080:80', '$VAR:8081']\n    volumes: ['/private-example:/data:ro', {type: volume, source: private-example, target: /cache}]\n";
        for t in ["storage_report", "port_inventory", "container_inventory"] {
            assert!(
                !declarations(yaml, t)
                    .unwrap()
                    .to_string()
                    .contains("private-example")
            )
        }
        let v = declarations(yaml, "storage_report").unwrap();
        assert_eq!(v[0]["volumes"][0]["kind"], "bind");
        assert_eq!(v[0]["volumes"][0]["read_only"], true);
        assert_eq!(v[0]["volumes"][1]["kind"], "volume");
        assert_eq!(
            declarations(yaml, "port_inventory").unwrap()[0]["unresolved"],
            1
        );
    }
}
