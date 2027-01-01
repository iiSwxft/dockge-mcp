//! Digest comparisons for explicitly public image tags. Never forward Compose
//! values, credentials, arbitrary registries or redirects to an HTTP client.
use anyhow::{Result, ensure};
use futures_util::{StreamExt, stream};
use reqwest::{Client, Response};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

pub fn tools() -> Vec<Value> {
    vec![json!({
    "name":"check_updates",
    "description":"Check known public image tags for digest changes. Uses local container digests if available, then Compose pins. Does not pull images or check for different version tags. Private and unapproved images stay local.",
    "inputSchema":{"type":"object","properties":{
    "stack_name":{"type":"string","pattern":"^[a-z0-9_-]{1,128}$"},
    "refresh":{"type":"boolean","description":"Bypass the five-minute registry cache."}
    },"additionalProperties":false},
    "annotations":{"readOnlyHint":true,"openWorldHint":true}
    })]
}

const PUBLIC: &[&str] = &[
    "alpine:latest",
    "busybox:latest",
    "nginx:latest",
    "redis:latest",
    "postgres:latest",
    "debian:latest",
    "ubuntu:latest",
    "node:latest",
    "traefik:latest",
    "mysql:latest",
    "mariadb:latest",
    "vaultwarden/server:latest",
    "louislam/dockge:1",
    "cloudflare/cloudflared:latest",
    "tailscale/tailscale:latest",
    "jellyfin/jellyfin:latest",
    "jc21/nginx-proxy-manager:latest",
    "n8nio/n8n:latest",
    "containrrr/watchtower:latest",
    "ghcr.io/home-assistant/home-assistant:stable",
    "ghcr.io/immich-app/immich-server:release",
    "ghcr.io/immich-app/immich-machine-learning:release",
];

fn valid_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[derive(PartialEq, Eq, Debug, Clone)]
struct Image {
    key: String,
    pin: Option<String>,
}
fn parse(s: &str) -> Option<Image> {
    if !s.is_ascii() || s.len() > 380 {
        return None;
    }
    let (raw, pin) = match s.split_once('@') {
        Some((raw, d)) if valid_digest(d) => (raw, Some(d.to_ascii_lowercase())),
        Some(_) => return None,
        None => (s, None),
    };
    let (repo, tag) = raw
        .rsplit_once(':')
        .unwrap_or((raw, if pin.is_some() { "" } else { "latest" }));
    if repo == "sha256"
        || tag.len() > 128
        || (raw.contains(':') && tag.is_empty())
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || tag.starts_with(['.', '-'])
    {
        return None;
    }
    let docker_hub = repo.starts_with("docker.io/");
    let repo = repo.strip_prefix("docker.io/").unwrap_or(repo);
    let repo = repo
        .strip_prefix("library/")
        .filter(|r| !r.contains('/'))
        .unwrap_or(repo);
    if docker_hub && repo.starts_with("ghcr.io/") {
        return None;
    }
    let path = repo.strip_prefix("ghcr.io/").unwrap_or(repo);
    if (repo.contains('/') && repo.split('/').next()?.contains('.') && repo == path)
        || (repo.starts_with("localhost/") || (repo != path && !path.contains('/')))
        || path.split('/').any(|p| {
            p.is_empty()
                || p.starts_with(['.', '-', '_'])
                || p.ends_with(['.', '-', '_'])
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
    {
        return None;
    }
    Some(Image {
        key: format!("{repo}:{tag}"),
        pin,
    })
}

fn allowed() -> BTreeSet<String> {
    let extra = std::env::var("DOCKGE_PUBLIC_IMAGES").unwrap_or_default();
    PUBLIC
        .iter()
        .copied()
        .chain(extra.split(',').map(str::trim))
        .filter_map(parse)
        .filter(|im| im.pin.is_none())
        .map(|im| im.key)
        .collect()
}

#[derive(Clone, Debug)]
struct Manifest {
    digest: String,
    children: Vec<String>,
}
type Cache = HashMap<String, (Instant, Manifest)>;
static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);

async fn read_json(mut res: Response, limit: usize) -> Option<Value> {
    if !res.status().is_success() {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(c) = res.chunk().await.ok()? {
        if bytes.len() + c.len() > limit {
            return None;
        }
        bytes.extend_from_slice(&c);
    }
    serde_json::from_slice(&bytes).ok()
}

async fn manifest(client: &Client, key: &str, refresh: bool) -> Option<Manifest> {
    if !refresh {
        let cached = CACHE.lock().ok()?.get(key).cloned();
        if let Some((at, m)) = cached
            && at.elapsed() < Duration::from_secs(300)
        {
            return Some(m);
        }
    }
    let (name, tag) = key.split_once(':')?;
    let (registry, auth, service, path) = if let Some(path) = name.strip_prefix("ghcr.io/") {
        (
            "ghcr.io",
            "https://ghcr.io/token",
            "ghcr.io",
            path.to_owned(),
        )
    } else {
        (
            "registry-1.docker.io",
            "https://auth.docker.io/token",
            "registry.docker.io",
            if name.contains('/') {
                name.to_owned()
            } else {
                format!("library/{name}")
            },
        )
    };
    let scope = format!("repository:{path}:pull");
    let response = client
        .get(auth)
        .query(&[("service", service), ("scope", &scope)])
        .send()
        .await
        .ok()?;
    let grant = read_json(response, 65536).await?;
    let token = grant
        .get("token")
        .or_else(|| grant.get("access_token"))?
        .as_str()?;
    let formats = concat!(
        "application/vnd.oci.image.index.v1+json, ",
        "application/vnd.docker.distribution.manifest.list.v2+json, ",
        "application/vnd.oci.image.manifest.v1+json, ",
        "application/vnd.docker.distribution.manifest.v2+json"
    );
    let r = client
        .get(format!("https://{registry}/v2/{path}/manifests/{tag}"))
        .bearer_auth(token)
        .header("Accept", formats)
        .send()
        .await
        .ok()?;
    let digest = r
        .headers()
        .get("docker-content-digest")?
        .to_str()
        .ok()?
        .to_owned();
    if !valid_digest(&digest) {
        return None;
    }
    let body = read_json(r, 1024 * 1024).await?;
    let children = body["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["digest"].as_str())
        .filter(|d| valid_digest(d))
        .map(str::to_owned)
        .collect();
    let m = Manifest { digest, children };
    if let Ok(mut cache) = CACHE.lock() {
        if cache.len() >= 256 {
            cache.clear()
        }
        cache.insert(key.to_string(), (Instant::now(), m.clone()));
    }
    Some(m)
}

struct Row {
    stack: String,
    service: String,
    image: Option<Image>,
    runtime: Option<String>,
}
impl Row {
    fn summarize(self, public: &BTreeSet<String>, manifests: &HashMap<String, Manifest>) -> Value {
        let mut out = json!({"stack":self.stack,"service":self.service,"status":"unknown"});
        let Some(image) = self.image else {
            out["reason"] = json!("Unresolved, local build or unsupported registry.");
            return out;
        };
        if image.key.ends_with(':') {
            out["status"] = json!("pinned_without_tag");
            return out;
        }
        if !public.contains(&image.key) {
            out["status"] = json!("not_allowlisted");
            return out;
        }
        out["image"] = json!(image.key);
        let Some(m) = manifests.get(&image.key) else {
            out["reason"] = json!(
                "No registry response within budget, unavailable tag, or registry rate limit."
            );
            return out;
        };
        out["registry_digest"] = json!(m.digest);
        out["source"] = json!(if self.runtime.is_some() {
            "docker_repo_digest"
        } else if image.pin.is_some() {
            "compose_pin"
        } else {
            "none"
        });
        if let Some(prior) = self.runtime.or(image.pin) {
            out["compared_digest"] = json!(prior);
            out["status"] = json!(if m.digest == prior || m.children.contains(&prior) {
                "matches_tag"
            } else {
                "digest_changed"
            });
        } else {
            out["reason"] = json!("No local repository digest or Compose pin available.")
        }
        out
    }
}

fn deployed(data: &Value, stack: Option<&str>) -> Vec<Row> {
    let mut rows = Vec::new();
    for c in data["containers"].as_array().into_iter().flatten() {
        let s = c["stack"].as_str().unwrap_or("");
        if stack.is_some_and(|x| x != s) {
            continue;
        }
        let service = c["service"]
            .as_str()
            .or_else(|| c["name"].as_str())
            .unwrap_or("unknown");
        let image = c["image"].as_str().and_then(parse);
        let matching = image.as_ref().and_then(|im| {
            let repo = im.key.split_once(':')?.0;
            c["repo_digests"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .filter_map(parse)
                .find(|item| {
                    item.key
                        .split_once(':')
                        .is_some_and(|(name, _)| name == repo)
                })?
                .pin
        });
        let runtime = if c["repo_digests"].as_array().is_none_or(Vec::is_empty) {
            c["digest"]
                .as_str()
                .filter(|s| valid_digest(s))
                .map(str::to_owned)
        } else {
            matching
        };
        rows.push(Row {
            stack: s.to_owned(),
            service: service.to_owned(),
            image,
            runtime,
        });
    }
    rows
}

fn compose_rows(name: String, yaml: &str) -> Option<Vec<Row>> {
    let document: Value = serde_yaml::from_str(yaml).ok()?;
    Some(
        document["services"]
            .as_object()?
            .iter()
            .map(|(svc, def)| Row {
                stack: name.clone(),
                service: svc.clone(),
                image: def["image"].as_str().and_then(parse),
                runtime: None,
            })
            .collect(),
    )
}

pub async fn run(b: &crate::Bridge, name: &str, args: Value) -> Result<Value> {
    ensure!(name == "check_updates", "Unsupported image tool");
    let selected = args["stack_name"].as_str();
    let refresh = args["refresh"].as_bool().unwrap_or(false);
    let runtime = crate::inventory::image_inventory().await.ok();
    let mut rows = runtime
        .as_ref()
        .map(|v| deployed(v, selected))
        .unwrap_or_default();
    let stacks = b.call("list_stacks", json!({"agent_id":"primary"})).await?;
    let mut unknown = Vec::new();
    let mut needed = Vec::new();
    for stack in stacks["stacks"].as_array().into_iter().flatten() {
        let Some(n) = stack["name"].as_str() else {
            continue;
        };
        if selected.is_some_and(|x| x != n) || rows.iter().any(|r| r.stack == n) {
            continue;
        }
        if stack["managed"] == true {
            needed.push(n.to_owned())
        } else {
            unknown.push(n.to_owned())
        }
    }
    let documents = stream::iter(needed)
        .map(|n| async move {
            let res = b
                .call("get_stack", json!({"agent_id":"primary","stack_name":n}))
                .await
                .ok();
            let items = res
                .as_ref()
                .and_then(|v| v["compose_yaml"].as_str())
                .and_then(|yaml| compose_rows(n.clone(), yaml));
            (n, items)
        })
        .buffer_unordered(4)
        .collect::<Vec<_>>()
        .await;
    for (n, items) in documents {
        match items {
            Some(v) => rows.extend(v),
            None => unknown.push(n),
        }
    }
    ensure!(
        selected.is_none() || !rows.is_empty() || !unknown.is_empty(),
        "Stack not found or no images available"
    );
    let public = allowed();
    let keys: BTreeSet<_> = rows
        .iter()
        .filter_map(|r| r.image.as_ref())
        .map(|i| &i.key)
        .filter(|k| public.contains(*k))
        .cloned()
        .collect();
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(Duration::from_secs(4))
        .build()?;
    let mut results = HashMap::new();
    let omitted = keys.len().saturating_sub(32);
    let pending = stream::iter(keys.into_iter().take(32))
        .map(|key| {
            let client = &client;
            async move {
                let result = manifest(client, &key, refresh).await;
                (key, result)
            }
        })
        .buffer_unordered(4);
    tokio::pin!(pending);
    let _ = tokio::time::timeout(Duration::from_secs(12), async {
        while let Some((key, manifest)) = pending.next().await {
            let Some(m) = manifest else { continue };
            results.insert(key, m);
        }
    })
    .await;
    let items = rows
        .into_iter()
        .map(|r| r.summarize(&public, &results))
        .collect::<Vec<_>>();
    let changed = items
        .iter()
        .filter(|i| i["status"] == "digest_changed")
        .count();
    Ok(
        json!({"items":items,"digest_changes":changed,"inventory_available":runtime.is_some(),
 "unobserved_stacks":unknown,"registry_lookups_over_limit":omitted,"partial_inventory":runtime.as_ref().and_then(|v|v["partial"].as_bool()),
 "scope":"Same-tag digest changes only. A changed digest may be a rebuild. Without telemetry the reference is a Compose pin, not proof of what is running. Exact public references can be added in DOCKGE_PUBLIC_IMAGES."}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn digest(n: &str) -> String {
        format!("sha256:{}", n.repeat(64))
    }
    #[test]
    fn canonicalizes_public_images_only() {
        assert_eq!(parse("docker.io/library/nginx"), parse("nginx:latest"));
        assert!(parse("ghcr.io/group/project:1").is_some());
        for s in [
            "local.example/app:v1",
            "https://evil",
            "nginx:../repo",
            "../project",
            "nginx@sha256:123",
            "nginx:latest?foo",
            "busybox:${VERSION}",
            "localhost/app",
            "docker.io/ghcr.io/owner/pkg",
        ] {
            assert!(parse(s).is_none(), "{s}")
        }
    }
    #[test]
    fn no_private_output_or_config() {
        let mut rows=compose_rows("demo".into(),"services:\n  web:\n    image: private/myproject:build-1\n    environment:\n      EXAMPLE: test-only\n").unwrap();
        let summary = rows
            .pop()
            .unwrap()
            .summarize(&BTreeSet::new(), &HashMap::new());
        assert_eq!(summary["status"], "not_allowlisted");
        assert!(!summary.to_string().contains("myproject"));
        assert!(!summary.to_string().contains("test-only"));
    }
    #[test]
    fn multiarch_uses_repo_digest_only() {
        let c = json!({"containers":[{"stack":"demo","service":"nginx","image":"nginx:latest","repo_digests":[format!("other@{}",digest("a")),format!("docker.io/library/nginx@{}",digest("b"))]}]});
        let key = "nginx:latest".to_owned();
        let allowed = BTreeSet::from([key.clone()]);
        for (child, status) in [("b", "matches_tag"), ("d", "digest_changed")] {
            let m = Manifest {
                digest: digest("c"),
                children: vec![digest(child)],
            };
            let result = deployed(&c, Some("demo"))
                .pop()
                .unwrap()
                .summarize(&allowed, &HashMap::from([(key.clone(), m)]));
            assert_eq!(result["status"], status);
        }
    }
    #[test]
    fn no_image_id_comparison() {
        let c = json!({"containers":[{"stack":"demo","service":"nginx","image":"nginx:latest","image_id":digest("c")}]});
        let row = deployed(&c, None).pop().unwrap();
        assert!(row.runtime.is_none());
        let yaml = "services:\n  web:\n    image: nginx:latest\n";
        let row = compose_rows("demo".into(), yaml).unwrap().pop().unwrap();
        let m = Manifest {
            digest: digest("c"),
            children: Vec::new(),
        };
        let result = row.summarize(
            &BTreeSet::from(["nginx:latest".into()]),
            &HashMap::from([("nginx:latest".into(), m)]),
        );
        assert_eq!(result["status"], "unknown");
    }
    #[test]
    fn pin_without_tag_is_not_latest() {
        let row = compose_rows(
            "demo".into(),
            &format!("services:\n  web:\n    image: nginx@{}\n", digest("a")),
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!(
            row.summarize(&BTreeSet::new(), &HashMap::new())["status"],
            "pinned_without_tag"
        );
    }
    #[tokio::test]
    #[ignore = "requires public registry access"]
    async fn live_public_manifest() {
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap();
        for key in [
            "busybox:latest",
            "ghcr.io/home-assistant/home-assistant:stable",
        ] {
            assert!(
                manifest(&client, key, true).await.is_some(),
                "missing public manifest {key}"
            );
        }
    }
}
