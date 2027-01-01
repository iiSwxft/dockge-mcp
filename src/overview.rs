//! Cached observations only. Mutations and deployment checks must use fresh reads.
use crate::Bridge;
use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

const TTL: Duration = Duration::from_secs(10);
const PARTIAL_TTL: Duration = Duration::from_secs(2);
const PARALLEL: usize = 4;
static EPOCH: AtomicU64 = AtomicU64::new(0);
// This stdio process is scoped to one configured bridge and one primary agent.
static CACHE: Mutex<Option<Arc<Snapshot>>> = Mutex::const_new(None);

pub fn invalidate() {
    // A refresh that started before a mutation may finish after it. Make that
    // entry ineligible even when the refresh still owns the cache mutex.
    EPOCH.fetch_add(1, Ordering::SeqCst);
}

pub fn tools() -> Vec<Value> {
    [
        ("server_overview","List primary Dockge stacks with counts and available service states. Stack status alone does not imply application readiness."),
        ("find_problems","Show service issues, missing observations and unresolved operations. Exited stacks are separate because a deliberate stop is not a fault."),
        ("diagnose_stack","Summarize an exact stack's Dockge state, service issues and suggested checks. No logs or configuration are returned."),
    ].into_iter().map(|(name, description)| {
        let mut properties = json!({
            "agent_id":{"type":"string","enum":["primary"]},
            "refresh":{"type":"boolean","default":false,"description":"Bypass the 10-second overview cache."}
        });
        let mut required = Vec::new();
        if name=="diagnose_stack" {
            properties["stack_name"]=json!({"type":"string","minLength":1,"maxLength":256});
            required.push("stack_name");
        }
        json!({"name":name,"description":description,"inputSchema":{"type":"object","properties":properties,
            "required":required,"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false}})
    }).collect()
}

struct Snapshot {
    epoch: u64,
    started: Instant,
    ttl: Duration,
    observed_at: Value,
    rows: Vec<Value>,
    unresolved: Option<usize>,
}

impl Snapshot {
    fn reusable(&self, epoch: u64, refresh: bool, request: Instant) -> bool {
        self.epoch == epoch
            && self.started.elapsed() < self.ttl
            && (!refresh || self.started >= request)
    }

    fn report(&self, tool: &str, target: Option<&str>, cached: bool) -> Result<Value> {
        let mut out = json!({
            "agent_id":"primary",
            "observed_at":self.observed_at,
            "cached":cached,
            "age_ms":self.started.elapsed().as_millis(),
            "cache_ttl_seconds":self.ttl.as_secs(),
            "unresolved_operations_on_agent":self.unresolved,
            "limitation":"Dockge can omit stopped services. Externally managed stacks have aggregate status only. Readiness needs an application check."
        });
        match tool {
            "server_overview" => {
                let mut counts = BTreeMap::new();
                for row in &self.rows {
                    *counts
                        .entry(row["state"].as_str().unwrap_or("unknown"))
                        .or_insert(0usize) += 1;
                }
                out["counts"] = json!({
                    "total_stacks":self.rows.len(),
                    "by_state":counts,
                    "managed":self.rows.iter().filter(|r|r["managed"]==true).count(),
                    "observed_services":self.rows.iter().filter_map(|r|r["services"].as_object()).map(|s|s.len()).sum::<usize>()
                });
                out["stacks"] = json!(self.rows);
            }
            "find_problems" => {
                out["issues"] = Value::Array(
                    self.rows
                        .iter()
                        .filter(|r| r["findings"].as_array().is_some_and(|a| !a.is_empty()))
                        .cloned()
                        .collect(),
                );
                out["exited_stacks"] = Value::Array(
                    self.rows
                        .iter()
                        .filter(|r| r["state"] == "exited")
                        .map(|r| r["name"].clone())
                        .collect(),
                );
                out["aggregate_only_running"] = Value::Array(
                    self.rows
                        .iter()
                        .filter(|r| r["state"] == "running" && r["managed"] != true)
                        .map(|r| r["name"].clone())
                        .collect(),
                );
            }
            "diagnose_stack" => {
                let name = target.context("stack_name required")?;
                let row = self.rows.iter().find(|r| r["name"] == name).context(
                    "No matching stack. Refresh the overview and check the exact stack name.",
                )?;
                out["stack"] = row.clone();
                out["next_check"] = json!(match row["state"].as_str() {
                    Some("draft" | "created") =>
                        "Confirm deployment was intended. This is an inactive configuration.",
                    Some("exited") =>
                        "Check whether the stop was intentional before inspecting exit logs.",
                    _ if row["managed"] != true =>
                        "Inspect the owning application manager for container details.",
                    _ if row["observation"] != "observed" =>
                        "Refresh and check the Dockge connection before drawing conclusions.",
                    _ if row["findings"].as_array().is_some_and(|a| !a.is_empty()) =>
                        "Inspect service health checks and recent redacted logs.",
                    _ => "Check the application endpoint to verify readiness.",
                });
            }
            _ => bail!("Unsupported overview tool"),
        }
        Ok(out)
    }
}

fn row(stack: &Value) -> Result<Value> {
    let name = stack["name"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .context("Invalid name in Dockge stack list")?;
    let managed = stack["managed"].as_bool().unwrap_or(false);
    let state = match stack["status"].as_u64() {
        Some(1) => "draft",
        Some(2) => "created",
        Some(3) => "running",
        Some(4) => "exited",
        _ => "unknown",
    };
    let observation = match (state, managed) {
        ("running", true) => "pending",
        ("running", false) => "external",
        _ => "skipped",
    };
    let findings = if state == "unknown" {
        vec![json!({"issue":"unknown_stack_state"})]
    } else {
        vec![]
    };
    Ok(
        json!({"name":name,"managed":managed,"state":state,"observation":observation,"findings":findings}),
    )
}

fn observe(row: &mut Value, data: Option<Value>) {
    let Some(services) = data
        .as_ref()
        .and_then(|v| v["services"].as_object())
        .filter(|s| !s.is_empty())
    else {
        row["observation"] = json!(if data.is_some() {
            "empty"
        } else {
            "unavailable"
        });
        row["findings"] = json!([{"issue":"missing_service_observations"}]);
        return;
    };
    let mut states = json!({});
    let mut issues = vec![];
    for (key, value) in services {
        let state = value.as_str().unwrap_or("unknown");
        states[key] = json!(state);
        if !matches!(state, "running" | "healthy" | "starting") {
            issues.push(json!({"service":key,"state":state}));
        }
    }
    row["observation"] = json!("observed");
    row["services"] = states;
    row["findings"] = Value::Array(issues);
}

async fn load(b: &Bridge, epoch: u64) -> Result<Snapshot> {
    let started = Instant::now();
    let (list, status) = tokio::join!(
        b.call("list_stacks", json!({"agent_id":"primary"})),
        b.call("status", json!({}))
    );
    let list = list?;
    let unresolved = status
        .ok()
        .and_then(|s| s["unresolved_operations"].as_array().map(Vec::len));
    let mut rows = list["stacks"]
        .as_array()
        .context("Missing Dockge stacks")?
        .iter()
        .map(row)
        .collect::<Result<Vec<_>>>()?;
    let mut partial = unresolved.is_none();
    // Stop requesting additional details if the bridge is slow. A slow
    // service must not hold the entire snapshot open indefinitely.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    {
        let selected: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r["observation"] == "pending")
            .map(|(i, r)| (i, r["name"].clone()))
            .collect();
        let jobs = stream::iter(selected)
            .map(|(i, name)| async move {
                let input = json!({"agent_id":"primary","stack_name":name});
                let data = tokio::time::timeout_at(deadline, b.call("list_services", input))
                    .await
                    .ok()
                    .and_then(Result::ok);
                (i, data)
            })
            .buffer_unordered(PARALLEL);
        tokio::pin!(jobs);
        while let Some((i, data)) = jobs.next().await {
            observe(&mut rows[i], data);
            partial |= rows[i]["observation"] != "observed";
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
    }
    for r in rows.iter_mut().filter(|r| r["observation"] == "pending") {
        observe(r, None);
        partial = true;
    }
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(Snapshot {
        epoch,
        started,
        ttl: if partial { PARTIAL_TTL } else { TTL },
        observed_at: list["observed_at"].clone(),
        rows,
        unresolved,
    })
}

pub async fn run(b: &Bridge, name: &str, args: Value) -> Result<Value> {
    let requested = Instant::now();
    let params = args.as_object().context("Expected an object")?;
    for (k, v) in params {
        match k.as_str() {
            "refresh" if v.is_boolean() => (),
            "agent_id" if v == "primary" => (),
            "stack_name"
                if name == "diagnose_stack"
                    && v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 256) => {}
            _ => bail!("Invalid overview argument"),
        }
    }
    let target = args["stack_name"].as_str();
    ensure!(
        name != "diagnose_stack" || target.is_some(),
        "stack_name required"
    );
    let refresh = args["refresh"] == true;
    let mut guard = CACHE.lock().await;
    let epoch = EPOCH.load(Ordering::SeqCst);
    let (snap, cached) = match guard.as_ref() {
        Some(s) if s.reusable(epoch, refresh, requested) => (Arc::clone(s), true),
        _ => {
            let fresh = Arc::new(load(b, epoch).await?);
            *guard = Some(Arc::clone(&fresh));
            (fresh, false)
        }
    };
    drop(guard);
    snap.report(name, target, cached)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> Snapshot {
        let mut rows = vec![];
        for (name, status, managed) in [
            ("draft", 1, true),
            ("inactive", 2, true),
            ("live", 3, true),
            ("other", 3, false),
            ("off", 4, true),
        ] {
            rows.push(
                row(&json!({"name":name,"status":status,"managed":managed,"compose":"private"}))
                    .unwrap(),
            );
        }
        Snapshot {
            epoch: 1,
            started: Instant::now(),
            ttl: TTL,
            rows,
            observed_at: Value::Null,
            unresolved: Some(0),
        }
    }
    #[test]
    fn coverage_and_findings() {
        let mut s = example();
        assert_eq!(
            s.rows
                .iter()
                .filter(|r| r["observation"] == "pending")
                .count(),
            1
        );
        observe(
            &mut s.rows[2],
            Some(json!({"services":{"db":"unhealthy","api":"running","proxy":"starting"}})),
        );
        let data = s.report("server_overview", None, false).unwrap();
        assert_eq!(data["counts"]["observed_services"], 3);
        assert!(!data.to_string().contains("private"));
        let report = s.report("find_problems", None, true).unwrap();
        assert_eq!(
            report["issues"][0]["findings"],
            json!([{"service":"db","state":"unhealthy"}])
        );
        assert_eq!(report["exited_stacks"], json!(["off"]));
        assert_eq!(report["aggregate_only_running"], json!(["other"]));
        assert!(s.report("diagnose_stack", Some("missing"), true).is_err());
    }
    #[test]
    fn missing_data_is_not_healthy() {
        let mut s = example();
        for data in [None, Some(json!({"services":{}}))] {
            observe(&mut s.rows[2], data);
            assert_eq!(
                s.report("find_problems", None, false).unwrap()["issues"][0]["name"],
                "live"
            );
        }
    }
    #[test]
    fn invalidate_expire_and_refresh() {
        let mut s = example();
        let now = Instant::now() + Duration::from_millis(1);
        assert!(s.reusable(1, false, now));
        assert!(!s.reusable(2, false, now));
        assert!(!s.reusable(1, true, now));
        s.started -= TTL;
        assert!(!s.reusable(1, false, now));
    }
}
