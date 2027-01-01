//! Narrow, primary-only lifecycle tools. Never replay a mutation, even on timeout.
use crate::Bridge;
use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::{sleep, timeout};

const ACTIONS: [(&str, &str); 6] = [
    (
        "start_stack",
        "Start a stack and apply its saved configuration. May remove orphan containers.",
    ),
    (
        "stop_stack",
        "Stop a stack without deleting its containers.",
    ),
    (
        "restart_stack",
        "Restart containers without applying saved configuration changes.",
    ),
    (
        "update_stack",
        "Pull images. Dockge starts the updated stack only if it was running.",
    ),
    (
        "deploy_stack",
        "Apply the saved configuration. May remove orphan containers.",
    ),
    (
        "deploy_verified",
        "Deploy the saved configuration and observe service health for up to 45 seconds. May remove orphan containers.",
    ),
];

pub fn tools() -> Vec<Value> {
    let target = json!({
        "agent_id":{"type":"string","const":"primary"},
        "stack_name":{"type":"string","pattern":"^[a-z0-9][a-z0-9_-]{0,127}$"}
    });
    let mut defs = vec![
        json!({"name":"stack_revision","description":"Return a saved Compose revision without YAML or environment values. Review the configuration separately before authorizing changes.",
            "inputSchema":{"type":"object","properties":target,"required":["stack_name"],"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false}}),
        json!({"name":"operation_status","description":"Read a Dockge operation handle. Inspect uncertain outcomes manually. Do not retry an unknown mutation.",
            "inputSchema":{"type":"object","properties":{"operation_id":{"type":"string","format":"uuid"}},"required":["operation_id"],"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false}}),
    ];
    let mut properties = target;
    properties["confirm"] = json!({"type":"boolean","const":true,"description":"Only set after explicit user approval of this action and target."});
    properties["expected_revision"] = json!({"type":"string","pattern":"^[0-9a-f]{64}$","description":"Reviewed revision from stack_revision. Covers saved YAML only."});
    for (name, description) in ACTIONS {
        defs.push(json!({"name":name,"description":format!("{description} Requires explicit approval. Poll operation_status before taking further action."),
            "inputSchema":{"type":"object","properties":properties,"required":["stack_name","expected_revision","confirm"],"additionalProperties":false},
            "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false}}));
    }
    defs
}

fn valid_revision(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn target(args: &Value, write: bool) -> Result<&str> {
    ensure!(
        args.get("agent_id").is_none_or(|v| v == "primary"),
        "Only the primary Dockge target is supported"
    );
    let stack = args["stack_name"].as_str().unwrap_or_default();
    ensure!(
        (1..=128).contains(&stack.len())
            && stack.as_bytes()[0].is_ascii_alphanumeric()
            && stack
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'),
        "Invalid stack name"
    );
    if write {
        ensure!(
            !matches!(
                stack,
                "dockge" | "dockge-mcp" | "ix-dockge" | "dockge-metrics"
            ),
            "Control plane changes are disabled"
        );
        ensure!(
            args["confirm"] == true,
            "Explicit user confirmation is required"
        );
        ensure!(
            args["expected_revision"]
                .as_str()
                .is_some_and(valid_revision),
            "Use the reviewed stack_revision as expected_revision"
        );
    }
    Ok(stack)
}

// Filter out diagnostic messages and command output even if the upstream schema expands.
fn operation(raw: &Value) -> Result<Value> {
    ensure!(
        raw["operation_id"].as_str().is_some_and(valid_id),
        "Missing operation handle. Inspect Dockge before any further action"
    );
    ensure!(
        raw.get("agent_id").is_none_or(|v| v == "primary"),
        "Unexpected operation target"
    );
    let mut out = json!({});
    for key in [
        "operation_id",
        "agent_id",
        "stack_name",
        "tool",
        "state",
        "created_at",
        "updated_at",
        "error_code",
    ] {
        if let Some(v) = raw.get(key) {
            out[key] = v.clone();
        }
    }
    if out["state"] == "unknown" || out["state"] == "failed" {
        out["next"] = json!(
            "Inspect the stack in Dockge before further changes. Never replay an uncertain operation."
        );
    }
    Ok(out)
}

fn expected_services(document: &Value) -> Vec<String> {
    // Parsing errors must not expose YAML excerpts or make a partially observed stack look healthy.
    let Some(yaml) = document["compose_yaml"].as_str() else {
        return vec![];
    };
    let Ok(doc) = serde_yaml::from_str::<Value>(yaml) else {
        return vec![];
    };
    let Some(services) = doc["services"].as_object() else {
        return vec![];
    };
    services.keys().cloned().collect()
}

fn health(expected: &[String], services: &Value) -> &'static str {
    let Some(map) = services.as_object() else {
        return "unknown";
    };
    if map.values().any(|v| {
        matches!(
            v.as_str(),
            Some("unhealthy" | "dead" | "exited" | "failed" | "stopped")
        )
    }) {
        return "unhealthy";
    }
    if map.is_empty() || expected.is_empty() || expected.iter().any(|name| !map.contains_key(name))
    {
        return "incomplete";
    }
    if map.values().all(|v| v == "healthy") {
        return "healthy";
    }
    if map.values().all(|v| v == "healthy" || v == "running") {
        return "running_without_full_health_checks";
    }
    "pending"
}

async fn observe(
    b: &Bridge,
    id: &str,
    stack: &str,
    expected: &[String],
    result: &mut Value,
) -> Result<()> {
    loop {
        let raw = b
            .call("operation_status", json!({"operation_id":id}))
            .await?;
        ensure!(
            raw["operation_id"] == id
                && raw["stack_name"] == stack
                && raw["tool"] == "deploy_stack",
            "Unexpected operation target"
        );
        let op = operation(&raw)?;
        for (key, value) in op.as_object().unwrap() {
            result[key] = value.clone();
        }
        match result["state"].as_str() {
            Some("succeeded") => break,
            Some("accepted" | "running") => sleep(Duration::from_secs(1)).await,
            _ => return Ok(()),
        }
    }
    loop {
        let state = b
            .call(
                "list_services",
                json!({"agent_id":"primary","stack_name":stack}),
            )
            .await?;
        let check = health(expected, &state["services"]);
        result["service_health"] = json!(check);
        result["services"] = state["services"].clone();
        result["application_readiness"] =
            json!("Not checked. Verify the application's own health endpoint separately.");
        if matches!(
            check,
            "healthy" | "running_without_full_health_checks" | "unhealthy"
        ) {
            return Ok(());
        }
        sleep(Duration::from_secs(2)).await;
    }
}

pub async fn run(b: &Bridge, name: &str, args: Value) -> Result<Value> {
    if name == "operation_status" {
        let id = args["operation_id"].as_str().unwrap_or_default();
        ensure!(valid_id(id), "Invalid operation ID");
        let raw = b
            .call("operation_status", json!({"operation_id":id}))
            .await?;
        ensure!(raw["operation_id"] == id, "Unexpected operation ID");
        return operation(&raw);
    }
    let write = name != "stack_revision";
    ensure!(
        !write || ACTIONS.iter().any(|(n, _)| *n == name),
        "Unknown lifecycle tool"
    );
    let stack = target(&args, write)?;
    let mut request = json!({"agent_id":"primary","stack_name":stack});
    let doc = b.call("get_stack", request.clone()).await?;
    ensure!(
        doc["revision"].as_str().is_some_and(valid_revision)
            && doc["stack_name"] == stack
            && doc["agent_id"] == "primary",
        "Missing revision or unexpected stack"
    );
    if !write {
        request["revision"] = doc["revision"].clone();
        request["observed_at"] = doc["observed_at"].clone();
        return Ok(request);
    }
    ensure!(
        doc["metadata"]["managed"] == true,
        "Stack is not managed by Dockge"
    );
    ensure!(
        args["expected_revision"] == doc["revision"],
        "Saved configuration changed. Review it again before submitting a new action"
    );
    let action = if name == "deploy_verified" {
        "deploy_stack"
    } else {
        name
    };
    // Upstream enforces the second revision check only for deploy_stack.
    if action == "deploy_stack" {
        request["expected_revision"] = doc["revision"].clone();
    }
    let ack = match b.call(action, request).await {
        Ok(ack) => ack,
        Err(_) => bail!(
            "No confirmed operation handle. Inspect Dockge and unresolved operations before any further action. Do not retry automatically."
        ),
    };
    let mut result = operation(&ack)?;
    if name != "deploy_verified" {
        return Ok(result);
    }
    let id = result["operation_id"].as_str().unwrap().to_owned();
    let expected = expected_services(&doc);
    result["service_health"] = json!("unknown");
    let check = timeout(
        Duration::from_secs(45),
        observe(b, &id, stack, &expected, &mut result),
    )
    .await;
    if !matches!(check, Ok(Ok(()))) {
        result["next"] = json!(
            "Verification interrupted or timed out. Use operation_status and list_services. Do not repeat the deployment."
        );
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_approval_and_revision() {
        let mut a = json!({"stack_name":"web","expected_revision":"f".repeat(64)});
        assert!(target(&a, true).is_err());
        a["confirm"] = json!(true);
        assert_eq!(target(&a, true).unwrap(), "web");
        a["expected_revision"] = json!("e".repeat(63));
        assert!(target(&a, true).is_err());
        a["expected_revision"] = json!("e".repeat(64));
        for name in [
            "",
            "-bad",
            "../web",
            "dockge",
            "dockge-mcp",
            "ix-dockge",
            "dockge-metrics",
        ] {
            a["stack_name"] = json!(name);
            assert!(target(&a, true).is_err());
        }
        assert!(target(&json!({"stack_name":"web","agent_id":"other"}), false).is_err());
    }

    #[test]
    fn avoids_false_health() {
        let names = expected_services(&json!({"compose_yaml":"services:\n  api: {}\n  db: {}"}));
        assert_eq!(names.len(), 2);
        assert_eq!(health(&names, &json!({})), "incomplete");
        assert_eq!(health(&names, &json!({"api":"healthy"})), "incomplete");
        assert_eq!(
            health(&names, &json!({"api":"healthy","db":"running"})),
            "running_without_full_health_checks"
        );
        assert_eq!(
            health(&names, &json!({"api":"healthy","db":"healthy"})),
            "healthy"
        );
        assert_eq!(
            health(&names, &json!({"api":"unhealthy","db":"running"})),
            "unhealthy"
        );
    }

    #[test]
    fn operation_is_filtered() {
        let result=operation(&json!({"operation_id":"00000000-0000-4000-8000-000000000001","state":"unknown","message":"unused","logs":"unused"})).unwrap();
        assert!(result["next"].is_string());
        assert!(result.get("logs").is_none() && result.get("message").is_none());
        assert!(operation(&json!({"operation_id":"bad"})).is_err());
    }
}
