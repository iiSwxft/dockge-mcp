//! Narrow, revision-checked Compose changes. Neither documents nor parse errors
//! cross the MCP boundary. Keep original comments, order, blank lines and quoting.
use crate::{Bridge, secret, state_dir};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use serde_yaml::Value as Y;
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::PathBuf, time::UNIX_EPOCH};

const LIMIT: usize = 512 * 1024;
const FIELDS: [&str; 4] = ["image", "cpus", "memory_mib", "restart"];

pub fn tools() -> Vec<Value> {
    let defs = json!({
    "agent_id":{"type":"string","enum":["primary"]},
    "stack_name":{"type":"string","pattern":"^[a-z0-9][a-z0-9_-]{0,127}$"},
    "service":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"},
    "image":{"type":"string","description":"Same repository, explicit tag or sha256 digest"},
    "cpus":{"type":"number","minimum":0.01,"maximum":1024},
    "memory_mib":{"type":"integer","minimum":6,"maximum":1048576},
    "restart":{"type":"string","enum":["no","always","unless-stopped","on-failure"]},
    "backup_id":{"type":"string","pattern":"^[0-9a-f]{64}$"},
    "expected_revision":{"type":"string","pattern":"^[0-9a-f]{64}$"},
    "confirm":{"type":"boolean","enum":[true]}
    });
    [
 ("preview_deployment","Read only. List service names and revision, or preview targeted edits for a service. Does not validate startup or compare running containers."),
 ("edit_stack","After explicit approval, save targeted changes to a managed Compose file. Back up first, preserve .env. Poll operation_status and review before deploying."),
 ("backup_stack","After approval, save a local encrypted snapshot of the current Compose file. Excludes .env, volumes and image bytes."),
 ("list_backups","List recent local Compose backup identifiers and creation times for a stack."),
 ("rollback_stack","After approval, restore a local Compose backup if only supported service fields changed. Back up first. Saves only. Poll operation_status before deployment.")
 ].into_iter().map(|(name,desc)|{
 let write=!matches!(name,"preview_deployment"|"list_backups");
 let mut req=vec!["stack_name"];
 let mut props=json!({"agent_id":defs["agent_id"],"stack_name":defs["stack_name"]});
 if write{req.extend(["confirm","expected_revision"])}
 if name=="edit_stack"{req.push("service")}
 if name=="rollback_stack"{req.push("backup_id")}
 if matches!(name,"edit_stack"|"preview_deployment"){for k in FIELDS.into_iter().chain(["service"]){props[k]=defs[k].clone()}}
 for k in &req {props[*k]=defs[*k].clone()}
 json!({"name":name,"description":desc,"inputSchema":{"type":"object","properties":props,"required":req,"additionalProperties":false},"annotations":{"readOnlyHint":!write,"destructiveHint":write,"idempotentHint":!write,"openWorldHint":true}})
 }).collect()
}

fn valid_name(s: &str, svc: bool) -> bool {
    s.len() <= 128
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'-' | b'_')
                || (svc && (b.is_ascii_uppercase() || b == b'.'))
        })
}
fn valid_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn parse(raw: &str) -> Result<Y> {
    ensure!(raw.len() <= LIMIT, "Compose file too large");
    let v: Y = serde_yaml::from_str(raw)
        .map_err(|_| anyhow::anyhow!("Unsupported Compose syntax. Use the dashboard."))?;
    ensure!(v["services"].is_mapping(), "Expected a services mapping");
    Ok(v)
}
fn repo(image: &str) -> Result<&str> {
    ensure!(
        image.len() <= 512
            && image
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b)),
        "Expected a literal image reference"
    );
    let base = if let Some((r, d)) = image.split_once('@') {
        ensure!(
            d.strip_prefix("sha256:").is_some_and(valid_id),
            "Invalid image digest"
        );
        r
    } else {
        image
    };
    let path = match base.rsplit_once(':') {
        Some((r, tag)) if !tag.contains('/') => {
            ensure!(
                !tag.is_empty() && tag.len() <= 128 && !tag.starts_with(['-', '.']),
                "Invalid image tag"
            );
            r
        }
        _ => base,
    };
    ensure!(
        !path.is_empty() && !path.contains('@') && !path.ends_with('/'),
        "Invalid repository"
    );
    Ok(path)
}
fn check_service(s: &Y) -> Result<()> {
    let m = s.as_mapping().context("Expected a service mapping")?;
    for k in [
        "privileged",
        "volumes",
        "volumes_from",
        "cap_add",
        "devices",
        "device_cgroup_rules",
        "security_opt",
        "userns_mode",
        "pid",
        "ipc",
        "network_mode",
        "build",
        "extends",
        "<<",
        "use_api_socket",
        "runtime",
        "post_start",
        "pre_stop",
        "provider",
    ] {
        if !m.contains_key(k) {
            continue;
        }
        let allowed = match k {
            "privileged" | "use_api_socket" => s[k].as_bool() == Some(false),
            "network_mode" => matches!(s[k].as_str(), Some("none" | "bridge")),
            "security_opt" => s[k].as_sequence().is_some_and(|xs| {
                xs.iter().all(|x| {
                    matches!(
                        x.as_str(),
                        Some("no-new-privileges:true" | "no-new-privileges=true")
                    )
                })
            }),
            "volumes" => s[k].as_sequence().is_some_and(|xs| {
                xs.iter().all(|x| {
                    x.as_str()
                        .and_then(|v| v.split_once(':'))
                        .is_some_and(|(vol, target)| {
                            valid_name(vol, true) && target.starts_with('/')
                        })
                        || x["type"].as_str() == Some("volume")
                })
            }),
            _ => false,
        };
        ensure!(
            allowed,
            "This service has host access or unsupported directives. Review in Dockge."
        );
    }
    Ok(())
}

// Replace only simple scalar lines in a conventional block-style services map.
// A complete semantic comparison below rejects ambiguous matches and aliases.
fn field(s: &str) -> Option<(&str, &str)> {
    let (name, value) = s.trim_start().split_once(':')?;
    Some((name.trim().trim_matches(['"', '\'']), value))
}
fn indent(s: &str) -> usize {
    s.len() - s.trim_start_matches(' ').len()
}
fn blank(s: &str) -> bool {
    s.trim().is_empty() || s.trim_start().starts_with('#')
}
fn patch(raw: &str, a: &Value) -> Result<(String, Value)> {
    let svc = a["service"]
        .as_str()
        .filter(|s| valid_name(s, true))
        .context("Specify the service to edit")?;
    let mut expected = parse(raw)?;
    let service = &expected["services"][svc];
    check_service(service)?;
    let mut updates: Vec<(&str, String)> = vec![];
    if let Some(x) = a.get("image") {
        let img = x.as_str().context("Expected an image string")?;
        let r = repo(img)?;
        ensure!(
            img != r && r == repo(service["image"].as_str().context("Missing image")?)?,
            "Only an explicit tag or digest on the same repository is allowed"
        );
        updates.push(("image", img.to_owned()));
    }
    if let Some(x) = a.get("cpus") {
        let n = x
            .as_f64()
            .filter(|n| (0.01..=1024.).contains(n))
            .context("CPU limit outside range")?;
        updates.push(("cpus", n.to_string()));
    }
    if let Some(x) = a.get("memory_mib") {
        let n = x
            .as_u64()
            .filter(|n| (6..=1_048_576).contains(n))
            .context("Memory limit outside range")?;
        updates.push(("mem_limit", format!("{n}m")));
    }
    if let Some(x) = a.get("restart") {
        let policy = x
            .as_str()
            .filter(|p| matches!(*p, "no" | "always" | "unless-stopped" | "on-failure"))
            .context("Unsupported restart policy")?;
        updates.push(("restart", policy.to_owned()));
    }
    ensure!(!updates.is_empty(), "No edits specified");
    if updates
        .iter()
        .any(|(k, _)| matches!(*k, "cpus" | "mem_limit"))
    {
        ensure!(
            service["deploy"]["resources"]["limits"].is_null(),
            "Review existing deploy resource limits in Dockge"
        );
    }
    let crlf = raw.contains("\r\n");
    let nl = if crlf { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = raw.lines().map(str::to_owned).collect();
    ensure!(
        lines.join(nl) + if raw.ends_with('\n') { nl } else { "" } == raw,
        "Mixed line endings"
    );
    let root = lines
        .iter()
        .position(|s| indent(s) == 0 && field(s).is_some_and(|(k, _)| k == "services"))
        .context("Expected block services")?;
    let children = |parent: usize| {
        let mut i = (parent + 1..lines.len())
            .filter(|&j| !blank(&lines[j]))
            .take_while(|&j| indent(&lines[j]) > indent(&lines[parent]))
            .peekable();
        let depth = i.peek().map(|&j| indent(&lines[j])).unwrap_or_default();
        i.filter(|&j| indent(&lines[j]) == depth)
            .collect::<Vec<_>>()
    };
    let idx = children(root)
        .into_iter()
        .find(|&j| field(&lines[j]).is_some_and(|(k, _)| k == svc))
        .context("Expected a block service")?;
    let rows = children(idx);
    let depth = indent(&lines[*rows.first().context("Expected block service fields")?]);
    let mut added = vec![];
    let mut summary = json!({});
    for (k, v) in updates {
        let old = &expected["services"][svc][k];
        if old.as_str() == Some(&v) {
            continue;
        }
        let literal = format!("'{v}'");
        if let Some(&j) = rows
            .iter()
            .find(|&&j| field(&lines[j]).is_some_and(|(key, _)| key == k))
        {
            let (before, rest) = lines[j].split_once(':').context("Missing scalar")?;
            let comment = rest
                .find(" #")
                .map(|i| &rest[rest[..i].trim_end().len()..])
                .unwrap_or("");
            lines[j] = format!("{before}: {literal}{comment}");
        } else {
            ensure!(
                !expected["services"][svc]
                    .as_mapping()
                    .unwrap()
                    .contains_key(k),
                "Inherited property cannot be edited"
            );
            added.push(format!("{}{k}: {literal}", " ".repeat(depth)));
        }
        summary[k] = json!({"action":if old.is_null(){"add"}else{"replace"},"new":v});
        expected["services"][svc][k] = Y::String(v);
    }
    ensure!(summary != json!({}), "No changes needed");
    lines.splice(idx + 1..idx + 1, added);
    let text = lines.join(nl) + if raw.ends_with('\n') { nl } else { "" };
    ensure!(
        parse(&text)? == expected,
        "Unsafe or ambiguous YAML edit. Review in Dockge."
    );
    Ok((text, summary))
}

fn directory(stack: &str) -> Result<PathBuf> {
    ensure!(valid_name(stack, false), "Invalid stack name");
    Ok(state_dir()?
        .join("backups")
        .join(format!("primary-{stack}")))
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn load(stack: &str, id: &str) -> Result<Value> {
    ensure!(valid_id(id), "Expected a backup identifier");
    let file = directory(stack)?.join(format!("{id}.sealed"));
    ensure!(
        fs::metadata(&file)?.len() < 4_194_304,
        "Unexpected backup size"
    );
    let encrypted = fs::read(file)?;
    ensure!(hash(&encrypted) == id, "Backup integrity check failed");
    let raw = secret::open(&encrypted)?;
    let record: Value =
        serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("Invalid backup"))?;
    ensure!(record["stack"] == stack, "Wrong backup target");
    Ok(record)
}
fn save(stack: &str, doc: &Value, after: Option<&str>) -> Result<String> {
    let bytes = serde_json::to_vec(
        &json!({"stack":stack,"yaml":doc["compose_yaml"],"revision":doc["revision"],"env_revision":doc["env_revision"],"after_hash":after.map(|s|hash(s.as_bytes()))}),
    )?;
    let enc = secret::seal(&bytes)?;
    let id = hash(&enc);
    let dir = directory(stack)?;
    fs::create_dir_all(&dir)?;
    let mut f = fs::File::create_new(dir.join(format!("{id}.sealed")))?;
    f.write_all(&enc)?;
    f.sync_all()?;
    drop(f);
    ensure!(
        load(stack, &id)?["yaml"] == doc["compose_yaml"],
        "Could not verify encrypted backup"
    );
    Ok(id)
}
fn list(stack: &str) -> Result<Value> {
    let dir = directory(stack)?;
    let mut items = vec![];
    if dir.try_exists()? {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_suffix(".sealed"))
                .filter(|s| valid_id(s))
            {
                let time = entry
                    .metadata()?
                    .modified()?
                    .duration_since(UNIX_EPOCH)?
                    .as_secs();
                items.push((time, id.to_owned()));
            }
        }
    }
    items.sort_unstable_by(|a, b| b.cmp(a));
    Ok(
        json!({"count":items.len(),"backups":items.iter().take(50).map(|(time,id)|json!({"backup_id":id,"created_unix":time})).collect::<Vec<_>>() }),
    )
}
fn rollback(raw: &str, record: &Value, env: &Value) -> Result<String> {
    ensure!(
        record["env_revision"] == *env,
        "Environment has changed. Review in Dockge"
    );
    let old = record["yaml"].as_str().context("Incomplete backup")?;
    ensure!(old != raw, "Already at this backup");
    ensure!(
        record["after_hash"] == hash(raw.as_bytes()),
        "Rollback requires the immediate backup of this edit. Review unrelated changes manually."
    );
    parse(old)?;
    Ok(old.to_owned())
}
pub async fn run(b: &Bridge, name: &str, a: Value) -> Result<Value> {
    let stack = a["stack_name"]
        .as_str()
        .filter(|s| valid_name(s, false))
        .context("Invalid stack name")?;
    ensure!(
        a.get("agent_id").is_none_or(|id| id == "primary"),
        "Primary only"
    );
    if name == "list_backups" {
        return list(stack);
    }
    let target = json!({"agent_id":"primary","stack_name":stack});
    let doc = b.call("get_stack", target.clone()).await?;
    let raw = doc["compose_yaml"]
        .as_str()
        .context("Missing stack document")?;
    let rev = doc["revision"]
        .as_str()
        .filter(|s| valid_id(s))
        .context("Missing revision")?;
    let yaml = parse(raw)?;
    if name == "preview_deployment" {
        let names: Vec<_> = yaml["services"]
            .as_mapping()
            .unwrap()
            .keys()
            .filter_map(Y::as_str)
            .filter(|s| valid_name(s, true))
            .collect();
        let changes = if FIELDS.iter().any(|k| a.get(k).is_some()) {
            patch(raw, &a)?.1
        } else {
            json!({})
        };
        return Ok(
            json!({"stack_name":stack,"revision":rev,"services":names,"service":a["service"],"changes":changes,"managed":doc["metadata"]["managed"],"deployment":"No write performed. Deploying saved configuration can recreate containers and remove orphans."}),
        );
    }
    ensure!(
        a["confirm"] == true && a["expected_revision"] == rev,
        "Explicit confirmation and current revision required"
    );
    ensure!(
        doc["metadata"]["managed"] == true && doc["env_revision"].as_str().is_some_and(valid_id),
        "Expected a managed stack with environment revision"
    );
    let text = match name {
        "backup_stack" => {
            return Ok(
                json!({"backup_id":save(stack,&doc,None)?,"revision":rev,"scope":"Local encrypted archive of Compose only. Automatic rollback uses an edit-specific backup."}),
            );
        }
        "edit_stack" => patch(raw, &a)?.0,
        "rollback_stack" => rollback(
            raw,
            &load(stack, a["backup_id"].as_str().context("Specify backup_id")?)?,
            &doc["env_revision"],
        )?,
        _ => bail!("Unknown Compose operation"),
    };
    let id = save(stack, &doc, Some(&text))?;
    let latest = b.call("get_stack", target.clone()).await?;
    ensure!(
        latest["revision"] == rev && latest["env_revision"] == doc["env_revision"],
        "Stack changed. Preview again."
    );
    let mut result=b.call("edit_stack",json!({"agent_id":"primary","stack_name":stack,"expected_revision":rev,"compose_yaml":text})).await?;
    result["backup_id"] = json!(id);
    result["next"] =
        json!("Poll operation_status. This only saves the file. Review again before deployment.");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = "# keep\r\nservices:\r\n  web:\r\n    image: example/app:1  # keep\r\n    environment:\r\n      LABEL: private-marker\r\n";
    #[test]
    fn preserves_comments_and_privacy() {
        let (text, diff) = patch(
            SAMPLE,
            &json!({"service":"web","image":"example/app:2","memory_mib":64,"restart":"no"}),
        )
        .unwrap();
        assert!(text.contains("image: 'example/app:2'  # keep\r\n"));
        assert!(text.contains("LABEL: private-marker\r\n"));
        assert!(text.contains("mem_limit: '64m'\r\n"));
        assert!(!diff.to_string().contains("private-marker"));
    }
    #[test]
    fn rejects_unsafe_changes() {
        for image in [
            "other/app:2",
            "example/app",
            "example/app:1\n",
            "example/app:2 #",
        ] {
            assert!(patch(SAMPLE, &json!({"service":"web","image":image})).is_err())
        }
        for extra in [
            "privileged: true",
            "volumes: ['/tmp:/data']",
            "network_mode: host",
        ] {
            assert!(
                patch(
                    &format!("{SAMPLE}    {extra}\r\n"),
                    &json!({"service":"web","cpus":2})
                )
                .is_err()
            )
        }
        assert!(!valid_id("../foo"));
        assert!(!valid_name("../foo", false));
    }
    #[test]
    fn rollback_is_specific() {
        let (next, _) = patch(SAMPLE, &json!({"service":"web","cpus":2})).unwrap();
        let record = json!({"yaml":SAMPLE,"after_hash":hash(next.as_bytes()),"env_revision":"rev"});
        assert_eq!(rollback(&next, &record, &json!("rev")).unwrap(), SAMPLE);
        assert!(rollback(&next, &record, &json!("other")).is_err());
        assert!(rollback(&(next + "# other edit"), &record, &json!("rev")).is_err());
    }
}
