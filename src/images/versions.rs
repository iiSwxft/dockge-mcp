//! Compare stable numeric Docker tags within a matching release family.
//! A tag is evidence about the declared image, not the running app binary.
use super::*;
use regex::Regex;

static TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(v?)([0-9]+(?:\.[0-9]+){0,3})(-(?:alpine(?:[0-9.]+)?|bookworm|bullseye|trixie|slim|jammy|noble|pg[0-9]+|vectorchord[0-9.]+-pgvectors[0-9.]+)(?:-slim)?)?$"
).unwrap()
});

#[derive(Debug)]
struct Tag<'a> {
    digits: Vec<u32>,
    prefix: &'a str,
    variant: &'a str,
    raw: &'a str,
}
fn numeric(s: &str) -> Option<Tag<'_>> {
    let m = TAG.captures(s)?;
    let digits = m[2]
        .split('.')
        .map(|v| v.parse().ok())
        .collect::<Option<Vec<u32>>>()?;
    // Exclude timestamps and commit hashes mistaken for release series.
    if digits[0] > 9999 {
        return None;
    }
    Some(Tag {
        digits,
        prefix: m.get(1)?.as_str(),
        variant: m.get(3).map_or("", |m| m.as_str()),
        raw: s,
    })
}

#[derive(Clone)]
pub(super) struct Catalog {
    tags: Vec<String>,
    complete: bool,
}
type CatalogCache = HashMap<String, (Instant, Arc<Catalog>)>;
use std::sync::Arc;
static TAGS: LazyLock<Mutex<CatalogCache>> = LazyLock::new(Default::default);

pub(super) async fn catalog(client: &Client, repo: &str, refresh: bool) -> Option<Arc<Catalog>> {
    if !refresh
        && let Some((at, c)) = TAGS.lock().ok()?.get(repo).cloned()
        && at.elapsed() < Duration::from_secs(300)
    {
        return Some(c);
    }
    let (registry, path, token) = registry_auth(client, repo).await?;
    let mut tags = Vec::new();
    let mut complete = false;
    // Reconstruct pagination on the original registry only. Never follow a Link URL.
    let mut cursor = None::<String>;
    for _ in 0..80 {
        let mut request = client
            .get(format!("https://{registry}/v2/{path}/tags/list"))
            .bearer_auth(&token)
            .query(&[("n", "5000")]);
        if let Some(last) = cursor.as_ref() {
            request = request.query(&[("last", last)]);
        }
        let Some(res) = public_get(request).await else {
            break;
        };
        let next = res.headers().contains_key("link");
        let Some(body) = read_json(res, 4 * 1024 * 1024).await else {
            break;
        };
        let Some(page) = body["tags"].as_array() else {
            break;
        };
        if page.is_empty() {
            complete = true;
            break;
        }
        let Some(last) = page.last().and_then(Value::as_str) else {
            break;
        };
        if cursor.as_deref() == Some(last) || last.len() > 128 {
            break;
        }
        cursor = Some(last.to_string());
        tags.extend(
            page.iter()
                .filter_map(Value::as_str)
                .filter(|s| s.len() <= 128 && TAG.is_match(s))
                .take(50000 - tags.len())
                .map(str::to_owned),
        );
        if tags.len() >= 50000 {
            break;
        }
        if !next && page.len() < 5000 {
            complete = true;
            break;
        }
    }
    if tags.is_empty() {
        return None;
    }
    let c = Arc::new(Catalog { tags, complete });
    if complete && let Ok(mut cache) = TAGS.lock() {
        if cache.len() >= 128 {
            cache.clear()
        }
        cache.insert(repo.to_string(), (Instant::now(), c.clone()));
    }
    Some(c)
}

fn compare(tag: &str, cat: &Catalog) -> Value {
    let cur = numeric(tag);
    let floating = matches!(tag, "latest" | "stable" | "release");
    if cur.is_none() && !floating {
        return json!({"status":"unsupported_tag","tag":tag});
    }
    let mut matches = cat
        .tags
        .iter()
        .filter_map(|s| numeric(s))
        .filter(|t| {
            t.digits.len() >= 2
                && match &cur {
                    Some(c) => {
                        t.variant == c.variant
                            && t.prefix == c.prefix
                            && t.digits.len() >= c.digits.len()
                    }
                    None => t.variant.is_empty() && t.digits.len() >= 3 && t.digits[0] < 1900,
                }
        })
        .collect::<Vec<_>>();
    matches.sort_unstable_by(|a, b| a.digits.cmp(&b.digits).then(a.raw.cmp(b.raw)));
    let Some(top) = matches.last() else {
        return json!({"status":"no_comparable_tags","tag":tag,"complete":cat.complete});
    };
    let mut v = json!({"tag":tag,"highest_observed":top.raw,"complete":cat.complete});
    let Some(c) = cur else {
        v["status"] = json!("floating_tag");
        return v;
    };
    let same = matches.iter().rev().find(|t| t.digits[0] == c.digits[0]);
    if let Some(t) = same
        && t.digits >= c.digits
    {
        v["same_major"] = json!(t.raw)
    }
    // An abbreviated tag such as 17 or 17.2 can track a patch series.
    let series = matches
        .iter()
        .any(|t| t.digits.len() > c.digits.len() && t.digits.starts_with(&c.digits));
    let newer = top.digits > c.digits && !top.digits.starts_with(&c.digits);
    v["status"] = json!(if newer {
        "newer_tag"
    } else if series || c.digits.len() == 1 {
        "series_tag"
    } else if !cat.complete {
        "partial"
    } else if top.digits == c.digits {
        "highest_observed"
    } else {
        "not_in_catalog"
    });
    if series || c.digits.len() == 1 {
        v["tracks_series"] = json!(true);
    }
    v["major_change"] = json!(top.digits[0] > c.digits[0]);
    if top.digits[0] > c.digits[0] && c.digits[0] >= 2000 {
        v["calendar_version_possible"] = json!(true)
    }
    v
}

pub(super) fn attach(row: &mut Value, catalogs: &HashMap<String, Arc<Catalog>>) {
    let v = if let Some((repo, tag)) = row["image"].as_str().and_then(|im| im.split_once(':')) {
        catalogs
            .get(repo)
            .map(|cat| compare(tag, cat))
            .unwrap_or_else(|| json!({"status":"registry_unavailable","tag":tag}))
    } else {
        json!({"status":"not_checked"})
    };
    row["version"] = v;
}

// Only compare a public release alias when its manifest proves the match.
pub(super) async fn resolve_floating(client: &Client, items: &mut [Value], refresh: bool) {
    fn candidate(row: &Value) -> Option<String> {
        let v = &row["version"];
        if v["status"] != "floating_tag"
            || !row["compared_digest"].is_string()
            || v["complete"] != true
        {
            return None;
        }
        let (repo, _) = row["image"].as_str()?.split_once(':')?;
        Some(format!("{repo}:{}", v["highest_observed"].as_str()?))
    }
    let keys: BTreeSet<_> = items.iter().filter_map(candidate).collect();
    let mut found = HashMap::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        let mut work = stream::iter(keys.into_iter().take(32))
            .map(|k| async move {
                let m = manifest(client, &k, refresh).await;
                (k, m)
            })
            .buffer_unordered(5);
        while let Some((k, m)) = work.next().await {
            if let Some(m) = m {
                found.insert(k, m);
            }
        }
    })
    .await;
    for row in items {
        if let Some(k) = candidate(row)
            && let Some(m) = found.get(&k)
            && let Some(d) = row["compared_digest"].as_str()
            && (d == m.digest || m.children.iter().any(|c| c == d))
        {
            row["version"]["matching_release_tag"] = row["version"]["highest_observed"].clone();
            row["version"]["status"] = json!("release_digest_match");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cmp(a: &str, t: &str) -> Value {
        compare(
            a,
            &Catalog {
                tags: t.split_whitespace().map(str::to_string).collect(),
                complete: true,
            },
        )
    }
    #[test]
    fn exclude_preview_and_date_aliases() {
        assert_eq!(
            cmp("latest", "2021.12.16 v1.2.3 v1.3.0-beta.1")["highest_observed"],
            "v1.2.3"
        );
        assert_eq!(
            cmp("17-alpine", "17.12-alpine 18.1-alpine")["tracks_series"],
            true
        );
        assert_eq!(cmp("v2.0.0", "v1.0.0")["status"], "not_in_catalog");
        assert_eq!(
            compare(
                "1.2.0",
                &Catalog {
                    tags: vec!["1.2.0".into()],
                    complete: false
                }
            )["status"],
            "partial"
        );
    }
    #[test]
    fn numeric_order() {
        let r = cmp("v1.9.9", "v1.10.0 v1.9.9 v2.0.0-rc1 9.0.0 v4.0.0-alpine");
        assert_eq!(r["highest_observed"], "v1.10.0");
        assert_eq!(r["status"], "newer_tag");
    }
    #[test]
    fn variants() {
        let r = cmp("17.2-alpine", "17.3-alpine 18.1-alpine 19.0-bookworm 20.0");
        assert_eq!(r["same_major"], "17.3-alpine");
        assert_eq!(r["highest_observed"], "18.1-alpine");
        assert_eq!(r["major_change"], true);
    }
    #[test]
    fn aliases() {
        assert_eq!(
            cmp("latest", "1.0.0 2.2.0 20261025")["status"],
            "floating_tag"
        );
        assert_eq!(cmp("17-alpine", "17.2-alpine")["status"], "series_tag");
        assert_eq!(
            cmp("2.1.0", "2.1.0 2.1.0-beta")["status"],
            "highest_observed"
        );
    }
    #[test]
    fn four_part() {
        assert_eq!(cmp("6.3.11.7", "6.3.11.10")["status"], "newer_tag");
        assert_eq!(cmp("2.1.0-rc1", "2.1.0")["status"], "unsupported_tag")
    }
}
