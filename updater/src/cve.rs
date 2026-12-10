//! Known vulnerabilities of package versions: NVD by CPE name, OSV.dev for
//! language packages (docs/updater.md §4.6). Asking for the current and the
//! proposed version shows what an update fixes.

use std::cmp::Ordering;
use std::time::Duration;

use anyhow::{Context, Result};
use nova_recipe::schema::Security;
use nova_recipe::vercmp;
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq)]
pub struct Cve {
    pub id: String,
    pub severity: String,
    pub cvss: Option<f64>,
    pub summary: String,
}

/// Seconds between two NVD requests: 5 in 30 s without a key, 50 with one.
pub fn pause(has_key: bool) -> Duration {
    Duration::from_millis(if has_key { 700 } else { 6500 })
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder().user_agent("nova-updater").timeout_global(Some(Duration::from_secs(120))).build().into()
}

/// `cpe:2.3:a:vendor:product` with a version: `10.6p2` is version 10.6,
/// update p2.
fn cpe_name(prefix: &str, version: &str) -> String {
    let (v, update) = match version.find('p') {
        Some(i) if version[..i].ends_with(|c: char| c.is_ascii_digit()) && version[i + 1..].starts_with(|c: char| c.is_ascii_digit()) => version.split_at(i),
        _ => (version, "*"),
    };
    format!("{prefix}:{v}:{update}:*:*:*:*:*:*")
}

/// CVEs of one version of a package with a `[security]` table.
pub fn lookup(sec: &Security, version: &str, key: Option<&str>) -> Result<Vec<Cve>> {
    let mut out: Vec<Cve> = Vec::new();
    for (i, cpe) in sec.cpe.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(pause(key.is_some()));
        }
        let mut req = agent()
            .get("https://services.nvd.nist.gov/rest/json/cves/2.0")
            .query("virtualMatchString", cpe_name(cpe, version))
            .query("resultsPerPage", "2000");
        if let Some(k) = key {
            req = req.header("apiKey", k);
        }
        let v: Value = req.call().and_then(|mut r| r.body_mut().with_config().limit(200 << 20).read_json()).context("asking the NVD")?;
        out.extend(from_nvd(&v, cpe, version));
    }
    for o in &sec.osv {
        let body = json!({"version": version, "package": {"name": o.name, "ecosystem": o.ecosystem}});
        let v: Value = agent().post("https://api.osv.dev/v1/query").send_json(&body).and_then(|mut r| r.body_mut().read_json()).context("asking OSV.dev")?;
        out.extend(from_osv(&v));
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    Ok(out)
}

fn short(s: &str) -> String {
    let line = s.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(400) {
        Some((i, _)) => format!("{}…", &line[..i]),
        None => line,
    }
}

/// Does this entry of a CVE mean `version`? The query only compares names: it
/// also finds entries for other versions.
fn affects(m: &Value, prefix: &str, version: &str) -> bool {
    let Some(rest) = m["criteria"].as_str().and_then(|s| s.strip_prefix(prefix)?.strip_prefix(':')) else { return false };
    let mut parts = rest.split(':');
    let (v, update) = (parts.next().unwrap_or("*"), parts.next().unwrap_or("*"));
    if v != "*" {
        let exact = if matches!(update, "*" | "-") { v.to_owned() } else { format!("{v}{update}") };
        return vercmp(version, &exact).is_eq();
    }
    let bound = |key: &str, ok: fn(Ordering) -> bool| m[key].as_str().is_none_or(|b| ok(vercmp(version, b)));
    bound("versionStartIncluding", Ordering::is_ge) && bound("versionStartExcluding", Ordering::is_gt) && bound("versionEndIncluding", Ordering::is_le) && bound("versionEndExcluding", Ordering::is_lt)
}

fn from_nvd(v: &Value, prefix: &str, version: &str) -> Vec<Cve> {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for item in list(&v["vulnerabilities"]) {
        let c = &item["cve"];
        if c["vulnStatus"] == "Rejected" {
            continue;
        }
        // Not `vulnerable`: the flaw is in other software that runs on this.
        let ours = list(&c["configurations"]).iter().flat_map(|x| list(&x["nodes"])).flat_map(|n| list(&n["cpeMatch"])).any(|m| {
            m["vulnerable"] == true && affects(&m, prefix, version)
        });
        let Some(id) = c["id"].as_str().filter(|_| ours) else { continue };
        let metric = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"].iter().find_map(|k| c["metrics"][k].get(0));
        let severity = metric.and_then(|m| m["cvssData"]["baseSeverity"].as_str().or(m["baseSeverity"].as_str())).unwrap_or("unknown");
        let summary = list(&c["descriptions"]).iter().find(|d| d["lang"] == "en").and_then(|d| d["value"].as_str().map(short)).unwrap_or_default();
        out.push(Cve { id: id.into(), severity: severity.to_lowercase(), cvss: metric.and_then(|m| m["cvssData"]["baseScore"].as_f64()), summary });
    }
    out
}

fn from_osv(v: &Value) -> Vec<Cve> {
    let mut out = Vec::new();
    for x in v["vulns"].as_array().into_iter().flatten() {
        let cve = x["aliases"].as_array().into_iter().flatten().filter_map(Value::as_str).find(|a| a.starts_with("CVE-"));
        let Some(id) = cve.or(x["id"].as_str()) else { continue };
        out.push(Cve {
            id: id.into(),
            severity: x["database_specific"]["severity"].as_str().unwrap_or("unknown").to_lowercase(),
            cvss: None,
            summary: short(x["summary"].as_str().or(x["details"].as_str()).unwrap_or_default()),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(cpe_name("cpe:2.3:a:openssl:openssl", "3.5.10"), "cpe:2.3:a:openssl:openssl:3.5.10:*:*:*:*:*:*:*");
        assert_eq!(cpe_name("cpe:2.3:a:openbsd:openssh", "10.6p2"), "cpe:2.3:a:openbsd:openssh:10.6:p2:*:*:*:*:*:*");
        assert!(cpe_name("x", "1.0pre").starts_with("x:1.0pre:*"));
    }

    #[test]
    fn nvd_answers() {
        let cve = |id: &str, vulnerable: bool| json!({"cve": {"id": id, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "bad\n thing"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
            "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": vulnerable, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*"}]}]}]}});
        let v = json!({"vulnerabilities": [cve("CVE-1", true), cve("CVE-2", false)]});
        assert_eq!(from_nvd(&v, "cpe:2.3:o:linux:linux_kernel", "7.3.8"), [Cve { id: "CVE-1".into(), severity: "high".into(), cvss: Some(7.5), summary: "bad thing".into() }]);
    }

    #[test]
    fn version_ranges() {
        let hit = |version: &str, m: Value| affects(&m, "cpe:2.3:a:a:b", version);
        let range = json!({"criteria": "cpe:2.3:a:a:b:*:*:*:*:*:*:*:*", "versionStartIncluding": "3.5.0", "versionEndExcluding": "3.5.9"});
        assert!(hit("3.5.0", range.clone()) && hit("3.5.8", range.clone()));
        assert!(!hit("3.5.9", range.clone()) && !hit("3.5.10", range.clone()) && !hit("3.4.9", range));
        let one = json!({"criteria": "cpe:2.3:a:a:b:10.6:p1:*:*:*:*:*:*"});
        assert!(hit("10.6p1", one.clone()) && !hit("10.6p2", one.clone()) && !hit("10.6", one));
        assert!(!hit("1", json!({"criteria": "cpe:2.3:a:a:bc:1:*:*:*:*:*:*:*"})), "another product");
    }
}
