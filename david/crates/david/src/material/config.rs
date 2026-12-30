//! Checks settings in files: exports of AWS, Azure and Google Cloud accounts,
//! Kubernetes objects, Terraform, Docker and build workflows. JSON and YAML
//! are read as data, so a rule sees a setting wherever the export puts it.

use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use super::{Content, clip, re, source::ending};

const DEPTH_MAX: usize = 60;
/// Marks kept per file.
const PER_FILE: usize = 60;
/// Ports that are meant for everyone.
const PUBLIC_PORTS: &[i64] = &[80, 443];

struct Found {
    rank: u8,
    at: String,
    text: String,
}

struct Reader {
    found: Vec<Found>,
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

/// One value or several, as policies write them.
fn many(v: &Value) -> Vec<&str> {
    match v {
        Value::String(x) => vec![x],
        Value::Array(x) => x.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn anyone(v: &Value) -> bool {
    many(v).contains(&"*") || many(&v["AWS"]).contains(&"*")
}

fn everywhere(net: &str) -> bool {
    matches!(net, "0.0.0.0/0" | "::/0" | "*" | "Internet" | "Any")
}

impl Reader {
    fn add(&mut self, rank: u8, at: &str, text: impl Into<String>) {
        if self.found.len() < PER_FILE {
            self.found.push(Found {
                rank,
                at: at.to_string(),
                text: text.into(),
            });
        }
    }

    fn walk(&mut self, v: &Value, at: &str, depth: usize) {
        if depth > DEPTH_MAX {
            return;
        }
        match v {
            Value::Object(m) => {
                self.aws(v, at);
                self.azure(v, at);
                self.google(v, at);
                self.kubernetes(v, at);
                for (k, x) in m {
                    self.walk(x, &format!("{at}.{k}"), depth + 1);
                }
            }
            Value::Array(l) => {
                for (k, x) in l.iter().enumerate() {
                    self.walk(x, &format!("{at}[{k}]"), depth + 1);
                }
            }
            // Policies are often kept as text inside another file.
            Value::String(t) if t.trim_start().starts_with('{') && t.contains("\"Statement\"") => {
                if let Ok(x) = serde_json::from_str(t) {
                    self.walk(&x, at, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn aws(&mut self, v: &Value, at: &str) {
        let statements: Vec<&Value> = match &v["Statement"] {
            Value::Array(l) => l.iter().collect(),
            x @ Value::Object(_) => vec![x],
            _ => Vec::new(),
        };
        for st in statements {
            if s(st, "Effect") != "Allow" {
                continue;
            }
            let actions = many(&st["Action"]);
            let limited = !st["Condition"].is_null();
            if anyone(&st["Principal"]) {
                let note = if limited { ", under a condition" } else { "" };
                self.add(
                    u8::from(limited),
                    at,
                    format!("policy lets anyone do {}{note}", actions.join(", ")),
                );
            } else if many(&st["Resource"]).contains(&"*") {
                let wide: Vec<&str> = actions
                    .iter()
                    .copied()
                    .filter(|a| *a == "*" || a.ends_with(":*"))
                    .collect();
                if !wide.is_empty() {
                    let rank = u8::from(!wide.iter().any(|a| matches!(*a, "*" | "iam:*")));
                    self.add(
                        rank,
                        at,
                        format!("policy allows {} on every resource", wide.join(", ")),
                    );
                }
                // Rights that amount to every right.
                let raise: Vec<&str> = actions
                    .iter()
                    .copied()
                    .filter(|a| {
                        matches!(
                            *a,
                            "iam:PassRole"
                                | "iam:CreatePolicyVersion"
                                | "iam:AttachUserPolicy"
                                | "iam:AttachRolePolicy"
                                | "iam:PutUserPolicy"
                                | "iam:PutRolePolicy"
                                | "iam:CreateAccessKey"
                                | "iam:UpdateAssumeRolePolicy"
                                | "sts:AssumeRole"
                        )
                    })
                    .collect();
                if !raise.is_empty() && !limited {
                    self.add(
                        0,
                        at,
                        format!(
                            "policy allows {} on every resource, which can give more rights",
                            raise.join(", ")
                        ),
                    );
                }
            }
        }
        for rule in list(&v["IpPermissions"]) {
            let open = list(&rule["IpRanges"])
                .iter()
                .map(|r| s(r, "CidrIp"))
                .chain(list(&rule["Ipv6Ranges"]).iter().map(|r| s(r, "CidrIpv6")))
                .any(everywhere);
            let (from, to) = (rule["FromPort"].as_i64(), rule["ToPort"].as_i64());
            if open && !(from == to && from.is_some_and(|p| PUBLIC_PORTS.contains(&p))) {
                let ports = match (from, to) {
                    (Some(a), Some(b)) if a == b => format!("port {a}"),
                    (Some(a), Some(b)) => format!("ports {a} to {b}"),
                    _ => "every port".into(),
                };
                self.add(
                    0,
                    at,
                    format!(
                        "security group {} opens {ports} to everyone",
                        s(v, "GroupId")
                    ),
                );
            }
        }
        if s(&v["MetadataOptions"], "HttpTokens") == "optional" {
            self.add(
                1,
                at,
                format!(
                    "instance {} answers metadata requests without a token (IMDSv1)",
                    s(v, "InstanceId")
                ),
            );
        }
        if v["PubliclyAccessible"] == true {
            self.add(
                0,
                at,
                format!(
                    "database {} has a public address",
                    s(v, "DBInstanceIdentifier")
                ),
            );
        }
        if v["StorageEncrypted"] == false {
            self.add(2, at, "storage is not encrypted");
        }
        if v["PolicyStatus"]["IsPublic"] == true {
            self.add(0, at, "bucket policy is public");
        }
        if let Some(b) = v["PublicAccessBlockConfiguration"].as_object() {
            let off: Vec<&str> = b
                .iter()
                .filter(|(_, x)| **x == false)
                .map(|(k, _)| k.as_str())
                .collect();
            if !off.is_empty() {
                self.add(
                    1,
                    at,
                    format!("public access is not blocked: {}", off.join(", ")),
                );
            }
        }
        if s(&v["Grantee"], "URI").ends_with("/AllUsers") {
            self.add(0, at, format!("everyone is granted {}", s(v, "Permission")));
        }
    }

    fn azure(&mut self, v: &Value, at: &str) {
        let p = if v["properties"].is_object() {
            &v["properties"]
        } else {
            v
        };
        // `az` prints the settings at the top, templates below `properties`.
        if v["properties"].is_object() || v["type"].is_string() {
            if p["allowBlobPublicAccess"] == true {
                self.add(
                    1,
                    at,
                    format!("storage account {} allows public blobs", s(v, "name")),
                );
            }
            if p["supportsHttpsTrafficOnly"] == false {
                self.add(1, at, "storage account accepts traffic without TLS");
            }
            if s(p, "publicNetworkAccess") == "Enabled" && s(v, "type").contains("servers") {
                self.add(
                    1,
                    at,
                    format!("database server {} is reachable publicly", s(v, "name")),
                );
            }
        }
        let port = s(p, "destinationPortRange");
        if s(p, "access") == "Allow"
            && s(p, "direction") == "Inbound"
            && everywhere(s(p, "sourceAddressPrefix"))
            && !matches!(port, "80" | "443")
        {
            self.add(
                0,
                at,
                format!(
                    "network rule {} opens port {port} to everyone",
                    s(v, "name")
                ),
            );
        }
    }

    fn google(&mut self, v: &Value, at: &str) {
        if let (Some(role), false) = (v["role"].as_str(), list(&v["members"]).is_empty()) {
            let members = many(&v["members"]);
            if let Some(m) = members
                .iter()
                .find(|m| matches!(**m, "allUsers" | "allAuthenticatedUsers"))
            {
                self.add(0, at, format!("{m} has {role}"));
            }
            if matches!(role, "roles/owner" | "roles/editor") {
                for m in members.iter().filter(|m| m.starts_with("serviceAccount:")) {
                    self.add(1, at, format!("{m} has {role} on the whole project"));
                }
            }
        }
        if s(v, "direction") != "EGRESS" && many(&v["sourceRanges"]).iter().any(|n| everywhere(n)) {
            let ports: Vec<String> = list(&v["allowed"])
                .iter()
                .flat_map(|a| match list(&a["ports"]) {
                    [] => vec!["every port".to_string()],
                    p => p
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                })
                .filter(|p| !matches!(p.as_str(), "80" | "443"))
                .collect();
            if !ports.is_empty() {
                self.add(
                    0,
                    at,
                    format!(
                        "firewall {} opens {} to everyone",
                        s(v, "name"),
                        ports.join(", ")
                    ),
                );
            }
        }
    }

    fn kubernetes(&mut self, v: &Value, at: &str) {
        let kind = s(v, "kind");
        let name = format!("{kind} {}", s(&v["metadata"], "name"));
        if matches!(kind, "Role" | "ClusterRole") {
            for r in list(&v["rules"]) {
                let (verbs, on) = (many(&r["verbs"]), many(&r["resources"]));
                let all = |l: &[&str]| l.contains(&"*");
                if all(&verbs) && all(&on) {
                    self.add(0, at, format!("{name} allows everything"));
                } else if (on.contains(&"secrets") || all(&on))
                    && verbs
                        .iter()
                        .any(|x| matches!(*x, "*" | "get" | "list" | "watch"))
                {
                    self.add(1, at, format!("{name} can read secrets"));
                }
                let raise: Vec<&str> = verbs
                    .iter()
                    .copied()
                    .filter(|x| matches!(*x, "escalate" | "bind" | "impersonate"))
                    .collect();
                if !raise.is_empty() {
                    self.add(0, at, format!("{name} can {}", raise.join(", ")));
                }
                if on.contains(&"pods/exec") && verbs.iter().any(|x| matches!(*x, "*" | "create")) {
                    self.add(1, at, format!("{name} can run commands in pods"));
                }
            }
        }
        if matches!(kind, "RoleBinding" | "ClusterRoleBinding") {
            let role = s(&v["roleRef"], "name");
            for x in list(&v["subjects"]) {
                let who = s(x, "name");
                if matches!(who, "system:anonymous" | "system:unauthenticated")
                    && !matches!(role, "system:public-info-viewer" | "system:discovery")
                {
                    self.add(
                        0,
                        at,
                        format!("{name} gives {role} to requests without a login"),
                    );
                } else if role == "cluster-admin" && who != "system:masters" {
                    self.add(1, at, format!("{name} makes {who} cluster-admin"));
                }
            }
        }
        // A pod, wherever a workload keeps its template.
        if v["containers"].is_array() {
            for k in ["hostNetwork", "hostPID", "hostIPC"] {
                if v[k] == true {
                    self.add(1, at, format!("pod shares the node: {k}"));
                }
            }
            for x in list(&v["volumes"]) {
                let path = s(&x["hostPath"], "path");
                if !path.is_empty() {
                    let rank =
                        u8::from(!(path == "/" || path.ends_with(".sock") || path == "/etc"));
                    self.add(rank, at, format!("pod mounts {path} of the node"));
                }
            }
            for x in list(&v["containers"])
                .iter()
                .chain(list(&v["initContainers"]))
            {
                let (who, sec) = (s(x, "name"), &x["securityContext"]);
                if sec["privileged"] == true {
                    self.add(0, at, format!("container {who} is privileged"));
                }
                let more: Vec<&str> = many(&sec["capabilities"]["add"])
                    .into_iter()
                    .filter(|c| {
                        matches!(
                            *c,
                            "ALL" | "SYS_ADMIN" | "NET_ADMIN" | "SYS_PTRACE" | "SYS_MODULE"
                        )
                    })
                    .collect();
                if !more.is_empty() {
                    self.add(1, at, format!("container {who} adds {}", more.join(", ")));
                }
                let root =
                    |c: &Value| c["runAsNonRoot"] == true || c["runAsUser"].as_i64() > Some(0);
                if !root(sec) && !root(&v["securityContext"]) {
                    self.add(2, at, format!("container {who} may run as root"));
                }
            }
        }
        // Compose files.
        if let Some(all) = v["services"].as_object() {
            for (who, x) in all {
                if x["privileged"] == true {
                    self.add(0, at, format!("service {who} is privileged"));
                }
                if many(&x["volumes"])
                    .iter()
                    .any(|m| m.contains("docker.sock"))
                {
                    self.add(0, at, format!("service {who} controls Docker on its host"));
                }
            }
        }
    }
}

/// Settings of Terraform and other text, by line.
/// File endings, rank, pattern, and what it means.
type Line = (&'static [&'static str], u8, Regex, &'static str);

static LINES: LazyLock<Vec<Line>> = LazyLock::new(|| {
    let tf: &'static [&'static str] = &["tf", "tfvars", "hcl", "bicep"];
    let ci: &'static [&'static str] = &["yml", "yaml"];
    vec![
        (
            tf,
            0,
            re(r#"(?i)\bacl\s*=\s*"public-read"#),
            "a bucket is public",
        ),
        (
            tf,
            1,
            re(r#"(?i)cidr_(?:blocks|ipv4)\s*=\s*\[?\s*"0\.0\.0\.0/0""#),
            "a rule for every address; see the ports and direction next to it",
        ),
        (
            tf,
            0,
            re(r#"(?i)\bactions?"?\s*[=:]\s*\[?\s*"\*""#),
            "a policy allows every action",
        ),
        (
            tf,
            0,
            re(r"(?i)publicly_accessible\s*=\s*true"),
            "a database has a public address",
        ),
        (
            tf,
            1,
            re(r#"(?i)http_tokens\s*=\s*"optional""#),
            "metadata requests need no token (IMDSv1)",
        ),
        (
            tf,
            1,
            re(r"(?i)(?:block_public_(?:acls|policy)|restrict_public_buckets)\s*=\s*false"),
            "public access to a bucket is not blocked",
        ),
        (
            tf,
            2,
            re(r"(?i)\b(?:storage_)?encrypted\s*=\s*false"),
            "storage is not encrypted",
        ),
        (
            tf,
            0,
            re(r#""(?:allUsers|allAuthenticatedUsers)""#),
            "everyone has a role",
        ),
        (
            ci,
            0,
            re(
                r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|head_commit)\.(?:title|body|message|head\.ref)|head_ref)",
            ),
            "a workflow puts text that outsiders write into a command",
        ),
        (
            ci,
            1,
            re(r"\bpull_request_target\b"),
            "a workflow runs with secrets on outside pull requests; see what it checks out",
        ),
    ]
});

fn documents(ending: &str, text: &str) -> Vec<Value> {
    match ending {
        "json" => serde_json::from_str(text).into_iter().collect(),
        // Templates with `{{` are not YAML yet.
        "yaml" | "yml" if !text.contains("{{ ") || text.contains("${{") => {
            serde_yaml_ng::Deserializer::from_str(text)
                .take(500)
                .map_while(|d| Value::deserialize(d).ok())
                .collect()
        }
        _ => Vec::new(),
    }
}

pub fn read(c: &mut Content, name: &str, text: &str) {
    let ending = ending(name);
    let mut r = Reader { found: Vec::new() };
    let docs = documents(ending, text);
    for (k, d) in docs.iter().enumerate() {
        let at = if docs.len() > 1 {
            format!("[document {}]", k + 1)
        } else {
            String::new()
        };
        r.walk(d, &at, 0);
    }
    for f in r.found {
        c.note(
            f.rank,
            "cloud-config",
            format!("{name} at {}", place(&f.at)),
            f.text,
        );
    }
    let file = name.rsplit('/').next().unwrap_or(name);
    if file.starts_with("Dockerfile") && !text.lines().any(|l| l.trim_start().starts_with("USER "))
    {
        c.note(
            2,
            "cloud-config",
            name.into(),
            "the image runs as root".into(),
        );
    }
    let mut marked = 0;
    for (k, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if marked >= PER_FILE || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if let Some((_, rank, _, what)) = LINES
            .iter()
            .find(|(files, _, re, _)| files.contains(&ending) && re.is_match(line))
        {
            c.note(
                *rank,
                "cloud-config",
                format!("{name}:{}", k + 1),
                format!("{what}: {}", clip(t, 160)),
            );
            marked += 1;
        }
    }
}

fn place(at: &str) -> &str {
    match at.trim_start_matches('.') {
        "" => "the top",
        x => x,
    }
}
