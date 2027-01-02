//! A client for MCP servers the operator configured.
//!
//! These servers are programs of the operator's. What they do is outside
//! David's scope check and its traffic record, so only the tools that the
//! operator names are used, and what they answer is no evidence.

use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::run::{Run, WritePolicy};

const VERSION: &str = "2025-06-18";
const MESSAGE_MAX: u64 = 4 * 1024 * 1024;
const RESULT_MAX: usize = 12_000;
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub name: String,
    /// Program and arguments of a server that talks over its input and output.
    #[serde(default)]
    pub command: Vec<String>,
    /// Environment variables the program gets, besides PATH and HOME.
    #[serde(default)]
    pub env: Vec<String>,
    /// Address of a server that is reached over HTTP.
    #[serde(default)]
    pub url: Option<String>,
    /// Values may be env:NAME.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Tools the workers may use; nothing else of the server is offered.
    pub tools: Vec<String>,
    /// Which of them change nothing. The others follow the write policy.
    #[serde(default)]
    pub read_only: Vec<String>,
}

pub struct Tool {
    /// The name workers use.
    pub name: String,
    remote: String,
    pub description: String,
    pub schema: Value,
    read_only: bool,
}

pub struct Server {
    pub tools: Vec<Tool>,
    link: tokio::sync::Mutex<Link>,
}

struct Link {
    next: u64,
    way: Way,
}

enum Way {
    Program {
        _child: tokio::process::Child,
        stdin: tokio::process::ChildStdin,
        lines: mpsc::Receiver<Value>,
    },
    Http {
        http: reqwest::Client,
        url: String,
        headers: Vec<(String, String)>,
        session: Option<String>,
        ready: bool,
    },
}

impl Link {
    fn new(c: &ServerConfig) -> Result<Self> {
        let way = match (&c.command[..], &c.url) {
            ([program, args @ ..], None) => {
                let mut cmd = tokio::process::Command::new(program);
                // Without David's own environment, which holds its keys.
                cmd.args(args).env_clear();
                for name in ["PATH", "HOME"]
                    .into_iter()
                    .chain(c.env.iter().map(|s| &**s))
                {
                    match std::env::var(name) {
                        Ok(v) => {
                            cmd.env(name, v);
                        }
                        Err(_) if name == "HOME" => {}
                        Err(_) => bail!("{name} is not set"),
                    }
                }
                let mut child = cmd
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .with_context(|| format!("starting {program}"))?;
                let stdin = child.stdin.take().expect("piped");
                let mut out = BufReader::new(child.stdout.take().expect("piped"));
                let (tx, lines) = mpsc::channel(64);
                tokio::spawn(async move {
                    loop {
                        let mut line = Vec::new();
                        let got = (&mut out)
                            .take(MESSAGE_MAX)
                            .read_until(b'\n', &mut line)
                            .await;
                        if !matches!(got, Ok(n) if n > 0) || !line.ends_with(b"\n") {
                            return;
                        }
                        // Anything else is a log line in the wrong place.
                        if let Ok(v) = serde_json::from_slice(&line)
                            && tx.send(v).await.is_err()
                        {
                            return;
                        }
                    }
                });
                Way::Program {
                    _child: child,
                    stdin,
                    lines,
                }
            }
            ([], Some(url)) => {
                let u = url::Url::parse(url).context("the address is not valid")?;
                if !matches!(u.scheme(), "http" | "https") {
                    bail!("the address must be http or https");
                }
                Way::Http {
                    http: reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .build()?,
                    url: url.clone(),
                    headers: c
                        .headers
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), crate::extend::secret(v)?)))
                        .collect::<Result<_>>()?,
                    session: None,
                    ready: false,
                }
            }
            _ => bail!("give either command or url"),
        };
        Ok(Self { next: 0, way })
    }

    async fn send(&mut self, message: &Value, id: Option<u64>) -> Result<Value, String> {
        match &mut self.way {
            Way::Program { stdin, lines, .. } => {
                let mut line = message.to_string();
                line.push('\n');
                let gone = |_| "the MCP server has stopped".to_string();
                stdin.write_all(line.as_bytes()).await.map_err(gone)?;
                stdin.flush().await.map_err(gone)?;
                let Some(id) = id else {
                    return Ok(Value::Null);
                };
                loop {
                    let v = lines.recv().await.ok_or("the MCP server has stopped")?;
                    if v["method"].is_string() {
                        // A request of the server's own needs some answer.
                        if !v["id"].is_null() {
                            let mut line = own_request(&v).to_string();
                            line.push('\n');
                            stdin.write_all(line.as_bytes()).await.map_err(gone)?;
                        }
                    } else if v["id"] == id {
                        return Ok(v);
                    }
                }
            }
            Way::Http {
                http,
                url,
                headers,
                session,
                ready,
            } => {
                let mut r = http
                    .post(&*url)
                    .header("accept", "application/json, text/event-stream")
                    .json(message);
                for (k, v) in headers.iter() {
                    r = r.header(k, v);
                }
                if let Some(s) = &*session {
                    r = r.header("mcp-session-id", s);
                }
                if *ready {
                    r = r.header("mcp-protocol-version", VERSION);
                }
                let lost = |e: reqwest::Error| format!("the MCP server: {}", e.without_url());
                let mut resp = r.send().await.map_err(lost)?;
                if !resp.status().is_success() {
                    return Err(format!("the MCP server answered {}", resp.status()));
                }
                let header = |n: &str| {
                    let v = resp.headers().get(n)?.to_str().ok()?;
                    Some(v.to_string())
                };
                if let Some(s) = header("mcp-session-id") {
                    *session = Some(s);
                }
                *ready = true;
                let events = header("content-type").is_some_and(|t| t.contains("event-stream"));
                let Some(id) = id else {
                    return Ok(Value::Null);
                };
                let mut buf = Vec::new();
                while let Some(c) = resp.chunk().await.map_err(lost)? {
                    if (buf.len() + c.len()) as u64 > MESSAGE_MAX {
                        return Err("the MCP server's answer is too large".into());
                    }
                    buf.extend_from_slice(&c);
                    // The stream may stay open after the answer.
                    if events
                        && let Some(v) = event_data(&buf)
                            .into_iter()
                            .find(|v| v["id"] == id && v["method"].is_null())
                    {
                        return Ok(v);
                    }
                }
                if events {
                    return Err("the MCP server sent no answer".into());
                }
                serde_json::from_slice(&buf)
                    .map_err(|_| "the MCP server's answer is not JSON".into())
            }
        }
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.next += 1;
        let id = self.next;
        let m = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let v = tokio::time::timeout(TIMEOUT, self.send(&m, Some(id)))
            .await
            .map_err(|_| "the MCP server took too long".to_string())??;
        if v["error"].is_object() {
            return Err(format!(
                "the MCP server refused: {}",
                v["error"]["message"].as_str().unwrap_or("no reason given")
            ));
        }
        Ok(v["result"].clone())
    }
}

fn own_request(v: &Value) -> Value {
    if v["method"] == "ping" {
        json!({"jsonrpc": "2.0", "id": v["id"], "result": {}})
    } else {
        json!({"jsonrpc": "2.0", "id": v["id"],
            "error": {"code": -32601, "message": "not supported"}})
    }
}

/// The complete messages in an event stream so far.
fn event_data(buf: &[u8]) -> Vec<Value> {
    let text = String::from_utf8_lossy(buf).replace("\r\n", "\n");
    let Some(end) = text.rfind("\n\n") else {
        return Vec::new();
    };
    text[..end]
        .split("\n\n")
        .filter_map(|e| {
            let data: Vec<&str> = e
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(str::trim_start)
                .collect();
            serde_json::from_str(&data.join("\n")).ok()
        })
        .collect()
}

impl Server {
    pub async fn connect(c: &ServerConfig) -> Result<Self> {
        let problem = |e: String| anyhow::anyhow!("MCP server {}: {e}", c.name);
        if let Some(t) = c.read_only.iter().find(|t| !c.tools.contains(t)) {
            bail!(
                "MCP server {}: {t} is in read_only and not in tools",
                c.name
            );
        }
        let mut link = Link::new(c).with_context(|| format!("MCP server {}", c.name))?;
        let hello = json!({"protocolVersion": VERSION, "capabilities": {},
            "clientInfo": {"name": "david", "version": env!("CARGO_PKG_VERSION")}});
        link.request("initialize", hello).await.map_err(problem)?;
        let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        link.send(&ready, None).await.map_err(problem)?;
        let mut offered: HashMap<String, Value> = HashMap::new();
        let mut cursor = Value::Null;
        for _ in 0..20 {
            let params = if cursor.is_null() {
                json!({})
            } else {
                json!({"cursor": cursor})
            };
            let page = link.request("tools/list", params).await.map_err(problem)?;
            for t in page["tools"].as_array().into_iter().flatten() {
                if let Some(n) = t["name"].as_str() {
                    offered.insert(n.to_string(), t.clone());
                }
            }
            cursor = page["nextCursor"].clone();
            if cursor.is_null() {
                break;
            }
        }
        let mut tools = Vec::new();
        for t in &c.tools {
            let Some(o) = offered.get(t) else {
                let mut have: Vec<&str> = offered.keys().map(String::as_str).collect();
                have.sort();
                bail!(
                    "MCP server {} has no tool {t}; it has {}",
                    c.name,
                    have.join(", ")
                );
            };
            let mut schema = o["inputSchema"].clone();
            if schema["type"] != "object" {
                schema = json!({"type": "object"});
            }
            tools.push(Tool {
                name: crate::extend::tool_name(&format!("mcp_{}_{t}", c.name))?,
                remote: t.clone(),
                description: o["description"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(1_000)
                    .collect(),
                schema,
                read_only: c.read_only.contains(t),
            });
        }
        Ok(Self {
            tools,
            link: tokio::sync::Mutex::new(link),
        })
    }

    pub async fn call(&self, run: &Run, tool: &Tool, input: &Value) -> Result<String, String> {
        if let Some(host) = outside(run, input) {
            return Err(format!(
                "{host} is outside the scope, so {} does not get it",
                tool.name
            ));
        }
        if !tool.read_only {
            match run.approver.policy() {
                WritePolicy::Allow => {}
                _ => {
                    run.approver
                        .approve(format!("{} with {input}", tool.name))
                        .await?
                }
            }
        }
        let got = self
            .link
            .lock()
            .await
            .request(
                "tools/call",
                json!({"name": tool.remote, "arguments": input}),
            )
            .await?;
        let mut text = got["content"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| match c["text"].as_str() {
                Some(t) => t.to_string(),
                None => format!("[{} left out]", c["type"].as_str().unwrap_or("content")),
            })
            .collect::<Vec<_>>()
            .join("\n");
        if text.is_empty() && !got["structuredContent"].is_null() {
            text = got["structuredContent"].to_string();
        }
        let total = text.chars().count();
        if total > RESULT_MAX {
            text = text.chars().take(RESULT_MAX).collect();
            text.push_str(&format!("\n[{} more characters cut]", total - RESULT_MAX));
        }
        let text = run.boundary.wrap(&tool.name, &text);
        if got["isError"] == true {
            return Err(text);
        }
        Ok(text)
    }
}

/// A host in the input's URLs that the run may not touch.
fn outside(run: &Run, v: &Value) -> Option<String> {
    static URL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?i)\b(?:https?|wss?|ftp)://[^\s"'<>`]+"#).expect("valid pattern")
    });
    match v {
        Value::String(s) => URL.find_iter(s).find_map(|m| {
            let host = url::Url::parse(m.as_str()).ok()?.host_str()?.to_string();
            (!run.scope.allows(&host)).then_some(host)
        }),
        Value::Array(a) => a.iter().find_map(|x| outside(run, x)),
        Value::Object(o) => o.values().find_map(|x| outside(run, x)),
        _ => None,
    }
}
