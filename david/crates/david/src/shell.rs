//! A program that keeps running between a worker's turns, with a terminal.
//!
//! It is one long job in Judah's sandbox, so scope, write policy and recording
//! apply to it as to any command. A small supervisor holds the terminal;
//! further jobs in the same workspace pass input in and read what came out.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use david_core::NodeId;
use serde::Deserialize;
use tokio::task::JoinHandle;

use crate::run::{Run, WritePolicy};
use crate::sandbox::{Job, RelayResult, Work};
use crate::tools::{ShellOpenInput, ShellSendInput};

const INPUT_MAX: usize = 3_000;
/// The sandbox ends a job after ten minutes.
const MINUTES_MAX: f64 = 9.5;

const SUPERVISOR: &str = r#"
import fcntl,os,pty,select,signal,struct,sys,termios,time
d,cmd,life=sys.argv[1],sys.argv[2],float(sys.argv[3])
os.makedirs(d,0o700)
end=time.monotonic()+life
pid,tty=pty.fork()
if pid==0:
    os.execv("/bin/sh",["sh","-c",cmd])
fcntl.ioctl(tty,termios.TIOCSWINSZ,struct.pack("HHHH",50,200,0,0))
os.mkfifo(d+"/in",0o600)
inp=os.open(d+"/in",os.O_RDWR|os.O_NONBLOCK)
out=os.open(d+"/out",os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
why="the program ended"
while True:
    if os.path.exists(d+"/stop"):
        why="closed"
        break
    if time.monotonic()>end:
        why="its time was up"
        break
    ready=select.select([tty,inp],[],[],0.2)[0]
    try:
        if inp in ready:
            os.write(tty,os.read(inp,4096))
        if tty in ready:
            b=os.read(tty,65536)
            if not b:
                break
            try:
                os.write(out,b)
            except OSError:
                why="it wrote too much"
                break
    except OSError:
        break
for s in (signal.SIGHUP,signal.SIGKILL):
    try:
        os.killpg(pid,s)
    except OSError:
        pass
    time.sleep(0.2)
open(d+"/end","w").write(why)
"#;

const CLIENT: &str = r#"
import base64,json,os,sys,time
d,data,off,wait,stop=sys.argv[1],base64.b64decode(sys.argv[2]),int(sys.argv[3]),float(sys.argv[4]),sys.argv[5]
t=time.monotonic()
while not os.path.exists(d+"/out") and time.monotonic()-t<8:
    time.sleep(0.05)
if stop=="1":
    open(d+"/stop","w").close()
lost=False
if data:
    try:
        f=os.open(d+"/in",os.O_WRONLY|os.O_NONBLOCK)
        lost=os.write(f,data)!=len(data)
    except OSError:
        lost=True
t=changed=time.monotonic()
size=off
while True:
    ended=os.path.exists(d+"/end")
    try:
        n=os.path.getsize(d+"/out")
    except OSError:
        n=off
    now=time.monotonic()
    if n!=size:
        size,changed=n,now
    if ended or now-t>=wait or (size>off and now-changed>=1):
        break
    time.sleep(0.05)
b=b""
if size>off:
    with open(d+"/out","rb") as f:
        f.seek(off)
        b=f.read(12000)
why=open(d+"/end").read() if ended else ""
print(json.dumps({"out":base64.b64encode(b).decode(),"left":size-off-len(b),"ended":why,"lost":lost}))
"#;

pub struct Shell {
    dir: String,
    /// How much of the output the worker has seen.
    seen: u64,
    allow_writes: bool,
    job: JoinHandle<Result<RelayResult, String>>,
    _place: tokio::sync::OwnedSemaphorePermit,
}

#[derive(Deserialize)]
struct Said {
    out: String,
    left: u64,
    ended: String,
    lost: bool,
}

/// One word of a shell command, whatever is in it.
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn workspace(run: &Run, intent: NodeId) -> String {
    format!("dv-{}-{intent}", run.sandbox_nonce)
}

async fn talk(
    run: &Run,
    intent: NodeId,
    shell: &mut Shell,
    input: &[u8],
    wait: f64,
    stop: bool,
) -> Result<Said, String> {
    let sandbox = run.sandbox.as_ref().ok_or("there is no sandbox")?;
    let command = format!(
        "exec python3 -I -c {} {} {} {} {wait} {}",
        quote(CLIENT),
        shell.dir,
        quote(&STANDARD.encode(input)),
        shell.seen,
        u8::from(stop)
    );
    let rules = run.scope.sandbox_rules();
    let res = sandbox
        .run(&Job {
            work: Work::Command(&command),
            rules: &rules,
            allow_writes: false,
            timeout_secs: wait + 15.0,
            workspace: &workspace(run, intent),
        })
        .await?;
    let said: Said = serde_json::from_str(res.stdout.trim()).map_err(|_| {
        format!(
            "the shell did not answer: {}{}",
            res.error.unwrap_or_default(),
            res.stderr.chars().take(300).collect::<String>()
        )
    })?;
    Ok(said)
}

fn show(run: &Run, shell: &mut Shell, said: &Said) -> String {
    let bytes = STANDARD.decode(&said.out).unwrap_or_default();
    shell.seen += bytes.len() as u64;
    let text = plain(&String::from_utf8_lossy(&bytes));
    let mut s = if text.trim().is_empty() {
        "no new output".to_string()
    } else {
        run.boundary.wrap("shell", &text)
    };
    if said.left > 0 {
        s.push_str(&format!(
            "\n{} more bytes wait; call shell_send without input to read on",
            said.left
        ));
    }
    if said.lost {
        s.push_str("\nthe input did not arrive");
    }
    if !said.ended.is_empty() {
        s.push_str(&format!("\nthe shell is over: {}", said.ended));
    }
    s
}

/// Terminal output without the codes that colour it and move the cursor.
fn plain(s: &str) -> String {
    use std::sync::LazyLock;
    static CODES: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_=>])")
            .expect("valid pattern")
    });
    CODES
        .replace_all(s, "")
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

fn check(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Ok(());
    }
    let v = crate::sandbox::command_violations(text);
    if v.is_empty() {
        Ok(())
    } else {
        Err(format!("refused: {}", v.join("; ")))
    }
}

/// The host the intent is about, for its write lock and pacing.
fn host(run: &Run, intent: NodeId) -> String {
    let g = run.graph.lock().expect("graph poisoned");
    g.node(intent)
        .and_then(|n| n.asset.clone())
        .unwrap_or_else(|| run.target.clone())
}

/// The `shell_open` tool.
pub async fn open(run: &Arc<Run>, intent: NodeId, i: ShellOpenInput) -> Result<String, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the sandbox is not configured for this run")?;
    let command = i
        .command
        .filter(|c| !c.trim().is_empty())
        .unwrap_or_else(|| "exec bash --noprofile --norc -i".into());
    if command.len() > INPUT_MAX {
        return Err(format!("the command is over {INPUT_MAX} bytes"));
    }
    check(&command)?;
    if run.shells.lock().await.contains_key(&intent) {
        return Err("you have a shell open: use it, or close it first".into());
    }
    let allow_writes = match run.approver.policy() {
        WritePolicy::Deny => false,
        WritePolicy::Allow => true,
        WritePolicy::Ask => run
            .approver
            .approve(format!(
                "worker n{intent} opens a shell that may change state; you are asked again for \
                 each input. It starts with: {command}"
            ))
            .await
            .is_ok(),
    };
    let host = host(run, intent);
    if allow_writes {
        crate::worker::acquire_mutation_lease(run, intent, &host).await?;
    }
    run.net.governor().wait_until_clear(&host).await?;
    let place = sandbox.shell_place().ok_or(
        "as many shells are open as the sandbox allows; use run_command, or try again later",
    )?;
    let life = i.minutes.unwrap_or(5.0).clamp(0.5, MINUTES_MAX) * 60.0;
    let dir = format!(".shell-{:08x}", rand::random::<u32>());
    let job = {
        let (sandbox, rules) = (sandbox.clone(), run.scope.sandbox_rules());
        let workspace = workspace(run, intent);
        let command = format!(
            "exec python3 -I -c {} {dir} {} {life}",
            quote(SUPERVISOR),
            quote(&command)
        );
        tokio::spawn(async move {
            sandbox
                .run(&Job {
                    work: Work::Session(&command),
                    rules: &rules,
                    allow_writes,
                    timeout_secs: life + 15.0,
                    workspace: &workspace,
                })
                .await
        })
    };
    let mut shell = Shell {
        dir,
        seen: 0,
        allow_writes,
        job,
        _place: place,
    };
    let first = talk(run, intent, &mut shell, b"", 4.0, false).await;
    let text = match first {
        Ok(said) => show(run, &mut shell, &said),
        Err(e) => {
            shell.job.abort();
            return Err(e);
        }
    };
    run.shells.lock().await.insert(intent, shell);
    Ok(format!(
        "shell open for {:.0} s{}. Its requests get ids you can cite when you call shell_close.\n{text}",
        life,
        if allow_writes {
            ""
        } else {
            ", read-only: only GET and HEAD get out, and no raw TCP"
        }
    ))
}

/// The `shell_send` tool.
pub async fn send(run: &Arc<Run>, intent: NodeId, i: ShellSendInput) -> Result<String, String> {
    let mut input = i.input.unwrap_or_default();
    if input.len() > INPUT_MAX {
        return Err(format!("the input is over {INPUT_MAX} bytes"));
    }
    check(&input)?;
    let Some(writes) = run.shells.lock().await.get(&intent).map(|s| s.allow_writes) else {
        return Err("you have no shell open".into());
    };
    if !input.is_empty() {
        if writes {
            if run.approver.policy() == WritePolicy::Ask {
                run.approver
                    .approve(format!("worker n{intent} types into its shell: {input}"))
                    .await?;
            }
            crate::worker::acquire_mutation_lease(run, intent, &host(run, intent)).await?;
        }
        run.net
            .governor()
            .wait_until_clear(&host(run, intent))
            .await?;
        if !i.raw.unwrap_or(false) && !input.ends_with('\n') {
            input.push('\n');
        }
    }
    let wait = i.wait_sec.unwrap_or(10.0).clamp(1.0, 60.0);
    // Taken out meanwhile, so that no lock is held while it runs.
    let mut shell = run
        .shells
        .lock()
        .await
        .remove(&intent)
        .ok_or("you have no shell open")?;
    let said = talk(run, intent, &mut shell, input.as_bytes(), wait, false).await;
    let text = said.map(|s| show(run, &mut shell, &s));
    run.shells.lock().await.insert(intent, shell);
    text
}

/// Ends a worker's shell, if it has one. Returns its last output and what it
/// sent.
pub async fn close(run: &Arc<Run>, intent: NodeId) -> Option<String> {
    let mut shell = run.shells.lock().await.remove(&intent)?;
    let mut text = match talk(run, intent, &mut shell, b"", 5.0, true).await {
        Ok(said) => show(run, &mut shell, &said),
        Err(e) => e,
    };
    match tokio::time::timeout(Duration::from_secs(20), &mut shell.job).await {
        Ok(Ok(Ok(res))) => {
            text.push('\n');
            text.push_str(&crate::worker::record_sandbox_traffic(run, intent, &res));
        }
        Ok(Ok(Err(e))) => text.push_str(&format!("\n{e}")),
        _ => {
            shell.job.abort();
            text.push_str("\nthe sandbox did not say what the shell sent");
        }
    }
    Some(text)
}

/// Ends what workers left open when the run ends.
pub async fn close_all(run: &Arc<Run>) {
    let open: Vec<NodeId> = run.shells.lock().await.keys().copied().collect();
    for intent in open {
        close(run, intent).await;
    }
}
