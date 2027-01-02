use std::path::PathBuf;
use std::process::Command;

use david_source::{Ask, Base, Index, Limits, changes, flows};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("david-source-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn put(&self, name: &str, text: &str) {
        let p = self.0.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
        let o = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "x",
        ]);
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const OLD: &str = "const express = require('express');\nconst app = express();\napp.get('/a', requireAuth, show);\napp.get('/gone', requireAuth, show);\nfunction show(req, res) {\n  checkPermission(req.user);\n  return load(req.query.id);\n}\nfunction load(id) {\n  return 1;\n}\n";
const NEW: &str = "const express = require('express');\nconst app = express();\napp.get('/a', show);\napp.post('/new', show);\nfunction show(req, res) {\n  return load(req.query.id);\n}\nfunction load(id) {\n  return db.query('select ' + id);\n}\n";

fn check(new: &Index, old: &Index) {
    let c = changes(old, new);
    assert_eq!(c.files, ["changed app/app.js"]);
    assert!(
        c.routes_new.iter().any(|r| r.starts_with("POST /new")),
        "{c:#?}"
    );
    assert!(c.routes_gone.iter().any(|r| r.starts_with("GET /gone")));
    assert!(
        c.guards_lost
            .iter()
            .any(|g| g.contains("GET /a") && g.contains("lost requireAuth")),
        "{c:#?}"
    );
    assert!(
        c.checks_lost
            .iter()
            .any(|g| g.starts_with("checkPermission in show"))
    );
    assert!(c.routes_touched.iter().any(|r| r.starts_with("GET /a")));
    assert_eq!(c.risky_new.len(), 1);
}

#[test]
fn a_change_is_read_from_a_commit_a_folder_and_a_patch() {
    let (d, e) = (Dir::new("git"), Dir::new("old"));
    d.git(&["init", "-q"]);
    d.put("app/app.js", OLD);
    d.put("app/same.py", "def same():\n    return 1\n");
    d.commit();
    let first = d.git(&["rev-parse", "HEAD"]).trim().to_string();
    d.put("app/app.js", NEW);
    d.commit();
    let patch = d.git(&["diff", &first, "HEAD"]);
    e.put("app/app.js", OLD);
    e.put("app/same.py", "def same():\n    return 1\n");
    e.put("change.diff", &patch);
    let l = Limits::default();
    let x = Index::read(&d.0, l).unwrap();
    for base in [
        first.as_str(),
        e.0.to_str().unwrap(),
        e.0.join("change.diff").to_str().unwrap(),
    ] {
        let (old, name) = x.read_base(&d.0, &Base::parse(base), l).unwrap();
        assert!(!name.is_empty());
        check(&x, &old);
    }
    // A folder below the repository compares with itself.
    let sub = d.0.join("app");
    let y = Index::read(&sub, l).unwrap();
    let (old, _) = y.read_base(&sub, &Base::parse(&first), l).unwrap();
    assert_eq!(changes(&old, &y).files, ["changed app.js"]);
    for bad in ["no-such-commit", "--output=/tmp/x", "a b"] {
        assert!(x.read_base(&d.0, &Base::parse(bad), l).is_err());
    }
    // One that was made for other code is refused.
    e.put("other.diff", &patch.replace("load(id)", "load(other)"));
    assert!(
        x.read_base(&d.0, &Base::Patch(e.0.join("other.diff")), l)
            .is_err()
    );
}

#[test]
fn links_and_libraries_are_left_out() {
    let (d, secret) = (Dir::new("links"), Dir::new("secret"));
    secret.put("s.py", "def secret():\n    pass\n");
    d.put("a.py", "def a():\n    pass\n");
    d.put("node_modules/x/i.js", "function lib() {}\n");
    d.put(".venv/x.py", "def venv():\n    pass\n");
    d.put("big.py", &"x = 1\n".repeat(200_000));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&secret.0, d.0.join("out")).unwrap();
        std::os::unix::fs::symlink(secret.0.join("s.py"), d.0.join("s.py")).unwrap();
    }
    let x = Index::read(&d.0, Limits::default()).unwrap();
    assert_eq!(
        x.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
        ["a.py"]
    );
    assert!(x.notes[0].contains("larger than"));
}

#[test]
fn strange_source_does_no_harm() {
    let deep = format!("x = {}1{}\n", "(".repeat(20_000), ")".repeat(20_000));
    let nested = format!("{}x(){}", "if (a) { ".repeat(5_000), "}".repeat(5_000));
    let calls = format!("f{}", "(f".repeat(3_000));
    let circle = "function a(x){ return b(x); }\nfunction b(x){ return a(x); }\na(req.query.q);\nclass A extends B {}\nclass B extends A {}\nnew A().go();\n";
    let chain = format!("$q{};", "->a(1)".repeat(4_000));
    let x = Index::of(&[
        ("a.py", &deep),
        ("b.js", &nested),
        ("c.js", &calls),
        ("d.js", circle),
        ("e.php", &format!("<?php {chain}")),
        ("f.go", "\u{0}\u{fffd}func ("),
        ("g.ts", "𝒳 = `é${`"),
        (
            "routes.js",
            "const a = express.Router(); const b = express.Router(); a.use('/x', b); b.use('/y', a); a.get('/z', (req, res) => 1);",
        ),
    ]);
    assert!(
        x.notes
            .iter()
            .any(|n| n.contains("not understood completely"))
    );
    flows(&x, &Ask::default()).unwrap();
    david_source::matrix(&x, "");
    changes(&x, &x);
}

#[test]
fn own_patterns() {
    let x = Index::of(&[(
        "app/a.py",
        "def go(q):\n    v = read_it()\n    w = wash(v)\n    run_it(w)\n    run_it(v)\n",
    )]);
    let ask = |s: &str, k: &str, c: &str| {
        let v = |s: &str| {
            if s.is_empty() {
                vec![]
            } else {
                vec![s.to_string()]
            }
        };
        flows(
            &x,
            &Ask {
                sources: v(s),
                sinks: v(k),
                sanitizers: v(c),
                ..Default::default()
            },
        )
    };
    let f = ask("read_it", "re:^run_", "wash").unwrap();
    assert_eq!(f.flows.len(), 2);
    assert_eq!(
        (f.flows[0].at.as_str(), f.flows[1].blocked.as_deref()),
        ("app/a.py:5", Some("wash"))
    );
    assert_eq!(ask("app/a.py:2", "app/a.py:5", "").unwrap().flows.len(), 1);
    assert_eq!(ask("nothing", "run_it", "").unwrap().unmatched, ["nothing"]);
    assert!(ask("re:(", "run_it", "").is_err());
    assert!(ask("no.py:3", "run_it", "").is_err());
}
