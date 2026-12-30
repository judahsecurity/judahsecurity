use std::io::Write as _;

use super::*;

fn load(files: &[(&str, &[u8])]) -> Material {
    let dir = std::env::temp_dir().join(format!("david-material-{:016x}", rand::random::<u64>()));
    let root = dir.join("shop");
    for (name, data) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }
    let m = Material::load(&[root], None).unwrap().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    m
}

fn zipped(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

/// Depth, name and attributes of an element.
type Element<'a> = (usize, &'a str, &'a [(&'a str, &'a str)]);

/// Writes Android's binary XML from text, for the tests.
fn axml(nodes: &[Element]) -> Vec<u8> {
    let mut strings: Vec<String> = Vec::new();
    let mut id = |s: &str| {
        strings.iter().position(|x| x == s).unwrap_or_else(|| {
            strings.push(s.into());
            strings.len() - 1
        }) as u32
    };
    let mut body = Vec::new();
    let mut open: Vec<u32> = Vec::new();
    let none = u32::MAX.to_le_bytes();
    let end = |body: &mut Vec<u8>, name: u32| {
        body.extend([3, 1, 16, 0]);
        body.extend(24u32.to_le_bytes());
        body.extend([0; 8]);
        body.extend(none);
        body.extend(name.to_le_bytes());
    };
    for (depth, name, attributes) in nodes {
        while open.len() > *depth {
            end(&mut body, open.pop().unwrap());
        }
        let n = id(name);
        open.push(n);
        body.extend([2, 1, 16, 0]);
        body.extend((36 + 20 * attributes.len() as u32).to_le_bytes());
        body.extend([0; 8]);
        body.extend(none);
        body.extend(n.to_le_bytes());
        for x in [20u16, 20, attributes.len() as u16, 0, 0, 0] {
            body.extend(x.to_le_bytes());
        }
        for (k, v) in *attributes {
            let (k, v) = (id(k), id(v));
            body.extend(none);
            body.extend(k.to_le_bytes());
            body.extend(v.to_le_bytes());
            body.extend([8, 0, 0, 3]);
            body.extend(v.to_le_bytes());
        }
    }
    while let Some(n) = open.pop() {
        end(&mut body, n);
    }
    let (mut offsets, mut text) = (Vec::new(), Vec::new());
    for s in &strings {
        offsets.extend((text.len() as u32).to_le_bytes());
        text.extend((s.encode_utf16().count() as u16).to_le_bytes());
        text.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        text.extend([0, 0]);
    }
    text.resize(text.len().next_multiple_of(4), 0);
    let mut pool = vec![1, 0, 28, 0];
    pool.extend((28 + offsets.len() as u32 + text.len() as u32).to_le_bytes());
    for x in [strings.len() as u32, 0, 0, 28 + offsets.len() as u32, 0] {
        pool.extend(x.to_le_bytes());
    }
    pool.extend(offsets);
    pool.extend(text);
    let mut out = vec![3, 0, 8, 0];
    out.extend((8 + pool.len() as u32 + body.len() as u32).to_le_bytes());
    out.extend(pool);
    out.extend(body);
    out
}

#[test]
fn source_routes_and_marked_places() {
    let m = load(&[
        (
            "src/orders.js",
            b"router.get('/api/orders/:id', requireLogin, show);\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\
              router.get('/api/export', async (req, res) => {\n\
              const rows = await db.query(\"SELECT * FROM orders WHERE name = '\" + req.query.name);\n\
              res.send(rows);\n});\n\
              db.query('SELECT * FROM orders WHERE id = $1', [id]);\n",
        ),
        (
            "api/views.py",
            b"router = APIRouter(prefix=\"/v2\")\n@router.post(\"/users/{user_id}\")\n\
              def f(user=Depends(get_current_user)):\n    pass\n\
              @app.route('/ping', methods=['PUT'])\ndef g():\n    return pickle.loads(request.data)\n",
        ),
        (
            "Items.java",
            b"@RestController\n@RequestMapping(\"/items\")\npublic class Items {\n\
              @DeleteMapping(\"/{id}\")\npublic void d() {}\n}\n",
        ),
        ("app/(shop)/cart/[id]/route.ts", b"export async function POST(r) {}\n"),
        ("node_modules/x/a.js", b"app.get('/not-ours', f)\n"),
        ("test/a.test.js", b"app.get('/only-a-test', f)\n"),
        ("settings.py", b"API_KEY = \"abcd1234efgh5678\"\nSECRET = \"secret_missing\"\nf(include_all=request.include_all)\n"),
        ("main.js", b"app.use('/api/v1', orders);\n"),
        ("down.php", b"readfile($_GET['f']);\n"),
    ]);
    let routes = m.list("routes", "").unwrap();
    for r in [
        "GET /api/orders/{id} (shop/src/orders.js:1, a check is near)",
        "GET /api/export (shop/src/orders.js:17, no check in sight)",
        "POST /v2/users/{id} (shop/api/views.py:2, a check is near)",
        "PUT /v2/ping",
        "DELETE /items/{id}",
        "POST /cart/{id}",
    ] {
        assert!(routes.contains(r), "{r} is not in:\n{routes}");
    }
    assert!(!routes.contains("not-ours") && !routes.contains("only-a-test"));
    let leads = m.list("leads", "").unwrap();
    assert!(leads.contains("[sqli] shop/src/orders.js:18"), "{leads}");
    assert!(!leads.contains("orders.js:21"), "a bound value: {leads}");
    assert!(
        leads.contains("[deserialization] shop/api/views.py:7"),
        "{leads}"
    );
    assert!(
        leads.contains("[path-traversal] shop/down.php:1"),
        "{leads}"
    );
    assert!(
        !leads.contains("settings.py:2") && !leads.contains("settings.py:3"),
        "{leads}"
    );
    assert!(leads.contains("abcd...(16 characters)") && !leads.contains("efgh"));
    assert_eq!(m.endpoints().len(), 6);
    let overview = m.overview();
    assert!(overview.contains("/api/v1 (shop/main.js:1)"), "{overview}");
    assert!(overview.find("/api/export") < overview.find("/api/orders"));
}

#[test]
fn files_are_searched_and_read_by_line() {
    let long: String = (1..=500).map(|n| format!("line {n}\n")).collect();
    let m = load(&[("a/x.txt", long.as_bytes()), ("b/x.txt", b"other")]);
    let p = m.read("a/x.txt", 300, 2).unwrap();
    assert_eq!(
        (p.name.as_str(), p.from, p.to, p.total),
        ("shop/a/x.txt", 300, 301, 500)
    );
    assert_eq!(p.text, "line 300\nline 301\n");
    assert!(m.read("x.txt", 1, 1).unwrap_err().contains("2 files end"));
    assert!(m.read("../../etc/passwd", 1, 1).is_err());
    assert_eq!(m.read("shop/a/x.txt", 1, 9_999).unwrap().to, READ_LINES);
    assert_eq!(m.search("^line 49[89]$", "a/").unwrap().lines().count(), 2);
    assert!(m.search("(", "").is_err());
}

#[test]
fn a_link_does_not_lead_out_of_the_folder() {
    let dir = std::env::temp_dir().join(format!("david-link-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), "ours").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", dir.join("b.txt")).unwrap();
    let m = Material::load(std::slice::from_ref(&dir), None)
        .unwrap()
        .unwrap();
    assert!(!m.list("files", "").unwrap().contains("b.txt"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_android_package() {
    let ns = "android.intent.action.VIEW";
    let manifest = axml(&[
        (0, "manifest", &[("package", "com.shop")]),
        (
            1,
            "uses-sdk",
            &[("minSdkVersion", "24"), ("targetSdkVersion", "34")],
        ),
        (
            1,
            "permission",
            &[("name", "com.shop.READ"), ("protectionLevel", "normal")],
        ),
        (
            1,
            "application",
            &[("debuggable", "true"), ("allowBackup", "false")],
        ),
        (2, "activity", &[("name", ".Main"), ("exported", "true")]),
        (3, "intent-filter", &[]),
        (4, "action", &[("name", "android.intent.action.MAIN")]),
        (2, "activity", &[("name", ".Link")]),
        (3, "intent-filter", &[]),
        (4, "action", &[("name", ns)]),
        (
            4,
            "category",
            &[("name", "android.intent.category.BROWSABLE")],
        ),
        (4, "data", &[("scheme", "shop"), ("host", "pay")]),
        (
            2,
            "provider",
            &[
                ("name", ".Files"),
                ("exported", "true"),
                ("authorities", "com.shop.files"),
                ("permission", "com.shop.READ"),
            ],
        ),
        (2, "service", &[("name", ".Hidden"), ("exported", "false")]),
    ]);
    let network = axml(&[
        (0, "network-security-config", &[]),
        (1, "base-config", &[("cleartextTrafficPermitted", "true")]),
        (2, "trust-anchors", &[]),
        (3, "certificates", &[("src", "user")]),
    ]);
    // A DEX file with one string: header, table, text.
    let text = b"https://api.shop.example/v1/pay";
    let mut dex = b"dex\n035\0".to_vec();
    dex.resize(0x70, 0);
    dex[0x38] = 1;
    dex[0x3c] = 0x70;
    dex.extend(0x74u32.to_le_bytes());
    dex.push(text.len() as u8);
    dex.extend(text);
    dex.push(0);
    let apk = zipped(&[
        ("AndroidManifest.xml", &manifest),
        ("res/xml/net.xml", &network),
        ("classes.dex", &dex),
        ("assets/app.js", b"fetch('/api/cart')"),
    ]);
    // A bundle holds the package once more.
    let m = load(&[("shop.xapk", &zipped(&[("base.apk", &apk)]))]);
    let leads = m.list("leads", "").unwrap();
    for l in [
        "the app is debuggable",
        ".Link opens links shop://pay",
        "provider .Files can be reached by any app, authority com.shop.files (its permission",
        "cleartext traffic is allowed to every host",
        "certificates that the user installed are trusted",
        "activity .Link can be reached",
    ] {
        assert!(leads.contains(l), "{l} is not in:\n{leads}");
    }
    assert!(
        !leads.contains(".Hidden") && !leads.contains(".Main"),
        "{leads}"
    );
    assert!(!leads.contains("backups"), "{leads}");
    assert!(
        m.endpoints()
            .iter()
            .any(|e| e.url == "https://api.shop.example/v1/pay")
    );
    let p = m.read("base.apk!/AndroidManifest.xml", 1, 3).unwrap();
    assert!(
        p.text.starts_with("<manifest package=\"com.shop\">"),
        "{}",
        p.text
    );
}

#[test]
fn broken_packages_do_not_stop_the_run() {
    let good = axml(&[(0, "manifest", &[("package", "x")])]);
    for cut in 0..good.len() {
        android::axml(&good[..cut]);
        let mut bad = good.clone();
        bad[cut] = 0xff;
        android::axml(&bad);
    }
    let mut dex = b"dex\n035\0".to_vec();
    dex.resize(0x70, 0xff);
    android::dex_strings(&dex);
    let apk = zipped(&[("AndroidManifest.xml", b"nonsense")]);
    let m = load(&[
        ("a.apk", &apk),
        ("b.zip", b"PK\x03\x04cut"),
        ("c.so", b"\x7fELFcut"),
        ("d.txt", b"text"),
    ]);
    assert!(m.overview().contains("its manifest cannot be read"));
}

#[test]
fn a_program() {
    // This test itself: a 64-bit ELF file on every machine the tests run on.
    let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let mut c = Content::default();
    binary::read(&mut c, "me", &me);
    let report = &c.texts["me!/report.txt"];
    assert!(
        report.contains("position independent (PIE): yes"),
        "{}",
        clip(report, 900)
    );
    assert!(report.contains("stack not executable (NX): yes"));
    assert!(report.contains("reads from the network"));
}

#[test]
fn cloud_settings() {
    let m = load(&[
        (
            "iam.json",
            br#"{"PolicyList":[{"Document":{"Statement":[
                {"Effect":"Allow","Action":"*","Resource":"*"},
                {"Effect":"Allow","Action":["iam:PassRole"],"Resource":"*"},
                {"Effect":"Deny","Action":"*","Resource":"*"}]}}],
                "Bucket":{"Policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\"}]}"}}"#,
        ),
        (
            "ec2.json",
            br#"{"SecurityGroups":[
                {"GroupId":"sg-1","IpPermissions":[{"FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]},
                {"GroupId":"sg-2","IpPermissions":[{"FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]}],
                "Instances":[{"InstanceId":"i-1","MetadataOptions":{"HttpTokens":"optional"}}]}"#,
        ),
        (
            "k8s.yaml",
            b"apiVersion: v1\nkind: Service\nmetadata: {name: ok}\n---\n\
              kind: Deployment\nmetadata: {name: web}\nspec:\n  template:\n    spec:\n      hostPID: true\n\
              \x20     containers:\n      - name: web\n        securityContext: {privileged: true}\n---\n\
              kind: ClusterRole\nmetadata: {name: all}\nrules:\n- {verbs: ['*'], resources: ['*']}\n",
        ),
        (
            "gcp.json",
            br#"{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}"#,
        ),
        (
            "nsg.json",
            br#"[{"name":"rdp","access":"Allow","direction":"Inbound","sourceAddressPrefix":"*","destinationPortRange":"3389"}]"#,
        ),
        ("main.tf", b"resource x {\n  acl = \"public-read\"\n}\n"),
        (
            ".github/workflows/ci.yml",
            b"on: issues\njobs:\n  a:\n    steps:\n    - run: echo ${{ github.event.issue.title }}\n",
        ),
    ]);
    let leads = m.list("leads", "").unwrap();
    for l in [
        "policy allows * on every resource",
        "iam:PassRole on every resource, which can give more rights",
        "policy lets anyone do s3:GetObject",
        "sg-1 opens port 22 to everyone",
        "i-1 answers metadata requests without a token",
        "container web is privileged",
        "pod shares the node: hostPID",
        "ClusterRole all allows everything",
        "allUsers has roles/storage.objectViewer",
        "network rule rdp opens port 3389 to everyone",
        "shop/main.tf:2: a bucket is public",
        "a workflow puts text that outsiders write into a command",
    ] {
        assert!(leads.contains(l), "{l} is not in:\n{leads}");
    }
    assert!(
        !leads.contains("sg-2"),
        "HTTPS is meant for everyone: {leads}"
    );
}
