//! The same small application in each language and framework.

use david_source::{Ask, Index, flows, matrix};

fn route<'a>(x: &'a Index, want: &str) -> &'a david_source::Route {
    x.routes
        .iter()
        .find(|r| format!("{} {}", r.method, r.path) == want)
        .unwrap_or_else(|| {
            let all: Vec<String> = x
                .routes
                .iter()
                .map(|r| format!("{} {}", r.method, r.path))
                .collect();
            panic!("no {want} in {all:#?}")
        })
}

fn guards(x: &Index, want: &str) -> Vec<String> {
    route(x, want)
        .guards
        .iter()
        .map(|g| g.name.clone())
        .collect()
}

/// Classes of the flows that end in a line, if nothing blocks them.
fn classes(x: &Index, line: &str) -> Vec<String> {
    let f = flows(x, &Ask::default()).unwrap();
    f.flows
        .iter()
        .filter(|f| f.blocked.is_none() && f.at == line)
        .map(|f| f.class.clone())
        .collect()
}

#[test]
fn express() {
    let x = Index::of(&[
        (
            "src/app.js",
            "const express = require('express');\nconst orders = require('./routes/orders');\nconst { requireAuth } = require('./auth');\nconst app = express();\napp.get('/health', (req, res) => res.send('ok'));\napp.use('/api/orders', requireAuth, orders);\napp.use('/api/admin', requireAuth, require('./routes/admin'));\n",
        ),
        (
            "src/auth.js",
            "exports.requireAuth = (req, res, next) => {\n  if (!req.user) return res.status(401).end();\n  next();\n};\nexports.requireRole = (r) => (req, res, next) => next();\n",
        ),
        (
            "src/routes/orders.js",
            "const router = require('express').Router();\nconst db = require('../db');\nconst c = require('../controllers/orders');\nrouter.get('/:id', c.show);\nrouter.route('/').get(c.list).post(c.add);\nmodule.exports = router;\n",
        ),
        (
            "src/routes/admin.js",
            "const express = require('express');\nconst router = express.Router();\nconst { requireRole } = require('../auth');\nrouter.use(requireRole('admin'));\nrouter.post('/run', async (req, res) => {\n  const { cmd } = req.body;\n  const safe = parseInt(req.body.n);\n  exec(`ping ${cmd}`);\n  exec(`ping ${safe}`);\n});\nmodule.exports = router;\n",
        ),
        (
            "src/controllers/orders.js",
            "const store = require('../store');\nexports.show = async (req, res) => {\n  const o = await store.find(req.params.id);\n  res.json(o);\n};\nexports.list = (req, res) => res.json([]);\nexports.add = (req, res) => {};\n",
        ),
        (
            "src/store.js",
            "const db = require('./db');\nmodule.exports = {\n  find: async function (id) {\n    const sql = 'select * from orders where id = ' + id;\n    return db.query(sql);\n  },\n  safe: (id) => db.query('select 1 where id = ?', [id]),\n};\n",
        ),
    ]);
    assert_eq!(guards(&x, "GET /api/orders/{id}"), ["requireAuth"]);
    assert_eq!(route(&x, "GET /api/orders").handler_name, "list");
    assert_eq!(route(&x, "POST /api/orders").handler_name, "add");
    assert_eq!(
        guards(&x, "POST /api/admin/run"),
        ["requireAuth", "requireRole('admin')"]
    );
    assert!(route(&x, "POST /api/admin/run").params.contains("cmd"));
    assert!(guards(&x, "GET /health").is_empty());
    assert_eq!(classes(&x, "src/store.js:5"), ["sql"]);
    assert_eq!(classes(&x, "src/routes/admin.js:8"), ["command"]);
    assert!(classes(&x, "src/routes/admin.js:9").is_empty());
    let f = flows(&x, &Ask::default()).unwrap();
    let sql = f.flows.iter().find(|f| f.class == "sql").unwrap();
    assert!(sql.exact, "{sql:#?}");
    assert_eq!(sql.route.as_deref(), Some("GET /api/orders/{id}"));
    let up = x.neighbours(&x.lookup("find"), true, 3, 50);
    assert!(up.items.iter().any(|n| n.name == "show"), "{up:#?}");
}

#[test]
fn a_call_to_a_server_is_no_route() {
    let x = Index::of(&[(
        "web/api.ts",
        "import api from './client';\nexport async function save(b: object) {\n  await axios.post('/api/save', b);\n  await api.post('/api/save', b);\n  $.get('/api/x', function (d) { show(d); });\n}\n",
    )]);
    assert!(x.routes.is_empty(), "{:#?}", x.routes);
}

#[test]
fn nest() {
    let x = Index::of(&[(
        "src/orders.controller.ts",
        "import { Controller, Get, UseGuards } from '@nestjs/common';\n@Controller('orders')\n@UseGuards(JwtAuthGuard)\nexport class OrdersController {\n  constructor(private readonly orders: OrdersService) {}\n  @Get(':id')\n  show(@Param('id') id: string) { return this.orders.find(id); }\n  @Public()\n  @Post()\n  add(@Body() b: Dto) {}\n}\nexport class OrdersService {\n  constructor(private db: DataSource) {}\n  find(id: string) { return this.db.query(`select ${id}`); }\n}\n",
    )]);
    assert_eq!(guards(&x, "GET /orders/{id}"), ["UseGuards(JwtAuthGuard)"]);
    assert!(route(&x, "POST /orders").open);
    assert_eq!(classes(&x, "src/orders.controller.ts:14"), ["sql"]);
}

#[test]
fn flask_and_fastapi() {
    let x = Index::of(&[
        (
            "shop/web.py",
            "from flask import Flask, request\nfrom shop.views import bp\napp = Flask(__name__)\napp.register_blueprint(bp, url_prefix='/shop')\n\n@app.route('/ping', methods=['GET', 'POST'])\ndef ping():\n    host = request.args.get('host')\n    if not host:\n        return 'no'\n    os.system('ping ' + host)\n    subprocess.run(['ping', host])\n",
        ),
        (
            "shop/views.py",
            "from flask import Blueprint, request\nbp = Blueprint('shop', __name__)\n\n@bp.get('/<int:item>')\n@login_required\ndef show(item):\n    name = request.form['name']\n    return render_template_string('hi ' + escape(name))\n",
        ),
        (
            "api/main.py",
            "from fastapi import FastAPI, Depends\nfrom .routes import users\napp = FastAPI()\napp.include_router(users.router, prefix='/v1')\n",
        ),
        (
            "api/routes/users.py",
            "from fastapi import APIRouter, Depends\nrouter = APIRouter(prefix='/users', dependencies=[Depends(get_current_user)])\n\n@router.get('/{name}')\nasync def show(name: str, n: int, db=Depends(get_db), user=Depends(require_admin)):\n    db.execute(f'select {name}')\n    db.execute('select :n', {'n': name})\n    db.execute(f'select {n}')\n    return user\n",
        ),
    ]);
    assert!(guards(&x, "GET /ping").is_empty() && guards(&x, "POST /ping").is_empty());
    assert_eq!(guards(&x, "GET /shop/{item}"), ["login_required"]);
    assert!(route(&x, "GET /shop/{item}").params.contains("name"));
    let g = guards(&x, "GET /v1/users/{name}");
    assert!(
        g.contains(&"get_current_user".into()) && g.contains(&"require_admin".into()),
        "{g:?}"
    );
    assert_eq!(classes(&x, "shop/web.py:11"), ["command"; 1]);
    assert_eq!(classes(&x, "shop/web.py:12"), ["argument"]);
    assert_eq!(classes(&x, "shop/views.py:8"), ["template"]);
    assert_eq!(classes(&x, "api/routes/users.py:6"), ["sql"]);
    assert!(classes(&x, "api/routes/users.py:7").is_empty());
    assert!(classes(&x, "api/routes/users.py:8").is_empty());
}

#[test]
fn django() {
    let x = Index::of(&[
        (
            "site/urls.py",
            "from django.urls import path, include\nurlpatterns = [\n    path('shop/', include('shop.urls')),\n    re_path(r'^old/(?P<pk>\\d+)/$', login_required(views.old)),\n]\n",
        ),
        ("site/views.py", "def old(request, pk):\n    pass\n"),
        (
            "shop/urls.py",
            "from django.urls import path\nfrom . import views\nrouter = DefaultRouter()\nrouter.register('items', views.ItemViewSet)\nurlpatterns = [\n    path('<int:pk>/', views.Show.as_view()),\n    path('find', views.find),\n    path('api/', include(router.urls)),\n]\n",
        ),
        (
            "shop/views.py",
            "class Show(LoginRequiredMixin, View):\n    def get(self, request, pk):\n        pass\n    def post(self, request, pk):\n        pass\n\n@permission_required('x')\ndef find(request):\n    q = request.GET['q']\n    cursor.execute(\"select '%s'\" % q)\n\nclass ItemViewSet(ModelViewSet):\n    permission_classes = [AllowAny]\n",
        ),
    ]);
    assert_eq!(guards(&x, "POST /shop/{pk}"), ["LoginRequiredMixin"]);
    assert_eq!(guards(&x, "ANY /old/{pk}"), ["login_required"]);
    assert_eq!(guards(&x, "ANY /shop/find"), ["permission_required('x')"]);
    assert!(route(&x, "DELETE /shop/api/items/{pk}").open);
    assert_eq!(classes(&x, "shop/views.py:10"), ["sql"]);
}

#[test]
fn spring() {
    let x = Index::of(&[
        (
            "src/Orders.java",
            "package a;\n@RestController\n@RequestMapping(\"/orders\")\npublic class Orders {\n  private OrderStore store;\n  @GetMapping(\"/{id}\")\n  @PreAuthorize(\"hasRole('ADMIN')\")\n  public Order show(@PathVariable String id) { return store.load(id); }\n  @PostMapping\n  public void add(HttpServletRequest req) throws Exception {\n    String f = req.getParameter(\"f\");\n    new FileInputStream(\"/data/\" + f);\n  }\n}\n",
        ),
        (
            "src/OrderStore.java",
            "package a;\nclass OrderStore {\n  Order load(String id) {\n    String sql = \"select \" + id;\n    return jdbcTemplate.queryForObject(sql, m);\n  }\n}\n",
        ),
        (
            "src/Security.java",
            "class Security {\n  void f(HttpSecurity http) {\n    http.authorizeHttpRequests(a -> a.requestMatchers(\"/public/**\").permitAll().anyRequest().authenticated());\n  }\n}\n",
        ),
    ]);
    let g = guards(&x, "GET /orders/{id}");
    assert!(
        g.contains(&"PreAuthorize(\"hasRole('ADMIN')\")".into())
            && g.contains(&"authenticated".into()),
        "{g:?}"
    );
    assert_eq!(classes(&x, "src/OrderStore.java:5"), ["sql"]);
    assert_eq!(classes(&x, "src/Orders.java:12"), ["file"]);
}

#[test]
fn go() {
    let x = Index::of(&[
        (
            "cmd/main.go",
            "package main\n\nimport (\n\t\"net/http\"\n\t\"example.com/app/internal/web\"\n)\n\nfunc main() {\n\ts := &web.Server{}\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"GET /orders/{id}\", requireAuth(s.Show))\n\tmux.HandleFunc(\"/ping\", s.Ping)\n}\n",
        ),
        (
            "internal/web/server.go",
            "package web\n\nfunc (s *Server) Show(w http.ResponseWriter, r *http.Request) {\n\tid := r.PathValue(\"id\")\n\ts.store.Load(r.Context(), id)\n}\n\nfunc (s *Server) Ping(w http.ResponseWriter, r *http.Request) {\n\tif h := r.FormValue(\"host\"); h != \"\" {\n\t\texec.Command(\"sh\", \"-c\", \"ping \"+h).Run()\n\t}\n\tn, _ := strconv.Atoi(r.FormValue(\"n\"))\n\tdb.Query(fmt.Sprintf(\"select %d\", n))\n}\n\ntype Server struct{ store *Store }\n",
        ),
        (
            "internal/web/store.go",
            "package web\n\nfunc (s *Store) Load(ctx context.Context, id string) {\n\tq := fmt.Sprintf(\"select '%s'\", id)\n\ts.db.QueryContext(ctx, q)\n\ts.db.QueryContext(ctx, \"select ?\", id)\n}\n",
        ),
        (
            "gin/main.go",
            "package main\n\nfunc routes() {\n\tr := gin.Default()\n\tg := r.Group(\"/api\", AuthRequired())\n\tg.GET(\"/users/:id\", showUser)\n}\n\nfunc showUser(c *gin.Context) {\n\tos.ReadFile(\"/u/\" + c.Param(\"id\"))\n}\n",
        ),
    ]);
    assert_eq!(guards(&x, "GET /orders/{id}"), ["requireAuth"]);
    assert_eq!(route(&x, "GET /orders/{id}").handler_name, "Server.Show");
    assert_eq!(guards(&x, "GET /api/users/{id}"), ["AuthRequired()"]);
    assert_eq!(classes(&x, "internal/web/server.go:10"), ["command"]);
    assert!(classes(&x, "internal/web/server.go:13").is_empty());
    assert_eq!(classes(&x, "internal/web/store.go:5"), ["sql"]);
    assert!(classes(&x, "internal/web/store.go:6").is_empty());
    assert_eq!(classes(&x, "gin/main.go:10"), ["file"]);
}

#[test]
fn php() {
    let x = Index::of(&[
        (
            "routes/api.php",
            "<?php\nRoute::middleware(['auth:sanctum'])->prefix('v1')->group(function () {\n    Route::get('/orders/{order}', [OrderController::class, 'show']);\n    Route::delete('/orders/{order}', 'OrderController@drop')->middleware('can:delete');\n});\nRoute::post('/hook', [OrderController::class, 'hook']);\n",
        ),
        (
            "app/Http/Controllers/OrderController.php",
            "<?php\nnamespace App\\Http\\Controllers;\nclass OrderController extends Controller {\n    public function show(Request $request, $order) {\n        $s = $request->input('sort');\n        return DB::select(DB::raw(\"select * order by \" . $s));\n    }\n    public function drop($order) {}\n    public function hook(Request $request) {\n        unserialize($request->input('x'));\n    }\n}\n",
        ),
        (
            "public/page.php",
            "<?php\nrequire_once 'auth.php';\n$id = $_GET['id'];\nmysqli_query($conn, \"select $id\");\nmysqli_query($conn, 'select ' . intval($id));\necho htmlspecialchars($id);\necho $id;\n",
        ),
    ]);
    assert_eq!(guards(&x, "GET /api/v1/orders/{order}"), ["auth:sanctum"]);
    assert_eq!(
        guards(&x, "DELETE /api/v1/orders/{order}"),
        ["auth:sanctum", "can:delete"]
    );
    assert!(guards(&x, "POST /api/hook").is_empty());
    assert_eq!(guards(&x, "GET /page.php"), ["auth.php"]);
    assert_eq!(
        classes(&x, "app/Http/Controllers/OrderController.php:6"),
        ["sql"]
    );
    assert_eq!(
        classes(&x, "app/Http/Controllers/OrderController.php:10"),
        ["deserialize"]
    );
    assert_eq!(classes(&x, "public/page.php:4"), ["sql"]);
    assert!(classes(&x, "public/page.php:5").is_empty());
    assert!(classes(&x, "public/page.php:6").is_empty());
    assert_eq!(classes(&x, "public/page.php:7"), ["html"]);
}

#[test]
fn rails() {
    let x = Index::of(&[
        (
            "config/routes.rb",
            "Rails.application.routes.draw do\n  resources :orders, only: [:index, :show]\n  namespace :admin do\n    resources :users\n  end\n  post '/hook', to: 'hooks#run'\nend\n",
        ),
        (
            "app/controllers/application_controller.rb",
            "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n",
        ),
        (
            "app/controllers/orders_controller.rb",
            "class OrdersController < ApplicationController\n  def index\n    Order.find_by_sql(\"select #{params[:q]}\")\n  end\n  def show\n    @o = Order.find(params[:id])\n  end\nend\n",
        ),
        (
            "app/controllers/admin/users_controller.rb",
            "class Admin::UsersController < ApplicationController\n  before_action :require_admin, except: [:index]\n  def index; end\n  def destroy; end\nend\n",
        ),
        (
            "app/controllers/hooks_controller.rb",
            "class HooksController < ApplicationController\n  skip_before_action :authenticate_user!\n  def run\n    system(\"run #{params[:cmd]}\")\n  end\nend\n",
        ),
    ]);
    assert_eq!(guards(&x, "GET /orders/{id}"), ["authenticate_user!"]);
    assert!(guards(&x, "DELETE /admin/users/{id}").contains(&"require_admin".into()));
    assert!(!guards(&x, "GET /admin/users").contains(&"require_admin".into()));
    assert!(guards(&x, "POST /hook").is_empty());
    assert!(
        !x.routes
            .iter()
            .any(|r| r.path == "/orders" && r.method == "POST")
    );
    assert_eq!(
        classes(&x, "app/controllers/orders_controller.rb:3"),
        ["sql"]
    );
    assert_eq!(
        classes(&x, "app/controllers/hooks_controller.rb:4"),
        ["command"]
    );
}

#[test]
fn csharp() {
    let x = Index::of(&[(
        "Api/OrdersController.cs",
        "namespace A;\n[ApiController]\n[Route(\"api/[controller]\")]\n[Authorize]\npublic class OrdersController : ControllerBase {\n  [HttpGet(\"{id}\")]\n  public IActionResult Show(string id) {\n    var cmd = new SqlCommand(\"select \" + id, c);\n    return Ok();\n  }\n  [HttpPost]\n  [AllowAnonymous]\n  public IActionResult Add([FromBody] Order o) { return Ok(); }\n}\n",
    )]);
    assert_eq!(guards(&x, "GET /api/Orders/{id}"), ["Authorize"]);
    assert!(route(&x, "POST /api/Orders").open);
    assert_eq!(classes(&x, "Api/OrdersController.cs:8"), ["sql"]);
}

#[test]
fn rust_and_c() {
    let x = Index::of(&[
        (
            "src/main.rs",
            "fn app() -> Router {\n    Router::new().route(\"/run\", get(run).post(add))\n}\nasync fn run(Query(q): Query<Ask>) -> String {\n    let c = format!(\"ls {}\", q.dir);\n    Command::new(\"sh\").arg(c);\n    std::fs::read_to_string(q.dir)\n}\nasync fn add() {}\n",
        ),
        (
            "c/main.c",
            "int run(char *name) {\n  char b[64];\n  sprintf(b, \"ls %s\", name);\n  return system(b);\n}\nint main(int argc, char **argv) { return run(argv[1]); }\n",
        ),
    ]);
    assert_eq!(route(&x, "GET /run").handler_name, "run");
    route(&x, "POST /run");
    assert_eq!(classes(&x, "src/main.rs:7"), ["file"]);
    let ask = Ask {
        sources: vec!["argv".into()],
        sinks: vec!["system".into()],
        ..Default::default()
    };
    let f = flows(&x, &ask).unwrap();
    assert_eq!(f.flows.len(), 1, "{f:#?}");
    assert_eq!(f.flows[0].at, "c/main.c:4");
}

#[test]
fn outliers_are_named_and_explained() {
    let mut s = String::from("const express = require('express');\nconst app = express();\n");
    for p in ["a", "b", "c", "d", "e", "f"] {
        s.push_str(&format!(
            "app.get('/api/orders/{p}', requireAuth, (req, res) => res.json(1));\n"
        ));
    }
    s.push_str("app.get('/api/orders/export', (req, res) => res.json(1));\napp.get('/api/orders/health', (req, res) => res.json(1));\n");
    let m = matrix(&Index::of(&[("app.js", &s)]), "");
    let o: Vec<_> = m
        .outliers
        .iter()
        .map(|o| (o.path.as_str(), o.confidence, o.explained.is_some()))
        .collect();
    assert_eq!(
        o,
        [
            ("/api/orders/export", "high", false),
            ("/api/orders/health", "high", true)
        ]
    );
}

#[test]
fn what_looks_alike_is_told_apart() {
    let x = Index::of(&[
        (
            "a.py",
            "@app.get('/x')\ndef x(q: str, db=Depends(get_db)):\n    db.query(Model.id)\n    requests.append(q)\n    rows = db.query(Model).all()\n    os.system('ls ' + str(rows))\n    requests.post('https://fixed.test', json=q)\n    requests.get(q)\n",
        ),
        (
            "b.php",
            "<?php\nfunction b() {\n  system(request()->input('c'));\n  system(items()->all());\n}\n",
        ),
    ]);
    let f = flows(&x, &Ask::default()).unwrap();
    let at: Vec<&str> = f.flows.iter().map(|f| f.at.as_str()).collect();
    assert_eq!(at, ["a.py:8", "b.php:3"], "{f:#?}");
    assert!(!david_source::risky(&x).iter().any(|r| r.class == "sql"));
}
