"""Run: python3 -m unittest discover -s tests"""
import ast
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "scope_count.py")
sys.path.insert(0, os.path.dirname(HERE))
import scope_count as sc  # noqa: E402


def package(*deps):
    return json.dumps({"dependencies": {d: "1" for d in deps}})


class Case(unittest.TestCase):
    def scan(self, files, excludes=()):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        for rel, text in files.items():
            path = os.path.join(tmp.name, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(text if isinstance(text, bytes) else text.encode())
        self.result = sc.Scan(tmp.name, excludes)
        self.data, self.matches = sc.summarize(self.result)
        self.counts = self.data["counts"]
        return self.data

    def routes(self, *kinds):
        return sorted((h.method + " " if h.method else "") + (sc.normalize(h.path) if h.path else "?")
                      for h in self.result.results.of(*(kinds or ("api",))))

    def stacks(self):
        return {a["path"]: a["stacks"] for a in self.data["apps"]}


class JavaScript(Case):
    def test_next_app_router(self):
        page = "export default function P(){return null}"
        self.scan({
            "package.json": package("next"),
            "app/page.tsx": page, "app/(site)/about/page.tsx": page, "app/users/[id]/page.tsx": page,
            "app/users/@modal/(.)photo/page.tsx": page, "app/_lib/page.tsx": page, "app/[locale]/faq/page.tsx": page,
            "app/api/users/route.ts": "export async function GET(){}\nexport const POST = async () => {}",
            "app/api/auth/[...nextauth]/route.ts": "export { handler as GET, handler as POST }",
            "app/api/x/route.ts": "export const { GET, PUT } = make()",
            "app/actions.ts": "'use server'\nexport async function save(){}\nexport async function drop(){}",
        })
        self.assertEqual(self.routes("page"), ["/", "/about", "/users/{}", "/{}/faq"])
        self.assertEqual(self.counts["ui_pages"], {"total": 4, "static": 3, "dynamic": 1})
        self.assertEqual(self.routes(), ["GET /api/auth/{}", "GET /api/users", "GET /api/x", "POST /api/auth/{}",
                                         "POST /api/users", "PUT /api/x"])
        self.assertEqual(self.counts["server_actions"], 2)
        self.assertEqual(self.stacks(), {".": ["Next.js (App Router)"]})

    def test_next_pages_router(self):
        self.scan({
            "package.json": package("next"),
            "src/pages/_app.tsx": "export default 1", "src/pages/index.tsx": "export default 1",
            "src/pages/blog/[slug].tsx": "export default 1", "src/pages/helper.ts": "export const x = 1",
            "src/pages/api/pay.ts": "export default (req) => { if (req.method === 'POST') {} else if (req.method === 'GET') {} }",
            "src/pages/api/any.ts": "export default h",
        })
        self.assertEqual(self.routes("page"), ["/", "/blog/{}"])
        self.assertEqual(self.routes(), ["ANY /api/any", "GET /api/pay", "POST /api/pay"])

    def test_express(self):
        self.scan({
            "package.json": package("express", "axios"),
            "src/users.js": """
                const express = require('express'); const router = express.Router();
                router.get('/', list); // router.get('/commented', x)
                /* router.post('/also-commented', x) */
                router.get('/:id', auth, (req, res) => res.json(cache.get('/x', 1)));
                router.route('/:id/photo').put(up).delete(down);
                router.get('/view', (req, res) => { res.render('view') });
                router.get(PATHS.ME, me);
                module.exports = router;""",
            "src/orders.js": "import { Router } from 'express'; const router = Router();\nrouter.get('/', list);\nrouter.get('/:orderId', one);",
            "src/app.js": "const app = express();\napp.use('/admin', x);\napp.get('/health', h);\napp.set('a', 1);\napp.get('env');\napp.all('/any', h)",
            "client/api.js": "const api = axios.create();\nawait api.get('/users', { params });\napi.post('/users', data);\nreturn app.get('/nope', {})",
        })
        self.assertEqual(self.routes(), ["ANY /any", "DELETE /{}/photo", "GET /", "GET /", "GET /health", "GET /{}", "GET /{}",
                                         "GET ?", "PUT /{}/photo"])
        self.assertEqual(self.routes("page"), ["/view"])
        self.assertEqual(self.data["needs_confirming"]["routes_with_runtime_paths"], 1)
        self.assertEqual(self.counts["business_logic"]["admin_route_groups"], 1)

    def test_fastify(self):
        self.scan({
            "package.json": package("fastify"),
            "a.ts": """export default async function (fastify) {
                fastify.get<{ Params: { id: Array<string> } }>('/items/:id', { schema }, async () => {})
                fastify.route({ method: ['POST', 'PUT'], url: '/items', handler })
                fastify.get('/live', { websocket: true }, (s) => {})
                fastify.register(x, { prefix: '/internal' }) }""",
        })
        self.assertEqual(self.routes(), ["GET /items/{}", "POST /items", "PUT /items"])
        self.assertEqual(self.routes("ws"), ["/live"])
        self.assertEqual(self.counts["business_logic"]["admin_route_groups"], 1)

    def test_koa(self):
        self.scan({
            "package.json": package("koa", "@koa/router"),
            "a.js": "const Router = require('@koa/router');\nconst router = new Router({ prefix: '/v1' });\n"
                    "router.get('user', '/users/:id', h).del('/users/:id', h);\nrouter.post('/users', h)",
        })
        self.assertEqual(self.routes(), ["DELETE /v1/users/{}", "GET /v1/users/{}", "POST /v1/users"])

    def test_hono(self):
        self.scan({
            "package.json": package("hono"),
            "a.ts": "import { Hono } from 'hono'\nconst app = new Hono().basePath('/api')\n"
                    "const r = app.get('/a', (c) => c.json(1)).post('/b', (c) => c.json(1))\n"
                    "app.on(['PUT', 'DELETE'], '/c', h)\napp.get('/page', (c) => c.html(x))\napp.get('/ws', upgradeWebSocket(h))\napp.route('/sub', sub)",
            "b.ts": "import { Hono } from 'hono'\nexport default new Hono().get('/x', h).get('/y', h)",
            "c.ts": "const r = createRoute({ method: 'post', path: '/z/{id}', responses: {} })",
        })
        self.assertEqual(self.routes(), ["DELETE /api/c", "GET /api/a", "GET /x", "GET /y", "POST /api/b", "POST /z/{}", "PUT /api/c"])
        self.assertEqual(self.routes("page"), ["/api/page"])
        self.assertEqual(self.routes("ws"), ["/api/ws"])

    def test_nest(self):
        self.scan({
            "package.json": package("@nestjs/core", "express"),
            "a.ts": """import { Controller, Get } from '@nestjs/common';
                @Controller('cats') export class A {
                  @Get() all() {}
                  @Get(':id') @Roles('admin') one() {}
                  @Post(['a', 'b']) two() {} }
                @Controller({ path: 'dogs', version: '2' }) export class B { @Delete(':id') x() {} }""",
            "g.ts": "import { X } from '@nestjs/websockets';\n@WebSocketGateway() class G {}",
            "README.md": "import from '@nestjs/common'\n@Controller('docs') class D { @Get() x() {} }",
        })
        self.assertEqual(self.routes(), ["DELETE /v2/dogs/{}", "GET /cats", "GET /cats/{}", "POST /cats/a", "POST /cats/b"])
        self.assertEqual(self.counts["realtime_routes"], 1)
        self.assertEqual(self.stacks(), {".": ["NestJS"]})

    def test_remix_files(self):
        page = "export default function P() {}"
        self.scan({
            "package.json": package("@remix-run/react"),
            "app/routes/_index.tsx": page, "app/routes/users.$id_.edit.tsx": page + "\nexport async function action() {}",
            "app/routes/_auth.login.tsx": page, "app/routes/_auth.tsx": page, "app/routes/shop/route.tsx": page,
            "app/routes/shop/helper.tsx": page, "app/routes/$.tsx": page,
            "app/routes/api.ping.ts": "export const loader = () => {}", "app/routes/team+/$id+/edit.tsx": page,
        })
        self.assertEqual(self.routes("page"), ["/", "/login", "/shop", "/team/{}/edit", "/users/{}/edit"])
        self.assertEqual(self.routes(), ["GET /api/ping", "POST /users/{}/edit"])

    def test_react_router_config_and_library(self):
        self.scan({
            "web/package.json": package("@react-router/dev", "react-router"),
            "web/app/routes.ts": "import { route, index, layout, prefix } from '@react-router/dev/routes';\nexport default [index('./home.tsx'),"
                                 " layout('./l.tsx', [route('about', './about.tsx')]), ...prefix('api', [route('x/:id', './x.ts')]), route('*', './404.tsx')]",
            "web/app/x.ts": "export async function loader() {}\nexport async function action() {}",
            "spa/package.json": package("react-router-dom"),
            "spa/src/App.jsx": """import { Route } from 'react-router-dom';
                <Routes><Route path="/" element={<Home a={() => 1} />}/>
                <Route path="users" element={<Layout/>}><Route index element={<L/>}/><Route path=":id" element={<U/>}/></Route>
                <Route path="*" element={<NotFound/>}/></Routes>""",
            "spa/src/r.js": "createBrowserRouter([{ path: '/shop', element: x, children: [{ index: true }, { path: 'cart' }] }, { element: y, children: [{ path: 'faq' }] }])"
                            " // react-router\nimport 'react-router-dom'",
        })
        self.assertEqual(self.routes("page"), ["/", "/", "/about", "/faq", "/shop", "/shop/cart", "/users", "/users/{}"])
        self.assertEqual(self.routes(), ["GET /api/x/{}", "POST /api/x/{}"])

    def test_nuxt_and_sveltekit(self):
        self.scan({
            "n/package.json": package("nuxt"), "n/pages/index.vue": "x", "n/app/pages/u/[id].vue": "x",
            "n/server/api/u/index.get.ts": "x", "n/server/api/u/[id].ts": "x", "n/server/routes/ws.ts": "defineWebSocketHandler({})",
            "s/package.json": package("@sveltejs/kit"), "s/src/routes/+page.svelte": "x", "s/src/routes/(a)/b/[c]/+page.svelte": "x",
            "s/src/routes/b/+page.server.ts": "export const actions = {}", "s/src/routes/api/+server.ts": "export const GET = 1; export function POST() {}",
        })
        self.assertEqual(self.routes("page"), ["/", "/", "/b/{}", "/u/{}"])
        self.assertEqual(self.routes(), ["ANY /api/u/{}", "GET /api", "GET /api/u", "POST /api", "POST /b"])
        self.assertEqual(self.routes("ws"), ["/ws"])

    def test_socket_io_server(self):
        self.scan({"package.json": package("express", "socket.io"),
                   "a.js": "const { Server } = require('socket.io');\nconst io = new Server(s);\nio.on('connection', f);\nio.of('/chat').on('connection', g);"})
        self.assertEqual(self.counts["realtime_routes"], 2)


class Python(Case):
    def test_fastapi(self):
        self.scan({
            "requirements.txt": "fastapi[all]>=0.1\n",
            "main.py": '''from fastapi import FastAPI
app = FastAPI()
"""@app.get("/docstring")"""
app.include_router(r, prefix="/admin")
@app.get("/")
async def home(): return 1
@app.get("/ui", response_class=HTMLResponse)
def ui(): return 1
@app.websocket("/ws")
async def ws(w): pass
''',
            "users.py": '''from fastapi import APIRouter
router = APIRouter(prefix="/orgs/{org_id}/users", tags=["a"])
@router.get(
    "/{user_id}",
    response_model=X,
)
def one(): pass
@router.api_route("/x", methods=["PUT", "PATCH"])
def two(): pass
@router.post("")
def three(file: UploadFile): pass
''',
        })
        self.assertEqual(self.routes(), ["GET /", "GET /orgs/{}/users/{}", "PATCH /orgs/{}/users/x", "POST /orgs/{}/users", "PUT /orgs/{}/users/x"])
        self.assertEqual(self.routes("page"), ["/ui"])
        self.assertEqual(self.routes("ws"), ["/ws"])
        logic = self.counts["business_logic"]
        self.assertEqual((logic["file_upload_files"], logic["admin_route_groups"], logic["tenant_routes"]), (1, 1, 4))

    def test_django_and_drf(self):
        self.scan({
            "manage.py": "import django", "requirements/base.txt": "Django==5\ndjangorestframework",
            "proj/urls.py": '''from django.urls import path, include
urlpatterns = [path("admin/", admin.site.urls), path("api/", include("shop.urls")),
  path("accounts/", include("allauth.urls")), path("", home), path("about/", TemplateView.as_view(template_name="a.html"))]
''',
            "proj/views.py": "def home(request):\n    return render(request, 'x.html')\n",
            "shop/urls.py": '''router = DefaultRouter()
router.register(r"items", views.ItemViewSet)
router.register("logs", LogViewSet)
urlpatterns = [path("", include(router.urls)), path("ping/", ping), re_path(r"^o/(?P<pk>\\d+)/$", OrderView.as_view()),
  path("v/<int:pk>/", XView.as_view({"get": "retrieve", "delete": "destroy"}))]
''',
            "shop/views.py": '''from rest_framework import viewsets
class Base(viewsets.ModelViewSet):
    pass

class ItemViewSet(Base):
    permission_classes = [A]
    @action(detail=True, methods=["post"])
    def refund(self, request, pk): pass

class LogViewSet(viewsets.ReadOnlyModelViewSet):
    pass

class OrderView(APIView):
    def get(self, request, pk): pass
    def put(self, request, pk): pass

@api_view(["GET", "POST"])
def ping(request): pass
''',
        })
        self.assertEqual(self.routes(), sorted([
            "GET /api/items", "POST /api/items", "GET /api/items/{}", "PUT /api/items/{}", "PATCH /api/items/{}", "DELETE /api/items/{}",
            "POST /api/items/{}/refund", "GET /api/logs", "GET /api/logs/{}", "GET /api/ping", "POST /api/ping",
            "GET /api/o/{}", "PUT /api/o/{}", "GET /api/v/{}", "DELETE /api/v/{}"]))
        self.assertEqual(self.routes("page"), ["/", "/about"])
        self.assertEqual(self.data["needs_confirming"]["library_route_sets"], 2)

    def test_flask(self):
        self.scan({
            "Pipfile": 'flask = "*"\n',
            "a.py": '''from flask import Flask, Blueprint
bp = Blueprint("a", __name__, url_prefix="/shop")
@bp.route("/cart", methods=["GET", "POST"])
def cart():
    return render_template("c.html")

@bp.route("/items/<int:id>")
def item(id): return jsonify(1)

@bp.post("/buy")
def buy(): pass

class Thing(Resource):
    def get(self): pass
    def delete(self): pass

api.add_resource(Thing, "/thing", "/thing/<id>")
socketio = SocketIO(app)
''',
        })
        self.assertEqual(self.routes(), ["DELETE /thing", "DELETE /thing/{}", "GET /shop/items/{}", "GET /thing", "GET /thing/{}", "POST /shop/buy", "POST /shop/cart"])
        self.assertEqual(self.routes("page"), ["/shop/cart"])
        self.assertEqual(self.counts["realtime_routes"], 1)

    def test_starlette_by_import_only(self):
        self.scan({"svc/a.py": 'from starlette.routing import Route, Mount\nr = [Route("/", h), Mount("/v1", routes=[Route("/u/{id}", h, methods=["PUT"]), WebSocketRoute("/s", w)])]'})
        self.assertEqual(self.stacks(), {"svc": ["Starlette"]})
        self.assertEqual(self.routes(), ["GET /", "PUT /v1/u/{}"])
        self.assertEqual(self.routes("ws"), ["/v1/s"])


class Go(Case):
    def go(self, module, body):
        self.scan({"go.mod": "module x\nrequire %s v1.0.0\n" % module, "main.go": 'package main\nimport "%s"\n%s' % (module, body)})

    def test_gin_and_echo(self):
        for module in ("github.com/gin-gonic/gin", "github.com/labstack/echo/v4"):
            self.go(module, 'func f() {\n r := g.New()\n v1 := r.Group("/v1")\n v1.GET("/u/:id", h)\n v1.POST("/u", h)\n'
                            ' r.Any("/x", h)\n r.Handle("PUT", "/y", h)\n // r.GET("/no", h)\n c.Get("/cachekey", v)\n}')
            self.assertEqual(self.routes(), ["ANY /x", "GET /v1/u/{}", "POST /v1/u", "PUT /y"])

    def test_fiber(self):
        self.go("github.com/gofiber/fiber/v2", 'func f() {\n api := app.Group("/api")\n api.Get("/a", h)\n app.All("/b", h)\n app.Get("/ws", websocket.New(h))\n http.Get("/no", x)\n}')
        self.assertEqual(self.routes(), ["ANY /b", "GET /api/a"])
        self.assertEqual(self.routes("ws"), ["/ws"])

    def test_chi(self):
        self.go("github.com/go-chi/chi/v5", 'func f() {\n r.Route("/admin", func(r chi.Router) {\n  r.Get("/", h)\n  r.With(mw).Delete("/{id}", h)\n })\n r.Method("PATCH", "/m", h)\n}')
        self.assertEqual(self.routes(), ["DELETE /admin/{}", "GET /admin", "PATCH /m"])
        self.assertEqual(self.counts["business_logic"]["admin_route_groups"], 1)

    def test_net_http_and_gorilla(self):
        self.scan({"go.mod": "module x\n", "a.go": 'import "net/http"\nfunc f() {\n mux := http.NewServeMux()\n mux.HandleFunc("GET /u/{id}", h)\n mux.Handle("/any", h)\n'
                   ' s := r.PathPrefix("/api").Subrouter()\n s.HandleFunc("/g", h).Methods("GET", http.MethodPost)\n http.Handle("/static/", http.FileServer(d))\n}'})
        self.assertEqual(self.routes(), ["ANY /any", "GET /api/g", "GET /u/{}", "POST /api/g"])
        self.assertEqual(self.stacks(), {".": ["Go net/http"]})


class JvmDotnetRubyPhpRust(Case):
    def test_spring(self):
        self.scan({
            "pom.xml": "<parent><artifactId>spring-boot-starter-parent</artifactId></parent>", "api/pom.xml": "<project/>",
            "api/src/main/java/A.java": '''
@RestController
@RequestMapping(value = "/users")
public class A {
  @GetMapping public List<U> all() {}
  @GetMapping({"/{id}", "/by/{id}"}) public U one() {}
  @RequestMapping(path = "/s", method = {RequestMethod.POST, RequestMethod.PUT}) public U s() {}
  @PreAuthorize("hasRole('ADMIN')") @DeleteMapping("/{id}") public void d() {}
}''',
            "api/src/main/java/B.java": '@Controller class B { @GetMapping("/home") String h() { return "home"; } @PostMapping("/home") String p(MultipartFile f) {} }',
            "api/src/main/java/C.java": '@FeignClient("x") interface C { @GetMapping("/remote") String r(); }',
            "api/src/main/kotlin/D.kt": '@RestController\nclass D(val s: S) {\n  @PostMapping("/k") fun k() = 1\n}',
            "api/src/test/java/T.java": '@RestController class T { @GetMapping("/t") String t() {} }',
        })
        self.assertEqual(self.routes(), ["DELETE /users/{}", "GET /users", "GET /users/by/{}", "GET /users/{}", "POST /home", "POST /k", "POST /users/s", "PUT /users/s"])
        self.assertEqual(self.routes("page"), ["/home"])

    def test_aspnet(self):
        self.scan({
            "src/Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web">',
            "src/Api/U.cs": '''
[ApiController]
[Route("api/[controller]")]
public class UsersController : ControllerBase
{
    public UsersController(IFoo f) { }
    [HttpGet] public async Task<ActionResult<List<User>>> All() { return Ok(); }
    [HttpGet("{id:int}")]
    [Authorize(Roles = "Admin")]
    public IActionResult One(int id) { return Ok(); }
    [HttpPost, Route("import")]
    public IActionResult Import(IFormFile f) => Ok();
}''',
            "src/Api/H.cs": 'public class HomeController : Controller {\n  public IActionResult Index() { return View(); }\n  [HttpPost]\n  public IActionResult Index(M m) { return View(m); }\n  [NonAction]\n  public string X() { return ""; }\n}',
            "src/Api/Program.cs": 'var g = app.MapGroup("/v1");\ng.MapGet("/t/{id}", (int id) => 1);\napp.MapPost("/t", H);\napp.MapHub<ChatHub>("/chat");',
            "src/Api/Pages/Shop/Index.cshtml": '@page "{id?}"\n<p/>',
        })
        self.assertEqual(self.routes(), ["GET /api/Users", "GET /api/Users/{}", "GET /v1/t/{}", "POST /Home/Index", "POST /api/Users/import", "POST /t"])
        self.assertEqual(self.routes("page"), ["/Home/Index", "/Shop/{}"])
        self.assertEqual(self.routes("ws"), ["/chat"])
        self.assertEqual(self.stacks(), {"src/Api": ["ASP.NET Core (Controllers, Minimal APIs, Razor Pages)"]})

    def test_rails(self):
        self.scan({
            "Gemfile": "gem 'rails', '~> 7'\n",
            "config/routes.rb": '''Rails.application.routes.draw do
  root "home#index"   # comment
  devise_for :users
  resources :posts, only: %i[index show] do
    member do
      post :publish
    end
    resources :comments, only: [:create,
                                :destroy]
  end
  resource :profile, only: [:show, :update]
  namespace :api do
    resources :items, except: [:destroy]
    get "ping", to: "x#y"
  end
  match "/both", to: "x#z", via: [:get, :post]
  mount ActionCable.server => "/cable"
end
''',
            "app/channels/a.rb": "class A < ApplicationCable::Channel\nend",
        })
        self.assertEqual(self.routes(), sorted([
            "GET /api/items", "GET /api/items/{}", "GET /api/ping", "PATCH /api/items/{}", "PATCH /profile", "POST /api/items", "POST /both",
            "POST /posts/{}/comments", "POST /posts/{}/publish", "DELETE /posts/{}/comments/{}"]))
        self.assertEqual(self.routes("page"), ["/", "/both", "/posts", "/posts/{}", "/profile"])
        self.assertEqual(self.data["needs_confirming"]["library_route_sets"], 1)

    def test_laravel(self):
        self.scan({
            "composer.json": json.dumps({"require": {"laravel/framework": "^11"}}),
            "routes/web.php": '''<?php
use Illuminate\\Support\\Facades\\Route;
Route::get('/', [H::class, 'index']); # Route::get('/no', x);
Route::view('/about', 'about');
Route::middleware(['auth'])->prefix('admin')->group(function () {
    Route::resource('users', U::class)->only(['index', 'store']);
    Route::group(['prefix' => 'x'], function () { Route::delete('/y/{id}', [H::class, 'y']); });
});
Route::match(['get', 'post'], '/m', [H::class, 'm']);
''',
            "routes/api.php": "<?php\nRoute::apiResource('orders', O::class);\nRoute::get('/me', fn () => 1);",
        })
        self.assertEqual(self.routes("page"), ["/", "/about", "/admin/users", "/m"])
        self.assertEqual(self.routes(), ["DELETE /admin/x/y/{}", "DELETE /api/orders/{}", "GET /api/me", "GET /api/orders", "GET /api/orders/{}", "POST /admin/users",
                                         "POST /api/orders", "POST /m", "PUT /api/orders/{}"])

    def test_symfony(self):
        self.scan({
            "composer.json": json.dumps({"require": {"symfony/framework-bundle": "7"}}),
            "src/A.php": '''<?php
#[Route('/blog')]
class A extends AbstractController {
    #[Route('/', name: 'a', methods: ['GET'])]
    #[Route('/p/{n}', name: 'b', methods: ['GET'])]
    public function index() { return $this->render('x'); }
    #[Route('/api', methods: ['POST'])]
    public function api() { return $this->json([]); }
    /**
     * @Route("/old/{id}", methods={"DELETE"})
     */
    public function old() {}
}''',
            "config/routes.yaml": "home:\n    path: /\n    controller: Symfony\\Bundle\\FrameworkBundle\\Controller\\TemplateController\n",
        })
        self.assertEqual(self.routes("page"), ["/", "/blog", "/blog/p/{}"])
        self.assertEqual(self.routes(), ["DELETE /blog/old/{}", "POST /blog/api"])

    def test_axum_and_actix(self):
        self.scan({
            "a/Cargo.toml": '[dependencies]\naxum = "0.7"\n',
            "a/src/main.rs": '''use axum::{routing::{get, post}, Router};
fn app<'a>() -> Router { Router::new().route("/", get(root)).route("/u/{id}", get(one).patch(two))
  .nest("/api", Router::new().route("/x", post(|c| async { c.get("k") }))) } // .route("/no", get(x))
async fn ws(ws: WebSocketUpgrade) {}''',
            "b/Cargo.toml": '[dependencies]\nactix-web = "4"\n',
            "b/src/main.rs": '''use actix_web::{get, web};
#[get("/h/{n}")] async fn h() {}
fn c(cfg: &mut C) { cfg.service(web::scope("/v1").route("/r", web::post().to(r)).service(web::resource("/s").route(web::get().to(s)).route(web::put().to(s)))); }''',
        })
        self.assertEqual(self.routes(), ["GET /", "GET /h/{}", "GET /u/{}", "GET /v1/s", "PATCH /u/{}", "POST /api/x", "POST /v1/r", "PUT /v1/s"])
        self.assertEqual(self.counts["realtime_routes"], 1)


class Specs(Case):
    YAML = '''openapi: "3.0.0"
info:
  title: Shop
paths:
  /pets:
    get:
      responses: {}
    post:
      parameters: []
  "/pets/{id}":
    parameters: []
    delete:
      summary: x
  /ref:
    $ref: './ref.yaml'
components: {}
'''

    def test_openapi(self):
        same = json.dumps({"openapi": "3.0.0", "info": {"title": "Shop"}, "paths": {"/pets": {"get": {}, "post": {}}}})
        self.scan({"docs/api.yaml": self.YAML, "docs/ref.yaml": "put:\n  summary: x\n", "docs/api.json": same,
                   "config.json": '{"swagger": true}', "k.yml": "swagger: yes\n", "bad.json": '{"openapi": '})
        self.assertEqual(self.routes("openapi"), ["DELETE /pets/{}", "GET /pets", "POST /pets", "PUT /ref"])
        self.assertEqual(self.counts["openapi"]["spec_files"], 2)
        self.assertEqual(self.counts["api_endpoints"]["total"], 0)

    def test_ref_cannot_leave_the_repo(self):
        spec = {"openapi": "3", "paths": {"/a": {"$ref": "../../../../../../etc/passwd"}}}
        self.scan({"a.json": json.dumps(spec)})
        self.assertEqual(self.routes("openapi"), ["ANY /a"])

    def test_graphql_schema(self):
        self.scan({
            "s.graphql": '"""docs { x: Int }"""\ntype Query {\n  # old: Int\n  user(id: ID!, f: F = {a: 1}): User\n  users: [User!]!\n}\nextend type Mutation { add(name: String): User }\n'
                         "type User { id: ID, name: String }",
            "copy.gql": "type Query { users: [User!]! }\ntype Subscription { tick: Int }",
            "client.graphql": "query GetUser { user { id } }",
        })
        g = self.counts["graphql"]
        self.assertEqual((g["queries"], g["mutations"], g["subscriptions"], g["counted_from"]), (2, 1, 1, "schema"))

    def test_graphql_client_documents(self):
        self.scan({"c.graphql": "query A { a }\nmutation B($x: Int) { b }\n"})
        g = self.counts["graphql"]
        self.assertEqual((g["queries"], g["mutations"], g["counted_from"]), (1, 1, "client documents"))


class Features(Case):
    def test_markers(self):
        self.scan({
            "package.json": package("express"),
            "auth.js": "import jwt from 'jsonwebtoken'; import saml from 'passport-saml'; app.post('/login', login(x));",
            "middleware/tenant.js": "req.tenantId = req.headers['x-tenant-id']",
            "hooks.js": "const app = express();\napp.post('/webhooks/stripe', h);\napp.post('/payments/callback', h);\napp.get('/webhooks', list);\n"
                        "app.post('/webhooks/:webhookId/test', h);\napp.get('/auth/callback', oauthDone)",
            "raw.js": "stripe.webhooks.constructEvent(a, b)",
            "a.js": "const app = express();\napp.get('/orgs/:orgId/x', h);\napp.get('/internal/a', h);\napp.get('/administer', h)",
            "up.js": "const upload = multer()",
        })
        logic = self.counts["business_logic"]
        self.assertEqual(logic["webhook_or_payment_callback_routes"], 3)
        self.assertEqual((logic["admin_route_groups"], logic["admin_routes"]), (1, 1))
        self.assertEqual((logic["tenant_routes"], logic["tenant_middleware_files"]), (1, 1))
        self.assertEqual(logic["file_upload_files"], 1)
        marks = self.counts["auth"]["by_marker"]
        self.assertEqual((marks["login"], marks["jwt"], marks["saml"], marks["oauth"]), (1, 1, 1, 1))
        self.assertEqual(self.counts["auth"]["files"], 2)

    def test_quick_words_cover_their_patterns(self):
        """The fast word check must never hide something the pattern would match."""
        samples = {
            "login": ["login(", "log_in(", "signIn(", "authenticate_user!", "@login_required", "isAuthenticated", "requireAuth ", "ensure_auth ", "is_auth ",
                      "with_auth ", '"/sign-in"', "devise :x"],
            "jwt": ["JwtModule", "myJwt(", '"jose"', "JOSE"], "oauth": ["OAuth2", "openid", "OIDC"], "saml": ["SAML"], "sso": ["SSO", "useSso ", "single sign-on"],
            "session": ["$_SESSION", "HttpSession", "req.session", "SESSION_COOKIE"],
            "roles": ["RBAC", "@Roles(", "hasAuthority", "@PreAuthorize", "@Secured", "[Authorize(", "requireRole", "check_admin", "isAdmin", "is_staff", "authorize!",
                      "Gate::", "Pundit", "CanCan", "isGranted(", "casbin"],
        }
        for marker, _, words, pattern in sc.AUTH_MARKERS:
            for s in samples[marker]:
                self.assertTrue(pattern.search(s), (marker, s))
                self.assertTrue(any(w in s.lower() for w in words.split()), (marker, s))


class Behaviour(Case):
    APP = "const express = require('express'); const app = express();\napp.get('/secret-path', h); const KEY = 'sk_live_TOPSECRET';\n"

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", SCRIPT, *args], capture_output=True, text=True, timeout=30)

    def test_monorepo_and_ignored_folders(self):
        route = "from fastapi import APIRouter\nr = APIRouter()\n@r.get('/a')\ndef a(): pass\n"
        self.scan({
            "package.json": json.dumps({"workspaces": ["apps/*"]}), "apps/web/package.json": package("next"), "apps/web/app/page.tsx": "export default 1",
            "services/api/pyproject.toml": '[project]\ndependencies = ["fastapi>=0.1"]\n', "services/api/a.py": route, "services/api/tests/t.py": route,
            "services/api/test_a.py": route, "services/api/venv/lib/x.py": route, "services/api/src/vendor/v.py": route, "services/api/legacy/z.py": route,
            "services/api/old/deep/z.py": route, "node_modules/x/package.json": package("express"),
        }, excludes=["legacy", "services/api/old"])
        self.assertEqual(self.stacks(), {"apps/web": ["Next.js (App Router)"], "services/api": ["FastAPI"]})
        self.assertEqual(self.routes(), ["GET /a"])
        self.assertEqual(self.data["needs_confirming"]["skipped_folders_in_source"], 1)

    def test_only_detected_stacks_are_parsed(self):
        self.scan({"requirements.txt": "flask", "a.js": "app.get('/x', (req, res) => 1)", "b.py": "x = 1"})
        self.assertEqual(self.routes(), [])

    def test_output_shows_counts_only(self):
        self.scan({"package.json": package("express"), "src/a.js": self.APP})
        for args in ([], ["--json"], ["--verbose"], ["--json", "--verbose"]):
            out = self.run_cli(self.root, *args)
            self.assertEqual(out.returncode, 0)
            shown = out.stderr if "--json" in args else out.stdout
            for line in (sc.ROUGH, *sc.DOES, *sc.DOES_NOT, "up-to-date document"):      # on every run
                self.assertIn(line, shown)
            for secret in ("secret-path", "sk_live", "TOPSECRET", "require("):
                self.assertNotIn(secret, out.stdout)
            self.assertEqual("src/a.js" in out.stdout, "--verbose" in args)
            for word in ("$", "usd", "effort", "days"):
                self.assertNotIn(word, out.stdout.lower())
        self.assertEqual(json.loads(self.run_cli(self.root, "--json").stdout)["counts"]["api_endpoints"]["by_method"]["GET"], 1)

    def test_read_only(self):
        self.scan({"package.json": package("express"), "a.js": self.APP, "b.py": "import flask"})

        def state():
            out = {}
            for folder, _, names in os.walk(self.root):
                for n in names:
                    p = os.path.join(folder, n)
                    with open(p, "rb") as f:
                        out[p] = (hashlib.sha256(f.read()).hexdigest(), os.stat(p).st_mtime_ns)
            return out
        before = state()
        self.run_cli(self.root, "--verbose")
        self.assertEqual(before, state())

    def test_standard_library_only_and_offline(self):
        with open(SCRIPT, encoding="utf-8") as f:
            source = f.read()
        tree = ast.parse(source, feature_version=(3, 8))
        found = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        found |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertEqual(found, {"__future__", "argparse", "bisect", "collections", "json", "os", "re", "stat", "sys"})
        opens = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "open"]
        self.assertEqual([n.args[1].value for n in opens], ["rb"])

    def test_hostile_files(self):
        files = {
            "package.json": package("express", "next", "react-router"), "bin.js": b"\x00\x01\x02app.get('/x', h)", "bad.js": b"\xff\xfe\xfa\x80", "latin.py": "é".encode("latin-1"),
            "utf16.cs": 'class A { }'.encode("utf-16"), "deep.json": '{"openapi":' + "[" * 100000, "empty.js": "", "weird\x1b[31m\n.js": self.APP,
            "requirements.txt": "flask\ndjango", "Cargo.toml": "axum = 1", "composer.json": "{bad", "go.mod": "github.com/gin-gonic/gin",
        }
        self.scan(files)
        os.symlink("/etc", os.path.join(self.root, "link"))
        os.symlink("/etc/passwd", os.path.join(self.root, "p.js"))
        os.mkfifo(os.path.join(self.root, "pipe.js"))
        out = self.run_cli(self.root, "--verbose")
        self.assertEqual((out.returncode, out.stderr), (0, ""))
        self.assertNotIn("\x1b", out.stdout)

    def test_no_regex_blowup(self):
        """Input built to trigger backtracking, in every language."""
        manifests = {"package.json": package("express", "next", "react-router", "@nestjs/core"), "requirements.txt": "flask\ndjango\nfastapi\nstarlette",
                     "go.mod": "github.com/gin-gonic/gin github.com/go-chi/chi github.com/gorilla/mux", "pom.xml": "spring-boot", "a.csproj": "Microsoft.NET.Sdk.Web",
                     "Gemfile": "gem 'rails'", "composer.json": json.dumps({"require": {"laravel/framework": 1, "symfony/symfony": 1}}), "Cargo.toml": "axum = 1\nactix-web = 1"}
        chunks = ["a" * 40000, " " * 40000, "(" * 20000, "/*" * 20000, "'" * 20001, "`\\`" * 10000, "[" * 20000, "{" * 20000, "<Route " * 3000, "app.get('/" * 3000,
                  "@Get(" * 5000, "'''" * 5001, "\\" * 20001, "public a " * 4000, "\n" * 40000, "a.b(" * 8000, "x=" * 15000, "Route::get(" * 3000, "@" * 20000, "<" * 20000,
                  "path(" * 5000 + "urlpatterns", "class A: B" * 3000, "@a.route(" * 3000, "import a from 'react-router'\nchildren: [" * 1000]
        for i, chunk in enumerate(chunks):
            files = dict(manifests)
            for ext in ("js", "py", "go", "java", "cs", "rb", "php", "rs", "graphql", "yaml"):
                files["config/routes.rb" if ext == "rb" else "f." + ext] = ("openapi: 3\npaths:\n" if ext == "yaml" else "") + chunk
            start = time.monotonic()
            self.scan(files)
            self.assertLess(time.monotonic() - start, 5, (i, chunk[:20]))

    def test_bad_folder(self):
        out = self.run_cli("/no/such/folder")
        self.assertEqual(out.returncode, 2)

    def test_unsupported_routers_are_named(self):
        self.scan({"web/package.json": package("@tanstack/react-router"), "go.mod": "module x\nrequire google.golang.org/grpc v1"})
        self.assertEqual(self.data["needs_confirming"]["not_counted"], [{"what": "TanStack Router pages", "path": "web"}, {"what": "gRPC services", "path": "."}])
        self.assertEqual(self.data["apps"], [])

    def test_nothing_supported(self):
        self.scan({"a.txt": "x"})
        with contextlib.redirect_stdout(io.StringIO()) as buffer:
            sc.main([self.root])
        self.assertIn("None of the supported frameworks", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
