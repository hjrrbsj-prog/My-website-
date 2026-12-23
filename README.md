import os, textwrap, zipfile, json, pathlib
root = pathlib.Path("/mnt/data/digital-pay")
(root / "public").mkdir(parents=True, exist_ok=True)
files = {
"package.json": r'''{
  "name": "digital-pay",
  "version": "1.0.0",
  "private": true,
  "description": "DIGITAL PAY top-up and payment portal starter",
  "main": "server.js",
  "scripts": {"start": "node server.js", "dev": "node --watch server.js"},
  "dependencies": {
    "bcryptjs": "^2.4.3",
    "better-sqlite3": "^11.5.0",
    "dotenv": "^16.4.7",
    "express": "^4.21.2",
    "express-rate-limit": "^7.5.0",
    "helmet": "^8.0.0",
    "jsonwebtoken": "^9.0.2"
  }
}''',
".env.example": r'''PORT=3000
JWT_SECRET=replace_this_with_a_long_random_secret
ADMIN_EMAIL=admin@digitalpay.local
ADMIN_PASSWORD=ChangeMe123!
# Add approved merchant credentials only after receiving them from the provider.
ESEWA_MERCHANT_CODE=
ESEWA_SECRET_KEY=
KHALTI_SECRET_KEY=
''',
".gitignore": "node_modules/\n.env\ndigital-pay.sqlite\n",
"server.js": r'''require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const path = require("path");

const app = express();
const db = new Database("digital-pay.sqlite");
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || "development-only-change-this-secret";
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api", rateLimit({ windowMs: 15 * 60 * 1000, limit: 150 }));

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, game TEXT NOT NULL,
 description TEXT DEFAULT '', price INTEGER NOT NULL, active INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, product_id INTEGER NOT NULL,
 game_uid TEXT NOT NULL, amount INTEGER NOT NULL, status TEXT DEFAULT 'pending',
 payment_method TEXT NOT NULL, payment_ref TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id), FOREIGN KEY(product_id) REFERENCES products(id)
);
`);
const count = db.prepare("SELECT COUNT(*) n FROM products").get().n;
if (!count) {
 const ins = db.prepare("INSERT INTO products(title,game,description,price) VALUES(?,?,?,?)");
 [
  ["100 Diamonds","Free Fire","Demo package — edit price and package details",150],
  ["310 Diamonds","Free Fire","Demo package — edit price and package details",450],
  ["60 UC","PUBG Mobile","Demo package — edit price and package details",130],
  ["325 UC","PUBG Mobile","Demo package — edit price and package details",650]
 ].forEach(p => ins.run(...p));
}
function auth(req,res,next) {
 const token = (req.headers.authorization || "").replace(/^Bearer /, "");
 try { req.user = jwt.verify(token, SECRET); next(); }
 catch { return res.status(401).json({error:"Please log in again."}); }
}
function admin(req,res,next) {
 if (req.user.role !== "admin") return res.status(403).json({error:"Admin only"});
 next();
}
function safeUser(u) { return {id:u.id,name:u.name,email:u.email,role:u.role}; }

app.post("/api/register", async (req,res) => {
 const {name,email,password} = req.body || {};
 if (!name || !email || !password || password.length < 8) return res.status(400).json({error:"Name, email and password (8+ characters) are required."});
 try {
  const hash = await bcrypt.hash(password, 12);
  const info = db.prepare("INSERT INTO users(name,email,password) VALUES(?,?,?)").run(name.trim(),email.toLowerCase().trim(),hash);
  const user = db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid);
  const token = jwt.sign({id:user.id,role:user.role},SECRET,{expiresIn:"7d"});
  res.json({token,user:safeUser(user)});
 } catch { res.status(409).json({error:"That email may already be registered."}); }
});
app.post("/api/login", async (req,res) => {
 const {email,password} = req.body || {};
 const user = db.prepare("SELECT * FROM users WHERE email=?").get(String(email||"").toLowerCase().trim());
 if (!user || !(await bcrypt.compare(password||"",user.password))) return res.status(401).json({error:"Invalid email or password."});
 const token = jwt.sign({id:user.id,role:user.role},SECRET,{expiresIn:"7d"});
 res.json({token,user:safeUser(user)});
});
app.get("/api/me",auth,(req,res) => {
 const u = db.prepare("SELECT id,name,email,role,created_at FROM users WHERE id=?").get(req.user.id);
 res.json(u || {});
});
app.get("/api/products",(req,res) => res.json(db.prepare("SELECT id,title,game,description,price FROM products WHERE active=1 ORDER BY game,price").all()));
app.post("/api/orders",auth,(req,res) => {
 const {productId,gameUid,paymentMethod,paymentRef} = req.body || {};
 const p = db.prepare("SELECT * FROM products WHERE id=? AND active=1").get(Number(productId));
 if (!p || !gameUid || !["eSewa","Khalti","Bank Transfer"].includes(paymentMethod)) return res.status(400).json({error:"Choose a valid package, enter game UID and payment method."});
 const info = db.prepare("INSERT INTO orders(user_id,product_id,game_uid,amount,payment_method,payment_ref) VALUES(?,?,?,?,?,?)")
  .run(req.user.id,p.id,String(gameUid).trim(),p.price,paymentMethod,String(paymentRef||"").trim());
 res.json({message:"Order submitted. It will remain pending until an admin verifies payment.",orderId:info.lastInsertRowid});
});
app.get("/api/orders",auth,(req,res) => {
 const sql = `SELECT o.*,p.title,p.game,u.name AS customer,u.email FROM orders o JOIN products p ON p.id=o.product_id JOIN users u ON u.id=o.user_id `;
 const rows = req.user.role==="admin" ? db.prepare(sql+"ORDER BY o.id DESC").all() : db.prepare(sql+"WHERE o.user_id=? ORDER BY o.id DESC").all(req.user.id);
 res.json(rows);
});
app.get("/api/admin/summary",auth,admin,(req,res) => {
 res.json({
  users:db.prepare("SELECT COUNT(*) n FROM users WHERE role='user'").get().n,
  orders:db.prepare("SELECT COUNT(*) n FROM orders").get().n,
  pending:db.prepare("SELECT COUNT(*) n FROM orders WHERE status='pending'").get().n,
  revenue:db.prepare("SELECT COALESCE(SUM(amount),0) n FROM orders WHERE status='completed'").get().n
 });
});
app.post("/api/admin/products",auth,admin,(req,res) => {
 const {title,game,description,price} = req.body || {};
 if (!title || !game || !Number.isInteger(Number(price)) || Number(price)<1) return res.status(400).json({error:"Enter title, game and valid price."});
 const info = db.prepare("INSERT INTO products(title,game,description,price) VALUES(?,?,?,?)").run(title,game,description||"",Number(price));
 res.json({id:info.lastInsertRowid});
});
app.patch("/api/admin/products/:id",auth,admin,(req,res) => {
 const {title,game,description,price,active} = req.body || {};
 db.prepare("UPDATE products SET title=COALESCE(?,title),game=COALESCE(?,game),description=COALESCE(?,description),price=COALESCE(?,price),active=COALESCE(?,active) WHERE id=?")
 .run(title||null,game||null,description??null,price===undefined?null:Number(price),active===undefined?null:(active?1:0),Number(req.params.id));
 res.json({ok:true});
});
app.patch("/api/admin/orders/:id",auth,admin,(req,res) => {
 const {status} = req.body || {};
 if (!["pending","processing","completed","rejected"].includes(status)) return res.status(400).json({error:"Invalid status"});
 db.prepare("UPDATE orders SET status=? WHERE id=?").run(status,Number(req.params.id));
 res.json({ok:true});
});
app.get("/api/health",(req,res)=>res.json({ok:true,service:"DIGITAL PAY"}));

// Bootstrap one admin account on first start. Change credentials immediately.
(async()=>{
 const email=(process.env.ADMIN_EMAIL||"admin@digitalpay.local").toLowerCase();
 const password=process.env.ADMIN_PASSWORD||"ChangeMe123!";
 if (!db.prepare("SELECT id FROM users WHERE email=?").get(email)) {
  const hash=await bcrypt.hash(password,12);
  db.prepare("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'admin')").run("DIGITAL PAY Admin",email,hash);
  console.log("Initial admin created:",email,"— change the password after first login.");
 }
 app.listen(PORT,()=>console.log(`DIGITAL PAY running on http://localhost:${PORT}`));
})();
''',
"public/index.html": r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>DIGITAL PAY</title><link rel="stylesheet" href="style.css"></head>
<body><header><a class="brand" href="#"> <span>DP</span> DIGITAL PAY</a><nav><button class="ghost" id="navHome">Home</button><button class="ghost" id="navOrders">My orders</button><button class="ghost" id="navAdmin" hidden>Admin</button><button class="primary" id="navAuth">Login / Register</button><button class="ghost" id="logout" hidden>Logout</button></nav></header>
<main><section class="hero"><div><p class="eyebrow">FAST • SIMPLE • SECURE</p><h1>Game top-up,<br><em>made simple.</em></h1><p>Choose your Free Fire Diamonds or PUBG Mobile UC package and submit an order.</p><a class="primary link" href="#packages">Explore packages</a></div><div class="hero-card"><div class="orb">DP</div><b>DIGITAL PAY</b><small>Top-up portal</small><div class="chips"><span>Free Fire</span><span>PUBG Mobile</span></div></div></section>
<section id="packages"><div class="section-head"><div><p class="eyebrow">OUR CATALOG</p><h2>Popular packages</h2></div><span class="muted">Demo prices — edit in admin</span></div><div id="products" class="grid"></div></section>
<section id="ordersSection" hidden><h2>My orders</h2><div id="orders"></div></section>
<section id="adminSection" hidden><p class="eyebrow">CONTROL CENTER</p><h2>Admin dashboard</h2><div id="summary" class="stats"></div><div class="admin-grid"><div class="panel"><h3>Add package</h3><form id="productForm"><input name="title" placeholder="Package title" required><input name="game" placeholder="Game (Free Fire / PUBG Mobile)" required><input name="description" placeholder="Description"><input name="price" type="number" min="1" placeholder="Price in NPR" required><button class="primary">Add package</button></form></div><div class="panel"><h3>Manage orders</h3><div id="adminOrders"></div></div></div></section></main>
<footer>© <span id="year"></span> DIGITAL PAY · Demo starter. Use official merchant APIs for live payments.</footer>
<div class="modal" id="authModal"><div class="modal-box"><button class="close" data-close>×</button><h2>Welcome</h2><div class="tabs"><button id="loginTab" class="active">Login</button><button id="registerTab">Create account</button></div><form id="authForm"><input name="name" id="nameField" placeholder="Your name" hidden><input name="email" type="email" placeholder="Email" required><input name="password" type="password" minlength="8" placeholder="Password (8+ characters)" required><button class="primary">Continue</button></form><p id="authMessage" class="muted"></p></div></div>
<div class="modal" id="orderModal"><div class="modal-box"><button class="close" data-close>×</button><p class="eyebrow">NEW ORDER</p><h2 id="orderTitle">Order package</h2><form id="orderForm"><input name="productId" id="productId" type="hidden"><label>Game UID / Player ID</label><input name="gameUid" placeholder="Enter your correct game UID" required><label>Payment method</label><select name="paymentMethod"><option>eSewa</option><option>Khalti</option><option>Bank Transfer</option></select><label>Payment reference (optional until paid)</label><input name="paymentRef" placeholder="Transaction ID / reference"><p class="notice">This demo does not collect money. Pay only through a verified merchant checkout or the business's confirmed payment instructions.</p><button class="primary">Submit order</button></form><p id="orderMessage"></p></div></div><script src="app.js"></script></body></html>''',
"public/style.css": r''':root{--navy:#081b35;--green:#19c58a;--ink:#14243a;--muted:#708097;--bg:#f5f8fb}*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,Arial;color:var(--ink);background:var(--bg)}header{height:76px;padding:0 max(calc((100% - 1120px)/2),24px);display:flex;align-items:center;justify-content:space-between;background:white;border-bottom:1px solid #e7edf3;position:sticky;top:0;z-index:3}.brand{font-weight:900;letter-spacing:.5px;color:var(--navy);text-decoration:none}.brand span{display:inline-grid;place-items:center;background:var(--green);color:#06233a;border-radius:10px;width:36px;height:36px;margin-right:8px}nav{display:flex;gap:8px;align-items:center}button,.link{border:0;border-radius:10px;padding:11px 16px;font-weight:700;cursor:pointer;font:inherit}.primary{background:var(--green);color:#06233a}.ghost{background:transparent;color:var(--ink)}main{max-width:1120px;margin:auto;padding:30px 24px 70px}.hero{display:grid;grid-template-columns:1.2fr .8fr;gap:40px;align-items:center;padding:60px 0 75px}.eyebrow{font-size:11px;letter-spacing:2px;font-weight:900;color:#119d70}.hero h1{font-size:clamp(42px,7vw,72px);line-height:1.02;letter-spacing:-3px;margin:12px 0}.hero h1 em{color:#11ad7b;font-style:normal}.hero p:not(.eyebrow){color:var(--muted);max-width:480px;line-height:1.7}.link{display:inline-block;text-decoration:none;margin-top:16px}.hero-card{background:linear-gradient(145deg,#071a34,#123e52);color:white;border-radius:28px;padding:34px;min-height:280px;display:flex;flex-direction:column;align-items:center;justify-content:center;box-shadow:0 24px 55px #0a294326}.orb{width:100px;height:100px;border-radius:28px;background:var(--green);display:grid;place-items:center;font-size:38px;font-weight:950;color:#09233c;margin-bottom:20px;transform:rotate(-7deg)}.hero-card small{color:#b9cbd4;margin-top:7px}.chips{display:flex;gap:9px;margin-top:26px}.chips span{border:1px solid #ffffff40;border-radius:30px;padding:8px 12px;font-size:12px}.section-head{display:flex;justify-content:space-between;align-items:end;margin-bottom:20px}h2{font-size:30px;margin:5px 0 16px}.muted{color:var(--muted);font-size:13px}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}.product,.panel{background:white;border:1px solid #e6edf3;border-radius:17px;padding:20px}.product .game{font-size:12px;color:#0a9c6d;font-weight:800}.product h3{margin:10px 0 5px}.price{font-size:24px;font-weight:900;margin:18px 0}.product button{width:100%}.modal{display:none;position:fixed;inset:0;background:#06172dcc;z-index:5;align-items:center;justify-content:center;padding:18px}.modal.show{display:flex}.modal-box{position:relative;background:white;border-radius:20px;padding:28px;width:min(100%,420px);max-height:90vh;overflow:auto}.close{position:absolute;right:15px;top:12px;background:#edf2f5;font-size:22px;padding:3px 11px}.tabs{display:flex;background:#f0f4f6;border-radius:10px;padding:4px;margin:15px 0}.tabs button{flex:1;background:transparent}.tabs .active{background:white;box-shadow:0 2px 8px #0001}form{display:grid;gap:12px}input,select{width:100%;border:1px solid #dce5eb;border-radius:9px;padding:12px;font:inherit;background:white}label{font-size:13px;font-weight:700}.notice{font-size:12px;line-height:1.5;color:#78591c;background:#fff7df;padding:10px;border-radius:8px}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}.stat{background:white;border:1px solid #e6edf3;border-radius:14px;padding:16px}.stat b{display:block;font-size:26px}.admin-grid{display:grid;grid-template-columns:320px 1fr;gap:16px}.order-row{padding:12px 0;border-bottom:1px solid #e8edf1;font-size:13px}.order-row select{margin-top:7px}footer{text-align:center;padding:26px;color:var(--muted);font-size:12px;background:white}@media(max-width:760px){header{padding:0 12px;height:auto;min-height:68px;flex-wrap:wrap}nav{gap:2px}nav button{padding:8px;font-size:12px}.hero{grid-template-columns:1fr;padding:35px 0 50px}.hero-card{min-height:220px}.grid{grid-template-columns:repeat(2,1fr)}.section-head{display:block}.admin-grid{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}}@media(max-width:420px){main{padding-left:14px;padding-right:14px}.grid{grid-template-columns:1fr 1fr}.product{padding:13px}.product h3{font-size:15px}.product .price{font-size:20px}}''',
"public/app.js": r'''let token=localStorage.getItem("dp_token")||"", currentUser=null, authMode="login", products=[];
const $=s=>document.querySelector(s), api=async(url,opts={})=>{opts.headers={...(opts.headers||{}),...(token?{Authorization:"Bearer "+token}:{})};if(opts.body)opts.headers["Content-Type"]="application/json";const r=await fetch("/api"+url,opts);const d=await r.json();if(!r.ok)throw Error(d.error||"Something went wrong");return d};
function money(n){return "NPR "+Number(n).toLocaleString("en-IN")}
function showModal(id){$("#"+id).classList.add("show")}function hideModals(){document.querySelectorAll(".modal").forEach(x=>x.classList.remove("show"))}
function setAuth(){const logged=!!currentUser;$("#navAuth").hidden=logged;$("#logout").hidden=!logged;$("#navOrders").hidden=!logged;$("#navAdmin").hidden=!logged||currentUser.role!=="admin"}
async function loadProducts(){products=await api("/products");$("#products").innerHTML=products.map(p=>`<article class="product"><span class="game">${esc(p.game)}</span><h3>${esc(p.title)}</h3><p class="muted">${esc(p.description||"Instant top-up package")}</p><div class="price">${money(p.price)}</div><button class="primary" onclick="order(${p.id})">Buy package</button></article>`).join("")||"<p>No packages available.</p>"}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
window.order=id=>{if(!currentUser){showModal("authModal");return}const p=products.find(x=>x.id===id);$("#productId").value=id;$("#orderTitle").textContent=p.title+" — "+money(p.price);$("#orderMessage").textContent="";showModal("orderModal")}
async function refreshUser(){if(!token){currentUser=null;setAuth();return}try{currentUser=await api("/me")}catch{token="";localStorage.removeItem("dp_token");currentUser=null}setAuth()}
function switchMode(mode){authMode=mode;$("#nameField").hidden=mode==="login";$("#nameField").required=mode==="register";$("#loginTab").classList.toggle("active",mode==="login");$("#registerTab").classList.toggle("active",mode==="register");$("#authMessage").textContent=""}
$("#navAuth").onclick=()=>showModal("authModal");$("#navOrders").onclick=loadOrders;$("#navAdmin").onclick=loadAdmin;$("#navHome").onclick=()=>{hideSections();$("#packages").scrollIntoView({behavior:"smooth"})};$("#logout").onclick=()=>{token="";localStorage.removeItem("dp_token");currentUser=null;setAuth();alert("Logged out")};
$("#loginTab").onclick=()=>switchMode("login");$("#registerTab").onclick=()=>switchMode("register");document.querySelectorAll("[data-close]").forEach(b=>b.onclick=hideModals);document.querySelectorAll(".modal").forEach(m=>m.onclick=e=>{if(e.target===m)hideModals()});
$("#authForm").onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target),body=Object.fromEntries(f);try{const d=await api("/"+authMode,{method:"POST",body:JSON.stringify(body)});token=d.token;localStorage.setItem("dp_token",token);await refreshUser();hideModals();e.target.reset();alert("Welcome, "+currentUser.name)}catch(err){$("#authMessage").textContent=err.message}};
$("#orderForm").onsubmit=async e=>{e.preventDefault();const body=Object.fromEntries(new FormData(e.target));body.productId=Number(body.productId);try{const d=await api("/orders",{method:"POST",body:JSON.stringify(body)});$("#orderMessage").textContent=d.message;e.target.reset()}catch(err){$("#orderMessage").textContent=err.message}};
function hideSections(){$("#ordersSection").hidden=true;$("#adminSection").hidden=true}
async function loadOrders(){if(!currentUser)return;hideSections();$("#ordersSection").hidden=false;const rows=await api("/orders");$("#orders").innerHTML=rows.map(o=>`<div class="order-row"><b>#${o.id} · ${esc(o.title)}</b> — ${money(o.amount)}<br>${esc(o.game)} UID: ${esc(o.game_uid)} · ${esc(o.payment_method)}<br>Status: <b>${esc(o.status)}</b> · ${esc(o.created_at)}</div>`).join("")||"No orders yet."}
async function loadAdmin(){if(currentUser?.role!=="admin")return;hideSections();$("#adminSection").hidden=false;const [s,rows]=await Promise.all([api("/admin/summary"),api("/orders")]);$("#summary").innerHTML=[["Customers",s.users],["Orders",s.orders],["Pending",s.pending],["Completed sales",money(s.revenue)]].map(x=>`<div class="stat"><span class="muted">${x[0]}</span><b>${x[1]}</b></div>`).join("");$("#adminOrders").innerHTML=rows.map(o=>`<div class="order-row"><b>#${o.id} ${esc(o.customer)} · ${esc(o.title)}</b><br>${money(o.amount)} · UID ${esc(o.game_uid)} · ${esc(o.payment_method)}<select onchange="updateOrder(${o.id},this.value)">${["pending","processing","completed","rejected"].map(v=>`<option ${o.status===v?"selected":""}>${v}</option>`).join("")}</select></div>`).join("")||"No orders."}
window.updateOrder=async(id,status)=>{try{await api("/admin/orders/"+id,{method:"PATCH",body:JSON.stringify({status})});loadAdmin()}catch(e){alert(e.message)}};
$("#productForm").onsubmit=async e=>{e.preventDefault();const b=Object.fromEntries(new FormData(e.target));try{await api("/admin/products",{method:"POST",body:JSON.stringify(b)});e.target.reset();await loadProducts();alert("Package added")}catch(err){alert(err.message)}};
(async()=>{$("#year").textContent=new Date().getFullYear();await refreshUser();await loadProducts()})();''',
"README.md": r'''# DIGITAL PAY — starter website

A responsive game top-up portal starter for Free Fire and PUBG Mobile. Includes customer registration/login, product catalog, order submission, customer order history, admin summary, product creation, and order status management.

## Run locally
1. Install Node.js 20+ on a computer or a Node.js hosting service.
2. Copy `.env.example` to `.env`.
3. Change `JWT_SECRET` and `ADMIN_PASSWORD` to strong unique values.
4. Run `npm install`, then `npm start`.
5. Open `http://localhost:3000`.

The first run creates an admin account using `ADMIN_EMAIL` and `ADMIN_PASSWORD` from `.env`. Log in using those credentials and change them before public launch.

## Important payment note
This starter **does not process real eSewa/Khalti payments**. It records the selected payment method and optional transaction reference, and an admin must verify payment before changing an order to completed. For live payments, obtain an approved merchant account and integrate the provider's current official server-side checkout/verification API. Never put secret keys in browser JavaScript, trust a user-entered transaction reference, or mark an order paid based only on a screenshot. Keep payment verification on the server and validate provider callbacks/signatures.

## Before production
- Use HTTPS and a strong random JWT secret.
- Change the seeded admin password; disable or remove public admin bootstrap credentials.
- Add email/phone verification, password reset, CSRF protections as appropriate, audit logs, backups, and monitoring.
- Add provider-approved eSewa and Khalti payment endpoints and verify transactions server-side.
- Confirm game top-up supplier API terms and delivery process.
- Set correct package names/prices; the included prices are sample data only.
- Add privacy policy, terms, refund policy, support contacts, business registration and tax details as applicable.

## API overview
- `POST /api/register`, `POST /api/login`
- `GET /api/me`, `GET /api/products`
- `POST /api/orders`, `GET /api/orders`
- Admin: `GET /api/admin/summary`, `POST /api/admin/products`,
  `PATCH /api/admin/products/:id`, `PATCH /api/admin/orders/:id`
'''
}
for name, content in files.items():
    (root/name).write_text(content, encoding="utf-8")
zip_path = pathlib.Path("/mnt/data/DIGITAL_PAY_full_source.zip")
with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
    for p in root.rglob("*"):
        if p.is_file():
            z.write(p, p.relative_to(root.parent))
print(f"Created {zip_path} ({zip_path.stat().st_size:,} bytes) with {len(files)} files.")
