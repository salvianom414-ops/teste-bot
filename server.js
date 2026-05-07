const express = require("express");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;

// ── SUPABASE ──
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);

const SECRET = process.env.JWT_SECRET || "ghost_secret_key";

app.use(express.json());
app.use((req, res, next) => { res.setHeader("Cache-Control", "no-store"); next(); });
app.use(express.static(path.join(__dirname, "public")));

// ── TOKEN AVATAR ──
function generateToken() {
  const expires = Date.now() + 1500;
  const hash = crypto.createHmac("sha256", SECRET).update(String(expires)).digest("hex");
  return `${expires}.${hash}`;
}
function verify(token) {
  if (!token) return false;
  const [time, hash] = token.split(".");
  if (!time || !hash || Date.now() > Number(time)) return false;
  return crypto.createHmac("sha256", SECRET).update(time).digest("hex") === hash;
}
app.get("/token", (req, res) => res.json({ token: generateToken() }));
app.get("/avatar", (req, res) => {
  if (!verify(req.query.token)) return res.status(403).send("expired");
  res.sendFile(path.join(__dirname, "private", "a9xKp.png"));
});

// ── MIDDLEWARE JWT ──
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ erro: "Não autorizado" });
  try {
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ erro: "Token inválido" });
  }
}

// ── CADASTRO ──
app.post("/api/cadastro", async (req, res) => {
  const { nome, email, senha } = req.body;
  if (!nome || !email || !senha)
    return res.status(400).json({ erro: "Preencha todos os campos" });

  const hash = await bcrypt.hash(senha, 10);
  const { data, error } = await supabase
    .from("usuarios")
    .insert([{ nome, email, senha: hash }])
    .select();

  if (error) return res.status(400).json({ erro: "Email já cadastrado" });
  res.json({ ok: true, usuario: { id: data[0].id, nome, email } });
});

// ── LOGIN ──
app.post("/api/login", async (req, res) => {
  const { email, senha } = req.body;
  const { data } = await supabase
    .from("usuarios")
    .select("*")
    .eq("email", email)
    .single();

  if (!data || !(await bcrypt.compare(senha, data.senha)))
    return res.status(401).json({ erro: "Email ou senha inválidos" });

  const token = jwt.sign({ id: data.id, nome: data.nome, email }, SECRET, { expiresIn: "7d" });
  res.json({ ok: true, token, nome: data.nome });
});

// ── CRIAR PEDIDO ──
app.post("/api/pedido", authMiddleware, async (req, res) => {
  const { produto, valor } = req.body;
  const { data, error } = await supabase
    .from("pedidos")
    .insert([{ usuario_id: req.user.id, produto, valor, status: "aguardando_pix" }])
    .select();

  if (error) return res.status(500).json({ erro: "Erro ao criar pedido" });
  res.json({ ok: true, pedido: data[0] });
});

// ── MEUS PEDIDOS ──
app.get("/api/meus-pedidos", authMiddleware, async (req, res) => {
  const { data } = await supabase
    .from("pedidos")
    .select("*")
    .eq("usuario_id", req.user.id)
    .order("criado_em", { ascending: false });

  res.json({ pedidos: data });
});

// ── CONFIRMAR PAGAMENTO (admin) ──
app.patch("/api/pedido/:id/confirmar", authMiddleware, async (req, res) => {
  // Em produção: verificar se é admin
  const { data } = await supabase
    .from("pedidos")
    .update({ status: "pago" })
    .eq("id", req.params.id)
    .select();

  res.json({ ok: true, pedido: data[0] });
});

// ── PÁGINAS ──
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.get("/loja", (req, res) => res.sendFile(path.join(__dirname, "public", "shop.html")));
app.get("/shop", (req, res) => res.sendFile(path.join(__dirname, "public", "shop.html")));

app.listen(PORT, () => {
  console.log(`💀 SITE RODANDO http://localhost:${PORT}`);
  console.log(`🛒 LOJA: http://localhost:${PORT}/loja`);
});