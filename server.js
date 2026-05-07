const express = require("express");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

const SECRET = "ghost_secret_key";

/* ── SEM CACHE ── */
app.use((req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  next();
});

/* ── ARQUIVOS ESTÁTICOS ── */
app.use(express.static(path.join(__dirname, "public")));

/* ── TOKEN ── */
function generateToken() {
  const expires = Date.now() + 1500;
  const hash = crypto
    .createHmac("sha256", SECRET)
    .update(String(expires))
    .digest("hex");
  return `${expires}.${hash}`;
}

function verify(token) {
  if (!token) return false;
  const [time, hash] = token.split(".");
  if (!time || !hash) return false;
  if (Date.now() > Number(time)) return false;
  const check = crypto
    .createHmac("sha256", SECRET)
    .update(time)
    .digest("hex");
  return check === hash;
}

app.get("/token", (req, res) => {
  res.json({ token: generateToken() });
});

/* ── AVATAR ── */
app.get("/avatar", (req, res) => {
  if (!verify(req.query.token)) {
    return res.status(403).send("expired");
  }
  res.sendFile(path.join(__dirname, "private", "a9xKp.png"));
});

/* ── ROTAS DAS PÁGINAS ── */

// Site pessoal — rota principal
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Site de vendas — acessível em /loja
app.get("/loja", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "shop.html"));
});

// Alternativa: /shop
app.get("/shop", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "shop.html"));
});

/* ── START ── */
app.listen(PORT, () => {
  console.log(`💀 SITE RODANDO http://localhost:${PORT}`);
  console.log(`🛒 LOJA: http://localhost:${PORT}/loja`);
});