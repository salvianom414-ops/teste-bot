const express = require("express");
const path = require("path");
const crypto = require("crypto");

const app = express();

const SECRET = "ghost_secret_key";

/* sem cache */
app.use((req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  next();
});

/* arquivos públicos */
app.use(express.static(path.join(__dirname, "public")));

/* gera token de 1 segundo */
function generateToken() {
  const expires = Date.now() + 1500;

  const hash = crypto
    .createHmac("sha256", SECRET)
    .update(String(expires))
    .digest("hex");

  return `${expires}.${hash}`;
}

/* valida token */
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

/* TOKEN */
app.get("/token", (req, res) => {
  res.json({ token: generateToken() });
});

/* AVATAR */
app.get("/avatar", (req, res) => {
  const token = req.query.token;

  if (!verify(token)) {
    return res.status(403).send("expired");
  }

  const img = path.join(__dirname, "private", "a9xKp.png");
  res.sendFile(img);
});

/* START */
app.listen(3000, () => {
  console.log("💀 SITE RODANDO http://localhost:3000");
});