const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const axios = require("axios");
const app = express();

// --- SQL Injection ---
app.get("/user", (req, res) => {
  const userId = req.query.id;
  const sql = "SELECT * FROM users WHERE id = " + userId;
  db.query(sql, (err, results) => {
    res.send(results);
  });
});

// --- Command Injection ---
app.get("/ping", (req, res) => {
  const host = req.query.host;
  exec("ping -c 1 " + host, (err, stdout) => {
    res.send(stdout);
  });
});

// --- XSS ---
app.get("/greet", (req, res) => {
  const name = req.query.name;
  document.getElementById("greeting").innerHTML = "Hello " + name;
});

// --- Path Traversal ---
app.get("/download", (req, res) => {
  const filename = req.query.file;
  const path = "./uploads/" + filename;
  fs.readFile(path, (err, data) => {
    res.send(data);
  });
});

// --- SSRF ---
app.get("/proxy", (req, res) => {
  const target = req.query.url;
  axios.get(target).then((r) => res.send(r.data));
});

// --- Code injection ---
app.get("/calc", (req, res) => {
  const expr = req.query.expr;
  const result = eval(expr);
  res.send(String(result));
});

// --- Hardcoded secret (pattern rule): FAKE, non-functional key, test fixture only ---
const apiKey = "sk_live_51Hxyz9AbCdEfGhIjKlMnOpQrStUvWxYz";

// --- Insecure randomness (pattern rule) ---
function generateToken() {
  return Math.random().toString(36).slice(2);
}

// --- Safe examples: these should NOT be flagged ---
app.get("/safe-user", (req, res) => {
  const userId = Number(req.query.id); // coerced -> not tainted anymore
  db.query("SELECT * FROM users WHERE id = ?", [userId]);
});

app.get("/safe-greet", (req, res) => {
  const name = "static greeting, no user input involved";
  document.getElementById("greeting").innerHTML = name;
});

app.listen(3000);
