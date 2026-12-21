// Intentionally vulnerable sample Express app for CodeGuard AI testing.
// DO NOT DEPLOY THIS CODE.

const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const https = require("https");
const path = require("path");

const app = express();

// Intentional eval usage (CWE-95)
app.get("/calc", (req, res) => {
  const result = eval(req.query.expr || "1+1");
  res.json({ result });
});

// Intentional OS command injection (CWE-78)
app.get("/lookup", (req, res) => {
  exec("nslookup " + (req.query.domain || "example.com"), (err, stdout) => {
    res.type("text").send(stdout || String(err));
  });
});

// Intentional reflected XSS (CWE-79)
app.get("/greet", (req, res) => {
  const name = req.query.name || "guest";
  res.send(`<h1>Hello ${name}</h1>`);
});

// Intentional path traversal pattern (CWE-22)
app.get("/read", (req, res) => {
  const filePath = path.join("/var/data", req.query.file || "readme.txt");
  res.send(fs.readFileSync(filePath, "utf8"));
});

// Intentional disabled TLS check (CWE-295)
const agent = new https.Agent({ rejectUnauthorized: false });
module.exports = { app, agent };
