const express = require("express");
const bodyParser = require("body-parser");
const session = require("express-session");
const path = require("path");
const https = require("https");
const fs = require("fs");
const db = require("./config/database"); // Import connection pool

const app = express();
const PORT = 3000;

// HTTPS Configuration
const sslOptions = {
  key: fs.readFileSync("key.pem"),
  cert: fs.readFileSync("cert.pem"),
};

app.set("view engine", "ejs");
app.use(express.static(path.join(__dirname, "public")));
app.use(bodyParser.urlencoded({ extended: true }));
app.use(
  session({ secret: "gv_secret_ssl", resave: false, saveUninitialized: true })
);

// Middleware: Log requests for ML detection
app.use((req, res, next) => {
  if (req.method === "POST" || (req.method === "GET" && req.query.keyword)) {
    const payload =
      req.method === "POST"
        ? JSON.stringify(req.body)
        : JSON.stringify(req.query);
    const logData = `${new Date().toISOString()} | ${req.ip} | ${
      req.method
    } | ${req.originalUrl} | ${payload}\n`;
    fs.appendFile("access.log", logData, () => {});
  }
  next();
});

// --- ROUTES ---

app.get("/", (req, res) => res.render("login", { error: null }));
app.get("/auth/logout", (req, res) => {
  req.session.destroy();
  res.redirect("/");
});

// Login Handler
app.post("/auth/login", async (req, res) => {
  const { username, password } = req.body;
  try {
    // Vulnerable login logic (Demo purpose)
    const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    const [rows] = await db.query(query);

    if (rows.length > 0) {
      req.session.user = rows[0];
      return res.redirect("/dashboard");
    }
    res.render("login", { error: "Invalid Credentials" });
  } catch (err) {
    res.render("login", { error: "System Error" });
  }
});

// Dashboard Handler
app.get("/dashboard", async (req, res) => {
  if (!req.session.user) return res.redirect("/");
  try {
    let query, params;
    if (req.session.user.role === "admin") {
      query = "SELECT * FROM students ORDER BY id DESC";
      params = [];
    } else {
      query = "SELECT * FROM students WHERE student_code = ?";
      params = [req.session.user.username];
    }
    const [students] = await db.query(query, params);
    res.render("dashboard", {
      user: req.session.user,
      students,
      results: null,
      mode: null,
      debug: null,
    });
  } catch (err) {
    res.send("DB Error");
  }
});

// V1: Legacy Search (Vulnerable to SQLi)
app.post("/search/v1", async (req, res) => {
  const { keyword } = req.body;
  const { role, username } = req.session.user;

  // BAD PRACTICE: String Concatenation
  let query;
  if (role === "admin") {
    query = `SELECT * FROM students WHERE fullname LIKE '%${keyword}%' OR subject LIKE '%${keyword}%'`;
  } else {
    query = `SELECT * FROM students WHERE student_code = '${username}' AND subject LIKE '%${keyword}'`;
  }

  try {
    const [rows] = await db.query(query);

    // Refresh base data
    let mainQuery =
      role === "admin"
        ? "SELECT * FROM students"
        : "SELECT * FROM students WHERE student_code = ?";
    let mainParams = role === "admin" ? [] : [username];
    const [myGrades] = await db.query(mainQuery, mainParams);

    res.render("dashboard", {
      user: req.session.user,
      students: myGrades,
      results: rows,
      mode: "Legacy Search (HTTPS)",
      debug: query,
    });
  } catch (err) {
    res.send(err.message);
  }
});

// V2: Secure Search (Patched)
app.post("/search/v2", async (req, res) => {
  const { keyword } = req.body;
  const { role, username } = req.session.user;

  // GOOD PRACTICE: Prepared Statements
  let query, params;
  if (role === "admin") {
    query = "SELECT * FROM students WHERE fullname LIKE ? OR subject LIKE ?";
    params = [`%${keyword}%`, `%${keyword}%`];
  } else {
    query = "SELECT * FROM students WHERE student_code = ? AND subject LIKE ?";
    params = [username, `%${keyword}%`];
  }

  try {
    const [rows] = await db.query(query, params);

    // Refresh base data
    let mainQuery =
      role === "admin"
        ? "SELECT * FROM students"
        : "SELECT * FROM students WHERE student_code = ?";
    let mainParams = role === "admin" ? [] : [username];
    const [myGrades] = await db.query(mainQuery, mainParams);

    res.render("dashboard", {
      user: req.session.user,
      students: myGrades,
      results: rows,
      mode: "Secure Search (HTTPS)",
      debug: "Prepared Statement Executed",
    });
  } catch (err) {
    res.send(err.message);
  }
});

// Start HTTPS Server
https.createServer(sslOptions, app).listen(PORT, () => {
  console.log(`[HTTPS] Server running at https://localhost:${PORT}`);
});
