
require("dotenv").config();

const express = require("express");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();

app.use(express.json());
app.use(require("cors")());

const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

const hash = value =>
  crypto.createHash("sha256").update(value).digest("hex");

async function setup() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS access_keys (
      id SERIAL PRIMARY KEY,
      key_hash TEXT UNIQUE NOT NULL,
      label TEXT DEFAULT '',
      status TEXT DEFAULT 'active',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL
    )
  `);
}

function adminOnly(req, res, next) {
  const supplied = req.headers.authorization || "";
  const expected = "Bearer " + process.env.ADMIN_SECRET;

  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  if (!process.env.ADMIN_SECRET ||
      a.length !== b.length ||
      !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  next();
}

app.get("/", (req, res) => {
  res.json({
    name: "SAYA ADMIN API",
    status: "online"
  });
});

// Generate access key
app.post("/admin/keys", adminOnly, async (req, res) => {
  try {
    const days = Number(req.body.days);
    const label = String(req.body.label || "").slice(0, 80);

    if (!Number.isFinite(days) || days <= 0 || days > 3650) {
      return res.status(400).json({
        error: "Days must be between 1 and 3650"
      });
    }

    const key = "SAYA-" +
      crypto.randomBytes(24).toString("hex").toUpperCase();

    const expiry = new Date(
      Date.now() + days * 86400000
    );

    const result = await db.query(
      `INSERT INTO access_keys
       (key_hash, label, expires_at)
       VALUES ($1, $2, $3)
       RETURNING id, label, status, expires_at`,
      [hash(key), label, expiry]
    );

    res.status(201).json({
      message: "Key created",
      key,
      details: result.rows[0]
    });

  } catch (error) {
    res.status(500).json({ error: "Key generation failed" });
  }
});

// List keys
app.get("/admin/keys", adminOnly, async (req, res) => {
  const result = await db.query(
    `SELECT id, label, status, created_at, expires_at
     FROM access_keys ORDER BY id DESC`
  );

  res.json(result.rows);
});

// Revoke key
app.post("/admin/keys/:id/revoke", adminOnly, async (req, res) => {
  const result = await db.query(
    `UPDATE access_keys SET status = 'revoked'
     WHERE id = $1 RETURNING id`,
    [req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ error: "Key not found" });
  }

  res.json({ message: "Key revoked" });
});

// Validate key
app.post("/keys/validate", async (req, res) => {
  const key = String(req.body.key || "");

  if (!key || key.length > 100) {
    return res.status(400).json({ valid: false });
  }

  const result = await db.query(
    `SELECT id FROM access_keys
     WHERE key_hash = $1
     AND status = 'active'
     AND expires_at > NOW()`,
    [hash(key)]
  );

  res.json({ valid: result.rowCount > 0 });
});

const port = process.env.PORT || 3000;

setup().then(() => {
  app.listen(port, () => {
    console.log("SAYA ADMIN running on " + port);
  });
}).catch(error => {
  console.error("Database setup failed:", error);
  process.exit(1);
});
