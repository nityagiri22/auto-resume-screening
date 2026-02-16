// backend/routes/auth.js
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const db = require("../db/db");

const router = express.Router();

function isValidEmail(email) {
  return (
    typeof email === "string" && email.includes("@") && email.includes(".")
  );
}

// POST /auth/register
router.post("/register", async (req, res) => {
  try {
    const { username, email, password } = req.body || {};

    if (!username || !email || !password) {
      return res
        .status(400)
        .json({ message: "Missing username, email, or password." });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ message: "Invalid email format." });
    }
    if (String(password).length < 6) {
      return res
        .status(400)
        .json({ message: "Password must be at least 6 characters." });
    }

    db.get(
      "SELECT id FROM users WHERE email = ?",
      [email],
      async (err, row) => {
        if (err)
          return res
            .status(500)
            .json({ message: "DB error", error: err.message });
        if (row)
          return res.status(409).json({ message: "User already exists" });

        const password_hash = await bcrypt.hash(password, 10);

        db.run(
          "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
          [username, email, password_hash],
          function (err2) {
            if (err2)
              return res
                .status(500)
                .json({ message: "DB insert error", error: err2.message });

            return res.status(201).json({
              message: "Account created.",
              user: { id: this.lastID, username, email },
            });
          },
        );
      },
    );
  } catch (e) {
    return res.status(500).json({ message: "Server error", error: e.message });
  }
});

// POST /auth/login
router.post("/login", (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (!email || !password) {
      return res.status(400).json({ message: "Missing email or password." });
    }

    db.get(
      "SELECT id, username, email, password_hash FROM users WHERE email = ?",
      [email],
      async (err, user) => {
        if (err)
          return res
            .status(500)
            .json({ message: "DB error", error: err.message });
        if (!user)
          return res.status(401).json({ message: "Invalid credentials" });

        const ok = await bcrypt.compare(password, user.password_hash);
        if (!ok)
          return res.status(401).json({ message: "Invalid credentials" });

        const token = jwt.sign(
          { id: user.id, email: user.email },
          process.env.JWT_SECRET,
          { expiresIn: "7d" },
        );

        return res.json({
          token,
          user: { id: user.id, username: user.username, email: user.email },
        });
      },
    );
  } catch (e) {
    return res.status(500).json({ message: "Server error", error: e.message });
  }
});

module.exports = router;
