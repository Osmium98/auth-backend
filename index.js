import express from "express";
import dotenv from "dotenv";

import { signup, login, validateMfa } from "./auth.js";
import { getMfaSecret, verifyMfa } from "./mfa.js";
import { refreshAccessToken } from "./token.js";
import { verifyJwt } from "./jwtMiddleware.js";
import cors from "cors";


dotenv.config();

const app = express();
app.use(cors({
  origin: "http://localhost:3001",
  credentials: true
}));

app.use(express.json());

/* ---------------- PUBLIC ROUTES ---------------- */

/**
 * SIGN UP
 * Email + Password
 * No OTP, No MFA
 */
app.post("/signup", async (req, res) => {
  try {
    const { email, password } = req.body;
    const result = await signup(email, password);
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/**
 * LOGIN
 * Email + Password
 * May trigger MFA
 */
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const result = await login(email, password);
    res.json(result);
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
});

/**
 * LOGIN WITH MFA
 * Validate TOTP
 */
app.post("/login/mfa", async (req, res) => {
  try {
    const { email, session, otp } = req.body;
    const tokens = await validateMfa(email, session, otp);
    res.json(tokens);
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
});

/**
 * REFRESH TOKEN
 */
app.post("/token/refresh", async (req, res) => {
  try {
    const { refreshToken } = req.body;
    const tokens = await refreshAccessToken(refreshToken);
    res.json(tokens);
  } catch (err) {
    res.status(401).json({ error: "Refresh token expired or invalid" });
  }
});

/* ---------------- PROTECTED ROUTES ---------------- */

/**
 * ENABLE MFA
 * Requires Access Token
 */
app.post("/mfa/enable", verifyJwt, async (req, res) => {
  try {
    const accessToken = req.headers.authorization.split(" ")[1];
    const secret = await getMfaSecret(accessToken);
    res.json(secret);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/**
 * VERIFY MFA
 * Confirm OTP and enable MFA
 */
app.post("/mfa/verify", verifyJwt, async (req, res) => {
  try {
    const accessToken = req.headers.authorization.split(" ")[1];
    const { otp } = req.body;

    const username = req.user.cognitoUsername; // ✅ CORRECT

    if (!username) {
      return res.status(400).json({ error: "Username missing from token" });
    }

    const result = await verifyMfa(
      accessToken,
      otp,
      username
    );

    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

/**
 * TEST PROTECTED ROUTE
 */
app.get("/me", verifyJwt, (req, res) => {
  res.json({
    message: "Authenticated user",
    user: req.user
  });
});

/* ---------------- SERVER ---------------- */

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Auth server running on port ${PORT}`);
});
