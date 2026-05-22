const express     = require('express');
const bcrypt      = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const router      = express.Router();
const pool        = require('../db/postgres');
const redis       = require('../db/redis');
const { issueTokenPair, rotateRefreshToken } = require('../auth/tokens');
const { generateTOTPSecret, generateQRCode, verifyTOTP } = require('../auth/totp');
const { assessRisk, recordFailedAttempt, resetFailedAttempts } = require('../auth/riskEngine');

const SALT_ROUNDS = 12;

// POST /api/auth/register
router.post('/register', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email et mot de passe requis' });
    }
    if (password.length < 12) {
      return res.status(400).json({ error: 'Mot de passe trop court (min 12 caractères)' });
    }

    const hash = await bcrypt.hash(password, SALT_ROUNDS);

    const result = await pool.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email, created_at',
      [email.toLowerCase().trim(), hash]
    );

    return res.status(201).json({
      message: 'Compte créé avec succès',
      user: { id: result.rows[0].id, email: result.rows[0].email }
    });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Email déjà utilisé' });
    }
    console.error('Register error:', err);
    return res.status(500).json({ error: 'Erreur interne' });
  }
});

// POST /api/auth/login
router.post('/login', async (req, res) => {
  try {
    const { email, password, totpToken } = req.body;

    const result = await pool.query(
      'SELECT * FROM users WHERE email = $1',
      [email?.toLowerCase().trim()]
    );

    const user = result.rows[0];

    // Toujours vérifier le mot de passe même si l'utilisateur n'existe pas
    // (pour éviter le timing attack / énumération)
    const dummyHash = '$2b$12$invalidhashfordummycomparison123456';
    const validPassword = user
      ? await bcrypt.compare(password, user.password_hash)
      : await bcrypt.compare(password, dummyHash);

    if (!user || !validPassword) {
      if (user) await recordFailedAttempt(user.id, redis);
      return res.status(401).json({ error: 'Identifiants invalides' });
    }

    // Évaluation du risque
    const risk = await assessRisk(req, user, redis);

    if (risk.block) {
      return res.status(429).json({
        error: 'Compte temporairement bloqué',
        reasons: risk.reasons
      });
    }

    // MFA requis ?
    if (user.totp_enabled || risk.requireMFA) {
      if (!totpToken) {
        return res.status(200).json({
          requireMFA: true,
          mfaType: user.totp_enabled ? 'totp' : 'totp_or_webauthn',
          riskScore: risk.score,
          reasons: risk.reasons
        });
      }

      if (user.totp_enabled) {
        const validTOTP = verifyTOTP(totpToken, user.totp_secret);
        if (!validTOTP) {
          await recordFailedAttempt(user.id, redis);
          return res.status(401).json({ error: 'Code TOTP invalide' });
        }
      }
    }

    // Connexion réussie
    await resetFailedAttempts(user.id, redis);
    const deviceId = req.headers['x-device-id'] || 'unknown';
    const tokens   = await issueTokenPair(user.id, deviceId);

    // Log d'audit
    await pool.query(
      'INSERT INTO audit_logs (user_id, action, ip_address, success, metadata) VALUES ($1, $2, $3, $4, $5)',
      [user.id, 'login', req.ip, true, JSON.stringify({ riskScore: risk.score })]
    );

    return res.json({
      message:      'Connexion réussie',
      ...tokens,
      riskScore:    risk.score
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Erreur interne' });
  }
});

// POST /api/auth/refresh
router.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) return res.status(400).json({ error: 'Refresh token manquant' });

    const tokens = await rotateRefreshToken(refreshToken);
    return res.json(tokens);
  } catch (err) {
    return res.status(401).json({ error: err.message });
  }
});

// POST /api/auth/mfa/setup — activer le TOTP
router.post('/mfa/setup', require('../auth/tokens').verifyAccessToken, async (req, res) => {
  try {
    const user = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.sub]);
    if (!user.rows[0]) return res.status(404).json({ error: 'Utilisateur non trouvé' });

    const { base32, otpauth_url } = generateTOTPSecret(user.rows[0].email);
    const qrCode = await generateQRCode(otpauth_url);

    // Stocker temporairement le secret (avant confirmation)
    await redis.setEx(`totp_setup:${req.user.sub}`, 600, base32);

    return res.json({
      message: 'Scanner ce QR code avec Google Authenticator ou Authy',
      qrCode,
      manualCode: base32
    });
  } catch (err) {
    console.error('MFA setup error:', err);
    return res.status(500).json({ error: 'Erreur interne' });
  }
});

// POST /api/auth/mfa/confirm — confirmer l'activation TOTP
router.post('/mfa/confirm', require('../auth/tokens').verifyAccessToken, async (req, res) => {
  try {
    const { token } = req.body;
    const secret   = await redis.get(`totp_setup:${req.user.sub}`);

    if (!secret) return res.status(400).json({ error: 'Session d\'activation expirée' });

    if (!verifyTOTP(token, secret)) {
      return res.status(400).json({ error: 'Code invalide, vérifier votre application' });
    }

    await pool.query(
      'UPDATE users SET totp_secret = $1, totp_enabled = TRUE WHERE id = $2',
      [secret, req.user.sub]
    );
    await redis.del(`totp_setup:${req.user.sub}`);

    return res.json({ message: 'MFA TOTP activé avec succès' });
  } catch (err) {
    console.error('MFA confirm error:', err);
    return res.status(500).json({ error: 'Erreur interne' });
  }
});

module.exports = router;
