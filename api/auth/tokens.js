const jwt    = require('jsonwebtoken');
const crypto = require('crypto');
const redis  = require('../db/redis');

const ACCESS_TTL  = 15 * 60;        // 15 minutes (secondes)
const REFRESH_TTL = 7 * 24 * 3600;  // 7 jours (secondes)

/**
 * Émet une paire access + refresh token
 */
async function issueTokenPair(userId, deviceId) {
  const accessToken = jwt.sign(
    { sub: userId, deviceId, type: 'access', iat: Math.floor(Date.now() / 1000) },
    process.env.JWT_SECRET,
    { expiresIn: ACCESS_TTL, algorithm: 'HS256' }
  );

  const refreshToken = crypto.randomBytes(40).toString('hex');

  // Stocker en Redis avec TTL
  await redis.setEx(
    `refresh:${refreshToken}`,
    REFRESH_TTL,
    JSON.stringify({ userId, deviceId, createdAt: Date.now() })
  );

  return { accessToken, refreshToken, expiresIn: ACCESS_TTL };
}

/**
 * Rotation du refresh token (invalide l'ancien, émet un nouveau)
 */
async function rotateRefreshToken(oldToken) {
  const raw = await redis.get(`refresh:${oldToken}`);
  if (!raw) throw new Error('Refresh token invalide ou expiré');

  // Supprimer l'ancien token immédiatement (rotation)
  await redis.del(`refresh:${oldToken}`);

  const { userId, deviceId } = JSON.parse(raw);
  return issueTokenPair(userId, deviceId);
}

/**
 * Invalide tous les tokens d'un utilisateur (logout global)
 */
async function revokeAllTokens(userId) {
  const keys = await redis.keys(`refresh:*`);
  for (const key of keys) {
    const raw = await redis.get(key);
    if (raw) {
      const data = JSON.parse(raw);
      if (data.userId === userId) await redis.del(key);
    }
  }
}

/**
 * Middleware de vérification du JWT
 */
function verifyAccessToken(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token manquant' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    if (payload.type !== 'access') throw new Error('Type de token invalide');
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Token invalide ou expiré' });
  }
}

module.exports = { issueTokenPair, rotateRefreshToken, revokeAllTokens, verifyAccessToken };
