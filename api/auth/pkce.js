const crypto = require('crypto');

/**
 * Génère un code_verifier aléatoire (RFC 7636)
 * Longueur : 43-128 caractères base64url
 */
function generateCodeVerifier() {
  return crypto.randomBytes(32).toString('base64url');
}

/**
 * Génère le code_challenge depuis le verifier
 * Méthode S256 : SHA-256(verifier) encodé en base64url
 */
function generateCodeChallenge(verifier) {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

/**
 * Vérifie que le verifier correspond au challenge stocké
 */
function verifyCodeChallenge(verifier, storedChallenge) {
  const computed = generateCodeChallenge(verifier);
  // Comparaison en temps constant pour éviter les timing attacks
  return crypto.timingSafeEqual(
    Buffer.from(computed),
    Buffer.from(storedChallenge)
  );
}

module.exports = { generateCodeVerifier, generateCodeChallenge, verifyCodeChallenge };
