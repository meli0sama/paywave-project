const speakeasy = require('speakeasy');
const qrcode    = require('qrcode');

/**
 * Génère un secret TOTP pour un utilisateur
 */
function generateTOTPSecret(userEmail) {
  const secret = speakeasy.generateSecret({
    name:   `PayWave (${userEmail})`,
    issuer: 'PayWave',
    length: 32
  });

  return {
    base32:      secret.base32,
    otpauth_url: secret.otpauth_url
  };
}

/**
 * Génère le QR code à scanner avec Google Authenticator / Authy
 */
async function generateQRCode(otpauth_url) {
  return qrcode.toDataURL(otpauth_url);
}

/**
 * Vérifie un token TOTP soumis par l'utilisateur
 * window:1 = tolérance de ±30 secondes
 */
function verifyTOTP(token, base32Secret) {
  return speakeasy.totp.verify({
    secret:   base32Secret,
    encoding: 'base32',
    token:    token.replace(/\s/g, ''),
    window:   1
  });
}

module.exports = { generateTOTPSecret, generateQRCode, verifyTOTP };
