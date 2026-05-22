const crypto = require('crypto');

/**
 * Calcule un fingerprint de l'appareil à partir des headers HTTP
 */
function computeDeviceFingerprint(req) {
  const components = [
    req.headers['user-agent']       || '',
    req.headers['accept-language']  || '',
    req.headers['accept-encoding']  || '',
    req.ip
  ].join('||');

  return crypto.createHash('sha256').update(components).digest('hex');
}

/**
 * Évalue le niveau de risque d'une tentative de connexion
 * Retourne : { score, requireMFA, block, reasons }
 */
async function assessRisk(req, user, redis) {
  const fingerprint = computeDeviceFingerprint(req);
  const reasons     = [];
  let   riskScore   = 0;

  // Vérification : appareil inconnu ?
  const knownDevice = await redis.get(`device:${user.id}:${fingerprint}`);
  if (!knownDevice) {
    riskScore += 40;
    reasons.push('Nouvel appareil non reconnu');
  }

  // Vérification : changement d'IP ?
  const lastIP = await redis.get(`lastip:${user.id}`);
  if (lastIP && lastIP !== req.ip) {
    riskScore += 20;
    reasons.push(`Changement d'adresse IP (${lastIP} → ${req.ip})`);
  }

  // Vérification : heure inhabituelle (1h-5h du matin) ?
  const hour = new Date().getHours();
  if (hour >= 1 && hour <= 5) {
    riskScore += 20;
    reasons.push('Connexion à une heure inhabituelle');
  }

  // Vérification : tentatives échouées récentes ?
  const failsRaw = await redis.get(`fails:${user.id}`);
  const fails    = parseInt(failsRaw || '0');
  if (fails >= 3) {
    riskScore += 30;
    reasons.push(`${fails} tentatives échouées récentes`);
  }
  if (fails >= 10) {
    riskScore += 50;
    reasons.push('Trop de tentatives — compte bloqué temporairement');
  }

  // Mémoriser l'IP et le device pour les prochaines connexions
  await redis.setEx(`device:${user.id}:${fingerprint}`, 86400 * 30, '1');
  await redis.setEx(`lastip:${user.id}`, 86400 * 7, req.ip);

  return {
    score:      riskScore,
    requireMFA: riskScore >= 40,
    block:      riskScore >= 90,
    reasons
  };
}

/**
 * Incrémente le compteur de tentatives échouées
 */
async function recordFailedAttempt(userId, redis) {
  const key = `fails:${userId}`;
  await redis.incr(key);
  await redis.expire(key, 3600); // reset après 1 heure
}

/**
 * Réinitialise le compteur après une connexion réussie
 */
async function resetFailedAttempts(userId, redis) {
  await redis.del(`fails:${userId}`);
}

module.exports = {
  computeDeviceFingerprint,
  assessRisk,
  recordFailedAttempt,
  resetFailedAttempts
};
