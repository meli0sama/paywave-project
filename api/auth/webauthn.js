const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} = require('@simplewebauthn/server');

const RP_NAME = 'PayWave';
const RP_ID   = process.env.RP_ID   || 'localhost';
const ORIGIN  = process.env.ORIGIN  || 'http://localhost:3000';

/**
 * Étape 1 d'enregistrement : génère les options à envoyer au client
 */
async function startRegistration(user, redis) {
  const options = await generateRegistrationOptions({
    rpName:    RP_NAME,
    rpID:      RP_ID,
    userID:    user.id,
    userName:  user.email,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey:     'preferred',
      userVerification: 'required'  // biométrie obligatoire
    }
  });

  // Stocker le challenge en Redis (expire dans 5 minutes)
  await redis.setEx(
    `webauthn:reg:${user.id}`,
    300,
    options.challenge
  );

  return options;
}

/**
 * Étape 2 d'enregistrement : vérifie la réponse du client
 */
async function finishRegistration(user, response, redis) {
  const expectedChallenge = await redis.get(`webauthn:reg:${user.id}`);
  if (!expectedChallenge) throw new Error('Challenge expiré, recommencer');

  const verification = await verifyRegistrationResponse({
    response,
    expectedChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID:   RP_ID
  });

  if (!verification.verified) throw new Error('Vérification WebAuthn échouée');

  await redis.del(`webauthn:reg:${user.id}`);
  return verification.registrationInfo;
}

/**
 * Étape 1 d'authentification : génère le challenge
 */
async function startAuthentication(user, redis) {
  const options = await generateAuthenticationOptions({
    rpID:             RP_ID,
    userVerification: 'required',
    allowCredentials: user.webauthn_credentials.map(c => ({
      id:   c.credentialID,
      type: 'public-key'
    }))
  });

  await redis.setEx(`webauthn:auth:${user.id}`, 300, options.challenge);
  return options;
}

/**
 * Étape 2 d'authentification : vérifie la réponse du client
 */
async function finishAuthentication(user, response, redis) {
  const expectedChallenge = await redis.get(`webauthn:auth:${user.id}`);
  if (!expectedChallenge) throw new Error('Challenge expiré');

  const credential = user.webauthn_credentials.find(
    c => c.credentialID === response.id
  );
  if (!credential) throw new Error('Credential inconnu');

  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID:   RP_ID,
    authenticator:  credential
  });

  if (!verification.verified) throw new Error('Authentification WebAuthn échouée');

  await redis.del(`webauthn:auth:${user.id}`);
  return verification.authenticationInfo;
}

module.exports = {
  startRegistration, finishRegistration,
  startAuthentication, finishAuthentication
};
