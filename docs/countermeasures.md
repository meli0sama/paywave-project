# Matrice de contre-mesures — PayWave

## Référence : CVSS v3.1 — https://www.first.org/cvss/calculator/3.1

| # | Menace | CVSS | Score | Contre-mesure technique | Contre-mesure organisationnelle | Référence ASVS | Compromis accepté |
|---|--------|------|-------|------------------------|--------------------------------|----------------|-------------------|
| 1 | Injection SQL | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H | 10.0 | ORM (Prisma/Sequelize) + requêtes préparées + WAF ModSecurity | Code review obligatoire, SAST dans CI/CD (Semgrep) | V5.3.4 | Légère latence WAF (+10ms) |
| 2 | JWT volé / session hijack | AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N | 8.0 | Refresh tokens rotatifs (Redis) + binding device fingerprint + sessions 15min | Formation développeurs, audit semestriel | V3.2.1 | UX dégradée (reconnexion fréquente) |
| 3 | Fuite données KYC | AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N | 9.1 | AES-256-GCM au repos + TLS 1.3 en transit + contrôle accès RBAC | DPO nommé, notification CNIL dans 72h, DPA avec sous-traitants | V9.1.1, V8.2.1 | Coût stockage +30% |
| 4 | SIM Swap / OTP interception | AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N | 7.5 | WebAuthn/FIDO2 (passkeys) comme MFA principal | Partenariat opérateurs télécom, procédure anti-SIM swap | V2.8.4 | Onboarding complexifié |
| 5 | DDoS API | AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H | 7.5 | Rate limiting (express-rate-limit) + WAF Cloudflare + CDN | Plan de réponse incident documenté, PCA/PRA | V13.2.1 | Risque faux positifs clients légitimes |
| 6 | IDOR / BOLA | AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N | 9.1 | Vérification ownership systématique + UUIDs non séquentiels | Tests de pénétration trimestriels, bug bounty | V4.2.1 | Requêtes BDD supplémentaires |
| 7 | Credential stuffing | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N | 9.0 | MFA obligatoire + CAPTCHA + détection anomalies + have-i-been-pwned API | Politique de mots de passe forts, notifications utilisateur | V2.1.1 | Friction à la connexion |
| 8 | Secrets dans Git | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N | 9.0 | GitLeaks pre-commit hook + HashiCorp Vault + rotation automatique | Sensibilisation équipe, process d'urgence si leak détecté | V14.2.2 | Complexité gestion des secrets |
| 9 | Race condition paiement | AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N | 7.5 | Transactions DB + idempotency keys + verrou pessimiste Redis | Tests de charge avec simulation de race conditions | V13.2.6 | Légère latence sur paiements |
| 10 | Upload fichier malveillant | AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H | 9.9 | Validation MIME + sandbox antivirus (ClamAV) + renommage fichier | Revue de code sur tout endpoint d'upload | V12.2.1 | Latence traitement KYC |

## Couverture réglementaire

### PSD2 — Strong Customer Authentication (SCA)
- Exigence : authentification à 2 facteurs pour tout paiement > 30€
- Solution retenue : TOTP (RFC 6238) + WebAuthn/FIDO2
- Exemption : paiements récurrents de montant fixe (Article 14 RTS)

### RGPD — Articles clés
- Art. 25 : Privacy by Design → chiffrement KYC AES-256-GCM dès la conception
- Art. 33 : Notification violation à la CNIL dans les 72h → procédure documentée
- Art. 17 : Droit à l'oubli → procédure de suppression sécurisée des données KYC
- Art. 28 : DPA avec tout sous-traitant traitant des données personnelles

### PCI-DSS v4.0 — Exigences applicables
- Req 3 : Pas de stockage de données de carte → tokenisation via Stripe/Adyen
- Req 6 : SAST/DAST dans le pipeline CI/CD
- Req 8 : MFA pour tout accès administrateur
- Req 10 : Logs d'audit sur toutes les transactions

### ANSSI — Recommandations crypto
- Utiliser TLS 1.3 uniquement (TLS 1.0/1.1 interdits)
- Algorithmes approuvés : AES-256, SHA-256, ECDSA P-256
- Certificate pinning sur l'application mobile
