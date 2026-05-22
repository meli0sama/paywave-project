# Tableau STRIDE — PayWave

## Composant : App Mobile

| Catégorie | Menace | Description | Impact | Criticité |
|-----------|--------|-------------|--------|-----------|
| Spoofing | Fausse app PayWave | App malveillante imitant PayWave sur stores non officiels | Vol de credentials | Haute |
| Tampering | Modification du montant | Interception et modification du montant de transaction côté client | Perte financière | Critique |
| Repudiation | Absence de logs locaux | Impossibilité de prouver une action effectuée sur l'app | Fraude non détectable | Moyenne |
| Info Disclosure | Stockage insécurisé | Tokens JWT ou données bancaires dans SharedPreferences non chiffrées | Fuite de données | Haute |
| DoS | Crash de l'app | Entrées malformées provoquant un crash côté client | Indisponibilité | Faible |
| EoP | Bypass contrôle root | App fonctionnant sur device rooté sans détection | Compromission totale | Haute |

## Composant : API Gateway

| Catégorie | Menace | Description | Impact | Criticité |
|-----------|--------|-------------|--------|-----------|
| Spoofing | Usurpation de service | Faux service se faisant passer pour l'API Gateway | Interception de trafic | Critique |
| Tampering | Injection de paramètres | Modification des paramètres de requête (montant, destinataire) | Fraude financière | Critique |
| Repudiation | Logs incomplets | Absence de corrélation des logs entre services | Non-répudiation impossible | Haute |
| Info Disclosure | Verbose error messages | Messages d'erreur révélant la stack technique | Aide à l'attaquant | Moyenne |
| DoS | Flooding / DDoS | Saturation de l'API par des milliers de requêtes | Indisponibilité totale | Haute |
| EoP | BOLA/IDOR | Accès aux données d'un autre utilisateur via manipulation d'ID | Fuite de données | Critique |

## Composant : Auth Service

| Catégorie | Menace | Description | Impact | Criticité |
|-----------|--------|-------------|--------|-----------|
| Spoofing | Credential stuffing | Utilisation de listes de credentials volés | Compromission de comptes | Haute |
| Tampering | Altération du JWT | Modification du payload JWT si signature faible | Élévation de privilèges | Critique |
| Repudiation | Absence audit log | Connexions non tracées avec IP/timestamp/device | Fraude non prouvable | Haute |
| Info Disclosure | Timing attack | Différence de temps réponse révèle si email existe | Énumération d'utilisateurs | Moyenne |
| DoS | Brute force | Attaque par force brute sur le endpoint de login | Verrouillage de comptes | Haute |
| EoP | JWT algorithm confusion | Attaque alg:none ou RS256->HS256 | Admin access | Critique |

## Composant : PostgreSQL

| Catégorie | Menace | Description | Impact | Criticité |
|-----------|--------|-------------|--------|-----------|
| Spoofing | Connexion non authentifiée | Absence d'authentification forte sur la BDD | Accès direct aux données | Critique |
| Tampering | Injection SQL | Requêtes SQL non paramétrées | Modification/suppression de données | Critique |
| Info Disclosure | Dump de la base | Exfiltration complète via SQLMap | Fuite totale des données | Critique |
| DoS | Requêtes lentes | Requêtes sans index saturant le CPU | Indisponibilité de l'app | Haute |

## Composant : KYC Service

| Catégorie | Menace | Description | Impact | Criticité |
|-----------|--------|-------------|--------|-----------|
| Info Disclosure | Fuite documents d'identité | Documents KYC non chiffrés au repos | Violation RGPD majeure | Critique |
| Tampering | Upload de fichier malveillant | Injection via fichier image (ImageTragick) | RCE sur le serveur | Critique |
| EoP | Accès croisé aux documents | Un utilisateur accède aux documents d'un autre | Violation vie privée | Critique |
