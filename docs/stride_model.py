#!/usr/bin/env python3

from pytm import TM, Server, Datastore, Dataflow, Boundary, Actor, Lambda

tm = TM("PayWave Threat Model")
tm.description = "Application de paiement mobile P2P"
tm.isOrdered = True

# Frontières réseau
internet = Boundary("Internet")
dmz      = Boundary("DMZ / API Layer")
backend  = Boundary("Backend Interne")
data     = Boundary("Data Layer")

# Acteurs et composants
user        = Actor("Utilisateur Mobile", inBoundary=internet)
attacker    = Actor("Attaquant", inBoundary=internet)
mobile_app  = Server("App Mobile (iOS/Android)", inBoundary=internet)
api_gateway = Server("API Gateway", inBoundary=dmz)
auth_svc    = Server("Auth Service", inBoundary=backend)
payment_svc = Server("Payment Service", inBoundary=backend)
kyc_svc     = Server("KYC Service", inBoundary=backend)
db          = Datastore("PostgreSQL", inBoundary=data)
redis_cache = Datastore("Redis Cache", inBoundary=data)
kyc_storage = Datastore("KYC Storage (chiffré)", inBoundary=data)

# Flux de données
Dataflow(user,        mobile_app,   "Login / Paiement / QR", protocol="HTTPS")
Dataflow(mobile_app,  api_gateway,  "Requêtes JWT signées",   protocol="HTTPS/TLS1.3")
Dataflow(api_gateway, auth_svc,     "Vérification token",     protocol="gRPC/mTLS")
Dataflow(api_gateway, payment_svc,  "Initier transaction",    protocol="gRPC/mTLS")
Dataflow(api_gateway, kyc_svc,      "Upload document ID",     protocol="gRPC/mTLS")
Dataflow(auth_svc,    db,           "Lecture/écriture user",  protocol="PostgreSQL/TLS")
Dataflow(auth_svc,    redis_cache,  "Sessions / tokens",      protocol="Redis/TLS")
Dataflow(kyc_svc,     kyc_storage,  "Stockage doc chiffré",   protocol="S3/TLS")

tm.process()
EOF

python3 docs/stride_model.py --report docs/stride_report.html
