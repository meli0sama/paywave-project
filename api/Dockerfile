FROM node:20-alpine

WORKDIR /app

# Copier les dépendances en premier (cache Docker)
COPY package*.json ./
RUN npm ci --only=production

# Copier le code source
COPY . .

# Créer un utilisateur non-root
RUN addgroup -S paywave && adduser -S paywave -G paywave
USER paywave

EXPOSE 3000

CMD ["node", "server.js"]
