# INTENTIONALLY VULNERABLE benchmark app — local testing only.
FROM node:24-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src ./src
COPY config ./config
USER node
EXPOSE 3000
CMD ["npm", "start"]
