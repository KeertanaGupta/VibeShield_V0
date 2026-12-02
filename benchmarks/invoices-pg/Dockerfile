# INTENTIONALLY VULNERABLE benchmark app — local testing only.
FROM node:24-alpine
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci
COPY src ./src
RUN npm run build
USER node
EXPOSE 3000
CMD ["npm", "start"]
