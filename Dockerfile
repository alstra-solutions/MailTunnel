FROM node:24-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build
FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --no-audit
COPY --from=build /app/dist ./dist
COPY package.json *.js ./
COPY disposable ./disposable
USER node
EXPOSE 3000 2465
CMD ["node","server.js"]
