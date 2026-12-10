FROM node:22-alpine

WORKDIR /app

# Only the manifest is copied before install so dependency layers cache.
COPY package.json package-lock.json* ./
RUN npm ci --omit=dev

COPY server.js ./
COPY lib ./lib
COPY public ./public

# Runtime data (slot snapshots, staging, sessions) is kept outside the image.
ENV GATEWAY_DATA_DIR=/data \
    PORT=8080 \
    GATEWAY_IDLE_MS=900000 \
    NODE_ENV=production
RUN mkdir -p /data && chown -R node:node /data /app
USER node

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
