FROM node:22-alpine
WORKDIR /app
COPY package.json server.json LICENSE README.md ./
COPY bin ./bin
COPY src ./src
RUN npm install --omit=dev --ignore-scripts
USER node
ENTRYPOINT ["node", "/app/bin/presencis-mcp.mjs"]
