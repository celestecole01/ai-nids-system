FROM node:20-alpine

ARG VITE_API_BASE_URL=http://localhost:8000
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}

WORKDIR /app
COPY --chown=node:node package.json ./
USER node
RUN npm install --no-audit --no-fund
COPY --chown=node:node . .

EXPOSE 5173
# Vite dev server: simplest reliable option for a lab/demo deployment
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "5173"]
