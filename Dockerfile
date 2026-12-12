FROM node:22-slim
WORKDIR /app
COPY . .
RUN npm install --prefix server && npm install --prefix client --include=dev && npm run build --prefix client
ENV NODE_ENV=production DATA_DIR=/data PORT=4000
EXPOSE 4000
CMD ["node","server/src/index.js"]
