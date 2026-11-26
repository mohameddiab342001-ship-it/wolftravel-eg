FROM node:22-slim
WORKDIR /app
COPY server.js app.js ./
COPY public ./public
ENV NODE_NO_WARNINGS=1
EXPOSE 8080
CMD ["node","server.js"]
