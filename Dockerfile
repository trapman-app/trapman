FROM node:20-alpine
WORKDIR /app
COPY package.json LICENSE NOTICE ./
COPY src ./src
RUN mkdir /data && chown node:node /data
USER node
ENV TRAP_HOST=0.0.0.0 DASH_HOST=0.0.0.0 TRAP_DATA_DIR=/data
VOLUME /data
EXPOSE 8088 9091
CMD ["node", "src/main.js"]
