"""Plantillas de artefactos de configuración y dependencias de microservicios.

Incluye application.yml / application.properties (Spring), Dockerfile,
docker-compose.yml, .env, package.json, requirements.txt, fragmentos de pom.xml,
especificaciones OpenAPI y configuración de gateways (Spring Cloud Gateway, Kong).
"""
from __future__ import annotations


def _t(id_, cwe, language, framework, artifact_type, code, pair=None, **extra):
    d = {
        "id": id_,
        "cwe": cwe,
        "language": language,
        "framework": framework,
        "artifact_type": artifact_type,
        "code": code,
    }
    if pair:
        d["pair"] = pair
    d.update(extra)
    return d


TEMPLATES: list[dict] = [
    # =====================================================================
    # CWE-16  Configuración de seguridad incorrecta
    # =====================================================================
    _t("cfg-misc-01", "CWE-16", "dockerfile", "docker", "config", r'''
FROM python:3.12.8-slim
WORKDIR /app
<<noise>>
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV <<svc>>_PORT=<<port>>
EXPOSE <<port>>
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "<<port>>"]
'''),
    _t("cfg-safe-misc-01", "NONE", "dockerfile", "docker", "config", r'''
FROM python:3.12.8-slim
WORKDIR /app
<<noise>>
RUN groupadd --system app && useradd --system --gid app --no-create-home app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=app:app . .
ENV <<svc>>_PORT=<<port>>
USER app
EXPOSE <<port>>
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "<<port>>"]
''', pair="CWE-16"),

    _t("cfg-misc-02", "CWE-16", "dockerfile", "docker", "config", r'''
FROM node:20.18.1-alpine
WORKDIR /usr/src/<<host>>
COPY package*.json ./
RUN npm ci --omit=dev
COPY dist ./dist
<<noise>>
USER root
ENV NODE_ENV=production
EXPOSE <<port>>
CMD ["node", "dist/main.js"]
'''),
    _t("cfg-safe-misc-02", "NONE", "dockerfile", "docker", "config", r'''
FROM node:20.18.1-alpine
WORKDIR /usr/src/<<host>>
COPY --chown=node:node package*.json ./
RUN npm ci --omit=dev
COPY --chown=node:node dist ./dist
<<noise>>
USER node
ENV NODE_ENV=production
EXPOSE <<port>>
CMD ["node", "dist/main.js"]
''', pair="CWE-16"),

    _t("cfg-misc-03", "CWE-16", "yaml", "compose", "config", r'''
services:
  <<host>>:
    image: registry.internal/<<host>>:1.8.3
    restart: unless-stopped
    privileged: true
    environment:
      SPRING_PROFILES_ACTIVE: prod
      DB_HOST: postgres
    <<noise>>
    ports:
      - "<<port>>:<<port>>"
    volumes:
      - ./logs:/var/log/<<host>>
'''),
    _t("cfg-safe-misc-03", "NONE", "yaml", "compose", "config", r'''
services:
  <<host>>:
    image: registry.internal/<<host>>:1.8.3
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      SPRING_PROFILES_ACTIVE: prod
      DB_HOST: postgres
    <<noise>>
    ports:
      - "<<port>>:<<port>>"
    tmpfs:
      - /tmp
''', pair="CWE-16"),

    _t("cfg-misc-04", "CWE-16", "yaml", "compose", "config", r'''
services:
  <<svc>>:
    build: ./<<host>>
    network_mode: host
    environment:
      - PORT=<<port>>
      - <<Entity>>_SERVICE_URL=http://localhost:8082
    <<noise>>
    depends_on:
      - <<db>>-db
'''),
    _t("cfg-safe-misc-04", "NONE", "yaml", "compose", "config", r'''
services:
  <<svc>>:
    build: ./<<host>>
    networks:
      - backend
    environment:
      - PORT=<<port>>
      - <<Entity>>_SERVICE_URL=http://<<entity>>-service:8082
    <<noise>>
    depends_on:
      - <<db>>-db
networks:
  backend:
    internal: true
''', pair="CWE-16"),

    _t("cfg-misc-05", "CWE-16", "yaml", "compose", "config", r'''
services:
  postgres:
    image: postgres:16.4
    environment:
      POSTGRES_DB: <<db>>
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    ports:
      - "5432:5432"
  mongo:
    image: mongo:7.0.14
    ports:
      - "0.0.0.0:27017:27017"
  redis:
    image: redis:7.4-alpine
    <<noise>>
    ports:
      - "6379:6379"
'''),
    _t("cfg-safe-misc-05", "NONE", "yaml", "compose", "config", r'''
services:
  postgres:
    image: postgres:16.4
    environment:
      POSTGRES_DB: <<db>>
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    expose:
      - "5432"
    networks: [data]
  redis:
    image: redis:7.4-alpine
    <<noise>>
    expose:
      - "6379"
    networks: [data]
networks:
  data:
    internal: true
''', pair="CWE-16"),

    _t("cfg-misc-06", "CWE-16", "properties", "spring", "config", r'''
spring.application.name=<<host>>
server.port=<<port>>
<<noise>>
management.endpoints.web.exposure.include=*
management.endpoint.health.show-details=always
management.endpoint.env.enabled=true
management.endpoint.heapdump.enabled=true
'''),
    _t("cfg-safe-misc-06", "NONE", "properties", "spring", "config", r'''
spring.application.name=<<host>>
server.port=<<port>>
<<noise>>
management.endpoints.web.exposure.include=health,info
management.endpoint.health.show-details=when-authorized
management.endpoint.health.roles=ACTUATOR_ADMIN
management.server.port=9<<num>>1
''', pair="CWE-16"),

    _t("cfg-misc-07", "CWE-16", "yaml", "spring", "config", r'''
spring:
  datasource:
    url: jdbc:h2:mem:<<db>>;DB_CLOSE_DELAY=-1
    driver-class-name: org.h2.Driver
  h2:
    console:
      enabled: true
      path: /h2-console
      settings:
        web-allow-others: true
  <<noise>>
  jpa:
    hibernate:
      ddl-auto: update
'''),
    _t("cfg-safe-misc-07", "NONE", "yaml", "spring", "config", r'''
spring:
  datasource:
    url: jdbc:postgresql://${DB_HOST}:5432/<<db>>
    username: ${DB_USER}
    password: ${DB_PASSWORD}
  h2:
    console:
      enabled: false
  <<noise>>
  jpa:
    hibernate:
      ddl-auto: validate
''', pair="CWE-16"),

    _t("cfg-misc-08", "CWE-16", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      globalcors:
        cors-configurations:
          '[/**]':
            allowedOrigins: "*"
            allowedMethods: "*"
            allowedHeaders: "*"
            allowCredentials: true
      <<noise>>
      routes:
        - id: <<entity>>
          uri: lb://<<host>>
          predicates:
            - Path=/api/<<entity>>/**
'''),
    _t("cfg-safe-misc-08", "NONE", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      globalcors:
        cors-configurations:
          '[/**]':
            allowedOrigins:
              - "https://app.<<entity>>.example.com"
              - "https://admin.<<entity>>.example.com"
            allowedMethods: [GET, POST, PUT, DELETE]
            allowedHeaders: [Authorization, Content-Type]
            allowCredentials: true
      <<noise>>
      routes:
        - id: <<entity>>
          uri: lb://<<host>>
          predicates:
            - Path=/api/<<entity>>/**
''', pair="CWE-16"),

    _t("cfg-misc-09", "CWE-16", "properties", "generic", "config", r'''
APP_ENV=production
<<noise>>
DEBUG=True
FLASK_DEBUG=1
ALLOWED_HOSTS=*
SERVICE_NAME=<<host>>
PORT=<<port>>
LOG_LEVEL=info
'''),
    _t("cfg-safe-misc-09", "NONE", "properties", "generic", "config", r'''
APP_ENV=production
<<noise>>
DEBUG=False
FLASK_DEBUG=0
ALLOWED_HOSTS=<<host>>.internal,api.example.com
SERVICE_NAME=<<host>>
PORT=<<port>>
LOG_LEVEL=info
''', pair="CWE-16"),

    _t("cfg-misc-10", "CWE-16", "yaml", "generic", "config", r'''
openapi: 3.0.3
info:
  title: <<Entities>> API
  version: 1.4.0
servers:
  - url: https://api.example.com/v1
paths:
  /<<entity>>/{<<idVar>>}:
    get:
      operationId: get<<Entity>>
      parameters:
        - name: <<idVar>>
          in: path
          required: true
          schema: { type: string }
      responses:
        "200": { description: OK }
    delete:
      operationId: delete<<Entity>>
      responses:
        "204": { description: Deleted }
'''),
    _t("cfg-safe-misc-10", "NONE", "yaml", "generic", "config", r'''
openapi: 3.0.3
info:
  title: <<Entities>> API
  version: 1.4.0
servers:
  - url: https://api.example.com/v1
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
paths:
  /<<entity>>/{<<idVar>>}:
    get:
      operationId: get<<Entity>>
      responses:
        "200": { description: OK }
        "401": { description: Unauthorized }
''', pair="CWE-16"),

    # =====================================================================
    # CWE-798  Credenciales embebidas
    # =====================================================================
    _t("cfg-secret-01", "CWE-798", "yaml", "spring", "config", r'''
spring:
  datasource:
    url: jdbc:postgresql://<<host>>-db:5432/<<db>>
    username: <<svc>>
    password: <<password>>
  <<noise>>
app:
  jwt:
    secret: <<secret>>
    expiration-ms: 3600000
'''),
    _t("cfg-safe-secret-01", "NONE", "yaml", "spring", "config", r'''
spring:
  datasource:
    url: jdbc:postgresql://<<host>>-db:5432/<<db>>
    username: ${DB_USERNAME}
    password: ${DB_PASSWORD}
  <<noise>>
app:
  jwt:
    secret: ${JWT_SECRET}
    expiration-ms: 3600000
''', pair="CWE-798"),

    _t("cfg-secret-02", "CWE-798", "properties", "spring", "config", r'''
spring.datasource.url=jdbc:mysql://<<host>>:3306/<<db>>
spring.datasource.username=<<db>>_app
spring.datasource.password=<<password>>
<<noise>>
payments.stripe.api-key=<<secret>>
payments.stripe.webhook-url=https://<<ext_host>>/hooks
'''),
    _t("cfg-safe-secret-02", "NONE", "properties", "spring", "config", r'''
spring.datasource.url=jdbc:mysql://<<host>>:3306/<<db>>
spring.datasource.username=${MYSQL_USER}
spring.datasource.password=${MYSQL_PASSWORD}
<<noise>>
payments.stripe.api-key=${STRIPE_API_KEY}
payments.stripe.webhook-url=https://<<ext_host>>/hooks
''', pair="CWE-798"),

    _t("cfg-secret-03", "CWE-798", "yaml", "compose", "config", r'''
services:
  <<host>>:
    image: registry.internal/<<host>>:2.3.0
    environment:
      DATABASE_URL: postgres://<<svc>>:<<password>>@postgres:5432/<<db>>
      JWT_SECRET: <<secret>>
      <<noise>>
      SERVICE_PORT: "<<port>>"
    depends_on:
      - postgres
'''),
    _t("cfg-safe-secret-03", "NONE", "yaml", "compose", "config", r'''
services:
  <<host>>:
    image: registry.internal/<<host>>:2.3.0
    environment:
      DATABASE_URL: ${DATABASE_URL}
      JWT_SECRET_FILE: /run/secrets/jwt_secret
      <<noise>>
      SERVICE_PORT: "<<port>>"
    secrets:
      - jwt_secret
secrets:
  jwt_secret:
    external: true
''', pair="CWE-798"),

    _t("cfg-secret-04", "CWE-798", "properties", "generic", "config", r'''
NODE_ENV=production
PORT=<<port>>
<<noise>>
DB_HOST=<<host>>-db
DB_NAME=<<db>>
DB_PASSWORD=<<password>>
JWT_SECRET=<<secret>>
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
'''),
    _t("cfg-safe-secret-04", "NONE", "properties", "generic", "config", r'''
NODE_ENV=production
PORT=<<port>>
<<noise>>
DB_HOST=<<host>>-db
DB_NAME=<<db>>
DB_PASSWORD=
JWT_SECRET=
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
''', pair="CWE-798"),

    _t("cfg-secret-05", "CWE-798", "dockerfile", "docker", "config", r'''
FROM eclipse-temurin:21.0.5_11-jre-alpine
WORKDIR /opt/<<host>>
COPY target/<<host>>.jar app.jar
ENV SPRING_PROFILES_ACTIVE=prod
ENV PARTNER_API_KEY=<<secret>>
ENV DB_PASSWORD=<<password>>
<<noise>>
USER 1001
EXPOSE <<port>>
ENTRYPOINT ["java", "-jar", "app.jar"]
'''),
    _t("cfg-safe-secret-05", "NONE", "dockerfile", "docker", "config", r'''
FROM eclipse-temurin:21.0.5_11-jre-alpine
WORKDIR /opt/<<host>>
COPY target/<<host>>.jar app.jar
ENV SPRING_PROFILES_ACTIVE=prod
ENV PARTNER_API_BASE_URL=https://<<ext_host>>
<<noise>>
USER 1001
EXPOSE <<port>>
ENTRYPOINT ["java", "-jar", "app.jar"]
''', pair="CWE-798"),

    _t("cfg-secret-06", "CWE-798", "yaml", "spring", "config", r'''
spring:
  security:
    oauth2:
      client:
        registration:
          <<svc>>:
            client-id: <<host>>-client
            client-secret: <<secret>>
            authorization-grant-type: client_credentials
            scope: <<entity>>.read
        <<noise>>
        provider:
          <<svc>>:
            token-uri: https://auth.example.com/oauth2/token
'''),
    _t("cfg-safe-secret-06", "NONE", "yaml", "spring", "config", r'''
spring:
  security:
    oauth2:
      client:
        registration:
          <<svc>>:
            client-id: ${OAUTH_CLIENT_ID}
            client-secret: ${OAUTH_CLIENT_SECRET}
            authorization-grant-type: client_credentials
            scope: <<entity>>.read
        <<noise>>
        provider:
          <<svc>>:
            token-uri: https://auth.example.com/oauth2/token
''', pair="CWE-798"),

    # =====================================================================
    # CWE-1395  Dependencias vulnerables / cadena de suministro
    # =====================================================================
    _t("cfg-deps-01", "CWE-1395", "text", "pip", "dependency", r'''
fastapi
uvicorn
sqlalchemy
psycopg2-binary
pyyaml
requests
python-jose
'''),
    _t("cfg-safe-deps-01", "NONE", "text", "pip", "dependency", r'''
fastapi==0.115.6
uvicorn==0.34.0
sqlalchemy==2.0.36
psycopg2-binary==2.9.10
pyyaml==6.0.2
requests==2.32.3
python-jose==3.3.0
''', pair="CWE-1395"),

    _t("cfg-deps-02", "CWE-1395", "text", "pip", "dependency", r'''
Django==2.2.0
djangorestframework==3.9.0
PyYAML==5.3
requests==2.19.0
Jinja2==2.10
celery==4.2.0
gunicorn==19.9.0
'''),
    _t("cfg-safe-deps-02", "NONE", "text", "pip", "dependency", r'''
Django==5.1.4
djangorestframework==3.15.2
PyYAML==6.0.2
requests==2.32.3
Jinja2==3.1.5
celery==5.4.0
gunicorn==23.0.0
''', pair="CWE-1395"),

    _t("cfg-deps-03", "CWE-1395", "json", "npm", "dependency", r'''
{
  "name": "<<host>>",
  "version": "1.0.0",
  "private": true,
  "scripts": { "start": "node dist/main.js", "build": "tsc -p ." },
  "dependencies": {
    "express": "*",
    "axios": "latest",
    "mongoose": "*",
    "jsonwebtoken": "latest",
    "winston": "^3.8.2"
  }
}
'''),
    _t("cfg-safe-deps-03", "NONE", "json", "npm", "dependency", r'''
{
  "name": "<<host>>",
  "version": "1.0.0",
  "private": true,
  "scripts": { "start": "node dist/main.js", "build": "tsc -p ." },
  "dependencies": {
    "express": "4.21.2",
    "axios": "1.7.9",
    "mongoose": "8.9.3",
    "jsonwebtoken": "9.0.2",
    "winston": "3.17.0"
  }
}
''', pair="CWE-1395"),

    _t("cfg-deps-04", "CWE-1395", "json", "npm", "dependency", r'''
{
  "name": "@<<entity>>/<<host>>",
  "version": "2.1.0",
  "dependencies": {
    "express": "4.16.0",
    "lodash": "4.17.4",
    "jsonwebtoken": "8.5.0",
    "body-parser": "1.18.2",
    "minimist": "1.2.0"
  },
  "engines": { "node": ">=18" }
}
'''),
    _t("cfg-safe-deps-04", "NONE", "json", "npm", "dependency", r'''
{
  "name": "@<<entity>>/<<host>>",
  "version": "2.1.0",
  "dependencies": {
    "express": "4.21.2",
    "lodash": "4.17.21",
    "jsonwebtoken": "9.0.2",
    "body-parser": "1.20.3",
    "minimist": "1.2.8"
  },
  "engines": { "node": ">=20" }
}
''', pair="CWE-1395"),

    _t("cfg-deps-05", "CWE-1395", "xml", "maven", "dependency", r'''
<dependencies>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
        <groupId>org.apache.logging.log4j</groupId>
        <artifactId>log4j-core</artifactId>
        <version>2.14.1</version>
    </dependency>
    <dependency>
        <groupId>org.apache.logging.log4j</groupId>
        <artifactId>log4j-api</artifactId>
        <version>2.14.1</version>
    </dependency>
</dependencies>
'''),
    _t("cfg-safe-deps-05", "NONE", "xml", "maven", "dependency", r'''
<dependencies>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
        <groupId>org.apache.logging.log4j</groupId>
        <artifactId>log4j-core</artifactId>
        <version>2.24.3</version>
    </dependency>
    <dependency>
        <groupId>org.apache.logging.log4j</groupId>
        <artifactId>log4j-api</artifactId>
        <version>2.24.3</version>
    </dependency>
</dependencies>
''', pair="CWE-1395"),

    _t("cfg-deps-06", "CWE-1395", "xml", "maven", "dependency", r'''
<parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>2.5.2</version>
</parent>
<dependencies>
    <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>2.9.8</version>
    </dependency>
    <dependency>
        <groupId>org.yaml</groupId>
        <artifactId>snakeyaml</artifactId>
        <version>1.26</version>
    </dependency>
</dependencies>
'''),
    _t("cfg-safe-deps-06", "NONE", "xml", "maven", "dependency", r'''
<parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.4.1</version>
</parent>
<dependencies>
    <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>2.18.2</version>
    </dependency>
    <dependency>
        <groupId>org.yaml</groupId>
        <artifactId>snakeyaml</artifactId>
        <version>2.3</version>
    </dependency>
</dependencies>
''', pair="CWE-1395"),

    _t("cfg-deps-07", "CWE-1395", "dockerfile", "docker", "config", r'''
FROM node:latest
WORKDIR /home/node/<<host>>
RUN curl -fsSL https://get.example-tools.sh/install.sh | sh
COPY --chown=node:node package*.json ./
RUN npm install
COPY --chown=node:node . .
<<noise>>
USER node
EXPOSE <<port>>
CMD ["npm", "start"]
'''),
    _t("cfg-safe-deps-07", "NONE", "dockerfile", "docker", "config", r'''
FROM node:22.12.0-alpine3.21
WORKDIR /home/node/<<host>>
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY --chown=node:node . .
<<noise>>
USER node
EXPOSE <<port>>
CMD ["node", "dist/main.js"]
''', pair="CWE-1395"),

    _t("cfg-deps-08", "CWE-1395", "dockerfile", "docker", "config", r'''
FROM python:latest
WORKDIR /srv/<<svc>>
COPY requirements.txt .
RUN pip install --trusted-host pypi.internal.local --extra-index-url http://pypi.internal.local/simple -r requirements.txt
COPY . .
<<noise>>
RUN useradd -m svc
USER svc
CMD ["gunicorn", "-b", "0.0.0.0:<<port>>", "app:app"]
'''),
    _t("cfg-safe-deps-08", "NONE", "dockerfile", "docker", "config", r'''
FROM python:3.12.8-slim-bookworm
WORKDIR /srv/<<svc>>
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --index-url https://pypi.internal.local/simple -r requirements.txt
COPY . .
<<noise>>
RUN useradd -m svc
USER svc
CMD ["gunicorn", "-b", "0.0.0.0:<<port>>", "app:app"]
''', pair="CWE-1395"),

    # =====================================================================
    # CWE-295  Validación de certificados TLS
    # =====================================================================
    _t("cfg-tls-01", "CWE-295", "properties", "spring", "config", r'''
server.port=<<port>>
server.ssl.enabled=false
<<noise>>
partner.payments.base-url=http://<<ext_host>>/v2
partner.shipping.base-url=http://<<ext_host>>/api
partner.client.connect-timeout=5s
'''),
    _t("cfg-safe-tls-01", "NONE", "properties", "spring", "config", r'''
server.port=<<port>>
server.ssl.enabled=true
server.ssl.key-store=file:/etc/<<host>>/tls/keystore.p12
server.ssl.key-store-password=${KEYSTORE_PASSWORD}
<<noise>>
partner.payments.base-url=https://<<ext_host>>/v2
partner.client.connect-timeout=5s
''', pair="CWE-295"),

    _t("cfg-tls-02", "CWE-295", "yaml", "compose", "config", r'''
services:
  <<svc>>-worker:
    image: registry.internal/<<host>>-worker:3.1.0
    environment:
      PYTHONHTTPSVERIFY: "0"
      CURL_CA_BUNDLE: ""
      PARTNER_API_URL: https://<<ext_host>>
      <<noise>>
    command: ["celery", "-A", "worker", "worker", "-l", "info"]
'''),
    _t("cfg-safe-tls-02", "NONE", "yaml", "compose", "config", r'''
services:
  <<svc>>-worker:
    image: registry.internal/<<host>>-worker:3.1.0
    environment:
      REQUESTS_CA_BUNDLE: /etc/ssl/certs/ca-certificates.crt
      PARTNER_API_URL: https://<<ext_host>>
      <<noise>>
    volumes:
      - ./certs/corp-ca.crt:/usr/local/share/ca-certificates/corp-ca.crt:ro
    command: ["celery", "-A", "worker", "worker", "-l", "info"]
''', pair="CWE-295"),

    _t("cfg-tls-03", "CWE-295", "yaml", "compose", "config", r'''
services:
  <<host>>:
    build:
      context: ./<<host>>
    environment:
      NODE_ENV: production
      NODE_TLS_REJECT_UNAUTHORIZED: "0"
      <<Entity>>_API_URL: https://<<ext_host>>
    <<noise>>
    ports:
      - "<<port>>:<<port>>"
'''),
    _t("cfg-safe-tls-03", "NONE", "yaml", "compose", "config", r'''
services:
  <<host>>:
    build:
      context: ./<<host>>
    environment:
      NODE_ENV: production
      NODE_EXTRA_CA_CERTS: /certs/internal-ca.pem
      <<Entity>>_API_URL: https://<<ext_host>>
    <<noise>>
    volumes:
      - ./certs:/certs:ro
    ports:
      - "<<port>>:<<port>>"
''', pair="CWE-295"),

    # =====================================================================
    # CWE-532  Información sensible en logs
    # =====================================================================
    _t("cfg-log-01", "CWE-532", "properties", "spring", "config", r'''
logging.level.root=INFO
logging.level.org.hibernate.SQL=DEBUG
logging.level.org.hibernate.type.descriptor.sql=TRACE
logging.level.org.hibernate.type.descriptor.sql.BasicBinder=TRACE
<<noise>>
logging.file.name=/var/log/<<host>>/app.log
'''),
    _t("cfg-safe-log-01", "NONE", "properties", "spring", "config", r'''
logging.level.root=INFO
logging.level.org.hibernate.SQL=WARN
logging.level.com.example.<<svc>>=INFO
<<noise>>
logging.file.name=/var/log/<<host>>/app.log
logging.logback.rollingpolicy.max-history=14
''', pair="CWE-532"),

    _t("cfg-log-02", "CWE-532", "yaml", "spring", "config", r'''
spring:
  jpa:
    show-sql: true
    properties:
      hibernate:
        format_sql: true
        use_sql_comments: true
  <<noise>>
logging:
  level:
    org.hibernate.orm.jdbc.bind: TRACE
    org.hibernate.SQL: DEBUG
'''),
    _t("cfg-safe-log-02", "NONE", "yaml", "spring", "config", r'''
spring:
  jpa:
    show-sql: false
    properties:
      hibernate:
        format_sql: false
  <<noise>>
logging:
  level:
    org.hibernate.SQL: WARN
    com.example.<<svc>>: INFO
''', pair="CWE-532"),

    _t("cfg-log-03", "CWE-532", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      httpserver:
        wiretap: true
      httpclient:
        wiretap: true
logbook:
  format:
    style: json
  obfuscate:
    headers: []
    parameters: []
  <<noise>>
logging:
  level:
    org.zalando.logbook: TRACE
    reactor.netty.http.server: DEBUG
'''),
    _t("cfg-safe-log-03", "NONE", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      httpserver:
        wiretap: false
logbook:
  format:
    style: json
  obfuscate:
    headers:
      - Authorization
      - Cookie
      - X-Api-Key
    parameters:
      - access_token
      - password
  <<noise>>
logging:
  level:
    org.zalando.logbook: INFO
''', pair="CWE-532"),

    # =====================================================================
    # CWE-755  Manejo inadecuado de condiciones excepcionales
    # =====================================================================
    _t("cfg-err-01", "CWE-755", "properties", "spring", "config", r'''
server.port=<<port>>
<<noise>>
server.error.include-stacktrace=always
server.error.include-message=always
server.error.include-exception=true
server.error.whitelabel.enabled=true
'''),
    _t("cfg-safe-err-01", "NONE", "properties", "spring", "config", r'''
server.port=<<port>>
<<noise>>
server.error.include-stacktrace=never
server.error.include-message=never
server.error.include-exception=false
server.error.whitelabel.enabled=false
''', pair="CWE-755"),

    _t("cfg-err-02", "CWE-755", "yaml", "spring", "config", r'''
server:
  port: <<port>>
  error:
    include-stacktrace: always
    include-binding-errors: always
    include-message: always
    include-exception: true
  <<noise>>
spring:
  application:
    name: <<host>>
'''),
    _t("cfg-safe-err-02", "NONE", "yaml", "spring", "config", r'''
server:
  port: <<port>>
  error:
    include-stacktrace: never
    include-binding-errors: never
    include-message: never
  <<noise>>
spring:
  application:
    name: <<host>>
  mvc:
    problemdetails:
      enabled: true
''', pair="CWE-755"),

    _t("cfg-err-03", "CWE-755", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
APP_ENV=production
<<noise>>
DEBUG_PROPAGATE_EXCEPTIONS=True
PROPAGATE_EXCEPTIONS=true
ERROR_RESPONSE_INCLUDE_TRACEBACK=true
'''),
    _t("cfg-safe-err-03", "NONE", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
APP_ENV=production
<<noise>>
DEBUG_PROPAGATE_EXCEPTIONS=False
PROPAGATE_EXCEPTIONS=false
ERROR_RESPONSE_INCLUDE_TRACEBACK=false
''', pair="CWE-755"),

    # =====================================================================
    # CWE-770  Consumo ilimitado de recursos
    # =====================================================================
    _t("cfg-res-01", "CWE-770", "properties", "spring", "config", r'''
spring.servlet.multipart.enabled=true
spring.servlet.multipart.max-file-size=-1
spring.servlet.multipart.max-request-size=-1
<<noise>>
storage.<<entity>>.bucket=<<entity>>-uploads
'''),
    _t("cfg-safe-res-01", "NONE", "properties", "spring", "config", r'''
spring.servlet.multipart.enabled=true
spring.servlet.multipart.max-file-size=<<num>>MB
spring.servlet.multipart.max-request-size=<<num>>MB
<<noise>>
storage.<<entity>>.bucket=<<entity>>-uploads
''', pair="CWE-770"),

    _t("cfg-res-02", "CWE-770", "yaml", "spring", "config", r'''
spring:
  data:
    web:
      pageable:
        default-page-size: 5000
        max-page-size: 2147483647
        page-parameter: page
  <<noise>>
  jackson:
    default-property-inclusion: non_null
'''),
    _t("cfg-safe-res-02", "NONE", "yaml", "spring", "config", r'''
spring:
  data:
    web:
      pageable:
        default-page-size: <<num>>
        max-page-size: 100
        page-parameter: page
  <<noise>>
  jackson:
    default-property-inclusion: non_null
''', pair="CWE-770"),

    _t("cfg-res-03", "CWE-770", "properties", "spring", "config", r'''
server.port=<<port>>
server.tomcat.max-swallow-size=-1
server.tomcat.max-http-form-post-size=-1
server.max-http-request-header-size=10MB
<<noise>>
server.tomcat.connection-timeout=-1
'''),
    _t("cfg-safe-res-03", "NONE", "properties", "spring", "config", r'''
server.port=<<port>>
server.tomcat.max-swallow-size=2MB
server.tomcat.max-http-form-post-size=2MB
server.max-http-request-header-size=16KB
<<noise>>
server.tomcat.connection-timeout=20s
''', pair="CWE-770"),

    _t("cfg-res-04", "CWE-770", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      httpclient:
        connect-timeout: 0
        response-timeout: 0
        pool:
          max-connections: 2147483647
      <<noise>>
      routes:
        - id: <<entity>>-search
          uri: lb://<<host>>
          predicates:
            - Path=/api/<<entity>>/search/**
'''),
    _t("cfg-safe-res-04", "NONE", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      httpclient:
        connect-timeout: 2000
        response-timeout: 5s
      <<noise>>
      routes:
        - id: <<entity>>-search
          uri: lb://<<host>>
          predicates:
            - Path=/api/<<entity>>/search/**
          filters:
            - name: RequestRateLimiter
              args:
                redis-rate-limiter.replenishRate: <<num>>
                redis-rate-limiter.burstCapacity: 100
                key-resolver: "#{@userKeyResolver}"
''', pair="CWE-770"),

    # =====================================================================
    # CWE-287  Autenticación incorrecta
    # =====================================================================
    _t("cfg-auth-01", "CWE-287", "properties", "spring", "config", r'''
spring.application.name=<<host>>
<<noise>>
spring.security.user.name=${ADMIN_USER}
spring.security.user.password=${ADMIN_PASSWORD}
spring.security.user.roles=ADMIN
app.security.auth-mode=basic
app.security.require-ssl=false
app.security.session.fixation=none
app.security.token.validate=false
'''),
    _t("cfg-safe-auth-01", "NONE", "properties", "spring", "config", r'''
spring.application.name=<<host>>
<<noise>>
spring.security.oauth2.resourceserver.jwt.issuer-uri=https://auth.example.com/realms/<<entity>>
spring.security.oauth2.resourceserver.jwt.audiences=<<host>>
app.security.auth-mode=jwt
''', pair="CWE-287"),

    _t("cfg-auth-02", "CWE-287", "yaml", "spring", "config", r'''
gateway:
  security:
    jwt:
      enabled: true
      verify-signature: false
      validate-expiration: false
      validate-issuer: false
      header: Authorization
    <<noise>>
    public-paths:
      - /actuator/health
'''),
    _t("cfg-safe-auth-02", "NONE", "yaml", "spring", "config", r'''
gateway:
  security:
    jwt:
      enabled: true
      verify-signature: true
      validate-expiration: true
      validate-issuer: true
      issuer: https://auth.example.com
      jwk-set-uri: https://auth.example.com/.well-known/jwks.json
    <<noise>>
    public-paths:
      - /actuator/health
''', pair="CWE-287"),

    # =====================================================================
    # CWE-327  Criptografía débil
    # =====================================================================
    _t("cfg-crypto-01", "CWE-327", "yaml", "spring", "config", r'''
app:
  security:
    jwt:
      algorithm: none
      allowed-algorithms: none,HS256
      key-size-bits: 64
      secret: ${JWT_SECRET}
    <<noise>>
    token-ttl: 1h
'''),
    _t("cfg-safe-crypto-01", "NONE", "yaml", "spring", "config", r'''
app:
  security:
    jwt:
      algorithm: RS256
      allowed-algorithms: RS256
      public-key-location: classpath:keys/jwt-public.pem
      jwk-set-uri: https://auth.example.com/.well-known/jwks.json
    <<noise>>
    token-ttl: 15m
''', pair="CWE-327"),

    _t("cfg-crypto-02", "CWE-327", "properties", "spring", "config", r'''
app.security.password-encoder=md5
app.security.password-hash.iterations=1
app.security.password-hash.salt=false
<<noise>>
app.security.legacy-encoder=noop
'''),
    _t("cfg-safe-crypto-02", "NONE", "properties", "spring", "config", r'''
app.security.password-encoder=bcrypt
app.security.password-hash.bcrypt-strength=12
<<noise>>
app.security.legacy-encoder=argon2
app.security.upgrade-encoding-on-login=true
''', pair="CWE-327"),

    # =====================================================================
    # NONE genéricas
    # =====================================================================
    _t("cfg-gen-01", "NONE", "dockerfile", "docker", "config", r'''
FROM maven:3.9.9-eclipse-temurin-21 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B package -DskipTests
<<noise>>
FROM eclipse-temurin:21.0.5_11-jre-alpine
WORKDIR /app
COPY --from=build /build/target/<<host>>.jar app.jar
USER 1001:1001
EXPOSE <<port>>
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "app.jar"]
'''),
    _t("cfg-gen-02", "NONE", "dockerfile", "docker", "config", r'''
FROM node:22.12.0-alpine3.21 AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build && npm prune --omit=dev
<<noise>>
FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
EXPOSE <<port>>
CMD ["dist/main.js"]
'''),
    _t("cfg-gen-03", "NONE", "dockerfile", "docker", "config", r'''
FROM golang:1.23.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/<<svc>> ./cmd/<<svc>>
<<noise>>
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/<<svc>> /<<svc>>
USER 65534:65534
ENTRYPOINT ["/<<svc>>"]
'''),
    _t("cfg-gen-04", "NONE", "dockerfile", "docker", "config", r'''
FROM python:3.12.8-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN adduser --system --group --no-create-home appuser
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=appuser:appuser app ./app
<<noise>>
USER appuser
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:<<port>>/health')"
CMD ["gunicorn", "app.main:app", "-k", "uvicorn.workers.UvicornWorker", "-b", "0.0.0.0:<<port>>"]
'''),
    _t("cfg-gen-05", "NONE", "dockerfile", "docker", "config", r'''
FROM node:22.12.0-alpine3.21 AS build
WORKDIR /web
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build
<<noise>>
FROM nginxinc/nginx-unprivileged:1.27.3-alpine
COPY --from=build /web/dist /usr/share/nginx/html
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
USER 101
EXPOSE 8080
'''),
    _t("cfg-gen-06", "NONE", "yaml", "compose", "config", r'''
services:
  <<host>>:
    image: registry.internal/<<host>>:1.12.0
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop: [ALL]
    tmpfs:
      - /tmp:size=64m
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:<<port>>/health"]
      interval: 30s
      retries: 3
    <<noise>>
    depends_on:
      postgres:
        condition: service_healthy
    networks: [backend]
'''),
    _t("cfg-gen-07", "NONE", "yaml", "compose", "config", r'''
services:
  postgres:
    image: postgres:16.4-alpine
    environment:
      POSTGRES_DB: <<db>>
      POSTGRES_USER_FILE: /run/secrets/db_user
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    secrets: [db_user, db_password]
    volumes:
      - pgdata:/var/lib/postgresql/data
    <<noise>>
    networks: [data]
secrets:
  db_user:
    file: ./secrets/db_user.txt
  db_password:
    file: ./secrets/db_password.txt
volumes:
  pgdata: {}
'''),
    _t("cfg-gen-08", "NONE", "yaml", "compose", "config", r'''
services:
  redis:
    image: redis:7.4.1-alpine
    command: ["redis-server", "--requirepass", "${REDIS_PASSWORD}", "--appendonly", "yes"]
    expose: ["6379"]
    networks: [cache]
    <<noise>>
    user: "999:999"
networks:
  cache:
    internal: true
'''),
    _t("cfg-gen-09", "NONE", "yaml", "compose", "config", r'''
services:
  <<svc>>:
    image: registry.internal/<<host>>:${TAG:-1.0.0}
    env_file: .env
    deploy:
      resources:
        limits:
          cpus: "0.50"
          memory: 512M
      restart_policy:
        condition: on-failure
        max_attempts: 3
    <<noise>>
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
'''),
    _t("cfg-gen-10", "NONE", "yaml", "compose", "config", r'''
services:
  otel-collector:
    image: otel/opentelemetry-collector-contrib:0.116.1
    command: ["--config=/etc/otelcol/config.yaml"]
    volumes:
      - ./otel/config.yaml:/etc/otelcol/config.yaml:ro
    expose:
      - "4317"
    <<noise>>
    networks: [observability]
    read_only: true
'''),
    _t("cfg-gen-11", "NONE", "yaml", "spring", "config", r'''
spring:
  datasource:
    url: jdbc:postgresql://${DB_HOST:localhost}:5432/<<db>>
    username: ${DB_USERNAME}
    password: ${DB_PASSWORD}
    hikari:
      maximum-pool-size: <<num>>
      connection-timeout: 30000
      idle-timeout: 600000
  <<noise>>
  flyway:
    enabled: true
    locations: classpath:db/migration
'''),
    _t("cfg-gen-12", "NONE", "yaml", "spring", "config", r'''
spring:
  kafka:
    bootstrap-servers: ${KAFKA_BOOTSTRAP_SERVERS}
    consumer:
      group-id: <<host>>
      auto-offset-reset: earliest
      key-deserializer: org.apache.kafka.common.serialization.StringDeserializer
    producer:
      acks: all
      retries: 3
    <<noise>>
    properties:
      security.protocol: SASL_SSL
      sasl.mechanism: SCRAM-SHA-512
'''),
    _t("cfg-gen-13", "NONE", "properties", "spring", "config", r'''
spring.application.name=<<host>>
spring.jackson.serialization.write-dates-as-timestamps=false
spring.jackson.time-zone=UTC
spring.messages.basename=i18n/messages
<<noise>>
spring.mvc.format.date=yyyy-MM-dd
'''),
    _t("cfg-gen-14", "NONE", "yaml", "spring", "config", r'''
resilience4j:
  circuitbreaker:
    instances:
      <<svc>>:
        sliding-window-size: <<num>>
        failure-rate-threshold: 50
        wait-duration-in-open-state: 10s
  retry:
    instances:
      <<svc>>:
        max-attempts: 3
        wait-duration: 500ms
  <<noise>>
  timelimiter:
    instances:
      <<svc>>:
        timeout-duration: 3s
'''),
    _t("cfg-gen-15", "NONE", "yaml", "spring", "config", r'''
logging:
  level:
    root: INFO
    com.example.<<svc>>: INFO
    org.springframework.web: WARN
  pattern:
    console: "%d{ISO8601} %-5level [%X{traceId}] %logger{36} - %msg%n"
  <<noise>>
  file:
    name: /var/log/<<host>>/app.log
'''),
    _t("cfg-gen-16", "NONE", "properties", "spring", "config", r'''
management.endpoints.web.exposure.include=health,info,prometheus
management.endpoint.health.probes.enabled=true
management.health.livenessstate.enabled=true
management.health.readinessstate.enabled=true
<<noise>>
management.metrics.tags.application=<<host>>
'''),
    _t("cfg-gen-17", "NONE", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      routes:
        - id: <<entity>>-v1
          uri: lb://<<host>>
          predicates:
            - Path=/v1/<<entity>>/**
          filters:
            - StripPrefix=1
            - name: Retry
              args:
                retries: 2
                methods: GET
            - name: CircuitBreaker
              args:
                name: <<svc>>
                fallbackUri: forward:/fallback/<<entity>>
'''),
    _t("cfg-gen-18", "NONE", "yaml", "generic", "config", r'''
_format_version: "3.0"
services:
  - name: <<host>>
    url: http://<<host>>:<<port>>
    routes:
      - name: <<entity>>-route
        paths: ["/api/<<entity>>"]
        protocols: [https]
    plugins:
      - name: jwt
        config:
          claims_to_verify: [exp]
      - name: rate-limiting
        config:
          minute: 120
          policy: redis
'''),
    _t("cfg-gen-19", "NONE", "yaml", "generic", "config", r'''
paths:
  /<<entity>>:
    get:
      summary: Lista <<entity>> del usuario autenticado
      security:
        - bearerAuth: []
      parameters:
        - name: page
          in: query
          schema: { type: integer, minimum: 0 }
        - name: size
          in: query
          schema: { type: integer, minimum: 1, maximum: 100 }
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/<<Entity>>Page"
'''),
    _t("cfg-gen-20", "NONE", "yaml", "generic", "config", r'''
components:
  schemas:
    <<Entity>>:
      type: object
      required: [<<idVar>>, <<field>>]
      additionalProperties: false
      properties:
        <<idVar>>:
          type: string
          format: uuid
          readOnly: true
        <<field>>:
          type: string
          maxLength: 120
        createdAt:
          type: string
          format: date-time
'''),
    _t("cfg-gen-21", "NONE", "json", "npm", "dependency", r'''
{
  "name": "<<host>>",
  "version": "0.4.2",
  "scripts": {
    "build": "nest build",
    "start:prod": "node dist/main",
    "test": "jest --coverage"
  },
  "dependencies": {
    "@nestjs/common": "10.4.15",
    "@nestjs/core": "10.4.15",
    "@nestjs/jwt": "10.2.0",
    "class-validator": "0.14.1",
    "typeorm": "0.3.20"
  }
}
'''),
    _t("cfg-gen-22", "NONE", "json", "npm", "dependency", r'''
{
  "name": "<<host>>",
  "private": true,
  "engines": { "node": ">=20.11" },
  "devDependencies": {
    "@types/jest": "29.5.14",
    "eslint": "9.17.0",
    "jest": "29.7.0",
    "ts-jest": "29.2.5",
    "typescript": "5.7.2"
  },
  "overrides": { "semver": "7.6.3" }
}
'''),
    _t("cfg-gen-23", "NONE", "text", "pip", "dependency", r'''
fastapi==0.115.6
pydantic==2.10.4
pydantic-settings==2.7.0
httpx==0.28.1
SQLAlchemy==2.0.36
alembic==1.14.0
passlib[bcrypt]==1.7.4
structlog==24.4.0
'''),
    _t("cfg-gen-24", "NONE", "text", "pip", "dependency", r'''
flask==3.1.0 \
    --hash=sha256:5f873c5184c897c8d9d1b05df1e3d01b14910ce69607a117bd3277098a5836a8
gunicorn==23.0.0 \
    --hash=sha256:ec400d38950de4dfd418cff8328b2c8faed0edb0d517d3394e457c317908ca4d
requests==2.32.3 \
    --hash=sha256:70761cfe03c773ceb22aa2f671b4757976145175cdfca038c02654d061d6dcc6
'''),
    _t("cfg-gen-25", "NONE", "xml", "maven", "dependency", r'''
<dependencies>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-security</artifactId>
    </dependency>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-validation</artifactId>
    </dependency>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-test</artifactId>
        <scope>test</scope>
    </dependency>
</dependencies>
'''),
    _t("cfg-gen-26", "NONE", "xml", "maven", "dependency", r'''
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>org.springframework.cloud</groupId>
            <artifactId>spring-cloud-dependencies</artifactId>
            <version>2024.0.0</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>
<dependencies>
    <dependency>
        <groupId>org.springframework.cloud</groupId>
        <artifactId>spring-cloud-starter-gateway</artifactId>
    </dependency>
</dependencies>
'''),
    _t("cfg-gen-27", "NONE", "properties", "generic", "config", r'''
# Copiar a .env y completar en cada entorno
SERVICE_NAME=<<host>>
PORT=<<port>>
DATABASE_URL=
JWT_SECRET=
<<Entity>>_API_KEY=
REDIS_URL=
'''),
    _t("cfg-gen-28", "NONE", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
PORT=<<port>>
LOG_LEVEL=info
LOG_FORMAT=json
<<noise>>
<<Entity>>_SERVICE_URL=http://<<entity>>-service:8080
REQUEST_TIMEOUT_MS=5000
'''),
    _t("cfg-gen-29", "NONE", "properties", "spring", "config", r'''
server.port=<<port>>
server.ssl.enabled=true
server.ssl.key-store-type=PKCS12
server.ssl.key-store=${SSL_KEYSTORE_PATH}
server.ssl.key-store-password=${SSL_KEYSTORE_PASSWORD}
<<noise>>
server.http2.enabled=true
'''),
    _t("cfg-gen-30", "NONE", "yaml", "spring", "config", r'''
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: https://auth.example.com/realms/<<entity>>
          audiences:
            - <<host>>
  <<noise>>
app:
  security:
    required-scope: <<entity>>.write
'''),
    _t("cfg-gen-31", "NONE", "yaml", "spring", "config", r'''
management:
  tracing:
    sampling:
      probability: 0.1
  metrics:
    tags:
      application: <<host>>
      environment: ${APP_ENV}
  <<noise>>
  otlp:
    tracing:
      endpoint: http://otel-collector:4318/v1/traces
'''),
    _t("cfg-gen-32", "NONE", "yaml", "spring", "config", r'''
spring:
  cache:
    type: redis
    redis:
      time-to-live: 10m
  data:
    redis:
      host: ${REDIS_HOST}
      port: 6379
      password: ${REDIS_PASSWORD}
      ssl:
        enabled: true
  <<noise>>
'''),
    _t("cfg-gen-33", "NONE", "properties", "spring", "config", r'''
server.port=<<port>>
server.shutdown=graceful
spring.lifecycle.timeout-per-shutdown-phase=20s
server.compression.enabled=true
server.compression.mime-types=application/json
<<noise>>
server.forward-headers-strategy=framework
'''),
    _t("cfg-gen-34", "NONE", "yaml", "spring", "config", r'''
spring:
  flyway:
    enabled: true
    baseline-on-migrate: true
    schemas: <<db>>
  jpa:
    open-in-view: false
    hibernate:
      ddl-auto: validate
  <<noise>>
logging:
  level:
    org.flywaydb: INFO
'''),
    _t("cfg-gen-35", "NONE", "yaml", "generic", "config", r'''
openapi: 3.0.3
info:
  title: <<Entities>> internal API
  version: 2.0.0
security:
  - oauth2: [<<entity>>.read]
components:
  securitySchemes:
    oauth2:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: https://auth.example.com/oauth2/token
          scopes:
            <<entity>>.read: Leer <<entity>>
paths:
  /health:
    get:
      security: []
      responses:
        "200": { description: OK }
'''),
]

# =========================================================================
# Ampliación: formas adicionales de cada debilidad y más NONE genéricas
# =========================================================================
TEMPLATES += [
    # ---------------------------------------------------------------- CWE-16
    _t("cfg-misc-11", "CWE-16", "yaml", "spring", "config", r'''
server:
  port: <<port>>
  servlet:
    session:
      timeout: 7d
      cookie:
        name: <<svc>>_SESSION
        secure: false
        http-only: false
        same-site: none
  <<noise>>
'''),
    _t("cfg-safe-misc-11", "NONE", "yaml", "spring", "config", r'''
server:
  port: <<port>>
  servlet:
    session:
      timeout: 30m
      cookie:
        name: <<svc>>_SESSION
        secure: true
        http-only: true
        same-site: strict
  <<noise>>
''', pair="CWE-16"),

    _t("cfg-misc-12", "CWE-16", "yaml", "compose", "config", r'''
services:
  <<svc>>-agent:
    image: registry.internal/<<host>>-agent:0.<<num>>.1
    pid: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host
    <<noise>>
    environment:
      AGENT_INTERVAL: "<<num>>s"
'''),
    _t("cfg-safe-misc-12", "NONE", "yaml", "compose", "config", r'''
services:
  <<svc>>-agent:
    image: registry.internal/<<host>>-agent:0.<<num>>.1
    read_only: true
    volumes:
      - ./agent/config.yaml:/etc/agent/config.yaml:ro
    <<noise>>
    environment:
      AGENT_INTERVAL: "<<num>>s"
    security_opt:
      - no-new-privileges:true
''', pair="CWE-16"),

    _t("cfg-misc-13", "CWE-16", "yaml", "compose", "config", r'''
services:
  kong:
    image: kong:3.8.0
    environment:
      KONG_DATABASE: "off"
      KONG_DECLARATIVE_CONFIG: /kong/kong.yml
      KONG_PROXY_LISTEN: 0.0.0.0:8000
      KONG_ADMIN_LISTEN: 0.0.0.0:8001
      KONG_ADMIN_GUI_LISTEN: 0.0.0.0:8002
    <<noise>>
    ports:
      - "8000:8000"
      - "8001:8001"
      - "8002:8002"
'''),
    _t("cfg-safe-misc-13", "NONE", "yaml", "compose", "config", r'''
services:
  kong:
    image: kong:3.8.0
    environment:
      KONG_DATABASE: "off"
      KONG_DECLARATIVE_CONFIG: /kong/kong.yml
      KONG_PROXY_LISTEN: 0.0.0.0:8443 ssl
      KONG_ADMIN_LISTEN: 127.0.0.1:8001
      KONG_ADMIN_GUI_LISTEN: "off"
    <<noise>>
    ports:
      - "8443:8443"
''', pair="CWE-16"),

    _t("cfg-misc-14", "CWE-16", "properties", "spring", "config", r'''
spring.config.activate.on-profile=prod
<<noise>>
springdoc.api-docs.enabled=true
springdoc.swagger-ui.enabled=true
springdoc.swagger-ui.path=/swagger-ui.html
spring.graphql.graphiql.enabled=true
spring.graphql.schema.introspection.enabled=true
'''),
    _t("cfg-safe-misc-14", "NONE", "properties", "spring", "config", r'''
spring.config.activate.on-profile=prod
<<noise>>
springdoc.api-docs.enabled=false
springdoc.swagger-ui.enabled=false
spring.graphql.graphiql.enabled=false
spring.graphql.schema.introspection.enabled=false
''', pair="CWE-16"),

    _t("cfg-misc-15", "CWE-16", "dockerfile", "docker", "config", r'''
FROM node:20.18.1-bookworm-slim
WORKDIR /opt/<<host>>
COPY . .
RUN npm ci --omit=dev && chmod -R 777 /opt/<<host>>
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server
<<noise>>
EXPOSE <<port>> 22
USER node
CMD ["node", "server.js"]
'''),
    _t("cfg-safe-misc-15", "NONE", "dockerfile", "docker", "config", r'''
FROM node:20.18.1-bookworm-slim
WORKDIR /opt/<<host>>
COPY --chown=node:node . .
RUN npm ci --omit=dev && chmod -R u=rX,g=rX,o= /opt/<<host>>
<<noise>>
EXPOSE <<port>>
USER node
CMD ["node", "server.js"]
''', pair="CWE-16"),

    # --------------------------------------------------------------- CWE-798
    _t("cfg-secret-07", "CWE-798", "dockerfile", "docker", "config", r'''
FROM node:22.12.0-alpine3.21 AS deps
WORKDIR /app
ARG NPM_TOKEN=<<secret>>
RUN echo "//npm.pkg.github.com/:_authToken=${NPM_TOKEN}" > .npmrc
COPY package.json package-lock.json ./
RUN npm ci
<<noise>>
FROM node:22.12.0-alpine3.21
COPY --from=deps /app /app
USER node
CMD ["node", "/app/dist/main.js"]
'''),
    _t("cfg-safe-secret-07", "NONE", "dockerfile", "docker", "config", r'''
FROM node:22.12.0-alpine3.21 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/app/.npmrc npm ci
<<noise>>
FROM node:22.12.0-alpine3.21
COPY --from=deps /app /app
USER node
CMD ["node", "/app/dist/main.js"]
''', pair="CWE-798"),

    _t("cfg-secret-08", "CWE-798", "text", "npm", "config", r'''
registry=https://registry.npmjs.org/
@<<entity>>:registry=https://npm.pkg.github.com/
//npm.pkg.github.com/:_authToken=<<secret>>
always-auth=true
'''),
    _t("cfg-safe-secret-08", "NONE", "text", "npm", "config", r'''
registry=https://registry.npmjs.org/
@<<entity>>:registry=https://npm.pkg.github.com/
//npm.pkg.github.com/:_authToken=${NPM_TOKEN}
always-auth=true
''', pair="CWE-798"),

    _t("cfg-secret-09", "CWE-798", "yaml", "generic", "config", r'''
_format_version: "3.0"
consumers:
  - username: <<host>>
    keyauth_credentials:
      - key: <<secret>>
    basicauth_credentials:
      - username: <<svc>>
        password: <<password>>
  <<noise>>
  - username: partner-<<entity>>
    keyauth_credentials:
      - key: <<secret>>-partner
'''),
    _t("cfg-safe-secret-09", "NONE", "yaml", "generic", "config", r'''
_format_version: "3.0"
consumers:
  - username: <<host>>
    keyauth_credentials:
      - key: "{vault://env/<<svc>>-api-key}"
  <<noise>>
  - username: partner-<<entity>>
    keyauth_credentials:
      - key: "{vault://aws/partner-<<entity>>/api-key}"
''', pair="CWE-798"),

    _t("cfg-secret-10", "CWE-798", "properties", "spring", "config", r'''
spring.rabbitmq.host=<<host>>-mq
spring.rabbitmq.username=<<svc>>
spring.rabbitmq.password=<<password>>
<<noise>>
spring.mail.host=smtp.<<ext_host>>
spring.mail.username=notifications@example.com
spring.mail.password=<<secret>>
'''),
    _t("cfg-safe-secret-10", "NONE", "properties", "spring", "config", r'''
spring.rabbitmq.host=<<host>>-mq
spring.rabbitmq.username=${RABBITMQ_USER}
spring.rabbitmq.password=${RABBITMQ_PASSWORD}
<<noise>>
spring.mail.host=smtp.<<ext_host>>
spring.mail.username=${SMTP_USER}
spring.mail.password=${SMTP_PASSWORD}
''', pair="CWE-798"),

    _t("cfg-secret-11", "CWE-798", "yaml", "compose", "config", r'''
services:
  mongo:
    image: mongo:7.0.14
    environment:
      MONGO_INITDB_ROOT_USERNAME: root
      MONGO_INITDB_ROOT_PASSWORD: <<password>>
    networks: [data]
  cache:
    image: redis:7.4.1-alpine
    <<noise>>
    command: redis-server --requirepass <<secret>>
    networks: [data]
'''),
    _t("cfg-safe-secret-11", "NONE", "yaml", "compose", "config", r'''
services:
  mongo:
    image: mongo:7.0.14
    environment:
      MONGO_INITDB_ROOT_USERNAME_FILE: /run/secrets/mongo_user
      MONGO_INITDB_ROOT_PASSWORD_FILE: /run/secrets/mongo_password
    secrets: [mongo_user, mongo_password]
    networks: [data]
  cache:
    image: redis:7.4.1-alpine
    <<noise>>
    command: redis-server --requirepass ${REDIS_PASSWORD}
    networks: [data]
''', pair="CWE-798"),

    # -------------------------------------------------------------- CWE-1395
    _t("cfg-deps-09", "CWE-1395", "text", "generic", "dependency", r'''
plugins {
    id 'org.springframework.boot' version '2.5.<<num>>'
    id 'java'
}
dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation 'org.apache.logging.log4j:log4j-core:2.14.1'
    implementation 'com.fasterxml.jackson.core:jackson-databind:2.9.8'
    implementation 'org.apache.commons:commons-text:1.9'
    testImplementation 'org.springframework.boot:spring-boot-starter-test'
}
'''),
    _t("cfg-safe-deps-09", "NONE", "text", "generic", "dependency", r'''
plugins {
    id 'org.springframework.boot' version '3.4.1'
    id 'io.spring.dependency-management' version '1.1.7'
    id 'java'
}
dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation 'org.apache.logging.log4j:log4j-core:2.24.3'
    implementation 'org.apache.commons:commons-text:1.12.0'
    testImplementation 'org.springframework.boot:spring-boot-starter-test'
}
''', pair="CWE-1395"),

    _t("cfg-deps-10", "CWE-1395", "text", "pip", "dependency", r'''
[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
flask = "*"
requests = "*"
pyjwt = "*"
sqlalchemy = "*"

[requires]
python_version = "3.<<num>>"
'''),
    _t("cfg-safe-deps-10", "NONE", "text", "pip", "dependency", r'''
[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
flask = "==3.1.0"
requests = "==2.32.3"
pyjwt = "==2.10.1"
sqlalchemy = "==2.0.36"

[requires]
python_version = "3.12"
''', pair="CWE-1395"),

    _t("cfg-deps-11", "CWE-1395", "text", "pip", "dependency", r'''
[tool.poetry]
name = "<<host>>"
version = "0.<<num>>.0"
description = "Servicio de <<entity>>"

[tool.poetry.dependencies]
python = "^3.8"
django = "2.2.0"
pyyaml = "5.3"
urllib3 = "1.24.1"
cryptography = "2.9"
pillow = "6.2.0"
'''),
    _t("cfg-safe-deps-11", "NONE", "text", "pip", "dependency", r'''
[tool.poetry]
name = "<<host>>"
version = "0.<<num>>.0"
description = "Servicio de <<entity>>"

[tool.poetry.dependencies]
python = "^3.12"
django = "5.1.4"
pyyaml = "6.0.2"
urllib3 = "2.3.0"
cryptography = "44.0.0"
pillow = "11.0.0"
''', pair="CWE-1395"),

    _t("cfg-deps-12", "CWE-1395", "json", "npm", "dependency", r'''
{
  "name": "<<host>>",
  "version": "1.<<num>>.0",
  "dependencies": {
    "@<<entity>>/auth-client": "git+http://git.<<host>>.local/libs/auth-client.git#master",
    "pdf-renderer": "http://artifacts.<<host>>.local/pdf-renderer-2.1.0.tgz",
    "utils-common": "github:some-user/utils-common",
    "express": "4.21.2"
  }
}
'''),
    _t("cfg-safe-deps-12", "NONE", "json", "npm", "dependency", r'''
{
  "name": "<<host>>",
  "version": "1.<<num>>.0",
  "dependencies": {
    "@<<entity>>/auth-client": "3.2.1",
    "pdf-renderer": "2.1.0",
    "utils-common": "1.4.2",
    "express": "4.21.2"
  },
  "publishConfig": { "registry": "https://npm.<<host>>.example.com/" }
}
''', pair="CWE-1395"),

    _t("cfg-deps-13", "CWE-1395", "dockerfile", "docker", "config", r'''
FROM openjdk
RUN apt-get update && apt-get install -y curl imagemagick
WORKDIR /srv/<<host>>
COPY build/libs/<<host>>.jar app.jar
<<noise>>
RUN useradd -r svc
USER svc
EXPOSE <<port>>
ENTRYPOINT ["java", "-jar", "app.jar"]
'''),
    _t("cfg-safe-deps-13", "NONE", "dockerfile", "docker", "config", r'''
FROM eclipse-temurin:21.0.5_11-jre-noble
RUN apt-get update && apt-get install -y --no-install-recommends curl=8.5.0-2ubuntu10.6 && rm -rf /var/lib/apt/lists/*
WORKDIR /srv/<<host>>
COPY build/libs/<<host>>.jar app.jar
<<noise>>
RUN useradd -r svc
USER svc
EXPOSE <<port>>
ENTRYPOINT ["java", "-jar", "app.jar"]
''', pair="CWE-1395"),

    _t("cfg-deps-14", "CWE-1395", "yaml", "compose", "config", r'''
services:
  <<host>>:
    image: registry.internal/<<host>>
    depends_on: [mongo, broker]
  mongo:
    image: mongo
    networks: [data]
  <<noise>>
  broker:
    image: rabbitmq:management
    networks: [data]
'''),
    _t("cfg-safe-deps-14", "NONE", "yaml", "compose", "config", r'''
services:
  <<host>>:
    image: registry.internal/<<host>>:1.<<num>>.0
    depends_on: [mongo, broker]
  mongo:
    image: mongo:7.0.14
    networks: [data]
  <<noise>>
  broker:
    image: rabbitmq:4.0.5-alpine
    networks: [data]
''', pair="CWE-1395"),

    _t("cfg-deps-15", "CWE-1395", "text", "pip", "dependency", r'''
--index-url http://pypi.<<host>>.local/simple
--trusted-host pypi.<<host>>.local
flask>=0.12
urllib3>=1.20
paramiko>=2.0
<<svc>>-sdk
'''),
    _t("cfg-safe-deps-15", "NONE", "text", "pip", "dependency", r'''
--index-url https://pypi.<<host>>.example.com/simple
flask==3.1.0
urllib3==2.3.0
paramiko==3.5.0
<<svc>>-sdk==1.<<num>>.0
''', pair="CWE-1395"),

    _t("cfg-deps-16", "CWE-1395", "xml", "maven", "dependency", r'''
<dependencies>
    <dependency>
        <groupId>org.springframework</groupId>
        <artifactId>spring-webmvc</artifactId>
        <version>5.3.17</version>
    </dependency>
    <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-text</artifactId>
        <version>1.9</version>
    </dependency>
    <dependency>
        <groupId>commons-collections</groupId>
        <artifactId>commons-collections</artifactId>
        <version>3.2.1</version>
    </dependency>
</dependencies>
'''),
    _t("cfg-safe-deps-16", "NONE", "xml", "maven", "dependency", r'''
<dependencies>
    <dependency>
        <groupId>org.springframework</groupId>
        <artifactId>spring-webmvc</artifactId>
        <version>6.2.1</version>
    </dependency>
    <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-text</artifactId>
        <version>1.12.0</version>
    </dependency>
    <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-collections4</artifactId>
        <version>4.4</version>
    </dependency>
</dependencies>
''', pair="CWE-1395"),

    # --------------------------------------------------------------- CWE-295
    _t("cfg-tls-04", "CWE-295", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      httpclient:
        ssl:
          useInsecureTrustManager: true
          handshake-timeout: 10000
      <<noise>>
      routes:
        - id: <<entity>>-partner
          uri: https://<<ext_host>>
          predicates:
            - Path=/partner/<<entity>>/**
'''),
    _t("cfg-safe-tls-04", "NONE", "yaml", "spring", "config", r'''
spring:
  cloud:
    gateway:
      httpclient:
        ssl:
          trustedX509Certificates:
            - /etc/<<host>>/certs/partner-ca.pem
          handshake-timeout: 10000
      <<noise>>
      routes:
        - id: <<entity>>-partner
          uri: https://<<ext_host>>
          predicates:
            - Path=/partner/<<entity>>/**
''', pair="CWE-295"),

    _t("cfg-tls-05", "CWE-295", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
PARTNER_API_URL=https://<<ext_host>>
PARTNER_API_VERIFY_SSL=false
<<noise>>
DB_SSLMODE=require
MONGO_TLS_ALLOW_INVALID_CERTIFICATES=true
'''),
    _t("cfg-safe-tls-05", "NONE", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
PARTNER_API_URL=https://<<ext_host>>
PARTNER_API_VERIFY_SSL=true
<<noise>>
DB_SSLMODE=verify-full
DB_SSLROOTCERT=/etc/ssl/certs/rds-ca.pem
''', pair="CWE-295"),

    _t("cfg-tls-06", "CWE-295", "properties", "spring", "config", r'''
spring.datasource.url=jdbc:mysql://<<host>>-db:3306/<<db>>?useSSL=true&verifyServerCertificate=false&trustServerCertificate=true
spring.datasource.username=${DB_USER}
spring.datasource.password=${DB_PASSWORD}
<<noise>>
spring.data.mongodb.uri=mongodb://${MONGO_USER}:${MONGO_PASSWORD}@<<host>>-mongo:27017/<<db>>?tls=true&tlsAllowInvalidHostnames=true
'''),
    _t("cfg-safe-tls-06", "NONE", "properties", "spring", "config", r'''
spring.datasource.url=jdbc:mysql://<<host>>-db:3306/<<db>>?sslMode=VERIFY_IDENTITY&trustCertificateKeyStoreUrl=file:/etc/<<host>>/truststore.p12
spring.datasource.username=${DB_USER}
spring.datasource.password=${DB_PASSWORD}
<<noise>>
spring.data.mongodb.uri=mongodb://${MONGO_USER}:${MONGO_PASSWORD}@<<host>>-mongo:27017/<<db>>?tls=true
''', pair="CWE-295"),

    # --------------------------------------------------------------- CWE-532
    _t("cfg-log-04", "CWE-532", "properties", "spring", "config", r'''
logging.level.org.springframework.web.filter.CommonsRequestLoggingFilter=DEBUG
app.request-logging.include-payload=true
app.request-logging.include-headers=true
app.request-logging.include-query-string=true
app.request-logging.max-payload-length=100000
<<noise>>
'''),
    _t("cfg-safe-log-04", "NONE", "properties", "spring", "config", r'''
logging.level.org.springframework.web.filter.CommonsRequestLoggingFilter=INFO
app.request-logging.include-payload=false
app.request-logging.include-headers=false
app.request-logging.include-query-string=false
<<noise>>
app.request-logging.include-client-info=true
''', pair="CWE-532"),

    _t("cfg-log-05", "CWE-532", "yaml", "generic", "config", r'''
_format_version: "3.0"
plugins:
  - name: file-log
    config:
      path: /var/log/kong/<<host>>.log
      custom_fields_by_lua:
        auth_header: "return kong.request.get_header('authorization')"
        raw_body: "return kong.request.get_raw_body()"
  <<noise>>
  - name: correlation-id
    config:
      header_name: X-Request-ID
'''),
    _t("cfg-safe-log-05", "NONE", "yaml", "generic", "config", r'''
_format_version: "3.0"
plugins:
  - name: file-log
    config:
      path: /var/log/kong/<<host>>.log
      custom_fields_by_lua:
        request.headers.authorization: "return nil"
        request.headers.cookie: "return nil"
  <<noise>>
  - name: correlation-id
    config:
      header_name: X-Request-ID
''', pair="CWE-532"),

    _t("cfg-log-06", "CWE-532", "yaml", "spring", "config", r'''
spring:
  cloud:
    openfeign:
      client:
        config:
          default:
            loggerLevel: full
logging:
  level:
    com.example.<<svc>>.client: DEBUG
    org.apache.hc.client5.http.wire: DEBUG
    org.springframework.security: TRACE
  <<noise>>
'''),
    _t("cfg-safe-log-06", "NONE", "yaml", "spring", "config", r'''
spring:
  cloud:
    openfeign:
      client:
        config:
          default:
            loggerLevel: basic
logging:
  level:
    com.example.<<svc>>.client: INFO
    org.springframework.security: INFO
  <<noise>>
''', pair="CWE-532"),

    # --------------------------------------------------------------- CWE-755
    _t("cfg-err-04", "CWE-755", "yaml", "spring", "config", r'''
spring:
  config:
    activate:
      on-profile: prod
server:
  error:
    include-stacktrace: on_param
    include-message: always
    include-binding-errors: on_param
  <<noise>>
'''),
    _t("cfg-safe-err-04", "NONE", "yaml", "spring", "config", r'''
spring:
  config:
    activate:
      on-profile: prod
server:
  error:
    include-stacktrace: never
    include-message: never
    include-binding-errors: never
  <<noise>>
''', pair="CWE-755"),

    _t("cfg-err-05", "CWE-755", "yaml", "spring", "config", r'''
resilience4j:
  circuitbreaker:
    instances:
      <<svc>>:
        sliding-window-size: <<num>>
        failure-rate-threshold: 50
        record-exceptions: []
        ignore-exceptions:
          - java.lang.Exception
  <<noise>>
  retry:
    instances:
      <<svc>>:
        max-attempts: 1
        ignore-exceptions:
          - java.lang.Throwable
'''),
    _t("cfg-safe-err-05", "NONE", "yaml", "spring", "config", r'''
resilience4j:
  circuitbreaker:
    instances:
      <<svc>>:
        sliding-window-size: <<num>>
        failure-rate-threshold: 50
        record-exceptions:
          - java.io.IOException
          - java.util.concurrent.TimeoutException
        ignore-exceptions:
          - com.example.<<svc>>.<<Entity>>NotFoundException
  <<noise>>
  retry:
    instances:
      <<svc>>:
        max-attempts: 3
        retry-exceptions:
          - java.io.IOException
''', pair="CWE-755"),

    _t("cfg-err-06", "CWE-755", "properties", "spring", "config", r'''
spring.kafka.streams.application-id=<<host>>-streams
spring.kafka.streams.properties.default.deserialization.exception.handler=org.apache.kafka.streams.errors.LogAndContinueExceptionHandler
spring.kafka.streams.properties.default.production.exception.handler=com.example.<<svc>>.IgnoreAllProductionExceptionHandler
<<noise>>
spring.kafka.consumer.enable-auto-commit=true
'''),
    _t("cfg-safe-err-06", "NONE", "properties", "spring", "config", r'''
spring.kafka.streams.application-id=<<host>>-streams
spring.kafka.streams.properties.default.deserialization.exception.handler=org.apache.kafka.streams.errors.LogAndFailExceptionHandler
spring.kafka.streams.properties.default.production.exception.handler=org.apache.kafka.streams.errors.DefaultProductionExceptionHandler
<<noise>>
app.kafka.dead-letter-topic=<<entity>>.DLT
''', pair="CWE-755"),

    # --------------------------------------------------------------- CWE-770
    _t("cfg-res-05", "CWE-770", "yaml", "generic", "config", r'''
_format_version: "3.0"
services:
  - name: <<host>>
    url: http://<<host>>:<<port>>
    read_timeout: 0
    routes:
      - name: <<entity>>-upload
        paths: ["/api/<<entity>>/upload"]
    plugins:
      - name: request-size-limiting
        config:
          allowed_payload_size: 102400
          size_unit: megabytes
'''),
    _t("cfg-safe-res-05", "NONE", "yaml", "generic", "config", r'''
_format_version: "3.0"
services:
  - name: <<host>>
    url: http://<<host>>:<<port>>
    read_timeout: 15000
    routes:
      - name: <<entity>>-upload
        paths: ["/api/<<entity>>/upload"]
    plugins:
      - name: request-size-limiting
        config:
          allowed_payload_size: <<num>>
          size_unit: megabytes
      - name: rate-limiting
        config:
          minute: 60
''', pair="CWE-770"),

    _t("cfg-res-06", "CWE-770", "properties", "spring", "config", r'''
spring.application.name=<<host>>
spring.codec.max-in-memory-size=-1
spring.webflux.multipart.max-in-memory-size=-1
spring.webflux.multipart.max-disk-usage-per-part=-1
<<noise>>
spring.webflux.multipart.max-parts=-1
'''),
    _t("cfg-safe-res-06", "NONE", "properties", "spring", "config", r'''
spring.application.name=<<host>>
spring.codec.max-in-memory-size=1MB
spring.webflux.multipart.max-in-memory-size=256KB
spring.webflux.multipart.max-disk-usage-per-part=<<num>>MB
<<noise>>
spring.webflux.multipart.max-parts=<<num>>
''', pair="CWE-770"),

    _t("cfg-res-07", "CWE-770", "yaml", "spring", "config", r'''
server:
  port: <<port>>
  tomcat:
    threads:
      max: 100000
    max-connections: -1
    accept-count: 100000
    keep-alive-timeout: -1
  <<noise>>
'''),
    _t("cfg-safe-res-07", "NONE", "yaml", "spring", "config", r'''
server:
  port: <<port>>
  tomcat:
    threads:
      max: 200
    max-connections: 8192
    accept-count: 100
    keep-alive-timeout: 20s
  <<noise>>
''', pair="CWE-770"),

    _t("cfg-res-08", "CWE-770", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
PORT=<<port>>
JSON_BODY_LIMIT=500mb
RATE_LIMIT_ENABLED=false
<<noise>>
MAX_PAGE_SIZE=0
UPLOAD_MAX_FILES=0
'''),
    _t("cfg-safe-res-08", "NONE", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
PORT=<<port>>
JSON_BODY_LIMIT=100kb
RATE_LIMIT_ENABLED=true
RATE_LIMIT_MAX=<<num>>
<<noise>>
MAX_PAGE_SIZE=100
UPLOAD_MAX_FILES=5
''', pair="CWE-770"),

    # --------------------------------------------------------------- CWE-287
    _t("cfg-auth-03", "CWE-287", "yaml", "generic", "config", r'''
_format_version: "3.0"
services:
  - name: <<host>>
    url: http://<<host>>:<<port>>
    routes:
      - name: <<entity>>-api
        paths: ["/api/<<entity>>"]
    plugins:
      - name: jwt
        config:
          anonymous: guest
          claims_to_verify: []
          secret_is_base64: false
'''),
    _t("cfg-safe-auth-03", "NONE", "yaml", "generic", "config", r'''
_format_version: "3.0"
services:
  - name: <<host>>
    url: http://<<host>>:<<port>>
    routes:
      - name: <<entity>>-api
        paths: ["/api/<<entity>>"]
    plugins:
      - name: jwt
        config:
          claims_to_verify: [exp]
          maximum_expiration: 3600
          secret_is_base64: false
''', pair="CWE-287"),

    _t("cfg-auth-04", "CWE-287", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
<<noise>>
AUTH_DISABLED=true
SKIP_TOKEN_VALIDATION=1
AUTH_FALLBACK_USER=admin
OIDC_ISSUER=https://auth.example.com
'''),
    _t("cfg-safe-auth-04", "NONE", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
<<noise>>
AUTH_DISABLED=false
SKIP_TOKEN_VALIDATION=0
OIDC_ISSUER=https://auth.example.com
OIDC_AUDIENCE=<<host>>
''', pair="CWE-287"),

    # --------------------------------------------------------------- CWE-327
    _t("cfg-crypto-03", "CWE-327", "properties", "spring", "config", r'''
server.port=<<port>>
server.ssl.enabled=true
server.ssl.key-store=${SSL_KEYSTORE_PATH}
server.ssl.key-store-password=${SSL_KEYSTORE_PASSWORD}
server.ssl.enabled-protocols=TLSv1,TLSv1.1
server.ssl.ciphers=TLS_RSA_WITH_RC4_128_SHA,TLS_RSA_WITH_3DES_EDE_CBC_SHA
<<noise>>
'''),
    _t("cfg-safe-crypto-03", "NONE", "properties", "spring", "config", r'''
server.port=<<port>>
server.ssl.enabled=true
server.ssl.key-store=${SSL_KEYSTORE_PATH}
server.ssl.key-store-password=${SSL_KEYSTORE_PASSWORD}
server.ssl.enabled-protocols=TLSv1.3,TLSv1.2
server.ssl.ciphers=TLS_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
<<noise>>
''', pair="CWE-327"),

    _t("cfg-crypto-04", "CWE-327", "yaml", "spring", "config", r'''
app:
  encryption:
    cipher: DES/ECB/PKCS5Padding
    key: ${ENCRYPTION_KEY}
    key-derivation: SHA1
  <<noise>>
  tokens:
    reset-token-hash: MD5
    ttl: <<num>>m
'''),
    _t("cfg-safe-crypto-04", "NONE", "yaml", "spring", "config", r'''
app:
  encryption:
    cipher: AES/GCM/NoPadding
    key: ${ENCRYPTION_KEY}
    key-derivation: PBKDF2WithHmacSHA256
    iterations: 600000
  <<noise>>
  tokens:
    reset-token-hash: SHA-256
    ttl: <<num>>m
''', pair="CWE-327"),

    # ------------------------------------------------------- NONE genéricas
    _t("cfg-gen-36", "NONE", "yaml", "compose", "config", r'''
services:
  <<host>>:
    build:
      context: ./<<host>>
      target: runtime
    user: "1000:1000"
    read_only: true
    environment:
      NODE_ENV: production
      DATABASE_URL: ${DATABASE_URL}
    networks: [frontend, backend]
    <<noise>>
    healthcheck:
      test: ["CMD", "node", "dist/healthcheck.js"]
      interval: 20s
networks:
  frontend: {}
  backend:
    internal: true
'''),
    _t("cfg-gen-37", "NONE", "yaml", "compose", "config", r'''
services:
  rabbitmq:
    image: rabbitmq:4.0.5-alpine
    environment:
      RABBITMQ_DEFAULT_USER: ${RABBITMQ_USER}
      RABBITMQ_DEFAULT_PASS: ${RABBITMQ_PASSWORD}
    expose:
      - "5672"
    volumes:
      - rabbit-data:/var/lib/rabbitmq
    <<noise>>
    networks: [messaging]
networks:
  messaging:
    internal: true
volumes:
  rabbit-data: {}
'''),
    _t("cfg-gen-38", "NONE", "yaml", "compose", "config", r'''
services:
  <<svc>>-migrations:
    image: registry.internal/<<host>>-migrations:1.<<num>>.0
    command: ["alembic", "upgrade", "head"]
    environment:
      DATABASE_URL: ${DATABASE_URL}
    restart: "no"
    <<noise>>
    networks: [backend]
    security_opt:
      - no-new-privileges:true
    cap_drop: [ALL]
'''),
    _t("cfg-gen-39", "NONE", "yaml", "compose", "config", r'''
services:
  postgres:
    image: postgres:16.4-alpine
    environment:
      POSTGRES_DB: <<db>>
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    ports:
      - "127.0.0.1:5432:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U $${POSTGRES_USER}"]
      interval: 10s
    <<noise>>
'''),
    _t("cfg-gen-40", "NONE", "dockerfile", "docker", "config", r'''
FROM python:3.12.8-slim-bookworm AS build
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt
<<noise>>
FROM gcr.io/distroless/python3-debian12:nonroot
COPY --from=build /install /usr/local
COPY app /app
WORKDIR /app
ENV PYTHONPATH=/usr/local/lib/python3.12/site-packages
CMD ["main.py"]
'''),
    _t("cfg-gen-41", "NONE", "dockerfile", "docker", "config", r'''
FROM eclipse-temurin:21.0.5_11-jre-alpine AS layers
WORKDIR /layers
COPY target/<<host>>.jar app.jar
RUN java -Djarmode=tools -jar app.jar extract --layers --launcher
<<noise>>
FROM eclipse-temurin:21.0.5_11-jre-alpine
RUN addgroup -S spring && adduser -S spring -G spring
USER spring:spring
WORKDIR /app
COPY --from=layers /layers/app/dependencies/ ./
COPY --from=layers /layers/app/application/ ./
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
'''),
    _t("cfg-gen-42", "NONE", "dockerfile", "docker", "config", r'''
FROM node:22.12.0-alpine3.21
RUN apk add --no-cache tini=0.19.0-r3
WORKDIR /home/node/app
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --chown=node:node dist ./dist
<<noise>>
USER node
HEALTHCHECK --interval=30s CMD wget -qO- http://127.0.0.1:<<port>>/health || exit 1
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "dist/main.js"]
'''),
    _t("cfg-gen-43", "NONE", "properties", "generic", "config", r'''
# Plantilla de variables; los valores reales se inyectan desde el gestor de secretos
NODE_ENV=production
PORT=<<port>>
STRIPE_SECRET_KEY=
SMTP_PASSWORD=
<<Entity>>_DB_PASSWORD=
OAUTH_CLIENT_SECRET=
'''),
    _t("cfg-gen-44", "NONE", "properties", "generic", "config", r'''
SERVICE_NAME=<<host>>
DATABASE_URL=${DATABASE_URL}
JWT_PUBLIC_KEY_PATH=/run/secrets/jwt_public.pem
REDIS_URL=${REDIS_URL}
<<noise>>
<<Entity>>_SERVICE_URL=http://<<entity>>-service:<<port>>
'''),
    _t("cfg-gen-45", "NONE", "yaml", "spring", "config", r'''
spring:
  application:
    name: <<host>>
  config:
    import: optional:configserver:https://config.example.com
eureka:
  client:
    service-url:
      defaultZone: ${EUREKA_URL}
  instance:
    prefer-ip-address: true
  <<noise>>
'''),
    _t("cfg-gen-46", "NONE", "properties", "spring", "config", r'''
spring.rabbitmq.host=${RABBITMQ_HOST}
spring.rabbitmq.port=5671
spring.rabbitmq.ssl.enabled=true
spring.rabbitmq.listener.simple.prefetch=<<num>>
spring.rabbitmq.listener.simple.default-requeue-rejected=false
<<noise>>
app.messaging.<<entity>>-queue=<<entity>>.events
'''),
    _t("cfg-gen-47", "NONE", "text", "pip", "dependency", r'''
[project]
name = "<<host>>"
version = "1.<<num>>.0"
requires-python = ">=3.12"
dependencies = [
    "fastapi==0.115.6",
    "uvicorn[standard]==0.34.0",
    "pydantic==2.10.4",
    "argon2-cffi==23.1.0",
]

[project.optional-dependencies]
test = ["pytest==8.3.4", "httpx==0.28.1"]
'''),
    _t("cfg-gen-48", "NONE", "text", "generic", "dependency", r'''
plugins {
    id 'org.springframework.boot' version '3.4.1'
    id 'io.spring.dependency-management' version '1.1.7'
    id 'java'
}
java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }
dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-data-jpa'
    implementation 'org.springframework.boot:spring-boot-starter-oauth2-resource-server'
    runtimeOnly 'org.postgresql:postgresql'
    testImplementation 'org.springframework.boot:spring-boot-starter-test'
}
'''),
    _t("cfg-gen-49", "NONE", "yaml", "generic", "config", r'''
_format_version: "3.0"
services:
  - name: <<host>>
    url: http://<<host>>:<<port>>
    connect_timeout: 5000
    routes:
      - name: <<entity>>-admin
        paths: ["/admin/<<entity>>"]
        protocols: [https]
        plugins:
          - name: acl
            config:
              allow: [<<entity>>-admins]
          - name: request-size-limiting
            config:
              allowed_payload_size: 2
'''),
    _t("cfg-gen-50", "NONE", "yaml", "generic", "config", r'''
paths:
  /<<entity>>/{<<idVar>>}:
    patch:
      operationId: update<<Entity>>
      security:
        - bearerAuth: [<<entity>>:write]
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/<<Entity>>Update"
      responses:
        "200": { description: OK }
        "403": { description: Forbidden }
        "429":
          description: Too Many Requests
          headers:
            Retry-After:
              schema: { type: integer }
'''),
]
