# syntax=docker/dockerfile:1

# 1. Frontend: Vite writes the build into src/main/resources/static.
FROM node:22-alpine AS frontend
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# 2. Backend: test and package the Spring Boot jar with the frontend inside.
FROM maven:3.9-eclipse-temurin-21 AS backend
WORKDIR /build
COPY pom.xml ./
RUN mvn -B -q dependency:go-offline
COPY src ./src
COPY rules.json ./
COPY samples ./samples
COPY --from=frontend /build/src/main/resources/static ./src/main/resources/static
RUN mvn -B package

# 3. Runtime: JRE only, non-root.
FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
RUN addgroup -S dpi && adduser -S dpi -G dpi
COPY --from=backend /build/target/dpi-engine.jar ./app.jar
COPY rules.json ./
COPY samples ./samples
USER dpi
# Sized for a 512 MB instance.
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+UseSerialGC -Xss512k"
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
