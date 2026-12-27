# Multi-stage Dockerfile for Render & container deployments
FROM maven:3.9.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mvn clean package -DskipTests

FROM eclipse-temurin:21-jre-jammy
WORKDIR /app
RUN groupadd -r voltex && useradd -r -g voltex voltex
COPY --from=build /app/target/IDEA_VOLTEX-1.0-SNAPSHOT.jar app.jar
USER voltex
EXPOSE 8080
ENTRYPOINT ["java", "-XX:+UseContainerSupport", "-XX:MaxRAMPercentage=75.0", "-jar", "app.jar"]
