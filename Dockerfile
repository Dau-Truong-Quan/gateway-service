# ---- Stage 1: build the JAR with Maven ----
FROM maven:3.9-eclipse-temurin-17-alpine AS build
WORKDIR /app

# Copy the POM first so Maven dependency downloads are cached in a separate layer.
# The COPY src step below only invalidates the cache when source code changes.
COPY pom.xml .
RUN mvn dependency:go-offline -B

COPY src ./src
RUN mvn package -DskipTests -B

# ---- Stage 2: minimal runtime image ----
FROM eclipse-temurin:17-jre-alpine
WORKDIR /app

COPY --from=build /app/target/gateway-service-0.0.1-SNAPSHOT.jar app.jar

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "app.jar"]
