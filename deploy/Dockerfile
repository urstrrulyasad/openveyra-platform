FROM node:22.14.0-bookworm-slim AS console
WORKDIR /src/console
COPY console/package.json ./
RUN npm install --no-audit --no-fund
COPY console/ ./
RUN npm run build
FROM maven:3.9.11-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY agent agent
COPY collector collector
COPY enterprise enterprise
COPY benchmark benchmark
COPY --from=console /src/console/dist/browser/ enterprise/src/main/resources/web/console/
RUN mvn -B -pl enterprise -am package -DskipTests
FROM eclipse-temurin:21-jre
WORKDIR /opt/openveyra
COPY --from=build /src/enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar /opt/openveyra/app.jar
RUN chmod 0444 /opt/openveyra/app.jar
ENV HOME=/tmp JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=65.0 -Djava.io.tmpdir=/tmp"
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["java","-jar","/opt/openveyra/app.jar"]
