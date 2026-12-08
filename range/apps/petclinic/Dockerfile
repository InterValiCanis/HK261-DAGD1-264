# Spring PetClinic build tu ma nguon tai commit da ghim; context = range/gen/build/_src/spring-petclinic.
FROM maven@sha256:1a352420f7aba21f5ad08df31bab55f74c013fb491f1ae8ab1dd7ff9ed698584 AS build
WORKDIR /src
COPY . .
RUN mvn -q -B -DskipTests -Dcheckstyle.skip -Dspring-javaformat.skip=true -Djacoco.skip=true package \
 && cp target/*.jar /app.jar

FROM eclipse-temurin@sha256:d5ba8a33c5ed157816c148ec3010926438430d197cd435324c9ef17fd86df75f
LABEL org.opencontainers.image.version="4.0.0-SNAPSHOT@1a87d29 (Spring Boot 4.2.0)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/spring-projects/spring-petclinic" \
      org.opencontainers.image.revision="1a87d2987d2cb7bd4247859db286b068cad1c40c"
COPY --from=build /app.jar /app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=60", "-jar", "/app.jar"]
