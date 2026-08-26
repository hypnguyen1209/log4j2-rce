FROM maven:3.9-eclipse-temurin-11 AS build
WORKDIR /app
COPY pom.xml .
COPY src/ src/
RUN mvn package -q -DskipTests

FROM eclipse-temurin:11
WORKDIR /app
COPY --from=build /app/target/classes/ /app/classes/
COPY --from=build /app/target/lib/ /app/lib/
ENV CLASSPATH="/app/classes:/app/lib/*"
EXPOSE 8000
CMD ["java", "HttpLogReceiver"]
