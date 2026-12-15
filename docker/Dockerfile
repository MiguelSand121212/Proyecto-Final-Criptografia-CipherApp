FROM eclipse-temurin:21-jdk AS compilacion
WORKDIR /codigo
COPY src/main/java/cripto/ ./cripto/
RUN find cripto -name '*.java' ! -path 'cripto/panel/*' ! -path 'cripto/Main.java' > fuentes.txt && javac -encoding UTF-8 --release 21 -d clases @fuentes.txt && jar --create --file servidor.jar --main-class cripto.servidor.Servidor -C clases .

FROM eclipse-temurin:21-jre
WORKDIR /aplicacion
RUN mkdir /datos && chown 10001:10001 /datos
COPY --from=compilacion /codigo/servidor.jar .
USER 10001:10001
ENV CIPHER_ESCUCHA=0.0.0.0 CIPHER_DATOS=/datos CIPHER_PUERTO=8743
EXPOSE 8743
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=70", "-jar", "servidor.jar"]
