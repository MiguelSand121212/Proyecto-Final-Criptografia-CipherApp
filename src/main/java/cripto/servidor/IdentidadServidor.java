package cripto.servidor;

import cripto.seguridad.Integridad;
import javax.net.ssl.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.util.Base64;

/** Identidad de transporte exclusiva del servidor, independiente de los pares RSA de los alumnos. */
final class IdentidadServidor {
    /** Genera una identidad local una vez con keytool y devuelve el listener TLS y su huella verificable. */
    static SSLServerSocket abrir(Path carpeta, String direccion, int puerto) throws Exception {
        Files.createDirectories(carpeta);
        Path certificado = carpeta.resolve("servidor.p12");
        Path secreto = carpeta.resolve("clave-tls");
        if (!Files.exists(secreto)) {
            byte[] azar = new byte[32];
            new SecureRandom().nextBytes(azar);
            Files.writeString(secreto, Base64.getEncoder().encodeToString(azar), StandardOpenOption.CREATE_NEW);
        }
        if (!Files.exists(certificado)) {
            String ejecutable = System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool";
            String ruta = Path.of(System.getProperty("java.home"), "bin", ejecutable).toString();
            Process proceso = new ProcessBuilder(ruta, "-genkeypair", "-alias", "cipherapp", "-keyalg", "EC",
                    "-groupname", "secp256r1", "-dname", "CN=CipherApp", "-validity", "3650", "-storetype", "PKCS12",
                    "-keystore", certificado.toString(), "-storepass:file", secreto.toString()).inheritIO().start();
            if (proceso.waitFor() != 0) throw new IllegalStateException("Falló la creación del certificado TLS.");
        }
        char[] clave = Files.readString(secreto).strip().toCharArray();
        KeyStore almacen = KeyStore.getInstance("PKCS12");
        try (var entrada = Files.newInputStream(certificado)) { almacen.load(entrada, clave); }
        KeyManagerFactory fabrica = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        fabrica.init(almacen, clave);
        SSLContext contexto = SSLContext.getInstance("TLS");
        contexto.init(fabrica.getKeyManagers(), null, null);
        System.out.println("Huella TLS SHA-256 = " + Integridad.SHA_256.huella(almacen.getCertificate("cipherapp").getEncoded()));
        return (SSLServerSocket) contexto.getServerSocketFactory().createServerSocket(puerto, 32, InetAddress.getByName(direccion));
    }
}
