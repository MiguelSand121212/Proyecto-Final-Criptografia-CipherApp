package pruebas;

import cripto.flujo.Flujo;
import cripto.seguridad.Firmas;
import cripto.seguridad.Integridad;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HexFormat;

public final class PruebasSeguridad {
    private static final HexFormat HEX = HexFormat.of();
    private PruebasSeguridad() {}

    public static void main(String[] args) throws Exception {
        vectoresDeFlujo();
        pruebasHash();
        pruebasRSA();
        pruebaCertificado();
        System.out.println("OK · ChaCha20, RC4, huellas, firmas y certificado X.509.");
    }

    private static void vectoresDeFlujo() {
        // RFC 8439, apartado 2.4.2. Contador 1 y mensaje de más de un bloque.
        byte[] clave = HEX.parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] nonce = HEX.parseHex("000000000000004a00000000");
        byte[] datos = ("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                + "sunscreen would be it.").getBytes(StandardCharsets.US_ASCII);
        byte[] esperado = HEX.parseHex(
                "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
              + "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
              + "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
              + "5af90bbf74a35be6b40b8eedf2785e42874d");
        comprobar(Arrays.equals(esperado, Flujo.CHACHA20.procesar(datos, clave, nonce)), "Vector ChaCha20 de RFC 8439");

        // RFC 6229, clave de 128 bits, posiciones 0 a 31 y 256 a 271.
        byte[] claveRC4 = HEX.parseHex("0102030405060708090a0b0c0d0e0f10");
        byte[] flujo = Flujo.RC4.procesar(new byte[272], claveRC4, new byte[0]);
        comprobar(HEX.formatHex(flujo, 0, 32).equals("9ac7cc9a609d1ef7b2932899cde41b975248c4959014126a6e8a84f11d1a9e1c"), "Inicio RC4");
        comprobar(HEX.formatHex(flujo, 256, 272).equals("d39d566bc6bce3010768151549f3873f"), "Continuidad RC4");

        SecureRandom random = new SecureRandom();
        for (Flujo cifrador : Flujo.values()) {
            byte[] k = cifrador.generarClave(random);
            byte[] n = new byte[cifrador.bytesNonce()];
            random.nextBytes(n);
            for (int longitud : new int[]{0, 1, 63, 64, 65, 513}) {
                byte[] plano = new byte[longitud];
                random.nextBytes(plano);
                byte[] copia = plano.clone();
                byte[] cifrado = cifrador.procesar(plano, k, n);
                comprobar(Arrays.equals(plano, copia), "Entrada inmutable " + cifrador);
                comprobar(Arrays.equals(plano, cifrador.procesar(cifrado, k, n)), "Recorrido " + cifrador);
            }
            debeFallar(() -> cifrador.procesar(datos, new byte[1], n));
            debeFallar(() -> cifrador.procesar(datos, k, new byte[2]));
        }
    }

    private static void pruebasHash() throws Exception {
        byte[] abc = "abc".getBytes(StandardCharsets.UTF_8);
        String sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        comprobar(Integridad.SHA_256.huella(abc).equals(sha), "Vector SHA-256");
        comprobar(Integridad.SHA_256.coincide(abc, sha.toUpperCase(java.util.Locale.ROOT)), "Hexadecimal");
        comprobar(!Integridad.SHA_256.coincide(new byte[0], sha), "Hash de mensaje alterado");
        debeFallar(() -> Integridad.SHA_256.coincide(abc, "gg".repeat(32)));
        byte[] grande = new byte[64000];
        for (Integridad algoritmo : Integridad.values()) {
            String bytes = algoritmo.huella(grande);
            comprobar(algoritmo.huella(new ByteArrayInputStream(grande)).equals(bytes), "Streaming " + algoritmo);
            comprobar(algoritmo.coincide(new ByteArrayInputStream(grande), bytes), "Validación " + algoritmo);
        }
    }

    private static void pruebasRSA() throws Exception {
        byte[] datos = "Criptografía · integridad 🖼".getBytes(StandardCharsets.UTF_8);
        KeyPair llaves = Firmas.generarLlaves();
        byte[] firma = Firmas.firmar(new ByteArrayInputStream(datos), llaves.getPrivate());
        var publica = Firmas.importarPublica(Firmas.exportarPublica(llaves.getPublic()));
        KeyPair privadaImportada = Firmas.importarPrivada(Firmas.exportarPrivada(llaves.getPrivate()));
        comprobar(Firmas.verificar(datos, firma, publica), "Firma correcta con PEM público");
        comprobar(Firmas.verificar(datos, firma, Firmas.importarPublica(publica.getEncoded())), "Firma correcta con DER");
        comprobar(Arrays.equals(firma, Firmas.firmar(datos, privadaImportada.getPrivate())), "Reimportación privada");
        comprobar(Firmas.verificar(new ByteArrayInputStream(datos), firma, privadaImportada.getPublic()), "Firma por streaming");
        comprobar(!Firmas.verificar(datos, Arrays.copyOf(firma, 3), publica), "Firma truncada");
        firma[8] ^= 1;
        comprobar(!Firmas.verificar(datos, firma, publica), "Firma alterada");
        firma[8] ^= 1;
        datos[0] ^= 1;
        comprobar(!Firmas.verificar(datos, firma, publica), "Contenido alterado");
    }

    private static void pruebaCertificado() throws Exception {
        // keytool del propio JDK emite una credencial temporal para probar un certificado X.509 real.
        String herramienta = System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool";
        Path keytool = Path.of(System.getProperty("java.home"), "bin", herramienta);
        Path directorio = Files.createTempDirectory("prueba-cripto-cert-");
        Path almacen = directorio.resolve("prueba.p12");
        char[] passwordTemporal = "solo-pruebas".toCharArray();
        try {
            Process emision = new ProcessBuilder(keytool.toString(), "-genkeypair", "-alias", "estudiante",
                    "-keyalg", "RSA", "-keysize", "2048", "-storetype", "PKCS12", "-keystore", almacen.toString(),
                    "-storepass", new String(passwordTemporal), "-dname", "CN=Prueba local",
                    "-validity", "2", "-ext", "KU=digitalSignature", "-noprompt").redirectErrorStream(true).start();
            String registro = new String(emision.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            comprobar(emision.waitFor() == 0, "Emisión local: " + registro);
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream flujo = Files.newInputStream(almacen)) { ks.load(flujo, passwordTemporal); }
            X509Certificate cert = Firmas.importarCertificado(ks.getCertificate("estudiante").getEncoded());
            PrivateKey privada = (PrivateKey) ks.getKey("estudiante", passwordTemporal);
            byte[] datos = {0, 1, 2, -1};
            byte[] firma = Firmas.firmar(datos, privada);
            comprobar(Firmas.verificar(new ByteArrayInputStream(datos), firma, cert), "Verificación X.509");
            datos[1]++;
            comprobar(!Firmas.verificar(datos, firma, cert), "Integridad con certificado");
        } finally {
            Files.deleteIfExists(almacen);
            Files.deleteIfExists(directorio);
        }
    }

    private static void debeFallar(Runnable accion) {
        try { accion.run(); }
        catch (IllegalArgumentException e) { return; }
        throw new AssertionError("Se esperaba una excepción por entrada inválida.");
    }

    private static void comprobar(boolean valida, String mensaje) {
        if (!valida) throw new AssertionError(mensaje);
    }
}
