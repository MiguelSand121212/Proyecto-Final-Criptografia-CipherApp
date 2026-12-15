package cripto.seguridad;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.*;
import java.util.Base64;

/** Firmas separadas RSA con SHA-256. Las credenciales se importan desde DER o PEM. */
public final class Firmas {
    /** Esquemas RSA admitidos para vincular la autoría a un mensaje completo. */
    public enum Esquema {
        SHA256("SHA256withRSA"), SHA384("SHA384withRSA"), SHA512("SHA512withRSA");
        private final String nombre;
        /** Asocia la elección de hash con el proveedor de firmas del JDK. */
        Esquema(String nombre) { this.nombre = nombre; }

        /** Firma la secuencia canónica con la clave privada local y el hash elegido. */
        public byte[] firmar(byte[] datos, PrivateKey privada) throws GeneralSecurityException {
            Signature motor = Signature.getInstance(nombre);
            motor.initSign(privada);
            motor.update(datos);
            return motor.sign();
        }

        /** Verifica el mismo contexto firmado mediante la clave pública del interlocutor. */
        public boolean verificar(byte[] datos, byte[] firma, PublicKey publica) throws GeneralSecurityException {
            if (!longitudValida(firma, publica)) return false;
            Signature motor = Signature.getInstance(nombre);
            motor.initVerify(publica);
            motor.update(datos);
            return motor.verify(firma);
        }
    }
    private static final String ALGORITMO = "SHA256withRSA";

    private Firmas() {}

    public static KeyPair generarLlaves() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(3072);
        return generador.generateKeyPair();
    }

    public static byte[] firmar(byte[] datos, PrivateKey clave) throws GeneralSecurityException {
        return Esquema.SHA256.firmar(datos, clave);
    }

    public static byte[] firmar(InputStream datos, PrivateKey clave) throws GeneralSecurityException, IOException {
        Signature firma = iniciarFirma(clave);
        actualizar(firma, datos);
        return firma.sign();
    }

    private static Signature iniciarFirma(PrivateKey clave) throws GeneralSecurityException {
        Signature firma = Signature.getInstance(ALGORITMO);
        firma.initSign(clave);
        return firma;
    }

    private static Signature iniciarVerificacion(PublicKey clave) throws GeneralSecurityException {
        Signature verificador = Signature.getInstance(ALGORITMO);
        verificador.initVerify(clave);
        return verificador;
    }

    public static boolean verificar(byte[] datos, byte[] firma, PublicKey clave) throws GeneralSecurityException {
        return Esquema.SHA256.verificar(datos, firma, clave);
    }

    public static boolean verificar(InputStream datos, byte[] firma, PublicKey clave) throws GeneralSecurityException, IOException {
        if (!longitudValida(firma, clave)) return false;
        Signature verificador = iniciarVerificacion(clave);
        actualizar(verificador, datos);
        return verificador.verify(firma);
    }

    private static boolean longitudValida(byte[] firma, PublicKey clave) throws InvalidKeyException {
        if (!(clave instanceof RSAPublicKey rsa)) throw new InvalidKeyException("Se requiere una clave RSA.");
        return firma.length == (rsa.getModulus().bitLength() + 7) / 8;
    }

    private static void actualizar(Signature firma, InputStream datos) throws IOException, SignatureException {
        byte[] bloque = new byte[16384];
        int n;
        while ((n = datos.read(bloque)) != -1) firma.update(bloque, 0, n);
    }

    /** Comprueba vigencia y uso para firma. La identidad de la CA requiere una cadena de confianza aparte. */
    public static boolean verificar(byte[] datos, byte[] firma, X509Certificate certificado) throws GeneralSecurityException {
        return verificar(datos, firma, claveParaVerificar(certificado));
    }

    public static boolean verificar(InputStream datos, byte[] firma, X509Certificate certificado) throws GeneralSecurityException, IOException {
        return verificar(datos, firma, claveParaVerificar(certificado));
    }

    private static PublicKey claveParaVerificar(X509Certificate certificado) throws GeneralSecurityException {
        certificado.checkValidity();
        boolean[] uso = certificado.getKeyUsage();
        if (uso != null && !uso[0] && !uso[1]) {
            throw new InvalidKeyException("El certificado no permite el uso de la clave para firmar mensajes.");
        }
        return certificado.getPublicKey();
    }

    public static KeyPair importarPrivada(byte[] archivo) throws GeneralSecurityException {
        KeyFactory fabrica = KeyFactory.getInstance("RSA");
        PrivateKey privada = fabrica.generatePrivate(new PKCS8EncodedKeySpec(decodificar(archivo, "PRIVATE KEY")));
        if (!(privada instanceof RSAPrivateCrtKey rsa)) {
            throw new InvalidKeySpecException("Se requiere una clave privada RSA con parámetros CRT.");
        }
        PublicKey publica = fabrica.generatePublic(new RSAPublicKeySpec(rsa.getModulus(), rsa.getPublicExponent()));
        return new KeyPair(publica, privada);
    }

    public static PublicKey importarPublica(byte[] archivo) throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(decodificar(archivo, "PUBLIC KEY")));
    }

    public static X509Certificate importarCertificado(byte[] archivo) throws GeneralSecurityException {
        var flujo = new ByteArrayInputStream(decodificar(archivo, "CERTIFICATE"));
        X509Certificate certificado = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(flujo);
        if (!(certificado.getPublicKey() instanceof RSAPublicKey)) throw new InvalidKeyException("El certificado debe contener una clave RSA.");
        if (flujo.available() != 0) throw new IllegalArgumentException("Selecciona un archivo con un solo certificado X.509.");
        return certificado;
    }

    public static byte[] exportarPublica(PublicKey clave) { return pem("PUBLIC KEY", clave.getEncoded()); }
    public static byte[] exportarPrivada(PrivateKey clave) { return pem("PRIVATE KEY", clave.getEncoded()); }

    private static byte[] pem(String tipo, byte[] contenido) {
        String base64 = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(contenido);
        return ("-----BEGIN " + tipo + "-----\n" + base64 + "\n-----END " + tipo + "-----\n").getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] decodificar(byte[] archivo, String tipo) {
        if (archivo.length == 0) throw new IllegalArgumentException("El archivo está vacío.");
        if (archivo[0] == 0x30) return archivo; // Secuencia ASN.1 en DER.
        String texto = new String(archivo, StandardCharsets.US_ASCII).strip();
        String inicio = "-----BEGIN " + tipo + "-----";
        String fin = "-----END " + tipo + "-----";
        if (!texto.startsWith(inicio) || !texto.endsWith(fin)) {
            throw new IllegalArgumentException("Se esperaba un archivo " + tipo + " en DER o PEM.");
        }
        String base64 = texto.substring(inicio.length(), texto.length() - fin.length()).replaceAll("\\s", "");
        return Base64.getDecoder().decode(base64);
    }
}
