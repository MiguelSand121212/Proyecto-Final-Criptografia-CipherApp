package cripto.seguridad;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Huellas reproducibles en hexadecimal sobre los bytes de la entrada. */
public enum Integridad {
    SHA_256("SHA-256"), SHA_384("SHA-384"), SHA_512("SHA-512"), SHA_224("SHA-224"),
    SHA3_256("SHA3-256"), SHA3_384("SHA3-384"), SHA3_512("SHA3-512"), SHA3_224("SHA3-224"),
    SHA_1("SHA-1", "SHA-1 · histórico"), MD5("MD5", "MD5 · histórico");

    private static final HexFormat HEXADECIMAL = HexFormat.of();
    private final String algoritmo;
    private final String etiqueta;

    Integridad(String algoritmo) { this(algoritmo, algoritmo); }
    Integridad(String algoritmo, String etiqueta) {
        this.algoritmo = algoritmo;
        this.etiqueta = etiqueta;
    }

    public String huella(byte[] datos) {
        return HEXADECIMAL.formatHex(resumir(datos));
    }

    public String huella(InputStream entrada) throws IOException {
        return HEXADECIMAL.formatHex(resumir(entrada));
    }

    public boolean coincide(InputStream entrada, String esperado) throws IOException {
        return coincideCalculada(resumir(entrada), esperado);
    }

    public boolean coincide(byte[] datos, String esperado) {
        return coincideCalculada(resumir(datos), esperado);
    }

    private boolean coincideCalculada(byte[] calculado, String esperado) {
        String texto = esperado.strip();
        if (texto.length() != calculado.length * 2) {
            throw new IllegalArgumentException("La huella de " + algoritmo + " debe tener "
                    + (calculado.length * 2) + " caracteres hexadecimales.");
        }
        byte[] referencia;
        try {
            referencia = HEXADECIMAL.parseHex(texto);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("La huella admite dígitos del 0 al 9 y letras de la A a la F.", e);
        }
        return MessageDigest.isEqual(calculado, referencia);
    }

    /** Calcula el resumen sobre los bytes que recibió el taller o el chat. */
    public byte[] resumir(byte[] datos) {
        MessageDigest funcion = nuevoDigest();
        return funcion.digest(datos);
    }

    /** Para un archivo se alimenta la misma función por partes. */
    private byte[] resumir(InputStream entrada) throws IOException {
        MessageDigest digest = nuevoDigest();
        byte[] bloque = new byte[16384];
        int leidos;
        while ((leidos = entrada.read(bloque)) != -1) {
            digest.update(bloque, 0, leidos);
        }
        return digest.digest();
    }

    private MessageDigest nuevoDigest() {
        try {
            return MessageDigest.getInstance(algoritmo);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("El JDK no dispone de " + algoritmo + ".", e);
        }
    }

    @Override public String toString() { return etiqueta; }

    /** Calcula HMAC con el mismo resumen de la opción elegida, incluso para SHA-3. */
    public byte[] autenticar(byte[] clave, byte[] datos) {
        String nombre = "Hmac" + (algoritmo.startsWith("SHA3") ? algoritmo : algoritmo.replace("-", ""));
        try {
            var mac = javax.crypto.Mac.getInstance(nombre);
            mac.init(new javax.crypto.spec.SecretKeySpec(clave, nombre));
            return mac.doFinal(datos);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("HMAC no disponible para " + algoritmo, e);
        }
    }

}
