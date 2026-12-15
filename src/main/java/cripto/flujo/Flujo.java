package cripto.flujo;

import java.security.SecureRandom;
import java.util.Objects;

/** Un cifrador de flujo utiliza la misma operación XOR en ambos sentidos. */
public enum Flujo {
    CHACHA20("ChaCha20", 32, 12),
    RC4("RC4", 16, 0);

    private final String nombre;
    private final int bytesClave;
    private final int bytesNonce;

    Flujo(String nombre, int bytesClave, int bytesNonce) {
        this.nombre = nombre;
        this.bytesClave = bytesClave;
        this.bytesNonce = bytesNonce;
    }

    public int bytesClave() { return bytesClave; }
    public int bytesNonce() { return bytesNonce; }

    public byte[] generarClave(SecureRandom random) {
        byte[] clave = new byte[bytesClave];
        random.nextBytes(clave);
        return clave;
    }

    public byte[] procesar(byte[] entrada, byte[] clave, byte[] nonce) {
        return procesar(entrada, clave, nonce, 1);
    }

    /** Permite fijar el contador inicial de ChaCha20 sin desbordar 32 bits. */
    public byte[] procesar(byte[] entrada, byte[] clave, byte[] nonce, long contador) {
        if (contador < 0 || contador > 0xffffffffL || contador + (entrada.length + 63L) / 64 > 0x100000000L)
            throw new IllegalArgumentException("El contador de ChaCha20 excede 32 bits.");
        Objects.requireNonNull(entrada, "Faltan los datos de entrada.");
        if (clave == null || clave.length != bytesClave) {
            throw new IllegalArgumentException(nombre + " requiere una clave de " + bytesClave + " bytes.");
        }
        if (nonce == null || nonce.length != bytesNonce) {
            throw new IllegalArgumentException(nombre + " requiere " + bytesNonce + " bytes de nonce.");
        }
        return switch (this) {
            case CHACHA20 -> ChaCha20.procesar(entrada, clave, nonce, (int) contador);
            case RC4 -> RC4Clasico.procesar(entrada, clave);
        };
    }

    @Override public String toString() { return nombre; }
}
