package cripto.cifradodescifrado;

import java.security.SecureRandom;

public enum Algoritmo {
    HILL("Hill 2×2", 4, 2),
    DES("DES", 8, 8),
    TRIPLE_DES("3DES", 24, 8),
    AES_128("AES-128", 16, 16),
    AES_192("AES-192", 24, 16),
    AES_256("AES-256", 32, 16);

    private final String nombre;
    private final int bytesClave;
    private final int bytesBloque;

    Algoritmo(String nombre, int bytesClave, int bytesBloque) {
        this.nombre = nombre;
        this.bytesClave = bytesClave;
        this.bytesBloque = bytesBloque;
    }

    public int bytesClave() { return bytesClave; }

    public int bytesBloque() { return bytesBloque; }

    @Override
    public String toString() { return nombre; }

    void validarClave(byte[] clave) {
        if (clave == null || clave.length != bytesClave) {
            throw new IllegalArgumentException(nombre + " requiere una clave de " + bytesClave + " bytes.");
        }
    }

    public CifradorBloque crear(byte[] clave) {
        return switch (this) {
            case HILL -> new Hill(clave);
            case DES -> new DES(clave);
            case TRIPLE_DES -> new TripleDES(clave);
            case AES_128 -> new AES128(clave);
            case AES_192 -> new AES192(clave);
            case AES_256 -> new AES256(clave);
        };
    }

    public byte[] generarClave(SecureRandom random) {
        if (this == HILL) return Hill.generarClave(bytesBloque, random);
        byte[] clave = new byte[bytesClave];
        random.nextBytes(clave);
        if (this == DES || this == TRIPLE_DES) {
            // El último bit de cada byte de una clave DES completa su paridad impar.
            for (int i = 0; i < clave.length; i++) {
                int sieteBits = clave[i] & 0xfe;
                clave[i] = (byte) (sieteBits | (1 ^ (Integer.bitCount(sieteBits) & 1)));
            }
        }
        return clave;
    }
}
