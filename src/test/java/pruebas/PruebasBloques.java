package pruebas;

import cripto.cifradodescifrado.Algoritmo;
import cripto.cifradodescifrado.CifradorBloque;
import cripto.modooperacion.Modo;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Pruebas ejecutables sin dependencias. La JCE sólo actúa como referencia independiente. */
public final class PruebasBloques {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) throws Exception {
        String mensajeAES = "00112233445566778899aabbccddeeff";
        String claveAES = "000102030405060708090a0b0c0d0e0f";
        vector(Algoritmo.AES_128, claveAES, mensajeAES, "69c4e0d86a7b0430d8cdb78070b4c55a");
        vector(Algoritmo.AES_192, claveAES + "1011121314151617", mensajeAES, "dda97ca4864cdfe06eaf70a0ec0d7191");
        vector(Algoritmo.AES_256, claveAES + "101112131415161718191a1b1c1d1e1f", mensajeAES,
                "8ea2b7ca516745bfeafc49904b496089");
        vector(Algoritmo.DES, "133457799bbcdff1", "0123456789abcdef", "85e813540f0ab405");
        vector(Algoritmo.TRIPLE_DES, "0123456789abcdef23456789abcdef01456789abcdef0123",
                "fedcba9876543210", "0737f6c53750d4a4");
        vector(Algoritmo.HILL, "03030205", "0102", "090c");
        vector(Algoritmo.HILL, "000100010100020301", "010203", "02030b");
        falla(() -> Algoritmo.HILL.crear(new byte[9]));
        falla(() -> Algoritmo.HILL.crear(new byte[6]));
        comprobarModosNIST();
        compararConReferencia();
        rechazarEntradasInvalidas();
        System.out.println("Bloques y modos verificados con vectores conocidos, JCE y pruebas de ida y vuelta.");
    }

    private static void vector(Algoritmo algoritmo, String clave, String mensaje, String esperado) {
        CifradorBloque cifrador = algoritmo.crear(HEX.parseHex(clave));
        byte[] entrada = HEX.parseHex(mensaje);
        byte[] salida = new byte[entrada.length + 3];
        cifrador.cifraBloque(entrada, 0, salida, 3);
        iguales(HEX.parseHex(esperado), Arrays.copyOfRange(salida, 3, salida.length), algoritmo + " cifrado");
        cifrador.descifraBloque(salida, 3, salida, 1);
        iguales(entrada, Arrays.copyOfRange(salida, 1, 1 + entrada.length), algoritmo + " descifrado");
    }

    private static void comprobarModosNIST() {
        CifradorBloque aes = Algoritmo.AES_128.crear(HEX.parseHex("2b7e151628aed2a6abf7158809cf4f3c"));
        byte[] iv = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
        byte[] entrada = HEX.parseHex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        byte[] cbc = Modo.CBC.procesar(true, aes, entrada, iv);
        iguales(HEX.parseHex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"),
               Arrays.copyOf(cbc, entrada.length), "NIST CBC-AES128");
        iguales(HEX.parseHex("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"),
               Modo.CFB.procesar(true, aes, entrada, iv), "NIST CFB128-AES128");
    }

    private static void compararConReferencia() throws Exception {
        Random muestras = new Random(1759);
        SecureRandom generador = new SecureRandom();
        for (Algoritmo algoritmo : Algoritmo.values()) {
            byte[] clave = algoritmo.generarClave(generador);
            CifradorBloque cifrador = algoritmo.crear(clave);
            int bloque = cifrador.bytesBloque();
            for (Modo modo : Modo.values()) {
                byte[] iv = new byte[modo == Modo.ECB ? 0 : bloque];
                muestras.nextBytes(iv);
                byte[] ivOriginal = iv.clone();
                for (int longitud : new int[] {0, 1, bloque - 1, bloque, bloque + 1, bloque * 3, 1337}) {
                    byte[] entrada = new byte[longitud];
                    muestras.nextBytes(entrada);
                    byte[] original = entrada.clone();
                    byte[] cifrado = modo.procesar(true, cifrador, entrada, iv);
                    iguales(original, entrada, "Entrada sin mutar");
                    if (algoritmo != Algoritmo.HILL) {
                        iguales(referencia(algoritmo, modo, clave, iv, entrada), cifrado, algoritmo + " " + modo);
                    }
                    iguales(entrada, modo.procesar(false, cifrador, cifrado, iv), "Recuperación " + algoritmo + " " + modo);
                    iguales(ivOriginal, iv, "IV sin mutar");
                }
            }
        }
    }

    private static byte[] referencia(Algoritmo algoritmo, Modo modo, byte[] clave, byte[] iv, byte[] entrada)
            throws Exception {
        String familia = switch (algoritmo) {
            case DES -> "DES";
            case TRIPLE_DES -> "DESede";
            default -> "AES";
        };
        String relleno = modo == Modo.CFB ? "NoPadding" : "PKCS5Padding";
        Cipher referencia = Cipher.getInstance(familia + "/" + modo.name() + "/" + relleno);
        SecretKeySpec llave = new SecretKeySpec(clave, familia);
        if (modo == Modo.ECB) {
            referencia.init(Cipher.ENCRYPT_MODE, llave);
        } else {
            referencia.init(Cipher.ENCRYPT_MODE, llave, new IvParameterSpec(iv));
        }
        return referencia.doFinal(entrada);
    }

    private static void rechazarEntradasInvalidas() {
        CifradorBloque aes = Algoritmo.AES_128.crear(new byte[16]);
        falla(() -> Algoritmo.HILL.crear(new byte[] {1, 2, 3, 4}));
        falla(() -> Algoritmo.AES_192.crear(new byte[16]));
        falla(() -> Modo.CBC.procesar(true, aes, new byte[0], new byte[0]));
        falla(() -> Modo.ECB.procesar(true, aes, new byte[0], new byte[16]));
        falla(() -> Modo.ECB.procesar(false, aes, new byte[0], new byte[0]));
        falla(() -> Modo.CBC.procesar(false, aes, new byte[3], new byte[16]));
        byte[] bloqueInvalido = new byte[16];
        aes.cifraBloque(new byte[16], 0, bloqueInvalido, 0);
        falla(() -> Modo.ECB.procesar(false, aes, bloqueInvalido, new byte[0]));
    }

    private static void falla(Runnable operacion) {
        try {
            operacion.run();
        } catch (IllegalArgumentException esperada) {
            return;
        }
        throw new AssertionError("Se aceptó una entrada inválida.");
    }

    private static void iguales(byte[] esperado, byte[] observado, String caso) {
        if (!Arrays.equals(esperado, observado)) {
            throw new AssertionError(caso + " esperado " + HEX.formatHex(esperado) + ", obtenido " + HEX.formatHex(observado));
        }
    }
}
