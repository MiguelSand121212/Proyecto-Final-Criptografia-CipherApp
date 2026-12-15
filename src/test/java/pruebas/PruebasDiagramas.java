package pruebas;

import cripto.panel.Diagrama;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.imageio.ImageIO;

/** Ejecutable sin dependencias. Un argumento opcional guarda una muestra PNG del descifrado CBC. */
public class PruebasDiagramas {
    public static void main(String[] args) throws Exception {
        byte[] clave = HexFormat.of().parseHex("00112233445566778899aabbccddeeff");
        byte[] iv = HexFormat.of().parseHex("102030405060708090a0b0c0d0e0f001");
        for (String modo : new String[]{"ECB", "CBC", "CFB"}) {
            byte[] vector = modo.equals("ECB") ? new byte[0] : iv;
            for (int longitud : new int[]{0, 1, 15, 16, 17, 32, 33}) {
                byte[] datos = new byte[longitud];
                for (int i = 0; i < longitud; i++) {
                    datos[i] = (byte) (i + 8);
                }
                Cipher referencia = Cipher.getInstance("AES/" + modo + (modo.equals("CFB") ? "/NoPadding" : "/PKCS5Padding"));
                referencia.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(clave, "AES"),
                        modo.equals("ECB") ? null : new IvParameterSpec(iv));
                byte[] criptograma = referencia.doFinal(datos);
                byte[] copia = criptograma.clone();
                BufferedImage cifrar = Diagrama.generar("AES-128", modo, true, datos, criptograma, vector, 16);
                BufferedImage descifrar = Diagrama.generar("AES-128", modo, false, criptograma, datos, vector, 16);
                comprobar(cifrar.getHeight() == descifrar.getHeight(), "Altura según número de bloques");
                comprobar(cifrar.getWidth() > cifrar.getHeight(), "Orientación apaisada");
                comprobar(Arrays.equals(criptograma, copia), "La visualización debe preservar el criptograma");
                comprobar(cifrar.getHeight() < 500 == (criptograma.length <= 16), "Filas visibles");
                if (modo.equals("CBC") && longitud == 17) {
                    ByteArrayOutputStream png = new ByteArrayOutputStream();
                    comprobar(ImageIO.write(descifrar, "PNG", png), "Escritura PNG");
                    BufferedImage releida = ImageIO.read(new ByteArrayInputStream(png.toByteArray()));
                    comprobar(releida.getRGB(100, 98) == descifrar.getRGB(100, 98), "Lectura PNG");
                    if (args.length == 1) {
                        ImageIO.write(descifrar, "PNG", Path.of(args[0]).toFile());
                    }
                }
            }
        }
        for (String flujo : new String[]{"ChaCha20", "RC4"}) {
            byte[] nonce = new byte[flujo.equals("ChaCha20") ? 12 : 0];
            for (int n : new int[]{0, 1, 8, 9, 63, 64, 65}) {
                for (boolean sentido : new boolean[]{true, false}) {
                    byte[] a = new byte[n];
                    byte[] b = new byte[n];
                    Arrays.fill(b, (byte) 0x4A);
                    Diagrama.generar(flujo, "FLUJO", sentido, a, b, nonce, 0);
                }
            }
        }
        // Para un claro vacío PKCS#7 todavía produce un bloque completo, aun con Hill de 2 bytes.
        Diagrama.generar("Hill 2×2", "ECB", false, new byte[2], new byte[0], null, 2);
        rechazar(() -> Diagrama.generar("AES-128", "CBC", true, new byte[0], new byte[16], new byte[0], 16));
        rechazar(() -> Diagrama.generar("AES-128", "ECB", false, new byte[0], new byte[0], null, 16));
        rechazar(() -> Diagrama.generar("AES-128", "CFB", true, new byte[3], new byte[2], iv, 16));
        System.out.println("Diagramas verificados: modos, flujo, PNG, relleno, segmentos parciales y entrada vacía.");
    }

    private static void rechazar(Runnable operacion) {
        try {
            operacion.run();
        } catch (IllegalArgumentException esperado) {
            return;
        }
        throw new AssertionError("Se esperaban datos rechazados");
    }

    private static void comprobar(boolean cumple, String mensaje) {
        if (!cumple) {
            throw new AssertionError(mensaje);
        }
    }
}
