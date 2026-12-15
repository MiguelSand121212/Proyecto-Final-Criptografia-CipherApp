package cripto.biblioteca;

import cripto.flujo.Flujo;
import cripto.modooperacion.Modo;
import cripto.seguridad.Integridad;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;

/** Reproduce los paquetes completos guardados antes de la simplificación del motor. */
public final class PruebasCompatibilidad {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) throws Exception {
        Path carpeta = Files.createTempDirectory("compatibilidad-cifra-");
        Path anterior = carpeta.resolve("anterior.cifra");
        Path actual = carpeta.resolve("actual.cifra");
        var paquetes = new HashSet<String>();
        var hashes = EnumSet.noneOf(Integridad.class);
        int contadores = 0;
        try (var recurso = Objects.requireNonNull(PruebasCompatibilidad.class.getResourceAsStream("/compatibilidad/cifra-v1.tsv"));
             var lector = new BufferedReader(new InputStreamReader(recurso, StandardCharsets.UTF_8))) {
            for (String linea; (linea = lector.readLine()) != null; ) {
                if (linea.startsWith("#") || linea.isBlank()) continue;
                String[] campos = linea.split("\t", -1);
                switch (campos[0]) {
                    case "P" -> {
                        verificarPaquete(campos, anterior, actual);
                        exigir(paquetes.add(campos[1] + "/" + campos[2] + "/" + campos[5].length()), "Paquete duplicado");
                    }
                    case "H" -> {
                        verificarHash(campos);
                        exigir(hashes.add(Integridad.valueOf(campos[1])), "Huella duplicada");
                    }
                    case "F" -> {
                        verificarContador(campos);
                        contadores++;
                    }
                    default -> throw new AssertionError("Tipo de muestra desconocido");
                }
            }
        } finally {
            Files.deleteIfExists(anterior);
            Files.deleteIfExists(actual);
            Files.delete(carpeta);
        }
        exigir(paquetes.size() == 124 && hashes.size() == Integridad.values().length && contadores == 1,
                "Faltan muestras de referencia");
        System.out.println("Compatibilidad OK · 124 paquetes v1 idénticos y descifrados, 10 hashes y HMAC completos, contador ChaCha20.");
    }

    private static void verificarPaquete(String[] campos, Path anterior, Path actual) throws IOException {
        Seleccion seleccion = Seleccion.leer(campos[1], campos[2]);
        byte[] clave = HEX.parseHex(campos[3]);
        byte[] iv = HEX.parseHex(campos[4]);
        byte[] claro = HEX.parseHex(campos[5]);
        byte[] archivo = Base64.getDecoder().decode(campos[6]);
        BibliotecaCripto biblioteca = new BibliotecaCripto(new SecureRandom() {
            @Override public void nextBytes(byte[] destino) {
                exigir(destino.length == iv.length, "Longitud de IV de " + seleccion);
                System.arraycopy(iv, 0, destino, 0, iv.length);
            }
        });

        Files.write(anterior, archivo);
        Paquete guardado = Paquete.leer(anterior);
        exigir(guardado.seleccion().equals(seleccion) && Arrays.equals(iv, guardado.iv()), "Parámetros de " + seleccion);
        exigir(Arrays.equals(claro, biblioteca.descifrar(guardado, clave).bytes()), "Descifrado anterior de " + seleccion);

        Entrada texto = Entrada.texto(new String(claro, StandardCharsets.UTF_8));
        Paquete nuevo = biblioteca.cifrar(texto, seleccion, clave);
        nuevo.guardar(actual);
        exigir(Files.mismatch(anterior, actual) == -1, "Paquete distinto para " + seleccion);
        Files.delete(actual);

        int esperado = claro.length;
        if (!seleccion.esFlujo() && seleccion.modo() != Modo.CFB) {
            esperado += seleccion.bloque() - claro.length % seleccion.bloque();
        }
        exigir(nuevo.criptograma().length == esperado, "Relleno de " + seleccion);
    }

    private static void verificarHash(String[] campos) throws IOException {
        Integridad hash = Integridad.valueOf(campos[1]);
        byte[] entrada = HEX.parseHex(campos[2]);
        String esperado = campos[3];
        exigir(hash.huella(entrada).equals(esperado), "Huella de bytes " + hash);
        exigir(hash.huella(new ByteArrayInputStream(entrada)).equals(esperado), "Huella de archivo " + hash);
        exigir(HEX.formatHex(hash.resumir(entrada)).equals(esperado), "Resumen binario " + hash);
        exigir(hash.coincide(entrada, esperado), "Verificación " + hash);
        exigir(HEX.formatHex(hash.autenticar(new byte[]{1, 2, 3}, entrada)).equals(campos[4]), "HMAC " + hash);
    }

    private static void verificarContador(String[] campos) {
        Seleccion seleccion = Seleccion.flujo(Flujo.valueOf(campos[1]));
        byte[] clave = HEX.parseHex(campos[2]);
        byte[] nonce = HEX.parseHex(campos[3]);
        long contador = Long.parseLong(campos[4]);
        byte[] claro = HEX.parseHex(campos[5]);
        byte[] cifrado = HEX.parseHex(campos[6]);
        var biblioteca = new BibliotecaCripto();
        exigir(Arrays.equals(cifrado, biblioteca.transformar(true, seleccion, claro, clave, nonce, contador)), "Contador al cifrar");
        exigir(Arrays.equals(claro, biblioteca.transformar(false, seleccion, cifrado, clave, nonce, contador)), "Contador al descifrar");
    }

    private static void exigir(boolean cumple, String mensaje) {
        if (!cumple) throw new AssertionError(mensaje);
    }
}
