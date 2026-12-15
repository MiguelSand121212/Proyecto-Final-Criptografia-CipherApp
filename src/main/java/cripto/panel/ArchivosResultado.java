package cripto.panel;

import cripto.biblioteca.Entrada;
import cripto.biblioteca.Paquete;
import cripto.seguridad.Integridad;
import java.util.HexFormat;
import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

final class ArchivosResultado {
    @FunctionalInterface
    interface Escritura { void escribir(Path carpeta) throws IOException; }

    static Path exportar(Path raiz, String prefijo, Escritura escritura) throws IOException {
        Files.createDirectories(raiz);
        Path temporal = Files.createTempDirectory(raiz, ".exportando-");
        try {
            escritura.escribir(temporal);
            return publicar(raiz, prefijo, temporal);
        } catch (IOException | RuntimeException e) {
            try {
                try (DirectoryStream<Path> archivos = Files.newDirectoryStream(temporal)) {
                    for (Path archivo : archivos) Files.delete(archivo);
                }
                Files.delete(temporal);
            } catch (IOException limpieza) {
                e.addSuppressed(limpieza);
            }
            throw e;
        }
    }

    private static Path publicar(Path raiz, String prefijo, Path temporal) throws IOException {
        String fecha = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
        for (int i = 1; ; i++) {
            Path carpeta = raiz.resolve(prefijo + "-" + fecha + (i == 1 ? "" : "-" + i));
            try { return Files.move(temporal, carpeta); }
            catch (FileAlreadyExistsException repetida) { /* Otra exportación ocurrió en el mismo segundo. */ }
        }
    }
    static Path guardar(Path raiz, Paquete p, Entrada recuperada, BufferedImage diagrama, VistaCifrada vista) throws IOException {
        return exportar(raiz, recuperada == null ? "cifrado" : "descifrado", carpeta -> {
            p.guardar(carpeta.resolve("mensaje.cifra"));
            if (p.formato().esImagen()) {
                png(carpeta.resolve("vista-cifrada.png"), vista.imagen());
            } else {
                Files.write(carpeta.resolve("cifrado.base64.txt"), java.util.Base64.getEncoder().encode(p.criptograma()));
            }
            if (recuperada != null) {
                Path salida;
                if (recuperada.archivo() != null) {
                    salida = carpeta.resolve(nombreRecuperado(recuperada.formato().nombre()));
                    Files.write(salida, recuperada.archivo(), StandardOpenOption.CREATE_NEW);
                } else if (recuperada.formato().esImagen()) {
                    salida = carpeta.resolve("imagen-recuperada.png");
                    png(salida, Entrada.representar(recuperada.formato(), recuperada.bytes(), false));
                } else {
                    salida = carpeta.resolve("texto-recuperado.txt");
                    Files.write(salida, recuperada.bytes(), StandardOpenOption.CREATE_NEW);
                }
                if (p.archivo() != null) {
                    try (var flujo = Files.newInputStream(salida)) {
                        String informe = compararHuellas(p, Integridad.SHA_256.huella(flujo));
                        Files.writeString(carpeta.resolve("verificacion-sha256.txt"), informe + "\n");
                    }
                }
            }
            png(carpeta.resolve("diagrama.png"), diagrama);
        });
    }
    private static String nombreRecuperado(String nombre) {
        String seguro = nombre.replaceAll("[^\\p{L}\\p{N}._ -]", "_").strip().replaceAll("[. ]+$", "");
        if (seguro.length() > 200) seguro = seguro.substring(seguro.length() - 200);
        return "recuperada-" + seguro;
    }

    static String verificacion(Paquete paquete, Entrada recuperada) {
        if (paquete.archivo() == null) return "";
        return compararHuellas(paquete, Integridad.SHA_256.huella(recuperada.contenido()));
    }

    private static String compararHuellas(Paquete paquete, String calculada) {
        String esperada = HexFormat.of().formatHex(paquete.archivo().sha256());
        if (!esperada.equals(calculada)) throw new IllegalArgumentException("El SHA-256 difiere del original.");
        return "SHA-256 original   " + esperada + "\nSHA-256 recuperado " + calculada
                + "\nCoinciden · " + paquete.longitudOriginal() + " bytes verificados.";
    }

    static void png(Path ruta, BufferedImage imagen) throws IOException {
        if (!ImageIO.write(imagen, "PNG", ruta.toFile())) throw new IOException("No se pudo codificar " + ruta.getFileName());
    }
}
