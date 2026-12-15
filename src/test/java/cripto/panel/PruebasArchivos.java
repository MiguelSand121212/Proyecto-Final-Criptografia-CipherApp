package cripto.panel;

import cripto.biblioteca.*;
import cripto.biblioteca.RegistroProceso.Paso;
import cripto.cifradodescifrado.Algoritmo;
import cripto.modooperacion.Modo;
import cripto.seguridad.Firmas;
import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.nio.file.*;
import java.security.*;
import java.util.*;

/** Cifra archivos reales, cierra y reabre el paquete, y verifica el archivo exportado. */
public final class PruebasArchivos {
    public static void main(String[] args) throws Exception {
        Path temporal = Files.createTempDirectory("cifra-archivos-");
        try {
            KeyPair par = Firmas.generarLlaves();
            PublicKey publica = Firmas.importarPublica(Firmas.exportarPublica(par.getPublic()));
            PrivateKey privada = Firmas.importarPrivada(Firmas.exportarPrivada(par.getPrivate())).getPrivate();
            var biblioteca = new BibliotecaCripto();
            var imagen = new BufferedImage(83, 47, BufferedImage.TYPE_INT_RGB);
            var azar = new Random(8321);
            for (int y = 0; y < imagen.getHeight(); y++)
                for (int x = 0; x < imagen.getWidth(); x++) imagen.setRGB(x, y, azar.nextInt());
            for (String extension : List.of("bmp", "png", "jpg", "jpeg")) {
                Path original = temporal.resolve("México." + extension);
                exigir(ImageIO.write(imagen, extension, original.toFile()), "Codificador " + extension);
                if (extension.startsWith("jp")) agregarComentarioJpeg(original);
                Entrada entrada = Entrada.leerImagen(original);
                exigir(entrada.contenido().length == Files.size(original), "Tamaño del archivo");
                for (boolean rsa : new boolean[]{false, true}) {
                    var seleccion = Seleccion.bloques(Algoritmo.AES_128, Modo.CFB);
                    byte[] clave = biblioteca.generarClave(seleccion);
                    Paquete p = rsa ? biblioteca.cifrarRSA(entrada, publica) : biblioteca.cifrar(entrada, seleccion, clave);
                    Path ruta = temporal.resolve(extension + rsa + ".cifra");
                    p.guardar(ruta);
                    Paquete recibido = Paquete.leer(ruta);
                    var receptor = new BibliotecaCripto();
                    Entrada recuperada = rsa ? receptor.descifrarRSA(recibido, privada) : receptor.descifrar(recibido, clave);
                    VistaCifrada vista = VistaCifrada.crear(biblioteca, entrada, p.seleccion(), rsa ? null : clave);
                    Path destino = ArchivosResultado.guardar(temporal, recibido, recuperada, imagen, vista);
                    BufferedImage exportada = ImageIO.read(destino.resolve("vista-cifrada.png").toFile());
                    exigir(exportada.getWidth() == 83 && exportada.getHeight() == 47, "Proporciones de la vista");
                    exigir(Arrays.equals(vista.imagen().getRGB(0, 0, 83, 47, null, 0, 83),
                            exportada.getRGB(0, 0, 83, 47, null, 0, 83)), "Vista exportada idéntica");
                    Path archivo = destino.resolve("recuperada-" + original.getFileName());
                    exigir(Files.mismatch(original, archivo) == -1, "Recuperación exacta " + original);
                    String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(original)));
                    String informe = Files.readString(destino.resolve("verificacion-sha256.txt"));
                    exigir(informe.indexOf(hash) >= 0 && informe.lastIndexOf(hash) > informe.indexOf(hash), "Dos SHA-256 completos");
                    if (rsa && extension.equals("jpg")) {
                        PrivateKey ajena = Firmas.generarLlaves().getPrivate();
                        rechazo(() -> receptor.descifrarRSA(recibido, ajena));
                        recibido.criptograma()[0] ^= 1;
                        rechazo(() -> receptor.descifrarRSA(recibido, privada));
                    }
                }
            }
            var ejemplo = new EjemploProceso(biblioteca, par);
            var fuente = new FuenteProceso();
            for (boolean cifrar : new boolean[]{true, false}) {
                var pasos = ejemplo.pasos(cifrar);
                for (Paso paso : pasos) fuente.resolver(paso);
                if (!cifrar) exigir(pasos.stream().anyMatch(p -> p.nodo().equals("Verificar SHA-256")
                        && p.salida().equals("true")), "Comparación SHA-256 en Proceso");
                exigir(pasos.stream().anyMatch(p -> p.clase().endsWith(".RSA") && p.instruccion().contains("doFinal")), "Paso OAEP");
            }
            exigir(Arrays.equals(ejemplo.descifrar().resultado().bytes(), Entrada.texto("HOLA").bytes()), "Ejemplo RSA");
            System.out.println("Archivos OK · BMP, PNG, JPG y JPEG, RSA-OAEP y AES-CFB, recuperación exacta en disco, SHA-256, llaves PEM, rechazo de privada ajena y datos alterados.");
        } finally {
            try (var archivos = Files.walk(temporal)) {
                for (Path ruta : archivos.sorted(Comparator.reverseOrder()).toList()) Files.delete(ruta);
            }
        }
    }

    private static void agregarComentarioJpeg(Path ruta) throws Exception {
        byte[] jpeg = Files.readAllBytes(ruta);
        try (var out = Files.newOutputStream(ruta)) {
            out.write(jpeg, 0, 2);
            out.write(new byte[]{(byte) 255, (byte) 254, 0, 6, 'a', 'u', 'l', 'a'});
            out.write(jpeg, 2, jpeg.length - 2);
        }
    }

    private interface Operacion { void ejecutar() throws GeneralSecurityException; }
    private static void rechazo(Operacion operacion) throws Exception {
        try { operacion.ejecutar(); }
        catch (GeneralSecurityException | IllegalArgumentException esperado) { return; }
        throw new AssertionError("Se aceptó una llave o paquete incorrecto");
    }

    private static void exigir(boolean valor, String mensaje) {
        if (!valor) throw new AssertionError(mensaje);
    }
}
