package pruebas;

import cripto.biblioteca.BibliotecaCripto;
import cripto.biblioteca.Entrada;
import cripto.biblioteca.Paquete;
import cripto.biblioteca.Seleccion;
import cripto.cifradodescifrado.Algoritmo;
import cripto.flujo.Flujo;
import cripto.modooperacion.Modo;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.imageio.ImageIO;

/** Prueba de integración del mismo recorrido que usa el panel al guardar y reabrir una operación. */
public final class PruebasBiblioteca {
    public static void main(String[] args) throws Exception {
        Path directorio = Files.createTempDirectory("cifra-integracion-");
        try {
            String mensaje = "¡Criptografía!\nMéxico · ñ · 🌙\n\u0000fin";
            Entrada texto = Entrada.texto(mensaje);
            comprobar(Arrays.equals(texto.bytes(), mensaje.getBytes(StandardCharsets.UTF_8)), "Codificación UTF-8");
            Entrada rgb = prepararImagen(directorio, false);
            Entrada rgba = prepararImagen(directorio, true);
            List<Entrada> entradas = List.of(texto, Entrada.texto(""), rgb, rgba);
            List<Seleccion> selecciones = new ArrayList<>();
            for (Algoritmo algoritmo : Algoritmo.values()) {
                for (Modo modo : Modo.values()) selecciones.add(Seleccion.bloques(algoritmo, modo));
            }
            for (int n=3; n<=16; n++)
                for (Modo modo : Modo.values()) selecciones.add(Seleccion.hill(n,modo));
            for (Flujo flujo : Flujo.values()) selecciones.add(Seleccion.flujo(flujo));

            BibliotecaCripto emisor = new BibliotecaCripto();
            BibliotecaCripto receptor = new BibliotecaCripto();
            int casos = 0;
            for (Seleccion seleccion : selecciones) {
                byte[] clave = emisor.generarClave(seleccion);
                for (Entrada entrada : entradas) {
                    verificarRecorrido(directorio, casos++, seleccion, entrada, clave, emisor, receptor);
                }
            }
            // Paquete generado por la biblioteca v1 anterior a la selección de dimensión.
            Path anterior = directorio.resolve("anterior.cifra");
            Files.write(anterior,java.util.Base64.getDecoder().decode("Q0lGUgEABEhJTEwAA0VDQgALVGV4dG8gVVRGLTgAAAAAAAAAAAAAAAAIAAAAAAoEk4gGg2L14QwOmgPphPGgSJK9j+zCBMtOnq0gd7Evl7jjqHuD5pAhe8I="));
            var previo = Paquete.leer(anterior);
            comprobar(previo.seleccion().equals(Seleccion.hill(2,Modo.ECB)), "Dimensión v1");
            comprobar(Arrays.equals(Entrada.texto("Cifra v1").bytes(),receptor.descifrar(previo,
                    java.util.HexFormat.of().parseHex("03030205")).bytes()), "Descifrado v1");
            probarManipulaciones(directorio, texto);
            System.out.println(casos + " recorridos completos de .cifra, píxeles RGB/RGBA e integridad verificados.");
        } finally {
            // Esta prueba sólo crea archivos directamente bajo su directorio temporal exclusivo.
            try (DirectoryStream<Path> archivos = Files.newDirectoryStream(directorio)) {
                for (Path archivo : archivos) Files.delete(archivo);
            }
            Files.delete(directorio);
        }
    }

    private static Entrada prepararImagen(Path directorio, boolean alfa) throws IOException {
        BufferedImage imagen = new BufferedImage(7, 5, alfa ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        int[] opacidades = {0, 53, 128, 255};
        for (int y = 0; y < imagen.getHeight(); y++) {
            for (int x = 0; x < imagen.getWidth(); x++) {
                int a = alfa ? opacidades[(x + y) % opacidades.length] : 255;
                int r = x * 31;
                int g = 240 - y * 53;
                int b = 73 + x + y;
                imagen.setRGB(x, y, (a << 24) | (r << 16) | (g << 8) | b);
            }
        }
        Path original = directorio.resolve(alfa ? "transparencia-ñ.png" : "color-ñ.png");
        comprobar(ImageIO.write(imagen, "PNG", original.toFile()), "Escritura PNG");
        Entrada entrada = Entrada.leerImagen(original);
        comprobar(entrada.formato().canales() == (alfa ? 4 : 3), "Número de canales");
        compararPixeles(imagen, Entrada.representar(entrada.formato(), entrada.bytes(), false));
        return entrada;
    }

    private static void verificarRecorrido(Path directorio, int caso, Seleccion seleccion, Entrada entrada,
                                          byte[] clave, BibliotecaCripto emisor, BibliotecaCripto receptor)
            throws IOException {
        Paquete generado = emisor.cifrar(entrada, seleccion, clave);
        Path paquete = directorio.resolve(caso + ".cifra");
        generado.guardar(paquete);
        Paquete reabierto = Paquete.leer(paquete);
        comprobar(reabierto.seleccion().equals(seleccion), "Algoritmo y modo guardados");
        comprobar(reabierto.formato().equals(entrada.formato()), "Metadatos recuperados");
        comprobar(Arrays.equals(reabierto.iv(), generado.iv()), "IV recuperado");
        Entrada recuperada = receptor.descifrar(reabierto, clave.clone());
        comprobar(Arrays.equals(entrada.bytes(), recuperada.bytes()), "Ida y vuelta " + seleccion);
        byte[] incorrecta = clave.clone();
        incorrecta[0] ^= 6;
        comprobarRechazo(reabierto, incorrecta, receptor);

        if (entrada.formato().esImagen()) {
            comprobar(Arrays.equals(entrada.archivo(), recuperada.archivo()), "Archivo completo de " + seleccion);
            BufferedImage vista = Entrada.mapaCifrado(reabierto.criptograma(), 900);
            comprobar(!vista.getColorModel().hasAlpha(), "La vista cifrada mantiene visibles todos los píxeles");
            Path png = directorio.resolve(caso + "-recuperada.png");
            ImageIO.write(Entrada.representar(recuperada.formato(), recuperada.bytes(), false), "PNG", png.toFile());
            BufferedImage original = ImageIO.read(directorio.resolve(entrada.formato().nombre()).toFile());
            compararPixeles(original, ImageIO.read(png.toFile()));
        }
    }

    private static void compararPixeles(BufferedImage esperada, BufferedImage observada) {
        int ancho = esperada.getWidth();
        int alto = esperada.getHeight();
        comprobar(observada.getWidth() == ancho && observada.getHeight() == alto, "Dimensiones recuperadas");
        comprobar(Arrays.equals(esperada.getRGB(0, 0, ancho, alto, null, 0, ancho),
                                observada.getRGB(0, 0, ancho, alto, null, 0, ancho)),
                  "Todos los canales de cada píxel, incluido el alfa");
    }

    private static void probarManipulaciones(Path directorio, Entrada entrada) throws IOException {
        BibliotecaCripto biblioteca = new BibliotecaCripto();
        Seleccion seleccion = Seleccion.bloques(Algoritmo.AES_192, Modo.CBC);
        byte[] clave = biblioteca.generarClave(seleccion);
        Paquete p = biblioteca.cifrar(entrada, seleccion, clave);
        Path ruta = directorio.resolve("integridad.cifra");
        p.guardar(ruta);
        byte[] archivo = Files.readAllBytes(ruta);

        // Posiciones reales en el archivo. Cambiar una letra del nombre conserva un archivo bien formado.
        ByteArrayInputStream bruto = new ByteArrayInputStream(archivo);
        DataInputStream campos = new DataInputStream(bruto);
        campos.readInt();
        campos.readByte();
        campos.readUTF();
        campos.readUTF();
        campos.readUnsignedShort();
        int inicioNombre = archivo.length - bruto.available();
        int inicioEtiqueta = archivo.length - p.etiqueta().length;
        int inicioCifrado = inicioEtiqueta - p.criptograma().length;
        int inicioIV = inicioCifrado - Integer.BYTES - p.iv().length;
        for (int posicion : new int[] {inicioNombre, inicioIV, inicioCifrado, inicioEtiqueta}) {
            byte[] modificado = archivo.clone();
            modificado[posicion] ^= 1;
            Files.write(ruta, modificado);
            comprobarRechazo(Paquete.leer(ruta), clave, biblioteca);
        }

        for (int longitud : new int[] {0, 4, inicioCifrado - 1, inicioEtiqueta - 1, archivo.length - 1, archivo.length + 1}) {
            Files.write(ruta, Arrays.copyOf(archivo, longitud));
            try {
                Paquete.leer(ruta);
                throw new AssertionError("Se aceptó un archivo con longitud incorrecta.");
            } catch (IOException esperada) {
                // El lector debe rechazar tanto los cortes como los bytes sobrantes.
            }
        }
    }

    private static void comprobarRechazo(Paquete paquete, byte[] clave, BibliotecaCripto biblioteca) {
        try {
            biblioteca.descifrar(paquete, clave);
        } catch (IllegalArgumentException esperada) {
            return;
        }
        throw new AssertionError("El descifrado aceptó un mensaje alterado o una clave incorrecta.");
    }

    private static void comprobar(boolean condicion, String caso) {
        if (!condicion) throw new AssertionError(caso);
    }
}
