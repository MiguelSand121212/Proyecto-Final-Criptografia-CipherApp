package cripto.biblioteca;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.UncheckedIOException;
import java.util.Iterator;

public record Entrada(Formato formato, byte[] bytes, byte[] archivo) {
    public Entrada(Formato formato, byte[] bytes) { this(formato, bytes, null); }

    /** Bytes que el taller protege. La vista y las comparaciones usan los píxeles de bytes(). */
    public byte[] contenido() { return archivo == null ? bytes : archivo; }

    public Entrada { formato.validarLongitud(bytes.length); }

    public static Entrada texto(String texto) {
        byte[] bytes = texto.getBytes(StandardCharsets.UTF_8);
        var registro = RegistroProceso.actual();
        if (registro != null) registro.paso("byte[] bytes = texto.getBytes", "Codificar texto",
                "UTF-8 representa el texto como una secuencia de bytes.", texto, RegistroProceso.hex(bytes));
        return new Entrada(new Formato("Texto UTF-8", 0, 0, 0), bytes);
    }

    public static Entrada leerImagen(Path ruta) throws IOException {
        long longitud = Files.size(ruta);
        if (longitud < 1 || longitud > Formato.MAX_BYTES) throw new IOException("La imagen debe ocupar entre 1 byte y 48 MiB.");
        try (var flujo = Files.newInputStream(ruta)) {
            byte[] archivo = flujo.readNBytes((int) longitud);
            if (archivo.length != longitud || flujo.read() != -1) throw new IOException("El archivo cambió durante la lectura.");
            return desdeArchivo(ruta.getFileName().toString(), archivo);
        }
    }

    public static Entrada desdeArchivo(String nombre, byte[] archivo) throws IOException {
        Entrada vista = leerImagen(nombre, new ByteArrayInputStream(archivo));
        return new Entrada(vista.formato(), vista.bytes(), archivo);
    }

    public static Entrada muestraPng(String nombre, BufferedImage imagen) {
        try {
            var archivo = new ByteArrayOutputStream();
            if (!ImageIO.write(imagen, "PNG", archivo)) throw new IOException("No se pudo crear la muestra PNG.");
            return desdeArchivo(nombre, archivo.toByteArray());
        } catch (IOException e) { throw new UncheckedIOException(e); }
    }

    /** Decodifica en memoria la vista de un adjunto de CipherApp sin sustituir los bytes transmitidos. */
    public static Entrada leerImagen(byte[] datos) throws IOException {
        return leerImagen("Adjunto", new java.io.ByteArrayInputStream(datos));
    }

    /** Comparte validación de formato y límites de píxeles para archivos y flujos de red. */
    private static Entrada leerImagen(String nombre, Object fuente) throws IOException {
        try (ImageInputStream stream = ImageIO.createImageInputStream(fuente)) {
            if (stream == null) throw new IOException("No se pudo abrir la imagen.");
            Iterator<ImageReader> lectores = ImageIO.getImageReaders(stream);
            if (!lectores.hasNext()) throw new IOException("Formato de imagen desconocido.");
            ImageReader lector = lectores.next();
            try {
                lector.setInput(stream, true, true);
                // Limita la decodificación antes de reservar memoria para imágenes comprimidas.
                long pixeles = (long) lector.getWidth(0) * lector.getHeight(0);
                if (pixeles > Formato.MAX_BYTES / 3) throw new IOException("La imagen supera el límite de píxeles.");
                return imagen(nombre, lector.read(0));
            } finally { lector.dispose(); }
        }
    }

    public static Entrada imagen(String nombre, BufferedImage imagen) {
        int ancho = imagen.getWidth(), alto = imagen.getHeight();
        int canales = imagen.getColorModel().hasAlpha() ? 4 : 3;
        Formato formato = new Formato(nombre, ancho, alto, canales);
        byte[] datos = new byte[ancho * alto * canales];
        int[] fila = new int[ancho];
        int i = 0;
        for (int y = 0; y < alto; y++) {
            imagen.getRGB(0, y, ancho, 1, fila, 0, ancho);
            for (int argb : fila) {
                datos[i++] = (byte) (argb >>> 16);
                datos[i++] = (byte) (argb >>> 8);
                datos[i++] = (byte) argb;
                if (canales == 4) datos[i++] = (byte) (argb >>> 24);
            }
        }
        return new Entrada(formato, datos);
    }

    /** Mapa de octetos del archivo cifrado. Cada píxel representa tres bytes consecutivos. */
    public static BufferedImage mapaCifrado(byte[] datos, int ladoMaximo) {
        int pixeles = Math.max(1, (datos.length + 2) / 3);
        int lado = (int) Math.ceil(Math.sqrt(pixeles));
        int vista = Math.min(ladoMaximo, lado);
        BufferedImage imagen = new BufferedImage(vista, vista, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < vista; y++) {
            int fila = (int) ((long) y * lado / vista);
            for (int x = 0; x < vista; x++) {
                int i = (fila * lado + (int) ((long) x * lado / vista)) * 3;
                int rgb = 0;
                for (int canal = 0; canal < 3; canal++) {
                    rgb = (rgb << 8) | (i + canal < datos.length ? datos[i + canal] & 255 : 0);
                }
                imagen.setRGB(x, y, rgb);
            }
        }
        return imagen;
    }

    /** Para la vista cifrada se muestran los canales RGB y se fuerza opacidad. */
    public static BufferedImage representar(Formato f, byte[] datos, boolean vistaCifrada) {
        return vista(f, datos, vistaCifrada, Math.max(f.ancho(), f.alto()));
    }

    /** Muestrea directamente los bytes para que tres miniaturas no tripliquen la memoria de la foto. */
    public static BufferedImage vista(Formato f, byte[] datos, boolean vistaCifrada, int ladoMaximo) {
        if (!f.esImagen() || datos.length < f.ancho() * f.alto() * f.canales())
            throw new IllegalArgumentException("Faltan datos para representar los píxeles.");
        if (ladoMaximo < 1) throw new IllegalArgumentException("El tamaño de la vista debe ser positivo.");
        double escala = Math.min(1, (double) ladoMaximo / Math.max(f.ancho(), f.alto()));
        int ancho = Math.max(1, (int)(f.ancho() * escala)), alto = Math.max(1, (int)(f.alto() * escala));
        BufferedImage imagen = new BufferedImage(ancho, alto,
                f.canales() == 4 && !vistaCifrada ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        int[] fila = new int[ancho];
        for (int y = 0; y < alto; y++) {
            int inicio = (int)((long)y * f.alto() / alto) * f.ancho();
            for (int x = 0; x < ancho; x++) {
                int i = (inicio + (int)((long)x * f.ancho() / ancho)) * f.canales();
                int r = datos[i++] & 255, g = datos[i++] & 255, b = datos[i++] & 255;
                int a = f.canales() == 4 ? datos[i] & 255 : 255;
                fila[x] = ((vistaCifrada ? 255 : a) << 24) | (r << 16) | (g << 8) | b;
            }
            imagen.setRGB(0, y, ancho, 1, fila, 0, ancho);
        }
        return imagen;
    }
}
