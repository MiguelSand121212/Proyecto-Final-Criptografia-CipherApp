package cripto.panel;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Path2D;
import java.awt.image.BufferedImage;
import java.util.HexFormat;
import java.util.List;

/** Dibujo compartido por la vista Swing y la exportación PNG. Las claves nunca entran en la traza. */
public final class Diagrama {
    private static final int ANCHO = 1280;
    private static final int MARGEN = 48;
    private static final int SEPARACION = 36;
    private static final int PRIMERA_FILA = 216;
    private static final int PASO_FILA = 190;
    private static final int ALTO_NODO = 116;
    private static final Color FONDO = Estilo.PAPEL;
    private static final Color TINTA = Estilo.TINTA;
    private static final Color ACENTO = Estilo.VERDE;
    private static final Color LINEA = Estilo.LINEA;
    private static final Color SECUNDARIO = Estilo.GRIS;
    private static final Color VERDE_CLARO = Estilo.SUAVE;
    private static final HexFormat HEX = HexFormat.ofDelimiter(" ").withUpperCase();
    private static final Font META = new Font(Font.SANS_SERIF, Font.BOLD, 14);
    private static final Font TITULO = new Font(Font.SERIF, Font.PLAIN, 44);
    private static final Font NOMBRE = new Font(Font.SANS_SERIF, Font.BOLD, 20);
    private static final Font TEXTO = new Font(Font.SANS_SERIF, Font.PLAIN, 17);
    private static final Font DETALLE = new Font(Font.SANS_SERIF, Font.PLAIN, 14);
    private static final Font MONO = new Font(Font.MONOSPACED, Font.PLAIN, 16);

    private Diagrama() { }

    /** Recibe exactamente la entrada y la salida de una operación completada, en ese orden. */
    public static BufferedImage generar(String metodo, String modo, boolean cifrar, byte[] entrada,
                                        byte[] salida, byte[] iv, int bloque) {
        return generar(metodo, modo, cifrar, entrada, salida, iv, bloque, 1);
    }

    /** Dibuja las operaciones con el contador realmente usado en la conversación. */
    public static BufferedImage generar(String metodo, String modo, boolean cifrar, byte[] entrada,
                                        byte[] salida, byte[] iv, int bloque, long contador) {
        Traza t = new Traza(metodo, modo, cifrar, entrada, salida, iv, bloque, contador);
        int filas = t.filas.size();
        int pie = filas == 0 ? 300 : PRIMERA_FILA + (filas - 1) * PASO_FILA + ALTO_NODO + 28;
        BufferedImage imagen = new BufferedImage(ANCHO, pie + 82, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = imagen.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(FONDO);
            g.fillRect(0, 0, imagen.getWidth(), imagen.getHeight());
            encabezado(g, t);
            if (filas == 0) {
                g.setColor(Color.WHITE);
                g.fillRoundRect(MARGEN, 198, ANCHO - 2 * MARGEN, 77, 14, 14);
                texto(g, "Entrada vacía", MARGEN + 18, 228, NOMBRE, TINTA);
                texto(g, "La salida tiene 0 bytes. No se ha combinado ningún segmento.", MARGEN + 18, 254, TEXTO, SECUNDARIO);
            }
            if (filas == 2 && (t.modo.equals("CBC") || t.modo.equals("CFB"))) {
                enlaceEntreFilas(g, t);
            }
            for (int i = 0; i < filas; i++) {
                fila(g, t, i);
            }
            pie(g, t, pie);
        } finally {
            g.dispose();
        }
        return imagen;
    }

    private static void encabezado(Graphics2D g, Traza t) {
        texto(g, t.cifrar ? "CIFRADO" : "DESCIFRADO", MARGEN, 36, META, ACENTO);
        String titulo = t.flujo ? t.metodo : t.metodo + "  ·  " + t.modo;
        texto(g, titulo, MARGEN, 87, TITULO, TINTA);
        derecha(g, "Entrada  " + t.entradaBytes + " B     →     Salida  " + t.salidaBytes + " B",
                ANCHO - MARGEN, 79, TEXTO, SECUNDARIO);
        texto(g, t.descripcion(), MARGEN, 119, TEXTO, SECUNDARIO);
        g.setColor(LINEA);
        g.drawLine(MARGEN, 140, ANCHO - MARGEN, 140);
        if (t.iv.length > 0) {
            String dato = t.chacha ? "Nonce" : "Vector inicial";
            texto(g, dato, MARGEN, 168, META, SECUNDARIO);
            texto(g, hex(t.iv, 0, Math.min(t.iv.length, 16)) + (t.iv.length > 16 ? " …" : ""),
                    MARGEN + 110, 168, MONO, TINTA);
        } else {
            texto(g, t.flujo ? "Estado inicial derivado de la clave" : "Bloques independientes",
                    MARGEN, 168, META, SECUNDARIO);
        }
        String unidad = t.flujo && !t.chacha ? "Ventana de visualización" : "Tamaño de bloque";
        derecha(g, unidad + "  ·  " + t.bloque + " bytes", ANCHO - MARGEN, 168, META, SECUNDARIO);
    }

    private static void fila(Graphics2D g, Traza t, int indice) {
        List<Traza.Paso> pasos = t.filas.get(indice);
        int y = PRIMERA_FILA + PASO_FILA * indice;
        String etiqueta = t.flujo && !t.chacha ? "VENTANA " : "BLOQUE ";
        texto(g, etiqueta + (indice + 1), MARGEN, y - 12, META, ACENTO);
        int ancho = anchoNodo(pasos.size());
        for (int i = 0; i < pasos.size(); i++) {
            int x = MARGEN + i * (ancho + SEPARACION);
            if (i > 0) {
                flechaHorizontal(g, x - SEPARACION + 3, x - 4, y + ALTO_NODO / 2);
            }
            nodo(g, pasos.get(i), x, y, ancho, i == pasos.size() - 1, t.metodo);
        }
    }

    private static int anchoNodo(int cantidad) {
        return (ANCHO - MARGEN * 2 - SEPARACION * (cantidad - 1)) / cantidad;
    }

    private static void nodo(Graphics2D g, Traza.Paso p, int x, int y, int ancho, boolean salida, String metodo) {
        g.setColor(salida ? VERDE_CLARO : Color.WHITE);
        g.fillRoundRect(x, y, ancho, ALTO_NODO, 15, 15);
        g.setColor(salida ? ACENTO : LINEA);
        g.setStroke(new BasicStroke(1.2f));
        g.drawRoundRect(x, y, ancho, ALTO_NODO, 15, 15);
        int izquierda = x + 14;
        texto(g, p.nombre(), izquierda, y + 26, NOMBRE, TINTA);
        byte[] bytes = p.bytes();
        if (bytes == null) {
            texto(g, metodo, izquierda, y + 65, TEXTO, ACENTO);
        } else {
            texto(g, hex(bytes, 0, Math.min(bytes.length, 8)), izquierda, y + 53, MONO, TINTA);
            if (bytes.length > 8) {
                String resto = hex(bytes, 8, Math.min(bytes.length, 16));
                texto(g, resto + (bytes.length > 16 ? " …" : ""), izquierda, y + 75, MONO, TINTA);
            }
        }
        texto(g, p.detalle(), izquierda, y + 101, DETALLE, SECUNDARIO);
    }

    private static void enlaceEntreFilas(Graphics2D g, Traza t) {
        // Al descifrar se reutiliza el criptograma de entrada. Al cifrar se reutiliza la salida.
        int origen = t.cifrar ? 3 : t.modo.equals("CBC") ? 0 : 2;
        int destino = t.modo.equals("CFB") ? 0 : t.cifrar ? 1 : 2;
        int ancho = anchoNodo(4);
        int inicio = MARGEN + ancho / 2 + origen * (ancho + SEPARACION);
        int fin = MARGEN + ancho / 2 + destino * (ancho + SEPARACION);
        int base = PRIMERA_FILA + ALTO_NODO;
        int puente = base + 28;
        int yFin = PRIMERA_FILA + PASO_FILA - 3;
        Path2D ruta = new Path2D.Double();
        ruta.moveTo(inicio, base);
        ruta.lineTo(inicio, puente);
        ruta.lineTo(fin, puente);
        ruta.lineTo(fin, yFin - 3);
        g.setColor(ACENTO);
        g.setStroke(new BasicStroke(1.8f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g.draw(ruta);
        g.fillPolygon(new int[]{fin - 4, fin + 4, fin}, new int[]{yFin - 6, yFin - 6, yFin}, 3);
        String leyenda = "C1 alimenta el siguiente bloque";
        int centro = (inicio + fin) / 2;
        int anchoTexto = g.getFontMetrics(DETALLE).stringWidth(leyenda);
        g.setColor(FONDO);
        g.fillRect(centro - anchoTexto / 2 - 7, puente - 12, anchoTexto + 14, 20);
        texto(g, leyenda, centro - anchoTexto / 2, puente + 5, DETALLE, ACENTO);
    }

    private static void flechaHorizontal(Graphics2D g, int inicio, int fin, int y) {
        g.setColor(ACENTO);
        g.setStroke(new BasicStroke(1.8f));
        g.drawLine(inicio, y, fin - 3, y);
        g.fillPolygon(new int[]{fin - 7, fin - 7, fin}, new int[]{y - 4, y + 4, y}, 3);
    }

    private static void pie(Graphics2D g, Traza t, int y) {
        g.setColor(LINEA);
        g.drawLine(MARGEN, y, ANCHO - MARGEN, y);
        boolean ventana = t.flujo && !t.chacha;
        String unidad = ventana ? "ventana" : "bloque";
        String contador = t.filas.size() + " de " + t.total + " " + unidad + (t.total == 1 ? "" : "s");
        texto(g, "Traza visible   " + contador, MARGEN, y + 28, META, TINTA);
        derecha(g, "Bytes en hexadecimal", ANCHO - MARGEN, y + 28, DETALLE, SECUNDARIO);
        String nota;
        if (t.relleno > 0) {
            String valor = HEX.toHexDigits((byte) t.relleno);
            String relleno = t.relleno == 1 ? "1 byte de valor " : t.relleno + " bytes de valor ";
            String accion = t.cifrar ? "Se añade" : "Se retira";
            nota = "PKCS#7  ·  " + accion + (t.relleno == 1 ? " " : "n ") + relleno + valor
                    + (t.cifrar ? " al final de los datos en claro." : " al recuperar los datos en claro.");
        } else if (t.chacha) {
            nota = "La secuencia comienza en el contador " + t.contador + ". Cada nodo muestra hasta 16 bytes del bloque.";
        } else {
            nota = "XOR conserva la longitud de los datos. La última " + (t.flujo ? "ventana" : "porción del registro cifrado") + " usa sólo los bytes necesarios.";
        }
        texto(g, nota, MARGEN, y + 56, TEXTO, SECUNDARIO);
    }

    private static String hex(byte[] datos, int desde, int hasta) {
        return HEX.formatHex(datos, desde, hasta);
    }

    private static void texto(Graphics2D g, String s, int x, int y, Font fuente, Color color) {
        g.setColor(color);
        g.setFont(fuente);
        g.drawString(s, x, y);
    }

    private static void derecha(Graphics2D g, String s, int x, int y, Font fuente, Color color) {
        FontMetrics metricas = g.getFontMetrics(fuente);
        texto(g, s, x - metricas.stringWidth(s), y, fuente, color);
    }
}
