package cripto.panel;

import cripto.biblioteca.BibliotecaCripto;
import cripto.biblioteca.Entrada;
import cripto.biblioteca.Formato;
import cripto.biblioteca.Paquete;
import cripto.biblioteca.Seleccion;
import cripto.cifradodescifrado.Algoritmo;
import cripto.modooperacion.Modo;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/** Compara tres cifrados sobre la misma instantánea de la entrada del taller. */
final class PanelComparacion extends JPanel {
    private final BibliotecaCripto biblioteca;
    private final PanelTaller taller;
    private final Path resultados;
    private final JComboBox<String> criterio = new JComboBox<>(new String[]{"Modos de operación", "Familias de cifrado"});
    private final JLabel entrada = Estilo.rotulo("Entrada del taller"), estado = Estilo.nota(" ");
    private final JButton guardar = Estilo.boton("Guardar comparación PNG", false);
    private final Visor[] visores = new Visor[3];
    private final JLabel[] titulos = new JLabel[3], detalles = new JLabel[3];
    private Comparacion actual;

    PanelComparacion(BibliotecaCripto biblioteca, PanelTaller taller, Path resultados) {
        super(new BorderLayout(0, 14));
        this.biblioteca = biblioteca;
        this.taller = taller;
        this.resultados = resultados;
        setBackground(Estilo.PAPEL);
        setBorder(new EmptyBorder(16, 18, 14, 18));
        JLabel etiqueta = Estilo.rotulo("Comparar por");
        etiqueta.setLabelFor(criterio);
        JButton comparar = Estilo.boton("Comparar", true);
        comparar.addActionListener(e -> comparar());
        guardar.addActionListener(e -> guardar());
        JPanel controles = Estilo.tarjeta(new BorderLayout(8, 8));
        controles.add(Estilo.fila(etiqueta, criterio, comparar), BorderLayout.WEST);
        controles.add(guardar, BorderLayout.EAST);
        add(controles, BorderLayout.NORTH);
        JPanel rejilla = Estilo.plano(new GridLayout(1, 3, 10, 0), Estilo.PAPEL);
        for (int i = 0; i < visores.length; i++) {
            JPanel tarjeta = Estilo.tarjeta(new BorderLayout(0, 10));
            titulos[i] = new JLabel();
            titulos[i].setFont(Estilo.titulo(24));
            titulos[i].setForeground(Estilo.TINTA);
            visores[i] = new Visor();
            detalles[i] = Estilo.nota(" ");
            tarjeta.add(titulos[i], BorderLayout.NORTH);
            tarjeta.add(visores[i], BorderLayout.CENTER);
            tarjeta.add(detalles[i], BorderLayout.SOUTH);
            rejilla.add(tarjeta);
        }
        JPanel centro = Estilo.plano(new BorderLayout(0, 9), Estilo.PAPEL);
        centro.add(entrada, BorderLayout.NORTH);
        centro.add(rejilla, BorderLayout.CENTER);
        add(centro, BorderLayout.CENTER);
        add(estado, BorderLayout.SOUTH);
        criterio.addActionListener(e -> vaciar());
        vaciar();
    }

    private boolean porModos() { return criterio.getSelectedIndex() == 0; }

    private void vaciar() {
        actual = null;
        guardar.setEnabled(false);
        entrada.setText("Entrada del taller");
        String[] categorias = porModos() ? new String[]{"ECB", "CBC", "CFB"} : new String[]{"Hill", "DES", "AES"};
        for (int i = 0; i < visores.length; i++) {
            titulos[i].setText(categorias[i]);
            visores[i].vaciar("Sin resultado");
            detalles[i].setText(" ");
            detalles[i].setToolTipText(null);
        }
        estado.setText(porModos() ? "Se usarán el cifrador y la clave elegidos en el taller."
                : "Se usará el modo del taller. Las otras dos familias recibirán claves nuevas.");
    }

    private void comparar() {
        try {
            Seleccion seleccion = taller.seleccion();
            if (seleccion.esFlujo()) {
                throw new IllegalStateException("Selecciona Hill, DES o AES en el taller para comparar los cifradores de bloques.");
            }
            Entrada origen = taller.entrada();
            byte[] clave = taller.leerClave();
            boolean modos = porModos();
            Trabajo.iniciar(this, estado, "Cifrando la misma entrada tres veces…",
                    () -> calcular(biblioteca, origen, seleccion, clave, modos), this::mostrar);
        } catch (RuntimeException e) {
            Trabajo.error(this, estado, e);
        }
    }

    private record Columna(String titulo, String detalle, BufferedImage imagen, String texto) { }
    private record Comparacion(String titulo, String entrada, String condiciones, List<Columna> columnas) { }

    private static Comparacion calcular(BibliotecaCripto biblioteca, Entrada e, Seleccion activa, byte[] clave,
                                         boolean modos) {
        List<Seleccion> selecciones;
        if (modos) {
            selecciones = Arrays.stream(Modo.values()).map(activa::conModo).toList();
        } else {
            Algoritmo des = activa.algoritmo() == Algoritmo.TRIPLE_DES ? Algoritmo.TRIPLE_DES : Algoritmo.DES;
            Algoritmo aes = switch (activa.algoritmo()) {
                case AES_192, AES_256 -> activa.algoritmo();
                default -> Algoritmo.AES_128;
            };
            selecciones = List.of(activa.dimensionHill() > 0 ? activa : Seleccion.hill(2, activa.modo()), Seleccion.bloques(des, activa.modo()),
                    Seleccion.bloques(aes, activa.modo()));
        }
        List<Columna> columnas = new ArrayList<>(3);
        for (Seleccion s : selecciones) {
            boolean claveTaller = s.algoritmo() == activa.algoritmo();
            byte[] llave = claveTaller ? clave : biblioteca.generarClave(s);
            String detalle = " B cifrados · " + (claveTaller ? "Clave del taller" : "Clave nueva");
            if (e.formato().esImagen()) {
                VistaCifrada vista = VistaCifrada.crear(biblioteca, e, s, llave);
                columnas.add(new Columna(s.toString(), vista.bytes() + detalle, vista.imagen(), null));
            } else {
                Paquete p = biblioteca.cifrar(e, s, llave);
                int n = Math.min(p.criptograma().length, 144);
                String base64 = Base64.getEncoder().encodeToString(Arrays.copyOf(p.criptograma(), n));
                if (n < p.criptograma().length) base64 += "…";
                columnas.add(new Columna(s.toString(), p.criptograma().length + detalle, null, n == 0 ? "Salida vacía (0 bytes)" : base64));
            }
        }
        Formato f = e.formato();
        String fuente = f.esImagen() ? f.nombre() + " · " + f.ancho() + " × " + f.alto() + " px" : "Texto UTF-8";
        String condiciones = modos ? "Misma entrada, cifrador y clave. CBC y CFB usan IV independientes."
                : "Misma entrada y modo. Cada familia usa su propia clave.";
        return new Comparacion(modos ? "Comparación de modos" : "Comparación de cifradores",
                fuente + " · " + e.bytes().length + " B", condiciones, List.copyOf(columnas));
    }

    private void mostrar(Comparacion c) {
        actual = c;
        entrada.setText(c.entrada);
        entrada.setToolTipText(c.entrada);
        for (int i = 0; i < visores.length; i++) {
            Columna columna = c.columnas.get(i);
            titulos[i].setText(columna.titulo);
            detalles[i].setText(columna.detalle);
            detalles[i].setToolTipText(columna.detalle);
            if (columna.imagen != null) visores[i].imagen(columna.imagen, true);
            else visores[i].mostrarTexto(columna.texto);
        }
        estado.setText(c.condiciones + (c.columnas.get(0).imagen == null ? " Vista Base64 de hasta 144 B por resultado." : ""));
        guardar.setEnabled(true);
    }

    private void guardar() {
        Comparacion c = actual;
        if (c == null) return;
        Trabajo.iniciar(this, estado, "Preparando el PNG comparativo…", () ->
                ArchivosResultado.exportar(resultados, "comparacion",
                        carpeta -> ArchivosResultado.png(carpeta.resolve("comparacion.png"), lamina(c)))
                        .resolve("comparacion.png"), archivo -> {
            estado.setText("Comparación guardada en " + resultados.relativize(archivo));
            estado.setToolTipText(archivo.toAbsolutePath().toString());
        });
    }

    private static BufferedImage lamina(Comparacion c) {
        int ancho = 1392, alto = 648, margen = 40, hueco = 18;
        int tarjeta = (ancho - 2 * margen - 2 * hueco) / 3;
        BufferedImage imagen = new BufferedImage(ancho, alto, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = imagen.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_NEAREST_NEIGHBOR);
            g.setColor(Estilo.PAPEL);
            g.fillRect(0, 0, ancho, alto);
            g.setColor(Estilo.TINTA);
            g.setFont(Estilo.titulo(44));
            g.drawString(c.titulo, margen, 70);
            g.setFont(Estilo.BASE.deriveFont(19f));
            g.drawString(ajustar(g, c.entrada, ancho - 2 * margen), margen, 105);
            g.setFont(Estilo.BASE.deriveFont(16f));
            g.setColor(Estilo.GRIS);
            g.drawString(c.condiciones, margen, 141);
            for (int i = 0; i < c.columnas.size(); i++) {
                Columna col = c.columnas.get(i);
                int x = margen + i * (tarjeta + hueco);
                g.setColor(Color.WHITE);
                g.fillRoundRect(x, 168, tarjeta, 395, 14, 14);
                g.setColor(Estilo.LINEA);
                g.drawRoundRect(x, 168, tarjeta, 395, 14, 14);
                g.setColor(Estilo.TINTA);
                g.setFont(Estilo.titulo(30));
                g.drawString(col.titulo, x + 16, 210);
                g.setColor(Estilo.PAPEL);
                g.fillRect(x + 16, 230, tarjeta - 32, 265);
                if (col.imagen != null) {
                    double escala = Math.min((double) (tarjeta - 32) / col.imagen.getWidth(), 265.0 / col.imagen.getHeight());
                    int w = Math.max(1, (int) (col.imagen.getWidth() * escala));
                    int h = Math.max(1, (int) (col.imagen.getHeight() * escala));
                    g.drawImage(col.imagen, x + (tarjeta - w) / 2, 230 + (265 - h) / 2, w, h, null);
                } else {
                    g.setColor(Estilo.TINTA);
                    g.setFont(Estilo.MONO.deriveFont(16f));
                    int columnas = (tarjeta - 56) / g.getFontMetrics().charWidth('M');
                    for (int j = 0; j < col.texto.length(); j += columnas) {
                        g.drawString(col.texto.substring(j, Math.min(j + columnas, col.texto.length())),
                                x + 28, 260 + (j / columnas) * 24);
                    }
                }
                g.setColor(Estilo.GRIS);
                g.setFont(Estilo.BASE.deriveFont(17f));
                g.drawString(col.detalle, x + 16, 533);
            }
            g.setFont(Estilo.BASE.deriveFont(16f));
            g.setColor(Estilo.GRIS);
            g.drawString(c.columnas.get(0).imagen != null ? "Píxeles cifrados representados en RGB."
                    : "Criptogramas en Base64. Cada columna muestra hasta los primeros 144 bytes.", margen, 612);
        } finally {
            g.dispose();
        }
        return imagen;
    }

    private static String ajustar(Graphics2D g, String s, int ancho) {
        if (g.getFontMetrics().stringWidth(s) <= ancho) return s;
        int n = s.length();
        while (n > 0 && g.getFontMetrics().stringWidth(s.substring(0, n) + "…") > ancho) n--;
        return s.substring(0, n) + "…";
    }
}
