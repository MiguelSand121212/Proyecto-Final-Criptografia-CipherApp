package cripto.panel;

import cripto.biblioteca.BibliotecaCripto;
import cripto.biblioteca.Entrada;
import cripto.biblioteca.Paquete;
import cripto.biblioteca.Seleccion;
import cripto.cifradodescifrado.Algoritmo;
import cripto.modooperacion.Modo;
import cripto.seguridad.Integridad;
import javax.imageio.ImageIO;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;
import java.util.stream.Stream;

/** Recorre los controles de Swing y verifica que los trabajos en segundo plano devuelvan el estado a la interfaz. */
public final class PruebasPanel {
    public static void main(String[] args) throws Exception {
        Path temporal = Files.createTempDirectory("cifra-panel-");
        Path capturas = args.length == 0 ? null : Files.createDirectories(Path.of(args[0]));
        try {
            verificar(temporal, capturas);
            System.out.println("Panel verificado: cifrar, descifrar, comparar, exportar y calcular una huella.");
        } finally {
            try (var hijos = Files.newDirectoryStream(temporal)) {
                for (Path hijo : hijos) {
                    try (var archivos = Files.newDirectoryStream(hijo)) {
                        for (Path archivo : archivos) Files.delete(archivo);
                    }
                    Files.delete(hijo);
                }
            }
            Files.delete(temporal);
        }
    }

    private static void verificar(Path carpeta, Path capturas) throws Exception {
        BibliotecaCripto biblioteca = new BibliotecaCripto();
        JPanel raiz = enEdt(() -> Ventana.contenido(biblioteca, carpeta));
        PanelTaller taller = enEdt(() -> componente(raiz, PanelTaller.class, p -> true));
        AbstractButton cifrar = enEdt(() -> boton(taller, "Cifrar entrada"));
        AbstractButton descifrar = enEdt(() -> boton(taller, "Descifrar"));
        captura(capturas, "01-taller", raiz);
        enEdt(() -> {
            comprobar(!descifrar.isEnabled(), "Descifrar se habilita cuando hay paquete");
            cifrar.doClick(0);
            return null;
        });
        esperar(descifrar::isEnabled);
        enEdt(() -> {
            comprobar(taller.seleccion().modo() == Modo.ECB, "Cifrado inicial en ECB");
            comprobar(etiqueta(taller, "Salida cifrada"), "Se muestra la salida cifrada");
            return null;
        });
        captura(capturas, "02-imagen-cifrada", raiz);
        comprobarVista(taller, biblioteca, Modo.ECB);
        enEdt(() -> {
            componente(taller, JTabbedPane.class, p -> true).setSelectedIndex(1);
            return null;
        });
        captura(capturas, "03-diagrama", raiz);
        enEdt(() -> { descifrar.doClick(0); return null; });
        esperar(() -> etiqueta(taller, "Entrada recuperada"));
        for (Modo modo : new Modo[]{Modo.CBC, Modo.CFB}) {
            enEdt(() -> {
                componente(taller, JComboBox.class, c -> "Modo de operación".equals(c.getAccessibleContext().getAccessibleName()))
                        .setSelectedItem(modo);
                cifrar.doClick(0);
                return null;
            });
            esperar(descifrar::isEnabled);
            comprobarVista(taller, biblioteca, modo);
            captura(capturas, "02-imagen-" + modo, raiz);
            enEdt(() -> { descifrar.doClick(0); return null; });
            esperar(() -> etiqueta(taller, "Entrada recuperada"));
        }
        enEdt(() -> {
            componente(taller, JComboBox.class, c -> "Modo de operación".equals(c.getAccessibleContext().getAccessibleName()))
                    .setSelectedItem(Modo.ECB);
            cifrar.doClick(0);
            return null;
        });
        esperar(descifrar::isEnabled);
        enEdt(() -> {
            boton(taller, "Generar otra clave").doClick(0);
            comprobar(!descifrar.isEnabled(), "Una clave nueva retira el criptograma anterior");
            comprobar(!boton(taller, "Guardar resultado…").isEnabled(), "La clave visible corresponde al resultado guardable");
            boton(raiz, "Comparación").doClick(0);
            boton(raiz, "Comparar").doClick(0);
            return null;
        });
        AbstractButton exportar = enEdt(() -> boton(raiz, "Guardar comparación PNG"));
        esperar(exportar::isEnabled);
        for (Modo modo : Modo.values()) {
            comprobar(enEdt(() -> etiqueta(raiz, "AES-128 · " + modo)), "Columna de comparación " + modo);
        }
        captura(capturas, "04-comparacion", raiz);
        enEdt(() -> { exportar.doClick(0); return null; });
        esperar(exportar::isEnabled);
        try (var resultados = Files.newDirectoryStream(carpeta, "comparacion-*")) {
            Path png = resultados.iterator().next().resolve("comparacion.png");
            comprobar(ImageIO.read(png.toFile()).getWidth() == 1392, "Exportación PNG de la comparación");
        }

        String mensaje = "México · criptografía 🔐\nHola, profe.";
        enEdt(() -> {
            boton(raiz, "Taller de cifrado").doClick(0);
            var tipo = componente(taller, JComboBox.class, c -> "Entrada".equals(c.getAccessibleContext().getAccessibleName()));
            tipo.setSelectedIndex(1);
            var texto = componente(taller, JTextArea.class, a -> a.isEditable());
            texto.setText(mensaje);
            var variante = componente(taller, JComboBox.class, c -> "Variante".equals(c.getAccessibleContext().getAccessibleName()));
            variante.setSelectedIndex(2);
            comprobar(taller.seleccion().algoritmo() == Algoritmo.AES_256, "Selector de AES-256");
            cifrar.doClick(0);
            return null;
        });
        esperar(descifrar::isEnabled);
        enEdt(() -> { descifrar.doClick(0); return null; });
        esperar(() -> etiqueta(taller, "Entrada recuperada"));
        byte[] datos = mensaje.getBytes(StandardCharsets.UTF_8);
        comprobar(enEdt(() -> componentes(taller).filter(JTextArea.class::isInstance).map(JTextArea.class::cast)
                .anyMatch(a -> !a.isEditable() && a.getText().equals(mensaje))), "Texto recuperado en la salida");
        enEdt(() -> {
            boton(raiz, "Hash y firma").doClick(0);
            boton(raiz, "Calcular huella").doClick(0);
            return null;
        });
        String huella = Integridad.SHA_256.huella(datos);
        esperar(() -> componentes(raiz).filter(JTextArea.class::isInstance).map(JTextArea.class::cast)
                .anyMatch(a -> a.getText().equals(huella)));
        captura(capturas, "05-hash-y-firma", raiz);

        enEdt(() -> {
            boton(raiz,"Taller de cifrado").doClick(0);
            componente(taller,JComboBox.class,c -> "Familia de cifrado".equals(c.getAccessibleContext().getAccessibleName())).setSelectedItem("Hill");
            componente(taller,JComboBox.class,c -> "Variante".equals(c.getAccessibleContext().getAccessibleName())).setSelectedItem(new DimensionHill(7));
            comprobar(taller.seleccion().equals(Seleccion.hill(7,Modo.ECB)), "Variante Hill 7×7");
            cifrar.doClick(0); return null;
        });
        esperar(descifrar::isEnabled);
        enEdt(() -> { descifrar.doClick(0); return null; });
        esperar(() -> etiqueta(taller,"Entrada recuperada"));
        Path archivoRSA = Files.createDirectories(carpeta.resolve("fuente-rsa")).resolve("ejemplo.jpg");
        ImageIO.write(Muestra.paisaje(), "JPEG", archivoRSA.toFile());
        String shaArchivo = Integridad.SHA_256.huella(Files.readAllBytes(archivoRSA));
        enEdt(() -> {
            componente(taller, JComboBox.class, c -> "Entrada".equals(c.getAccessibleContext().getAccessibleName())).setSelectedIndex(0);
            componente(taller, JComboBox.class, c -> "Familia de cifrado".equals(c.getAccessibleContext().getAccessibleName())).setSelectedItem("RSA");
            taller.cargarImagen(archivoRSA);
            return null;
        });
        esperar(() -> componentes(taller).anyMatch(c -> c instanceof JLabel l && l.getText().contains("bytes · ejemplo.jpg")));
        enEdt(() -> { boton(taller, "Generar par RSA").doClick(0); return null; });
        esperar(() -> boton(taller, "Guardar privada…").isEnabled());
        enEdt(() -> { cifrar.doClick(0); return null; });
        esperar(descifrar::isEnabled);
        enEdt(() -> { descifrar.doClick(0); return null; });
        esperar(() -> componentes(taller).anyMatch(c -> c instanceof JTextArea a && a.getText().contains("Coinciden") && a.getText().contains(shaArchivo)));
        var seleccion = Seleccion.bloques(Algoritmo.AES_256, Modo.CBC);
        var entrada = Entrada.texto(mensaje);
        byte[] clave = biblioteca.generarClave(seleccion);
        var paquete = biblioteca.cifrar(entrada, seleccion, clave);
        var diagrama = Diagrama.generar(seleccion.metodo(), seleccion.modoId(), true,
                entrada.bytes(), paquete.criptograma(), paquete.iv(), seleccion.bloque());
        Path guardado = ArchivosResultado.guardar(carpeta, paquete, entrada, diagrama, null);
        comprobar(Arrays.equals(datos, Files.readAllBytes(guardado.resolve("texto-recuperado.txt"))), "Guardado UTF-8 completo");
        comprobar(Arrays.equals(datos, biblioteca.descifrar(Paquete.leer(guardado.resolve("mensaje.cifra")), clave).bytes()),
                "Paquete guardado y reabierto desde resultados");
    }

    private static void comprobarVista(PanelTaller taller, BibliotecaCripto biblioteca, Modo modo) throws Exception {
        Entrada entrada = enEdt(taller::entrada);
        int ancho = entrada.formato().ancho(), alto = entrada.formato().alto();
        var seleccion = enEdt(taller::seleccion);
        comprobar(seleccion.modo() == modo, "Modo elegido " + modo);
        BufferedImage captura = enEdt(() -> {
            Container salida = componente(taller, JLabel.class, l -> "Salida cifrada".equals(l.getText())).getParent();
            Visor visor = componente(salida, Visor.class, v -> true);
            visor.setSize(ancho, alto);
            distribuir(visor);
            var imagen = new BufferedImage(ancho, alto, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = imagen.createGraphics();
            visor.printAll(g);
            g.dispose();
            return imagen;
        });
        int[] colores = captura.getRGB(0, 0, ancho, alto, null, 0, ancho);
        if (modo == Modo.ECB) {
            Entrada pixeles = new Entrada(entrada.formato(), entrada.bytes());
            Paquete esperado = biblioteca.cifrar(pixeles, seleccion, enEdt(taller::leerClave));
            var referencia = Entrada.representar(entrada.formato(), esperado.criptograma(), true);
            comprobar(Arrays.equals(colores, referencia.getRGB(0, 0, ancho, alto, null, 0, ancho)),
                    "La salida ECB debe coincidir píxel por píxel con Comparación");
        } else {
            comprobar(Arrays.stream(colores).distinct().count() > colores.length * 0.95,
                    "El paisaje debe ocupar el visor completo y perder sus patrones en " + modo);
        }
    }

    private static void esperar(BooleanSupplier listo) throws Exception {
        long limite = System.nanoTime() + 10_000_000_000L;
        while (!enEdt(listo::getAsBoolean)) {
            if (System.nanoTime() > limite) throw new AssertionError("Un trabajo del panel no terminó.");
            Thread.sleep(20);
        }
    }
    private static AbstractButton boton(Container raiz, String texto) {
        return componente(raiz, AbstractButton.class, b -> texto.equals(b.getText()));
    }
    private static boolean etiqueta(Container raiz, String texto) {
        return componentes(raiz).filter(JLabel.class::isInstance).map(JLabel.class::cast)
                .anyMatch(l -> texto.equals(l.getText()));
    }
    private static <T extends Component> T componente(Container raiz, Class<T> tipo, Predicate<T> seleccion) {
        return componentes(raiz).filter(tipo::isInstance).map(tipo::cast).filter(seleccion).findFirst().orElseThrow();
    }
    private static Stream<Component> componentes(Component comp) {
        return comp instanceof Container c ? Stream.concat(Stream.of(comp),
                Stream.of(c.getComponents()).flatMap(PruebasPanel::componentes)) : Stream.of(comp);
    }
    private static <T> T enEdt(Callable<T> accion) throws Exception {
        FutureTask<T> tarea = new FutureTask<>(accion);
        SwingUtilities.invokeAndWait(tarea);
        return tarea.get();
    }
    private static void captura(Path carpeta, String nombre, JPanel raiz) throws Exception {
        if (carpeta == null) return;
        BufferedImage captura = enEdt(() -> {
            int w = 1160, h = 690;
            raiz.setSize(w, h);
            distribuir(raiz);
            BufferedImage imagen = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = imagen.createGraphics();
            raiz.printAll(g);
            g.dispose();
            return imagen;
        });
        ArchivosResultado.png(carpeta.resolve(nombre + ".png"), captura);
    }
    private static void distribuir(Container contenedor) {
        contenedor.doLayout();
        for (Component hijo : contenedor.getComponents()) if (hijo instanceof Container c) distribuir(c);
    }
    private static void comprobar(boolean pasa, String caso) {
        if (!pasa) throw new AssertionError(caso);
    }
}
