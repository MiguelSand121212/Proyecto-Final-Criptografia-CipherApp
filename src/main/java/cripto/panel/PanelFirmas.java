package cripto.panel;

import cripto.seguridad.Firmas;
import cripto.seguridad.Integridad;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.io.*;
import java.nio.file.*;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Trabaja sobre una instantánea de la entrada del laboratorio obtenida en el hilo de Swing. */
public final class PanelFirmas extends JPanel {
    private static final Color TINTA = Estilo.TINTA, VERDE = Estilo.VERDE;
    private static final Color FONDO = Estilo.PAPEL, LINEA = Estilo.LINEA;
    private static final Color ERROR = new Color(0x993E34);
    private static final int MAX_ARCHIVO_AUXILIAR = 1024 * 1024;

    private enum Tipo {
        PRIVADA("Privada · PKCS#8"), PUBLICA("Pública · SPKI"), CERTIFICADO("Certificado · X.509");
        private final String nombre;
        Tipo(String nombre) { this.nombre = nombre; }
        @Override public String toString() { return nombre; }
    }

    private record Credencial(KeyPair par, X509Certificate certificado, String detalle) {}
    private record Entrada(byte[] bytes, Path archivo) {
        InputStream abrir() throws IOException {
            return archivo == null ? new ByteArrayInputStream(bytes) : Files.newInputStream(archivo);
        }
        String descripcion() {
            return archivo == null ? bytes.length + " bytes del laboratorio" : archivo.getFileName().toString();
        }
    }

    private final Supplier<byte[]> datos;
    private final Path resultados;
    private final java.util.List<JButton> botones = new ArrayList<>();
    private final JComboBox<Integridad> algoritmo = new JComboBox<>(Integridad.values());
    private final JComboBox<Tipo> tipo = new JComboBox<>(Tipo.values());
    private final JTextArea huella = campo(3, false), referencia = campo(2, true);
    private final JTextArea estadoHash = mensaje(""), estadoFirma = mensaje("");
    private final JTextArea resumenLlave = mensaje("Sin credencial cargada.");
    private final JTextArea resumenFirma = mensaje("Sin firma cargada.");
    private final JComboBox<String> origen = new JComboBox<>(new String[] {"Entrada del laboratorio", "Archivo completo"});
    private final JTextArea detalleOrigen = mensaje("");
    private Path archivoExterno;
    private JButton guardarPrivada, guardarPublica, firmar, verificar, guardarFirma;
    private Credencial credencial;
    private byte[] firma;
    private boolean ocupado;

    public PanelFirmas(Supplier<byte[]> datos, Path resultados) {
        super(new BorderLayout());
        this.datos = datos;
        this.resultados = resultados;
        JPanel contenido = new JPanel(new BorderLayout(0, 16));
        contenido.setBackground(FONDO);
        contenido.setBorder(new EmptyBorder(18, 22, 18, 22));

        JPanel cabecera = new JPanel();
        cabecera.setLayout(new BoxLayout(cabecera, BoxLayout.Y_AXIS));
        cabecera.setOpaque(false);
        agregar(cabecera, titulo("Integridad y firma", 28));
        JPanel fuente = new JPanel(new FlowLayout(FlowLayout.LEFT, 7, 0));
        fuente.setOpaque(false);
        fuente.add(etiqueta("Datos", origen));
        fuente.add(origen);
        JButton elegirArchivo = boton("Elegir archivo…", false, this::elegirFuente);
        fuente.add(elegirArchivo);
        agregar(cabecera, fuente);
        agregar(cabecera, detalleOrigen);
        origen.addActionListener(e -> mostrarFuente());
        mostrarFuente();
        contenido.add(cabecera, BorderLayout.NORTH);

        JPanel tarjetas = new JPanel(new GridBagLayout());
        tarjetas.setOpaque(false);
        JPanel hashes = panelHash(), firmas = panelFirma();
        colocar(tarjetas, hashes, firmas, true);
        JPanel cuerpo = new JPanel(new BorderLayout());
        cuerpo.setOpaque(false);
        cuerpo.add(tarjetas, BorderLayout.NORTH);
        contenido.add(cuerpo, BorderLayout.CENTER);
        JScrollPane scroll = new JScrollPane(contenido);
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(18);
        scroll.getViewport().addComponentListener(new ComponentAdapter() {
            private boolean juntos = true;
            @Override public void componentResized(ComponentEvent e) {
                boolean ancho = scroll.getViewport().getWidth() >= 840;
                if (ancho != juntos) {
                    juntos = ancho;
                    colocar(tarjetas, hashes, firmas, juntos);
                    tarjetas.revalidate();
                }
            }
        });
        add(scroll);
        actualizarBotones();
    }

    private JPanel panelHash() {
        JPanel panel = tarjeta("Huella digital");
        agregar(panel, etiqueta("Función hash", algoritmo));
        agregar(panel, algoritmo);
        agregar(panel, boton("Calcular huella", true, () -> accionHash(false)));
        agregar(panel, etiqueta("Última huella calculada", huella));
        agregar(panel, huella);
        agregar(panel, etiqueta("Huella de referencia", referencia));
        agregar(panel, referencia);
        agregar(panel, boton("Comparar con la entrada", false, () -> accionHash(true)));
        agregar(panel, estadoHash);
        return panel;
    }

    private JPanel panelFirma() {
        JPanel panel = tarjeta("Firma RSA con SHA-256");
        agregar(panel, resumenLlave);
        agregar(panel, boton("Generar par de llaves", false, () ->
                ejecutar(estadoFirma, "Generando llaves RSA de 3072 bits…",
                        () -> new Credencial(Firmas.generarLlaves(), null, "Par RSA de 3072 bits generado."),
                        this::seleccionar)));
        agregar(panel, etiqueta("Importar credencial", tipo));
        agregar(panel, fila(tipo, boton("Abrir credencial…", false, this::importar)));
        guardarPrivada = boton("Guardar privada…", false, () ->
                guardar("privada.pem", "Guardar clave privada PKCS#8 sin contraseña", Firmas.exportarPrivada(credencial.par().getPrivate())));
        guardarPublica = boton("Guardar pública…", false, () ->
                guardar("publica.pem", "Guardar clave pública", Firmas.exportarPublica(credencial.par().getPublic())));
        agregar(panel, fila(guardarPrivada, guardarPublica));
        agregar(panel, etiqueta("Firma separada", resumenFirma));
        agregar(panel, resumenFirma);
        firmar = boton("Firmar entrada", true, this::firmarEntrada);
        verificar = boton("Verificar firma", false, this::verificarEntrada);
        agregar(panel, fila(firmar, verificar));
        guardarFirma = boton("Guardar firma…", false, () -> guardar("entrada.sig", "Guardar firma RSA", firma));
        agregar(panel, fila(boton("Abrir firma…", false, this::abrirFirma), guardarFirma));
        agregar(panel, estadoFirma);
        return panel;
    }

    private void accionHash(boolean comparar) {
        Entrada entrada = obtenerDatos(estadoHash);
        if (entrada == null) return;
        Integridad funcion = (Integridad) algoritmo.getSelectedItem();
        String esperado = referencia.getText();
        if (comparar) {
            ejecutar(estadoHash, "Comparando huellas…", () -> {
                try (InputStream flujo = entrada.abrir()) { return funcion.coincide(flujo, esperado); }
            },
                    igual -> estado(estadoHash, igual ? "La huella coincide con la entrada." : "La huella es diferente.", !igual));
        } else {
            ejecutar(estadoHash, "Calculando la huella…", () -> {
                try (InputStream flujo = entrada.abrir()) { return funcion.huella(flujo); }
            }, valor -> {
                huella.setText(valor);
                estado(estadoHash, funcion + " calculado sobre " + entrada.descripcion() + ".", false);
            });
        }
    }

    private void firmarEntrada() {
        Entrada entrada = obtenerDatos(estadoFirma);
        if (entrada == null) return;
        var privada = credencial.par().getPrivate();
        ejecutar(estadoFirma, "Firmando la entrada…", () -> {
            try (InputStream flujo = entrada.abrir()) { return Firmas.firmar(flujo, privada); }
        }, nueva -> {
            firma = nueva;
            resumenFirma.setText("Firma generada · " + firma.length + " bytes.");
            estado(estadoFirma, "Se firmó la entrada de " + entrada.descripcion() + ".", false);
        });
    }

    private void verificarEntrada() {
        Entrada entrada = obtenerDatos(estadoFirma);
        if (entrada == null) return;
        Credencial actual = credencial;
        byte[] muestra = firma;
        ejecutar(estadoFirma, "Verificando la firma…", () -> {
            try (InputStream flujo = entrada.abrir()) {
                return actual.certificado() == null ? Firmas.verificar(flujo, muestra, actual.par().getPublic())
                        : Firmas.verificar(flujo, muestra, actual.certificado());
            }
        },
                valida -> estado(estadoFirma, valida ? "Firma válida para la entrada y la credencial elegidas."
                        : "Firma inválida para la entrada y la credencial elegidas.", !valida));
    }

    private void elegirFuente() {
        JFileChooser selector = new JFileChooser(resultados.toFile());
        selector.setDialogTitle("Elegir el archivo completo");
        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        archivoExterno = selector.getSelectedFile().toPath().toAbsolutePath();
        origen.setSelectedIndex(1);
        mostrarFuente();
    }

    private void mostrarFuente() {
        if (origen.getSelectedIndex() == 0) {
            detalleOrigen.setText("Texto en UTF-8 o bytes del archivo de imagen del taller. Los paquetes antiguos aportan sus píxeles.");
        } else {
            detalleOrigen.setText(archivoExterno == null ? "Elige el archivo cuyos bytes quieres procesar." : archivoExterno.toString());
        }
        estadoFirma.setText("");
        estadoHash.setText("");
    }

    private Entrada obtenerDatos(JTextArea zona) {
        try {
            if (origen.getSelectedIndex() == 1) {
                if (archivoExterno == null) throw new IllegalStateException("Primero elige el archivo completo.");
                return new Entrada(null, archivoExterno);
            }
            byte[] actual = datos.get();
            if (actual == null) throw new IllegalStateException("Selecciona una entrada de texto o imagen.");
            return new Entrada(actual, null);
        } catch (RuntimeException e) {
            estado(zona, e.getMessage(), true);
            return null;
        }
    }

    private void importar() {
        Tipo elegido = (Tipo) tipo.getSelectedItem();
        Path archivo = abrir("Abrir " + elegido, "Credencial RSA", "pem", "der", "key", "pub", "cer", "crt");
        if (archivo == null) return;
        ejecutar(estadoFirma, "Leyendo credencial…", () -> {
            byte[] material = leer(archivo);
            String nombre = archivo.getFileName().toString();
            return switch (elegido) {
                case PRIVADA -> new Credencial(Firmas.importarPrivada(material), null, "Par RSA de " + nombre);
                case PUBLICA -> new Credencial(new KeyPair(Firmas.importarPublica(material), null), null, "Clave pública de " + nombre);
                case CERTIFICADO -> {
                    X509Certificate certificado = Firmas.importarCertificado(material);
                    yield new Credencial(new KeyPair(certificado.getPublicKey(), null), certificado,
                            certificado.getSubjectX500Principal().getName() + "\nSe comprueban la firma, la vigencia y el uso de clave. La confianza en el emisor se determina aparte.");
                }
            };
        }, this::seleccionar);
    }

    private void seleccionar(Credencial seleccion) {
        credencial = seleccion;
        resumenLlave.setText(seleccion.detalle());
        estado(estadoFirma, seleccion.par().getPrivate() == null
                ? "Credencial lista para verificar firmas." : "Llaves listas para firmar y verificar.", false);
    }

    private void abrirFirma() {
        Path archivo = abrir("Abrir firma RSA", "Firma separada", "sig", "bin");
        if (archivo == null) return;
        ejecutar(estadoFirma, "Leyendo firma…", () -> leer(archivo), leida -> {
            firma = leida;
            resumenFirma.setText(archivo.getFileName() + " · " + firma.length + " bytes");
            estado(estadoFirma, "Firma cargada.", false);
        });
    }

    private byte[] leer(Path archivo) throws IOException {
        try (InputStream flujo = Files.newInputStream(archivo)) {
            byte[] bytes = flujo.readNBytes(MAX_ARCHIVO_AUXILIAR + 1);
            if (bytes.length > MAX_ARCHIVO_AUXILIAR) throw new IOException("El archivo de firma o credencial excede 1 MiB.");
            if (bytes.length == 0) throw new IOException("El archivo está vacío.");
            return bytes;
        }
    }

    private Path abrir(String titulo, String filtro, String... extensiones) {
        JFileChooser selector = new JFileChooser(resultados.toFile());
        selector.setDialogTitle(titulo);
        selector.setFileFilter(new FileNameExtensionFilter(filtro, extensiones));
        return selector.showOpenDialog(this) == JFileChooser.APPROVE_OPTION ? selector.getSelectedFile().toPath() : null;
    }

    private void guardar(String sugerido, String titulo, byte[] bytes) {
        try {
            Files.createDirectories(resultados);
        } catch (IOException e) {
            estado(estadoFirma, e.getMessage(), true);
            return;
        }
        JFileChooser selector = new JFileChooser(resultados.toFile());
        selector.setDialogTitle(titulo);
        selector.setSelectedFile(resultados.resolve(sugerido).toFile());
        if (selector.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path destino = selector.getSelectedFile().toPath().toAbsolutePath();
        boolean existe = Files.exists(destino);
        if (existe && JOptionPane.showConfirmDialog(this, "¿Reemplazar " + destino.getFileName() + "?",
                "Guardar archivo", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
        ejecutar(estadoFirma, "Guardando archivo…", () -> {
            Path temporal = Files.createTempFile(destino.getParent(), ".cripto-", ".tmp");
            try {
                Files.write(temporal, bytes);
                if (existe) Files.move(temporal, destino, StandardCopyOption.REPLACE_EXISTING);
                else Files.move(temporal, destino);
            } finally {
                Files.deleteIfExists(temporal);
            }
            return destino;
        }, ruta -> estado(estadoFirma, "Guardado en " + ruta, false));
    }

    private <T> void ejecutar(JTextArea zona, String aviso, Callable<T> tarea, Consumer<T> alTerminar) {
        ocupado = true;
        actualizarBotones();
        estado(zona, aviso, false);
        new SwingWorker<T, Void>() {
            @Override protected T doInBackground() throws Exception { return tarea.call(); }
            @Override protected void done() {
                try {
                    alTerminar.accept(get());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    estado(zona, "Operación interrumpida.", true);
                } catch (ExecutionException e) {
                    Throwable causa = e.getCause();
                    estado(zona, causa.getLocalizedMessage(), true);
                } finally {
                    ocupado = false;
                    actualizarBotones();
                }
            }
        }.execute();
    }

    private void actualizarBotones() {
        botones.forEach(b -> b.setEnabled(!ocupado));
        boolean privada = credencial != null && credencial.par().getPrivate() != null;
        guardarPrivada.setEnabled(!ocupado && privada);
        guardarPublica.setEnabled(!ocupado && credencial != null);
        firmar.setEnabled(!ocupado && privada);
        verificar.setEnabled(!ocupado && credencial != null && firma != null);
        guardarFirma.setEnabled(!ocupado && firma != null);
        algoritmo.setEnabled(!ocupado);
        tipo.setEnabled(!ocupado);
        origen.setEnabled(!ocupado);
    }

    private JButton boton(String texto, boolean principal, Runnable accion) {
        JButton boton = Estilo.boton(texto, principal);
        boton.addActionListener(e -> accion.run());
        botones.add(boton);
        return boton;
    }

    private static void colocar(JPanel panel, JPanel hashes, JPanel firmas, boolean juntos) {
        panel.removeAll();
        GridBagConstraints c = new GridBagConstraints();
        c.fill = GridBagConstraints.BOTH;
        c.weightx = 1;
        c.gridx = 0;
        c.gridy = 0;
        panel.add(hashes, c);
        c.gridx = juntos ? 1 : 0;
        c.gridy = juntos ? 0 : 1;
        c.insets = juntos ? new Insets(0, 14, 0, 0) : new Insets(14, 0, 0, 0);
        panel.add(firmas, c);
    }

    private static JPanel tarjeta(String titulo) {
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.setBackground(Color.WHITE);
        panel.setBorder(new CompoundBorder(new LineBorder(LINEA), new EmptyBorder(16, 18, 10, 18)));
        agregar(panel, titulo(titulo, 22));
        return panel;
    }

    private static JLabel titulo(String texto, int tamano) {
        JLabel titulo = new JLabel(texto);
        titulo.setFont(Estilo.titulo(tamano));
        titulo.setForeground(TINTA);
        return titulo;
    }

    private static JLabel etiqueta(String texto, JComponent campo) {
        JLabel etiqueta = new JLabel(texto);
        etiqueta.setForeground(TINTA);
        etiqueta.setFont(etiqueta.getFont().deriveFont(Font.BOLD, 12f));
        etiqueta.setLabelFor(campo);
        return etiqueta;
    }

    private static void agregar(JPanel panel, JComponent componente) {
        componente.setAlignmentX(Component.LEFT_ALIGNMENT);
        if (!(componente instanceof JTextArea)) {
            componente.setMaximumSize(new Dimension(Integer.MAX_VALUE, componente.getPreferredSize().height));
        }
        panel.add(componente);
        panel.add(Box.createVerticalStrut(7));
    }

    private static JPanel fila(JComponent primero, JComponent segundo) {
        JPanel fila = new JPanel(new GridLayout(1, 2, 6, 0));
        fila.setOpaque(false);
        fila.add(primero);
        fila.add(segundo);
        return fila;
    }

    private static JTextArea campo(int filas, boolean editable) {
        JTextArea campo = new JTextArea(filas, 18);
        campo.setLineWrap(true);
        campo.setEditable(editable);
        campo.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        campo.setForeground(TINTA);
        campo.setBackground(editable ? Color.WHITE : FONDO);
        campo.setBorder(new CompoundBorder(new LineBorder(LINEA), new EmptyBorder(7, 8, 7, 8)));
        return campo;
    }

    private static JTextArea mensaje(String texto) {
        JTextArea mensaje = new JTextArea(texto, 1, 16);
        mensaje.setFont(UIManager.getFont("Label.font"));
        mensaje.setEditable(false);
        mensaje.setLineWrap(true);
        mensaje.setWrapStyleWord(true);
        mensaje.setOpaque(false);
        mensaje.setForeground(TINTA);
        return mensaje;
    }

    private static void estado(JTextArea zona, String texto, boolean error) {
        zona.setForeground(error ? ERROR : VERDE);
        zona.setText(texto == null || texto.isBlank() ? "No se pudo completar la operación." : texto);
    }
}
