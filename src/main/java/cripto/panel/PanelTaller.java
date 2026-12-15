package cripto.panel;

import cripto.biblioteca.*;
import cripto.cifradodescifrado.Algoritmo;
import cripto.flujo.Flujo;
import cripto.modooperacion.Modo;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HexFormat;

final class PanelTaller extends JPanel {
    private final BibliotecaCripto biblioteca;
    private final Path carpeta;
    private final JComboBox<String> familia = new JComboBox<>(new String[]{"AES", "DES", "Hill", "Flujo", "RSA"});
    private final JComboBox<Object> variante = new JComboBox<>();
    private final JComboBox<Modo> modo = new JComboBox<>(Modo.values());
    private final CardLayout opcionModo = new CardLayout();
    private final JPanel selectorModo = Estilo.plano(opcionModo, Color.WHITE);
    private final JTextField clave = new JTextField(16);
    private final JLabel pista = Estilo.nota(" "), estado = Estilo.nota(" "), infoEntrada = Estilo.nota(" "),
            infoResultado = Estilo.nota(" "), tituloResultado = Estilo.rotulo("Salida");
    private final JComboBox<String> tipo = new JComboBox<>(new String[]{"Imagen", "Texto"});
    private final JButton abrir = Estilo.boton("Abrir imagen…", false), cifrar = Estilo.boton("Cifrar entrada", true),
            descifrar = Estilo.boton("Descifrar", false),
            guardar = Estilo.boton("Guardar resultado…", false), ampliar = Estilo.boton("Ampliar diagrama", false);
    private final JTextArea texto = new JTextArea("Hola, mundo de la criptografía.");
    private final Visor original = new Visor(), resultado = new Visor(), traza = new Visor();
    private final JLabel detalleVista = Estilo.nota(" ");
    private final CardLayout entradaLayout = new CardLayout();
    private final JPanel entradaPanel = new JPanel(entradaLayout);
    private final JTabbedPane vistas = new JTabbedPane();
    private final LlavesRSA llavesRSA = new LlavesRSA(this, estado);
    private final JPanel controlesSimetricos = new JPanel(new GridBagLayout());
    private final JTextArea huellas = new JTextArea(3, 42);
    private Entrada foto;
    private Paquete paquete;
    private Entrada recuperada;
    private VistaCifrada vistaCifrada;
    private BufferedImage diagrama;
    private boolean ajustando, paqueteAbierto;

    PanelTaller(BibliotecaCripto biblioteca, Path carpeta) {
        super(new BorderLayout(15, 0));
        this.biblioteca = biblioteca;
        this.carpeta = carpeta;
        setBorder(new EmptyBorder(16, 18, 14, 18));
        JScrollPane controles = new JScrollPane(configuracion(), JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        controles.getVerticalScrollBar().setUnitIncrement(16);
        controles.setBorder(null);
        controles.setPreferredSize(new Dimension(280, 440));
        add(controles, BorderLayout.WEST);
        add(mesa(), BorderLayout.CENTER);
        familia.addActionListener(e -> { if (!ajustando) cambiarFamilia(); });
        variante.addActionListener(e -> { if (!ajustando) cambiarVariante(); });
        modo.addActionListener(e -> { if (!ajustando) invalidar(); });
        tipo.addActionListener(e -> { if (!ajustando) { invalidar(); mostrarEntrada(); } });
        texto.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { cambio(); }
            public void removeUpdate(DocumentEvent e) { cambio(); }
            public void changedUpdate(DocumentEvent e) { cambio(); }
            private void cambio() { if (!ajustando) { invalidar(); actualizarInfo(); } }
        });
        clave.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { cambio(); }
            public void removeUpdate(DocumentEvent e) { cambio(); }
            public void changedUpdate(DocumentEvent e) { cambio(); }
            private void cambio() { if (!ajustando && paquete != null && !paqueteAbierto) invalidar(); }
        });
        cambiarFamilia();
        foto = Entrada.muestraPng("paisaje.png", Muestra.paisaje());
        mostrarEntrada();
        estado.setText("Imagen de muestra lista. Puedes sustituirla o escribir un texto.");
    }

    private JPanel configuracion() {
        JPanel p = Estilo.tarjeta(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0; c.gridy = 0; c.weightx = 1; c.fill = GridBagConstraints.HORIZONTAL;
        c.anchor = GridBagConstraints.NORTHWEST;
        JLabel encabezado = new JLabel("Configuración");
        encabezado.setFont(Estilo.titulo(24));
        control(p, c, encabezado, 0);
        control(p, c, etiqueta("Familia de cifrado", familia), 13);
        control(p, c, familia, 3);
        control(p, c, etiqueta("Variante", variante), 9);
        control(p, c, variante, 3);
        control(p, c, etiqueta("Modo de operación", modo), 9);
        selectorModo.add(modo, "bloques");
        selectorModo.add(Estilo.nota("RSA-OAEP · AES-256-CBC"), "rsa");
        selectorModo.add(Estilo.nota("Flujo de bytes · XOR"), "flujo");
        control(p, c, selectorModo, 3);
        GridBagConstraints llave = (GridBagConstraints) c.clone();
        llave.gridy = 0;
        controlesSimetricos.setOpaque(false);
        control(controlesSimetricos, llave, etiqueta("Clave hexadecimal", clave), 12);
        clave.setFont(Estilo.MONO);
        clave.setToolTipText("Copia y conserva esta clave para volver a abrir el paquete.");
        control(controlesSimetricos, llave, clave, 3);
        control(controlesSimetricos, llave, pista, 3);
        JButton generar = Estilo.boton("Generar otra clave", false);
        generar.addActionListener(e -> generarClave());
        control(controlesSimetricos, llave, generar, 5);
        control(p, c, controlesSimetricos, 0);
        control(p, c, llavesRSA, 4);
        control(p, c, new JSeparator(), 12);
        cifrar.addActionListener(e -> cifrar());
        descifrar.addActionListener(e -> descifrar());
        control(p, c, cifrar, 10);
        control(p, c, descifrar, 5);
        c.weighty = 1;
        control(p, c, Box.createVerticalGlue(), 0);
        return p;
    }
    private static void control(JPanel p, GridBagConstraints c, Component comp, int arriba) {
        c.insets = new Insets(arriba, 0, 0, 0);
        p.add(comp, c); c.gridy++;
    }
    private static JLabel etiqueta(String texto, JComponent control) {
        JLabel etiqueta = Estilo.rotulo(texto);
        etiqueta.setLabelFor(control);
        return etiqueta;
    }
    private JPanel mesa() {
        JPanel mesa = Estilo.plano(new BorderLayout(0, 8), Estilo.PAPEL);
        JPanel tarjetas = Estilo.plano(new GridLayout(1, 2, 10, 0), Estilo.PAPEL);
        tarjetas.setBorder(new EmptyBorder(10, 0, 3, 0));
        JPanel entrada = Estilo.tarjeta(new BorderLayout(0, 8));
        JPanel barra = Estilo.plano(new BorderLayout(), Color.WHITE);
        barra.add(etiqueta("Entrada", tipo), BorderLayout.WEST); barra.add(tipo, BorderLayout.EAST);
        entrada.add(barra, BorderLayout.NORTH);
        texto.setFont(Estilo.MONO); texto.setLineWrap(true); texto.setWrapStyleWord(true);
        texto.setBorder(new EmptyBorder(8, 8, 8, 8));
        texto.getAccessibleContext().setAccessibleName("Texto en claro");
        entradaPanel.add(original, "imagen");
        entradaPanel.add(new JScrollPane(texto), "texto");
        entrada.add(entradaPanel, BorderLayout.CENTER);
        JPanel pie = Estilo.plano(new BorderLayout(0, 5), Color.WHITE);
        abrir.addActionListener(e -> abrirImagen());
        pie.add(infoEntrada, BorderLayout.NORTH); pie.add(abrir, BorderLayout.WEST);
        entrada.add(pie, BorderLayout.SOUTH);
        JPanel salida = Estilo.tarjeta(new BorderLayout(0, 8));
        tituloResultado.setPreferredSize(new Dimension(100, barra.getPreferredSize().height));
        salida.add(tituloResultado, BorderLayout.NORTH); salida.add(resultado, BorderLayout.CENTER);
        JPanel pieSalida = Estilo.plano(new BorderLayout(0, 5), Color.WHITE);
        detalleVista.setPreferredSize(new Dimension(100, abrir.getPreferredSize().height));
        pieSalida.add(infoResultado, BorderLayout.NORTH);
        pieSalida.add(detalleVista, BorderLayout.CENTER);
        salida.add(pieSalida, BorderLayout.SOUTH);
        tarjetas.add(entrada); tarjetas.add(salida);
        vistas.addTab("Entrada y resultado", tarjetas);
        JPanel panelTraza = Estilo.tarjeta(new BorderLayout(0, 6));
        panelTraza.add(traza, BorderLayout.CENTER);
        ampliar.addActionListener(e -> ampliar());
        panelTraza.add(Estilo.fila(ampliar), BorderLayout.SOUTH);
        vistas.addTab("Diagrama de flujo", panelTraza);
        huellas.setEditable(false);
        huellas.setLineWrap(true);
        huellas.setFont(Estilo.MONO);
        huellas.getAccessibleContext().setAccessibleName("Verificación SHA-256");
        mesa.add(vistas, BorderLayout.CENTER);
        JPanel acciones = Estilo.plano(new BorderLayout(0, 5), Estilo.PAPEL);
        JButton cargar = Estilo.boton("Abrir paquete…", false);
        cargar.addActionListener(e -> abrirPaquete());
        guardar.addActionListener(e -> guardar());
        acciones.add(Estilo.fila(cargar, guardar), BorderLayout.WEST);
        JPanel mensajes = Estilo.plano(new BorderLayout(0, 3), Estilo.PAPEL);
        mensajes.add(huellas, BorderLayout.NORTH);
        mensajes.add(estado, BorderLayout.SOUTH);
        acciones.add(mensajes, BorderLayout.SOUTH);
        mesa.add(acciones, BorderLayout.SOUTH);
        return mesa;
    }

    private void cambiarFamilia() {
        ajustando = true;
        variante.removeAllItems();
        Object[] opciones = switch (familia.getSelectedIndex()) {
            case 0 -> new Object[]{Algoritmo.AES_128, Algoritmo.AES_192, Algoritmo.AES_256};
            case 1 -> new Object[]{Algoritmo.DES, Algoritmo.TRIPLE_DES};
            case 2 -> DimensionHill.opciones();
            case 3 -> Flujo.values();
            default -> new Object[]{"RSA-OAEP / SHA-256"};
        };
        for (Object opcion : opciones) variante.addItem(opcion);
        controlesSimetricos.setVisible(!esRSA());
        llavesRSA.setVisible(esRSA());
        modo.setEnabled(familia.getSelectedIndex() < 3);
        opcionModo.show(selectorModo, esRSA() ? "rsa" : modo.isEnabled() ? "bloques" : "flujo");
        ajustando = false;
        cambiarVariante();
    }
    private boolean esRSA() { return "RSA".equals(familia.getSelectedItem()); }

    private void cambiarVariante() {
        if (esRSA()) { invalidar(); return; }
        Seleccion s = seleccion();
        pista.setText(s.algoritmo() == Algoritmo.HILL ? s.bytesClave() + " bytes · matriz " + DimensionHill.variante(s) + " por filas" :
                s.flujo() == Flujo.RC4 ? "16 bytes · usa una clave por mensaje" : s.bytesClave() + " bytes · " + s.bytesClave()*2 + " dígitos hex");
        generarClave();
        invalidar();
    }
    Seleccion seleccion() {
        if (esRSA()) throw new IllegalStateException("La comparación de modos requiere elegir Hill, DES o AES en el taller.");
        Object v = variante.getSelectedItem();
        return DimensionHill.seleccion(v,(Modo)modo.getSelectedItem());
    }
    private void generarClave() {
        clave.setText(HexFormat.of().formatHex(biblioteca.generarClave(seleccion())));
        clave.setCaretPosition(0);
    }
    byte[] leerClave() {
        try {
            byte[] valor = HexFormat.of().parseHex(clave.getText().replaceAll("\\s+", ""));
            if (valor.length != seleccion().bytesClave()) throw new IllegalArgumentException();
            return valor;
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Introduce una clave de " + seleccion().bytesClave()*2 + " dígitos hexadecimales.");
        }
    }
    Entrada entrada() {
        if (paqueteAbierto) throw new IllegalStateException("Descifra el paquete o elige una entrada nueva.");
        if (tipo.getSelectedIndex() == 1) return Entrada.texto(texto.getText());
        if (foto == null) throw new IllegalStateException("Elige una imagen primero.");
        return foto;
    }
    private void invalidar() {
        paquete = null; recuperada = null; diagrama = null; paqueteAbierto = false;
        vistaCifrada = null;
        detalleVista.setText(" ");
        huellas.setText(""); huellas.setVisible(false);
        resultado.vaciar("El resultado aparecerá aquí");
        traza.vaciar("Cifra una entrada para ver los bloques");
        tituloResultado.setText("Salida"); infoResultado.setText(" ");
        ampliar.setEnabled(false); guardar.setEnabled(false); descifrar.setEnabled(false);
        cifrar.setEnabled(true);
        estado.setText("Listo para cifrar.");
    }
    private void actualizarInfo() {
        if (tipo.getSelectedIndex() == 1) infoEntrada.setText("Texto · UTF-8");
        else if (foto != null) infoEntrada.setText(foto.formato().ancho() + " × " + foto.formato().alto() + " px · " + (foto.archivo() == null ? "píxeles · " : foto.archivo().length + " bytes · ") + foto.formato().nombre());
        else infoEntrada.setText("Sin imagen cargada");
        infoEntrada.setToolTipText(infoEntrada.getText());
    }
    private void mostrarEntrada() {
        boolean imagen = tipo.getSelectedIndex() == 0;
        entradaLayout.show(entradaPanel, imagen ? "imagen" : "texto");
        abrir.setVisible(imagen);
        detalleVista.setVisible(imagen);
        if (imagen && foto != null) original.mostrar(foto.formato(), foto.bytes(), false);
        else original.vaciar("Abre una imagen");
        actualizarInfo();
    }
    private void abrirImagen() {
        JFileChooser ch = new JFileChooser();
        ch.setFileFilter(new FileNameExtensionFilter("Imágenes (PNG, JPG, BMP, GIF, TIFF)", "png","jpg","jpeg","bmp","gif","tif","tiff"));
        if (ch.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        cargarImagen(ch.getSelectedFile().toPath());
    }

    void cargarImagen(Path ruta) {
        Trabajo.iniciar(this, estado, "Leyendo imagen…", () -> Entrada.leerImagen(ruta), e -> {
            invalidar(); foto = e; mostrarEntrada(); vistas.setSelectedIndex(0);
        });
    }
    private void cifrar() {
        try {
            Entrada original = entrada();
            boolean rsa = esRSA();
            Seleccion configuracion = rsa ? null : seleccion();
            byte[] llave = rsa ? null : leerClave();
            var publica = rsa ? llavesRSA.publica() : null;
            Trabajo.iniciar(this, estado, "Cifrando y trazando el recorrido…", () -> {
                Paquete cifrado = rsa ? biblioteca.cifrarRSA(original, publica) : biblioteca.cifrar(original, configuracion, llave);
                VistaCifrada vista = null;
                if (original.formato().esImagen()) {
                    vista = original.archivo() == null ? VistaCifrada.desdePixeles(cifrado)
                            : VistaCifrada.crear(biblioteca, original, cifrado.seleccion(), llave);
                }
                return new Operacion(cifrado, null, generarDiagrama(cifrado, original, true), "", vista);
            }, this::terminar);
        } catch (RuntimeException e) { Trabajo.error(this, estado, e); }
    }
    private void descifrar() {
        try {
            Paquete cifrado = paquete;
            VistaCifrada previa = vistaCifrada;
            byte[] llave = cifrado.esRSA() ? null : leerClave();
            var privada = cifrado.esRSA() ? llavesRSA.privada() : null;
            Trabajo.iniciar(this, estado, "Verificando y descifrando el paquete…", () -> {
                Entrada original = cifrado.esRSA() ? biblioteca.descifrarRSA(cifrado, privada) : biblioteca.descifrar(cifrado, llave);
                VistaCifrada vista = previa;
                if (vista == null && original.archivo() != null) {
                    vista = VistaCifrada.crear(biblioteca, original, cifrado.seleccion(), llave);
                }
                return new Operacion(cifrado, original, generarDiagrama(cifrado, original, false),
                        ArchivosResultado.verificacion(cifrado, original), vista);
            }, this::terminar);
        } catch (RuntimeException e) { Trabajo.error(this, estado, e); }
    }
    private static BufferedImage generarDiagrama(Paquete p, Entrada e, boolean cifrar) {
        Seleccion s = p.seleccion();
        return Diagrama.generar(p.esRSA() ? "RSA-OAEP + AES-256" : s.metodo(), s.modoId(), cifrar,
                cifrar ? e.contenido() : p.criptograma(), cifrar ? p.criptograma() : e.contenido(), p.iv(), s.bloque());
    }
    private record Operacion(Paquete paquete, Entrada recuperada, BufferedImage diagrama,
                             String verificacion, VistaCifrada vista) {}
    private void terminar(Operacion o) {
        paquete = o.paquete; recuperada = o.recuperada; diagrama = o.diagrama;
        vistaCifrada = o.vista();
        boolean cifrado = recuperada == null;
        if (paqueteAbierto && !cifrado) {
            ajustando = true;
            if (recuperada.formato().esImagen()) foto = recuperada;
            else texto.setText(new String(recuperada.bytes(), StandardCharsets.UTF_8));
            paqueteAbierto = false; ajustando = false; mostrarEntrada();
            cifrar.setEnabled(true);
        }
        tituloResultado.setText(cifrado ? "Salida cifrada" : "Entrada recuperada");
        if (cifrado) mostrarCifrado(paquete);
        else resultado.mostrar(recuperada.formato(), recuperada.bytes(), false);
        huellas.setVisible(!cifrado && paquete.archivo() != null);
        if (huellas.isVisible()) huellas.setText(o.verificacion());
        traza.imagen(diagrama);
        int bytes = cifrado ? paquete.criptograma().length : recuperada.contenido().length;
        infoResultado.setText(paquete.metodo() + " · " + bytes + " bytes");
        detalleVista.setText(cifrado && vistaCifrada != null
                ? "Vista de píxeles cifrados · " + vistaCifrada.bytes() + " bytes" : " ");
        ampliar.setEnabled(true); guardar.setEnabled(true); descifrar.setEnabled(true);
        vistas.setSelectedIndex(0);
        estado.setText(cifrado ? "Cifrado listo. Conserva la clave para volver a abrir el paquete." : "Integridad verificada. Entrada recuperada.");
    }
    private void mostrarCifrado(Paquete p) {
        if (vistaCifrada != null) resultado.imagen(vistaCifrada.imagen(), true);
        else if (p.archivo() != null && p.formato().esImagen()) resultado.vaciar("Descifra para ver la imagen");
        else resultado.mostrar(p.formato(), p.criptograma(), true);
    }

    private void abrirPaquete() {
        JFileChooser ch = new JFileChooser(carpeta.toFile());
        ch.setFileFilter(new FileNameExtensionFilter("Paquete de Cifra (*.cifra)", "cifra"));
        if (ch.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        cargarPaquete(ch.getSelectedFile().toPath());
    }

    void cargarPaquete(Path ruta) {
        Trabajo.iniciar(this, estado, "Abriendo paquete…", () -> Paquete.leer(ruta), p -> {
            String clavePrevia = !esRSA() && !p.esRSA() && seleccion().metodo().equals(p.seleccion().metodo()) ? clave.getText() : "";
            Seleccion s = p.seleccion();
            int fam = p.esRSA() ? 4 : s.esFlujo() ? 3 : switch(s.algoritmo()) {
                case HILL -> 2; case DES, TRIPLE_DES -> 1; default -> 0;
            };
            familia.setSelectedIndex(fam);
            if (!p.esRSA()) {
                variante.setSelectedItem(DimensionHill.variante(s));
                if (!s.esFlujo()) modo.setSelectedItem(s.modo());
            }
            invalidar();
            ajustando = true;
            tipo.setSelectedIndex(p.formato().esImagen() ? 0 : 1);
            foto = null; texto.setText(""); clave.setText(clavePrevia);
            ajustando = false; mostrarEntrada();
            paquete = p; paqueteAbierto = true;
            if (p.formato().esImagen() && p.archivo() == null) vistaCifrada = VistaCifrada.desdePixeles(p);
            tituloResultado.setText("Paquete cifrado");
            mostrarCifrado(p);
            infoResultado.setText(p.metodo() + " · " + p.criptograma().length + " bytes");
            infoEntrada.setText("Original pendiente de descifrar · " + p.longitudOriginal() + " bytes");
            cifrar.setEnabled(false); descifrar.setEnabled(true); vistas.setSelectedIndex(0);
            estado.setText(p.esRSA() ? "Abre la privada del destinatario y pulsa Descifrar." : "Paquete abierto. Introduce su clave y pulsa Descifrar.");
        });
    }
    private void ampliar() {
        if (diagrama == null) return;
        JDialog d = new JDialog(SwingUtilities.getWindowAncestor(this), "Recorrido de " + paquete.metodo());
        d.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        d.add(new JScrollPane(new JLabel(new ImageIcon(diagrama))));
        Dimension pantalla = Toolkit.getDefaultToolkit().getScreenSize();
        d.setSize(Math.min(diagrama.getWidth()+40, pantalla.width-80), Math.min(diagrama.getHeight()+70, pantalla.height-80));
        d.setLocationRelativeTo(this); d.setVisible(true);
    }
    private void guardar() {
        Paquete p = paquete; Entrada e = recuperada; BufferedImage img = diagrama;
        VistaCifrada vista = vistaCifrada;
        Trabajo.iniciar(this, estado, "Guardando archivos…", () -> ArchivosResultado.guardar(carpeta, p, e, img, vista), destino -> {
            estado.setText("Guardado en resultados/" + destino.getFileName());
            JOptionPane.showMessageDialog(this, "Archivos guardados en\n" + destino +
                    (p.esRSA() ? "\n\nConserva la llave privada RSA por separado." : "\n\nConserva la clave hexadecimal por separado."), "Resultado guardado", JOptionPane.INFORMATION_MESSAGE);
        });
    }
}
