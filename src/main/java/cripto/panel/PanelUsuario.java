package cripto.panel;

import cripto.biblioteca.Entrada;
import cripto.laboratorio.*;
import cripto.seguridad.Integridad;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import static cripto.laboratorio.Configuracion.*;
import static cripto.panel.Estilo.*;
import static cripto.panel.PanelLaboratorio.*;

/** Mensajería privada con historial, permisos, estado de entregas y acuerdos independientes por contacto. */
final class PanelUsuario extends JPanel implements Cliente.Escucha {
    private final Cliente cliente;
    private final PanelLaboratorio laboratorio;
    private final DefaultListModel<String> nombres = new DefaultListModel<>();
    private final JList<String> contactos = new JList<>(nombres);
    private final Map<String,Boolean> conectados = new HashMap<>();
    private final Map<String,Sesion> conversaciones = new HashMap<>();
    private final Map<String,DefaultListModel<Fila>> historiales = new HashMap<>();
    private final Map<String,Integer> nuevos = new HashMap<>();
    private final JList<Fila> mensajes = new JList<>();
    private final JTextArea borrador = new JTextArea(2, 20);
    private final JTextField vector = new JTextField(15);
    private final JLabel titulo = new JLabel("Contactos"), seguridad = nota(" "), perfil = rotulo(" "), etiquetaVector = nota("IV");
    private final JLabel[] indicadores = new JLabel[6];
    private final JPanel parametros = fila(etiquetaVector,vector);
    private final JButton iniciar = boton("Iniciar conversación", true), enviar = boton("Enviar", true),
            adjuntar = boton("Imagen…",false), detalles = boton("Detalles criptográficos",false),
            intercambio = boton("Diffie-Hellman",false), comparar = boton("Comparar",false);
    private final Map<String,String> borradores = new HashMap<>();
    private String contacto;
    private boolean enviando;

    /** Mantiene la evidencia y el estado de entrega del elemento seleccionado. */
    private static final class Fila {
        final Mensaje mensaje;
        String estado;
        ImageIcon miniatura;
        /** Un mensaje local contiene el original legítimo y el sobre cifrado de la red. */
        Fila(Mensaje mensaje) {
            this.mensaje = mensaje;
            estado = mensaje.enviado() ? (mensaje.sesion().acuerdo.opciones().usa(DISPONIBILIDAD) ?
                    "En cola" : "Enviado · sin acuse") : mensaje.estado();
        }
    }

    /** Distribuye los contactos y la conversación en dos paneles redimensionables. */
    PanelUsuario(PanelLaboratorio laboratorio, Cliente cliente) {
        super(new BorderLayout(12, 0));
        this.laboratorio = laboratorio;
        this.cliente = cliente;
        JPanel lateral = tarjeta(new BorderLayout(0, 10));
        lateral.setPreferredSize(new Dimension(226, 400));
        perfil.setText("●  " + cliente.usuario());
        perfil.setForeground(VERDE);
        JButton llave = boton("Mi clave pública", false);
        llave.addActionListener(evento -> mostrarClave(cliente.rsa()));
        JPanel cabecera = plano(new GridLayout(0,1,0,4), Color.WHITE);
        cabecera.add(perfil); cabecera.add(llave); cabecera.add(rotulo("Contactos y chats"));
        lateral.add(cabecera, BorderLayout.NORTH);
        contactos.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        contactos.setFixedCellHeight(40);
        contactos.setCellRenderer((lista,nombre,indice,elegido,foco) -> {
            boolean presente = conectados.getOrDefault(nombre,false);
            int cantidad = nuevos.getOrDefault(nombre,0);
            JLabel linea = rotulo((presente ? "●  " : "○  ") + nombre + (cantidad > 0 ? "  (" + cantidad + ")" :
                    conversaciones.containsKey(nombre) ? "   · chat" : ""));
            linea.setToolTipText(presente ? "En línea" : "Desconectado");
            linea.setOpaque(true);
            linea.setForeground(presente ? VERDE : GRIS);
            linea.setBackground(elegido ? SUAVE : Color.WHITE);
            linea.setBorder(new EmptyBorder(0,7,0,3));
            return linea;
        });
        contactos.addListSelectionListener(evento -> { if (!evento.getValueIsAdjusting()) seleccionar(); });
        lateral.add(new JScrollPane(contactos));
        JPanel acciones = plano(new GridLayout(0,1,0,6),Color.WHITE);
        iniciar.addActionListener(evento -> configurar());
        JButton salir = boton("Cerrar sesión",false);
        salir.addActionListener(evento -> laboratorio.desconectar());
        acciones.add(iniciar); acciones.add(salir);
        lateral.add(acciones, BorderLayout.SOUTH);
        add(lateral, BorderLayout.WEST);
        add(chat());
        seleccionar();
    }
    /** Construye la lista de mensajes y el compositor con cifrado opcional por envío. */
    private JPanel chat() {
        JPanel chat = tarjeta(new BorderLayout(0,8));
        JPanel superior = plano(new BorderLayout(0,4),Color.WHITE);
        titulo.setFont(titulo(26));
        superior.add(titulo, BorderLayout.NORTH);
        superior.add(seguridad);
        JPanel filaPilares = new JPanel(new GridLayout(1,6,4,2)) {
            /** Distribuye los indicadores en dos renglones cuando los nombres completos lo requieren. */
            @Override public void doLayout() {
                GridLayout distribucion = (GridLayout)getLayout();
                int filas = getWidth() < 650 ? 2 : 1;
                if (distribucion.getRows() != filas) {
                    distribucion.setRows(filas);
                    revalidate();
                }
                super.doLayout();
            }
        };
        filaPilares.setBackground(Color.WHITE);
        for (int indice = 0; indice < 6; indice++) {
            indicadores[indice] = nota(NOMBRES.get(indice));
            indicadores[indice].setOpaque(true);
            indicadores[indice].setHorizontalAlignment(JLabel.CENTER);
            indicadores[indice].setBorder(new EmptyBorder(5,0,5,0));
            indicadores[indice].setToolTipText(NOMBRES.get(indice));
            filaPilares.add(indicadores[indice]);
        }
        superior.add(filaPilares,BorderLayout.SOUTH);
        chat.add(superior,BorderLayout.NORTH);
        mensajes.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        mensajes.setCellRenderer((lista,fila,indice,elegida,foco) -> celda(fila,elegida));
        mensajes.addListSelectionListener(evento -> {
            detalles.setEnabled(mensajes.getSelectedValue() != null);
            comparar.setEnabled(mensajes.getSelectedValue() != null && mensajes.getSelectedValue().mensaje.claro() != null);
        });
        JScrollPane historial = new JScrollPane(mensajes);
        historial.setBorder(BorderFactory.createLineBorder(LINEA));
        chat.add(historial);
        JPanel pie = plano(new BorderLayout(0,4), Color.WHITE);
        detalles.addActionListener(evento -> DetallesMensaje.abrir(laboratorio, mensajes.getSelectedValue().mensaje));
        intercambio.addActionListener(evento -> DetallesMensaje.intercambio(laboratorio, conversaciones.get(contacto)));
        comparar.addActionListener(evento -> ComparadorLaboratorio.abrir(laboratorio, mensajes.getSelectedValue().mensaje));
        JPanel herramientas = plano(new BorderLayout(0,2),Color.WHITE);
        herramientas.add(fila(detalles, intercambio, comparar),BorderLayout.NORTH);
        herramientas.add(parametros,BorderLayout.SOUTH);
        pie.add(herramientas,BorderLayout.NORTH);
        borrador.setLineWrap(true);
        borrador.setWrapStyleWord(true);
        borrador.setBorder(new EmptyBorder(5,7,5,7));
        borrador.getAccessibleContext().setAccessibleName("Mensaje de texto");
        pie.add(new JScrollPane(borrador));
        enviar.addActionListener(evento -> enviarTexto());
        adjuntar.setIcon(UIManager.getIcon("FileView.fileIcon"));
        adjuntar.addActionListener(evento -> adjuntar());
        pie.add(fila(adjuntar,enviar),BorderLayout.EAST);
        chat.add(pie, BorderLayout.SOUTH);
        return chat;
    }
    /** Usa texto plano en las burbujas para que los mensajes recibidos no activen HTML de Swing. */
    private JPanel celda(Fila fila, boolean elegida) {
        Mensaje mensaje = fila.mensaje;
        Color fondo = elegida ? SUAVE : mensaje.enviado() ? new Color(0xEDF4FC) : Color.WHITE;
        JPanel tarjeta = new JPanel(new BorderLayout(8,3)) {
            /** El renderizador de lista no conserva el diseño entre burbujas de diferente altura. */
            @Override public void paint(Graphics grafica) {
                doLayout();
                super.paint(grafica);
            }
        };
        tarjeta.setBackground(fondo);
        tarjeta.setBorder(new EmptyBorder(8,12,8,12));
        String texto = mensaje.texto();
        if (texto.length() > 300) texto = texto.substring(0,300) + "…";
        JTextArea cuerpo = informe(texto,0,30);
        cuerpo.setBackground(fondo);
        cuerpo.setBorder(null);
        int anchura = mensajes.getWidth() > 0 ? mensajes.getWidth() : 460;
        cuerpo.setSize(Math.max(140,anchura-(mensaje.imagen() ? 154 : 35)), Short.MAX_VALUE);
        cuerpo.setPreferredSize(new Dimension(130, Math.min(125,cuerpo.getPreferredSize().height)));
        tarjeta.add(rotulo((mensaje.enviado() ? "Tú" : mensaje.trama().campo(2)) + "   ·   " + mensaje.trama().datos().length + " B"),BorderLayout.NORTH);
        tarjeta.add(cuerpo);
        if (fila.miniatura != null) tarjeta.add(new JLabel(fila.miniatura), BorderLayout.EAST);
        JLabel resultado = nota(fila.estado);
        resultado.setForeground(!mensaje.valido() || fila.estado.contains("detectada") ? ROJO :
                fila.estado.contains("Sin") || fila.estado.contains("sin acuse") ? AMBAR : VERDE);
        tarjeta.add(resultado,BorderLayout.SOUTH);
        return tarjeta;
    }
    /** Conserva el borrador por destinatario y nunca presenta otra conversación bajo el contacto activo. */
    private void seleccionar() {
        String elegido = contactos.getSelectedValue();
        if (contacto != null) borradores.put(contacto,borrador.getText());
        contacto = elegido;
        borrador.setText(contacto == null ? "" : borradores.getOrDefault(contacto,""));
        vector.setText("");
        nuevos.remove(contacto);
        mensajes.setModel(contacto == null ? new DefaultListModel<>() : historiales.computeIfAbsent(contacto, clave -> new DefaultListModel<>()));
        int ultimo = mensajes.getModel().getSize()-1;
        if (ultimo >= 0) { mensajes.setSelectedIndex(ultimo); mensajes.ensureIndexIsVisible(ultimo); }
        actualizar();
    }
    /** Indica mecanismos reales, presencia, disponibilidad y permisos de escritura del chat activo. */
    private void actualizar() {
        Sesion sesion = conversaciones.get(contacto);
        boolean activa = sesion != null && sesion.activa();
        boolean presente = conectados.getOrDefault(contacto,false);
        titulo.setText(contacto == null ? "Elige un contacto" : contacto + (presente ? "  ·  En línea" : "  ·  Desconectado"));
        iniciar.setText(activa ? "Configurar conversación" : "Iniciar conversación");
        iniciar.setEnabled(presente && cliente.conectado());
        intercambio.setEnabled(activa);
        detalles.setEnabled(mensajes.getSelectedValue() != null);
        comparar.setEnabled(detalles.isEnabled() && mensajes.getSelectedValue().mensaje.claro() != null);
        Configuracion config = activa ? sesion.acuerdo.opciones() : null;
        for (int indice = 0; indice < 6; indice++) {
            boolean habilitado = activa && config.usa(1 << indice);
            indicadores[indice].setBackground(habilitado ? SUAVE : PAPEL);
            indicadores[indice].getAccessibleContext().setAccessibleName(NOMBRES.get(indice) + (habilitado ? " activo" : " inactivo"));
            indicadores[indice].setToolTipText(indicadores[indice].getAccessibleContext().getAccessibleName());
            indicadores[indice].setForeground(habilitado ? VERDE : GRIS);
        }
        boolean permiso = activa && sesion.acuerdo.permite(cliente.usuario(),true) && sesion.acuerdo.permite(contacto,false);
        boolean posible = permiso && !enviando && ((presente && cliente.conectado()) || config.usa(DISPONIBILIDAD));
        enviar.setEnabled(posible); adjuntar.setEnabled(posible); borrador.setEditable(posible);
        boolean usaVector = activa && config.usa(CONFIDENCIALIDAD) && config.cifrador().bytesIv() > 0;
        parametros.setVisible(usaVector);
        if (usaVector) etiquetaVector.setText("IV / nonce · automático al dejar vacío o " + config.cifrador().bytesIv()*2 + " hex");
        if (!activa) {
            seguridad.setForeground(GRIS);
            seguridad.setText(contacto == null ? "Abre otra instancia para conectar a un segundo participante." : "Inicia una conversación para acordar los pilares.");
        } else {
            seguridad.setForeground(config.experimento() || !config.usa(AUTENTICACION) ? AMBAR : VERDE);
            seguridad.setText((config.usa(CONFIDENCIALIDAD) ? config.cifrador() : "En claro") +
                    (config.usa(AUTENTICACION) ? "   /   Identidad verificada" : "   /   DH sin autenticar") +
                    (config.experimento() ? "   /   Observación autorizada" : "   /   Privado") +
                    (permiso ? "" : "   /   Envío bloqueado"));
            seguridad.setToolTipText(config.resumen());
        }
        contactos.repaint();
    }
    /** La reconfiguración abre una propuesta nueva y conserva el acuerdo vigente hasta confirmarla. */
    private void configurar() {
        String destino = contacto;
        Sesion actual = conversaciones.get(destino);
        new PanelPilares(actual == null ? null : actual.acuerdo.opciones()).abrir(this, destino, propuesta ->
            laboratorio.ejecutar("Generando el intercambio…", () -> cliente.proponer(destino, propuesta.opciones(), propuesta.primo(),
                    propuesta.generador(), propuesta.exponente(), propuesta.aporte()),
                    id -> laboratorio.aviso("Solicitud enviada a " + destino + ". Esperando aceptación.", AMBAR)));
    }
    /** Presenta todos los permisos antes de recoger el segundo exponente y el consentimiento. */
    private void invitar(Acuerdo propuesta) {
        JPanel panel = new JPanel(new BorderLayout(0,5));
        JTextArea resumen = informe(propuesta.descripcion() + "\n\np = " + propuesta.primo() + "\nA = " + propuesta.publicaA(),14,48);
        resumen.setCaretPosition(0);
        panel.add(new JScrollPane(resumen));
        JPasswordField privado = new JPasswordField(8), aporte = new JPasswordField(14);
        JPanel parametros = new JPanel(new GridLayout(0,1));
        parametros.add(fila(rotulo("Mi exponente DH · vacío para generar"),privado));
        if (propuesta.opciones().aporteManual()) parametros.add(fila(rotulo("Aporte compartido / matriz en hex"),aporte));
        JCheckBox permiso = new JCheckBox("Autorizo la observación y las alteraciones del simulador");
        permiso.setForeground(ROJO);
        if (propuesta.opciones().experimento()) parametros.add(permiso);
        panel.add(parametros,BorderLayout.SOUTH);
        int opcion = JOptionPane.showOptionDialog(this,panel,"Solicitud de " + propuesta.origen(),JOptionPane.YES_NO_OPTION,
                JOptionPane.PLAIN_MESSAGE,null,new String[]{"Aceptar acuerdo","Rechazar"},"Rechazar");
        boolean aceptar = opcion == 0 && (!propuesta.opciones().experimento() || permiso.isSelected());
        String exponente = new String(privado.getPassword()).strip(), material = new String(aporte.getPassword());
        laboratorio.ejecutar("Procesando solicitud…", () -> {
            if (aceptar) {
                try { cliente.aceptar(propuesta,exponente,material); }
                catch (Exception error) { cliente.rechazar(propuesta.id()); throw error; }
            } else cliente.rechazar(propuesta.id());
            return aceptar;
        }, aceptada -> laboratorio.aviso(aceptada ? "Comprobando el acuerdo…" : "Solicitud rechazada.", GRIS));
    }
    /** Convierte los caracteres del borrador a UTF-8 sin perder espacios ni saltos de línea. */
    private void enviarTexto() {
        if (borrador.getText().isEmpty()) { laboratorio.aviso("Escribe un mensaje para enviarlo.",AMBAR); return; }
        enviar(conversaciones.get(contacto),borrador.getText().getBytes(StandardCharsets.UTF_8),false);
    }
    /** Lee una imagen completa y presenta una vista de píxeles sin reemplazar el archivo real. */
    private void adjuntar() {
        JFileChooser selector = new JFileChooser();
        selector.setFileFilter(new FileNameExtensionFilter("Imágenes","png","jpg","jpeg","gif","bmp","tif","tiff"));
        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path ruta = selector.getSelectedFile().toPath();
        Sesion destino = conversaciones.get(contacto);
        record Adjunto(byte[] datos, ImageIcon imagen) {}
        laboratorio.ejecutar("Preparando vista previa…", () -> {
            byte[] datos;
            try (var flujo = Files.newInputStream(ruta)) { datos = flujo.readNBytes(Trama.MAXIMO + 1); }
            if (datos.length > Trama.MAXIMO) throw new IllegalArgumentException("La imagen supera 4 MiB.");
            return new Adjunto(datos,miniatura(datos,330));
        }, adjunto -> {
            if (destino != conversaciones.get(contacto)) return;
            if (JOptionPane.showConfirmDialog(this,new JLabel(adjunto.imagen()),"Enviar a " + destino.contacto() +
                    " · " + adjunto.datos().length + " bytes",JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION)
                enviar(destino,adjunto.datos(),true);
        });
    }
    /** Crea una miniatura acotada con el lector del taller. */
    static ImageIcon miniatura(byte[] datos, int lado) throws java.io.IOException {
        Entrada imagen = Entrada.leerImagen(datos);
        return new ImageIcon(Entrada.vista(imagen.formato(), imagen.bytes(), false, lado));
    }
    /** Captura el destino antes del trabajo asíncrono para impedir envíos al cambiar de contacto. */
    private void enviar(Sesion destino, byte[] datos, boolean imagen) {
        String inicial = parametros.isVisible() ? vector.getText() : "";
        enviando = true;
        actualizar();
        laboratorio.ejecutar("Procesando envío…", () -> cliente.enviar(destino.acuerdo.id(),datos,imagen,inicial), mensaje -> {
            if (destino.contacto().equals(contacto)) { if (!imagen) borrador.setText(""); vector.setText(""); }
            else if (!imagen) borradores.remove(destino.contacto());
        }, () -> { enviando = false; actualizar(); });
    }
    /** Muestra el perfil público de firma y su identificador SHA-256. */
    private void mostrarClave(String publica) {
        JOptionPane.showMessageDialog(this,new JScrollPane(informe("SHA-256\n" +
                Integridad.SHA_256.huella(Trama.decodificar(publica)) + "\n\nRSA · SPKI en Base64\n" + publica,12,48)),
                "Clave pública de esta sesión", JOptionPane.PLAIN_MESSAGE);
    }
    /** Aplica eventos al chat indicado en la trama, aunque el panel muestre otro contacto. */
    @Override public void evento(Trama evento) {
        switch (evento.tipo()) {
            case "DIRECTORIO" -> {
                conectados.clear();
                for (String item : evento.campo(0).split(",")) {
                    String nombre = item.substring(0,item.length()-1);
                    if (nombre.equals(cliente.usuario())) continue;
                    conectados.put(nombre,item.endsWith("+"));
                    if (!nombres.contains(nombre)) nombres.addElement(nombre);
                }
                if (contactos.isSelectionEmpty() && !nombres.isEmpty()) contactos.setSelectedIndex(0);
            }
            case "PROPONER" -> invitar(Acuerdo.leer(evento));
            case "ACTIVA" -> {
                Sesion sesion = cliente.sesion(evento.campo(0));
                if (sesion == null) return;
                conversaciones.put(sesion.contacto(),sesion);
                contactos.setSelectedValue(sesion.contacto(),true);
                laboratorio.aviso("Secreto compartido confirmado con " + sesion.contacto() + ".",VERDE);
            }
            case "CERRADA" -> {
                conversaciones.values().removeIf(sesion -> sesion.acuerdo.id().equals(evento.campo(0)));
                laboratorio.aviso(evento.campo(1),AMBAR);
            }
            case "ENTREGA","INTENTO","BLOQUEADO" -> {
                for (var historial : historiales.values()) for (int indice = 0; indice < historial.size(); indice++) {
                    Fila fila = historial.get(indice);
                    if (!fila.mensaje.id().equals(evento.campo(1))) continue;
                    fila.estado = switch(evento.tipo()) {
                        case "INTENTO" -> "Esperando acuse · intento " + evento.campo(2);
                        case "ENTREGA" -> evento.campo(2) + " · " + evento.campo(3) + " ms · " + evento.campo(4) + " envío(s)";
                        default -> evento.campo(2);
                    };
                    historial.set(indice,fila);
                }
            }
            case "NOTA" -> JOptionPane.showMessageDialog(this,evento.campo(1),"Simulador · acceso",JOptionPane.WARNING_MESSAGE);
            case "DUPLICADO" -> laboratorio.aviso("Se omitió una entrega duplicada.",AMBAR);
        }
        actualizar();
    }
    /** Incorpora un mensaje local sin decodificar imágenes en el hilo de interfaz. */
    @Override public void mensaje(Mensaje mensaje) {
        String nombre = mensaje.sesion().contacto();
        var historial = historiales.computeIfAbsent(nombre, clave -> new DefaultListModel<>());
        Fila fila = new Fila(mensaje);
        historial.addElement(fila);
        long tamano = 0;
        for (int indice = 0; indice < historial.size(); indice++) tamano += historial.get(indice).mensaje.trama().datos().length;
        while (historial.size() > 150 || tamano > 24L * 1024 * 1024) tamano -= historial.remove(0).mensaje.trama().datos().length;
        if (mensaje.imagen() && mensaje.valido()) laboratorio.ejecutar("Decodificando imagen…", () -> miniatura(mensaje.claro(),88), imagen -> {
            fila.miniatura = imagen;
            int posicion = historial.indexOf(fila);
            if (posicion >= 0) historial.set(posicion,fila);
        });
        if (nombre.equals(contacto)) {
            mensajes.setSelectedIndex(historial.size()-1);
            mensajes.ensureIndexIsVisible(historial.size()-1);
        } else nuevos.merge(nombre,1,Integer::sum);
        if (!mensaje.valido()) laboratorio.aviso("Alteración detectada · " + mensaje.estado(),ROJO);
        actualizar();
    }
}
