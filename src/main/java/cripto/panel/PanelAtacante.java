package cripto.panel;

import cripto.laboratorio.*;
import javax.swing.*;
import java.awt.*;
import java.util.*;
import static cripto.panel.Estilo.*;
import static cripto.panel.PanelLaboratorio.*;

/** Observador del laboratorio. Únicamente enumera las salas que el servidor anuncia con permiso. */
final class PanelAtacante extends JPanel implements Cliente.Escucha {
    private final PanelLaboratorio laboratorio;
    private final Cliente cliente;
    private final Map<String,Chat> autorizados = new LinkedHashMap<>();
    private final DefaultListModel<Chat> modelo = new DefaultListModel<>();
    private final JList<Chat> chats = new JList<>(modelo);
    private final JComboBox<Experimento> acciones = new JComboBox<>(Experimento.values());
    private final JSpinner segundos = new JSpinner(new SpinnerNumberModel(3,1,10,1));
    private final JLabel tiempo = nota("Segundos"), encabezado = rotulo("Conversaciones autorizadas");
    private final JButton ejecutar = boton("Ejecutar",true);
    private final JTextArea original = informe("",6,25), recibido = informe("",6,25),
            diagnostico = informe("",10,40), parametros = informe("",10,40),
            explicacion = informe("",2,50), resultados = informe("",5,50);
    private final VistaAdjunto adjuntos = new VistaAdjunto();
    private final PracticasPilares practicas = new PracticasPilares();
    private final JTabbedPane vistas = new JTabbedPane();

    /** Guarda un historial textual acotado y la última trama para comprobar firmas de forma independiente. */
    private static final class Chat {
        final Acuerdo acuerdo;
        final String publicaB,rsaB;
        String estado,antes = "",despues = "";
        final ArrayDeque<String> eventos = new ArrayDeque<>();
        final VistaAdjunto.Par imagen = new VistaAdjunto.Par();
        Trama ultimo;
        /** Recupera el acuerdo y los dos valores DH públicos del anuncio autorizado. */
        Chat(Trama anuncio) {
            acuerdo = Acuerdo.leer(anuncio);
            publicaB = anuncio.campo(9); rsaB = anuncio.campo(10); estado = anuncio.campo(11);
        }
        /** Representa la sala con los nombres de participantes reales. */
        @Override public String toString() { return acuerdo.origen() + " – " + acuerdo.destino(); }
        /** Conserva evidencia de los últimos 80 eventos para esta pareja. */
        void registrar(String evento) {
            eventos.addFirst(java.time.LocalTime.now().withNano(0) + "   " + evento);
            while (eventos.size() > 80) eventos.removeLast();
        }
    }
    /** Separa la selección de chats, el contenido observable, la práctica y la bitácora. */
    PanelAtacante(PanelLaboratorio laboratorio,Cliente cliente) {
        super(new BorderLayout(12,0));
        this.laboratorio = laboratorio;
        this.cliente = cliente;
        JPanel lateral = tarjeta(new BorderLayout(0,10));
        lateral.setPreferredSize(new Dimension(204,360));
        JLabel titulo = new JLabel("Chats"); titulo.setFont(titulo(24)); lateral.add(titulo,BorderLayout.NORTH);
        chats.setFixedCellHeight(38); chats.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        chats.setSelectionBackground(SUAVE); chats.setSelectionForeground(VERDE);
        chats.addListSelectionListener(evento -> mostrar());
        lateral.add(new JScrollPane(chats));
        JButton salir = boton("Cerrar sesión",false);
        salir.addActionListener(evento -> laboratorio.desconectar());
        lateral.add(salir,BorderLayout.SOUTH);
        add(lateral,BorderLayout.WEST);

        JPanel cuerpo = tarjeta(new BorderLayout(0,6));
        JPanel cabecera = plano(new BorderLayout(),Color.WHITE);
        JLabel tituloPanel = new JLabel("Panel del atacante"); tituloPanel.setFont(titulo(24));
        cabecera.add(tituloPanel,BorderLayout.WEST); cabecera.add(encabezado,BorderLayout.EAST);
        cuerpo.add(cabecera,BorderLayout.NORTH);
        JPanel par = plano(new GridLayout(1,2,6,0),PAPEL);
        par.add(columna("Envío original",original)); par.add(columna("Tras el intermediario",recibido));
        JPanel transito = plano(new BorderLayout(0,6),Color.WHITE);
        transito.add(par);
        vistas.addTab("Tránsito",transito);
        vistas.addTab("Imágenes",adjuntos);
        vistas.addTab("Prácticas",practicas);
        vistas.addTab("Diagnóstico",new JScrollPane(diagnostico));
        vistas.addTab("Acuerdo y DH",new JScrollPane(parametros));
        cuerpo.add(vistas);
        JPanel inferior = plano(new BorderLayout(0,4),Color.WHITE);
        acciones.addActionListener(evento -> describir());
        ejecutar.addActionListener(evento -> ejecutar());
        JPanel controles = plano(new BorderLayout(4,0),Color.WHITE);
        controles.add(acciones);
        controles.add(fila(tiempo,segundos,ejecutar),BorderLayout.EAST);
        inferior.add(controles,BorderLayout.NORTH);
        inferior.add(explicacion);
        inferior.add(columna("Resultados y evidencia",resultados),BorderLayout.SOUTH);
        transito.add(inferior,BorderLayout.SOUTH);
        add(cuerpo);
        describir(); mostrar();
    }
    /** Permite copiar evidencia sin interpretar datos como HTML. */
    private JPanel columna(String titulo,JTextArea contenido) {
        JPanel panel = plano(new BorderLayout(0,4),Color.WHITE);
        panel.add(rotulo(titulo),BorderLayout.NORTH); panel.add(new JScrollPane(contenido));
        return panel;
    }
    /** Sólo ofrece segundos cuando la acción necesita un intervalo de tiempo. */
    private void describir() {
        Experimento accion = (Experimento)acciones.getSelectedItem();
        boolean duracion = accion == Experimento.INTERRUMPIR || accion == Experimento.RETRASAR;
        segundos.setVisible(duracion); tiempo.setVisible(duracion);
        explicacion.setText(accion.descripcion);
    }
    /** Distingue la observación pasiva, las demostraciones sintéticas y los experimentos sobre el siguiente envío. */
    private void ejecutar() {
        Chat chat = chats.getSelectedValue();
        if (chat == null) return;
        Experimento accion = (Experimento)acciones.getSelectedItem();
        int intervalo = (int)segundos.getValue();
        Trama evidencia = chat.ultimo;
        if (accion == Experimento.COMPARAR) {
            chat.registrar("Comparación con el paisaje público. ECB permite identificar zonas repetidas.");
            mostrar();
            ComparadorLaboratorio.abrir(laboratorio,null);
            return;
        }
        laboratorio.ejecutar("Ejecutando simulación…", () -> switch (accion) {
            case OBSERVAR -> Analisis.observar(chat.acuerdo,evidencia);
            case EVIDENCIA -> Analisis.autoria(chat.acuerdo,chat.rsaB,evidencia);
            case SUSTITUIR_DH -> Analisis.sustituir(chat.acuerdo);
            default -> { cliente.experimentar(chat.acuerdo.id(),accion,intervalo); yield ""; }
        }, resultado -> {
            if (!resultado.isEmpty()) chat.registrar(resultado);
            mostrar();
        });
    }
    /** Actualiza la vista usando exclusivamente el registro seleccionado, sin mezclar pruebas. */
    private void mostrar() {
        Chat chat = chats.getSelectedValue();
        ejecutar.setEnabled(chat != null && cliente.conectado());
        encabezado.setText(chat == null ? "Esperando autorización" : chat + " · " + chat.estado);
        original.setText(chat == null ? "Ambos usuarios deben aceptar la observación de un chat." : chat.antes);
        recibido.setText(chat == null ? "" : chat.despues);
        diagnostico.setText(chat == null ? "" : Experimento.diagnostico(chat.acuerdo.opciones()));
        diagnostico.setForeground(TINTA);
        practicas.acuerdo(chat == null ? null : chat.acuerdo.opciones());
        mostrarImagen();
        parametros.setText(chat == null ? "" : chat.acuerdo.descripcion() + "\n\np = " + chat.acuerdo.primo() +
                "\nA = " + chat.acuerdo.publicaA() + "\nB = " + chat.publicaB);
        resultados.setText(chat == null ? "" : String.join("\n\n",chat.eventos));
        String ultimo = chat == null || chat.eventos.isEmpty() ? "" : chat.eventos.getFirst();
        resultados.setForeground(ultimo.contains("Vulnerabilidad") ? ROJO :
                ultimo.contains("detectada") || ultimo.contains("bloqueada") ? VERDE : TINTA);
        for (JTextArea area : new JTextArea[]{original,recibido,diagnostico,parametros,resultados}) area.setCaretPosition(0);
    }
    private void mostrarImagen() {
        Chat chat = chats.getSelectedValue();
        adjuntos.mostrar(chat == null ? null : chat.imagen,chat != null && chat.acuerdo.opciones().usa(Configuracion.CONFIDENCIALIDAD));
    }
    /** Recibe anuncios, muestras controladas y el estado que realmente calculó el destinatario. */
    @Override public void evento(Trama trama) {
        String id = trama.campo(0);
        Chat chat = autorizados.get(id);
        if (trama.tipo().equals("SALA")) {
            if (chat == null) {
                chat = new Chat(trama); autorizados.put(id,chat); modelo.addElement(chat);
                if (chats.isSelectionEmpty()) chats.setSelectedIndex(0);
            } else chat.estado = trama.campo(11);
        } else if (chat != null) {
            if (trama.tipo().equals("ORIGINAL") || trama.tipo().equals("OBSERVADO"))
                chat.imagen.actualizar(trama,chat.acuerdo.opciones().usa(Configuracion.CONFIDENCIALIDAD),this::mostrarImagen);
            switch (trama.tipo()) {
                case "CERRADA" -> { chat.imagen.cerrar(); autorizados.remove(id); modelo.removeElement(chat); }
                case "ORIGINAL" -> {
                    chat.antes = Analisis.observar(chat.acuerdo,trama);
                    chat.despues = "En espera de entrega…";
                    chat.registrar("Interceptado · " + chat.antes);
                }
                case "OBSERVADO" -> {
                    chat.ultimo = trama; chat.despues = Analisis.observar(chat.acuerdo,trama);
                    if (!chat.antes.equals(chat.despues)) chat.registrar("Trama tras el cambio · " + chat.despues);
                }
                case "EVENTO" -> {
                    String evento = trama.campo(1);
                    chat.registrar(evento);
                    if ((evento.startsWith("Pérdida simulada") || evento.startsWith("Interrupción activa"))
                            && !chat.imagen.id.isEmpty() && evento.contains(chat.imagen.id) && chat.imagen.recibido == null)
                        chat.imagen.estadoEntrega = "Entrega descartada";
                }
            }
        }
        mostrar();
    }
    /** El rol observador sólo procesa tramas autorizadas, nunca recibe resultados privados del cliente. */
    @Override public void mensaje(Mensaje mensaje) { throw new IllegalStateException("Canal de observación inválido."); }
}
