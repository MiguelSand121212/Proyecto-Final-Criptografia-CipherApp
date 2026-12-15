package cripto.panel;

import cripto.laboratorio.Configuracion;
import javax.swing.*;
import java.awt.*;
import static cripto.panel.Estilo.*;
import static cripto.laboratorio.Configuracion.*;

/** Casos de mesa con datos ficticios. No se envían órdenes ni se cambian los acuerdos. */
final class PracticasPilares extends JPanel {
    private static final String[] CASOS = {"Observación de una imagen","Cambio de un mensaje","Pérdida de una entrega",
            "Cambio de identidad en DH","Disputa sobre la autoría","Lectura por un tercero"};
    private static final String[] PREGUNTAS = {
            "Ana envía una foto. ¿Puede el observador reconocerla directamente en el adjunto?",
            "El registro original dice «Total 10». La copia dice «Total 90» y lleva un hash público actualizado. ¿Hay una prueba que permita rechazar ese cambio?",
            "La primera entrega se pierde y el receptor vuelve a estar disponible para el primer reintento. ¿Se recupera el mensaje automáticamente?",
            "La copia de un valor público DH difiere del original. ¿Se comprueba la identidad de quien publicó ese valor mediante una firma?",
            "El emisor discute la autoría de un mensaje. ¿Puede un tercero verificar una firma del mensaje con la clave pública de la sesión?",
            "Una identidad ficticia ajena a la pareja pide los bytes de un adjunto. ¿La política de participantes deniega la lectura?"};
    private final JComboBox<String> casos = new JComboBox<>(CASOS);
    private final JCheckBox[] pilares = new JCheckBox[6];
    private final JCheckBox hmac = new JCheckBox("Usar HMAC para integridad",true);
    private final JButton restaurar = boton("Copiar acuerdo del chat",false);
    private final JTextArea pregunta = PanelLaboratorio.informe("",2,28), respuesta = PanelLaboratorio.informe("",3,28);
    private final JLabel estado = nota(""), exposicion = rotulo("");
    private Configuracion acuerdo;
    private boolean ajustando;
    PracticasPilares() {
        super(new BorderLayout());
        JPanel hoja = new Hoja();
        hoja.setBackground(Color.WHITE);
        hoja.setBorder(BorderFactory.createEmptyBorder(10,12,10,12));
        GridBagConstraints c = new GridBagConstraints();
        c.gridx=0; c.weightx=1; c.fill=GridBagConstraints.HORIZONTAL; c.anchor=GridBagConstraints.NORTHWEST;
        c.insets=new Insets(3,2,3,2);
        JLabel titulo = new JLabel("Prácticas por pilar"); titulo.setFont(titulo(22));
        hoja.add(titulo,c);
        hoja.add(nota("Cambia las defensas del ejemplo y predice el resultado."),c);
        JPanel opciones = plano(new GridLayout(2,3,4,2),Color.WHITE);
        for (int i=0; i<6; i++) {
            pilares[i]=new JCheckBox(NOMBRES.get(i));
            pilares[i].setOpaque(false);
            pilares[i].addActionListener(e -> actualizar());
            opciones.add(pilares[i]);
        }
        hoja.add(opciones,c);
        hmac.setOpaque(false);
        hmac.addActionListener(e -> actualizar());
        hoja.add(hmac,c);
        JButton ninguno=boton("Sin pilares",false), todos=boton("Todos",false);
        ninguno.addActionListener(e -> cargar(0,hmac.isSelected()));
        todos.addActionListener(e -> cargar(63,hmac.isSelected()));
        restaurar.addActionListener(e -> copiar());
        hoja.add(fila(ninguno,todos,restaurar),c);
        hoja.add(exposicion,c);
        casos.setRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(JList<?> lista,Object valor,int indice,
                    boolean elegido,boolean foco) {
                JLabel linea = (JLabel)super.getListCellRendererComponent(lista,valor,indice,elegido,foco);
                int caso = indice < 0 ? casos.getSelectedIndex() : indice;
                if (caso >= 0) {
                    boolean expuesto = expuesto(caso,mascara());
                    linea.setText(CASOS[caso] + "   ·   " + (expuesto ? "Expuesto" : "Con defensa"));
                    if (!elegido) linea.setForeground(expuesto ? PanelLaboratorio.AMBAR : VERDE);
                }
                return linea;
            }
        });
        casos.addActionListener(e -> actualizar());
        hoja.add(casos,c);
        hoja.add(pregunta,c);
        JButton si=boton("Sí",true), no=boton("No",false);
        si.addActionListener(e -> resolver(true)); no.addActionListener(e -> resolver(false));
        hoja.add(fila(si,no,estado),c);
        hoja.add(respuesta,c);
        c.weighty=1; hoja.add(Box.createGlue(),c);
        JScrollPane scroll = new JScrollPane(hoja);
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        add(scroll);
        restaurar.setEnabled(false);
        cargar(0,true);
    }
    private static final class Hoja extends JPanel implements Scrollable {
        Hoja() { super(new GridBagLayout()); }
        public boolean getScrollableTracksViewportWidth() { return true; }
        public boolean getScrollableTracksViewportHeight() { return false; }
        public Dimension getPreferredScrollableViewportSize() { return getPreferredSize(); }
        public int getScrollableUnitIncrement(Rectangle r,int orientacion,int sentido) { return 16; }
        public int getScrollableBlockIncrement(Rectangle r,int orientacion,int sentido) { return Math.max(16,r.height-16); }
    }
    void acuerdo(Configuracion nueva) {
        if (acuerdo == nueva) return;
        acuerdo = nueva;
        restaurar.setEnabled(acuerdo != null);
        if (acuerdo == null) cargar(0,true); else copiar();
    }
    private void copiar() { if (acuerdo != null) cargar(acuerdo.pilares(),acuerdo.hmac()); }
    private void cargar(int mascara,boolean usarHmac) {
        ajustando=true;
        for (int i=0; i<6; i++) pilares[i].setSelected((mascara & (1<<i)) != 0);
        hmac.setSelected(usarHmac);
        ajustando=false;
        actualizar();
    }
    private void actualizar() {
        if (ajustando) return;
        int mascara = mascara(), cantidad = 0;
        for (int i=0; i<CASOS.length; i++) if (expuesto(i,mascara)) cantidad++;
        exposicion.setText("Casos expuestos en este ejemplo   " + cantidad + " / " + CASOS.length);
        exposicion.setForeground(cantidad == 0 ? VERDE : PanelLaboratorio.AMBAR);
        casos.repaint();
        hmac.setEnabled(pilares[1].isSelected());
        pregunta.setText(PREGUNTAS[casos.getSelectedIndex()]); pregunta.setCaretPosition(0);
        respuesta.setText(""); estado.setForeground(GRIS); estado.setText("Elige tu respuesta");
    }
    record Resultado(boolean si,String detalle) {}
    static Resultado resultado(int caso,int mascara,boolean hmac) {
        boolean cifrado=(mascara & CONFIDENCIALIDAD)!=0;
        boolean mac=(mascara & INTEGRIDAD)!=0 && hmac, firma=(mascara & AUTORIA)!=0;
        return switch (caso) {
            case 0 -> new Resultado(!cifrado,cifrado ? "El panel representa los bytes cifrados como colores. Los extremos conservan la clave para abrir la foto."
                    : "El archivo circula en claro en la capa de aplicación. El visor autorizado puede abrir la foto.");
            case 1 -> new Resultado(mac || firma,mac && firma ? "El HMAC y la firma cubren el contenido. Ambos permiten detectar que la copia cambió."
                    : mac ? "El HMAC utiliza una clave compartida. El receptor detecta la diferencia al verificar la etiqueta."
                    : firma ? "La firma también cubre el contenido y permite detectar la diferencia."
                    : "La copia carece de una prueba de integridad con clave. Un hash público actualizado coincide con la copia.");
            case 2 -> new Resultado((mascara & DISPONIBILIDAD)!=0,(mascara & DISPONIBILIDAD)!=0
                    ? "El emisor conserva el envío pendiente. El receptor confirma el mismo identificador tras el reintento."
                    : "El emisor carece de reintentos automáticos para este acuerdo. El destinatario sigue sin el mensaje.");
            case 3 -> new Resultado((mascara & AUTENTICACION)!=0,(mascara & AUTENTICACION)!=0
                    ? "La firma de los parámetros DH originales deja de verificar para el valor cambiado."
                    : "El intercambio DH de este ejemplo carece de firmas de identidad. Una confirmación de clave comprueba el secreto compartido.");
            case 4 -> new Resultado(firma,firma ? "La clave pública permite comprobar la firma sobre el contenido y el contexto. La atribución depende de cómo se identificó al titular."
                    : "El paquete carece de firma por mensaje. Incluso con HMAC, los dos extremos conocen la clave compartida.");
            case 5 -> new Resultado((mascara & ACCESO)!=0,(mascara & ACCESO)!=0
                    ? "La identidad solicitante queda fuera de la lista de participantes permitidos."
                    : "La política del simulador permite la lectura de los bytes." + (cifrado ? " El tercero recibe bytes cifrados." : " El tercero recibe el archivo en claro."));
            default -> throw new IllegalArgumentException("Caso desconocido.");
        };
    }
    private boolean expuesto(int caso,int mascara) {
        boolean si = resultado(caso,mascara,hmac.isSelected()).si();
        return caso == 0 ? si : !si;
    }
    private int mascara() {
        int mascara=0;
        for (int i=0; i<6; i++) if (pilares[i].isSelected()) mascara |= 1<<i;
        return mascara;
    }
    private void resolver(boolean prediccion) {
        Resultado resultado=resultado(casos.getSelectedIndex(),mascara(),hmac.isSelected());
        estado.setText(prediccion == resultado.si() ? "Predicción correcta" : "Revisa la explicación");
        estado.setForeground(prediccion == resultado.si() ? VERDE : PanelLaboratorio.AMBAR);
        respuesta.setText("Resultado del ejemplo · " + (resultado.si() ? "Sí. " : "No. ") + resultado.detalle());
        respuesta.setCaretPosition(0);
    }
}
