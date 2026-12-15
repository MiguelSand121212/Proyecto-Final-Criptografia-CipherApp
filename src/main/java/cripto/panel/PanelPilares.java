package cripto.panel;

import cripto.biblioteca.Seleccion;
import cripto.cifradodescifrado.Algoritmo;
import cripto.flujo.Flujo;
import cripto.laboratorio.*;
import cripto.modooperacion.Modo;
import cripto.seguridad.*;
import javax.swing.*;
import java.awt.*;
import java.util.function.Consumer;
import static cripto.laboratorio.Configuracion.*;
import static cripto.panel.Estilo.*;

/** Formulario de acuerdo bilateral. Los campos locales privados no forman parte de la propuesta. */
final class PanelPilares extends JPanel {
    record Propuesta(Configuracion opciones, String primo, String generador, String exponente, String aporte) {}
    private final JCheckBox[] pilares = new JCheckBox[6];
    private final JPanel[] opciones = new JPanel[6];
    private final JComboBox<String> familia = new JComboBox<>(new String[]{"AES","DES","Hill","Flujo"});
    private final JComboBox<Object> variante = new JComboBox<>();
    private final JComboBox<Modo> modo = new JComboBox<>(Modo.values());
    private final JComboBox<Integridad> hash = new JComboBox<>(Integridad.values());
    private final JComboBox<String> mecanismo = new JComboBox<>(new String[]{"HMAC autenticado","Hash simple"});
    private final JComboBox<Firmas.Esquema> firma = new JComboBox<>(Firmas.Esquema.values());
    private final JCheckBox lectura = new JCheckBox("Lectura",true), escritura = new JCheckBox("Escritura",true),
            observar = new JCheckBox("Autorizar al panel del atacante a observar y alterar este chat"),
            manual = new JCheckBox("Aporte local adicional");
    private final JTextField primo = new JTextField(9), generador = new JTextField(4),
            contador = new JTextField("1", 8);
    private final JPasswordField exponente = new JPasswordField(8), aporte = new JPasswordField(19);
    private final JSpinner reintentos = new JSpinner(new SpinnerNumberModel(3, 1, 10, 1)),
            intervalo = new JSpinner(new SpinnerNumberModel(2, 1, 30, 1));
    private final JLabel parametros = nota(""), advertencia = nota(""), etiquetaContador = rotulo("Contador");
    private final JPanel camposCifrado = plano(new GridLayout(0,1,0,2), Color.WHITE);

    /** Despliega exclusivamente los mecanismos disponibles para los pilares elegidos. */
    PanelPilares(Configuracion anterior) {
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        JButton todos = boton("Seleccionar todos", false), ninguno = boton("Desmarcar todos", false),
                restablecer = boton("Restablecer configuración", false);
        todos.addActionListener(evento -> seleccionar(63));
        ninguno.addActionListener(evento -> seleccionar(0));
        restablecer.addActionListener(evento -> cargar(anterior));
        add(fila(todos, ninguno, restablecer));
        camposCifrado.add(fila(familia, variante, modo, etiquetaContador, contador));
        camposCifrado.add(fila(parametros));
        camposCifrado.add(fila(manual, aporte));
        camposCifrado.add(fila(advertencia));
        advertencia.setForeground(PanelLaboratorio.AMBAR);
        opciones[0] = camposCifrado;
        opciones[1] = fila(mecanismo, hash, nota("Un hash simple se puede recalcular."));
        opciones[2] = fila(rotulo("Acuse y cola"), reintentos, nota("reintentos cada"), intervalo, nota("s · deduplicación y reconexión"));
        opciones[3] = fila(rotulo("RSA / SHA-256"), nota("Firma de ambos valores DH y verificación del emisor."));
        opciones[4] = fila(rotulo("Firma RSA"), firma, nota("Protege el contexto y el contenido de cada envío."));
        opciones[5] = fila(rotulo("Permisos del invitado"), lectura, escritura);
        for (int indice = 0; indice < 6; indice++) {
            int posicion = indice;
            JCheckBox casilla = new JCheckBox(NOMBRES.get(indice));
            casilla.setFont(BASE.deriveFont(Font.BOLD));
            casilla.setForeground(VERDE);
            casilla.setOpaque(false);
            pilares[indice] = casilla;
            JPanel grupo = plano(new BorderLayout(), Color.WHITE);
            grupo.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, LINEA));
            grupo.add(casilla, BorderLayout.NORTH);
            grupo.add(opciones[indice]);
            casilla.addItemListener(evento -> opciones[posicion].setVisible(casilla.isSelected()));
            add(grupo);
        }
        add(fila(rotulo("Diffie-Hellman"), nota("Vacío = MODP 2048, g = 2 y exponente aleatorio.")));
        add(fila(rotulo("Primo p"), primo, rotulo("Generador g"), generador, rotulo("Mi exponente"), exponente));
        add(fila(nota("DH por sí solo no autentica. Los parámetros pequeños son sólo de demostración.")));
        observar.setForeground(PanelLaboratorio.AMBAR);
        add(fila(observar));
        familia.addActionListener(evento -> variantes());
        variante.addActionListener(evento -> actualizar());
        modo.addActionListener(evento -> actualizar());
        manual.addItemListener(evento -> actualizar());
        cargar(anterior);
    }
    /** Carga los valores previos o inicia una práctica sin pilares y con consentimiento desactivado. */
    private void cargar(Configuracion previo) {
        Configuracion valor = previo == null ? new Configuracion(0, Seleccion.bloques(Algoritmo.AES_128, Modo.CBC),
                Integridad.SHA_256, true, Firmas.Esquema.SHA256, 3, 2, true, true, false, 1, false) : previo;
        Seleccion elegida = valor.cifrador();
        familia.setSelectedIndex(elegida.esFlujo() ? 3 : switch (elegida.algoritmo()) {
            case HILL -> 2; case DES, TRIPLE_DES -> 1; default -> 0;
        });
        variantes();
        variante.setSelectedItem(DimensionHill.variante(elegida));
        modo.setSelectedItem(elegida.esFlujo() ? Modo.CBC : elegida.modo());
        manual.setSelected(valor.aporteManual());
        aporte.setText("");
        primo.setText(""); generador.setText(""); exponente.setText("");
        contador.setText(Long.toString(valor.contador()));
        mecanismo.setSelectedIndex(valor.hmac() ? 0 : 1);
        hash.setSelectedItem(valor.hash());
        firma.setSelectedItem(valor.firma());
        reintentos.setValue(valor.reintentos()); intervalo.setValue(valor.espera());
        lectura.setSelected(valor.lectura()); escritura.setSelected(valor.escritura());
        observar.setSelected(valor.experimento());
        seleccionar(valor.pilares());
        actualizar();
    }
    /** Selecciona cualquier subconjunto y sincroniza la visibilidad de los controles. */
    private void seleccionar(int mascara) {
        for (int indice = 0; indice < pilares.length; indice++) {
            pilares[indice].setSelected((mascara & (1 << indice)) != 0);
            opciones[indice].setVisible(pilares[indice].isSelected());
        }
        revalidate();
    }
    /** Filtra los tamaños de clave y de matriz por la familia correspondiente. */
    private void variantes() {
        variante.removeAllItems();
        Object[] lista = switch (familia.getSelectedIndex()) {
            case 0 -> new Algoritmo[]{Algoritmo.AES_128, Algoritmo.AES_192, Algoritmo.AES_256};
            case 1 -> new Algoritmo[]{Algoritmo.DES, Algoritmo.TRIPLE_DES};
            case 2 -> DimensionHill.opciones();
            default -> Flujo.values();
        };
        for (Object opcion : lista) variante.addItem(opcion);
    }
    /** Recupera la misma selección que entiende la biblioteca del taller. */
    private Seleccion seleccion() {
        Object algoritmo = variante.getSelectedItem();
        return DimensionHill.seleccion(algoritmo,(Modo)modo.getSelectedItem());
    }
    /** Explica los tamaños fijos y distingue los datos opcionales de los derivados con HKDF. */
    private void actualizar() {
        if (variante.getSelectedItem() == null) return;
        Seleccion elegida = seleccion();
        modo.setVisible(!elegida.esFlujo());
        boolean chacha = elegida.flujo() == Flujo.CHACHA20;
        contador.setVisible(chacha); etiquetaContador.setVisible(chacha);
        aporte.setVisible(manual.isSelected());
        manual.setText(elegida.algoritmo() == Algoritmo.HILL ? "Matriz manual · " + elegida.bytesClave()*2 + " hex por filas" :
                "Aporte compartido · " + elegida.bytesClave() * 2 + " hex");
        parametros.setText("Clave DH/HKDF · " + elegida.bytesClave() + " B" + (elegida.esFlujo() ? "" : "   /   Bloque · " +
                elegida.bloque() + " B") + (elegida.bytesIv() == 0 ? "" : "   /   IV o nonce por envío · " + elegida.bytesIv() + " B"));
        advertencia.setText(Configuracion.limitacion(elegida));
        revalidate();
    }
    /** Toma una instantánea de los parámetros públicos y de los valores que permanecerán en este cliente. */
    private Propuesta propuesta() {
        int mascara = 0;
        for (int indice = 0; indice < pilares.length; indice++) if (pilares[indice].isSelected()) mascara |= 1 << indice;
        boolean cifrar = pilares[0].isSelected();
        long inicio = cifrar && seleccion().flujo() == Flujo.CHACHA20 ? Long.parseLong(contador.getText().strip()) : 1;
        Configuracion config = new Configuracion(mascara, seleccion(), (Integridad)hash.getSelectedItem(),
                mecanismo.getSelectedIndex() == 0, (Firmas.Esquema)firma.getSelectedItem(), (int)reintentos.getValue(),
                (int)intervalo.getValue(), lectura.isSelected(), escritura.isSelected(), observar.isSelected(), inicio, cifrar && manual.isSelected());
        return new Propuesta(config, primo.getText().strip(), generador.getText().strip(),
                new String(exponente.getPassword()).strip(), new String(aporte.getPassword()));
    }
    /** El botón de inicio envía una oferta. El receptor aún debe aceptarla explícitamente. */
    void abrir(Component origen, String contacto, Consumer<Propuesta> enviar) {
        JDialog dialogo = new JDialog(SwingUtilities.getWindowAncestor(origen), "Configurar conversación con " + contacto,
                Dialog.ModalityType.APPLICATION_MODAL);
        dialogo.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        JScrollPane desplazamiento = new JScrollPane(this);
        desplazamiento.getVerticalScrollBar().setUnitIncrement(16);
        dialogo.add(desplazamiento);
        JButton iniciar = boton("Iniciar comunicación", true);
        iniciar.addActionListener(evento -> {
            try { enviar.accept(propuesta()); dialogo.dispose(); }
            catch (IllegalArgumentException error) { JOptionPane.showMessageDialog(dialogo, "Revisa los parámetros. " + error.getMessage()); }
        });
        dialogo.add(fila(iniciar), BorderLayout.SOUTH);
        Rectangle area = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        dialogo.setSize(Math.min(720, area.width), Math.min(770, area.height));
        dialogo.setLocationRelativeTo(origen);
        dialogo.setVisible(true);
    }
}
