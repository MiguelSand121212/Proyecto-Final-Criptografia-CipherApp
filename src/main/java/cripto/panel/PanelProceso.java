package cripto.panel;

import cripto.biblioteca.*;
import cripto.biblioteca.RegistroProceso.Paso;
import cripto.cifradodescifrado.Algoritmo;
import cripto.flujo.Flujo;
import cripto.modooperacion.Modo;
import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import static cripto.panel.Estilo.*;

/** El índice de lectura gobierna tanto el editor de fuentes como el nodo y los valores. */
final class PanelProceso extends JPanel {
    private final BibliotecaCripto biblioteca;
    private final Map<Seleccion,EjemploProceso> ejemplos = new HashMap<>();
    private final FuenteProceso fuentes = new FuenteProceso();
    private final JComboBox<String> familia = new JComboBox<>(new String[]{"Hill","DES","AES","Flujo","RSA"});
    private final JComboBox<Object> variante = new JComboBox<>();
    private final JComboBox<Modo> modo = new JComboBox<>(Modo.values());
    private final JComboBox<String> sentido = new JComboBox<>(new String[]{"Cifrar","Descifrar"});
    private final JLabel modoEtiqueta = rotulo("Modo"), archivo = rotulo(""), ubicacion = nota(""), posicion = rotulo(""), contexto = nota("");
    private final JList<String> codigo = new JList<>();
    private final DiagramaProceso diagrama = new DiagramaProceso();
    private final JButton anterior = boton("Anterior",false), siguiente = boton("Siguiente",true),
            automatico = boton("Automático",false);
    private final JSlider recorrido = new JSlider();
    private final Timer reloj = new Timer(1500,e -> avanzar());
    private final JButton parametros = boton("Parámetros del ejemplo", false);
    private EjemploProceso ejemploRSA;
    private boolean preparandoRSA;
    private FuenteProceso.Fragmento fragmento;
    private List<Paso> pasos = List.of();
    private int indice;
    private boolean visibleEnMenu, ajustando;
    PanelProceso(BibliotecaCripto biblioteca) {
        super(new BorderLayout(0,9));
        this.biblioteca = biblioteca;
        setBackground(PAPEL);
        setBorder(new EmptyBorder(11,18,9,18));
        JPanel arriba = plano(new BorderLayout(10,3),PAPEL);
        JLabel titulo = new JLabel("Proceso"); titulo.setFont(titulo(28)); titulo.setForeground(OSCURO);
        arriba.add(titulo,BorderLayout.WEST);
        parametros.addActionListener(e -> mostrarParametros());
        arriba.add(fila(nota("Ejemplo   HOLA · UTF-8"),parametros),BorderLayout.EAST);
        JPanel opciones = plano(new FlowLayout(FlowLayout.LEFT,8,2),PAPEL);
        opciones.add(rotulo("Cifrador")); opciones.add(familia); opciones.add(rotulo("Variante")); opciones.add(variante);
        opciones.add(modoEtiqueta); opciones.add(modo); opciones.add(rotulo("Operación")); opciones.add(sentido);
        arriba.add(opciones,BorderLayout.SOUTH); add(arriba,BorderLayout.NORTH);

        JPanel izquierda = tarjeta(new BorderLayout(0,7));
        JPanel encabezado = plano(new BorderLayout(5,0),Color.WHITE);
        encabezado.add(archivo); encabezado.add(ubicacion,BorderLayout.EAST);
        izquierda.add(encabezado,BorderLayout.NORTH);
        codigo.setFont(MONO); codigo.setBackground(OSCURO); codigo.setFixedCellHeight(23);
        codigo.setFocusable(false);
        codigo.getAccessibleContext().setAccessibleName("Código fuente del método");
        codigo.setCellRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(JList<?> lista,Object linea,int i,boolean seleccionado,boolean foco) {
                super.getListCellRendererComponent(lista,linea,i,false,false);
                int numero = fragmento.primera()+i;
                boolean activa = numero >= fragmento.linea() && numero <= fragmento.ultimaActiva();
                setText(String.format("%4d  %s  %s",numero,numero==fragmento.linea() ? "▸" : " ",linea.toString().replaceFirst("^    ","")));
                setFont(MONO); setOpaque(true);
                setBackground(activa ? LIMA : OSCURO);
                setForeground(activa ? OSCURO : new Color(0xE2ECF3));
                return this;
            }
        });
        JScrollPane editor = new JScrollPane(codigo);
        editor.getViewport().setBackground(OSCURO); editor.setBorder(null); izquierda.add(editor);
        JPanel derecha = tarjeta(new BorderLayout(0,7));
        derecha.add(rotulo("Flujo de la operación"),BorderLayout.NORTH); derecha.add(diagrama);
        izquierda.setMinimumSize(new Dimension(250,150)); derecha.setMinimumSize(new Dimension(270,150));
        JSplitPane division = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,izquierda,derecha);
        division.setResizeWeight(.5); division.setBorder(null); division.setDividerSize(8);
        division.setContinuousLayout(true);
        add(division);
        JPanel pie = plano(new BorderLayout(8,0),PAPEL);
        JPanel lectura = plano(new BorderLayout(6,2),PAPEL);
        lectura.add(fila(posicion,contexto),BorderLayout.NORTH);
        recorrido.setOpaque(false); recorrido.getAccessibleContext().setAccessibleName("Posición en el recorrido");
        recorrido.addChangeListener(e -> { if (!ajustando && !pasos.isEmpty()) { pausar(); ir(recorrido.getValue()); } });
        lectura.add(recorrido); pie.add(lectura);
        anterior.addActionListener(e -> { pausar(); ir(indice-1); });
        siguiente.addActionListener(e -> { pausar(); ir(indice+1); });
        automatico.addActionListener(e -> {
            if (reloj.isRunning()) pausar();
            else if (indice+1 < pasos.size()) { automatico.setText("Pausar"); reloj.start(); }
        });
        pie.add(fila(anterior,siguiente,automatico),BorderLayout.EAST); add(pie,BorderLayout.SOUTH);
        familia.addActionListener(e -> variantes());
        variante.addActionListener(e -> configurar());
        modo.addActionListener(e -> configurar()); sentido.addActionListener(e -> configurar());
        familia.getAccessibleContext().setAccessibleName("Cifrador");
        variante.getAccessibleContext().setAccessibleName("Variante");
        modo.getAccessibleContext().setAccessibleName("Modo");
        sentido.getAccessibleContext().setAccessibleName("Operación");
        variantes();
    }
    private void variantes() {
        ajustando=true;
        Object[] opciones = switch (familia.getSelectedIndex()) {
            case 0 -> DimensionHill.opciones();
            case 1 -> new Algoritmo[]{Algoritmo.DES,Algoritmo.TRIPLE_DES};
            case 2 -> new Algoritmo[]{Algoritmo.AES_128,Algoritmo.AES_192,Algoritmo.AES_256};
            case 3 -> Flujo.values();
            default -> new Object[]{"RSA-OAEP + AES-256/CBC"};
        };
        variante.setModel(new DefaultComboBoxModel<>(opciones));
        boolean bloques = familia.getSelectedIndex()<3;
        modo.setVisible(bloques); modoEtiqueta.setVisible(bloques);
        ajustando=false; configurar();
    }
    private Seleccion seleccion() { return DimensionHill.seleccion(variante.getSelectedItem(),(Modo)modo.getSelectedItem()); }
    void activar(boolean activo) {
        pausar(); visibleEnMenu=activo;
        if (activo && pasos.isEmpty()) configurar();
    }
    void pausar() { reloj.stop(); automatico.setText("Automático"); }
    @Override public void removeNotify() { pausar(); super.removeNotify(); }
    private void configurar() {
        if (ajustando || !visibleEnMenu) return;
        pausar();
        if (esRSA() && ejemploRSA == null) {
            prepararRSA();
            return;
        }
        parametros.setEnabled(true);
        EjemploProceso ejemplo = esRSA() ? ejemploRSA : ejemplos.computeIfAbsent(seleccion(),s -> new EjemploProceso(biblioteca,s));
        diagrama.setVisible(true);
        pasos=ejemplo.pasos(sentido.getSelectedIndex()==0);
        ajustando=true; recorrido.setMaximum(pasos.size()-1); ajustando=false;
        ir(0);
    }
    private boolean esRSA() { return "RSA".equals(familia.getSelectedItem()); }

    private void prepararRSA() {
        pasos = List.of();
        archivo.setText("Preparando el ejemplo RSA…");
        ubicacion.setText(""); posicion.setText(""); contexto.setText("");
        codigo.setListData(new String[0]);
        fragmento = null;
        diagrama.setVisible(false);
        anterior.setEnabled(false); siguiente.setEnabled(false); automatico.setEnabled(false);
        parametros.setEnabled(false);
        if (preparandoRSA) return;
        preparandoRSA = true;
        new SwingWorker<EjemploProceso, Void>() {
            protected EjemploProceso doInBackground() throws Exception {
                return new EjemploProceso(biblioteca, cripto.seguridad.Firmas.generarLlaves());
            }
            protected void done() {
                preparandoRSA = false;
                try {
                    ejemploRSA = get();
                    if (esRSA() && visibleEnMenu) configurar();
                } catch (Exception e) { archivo.setText("No se pudo preparar el ejemplo RSA."); }
            }
        }.execute();
    }

    private void avanzar() { ir(indice+1); }
    private void ir(int nuevo) {
        if (nuevo<0 || nuevo>=pasos.size()) return;
        indice=nuevo;
        Paso p = pasos.get(indice);
        var fuente=fuentes.resolver(p);
        boolean mismo = fragmento!=null && fuente.archivo().equals(fragmento.archivo()) && fuente.primera()==fragmento.primera();
        fragmento=fuente;
        if (!mismo) codigo.setListData(fuente.codigo().toArray(String[]::new));
        int fila = fuente.linea()-fuente.primera();
        codigo.ensureIndexIsVisible(fila);
        if (fila > 0) codigo.ensureIndexIsVisible(Math.max(0,fila-2));
        codigo.repaint();
        archivo.setText(fuente.archivo()+"  ·  "+fuente.metodo()+"()");
        ubicacion.setText(fuente.linea() == fuente.ultimaActiva() ? "Línea "+fuente.linea()
                : "Líneas "+fuente.linea()+"–"+fuente.ultimaActiva());
        diagrama.mostrar(pasos,indice);
        posicion.setText("Paso "+(indice+1)+" de "+pasos.size());
        contexto.setText((p.bloque()>0 ? "Bloque "+p.bloque()+"   " : "") + p.etapa() +
                (p.ronda()>=0 ? "   Ronda "+p.ronda() : ""));
        ajustando=true; recorrido.setValue(indice); ajustando=false;
        anterior.setEnabled(indice>0); siguiente.setEnabled(indice+1<pasos.size());
        automatico.setEnabled(siguiente.isEnabled()); if (!siguiente.isEnabled()) pausar();
    }
    private void mostrarParametros() {
        pausar();
        var e = esRSA() ? ejemploRSA : ejemplos.get(seleccion()); var p = e.cifrado.resultado();
        String detalles = "Texto UTF-8   " + EjemploProceso.TEXTO + "\n" + p.metodo() +
                (esRSA() ? "\n\nLlave de sesión envuelta (hex)\n" + RegistroProceso.hex(p.archivo().llaveEnvuelta())
                        : "\n\nClave (hex)\n" + RegistroProceso.hex(e.clave())) +
                (p.iv().length==0 ? "" : "\n\nIV / nonce (hex)\n"+RegistroProceso.hex(p.iv())) +
                (p.seleccion().flujo()==Flujo.CHACHA20 ? "\nContador inicial   1" : "") +
                "\n\nCriptograma (hex)\n"+RegistroProceso.hex(p.criptograma());
        JTextArea area = new JTextArea(detalles,10,38);
        area.setEditable(false); area.setLineWrap(true); area.setWrapStyleWord(true); area.setFont(MONO);
        JOptionPane.showMessageDialog(this,new JScrollPane(area),"Parámetros del ejemplo",JOptionPane.PLAIN_MESSAGE);
    }
}
