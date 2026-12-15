package cripto.panel;

import cripto.biblioteca.RegistroProceso.Paso;
import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;
import java.util.List;
import static cripto.panel.Estilo.*;

/** Vecinos de la secuencia ejecutada y detalle del nodo que corresponde a la línea activa. */
final class DiagramaProceso extends JPanel {
    private final JLabel anterior = vecino(), siguiente = vecino(), titulo = rotulo("");
    private final JTextArea operacion = new JTextArea();
    private final ValorProceso entrada = new ValorProceso("Entrada",new Color(0x405B91));
    private final ValorProceso salida = new ValorProceso("Salida",VERDE);
    private final JPanel previo = tramo(anterior,false), proximo = tramo(siguiente,true);
    DiagramaProceso() {
        super(new BorderLayout(0,6));
        setBackground(Color.WHITE);
        JPanel centro = plano(new BorderLayout(0,8),SUAVE);
        centro.setBorder(new CompoundBorder(new MatteBorder(0,4,0,0,VERDE),new EmptyBorder(10,12,10,12)));
        titulo.setFont(BASE.deriveFont(Font.BOLD,19f));
        titulo.setForeground(OSCURO);
        JPanel encabezado = plano(new BorderLayout(0,3),SUAVE);
        encabezado.add(titulo,BorderLayout.NORTH);
        operacion.setEditable(false); operacion.setLineWrap(true); operacion.setWrapStyleWord(true);
        operacion.setForeground(TINTA); operacion.setFont(BASE.deriveFont(13f));
        operacion.setOpaque(false);
        encabezado.add(operacion);
        centro.add(encabezado,BorderLayout.NORTH);
        JPanel valores = plano(new GridBagLayout(),SUAVE);
        GridBagConstraints columna = new GridBagConstraints();
        columna.fill=GridBagConstraints.BOTH; columna.weightx=1; columna.weighty=1;
        valores.add(entrada,columna);
        columna.weightx=0;
        JLabel flecha = new JLabel(" → ",JLabel.CENTER);
        flecha.setForeground(VERDE);
        valores.add(flecha,columna);
        columna.weightx=1;
        valores.add(salida,columna);
        centro.add(valores);
        add(previo,BorderLayout.NORTH); add(centro); add(proximo,BorderLayout.SOUTH);
    }
    private static JLabel vecino() {
        JLabel label = nota(""); label.setOpaque(true); label.setBackground(PAPEL);
        label.setBorder(new EmptyBorder(5,12,5,12)); return label;
    }
    private static JPanel tramo(JLabel nodo,boolean debajo) {
        JPanel panel = plano(new BorderLayout(),Color.WHITE);
        JLabel flecha = new JLabel("↓",JLabel.CENTER); flecha.setForeground(VERDE);
        flecha.setFont(BASE.deriveFont(Font.BOLD,18f));
        panel.add(flecha, debajo ? BorderLayout.NORTH : BorderLayout.SOUTH);
        panel.add(nodo); return panel;
    }
    void mostrar(List<Paso> pasos,int indice) {
        Paso p = pasos.get(indice);
        previo.setVisible(indice>0);
        proximo.setVisible(indice+1<pasos.size());
        if (indice>0) anterior.setText("Anterior   ·   " + pasos.get(indice-1).nodo());
        if (indice+1<pasos.size()) siguiente.setText("Siguiente   ·   "+pasos.get(indice+1).nodo());
        titulo.setText(p.nodo()); operacion.setText(p.operacion());
        entrada.mostrar(p,p.entrada()); salida.mostrar(p,p.salida());
        getAccessibleContext().setAccessibleName("Nodo activo · " + p.nodo());
    }
}
