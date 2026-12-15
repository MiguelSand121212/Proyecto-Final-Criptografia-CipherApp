package cripto.panel;

import cripto.biblioteca.RegistroProceso.Paso;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import static cripto.panel.Estilo.*;

/** Presentación de la instantánea. La matriz AES conserva la disposición por columnas del motor. */
final class ValorProceso extends JPanel {
    private final CardLayout tarjetas = new CardLayout();
    private final JPanel vistas = new JPanel(tarjetas);
    private final JTextArea lectura = new JTextArea();
    private final JPanel operandos = plano(new FlowLayout(FlowLayout.LEFT,6,2),Color.WHITE);
    ValorProceso(String nombre,Color acento) {
        super(new BorderLayout(0,2));
        setPreferredSize(new Dimension(160,120)); setMinimumSize(new Dimension(55,48));
        setBackground(Color.WHITE); setBorder(new EmptyBorder(5,8,4,6));
        JLabel etiqueta = rotulo(nombre); etiqueta.setForeground(acento); add(etiqueta,BorderLayout.NORTH);
        lectura.setEditable(false); lectura.setLineWrap(true); lectura.setWrapStyleWord(true);
        lectura.setFont(MONO); lectura.setForeground(TINTA);
        lectura.getAccessibleContext().setAccessibleName(nombre);
        JScrollPane valores = new JScrollPane(lectura), celdas = new JScrollPane(operandos);
        valores.setBorder(null); celdas.setBorder(null);
        vistas.add(valores,"texto"); vistas.add(celdas,"bytes"); add(vistas);
    }
    void mostrar(Paso paso,String valor) {
        lectura.setText(valor); lectura.setCaretPosition(0);
        operandos.removeAll();
        String[] partes = valor.split(" [⊕×] ",-1);
        boolean aes = paso.clase().endsWith(".MotorAES");
        for (int i=0; i<partes.length; i++) {
            String datos=partes[i];
            if (paso.clase().endsWith(".DES") && datos.matches("[0-9a-f]{8}|[0-9a-f]{16}"))
                datos = datos.replaceAll("(..)(?!$)","$1 ");
            if (!datos.matches("[0-9a-f]{2}( [0-9a-f]{2})*") || datos.length()>192) {
                tarjetas.show(vistas,"texto"); return;
            }
            String[] bytes=datos.split(" ");
            boolean estado = aes && bytes.length==16 && !paso.metodo().equals("<init>") && !paso.metodo().equals("expandir");
            int columnas=estado ? 4 : Math.min(8,bytes.length);
            if (paso.clase().endsWith(".Hill") && paso.metodo().equals("invertir")) columnas=(int)Math.sqrt(bytes.length);
            if (i>0) operandos.add(rotulo(valor.contains(" ⊕ ") ? "⊕" : "×"));
            JPanel matriz = plano(new GridLayout(0,columnas,2,2),Color.WHITE);
            for (int j=0; j<bytes.length; j++) {
                int pos=estado ? (j%4)*4+j/4 : j;
                JLabel byteHex = new JLabel(bytes[pos],JLabel.CENTER);
                byteHex.setFont(MONO.deriveFont(Font.BOLD)); byteHex.setOpaque(true);
                byteHex.setBackground(SUAVE); byteHex.setForeground(OSCURO);
                byteHex.setBorder(new EmptyBorder(1,5,1,5));
                byteHex.setToolTipText("Byte "+pos+" · "+Integer.parseInt(bytes[pos],16)+" decimal");
                matriz.add(byteHex);
            }
            operandos.add(matriz);
        }
        tarjetas.show(vistas,"bytes");
        operandos.revalidate(); operandos.repaint();
    }
}
