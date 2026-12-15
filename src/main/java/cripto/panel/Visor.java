package cripto.panel;

import cripto.biblioteca.Entrada;
import cripto.biblioteca.Formato;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

final class Visor extends JPanel {
    private final CardLayout layout = new CardLayout();
    private final Lienzo lienzo = new Lienzo();
    private final JTextArea texto = new JTextArea();
    private final JLabel vacio = Estilo.nota("");

    Visor() {
        setLayout(layout);
        texto.setEditable(false);
        texto.setLineWrap(true);
        texto.setWrapStyleWord(true);
        texto.setFont(Estilo.MONO);
        texto.setBackground(Estilo.PAPEL);
        texto.setBorder(new EmptyBorder(9, 9, 9, 9));
        JScrollPane scroll = new JScrollPane(texto);
        scroll.setBorder(null);
        add(lienzo, "imagen");
        add(scroll, "texto");
        vacio.setHorizontalAlignment(SwingConstants.CENTER);
        vacio.setOpaque(true);
        vacio.setBackground(Estilo.SUAVE);
        add(vacio, "vacio");
        setPreferredSize(new Dimension(204, 167));
        setMinimumSize(new Dimension(80, 90));
        vaciar("Sin resultado");
    }
    void imagen(BufferedImage img) { imagen(img,false); }
    void imagen(BufferedImage img,boolean mostrarPixeles) {
        lienzo.imagen = img; lienzo.mostrarPixeles = mostrarPixeles;
        layout.show(this, "imagen"); lienzo.repaint();
    }
    void vaciar(String s) { lienzo.imagen = null; texto.setText(""); vacio.setText(s); layout.show(this, "vacio"); }
    void mostrarTexto(String s) { texto.setText(s); texto.setCaretPosition(0); layout.show(this, "texto"); }
    static String vistaTexto(byte[] datos, boolean cifrado) {
        int n = Math.min(3072, datos.length);
        String fragmento = cifrado ? Base64.getEncoder().encodeToString(Arrays.copyOf(datos, n))
                : new String(datos, 0, n, StandardCharsets.UTF_8);
        return fragmento + (n < datos.length ? "\n… (vista parcial)" : "");
    }
    void mostrar(Formato f, byte[] datos, boolean cifrado) {
        if (f.esImagen()) imagen(Entrada.vista(f, datos, cifrado, 900));
        else mostrarTexto(vistaTexto(datos, cifrado));
    }
    private static final class Lienzo extends JPanel {
        BufferedImage imagen;
        boolean mostrarPixeles;
        Lienzo() { setBackground(Estilo.PAPEL); }
        @Override protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            if (imagen == null) return;
            double escala = Math.min((double)getWidth() / imagen.getWidth(), (double)getHeight() / imagen.getHeight());
            int w = Math.max(1, (int)(imagen.getWidth() * escala)), h = Math.max(1, (int)(imagen.getHeight() * escala));
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION, mostrarPixeles ? RenderingHints.VALUE_INTERPOLATION_NEAREST_NEIGHBOR : RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            g2.drawImage(imagen, (getWidth()-w)/2, (getHeight()-h)/2, w, h, null);
            g2.dispose();
        }
    }
}
