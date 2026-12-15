package cripto.panel;

import cripto.biblioteca.BibliotecaCripto;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.nio.file.Path;

public final class Ventana {
    private Ventana() {}

    public static void abrir(BibliotecaCripto biblioteca, Path resultados) {
        JFrame frame = new JFrame("Cifra · Laboratorio de criptografía");
        frame.setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        frame.setContentPane(contenido(biblioteca, resultados));
        Rectangle area = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        frame.setMinimumSize(new Dimension(Math.min(area.width, 800), Math.min(area.height, 580)));
        frame.setSize(Math.min(area.width, 1200), Math.min(area.height, 790));
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
    }

    static JPanel contenido(BibliotecaCripto biblioteca, Path resultados) {
        Estilo.configurar();
        JPanel raiz = Estilo.plano(new BorderLayout(), Estilo.PAPEL);
        JPanel cabecera = Estilo.plano(new BorderLayout(), Estilo.OSCURO);
        cabecera.setBorder(new EmptyBorder(15, 23, 13, 24));
        JPanel marca = Estilo.plano(new FlowLayout(FlowLayout.LEFT, 0, 0), Estilo.OSCURO);
        marca.add(new Simbolo());
        marca.add(Box.createHorizontalStrut(12));
        JLabel nombre = new JLabel("Cifra");
        nombre.setFont(Estilo.titulo(39)); nombre.setForeground(Color.WHITE);
        marca.add(nombre);
        cabecera.add(marca, BorderLayout.WEST);
        JLabel subtitulo = new JLabel("Laboratorio de criptografía");
        subtitulo.setFont(Estilo.BASE.deriveFont(16f)); subtitulo.setForeground(Estilo.LIMA);
        cabecera.add(subtitulo, BorderLayout.EAST);

        CardLayout paginas = new CardLayout();
        JPanel cuerpo = new JPanel(paginas);
        PanelTaller taller = new PanelTaller(biblioteca, resultados);
        cuerpo.add(taller, "Taller de cifrado");
        PanelProceso proceso = new PanelProceso(biblioteca);
        cuerpo.add(proceso,"Proceso");
        cuerpo.add(new PanelComparacion(biblioteca, taller, resultados), "Comparación");
        cuerpo.add(new PanelFirmas(() -> taller.entrada().contenido(), resultados), "Hash y firma");
        cuerpo.add(new PanelLaboratorio(resultados), "Laboratorio");
        JPanel nav = Estilo.plano(new FlowLayout(FlowLayout.LEFT, 5, 5), Estilo.OSCURO);
        nav.setBorder(new EmptyBorder(0, 17, 5, 0));
        ButtonGroup grupo = new ButtonGroup();
        for (String seccion : new String[]{"Taller de cifrado", "Proceso", "Comparación", "Hash y firma", "Laboratorio"}) {
            JToggleButton tab = new JToggleButton(seccion) {
                @Override protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setColor(isSelected() ? Estilo.LIMA : Estilo.OSCURO);
                    if (getModel().isRollover() && !isSelected()) g2.setColor(Estilo.VERDE);
                    g2.fillRoundRect(0, 0, getWidth(), getHeight(), 12, 12);
                    if (isFocusOwner()) {
                        g2.setColor(isSelected() ? Estilo.VERDE : Estilo.LIMA);
                        g2.drawRoundRect(2, 2, getWidth()-5, getHeight()-5, 10, 10);
                    }
                    g2.dispose(); super.paintComponent(g);
                }
            };
            tab.setOpaque(false); tab.setContentAreaFilled(false); tab.setFocusPainted(false);
            tab.setBorder(new EmptyBorder(7, 14, 7, 14)); tab.setFont(Estilo.BASE.deriveFont(Font.BOLD, 13f));
            tab.setForeground(Color.WHITE); tab.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            tab.addItemListener(e -> tab.setForeground(tab.isSelected() ? Estilo.OSCURO : Color.WHITE));
            tab.addActionListener(e -> {
                paginas.show(cuerpo, seccion);
                proceso.activar(seccion.equals("Proceso"));
            });
            grupo.add(tab); nav.add(tab);
            if (grupo.getSelection() == null) tab.setSelected(true);
        }
        JPanel norte = new JPanel(new BorderLayout()); norte.add(cabecera); norte.add(nav, BorderLayout.SOUTH);
        raiz.addComponentListener(new java.awt.event.ComponentAdapter() {
            /** En ventanas en mosaico reserva la altura para el historial y la navegación. */
            @Override public void componentResized(java.awt.event.ComponentEvent evento) {
                cabecera.setVisible(raiz.getHeight() >= 610);
            }
        });
        raiz.add(norte, BorderLayout.NORTH); raiz.add(cuerpo, BorderLayout.CENTER);
        return raiz;
    }

    private static final class Simbolo extends JComponent {
        Simbolo() { setPreferredSize(new Dimension(32, 32)); }
        @Override protected void paintComponent(Graphics g) {
            g.setColor(Estilo.LIMA);
            int[] filas = {0b0111, 0b0100, 0b0101, 0b1110};
            for (int y = 0; y < 4; y++) for (int x = 0; x < 4; x++)
                if ((filas[y] & (8 >> x)) != 0) g.fillRect(x * 8, y * 8, 6, 6);
        }
    }
}
