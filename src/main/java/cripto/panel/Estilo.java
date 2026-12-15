package cripto.panel;

import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;

final class Estilo {
    static final Color PAPEL = new Color(0xF1F5FA), TINTA = new Color(0x182A43),
            VERDE = new Color(0x116B70), OSCURO = new Color(0x182C4D), LINEA = new Color(0xC9D7E4),
            SUAVE = new Color(0xDFF2F0), GRIS = new Color(0x475E72), LIMA = new Color(0xA6F1DB);
    static final Font BASE = new Font("Segoe UI", Font.PLAIN, 14), MONO = new Font(Font.MONOSPACED, Font.PLAIN, 13);
    static Font titulo(int size) { return new Font("Georgia", Font.PLAIN, size); }
    static JLabel rotulo(String s) {
        JLabel l = new JLabel(s);
        l.setFont(BASE.deriveFont(Font.BOLD, 13f));
        l.setForeground(TINTA);
        return l;
    }
    static JLabel nota(String s) {
        JLabel l = new JLabel(s);
        l.setFont(BASE.deriveFont(12f));
        l.setForeground(GRIS);
        return l;
    }
    static JPanel plano(LayoutManager layout, Color color) {
        JPanel p = new JPanel(layout);
        p.setBackground(color);
        return p;
    }
    static JPanel tarjeta(LayoutManager layout) {
        JPanel p = plano(layout, Color.WHITE);
        p.setBorder(new CompoundBorder(new LineBorder(LINEA, 1, true), new EmptyBorder(14, 16, 14, 16)));
        return p;
    }
    static JButton boton(String s, boolean principal) {
        JButton b = new JButton(s) {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Color base = principal ? VERDE : Color.WHITE;
                if (getModel().isRollover() && isEnabled()) base = principal ? OSCURO : SUAVE;
                if (!isEnabled()) base = PAPEL;
                g2.setColor(base);
                g2.fillRoundRect(0, 0, getWidth()-1, getHeight()-1, 10, 10);
                g2.setColor(isFocusOwner() ? TINTA : principal ? base : LINEA);
                g2.drawRoundRect(0, 0, getWidth()-1, getHeight()-1, 10, 10);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        b.setOpaque(false);
        b.setContentAreaFilled(false);
        b.setBorder(new EmptyBorder(8, 13, 8, 13));
        b.setForeground(principal ? Color.WHITE : TINTA);
        b.setFont(BASE.deriveFont(Font.BOLD, 13f));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }
    static JPanel fila(Component... items) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 2));
        p.setOpaque(false);
        for (Component item : items) p.add(item);
        return p;
    }
    static void configurar() {
        for (String key : new String[]{"Label.font", "Button.font", "ComboBox.font", "TextArea.font",
                "TextField.font", "TabbedPane.font", "CheckBox.font", "RadioButton.font", "TitledBorder.font"})
            UIManager.put(key, BASE);
        UIManager.put("Label.foreground", TINTA);
        UIManager.put("Panel.background", PAPEL);
        UIManager.put("ComboBox.background", Color.WHITE);
        UIManager.put("TabbedPane.selected", SUAVE);
        UIManager.put("TabbedPane.foreground", TINTA);
        UIManager.put("TabbedPane.contentAreaColor", Color.WHITE);
        UIManager.put("List.selectionBackground", SUAVE);
        UIManager.put("List.selectionForeground", OSCURO);
        UIManager.put("TextArea.selectionBackground", LIMA);
        UIManager.put("TextField.selectionBackground", LIMA);
        UIManager.put("ProgressBar.foreground", VERDE);
        UIManager.put("TabbedPane.focus", VERDE);
    }
}
