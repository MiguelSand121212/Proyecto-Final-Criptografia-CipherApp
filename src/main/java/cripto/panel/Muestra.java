package cripto.panel;

import java.awt.*;
import java.awt.image.BufferedImage;

/** Colores planos y bordes alineados para hacer visibles las repeticiones de ECB. */
final class Muestra {
    static BufferedImage paisaje() {
        int w = 480, h = 304;
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setColor(new Color(0xF0E6C9));
        g.fillRect(0, 0, w, h);
        g.setColor(new Color(0xE89B59));
        g.fillOval(285, 25, 85, 85);
        g.setColor(new Color(0xAABFA3));
        g.fillPolygon(new int[]{0, 95, 157, 224, 354, 419, 480, 480, 0},
                new int[]{164, 82, 144, 94, 185, 117, 151, 304, 304}, 9);
        g.setColor(new Color(0x528B7B));
        g.fillPolygon(new int[]{0, 72, 168, 252, 310, 402, 480, 480, 0},
                new int[]{143, 119, 183, 138, 168, 106, 168, 304, 304}, 9);
        g.setColor(new Color(0x25625E));
        g.fillPolygon(new int[]{0, 65, 153, 254, 336, 395, 480, 480, 0},
                new int[]{187, 170, 208, 159, 215, 183, 142, 304, 304}, 9);
        g.setColor(new Color(0x143E43));
        g.fillPolygon(new int[]{0, 64, 133, 220, 306, 406, 480, 480, 0},
                new int[]{222, 201, 240, 211, 235, 190, 209, 304, 304}, 9);
        g.setColor(new Color(0xB8D5BD));
        for (int y = 259; y < 290; y += 10) {
            int x = 28 + (y % 7) * 12;
            g.fillRect(x, y, 130, 2);
            g.fillRect(295 - y % 18, y, 76, 2);
        }
        g.dispose();
        return img;
    }
}
