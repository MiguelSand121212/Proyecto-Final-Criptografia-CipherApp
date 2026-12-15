package cripto.panel;

import cripto.biblioteca.Formato;
import cripto.laboratorio.Trama;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.*;
import java.util.concurrent.*;
import javax.imageio.*;
import javax.imageio.stream.*;
import javax.swing.*;
import static cripto.panel.Estilo.*;

/** Miniaturas del último adjunto observado por sala. Cada pareja comparte identificador de envío. */
final class VistaAdjunto extends JPanel {
    static final int LADO = 300;
    private final Visor origen = new Visor(), entrega = new Visor();
    private final JLabel titulo = rotulo(""), detalle = nota("");

    static final class Miniatura {
        BufferedImage imagen;
        String estado = "Preparando vista…";
        SwingWorker<BufferedImage,Void> tarea;
        void cancelar() { if (tarea != null) tarea.cancel(true); }
    }
    static final class Par {
        String id = "", remitente = "", estadoEntrega = "";
        Miniatura envio, recibido;

        void actualizar(Trama trama,boolean cifrado,Runnable repintar) {
            if (!"imagen".equals(trama.campo(3))) return;
            boolean original = trama.tipo().equals("ORIGINAL");
            String nuevo = trama.campo(1);
            if (!id.equals(nuevo)) {
                if (!original && !id.isEmpty()) return; // Una entrega retardada pertenece a una pareja anterior.
                cerrar();
                id = nuevo;
                remitente = trama.campo(2);
                estadoEntrega = "Pendiente de entrega";
            }
            if (original) {
                if (recibido != null) recibido.cancelar();
                recibido = null;
                estadoEntrega = "Pendiente de entrega";
            }
            Miniatura anterior = original ? envio : recibido;
            if (anterior != null) anterior.cancelar();
            Miniatura mini = new Miniatura();
            if (original) envio = mini;
            else { recibido = mini; estadoEntrega = "Entregada"; }
            byte[] bytes = trama.datos();
            mini.tarea = new SwingWorker<>() {
                protected BufferedImage doInBackground() throws IOException {
                    return cifrado ? mapa(bytes) : decodificar(bytes);
                }
                protected void done() {
                    if (isCancelled()) return;
                    try {
                        mini.imagen = get();
                        mini.estado = bytes.length + " bytes";
                    } catch (ExecutionException error) {
                        mini.estado = "Imagen ilegible";
                    } catch (InterruptedException error) { Thread.currentThread().interrupt(); }
                    mini.tarea = null;
                    repintar.run();
                }
            };
            mini.tarea.execute();
        }
        void cerrar() {
            if (envio != null) envio.cancelar();
            if (recibido != null) recibido.cancelar();
            envio = recibido = null;
        }
    }
    VistaAdjunto() {
        super(new BorderLayout(8,6));
        setBackground(Color.WHITE);
        setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        JPanel cabecera = plano(new GridLayout(0,1),Color.WHITE);
        cabecera.add(titulo); cabecera.add(detalle);
        add(cabecera,BorderLayout.NORTH);
        JPanel columnas = plano(new GridLayout(1,2,8,0),Color.WHITE);
        columnas.add(columna("En el envío",origen)); columnas.add(columna("En la entrega",entrega));
        add(columnas);
    }
    private JPanel columna(String titulo, Visor visor) {
        JPanel p = plano(new BorderLayout(0,4),Color.WHITE);
        p.add(rotulo(titulo),BorderLayout.NORTH); p.add(visor);
        return p;
    }
    void mostrar(Par par, boolean cifrado) {
        boolean hay = par != null && !par.id.isEmpty();
        titulo.setText(hay ? (cifrado ? "Imagen cifrada · mapa RGB" : "Imagen en claro") : "Imágenes del chat");
        detalle.setText(hay ? par.remitente + "  ·  " + par.id : "Envía una imagen desde uno de los usuarios.");
        detalle.setToolTipText(hay && cifrado ? "Cada color representa bytes del archivo cifrado. Los adjuntos grandes se muestrean." : null);
        presentar(origen,hay ? par.envio : null,"Sin envío observado",cifrado);
        presentar(entrega,hay ? par.recibido : null,hay ? par.estadoEntrega : "Sin entrega observada",cifrado);
    }
    private void presentar(Visor visor,Miniatura mini,String espera,boolean cifrado) {
        if (mini != null && mini.imagen != null) visor.imagen(mini.imagen,cifrado);
        else visor.vaciar(mini == null ? espera : mini.estado);
        visor.setToolTipText(mini == null ? espera : mini.estado);
    }
    /** Muestra tripletas RGB uniformemente distribuidas, desde la primera hasta la última. */
    static BufferedImage mapa(byte[] datos) {
        if (datos.length == 0) throw new IllegalArgumentException("Imagen sin bytes.");
        int grupos = (datos.length + 2)/3;
        int ancho = Math.min(LADO,(int)Math.ceil(Math.sqrt(grupos)));
        int alto = Math.min(LADO,(grupos+ancho-1)/ancho);
        int muestras = Math.min(grupos,ancho*alto);
        BufferedImage imagen = new BufferedImage(ancho,alto,BufferedImage.TYPE_INT_RGB);
        for (int i=0; i<muestras; i++) {
            int j = muestras == 1 ? 0 : 3*(int)((long)i*(grupos-1)/(muestras-1));
            int rgb = (datos[j] & 255)<<16;
            if (j+1<datos.length) rgb |= (datos[j+1] & 255)<<8;
            if (j+2<datos.length) rgb |= datos[j+2] & 255;
            imagen.setRGB(i%ancho,i/ancho,rgb);
        }
        return imagen;
    }
    static BufferedImage decodificar(byte[] bytes) throws IOException {
        try (ImageInputStream flujo = new MemoryCacheImageInputStream(new ByteArrayInputStream(bytes))) {
            var lectores = ImageIO.getImageReaders(flujo);
            if (!lectores.hasNext()) throw new IOException("Imagen ilegible.");
            ImageReader lector = lectores.next();
            try {
                lector.setInput(flujo,true,true);
                int ancho = lector.getWidth(0), alto = lector.getHeight(0);
                if ((long)ancho*alto > Formato.MAX_BYTES/3) throw new IOException("Imagen demasiado grande.");
                int paso = Math.max(1,(Math.max(ancho,alto)+LADO-1)/LADO);
                var parametros = lector.getDefaultReadParam();
                parametros.setSourceSubsampling(paso,paso,0,0);
                return lector.read(0,parametros);
            } finally { lector.dispose(); }
        }
    }
}
