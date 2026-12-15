package cripto.panel;

import cripto.biblioteca.*;
import cripto.cifradodescifrado.Algoritmo;
import cripto.laboratorio.*;
import cripto.laboratorio.Comparaciones.Resultado;
import cripto.modooperacion.Modo;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.util.List;
import java.util.*;
import static cripto.panel.Estilo.*;

/** Comparaciones por mensaje, con representaciones visuales de píxeles separadas del archivo de transporte. */
final class ComparadorLaboratorio {
    /** El observador sólo puede seleccionar una muestra local sin datos privados del emisor. */
    static void abrir(PanelLaboratorio laboratorio, Mensaje mensaje) {
        Object opcion = JOptionPane.showInputDialog(laboratorio, mensaje == null ?
                "Elige un ensayo sobre la imagen pública de prueba." : "Compara la misma entrada con claves de prueba.",
                "Comparación de algoritmos",JOptionPane.PLAIN_MESSAGE,null,Comparaciones.GRUPOS.toArray(),Comparaciones.GRUPOS.get(0));
        if (opcion == null) return;
        int grupo = Comparaciones.GRUPOS.indexOf(opcion);
        laboratorio.ejecutar("Midiendo algoritmos y comprobando la recuperación…", () -> {
            Entrada entrada = mensaje == null ? Entrada.imagen("Paisaje de prueba",Muestra.paisaje())
                    : mensaje.imagen() ? Entrada.leerImagen(mensaje.claro()) : Entrada.texto(mensaje.texto());
            if (entrada.bytes().length > 12 * 1024 * 1024) throw new IllegalArgumentException("Para comparar utiliza hasta 12 MiB de píxeles o texto.");
            Seleccion actual = mensaje == null ? Seleccion.bloques(Algoritmo.AES_128,Modo.ECB) : mensaje.sesion().acuerdo.opciones().cifrador();
            var resultados = Comparaciones.calcular(entrada,actual,grupo);
            return new Ensayo(entrada,resultados,dibujar(entrada,resultados,grupo));
        }, ensayo -> mostrar(laboratorio,ensayo));
    }
    private record Ensayo(Entrada entrada,List<Resultado> resultados,BufferedImage grafico) {}
    /** Permite examinar por separado el resultado, la limitación y la traza de cada cifrador. */
    private static void mostrar(PanelLaboratorio laboratorio, Ensayo ensayo) {
        JTabbedPane panel = new JTabbedPane();
        panel.addTab("Comparación",DetallesMensaje.grafico(laboratorio,ensayo.grafico));
        for (Resultado resultado : ensayo.resultados) {
            Seleccion seleccion = resultado.seleccion();
            String datos = resultado.limite() + "\n" + (seleccion == null ? "Huella hexadecimal\n" +
                    HexFormat.of().formatHex(resultado.salida()) : "Cuerpo cifrado en Base64\n" + DetallesMensaje.muestra(resultado.salida()));
            JPanel tarjeta = new JPanel(new BorderLayout());
            tarjeta.add(new JScrollPane(PanelLaboratorio.informe(datos,4,55)), BorderLayout.SOUTH);
            BufferedImage imagen = seleccion == null ?
                    DetallesMensaje.lamina(resultado.etiqueta(),List.of("Entrada · " + ensayo.entrada.bytes().length + " B",
                            "Resumen con MessageDigest · " + resultado.etiqueta(),"Salida · " + resultado.salida().length + " B · " +
                            DetallesMensaje.corto(HexFormat.of().formatHex(resultado.salida())))) :
                    Diagrama.generar(seleccion.metodo(),seleccion.modoId(),true,ensayo.entrada.bytes(),resultado.salida(),resultado.vector(),seleccion.bloque());
            tarjeta.add(DetallesMensaje.grafico(laboratorio,imagen));
            panel.addTab(resultado.etiqueta(),tarjeta);
        }
        DetallesMensaje.ventana(laboratorio,"Comparación de resultados",panel);
    }
    /** Renderiza la lámina desde las mediciones y los bytes reales de cada ejecución. */
    static BufferedImage dibujar(Entrada entrada,List<Resultado> resultados,int grupo) {
        boolean imagen = grupo != 5 && entrada.formato().esImagen();
        int paso = imagen ? 235 : 87;
        BufferedImage lienzo = new BufferedImage(1250,150 + resultados.size()*paso,BufferedImage.TYPE_INT_RGB);
        Graphics2D grafica = lienzo.createGraphics();
        grafica.setRenderingHint(RenderingHints.KEY_ANTIALIASING,RenderingHints.VALUE_ANTIALIAS_ON);
        grafica.setColor(PAPEL); grafica.fillRect(0,0,lienzo.getWidth(),lienzo.getHeight());
        grafica.setFont(titulo(34)); grafica.setColor(TINTA); grafica.drawString(Comparaciones.GRUPOS.get(grupo),35,52);
        grafica.setFont(BASE.deriveFont(17f));
        grafica.drawString((entrada.formato().esImagen() ? "Píxeles del taller" : "Texto UTF-8") + " · " + entrada.bytes().length +
                " B   /   " + (grupo == 5 ? "Huella hexadecimal y tiempo de cálculo" : "Tiempo local de cifrado y descifrado, incluido el HMAC de .cifra"),35,86);
        int posicion = 113;
        for (Resultado resultado : resultados) {
            grafica.setColor(Color.WHITE); grafica.fillRoundRect(32,posicion,1186,paso-9,12,12);
            int izquierda = imagen ? 412 : 53;
            if (imagen) {
                BufferedImage vista = Entrada.vista(entrada.formato(),resultado.salida(),true,520);
                double escala = Math.min(332.0/vista.getWidth(),195.0/vista.getHeight());
                int ancho = Math.max(1,(int)(vista.getWidth()*escala)), alto = Math.max(1,(int)(vista.getHeight()*escala));
                grafica.drawImage(vista,218-ancho/2,posicion+111-alto/2,ancho,alto,null);
            }
            int arriba = posicion + (imagen ? 76 : 30);
            grafica.setColor(VERDE); grafica.setFont(BASE.deriveFont(Font.BOLD,19f)); grafica.drawString(resultado.etiqueta(),izquierda,arriba);
            grafica.setColor(TINTA); grafica.setFont(BASE.deriveFont(17f));
            String tiempo = grupo == 5 ? String.format(Locale.ROOT,"%.3f ms",resultado.cifrar()/1e6)
                    : String.format(Locale.ROOT,"Cifrar %.3f ms    /    Descifrar %.3f ms",resultado.cifrar()/1e6,resultado.descifrar()/1e6);
            grafica.drawString(resultado.salida().length + " B     " + tiempo,izquierda+215,arriba);
            grafica.setFont(MONO.deriveFont(15f));
            String bytes = grupo == 5 ? HexFormat.of().formatHex(resultado.salida()) : DetallesMensaje.muestra(resultado.salida());
            int caracteres = (1195 - izquierda) / grafica.getFontMetrics().charWidth('M');
            String fragmento = bytes.length() > caracteres ? bytes.substring(0,caracteres-1) + "…" : bytes;
            grafica.drawString(fragmento,izquierda,arriba+30);
            if (imagen) { grafica.setFont(BASE.deriveFont(16f)); grafica.drawString(resultado.limite(),izquierda,arriba+66); }
            posicion += paso;
        }
        grafica.dispose();
        return lienzo;
    }
}
