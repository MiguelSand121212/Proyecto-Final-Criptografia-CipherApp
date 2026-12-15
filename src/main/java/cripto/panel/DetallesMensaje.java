package cripto.panel;

import cripto.biblioteca.*;
import cripto.laboratorio.*;
import cripto.seguridad.Integridad;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.nio.file.*;
import java.util.*;
import java.util.List;
import static cripto.laboratorio.Configuracion.*;
import static cripto.panel.Estilo.*;
import static cripto.panel.PanelLaboratorio.*;

/** Inspección local. Sólo se dibujan operaciones y datos del mensaje elegido. */
final class DetallesMensaje {
    private record Vistas(BufferedImage recorrido, BufferedImage bloques, ImageIcon miniatura) {}
    /** Abre las evidencias del mensaje y permite guardar el original y una práctica compatible con el taller. */
    static void abrir(PanelLaboratorio laboratorio, Mensaje mensaje) {
        laboratorio.ejecutar("Construyendo diagramas…", () -> preparar(mensaje), vistas -> {
            JTabbedPane pestanas = new JTabbedPane();
            JPanel datos = plano(new BorderLayout(0,5),PAPEL);
            JTextArea texto = informe(describir(mensaje),14,58);
            texto.setCaretPosition(0);
            datos.add(new JScrollPane(texto));
            if (vistas.miniatura != null) datos.add(new JLabel(vistas.miniatura),BorderLayout.EAST);
            JButton original = boton("Guardar original",false);
            original.setEnabled(mensaje.valido());
            original.addActionListener(evento -> guardarOriginal(laboratorio,mensaje));
            JButton paquete = boton("Exportar .cifra para el taller",true);
            paquete.setEnabled(mensaje.valido() && mensaje.sesion().acuerdo.opciones().usa(CONFIDENCIALIDAD));
            paquete.addActionListener(evento -> exportar(laboratorio,mensaje));
            datos.add(fila(original,paquete),BorderLayout.SOUTH);
            pestanas.addTab("Evidencia",datos);
            pestanas.addTab("Flujo",grafico(laboratorio,vistas.recorrido));
            if (vistas.bloques != null) pestanas.addTab("Cifrado y bloques",grafico(laboratorio,vistas.bloques));
            ventana(laboratorio,"Detalles criptográficos",pestanas);
        });
    }
    /** Calcula las etapas ejecutadas y sólo reconstruye bloques si la recepción produjo un claro válido. */
    private static Vistas preparar(Mensaje mensaje) {
        var opciones = mensaje.sesion().acuerdo.opciones();
        var seleccion = opciones.cifrador();
        byte[] red = mensaje.trama().datos();
        BufferedImage bloques = null;
        if (opciones.usa(CONFIDENCIALIDAD) && mensaje.valido()) {
            bloques = Diagrama.generar(seleccion.metodo(), seleccion.modoId(),mensaje.enviado(),
                    mensaje.enviado() ? mensaje.claro() : red, mensaje.enviado() ? red : mensaje.claro(),
                    Trama.decodificar(mensaje.trama().campo(4)), seleccion.bloque(), opciones.contador());
        }
        List<String> pasos = new ArrayList<>();
        String tipo = mensaje.imagen() ? "Archivo de imagen" : "Texto UTF-8";
        String cuerpo = red.length + " B de aplicación · " + mensaje.id();
        String operacion = seleccion + " · IV/nonce " + hexadecimal(mensaje.trama().campo(4));
        if (mensaje.enviado()) {
            pasos.add(tipo + " · " + mensaje.claro().length + " B");
            if (bloques != null) pasos.add("Cifrado · " + operacion);
            if (opciones.usa(INTEGRIDAD)) pasos.add((opciones.hmac() ? "HMAC " : "Hash ") + opciones.hash() + " del sobre");
            if (opciones.usa(AUTORIA)) pasos.add("Firma RSA · " + opciones.firma());
            if (opciones.usa(AUTENTICACION)) pasos.add("Autenticación del emisor · HMAC del identificador y alias");
            pasos.add(cuerpo);
        } else {
            pasos.add(cuerpo);
            for (String prueba : mensaje.estado().split(" · ")) pasos.add(prueba);
            if (bloques != null) pasos.add("Descifrado · " + operacion);
            pasos.add(mensaje.valido() ? tipo + " · " + mensaje.claro().length + " B" : "Rechazo · contenido retenido");
        }
        ImageIcon mini = null;
        if (mensaje.imagen() && mensaje.valido()) {
            try { mini = PanelUsuario.miniatura(mensaje.claro(),240); }
            catch (java.io.IOException | IllegalArgumentException error) { pasos.add("Imagen ilegible tras la transmisión"); }
        }
        return new Vistas(lamina(mensaje.enviado() ? "Envío" : "Recepción",pasos),bloques,mini);
    }
    /** Conserva el archivo exacto, incluidos metadatos, y evita interpretar nombres recibidos como rutas. */
    private static void guardarOriginal(PanelLaboratorio laboratorio, Mensaje mensaje) {
        laboratorio.ejecutar("Guardando original…", () -> {
            String extension = "txt";
            if (mensaje.imagen()) {
                extension = "bin";
                try (var flujo = javax.imageio.ImageIO.createImageInputStream(new java.io.ByteArrayInputStream(mensaje.claro()))) {
                    var lectores = javax.imageio.ImageIO.getImageReaders(flujo);
                    if (lectores.hasNext()) {
                        var lector = lectores.next();
                        try { extension = lector.getFormatName().toLowerCase(Locale.ROOT); }
                        finally { lector.dispose(); }
                    }
                }
            }
            String nombre = "original." + extension;
            return ArchivosResultado.exportar(laboratorio.resultados,"mensaje",ruta -> Files.write(ruta.resolve(nombre),mensaje.claro()));
        }, ruta -> laboratorio.aviso("Original guardado en " + ruta,VERDE));
    }
    /** El taller cifra píxeles RGB/RGBA. Se genera una clave de exportación separada de DH. */
    private static void exportar(PanelLaboratorio laboratorio, Mensaje mensaje) {
        record Exportacion(Path ruta,String clave) {}
        laboratorio.ejecutar("Preparando paquete compatible con el taller…", () -> {
            Entrada entrada = mensaje.imagen() ? Entrada.leerImagen(mensaje.claro()) : Entrada.texto(mensaje.texto());
            var seleccion = mensaje.sesion().acuerdo.opciones().cifrador();
            var biblioteca = new BibliotecaCripto();
            byte[] clave = biblioteca.generarClave(seleccion);
            Paquete paquete = biblioteca.cifrar(entrada,seleccion,clave);
            Path ruta = ArchivosResultado.exportar(laboratorio.resultados,"taller",carpeta -> paquete.guardar(carpeta.resolve("mensaje.cifra")));
            return new Exportacion(ruta,HexFormat.of().formatHex(clave));
        }, copia -> JOptionPane.showMessageDialog(laboratorio,informe("Copia del taller · texto o píxeles recifrados\n" +
                copia.ruta + "\nClave exclusiva de esta exportación. Cópiala ahora para abrir el paquete.\n" + copia.clave,6,55)));
    }
    /** Presenta un campo binario en hexadecimal legible. */
    private static String hexadecimal(String campo) {
        return campo.isEmpty() ? "—" : HexFormat.of().formatHex(Trama.decodificar(campo));
    }
    /** Limita la vista de paquetes grandes sin recortar el archivo real. */
    static String muestra(byte[] datos) {
        return Trama.base64(Arrays.copyOf(datos,Math.min(3072,datos.length))) + (datos.length > 3072 ? "… (primeros 3072 B)" : "");
    }
    /** Relaciona cada resultado con su propia transcripción y clave pública de firma. */
    private static String describir(Mensaje mensaje) {
        Trama trama = mensaje.trama();
        var sesion = mensaje.sesion();
        String rsa = trama.campo(2).equals(sesion.acuerdo.origen()) ? sesion.acuerdo.rsaA() : sesion.rsaB();
        String texto = mensaje.texto();
        if (texto.length() > 8192) texto = texto.substring(0,8192) + "…";
        return "Mensaje " + mensaje.id() + "\nConversación " + sesion.acuerdo.id() + "\n" + mensaje.estado() +
                "\n" + (mensaje.enviado() ? "Envío" : "Recepción") + " · " + trama.datos().length +
                " B de cuerpo · " + String.format(Locale.ROOT,"%.3f ms",mensaje.nanosegundos()/1e6) +
                "\n\n" + sesion.acuerdo.opciones().resumen() + "\n\nContenido local\n" + texto +
                "\n\nIV / nonce · " + hexadecimal(trama.campo(4)) +
                "\nHuella emitida · " + hexadecimal(trama.campo(5)) +
                "\nHuella en recepción · " + hexadecimal(mensaje.calculada()) +
                "\nFirma RSA · " + (trama.campo(6).isEmpty() ? "—" : trama.campo(6)) +
                "\nClave pública de sesión · " + rsa +
                "\n\nCuerpo transmitido en Base64\n" + muestra(trama.datos()) +
                "\n\nLa autoría depende de la custodia de la clave y de verificar su vínculo con la persona. La cuenta acredita una sesión académica.";
    }
    /** Ilustra los dos valores públicos y las operaciones concretas sin revelar exponentes ni la raíz. */
    static void intercambio(PanelLaboratorio laboratorio, Sesion sesion) {
        Acuerdo acuerdo = sesion.acuerdo;
        String confianza = acuerdo.opciones().usa(AUTENTICACION) ? "Firmas DH comprobadas" : "DH sin autenticación de identidad";
        String calculo = sesion.usuario.equals(acuerdo.origen()) ? "B elevado a mi exponente a" : "A elevado a mi exponente b";
        var pasos = List.of("Parámetros públicos · p de " + DiffieHellman.numero(acuerdo.primo()).bitLength() + " bits · g = " + corto(acuerdo.generador()),
                "Exponente privado elegido en " + sesion.usuario + " · permanece en su cliente",
                "A = g^a mod p · " + corto(acuerdo.publicaA()), "Intercambio · B = g^b mod p · " + corto(sesion.publicaB()),
                calculo + " módulo p · extracción HKDF-SHA-256", "Confirmaciones de A y B válidas · " + confianza);
        JTabbedPane pestanas = new JTabbedPane();
        pestanas.addTab("Intercambio",grafico(laboratorio,lamina("Diffie-Hellman",pasos)));
        String texto = acuerdo.descripcion() + "\n\np = " + acuerdo.primo() + "\nA = " + acuerdo.publicaA() +
                "\nB = " + sesion.publicaB() + "\nHuella RSA de " + sesion.contacto() + " · " +
                Integridad.SHA_256.huella(Trama.decodificar(sesion.rsaRemota())) + "\nClave pública del contacto · " + sesion.rsaRemota();
        pestanas.addTab("Valores públicos",new JScrollPane(informe(texto,18,64)));
        ventana(laboratorio,"Acuerdo con " + sesion.contacto(),pestanas);
    }
    /** Abrevia sólo las representaciones gráficas de valores públicos largos. */
    static String corto(String valor) { return valor.length() > 64 ? valor.substring(0,40) + "…" + valor.substring(valor.length()-12) : valor; }
    /** Dibuja una secuencia de operaciones calculada al enviar, recibir o negociar. */
    static BufferedImage lamina(String nombre, List<String> pasos) {
        BufferedImage imagen = new BufferedImage(1100,112+pasos.size()*80,BufferedImage.TYPE_INT_RGB);
        Graphics2D dibujo = imagen.createGraphics();
        dibujo.setRenderingHint(RenderingHints.KEY_ANTIALIASING,RenderingHints.VALUE_ANTIALIAS_ON);
        dibujo.setColor(PAPEL); dibujo.fillRect(0,0,imagen.getWidth(),imagen.getHeight());
        dibujo.setColor(TINTA); dibujo.setFont(titulo(35)); dibujo.drawString(nombre,40,58);
        dibujo.setFont(BASE.deriveFont(18f));
        int posicion = 88;
        for (String paso : pasos) {
            dibujo.setColor(Color.WHITE); dibujo.fillRoundRect(40,posicion,1020,56,12,12);
            dibujo.setColor(VERDE); dibujo.fillRoundRect(40,posicion,6,56,6,6);
            if (posicion > 88) {
                dibujo.drawLine(90,posicion-24,90,posicion-5);
                dibujo.fillPolygon(new int[]{85,95,90},new int[]{posicion-10,posicion-10,posicion-3},3);
            }
            dibujo.setColor(TINTA);
            dibujo.drawString(paso,70,posicion+35);
            posicion += 80;
        }
        dibujo.dispose();
        return imagen;
    }
    /** Permite guardar el mismo PNG que se inspecciona a tamaño completo. */
    static JPanel grafico(PanelLaboratorio laboratorio, BufferedImage imagen) {
        JPanel contenido = new JPanel(new BorderLayout());
        Visor visor = new Visor(); visor.imagen(imagen); contenido.add(visor);
        JButton ampliar = boton("Ampliar",false), guardar = boton("Guardar PNG",true);
        ampliar.addActionListener(evento -> ventana(laboratorio,"Vista ampliada",new JScrollPane(new JLabel(new ImageIcon(imagen)))));
        guardar.addActionListener(evento -> laboratorio.ejecutar("Exportando gráfico…",
                () -> ArchivosResultado.exportar(laboratorio.resultados,"cipherapp",ruta -> ArchivosResultado.png(ruta.resolve("grafico.png"),imagen)),
                ruta -> JOptionPane.showMessageDialog(contenido,"PNG guardado en " + ruta)));
        contenido.add(fila(ampliar,guardar),BorderLayout.SOUTH);
        return contenido;
    }
    /** Abre una vista no modal que permite seguir recibiendo mensajes. */
    static void ventana(Component padre, String titulo, JComponent contenido) {
        JDialog dialogo = new JDialog(SwingUtilities.getWindowAncestor(padre),titulo);
        dialogo.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        dialogo.add(contenido);
        Rectangle area = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        dialogo.setSize(Math.min(1060,area.width),Math.min(720,area.height));
        dialogo.setLocationRelativeTo(padre);
        dialogo.setVisible(true);
    }
}
