package cripto.panel;

import cripto.biblioteca.*;
import cripto.cifradodescifrado.Algoritmo;
import cripto.laboratorio.*;
import cripto.modooperacion.Modo;
import cripto.seguridad.*;
import cripto.servidor.Servidor;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.*;
import java.util.concurrent.*;
import java.util.stream.Stream;

/** Verifica la navegación y presentación con dos clientes TLS y un observador de prueba. */
public final class PruebasVistasLaboratorio {
    /** Permite guardar capturas locales pasando un directorio opcional como argumento. */
    public static void main(String[] argumentos) throws Exception {
        Path capturas = argumentos.length == 0 ? null : Files.createDirectories(Path.of(argumentos[0]));
        Path temporal = Files.createTempDirectory("cipherapp-vistas-");
        try (Servidor servidor = new Servidor(temporal,"127.0.0.1",0,"observador-prueba")) {
            new Thread(() -> {
                try { servidor.atender(); } catch (IOException error) { throw new UncheckedIOException(error); }
            }).start();
            verificar(temporal,capturas,servidor.puerto());
        } finally {
            try (var archivos = Files.newDirectoryStream(temporal)) { for (Path archivo : archivos) Files.delete(archivo); }
            Files.delete(temporal);
        }
        System.out.println("Vistas de CipherApp y seis grupos de comparación verificados.");
    }
    /** Conecta un buzón con la interfaz sin participar en los diálogos modales de confirmación. */
    private static final class Buzon implements Cliente.Escucha {
        final BlockingQueue<Trama> eventos = new LinkedBlockingQueue<>();
        final BlockingQueue<Mensaje> mensajes = new LinkedBlockingQueue<>();
        /** Conserva cada notificación para poder reproducirla en el EDT. */
        public void evento(Trama evento) { eventos.add(evento); }
        /** Colecciona las copias reales de emisión y recepción. */
        public void mensaje(Mensaje mensaje) { mensajes.add(mensaje); }
        /** Espera con límite el evento solicitado. */
        Trama esperar(String tipo) throws Exception {
            long limite = System.nanoTime()+TimeUnit.SECONDS.toNanos(8);
            while (true) {
                Trama trama = eventos.poll(Math.max(0,limite-System.nanoTime()),TimeUnit.NANOSECONDS);
                if (trama == null || trama.tipo().equals("ERROR")) throw new AssertionError("Falta evento " + tipo);
                if (trama.tipo().equals(tipo)) return trama;
            }
        }
    }
    /** Ejecuta controles y captura las pantallas de usuarios y observadores sobre datos ficticios. */
    private static void verificar(Path temporal,Path capturas,int puerto) throws Exception {
        Buzon primero = new Buzon(), segundo = new Buzon(), visor = new Buzon();
        var seleccion = Seleccion.hill(7,Modo.CBC);
        var config = new Configuracion(63,seleccion,Integridad.SHA_256,true,Firmas.Esquema.SHA256,2,1,true,true,true,1,false);
        try (Cliente luis = new Cliente("127.0.0.1",puerto,"Luis","prueba-local",true,null,huella -> true,primero);
             Cliente ana = new Cliente("127.0.0.1",puerto,"Ana","prueba-local",true,null,huella -> true,segundo);
             Cliente observador = new Cliente("127.0.0.1",puerto,"","",false,"observador-prueba",huella -> true,visor)) {
            String id = luis.proponer("Ana",config,"","","","");
            ana.aceptar(Acuerdo.leer(segundo.esperar("PROPONER")),"","");
            Trama activa = primero.esperar("ACTIVA");
            segundo.esperar("ACTIVA");
            Trama sala = visor.esperar("SALA");
            Mensaje salida = luis.enviar(id,Entrada.texto("Ana, ¿puedes comprobar la firma de este mensaje?").bytes(),false,"");
            Mensaje respuesta = ana.enviar(id,Entrada.texto("Recibido. La firma y el HMAC son válidos.").bytes(),false,"");
            primero.mensajes.poll(5,TimeUnit.SECONDS);
            Mensaje llegada = primero.mensajes.poll(5,TimeUnit.SECONDS);
            if (llegada == null || !llegada.id().equals(respuesta.id())) throw new AssertionError("Falta la respuesta");
            var antes = visor.esperar("ORIGINAL");
            var despues = visor.esperar("OBSERVADO");
            var evidencia = visor.esperar("EVENTO");
            var archivo = new java.io.ByteArrayOutputStream();
            javax.imageio.ImageIO.write(Muestra.paisaje(),"png",archivo);
            Mensaje foto = luis.enviar(id,archivo.toByteArray(),true,"");
            Trama envioFoto = visor.esperar("ORIGINAL");
            while (!envioFoto.campo(1).equals(foto.id())) envioFoto = visor.esperar("ORIGINAL");
            Trama entregaFoto = visor.esperar("OBSERVADO");
            if (!entregaFoto.campo(1).equals(foto.id()) || !java.util.Arrays.equals(foto.trama().datos(),envioFoto.datos()))
                throw new AssertionError("La vista debe recibir la imagen cifrada del envío correcto.");
            final Trama envio = envioFoto;
            final PanelAtacante[] panel = new PanelAtacante[1];
            SwingUtilities.invokeAndWait(() -> {
                JPanel raiz = Ventana.contenido(new BibliotecaCripto(),temporal);
                pulsar(raiz,"Laboratorio");
                capturar(raiz,"inicio",1160,690,capturas);
                pulsar(raiz,"Acceder como usuario");
                capturar(raiz,"acceso",1160,690,capturas);
                PanelLaboratorio laboratorio = new PanelLaboratorio(temporal);
                PanelPilares pilares = new PanelPilares(config);
                capturar(pilares,"pilares",690,690,capturas);
                pulsar(pilares,"Desmarcar todos");
                pulsar(pilares,"Seleccionar todos");
                PanelUsuario usuario = new PanelUsuario(laboratorio,luis);
                usuario.evento(Trama.de("DIRECTORIO","Ana+,Luis+"));
                usuario.evento(activa);
                usuario.mensaje(salida);
                usuario.mensaje(llegada);
                capturar(usuario,"usuario",1100,540,capturas);
                capturar(usuario,"usuario-compacto",760,400,capturas);
                PanelAtacante atacante = new PanelAtacante(laboratorio,observador);
                for (Trama trama : new Trama[]{sala,antes,despues,evidencia}) atacante.evento(trama);
                capturar(atacante,"atacante",1100,540,capturas);
                capturar(atacante,"atacante-compacto",760,400,capturas);
                JTabbedPane tabs = buscar(atacante).filter(JTabbedPane.class::isInstance).map(JTabbedPane.class::cast).findFirst().orElseThrow();
                tabs.setSelectedIndex(tabs.indexOfTab("Prácticas"));
                pulsar(atacante,"Sin pilares");
                pulsar(atacante,"Sí");
                if (buscar(atacante).noneMatch(c -> c instanceof JLabel l && l.getText().endsWith("6 / 6")))
                    throw new AssertionError("Faltan los casos sin defensas");
                pulsar(atacante,"Copiar acuerdo del chat");
                pulsar(atacante,"No");
                if (buscar(atacante).noneMatch(c -> c instanceof JLabel l && l.getText().endsWith("0 / 6")))
                    throw new AssertionError("No se restauró el acuerdo con los seis pilares");
                capturar(atacante,"practicas",1060,540,capturas);
                tabs.setSelectedIndex(tabs.indexOfTab("Imágenes"));
                atacante.evento(envio);
                atacante.evento(entregaFoto);
                panel[0] = atacante;
            });
            long limite = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
            while (true) {
                var estado = new FutureTask<>(() -> buscar(panel[0]).filter(Visor.class::isInstance).map(Visor.class::cast)
                        .filter(v -> (foto.trama().datos().length + " bytes").equals(v.getToolTipText())).count());
                SwingUtilities.invokeAndWait(estado);
                if (estado.get() == 2) break;
                if (System.nanoTime() > limite) throw new AssertionError("Faltan las dos miniaturas del criptograma");
                Thread.sleep(20);
            }
            SwingUtilities.invokeAndWait(() -> capturar(panel[0],"imagenes",1060,540,capturas));
            if ((VistaAdjunto.mapa(new byte[]{9,8,7,6}).getRGB(0,0) & 0xffffff) != 0x090807
                    || (VistaAdjunto.mapa(new byte[]{9,8,7,6}).getRGB(1,0) & 0xffffff) != 0x060000)
                throw new AssertionError("El mapa no corresponde a los bytes RGB");
            if (VistaAdjunto.decodificar(archivo.toByteArray()).getWidth() > VistaAdjunto.LADO)
                throw new AssertionError("Miniatura en claro demasiado grande");
            if (!PracticasPilares.resultado(1,Configuracion.AUTORIA,false).si() ||
                    PracticasPilares.resultado(1,Configuracion.INTEGRIDAD,false).si())
                throw new AssertionError("Firma y hash simple tienen garantías diferentes");
            var pendiente = new VistaAdjunto.Par();
            SwingUtilities.invokeAndWait(() -> {
                pendiente.actualizar(envio,true,() -> {});
                pendiente.actualizar(entregaFoto,true,() -> {});
                var campos = new java.util.ArrayList<>(envio.campos());
                campos.set(1,"segundo");
                pendiente.actualizar(new Trama("ORIGINAL",campos,envio.datos()),true,() -> {});
                pendiente.actualizar(entregaFoto,true,() -> {});
                if (!pendiente.id.equals("segundo") || pendiente.recibido != null)
                    throw new AssertionError("Se cruzaron imágenes de envíos distintos");
                pendiente.cerrar();
            });
            Entrada muestra = Entrada.imagen("Práctica",Muestra.paisaje());
            for (int grupo = 0; grupo < Comparaciones.GRUPOS.size(); grupo++) {
                var resultados = Comparaciones.calcular(muestra,seleccion,grupo);
                if (resultados.size() != new int[]{3,3,2,3,3,10}[grupo]) throw new AssertionError("Grupo incompleto.");
                var imagen = ComparadorLaboratorio.dibujar(muestra,resultados,grupo);
                if (capturas != null) ArchivosResultado.png(capturas.resolve("comparacion-" + grupo + ".png"),imagen);
            }
        }
    }
    /** Recorre el árbol real de controles sin confiar en posiciones absolutas. */
    private static Stream<Component> buscar(Component componente) {
        return componente instanceof Container padre ? Stream.concat(Stream.of(padre),
                Stream.of(padre.getComponents()).flatMap(PruebasVistasLaboratorio::buscar)) : Stream.of(componente);
    }
    /** Acciona los botones por la etiqueta visible para el usuario. */
    private static void pulsar(Container raiz,String etiqueta) {
        buscar(raiz).filter(AbstractButton.class::isInstance).map(AbstractButton.class::cast)
                .filter(boton -> etiqueta.equals(boton.getText())).findFirst().orElseThrow().doClick(0);
    }
    /** Dimensiona y pinta el panel completo en memoria con el mismo gestor de Swing. */
    private static void capturar(JPanel panel,String nombre,int ancho,int alto,Path carpeta) {
        panel.setSize(ancho,alto);
        buscar(panel).filter(Container.class::isInstance).map(Container.class::cast).forEach(Container::doLayout);
        BufferedImage imagen = new BufferedImage(ancho,alto,BufferedImage.TYPE_INT_RGB);
        Graphics2D grafica = imagen.createGraphics();
        panel.printAll(grafica);
        grafica.dispose();
        if (carpeta != null) {
            try { ArchivosResultado.png(carpeta.resolve(nombre + ".png"),imagen); }
            catch (IOException error) { throw new IllegalStateException(error); }
        }
    }
}
