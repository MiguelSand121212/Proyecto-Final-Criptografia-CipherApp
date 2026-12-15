package pruebas;

import cripto.biblioteca.*;
import cripto.cifradodescifrado.Algoritmo;
import cripto.flujo.Flujo;
import cripto.laboratorio.*;
import cripto.modooperacion.Modo;
import cripto.seguridad.*;
import cripto.servidor.Servidor;
import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Predicate;
import static cripto.laboratorio.Configuracion.*;

/** Pruebas reales de los seis pilares, del transporte TLS y del intermediario de laboratorio. */
public final class PruebasLaboratorio {
    private static final byte[] TEXTO = "Hola Ana · México 🔐".getBytes(StandardCharsets.UTF_8);
    private static final String CODIGO = UUID.randomUUID().toString();
    private static final Seleccion AES = Seleccion.bloques(Algoritmo.AES_256, Modo.CBC);
    private static int puerto;

    /** Ejecuta el conjunto con almacenamiento aislado y un puerto efímero de loopback. */
    public static void main(String[] argumentos) throws Exception {
        probarCriptografia();
        Path temporal = Files.createTempDirectory("pruebas-cipherapp-");
        try (Servidor servidor = new Servidor(temporal,"127.0.0.1",0,CODIGO)) {
            puerto = servidor.puerto();
            Thread hilo = new Thread(() -> {
                try { servidor.atender(); } catch (IOException error) { throw new UncheckedIOException(error); }
            });
            hilo.start();
            probarRed();
        } finally {
            try (var archivos = Files.newDirectoryStream(temporal)) { for (Path archivo : archivos) Files.delete(archivo); }
            Files.delete(temporal);
        }
        System.out.println("CipherApp OK · TLS, tres usuarios y observador, negociación, imágenes, ataques, reintentos y reconexión.");
    }
    /** Prepara la política común, variando los bits sin modificar las demás decisiones. */
    private static Configuracion opciones(int mascara, boolean hmac, boolean observar) {
        return new Configuracion(mascara,AES,Integridad.SHA_256,hmac,Firmas.Esquema.SHA384,4,1,true,true,observar,1,false);
    }
    /** Recorre todos los perfiles en dos extremos DH con pares RSA independientes. */
    private static void probarCriptografia() throws Exception {
        var luis = Firmas.generarLlaves();
        var ana = Firmas.generarLlaves();
        var dh = new DiffieHellman("23","5","6");
        comprobar(dh.publica.intValue() == 8,"Vector DH de Luis");
        var otro = new DiffieHellman("23","5","15");
        comprobar(otro.publica.intValue() == 19 && Arrays.equals(dh.establecer(otro.publica,TEXTO),otro.establecer(dh.publica,TEXTO)),"Vector DH de Ana");
        try { new DiffieHellman("27","5","7"); throw new AssertionError("Se aceptó p compuesto."); }
        catch (IllegalArgumentException esperada) { /* El grupo no es válido. */ }
        for (int mascara = 0; mascara < 64; mascara++) {
            Configuracion config = opciones(mascara,true,true);
            var origen = Sesion.proponer("Luis","Ana",config,dh,luis,"");
            var destino = Sesion.aceptar(origen.acuerdo,"15",ana,"");
            Trama respuesta = destino.respuesta();
            destino.comprobar("A",origen.confirmar(respuesta).campo(1));
            comprobar(Arrays.equals(origen.clave("prueba"),destino.clave("prueba")),"HKDF");
            comprobar(!Arrays.equals(origen.clave("prueba"),destino.clave("otro")),"Separación por identificador");
            Mensaje mensaje = Mensaje.preparar(origen,TEXTO,false,"");
            Trama trama = mensaje.trama();
            comprobar(Arrays.equals(TEXTO,Mensaje.recibir(destino,trama).claro()),"Recuperación perfil " + mascara);
            comprobar(config.usa(CONFIDENCIALIDAD) != Arrays.equals(trama.datos(),TEXTO),"Confidencialidad " + mascara);
            comprobar(config.usa(INTEGRIDAD) == !trama.campo(5).isEmpty(),"Huella " + mascara);
            comprobar(config.usa(AUTORIA) == !trama.campo(6).isEmpty(),"Autoría " + mascara);
            comprobar(config.usa(AUTENTICACION) == !trama.campo(7).isEmpty(),"Identidad " + mascara);
            comprobar(config.usa(ACCESO) != origen.acuerdo.permite("Tercero",true),"Acceso " + mascara);
            comprobar(config.usa(DISPONIBILIDAD) == Configuracion.leer(config.codificar()).usa(DISPONIBILIDAD),"Recuperación " + mascara);
            byte[] cambio = trama.datos().clone();
            cambio[0] ^= 1;
            var alterado = Mensaje.recibir(destino,trama.conDatos(cambio));
            if (config.usa(INTEGRIDAD) || config.usa(AUTORIA)) comprobar(!alterado.valido(),"Protección compartida " + mascara);
            else if (!config.usa(CONFIDENCIALIDAD)) comprobar(alterado.valido(),"Sin protección del cuerpo " + mascara);
        }
        var manual = new Configuracion(63,Seleccion.hill(3,Modo.CBC),Integridad.SHA_256,true,Firmas.Esquema.SHA256,
                2,1,true,true,true,1,true);
        var matriz = "000100010100020301";
        var emisor = Sesion.proponer("Luis","Ana",manual,dh,luis,matriz);
        var receptor = Sesion.aceptar(emisor.acuerdo,"15",ana,matriz);
        receptor.comprobar("A",emisor.confirmar(receptor.respuesta()).campo(1));
        comprobar(Arrays.equals(java.util.HexFormat.of().parseHex(matriz),emisor.clave("muestra")), "Matriz manual por filas");
        comprobar(Arrays.equals(TEXTO,Mensaje.recibir(receptor,Mensaje.preparar(emisor,TEXTO,false,"").trama()).claro()),"Chat con matriz manual");
        for (Integridad algoritmo : Integridad.values()) {
            byte[] calculado = algoritmo.autenticar(TEXTO,TEXTO);
            comprobar(calculado.length == algoritmo.resumir(TEXTO).length,"HMAC " + algoritmo);
        }
        List<Seleccion> selecciones = new ArrayList<>();
        for (Algoritmo algoritmo : Algoritmo.values()) for (Modo modo : Modo.values()) selecciones.add(Seleccion.bloques(algoritmo,modo));
        for (int n=3; n<=16; n++)
            for (Modo modo : Modo.values()) selecciones.add(Seleccion.hill(n,modo));
        for (Flujo flujo : Flujo.values()) selecciones.add(Seleccion.flujo(flujo));
        for (Seleccion seleccion : selecciones) {
            var config = new Configuracion(63,seleccion,Integridad.SHA3_224,true,Firmas.Esquema.SHA512,2,1,true,true,false,7,false);
            var origen = Sesion.proponer("Luis","Ana",config,dh,luis,"");
            var destino = Sesion.aceptar(origen.acuerdo,"15",ana,"");
            origen.confirmar(destino.respuesta());
            Trama trama = Mensaje.preparar(origen,TEXTO,false,"").trama();
            comprobar(Arrays.equals(Mensaje.recibir(destino,trama).claro(),TEXTO),"Cifrado de chat " + seleccion);
        }
        System.out.println("64 perfiles con DH, claves separadas, " + selecciones.size() + " cifrados y 10 HMAC verificados.");
    }
    /** Los buzones esperan eventos de red en lugar de suponer una latencia fija. */
    private static final class Buzon implements Cliente.Escucha {
        final BlockingQueue<Trama> eventos = new LinkedBlockingQueue<>();
        final BlockingQueue<Mensaje> mensajes = new LinkedBlockingQueue<>();
        /** Conserva cada notificación recibida, incluidos rechazos, acuses y duplicados. */
        public void evento(Trama trama) { eventos.add(trama); }
        /** Recoge únicamente la recepción para evitar confundirla con la copia local. */
        public void mensaje(Mensaje mensaje) { if (!mensaje.enviado()) mensajes.add(mensaje); }
        /** Busca un evento concreto con plazo máximo y diagnóstico de errores. */
        Trama esperar(String tipo, Predicate<Trama> filtro) throws Exception {
            long limite = System.nanoTime()+TimeUnit.SECONDS.toNanos(10);
            while (true) {
                Trama evento = eventos.poll(Math.max(0,limite-System.nanoTime()),TimeUnit.NANOSECONDS);
                if (evento == null) throw new AssertionError("Tiempo agotado esperando " + tipo);
                if (evento.tipo().equals("ERROR") && !tipo.equals("ERROR")) throw new AssertionError(evento.campo(0));
                if (evento.tipo().equals(tipo) && filtro.test(evento)) return evento;
            }
        }
        /** Espera el siguiente evento del tipo indicado. */
        Trama esperar(String tipo) throws Exception { return esperar(tipo,evento -> true); }
        /** Falla si una entrega esperada se pierde o se retrasa más que los límites de la práctica. */
        Mensaje recibir() throws Exception {
            Mensaje mensaje = mensajes.poll(10,TimeUnit.SECONDS);
            if (mensaje == null) throw new AssertionError("Mensaje no recibido. Eventos " + eventos.stream().map(Trama::tipo).toList());
            return mensaje;
        }
    }
    /** Registra una cuenta en el servidor local de prueba. */
    private static Cliente usuario(String nombre, Buzon buzon) throws Exception {
        return new Cliente("127.0.0.1",puerto,nombre,"contraseña-pruebas",true,null,huella -> true,buzon);
    }
    /** Requiere una propuesta y una aceptación reales antes de permitir mensajes. */
    private static String negociar(Cliente origen, Cliente destino, Buzon primero, Buzon segundo, Configuracion opciones) throws Exception {
        String id = origen.proponer(destino.usuario(),opciones,"","","","");
        Acuerdo solicitud = Acuerdo.leer(segundo.esperar("PROPONER"));
        comprobar(!origen.sesion(id).activa() && solicitud.opciones().equals(opciones),"Solicitud previa a la aceptación");
        destino.aceptar(solicitud,"","");
        primero.esperar("ACTIVA",evento -> evento.campo(0).equals(id));
        segundo.esperar("ACTIVA",evento -> evento.campo(0).equals(id));
        return id;
    }
    /** Activa una sola modificación y exige la confirmación del intermediario antes de enviar. */
    private static void programar(Cliente observador, Buzon panel, String id, Experimento prueba) throws Exception {
        observador.experimentar(id,prueba,1);
        panel.esperar("EVENTO",evento -> evento.campo(1).contains(prueba.nombre));
    }
    /** Comprueba que las conversaciones independientes no compartan reglas ni experimentos. */
    private static void probarRed() throws Exception {
        Buzon primero = new Buzon(), segundo = new Buzon(), tercero = new Buzon(), panel = new Buzon();
        try (Cliente luis = usuario("Luis",primero); Cliente ana = usuario("Ana",segundo); Cliente sol = usuario("Sol",tercero);
             Cliente observador = new Cliente("127.0.0.1",puerto,"","",false,CODIGO,huella -> true,panel)) {
            String privado = negociar(luis,sol,primero,tercero,opciones(0,false,false));
            String id = negociar(luis,ana,primero,segundo,opciones(63,true,true));
            comprobar(panel.esperar("SALA").campo(0).equals(id),"Aislamiento del observador");
            comprobar(!luis.sesion(privado).acuerdo.opciones().usa(CONFIDENCIALIDAD),"Independencia");
            observador.experimentar(id,Experimento.LEER,1);
            panel.esperar("EVENTO",evento -> evento.campo(1).contains("bloqueada"));
            programar(observador,panel,id,Experimento.ALTERAR);
            luis.enviar(privado,TEXTO,false,"");
            comprobar(Arrays.equals(tercero.recibir().claro(),TEXTO),"Entrega fuera del experimento");
            luis.enviar(id,TEXTO,false,"");
            comprobar(!segundo.recibir().valido(),"Ataque detectado");
            programar(observador,panel,id,Experimento.PERDER);
            Mensaje perdido = luis.enviar(id,TEXTO,false,"");
            comprobar(Arrays.equals(segundo.recibir().claro(),TEXTO),"Recuperación tras pérdida");
            Trama acuse = primero.esperar("ENTREGA",evento -> evento.campo(1).equals(perdido.id()));
            comprobar(Integer.parseInt(acuse.campo(4)) >= 2,"Hubo reenvío");
            programar(observador,panel,id,Experimento.DUPLICAR);
            luis.enviar(id,TEXTO,false,"");
            segundo.recibir();
            segundo.esperar("DUPLICADO");
            comprobar(segundo.mensajes.isEmpty(),"Deduplicación");
            programar(observador,panel,id,Experimento.FIRMA);
            luis.enviar(id,TEXTO,false,"");
            comprobar(segundo.recibir().estado().contains("Firma inválida"),"Firma manipulada");
            programar(observador,panel,id,Experimento.IDENTIDAD);
            luis.enviar(id,TEXTO,false,"");
            comprobar(segundo.recibir().estado().contains("Identidad inválida"),"Identidad ficticia");
            ByteArrayOutputStream memoria = new ByteArrayOutputStream();
            ImageIO.write(new BufferedImage(32,12,BufferedImage.TYPE_INT_ARGB),"PNG",memoria);
            byte[] imagen = memoria.toByteArray();
            var tarea = CompletableFuture.runAsync(() -> {
                try { luis.enviar(id,imagen,true,""); } catch (Exception error) { throw new CompletionException(error); }
            });
            ana.enviar(id,TEXTO,false,"");
            tarea.get(10,TimeUnit.SECONDS);
            comprobar(Arrays.equals(primero.recibir().claro(),TEXTO) && Arrays.equals(segundo.recibir().claro(),imagen),"Simultaneidad y archivo exacto");
            ana.cortarEnlace();
            segundo.esperar("ESTADO",evento -> evento.campo(0).startsWith("Desconectado"));
            ana.enviar(id,TEXTO,false,"");
            segundo.esperar("ESTADO",evento -> evento.campo(0).equals("Reconectado"));
            comprobar(Arrays.equals(primero.recibir().claro(),TEXTO),"Cola tras reconexión");
            String simple = negociar(luis,ana,primero,segundo,opciones(INTEGRIDAD,false,true));
            programar(observador,panel,simple,Experimento.RECALCULAR);
            luis.enviar(simple,TEXTO,false,"");
            Mensaje cambiado = segundo.recibir();
            comprobar(cambiado.valido() && !Arrays.equals(cambiado.claro(),TEXTO),"Hash público recalculado");
            String autenticado = negociar(luis,ana,primero,segundo,opciones(INTEGRIDAD,true,true));
            programar(observador,panel,autenticado,Experimento.RECALCULAR);
            luis.enviar(autenticado,TEXTO,false,"");
            comprobar(!segundo.recibir().valido(),"HMAC protege ante recálculo");
            observador.experimentar(autenticado,Experimento.ESCRIBIR,1);
            segundo.esperar("NOTA");
            observador.experimentar(privado,Experimento.LEER,1);
            comprobar(panel.esperar("ERROR").campo(0).contains("autorizada"),"Acceso a chat privado rechazado");
            for (int mascara = 0; mascara < 64; mascara++) {
                // Cada negociación genera varias órdenes. Espaciar los lotes respeta el límite
                // del servidor de 120 órdenes por cliente y segundo durante la prueba exhaustiva.
                if (mascara % 16 == 0) TimeUnit.SECONDS.sleep(1);
                Configuracion politica = opciones(mascara,true,false);
                String nuevo = luis.proponer("Ana",politica,"23","5","6","");
                Acuerdo oferta = Acuerdo.leer(segundo.esperar("PROPONER"));
                ana.aceptar(oferta,"15","");
                primero.esperar("ACTIVA",evento -> evento.campo(0).equals(nuevo));
                segundo.esperar("ACTIVA",evento -> evento.campo(0).equals(nuevo));
                Mensaje enviado = luis.enviar(nuevo,TEXTO,false,"");
                Mensaje recibido = segundo.recibir();
                comprobar(recibido.sesion().acuerdo.opciones().equals(politica) && Arrays.equals(recibido.claro(),TEXTO),
                        "Perfil negociado por TLS " + mascara);
                if (politica.usa(DISPONIBILIDAD)) primero.esperar("ENTREGA",evento -> evento.campo(1).equals(enviado.id()));
            }
            System.out.println("64 negociaciones TLS con entrega verificadas.");
        }
    }
    /** Comunica el caso que falla sin depender de la bandera -ea de la JVM. */
    private static void comprobar(boolean condicion, String caso) { if (!condicion) throw new AssertionError(caso); }
}
