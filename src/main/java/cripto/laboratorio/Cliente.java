package cripto.laboratorio;

import cripto.seguridad.Firmas;
import java.io.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Predicate;
import static cripto.laboratorio.Trama.*;
import static cripto.laboratorio.Configuracion.*;

/** Cliente sin dependencias de Swing. El receptor y la recuperación viven fuera del hilo de interfaz. */
public final class Cliente implements AutoCloseable {
    public interface Escucha {
        /** Recibe notificaciones públicas, solicitudes y eventos de entrega. */
        void evento(Trama evento);
        /** Recibe resultados locales de cifrado o verificación, vinculados a su conversación. */
        void mensaje(Mensaje mensaje);
    }
    private final String direccion;
    private final int puerto;
    private final Escucha escucha;
    private final KeyPair identidad;
    private final String observador;
    private final Map<String,Sesion> sesiones = new ConcurrentHashMap<>();
    private final Map<String,Pendiente> pendientes = new ConcurrentHashMap<>();
    private final Set<String> enLinea = ConcurrentHashMap.newKeySet();
    private final LinkedHashMap<String,String> recibidos = new LinkedHashMap<>();
    private final ScheduledExecutorService tareas = Executors.newScheduledThreadPool(2, trabajo -> {
        Thread hilo = new Thread(trabajo, "CipherApp · transporte");
        hilo.setDaemon(true);
        return hilo;
    });
    private volatile Canal canal;
    private volatile boolean cerrado;
    private String nombre, ficha, huella;

    /** Guarda la trama ya cifrada para reutilizar exactamente el identificador, IV y firma en cada reintento. */
    private static final class Pendiente {
        final Mensaje mensaje;
        final long inicio = System.nanoTime();
        int intentos;
        long siguiente;
        /** Mantiene los datos hasta el acuse, la caducidad o el cierre del acuerdo. */
        Pendiente(Mensaje mensaje) { this.mensaje = mensaje; }
    }
    /** Inicia un usuario con RSA local o un observador restringido por código. */
    public Cliente(String direccion, int puerto, String usuario, String clave, boolean registrar, String codigoObservador,
                   Predicate<String> verificarServidor, Escucha escucha) throws Exception {
        this.direccion = direccion;
        this.puerto = puerto;
        this.escucha = escucha;
        observador = codigoObservador;
        identidad = observador == null ? Firmas.generarLlaves() : null;
        Trama acceso = observador == null ? de(registrar ? "REGISTRAR" : "ENTRAR", usuario, clave, rsa())
                : de("OBSERVADOR", observador);
        canal = abrir(acceso, valor -> {
            if (!verificarServidor.test(valor)) return false;
            huella = valor;
            return true;
        });
        tareas.execute(this::escuchar);
        tareas.scheduleWithFixedDelay(this::recuperarPendientes, 200, 200, TimeUnit.MILLISECONDS);
    }
    /** Devuelve la clave pública RSA generada en esta instancia para comprobar su huella. */
    public String rsa() { return base64(identidad.getPublic().getEncoded()); }
    /** Nombre canónico del perfil tras autenticar la cuenta. */
    public String usuario() { return nombre; }
    /** Indicador de continuidad del enlace TLS. */
    public boolean conectado() { return canal != null && !cerrado; }
    /** Recupera un acuerdo por identificador, sin mezclar configuraciones de contactos diferentes. */
    public Sesion sesion(String id) { return sesiones.get(id); }

    /** Completa el acceso sólo después de que el servidor valide la cuenta o el permiso de observación. */
    private Canal abrir(Trama acceso, Predicate<String> confianza) throws Exception {
        Canal nuevo = Canal.conectar(direccion, puerto, confianza);
        try {
            nuevo.enviar(acceso);
            Trama saludo = nuevo.recibir();
            if (!saludo.tipo().equals("BIENVENIDA")) throw new IllegalArgumentException(saludo.campo(0));
            nombre = saludo.campo(0);
            ficha = saludo.campo(1);
            return nuevo;
        } catch (Exception error) { nuevo.close(); throw error; }
    }
    /** Publica una propuesta individual, conservando el exponente únicamente en esta sesión. */
    public String proponer(String destino, Configuracion opciones, String primo, String generador,
                           String exponente, String aporte) throws Exception {
        Sesion sesion = Sesion.proponer(nombre, destino, opciones, new DiffieHellman(primo, generador, exponente), identidad, aporte);
        String id = sesion.acuerdo.id();
        sesiones.put(id, sesion);
        try { transmitir(sesion.acuerdo.solicitud()); }
        catch (IOException error) { sesiones.remove(id); throw error; }
        return id;
    }
    /** Requiere decisión explícita del receptor y permite que elija el segundo exponente. */
    public void aceptar(Acuerdo propuesta, String exponente, String aporte) throws Exception {
        if (!nombre.equals(propuesta.destino())) throw new IllegalArgumentException("Invitación de otra cuenta.");
        Sesion sesion = Sesion.aceptar(propuesta, exponente, identidad, aporte);
        sesiones.put(propuesta.id(), sesion);
        transmitir(sesion.respuesta());
    }
    /** Revoca la invitación o cierra el acuerdo activo para ambos participantes. */
    public void rechazar(String id) throws IOException { transmitir(de("RECHAZAR", id)); }
    /** Programa una acción limitada a una conversación desde el rol de observación. */
    public void experimentar(String id, Experimento accion, int segundos) throws IOException {
        transmitir(de("PRUEBA", id, accion.name(), Integer.toString(segundos)));
    }
    /** Aplica la política antes del envío y sólo crea cola si se solicitó recuperación. */
    public synchronized Mensaje enviar(String id, byte[] claro, boolean imagen, String vector) throws Exception {
        Sesion sesion = sesiones.get(id);
        if (sesion == null || !sesion.activa()) throw new IllegalArgumentException("Primero deben confirmar el acuerdo.");
        if (!sesion.acuerdo.permite(nombre, true) || !sesion.acuerdo.permite(sesion.contacto(), false))
            throw new IllegalArgumentException("La conversación impide escribir o que el contacto lea este mensaje.");
        Mensaje mensaje = Mensaje.preparar(sesion, claro, imagen, vector);
        boolean recuperar = sesion.acuerdo.opciones().usa(DISPONIBILIDAD);
        if (recuperar && pendientes.size() >= 24) throw new IllegalStateException("Hay 24 envíos pendientes. Espera un acuse.");
        if (!recuperar) transmitir(mensaje.trama());
        escucha.mensaje(mensaje);
        if (recuperar) {
            pendientes.put(mensaje.id(), new Pendiente(mensaje));
            recuperarPendientes();
        }
        return mensaje;
    }
    /** Pausa los reintentos mientras el contacto está fuera de línea. El plazo máximo es de cinco minutos. */
    private synchronized void recuperarPendientes() {
        long ahora = System.nanoTime();
        for (var pendiente : pendientes.values()) {
            Mensaje mensaje = pendiente.mensaje;
            var opciones = mensaje.sesion().acuerdo.opciones();
            if (!mensaje.sesion().activa() || ahora - pendiente.inicio > TimeUnit.MINUTES.toNanos(5)) {
                resolver(mensaje.id(), "Caducado");
                continue;
            }
            if (ahora < pendiente.siguiente || !conectado() || !enLinea.contains(mensaje.sesion().contacto())) continue;
            if (pendiente.intentos > opciones.reintentos()) {
                resolver(mensaje.id(), "Sin acuse");
                continue;
            }
            try {
                transmitir(mensaje.trama());
                pendiente.intentos++;
                pendiente.siguiente = ahora + TimeUnit.SECONDS.toNanos(opciones.espera());
                escucha.evento(de("INTENTO", mensaje.sesion().acuerdo.id(), mensaje.id(), Integer.toString(pendiente.intentos)));
            } catch (IOException error) { cortarEnlace(); }
        }
    }
    /** Registra el tiempo total hasta el acuse o el agotamiento de los intentos. */
    private synchronized void resolver(String identificador, String resultado) {
        var pendiente = pendientes.remove(identificador);
        if (pendiente != null) escucha.evento(de("ENTREGA", pendiente.mensaje.sesion().acuerdo.id(), identificador, resultado,
                Long.toString((System.nanoTime() - pendiente.inicio) / 1_000_000), Integer.toString(pendiente.intentos)));
    }
    /** Gestiona lecturas y recuperación automática del transporte sin recrear secretos privados. */
    private void escuchar() {
        while (!cerrado) {
            try {
                Canal actual = canal;
                if (actual == null) { reconectar(); continue; }
                Trama entrada = actual.recibir();
                try { procesar(entrada); }
                catch (GeneralSecurityException | RuntimeException error) {
                    if (Set.of("ACEPTAR","CONFIRMAR","PROPONER").contains(entrada.tipo())) rechazar(entrada.campo(0));
                    escucha.evento(de("ERROR", "Se rechazó una operación. " + error.getMessage()));
                }
            } catch (IOException error) {
                cortarEnlace();
                canal = null;
                if (!cerrado) escucha.evento(de("ESTADO", "Desconectado · recuperando enlace"));
            }
        }
    }
    /** Reanuda con una ficha breve y la huella TLS fijada al entrar. */
    private void reconectar() {
        for (int intento = 0; intento < 30 && !cerrado; intento++) {
            try {
                Thread.sleep(Math.min(500L + intento * 500L, 4000L));
                Trama orden = observador == null ? de("REANUDAR", nombre, ficha, rsa()) : de("OBSERVADOR", observador);
                Canal nuevo = abrir(orden, huella::equals);
                if (cerrado) { nuevo.close(); return; }
                canal = nuevo;
                escucha.evento(de("ESTADO", "Reconectado"));
                return;
            } catch (InterruptedException fin) { Thread.currentThread().interrupt(); return; }
            catch (IllegalArgumentException fin) { break; }
            catch (Exception temporal) { /* Se respeta el intervalo de la siguiente tentativa. */ }
        }
        if (!cerrado) {
            escucha.evento(de("ERROR", "Sesión caducada o servidor inaccesible. Cierra la sesión y vuelve a entrar."));
            close();
        }
    }
    /** Responde al acuerdo y deriva claves en el cliente. Los eventos visuales se delegan a la interfaz. */
    private void procesar(Trama trama) throws IOException, GeneralSecurityException {
        switch (trama.tipo()) {
            case "PING" -> transmitir(de("PONG"));
            case "DIRECTORIO" -> {
                enLinea.clear();
                for (String contacto : trama.campo(0).split(",")) if (contacto.endsWith("+"))
                    enLinea.add(contacto.substring(0, contacto.length()-1));
                escucha.evento(trama);
            }
            case "PROPONER" -> { Acuerdo.leer(trama).verificarPropuesta(); escucha.evento(trama); }
            case "ACEPTAR" -> transmitir(sesiones.get(trama.campo(0)).confirmar(trama));
            case "CONFIRMAR" -> {
                sesiones.get(trama.campo(0)).comprobar("A", trama.campo(1));
                transmitir(de("LISTO", trama.campo(0)));
            }
            case "ACTIVA" -> { sesiones.get(trama.campo(0)).activar(true); escucha.evento(trama); }
            case "CERRADA" -> {
                Sesion sesion = sesiones.remove(trama.campo(0));
                if (sesion != null) sesion.activar(false);
                escucha.evento(trama);
            }
            case "MENSAJE" -> recibir(trama);
            case "ACUSE", "BLOQUEADO" -> {
                var pendiente = pendientes.get(trama.campo(1));
                if (pendiente != null && pendiente.mensaje.sesion().acuerdo.id().equals(trama.campo(0)))
                    resolver(trama.campo(1), trama.campo(2));
                if (trama.tipo().equals("BLOQUEADO")) escucha.evento(trama);
            }
            default -> escucha.evento(trama);
        }
    }
    /** Entrega una sola vez por identificador y emite el resultado real al simulador autorizado. */
    private void recibir(Trama trama) throws IOException {
        Sesion sesion = sesiones.get(trama.campo(0));
        if (sesion == null || !sesion.activa() || !sesion.acuerdo.permite(nombre, false)) return;
        String clave = trama.campo(0) + "/" + trama.campo(1);
        String estado = recibidos.get(clave);
        if (estado == null) {
            Mensaje mensaje = Mensaje.recibir(sesion, trama);
            estado = (mensaje.valido() ? "Aceptado · " : "Alteración detectada · ") + mensaje.estado();
            recibidos.put(clave, estado);
            if (recibidos.size() > 4096) recibidos.remove(recibidos.keySet().iterator().next());
            escucha.mensaje(mensaje);
        } else {
            estado = "Duplicado omitido · " + estado;
            escucha.evento(de("DUPLICADO", trama.campo(0), trama.campo(1)));
        }
        if (sesion.acuerdo.opciones().usa(DISPONIBILIDAD) || sesion.acuerdo.opciones().experimento())
            transmitir(de("ACUSE", trama.campo(0), trama.campo(1), estado));
    }
    /** Escribe sólo si existe una conexión autenticada. */
    private void transmitir(Trama trama) throws IOException {
        Canal actual = canal;
        if (actual == null || cerrado) throw new IOException("Conexión interrumpida.");
        actual.enviar(trama);
    }
    /** Corta sólo el transporte para ejercitar la recuperación de esta instancia. */
    public void cortarEnlace() { Canal actual = canal; if (actual != null) actual.close(); }
    /** Revoca la ficha, limpia pendientes y libera el hilo de escucha al cerrar sesión. */
    @Override public void close() {
        cerrado = true;
        Canal actual = canal;
        if (actual != null) {
            try { actual.enviar(de("SALIR")); } catch (IOException ignorada) { /* Sesión desconectada. */ }
            actual.close();
        }
        tareas.shutdownNow();
        sesiones.values().forEach(sesion -> sesion.activar(false));
        pendientes.clear();
    }
}
