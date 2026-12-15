package cripto.servidor;

import cripto.laboratorio.*;
import javax.net.ssl.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import static cripto.laboratorio.Trama.*;
import static cripto.laboratorio.Configuracion.*;

/** Servidor de retransmisión con cuentas persistentes y sesiones efímeras, sin secretos DH. */
public final class Servidor implements AutoCloseable {
    private final SSLServerSocket escucha;
    private final Cuentas cuentas;
    private final String codigo;
    private final Map<String,Conexion> conectados = new HashMap<>();
    private final Set<Conexion> observadores = new HashSet<>();
    private final Map<String,Sala> salas = new HashMap<>();
    private final Map<String,String> fichas = new HashMap<>();
    private final ExecutorService trabajadores = Executors.newCachedThreadPool();
    private final ScheduledExecutorService reloj = Executors.newSingleThreadScheduledExecutor();
    private final Semaphore capacidad = new Semaphore(40);
    private final Map<String,Long> intentos = new ConcurrentHashMap<>();

    /** Inicia un servidor local por defecto. Docker limita la publicación al adaptador indicado por Compose. */
    public static void main(String[] argumentos) throws Exception {
        Path ruta = Path.of(System.getenv().getOrDefault("CIPHER_DATOS", "datos-laboratorio"));
        Files.createDirectories(ruta);
        Path codigoArchivo = ruta.resolve("codigo-observador");
        if (!Files.exists(codigoArchivo)) Files.writeString(codigoArchivo, UUID.randomUUID().toString(), StandardOpenOption.CREATE_NEW);
        Servidor servidor = new Servidor(ruta, System.getenv().getOrDefault("CIPHER_ESCUCHA", "127.0.0.1"),
                Integer.parseInt(System.getenv().getOrDefault("CIPHER_PUERTO", "8743")), Files.readString(codigoArchivo).strip());
        Runtime.getRuntime().addShutdownHook(new Thread(servidor::close));
        System.out.println("CipherApp en puerto " + servidor.puerto() + ". Código del panel del atacante = " + servidor.codigo);
        servidor.atender();
    }

    /** Configura el almacén, TLS y el latido que detecta enlaces rotos. */
    public Servidor(Path datos, String direccion, int puerto, String codigo) throws Exception {
        this.codigo = codigo;
        escucha = IdentidadServidor.abrir(datos, direccion, puerto);
        cuentas = new Cuentas(datos);
        reloj.scheduleAtFixedRate(this::latido, 4, 4, TimeUnit.SECONDS);
    }
    /** Obtiene el puerto efectivo, incluido el asignado automáticamente en las pruebas. */
    public int puerto() { return escucha.getLocalPort(); }
    /** Admite un número acotado de conexiones. Cada lector tiene un escritor con cola independiente. */
    public void atender() throws IOException {
        while (!escucha.isClosed()) {
            try {
                SSLSocket socket = (SSLSocket) escucha.accept();
                if (capacidad.tryAcquire()) trabajadores.execute(() -> atenderCliente(socket));
                else socket.close();
            } catch (IOException error) { if (!escucha.isClosed()) throw error; }
        }
    }

    /** Un escritor lento nunca retiene el monitor de enrutamiento. */
    private static final class Conexion {
        final Canal canal;
        final String nombre, rsa;
        final BlockingQueue<Trama> cola = new ArrayBlockingQueue<>(32);
        /** Asocia el nombre real y la clave RSA de la sesión al transporte autenticado. */
        Conexion(Canal canal, String nombre, String rsa) { this.canal = canal; this.nombre = nombre; this.rsa = rsa; }
        /** Acota la cola y cierra conexiones que ya no leen. */
        void enviar(Trama trama) { if (!cola.offer(trama)) canal.close(); }
        /** Mantiene el orden de las tramas incluso con remitentes concurrentes. */
        void escribir() {
            try {
                while (true) canal.enviar(cola.take());
            } catch (InterruptedException fin) { Thread.currentThread().interrupt(); }
            catch (IOException error) { canal.close(); }
        }
    }

    /** Procesa primero el acceso y limita frecuencia y tamaño antes de enrutar comandos. */
    private void atenderCliente(SSLSocket socket) {
        Conexion conexion = null;
        Future<?> escritor = null;
        try (socket; Canal canal = new Canal(socket)) {
            try {
                Trama acceso = canal.recibir();
                String direccion = socket.getInetAddress().getHostAddress();
                long ahora = System.currentTimeMillis();
                if (intentos.getOrDefault(direccion, 0L) > ahora) throw new IllegalArgumentException("Espera un momento antes de reintentar.");
                try { conexion = autenticar(canal, acceso); }
                catch (Exception error) { intentos.put(direccion, ahora + 800); throw error; }
            } catch (Exception error) {
                canal.enviar(de("ERROR", error instanceof IllegalArgumentException ? error.getMessage() : "Acceso rechazado."));
                return;
            }
            escritor = trabajadores.submit(conexion::escribir);
            long segundo = 0, bytes = 0;
            int ordenes = 0;
            while (true) {
                Trama trama = canal.recibir();
                long actual = System.currentTimeMillis() / 1000;
                if (actual != segundo) { ordenes = 0; bytes = 0; segundo = actual; }
                bytes += trama.datos().length;
                if (++ordenes > 120 || bytes > 16L * MAXIMO) throw new IOException("Límite de tráfico.");
                if (trama.tipo().equals("SALIR")) { retirar(conexion, true); return; }
                if (trama.tipo().equals("PONG")) continue;
                try { procesar(conexion, trama); }
                catch (RuntimeException error) {
                    conexion.enviar(de("ERROR", error instanceof IllegalArgumentException && error.getMessage() != null
                            ? error.getMessage() : "Orden inválida."));
                }
            }
        } catch (IOException error) { /* El cliente recuperará la sesión si sigue abierto. */ }
        finally {
            if (escritor != null) escritor.cancel(true);
            if (conexion != null) retirar(conexion, false);
            capacidad.release();
        }
    }

    /** Separa el código de observación de las cuentas de usuario y de las fichas breves de recuperación. */
    private Conexion autenticar(Canal canal, Trama acceso) throws Exception {
        if (acceso.tipo().equals("OBSERVADOR")) {
            exigir(!codigo.isBlank() && comparar(codigo, acceso.campo(0)), "Código de observador incorrecto.");
            Conexion observador = new Conexion(canal, "", "");
            synchronized (this) {
                observador.enviar(de("BIENVENIDA", "", ""));
                observadores.add(observador);
                for (Sala sala : salas.values()) if (sala.visible()) observador.enviar(sala.anuncio());
            }
            return observador;
        }
        boolean recuperar = acceso.tipo().equals("REANUDAR");
        exigir(recuperar || Set.of("REGISTRAR", "ENTRAR").contains(acceso.tipo()), "Acceso inválido.");
        String rsa = acceso.campo(2);
        cripto.seguridad.Firmas.importarPublica(decodificar(rsa));
        String nombre = recuperar ? acceso.campo(0) : cuentas.identificar(acceso.campo(0), acceso.campo(1), acceso.tipo().equals("REGISTRAR"));
        synchronized (this) {
            String ficha = fichas.get(nombre);
            if (recuperar) {
                exigir(ficha != null && comparar(ficha, acceso.campo(1)), "Sesión caducada. Inicia sesión de nuevo.");
                Conexion anterior = conectados.get(nombre);
                if (anterior != null) anterior.canal.close();
            } else {
                exigir(!conectados.containsKey(nombre), "La cuenta ya está conectada.");
                cerrarSalas(nombre);
                ficha = UUID.randomUUID().toString();
                fichas.put(nombre, ficha);
            }
            Conexion conexion = new Conexion(canal, nombre, rsa);
            conexion.enviar(de("BIENVENIDA", nombre, ficha));
            conectados.put(nombre, conexion);
            difundirDirectorio();
            return conexion;
        }
    }

    /** Compara fichas de transporte sin detenerse en el primer carácter diferente. */
    private static boolean comparar(String esperado, String recibido) {
        return MessageDigest.isEqual(esperado.getBytes(StandardCharsets.UTF_8), recibido.getBytes(StandardCharsets.UTF_8));
    }
    /** Rechaza una operación con un mensaje para el usuario, sin desconectar otras sesiones. */
    private static void exigir(boolean permitido, String causa) { if (!permitido) throw new IllegalArgumentException(causa); }

    /** Las operaciones de una sala se serializan y sólo pueden llevarlas a cabo los dos extremos registrados. */
    private synchronized void procesar(Conexion cuenta, Trama trama) {
        if (observadores.contains(cuenta)) { experimentar(cuenta, trama); return; }
        exigir(conectados.get(cuenta.nombre) == cuenta, "Sesión reemplazada.");
        String id = trama.campo(0);
        if (trama.tipo().equals("PROPONER")) {
            Acuerdo acuerdo = Acuerdo.leer(trama);
            exigir(acuerdo.origen().equals(cuenta.nombre) && cuenta.rsa.equals(acuerdo.rsaA())
                    && !cuenta.nombre.equals(acuerdo.destino()), "Identidad de propuesta inválida.");
            exigir(!salas.containsKey(id) && salas.size() < 96, "Identificador ya usado o límite de salas.");
            Conexion invitado = conectado(acuerdo.destino());
            salas.put(id, new Sala(acuerdo));
            invitado.enviar(acuerdo.solicitud());
            return;
        }
        Sala sala = salas.get(id);
        exigir(sala != null, "El acuerdo ya no existe.");
        String otro = sala.acuerdo.otro(cuenta.nombre);
        boolean origen = sala.acuerdo.origen().equals(cuenta.nombre);
        switch (trama.tipo()) {
            case "RECHAZAR" -> cerrar(sala, "Se rechazó o canceló el acuerdo.");
            case "ACEPTAR" -> {
                exigir(!origen && sala.fase == 0 && cuenta.rsa.equals(trama.campo(2)), "Aceptación inválida.");
                Conexion iniciador = conectado(otro);
                sala.publicaB = trama.campo(1);
                sala.rsaB = trama.campo(2);
                sala.fase = 1;
                iniciador.enviar(trama);
            }
            case "CONFIRMAR" -> {
                exigir(origen && sala.fase == 1, "Confirmación inesperada.");
                conectado(otro).enviar(trama);
                sala.fase = 2;
            }
            case "LISTO" -> {
                exigir(!origen && sala.fase == 2, "Falta confirmar el acuerdo.");
                Conexion iniciador = conectado(otro);
                for (Sala anterior : List.copyOf(salas.values())) {
                    if (anterior.fase == 3 && anterior.mismosParticipantes(sala)) cerrar(anterior, "Configuración sustituida de común acuerdo.");
                }
                sala.fase = 3;
                cuenta.enviar(de("ACTIVA", id));
                iniciador.enviar(de("ACTIVA", id));
                if (sala.visible()) observadores.forEach(observador -> observador.enviar(sala.anuncio()));
                registrar(id, "Conversación establecida");
            }
            case "MENSAJE" -> {
                exigir(sala.fase == 3 && cuenta.nombre.equals(trama.campo(2)), "Remitente o sesión inválidos.");
                exigir(trama.campos().size() == 8 && trama.datos().length > 0, "Mensaje inválido.");
                exigir(Set.of("texto","imagen").contains(trama.campo(3)) && trama.campo(4).length() <= 24
                        && trama.campo(5).length() <= 88 && trama.campo(6).length() <= 1024 && trama.campo(7).length() <= 44,
                        "Cabecera del mensaje inválida.");
                UUID.fromString(trama.campo(1));
                if (!sala.acuerdo.permite(cuenta.nombre, true) || !sala.acuerdo.permite(otro, false)) {
                    cuenta.enviar(de("BLOQUEADO", id, trama.campo(1), "Lectura o escritura denegada."));
                    evento(sala, "Operación bloqueada · permisos de participantes.");
                    return;
                }
                entregar(sala, trama, otro);
            }
            case "ACUSE" -> {
                exigir(sala.fase == 3 && trama.datos().length == 0 && trama.campos().size() == 3
                        && trama.campo(2).length() <= 200 && cuenta.nombre.equals(sala.receptores.get(trama.campo(1))),
                        "Acuse ajeno o fuera de plazo.");
                Conexion remoto = conectados.get(otro);
                if (remoto != null && sala.acuerdo.opciones().usa(DISPONIBILIDAD)) remoto.enviar(trama);
                evento(sala, "Receptor · " + trama.campo(1) + " · " + trama.campo(2));
                Experimento prueba = sala.pruebas.remove(trama.campo(1));
                if (prueba != null) {
                    String resultado;
                    if (prueba == Experimento.PERDER || prueba == Experimento.INTERRUMPIR)
                        resultado = "Entrega recuperada · llegó el acuse del mismo identificador después de la pérdida.";
                    else if (trama.campo(2).startsWith("Aceptado"))
                        resultado = "Vulnerabilidad demostrada · el receptor aceptó el envío modificado por " + prueba.nombre + ".";
                    else resultado = "Alteración detectada · el receptor rechazó el cambio de " + prueba.nombre + ".";
                    evento(sala, resultado);
                }
            }
            default -> throw new IllegalArgumentException("Comando no permitido.");
        }
    }

    /** Consume la práctica programada sólo en la sala seleccionada y transmite evidencia observable. */
    private void entregar(Sala sala, Trama original, String destino) {
        String id = sala.acuerdo.id();
        if (sala.visible()) observar(original, "ORIGINAL");
        if (System.currentTimeMillis() < sala.pausaHasta) {
            sala.anotar(original,Experimento.INTERRUMPIR);
            evento(sala, "Interrupción activa · descartado " + original.campo(1));
            return;
        }
        Experimento accion = sala.accion;
        sala.accion = null;
        if (accion == Experimento.PERDER) {
            sala.anotar(original,accion);
            evento(sala, "Pérdida simulada · " + original.campo(1) + " descartado. Observa el reintento.");
            return;
        }
        if (accion == Experimento.RETRASAR) {
            exigir(sala.retenidos < 3, "Máximo de mensajes retenidos.");
            sala.retenidos++;
            reloj.schedule(() -> {
                synchronized (this) {
                    sala.retenidos--;
                    if (salas.get(id) == sala) transmitir(sala, original, destino);
                }
            }, sala.segundos, TimeUnit.SECONDS);
            evento(sala, "Retención programada · " + sala.segundos + " s.");
            return;
        }
        Trama copia = accion == null ? original : Intermediario.alterar(sala.acuerdo, original, accion);
        if (!original.campos().equals(copia.campos()) || !Arrays.equals(original.datos(),copia.datos())) sala.anotar(original,accion);
        if (accion != null) {
            if (accion == Experimento.FIRMA && original.campo(6).isEmpty()) evento(sala, "Experimento no aplicable · no hay firma.");
            else evento(sala, accion.nombre + " · se espera la comprobación del receptor.");
        }
        transmitir(sala, copia, destino);
        if (accion == Experimento.DUPLICAR) transmitir(sala, copia, destino);
    }
    /** Si el receptor está ausente se deja la recuperación al emisor con acuse habilitado. */
    private void transmitir(Sala sala, Trama trama, String destino) {
        Conexion receptor = conectados.get(destino);
        if (receptor == null) { evento(sala, "Sin entrega · destinatario desconectado."); return; }
        sala.receptores.put(trama.campo(1),destino);
        if (sala.receptores.size() > 256) sala.receptores.remove(sala.receptores.keySet().iterator().next());
        receptor.enviar(trama);
        if (sala.visible()) {
            sala.ultima = trama;
            observar(trama, "OBSERVADO");
        }
    }
    /** Sólo recibe órdenes del panel autenticado y referidas a una conversación con consentimiento bilateral. */
    private void experimentar(Conexion observador, Trama trama) {
        Sala sala = salas.get(trama.campo(0));
        exigir(trama.tipo().equals("PRUEBA") && sala != null && sala.visible(), "Conversación no autorizada.");
        Experimento accion = Experimento.valueOf(trama.campo(1));
        int segundos = Integer.parseInt(trama.campo(2));
        exigir(segundos >= 1 && segundos <= 10, "Usa entre 1 y 10 segundos.");
        switch (accion) {
            case INTERRUMPIR -> {
                sala.pausaHasta = System.currentTimeMillis() + segundos * 1000L;
                evento(sala, "Interrupción durante " + segundos + " s.");
            }
            case LEER, ESCRIBIR -> {
                boolean escribir = accion == Experimento.ESCRIBIR;
                if (!sala.acuerdo.permite("Tercero ficticio", escribir)) {
                    evento(sala, "Operación bloqueada · política de acceso rechazó al tercero ficticio.");
                } else if (escribir) {
                    Conexion destino = conectado(sala.acuerdo.destino());
                    destino.enviar(de("NOTA", sala.acuerdo.id(), "Tercero ficticio · escritura experimental autorizada por la política."));
                    evento(sala, "Vulnerabilidad demostrada · nota ficticia insertada en el panel del invitado.");
                } else if (sala.ultima == null) evento(sala, "Experimento no aplicable · primero envía un mensaje.");
                else {
                    observador.enviar(new Trama("OBSERVADO", sala.ultima.campos(), sala.ultima.datos()));
                    evento(sala, "Vulnerabilidad demostrada · el tercero leyó " + sala.ultima.datos().length + " bytes de aplicación.");
                }
            }
            case OBSERVAR, COMPARAR, EVIDENCIA, SUSTITUIR_DH -> throw new IllegalArgumentException("Práctica de análisis local.");
            default -> {
                exigir(sala.accion == null, "Ya hay una acción pendiente para el próximo mensaje.");
                sala.accion = accion;
                sala.segundos = segundos;
                evento(sala, accion.nombre + " · pendiente del siguiente envío.");
            }
        }
    }
    /** Envía sólo las tramas experimentales, nunca credenciales ni pruebas de confirmación de DH. */
    private void observar(Trama mensaje, String tipo) {
        observadores.forEach(observador -> observador.enviar(new Trama(tipo, mensaje.campos(), mensaje.datos())));
    }
    /** Registra únicamente metadatos y notifica a los observadores autorizados. */
    private void evento(Sala sala, String texto) {
        if (!sala.visible()) return;
        registrar(sala.acuerdo.id(), texto);
        observadores.forEach(observador -> observador.enviar(de("EVENTO", sala.acuerdo.id(), texto)));
    }
    /** Escribe el historial técnico en la salida capturada por Docker. */
    private static void registrar(String id, String texto) {
        System.out.println(java.time.Instant.now() + " [" + id + "] " + texto.replaceAll("[\\p{Cntrl}]", " "));
    }
    /** Exige un interlocutor en línea durante el intercambio. */
    private Conexion conectado(String nombre) {
        Conexion resultado = conectados.get(nombre);
        exigir(resultado != null, "El contacto está desconectado.");
        return resultado;
    }
    /** Actualiza presencia sin incluir al observador en el directorio. */
    private void difundirDirectorio() {
        StringJoiner lista = new StringJoiner(",");
        for (String nombre : cuentas.nombres()) lista.add(nombre + (conectados.containsKey(nombre) ? "+" : "-"));
        conectados.values().forEach(cliente -> cliente.enviar(de("DIRECTORIO", lista.toString())));
        for (Sala sala : salas.values()) if (sala.visible()) observadores.forEach(cliente -> cliente.enviar(sala.anuncio()));
    }
    /** El cierre explícito revoca la sesión. Un corte de red conserva cinco minutos para reanudarla. */
    private synchronized void retirar(Conexion conexion, boolean salir) {
        if (observadores.remove(conexion) || !conectados.remove(conexion.nombre, conexion)) return;
        if (salir) {
            fichas.remove(conexion.nombre);
            cerrarSalas(conexion.nombre);
        } else {
            String ficha = fichas.get(conexion.nombre);
            if (!reloj.isShutdown()) reloj.schedule(() -> {
                synchronized (this) {
                    if (!conectados.containsKey(conexion.nombre) && fichas.remove(conexion.nombre, ficha)) cerrarSalas(conexion.nombre);
                }
            }, 5, TimeUnit.MINUTES);
        }
        difundirDirectorio();
    }
    /** Revoca exclusivamente los acuerdos asociados a la cuenta. */
    private void cerrarSalas(String nombre) {
        for (Sala sala : List.copyOf(salas.values()))
            if (sala.acuerdo.origen().equals(nombre) || sala.acuerdo.destino().equals(nombre)) cerrar(sala, "Sesión finalizada.");
    }
    /** Invalida acciones pendientes, libera adjuntos y retira la sala en todos los paneles. */
    private void cerrar(Sala sala, String motivo) {
        salas.remove(sala.acuerdo.id());
        Trama fin = de("CERRADA", sala.acuerdo.id(), motivo);
        for (String nombre : List.of(sala.acuerdo.origen(), sala.acuerdo.destino())) {
            if (conectados.containsKey(nombre)) conectados.get(nombre).enviar(fin);
        }
        if (sala.visible()) observadores.forEach(cliente -> cliente.enviar(fin));
    }
    /** Detecta desconexiones y caduca negociaciones sin respuesta. */
    private synchronized void latido() {
        conectados.values().forEach(cuenta -> cuenta.enviar(de("PING")));
        observadores.forEach(cuenta -> cuenta.enviar(de("PING")));
        for (Sala sala : List.copyOf(salas.values())) if (sala.fase < 3 && System.currentTimeMillis() > sala.vence)
            cerrar(sala, "Solicitud caducada.");
        intentos.values().removeIf(limite -> limite < System.currentTimeMillis());
    }
    /** Termina las conexiones y los temporizadores al detener el contenedor. */
    @Override public synchronized void close() {
        try { escucha.close(); } catch (IOException ignorada) { /* Ya cerrado. */ }
        conectados.values().forEach(cuenta -> cuenta.canal.close());
        observadores.forEach(cuenta -> cuenta.canal.close());
        reloj.shutdownNow();
        trabajadores.shutdownNow();
    }

    /** Estado público transitorio con el consentimiento y los límites exclusivos de un chat. */
    private final class Sala {
        final Acuerdo acuerdo;
        final Map<String,String> receptores = new LinkedHashMap<>();
        final Map<String,Experimento> pruebas = new LinkedHashMap<>();
        final long vence = System.currentTimeMillis() + 180000;
        int fase, segundos, retenidos;
        String publicaB, rsaB;
        long pausaHasta;
        Experimento accion;
        Trama ultima;
        /** Asocia la sala a una solicitud que aún requiere la aceptación del otro extremo. */
        Sala(Acuerdo acuerdo) { this.acuerdo = acuerdo; }
        /** Liga evidencia a un acuse real y limita los experimentos pendientes sin guardar copias del claro. */
        void anotar(Trama envio, Experimento prueba) {
            pruebas.put(envio.campo(1),prueba);
            if (pruebas.size() > 64) pruebas.remove(pruebas.keySet().iterator().next());
        }
        /** La observación se habilita después de la confirmación bilateral. */
        boolean visible() { return fase == 3 && acuerdo.opciones().experimento(); }
        /** Reconoce reconfiguraciones aunque el nuevo proponente sea el invitado anterior. */
        boolean mismosParticipantes(Sala otra) {
            return Set.of(acuerdo.origen(), acuerdo.destino()).equals(Set.of(otra.acuerdo.origen(), otra.acuerdo.destino()));
        }
        /** Publica únicamente parámetros del intercambio y estado de presencia. */
        Trama anuncio() {
            var campos = new ArrayList<>(acuerdo.solicitud().campos());
            campos.add(publicaB);
            campos.add(rsaB);
            campos.add(conectados.containsKey(acuerdo.origen()) && conectados.containsKey(acuerdo.destino()) ? "En línea" : "Interrumpida");
            return new Trama("SALA", campos, new byte[0]);
        }
    }
}
