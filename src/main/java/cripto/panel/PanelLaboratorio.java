package cripto.panel;

import cripto.laboratorio.*;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.concurrent.*;
import java.util.function.Consumer;
import static cripto.panel.Estilo.*;

/** Navegación, conexión TLS y coordinación de trabajos de los dos roles de CipherApp. */
final class PanelLaboratorio extends JPanel {
    static final Color ROJO = new Color(0xA93448), AMBAR = new Color(0x85540C);
    private final CardLayout tarjetas = new CardLayout();
    private final JPanel paginas = new JPanel(tarjetas);
    private final JLabel estado = nota("Laboratorio académico · usa cuentas y contenido de prueba.");
    private final JProgressBar progreso = new JProgressBar();
    private final JTextField direccion = new JTextField("127.0.0.1",22), puerto = new JTextField("8743",22), cuenta = new JTextField(22);
    private final JPasswordField clave = new JPasswordField(22);
    private final JButton entrar = boton("Iniciar sesión", true), registrar = boton("Registrarse", false);
    private final JLabel tituloAcceso = new JLabel(), etiquetaClave = rotulo("Contraseña"), etiquetaCuenta = rotulo("Usuario");
    final Path resultados;
    private boolean atacante;
    private int trabajos;
    private Cliente cliente;
    private JPanel vista;
    private JScrollPane desplazamientoSesion;
    private final JButton volver = boton("Volver", false);

    /** Prepara las tarjetas sin abrir conexiones hasta que se elija un rol. */
    PanelLaboratorio(Path resultados) {
        super(new BorderLayout(0, 8));
        this.resultados = resultados;
        setBorder(new EmptyBorder(14, 18, 12, 18));
        paginas.add(portada(), "inicio");
        paginas.add(new JScrollPane(acceso()), "acceso");
        add(paginas);
        JPanel pie = plano(new BorderLayout(8, 0), PAPEL);
        progreso.setPreferredSize(new Dimension(120, 10));
        progreso.setVisible(false);
        pie.add(estado);
        pie.add(progreso, BorderLayout.EAST);
        add(pie, BorderLayout.SOUTH);
    }
    /** Presenta las dos rutas con su alcance experimental. */
    private JPanel portada() {
        JPanel base = plano(new GridBagLayout(), PAPEL);
        JPanel centro = plano(new BorderLayout(0, 22), PAPEL);
        JPanel marca = plano(new BorderLayout(0, 6), PAPEL);
        JLabel titulo = new JLabel("CipherApp");
        titulo.setFont(titulo(48));
        marca.add(titulo);
        marca.add(new JLabel("Mensajería experimental   /   Seis pilares de seguridad"), BorderLayout.SOUTH);
        centro.add(marca, BorderLayout.NORTH);
        JPanel roles = plano(new GridLayout(1, 2, 16, 0), PAPEL);
        roles.add(rol(false, "Usuario", "Conversa, negocia la protección y verifica cada envío."));
        roles.add(rol(true, "Atacante", "Observa y modifica sólo chats autorizados en el laboratorio."));
        centro.add(roles);
        base.add(centro);
        return base;
    }
    /** Crea una tarjeta de entrada con un icono de la interfaz nativa. */
    private JPanel rol(boolean observar, String nombre, String texto) {
        JPanel tarjeta = tarjeta(new BorderLayout(0, 14));
        tarjeta.setPreferredSize(new Dimension(300, 202));
        JLabel titulo = new JLabel(nombre, UIManager.getIcon(observar ? "FileView.computerIcon" : "FileView.homeFolderIcon"), JLabel.LEFT);
        titulo.setIconTextGap(10);
        titulo.setForeground(observar ? new Color(0x58468A) : VERDE);
        titulo.setFont(titulo(27));
        tarjeta.add(titulo, BorderLayout.NORTH);
        tarjeta.add(new JLabel("<html><div style='width:178px'>" + texto + "</div></html>"));
        JButton abrir = boton(observar ? "Panel del atacante" : "Acceder como usuario", !observar);
        abrir.addActionListener(evento -> {
            atacante = observar;
            tituloAcceso.setText(observar ? "Acceso del atacante" : "Acceso de usuario");
            cuenta.setVisible(!observar);
            etiquetaCuenta.setVisible(!observar);
            registrar.setVisible(!observar);
            etiquetaClave.setText(observar ? "Código de observación del servidor" : "Contraseña · mínimo 8 caracteres");
            clave.setText("");
            tarjetas.show(paginas, "acceso");
            aviso("Compara la huella TLS con la que muestra el servidor.", GRIS);
        });
        tarjeta.add(abrir, BorderLayout.SOUTH);
        return tarjeta;
    }
    /** Crea el formulario compartido de conexión e inicio de sesión. */
    private JPanel acceso() {
        JPanel fondo = plano(new GridBagLayout(), PAPEL);
        JPanel formulario = tarjeta(new GridBagLayout());
        tituloAcceso.setFont(titulo(24));
        volver.addActionListener(evento -> tarjetas.show(paginas, "inicio"));
        entrar.addActionListener(evento -> conectar(false));
        registrar.addActionListener(evento -> conectar(true));
        GridBagConstraints posicion = new GridBagConstraints();
        posicion.gridy = 0;
        posicion.gridx = 0;
        posicion.fill = GridBagConstraints.HORIZONTAL;
        posicion.weightx = 1;
        posicion.insets = new Insets(3,3,3,3);
        for (Component campo : new Component[]{tituloAcceso,rotulo("Dirección IP o nombre del servidor"),direccion,
                rotulo("Puerto TCP"),puerto,etiquetaCuenta,cuenta,etiquetaClave,clave,fila(entrar,registrar,volver)}) {
            if (campo instanceof JTextField) campo.setPreferredSize(new Dimension(305,30));
            formulario.add(campo,posicion);
            posicion.gridy++;
        }
        fondo.add(formulario);
        return fondo;
    }
    /** Verifica la huella en el EDT mientras la negociación TLS sigue en el trabajador. */
    private boolean verificarServidor(String huella) {
        FutureTask<Boolean> decision = new FutureTask<>(() -> JOptionPane.showConfirmDialog(this,
                "Comprueba esta huella SHA-256 con la consola del servidor.\n" + huella +
                "\n¿Coincide con el servidor de la práctica?", "Identidad del servidor", JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION);
        SwingUtilities.invokeLater(decision);
        try { return decision.get(); } catch (Exception error) { return false; }
    }
    /** Captura los campos en Swing y realiza registro, conexión y generación RSA en segundo plano. */
    private void conectar(boolean registro) {
        if (!entrar.isEnabled()) return;
        String ip = direccion.getText().strip(), numero = puerto.getText().strip(), usuario = cuenta.getText().strip();
        String secreto = new String(clave.getPassword());
        clave.setText("");
        boolean observar = atacante;
        Puente puente = new Puente();
        entrar.setEnabled(false);
        registrar.setEnabled(false);
        volver.setEnabled(false);
        ejecutar("Conectando con el servidor…", () -> new Cliente(ip, Integer.parseInt(numero), usuario, secreto,
                registro, observar ? secreto : null, this::verificarServidor, puente), conexion -> {
            cliente = conexion;
            vista = observar ? new PanelAtacante(this, cliente) : new PanelUsuario(this, cliente);
            vista.setPreferredSize(new Dimension(710,405));
            desplazamientoSesion = new JScrollPane(vista);
            desplazamientoSesion.setBorder(null);
            desplazamientoSesion.getVerticalScrollBar().setUnitIncrement(20);
            paginas.add(desplazamientoSesion, "sesion");
            tarjetas.show(paginas, "sesion");
            aviso("Conectado a " + ip + " · TLS 1.3", VERDE);
            puente.iniciar((Cliente.Escucha) vista);
        }, () -> { entrar.setEnabled(true); registrar.setEnabled(true); volver.setEnabled(true); });
    }
    /** Encola los eventos de arranque y confina todas las modificaciones visuales al EDT. */
    private final class Puente implements Cliente.Escucha {
        private final ArrayList<Consumer<Cliente.Escucha>> espera = new ArrayList<>();
        private Cliente.Escucha destino;
        /** Entrega el directorio inicial incluso si llegó antes de que terminara la creación del panel. */
        void iniciar(Cliente.Escucha receptor) {
            destino = receptor;
            espera.forEach(accion -> accion.accept(destino));
            espera.clear();
        }
        /** Descarta eventos tardíos de una sesión ya cerrada. */
        private void emitir(Consumer<Cliente.Escucha> accion) {
            SwingUtilities.invokeLater(() -> {
                if (destino == null) espera.add(accion);
                else if (destino == vista) accion.accept(destino);
            });
        }
        /** Separa los avisos de transporte de los exclusivos de cada rol. */
        public void evento(Trama trama) {
            emitir(destino -> {
                if (trama.tipo().equals("ERROR")) aviso(trama.campo(0), ROJO);
                else if (trama.tipo().equals("ESTADO")) aviso(trama.campo(0), cliente.conectado() ? VERDE : AMBAR);
                destino.evento(trama);
            });
        }
        /** Entrega los resultados ya procesados a la vista correcta. */
        public void mensaje(Mensaje mensaje) { emitir(destino -> destino.mensaje(mensaje)); }
    }
    /** Libera el historial de este panel y cierra el transporte sin detener la ventana. */
    void desconectar() {
        Cliente anterior = cliente;
        paginas.remove(desplazamientoSesion);
        desplazamientoSesion = null;
        vista = null;
        cliente = null;
        tarjetas.show(paginas, "inicio");
        ejecutar("Cerrando sesión…", () -> { anterior.close(); return true; }, ignorado -> aviso("Sesión cerrada.", GRIS));
    }
    /** Presenta estados y errores con texto completo accesible al colocar el puntero. */
    void aviso(String mensaje, Color color) {
        estado.setText(mensaje);
        estado.setToolTipText(mensaje);
        estado.setForeground(color);
    }
    /** Muestra actividad mientras una tarea de red o de cifrado se ejecuta fuera del EDT. */
    <T> void ejecutar(String motivo, Callable<T> tarea, Consumer<T> finalizado) {
        ejecutar(motivo, tarea, finalizado, () -> {});
    }
    /** Restaura los controles incluso si falla la operación. */
    <T> void ejecutar(String motivo, Callable<T> tarea, Consumer<T> finalizado, Runnable restaurar) {
        trabajos++;
        progreso.setIndeterminate(true);
        progreso.setVisible(true);
        aviso(motivo, GRIS);
        JPanel original = vista;
        new SwingWorker<T,Void>() {
            /** Ejecuta el cálculo en un hilo auxiliar del grupo SwingWorker. */
            protected T doInBackground() throws Exception { return tarea.call(); }
            /** Entrega el resultado en el EDT y evita publicar datos en otra sesión. */
            protected void done() {
                try {
                    T valor = get();
                    if (original == vista) { aviso("Listo.", VERDE); finalizado.accept(valor); }
                } catch (Exception error) {
                    Throwable causa = error.getCause() == null ? error : error.getCause();
                    if (vista == original) aviso("Operación fallida · " + (causa instanceof NumberFormatException ?
                            "Revisa los campos numéricos." : causa.getMessage()), ROJO);
                } finally {
                    restaurar.run();
                    progreso.setVisible(--trabajos > 0);
                    progreso.setIndeterminate(trabajos > 0);
                }
            }
        }.execute();
    }
    /** Área de texto seleccionable para evidencia extensa, con ajuste de línea sin interpretar HTML. */
    static JTextArea informe(String texto, int filas, int columnas) {
        JTextArea area = new JTextArea(texto, filas, columnas);
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFont(BASE.deriveFont(13f));
        area.setForeground(TINTA);
        area.setBorder(new EmptyBorder(8, 10, 8, 10));
        return area;
    }
}
