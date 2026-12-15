package cripto.laboratorio;

import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.security.*;
import java.security.cert.*;
import java.util.function.Predicate;
import cripto.seguridad.Integridad;

/** Transporte TCP/TLS. La huella se confirma antes de transmitir una sola credencial. */
public final class Canal implements Closeable {
    private final SSLSocket socket;
    private final DataInputStream entrada;
    private final DataOutputStream salida;

    /** Prepara la sesión TLS 1.3 y límites de inactividad para detectar conexiones rotas. */
    public Canal(SSLSocket socket) throws IOException {
        this.socket = socket;
        socket.setSoTimeout(18000);
        socket.setEnabledProtocols(new String[]{"TLSv1.3"});
        socket.startHandshake();
        entrada = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
        salida = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
    }

    /** Comprueba el certificado autofirmado por su SHA-256, fijado para todas las reconexiones. */
    public static Canal conectar(String direccion, int puerto, Predicate<String> aprobar) throws Exception {
        X509TrustManager confianza = new X509TrustManager() {
            /** El servidor emplea una identidad propia, sin una CA de Internet. */
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            /** Este contexto sólo se utiliza en modo cliente. */
            public void checkClientTrusted(X509Certificate[] cadena, String tipo) throws CertificateException {
                throw new CertificateException("Canal de cliente");
            }
            /** La coincidencia de la huella y la vigencia son necesarias para aceptar la sesión. */
            public void checkServerTrusted(X509Certificate[] cadena, String tipo) throws CertificateException {
                cadena[0].checkValidity();
                if (!aprobar.test(Integridad.SHA_256.huella(cadena[0].getEncoded())))
                    throw new CertificateException("Huella del servidor rechazada.");
            }
        };
        SSLContext contexto = SSLContext.getInstance("TLS");
        contexto.init(null, new TrustManager[]{confianza}, new SecureRandom());
        SSLSocket socket = (SSLSocket) contexto.getSocketFactory().createSocket();
        try {
            socket.connect(new InetSocketAddress(direccion, puerto), 6000);
            return new Canal(socket);
        } catch (Exception error) { socket.close(); throw error; }
    }
    /** Serializa escrituras concurrentes para que los paquetes no se entremezclen. */
    public synchronized void enviar(Trama trama) throws IOException { trama.escribir(salida); }
    /** Lee una trama completa o propaga la desconexión al manejador. */
    public Trama recibir() throws IOException { return Trama.leer(entrada); }
    /** Libera los dos flujos y desbloquea al receptor. */
    @Override public void close() {
        try { socket.close(); } catch (IOException ignorada) { /* Canal ya desconectado. */ }
    }
}
