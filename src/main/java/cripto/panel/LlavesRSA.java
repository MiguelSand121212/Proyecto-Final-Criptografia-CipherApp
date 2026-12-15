package cripto.panel;

import cripto.seguridad.Firmas;
import cripto.seguridad.Integridad;
import javax.swing.*;
import java.awt.*;
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.RSAKey;

/** La pareja generada se mantiene en esta ventana. Se puede cargar sólo la pública del destinatario. */
final class LlavesRSA extends JPanel {
    private PublicKey publica;
    private PrivateKey privada;
    private final JLabel identificador = Estilo.nota("Elige o genera una llave RSA.");
    private final JButton guardarPublica = Estilo.boton("Guardar pública…", false);
    private final JButton guardarPrivada = Estilo.boton("Guardar privada…", false);

    LlavesRSA(JPanel taller, JLabel estado) {
        setLayout(new GridLayout(0, 1, 0, 3));
        setOpaque(false);
        JButton generar = Estilo.boton("Generar par RSA", false);
        JButton abrirPublica = Estilo.boton("Abrir pública…", false);
        JButton abrirPrivada = Estilo.boton("Abrir privada…", false);
        for (var control : new Component[]{identificador, generar, abrirPublica, abrirPrivada, guardarPublica, guardarPrivada}) add(control);
        generar.addActionListener(e -> Trabajo.iniciar(taller, estado, "Generando par RSA de 3072 bits…",
                Firmas::generarLlaves, par -> { asignar(par); estado.setText("Par RSA listo. Guarda las llaves para otra sesión."); }));
        abrirPublica.addActionListener(e -> importar(taller, estado, false));
        abrirPrivada.addActionListener(e -> importar(taller, estado, true));
        guardarPublica.addActionListener(e -> guardar(taller, estado, false));
        guardarPrivada.addActionListener(e -> guardar(taller, estado, true));
        actualizar();
    }

    private void asignar(KeyPair par) {
        publica = par.getPublic();
        privada = par.getPrivate();
        actualizar();
    }

    PublicKey publica() {
        if (publica == null) throw new IllegalStateException("Genera un par RSA o abre la llave pública del destinatario.");
        return publica;
    }

    PrivateKey privada() {
        if (privada == null) throw new IllegalStateException("Abre la llave privada correspondiente a este paquete.");
        return privada;
    }

    private void actualizar() {
        guardarPublica.setEnabled(publica != null);
        guardarPrivada.setEnabled(privada != null);
        if (publica != null) {
            String id = Integridad.SHA_256.huella(publica.getEncoded());
            identificador.setText("RSA " + ((RSAKey) publica).getModulus().bitLength() + " · " + id.substring(0, 12));
            identificador.setToolTipText("SHA-256 de la pública: " + id);
        }
    }

    private void importar(JPanel taller, JLabel estado, boolean secreta) {
        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle(secreta ? "Abrir privada RSA (PKCS#8)" : "Abrir pública RSA (SPKI)");
        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path ruta = selector.getSelectedFile().toPath();
        Trabajo.iniciar(taller, estado, "Leyendo llave RSA…", () -> {
            if (Files.size(ruta) > 65536) throw new java.io.IOException("El archivo de llave es demasiado grande.");
            byte[] datos = Files.readAllBytes(ruta);
            return secreta ? Firmas.importarPrivada(datos) : new KeyPair(Firmas.importarPublica(datos), null);
        }, par -> { asignar(par); estado.setText(secreta ? "Par RSA cargado." : "Llave pública cargada para cifrar."); });
    }

    private void guardar(JPanel taller, JLabel estado, boolean secreta) {
        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle(secreta ? "Guardar privada PKCS#8 sin contraseña" : "Guardar llave pública RSA");
        selector.setSelectedFile(new java.io.File(secreta ? "rsa-privada.pem" : "rsa-publica.pem"));
        if (selector.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path ruta = selector.getSelectedFile().toPath();
        byte[] datos = secreta ? Firmas.exportarPrivada(privada()) : Firmas.exportarPublica(publica());
        Trabajo.iniciar(taller, estado, "Guardando llave…",
                () -> Files.write(ruta, datos, StandardOpenOption.CREATE_NEW), p -> estado.setText("Llave guardada en " + p));
    }
}
