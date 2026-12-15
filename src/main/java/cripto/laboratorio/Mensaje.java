package cripto.laboratorio;

import cripto.biblioteca.*;
import cripto.seguridad.Integridad;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import static cripto.laboratorio.Configuracion.*;
import static cripto.laboratorio.Trama.*;

/** Resultado local. El servidor sólo ve la trama de aplicación, nunca esta clase ni el claro recuperado. */
public record Mensaje(Sesion sesion, Trama trama, byte[] claro, String calculada, String estado,
                      boolean valido, long nanosegundos, boolean enviado) {
    private static final SecureRandom AZAR = new SecureRandom();
    private static final BibliotecaCripto BIBLIOTECA = new BibliotecaCripto();
    /** Incluye la política, dos cuentas, identificadores, alias, tipo, IV y cuerpo en el material protegido. */
    public static byte[] contenido(Acuerdo acuerdo, Trama trama) {
        return de("CONTENIDO", acuerdo.origen(), acuerdo.destino(), acuerdo.opciones().codificar(),
                trama.campo(0), trama.campo(1), trama.campo(2), trama.campo(3), trama.campo(4)).conDatos(trama.datos()).codificar();
    }
    /** Calcula la huella sobre el contenido transmitido, accesible también a quien altere un hash público. */
    private static byte[] huella(Sesion sesion, byte[] contenido) {
        Configuracion opciones = sesion.acuerdo.opciones();
        if (!opciones.usa(INTEGRIDAD)) return new byte[0];
        return opciones.hmac() ? opciones.hash().autenticar(sesion.derivar("integridad"), contenido)
                : opciones.hash().resumir(contenido);
    }
    /** Autentica la identidad y el identificador del envío, dejando la prueba del cuerpo al pilar de integridad. */
    private static byte[] autenticar(Sesion sesion, Trama trama) {
        return Integridad.SHA_256.autenticar(sesion.derivar("identidad/" + trama.campo(2)),
                de("EMISOR", trama.campo(0), trama.campo(1), trama.campo(2)).codificar());
    }
    /** Cifra en origen antes de calcular las protecciones opcionales. El vector vacío solicita generación local. */
    public static Mensaje preparar(Sesion sesion, byte[] original, boolean imagen, String vectorManual) throws GeneralSecurityException {
        long inicio = System.nanoTime();
        if (original.length == 0 || original.length > MAXIMO) throw new IllegalArgumentException("Envía entre 1 byte y 4 MiB.");
        String id = UUID.randomUUID().toString();
        Configuracion opciones = sesion.acuerdo.opciones();
        byte[] vector = new byte[0], cuerpo = original;
        if (opciones.usa(CONFIDENCIALIDAD)) {
            vector = new byte[opciones.cifrador().bytesIv()];
            if (vectorManual.isBlank()) AZAR.nextBytes(vector);
            else vector = HexFormat.of().parseHex(vectorManual.strip());
            cuerpo = BIBLIOTECA.transformar(true, opciones.cifrador(), original, sesion.clave(id), vector, opciones.contador());
        }
        Trama base = de("MENSAJE", sesion.acuerdo.id(), id, sesion.usuario, imagen ? "imagen" : "texto", base64(vector)).conDatos(cuerpo);
        byte[] contenido = contenido(sesion.acuerdo, base);
        String resumen = base64(huella(sesion, contenido));
        String firma = opciones.usa(AUTORIA) ? base64(sesion.firmar(contenido)) : "";
        String identidad = opciones.usa(AUTENTICACION) ? base64(autenticar(sesion, base)) : "";
        Trama envio = de("MENSAJE", base.campo(0), id, sesion.usuario, base.campo(3), base.campo(4),
                resumen, firma, identidad).conDatos(cuerpo);
        return new Mensaje(sesion, envio, original, "", "Preparado en origen", true, System.nanoTime()-inicio, true);
    }

    /** Comprueba todas las pruebas independientes antes de descifrar. Los mensajes rechazados conservan evidencia. */
    public static Mensaje recibir(Sesion sesion, Trama trama) {
        long inicio = System.nanoTime();
        Configuracion opciones = sesion.acuerdo.opciones();
        List<String> pruebas = new ArrayList<>();
        String calculada = "";
        boolean valido = true;
        byte[] claro = null;
        try {
            byte[] contenido = contenido(sesion.acuerdo, trama);
            if (opciones.usa(AUTENTICACION)) {
                boolean correcta = sesion.contacto().equals(trama.campo(2)) &&
                        MessageDigest.isEqual(autenticar(sesion, trama), decodificar(trama.campo(7)));
                valido &= correcta;
                pruebas.add(correcta ? "Identidad verificada" : "Identidad inválida");
            }
            if (opciones.usa(INTEGRIDAD)) {
                byte[] local = huella(sesion, contenido);
                calculada = base64(local);
                boolean coincide = MessageDigest.isEqual(local, decodificar(trama.campo(5)));
                valido &= coincide;
                pruebas.add((opciones.hmac() ? "HMAC" : "Hash") + (coincide ? " coincide" : " distinto"));
            }
            if (opciones.usa(AUTORIA)) {
                boolean firmaValida = opciones.firma().verificar(contenido, decodificar(trama.campo(6)), sesion.publicaRemota());
                valido &= firmaValida;
                pruebas.add(firmaValida ? "Firma válida" : "Firma inválida");
            }
            if (valido) {
                claro = opciones.usa(CONFIDENCIALIDAD) ? BIBLIOTECA.transformar(false, opciones.cifrador(), trama.datos(),
                        sesion.clave(trama.campo(1)), decodificar(trama.campo(4)), opciones.contador()) : trama.datos();
                if (pruebas.isEmpty()) pruebas.add("Sin comprobación criptográfica");
            }
        } catch (GeneralSecurityException | IllegalArgumentException error) {
            valido = false;
            pruebas.add("Error al verificar o descifrar");
        }
        return new Mensaje(sesion, trama, claro, calculada, String.join(" · ", pruebas), valido, System.nanoTime()-inicio, false);
    }
    /** Distingue el archivo binario original de un mensaje UTF-8. */
    public boolean imagen() { return trama.campo(3).equals("imagen"); }
    /** Recupera el texto sólo después de una recepción aceptada. */
    public String texto() { return claro == null ? "Mensaje rechazado" : imagen() ? "Imagen" : new String(claro, StandardCharsets.UTF_8); }
    /** Identificador de deduplicación y correlación de acuses. */
    public String id() { return trama.campo(1); }
}
