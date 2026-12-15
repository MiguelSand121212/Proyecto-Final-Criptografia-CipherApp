package cripto.laboratorio;

import cripto.seguridad.Firmas;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import static cripto.laboratorio.Trama.*;
import static cripto.laboratorio.Configuracion.*;

/** Ensayos locales sobre datos públicos o identidades ficticias. Nunca consulta secretos reales. */
public final class Analisis {
    /** Verifica una firma observada con la clave del participante declarado y el sobre real de la red. */
    public static String autoria(Acuerdo acuerdo, String rsaB, Trama mensaje) throws Exception {
        if (mensaje == null || mensaje.campo(6).isEmpty()) return "Experimento no aplicable · falta una firma para acreditar autoría.";
        boolean origen = mensaje.campo(2).equals(acuerdo.origen());
        if (!origen && !mensaje.campo(2).equals(acuerdo.destino())) return "Alteración detectada · alias ajeno al acuerdo.";
        var publica = Firmas.importarPublica(decodificar(origen ? acuerdo.rsaA() : rsaB));
        boolean valida = acuerdo.opciones().firma().verificar(Mensaje.contenido(acuerdo,mensaje),decodificar(mensaje.campo(6)),publica);
        return valida ? "Firma comprobada con la clave pública de " + mensaje.campo(2) + ". La evidencia depende de su custodia e identificación."
                : "Alteración detectada · la clave pública no verifica el contenido observado.";
    }
    /** Sustituye A en un grupo de juguete y contrasta las dos raíces calculadas y la verificación RSA. */
    public static String sustituir(Acuerdo acuerdo) throws Exception {
        var origen = new DiffieHellman("23","5","6");
        var destino = new DiffieHellman("23","5","15");
        var tercero = new DiffieHellman("23","5","7");
        byte[] contexto = "DH de prueba".getBytes(StandardCharsets.UTF_8);
        byte[] raizReceptor = destino.establecer(tercero.publica,contexto);
        byte[] raizTercero = tercero.establecer(destino.publica,contexto);
        boolean coincide = Arrays.equals(raizReceptor,raizTercero) && !Arrays.equals(raizReceptor,origen.establecer(destino.publica,contexto));
        String prueba = "p = 23, g = 5, A original = " + origen.publica + ", A sustituida = " + tercero.publica + ", B = " + destino.publica + ". ";
        if (acuerdo.opciones().usa(AUTENTICACION)) {
            var identidad = Firmas.generarLlaves();
            byte[] firma = Firmas.firmar(origen.publica.toByteArray(),identidad.getPrivate());
            if (!Firmas.verificar(tercero.publica.toByteArray(),firma,identidad.getPublic()))
                return prueba + "Operación bloqueada · la firma de A deja de verificar al cambiar el valor.";
        }
        return prueba + (coincide ? "Vulnerabilidad demostrada · B derivó la misma raíz que el tercero y otra distinta de la de A."
                : "Experimento no aplicable · no se reprodujo la sustitución.");
    }
    /** Representa una muestra del cuerpo según esté cifrado, sea una imagen o sea texto en claro. */
    public static String observar(Acuerdo acuerdo, Trama mensaje) {
        if (mensaje == null) return "Esperando el próximo envío autorizado.";
        boolean cifrado = acuerdo.opciones().usa(CONFIDENCIALIDAD);
        boolean imagen = mensaje.campo(3).equals("imagen");
        byte[] muestra = Arrays.copyOf(mensaje.datos(),Math.min(360,mensaje.datos().length));
        String contenido = cifrado || imagen ? base64(muestra) : new String(muestra, StandardCharsets.UTF_8);
        return mensaje.campo(2) + " · " + mensaje.campo(1) + " · " + mensaje.datos().length + " B\n" +
                (cifrado ? "Cifrado · Base64" : imagen ? "Imagen en claro · Base64" : "Texto en claro") + "\n" +
                contenido + (muestra.length < mensaje.datos().length ? "…" : "") +
                "\nIV / nonce · " + mensaje.campo(4) + "\nHuella · " + mensaje.campo(5) +
                "\nFirma · " + (mensaje.campo(6).isEmpty() ? "Ausente" : "Disponible para verificación");
    }
}
