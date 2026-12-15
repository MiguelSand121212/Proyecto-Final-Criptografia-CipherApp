package cripto.laboratorio;

import cripto.seguridad.*;
import java.security.*;
import java.util.UUID;
import static cripto.laboratorio.Configuracion.*;
import static cripto.laboratorio.Trama.*;

/** Parte pública de una conversación. El identificador nuevo impide reutilizar una aceptación antigua. */
public record Acuerdo(String id, String origen, String destino, Configuracion opciones, String primo,
                      String generador, String publicaA, String rsaA, String firmaA) {
    /** Extrae una solicitud con su contexto completo. */
    public static Acuerdo leer(Trama solicitud) {
        UUID.fromString(solicitud.campo(0));
        return new Acuerdo(solicitud.campo(0), solicitud.campo(1), solicitud.campo(2),
                Configuracion.leer(solicitud.campo(3)), solicitud.campo(4), solicitud.campo(5), solicitud.campo(6),
                solicitud.campo(7), solicitud.campo(8));
    }
    /** Reconstruye los campos de la solicitud. */
    public Trama solicitud() { return de("PROPONER", id, origen, destino, opciones.codificar(), primo, generador, publicaA, rsaA, firmaA); }
    /** Identifica al otro participante sin confiar en un alias experimental. */
    public String otro(String usuario) {
        if (origen.equals(usuario)) return destino;
        if (destino.equals(usuario)) return origen;
        throw new IllegalArgumentException("Cuenta ajena a esta conversación.");
    }
    /** Evalúa lectura y escritura del invitado y las autorizaciones ficticias dentro de la sala. */
    public boolean permite(String nombre, boolean escribir) {
        if (!opciones.usa(ACCESO) || origen.equals(nombre)) return true;
        return destino.equals(nombre) && (escribir ? opciones.escritura() : opciones.lectura());
    }
    /** Vincula identidades, política, parámetros y claves públicas a la transcripción. */
    public byte[] transcripcion(String publicaB, String rsaB) {
        return de("ACUERDO", id, origen, destino, opciones.codificar(), primo, generador, publicaA, rsaA, publicaB, rsaB).codificar();
    }
    /** Verifica la posesión de la clave RSA de sesión al recibir la propuesta. */
    public void verificarPropuesta() throws GeneralSecurityException {
        if (opciones.usa(AUTENTICACION) && !Firmas.verificar(transcripcion("", ""), decodificar(firmaA),
                Firmas.importarPublica(decodificar(rsaA)))) throw new GeneralSecurityException("Firma DH inicial inválida.");
    }
    /** Resume la política y la huella pública para que el receptor decida si acepta. */
    public String descripcion() {
        return origen + " → " + destino + "\n" + opciones.resumen() + "\nDH · " + DiffieHellman.numero(primo).bitLength()
                + " bits · g = " + generador + "\nRSA de origen · " + Integridad.SHA_256.huella(decodificar(rsaA));
    }
}
