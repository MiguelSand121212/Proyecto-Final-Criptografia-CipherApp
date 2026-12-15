package cripto.servidor;

import cripto.laboratorio.*;
import java.util.ArrayList;
import static cripto.laboratorio.Configuracion.*;
import static cripto.laboratorio.Experimento.*;

/** Modificaciones de una trama privada dentro del servidor, sin acceso a otras redes ni a claves de los clientes. */
final class Intermediario {
    /** Construye una copia alterada para poder cotejar la versión anterior con la que recibe el destinatario. */
    static Trama alterar(Acuerdo acuerdo, Trama original, Experimento accion) {
        var campos = new ArrayList<>(original.campos());
        byte[] bytes = original.datos().clone();
        if (accion == IDENTIDAD) campos.set(2, "InvitadoDemo");
        if (accion == FIRMA && !campos.get(6).isEmpty()) {
            byte[] firma = Trama.decodificar(campos.get(6));
            firma[0] ^= 1;
            campos.set(6, Trama.base64(firma));
        }
        if (accion == ALTERAR || accion == RECALCULAR) bytes[0] ^= 1;
        Trama resultado = new Trama("MENSAJE", campos, bytes);
        if (accion == RECALCULAR && acuerdo.opciones().usa(INTEGRIDAD) && !acuerdo.opciones().hmac()) {
            campos.set(5, Trama.base64(acuerdo.opciones().hash().resumir(Mensaje.contenido(acuerdo, resultado))));
        }
        return resultado;
    }
}
