package cripto.laboratorio;

import static cripto.laboratorio.Configuracion.*;
import java.util.*;

/** Catálogo de prácticas aisladas. Las acciones de tránsito se consumen dentro de una sola sala. */
public enum Experimento {
    OBSERVAR(0,"Observar contenido","Inspecciona los bytes de aplicación autorizados y su formato."),
    COMPARAR(0,"Comparar cifradores","Compara una muestra pública con modos y algoritmos históricos."),
    ALTERAR(1,"Alterar contenido","Cambia el primer byte del siguiente envío sin tocar la huella."),
    RECALCULAR(1,"Alterar y recalcular hash","Recalcula la huella pública tras modificar los datos. HMAC requiere la clave."),
    PERDER(2,"Perder un envío","Descarta una sola entrega y observa si el emisor vuelve a enviarla."),
    RETRASAR(2,"Retrasar entrega","Retiene el siguiente envío de 1 a 10 segundos y después lo entrega."),
    INTERRUMPIR(2,"Interrumpir temporalmente","Descarta envíos de este chat durante el intervalo elegido."),
    DUPLICAR(2,"Duplicar entrega","Entrega dos veces el mismo identificador y comprueba la deduplicación."),
    IDENTIDAD(3,"Alias ficticio","Sustituye el alias visible del próximo mensaje por InvitadoDemo."),
    SUSTITUIR_DH(3,"Sustituir valor DH","Prueba con exponentes ficticios si una firma detecta el cambio de clave pública."),
    FIRMA(4,"Invalidar firma","Invierte un bit de la siguiente firma RSA y observa la comprobación."),
    EVIDENCIA(4,"Consultar autoría","Verifica la firma del mensaje observado con la clave pública de la sesión."),
    LEER(5,"Probar lectura externa","Un tercero ficticio intenta leer la última trama dentro del simulador."),
    ESCRIBIR(5,"Probar escritura externa","Un tercero ficticio intenta insertar una nota de prueba en la conversación.");

    public final String pilar, nombre, descripcion;
    /** Asocia cada práctica a uno de los seis pilares. */
    Experimento(int indice, String nombre, String descripcion) {
        this.pilar = NOMBRES.get(indice);
        this.nombre = nombre;
        this.descripcion = descripcion;
    }
    /** Identifica las debilidades observables teniendo en cuenta protecciones compartidas. */
    public static String diagnostico(Configuracion acuerdo) {
        List<String> alertas = new ArrayList<>();
        if (!acuerdo.usa(CONFIDENCIALIDAD)) alertas.add("Contenido visible en la capa de aplicación.");
        else alertas.add(Configuracion.limitacion(acuerdo.cifrador()));
        if (!acuerdo.usa(INTEGRIDAD) && !acuerdo.usa(AUTORIA))
            alertas.add("Esta conversación no cuenta con un mecanismo configurado para verificar la integridad de los mensajes.");
        if (acuerdo.usa(INTEGRIDAD) && !acuerdo.hmac())
            alertas.add("El hash simple se puede recalcular." + (acuerdo.usa(AUTORIA) ? " La firma también protege el contenido." : ""));
        if (!acuerdo.usa(DISPONIBILIDAD)) alertas.add("Sin recuperación por acuse.");
        if (!acuerdo.usa(AUTENTICACION)) alertas.add("DH sin autenticación de los parámetros.");
        if (!acuerdo.usa(AUTORIA)) alertas.add("Sin evidencia de firma por mensaje.");
        if (!acuerdo.usa(ACCESO)) alertas.add("La política experimental admite terceros ficticios.");
        return String.join("\n", alertas);
    }
    /** Etiqueta usada en el selector de simulaciones. */
    @Override public String toString() { return pilar + " · " + nombre; }
}
