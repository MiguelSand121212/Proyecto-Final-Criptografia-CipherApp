package cripto.laboratorio;

import cripto.biblioteca.Seleccion;
import cripto.cifradodescifrado.Algoritmo;
import cripto.flujo.Flujo;
import cripto.modooperacion.Modo;
import cripto.seguridad.*;
import java.util.*;

/** Acuerdo público. Los seis bits admiten 64 combinaciones independientes del consentimiento. */
public record Configuracion(int pilares, Seleccion cifrador, Integridad hash, boolean hmac,
        Firmas.Esquema firma, int reintentos, int espera, boolean lectura, boolean escritura,
        boolean experimento, long contador, boolean aporteManual) {
    public static final int CONFIDENCIALIDAD = 1, INTEGRIDAD = 2, DISPONIBILIDAD = 4,
            AUTENTICACION = 8, AUTORIA = 16, ACCESO = 32;
    public static final List<String> NOMBRES = List.of("Confidencialidad", "Integridad", "Disponibilidad",
            "Autenticación", "No repudio", "Control de acceso");

    /** Verifica los límites públicos para evitar que otra instancia programe reintentos ilimitados. */
    public Configuracion {
        if (pilares < 0 || pilares > 63 || reintentos < 1 || reintentos > 10 || espera < 1 || espera > 30
                || contador < 0 || contador > 0xffffffffL)
            throw new IllegalArgumentException("Opciones de seguridad fuera de rango.");
    }
    /** Consulta un bit del acuerdo, en el orden indicado por la práctica. */
    public boolean usa(int pilar) { return (pilares & pilar) != 0; }

    /** Representación estable de la negociación incluida en las firmas y la derivación. */
    public String codificar() {
        String algoritmo = cifrador.identificador();
        return String.join(",", Integer.toString(pilares), algoritmo, cifrador.modoId(), hash.name(),
                Boolean.toString(hmac), firma.name(), Integer.toString(reintentos), Integer.toString(espera),
                Boolean.toString(lectura), Boolean.toString(escritura), Boolean.toString(experimento),
                Long.toString(contador), Boolean.toString(aporteManual));
    }
    /** Recupera sólo variantes y modos implementados, rechazando valores ambiguos. */
    public static Configuracion leer(String cadena) {
        String[] partes = cadena.split(",", -1);
        if (partes.length != 13) throw new IllegalArgumentException("Propuesta inválida.");
        Seleccion seleccion = Seleccion.leer(partes[1],partes[2]);
        Configuracion resultado = new Configuracion(Integer.parseInt(partes[0]), seleccion,
                Integridad.valueOf(partes[3]), Boolean.parseBoolean(partes[4]), Firmas.Esquema.valueOf(partes[5]),
                Integer.parseInt(partes[6]), Integer.parseInt(partes[7]), Boolean.parseBoolean(partes[8]),
                Boolean.parseBoolean(partes[9]), Boolean.parseBoolean(partes[10]), Long.parseLong(partes[11]),
                Boolean.parseBoolean(partes[12]));
        if (!resultado.codificar().equals(cadena)) throw new IllegalArgumentException("Acuerdo inválido.");
        return resultado;
    }
    /** Enumera los mecanismos que el receptor debe conocer antes de consentir. */
    public String resumen() {
        String cifrado = cifrador.toString() + (cifrador.flujo() == Flujo.CHACHA20 ? " · contador " + contador : "");
        if (aporteManual) cifrado += " · aporte local";
        return "Confidencialidad · " + (usa(CONFIDENCIALIDAD) ? cifrado : "En claro") +
                "\nIntegridad · " + (usa(INTEGRIDAD) ? (hmac ? "HMAC " : "Hash simple ") + hash : "Desactivada") +
                "\nDisponibilidad · " + (usa(DISPONIBILIDAD) ? "Acuse y " + reintentos + " reintentos cada " + espera + " s" : "Sin reenvío") +
                "\nAutenticación · " + (usa(AUTENTICACION) ? "DH firmado y emisor autenticado" : "DH sin firma") +
                "\nNo repudio · " + (usa(AUTORIA) ? "RSA con " + firma : "Sin firma de mensaje") +
                "\nAcceso · " + (usa(ACCESO) ? "Invitado " + (lectura ? "puede leer" : "sin lectura") +
                (escritura ? ", puede escribir" : ", sin escritura") : "Permisos experimentales desactivados") +
                "\nSimulador · " + (experimento ? "Observación y alteraciones autorizadas" : "Privado");
    }
    /** Distingue las opciones históricas y los patrones de bloque para la enseñanza. */
    public static String limitacion(Seleccion seleccion) {
        if (seleccion.algoritmo() == Algoritmo.HILL) return "Hill lineal · bloques de " + seleccion.bloque() + " bytes, sólo académico";
        if (seleccion.algoritmo() == Algoritmo.DES || seleccion.algoritmo() == Algoritmo.TRIPLE_DES
                || seleccion.flujo() == Flujo.RC4) return "Cifrador histórico · sólo académico";
        if (seleccion.modo() == Modo.ECB) return "ECB revela repeticiones · sólo académico";
        return "El cifrado por sí solo permite modificaciones";
    }
}
