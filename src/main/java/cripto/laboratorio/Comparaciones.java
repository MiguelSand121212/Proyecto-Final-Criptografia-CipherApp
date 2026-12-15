package cripto.laboratorio;

import cripto.biblioteca.*;
import cripto.cifradodescifrado.Algoritmo;
import cripto.modooperacion.Modo;
import cripto.flujo.Flujo;
import cripto.seguridad.Integridad;
import java.util.*;
import static cripto.cifradodescifrado.Algoritmo.*;

/** Ejecuta comparaciones sobre la misma entrada y comprueba el retorno antes de mostrar tiempos. */
public final class Comparaciones {
    public static final List<String> GRUPOS = List.of("ECB / CBC / CFB","Hill / DES / AES","DES / 3DES",
            "AES-128 / 192 / 256","Bloques / flujo","Funciones hash");
    public record Resultado(String etiqueta, Seleccion seleccion, byte[] vector, byte[] salida, long cifrar,
                            long descifrar, String limite) {}
    /** Selecciona familias con el mismo modo y conserva una única clave cuando se comparan modos. */
    public static List<Resultado> calcular(Entrada entrada, Seleccion actual, int grupo) {
        List<Resultado> resultados = new ArrayList<>();
        if (grupo == 5) {
            for (Integridad hash : Integridad.values()) {
                long inicio = System.nanoTime();
                byte[] huella = hash.resumir(entrada.bytes());
                resultados.add(new Resultado(hash.toString(),null,null,huella,System.nanoTime()-inicio,0,
                        "Un resumen es unidireccional y se puede recalcular."));
            }
            return resultados;
        }
        Modo modo = actual.esFlujo() ? Modo.CBC : actual.modo();
        Seleccion bloque = actual.esFlujo() ? Seleccion.bloques(AES_128,modo) : actual;
        List<Seleccion> lista = switch (grupo) {
            case 0 -> Arrays.stream(Modo.values()).map(bloque::conModo).toList();
            case 1 -> List.of(actual.dimensionHill() > 0 ? actual : Seleccion.hill(2,modo),Seleccion.bloques(DES,modo),Seleccion.bloques(AES_128,modo));
            case 2 -> List.of(Seleccion.bloques(DES,modo),Seleccion.bloques(TRIPLE_DES,modo));
            case 3 -> List.of(Seleccion.bloques(AES_128,modo),Seleccion.bloques(AES_192,modo),Seleccion.bloques(AES_256,modo));
            case 4 -> List.of(bloque,Seleccion.flujo(Flujo.CHACHA20),Seleccion.flujo(Flujo.RC4));
            default -> throw new IllegalArgumentException("Comparación desconocida.");
        };
        BibliotecaCripto biblioteca = new BibliotecaCripto();
        byte[] comun = biblioteca.generarClave(lista.get(0));
        for (Seleccion seleccion : lista) {
            byte[] clave = grupo == 0 ? comun : biblioteca.generarClave(seleccion);
            long inicio = System.nanoTime();
            Paquete paquete = biblioteca.cifrar(entrada,seleccion,clave);
            long intermedio = System.nanoTime();
            Entrada recuperada = biblioteca.descifrar(paquete,clave);
            long fin = System.nanoTime();
            if (!Arrays.equals(entrada.bytes(),recuperada.bytes())) throw new IllegalStateException("La entrada recuperada difiere.");
            resultados.add(new Resultado(seleccion.toString(),seleccion,paquete.iv(),paquete.criptograma(),
                    intermedio-inicio,fin-intermedio,Configuracion.limitacion(seleccion)));
        }
        return List.copyOf(resultados);
    }
}
