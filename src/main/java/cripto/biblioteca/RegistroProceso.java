package cripto.biblioteca;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Supplier;

/** Observador limitado al hilo y a la duración de una operación de ejemplo. */
public final class RegistroProceso {
    public record Paso(String clase, String metodo, int sitio, String instruccion,
                       String nodo, String operacion, String entrada, String salida,
                       int bloque, int ronda, String etapa) {}
    public record Captura<T>(T resultado, List<Paso> pasos) {}
    private static final ThreadLocal<RegistroProceso> EN_CURSO = new ThreadLocal<>();
    private static final StackWalker PILA = StackWalker.getInstance();
    private static final HexFormat HEX = HexFormat.ofDelimiter(" ");
    private final List<Paso> pasos = new ArrayList<>();
    private int bloque, ronda = -1;
    private String etapa = "";

    private RegistroProceso() {}
    public static RegistroProceso actual() { return EN_CURSO.get(); }
    public static <T> Captura<T> capturar(Supplier<T> operacion) {
        if (actual() != null) throw new IllegalStateException("Ya hay un recorrido en este hilo.");
        RegistroProceso registro = new RegistroProceso();
        EN_CURSO.set(registro);
        try { return new Captura<>(operacion.get(), List.copyOf(registro.pasos)); }
        finally { EN_CURSO.remove(); }
    }
    public void bloque(int numero) { bloque = numero; ronda = -1; etapa = ""; }
    public void ronda(int numero) { ronda = numero; }
    public void etapa(String nombre) { etapa = nombre; ronda = -1; }

    /** La línea de llamada identifica el método y su sobrecarga en la fuente de esta compilación. */
    public void paso(String instruccion,String nodo,String operacion,String entrada,String salida) {
        var sitio = PILA.walk(frames -> frames.skip(1).findFirst().orElseThrow());
        pasos.add(new Paso(sitio.getClassName(),sitio.getMethodName(),sitio.getLineNumber(),instruccion,
                nodo,operacion,entrada,salida,bloque,ronda,etapa));
    }
    public static String hex(byte[] bytes) { return HEX.formatHex(bytes); }
    public static String hex(byte[] bytes,int inicio,int longitud) { return HEX.formatHex(bytes,inicio,inicio+longitud); }
    public static String palabras(int[] valores) {
        StringBuilder s = new StringBuilder();
        for (int valor : valores) {
            if (s.length() > 0) s.append(' ');
            s.append(HexFormat.of().toHexDigits(valor));
        }
        return s.toString();
    }
    public static String bits64(long valor) { return HexFormat.of().toHexDigits(valor); }
    public static String bits32(int valor) { return HexFormat.of().toHexDigits(valor); }
}
