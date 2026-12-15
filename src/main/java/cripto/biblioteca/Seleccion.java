package cripto.biblioteca;

import cripto.cifradodescifrado.Algoritmo;
import cripto.cifradodescifrado.Hill;
import cripto.cifradodescifrado.CifradorBloque;
import cripto.flujo.Flujo;
import cripto.modooperacion.Modo;
import java.security.SecureRandom;

public record Seleccion(Algoritmo algoritmo, Modo modo, Flujo flujo, int dimensionHill) {
    public Seleccion(Algoritmo algoritmo, Modo modo, Flujo flujo) {
        this(algoritmo, modo, flujo, algoritmo == Algoritmo.HILL ? 2 : 0);
    }
    public Seleccion {
        boolean dimensionValida = algoritmo == Algoritmo.HILL
                ? dimensionHill >= Hill.MIN && dimensionHill <= Hill.MAX
                : dimensionHill == 0;
        if (!dimensionValida) throw new IllegalArgumentException("Dimensión Hill fuera de rango.");

        boolean porBloques = algoritmo != null && modo != null && flujo == null;
        boolean porFlujo = flujo != null && algoritmo == null && modo == null;
        if (!porBloques && !porFlujo) {
            throw new IllegalArgumentException("Elige un cifrador de bloques con modo o uno de flujo.");
        }
    }

    public static Seleccion bloques(Algoritmo algoritmo, Modo modo) {
        return new Seleccion(algoritmo, modo, null);
    }

    public static Seleccion flujo(Flujo flujo) {
        return new Seleccion(null, null, flujo);
    }

    public static Seleccion hill(int dimension, Modo modo) {
        return new Seleccion(Algoritmo.HILL, modo, null, dimension);
    }

    public Seleccion conModo(Modo nuevoModo) {
        return new Seleccion(algoritmo, nuevoModo, null, dimensionHill);
    }

    public String identificador() {
        if (dimensionHill > 2) return "HILL_" + dimensionHill;
        return esFlujo() ? flujo.name() : algoritmo.name();
    }
    public static Seleccion leer(String metodo, String modoId) {
        if (modoId.equals("FLUJO")) return flujo(Flujo.valueOf(metodo));
        Modo modo = Modo.valueOf(modoId);
        if (metodo.startsWith("HILL_")) {
            int dimension = Integer.parseInt(metodo.substring(5));
            return hill(dimension, modo);
        }
        return bloques(Algoritmo.valueOf(metodo), modo);
    }

    public boolean esFlujo() { return flujo != null; }

    public String metodo() {
        if (dimensionHill > 0) return "Hill " + dimensionHill + "×" + dimensionHill;
        return esFlujo() ? flujo.toString() : algoritmo.toString();
    }

    public String modoId() { return esFlujo() ? "FLUJO" : modo.name(); }
    public int bloque() {
        if (dimensionHill > 0) return dimensionHill;
        if (esFlujo()) return flujo == Flujo.CHACHA20 ? 64 : 1;
        return algoritmo.bytesBloque();
    }

    public int bytesIv() {
        if (esFlujo()) return flujo.bytesNonce();
        return modo == Modo.ECB ? 0 : bloque();
    }

    public int bytesClave() {
        if (dimensionHill > 0) return dimensionHill * dimensionHill;
        return esFlujo() ? flujo.bytesClave() : algoritmo.bytesClave();
    }

    public byte[] generarClave(SecureRandom random) {
        if (dimensionHill > 0) return Hill.generarClave(dimensionHill, random);
        return esFlujo() ? flujo.generarClave(random) : algoritmo.generarClave(random);
    }
    byte[] aplicar(boolean cifrar, byte[] entrada, byte[] clave, byte[] iv) {
        return aplicar(cifrar, entrada, clave, iv, 1);
    }

    byte[] aplicar(boolean cifrar, byte[] entrada, byte[] clave, byte[] iv, long contador) {
        var registro = RegistroProceso.actual();
        if (registro != null) {
            String instruccion = esFlujo() ? "return flujo.procesar" : "return modo.procesar";
            registro.paso(instruccion, "Seleccionar implementación", (cifrar ? "Cifrar con " : "Descifrar con ") + this,
                    RegistroProceso.hex(entrada), metodo() + " · clave de " + clave.length + " bytes");
        }
        if (esFlujo()) {
            return flujo.procesar(entrada, clave, iv, contador);
        }
        CifradorBloque cifrador = algoritmo.crear(clave);
        return modo.procesar(cifrar, cifrador, entrada, iv);
    }
    @Override public String toString() { return esFlujo() ? metodo() : metodo() + " · " + modoId(); }
}
