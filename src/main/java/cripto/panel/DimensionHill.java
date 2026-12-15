package cripto.panel;

import cripto.biblioteca.Seleccion;
import cripto.cifradodescifrado.*;
import cripto.flujo.Flujo;
import cripto.modooperacion.Modo;
import java.util.stream.IntStream;

record DimensionHill(int n) {
    static DimensionHill[] opciones() {
        return IntStream.rangeClosed(Hill.MIN,Hill.MAX).mapToObj(DimensionHill::new).toArray(DimensionHill[]::new);
    }
    static Object variante(Seleccion s) {
        if (s.algoritmo()==Algoritmo.HILL) return new DimensionHill(s.dimensionHill());
        return s.esFlujo() ? s.flujo() : s.algoritmo();
    }
    static Seleccion seleccion(Object variante, Modo modo) {
        if (variante instanceof DimensionHill tam) return Seleccion.hill(tam.n,modo);
        return variante instanceof Flujo flujo ? Seleccion.flujo(flujo) : Seleccion.bloques((Algoritmo)variante,modo);
    }
    @Override public String toString() { return n + " × " + n; }
}
