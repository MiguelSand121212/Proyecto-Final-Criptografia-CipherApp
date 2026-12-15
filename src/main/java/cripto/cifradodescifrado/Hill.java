package cripto.cifradodescifrado;

import cripto.biblioteca.RegistroProceso;
import static cripto.biblioteca.RegistroProceso.*;

import java.security.SecureRandom;
import java.util.Arrays;

/** Hill sobre bytes módulo 256. Cada grupo de n bytes es un vector columna. */
public final class Hill implements CifradorBloque {
    public static final int MIN = 2, MAX = 16;
    private final int n;
    private final byte[] matriz, inversa;

    public Hill(byte[] clave) {
        n = dimension(clave);
        matriz = clave.clone();
        inversa = invertir(matriz, n);
    }

    private static int dimension(byte[] clave) {
        int n = clave == null ? 0 : (int)Math.sqrt(clave.length);
        if (n < MIN || n > MAX || n*n != clave.length)
            throw new IllegalArgumentException("Hill requiere una matriz cuadrada de 2 a 16 filas.");
        return n;
    }

    public static byte[] generarClave(int n, SecureRandom azar) {
        if (n < MIN || n > MAX) throw new IllegalArgumentException("Dimensión Hill fuera de rango.");
        byte[] clave = new byte[n*n];
        do { azar.nextBytes(clave); } while (!esInvertible(clave));
        return clave;
    }

    /** Reducir módulo dos basta para saber si el determinante es impar. */
    public static boolean esInvertible(byte[] clave) {
        int n = dimension(clave);
        int[] filas = new int[n];
        for (int fila = 0; fila < n; fila++) {
            for (int columna = 0; columna < n; columna++) {
                int bit = clave[fila * n + columna] & 1;
                filas[fila] |= bit << columna;
            }
        }
        for (int columna = 0; columna < n; columna++) {
            int mascara = 1 << columna;
            int pivote = columna;
            while (pivote < n && (filas[pivote] & mascara) == 0) pivote++;
            if (pivote == n) return false;

            int temporal = filas[columna];
            filas[columna] = filas[pivote];
            filas[pivote] = temporal;
            for (int fila = columna + 1; fila < n; fila++) {
                if ((filas[fila] & mascara) != 0) filas[fila] ^= filas[columna];
            }
        }
        return true;
    }

    /** Gauss-Jordan módulo 256 con intercambio de filas para encontrar pivotes impares. */
    private static byte[] invertir(byte[] clave, int n) {
        // Se parte de [K | I]. Al convertir la mitad izquierda en I, la derecha contiene K inversa.
        int ancho = 2 * n;
        int[][] filas = new int[n][ancho];
        for (int fila = 0; fila < n; fila++) {
            for (int columna = 0; columna < n; columna++) {
                filas[fila][columna] = clave[fila * n + columna] & 255;
            }
            filas[fila][n + fila] = 1;
        }
        for (int columna = 0; columna < n; columna++) {
            int pivote = columna;
            while (pivote < n && (filas[pivote][columna] & 1) == 0) pivote++;
            if (pivote == n) throw new IllegalArgumentException("La matriz Hill debe tener determinante impar.");

            int[] filaPivote = filas[pivote];
            filas[pivote] = filas[columna];
            filas[columna] = filaPivote;

            int inverso = 1;
            while (((filaPivote[columna] * inverso) & 255) != 1) inverso += 2;
            for (int c = 0; c < ancho; c++) filaPivote[c] = (filaPivote[c] * inverso) & 255;

            for (int fila = 0; fila < n; fila++) {
                if (fila == columna) continue;
                int factor = filas[fila][columna];
                for (int c = 0; c < ancho; c++) {
                    filas[fila][c] = (filas[fila][c] - factor * filaPivote[c]) & 255;
                }
            }
        }
        byte[] resultado = new byte[n * n];
        for (int fila = 0; fila < n; fila++) {
            for (int columna = 0; columna < n; columna++) {
                resultado[fila * n + columna] = (byte) filas[fila][n + columna];
            }
        }
        var r = RegistroProceso.actual();
        if (r != null) r.paso("resultado[fila * n + columna] =", "Matriz inversa",
                "Gauss-Jordan obtiene la inversa módulo 256. La matriz se lee por filas.", hex(clave), hex(resultado));
        return resultado;
    }

    @Override public int bytesBloque() { return n; }
    @Override
    public void cifraBloque(byte[] entrada, int desde, byte[] salida, int hasta) {
        multiplicar(matriz, entrada, desde, salida, hasta);
    }

    @Override
    public void descifraBloque(byte[] entrada, int desde, byte[] salida, int hasta) {
        multiplicar(inversa, entrada, desde, salida, hasta);
    }

    private void multiplicar(byte[] coeficientes, byte[] entrada, int desde, byte[] salida, int hasta) {
        // Si se escribe sobre el mismo bloque, todas las filas deben leer el vector original.
        if (entrada == salida && Math.abs(desde - hasta) < n) {
            entrada = Arrays.copyOfRange(entrada, desde, desde + n);
            desde = 0;
        }
        var traza = RegistroProceso.actual();
        for (int fila = 0; fila < n; fila++) {
            int total = 0;
            for (int columna = 0; columna < n; columna++) {
                total += coeficientes[fila * n + columna] * entrada[desde + columna];
            }
            if (traza != null) traza.paso("total += coeficientes", "Multiplicar fila " + (fila + 1),
                    "Producto de la fila de " + (coeficientes == matriz ? "K" : "K inversa") + " por el vector columna usando bytes con signo.",
                    hex(coeficientes, fila * n, n) + " × " + hex(entrada, desde, n), Integer.toString(total));
            salida[hasta + fila] = (byte) total;
            if (traza != null) traza.paso("salida[hasta + fila] =", "Reducir módulo 256",
                    "El byte conserva los ocho bits bajos de la suma.", Integer.toString(total), hex(salida, hasta + fila, 1));
        }
        if (traza != null) traza.paso("for (int fila = 0 → salida[hasta + fila] =",
                coeficientes == matriz ? "Aplicar matriz clave" : "Aplicar matriz inversa",
                "Cada fila aporta un byte al vector columna de salida.",
                "Matriz  " + hex(coeficientes) + " · Vector  " + hex(entrada, desde, n), hex(salida, hasta, n));
    }
}
