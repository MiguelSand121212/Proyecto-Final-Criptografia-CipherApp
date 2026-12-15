package cripto.flujo;

import cripto.biblioteca.RegistroProceso;
import static cripto.biblioteca.RegistroProceso.*;

/** RC4 clásico para comparación histórica en el laboratorio. */
final class RC4Clasico {
    private RC4Clasico() {}

    static byte[] procesar(byte[] entrada, byte[] clave) {
        int[] permutacion = prepararPermutacion(clave);
        var r = RegistroProceso.actual();
        // PRGA: cada permutación entrega un octeto de la secuencia de clave.
        int i = 0;
        int j = 0;
        byte[] salida = new byte[entrada.length];
        for (int k = 0; k < entrada.length; k++) {
            i = (i + 1) & 255;
            j = (j + permutacion[i]) & 255;
            intercambiar(permutacion, i, j);
            int indice = (permutacion[i] + permutacion[j]) & 255;
            salida[k] = (byte) (entrada[k] ^ permutacion[indice]);
            if (r != null) r.paso("salida[k] =", "XOR del byte " + (k+1),
                    "PRGA actualiza la permutación. i = " + i + ", j = " + j + ", índice = " + indice + ".",
                    hex(entrada,k,1) + " ⊕ " + java.util.HexFormat.of().toHexDigits((byte)permutacion[indice]), hex(salida,k,1));
        }
        return salida;
    }

    private static int[] prepararPermutacion(byte[] clave) {
        int[] permutacion = new int[256];
        for (int i = 0; i < 256; i++) permutacion[i] = i;

        var r = RegistroProceso.actual();
        // KSA: la clave inicializa la permutación.
        int j = 0;
        for (int i = 0; i < 256; i++) {
            j = (j + permutacion[i] + (clave[i % clave.length] & 255)) & 255;
            intercambiar(permutacion, i, j);
        }

        if (r != null) r.paso("int j = 0 → intercambiar(permutacion, i, j)", "Inicializar permutación RC4",
                "KSA reordena los 256 valores según la clave. La permutación se muestra en decimal.", hex(clave), java.util.Arrays.toString(permutacion));
        return permutacion;
    }

    private static void intercambiar(int[] valores, int a, int b) {
        int temporal = valores[a];
        valores[a] = valores[b];
        valores[b] = temporal;
    }
}
