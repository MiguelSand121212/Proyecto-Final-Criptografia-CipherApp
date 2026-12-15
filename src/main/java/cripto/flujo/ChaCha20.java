package cripto.flujo;

import cripto.biblioteca.RegistroProceso;
import static cripto.biblioteca.RegistroProceso.*;

/** ChaCha20 IETF (RFC 8439), con contador inicial 1 y nonce de 96 bits. */
final class ChaCha20 {
    private ChaCha20() {}

    /** Inicializa la palabra 12 con el contador acordado por los dos clientes. */
    static byte[] procesar(byte[] entrada, byte[] clave, byte[] nonce, int contador) {
        int[] estado = inicializarEstado(clave, nonce, contador);
        var r = RegistroProceso.actual();
        int[] bloque = new int[16];
        byte[] salida = new byte[entrada.length];
        int posicion = 0;
        while (posicion < entrada.length) {
            if (r != null) r.bloque(posicion/64+1);
            System.arraycopy(estado, 0, bloque, 0, 16);
            for (int ronda = 0; ronda < 10; ronda++) {
                if (r != null) r.ronda(2*ronda+1);
                cuartoDeRonda(bloque, 0, 4, 8, 12);
                cuartoDeRonda(bloque, 1, 5, 9, 13);
                cuartoDeRonda(bloque, 2, 6, 10, 14);
                cuartoDeRonda(bloque, 3, 7, 11, 15);
                if (r != null) r.ronda(2*ronda+2);
                cuartoDeRonda(bloque, 0, 5, 10, 15);
                cuartoDeRonda(bloque, 1, 6, 11, 12);
                cuartoDeRonda(bloque, 2, 7, 8, 13);
                cuartoDeRonda(bloque, 3, 4, 9, 14);
            }
            String antes = r == null ? null : palabras(bloque);
            for (int i = 0; i < 16; i++) bloque[i] += estado[i];
            if (r != null) {
                r.ronda(-1);
                r.paso("for (int i = 0; i < 16; i++) bloque", "Sumar estado inicial", "Se suman las palabras módulo 2³².",
                        antes + " + " + palabras(estado), palabras(bloque));
            }

            int longitud = Math.min(64, entrada.length - posicion);
            for (int i = 0; i < longitud; i++) {
                int octeto = bloque[i / 4] >>> (8 * (i % 4));
                salida[posicion + i] = (byte) (entrada[posicion + i] ^ octeto);
            }
            if (r != null) r.paso("salida[posicion + i] =", "Aplicar secuencia ChaCha20",
                    "Se extraen los octetos de la secuencia y se combinan con XOR.", hex(entrada,posicion,longitud), hex(salida,posicion,longitud));
            posicion += longitud;
            estado[12]++;
        }
        return salida;
    }

    private static int[] inicializarEstado(byte[] clave, byte[] nonce, int contador) {
        int[] estado = new int[16];
        // "expand 32-byte k" en cuatro palabras little-endian.
        estado[0] = 0x61707865;
        estado[1] = 0x3320646e;
        estado[2] = 0x79622d32;
        estado[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) estado[4 + i] = palabra(clave, 4 * i);
        estado[12] = contador;
        for (int i = 0; i < 3; i++) estado[13 + i] = palabra(nonce, 4 * i);

        var r = RegistroProceso.actual();
        if (r != null) r.paso("estado[0] = → for (int i = 0; i < 3; i++) estado[13", "Inicializar ChaCha20",
                "Constantes, clave, contador y nonce forman el estado de 16 palabras little-endian.",
                hex(clave) + " · contador " + Integer.toUnsignedString(contador) + " · nonce " + hex(nonce), palabras(estado));
        return estado;
    }

    private static int palabra(byte[] bytes, int pos) {
        return (bytes[pos] & 255) | ((bytes[pos + 1] & 255) << 8)
                | ((bytes[pos + 2] & 255) << 16) | ((bytes[pos + 3] & 255) << 24);
    }

    private static void cuartoDeRonda(int[] x, int a, int b, int c, int d) {
        var r = RegistroProceso.actual();
        String antes = r == null ? null : palabras(new int[]{x[a],x[b],x[c],x[d]});
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
        if (r != null) r.paso("x[a] += x[b] → x[b] = Integer.rotateLeft(x[b] ^ x[c], 7)", "Cuarto de ronda",
                "Sumas, XOR y rotaciones de 16, 12, 8 y 7 bits sobre las palabras " + a + ", " + b + ", " + c + ", " + d + ".",
                antes, palabras(new int[]{x[a],x[b],x[c],x[d]}));
    }
}
