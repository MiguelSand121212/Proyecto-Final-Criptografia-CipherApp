package cripto.cifradodescifrado;

import cripto.biblioteca.RegistroProceso;
import static cripto.biblioteca.RegistroProceso.*;

/** DES con permutaciones, generación de subclaves y 16 rondas Feistel de FIPS 46-3. */
public final class DES implements CifradorBloque {
    private static final int[] INICIAL = {
        58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4,
        62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
        57,49,41,33,25,17,9,1, 59,51,43,35,27,19,11,3,
        61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7
    };
    private static final int[] FINAL = {
        40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31,
        38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
        36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27,
        34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25
    };
    private static final int[] PC1 = {
        57,49,41,33,25,17,9, 1,58,50,42,34,26,18, 10,2,59,51,43,35,27,
        19,11,3,60,52,44,36, 63,55,47,39,31,23,15, 7,62,54,46,38,30,22,
        14,6,61,53,45,37,29, 21,13,5,28,20,12,4
    };
    private static final int[] PC2 = {
        14,17,11,24,1,5, 3,28,15,6,21,10, 23,19,12,4,26,8, 16,7,27,20,13,2,
        41,52,31,37,47,55, 30,40,51,45,33,48, 44,49,39,56,34,53, 46,42,50,36,29,32
    };
    private static final int[] GIROS = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};
    private static final int[] P = {
        16,7,20,21,29,12,28,17, 1,15,23,26,5,18,31,10,
        2,8,24,14,32,27,3,9, 19,13,30,6,22,11,4,25
    };
    private static final int[][] S = {
        {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,
         0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
         4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,
         15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13},
        {15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,
         3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
         0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,
         13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9},
        {10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,
         13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
         13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,
         1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12},
        {7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,
         13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
         10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,
         3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14},
        {2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,
         14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
         4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,
         11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3},
        {12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,
         10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
         9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,
         4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13},
        {4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,
         13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
         1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,
         6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12},
        {13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,
         1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
         7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,
         2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}
    };
    private static final int[][] S_PERMUTADA = new int[8][64];

    static {
        // Precalcula P aplicada a la salida de cada caja S. La ronda combina los ocho resultados.
        for (int caja = 0; caja < 8; caja++) {
            for (int valor = 0; valor < 64; valor++) {
                int fila = ((valor & 32) >>> 4) | (valor & 1);
                int columna = (valor >>> 1) & 15;
                long cuatroBits = (long) S[caja][fila * 16 + columna] << (28 - 4 * caja);
                S_PERMUTADA[caja][valor] = (int) permutar(cuatroBits, 32, P);
            }
        }
    }

    private final int[][] subclaves = new int[16][8];

    public DES(byte[] clave) {
        Algoritmo.DES.validarClave(clave);
        long seleccion = permutar(leer(clave, 0), 64, PC1);
        int izquierda = (int) (seleccion >>> 28);
        int derecha = (int) seleccion & 0x0fffffff;
        for (int ronda = 0; ronda < 16; ronda++) {
            izquierda = rotar28(izquierda, GIROS[ronda]);
            derecha = rotar28(derecha, GIROS[ronda]);
            long subclave = permutar(((long) izquierda << 28) | derecha, 56, PC2);
            for (int caja = 0; caja < 8; caja++) {
                subclaves[ronda][caja] = (int) (subclave >>> (42 - 6 * caja)) & 63;
            }
        }
        var r = RegistroProceso.actual();
        if (r != null) r.paso("subclaves[ronda][caja] =", "Preparar 16 subclaves DES",
                "PC-1, las rotaciones y PC-2 producen ocho grupos de seis bits por subclave (en decimal).",
                hex(clave), "K1  " + java.util.Arrays.toString(subclaves[0]) + "   K16  " + java.util.Arrays.toString(subclaves[15]));
    }

    private static int rotar28(int valor, int giro) {
        return ((valor << giro) | (valor >>> (28 - giro))) & 0x0fffffff;
    }

    private static long permutar(long valor, int bits, int[] posiciones) {
        long resultado = 0;
        for (int posicion : posiciones) {
            resultado = (resultado << 1) | ((valor >>> (bits - posicion)) & 1L);
        }
        return resultado;
    }

    private static int feistel(int derecha, int[] subclave) {
        // E expande cada grupo de cuatro bits añadiendo el vecino de cada lado.
        int ventana = Integer.rotateRight(derecha, 1);
        int permutada = 0;
        for (int caja = 0; caja < 8; caja++) {
            int seisBits = (ventana >>> 26) ^ subclave[caja];
            permutada |= S_PERMUTADA[caja][seisBits];
            ventana = Integer.rotateLeft(ventana, 4);
        }
        var r = RegistroProceso.actual();
        if (r != null) r.paso("int ventana = → ventana = Integer.rotateLeft", "Función F",
                "Se combinan expansión, XOR con la subclave y ocho tablas S con P precalculada.",
                bits32(derecha) + " · subclave (8 grupos de 6 bits) " + java.util.Arrays.toString(subclave), bits32(permutada));
        return permutada;
    }

    long transformar(long bloque, boolean cifrar) {
        long permutado = permutar(bloque, 64, INICIAL);
        var r = RegistroProceso.actual();
        if (r != null) r.paso("long permutado =", "Permutación inicial", "IP reordena los 64 bits del bloque.", bits64(bloque), bits64(permutado));
        int izquierda = (int) (permutado >>> 32);
        int derecha = (int) permutado;
        for (int ronda = 0; ronda < 16; ronda++) {
            if (r != null) r.ronda(ronda + 1);
            int indice = cifrar ? ronda : 15 - ronda;
            int izquierdaAnterior = izquierda;
            int derechaAnterior = derecha;
            izquierda = derechaAnterior;
            derecha = izquierdaAnterior ^ feistel(derechaAnterior, subclaves[indice]);
            if (r != null) r.paso("izquierda = derechaAnterior → derecha = izquierdaAnterior ^ feistel", "Ronda Feistel",
                    "La derecha pasa a L. El XOR de la izquierda con F produce R. Se utiliza K" + (indice+1) + ".",
                    "L " + bits32(izquierdaAnterior) + " · R " + bits32(derechaAnterior), "L " + bits32(izquierda) + " · R " + bits32(derecha));
        }
        long intercambiado = ((long) derecha << 32) | Integer.toUnsignedLong(izquierda);
        long resultado = permutar(intercambiado, 64, FINAL);
        if (r != null) {
            r.ronda(-1);
            r.paso("long resultado = permutar", "Permutación final", "Tras intercambiar las mitades, se aplica IP inversa.", bits64(intercambiado), bits64(resultado));
        }
        return resultado;
    }

    static long leer(byte[] entrada, int inicio) {
        long bloque = 0;
        for (int i = 0; i < 8; i++) {
            bloque = (bloque << 8) | (entrada[inicio + i] & 255);
        }
        return bloque;
    }

    static void escribir(long bloque, byte[] salida, int inicio) {
        for (int i = 7; i >= 0; i--) {
            salida[inicio + i] = (byte) bloque;
            bloque >>>= 8;
        }
    }

    @Override
    public int bytesBloque() { return 8; }

    @Override
    public void cifraBloque(byte[] entrada, int posEntrada, byte[] salida, int posSalida) {
        long bloque = leer(entrada, posEntrada);
        long cifrado = transformar(bloque, true);
        escribir(cifrado, salida, posSalida);
    }

    @Override
    public void descifraBloque(byte[] entrada, int posEntrada, byte[] salida, int posSalida) {
        long bloque = leer(entrada, posEntrada);
        long claro = transformar(bloque, false);
        escribir(claro, salida, posSalida);
    }
}
