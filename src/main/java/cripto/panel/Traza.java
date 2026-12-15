package cripto.panel;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/** Describe sólo los dos primeros pasos. Una imagen grande no se duplica para dibujarla. */
final class Traza {
    record Paso(String nombre, String detalle, byte[] bytes) {
        Paso(String nombre, String detalle) {
            this(nombre, detalle, null);
        }
    }

    final String metodo;
    final String modo;
    final boolean cifrar;
    final boolean flujo;
    final boolean chacha;
    final int entradaBytes;
    final int salidaBytes;
    final int total;
    final int bloque;
    final long contador;
    final int relleno;
    final byte[] iv;
    final List<List<Paso>> filas = new ArrayList<>(2);

    Traza(String metodo, String modo, boolean cifrar, byte[] entrada, byte[] salida, byte[] iv, int bloque) {
        this(metodo, modo, cifrar, entrada, salida, iv, bloque, 1);
    }

    /** Registra el contador negociado para representar exactamente la secuencia de ChaCha20. */
    Traza(String metodo, String modo, boolean cifrar, byte[] entrada, byte[] salida, byte[] iv, int bloque, long contador) {
        this.contador = contador;
        this.metodo = Objects.requireNonNull(metodo, "Falta el nombre del cifrador.");
        this.modo = Objects.requireNonNull(modo, "Falta el modo.").toUpperCase(Locale.ROOT);
        this.cifrar = cifrar;
        this.entradaBytes = Objects.requireNonNull(entrada, "Faltan los datos de entrada.").length;
        this.salidaBytes = Objects.requireNonNull(salida, "Faltan los datos de salida.").length;
        this.iv = iv == null ? new byte[0] : iv.clone();
        flujo = this.modo.equals("FLUJO");
        chacha = flujo && metodo.toUpperCase(Locale.ROOT).contains("CHACHA");
        this.bloque = flujo ? (chacha ? 64 : 8) : bloque;
        if (this.bloque < 1 || this.bloque > 255) {
            throw new IllegalArgumentException("El tamaño de bloque debe estar entre 1 y 255 bytes.");
        }
        int longitudIV = switch (this.modo) {
            case "ECB" -> 0;
            case "CBC", "CFB" -> this.bloque;
            case "FLUJO" -> chacha ? 12 : 0;
            default -> throw new IllegalArgumentException("Modo de operación desconocido: " + modo);
        };
        if (this.iv.length != longitudIV) {
            throw new IllegalArgumentException("La longitud del IV o nonce no corresponde a " + metodo + " / " + modo + ".");
        }

        byte[] claro = cifrar ? entrada : salida;
        byte[] criptograma = cifrar ? salida : entrada;
        boolean conRelleno = this.modo.equals("ECB") || this.modo.equals("CBC");
        relleno = conRelleno ? this.bloque - claro.length % this.bloque : 0;
        if ((long) claro.length + relleno != criptograma.length) {
            throw new IllegalArgumentException("Las longitudes del texto en claro y el criptograma son incompatibles.");
        }
        total = criptograma.length == 0 ? 0 : 1 + (criptograma.length - 1) / this.bloque;
        for (int i = 0; i < Math.min(total, 2); i++) {
            int inicio = i * this.bloque;
            int longitud = Math.min(this.bloque, criptograma.length - inicio);
            byte[] c = Arrays.copyOfRange(criptograma, inicio, inicio + longitud);
            byte[] p = new byte[longitud];
            int utiles = Math.min(longitud, claro.length - inicio);
            System.arraycopy(claro, inicio, p, 0, utiles);
            Arrays.fill(p, utiles, longitud, (byte) relleno);
            byte[] anterior = i == 0 ? this.iv : Arrays.copyOfRange(criptograma, inicio - this.bloque, inicio);
            filas.add(pasos(i + 1, p, c, anterior, utiles < longitud));
        }
    }

    private List<Paso> pasos(int n, byte[] p, byte[] c, byte[] anterior, boolean tieneRelleno) {
        String pn = "P" + n;
        String cn = "C" + n;
        Paso claro = new Paso("Bloque claro " + pn, tieneRelleno ? "Incluye relleno PKCS#7" : "Datos originales", p);
        Paso cifrado = new Paso("Criptograma " + cn, "Datos cifrados", c);
        Paso entrada = cifrar ? claro : cifrado;
        Paso salida = cifrar ? cifrado : claro;
        String previo = n == 1 ? "IV" : "C" + (n - 1);
        String operacion = cifrar ? "Cifrar bloque" : "Descifrar bloque";
        return switch (modo) {
            case "ECB" -> List.of(entrada,
                    new Paso(operacion, (cifrar ? "E(K, " + pn : "D(K, " + cn) + ")"), salida);
            case "CBC" -> {
                // En ambos sentidos D(K, Cn) equivale al bloque claro XOR el anterior (o IV).
                byte[] intermedio = xor(p, anterior);
                if (cifrar) {
                    yield List.of(claro, new Paso("XOR con " + previo, pn + " ⊕ " + previo, intermedio),
                            new Paso(operacion, "E(K, " + pn + " ⊕ " + previo + ")"), cifrado);
                }
                yield List.of(cifrado, new Paso(operacion, "D(K, " + cn + ")", intermedio),
                        new Paso("XOR con " + previo, "Operando de encadenamiento", anterior), claro);
            }
            case "CFB", "FLUJO" -> {
                String zn = "Z" + n;
                Paso estado;
                Paso mascara;
                if (flujo) {
                    estado = chacha ? new Paso("Estado ChaCha20", "Nonce + contador " + (contador + n - 1))
                            : new Paso(n == 1 ? "Estado inicial" : "Estado siguiente",
                                       n == 1 ? "Permutación con la clave (KSA)" : "Continúa el generador PRGA");
                    mascara = new Paso("Secuencia " + zn, chacha ? "Salida del contador " + (contador + n - 1) : "Salida del PRGA", xor(p, c));
                } else {
                    estado = new Paso("Registro " + previo, n == 1 ? "Vector inicial" : "Criptograma anterior", anterior);
                    mascara = new Paso("Cifrar el registro", "E(K, " + previo + ") · bytes usados", xor(p, c));
                }
                yield List.of(estado, mascara, new Paso("XOR con " + (cifrar ? pn : cn),
                        zn + " ⊕ " + (cifrar ? pn : cn), cifrar ? p : c), salida);
            }
            default -> throw new AssertionError(modo);
        };
    }

    /** El segundo operando puede ser más largo si el último segmento CFB es parcial. */
    private static byte[] xor(byte[] primero, byte[] segundo) {
        byte[] salida = new byte[primero.length];
        for (int i = 0; i < salida.length; i++) {
            salida[i] = (byte) (primero[i] ^ segundo[i]);
        }
        return salida;
    }

    String descripcion() {
        return switch (modo) {
            case "ECB" -> "Cada bloque se transforma por separado con la misma clave.";
            case "CBC" -> cifrar ? "Cada bloque en claro se combina con el criptograma anterior antes de cifrar."
                    : "Se descifra cada bloque y se combina con el criptograma anterior para recuperar los datos.";
            case "CFB" -> "Se cifra el registro en cada paso. El criptograma alimenta el registro del siguiente paso.";
            default -> chacha ? "Cada contador genera 64 bytes de secuencia que se combinan con los datos mediante XOR."
                    : "RC4 actualiza su permutación por cada byte. Cada fila reúne hasta 8 pasos consecutivos.";
        };
    }
}
