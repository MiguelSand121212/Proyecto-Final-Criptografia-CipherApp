package cripto.modooperacion;

import cripto.biblioteca.RegistroProceso;
import static cripto.biblioteca.RegistroProceso.hex;

import cripto.cifradodescifrado.CifradorBloque;
import java.util.Arrays;

/** Punto de entrada a los tres modos implementados en la biblioteca local. */
public enum Modo {
    ECB, CBC, CFB;

    /** ECB recibe un IV vacío. CBC y CFB requieren un IV del tamaño de un bloque. */
    public byte[] procesar(boolean cifrar, CifradorBloque cifrador, byte[] entrada, byte[] iv) {
        if (entrada == null || cifrador == null) {
            throw new IllegalArgumentException("Se requieren los datos de entrada y un cifrador.");
        }
        int bloque = cifrador.bytesBloque();
        if (bloque < 1 || bloque > 255) {
            throw new IllegalArgumentException("El tamaño del bloque debe estar entre 1 y 255 bytes.");
        }
        int longitudIV = this == ECB ? 0 : bloque;
        if (iv == null || iv.length != longitudIV) {
            throw new IllegalArgumentException(this + " requiere un vector de inicialización de " + longitudIV + " bytes.");
        }
        if (this == CFB) {
            return cripto.modooperacion.CFB.procesar(cifrar, cifrador, entrada, iv);
        }
        if (!cifrar && (entrada.length == 0 || entrada.length % bloque != 0)) {
            throw new IllegalArgumentException("Los datos cifrados deben contener bloques completos.");
        }
        byte[] salida = cifrar ? agregarRelleno(entrada, bloque) : new byte[entrada.length];
        byte[] origen = cifrar ? salida : entrada;
        if (this == ECB) {
            cripto.modooperacion.ECB.procesar(cifrar, cifrador, origen, salida);
        } else {
            cripto.modooperacion.CBC.procesar(cifrar, cifrador, origen, salida, iv);
        }
        return cifrar ? salida : quitarRelleno(salida, bloque);
    }

    // PKCS#7 incluye un bloque de relleno completo cuando el mensaje ya está alineado.
    private static byte[] agregarRelleno(byte[] entrada, int bloque) {
        int cantidad = bloque - entrada.length % bloque;
        byte[] salida = Arrays.copyOf(entrada, Math.addExact(entrada.length, cantidad));
        Arrays.fill(salida, entrada.length, salida.length, (byte) cantidad);
        var r = RegistroProceso.actual();
        if (r != null) r.paso("Arrays.fill(salida", "Añadir relleno", "PKCS#7 añade " + cantidad + " bytes con ese mismo valor.", hex(entrada), hex(salida));
        return salida;
    }

    private static byte[] quitarRelleno(byte[] salida, int bloque) {
        int cantidad = salida[salida.length - 1] & 255;
        if (cantidad == 0 || cantidad > bloque) {
            throw new IllegalArgumentException("El relleno es inválido. Revisa la clave y los datos.");
        }
        for (int i = salida.length - cantidad; i < salida.length; i++) {
            if ((salida[i] & 255) != cantidad) {
                throw new IllegalArgumentException("El relleno es inválido. Revisa la clave y los datos.");
            }
        }
        byte[] claro = Arrays.copyOf(salida, salida.length - cantidad);
        var r = RegistroProceso.actual();
        if (r != null) {
            r.bloque(0);
            r.paso("byte[] claro = Arrays.copyOf", "Retirar relleno", "Se comprueban y retiran " + cantidad + " bytes PKCS#7.", hex(salida), hex(claro));
        }
        return claro;
    }
}
