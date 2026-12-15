package cripto.modooperacion;

import cripto.biblioteca.RegistroProceso;
import static cripto.biblioteca.RegistroProceso.hex;

import cripto.cifradodescifrado.CifradorBloque;

/** Cipher Feedback con segmentos del tamaño del bloque y un último segmento posiblemente parcial. */
final class CFB {
    private CFB() {}

    static byte[] procesar(boolean cifrar, CifradorBloque cifrador, byte[] entrada, byte[] iv) {
        int bloque = cifrador.bytesBloque();
        byte[] salida = new byte[entrada.length];
        byte[] flujo = new byte[bloque];
        byte[] registro = iv.clone();
        byte[] criptograma = cifrar ? salida : entrada;
        var r = RegistroProceso.actual();
        for (int pos = 0; pos < entrada.length; ) {
            // La primitiva de cifrado genera el flujo en ambos sentidos.
            if (r != null) {
                r.bloque(pos / bloque + 1);
                r.paso("for (int pos", "Seleccionar registro CFB", "El IV inicia el registro. Después se usan los bytes cifrados anteriores.",
                        pos == 0 ? "Vector inicial" : "Criptograma anterior", hex(registro));
            }
            cifrador.cifraBloque(registro, 0, flujo, 0);
            if (r != null) {
                r.etapa("");
                r.paso("cifrador.cifraBloque", "Obtener máscara CFB", "CFB cifra el registro en ambos sentidos.",
                        hex(registro), hex(flujo));
            }
            int cantidad = Math.min(bloque, entrada.length - pos);
            for (int i = 0; i < cantidad; i++) {
                salida[pos + i] = (byte) (entrada[pos + i] ^ flujo[i]);
            }
            if (r != null) {
                r.paso("salida[pos + i] =", "Aplicar máscara CFB", "XOR del segmento con los bytes necesarios de la máscara.",
                        hex(entrada,pos,cantidad) + " ⊕ " + hex(flujo,0,cantidad), hex(salida,pos,cantidad));
            }
            System.arraycopy(criptograma, pos, registro, 0, cantidad);
            pos += cantidad;
        }
        return salida;
    }
}
