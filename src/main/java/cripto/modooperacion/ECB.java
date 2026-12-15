package cripto.modooperacion;

import cripto.biblioteca.RegistroProceso;
import static cripto.biblioteca.RegistroProceso.hex;

import cripto.cifradodescifrado.CifradorBloque;

/** Electronic Codebook. Cada transformación depende únicamente del bloque y de la clave. */
final class ECB {
    private ECB() {}

    static void procesar(boolean cifrar, CifradorBloque cifrador, byte[] entrada, byte[] salida) {
        int tamano = cifrador.bytesBloque();
        var r = RegistroProceso.actual();
        for (int pos = 0; pos < entrada.length; pos += tamano) {
            if (r != null) {
                r.bloque(pos / tamano + 1);
                String datos = hex(entrada, pos, tamano);
                r.paso("for (int pos", "Separar bloque ECB", "El bloque pasa directamente al cifrador.", "Posición " + pos + " · " + tamano + " bytes", datos);
            }
            if (cifrar) {
                cifrador.cifraBloque(entrada, pos, salida, pos);
            } else {
                cifrador.descifraBloque(entrada, pos, salida, pos);
            }
        }
    }
}
