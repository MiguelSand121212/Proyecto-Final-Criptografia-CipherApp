package cripto.cifradodescifrado;

/** Transforma un bloque completo. Se admite usar el mismo arreglo de entrada y salida. */
public interface CifradorBloque {
    int bytesBloque();

    void cifraBloque(byte[] entrada, int posEntrada, byte[] salida, int posSalida);

    void descifraBloque(byte[] entrada, int posEntrada, byte[] salida, int posSalida);
}
